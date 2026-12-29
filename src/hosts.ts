/**
 * @module hosts
 *
 * Dynamic Host validation and per-origin resolution for multi-tenant custom domains.
 * Polls `GET <apiBaseUrl>/internal/allowed-hosts`, retains last-known dynamic hosts on transient
 * API errors, and provides single-flight rate-limited on-miss refreshes for newly verified domains.
 */
import { parseJsonObject } from './client.ts';
import { logWarn } from './logger.ts';

export interface NormalizedHost {
  /** Normalized `hostname[:port]` with lowercased hostname and trailing dot removed. */
  host: string;
  /** Lowercased hostname without port or trailing dot (IPv6 keeps brackets, e.g. `[::1]`). */
  hostname: string;
  /** Explicit port digits (`1`..`65535`), or empty string when omitted. */
  port: string;
}

export interface ResolvedHost {
  hostname: string;
  origin: string;
}

export interface HostRegistryOptions {
  apiBaseUrl: string;
  issuerUrl: URL;
  staticAllowedHosts: readonly string[];
  pollIntervalMs?: number;
  onMissCooldownMs?: number;
  disablePoll?: boolean;
}

const DEFAULT_POLL_MS = 30_000;
const DEFAULT_ON_MISS_COOLDOWN_MS = 5_000;
const FETCH_TIMEOUT_MS = 5_000;

export function isLoopbackHostname(hostname: string): boolean {
  return hostname === '127.0.0.1' || hostname === 'localhost' || hostname === '[::1]';
}

/**
 * Parses and normalizes an HTTP `Host` header directly (never `req.hostname` / `X-Forwarded-Host`).
 * Handles IPv4, domain names, and bracketed IPv6 (`[::1]:port`), rejecting malformed or injection-prone values.
 */
export function normalizeHostHeader(raw: string | undefined): NormalizedHost | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 260 || /[\s/\\@?#,\p{Cc}]/u.test(trimmed)) {
    return null;
  }

  let port = '';
  if (trimmed.startsWith('[')) {
    const closeIdx = trimmed.indexOf(']');
    if (closeIdx === -1) return null;
    const rest = trimmed.slice(closeIdx + 1);
    if (rest !== '') {
      if (!/^:\d+$/.test(rest)) return null;
      port = rest.slice(1);
    }
  } else {
    const colonIdx = trimmed.indexOf(':');
    if (colonIdx !== -1) {
      // Reject unbracketed IPv6 or multiple colons.
      if (trimmed.indexOf(':', colonIdx + 1) !== -1) return null;
      const rest = trimmed.slice(colonIdx + 1);
      if (!/^\d+$/.test(rest)) return null;
      port = rest;
    }
  }

  if (port) {
    const portNum = Number(port);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) return null;
    port = String(portNum);
  }

  let parsed: URL;
  try {
    parsed = new URL(`http://${trimmed}`);
  } catch {
    return null;
  }
  if (
    parsed.username ||
    parsed.password ||
    parsed.pathname !== '/' ||
    parsed.search ||
    parsed.hash
  ) {
    return null;
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (!hostname || hostname.endsWith('.')) return null;

  return {
    host: port ? `${hostname}:${port}` : hostname,
    hostname,
    port,
  };
}

export class HostRegistry {
  private readonly apiBaseUrl: string;
  private readonly issuerUrl: URL;
  private readonly issuerHostname: string;
  private readonly issuerPort: string;
  private readonly staticHosts: ReadonlySet<string>;
  private readonly disablePoll: boolean;
  private readonly pollIntervalMs: number;
  private readonly onMissCooldownMs: number;
  private readonly abortController = new AbortController();

  private dynamicHosts = new Set<string>();
  private inFlight: Promise<boolean> | null = null;
  private lastMissRefreshAt = -Infinity;
  private pollTimer: ReturnType<typeof setInterval> | null = null;
  private started = false;
  private stopped = false;

  constructor(opts: HostRegistryOptions) {
    this.apiBaseUrl = opts.apiBaseUrl.replace(/\/+$/, '');
    this.issuerUrl = opts.issuerUrl;
    this.issuerHostname = opts.issuerUrl.hostname.toLowerCase();
    this.issuerPort = opts.issuerUrl.port || (opts.issuerUrl.protocol === 'https:' ? '443' : '80');
    this.disablePoll = Boolean(opts.disablePoll);
    this.pollIntervalMs = opts.pollIntervalMs ?? DEFAULT_POLL_MS;
    this.onMissCooldownMs = opts.onMissCooldownMs ?? DEFAULT_ON_MISS_COOLDOWN_MS;

    const staticSet = new Set<string>();
    for (const raw of opts.staticAllowedHosts) {
      const trimmed = raw.trim();
      const candidate =
        trimmed.includes(':') &&
        !trimmed.startsWith('[') &&
        trimmed.indexOf(':') !== trimmed.lastIndexOf(':')
          ? `[${trimmed}]`
          : trimmed;
      const normalized = normalizeHostHeader(candidate);
      if (normalized) staticSet.add(normalized.hostname);
    }
    this.staticHosts = staticSet;
  }

  start(): void {
    if (this.stopped || this.started || this.disablePoll) return;
    this.started = true;
    // Initial best-effort fetch so verified custom domains are available immediately on boot.
    void this.refresh();
    if (this.pollIntervalMs > 0) {
      this.pollTimer = setInterval(() => {
        void this.refresh();
      }, this.pollIntervalMs);
      this.pollTimer.unref();
    }
  }

  stop(): void {
    if (this.stopped) return;
    this.stopped = true;
    if (this.pollTimer) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
    this.abortController.abort();
  }

  isHostnameAllowed(hostname: string): boolean {
    return this.staticHosts.has(hostname) || this.dynamicHosts.has(hostname);
  }

  private isPortAllowed(normalized: NormalizedHost): boolean {
    if (!normalized.port || isLoopbackHostname(normalized.hostname)) return true;
    if (normalized.hostname === this.issuerHostname) {
      return normalized.port === this.issuerPort;
    }
    return normalized.port === '443';
  }

  deriveOrigin(normalized: NormalizedHost): string {
    const matchesIssuerOrLoopback =
      normalized.hostname === this.issuerHostname || isLoopbackHostname(normalized.hostname);
    if (matchesIssuerOrLoopback) {
      const defaultPort = this.issuerUrl.protocol === 'https:' ? '443' : '80';
      const omitPort = !normalized.port || normalized.port === defaultPort;
      const authority = omitPort
        ? normalized.hostname
        : `${normalized.hostname}:${normalized.port}`;
      return `${this.issuerUrl.protocol}//${authority}`;
    }
    return `https://${normalized.hostname}`;
  }

  /**
   * Fetches `/internal/allowed-hosts` from `api/`. Single-flight deduplicated.
   * On any network, HTTP, or payload error, retains the last good dynamic hosts.
   */
  async refresh(): Promise<boolean> {
    if (this.stopped) return false;
    if (this.inFlight) return this.inFlight;

    const task = (async (): Promise<boolean> => {
      try {
        const signal = AbortSignal.any([
          this.abortController.signal,
          AbortSignal.timeout(FETCH_TIMEOUT_MS),
        ]);
        const res = await fetch(`${this.apiBaseUrl}/internal/allowed-hosts`, {
          headers: { Accept: 'application/json' },
          signal,
        });
        if (!res.ok) {
          if (!this.stopped) {
            logWarn(
              'hosts',
              `Failed to refresh allowed hosts (HTTP ${res.status}); keeping last-known hosts`,
            );
          }
          return false;
        }
        const data = await parseJsonObject(res);
        if (!Array.isArray(data.hosts)) {
          if (!this.stopped) {
            logWarn(
              'hosts',
              'Invalid payload from /internal/allowed-hosts; keeping last-known hosts',
            );
          }
          return false;
        }

        const nextDynamicHosts = new Set<string>();
        for (const rawHost of data.hosts) {
          if (typeof rawHost !== 'string') continue;
          const parsed = normalizeHostHeader(rawHost);
          if (parsed) nextDynamicHosts.add(parsed.hostname);
        }

        if (this.stopped) return false;
        this.dynamicHosts = nextDynamicHosts;
        return true;
      } catch (err) {
        if (!this.stopped) {
          logWarn(
            'hosts',
            `Error refreshing allowed hosts (${err instanceof Error ? err.message : String(err)}); keeping last-known hosts`,
          );
        }
        return false;
      } finally {
        this.inFlight = null;
      }
    })();

    this.inFlight = task;
    return task;
  }

  /**
   * Single-flight, rate-limited refresh triggered when a request arrives for an unknown Host header.
   * Ensures newly verified custom domains activate immediately without enabling DoS amplification.
   */
  async refreshOnMiss(): Promise<boolean> {
    if (this.stopped || this.disablePoll) return false;
    if (this.inFlight) return this.inFlight;
    const now = Date.now();
    if (now - this.lastMissRefreshAt < this.onMissCooldownMs) {
      return false;
    }
    this.lastMissRefreshAt = now;
    return this.refresh();
  }

  async resolve(rawHostHeader: string | undefined): Promise<ResolvedHost | null> {
    const parsed = normalizeHostHeader(rawHostHeader);
    if (!parsed) return null;

    if (!this.isHostnameAllowed(parsed.hostname)) {
      if (!this.disablePoll) {
        await this.refreshOnMiss();
      }
      if (!this.isHostnameAllowed(parsed.hostname)) {
        return null;
      }
    }

    if (!this.isPortAllowed(parsed)) return null;

    return {
      hostname: parsed.hostname,
      origin: this.deriveOrigin(parsed),
    };
  }
}

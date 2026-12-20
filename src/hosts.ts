/**
 * @module hosts
 *
 * Dynamic Host validation and per-origin resolution for multi-tenant custom domains.
 * Polls `GET <apiBaseUrl>/internal/allowed-hosts`, retains last-known dynamic hosts on transient
 * API errors, and provides single-flight rate-limited on-miss refreshes for newly verified domains.
 */
import { logWarn } from './logger.ts';

export interface NormalizedHost {
  /** Normalized `hostname[:port]` with lowercased hostname and trailing dot removed. */
  host: string;
  /** Lowercased hostname without port or trailing dot (IPv6 keeps brackets, e.g. `[::1]`). */
  hostname: string;
  /** Explicit port digits (`1`..`65535`), or empty string when omitted. */
  port: string;
}

export interface GateDomainInfo {
  phone: string;
  slug: string | null;
}

export interface GateDomainEntry extends GateDomainInfo {
  domain: string;
}

export interface ResolvedHost {
  host: string;
  hostname: string;
  origin: string;
  isGateDomain: boolean;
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

/**
 * Parses and normalizes an HTTP `Host` header directly (never `req.hostname` / `X-Forwarded-Host`).
 * Handles IPv4, domain names, and bracketed IPv6 (`[::1]:port`), rejecting malformed or injection-prone values.
 */
export function normalizeHostHeader(raw: string | undefined): NormalizedHost | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 260 || /[\s/\\@?#,\x00-\x1f\x7f]/.test(trimmed)) {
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
  if (parsed.username || parsed.password || parsed.pathname !== '/' || parsed.search || parsed.hash) {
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
  private readonly staticHosts: ReadonlySet<string>;
  private readonly disablePoll: boolean;
  private readonly pollIntervalMs: number;
  private readonly onMissCooldownMs: number;
  private readonly abortController = new AbortController();

  private dynamicHosts = new Set<string>();
  private gateDomains = new Map<string, GateDomainInfo>();
  private inFlight: Promise<boolean> | null = null;
  private lastMissRefreshAt = -Infinity;
  private pollTimer: ReturnType<typeof setInterval> | null = null;
  private started = false;
  private stopped = false;

  constructor(opts: HostRegistryOptions) {
    this.apiBaseUrl = opts.apiBaseUrl.replace(/\/+$/, '');
    this.issuerUrl = opts.issuerUrl;
    this.issuerHostname = opts.issuerUrl.hostname.toLowerCase();
    this.disablePoll = Boolean(opts.disablePoll);
    this.pollIntervalMs = opts.pollIntervalMs ?? DEFAULT_POLL_MS;
    this.onMissCooldownMs = opts.onMissCooldownMs ?? DEFAULT_ON_MISS_COOLDOWN_MS;

    const staticSet = new Set<string>();
    for (const raw of opts.staticAllowedHosts) {
      const trimmed = raw.trim();
      const candidate = trimmed.includes(':') && !trimmed.startsWith('[') && trimmed.indexOf(':') !== trimmed.lastIndexOf(':')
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

  isGateDomain(hostname: string): boolean {
    return this.gateDomains.has(hostname);
  }

  deriveOrigin(normalized: NormalizedHost): string {
    const matchesIssuerOrLoopback =
      normalized.hostname === this.issuerHostname
      || normalized.hostname === '127.0.0.1'
      || normalized.hostname === 'localhost'
      || normalized.hostname === '[::1]';
    if (matchesIssuerOrLoopback) {
      const omitPort = !normalized.port || normalized.port === '443' || normalized.port === '80';
      const authority = omitPort ? normalized.hostname : `${normalized.hostname}:${normalized.port}`;
      return `${this.issuerUrl.protocol}//${authority}`;
    }
    return `https://${normalized.hostname}`;
  }

  /**
   * Fetches `/internal/allowed-hosts` from `api/`. Single-flight deduplicated.
   * On any network, HTTP, or payload error, retains the last good dynamic hosts & gate domains.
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
            logWarn('hosts', `Failed to refresh allowed hosts (HTTP ${res.status}); keeping last-known hosts`);
          }
          return false;
        }
        const data = (await res.json()) as { hosts?: unknown; gateDomains?: unknown };
        if (!data || typeof data !== 'object' || !Array.isArray(data.hosts)) {
          if (!this.stopped) {
            logWarn('hosts', 'Invalid payload from /internal/allowed-hosts; keeping last-known hosts');
          }
          return false;
        }

        const nextDynamicHosts = new Set<string>();
        for (const rawHost of data.hosts) {
          if (typeof rawHost !== 'string') continue;
          const parsed = normalizeHostHeader(rawHost);
          if (parsed) nextDynamicHosts.add(parsed.hostname);
        }

        const nextGateDomains = new Map<string, GateDomainInfo>();
        if (Array.isArray(data.gateDomains)) {
          for (const entry of data.gateDomains) {
            if (!entry || typeof entry !== 'object') continue;
            const rec = entry as { phone?: unknown; domain?: unknown; slug?: unknown };
            if (typeof rec.domain !== 'string' || typeof rec.phone !== 'string' || !rec.phone) continue;
            const parsed = normalizeHostHeader(rec.domain);
            if (!parsed) continue;
            const slug = typeof rec.slug === 'string' && rec.slug ? rec.slug : null;
            nextGateDomains.set(parsed.hostname, { phone: rec.phone, slug });
            nextDynamicHosts.add(parsed.hostname);
          }
        } else if (data.gateDomains && typeof data.gateDomains === 'object') {
          for (const [rawDomain, entry] of Object.entries(data.gateDomains as Record<string, unknown>)) {
            const parsed = normalizeHostHeader(rawDomain);
            if (!parsed || !entry || typeof entry !== 'object') continue;
            const rec = entry as { phone?: unknown; slug?: unknown };
            if (typeof rec.phone !== 'string' || !rec.phone) continue;
            const slug = typeof rec.slug === 'string' && rec.slug ? rec.slug : null;
            nextGateDomains.set(parsed.hostname, { phone: rec.phone, slug });
            nextDynamicHosts.add(parsed.hostname);
          }
        }

        if (this.stopped) return false;
        this.dynamicHosts = nextDynamicHosts;
        this.gateDomains = nextGateDomains;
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

    return {
      host: parsed.host,
      hostname: parsed.hostname,
      origin: this.deriveOrigin(parsed),
      isGateDomain: this.gateDomains.has(parsed.hostname),
    };
  }
}

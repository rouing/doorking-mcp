/**
 * @module logger
 *
 * Stderr-only structured logging and HTTP request logging middleware.
 * Never writes to stdout so stdio MCP framing stays intact, and never logs tokens, cookies, or query strings.
 */
import type { NextFunction, Request, Response } from 'express';

const TOKEN_RE = /dk[msrg]_[A-Za-z0-9._-]+/gi;
const CONSENT_PATH_RE = /^\/oauth\/consent\/[^/]+/i;

/** Redacts embedded DoorKing API tokens from user-facing or logged text. */
export function redactTokens(text: string): string {
  return text.replace(TOKEN_RE, 'dk[redacted]');
}

function formatErr(err: unknown): string {
  if (err instanceof Error) return redactTokens(err.message);
  return redactTokens(String(err));
}

export function logInfo(area: string, message: string): void {
  process.stderr.write(`[doorking-mcp:${area}] INFO ${message}\n`);
}

export function logWarn(area: string, message: string): void {
  process.stderr.write(`[doorking-mcp:${area}] WARN ${message}\n`);
}

export function logError(area: string, message: string, err?: unknown): void {
  const suffix = err !== undefined ? `: ${formatErr(err)}` : '';
  process.stderr.write(`[doorking-mcp:${area}] ERROR ${message}${suffix}\n`);
}

/** Strips query/fragment, collapses consent paths, and redacts embedded DoorKing tokens from log paths. */
export function sanitizePath(rawUrl: string): string {
  const pathOnly = rawUrl.split(/[?#]/, 1)[0] || '/';
  if (CONSENT_PATH_RE.test(pathOnly)) return '/oauth/consent/:id';
  return redactTokens(pathOnly);
}

/** Express request logger writing method, path (no query/headers/consent ID/tokens), status, and duration to stderr. */
export function createRequestLogger() {
  return (req: Request, res: Response, next: NextFunction): void => {
    const start = Date.now();
    const path = sanitizePath(req.originalUrl || req.path || '/');
    res.on('finish', () => {
      const durationMs = Date.now() - start;
      logInfo('http', `${req.method} ${path} ${res.statusCode} ${durationMs}ms`);
    });
    next();
  };
}

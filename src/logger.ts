/**
 * @module logger
 *
 * Stderr-only structured logging and HTTP request logging middleware.
 * Never writes to stdout so stdio MCP framing stays intact, and never logs tokens, cookies, or query strings.
 */
import type { NextFunction, Request, Response } from 'express';

function formatErr(err: unknown): string {
  if (err instanceof Error) return err.message;
  return String(err);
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

function sanitizePath(rawUrl: string): string {
  const pathOnly = rawUrl.split('?')[0] || '/';
  return pathOnly.replace(/^\/oauth\/consent\/[^/]+$/, '/oauth/consent/:id');
}

/** Express request logger writing method, path (no query/headers/consent ID), status, and duration to stderr. */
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

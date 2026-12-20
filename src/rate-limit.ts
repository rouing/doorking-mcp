/**
 * @module rate-limit
 *
 * Bounded in-memory sliding-window rate limiter middleware for OAuth consent endpoints.
 */
import type { NextFunction, Request, RequestHandler, Response } from 'express';

export interface RateLimiterOptions {
  windowMs: number;
  max: number;
  maxKeys?: number;
}

export interface RateLimiterHandle {
  middleware: RequestHandler;
  start: () => void;
  stop: () => void;
}

export function createRateLimiter(opts: RateLimiterOptions): RateLimiterHandle {
  const { windowMs, max, maxKeys = 5_000 } = opts;
  const buckets = new Map<string, number[]>();

  const sweep = (now = Date.now()): void => {
    const cutoff = now - windowMs;
    for (const [key, timestamps] of buckets) {
      const fresh = timestamps.filter((t) => t > cutoff);
      if (fresh.length === 0) {
        buckets.delete(key);
      } else {
        buckets.set(key, fresh);
      }
    }
  };

  let interval: ReturnType<typeof setInterval> | null = null;

  const start = (): void => {
    if (interval) return;
    interval = setInterval(() => sweep(), Math.min(windowMs, 60_000));
    interval.unref();
  };

  const middleware: RequestHandler = (req: Request, res: Response, next: NextFunction): void => {
    const now = Date.now();
    const cutoff = now - windowMs;
    const key = req.ip || req.socket.remoteAddress || 'unknown';
    const existing = (buckets.get(key) || []).filter((t) => t > cutoff);

    if (existing.length >= max) {
      const oldest = existing[0] ?? now;
      const retryAfterSec = Math.max(1, Math.ceil((oldest + windowMs - now) / 1000));
      res.setHeader('Retry-After', String(retryAfterSec));
      res.status(429).json({ error: 'Too many requests, please try again later.' });
      return;
    }

    if (!buckets.has(key) && buckets.size >= maxKeys) {
      const oldestKey = buckets.keys().next().value;
      if (oldestKey !== undefined) buckets.delete(oldestKey);
    }

    existing.push(now);
    buckets.set(key, existing);
    next();
  };

  return {
    middleware,
    start,
    stop: () => {
      if (interval) {
        clearInterval(interval);
        interval = null;
      }
      buckets.clear();
    },
  };
}

// A simple in-memory sliding-window rate limiter keyed by an arbitrary
// string (IP, email, etc). Not distributed — fine for a single-process
// deployment; would need a shared store (e.g. Redis) behind a load balancer.
import type { Request, Response } from 'express';

export type RateLimitResult = { allowed: true } | { allowed: false; retryAfterSeconds: number };

export function createRateLimiter(windowMs: number, maxAttempts: number, maxTrackedKeys = 2_000) {
  const attempts = new Map<string, { count: number; expiresAt: number }>();
  let nextSweepAt = 0;

  return {
    check(key: string): RateLimitResult {
      const now = Date.now();
      if (now >= nextSweepAt) {
        for (const [key, entry] of attempts) {
          if (entry.expiresAt <= now) attempts.delete(key);
        }
        nextSweepAt = now + Math.min(windowMs, 30_000);
      }
      let entry = attempts.get(key);
      if (!entry || entry.expiresAt <= now) {
        if (attempts.size >= maxTrackedKeys && !attempts.has(key)) {
          return { allowed: false, retryAfterSeconds: Math.ceil(windowMs / 1000) };
        }
        entry = { count: 0, expiresAt: now + windowMs };
        attempts.set(key, entry);
      }
      entry.count++;
      if (entry.count > maxAttempts) {
        return { allowed: false, retryAfterSeconds: Math.ceil((entry.expiresAt - now) / 1000) };
      }
      return { allowed: true };
    },
    reset(key: string): void {
      attempts.delete(key);
    },
  };
}

export function requestIp(req: Request): string {
  return req.ip ?? req.socket.remoteAddress ?? 'unknown';
}

export function enforceLimit(res: Response, result: RateLimitResult): boolean {
  if (result.allowed) {return true;}
  res.set('Retry-After', String(result.retryAfterSeconds));
  res.status(429).json({ error: 'Too many requests. Try again later.' });
  return false;
}

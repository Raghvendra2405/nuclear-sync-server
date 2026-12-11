// A simple in-memory sliding-window rate limiter keyed by an arbitrary
// string (IP, email, etc). Not distributed — fine for a single-process
// deployment; would need a shared store (e.g. Redis) behind a load balancer.
export type RateLimitResult = { allowed: true } | { allowed: false; retryAfterSeconds: number };

export function createRateLimiter(windowMs: number, maxAttempts: number, maxTrackedKeys = 2_000) {
  const attempts = new Map<string, { count: number; expiresAt: number }>();

  return {
    check(key: string): RateLimitResult {
      const now = Date.now();
      let entry = attempts.get(key);
      if (!entry || entry.expiresAt <= now) {
        if (attempts.size >= maxTrackedKeys) {
          for (const [k, v] of attempts) {
            if (v.expiresAt <= now) {attempts.delete(k);}
          }
        }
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

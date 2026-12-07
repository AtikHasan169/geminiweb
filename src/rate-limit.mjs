// Small in-memory fixed-window rate limiter for identity/mobile/
// e-Passport checks. Keyed by actor (device id or admin+IP) by the
// caller. In-memory only: a restart resets windows, which is fine
// for abuse throttling (not a quota/billing counter).

export function createRateLimiter({
  limit,
  windowMs,
  now = () => Date.now(),
  maxKeys = 10_000,
} = {}) {
  const buckets = new Map(); // key -> {count, resetAt}

  function prune(at) {
    if (buckets.size <= maxKeys) return;
    for (const [key, bucket] of buckets) {
      if (bucket.resetAt <= at) buckets.delete(key);
      if (buckets.size <= maxKeys) return;
    }
    // Still oversized (all live): drop oldest-inserted entries.
    for (const key of buckets.keys()) {
      buckets.delete(key);
      if (buckets.size <= maxKeys) return;
    }
  }

  return {
    hit(key) {
      const at = now();
      const id = String(key || 'unknown');
      let bucket = buckets.get(id);
      if (!bucket || bucket.resetAt <= at) {
        bucket = { count: 0, resetAt: at + windowMs };
        buckets.set(id, bucket);
        prune(at);
      }
      bucket.count += 1;
      const allowed = bucket.count <= limit;
      return {
        allowed,
        remaining: Math.max(0, limit - bucket.count),
        retryAfter: allowed
          ? 0
          : Math.max(1, Math.ceil((bucket.resetAt - at) / 1000)),
      };
    },
    reset(key) {
      if (key === undefined) buckets.clear();
      else buckets.delete(String(key));
    },
  };
}

// Client IP for throttling: first X-Forwarded-For hop (Railway edge
// sets it) else the socket address. Same convention the device
// activation route already used.
export function clientIp(req) {
  const forwarded = String(req?.headers?.['x-forwarded-for'] || '')
    .split(',')[0].trim();
  return forwarded || req?.socket?.remoteAddress || 'unknown';
}

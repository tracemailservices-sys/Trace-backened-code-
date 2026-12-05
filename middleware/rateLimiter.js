const { getClientIp } = require('../utils/adminSecurity');

/**
 * Lightweight in-memory fixed-window rate limiter with standard RateLimit-* headers.
 */
function createRateLimiter({
    windowMs = 15 * 60 * 1000,
    max = 10,
    keyPrefix = 'rl',
    keyGenerator,
    message = 'Too many requests. Please try again later.',
} = {}) {
    const store = new Map();

    // Prune expired buckets periodically so memory stays bounded
    const cleanupTimer = setInterval(() => {
        const now = Date.now();
        for (const [key, entry] of store.entries()) {
            if (entry.resetAt <= now) {
                store.delete(key);
            }
        }
    }, Math.min(windowMs, 5 * 60 * 1000));
    if (typeof cleanupTimer.unref === 'function') {
        cleanupTimer.unref();
    }

    return function rateLimitMiddleware(req, res, next) {
        const now = Date.now();
        const identifier = keyGenerator ? keyGenerator(req) : getClientIp(req);
        const key = `${keyPrefix}:${identifier}`;

        let entry = store.get(key);
        if (!entry || entry.resetAt <= now) {
            entry = { count: 0, resetAt: now + windowMs };
            store.set(key, entry);
        }

        entry.count += 1;
        const remaining = Math.max(0, max - entry.count);
        const retryAfterSeconds = Math.max(1, Math.ceil((entry.resetAt - now) / 1000));

        res.setHeader('RateLimit-Limit', String(max));
        res.setHeader('RateLimit-Remaining', String(remaining));
        res.setHeader('RateLimit-Reset', String(retryAfterSeconds));

        if (entry.count > max) {
            res.setHeader('Retry-After', String(retryAfterSeconds));
            return res.status(429).json({
                message,
                retryAfterSeconds,
            });
        }

        next();
    };
}

module.exports = { createRateLimiter };

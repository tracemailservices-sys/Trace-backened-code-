const supabase = require('../db');
const { getClientIp, isMissingSchemaError } = require('../utils/adminSecurity');

/**
 * Fixed-window rate limiter with standard RateLimit-* headers and optional
 * Supabase-backed persistence (for auth/contact buckets across restarts).
 */
function createRateLimiter({
    windowMs = 15 * 60 * 1000,
    max = 10,
    keyPrefix = 'rl',
    keyGenerator,
    persist = false,
    message = 'Too many requests. Please try again later.',
} = {}) {
    const store = new Map();
    let persistDisabled = !persist || process.env.NODE_ENV === 'test';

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

    async function syncPersistentCount(key, windowEndMs) {
        if (persistDisabled) return null;
        try {
            const { data: row, error } = await supabase
                .from('security_rate_limits')
                .select('count, reset_at')
                .eq('key', key)
                .maybeSingle();

            if (error) {
                if (isMissingSchemaError(error)) {
                    persistDisabled = true;
                }
                return null;
            }

            const existingResetMs = row?.reset_at ? new Date(row.reset_at).getTime() : 0;
            const expired = !row || existingResetMs <= Date.now();
            const nextCount = expired ? 1 : (Number(row.count || 0) + 1);
            const nextResetAt = expired ? new Date(windowEndMs).toISOString() : row.reset_at;

            const { error: upErr } = await supabase
                .from('security_rate_limits')
                .upsert({ key, count: nextCount, reset_at: nextResetAt });

            if (upErr && isMissingSchemaError(upErr)) {
                persistDisabled = true;
                return null;
            }
            return {
                count: nextCount,
                resetAt: new Date(nextResetAt).getTime(),
            };
        } catch {
            return null;
        }
    }

    return async function rateLimitMiddleware(req, res, next) {
        const now = Date.now();
        const identifier = keyGenerator ? keyGenerator(req) : getClientIp(req);
        const key = `${keyPrefix}:${identifier}`;

        let entry = store.get(key);
        if (!entry || entry.resetAt <= now) {
            entry = { count: 0, resetAt: now + windowMs };
            store.set(key, entry);
        }

        entry.count += 1;

        if (!persistDisabled) {
            const persisted = await syncPersistentCount(key, entry.resetAt);
            if (persisted) {
                entry.count = Math.max(entry.count, persisted.count);
                entry.resetAt = persisted.resetAt;
            }
        }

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

        return next();
    };
}

module.exports = { createRateLimiter };

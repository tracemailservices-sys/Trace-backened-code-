const supabase = require('../db');
const { getClientIp, recordAuditLog } = require('../utils/adminSecurity');

const MAX_DECODE_PASSES = 3;
const MAX_WAF_EVENTS = 200;
const WAF_BAN_THRESHOLD = 5;
const WAF_BAN_WINDOW_MS = 10 * 60 * 1000;
const WAF_BAN_DURATION_MS = 30 * 60 * 1000;

const recentWafEvents = [];
const wafStrikeBuckets = new Map();
const wafTempBans = new Map();

function isLoopbackIp(ip) {
    const clean = String(ip || '').replace(/^::ffff:/, '').toLowerCase();
    return clean === '127.0.0.1' || clean === '::1' || clean === 'localhost' || clean === 'unknown';
}

function recordWafStrikeAndEvent({ clientIp, method, reqPath, hit, action }) {
    const now = Date.now();
    recentWafEvents.unshift({
        id: `${now}-${recentWafEvents.length + 1}`,
        timestamp: new Date(now).toISOString(),
        ipAddress: clientIp,
        method,
        path: String(reqPath || '').slice(0, 240),
        ruleId: hit.ruleId,
        description: hit.description,
        action,
    });
    if (recentWafEvents.length > MAX_WAF_EVENTS) {
        recentWafEvents.length = MAX_WAF_EVENTS;
    }

    if (action === 'BLOCKED' && !isLoopbackIp(clientIp)) {
        let bucket = wafStrikeBuckets.get(clientIp);
        if (!bucket || bucket.resetAt <= now) {
            bucket = { count: 0, resetAt: now + WAF_BAN_WINDOW_MS };
        }
        bucket.count += 1;
        wafStrikeBuckets.set(clientIp, bucket);

        if (bucket.count >= WAF_BAN_THRESHOLD) {
            wafTempBans.set(clientIp, now + WAF_BAN_DURATION_MS);
            wafStrikeBuckets.delete(clientIp);
            console.warn(`[WAF] AUTO-BANNED ip=${clientIp} for 30m after ${WAF_BAN_THRESHOLD} blocked attacks`);
        }
    }

    if (process.env.NODE_ENV !== 'test') {
        recordAuditLog(supabase, {
            eventType: 'waf_blocked',
            success: false,
            ipAddress: clientIp,
            details: {
                ruleId: hit.ruleId,
                description: hit.description,
                method,
                path: String(reqPath || '').slice(0, 180),
                action,
            },
        }).catch(() => {});
    }
}

function getRecentWafEvents(limit = 50) {
    return recentWafEvents.slice(0, Math.min(limit, MAX_WAF_EVENTS));
}

function isWafIpBanned(ip) {
    const expiresAt = wafTempBans.get(ip);
    if (!expiresAt) return false;
    if (Date.now() >= expiresAt) {
        wafTempBans.delete(ip);
        return false;
    }
    return true;
}

/**
 * Normalize strings through multi-pass URL/HTML-entity decoding and SQL comment stripping
 * so encoding variations (e.g. %55%4e%49%4f%4e, %252e%252e, inline SQL comments) cannot evade inspection.
 */
function normalizeForInspection(input) {
    let value = String(input ?? '');
    for (let i = 0; i < MAX_DECODE_PASSES; i += 1) {
        let decoded = value;
        try {
            decoded = decodeURIComponent(decoded);
        } catch {
            // Keep partial/non-standard percent sequences intact
        }
        decoded = decoded
            .replace(/&#x([0-9a-f]+);?/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16) || 32))
            .replace(/&#(\d+);?/g, (_, dec) => String.fromCharCode(parseInt(dec, 10) || 32));
        if (decoded === value) break;
        value = decoded;
    }
    return value;
}

function collapseSqlEvasion(text) {
    return text
        .replace(/\/\*[\s\S]*?\*\//g, ' ')
        .replace(/\s+/g, ' ');
}

const WAF_RULES = [
    {
        id: 'WAF-NULL-BYTE',
        description: 'Null byte injection',
        pattern: /\0/,
    },
    {
        id: 'WAF-PATH-TRAVERSAL',
        description: 'Path traversal or sensitive file probe',
        pattern: /(?:^|[\\/])\.\.(?:[\\/]|$)|\/etc\/passwd\b|\/proc\/self\b|\/\.env\b|\/\.git(?:\/|$)|\/wp-(?:admin|login\.php)\b/i,
    },
    {
        id: 'WAF-SQLI-TAUTOLOGY',
        description: 'SQL tautology or UNION injection',
        useSqlNormalized: true,
        pattern: /(?:\bUNION\s+(?:ALL\s+)?SELECT\b|\bOR\s+1\s*=\s*1\b|\bAND\s+1\s*=\s*1\b|['"]\s*(?:OR|AND)\s+['"\d]+\s*=\s*['"\d]+|;\s*(?:DROP|TRUNCATE|ALTER|EXEC(?:UTE)?)\s+(?:TABLE|DATABASE)\b|\b(?:PG_SLEEP|SLEEP|BENCHMARK)\s*\(|\bWAITFOR\s+DELAY\b|\bINTO\s+(?:OUT|DUMP)FILE\b)/i,
    },
    {
        id: 'WAF-CMD-INJECTION',
        description: 'Command / JNDI injection',
        pattern: /(?:\$\{jndi:(?:ldap|ldaps|rmi|dns):|(?:;|&&|\|\|)\s*(?:cat|curl|wget|bash|sh|nc|powershell|cmd\.exe)\b)/i,
    },
    {
        id: 'WAF-XSS-ACTIVE',
        description: 'Active script or event-handler payload',
        skipOnRichTextField: true,
        pattern: /(?:<\s*script\b|javascript\s*:|vbscript\s*:|<\s*(?:iframe|object|embed)\b|\bon(?:error|load|click|mouseover|focus|blur|submit)\s*=)/i,
    },
];

const PROTO_POLLUTION_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function inspectValue(rawValue, options = {}) {
    const { isRichTextField = false } = options;
    const rawStr = String(rawValue ?? '');
    if (!rawStr) return null;

    // Check raw string for null bytes before normalization
    if (rawStr.includes('\0') || /%00/i.test(rawStr)) {
        return { ruleId: 'WAF-NULL-BYTE', description: 'Null byte injection' };
    }

    const normalized = normalizeForInspection(rawStr);
    const sqlNormalized = collapseSqlEvasion(normalized);

    for (const rule of WAF_RULES) {
        if (rule.skipOnRichTextField && isRichTextField) continue;
        const target = rule.useSqlNormalized ? sqlNormalized : normalized;
        if (rule.pattern.test(target)) {
            return { ruleId: rule.id, description: rule.description };
        }
    }

    return null;
}

function inspectObject(obj, { richTextFields = new Set(), depth = 0 } = {}) {
    if (!obj || typeof obj !== 'object' || depth > 8) return null;

    if (Array.isArray(obj)) {
        for (const item of obj) {
            if (typeof item === 'object' && item !== null) {
                const nested = inspectObject(item, { richTextFields, depth: depth + 1 });
                if (nested) return nested;
            } else {
                const hit = inspectValue(item);
                if (hit) return hit;
            }
        }
        return null;
    }

    for (const [key, val] of Object.entries(obj)) {
        if (PROTO_POLLUTION_KEYS.has(key)) {
            return { ruleId: 'WAF-PROTO-POLLUTION', description: 'Prototype pollution key' };
        }
        const keyHit = inspectValue(key);
        if (keyHit) return keyHit;

        if (typeof val === 'object' && val !== null) {
            const nested = inspectObject(val, { richTextFields, depth: depth + 1 });
            if (nested) return nested;
        } else {
            const isRichTextField = richTextFields.has(key);
            const valHit = inspectValue(val, { isRichTextField });
            if (valHit) return valHit;
        }
    }
    return null;
}

function getRichTextFieldsForRequest(req) {
    const path = String(req.path || req.originalUrl || '');
    const method = String(req.method || '').toUpperCase();
    // Admin blog/event create/update routes accept rich HTML sanitized downstream by DOMPurify
    if ((method === 'POST' || method === 'PUT') && /^\/api\/(?:blogs|events)(?:\/|$)/i.test(path)) {
        return new Set(['content', 'description']);
    }
    return new Set();
}

function blockOrLog(req, res, hit) {
    const mode = String(process.env.WAF_MODE || 'block').toLowerCase();
    const clientIp = getClientIp(req);
    const action = mode === 'log' ? 'DETECTED' : 'BLOCKED';
    console.warn(`[WAF] ${action} ${hit.ruleId} (${hit.description}) ip=${clientIp} method=${req.method} path=${req.originalUrl}`);
    recordWafStrikeAndEvent({
        clientIp,
        method: req.method,
        reqPath: req.originalUrl || req.url,
        hit,
        action,
    });
    if (mode === 'log') {
        return false;
    }
    res.status(403).json({ message: 'Request blocked by application WAF policy.' });
    return true;
}

/**
 * Application-layer WAF middleware inspecting IP auto-bans, URL, query string, and parsed body.
 * Defence-in-depth layer alongside parameterized queries, path validation, and DOMPurify.
 */
function wafMiddleware(req, res, next) {
    const clientIp = getClientIp(req);
    if (isWafIpBanned(clientIp)) {
        return res.status(403).json({
            message: 'Access temporarily blocked due to repeated malicious requests.',
        });
    }

    const urlHit = inspectValue(req.originalUrl || req.url);
    if (urlHit && blockOrLog(req, res, urlHit)) return;

    if (req.query && typeof req.query === 'object') {
        const queryHit = inspectObject(req.query);
        if (queryHit && blockOrLog(req, res, queryHit)) return;
    }

    if (req.body && typeof req.body === 'object') {
        const richTextFields = getRichTextFieldsForRequest(req);
        const bodyHit = inspectObject(req.body, { richTextFields });
        if (bodyHit && blockOrLog(req, res, bodyHit)) return;
    }

    return next();
}

/**
 * Post-multer body inspection middleware for multipart/form-data routes.
 */
function wafInspectBody(req, res, next) {
    if (req.body && typeof req.body === 'object') {
        const richTextFields = getRichTextFieldsForRequest(req);
        const bodyHit = inspectObject(req.body, { richTextFields });
        if (bodyHit && blockOrLog(req, res, bodyHit)) return;
    }
    return next();
}

module.exports = {
    wafMiddleware,
    wafInspectBody,
    inspectValue,
    inspectObject,
    normalizeForInspection,
    getRecentWafEvents,
    isWafIpBanned,
};

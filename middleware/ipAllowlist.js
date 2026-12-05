const net = require('net');
const { getClientIp } = require('../utils/adminSecurity');

function ipv4ToInt(ip) {
    const parts = ip.split('.').map((p) => Number(p));
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return null;
    return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function normalizeIp(ip) {
    if (!ip) return '';
    if (ip.startsWith('::ffff:')) return ip.slice(7);
    return ip;
}

function isIpInCidr(ip, cidr) {
    const [range, bitsStr] = cidr.split('/');
    const bits = Number(bitsStr);
    if (Number.isNaN(bits) || bits < 0 || bits > 32) return false;
    const ipInt = ipv4ToInt(normalizeIp(ip));
    const rangeInt = ipv4ToInt(normalizeIp(range));
    if (ipInt === null || rangeInt === null) return false;
    const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
    return (ipInt & mask) === (rangeInt & mask);
}

function isIpAllowed(clientIp, allowlistEntries) {
    const normalized = normalizeIp(clientIp);
    for (const entry of allowlistEntries) {
        if (entry.includes('/')) {
            if (isIpInCidr(normalized, entry)) return true;
        } else if (net.isIP(entry) && normalizeIp(entry) === normalized) {
            return true;
        }
    }
    return false;
}

/**
 * Optional IP allowlist enforced when ADMIN_ALLOWED_IPS is configured
 * (comma-separated exact IPs or IPv4 CIDRs, e.g. "203.0.113.5,10.0.0.0/8").
 */
module.exports = function adminIpAllowlist(req, res, next) {
    const raw = process.env.ADMIN_ALLOWED_IPS;
    if (!raw || !raw.trim()) {
        return next();
    }

    const entries = raw.split(',').map((s) => s.trim()).filter(Boolean);
    if (entries.length === 0) {
        return next();
    }

    const clientIp = getClientIp(req);
    if (!isIpAllowed(clientIp, entries)) {
        console.warn(`Blocked admin request from disallowed IP: ${clientIp}`);
        return res.status(403).json({
            message: 'Access denied from this network location.',
        });
    }

    next();
};

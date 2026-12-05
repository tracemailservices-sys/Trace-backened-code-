const jwt = require('jsonwebtoken');
const supabase = require('../db');
const {
    ACCESS_COOKIE_NAME,
    getJwtSecret,
    parseCookies,
    isMissingSchemaError,
} = require('../utils/adminSecurity');

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

function extractAuthToken(req) {
    const cookies = parseCookies(req);
    if (cookies[ACCESS_COOKIE_NAME]) {
        return { token: cookies[ACCESS_COOKIE_NAME], viaCookie: true };
    }
    const authHeader = req.headers.authorization;
    if (authHeader && authHeader.startsWith('Bearer ')) {
        return { token: authHeader.split(' ')[1], viaCookie: false };
    }
    return { token: null, viaCookie: false };
}

/**
 * Allows the request only with a valid, non-revoked admin access JWT
 * (from HttpOnly cookie or Authorization Bearer header).
 */
module.exports = async function requireAdmin(req, res, next) {
    const { token, viaCookie } = extractAuthToken(req);
    if (!token) {
        return res.status(401).json({ message: 'Admin login required.' });
    }

    // CSRF protection for cookie-authenticated state-changing requests
    if (viaCookie && !SAFE_METHODS.has(req.method.toUpperCase())) {
        const requestedWith = req.headers['x-requested-with'];
        if (requestedWith !== 'XMLHttpRequest') {
            return res.status(403).json({ message: 'Missing required CSRF verification header.' });
        }
    }

    let decoded;
    try {
        decoded = jwt.verify(token, getJwtSecret());
        if (decoded.type && decoded.type !== 'access') {
            return res.status(401).json({ message: 'Invalid token type.' });
        }
    } catch {
        return res.status(401).json({ message: 'Invalid or expired token.' });
    }

    try {
        const { data: user, error } = await supabase
            .from('admin_users')
            .select('id, username, token_version, is_active')
            .eq('id', decoded.id)
            .single();

        if (error) {
            if (isMissingSchemaError(error)) {
                // Backward compatibility if DB migration has not run yet
                req.admin = decoded;
                return next();
            }
            return res.status(401).json({ message: 'Admin session could not be verified.' });
        }

        if (!user || user.is_active === false) {
            return res.status(403).json({ message: 'Admin account is disabled.' });
        }

        const currentTv = user.token_version ?? 1;
        const tokenTv = decoded.tv ?? 1;
        if (tokenTv !== currentTv) {
            return res.status(401).json({ message: 'Session has been revoked. Please sign in again.' });
        }

        req.admin = { id: user.id, username: user.username, tv: currentTv };
        return next();
    } catch (err) {
        console.error('requireAdmin error:', err);
        return res.status(500).json({ message: 'Authentication verification failed.' });
    }
};

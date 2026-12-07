const jwt = require('jsonwebtoken');
const supabase = require('../db');
const {
    ACCESS_COOKIE_NAME,
    getJwtSecret,
    parseCookies,
    isMissingSchemaError,
} = require('../utils/adminSecurity');

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const PASSWORD_CHANGE_ALLOWED_PATHS = new Set([
    '/api/auth/me',
    '/api/auth/logout',
    '/api/auth/logout-all',
    '/api/auth/refresh',
    '/api/auth/change-password/send-otp',
    '/api/auth/change-password',
]);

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
 * (from HttpOnly cookie or Authorization Bearer header), enforcing optional
 * first-login mandatory password rotation before accessing general admin routes.
 */
async function requireAdmin(req, res, next) {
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
        decoded = jwt.verify(token, getJwtSecret(), { algorithms: ['HS256'] });
        if (decoded.type && decoded.type !== 'access') {
            return res.status(401).json({ message: 'Invalid token type.' });
        }
    } catch {
        return res.status(401).json({ message: 'Invalid or expired token.' });
    }

    try {
        let user = null;
        let error = null;

        const extended = await supabase
            .from('admin_users')
            .select('id, username, token_version, is_active, role, must_change_password')
            .eq('id', decoded.id)
            .single();

        user = extended.data;
        error = extended.error;

        if (error && isMissingSchemaError(error)) {
            const core = await supabase
                .from('admin_users')
                .select('id, username, token_version, is_active')
                .eq('id', decoded.id)
                .single();
            user = core.data;
            error = core.error;

            if (error && isMissingSchemaError(error)) {
                req.admin = {
                    ...decoded,
                    role: decoded.role || 'super_admin',
                    mustChangePassword: Boolean(decoded.mcp),
                };
                return next();
            }
        }

        if (error) {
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

        const role = user.role || decoded.role || 'super_admin';
        const mustChangePassword = user.must_change_password !== undefined
            ? Boolean(user.must_change_password)
            : Boolean(decoded.mcp);

        req.admin = {
            id: user.id,
            username: user.username,
            tv: currentTv,
            role,
            mustChangePassword,
        };

        const fullPath = `${req.baseUrl || ''}${req.path || ''}`.replace(/\/+$/, '');
        if (mustChangePassword && !PASSWORD_CHANGE_ALLOWED_PATHS.has(fullPath)) {
            return res.status(403).json({
                message: 'Password change required before accessing admin resources.',
                mustChangePassword: true,
            });
        }

        return next();
    } catch (err) {
        console.error('requireAdmin error:', err);
        return res.status(500).json({ message: 'Authentication verification failed.' });
    }
}

/**
 * Role-Based Access Control guard (e.g., requireRole('super_admin')).
 */
function requireRole(...allowedRoles) {
    const allowed = new Set(allowedRoles);
    return (req, res, next) => {
        const role = req.admin?.role || 'super_admin';
        if (!allowed.has(role)) {
            return res.status(403).json({
                message: 'Insufficient permissions for this administrative action.',
            });
        }
        return next();
    };
}

requireAdmin.requireRole = requireRole;

module.exports = requireAdmin;

const UNSAFE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

/**
 * Server-side Fetch Metadata & Origin CSRF guard for state-changing requests.
 * Blocks browser cross-site submissions (Sec-Fetch-Site: cross-site) and validates Origin if sent.
 */
function createCsrfOriginGuard(isAllowedOrigin) {
    return function csrfOriginGuard(req, res, next) {
        if (!UNSAFE_METHODS.has(String(req.method || '').toUpperCase())) {
            return next();
        }

        const fetchSite = String(req.headers['sec-fetch-site'] || '').trim().toLowerCase();
        if (fetchSite === 'cross-site') {
            return res.status(403).json({
                message: 'Cross-site state-changing request blocked by security policy.',
            });
        }

        const origin = String(req.headers.origin || '').trim();
        if (origin && typeof isAllowedOrigin === 'function' && !isAllowedOrigin(origin)) {
            return res.status(403).json({
                message: 'Origin not allowed by CSRF policy.',
            });
        }

        return next();
    };
}

module.exports = { createCsrfOriginGuard };

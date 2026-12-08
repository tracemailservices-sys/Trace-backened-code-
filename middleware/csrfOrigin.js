const UNSAFE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

/**
 * Server-side Fetch Metadata & Origin CSRF guard for state-changing requests.
 * Allows explicitly permitted cross-site frontend origins (e.g. Netlify / custom domain -> Render API),
 * while blocking untrusted origins and browser cross-site submissions lacking an allowed Origin.
 */
function createCsrfOriginGuard(isAllowedOrigin) {
    return function csrfOriginGuard(req, res, next) {
        if (!UNSAFE_METHODS.has(String(req.method || '').toUpperCase())) {
            return next();
        }

        const origin = String(req.headers.origin || '').trim();
        const hasAllowedOrigin = Boolean(
            origin && typeof isAllowedOrigin === 'function' && isAllowedOrigin(origin)
        );
        if (origin && !hasAllowedOrigin) {
            return res.status(403).json({
                message: 'Origin not allowed by CSRF policy.',
            });
        }

        const fetchSite = String(req.headers['sec-fetch-site'] || '').trim().toLowerCase();
        if (fetchSite === 'cross-site' && !hasAllowedOrigin) {
            return res.status(403).json({
                message: 'Cross-site state-changing request blocked by security policy.',
            });
        }

        return next();
    };
}

module.exports = { createCsrfOriginGuard };

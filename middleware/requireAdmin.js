const jwt = require('jsonwebtoken');

const getJwtSecret = () => {
    const secret = process.env.JWT_SECRET;
    if (!secret || secret === 'fallback_secret_change_me' || secret === 'supersecretjwtkey_replace_me') {
        if (process.env.NODE_ENV === 'production') {
            throw new Error('JWT_SECRET must be set to a strong value in production.');
        }
        return 'dev_only_jwt_secret_change_me';
    }
    return secret;
};

// Allows the request only with a valid admin JWT (issued by POST /api/auth/login)
module.exports = function requireAdmin(req, res, next) {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
        return res.status(401).json({ message: 'Admin login required.' });
    }
    try {
        req.admin = jwt.verify(authHeader.split(' ')[1], getJwtSecret());
        next();
    } catch (_) {
        res.status(401).json({ message: 'Invalid or expired token.' });
    }
};

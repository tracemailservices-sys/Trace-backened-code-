const jwt = require('jsonwebtoken');

const JWT_SECRET = process.env.JWT_SECRET || 'fallback_secret_change_me';

// Allows the request only with a valid admin JWT (issued by POST /api/auth/login)
module.exports = function requireAdmin(req, res, next) {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
        return res.status(401).json({ message: 'Admin login required.' });
    }
    try {
        req.admin = jwt.verify(authHeader.split(' ')[1], JWT_SECRET);
        next();
    } catch (_) {
        res.status(401).json({ message: 'Invalid or expired token.' });
    }
};

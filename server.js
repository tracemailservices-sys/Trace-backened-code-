const express = require('express');
const cors = require('cors');
const dotenv = require('dotenv');
const path = require('path');
const { wafMiddleware } = require('./middleware/waf');
const { createCsrfOriginGuard } = require('./middleware/csrfOrigin');

dotenv.config({ quiet: true });
const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');

app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
    res.setHeader('Cross-Origin-Resource-Policy', 'same-site');
    res.setHeader('X-Permitted-Cross-Domain-Policies', 'none');
    res.setHeader('X-DNS-Prefetch-Control', 'off');
    if (process.env.NODE_ENV === 'production' || req.secure || req.headers['x-forwarded-proto'] === 'https') {
        res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    }
    next();
});

const ALLOWED_ORIGINS = new Set([
    'https://tracenetwork.in',
    'https://www.tracenetwork.in',
    'https://tracedevurl.netlify.app',
    ...(process.env.CORS_ORIGINS
        ? process.env.CORS_ORIGINS.split(',').map((o) => o.trim()).filter(Boolean)
        : []),
]);

const isAllowedOrigin = (origin) => {
    if (!origin || ALLOWED_ORIGINS.has(origin)) return true;
    if (
        /^https:\/\/([a-z0-9-]+\.)?tracenetwork\.in$/i.test(origin) ||
        /^https:\/\/[a-z0-9-]+--tracedevurl\.netlify\.app$/i.test(origin)
    ) {
        return true;
    }
    if (process.env.NODE_ENV !== 'production') {
        return /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(origin);
    }
    return false;
};

const corsOptions = {
    origin: (origin, callback) => {
        if (isAllowedOrigin(origin)) {
            return callback(null, true);
        }
        console.warn('Blocked CORS origin:', origin);
        const err = new Error('Not allowed by CORS');
        err.status = 403;
        return callback(err);
    },
    credentials: true,
    allowedHeaders: ['Content-Type', 'Authorization', 'X-Requested-With'],
    exposedHeaders: ['RateLimit-Limit', 'RateLimit-Remaining', 'RateLimit-Reset', 'Retry-After'],
    optionsSuccessStatus: 200,
};

app.use(cors(corsOptions));
app.use(createCsrfOriginGuard(isAllowedOrigin));
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true, limit: '1mb' }));
app.use(wafMiddleware);
app.use('/uploads', express.static(path.join(__dirname, 'uploads'), {
    setHeaders: (res, filePath) => {
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
        if (/\.(?:pdf|doc|docx)$/i.test(filePath)) {
            res.setHeader('Content-Disposition', 'attachment');
        }
    },
}));

app.get('/api/health', (req, res) => {
    res.status(200).json({ status: 'ok', message: 'Server is healthy' });
});

app.use('/api/auth', require('./routes/auth'));
app.use('/api/blogs', require('./routes/blogs'));
app.use('/api/events', require('./routes/events'));
app.use('/api/news', require('./routes/news'));
app.use('/api/contact', require('./routes/contact'));

app.use((req, res) => {
    res.status(404).json({ message: 'Endpoint not found.' });
});

app.use((err, req, res, next) => {
    if (err && err.message === 'Not allowed by CORS') {
        return res.status(403).json({ message: 'Origin not allowed by CORS policy.' });
    }
    if (err && (err.type === 'entity.parse.failed' || err instanceof SyntaxError)) {
        return res.status(400).json({ message: 'Invalid JSON request body.' });
    }
    if (err && (err.name === 'MulterError' || err.message?.includes('Only PDF, DOC') || err.message?.includes('Only JPG, PNG'))) {
        return res.status(400).json({ success: false, message: err.message });
    }
    console.error('Unhandled server error:', err);
    return res.status(500).json({ message: 'Internal server error' });
});

const PORT = process.env.PORT || 5000;
if (require.main === module) {
    app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
}

module.exports = app;

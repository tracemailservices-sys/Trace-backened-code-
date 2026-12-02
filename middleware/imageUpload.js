const multer = require('multer');
const path = require('path');

const ALLOWED_IMAGE_EXTS = new Set(['.jpg', '.jpeg', '.png', '.webp', '.gif', '.avif']);
const ALLOWED_IMAGE_MIMES = new Set([
    'image/jpeg',
    'image/png',
    'image/webp',
    'image/gif',
    'image/avif',
]);

/**
 * Shared multer middleware for admin image uploads (10 MB limit, safe raster types only).
 */
module.exports = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: 10 * 1024 * 1024 },
    fileFilter: (req, file, cb) => {
        const ext = path.extname(file.originalname || '').toLowerCase();
        if (ALLOWED_IMAGE_EXTS.has(ext) && ALLOWED_IMAGE_MIMES.has(file.mimetype)) {
            return cb(null, true);
        }
        cb(new Error('Only JPG, PNG, WEBP, GIF, and AVIF images (max 10 MB) are allowed.'));
    },
});

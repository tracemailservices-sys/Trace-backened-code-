const dompurifyModule = require('isomorphic-dompurify');
const DOMPurify = dompurifyModule.sanitize ? dompurifyModule : dompurifyModule.default;

const MAX_PG_BIGINT = 9223372036854775807n;

const ALLOWED_HTML_TAGS = [
    'p', 'br', 'strong', 'b', 'em', 'i', 'u', 's', 'del', 'sub', 'sup',
    'ul', 'ol', 'li', 'a', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6',
    'blockquote', 'img', 'span', 'div', 'pre', 'code', 'hr',
    'table', 'thead', 'tbody', 'tr', 'th', 'td', 'font',
];

const ALLOWED_HTML_ATTRS = [
    'href', 'src', 'alt', 'title', 'target', 'rel', 'style', 'class', 'color',
];

const SANITIZE_CONFIG = {
    ALLOWED_TAGS: ALLOWED_HTML_TAGS,
    ALLOWED_ATTR: ALLOWED_HTML_ATTRS,
    ALLOWED_URI_REGEXP: /^(?:https?:|mailto:|\/|#)/i,
    ALLOW_DATA_ATTR: false,
    FORBID_TAGS: ['script', 'style', 'iframe', 'object', 'embed', 'svg', 'math', 'form', 'input', 'textarea', 'select', 'button'],
};

/**
 * Sanitize HTML content before persisting to the database.
 */
function sanitizeHtml(html) {
    if (html === undefined || html === null) return '';
    return DOMPurify.sanitize(String(html), SANITIZE_CONFIG);
}

/**
 * Validate optional URL strings (allows http:, https:, or relative / paths).
 */
function sanitizeSafeUrl(rawUrl) {
    if (rawUrl === undefined || rawUrl === null) return null;
    const trimmed = String(rawUrl).trim();
    if (!trimmed) return null;
    // eslint-disable-next-line no-control-regex
    const compact = trimmed.replace(/[\u0000-\u0020]+/g, '');
    if (/^(?:https?:\/\/|\/)/i.test(compact)) {
        return trimmed.slice(0, 2048);
    }
    return null;
}

/**
 * Parse and validate a positive PostgreSQL bigint path parameter.
 * Returns canonical decimal string or null if non-numeric or out of range.
 */
function parsePositiveBigIntId(rawId) {
    const str = String(rawId ?? '').trim();
    if (!/^\d+$/.test(str)) return null;
    try {
        const value = BigInt(str);
        if (value < 1n || value > MAX_PG_BIGINT) return null;
        return value.toString();
    } catch {
        return null;
    }
}

const EMAIL_REGEX = /^[^\s@<>()[\]\\.,;:\s@"]+(?:\.[^\s@<>()[\]\\.,;:\s@"]+)*@(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,63}$/;
const PHONE_REGEX = /^[0-9+()\-\s]{7,20}$/;

function cleanSingleLine(value) {
    return String(value ?? '').replace(/[\r\n]+/g, ' ').trim();
}

function cleanMultiLine(value) {
    return String(value ?? '').replace(/\r\n/g, '\n').trim();
}

function isValidEmail(email) {
    if (!email || email.length > 254) return false;
    return EMAIL_REGEX.test(email);
}

function isValidPhone(phone) {
    if (!phone || !PHONE_REGEX.test(phone)) return false;
    const digits = phone.match(/\d/g) || [];
    return digits.length >= 7 && digits.length <= 15;
}

/**
 * Shared validation for all public contact/career/service/certificate endpoints.
 * Ensures consistent presence, format, and length checks across every form route.
 */
function validatePublicForm(kind, body = {}) {
    const errors = [];

    if (kind === 'send') {
        const name = cleanSingleLine(body.name);
        const email = cleanSingleLine(body.email);
        const phone = cleanSingleLine(body.Phone ?? body.phone);
        const subject = cleanSingleLine(body.subject);
        const message = cleanMultiLine(body.message);

        const missing = [];
        if (!name) missing.push('Name');
        if (!email) missing.push('Email');
        if (!phone) missing.push('Phone');
        if (!message) missing.push('Message');
        if (missing.length) {
            return {
                valid: false,
                message: 'All fields are required',
                errors: missing.map((f) => `${f} is required`),
            };
        }

        if (name.length > 100) errors.push('Name must not exceed 100 characters');
        if (!isValidEmail(email)) errors.push('Please provide a valid email address');
        if (!isValidPhone(phone)) errors.push('Please provide a valid phone number (7–20 digits)');
        if (subject.length > 150) errors.push('Subject must not exceed 150 characters');
        if (message.length > 5000) errors.push('Message must not exceed 5000 characters');

        return {
            valid: errors.length === 0,
            message: errors[0] || '',
            errors,
            data: { name, email, phone, subject: subject || null, message },
        };
    }

    if (kind === 'submit') {
        const name = cleanSingleLine(body.name);
        const email = cleanSingleLine(body.email);
        const phone = cleanSingleLine(body.phone ?? body.Phone);
        const whyTrace = cleanMultiLine(body.whyTrace ?? body.message);

        const missing = [];
        if (!name) missing.push('Name');
        if (!email) missing.push('Email');
        if (!whyTrace) missing.push('Why Trace statement');
        if (missing.length) {
            return {
                valid: false,
                message: `${missing.join(', ')} ${missing.length > 1 ? 'are' : 'is'} required`,
                errors: missing.map((f) => `${f} is required`),
            };
        }

        if (name.length > 100) errors.push('Name must not exceed 100 characters');
        if (!isValidEmail(email)) errors.push('Please provide a valid email address');
        if (phone && !isValidPhone(phone)) errors.push('Please provide a valid phone number (7–20 digits)');
        if (whyTrace.length > 5000) errors.push('Statement must not exceed 5000 characters');

        return {
            valid: errors.length === 0,
            message: errors[0] || '',
            errors,
            data: { name, email, phone: phone || null, whyTrace },
        };
    }

    if (kind === 'service-request') {
        const name = cleanSingleLine(body.name);
        const email = cleanSingleLine(body.email);
        const phone = cleanSingleLine(body.phone ?? body.Phone);
        const company = cleanSingleLine(body.company);
        const service = cleanSingleLine(body.service);
        const message = cleanMultiLine(body.message);

        if (!name || !email || !phone || !service) {
            return {
                valid: false,
                message: 'Name, email, phone, and service are required',
                errors: ['Name, email, phone, and service are required'],
            };
        }

        if (name.length > 100) errors.push('Name must not exceed 100 characters');
        if (!isValidEmail(email)) errors.push('Please provide a valid email address');
        if (!isValidPhone(phone)) errors.push('Please provide a valid phone number (7–20 digits)');
        if (company.length > 150) errors.push('Company name must not exceed 150 characters');
        if (service.length > 150) errors.push('Service name must not exceed 150 characters');
        if (message.length > 5000) errors.push('Message must not exceed 5000 characters');

        return {
            valid: errors.length === 0,
            message: errors[0] || '',
            errors,
            data: { name, email, phone, company: company || null, service, message },
        };
    }

    if (kind === 'certificate-register') {
        const fullName = cleanSingleLine(body.fullName || body.name);
        const email = cleanSingleLine(body.email || body.officialEmail);
        const phone = cleanSingleLine(body.phone || body.contactNumber);
        const company = cleanSingleLine(body.company || body.companyName);

        if (!fullName || !email || !phone || !company) {
            return {
                valid: false,
                message: 'Full Name, Official Email ID, Contact Number, and Company Name are required',
                errors: ['Full Name, Official Email ID, Contact Number, and Company Name are required'],
            };
        }

        if (fullName.length > 100) errors.push('Full Name must not exceed 100 characters');
        if (!isValidEmail(email)) errors.push('Please provide a valid official email address');
        if (!isValidPhone(phone)) errors.push('Please provide a valid contact number (7–20 digits)');
        if (company.length > 150) errors.push('Company Name must not exceed 150 characters');

        return {
            valid: errors.length === 0,
            message: errors[0] || '',
            errors,
            data: { fullName, email, phone, company },
        };
    }

    return { valid: false, message: 'Invalid form type', errors: ['Invalid form type'] };
}

/**
 * Inspect binary file headers (magic bytes) to prevent spoofed Content-Type / extension uploads.
 * Returns `{ valid: true, ext }` with a canonical safe extension, or `{ valid: false, message }`.
 */
function validateUploadedFileMagicBytes(file, kind = 'image') {
    if (!file || !Buffer.isBuffer(file.buffer) || file.buffer.length < 4) {
        return { valid: false, message: 'Uploaded file is empty or invalid.' };
    }

    const buf = file.buffer;

    if (kind === 'image') {
        if (
            buf.length >= 8 &&
            buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4E && buf[3] === 0x47 &&
            buf[4] === 0x0D && buf[5] === 0x0A && buf[6] === 0x1A && buf[7] === 0x0A
        ) {
            return { valid: true, ext: 'png' };
        }
        if (buf[0] === 0xFF && buf[1] === 0xD8 && buf[2] === 0xFF) {
            return { valid: true, ext: 'jpg' };
        }
        if (buf.subarray(0, 4).toString('ascii') === 'GIF8') {
            return { valid: true, ext: 'gif' };
        }
        if (
            buf.length >= 12 &&
            buf.subarray(0, 4).toString('ascii') === 'RIFF' &&
            buf.subarray(8, 12).toString('ascii') === 'WEBP'
        ) {
            return { valid: true, ext: 'webp' };
        }
        if (
            buf.length >= 12 &&
            buf.subarray(4, 8).toString('ascii') === 'ftyp' &&
            /^(?:avif|avis)$/i.test(buf.subarray(8, 12).toString('ascii'))
        ) {
            return { valid: true, ext: 'avif' };
        }
        return { valid: false, message: 'Invalid image file signature. Upload a genuine JPG, PNG, WEBP, GIF, or AVIF.' };
    }

    if (kind === 'resume') {
        if (buf.length >= 5 && buf.subarray(0, 5).toString('ascii') === '%PDF-') {
            return { valid: true, ext: 'pdf' };
        }
        if (
            buf.length >= 8 &&
            buf[0] === 0xD0 && buf[1] === 0xCF && buf[2] === 0x11 && buf[3] === 0xE0 &&
            buf[4] === 0xA1 && buf[5] === 0xB1 && buf[6] === 0x1A && buf[7] === 0xE1
        ) {
            return { valid: true, ext: 'doc' };
        }
        if (
            buf[0] === 0x50 && buf[1] === 0x4B &&
            (buf[2] === 0x03 || buf[2] === 0x05 || buf[2] === 0x07)
        ) {
            return { valid: true, ext: 'docx' };
        }
        return { valid: false, message: 'Invalid resume file signature. Upload a genuine PDF, DOC, or DOCX file.' };
    }

    return { valid: false, message: 'Unsupported upload category.' };
}

module.exports = {
    sanitizeHtml,
    sanitizeSafeUrl,
    parsePositiveBigIntId,
    validatePublicForm,
    validateUploadedFileMagicBytes,
    isValidEmail,
    isValidPhone,
};

const crypto = require('crypto');
const bcrypt = require('bcryptjs');

const ACCESS_COOKIE_NAME = 'admin_access';
const REFRESH_COOKIE_NAME = 'admin_refresh';
const ACCESS_TTL = '5m';
const REFRESH_TTL = '5m';
const ACCESS_MAX_AGE_MS = 5 * 60 * 1000;
const REFRESH_MAX_AGE_MS = 5 * 60 * 1000;

const COMMON_WEAK_PASSWORDS = new Set([
    'password123!',
    'admin@123456',
    'admin123456!',
    'welcome@1234',
    'qwerty12345!',
    'changeme123!',
]);

function getJwtSecret() {
    const secret = process.env.JWT_SECRET;
    if (!secret || secret === 'fallback_secret_change_me' || secret === 'supersecretjwtkey_replace_me') {
        if (process.env.NODE_ENV === 'production') {
            throw new Error('JWT_SECRET must be set to a strong value in production.');
        }
        return 'dev_only_jwt_secret_change_me';
    }
    return secret;
}

function getRefreshSecret() {
    if (process.env.JWT_REFRESH_SECRET) {
        return process.env.JWT_REFRESH_SECRET;
    }
    return crypto
        .createHmac('sha256', getJwtSecret())
        .update('trace-admin-refresh-key-v1')
        .digest('hex');
}

function getEncryptionKey() {
    const base = process.env.MFA_ENCRYPTION_KEY || getJwtSecret();
    return crypto.createHash('sha256').update(`mfa:${base}`).digest();
}

function encryptSecret(plaintext) {
    if (!plaintext) return null;
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', getEncryptionKey(), iv);
    const encrypted = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    return `${iv.toString('hex')}:${tag.toString('hex')}:${encrypted.toString('hex')}`;
}

function decryptSecret(payload) {
    if (!payload) return null;
    const parts = String(payload).split(':');
    if (parts.length !== 3) return null;
    try {
        const [ivHex, tagHex, dataHex] = parts;
        const decipher = crypto.createDecipheriv(
            'aes-256-gcm',
            getEncryptionKey(),
            Buffer.from(ivHex, 'hex')
        );
        decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
        const decrypted = Buffer.concat([
            decipher.update(Buffer.from(dataHex, 'hex')),
            decipher.final(),
        ]);
        return decrypted.toString('utf8');
    } catch {
        return null;
    }
}

// ─── RFC 4648 Base32 & RFC 6238 TOTP ───────────────────────────
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32Encode(buffer) {
    let bits = 0;
    let value = 0;
    let output = '';
    for (const byte of buffer) {
        value = (value << 8) | byte;
        bits += 8;
        while (bits >= 5) {
            output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
            bits -= 5;
        }
    }
    if (bits > 0) {
        output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
    }
    return output;
}

function base32Decode(str) {
    const clean = String(str || '').toUpperCase().replace(/=+$/g, '').replace(/[^A-Z2-7]/g, '');
    let bits = 0;
    let value = 0;
    const bytes = [];
    for (const ch of clean) {
        const idx = BASE32_ALPHABET.indexOf(ch);
        if (idx === -1) continue;
        value = (value << 5) | idx;
        bits += 5;
        if (bits >= 8) {
            bytes.push((value >>> (bits - 8)) & 255);
            bits -= 8;
        }
    }
    return Buffer.from(bytes);
}

function generateBase32Secret(byteLength = 20) {
    return base32Encode(crypto.randomBytes(byteLength));
}

function buildOtpAuthUri({ secret, username, issuer = 'Trace Network Admin' }) {
    const label = encodeURIComponent(`${issuer}:${username}`);
    const params = new URLSearchParams({
        secret,
        issuer,
        algorithm: 'SHA1',
        digits: '6',
        period: '30',
    });
    return `otpauth://totp/${label}?${params.toString()}`;
}

function hotp(keyBuffer, counter) {
    const buf = Buffer.alloc(8);
    buf.writeBigUInt64BE(BigInt(counter), 0);
    const hmac = crypto.createHmac('sha1', keyBuffer).update(buf).digest();
    const offset = hmac[hmac.length - 1] & 0x0f;
    const code =
        ((hmac[offset] & 0x7f) << 24) |
        ((hmac[offset + 1] & 0xff) << 16) |
        ((hmac[offset + 2] & 0xff) << 8) |
        (hmac[offset + 3] & 0xff);
    return String(code % 1_000_000).padStart(6, '0');
}

function verifyTotpToken(base32Secret, token, window = 1) {
    const cleanToken = String(token || '').replace(/\s+/g, '');
    if (!/^\d{6}$/.test(cleanToken)) return false;
    const key = base32Decode(base32Secret);
    if (!key.length) return false;
    const step = Math.floor(Date.now() / 1000 / 30);
    const tokenBuf = Buffer.from(cleanToken, 'utf8');
    for (let offset = -window; offset <= window; offset += 1) {
        const candidate = hotp(key, step + offset);
        const candidateBuf = Buffer.from(candidate, 'utf8');
        if (crypto.timingSafeEqual(tokenBuf, candidateBuf)) {
            return true;
        }
    }
    return false;
}

function generateNumericOtp(digits = 6) {
    const max = 10 ** digits;
    return String(crypto.randomInt(0, max)).padStart(digits, '0');
}

function generateRecoveryCodes(count = 8) {
    const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    const codes = [];
    for (let i = 0; i < count; i += 1) {
        let part1 = '';
        let part2 = '';
        for (let j = 0; j < 4; j += 1) {
            part1 += chars[crypto.randomInt(0, chars.length)];
            part2 += chars[crypto.randomInt(0, chars.length)];
        }
        codes.push(`${part1}-${part2}`);
    }
    return codes;
}

async function hashRecoveryCodes(codes) {
    return Promise.all(codes.map((code) => bcrypt.hash(code, 10)));
}

async function consumeRecoveryCode(hashedCodes, providedCode) {
    const normalized = String(providedCode || '').trim().toUpperCase();
    if (!normalized || !Array.isArray(hashedCodes) || hashedCodes.length === 0) {
        return { matched: false, remainingHashes: hashedCodes || [] };
    }
    for (let i = 0; i < hashedCodes.length; i += 1) {
        const ok = await bcrypt.compare(normalized, hashedCodes[i]);
        if (ok) {
            const remainingHashes = hashedCodes.filter((_, idx) => idx !== i);
            return { matched: true, remainingHashes };
        }
    }
    return { matched: false, remainingHashes: hashedCodes };
}

// ─── Password Strength Validation ──────────────────────────────
function validateStrongPassword(password, username = '') {
    const pwd = String(password || '');
    if (pwd.length < 12) {
        return 'Password must be at least 12 characters long.';
    }
    if (pwd.length > 128) {
        return 'Password must not exceed 128 characters.';
    }
    if (!/[A-Z]/.test(pwd)) {
        return 'Password must include at least one uppercase letter.';
    }
    if (!/[a-z]/.test(pwd)) {
        return 'Password must include at least one lowercase letter.';
    }
    if (!/\d/.test(pwd)) {
        return 'Password must include at least one number.';
    }
    if (!/[^A-Za-z0-9]/.test(pwd)) {
        return 'Password must include at least one special character (e.g., !@#$%^&*).';
    }
    if (username && username.trim().length >= 3 && pwd.toLowerCase().includes(username.trim().toLowerCase())) {
        return 'Password cannot contain your username.';
    }
    if (COMMON_WEAK_PASSWORDS.has(pwd.toLowerCase())) {
        return 'That password is too common. Choose a more unique password.';
    }
    return null;
}

const MAX_PASSWORD_HISTORY = 5;

async function isPasswordReused(candidatePassword, currentHash, history = []) {
    const hashesToCheck = [];
    if (currentHash) hashesToCheck.push(currentHash);
    if (Array.isArray(history)) {
        for (const h of history.slice(0, MAX_PASSWORD_HISTORY)) {
            if (typeof h === 'string' && h && !hashesToCheck.includes(h)) {
                hashesToCheck.push(h);
            }
        }
    }
    for (const hash of hashesToCheck) {
        try {
            if (await bcrypt.compare(candidatePassword, hash)) {
                return true;
            }
        } catch {
            // Skip malformed hash entries
        }
    }
    return false;
}

function buildUpdatedPasswordHistory(newHash, existingHistory = [], previousHash = null) {
    const next = [newHash];
    if (previousHash && previousHash !== newHash) {
        next.push(previousHash);
    }
    if (Array.isArray(existingHistory)) {
        for (const h of existingHistory) {
            if (typeof h === 'string' && h && !next.includes(h)) {
                next.push(h);
            }
            if (next.length >= MAX_PASSWORD_HISTORY) break;
        }
    }
    return next.slice(0, MAX_PASSWORD_HISTORY);
}

/**
 * Check Have I Been Pwned k-anonymity range API (sends only first 5 chars of SHA-1).
 * Fails open cleanly when offline or timed out so admin availability is never blocked.
 */
async function isPasswordPwned(password) {
    if (process.env.HIBP_CHECK_ENABLED === 'false' || process.env.NODE_ENV === 'test') {
        return false;
    }
    try {
        const sha1 = crypto.createHash('sha1').update(String(password || '')).digest('hex').toUpperCase();
        const prefix = sha1.slice(0, 5);
        const suffix = sha1.slice(5);
        const resp = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
            headers: { 'Add-Padding': 'true' },
            signal: AbortSignal.timeout(1500),
        });
        if (!resp.ok) return false;
        const body = await resp.text();
        return body.split(/\r?\n/).some((line) => {
            const [hashSuffix, count] = line.split(':');
            return hashSuffix && hashSuffix.trim().toUpperCase() === suffix && Number(count) > 0;
        });
    } catch {
        return false;
    }
}

// ─── Cloudflare Turnstile Verification ─────────────────────────
async function verifyTurnstileToken(token, remoteIp) {
    const secret = process.env.TURNSTILE_SECRET_KEY;
    if (!secret) {
        return { enabled: false, success: true };
    }
    if (!token) {
        return { enabled: true, success: false, message: 'Please complete the security verification check.' };
    }
    try {
        const body = new URLSearchParams({
            secret,
            response: String(token),
            ...(remoteIp ? { remoteip: remoteIp } : {}),
        });
        const resp = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body,
            signal: AbortSignal.timeout(8000),
        });
        const data = await resp.json();
        if (!data?.success) {
            return { enabled: true, success: false, message: 'CAPTCHA verification failed. Please try again.' };
        }
        return { enabled: true, success: true };
    } catch (err) {
        console.error('Turnstile verification error:', err.message);
        return { enabled: true, success: false, message: 'Security verification unavailable. Please try again.' };
    }
}

// ─── Cookie & Request Metadata Helpers ─────────────────────────
function parseCookies(req) {
    const header = req.headers?.cookie;
    if (!header) return {};
    const cookies = {};
    for (const part of header.split(';')) {
        const eqIdx = part.indexOf('=');
        if (eqIdx === -1) continue;
        const key = part.slice(0, eqIdx).trim();
        const val = part.slice(eqIdx + 1).trim();
        if (key) {
            try {
                cookies[key] = decodeURIComponent(val);
            } catch {
                cookies[key] = val;
            }
        }
    }
    return cookies;
}

function isRequestHttps(req) {
    if (req.secure) return true;
    const proto = String(req.headers?.['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
    return proto === 'https';
}

function isCrossOriginRequest(req) {
    const origin = req.headers?.origin;
    const host = req.headers?.host;
    if (!origin || !host) return false;
    try {
        const originHost = new URL(origin).host;
        return originHost.toLowerCase() !== host.toLowerCase();
    } catch {
        return false;
    }
}

function getCookieOptions(req, maxAgeMs) {
    const isProd = process.env.NODE_ENV === 'production';
    const secure = isProd || isRequestHttps(req);
    const sameSite = secure && isCrossOriginRequest(req) ? 'none' : 'strict';
    return {
        httpOnly: true,
        secure,
        sameSite,
        path: '/',
        maxAge: maxAgeMs,
    };
}

function setAuthCookies(res, req, accessToken, refreshToken) {
    res.cookie(ACCESS_COOKIE_NAME, accessToken, getCookieOptions(req, ACCESS_MAX_AGE_MS));
    if (refreshToken) {
        res.cookie(REFRESH_COOKIE_NAME, refreshToken, getCookieOptions(req, REFRESH_MAX_AGE_MS));
    }
}

function clearAuthCookies(res, req) {
    const baseOpts = getCookieOptions(req, 0);
    delete baseOpts.maxAge;
    res.clearCookie(ACCESS_COOKIE_NAME, baseOpts);
    res.clearCookie(REFRESH_COOKIE_NAME, baseOpts);
}

function getClientIp(req) {
    const forwarded = req.headers?.['x-forwarded-for'];
    if (typeof forwarded === 'string' && forwarded.trim()) {
        return forwarded.split(',')[0].trim();
    }
    return req.ip || req.socket?.remoteAddress || 'unknown';
}

function getUserAgent(req) {
    return String(req.headers?.['user-agent'] || '').slice(0, 300);
}

function maskEmail(email) {
    if (!email || !email.includes('@')) return '';
    const [local, domain] = email.split('@');
    if (local.length <= 2) return `${local[0] || '*'}*@${domain}`;
    return `${local.slice(0, 2)}${'*'.repeat(Math.min(6, local.length - 2))}@${domain}`;
}

function isMissingSchemaError(error) {
    if (!error) return false;
    const code = String(error.code || '');
    const msg = String(error.message || '').toLowerCase();
    return (
        code === '42703' ||
        code === '42P01' ||
        code === 'PGRST204' ||
        code === 'PGRST205' ||
        msg.includes('column') && msg.includes('does not exist') ||
        msg.includes('relation') && msg.includes('does not exist') ||
        msg.includes('schema cache')
    );
}

async function recordAuditLog(supabase, { adminId = null, username = null, eventType, success = true, ipAddress = '', userAgent = '', details = {} }) {
    try {
        const { error } = await supabase.from('admin_audit_logs').insert({
            admin_id: adminId,
            username,
            event_type: eventType,
            success,
            ip_address: ipAddress,
            user_agent: userAgent,
            details,
        });
        if (error && !isMissingSchemaError(error)) {
            console.warn('Audit log insert warning:', error.message);
        }
    } catch (err) {
        console.warn('Audit log failed:', err.message);
    }
}

module.exports = {
    ACCESS_COOKIE_NAME,
    REFRESH_COOKIE_NAME,
    ACCESS_TTL,
    REFRESH_TTL,
    getJwtSecret,
    getRefreshSecret,
    encryptSecret,
    decryptSecret,
    generateBase32Secret,
    buildOtpAuthUri,
    verifyTotpToken,
    generateNumericOtp,
    generateRecoveryCodes,
    hashRecoveryCodes,
    consumeRecoveryCode,
    validateStrongPassword,
    isPasswordReused,
    buildUpdatedPasswordHistory,
    isPasswordPwned,
    verifyTurnstileToken,
    parseCookies,
    setAuthCookies,
    clearAuthCookies,
    getClientIp,
    getUserAgent,
    maskEmail,
    isMissingSchemaError,
    recordAuditLog,
};

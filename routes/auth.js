const express = require('express');
const router = express.Router();
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const supabase = require('../db');
const requireAdmin = require('../middleware/requireAdmin');
const { requireRole } = requireAdmin;
const adminIpAllowlist = require('../middleware/ipAllowlist');
const { createRateLimiter } = require('../middleware/rateLimiter');
const { getRecentWafEvents } = require('../middleware/waf');
const {
    ACCESS_TTL,
    REFRESH_COOKIE_NAME,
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
} = require('../utils/adminSecurity');
const {
    sendAdminOtpEmail,
    sendSecurityAlertEmail,
} = require('../utils/mailer');

// Constant dummy hash used to equalize response timing when username is not found
const DUMMY_BCRYPT_HASH = '$2b$12$C6UzMDM.H6dfI/f/IKcEeO9aQvW7r4V2fF0M2fY1kY6Q8k3sG5e6W';

const MAX_FAILED_ATTEMPTS = 3;
const LOCKOUT_BASE_MS = (3 * 60 + 15) * 60 * 1000; // 3 hours 15 minutes (> 3 hours)
const LOCKOUT_EXTENDED_MS = 6 * 60 * 60 * 1000; // 6 hours on repeated lockouts
const EMAIL_OTP_TTL_MS = 5 * 60 * 1000;
const RESET_OTP_TTL_MS = 10 * 60 * 1000;

function formatLockoutDuration(ms) {
    const totalMins = Math.max(1, Math.ceil(ms / 60000));
    const hours = Math.floor(totalMins / 60);
    const mins = totalMins % 60;
    if (hours > 0 && mins > 0) {
        return `${hours} hour(s) ${mins} minute(s)`;
    }
    if (hours > 0) {
        return `${hours} hour(s)`;
    }
    return `${totalMins} minute(s)`;
}

const CORE_USER_SELECT = [
    'id',
    'username',
    'password',
    'email',
    'is_active',
    'token_version',
    'failed_attempts',
    'locked_until',
    'last_failed_at',
    'last_login_at',
    'last_login_ip',
    'mfa_enabled',
    'mfa_type',
    'totp_secret',
    'totp_temp_secret',
    'mfa_recovery_codes',
    'email_otp_hash',
    'email_otp_expires_at',
    'pending_email',
].join(', ');

const EXTENDED_USER_SELECT = [
    CORE_USER_SELECT,
    'role',
    'must_change_password',
    'password_history',
].join(', ');

const loginLimiter = createRateLimiter({
    windowMs: 15 * 60 * 1000,
    max: 8,
    keyPrefix: 'admin-login',
    persist: true,
    message: 'Too many login attempts from this IP. Please wait and try again.',
});

const mfaLimiter = createRateLimiter({
    windowMs: 10 * 60 * 1000,
    max: 10,
    keyPrefix: 'admin-mfa',
    persist: true,
    message: 'Too many verification attempts. Please wait and try again.',
});

const sensitiveAuthLimiter = createRateLimiter({
    windowMs: 15 * 60 * 1000,
    max: 15,
    keyPrefix: 'admin-sensitive',
    persist: true,
    message: 'Too many security requests. Please wait a few minutes.',
});

const otpEmailLimiter = createRateLimiter({
    windowMs: 15 * 60 * 1000,
    max: 6,
    keyPrefix: 'admin-otp-target',
    persist: true,
    keyGenerator: (req) => {
        const target = String(req.admin?.id || req.body?.identifier || req.body?.username || req.body?.email || '').trim().toLowerCase();
        return `${target || 'anon'}:${getClientIp(req)}`;
    },
    message: 'Too many OTP requests for this account. Please wait before requesting another code.',
});

const refreshLimiter = createRateLimiter({
    windowMs: 15 * 60 * 1000,
    max: 40,
    keyPrefix: 'admin-refresh',
    message: 'Too many session refresh requests.',
});

async function fetchAdminByField(field, value) {
    const { data, error } = await supabase
        .from('admin_users')
        .select(EXTENDED_USER_SELECT)
        .eq(field, value)
        .single();

    if (error && isMissingSchemaError(error)) {
        const core = await supabase
            .from('admin_users')
            .select(CORE_USER_SELECT)
            .eq(field, value)
            .single();

        if (!core.error && core.data) {
            return {
                user: { role: 'super_admin', must_change_password: false, password_history: [], ...core.data },
                error: null,
                schemaReady: true,
            };
        }

        if (core.error && isMissingSchemaError(core.error)) {
            const fallback = await supabase
                .from('admin_users')
                .select('id, username, password')
                .eq(field, value)
                .single();
            return { user: fallback.data, error: fallback.error, schemaReady: false };
        }

        return { user: core.data, error: core.error, schemaReady: true };
    }

    return { user: data, error, schemaReady: true };
}

function escapeLikeLiteral(value) {
    return String(value || '').replace(/[\\%_]/g, '\\$&');
}

async function fetchAdminByIdentifier(identifier) {
    const clean = String(identifier || '').trim();
    if (!clean) return { user: null, error: null, schemaReady: true };

    const column = clean.includes('@') ? 'email' : 'username';
    const { data, error } = await supabase
        .from('admin_users')
        .select(EXTENDED_USER_SELECT)
        .ilike(column, escapeLikeLiteral(clean))
        .limit(1)
        .maybeSingle();

    if (error && isMissingSchemaError(error)) {
        const core = await supabase
            .from('admin_users')
            .select(CORE_USER_SELECT)
            .ilike(column, escapeLikeLiteral(clean))
            .limit(1)
            .maybeSingle();

        if (!core.error) {
            return {
                user: core.data
                    ? { role: 'super_admin', must_change_password: false, password_history: [], ...core.data }
                    : null,
                error: null,
                schemaReady: true,
            };
        }

        if (isMissingSchemaError(core.error)) {
            if (column === 'email') {
                return { user: null, error: null, schemaReady: false };
            }
            const fallback = await supabase
                .from('admin_users')
                .select('id, username, password')
                .ilike('username', escapeLikeLiteral(clean))
                .limit(1)
                .maybeSingle();
            return { user: fallback.data, error: fallback.error, schemaReady: false };
        }

        return { user: core.data, error: core.error, schemaReady: true };
    }

    return { user: data, error, schemaReady: true };
}

function issueSessionTokens(user) {
    const tv = user.token_version ?? 1;
    const role = user.role || 'super_admin';
    const mcp = Boolean(user.must_change_password);
    const accessToken = jwt.sign(
        { id: user.id, username: user.username, tv, role, mcp, type: 'access' },
        getJwtSecret(),
        { expiresIn: ACCESS_TTL, algorithm: 'HS256' }
    );
    const refreshToken = jwt.sign(
        { id: user.id, username: user.username, tv, role, mcp, type: 'refresh' },
        getRefreshSecret(),
        { expiresIn: REFRESH_TTL, algorithm: 'HS256' }
    );
    return { accessToken, refreshToken };
}

const lockedRepeatAlertCache = new Map();
const LOCKED_REPEAT_ALERT_WINDOW_MS = 15 * 60 * 1000;

async function collectAllLockoutRecipients(targetEmail) {
    try {
        const { data } = await supabase
            .from('admin_users')
            .select('username, email, is_active')
            .neq('is_active', false);
        const list = buildTeamAlertEmailList(data || []);
        if (targetEmail) {
            const cleanTarget = String(targetEmail).trim().toLowerCase();
            if (cleanTarget && !list.includes(cleanTarget)) list.unshift(cleanTarget);
        }
        return list;
    } catch {
        const fallback = [];
        if (targetEmail) fallback.push(String(targetEmail).trim().toLowerCase());
        if (process.env.ADMIN_ALERT_EMAIL) {
            for (const item of String(process.env.ADMIN_ALERT_EMAIL).split(',')) {
                fallback.push(item.trim().toLowerCase());
            }
        }
        return Array.from(new Set(fallback.filter(Boolean)));
    }
}

async function handleFailedAttempt({ user, schemaReady, ipAddress, userAgent, reason }) {
    if (!schemaReady || !user) return { locked: false, retryAfterSeconds: 0 };

    const now = Date.now();
    const lastFailedMs = user.last_failed_at ? new Date(user.last_failed_at).getTime() : 0;
    const baseCount = now - lastFailedMs > LOCKOUT_EXTENDED_MS ? 0 : (user.failed_attempts || 0);
    const nextAttempts = baseCount + 1;

    const updates = {
        failed_attempts: nextAttempts,
        last_failed_at: new Date(now).toISOString(),
    };

    let locked = false;
    let lockMs = 0;
    if (nextAttempts >= MAX_FAILED_ATTEMPTS) {
        locked = true;
        lockMs = nextAttempts >= 6 ? LOCKOUT_EXTENDED_MS : LOCKOUT_BASE_MS;
        updates.locked_until = new Date(now + lockMs).toISOString();
    }

    await supabase.from('admin_users').update(updates).eq('id', user.id);

    await recordAuditLog(supabase, {
        adminId: user.id,
        username: user.username,
        eventType: locked ? 'account_locked' : reason,
        success: false,
        ipAddress,
        userAgent,
        details: { failed_attempts: nextAttempts, locked },
    });

    if (locked) {
        const alertRecipients = await collectAllLockoutRecipients(user.email);
        sendSecurityAlertEmail({
            to: alertRecipients,
            username: user.username,
            subject: `SECURITY ALERT: ${user.username} locked after ${nextAttempts} failed attempts`,
            title: 'Admin Account Locked After Repeated Login Failures',
            message: `Account "${user.username}" was locked for ${formatLockoutDuration(lockMs)} after ${nextAttempts} consecutive failed verification attempts.`,
            ipAddress,
            userAgent,
        });
    }

    return {
        locked,
        retryAfterSeconds: locked ? Math.ceil(lockMs / 1000) : 0,
    };
}

async function finalizeLogin({ req, res, user, schemaReady, ipAddress, userAgent, viaMfa = false }) {
    const { accessToken, refreshToken } = issueSessionTokens(user);
    setAuthCookies(res, req, accessToken, refreshToken);

    if (schemaReady) {
        const previousIp = user.last_login_ip;
        await supabase
            .from('admin_users')
            .update({
                failed_attempts: 0,
                locked_until: null,
                email_otp_hash: null,
                email_otp_expires_at: null,
                last_login_at: new Date().toISOString(),
                last_login_ip: ipAddress,
            })
            .eq('id', user.id);

        if (previousIp && previousIp !== ipAddress) {
            sendSecurityAlertEmail({
                to: user.email,
                username: user.username,
                subject: 'New IP address sign-in detected',
                title: 'New Admin Sign-In Location Detected',
                message: `Your admin account signed in from a new IP address (${ipAddress}). Previous IP was ${previousIp}.`,
                ipAddress,
                userAgent,
            });
        }
    }

    await recordAuditLog(supabase, {
        adminId: user.id,
        username: user.username,
        eventType: viaMfa ? 'mfa_login_success' : 'login_success',
        success: true,
        ipAddress,
        userAgent,
    });

    return res.json({
        success: true,
        accessToken,
        username: user.username,
        email: user.email || null,
        role: user.role || 'super_admin',
        mustChangePassword: Boolean(user.must_change_password),
        mfaEnabled: Boolean(user.mfa_enabled),
        mfaType: user.mfa_type || 'totp',
        schemaReady,
    });
}

// Prevent caching of all authentication, MFA, and audit responses
router.use((req, res, next) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Expires', '0');
    next();
});

// All admin auth routes respect optional ADMIN_ALLOWED_IPS allowlist
router.use(adminIpAllowlist);

// ─── GET /api/auth/config ─────────────────────────────────────
router.get('/config', (req, res) => {
    res.json({
        turnstileEnabled: Boolean(process.env.TURNSTILE_SECRET_KEY),
    });
});

// ─── POST /api/auth/login ─────────────────────────────────────
router.post('/login', loginLimiter, async (req, res) => {
    const username = String(req.body?.username || '').trim();
    const password = String(req.body?.password || '');
    const turnstileToken = req.body?.turnstileToken || '';
    const ipAddress = getClientIp(req);
    const userAgent = getUserAgent(req);

    if (!username || !password) {
        return res.status(400).json({ message: 'Username and password are required.' });
    }

    const captchaCheck = await verifyTurnstileToken(turnstileToken, ipAddress);
    if (!captchaCheck.success) {
        await recordAuditLog(supabase, {
            username,
            eventType: 'login_captcha_failed',
            success: false,
            ipAddress,
            userAgent,
        });
        return res.status(400).json({ message: captchaCheck.message });
    }

    try {
        const { user, error, schemaReady } = await fetchAdminByIdentifier(username);

        if (error || !user) {
            await bcrypt.compare(password, DUMMY_BCRYPT_HASH);
            await recordAuditLog(supabase, {
                username,
                eventType: 'login_failed',
                success: false,
                ipAddress,
                userAgent,
                details: { reason: 'unknown_user' },
            });
            return res.status(401).json({ message: 'Invalid username or password.' });
        }

        if (schemaReady && user.is_active === false) {
            await recordAuditLog(supabase, {
                adminId: user.id,
                username: user.username,
                eventType: 'login_blocked_inactive',
                success: false,
                ipAddress,
                userAgent,
            });
            return res.status(403).json({ message: 'This administrator account is disabled.' });
        }

        if (schemaReady && user.locked_until) {
            const lockRemainingMs = new Date(user.locked_until).getTime() - Date.now();
            if (lockRemainingMs > 0) {
                const retryAfterSeconds = Math.ceil(lockRemainingMs / 1000);
                const durationLabel = formatLockoutDuration(lockRemainingMs);
                res.setHeader('Retry-After', String(retryAfterSeconds));
                await recordAuditLog(supabase, {
                    adminId: user.id,
                    username: user.username,
                    eventType: 'login_blocked_locked',
                    success: false,
                    ipAddress,
                    userAgent,
                });

                const alertKey = String(user.id || user.username);
                const lastRepeatAlert = lockedRepeatAlertCache.get(alertKey) || 0;
                if (Date.now() - lastRepeatAlert > LOCKED_REPEAT_ALERT_WINDOW_MS) {
                    lockedRepeatAlertCache.set(alertKey, Date.now());
                    const alertRecipients = await collectAllLockoutRecipients(user.email);
                    sendSecurityAlertEmail({
                        to: alertRecipients,
                        username: user.username,
                        subject: `SECURITY ALERT: Repeated login attempt on locked account (${user.username})`,
                        title: 'Blocked Sign-In Attempt on Locked Account',
                        message: `Someone attempted to sign in to locked account "${user.username}". The account remains locked for ${durationLabel}.`,
                        ipAddress,
                        userAgent,
                    });
                }

                return res.status(423).json({
                    message: `Account locked due to ${MAX_FAILED_ATTEMPTS} or more failed login attempts. Try again in ${durationLabel}.`,
                    retryAfterSeconds,
                });
            }
        }

        const valid = await bcrypt.compare(password, user.password);
        if (!valid) {
            const outcome = await handleFailedAttempt({
                user,
                schemaReady,
                ipAddress,
                userAgent,
                reason: 'login_failed',
            });
            if (outcome.locked) {
                res.setHeader('Retry-After', String(outcome.retryAfterSeconds));
                const durationLabel = formatLockoutDuration(outcome.retryAfterSeconds * 1000);
                return res.status(423).json({
                    message: `Too many failed attempts (${MAX_FAILED_ATTEMPTS} incorrect tries). Account locked for ${durationLabel}.`,
                    retryAfterSeconds: outcome.retryAfterSeconds,
                });
            }
            return res.status(401).json({ message: 'Invalid username or password.' });
        }

        // Password verified — enforce 2FA when enabled or when user has a registered email
        if (schemaReady && (user.mfa_enabled || Boolean(user.email))) {
            const mfaType = (user.mfa_enabled && user.mfa_type === 'totp') ? 'totp' : 'email';
            const mfaToken = jwt.sign(
                {
                    id: user.id,
                    username: user.username,
                    tv: user.token_version ?? 1,
                    mfaType,
                    purpose: 'mfa_challenge',
                },
                getJwtSecret(),
                { expiresIn: '5m', algorithm: 'HS256' }
            );

            if (mfaType === 'email') {
                if (!user.email) {
                    return res.status(500).json({ message: 'Email 2FA is enabled but no email address is configured.' });
                }
                const otp = generateNumericOtp(6);
                const otpHash = await bcrypt.hash(otp, 10);
                const expiresAt = new Date(Date.now() + EMAIL_OTP_TTL_MS).toISOString();
                await supabase
                    .from('admin_users')
                    .update({ email_otp_hash: otpHash, email_otp_expires_at: expiresAt })
                    .eq('id', user.id);

                try {
                    await sendAdminOtpEmail({
                        to: user.email,
                        username: user.username,
                        otp,
                        expiresMinutes: 5,
                    });
                } catch (mailErr) {
                    console.error('Failed to send login OTP email:', mailErr.message);
                    return res.status(500).json({ message: 'Failed to send verification code email. Please check email settings.' });
                }
            }

            await recordAuditLog(supabase, {
                adminId: user.id,
                username: user.username,
                eventType: 'mfa_challenge_issued',
                success: true,
                ipAddress,
                userAgent,
                details: { mfaType },
            });

            return res.json({
                success: false,
                mfaRequired: true,
                mfaType,
                mfaToken,
                maskedEmail: user.email ? maskEmail(user.email) : undefined,
            });
        }

        return await finalizeLogin({ req, res, user, schemaReady, ipAddress, userAgent, viaMfa: false });
    } catch (err) {
        console.error('Login error:', err);
        return res.status(500).json({ message: 'Login failed. Please try again.' });
    }
});

// ─── POST /api/auth/verify-mfa ────────────────────────────────
router.post('/verify-mfa', mfaLimiter, async (req, res) => {
    const mfaToken = String(req.body?.mfaToken || '');
    const code = String(req.body?.code || '').trim();
    const useRecoveryCode = Boolean(req.body?.useRecoveryCode);
    const ipAddress = getClientIp(req);
    const userAgent = getUserAgent(req);

    if (!mfaToken || !code) {
        return res.status(400).json({ message: 'Verification token and code are required.' });
    }

    let challenge;
    try {
        challenge = jwt.verify(mfaToken, getJwtSecret(), { algorithms: ['HS256'] });
        if (challenge.purpose !== 'mfa_challenge') {
            return res.status(401).json({ message: 'Invalid verification challenge.' });
        }
    } catch {
        return res.status(401).json({ message: 'Verification session expired. Please sign in again.' });
    }

    try {
        const { user, error, schemaReady } = await fetchAdminByField('id', challenge.id);
        if (error || !user || !schemaReady) {
            return res.status(401).json({ message: 'Invalid verification session.' });
        }

        if (user.is_active === false || (user.token_version ?? 1) !== (challenge.tv ?? 1)) {
            return res.status(401).json({ message: 'Session is no longer valid. Please sign in again.' });
        }

        if (user.locked_until && new Date(user.locked_until).getTime() > Date.now()) {
            const retryAfterSeconds = Math.ceil((new Date(user.locked_until).getTime() - Date.now()) / 1000);
            res.setHeader('Retry-After', String(retryAfterSeconds));
            return res.status(423).json({
                message: 'Account temporarily locked due to failed verification attempts.',
                retryAfterSeconds,
            });
        }

        let verified = false;
        let usedRecovery = false;

        if (useRecoveryCode) {
            const { matched, remainingHashes } = await consumeRecoveryCode(user.mfa_recovery_codes, code);
            if (matched) {
                verified = true;
                usedRecovery = true;
                await supabase
                    .from('admin_users')
                    .update({ mfa_recovery_codes: remainingHashes })
                    .eq('id', user.id);
            }
        } else if (user.mfa_type === 'email' || challenge.mfaType === 'email') {
            const notExpired = user.email_otp_expires_at && new Date(user.email_otp_expires_at).getTime() > Date.now();
            if (notExpired && user.email_otp_hash) {
                verified = await bcrypt.compare(code.replace(/\s+/g, ''), user.email_otp_hash);
            }
        } else {
            const secret = decryptSecret(user.totp_secret);
            if (secret) {
                verified = verifyTotpToken(secret, code);
            }
        }

        if (!verified) {
            const outcome = await handleFailedAttempt({
                user,
                schemaReady,
                ipAddress,
                userAgent,
                reason: 'mfa_failed',
            });
            if (outcome.locked) {
                res.setHeader('Retry-After', String(outcome.retryAfterSeconds));
                return res.status(423).json({
                    message: 'Too many invalid verification codes. Account temporarily locked.',
                    retryAfterSeconds: outcome.retryAfterSeconds,
                });
            }
            return res.status(401).json({ message: 'Invalid or expired verification code.' });
        }

        if (usedRecovery) {
            sendSecurityAlertEmail({
                to: user.email,
                username: user.username,
                subject: 'MFA recovery code used',
                title: 'Admin MFA Recovery Code Used',
                message: 'A one-time backup recovery code was used to sign in to your admin account.',
                ipAddress,
                userAgent,
            });
        }

        return await finalizeLogin({ req, res, user, schemaReady, ipAddress, userAgent, viaMfa: true });
    } catch (err) {
        console.error('verify-mfa error:', err);
        return res.status(500).json({ message: 'Verification failed. Please try again.' });
    }
});

// ─── POST /api/auth/resend-email-otp ──────────────────────────
router.post('/resend-email-otp', mfaLimiter, async (req, res) => {
    const mfaToken = String(req.body?.mfaToken || '');
    if (!mfaToken) {
        return res.status(400).json({ message: 'Verification token is required.' });
    }

    try {
        const challenge = jwt.verify(mfaToken, getJwtSecret(), { algorithms: ['HS256'] });
        if (challenge.purpose !== 'mfa_challenge' || challenge.mfaType !== 'email') {
            return res.status(400).json({ message: 'Email OTP resend is not applicable for this login.' });
        }

        const { user, error, schemaReady } = await fetchAdminByField('id', challenge.id);
        if (error || !user || !schemaReady || !user.email) {
            return res.status(400).json({ message: 'Unable to resend verification code.' });
        }

        const otp = generateNumericOtp(6);
        const otpHash = await bcrypt.hash(otp, 10);
        const expiresAt = new Date(Date.now() + EMAIL_OTP_TTL_MS).toISOString();
        await supabase
            .from('admin_users')
            .update({ email_otp_hash: otpHash, email_otp_expires_at: expiresAt })
            .eq('id', user.id);

        await sendAdminOtpEmail({ to: user.email, username: user.username, otp, expiresMinutes: 5 });
        return res.json({ success: true, maskedEmail: maskEmail(user.email) });
    } catch (err) {
        console.error('resend-email-otp error:', err.message);
        return res.status(401).json({ message: 'Verification session expired. Please sign in again.' });
    }
});

// ─── POST /api/auth/refresh ───────────────────────────────────
router.post('/refresh', refreshLimiter, async (req, res) => {
    const cookies = parseCookies(req);
    const refreshToken = cookies[REFRESH_COOKIE_NAME];
    if (!refreshToken) {
        return res.status(401).json({ message: 'No refresh session found.' });
    }

    let decoded;
    try {
        decoded = jwt.verify(refreshToken, getRefreshSecret(), { algorithms: ['HS256'] });
        if (decoded.type !== 'refresh') {
            return res.status(401).json({ message: 'Invalid refresh token.' });
        }
    } catch {
        clearAuthCookies(res, req);
        return res.status(401).json({ message: 'Session expired. Please sign in again.' });
    }

    try {
        const { user, error, schemaReady } = await fetchAdminByField('id', decoded.id);
        if (error || !user) {
            clearAuthCookies(res, req);
            return res.status(401).json({ message: 'Account no longer exists.' });
        }
        if (schemaReady) {
            if (user.is_active === false || (user.token_version ?? 1) !== (decoded.tv ?? 1)) {
                clearAuthCookies(res, req);
                return res.status(401).json({ message: 'Session revoked. Please sign in again.' });
            }
        }

        const tokens = issueSessionTokens(user);
        setAuthCookies(res, req, tokens.accessToken, tokens.refreshToken);
        return res.json({
            success: true,
            accessToken: tokens.accessToken,
            username: user.username,
            role: user.role || 'super_admin',
            mustChangePassword: Boolean(user.must_change_password),
        });
    } catch (err) {
        console.error('Refresh error:', err);
        return res.status(500).json({ message: 'Failed to refresh session.' });
    }
});

// ─── POST /api/auth/logout ────────────────────────────────────
router.post('/logout', async (req, res) => {
    const ipAddress = getClientIp(req);
    const userAgent = getUserAgent(req);
    const reason = req.body?.reason === 'inactivity' ? 'inactivity' : 'manual';

    let adminId = null;
    let username = null;
    const cookies = parseCookies(req);
    const refreshToken = cookies[REFRESH_COOKIE_NAME];
    const authHeader = req.headers.authorization;
    const bearerToken = authHeader && authHeader.startsWith('Bearer ') ? authHeader.split(' ')[1] : null;
    if (refreshToken) {
        try {
            const decoded = jwt.verify(refreshToken, getRefreshSecret(), { algorithms: ['HS256'], ignoreExpiration: true });
            adminId = decoded?.id || null;
            username = decoded?.username || null;
        } catch {
            // Ignore malformed cookie during logout
        }
    } else if (bearerToken) {
        try {
            const decoded = jwt.verify(bearerToken, getJwtSecret(), { algorithms: ['HS256'], ignoreExpiration: true });
            adminId = decoded?.id || null;
            username = decoded?.username || null;
        } catch {
            // Ignore malformed bearer token during logout
        }
    }

    clearAuthCookies(res, req);
    await recordAuditLog(supabase, {
        adminId,
        username,
        eventType: reason === 'inactivity' ? 'logout_inactivity' : 'logout',
        success: true,
        ipAddress,
        userAgent,
    });
    return res.json({ success: true });
});

// ─── POST /api/auth/logout-all ────────────────────────────────
router.post('/logout-all', requireAdmin, sensitiveAuthLimiter, async (req, res) => {
    const ipAddress = getClientIp(req);
    const userAgent = getUserAgent(req);
    try {
        const { user, schemaReady } = await fetchAdminByField('id', req.admin.id);
        if (schemaReady && user) {
            const nextTv = (user.token_version ?? 1) + 1;
            await supabase.from('admin_users').update({ token_version: nextTv }).eq('id', user.id);
        }
        clearAuthCookies(res, req);
        await recordAuditLog(supabase, {
            adminId: req.admin.id,
            username: req.admin.username,
            eventType: 'logout_all_sessions',
            success: true,
            ipAddress,
            userAgent,
        });
        return res.json({ success: true, message: 'All admin sessions have been signed out.' });
    } catch (err) {
        console.error('logout-all error:', err);
        return res.status(500).json({ message: 'Failed to revoke all sessions.' });
    }
});

// ─── GET /api/auth/me ─────────────────────────────────────────
router.get('/me', requireAdmin, async (req, res) => {
    try {
        const { user, schemaReady } = await fetchAdminByField('id', req.admin.id);
        if (!user) {
            return res.status(404).json({ message: 'Admin user not found.' });
        }
        const recoveryCount = Array.isArray(user.mfa_recovery_codes) ? user.mfa_recovery_codes.length : 0;
        return res.json({
            id: user.id,
            username: user.username,
            email: user.email || null,
            role: user.role || 'super_admin',
            mustChangePassword: Boolean(user.must_change_password),
            mfaEnabled: Boolean(user.mfa_enabled),
            mfaType: user.mfa_type || 'totp',
            recoveryCodesRemaining: recoveryCount,
            lastLoginAt: user.last_login_at || null,
            lastLoginIp: user.last_login_ip || null,
            schemaReady,
        });
    } catch (err) {
        console.error('/me error:', err);
        return res.status(500).json({ message: 'Failed to load admin profile.' });
    }
});

// ─── POST /api/auth/forgot-password ───────────────────────────
router.post('/forgot-password', sensitiveAuthLimiter, otpEmailLimiter, async (req, res) => {
    const identifier = String(req.body?.identifier || req.body?.username || req.body?.email || '').trim();
    const turnstileToken = req.body?.turnstileToken || '';
    const ipAddress = getClientIp(req);
    const userAgent = getUserAgent(req);

    if (!identifier) {
        return res.status(400).json({ message: 'Please enter your username or registered email address.' });
    }

    const captchaCheck = await verifyTurnstileToken(turnstileToken, ipAddress);
    if (!captchaCheck.success) {
        return res.status(400).json({ message: captchaCheck.message });
    }

    const genericSuccess = {
        success: true,
        message: 'If an active account matches that username or email, a 6-digit verification code has been sent to its registered email.',
    };

    try {
        const { user, error, schemaReady } = await fetchAdminByIdentifier(identifier);
        if (error || !user || !schemaReady || user.is_active === false || !user.email) {
            await recordAuditLog(supabase, {
                username: identifier,
                eventType: 'password_reset_requested_unknown',
                success: false,
                ipAddress,
                userAgent,
            });
            return res.json(genericSuccess);
        }

        if (user.locked_until && new Date(user.locked_until).getTime() > Date.now()) {
            return res.json(genericSuccess);
        }

        const otp = generateNumericOtp(6);
        const otpHash = await bcrypt.hash(otp, 10);
        const expiresAt = new Date(Date.now() + RESET_OTP_TTL_MS).toISOString();

        const { error: updateErr } = await supabase
            .from('admin_users')
            .update({ email_otp_hash: otpHash, email_otp_expires_at: expiresAt })
            .eq('id', user.id);

        if (updateErr) throw updateErr;

        await sendAdminOtpEmail({
            to: user.email,
            username: user.username,
            otp,
            expiresMinutes: 10,
            purpose: 'reset',
        });

        await recordAuditLog(supabase, {
            adminId: user.id,
            username: user.username,
            eventType: 'password_reset_otp_sent',
            success: true,
            ipAddress,
            userAgent,
            details: { maskedEmail: maskEmail(user.email) },
        });

        return res.json({
            ...genericSuccess,
            maskedEmail: maskEmail(user.email),
        });
    } catch (err) {
        console.error('forgot-password error:', err);
        return res.status(500).json({ message: 'Unable to send password reset code right now. Please try again shortly.' });
    }
});

// ─── POST /api/auth/reset-password ────────────────────────────
router.post('/reset-password', mfaLimiter, async (req, res) => {
    const identifier = String(req.body?.identifier || req.body?.username || req.body?.email || '').trim();
    const otp = String(req.body?.otp || '').replace(/\s+/g, '');
    const newPassword = String(req.body?.newPassword || '');
    const ipAddress = getClientIp(req);
    const userAgent = getUserAgent(req);

    if (!identifier || !otp || !newPassword) {
        return res.status(400).json({ message: 'Username/email, 6-digit OTP, and new password are required.' });
    }

    try {
        const { user, error, schemaReady } = await fetchAdminByIdentifier(identifier);
        if (error || !user || !schemaReady || user.is_active === false) {
            return res.status(400).json({ message: 'Invalid or expired verification code.' });
        }

        if (user.locked_until && new Date(user.locked_until).getTime() > Date.now()) {
            const retryAfterSeconds = Math.ceil((new Date(user.locked_until).getTime() - Date.now()) / 1000);
            res.setHeader('Retry-After', String(retryAfterSeconds));
            return res.status(423).json({
                message: 'Account temporarily locked due to multiple failed attempts. Please try again later.',
                retryAfterSeconds,
            });
        }

        const strengthError = validateStrongPassword(newPassword, user.username);
        if (strengthError) {
            return res.status(400).json({ message: strengthError });
        }

        if (await isPasswordReused(newPassword, user.password, user.password_history)) {
            return res.status(400).json({ message: 'Please choose a new password that you have not used recently.' });
        }

        if (await isPasswordPwned(newPassword)) {
            return res.status(400).json({ message: 'This password appears in known public data breaches. Please choose a unique password.' });
        }

        const notExpired = user.email_otp_expires_at && new Date(user.email_otp_expires_at).getTime() > Date.now();
        const otpValid = notExpired && user.email_otp_hash
            ? await bcrypt.compare(otp, user.email_otp_hash)
            : false;

        if (!otpValid) {
            const outcome = await handleFailedAttempt({
                user,
                schemaReady,
                ipAddress,
                userAgent,
                reason: 'password_reset_failed',
            });
            if (outcome.locked) {
                await supabase
                    .from('admin_users')
                    .update({ email_otp_hash: null, email_otp_expires_at: null })
                    .eq('id', user.id);
                res.setHeader('Retry-After', String(outcome.retryAfterSeconds));
                return res.status(423).json({
                    message: 'Too many invalid verification codes. Account temporarily locked.',
                    retryAfterSeconds: outcome.retryAfterSeconds,
                });
            }
            return res.status(400).json({ message: 'Invalid or expired verification code.' });
        }

        const hashed = await bcrypt.hash(newPassword, 12);
        const nextTv = (user.token_version ?? 1) + 1;
        const nextHistory = buildUpdatedPasswordHistory(hashed, user.password_history, user.password);

        const baseUpdates = {
            password: hashed,
            token_version: nextTv,
            email_otp_hash: null,
            email_otp_expires_at: null,
            failed_attempts: 0,
            locked_until: null,
        };

        let { error: updateErr } = await supabase
            .from('admin_users')
            .update({
                ...baseUpdates,
                must_change_password: false,
                password_history: nextHistory,
            })
            .eq('id', user.id);

        if (updateErr && isMissingSchemaError(updateErr)) {
            const retry = await supabase
                .from('admin_users')
                .update(baseUpdates)
                .eq('id', user.id);
            updateErr = retry.error;
        }

        if (updateErr) throw updateErr;

        await recordAuditLog(supabase, {
            adminId: user.id,
            username: user.username,
            eventType: 'password_reset_success',
            success: true,
            ipAddress,
            userAgent,
        });

        sendSecurityAlertEmail({
            to: user.email,
            username: user.username,
            subject: 'Admin password set / reset via Email OTP',
            title: 'Admin Password Updated',
            message: 'Your admin account password was set/reset using a one-time email verification code, and any prior sessions were revoked.',
            ipAddress,
            userAgent,
        });

        return res.json({
            success: true,
            message: 'Password updated successfully. You can now sign in with your new password.',
        });
    } catch (err) {
        console.error('reset-password error:', err);
        return res.status(500).json({ message: 'Failed to reset password. Please try again.' });
    }
});

// ─── POST /api/auth/change-password/send-otp ──────────────────
router.post('/change-password/send-otp', requireAdmin, sensitiveAuthLimiter, otpEmailLimiter, async (req, res) => {
    const ipAddress = getClientIp(req);
    const userAgent = getUserAgent(req);

    try {
        const { user, error, schemaReady } = await fetchAdminByField('id', req.admin.id);
        if (error || !user) {
            return res.status(404).json({ message: 'User not found.' });
        }
        if (!schemaReady) {
            return res.status(400).json({ message: 'Security schema is not ready. Run supabase-admin-security.sql first.' });
        }
        if (!user.email) {
            return res.status(400).json({ message: 'No registered email is configured on this account. Set your Security Email in 2FA & Security first.' });
        }

        const otp = generateNumericOtp(6);
        const otpHash = await bcrypt.hash(otp, 10);
        const expiresAt = new Date(Date.now() + EMAIL_OTP_TTL_MS).toISOString();

        const { error: updateErr } = await supabase
            .from('admin_users')
            .update({ email_otp_hash: otpHash, email_otp_expires_at: expiresAt })
            .eq('id', user.id);

        if (updateErr) throw updateErr;

        await sendAdminOtpEmail({
            to: user.email,
            username: user.username,
            otp,
            expiresMinutes: 5,
            purpose: 'change',
        });

        await recordAuditLog(supabase, {
            adminId: user.id,
            username: user.username,
            eventType: 'password_change_otp_sent',
            success: true,
            ipAddress,
            userAgent,
            details: { maskedEmail: maskEmail(user.email) },
        });

        return res.json({
            success: true,
            maskedEmail: maskEmail(user.email),
            message: `A 6-digit OTP has been sent to ${maskEmail(user.email)}.`,
        });
    } catch (err) {
        console.error('change-password/send-otp error:', err);
        return res.status(500).json({ message: 'Failed to send verification code email.' });
    }
});

// ─── POST /api/auth/change-password ──────────────────────────
router.post('/change-password', requireAdmin, sensitiveAuthLimiter, async (req, res) => {
    const { currentPassword, newPassword } = req.body || {};
    const otp = String(req.body?.otp || '').replace(/\s+/g, '');
    const ipAddress = getClientIp(req);
    const userAgent = getUserAgent(req);

    if (!currentPassword || !newPassword || !otp) {
        return res.status(400).json({ message: 'Current password, new password, and 6-digit email OTP are required.' });
    }

    try {
        const { user, error, schemaReady } = await fetchAdminByField('id', req.admin.id);
        if (error || !user) {
            return res.status(404).json({ message: 'User not found.' });
        }
        if (!schemaReady || !user.email) {
            return res.status(400).json({ message: 'A registered email address is required to receive a password-change OTP.' });
        }

        const strengthError = validateStrongPassword(newPassword, user.username);
        if (strengthError) {
            return res.status(400).json({ message: strengthError });
        }

        const valid = await bcrypt.compare(currentPassword, user.password);
        if (!valid) {
            await recordAuditLog(supabase, {
                adminId: user.id,
                username: user.username,
                eventType: 'password_change_failed',
                success: false,
                ipAddress,
                userAgent,
            });
            return res.status(401).json({ message: 'Current password is incorrect.' });
        }

        const notExpired = user.email_otp_expires_at && new Date(user.email_otp_expires_at).getTime() > Date.now();
        const otpValid = notExpired && user.email_otp_hash
            ? await bcrypt.compare(otp, user.email_otp_hash)
            : false;

        if (!otpValid) {
            const outcome = await handleFailedAttempt({
                user,
                schemaReady,
                ipAddress,
                userAgent,
                reason: 'password_change_otp_failed',
            });
            if (outcome.locked) {
                await supabase
                    .from('admin_users')
                    .update({ email_otp_hash: null, email_otp_expires_at: null })
                    .eq('id', user.id);
                clearAuthCookies(res, req);
                res.setHeader('Retry-After', String(outcome.retryAfterSeconds));
                return res.status(423).json({
                    message: 'Too many invalid OTP attempts. Account locked.',
                    retryAfterSeconds: outcome.retryAfterSeconds,
                });
            }
            return res.status(401).json({ message: 'Invalid or expired email OTP code.' });
        }

        if (await isPasswordReused(newPassword, user.password, user.password_history)) {
            return res.status(400).json({ message: 'New password must differ from your current and recently used passwords.' });
        }

        if (await isPasswordPwned(newPassword)) {
            return res.status(400).json({ message: 'This password appears in known public data breaches. Please choose a unique password.' });
        }

        const hashed = await bcrypt.hash(newPassword, 12);
        const nextTv = (user.token_version ?? 1) + 1;
        const nextHistory = buildUpdatedPasswordHistory(hashed, user.password_history, user.password);
        const baseUpdates = {
            password: hashed,
            token_version: nextTv,
            email_otp_hash: null,
            email_otp_expires_at: null,
            failed_attempts: 0,
            locked_until: null,
        };

        let { error: updateErr } = await supabase
            .from('admin_users')
            .update({
                ...baseUpdates,
                must_change_password: false,
                password_history: nextHistory,
            })
            .eq('id', user.id);

        if (updateErr && isMissingSchemaError(updateErr)) {
            const retry = await supabase
                .from('admin_users')
                .update(baseUpdates)
                .eq('id', user.id);
            updateErr = retry.error;
        }

        if (updateErr) throw updateErr;

        // Re-issue cookies with updated token_version and cleared must_change_password
        const updatedUser = { ...user, token_version: nextTv, must_change_password: false };
        const tokens = issueSessionTokens(updatedUser);
        setAuthCookies(res, req, tokens.accessToken, tokens.refreshToken);

        await recordAuditLog(supabase, {
            adminId: user.id,
            username: user.username,
            eventType: 'password_changed',
            success: true,
            ipAddress,
            userAgent,
        });

        sendSecurityAlertEmail({
            to: user.email,
            username: user.username,
            subject: 'Admin password changed',
            title: 'Admin Password Changed',
            message: 'Your admin account password was updated and all other active sessions were signed out.',
            ipAddress,
            userAgent,
        });

        return res.json({
            success: true,
            accessToken: tokens.accessToken,
            message: 'Password updated and other sessions revoked.',
        });
    } catch (err) {
        console.error('Change password error:', err);
        return res.status(500).json({ message: 'Failed to update password.' });
    }
});

// ─── POST /api/auth/mfa/totp/setup ────────────────────────────
router.post('/mfa/totp/setup', requireAdmin, sensitiveAuthLimiter, async (req, res) => {
    try {
        const { user, schemaReady } = await fetchAdminByField('id', req.admin.id);
        if (!schemaReady) {
            return res.status(400).json({ message: 'Run supabase-admin-security.sql in Supabase before enabling 2FA.' });
        }
        if (!user) return res.status(404).json({ message: 'User not found.' });

        const secret = generateBase32Secret(20);
        const encrypted = encryptSecret(secret);
        const { error } = await supabase
            .from('admin_users')
            .update({ totp_temp_secret: encrypted })
            .eq('id', user.id);

        if (error) throw error;

        const otpauthUrl = buildOtpAuthUri({ secret, username: user.username });
        return res.json({ secret, otpauthUrl });
    } catch (err) {
        console.error('TOTP setup error:', err);
        return res.status(500).json({ message: 'Failed to initialize authenticator setup.' });
    }
});

// ─── POST /api/auth/mfa/totp/confirm ──────────────────────────
router.post('/mfa/totp/confirm', requireAdmin, sensitiveAuthLimiter, async (req, res) => {
    const { currentPassword, code } = req.body || {};
    const ipAddress = getClientIp(req);
    const userAgent = getUserAgent(req);

    if (!currentPassword || !code) {
        return res.status(400).json({ message: 'Current password and 6-digit authenticator code are required.' });
    }

    try {
        const { user, schemaReady } = await fetchAdminByField('id', req.admin.id);
        if (!schemaReady || !user) {
            return res.status(400).json({ message: 'Security schema not ready or user not found.' });
        }

        const pwdOk = await bcrypt.compare(currentPassword, user.password);
        if (!pwdOk) {
            return res.status(401).json({ message: 'Current password is incorrect.' });
        }

        const tempSecret = decryptSecret(user.totp_temp_secret);
        if (!tempSecret) {
            return res.status(400).json({ message: 'No pending authenticator setup found. Start setup again.' });
        }

        if (!verifyTotpToken(tempSecret, code)) {
            return res.status(400).json({ message: 'Invalid 6-digit authenticator code. Check your device clock and try again.' });
        }

        const recoveryCodes = generateRecoveryCodes(8);
        const hashedRecoveryCodes = await hashRecoveryCodes(recoveryCodes);

        const { error } = await supabase
            .from('admin_users')
            .update({
                totp_secret: user.totp_temp_secret,
                totp_temp_secret: null,
                mfa_enabled: true,
                mfa_type: 'totp',
                mfa_recovery_codes: hashedRecoveryCodes,
            })
            .eq('id', user.id);

        if (error) throw error;

        await recordAuditLog(supabase, {
            adminId: user.id,
            username: user.username,
            eventType: 'mfa_totp_enabled',
            success: true,
            ipAddress,
            userAgent,
        });

        sendSecurityAlertEmail({
            to: user.email,
            username: user.username,
            subject: 'Authenticator 2FA enabled',
            title: 'Two-Factor Authentication Enabled',
            message: 'Authenticator App (TOTP) 2FA was enabled on your admin account.',
            ipAddress,
            userAgent,
        });

        return res.json({
            success: true,
            mfaType: 'totp',
            recoveryCodes,
            message: 'Authenticator 2FA is now enabled. Save your backup recovery codes safely.',
        });
    } catch (err) {
        console.error('TOTP confirm error:', err);
        return res.status(500).json({ message: 'Failed to confirm authenticator 2FA.' });
    }
});

// ─── POST /api/auth/mfa/email/setup ───────────────────────────
router.post('/mfa/email/setup', requireAdmin, sensitiveAuthLimiter, async (req, res) => {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const currentPassword = String(req.body?.currentPassword || '');

    if (!currentPassword || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return res.status(400).json({ message: 'Valid email address and current password are required.' });
    }

    try {
        const { user, schemaReady } = await fetchAdminByField('id', req.admin.id);
        if (!schemaReady) {
            return res.status(400).json({ message: 'Run supabase-admin-security.sql in Supabase before enabling 2FA.' });
        }
        if (!user) return res.status(404).json({ message: 'User not found.' });

        const pwdOk = await bcrypt.compare(currentPassword, user.password);
        if (!pwdOk) return res.status(401).json({ message: 'Current password is incorrect.' });

        const otp = generateNumericOtp(6);
        const otpHash = await bcrypt.hash(otp, 10);
        const expiresAt = new Date(Date.now() + EMAIL_OTP_TTL_MS).toISOString();

        await supabase
            .from('admin_users')
            .update({
                pending_email: email,
                email_otp_hash: otpHash,
                email_otp_expires_at: expiresAt,
            })
            .eq('id', user.id);

        await sendAdminOtpEmail({ to: email, username: user.username, otp, expiresMinutes: 5 });

        return res.json({
            success: true,
            maskedEmail: maskEmail(email),
            message: `Verification code sent to ${maskEmail(email)}.`,
        });
    } catch (err) {
        console.error('Email MFA setup error:', err);
        return res.status(500).json({ message: err.message || 'Failed to send verification email.' });
    }
});

// ─── POST /api/auth/mfa/email/confirm ─────────────────────────
router.post('/mfa/email/confirm', requireAdmin, sensitiveAuthLimiter, async (req, res) => {
    const code = String(req.body?.code || '').trim();
    const ipAddress = getClientIp(req);
    const userAgent = getUserAgent(req);

    if (!code) {
        return res.status(400).json({ message: 'Verification code is required.' });
    }

    try {
        const { user, schemaReady } = await fetchAdminByField('id', req.admin.id);
        if (!schemaReady || !user || !user.pending_email) {
            return res.status(400).json({ message: 'No pending email verification found.' });
        }

        const notExpired = user.email_otp_expires_at && new Date(user.email_otp_expires_at).getTime() > Date.now();
        if (!notExpired || !user.email_otp_hash) {
            return res.status(400).json({ message: 'Verification code expired. Please request a new one.' });
        }

        const matched = await bcrypt.compare(code.replace(/\s+/g, ''), user.email_otp_hash);
        if (!matched) {
            return res.status(400).json({ message: 'Invalid verification code.' });
        }

        const recoveryCodes = generateRecoveryCodes(8);
        const hashedRecoveryCodes = await hashRecoveryCodes(recoveryCodes);

        const { error } = await supabase
            .from('admin_users')
            .update({
                email: user.pending_email,
                pending_email: null,
                email_otp_hash: null,
                email_otp_expires_at: null,
                mfa_enabled: true,
                mfa_type: 'email',
                mfa_recovery_codes: hashedRecoveryCodes,
            })
            .eq('id', user.id);

        if (error) throw error;

        await recordAuditLog(supabase, {
            adminId: user.id,
            username: user.username,
            eventType: 'mfa_email_enabled',
            success: true,
            ipAddress,
            userAgent,
        });

        sendSecurityAlertEmail({
            to: user.pending_email,
            username: user.username,
            subject: 'Email 2FA enabled',
            title: 'Email Two-Factor Authentication Enabled',
            message: 'Email one-time code 2FA was enabled on your admin account.',
            ipAddress,
            userAgent,
        });

        return res.json({
            success: true,
            mfaType: 'email',
            email: user.pending_email,
            recoveryCodes,
            message: 'Email OTP 2FA is now enabled. Save your backup recovery codes safely.',
        });
    } catch (err) {
        console.error('Email MFA confirm error:', err);
        return res.status(500).json({ message: 'Failed to enable Email 2FA.' });
    }
});

// ─── POST /api/auth/mfa/send-action-otp ───────────────────────
router.post('/mfa/send-action-otp', requireAdmin, sensitiveAuthLimiter, async (req, res) => {
    try {
        const { user, schemaReady } = await fetchAdminByField('id', req.admin.id);
        if (!schemaReady || !user || !user.email) {
            return res.status(400).json({ message: 'No verified email configured on this account.' });
        }
        const otp = generateNumericOtp(6);
        const otpHash = await bcrypt.hash(otp, 10);
        const expiresAt = new Date(Date.now() + EMAIL_OTP_TTL_MS).toISOString();
        await supabase
            .from('admin_users')
            .update({ email_otp_hash: otpHash, email_otp_expires_at: expiresAt })
            .eq('id', user.id);

        await sendAdminOtpEmail({ to: user.email, username: user.username, otp, expiresMinutes: 5 });
        return res.json({ success: true, maskedEmail: maskEmail(user.email) });
    } catch (err) {
        console.error('send-action-otp error:', err);
        return res.status(500).json({ message: 'Failed to send verification email.' });
    }
});

// ─── POST /api/auth/mfa/disable ───────────────────────────────
router.post('/mfa/disable', requireAdmin, sensitiveAuthLimiter, async (req, res) => {
    const { currentPassword, code } = req.body || {};
    const ipAddress = getClientIp(req);
    const userAgent = getUserAgent(req);

    if (!currentPassword) {
        return res.status(400).json({ message: 'Current password is required.' });
    }

    try {
        const { user, schemaReady } = await fetchAdminByField('id', req.admin.id);
        if (!schemaReady || !user) {
            return res.status(400).json({ message: 'Security schema not ready or user not found.' });
        }

        const pwdOk = await bcrypt.compare(currentPassword, user.password);
        if (!pwdOk) {
            return res.status(401).json({ message: 'Current password is incorrect.' });
        }

        if (user.mfa_enabled) {
            if (!code) {
                return res.status(400).json({ message: 'Enter your 2FA code or a recovery code to disable 2FA.' });
            }
            let verified = false;
            const { matched } = await consumeRecoveryCode(user.mfa_recovery_codes, code);
            if (matched) {
                verified = true;
            } else if (user.mfa_type === 'email' || challenge.mfaType === 'email') {
                const notExpired = user.email_otp_expires_at && new Date(user.email_otp_expires_at).getTime() > Date.now();
                if (notExpired && user.email_otp_hash) {
                    verified = await bcrypt.compare(String(code).trim(), user.email_otp_hash);
                }
            } else {
                const secret = decryptSecret(user.totp_secret);
                if (secret) verified = verifyTotpToken(secret, code);
            }

            if (!verified) {
                return res.status(401).json({ message: 'Invalid 2FA or recovery code.' });
            }
        }

        await supabase
            .from('admin_users')
            .update({
                mfa_enabled: false,
                totp_secret: null,
                totp_temp_secret: null,
                mfa_recovery_codes: [],
                email_otp_hash: null,
                email_otp_expires_at: null,
            })
            .eq('id', user.id);

        await recordAuditLog(supabase, {
            adminId: user.id,
            username: user.username,
            eventType: 'mfa_disabled',
            success: true,
            ipAddress,
            userAgent,
        });

        sendSecurityAlertEmail({
            to: user.email,
            username: user.username,
            subject: 'Two-factor authentication disabled',
            title: 'Two-Factor Authentication Disabled',
            message: 'Two-factor authentication (2FA) was disabled on your admin account.',
            ipAddress,
            userAgent,
        });

        return res.json({ success: true, message: 'Two-factor authentication has been disabled.' });
    } catch (err) {
        console.error('Disable MFA error:', err);
        return res.status(500).json({ message: 'Failed to disable 2FA.' });
    }
});

// ─── POST /api/auth/mfa/regenerate-recovery-codes ─────────────
router.post('/mfa/regenerate-recovery-codes', requireAdmin, sensitiveAuthLimiter, async (req, res) => {
    const { currentPassword } = req.body || {};
    const ipAddress = getClientIp(req);
    const userAgent = getUserAgent(req);

    if (!currentPassword) {
        return res.status(400).json({ message: 'Current password is required.' });
    }

    try {
        const { user, schemaReady } = await fetchAdminByField('id', req.admin.id);
        if (!schemaReady || !user || !user.mfa_enabled) {
            return res.status(400).json({ message: '2FA must be enabled before regenerating recovery codes.' });
        }

        const pwdOk = await bcrypt.compare(currentPassword, user.password);
        if (!pwdOk) {
            return res.status(401).json({ message: 'Current password is incorrect.' });
        }

        const recoveryCodes = generateRecoveryCodes(8);
        const hashedRecoveryCodes = await hashRecoveryCodes(recoveryCodes);

        await supabase
            .from('admin_users')
            .update({ mfa_recovery_codes: hashedRecoveryCodes })
            .eq('id', user.id);

        await recordAuditLog(supabase, {
            adminId: user.id,
            username: user.username,
            eventType: 'mfa_recovery_codes_regenerated',
            success: true,
            ipAddress,
            userAgent,
        });

        return res.json({ success: true, recoveryCodes });
    } catch (err) {
        console.error('Regenerate recovery codes error:', err);
        return res.status(500).json({ message: 'Failed to regenerate recovery codes.' });
    }
});

// ─── PUT /api/auth/security-email ─────────────────────────────
router.put('/security-email', requireAdmin, sensitiveAuthLimiter, async (req, res) => {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const currentPassword = String(req.body?.currentPassword || '');
    const ipAddress = getClientIp(req);
    const userAgent = getUserAgent(req);

    if (!currentPassword || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return res.status(400).json({ message: 'Valid email address and current password are required.' });
    }

    try {
        const { user, schemaReady } = await fetchAdminByField('id', req.admin.id);
        if (!schemaReady || !user) {
            return res.status(400).json({ message: 'Run supabase-admin-security.sql in Supabase first.' });
        }

        const pwdOk = await bcrypt.compare(currentPassword, user.password);
        if (!pwdOk) return res.status(401).json({ message: 'Current password is incorrect.' });

        const previousEmail = user.email || '';
        const { error: updErr } = await supabase.from('admin_users').update({ email }).eq('id', user.id);
        if (updErr) {
            if (String(updErr.code || '') === '23505') {
                return res.status(409).json({ message: 'That email address is already registered to another admin account.' });
            }
            throw updErr;
        }

        await recordAuditLog(supabase, {
            adminId: user.id,
            username: user.username,
            eventType: 'security_email_updated',
            success: true,
            ipAddress,
            userAgent,
            details: { email: maskEmail(email) },
        });

        sendSecurityAlertEmail({
            to: previousEmail ? [previousEmail, email] : email,
            username: user.username,
            subject: `Admin email updated for ${user.username}`,
            title: 'Admin Account & Security Email Updated',
            message: `${user.username} changed their registered login/OTP & alert email to ${email}.`,
            ipAddress,
            userAgent,
        });

        return res.json({ success: true, email });
    } catch (err) {
        console.error('Update security email error:', err);
        return res.status(500).json({ message: 'Failed to update security email.' });
    }
});

// ─── Helper: Safe Team Admin Directory Query ───────────────────
async function loadTeamAdminDirectory() {
    const { data, error } = await supabase
        .from('admin_users')
        .select('id, username, email, is_active, mfa_enabled, mfa_type, role, must_change_password, last_login_at, created_at')
        .order('id', { ascending: true });

    if (error && isMissingSchemaError(error)) {
        const core = await supabase
            .from('admin_users')
            .select('id, username, email, is_active, mfa_enabled, mfa_type, last_login_at, created_at')
            .order('id', { ascending: true });

        if (!core.error) {
            return (core.data || []).map((row) => ({
                ...row,
                role: 'super_admin',
                must_change_password: false,
            }));
        }

        const fallback = await supabase
            .from('admin_users')
            .select('id, username, email, created_at')
            .order('id', { ascending: true });
        if (fallback.error) throw fallback.error;
        return (fallback.data || []).map((row) => ({
            id: row.id,
            username: row.username,
            email: row.email || null,
            is_active: true,
            mfa_enabled: false,
            mfa_type: 'none',
            role: 'super_admin',
            must_change_password: false,
            last_login_at: null,
            created_at: row.created_at || null,
        }));
    }

    if (error) throw error;
    return (data || []).map((row) => ({
        ...row,
        role: row.role || 'super_admin',
        must_change_password: Boolean(row.must_change_password),
    }));
}

function buildTeamAlertEmailList(admins = []) {
    const out = [];

    for (const row of admins) {
        if (row?.is_active !== false && row?.email) {
            out.push(String(row.email).trim().toLowerCase());
        }
    }

    if (process.env.ADMIN_ALERT_EMAIL) {
        for (const item of String(process.env.ADMIN_ALERT_EMAIL).split(',')) {
            out.push(item);
        }
    }

    return Array.from(new Set(out.map((e) => String(e || '').trim().toLowerCase()).filter(Boolean)));
}

// ─── GET /api/auth/team-admins ─────────────────────────────────
router.get('/team-admins', requireAdmin, requireRole('super_admin', 'admin'), async (req, res) => {
    try {
        const admins = await loadTeamAdminDirectory();
        return res.json({
            admins,
            teamAlertEmails: buildTeamAlertEmailList(admins),
        });
    } catch (err) {
        console.error('Fetch team admins error:', err);
        return res.status(500).json({ message: 'Failed to load team admin accounts.' });
    }
});

// ─── POST /api/auth/team-admins/provision-defaults ─────────────
// Syncs active admin accounts in Supabase (enables Email OTP 2FA unless TOTP
// is active, clears lockouts) without overwriting passwords or emails.
router.post('/team-admins/provision-defaults', requireAdmin, requireRole('super_admin'), sensitiveAuthLimiter, async (req, res) => {
    const ipAddress = getClientIp(req);
    const userAgent = getUserAgent(req);

    try {
        const existingAdmins = await loadTeamAdminDirectory();
        const updated = [];

        for (const match of existingAdmins) {
            const keepTotp = match.mfa_enabled && match.mfa_type === 'totp';
            const { error: updErr } = await supabase
                .from('admin_users')
                .update({
                    is_active: true,
                    mfa_enabled: Boolean(match.email || keepTotp),
                    mfa_type: keepTotp ? 'totp' : 'email',
                    failed_attempts: 0,
                    locked_until: null,
                })
                .eq('id', match.id);
            if (updErr) throw updErr;
            updated.push(match.username);
        }

        const admins = await loadTeamAdminDirectory();

        await recordAuditLog(supabase, {
            adminId: req.admin.id,
            username: req.admin.username,
            eventType: 'team_admins_provisioned',
            success: true,
            ipAddress,
            userAgent,
            details: { updated },
        });

        return res.json({
            success: true,
            updated,
            admins,
            teamAlertEmails: buildTeamAlertEmailList(admins),
        });
    } catch (err) {
        console.error('Sync team admins error:', err);
        return res.status(500).json({ message: 'Failed to sync team admin accounts.' });
    }
});

// ─── POST /api/auth/team-admins/reset-default ─────────────────
// Unlocks a team admin account, sets a fresh cryptographically random internal
// secret (or configured DEFAULT_TEAM_PASSWORD env), requires password change,
// and emails a 6-digit Password Setup OTP to the user's registered email.
router.post('/team-admins/reset-default', requireAdmin, requireRole('super_admin'), sensitiveAuthLimiter, async (req, res) => {
    const requested = String(req.body?.username || '').trim();
    if (!requested) {
        return res.status(400).json({ message: 'Valid admin username is required.' });
    }

    const ipAddress = getClientIp(req);
    const userAgent = getUserAgent(req);

    try {
        const { user } = await fetchAdminByIdentifier(requested);
        if (!user) {
            return res.status(404).json({ message: 'Admin user not found.' });
        }
        if (!user.email) {
            return res.status(400).json({ message: 'User does not have a registered email address.' });
        }

        const secretSeed = process.env.DEFAULT_TEAM_PASSWORD || crypto.randomBytes(32).toString('hex');
        const hashed = await bcrypt.hash(secretSeed, 12);
        const otp = generateNumericOtp(6);
        const otpHash = await bcrypt.hash(otp, 10);
        const otpExpiresAt = new Date(Date.now() + RESET_OTP_TTL_MS).toISOString();
        const keepTotp = user.mfa_enabled && user.mfa_type === 'totp';

        const baseUpdate = {
            password: hashed,
            is_active: true,
            mfa_enabled: true,
            mfa_type: keepTotp ? 'totp' : 'email',
            failed_attempts: 0,
            locked_until: null,
            email_otp_hash: otpHash,
            email_otp_expires_at: otpExpiresAt,
            token_version: (user.token_version ?? 1) + 1,
        };
        let { error: updErr } = await supabase
            .from('admin_users')
            .update({ ...baseUpdate, must_change_password: true })
            .eq('id', user.id);
        if (updErr && isMissingSchemaError(updErr)) {
            const retry = await supabase.from('admin_users').update(baseUpdate).eq('id', user.id);
            updErr = retry.error;
        }
        if (updErr) throw updErr;

        await sendAdminOtpEmail({
            to: user.email,
            username: user.username,
            otp,
            expiresMinutes: 10,
            purpose: 'reset',
        });

        const admins = await loadTeamAdminDirectory();

        await recordAuditLog(supabase, {
            adminId: req.admin.id,
            username: req.admin.username,
            eventType: 'team_admin_password_reset_default',
            success: true,
            ipAddress,
            userAgent,
            details: { targetUser: user.username },
        });

        const alertRecipients = await collectAllLockoutRecipients(user.email);
        sendSecurityAlertEmail({
            to: alertRecipients,
            username: user.username,
            subject: `Account unlocked & password reset OTP sent for ${user.username}`,
            title: 'Admin Account Unlocked & Reset Initiated',
            message: `${user.username}'s account was unlocked by ${req.admin.username} and a 6-digit password setup OTP was sent to ${maskEmail(user.email)}.`,
            ipAddress,
            userAgent,
        });

        return res.json({
            success: true,
            username: user.username,
            email: user.email,
            admins,
        });
    } catch (err) {
        console.error('Reset team admin error:', err);
        return res.status(500).json({ message: 'Failed to unlock and issue reset OTP.' });
    }
});

// ─── PATCH /api/auth/team-admins/email ────────────────────────
router.patch('/team-admins/email', requireAdmin, requireRole('super_admin'), sensitiveAuthLimiter, async (req, res) => {
    const requestedUsername = String(req.body?.username || '').trim();
    const nextEmail = String(req.body?.email || '').trim().toLowerCase();

    if (!requestedUsername || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(nextEmail)) {
        return res.status(400).json({ message: 'Valid username and email address are required.' });
    }

    const ipAddress = getClientIp(req);
    const userAgent = getUserAgent(req);

    try {
        const { user } = await fetchAdminByIdentifier(requestedUsername);
        if (!user) {
            return res.status(404).json({ message: 'Admin user not found.' });
        }

        const previousEmail = user.email || '';
        const { error: updErr } = await supabase
            .from('admin_users')
            .update({ email: nextEmail })
            .eq('id', user.id);

        if (updErr) {
            if (String(updErr.code || '') === '23505') {
                return res.status(409).json({ message: 'That email address is already assigned to another admin.' });
            }
            throw updErr;
        }

        const admins = await loadTeamAdminDirectory();
        const teamAlertEmails = buildTeamAlertEmailList(admins);

        await recordAuditLog(supabase, {
            adminId: req.admin.id,
            username: req.admin.username,
            eventType: 'team_admin_email_updated',
            success: true,
            ipAddress,
            userAgent,
            details: { targetUser: user.username, email: maskEmail(nextEmail) },
        });

        sendSecurityAlertEmail({
            to: previousEmail ? [previousEmail, nextEmail] : nextEmail,
            username: user.username,
            subject: `Admin email updated for ${user.username}`,
            title: 'Admin Email Address Changed',
            message: `${user.username}'s registered email was updated from ${previousEmail || 'unset'} to ${nextEmail} by ${req.admin.username}.`,
            ipAddress,
            userAgent,
        });

        return res.json({
            success: true,
            username: user.username,
            email: nextEmail,
            admins,
            teamAlertEmails,
        });
    } catch (err) {
        console.error('Update team admin email error:', err);
        return res.status(500).json({ message: 'Failed to update admin email address.' });
    }
});

// ─── PATCH /api/auth/team-admins/role ─────────────────────────
router.patch('/team-admins/role', requireAdmin, requireRole('super_admin'), sensitiveAuthLimiter, async (req, res) => {
    const requestedUsername = String(req.body?.username || '').trim();
    const nextRole = String(req.body?.role || '').trim().toLowerCase();
    const ALLOWED_ROLES = new Set(['super_admin', 'admin', 'editor']);

    if (!requestedUsername || !ALLOWED_ROLES.has(nextRole)) {
        return res.status(400).json({ message: 'Valid username and role (super_admin, admin, or editor) are required.' });
    }
    if (requestedUsername.toLowerCase() === String(req.admin.username || '').toLowerCase() && nextRole !== 'super_admin') {
        return res.status(400).json({ message: 'You cannot demote your own active super_admin account.' });
    }

    const ipAddress = getClientIp(req);
    const userAgent = getUserAgent(req);

    try {
        const { user } = await fetchAdminByIdentifier(requestedUsername);
        if (!user) {
            return res.status(404).json({ message: 'Admin user not found.' });
        }

        const { error: updErr } = await supabase
            .from('admin_users')
            .update({ role: nextRole, token_version: (user.token_version ?? 1) + 1 })
            .eq('id', user.id);

        if (updErr) {
            if (isMissingSchemaError(updErr)) {
                return res.status(400).json({ message: 'Run the updated supabase-admin-security.sql to enable RBAC roles.' });
            }
            throw updErr;
        }

        const admins = await loadTeamAdminDirectory();
        await recordAuditLog(supabase, {
            adminId: req.admin.id,
            username: req.admin.username,
            eventType: 'team_admin_role_updated',
            success: true,
            ipAddress,
            userAgent,
            details: { targetUser: user.username, role: nextRole },
        });

        return res.json({ success: true, username: user.username, role: nextRole, admins });
    } catch (err) {
        console.error('Update team admin role error:', err);
        return res.status(500).json({ message: 'Failed to update admin role.' });
    }
});

// ─── GET /api/auth/waf-events ─────────────────────────────────
router.get('/waf-events', requireAdmin, requireRole('super_admin', 'admin'), (req, res) => {
    return res.json({
        events: getRecentWafEvents(50),
    });
});

// ─── GET /api/auth/audit-logs ─────────────────────────────────
router.get('/audit-logs', requireAdmin, requireRole('super_admin', 'admin'), async (req, res) => {
    try {
        const { data, error } = await supabase
            .from('admin_audit_logs')
            .select('id, username, event_type, success, ip_address, user_agent, details, created_at')
            .order('created_at', { ascending: false })
            .limit(50);

        if (error) {
            if (isMissingSchemaError(error)) {
                return res.json({ logs: [], schemaReady: false });
            }
            throw error;
        }

        return res.json({ logs: data || [], schemaReady: true });
    } catch (err) {
        console.error('Fetch audit logs error:', err);
        return res.status(500).json({ message: 'Failed to load audit logs.' });
    }
});

module.exports = router;

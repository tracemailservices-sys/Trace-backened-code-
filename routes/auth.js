const express = require('express');
const router = express.Router();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const supabase = require('../db');
const requireAdmin = require('../middleware/requireAdmin');
const adminIpAllowlist = require('../middleware/ipAllowlist');
const { createRateLimiter } = require('../middleware/rateLimiter');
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
const { sendAdminOtpEmail, sendSecurityAlertEmail } = require('../utils/mailer');

// Constant dummy hash used to equalize response timing when username is not found
const DUMMY_BCRYPT_HASH = '$2b$12$C6UzMDM.H6dfI/f/IKcEeO9aQvW7r4V2fF0M2fY1kY6Q8k3sG5e6W';

const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_BASE_MS = 15 * 60 * 1000;
const LOCKOUT_EXTENDED_MS = 30 * 60 * 1000;
const EMAIL_OTP_TTL_MS = 5 * 60 * 1000;

const EXTENDED_USER_SELECT = [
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

const loginLimiter = createRateLimiter({
    windowMs: 15 * 60 * 1000,
    max: 8,
    keyPrefix: 'admin-login',
    message: 'Too many login attempts from this IP. Please wait and try again.',
});

const mfaLimiter = createRateLimiter({
    windowMs: 10 * 60 * 1000,
    max: 10,
    keyPrefix: 'admin-mfa',
    message: 'Too many verification attempts. Please wait and try again.',
});

const sensitiveAuthLimiter = createRateLimiter({
    windowMs: 15 * 60 * 1000,
    max: 15,
    keyPrefix: 'admin-sensitive',
    message: 'Too many security requests. Please wait a few minutes.',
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
        const fallback = await supabase
            .from('admin_users')
            .select('id, username, password')
            .eq(field, value)
            .single();
        return { user: fallback.data, error: fallback.error, schemaReady: false };
    }

    return { user: data, error, schemaReady: true };
}

function issueSessionTokens(user) {
    const tv = user.token_version ?? 1;
    const accessToken = jwt.sign(
        { id: user.id, username: user.username, tv, type: 'access' },
        getJwtSecret(),
        { expiresIn: ACCESS_TTL }
    );
    const refreshToken = jwt.sign(
        { id: user.id, username: user.username, tv, type: 'refresh' },
        getRefreshSecret(),
        { expiresIn: REFRESH_TTL }
    );
    return { accessToken, refreshToken };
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
        lockMs = nextAttempts >= 10 ? LOCKOUT_EXTENDED_MS : LOCKOUT_BASE_MS;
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
        sendSecurityAlertEmail({
            to: user.email,
            username: user.username,
            subject: 'Admin account temporarily locked',
            title: 'Admin Account Temporarily Locked',
            message: `Your admin account was temporarily locked for ${Math.round(lockMs / 60000)} minutes after ${nextAttempts} failed verification attempts.`,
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
        mfaEnabled: Boolean(user.mfa_enabled),
        mfaType: user.mfa_type || 'totp',
        schemaReady,
    });
}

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
        const { user, error, schemaReady } = await fetchAdminByField('username', username);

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
                const mins = Math.max(1, Math.ceil(lockRemainingMs / 60000));
                res.setHeader('Retry-After', String(retryAfterSeconds));
                await recordAuditLog(supabase, {
                    adminId: user.id,
                    username: user.username,
                    eventType: 'login_blocked_locked',
                    success: false,
                    ipAddress,
                    userAgent,
                });
                return res.status(423).json({
                    message: `Account temporarily locked due to multiple failed attempts. Try again in ${mins} minute(s).`,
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
                const mins = Math.max(1, Math.ceil(outcome.retryAfterSeconds / 60));
                return res.status(423).json({
                    message: `Too many failed attempts. Account locked for ${mins} minute(s).`,
                    retryAfterSeconds: outcome.retryAfterSeconds,
                });
            }
            return res.status(401).json({ message: 'Invalid username or password.' });
        }

        // Password verified — check if 2FA is enabled
        if (schemaReady && user.mfa_enabled) {
            const mfaType = user.mfa_type === 'email' ? 'email' : 'totp';
            const mfaToken = jwt.sign(
                {
                    id: user.id,
                    username: user.username,
                    tv: user.token_version ?? 1,
                    mfaType,
                    purpose: 'mfa_challenge',
                },
                getJwtSecret(),
                { expiresIn: '5m' }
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
        challenge = jwt.verify(mfaToken, getJwtSecret());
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
        } else if (user.mfa_type === 'email') {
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
        const challenge = jwt.verify(mfaToken, getJwtSecret());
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
        decoded = jwt.verify(refreshToken, getRefreshSecret());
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
        return res.json({ success: true, accessToken: tokens.accessToken, username: user.username });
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
            const decoded = jwt.verify(refreshToken, getRefreshSecret(), { ignoreExpiration: true });
            adminId = decoded?.id || null;
            username = decoded?.username || null;
        } catch {
            // Ignore malformed cookie during logout
        }
    } else if (bearerToken) {
        try {
            const decoded = jwt.verify(bearerToken, getJwtSecret(), { ignoreExpiration: true });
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

// ─── POST /api/auth/change-password ──────────────────────────
router.post('/change-password', requireAdmin, sensitiveAuthLimiter, async (req, res) => {
    const { currentPassword, newPassword } = req.body || {};
    const ipAddress = getClientIp(req);
    const userAgent = getUserAgent(req);

    if (!currentPassword || !newPassword) {
        return res.status(400).json({ message: 'currentPassword and newPassword are required.' });
    }

    try {
        const { user, error, schemaReady } = await fetchAdminByField('id', req.admin.id);
        if (error || !user) {
            return res.status(404).json({ message: 'User not found.' });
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

        const samePassword = await bcrypt.compare(newPassword, user.password);
        if (samePassword) {
            return res.status(400).json({ message: 'New password must be different from your current password.' });
        }

        const hashed = await bcrypt.hash(newPassword, 12);
        const nextTv = (user.token_version ?? 1) + 1;
        const updates = schemaReady ? { password: hashed, token_version: nextTv } : { password: hashed };

        const { error: updateErr } = await supabase
            .from('admin_users')
            .update(updates)
            .eq('id', user.id);

        if (updateErr) throw updateErr;

        // Re-issue cookies with updated token_version so current browser stays signed in
        const updatedUser = { ...user, token_version: nextTv };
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
            } else if (user.mfa_type === 'email') {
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

        await supabase.from('admin_users').update({ email }).eq('id', user.id);

        await recordAuditLog(supabase, {
            adminId: user.id,
            username: user.username,
            eventType: 'security_email_updated',
            success: true,
            ipAddress,
            userAgent,
            details: { email: maskEmail(email) },
        });

        return res.json({ success: true, email });
    } catch (err) {
        console.error('Update security email error:', err);
        return res.status(500).json({ message: 'Failed to update security email.' });
    }
});

// ─── GET /api/auth/audit-logs ─────────────────────────────────
router.get('/audit-logs', requireAdmin, async (req, res) => {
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

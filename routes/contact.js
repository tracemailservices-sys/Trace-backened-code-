const express = require('express');
const router = express.Router();
const nodemailer = require('nodemailer');
const { Resend } = require('resend');
const multer = require('multer');
const { v4: uuidv4 } = require('uuid');
const dns = require('dns');
const net = require('net');
const path = require('path');
const supabase = require('../db');
const requireAdmin = require('../middleware/requireAdmin');
const { createRateLimiter } = require('../middleware/rateLimiter');
const { wafInspectBody } = require('../middleware/waf');
const { verifyTurnstileToken, getClientIp } = require('../utils/adminSecurity');
const { validatePublicForm, validateUploadedFileMagicBytes } = require('../utils/validation');

const publicFormLimiter = createRateLimiter({
    windowMs: 15 * 60 * 1000,
    max: 5,
    keyPrefix: 'public-contact',
    message: 'Too many submissions from this IP. Please wait 15 minutes and try again.',
});

const ALLOWED_RESUME_EXTS = new Set(['.pdf', '.doc', '.docx']);
const ALLOWED_RESUME_MIMES = new Set([
    'application/pdf',
    'application/msword',
    'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
]);

const upload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: 5 * 1024 * 1024 },
    fileFilter: (req, file, cb) => {
        const ext = path.extname(file.originalname || '').toLowerCase();
        if (ALLOWED_RESUME_EXTS.has(ext) && ALLOWED_RESUME_MIMES.has(file.mimetype)) {
            return cb(null, true);
        }
        cb(new Error('Only PDF, DOC, and DOCX resume files (max 5 MB) are allowed.'));
    },
});
const RESUME_BUCKET = 'resumes';

const RESEND_KEY = process.env.RESEND_API_KEY;
const resendClient = RESEND_KEY ? new Resend(RESEND_KEY) : null;

// ─── Helper to parse email recipients from environment ────────
const parseRecipientEnv = (raw) =>
    String(raw || '').split(',').map((email) => email.trim()).filter(Boolean);

const getContactRecipients = () => {
    const list = parseRecipientEnv(process.env.CONTACT_TO_EMAIL);
    return list.length ? list : parseRecipientEnv(process.env.EMAIL_USER);
};

const getCareerRecipients = () => {
    const list = parseRecipientEnv(process.env.CAREER_TO_EMAIL);
    return list.length ? list : parseRecipientEnv(process.env.EMAIL_USER);
};

const getCertificateRecipients = () => {
    const list = parseRecipientEnv(process.env.CERTIFICATE_TO_EMAIL);
    if (list.length) return list;
    const fallback = parseRecipientEnv(process.env.CONTACT_TO_EMAIL);
    return fallback.length ? fallback : parseRecipientEnv(process.env.EMAIL_USER);
};

// ─── Nodemailer Transporter Factory (Fallback) ──────────────────
const createTransporter = (overridePort = null, overrideSecure = null) => {
    const host = process.env.EMAIL_HOST || 'smtp.gmail.com';
    const port = overridePort || parseInt(process.env.EMAIL_PORT, 10) || 587;
    
    let secure = port === 465;
    if (overrideSecure !== null) {
        secure = overrideSecure;
    } else if (process.env.EMAIL_SECURE !== undefined) {
        secure = process.env.EMAIL_SECURE === 'true';
    }

    const emailUser = process.env.EMAIL_USER || '';
    const emailPass = process.env.EMAIL_PASS ? process.env.EMAIL_PASS.replace(/\s+/g, '') : '';

    return nodemailer.createTransport({
        host,
        port,
        secure,
        lookup: (hostname, options, callback) => {
            dns.lookup(hostname, { family: 4 }, callback);
        },
        auth: {
            user: emailUser,
            pass: emailPass,
        },
        tls: {
            rejectUnauthorized: true
        },
        connectionTimeout: 15000,
        greetingTimeout: 10000,
        socketTimeout: 20000
    });
};

const sendMailWithFallback = async (mailOptions) => {
    try {
        const primaryTransporter = createTransporter();
        return await primaryTransporter.sendMail(mailOptions);
    } catch (primaryErr) {
        console.warn('Primary SMTP transport failed, trying fallback port...', primaryErr.message);
        const currentPort = parseInt(process.env.EMAIL_PORT, 10) || 587;
        const fallbackPort = currentPort === 465 ? 587 : 465;
        const fallbackSecure = fallbackPort === 465;

        const fallbackTransporter = createTransporter(fallbackPort, fallbackSecure);
        return await fallbackTransporter.sendMail(mailOptions);
    }
};

const extractSenderName = (fromHeader) => {
    const match = String(fromHeader || '').match(/^"([^"]+)"/);
    return match ? match[1] : 'Trace Network & Engineering';
};

// ─── Gmail Apps Script HTTPS Webhook (Port 443) ───────────────
const sendViaGmailWebhook = async (mailOptions) => {
    const webhookUrl = process.env.GMAIL_WEBHOOK_URL;
    if (!webhookUrl) return null;

    const payload = {
        secret: process.env.GMAIL_WEBHOOK_SECRET || '',
        to: mailOptions.to,
        replyTo: mailOptions.replyTo || mailOptions.reply_to || undefined,
        senderName: extractSenderName(mailOptions.from),
        subject: mailOptions.subject,
        html: mailOptions.html,
    };

    if (mailOptions.attachments && mailOptions.attachments.length > 0) {
        payload.attachments = mailOptions.attachments.map(att => ({
            filename: att.filename,
            mimeType: att.contentType || 'application/octet-stream',
            content: Buffer.isBuffer(att.content) ? att.content.toString('base64') : att.content,
        }));
    }

    const response = await fetch(webhookUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        redirect: 'follow',
        signal: AbortSignal.timeout(20000),
    });

    if (!response.ok) {
        throw new Error(`Gmail webhook HTTP ${response.status}`);
    }

    const result = await response.json();
    if (!result?.ok) {
        throw new Error(result?.error || 'Gmail webhook returned failure');
    }

    console.log('Email sent successfully via Gmail HTTPS webhook');
    return result;
};

// ─── Smart Mailer (Gmail HTTPS Webhook -> Resend API -> Nodemailer SMTP) ──
const sendMailSmart = async (mailOptions) => {
    if (process.env.GMAIL_WEBHOOK_URL) {
        try {
            return await sendViaGmailWebhook(mailOptions);
        } catch (webhookErr) {
            console.warn('Gmail HTTPS webhook failed, trying next transport...', webhookErr.message);
        }
    }

    if (resendClient) {
        try {
            let toList = Array.isArray(mailOptions.to) ? mailOptions.to : [mailOptions.to];
            const senderHeader = process.env.RESEND_FROM || 'Trace Network <onboarding@resend.dev>';
            
            const payload = {
                from: senderHeader,
                to: toList,
                replyTo: mailOptions.replyTo || mailOptions.reply_to || undefined,
                subject: mailOptions.subject,
                html: mailOptions.html,
            };

            if (mailOptions.attachments && mailOptions.attachments.length > 0) {
                payload.attachments = mailOptions.attachments.map(att => ({
                    filename: att.filename,
                    content: Buffer.isBuffer(att.content) ? att.content.toString('base64') : att.content
                }));
            }

            const resendResult = await resendClient.emails.send(payload);

            if (!resendResult.error) {
                console.log('Email sent successfully via Resend HTTPS API:', resendResult.data.id);
                return resendResult.data;
            }

            console.warn('Resend returned error, attempting Nodemailer fallback...', resendResult.error);
        } catch (resendErr) {
            console.warn('Resend API exception, falling back to Nodemailer SMTP:', resendErr.message);
        }
    }

    // Fallback to SMTP
    return await sendMailWithFallback(mailOptions);
};

const getSenderEmail = () => process.env.EMAIL_USER || 'onboarding@resend.dev';

// ─── Upload resume to Supabase Storage ───────────────────────
async function uploadResume(file, verifiedExt) {
    if (!file || !file.buffer) return null;
    const ext = verifiedExt || 'pdf';
    const path = `${uuidv4()}.${ext}`;

    const { error } = await supabase.storage
        .from(RESUME_BUCKET)
        .upload(path, file.buffer, {
            contentType: file.mimetype,
            upsert: false,
        });

    if (error) {
        console.error('Resume upload error:', error.message);
        return null; // non-fatal — email still sends
    }

    const { data } = supabase.storage.from(RESUME_BUCKET).getPublicUrl(path);
    return data.publicUrl;
}

// ─── GET /api/contact/test-network  (Raw TCP Diagnostic - Admin Only) ────
router.get('/test-network', requireAdmin, async (req, res) => {
    const testPort = (host, port) => new Promise((resolve) => {
        const socket = net.connect({ host, port, timeout: 5000 }, () => {
            socket.destroy();
            resolve({ host, port, status: 'OPEN / CONNECTED' });
        });
        socket.on('error', (err) => {
            resolve({ host, port, status: 'FAILED', error: err.message, code: err.code });
        });
        socket.on('timeout', () => {
            socket.destroy();
            resolve({ host, port, status: 'TIMEOUT' });
        });
    });

    const results = await Promise.all([
        testPort('smtp.gmail.com', 465),
        testPort('smtp.gmail.com', 587),
        testPort('smtp.gmail.com', 25),
        testPort('smtp.gmail.com', 2525),
    ]);

    res.json({ success: true, results, resendConfigured: Boolean(RESEND_KEY) });
});

// ─── GET /api/contact/verify-smtp  (Diagnostic route - Admin Only) ──
router.get('/verify-smtp', requireAdmin, async (req, res) => {
    try {
        let resendStatus = 'Not Configured';
        let resendTestResult = null;

        if (resendClient) {
            try {
                const testResult = await resendClient.emails.send({
                    from: process.env.RESEND_FROM || 'Trace Network <onboarding@resend.dev>',
                    to: [getSenderEmail()],
                    subject: 'Verify Resend API Status',
                    html: '<p>Resend API is active and working!</p>'
                });
                if (!testResult.error) {
                    resendStatus = 'OPERATIONAL (HTTPS Port 443)';
                    resendTestResult = testResult.data;
                } else {
                    resendStatus = 'Error: ' + testResult.error.message;
                }
            } catch (rErr) {
                resendStatus = 'Exception: ' + rErr.message;
            }
        }

        res.json({
            success: true,
            status: 'Email Delivery Engine Ready',
            resendEngine: resendStatus,
            resendData: resendTestResult,
            config: {
                gmailWebhookConfigured: Boolean(process.env.GMAIL_WEBHOOK_URL),
                resendConfigured: Boolean(RESEND_KEY),
                emailUserConfigured: Boolean(process.env.EMAIL_USER),
                emailPassConfigured: Boolean(process.env.EMAIL_PASS)
            }
        });
    } catch (err) {
        console.error('Email engine verification failed:', err);
        res.status(500).json({
            success: false,
            status: 'Engine Verification Failed',
            message: 'Unable to verify email delivery engine.'
        });
    }
});

// ─── Branded Email Template & Sanitization Helpers ────────────
const escapeHtml = (value) => String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');

const sanitizeHeaderText = (value, fallback = 'Trace Visitor') => {
    const cleaned = String(value ?? '').replace(/[\r\n"]+/g, ' ').trim();
    return cleaned || fallback;
};

const formatMultilineHtml = (value) => escapeHtml(value).replace(/\r?\n/g, '<br>');

const formatTimestampIST = () => {
    try {
        return new Date().toLocaleString('en-IN', {
            timeZone: 'Asia/Kolkata',
            dateStyle: 'medium',
            timeStyle: 'short',
        }) + ' IST';
    } catch (_) {
        return new Date().toISOString();
    }
};

const safeHref = (url) => {
    const raw = String(url ?? '').trim();
    if (/^https?:\/\//i.test(raw)) return escapeHtml(raw);
    return null;
};

const buildDetailRows = (rows) => rows
    .filter((row) => row && row.value !== undefined && row.value !== null && String(row.value).trim() !== '')
    .map(({ label, value, href, badge }) => {
        const display = escapeHtml(value);
        let cellHtml = display;
        if (href) {
            cellHtml = `<a href="${escapeHtml(href)}" style="color:#ea580c;text-decoration:none;font-weight:600;">${display}</a>`;
        } else if (badge) {
            cellHtml = `<span style="display:inline-block;padding:3px 10px;border-radius:999px;background:#fff7ed;color:#c2410c;border:1px solid #fed7aa;font-size:12px;font-weight:600;">${display}</span>`;
        }
        return `
            <tr>
                <td style="padding:10px 14px;width:34%;color:#64748b;font-size:13px;font-weight:600;vertical-align:top;border-bottom:1px solid #e2e8f0;">${escapeHtml(label)}</td>
                <td style="padding:10px 14px;color:#0f172a;font-size:14px;vertical-align:top;border-bottom:1px solid #e2e8f0;word-break:break-word;">${cellHtml}</td>
            </tr>`;
    })
    .join('');

const buildEmailLayout = ({
    badge = 'NOTIFICATION',
    title,
    subtitle = '',
    greeting = '',
    intro = '',
    details = [],
    messageLabel = '',
    messageHtml = '',
    cta = null,
    secondaryNote = '',
    signatureTeam = 'Trace Network & Engineering Team',
    isAdmin = false,
}) => {
    const detailsSection = details.length > 0 ? `
        <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin:20px 0;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;border-collapse:separate;overflow:hidden;">
            <tbody>
                ${buildDetailRows(details)}
            </tbody>
        </table>` : '';

    const messageSection = messageHtml ? `
        <div style="margin:20px 0;">
            ${messageLabel ? `<div style="font-size:12px;font-weight:700;letter-spacing:0.06em;text-transform:uppercase;color:#64748b;margin-bottom:8px;">${escapeHtml(messageLabel)}</div>` : ''}
            <div style="padding:14px 16px;background:#f8fafc;border-left:4px solid #ff7a00;border-radius:0 8px 8px 0;color:#1e293b;font-size:14px;line-height:1.65;">
                ${messageHtml}
            </div>
        </div>` : '';

    const ctaHref = cta?.url ? (cta.url.startsWith('mailto:') ? escapeHtml(cta.url) : safeHref(cta.url)) : null;
    const ctaSection = cta && ctaHref ? `
        <div style="margin:24px 0 8px;">
            <a href="${ctaHref}" style="display:inline-block;padding:12px 22px;background:#ff7a00;color:#ffffff;text-decoration:none;font-size:14px;font-weight:600;border-radius:6px;">
                ${escapeHtml(cta.label)}
            </a>
        </div>` : '';

    const signatureSection = !isAdmin ? `
        <div style="margin-top:24px;padding-top:18px;border-top:1px solid #e2e8f0;color:#334155;font-size:14px;line-height:1.6;">
            <p style="margin:0 0 4px;">Best regards,</p>
            <p style="margin:0;font-weight:700;color:#0f172a;">${escapeHtml(signatureTeam)}</p>
            <p style="margin:2px 0 0;font-size:13px;color:#64748b;">Trace Network &amp; Engineering Pvt Ltd · <a href="https://tracenetwork.in" style="color:#ea580c;text-decoration:none;">tracenetwork.in</a></p>
        </div>` : '';

    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>${escapeHtml(title)}</title>
</head>
<body style="margin:0;padding:0;background-color:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#0f172a;">
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background-color:#f1f5f9;padding:28px 14px;">
        <tr>
            <td align="center">
                <table role="presentation" width="600" cellpadding="0" cellspacing="0" style="max-width:600px;width:100%;background-color:#ffffff;border-radius:12px;border:1px solid #e2e8f0;overflow:hidden;">
                    <tr>
                        <td style="background-color:#0f172a;padding:24px 28px;border-bottom:4px solid #ff7a00;">
                            <div style="font-size:11px;font-weight:700;letter-spacing:0.12em;text-transform:uppercase;color:#ff7a00;margin-bottom:6px;">
                                Trace Network &amp; Engineering
                            </div>
                            <div style="display:inline-block;padding:3px 10px;border-radius:4px;background:rgba(255,122,0,0.16);color:#fdba74;font-size:11px;font-weight:700;letter-spacing:0.08em;text-transform:uppercase;margin-bottom:10px;">
                                ${escapeHtml(badge)}
                            </div>
                            <h1 style="margin:0;font-size:20px;line-height:1.35;font-weight:700;color:#ffffff;">${escapeHtml(title)}</h1>
                            ${subtitle ? `<p style="margin:6px 0 0;font-size:13px;color:#94a3b8;">${escapeHtml(subtitle)}</p>` : ''}
                        </td>
                    </tr>
                    <tr>
                        <td style="padding:28px;">
                            ${greeting ? `<p style="margin:0 0 12px;font-size:15px;font-weight:600;color:#0f172a;">${escapeHtml(greeting)}</p>` : ''}
                            ${intro ? `<p style="margin:0 0 16px;font-size:14px;line-height:1.65;color:#334155;">${escapeHtml(intro)}</p>` : ''}
                            ${detailsSection}
                            ${messageSection}
                            ${ctaSection}
                            ${secondaryNote ? `<p style="margin:16px 0 0;font-size:12px;line-height:1.5;color:#64748b;">${escapeHtml(secondaryNote)}</p>` : ''}
                            ${signatureSection}
                        </td>
                    </tr>
                    <tr>
                        <td style="background-color:#f8fafc;padding:16px 28px;border-top:1px solid #e2e8f0;text-align:center;font-size:12px;color:#64748b;line-height:1.5;">
                            <div>Trace Network &amp; Engineering Pvt Ltd · <a href="https://tracenetwork.in" style="color:#ea580c;text-decoration:none;">https://tracenetwork.in</a></div>
                            <div style="margin-top:4px;color:#94a3b8;">Sent on ${escapeHtml(formatTimestampIST())}</div>
                        </td>
                    </tr>
                </table>
            </td>
        </tr>
    </table>
</body>
</html>`;
};

// ─── GET /api/contact/check-config  (Diagnostic - Admin Only) ────
router.get('/check-config', requireAdmin, async (req, res) => {
    try {
        res.json({
            success: true,
            config: {
                contactRecipients: getContactRecipients(),
                careerRecipients: getCareerRecipients(),
                certificateRecipients: getCertificateRecipients(),
                senderEmail: getSenderEmail(),
                envVars: {
                    CONTACT_TO_EMAIL: process.env.CONTACT_TO_EMAIL || 'NOT SET',
                    CAREER_TO_EMAIL: process.env.CAREER_TO_EMAIL || 'NOT SET',
                    CERTIFICATE_TO_EMAIL: process.env.CERTIFICATE_TO_EMAIL || 'NOT SET',
                    EMAIL_USER: process.env.EMAIL_USER ? 'SET' : 'NOT SET',
                    EMAIL_PASS: process.env.EMAIL_PASS ? 'SET' : 'NOT SET',
                    GMAIL_WEBHOOK_URL: process.env.GMAIL_WEBHOOK_URL ? 'SET' : 'NOT SET',
                    GMAIL_WEBHOOK_SECRET: process.env.GMAIL_WEBHOOK_SECRET ? 'SET' : 'NOT SET',
                    RESEND_API_KEY: process.env.RESEND_API_KEY ? 'SET' : 'NOT SET',
                }
            }
        });
    } catch (error) {
        console.error('check-config error:', error);
        res.status(500).json({ success: false, message: 'Unable to check configuration.' });
    }
});

// ─── POST /api/contact/send  (General contact form) ──────────
router.post('/send', publicFormLimiter, async (req, res) => {
    try {
        const captchaCheck = await verifyTurnstileToken(req.body?.turnstileToken, getClientIp(req));
        if (!captchaCheck.success) {
            return res.status(400).json({ success: false, message: captchaCheck.message });
        }

        const validation = validatePublicForm('send', req.body);
        if (!validation.valid) {
            return res.status(400).json({
                success: false,
                message: validation.message,
                errors: validation.errors,
            });
        }

        const { name, email, phone, subject, message } = validation.data;

        // 1. Persist to Supabase
        const { error: dbErr } = await supabase
            .from('contact_submissions')
            .insert({
                name,
                email,
                phone,
                subject,
                message,
                type: 'contact',
            });

        if (dbErr) console.error('DB insert error (contact):', dbErr.message);

        // 2. Await emails with Smart Mailer
        const sender = getSenderEmail();
        const safeName = sanitizeHeaderText(name);
        const safeSubject = sanitizeHeaderText(subject, 'General Inquiry');
        const cleanEmail = email;

        const adminMailPromise = sendMailSmart({
            from: `"${safeName}" <${sender}>`,
            replyTo: cleanEmail,
            to: getContactRecipients(),
            subject: `[Contact Inquiry] ${safeSubject} — ${safeName}`,
            html: buildEmailLayout({
                badge: 'Contact Inquiry',
                title: 'New Website Contact Submission',
                subtitle: `Submitted by ${safeName}`,
                intro: 'A visitor has submitted a new inquiry through the website contact form.',
                details: [
                    { label: 'Full Name', value: name },
                    { label: 'Email Address', value: cleanEmail, href: `mailto:${cleanEmail}` },
                    { label: 'Phone Number', value: phone, href: `tel:${phone.replace(/\s+/g, '')}` },
                    { label: 'Service / Topic', value: subject || 'Not specified', badge: true },
                ],
                messageLabel: 'Client Message',
                messageHtml: formatMultilineHtml(message),
                cta: { label: `Reply to ${safeName}`, url: `mailto:${cleanEmail}` },
                secondaryNote: 'You can reply directly to this email to respond to the sender.',
                isAdmin: true,
            }),
        });

        const userMailPromise = sendMailSmart({
            from: `"Trace Network & Engineering" <${sender}>`,
            to: cleanEmail,
            subject: 'We Received Your Inquiry — Trace Network & Engineering',
            html: buildEmailLayout({
                badge: 'Inquiry Received',
                title: 'Thank You for Contacting Us',
                greeting: `Hello ${name},`,
                intro: 'Thank you for reaching out to Trace Network & Engineering. We have received your inquiry and a member of our team will get back to you within 1 business day.',
                details: [
                    { label: 'Service / Topic', value: subject || 'General Inquiry', badge: true },
                    { label: 'Contact Email', value: cleanEmail },
                    { label: 'Phone Provided', value: phone },
                ],
                messageLabel: 'Your Submitted Message',
                messageHtml: formatMultilineHtml(message),
                cta: { label: 'Explore Our Solutions', url: 'https://tracenetwork.in' },
                secondaryNote: 'If you need urgent assistance, please reply to this email or call our support desk.',
                signatureTeam: 'Trace Network & Engineering Team',
            }),
        });

        const mailResults = await Promise.allSettled([adminMailPromise, userMailPromise]);
        mailResults.forEach((result, idx) => {
            if (result.status === 'rejected') {
                console.error(`Email send failure (contact endpoint - index ${idx}):`, result.reason);
            }
        });

        if (dbErr && mailResults[0]?.status === 'rejected') {
            return res.status(502).json({ success: false, message: 'Unable to deliver your message right now. Please try again shortly.' });
        }

        res.json({ success: true, message: 'Message sent successfully!' });
    } catch (error) {
        console.error('Contact form error:', error);
        res.status(500).json({ success: false, message: 'Message sending failed. Please try again later.' });
    }
});

// ─── POST /api/contact/submit  (Career application) ──────────
router.post('/submit', publicFormLimiter, upload.single('resume'), wafInspectBody, async (req, res) => {
    try {
        const captchaCheck = await verifyTurnstileToken(req.body?.turnstileToken, getClientIp(req));
        if (!captchaCheck.success) {
            return res.status(400).json({ success: false, message: captchaCheck.message });
        }

        const validation = validatePublicForm('submit', req.body);
        if (!validation.valid) {
            return res.status(400).json({
                success: false,
                message: validation.message,
                errors: validation.errors,
            });
        }

        const { name, email, whyTrace } = validation.data;

        let verifiedResumeExt = null;
        if (req.file) {
            const sig = validateUploadedFileMagicBytes(req.file, 'resume');
            if (!sig.valid) {
                return res.status(400).json({ success: false, message: sig.message });
            }
            verifiedResumeExt = sig.ext;
        }

        // Upload resume file to Supabase Storage (if provided) — only after validation & magic-byte check succeed
        const resumeUrl = req.file ? await uploadResume(req.file, verifiedResumeExt) : null;

        // 1. Persist to Supabase
        const { error: dbErr } = await supabase
            .from('career_applications')
            .insert({
                name,
                email,
                why_trace: whyTrace,
                resume_url: resumeUrl,
            });

        if (dbErr) console.error('DB insert error (career):', dbErr.message);

        const sender = getSenderEmail();
        const safeName = sanitizeHeaderText(name, 'Candidate');
        const cleanEmail = email;

        // 2. Prepare and await email notifications
        const mailOptions = {
            from: `"${safeName}" <${sender}>`,
            replyTo: cleanEmail,
            to: getCareerRecipients(),
            subject: `[Career Application] ${safeName}`,
            html: buildEmailLayout({
                badge: 'Career Application',
                title: 'New Career Application Received',
                subtitle: `Applicant: ${safeName}`,
                intro: 'A candidate has submitted an application through the Work With Us portal.',
                details: [
                    { label: 'Candidate Name', value: name },
                    { label: 'Email Address', value: cleanEmail, href: `mailto:${cleanEmail}` },
                    { label: 'Resume Attached', value: req.file ? `${req.file.originalname} (attached)` : 'No file attached', badge: true },
                    ...(resumeUrl ? [{ label: 'Stored Resume Link', value: 'Open Uploaded Resume', href: resumeUrl }] : []),
                ],
                messageLabel: 'Why Team Trace',
                messageHtml: formatMultilineHtml(whyTrace),
                cta: resumeUrl
                    ? { label: 'View / Download Resume', url: resumeUrl }
                    : { label: `Reply to ${safeName}`, url: `mailto:${cleanEmail}` },
                secondaryNote: req.file
                    ? 'The candidate resume is also attached directly to this email.'
                    : 'No resume attachment was included with this submission.',
                isAdmin: true,
            }),
        };

        if (req.file) {
            mailOptions.attachments = [{
                filename: req.file.originalname,
                content: req.file.buffer,
                contentType: req.file.mimetype,
            }];
        }

        const adminMailPromise = sendMailSmart(mailOptions);

        const userMailPromise = sendMailSmart({
            from: `"Trace Career Team" <${sender}>`,
            to: cleanEmail,
            subject: 'Application Received — Trace Network & Engineering Careers',
            html: buildEmailLayout({
                badge: 'Application Received',
                title: 'Thank You for Applying to Trace Network',
                greeting: `Hello ${name},`,
                intro: 'Thank you for your interest in joining Trace Network & Engineering. We have successfully received your application and resume.',
                details: [
                    { label: 'Applicant Name', value: name },
                    { label: 'Resume Status', value: req.file ? `Received (${req.file.originalname})` : 'Submitted without attachment', badge: true },
                    { label: 'Next Step', value: 'HR & Technical Team Review' },
                ],
                messageLabel: 'Your Note — Why Team Trace',
                messageHtml: formatMultilineHtml(whyTrace),
                cta: { label: 'Learn About Trace Network', url: 'https://tracenetwork.in/work-with-us' },
                secondaryNote: 'Our HR team will review your profile and reach out if your qualifications match our current openings.',
                signatureTeam: 'HR & Careers Team',
            }),
        });

        const mailResults = await Promise.allSettled([adminMailPromise, userMailPromise]);
        mailResults.forEach((result, idx) => {
            if (result.status === 'rejected') {
                console.error(`Email send failure (career endpoint - index ${idx}):`, result.reason);
            }
        });

        if (dbErr && mailResults[0]?.status === 'rejected') {
            return res.status(502).json({ success: false, message: 'Unable to submit your application right now. Please try again shortly.' });
        }

        res.json({ success: true, message: 'Application sent successfully!' });
    } catch (error) {
        console.error('Career application error:', error);
        res.status(500).json({ success: false, message: 'Application submission failed. Please try again later.' });
    }
});

// ─── POST /api/contact/service-request  (VAPT offer form) ────
router.post('/service-request', publicFormLimiter, async (req, res) => {
    try {
        const captchaCheck = await verifyTurnstileToken(req.body?.turnstileToken, getClientIp(req));
        if (!captchaCheck.success) {
            return res.status(400).json({ success: false, message: captchaCheck.message });
        }

        const validation = validatePublicForm('service-request', req.body);
        if (!validation.valid) {
            return res.status(400).json({
                success: false,
                message: validation.message,
                errors: validation.errors,
            });
        }

        const { name, email, phone, company, service, message } = validation.data;

        // 1. Persist to Supabase
        const { error: dbErr } = await supabase
            .from('contact_submissions')
            .insert({
                name,
                email,
                phone,
                subject: service,
                message: `Company: ${company || 'N/A'}\n\n${message || ''}`,
                type: 'service_request',
            });

        if (dbErr) console.error('DB insert error (service-request):', dbErr.message);

        // 2. Await emails
        const sender = getSenderEmail();
        const safeName = sanitizeHeaderText(name);
        const safeService = sanitizeHeaderText(service, 'Service Assessment');
        const cleanEmail = email;

        const adminMailPromise = sendMailSmart({
            from: `"${safeName}" <${sender}>`,
            replyTo: cleanEmail,
            to: getContactRecipients(),
            subject: `[Service Request] ${safeService} — ${safeName}`,
            html: buildEmailLayout({
                badge: 'Service Request · VAPT',
                title: 'New Security / Service Request',
                subtitle: `${safeService} requested by ${safeName}`,
                intro: 'A prospective client submitted a service assessment request via the Free VAPT / Service Request form.',
                details: [
                    { label: 'Full Name', value: name },
                    { label: 'Work Email', value: cleanEmail, href: `mailto:${cleanEmail}` },
                    { label: 'Phone Number', value: phone, href: `tel:${phone.replace(/\s+/g, '')}` },
                    { label: 'Company', value: company || 'Not provided' },
                    { label: 'Service Requested', value: service, badge: true },
                ],
                messageLabel: 'Additional Information',
                messageHtml: message ? formatMultilineHtml(message) : '',
                cta: { label: `Reply to ${safeName}`, url: `mailto:${cleanEmail}` },
                secondaryNote: 'Source: Free VAPT / Service Offer form.',
                isAdmin: true,
            }),
        });

        const userMailPromise = sendMailSmart({
            from: `"Trace Network & Engineering" <${sender}>`,
            to: cleanEmail,
            subject: `Service Request Received (${safeService}) — Trace Network`,
            html: buildEmailLayout({
                badge: 'Request Confirmed',
                title: 'Your Assessment Request is Confirmed',
                greeting: `Hello ${name},`,
                intro: 'Thank you for requesting our Free VAPT & Security Service assessment. Our security operations specialists are reviewing your request and will contact you shortly to schedule the assessment.',
                details: [
                    { label: 'Requested Service', value: service, badge: true },
                    { label: 'Company', value: company || 'Not specified' },
                    { label: 'Contact Number', value: phone },
                ],
                messageLabel: 'Notes Provided',
                messageHtml: message ? formatMultilineHtml(message) : '',
                cta: { label: 'View Cybersecurity Services', url: 'https://tracenetwork.in/cybersecurity' },
                secondaryNote: 'Need to share scope details early? Simply reply to this email.',
                signatureTeam: 'Security Operations Team',
            }),
        });

        const mailResults = await Promise.allSettled([adminMailPromise, userMailPromise]);
        mailResults.forEach((result, idx) => {
            if (result.status === 'rejected') {
                console.error(`Email send failure (service-request endpoint - index ${idx}):`, result.reason);
            }
        });

        if (dbErr && mailResults[0]?.status === 'rejected') {
            return res.status(502).json({ success: false, message: 'Unable to submit your service request right now. Please try again shortly.' });
        }

        res.json({ success: true, message: 'Service request sent successfully!' });
    } catch (error) {
        console.error('Service request error:', error);
        res.status(500).json({ success: false, message: 'Request sending failed. Please try again later.' });
    }
});

// ─── POST /api/contact/certificate-register (Certificate Account Registration) ──
router.post('/certificate-register', publicFormLimiter, async (req, res) => {
    try {
        const captchaCheck = await verifyTurnstileToken(req.body?.turnstileToken, getClientIp(req));
        if (!captchaCheck.success) {
            return res.status(400).json({ success: false, message: captchaCheck.message });
        }

        const validation = validatePublicForm('certificate-register', req.body);
        if (!validation.valid) {
            return res.status(400).json({
                success: false,
                message: validation.message,
                errors: validation.errors,
            });
        }

        const { fullName, email, phone, company } = validation.data;

        // 1. Persist to Supabase cert_users or contact_submissions table
        let dbFailed = false;
        try {
            const { error: dbErr } = await supabase
                .from('cert_users')
                .insert({
                    full_name: fullName,
                    email: email,
                    phone: phone,
                    company: company,
                    status: 'pending',
                    access_allowed: false
                });

            if (dbErr) {
                console.error('DB insert error (cert_users):', dbErr.message);
                const fallback = await supabase
                    .from('contact_submissions')
                    .insert({
                        name: fullName,
                        email: email,
                        phone: phone,
                        subject: `Certificate Account Registration: ${company}`,
                        message: `Company Name: ${company}`,
                        type: 'certificate_registration',
                    });
                if (fallback.error) dbFailed = true;
            }
        } catch (dbEx) {
            console.error('DB insert exception (certificate-registration):', dbEx);
            dbFailed = true;
        }

        // 2. Await emails
        const sender = getSenderEmail();
        const safeName = sanitizeHeaderText(fullName);
        const cleanEmail = email;

        const adminMailPromise = sendMailSmart({
            from: `"${safeName}" <${sender}>`,
            replyTo: cleanEmail,
            to: getCertificateRecipients(),
            subject: `[Certificate Portal] New Registration — ${safeName}`,
            html: buildEmailLayout({
                badge: 'Certification Portal',
                title: 'New Certificate Account Registration',
                subtitle: `${safeName} · ${sanitizeHeaderText(company, '')}`,
                intro: 'A new user has registered on the Trace Network Certificate & Training portal and is awaiting admin approval.',
                details: [
                    { label: 'Full Name', value: fullName },
                    { label: 'Official Email ID', value: cleanEmail, href: `mailto:${cleanEmail}` },
                    { label: 'Contact Number', value: phone, href: `tel:${phone.replace(/\s+/g, '')}` },
                    { label: 'Company Name', value: company },
                    { label: 'Account Status', value: 'Pending Admin Approval', badge: true },
                ],
                cta: { label: 'Open Admin Portal', url: 'https://tracenetwork.in/admin' },
                secondaryNote: 'This notification was generated automatically upon portal account creation.',
                isAdmin: true,
            }),
        });

        const userMailPromise = sendMailSmart({
            from: `"Trace Network Academy" <${sender}>`,
            to: cleanEmail,
            subject: 'Certificate Account Registration Received — Trace Network Academy',
            html: buildEmailLayout({
                badge: 'Registration Received',
                title: 'Welcome to Trace Network Academy',
                greeting: `Hello ${fullName},`,
                intro: 'Thank you for creating an account on the Trace Network Certificate & Training portal. Your registration is currently under review by our administration team.',
                details: [
                    { label: 'Full Name', value: fullName },
                    { label: 'Official Email ID', value: cleanEmail },
                    { label: 'Contact Number', value: phone },
                    { label: 'Company Name', value: company },
                    { label: 'Account Status', value: 'Pending Approval', badge: true },
                ],
                cta: { label: 'Visit Certification Portal', url: 'https://tracenetwork.in/certification' },
                secondaryNote: 'You will be notified or granted access as soon as our team activates your account.',
                signatureTeam: 'Trace Network Academy Team',
            }),
        });

        const mailResults = await Promise.allSettled([adminMailPromise, userMailPromise]);
        mailResults.forEach((result, idx) => {
            if (result.status === 'rejected') {
                console.error(`Email send failure (certificate-registration - index ${idx}):`, result.reason);
            }
        });

        if (dbFailed && mailResults[0]?.status === 'rejected') {
            return res.status(502).json({ success: false, message: 'Unable to submit registration right now. Please try again shortly.' });
        }

        res.json({ success: true, message: 'Account registration details submitted successfully!' });
    } catch (error) {
        console.error('Certificate registration error:', error);
        res.status(500).json({ success: false, message: 'Registration failed. Please try again later.' });
    }
});

module.exports = router;

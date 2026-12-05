const nodemailer = require('nodemailer');
const { Resend } = require('resend');
const dns = require('dns');

const RESEND_KEY = process.env.RESEND_API_KEY;
const resendClient = RESEND_KEY ? new Resend(RESEND_KEY) : null;

const escapeHtml = (str) =>
    String(str || '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');

const createTransporter = (overridePort = null, overrideSecure = null) => {
    const host = process.env.EMAIL_HOST || 'smtp.gmail.com';
    const port = overridePort || parseInt(process.env.EMAIL_PORT, 10) || 465;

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
        auth: { user: emailUser, pass: emailPass },
        tls: { rejectUnauthorized: true },
        connectionTimeout: 15000,
        greetingTimeout: 10000,
        socketTimeout: 20000,
    });
};

const sendMailWithFallback = async (mailOptions) => {
    try {
        const primaryTransporter = createTransporter();
        return await primaryTransporter.sendMail(mailOptions);
    } catch (primaryErr) {
        console.warn('Primary SMTP transport failed, trying fallback port...', primaryErr.message);
        const currentPort = parseInt(process.env.EMAIL_PORT, 10) || 465;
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

const sendViaGmailWebhook = async (mailOptions) => {
    const webhookUrl = process.env.GMAIL_WEBHOOK_URL;
    if (!webhookUrl) return null;

    const payload = {
        secret: process.env.GMAIL_WEBHOOK_SECRET || '',
        to: mailOptions.to,
        replyTo: mailOptions.replyTo || undefined,
        senderName: extractSenderName(mailOptions.from),
        subject: mailOptions.subject,
        html: mailOptions.html,
    };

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
    return result;
};

async function sendMailSmart(mailOptions) {
    if (process.env.GMAIL_WEBHOOK_URL) {
        try {
            return await sendViaGmailWebhook(mailOptions);
        } catch (err) {
            console.warn('Gmail webhook failed in admin mailer:', err.message);
        }
    }

    if (resendClient) {
        try {
            const toList = Array.isArray(mailOptions.to) ? mailOptions.to : [mailOptions.to];
            const senderHeader = process.env.RESEND_FROM || 'Trace Network <onboarding@resend.dev>';
            const resendResult = await resendClient.emails.send({
                from: senderHeader,
                to: toList,
                subject: mailOptions.subject,
                html: mailOptions.html,
            });
            if (!resendResult.error) return resendResult.data;
            console.warn('Resend error in admin mailer:', resendResult.error);
        } catch (err) {
            console.warn('Resend exception in admin mailer:', err.message);
        }
    }

    if (!process.env.EMAIL_USER || !process.env.EMAIL_PASS) {
        throw new Error('No email transport configured (set GMAIL_WEBHOOK_URL, RESEND_API_KEY, or EMAIL_USER/EMAIL_PASS).');
    }

    return sendMailWithFallback(mailOptions);
}

async function sendAdminOtpEmail({ to, username, otp, expiresMinutes = 5 }) {
    const from = process.env.EMAIL_USER
        ? `"Trace Network Security" <${process.env.EMAIL_USER}>`
        : 'Trace Network Security <onboarding@resend.dev>';

    const html = `
      <div style="font-family:Segoe UI,Arial,sans-serif;max-width:520px;margin:0 auto;padding:24px;border:1px solid #e2e8f0;border-radius:12px;color:#1a202c;">
        <h2 style="margin:0 0 8px;color:#2b6cb0;">Admin Login Verification Code</h2>
        <p style="margin:0 0 16px;color:#4a5568;">Hi <strong>${escapeHtml(username)}</strong>, enter this one-time verification code to complete your admin sign-in:</p>
        <div style="background:#f7fafc;border:1px solid #cbd5e0;border-radius:8px;padding:16px;text-align:center;font-size:28px;font-weight:700;letter-spacing:6px;color:#1a202c;margin:16px 0;">
          ${escapeHtml(otp)}
        </div>
        <p style="margin:0 0 8px;font-size:13px;color:#718096;">This code expires in ${expiresMinutes} minutes. Never share this code with anyone.</p>
        <p style="margin:0;font-size:13px;color:#e53e3e;">If you did not request this login, change your admin password immediately.</p>
      </div>
    `;

    return sendMailSmart({
        from,
        to,
        subject: `[Trace Admin] Verification code: ${otp}`,
        html,
    });
}

async function sendSecurityAlertEmail({ to, username, subject, title, message, ipAddress = '', userAgent = '' }) {
    const recipient = to || process.env.ADMIN_ALERT_EMAIL;
    if (!recipient) return;

    const from = process.env.EMAIL_USER
        ? `"Trace Network Security" <${process.env.EMAIL_USER}>`
        : 'Trace Network Security <onboarding@resend.dev>';

    const timestamp = new Date().toISOString();
    const html = `
      <div style="font-family:Segoe UI,Arial,sans-serif;max-width:560px;margin:0 auto;padding:24px;border:1px solid #fed7d7;border-radius:12px;color:#1a202c;">
        <h2 style="margin:0 0 10px;color:#c53030;">${escapeHtml(title)}</h2>
        <p style="margin:0 0 14px;color:#2d3748;">${escapeHtml(message)}</p>
        <table style="width:100%;border-collapse:collapse;font-size:13px;background:#f7fafc;border-radius:8px;">
          <tr><td style="padding:8px 12px;color:#718096;width:120px;">Account</td><td style="padding:8px 12px;font-weight:600;">${escapeHtml(username)}</td></tr>
          <tr><td style="padding:8px 12px;color:#718096;">IP Address</td><td style="padding:8px 12px;">${escapeHtml(ipAddress || 'Unknown')}</td></tr>
          <tr><td style="padding:8px 12px;color:#718096;">Device</td><td style="padding:8px 12px;">${escapeHtml(userAgent || 'Unknown')}</td></tr>
          <tr><td style="padding:8px 12px;color:#718096;">Time (UTC)</td><td style="padding:8px 12px;">${escapeHtml(timestamp)}</td></tr>
        </table>
      </div>
    `;

    try {
        await sendMailSmart({
            from,
            to: recipient,
            subject: `[Trace Admin Security] ${subject}`,
            html,
        });
    } catch (err) {
        console.warn('Failed to send security alert email:', err.message);
    }
}

module.exports = {
    sendAdminOtpEmail,
    sendSecurityAlertEmail,
};

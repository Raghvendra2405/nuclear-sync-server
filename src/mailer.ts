import nodemailer from 'nodemailer';

// 465 is implicit TLS (secure: true); 587/25 use STARTTLS (secure: false).
// Hardcoding false broke as soon as someone pointed this at a 465 relay.
const SMTP_SECURE = process.env.SMTP_SECURE === 'true';

// A bare address-only From header (no display name) reads as more
// machine-generated to spam filters than "Name <address>" — and
// MAIL_FROM/MAIL_FROM_NAME were being set in .env but never actually read
// here, so they had no effect regardless.
const MAIL_FROM_ADDRESS = process.env.MAIL_FROM ?? process.env.SMTP_USER;
const MAIL_FROM_NAME = process.env.MAIL_FROM_NAME ?? 'Nuclear';
const MAIL_FROM = `"${MAIL_FROM_NAME}" <${MAIL_FROM_ADDRESS}>`;

const transport = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: Number(process.env.SMTP_PORT ?? 587),
  secure: SMTP_SECURE,
  // With secure: false, nodemailer only *attempts* STARTTLS by default — if
  // the relay doesn't advertise it, the message silently goes out in
  // plaintext (credentials and OTP codes included) instead of failing.
  // requireTLS makes that a loud connection error instead of a silent
  // downgrade. Irrelevant (and harmless) when secure is already true.
  requireTLS: !SMTP_SECURE,
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS,
  },
});

export async function sendOtpEmail(to: string, code: string): Promise<void> {
  await transport.sendMail({
    from: MAIL_FROM,
    replyTo: MAIL_FROM_ADDRESS,
    to,
    subject: 'Your Nuclear verification code',
    text: `Your verification code is ${code}. It expires in 10 minutes.\n\nIf you didn't request this, you can ignore this email.\n\n— Nuclear`,
    html: `<p>Your verification code is <strong style="font-size:20px">${code}</strong>.</p><p>It expires in 10 minutes.</p><p>If you didn't request this, you can ignore this email.</p><p>— Nuclear</p>`,
  });
}

export async function sendPasswordResetEmail(to: string, code: string): Promise<void> {
  await transport.sendMail({
    from: MAIL_FROM,
    replyTo: MAIL_FROM_ADDRESS,
    to,
    subject: 'Reset your Nuclear password',
    text: `Your password reset code is ${code}. It expires in 10 minutes. If you didn't request this, you can ignore this email.\n\n— Nuclear`,
    html: `<p>Your password reset code is <strong style="font-size:20px">${code}</strong>.</p><p>It expires in 10 minutes.</p><p>If you didn't request this, you can ignore this email.</p><p>— Nuclear</p>`,
  });
}

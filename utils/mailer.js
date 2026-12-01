const nodemailer = require('nodemailer');
const { logSecurityEvent } = require('./securityLogger');

function createMailer({ env = process.env, nodeEnv = 'development' } = {}) {
  const host = env.SMTP_HOST?.trim();
  const port = Number(env.SMTP_PORT || 587);
  const user = env.SMTP_USER?.trim();
  const pass = env.SMTP_PASS;
  const from = env.EMAIL_FROM?.trim() || user || 'noreply@bok-bok.example';

  const hasSmtp = Boolean(host && user && pass);
  let transporter = null;

  if (hasSmtp) {
    transporter = nodemailer.createTransport({
      host,
      port: Number.isFinite(port) ? port : 587,
      secure: port === 465,
      auth: { user, pass },
    });
  }

  function isConfigured() {
    return hasSmtp || nodeEnv !== 'production';
  }

  async function sendPasswordResetEmail({ to, username, code }) {
    if (transporter) {
      await transporter.sendMail({
        from,
        to,
        subject: 'BokBok — Password Reset Code',
        text: `Hi ${username},\n\nYour BokBok password reset code is: ${code}\n\nThis code expires in 15 minutes. If you did not request a reset, you can ignore this email.`,
      });
      return { sent: true, mode: 'smtp' };
    }

    if (nodeEnv !== 'production') {
      if (process.env.SUPPRESS_SECURITY_LOGS !== 'true') {
        console.info(`[BokBok Dev Mailer] Password reset code for @${username} (${to}): ${code}`);
      }
      return { sent: true, mode: 'dev-console' };
    }

    logSecurityEvent({
      level: 'error',
      category: 'auth',
      event: 'EMAIL_PROVIDER_NOT_CONFIGURED',
    });
    return { sent: false, reason: 'EMAIL_NOT_CONFIGURED' };
  }

  return {
    isConfigured,
    sendPasswordResetEmail,
  };
}

module.exports = { createMailer };

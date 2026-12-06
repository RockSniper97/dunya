import crypto from 'node:crypto';
import nodemailer from 'nodemailer';

// How long a code stays valid (minutes).
const TTL_MINUTES = 10;

function sign(payload, secret) {
  return crypto.createHmac('sha256', secret).update(payload).digest('hex');
}

export async function handler(event) {
  if (event.httpMethod !== 'POST') {
    return json(405, { error: 'Method not allowed' });
  }

  const { GMAIL_USER, GMAIL_APP_PASSWORD, OTP_SECRET } = process.env;
  if (!GMAIL_USER || !GMAIL_APP_PASSWORD || !OTP_SECRET) {
    return json(500, { error: 'Email is not configured on the server.' });
  }

  let email;
  try {
    ({ email } = JSON.parse(event.body || '{}'));
  } catch {
    return json(400, { error: 'Invalid request body.' });
  }

  if (!email || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
    return json(400, { error: 'Please provide a valid email address.' });
  }

  // 6-digit code, cryptographically random.
  const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
  const exp = Date.now() + TTL_MINUTES * 60 * 1000;

  // Stateless verification: we never store the code. We hand the client a
  // signed token binding the code + email + expiry. verify-otp recomputes it.
  const hash = sign(`${email}:${code}:${exp}`, OTP_SECRET);
  const token = Buffer.from(JSON.stringify({ email, exp, hash })).toString('base64url');

  const transporter = nodemailer.createTransport({
    host: 'smtp.gmail.com',
    port: 465,
    secure: true,
    auth: { user: GMAIL_USER, pass: GMAIL_APP_PASSWORD },
  });

  try {
    await transporter.sendMail({
      from: `"Dunya" <${GMAIL_USER}>`,
      to: email,
      subject: `Your Dunya code: ${code}`,
      text: `Your verification code is ${code}. It expires in ${TTL_MINUTES} minutes.`,
      html: `
        <div style="font-family:system-ui,sans-serif;max-width:420px;margin:auto;padding:24px;background:#121826;border-radius:16px;color:#e8edf6">
          <p style="color:#8b97ad;margin:0 0 8px">Your verification code</p>
          <p style="font-size:34px;font-weight:700;letter-spacing:8px;margin:0 0 16px">${code}</p>
          <p style="color:#8b97ad;font-size:13px;margin:0">This code expires in ${TTL_MINUTES} minutes. If you didn't request it, you can ignore this email.</p>
        </div>`,
    });
  } catch (err) {
    console.error('sendMail failed:', err);
    return json(502, { error: 'Could not send the email. Check the server mail settings.' });
  }

  return json(200, { token });
}

function json(statusCode, body) {
  return { statusCode, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) };
}

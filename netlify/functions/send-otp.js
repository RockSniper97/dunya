import nodemailer from 'nodemailer';
import {
  env, json, accountsStore, ensureAdmin,
  hashPassword, verifyPassword, makeOtpToken, sixDigit,
} from './_lib.js';

const TTL_MINUTES = 10;

export async function handler(event) {
  if (event.httpMethod !== 'POST') return json(405, { error: 'Method not allowed' });

  const { GMAIL_USER, GMAIL_APP_PASSWORD, OTP_SECRET } = env();
  if (!GMAIL_USER || !GMAIL_APP_PASSWORD || !OTP_SECRET) {
    return json(500, { error: 'Email is not configured on the server.' });
  }

  let email, password, mode;
  try {
    ({ email, password, mode } = JSON.parse(event.body || '{}'));
  } catch {
    return json(400, { error: 'Invalid request body.' });
  }

  email = (email || '').trim().toLowerCase();
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return json(400, { error: 'Enter a valid email address.' });
  if (mode !== 'reset' && !password) return json(400, { error: 'Enter a password.' });

  await ensureAdmin();
  const store = accountsStore();
  const account = await store.get(email, { type: 'json' });

  if (mode === 'signup') {
    if (account) return json(409, { error: 'An account with this email already exists. Log in instead.' });
    const { salt, hash } = hashPassword(password);
    await store.setJSON(email, { email, salt, hash });
  } else if (mode === 'reset') {
    // Password reset: account must exist; no password check — we email a code.
    if (!account) return json(404, { error: 'No account found for this email.' });
  } else {
    if (!account) return json(404, { error: 'No account found. Sign up first.' });
    if (!verifyPassword(password, account.salt, account.hash)) {
      return json(401, { error: 'Incorrect email or password.' });
    }
  }

  // The admin account has no real inbox, so send its 2FA code to the manager Gmail.
  const recipient = email === 'admin@gmail.com' ? GMAIL_USER : email;

  const code = sixDigit();
  const exp = Date.now() + TTL_MINUTES * 60 * 1000;
  const token = makeOtpToken(email, code, exp, OTP_SECRET);

  const transporter = nodemailer.createTransport({
    host: 'smtp.gmail.com', port: 465, secure: true,
    auth: { user: GMAIL_USER, pass: GMAIL_APP_PASSWORD },
  });

  try {
    await transporter.sendMail({
      from: `"Dunya Vault" <${GMAIL_USER}>`,
      to: recipient,
      subject: `Your Dunya Vault code: ${code}`,
      text: `Your verification code is ${code}. It expires in ${TTL_MINUTES} minutes.`,
      html: `
        <div style="font-family:system-ui,sans-serif;max-width:420px;margin:auto;padding:24px;background:#121826;border-radius:16px;color:#e8edf6">
          <p style="color:#8b97ad;margin:0 0 8px">Your verification code${email === 'admin@gmail.com' ? ' (admin login)' : ''}</p>
          <p style="font-size:34px;font-weight:700;letter-spacing:8px;margin:0 0 16px">${code}</p>
          <p style="color:#8b97ad;font-size:13px;margin:0">Expires in ${TTL_MINUTES} minutes. If you didn't request it, ignore this email.</p>
        </div>`,
    });
  } catch (err) {
    console.error('sendMail failed:', err);
    return json(502, { error: 'Could not send the email. Check the server mail settings.' });
  }

  return json(200, { token, sentTo: recipient });
}

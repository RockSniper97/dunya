import { env, json, checkOtpToken, accountsStore, hashPassword, ensureAdmin, encrypt } from './_lib.js';

export async function handler(event) {
  if (event.httpMethod !== 'POST') return json(405, { error: 'Method not allowed' });

  const { OTP_SECRET } = env();
  if (!OTP_SECRET) return json(500, { error: 'Reset is not configured on the server.' });

  let token, code, newPassword;
  try {
    ({ token, code, newPassword } = JSON.parse(event.body || '{}'));
  } catch {
    return json(400, { error: 'Invalid request body.' });
  }
  if (!token || !code) return json(400, { error: 'Missing code.' });
  if (!newPassword || newPassword.length < 1) return json(400, { error: 'Enter a new password.' });

  // The code proves ownership of the email (2FA).
  const result = checkOtpToken(token, code, OTP_SECRET);
  if (!result.ok) return json(401, { error: result.error });

  await ensureAdmin();
  const store = accountsStore();
  const account = await store.get(result.email, { type: 'json' });
  if (!account) return json(404, { error: 'No account found for this email.' });

  const { salt, hash } = hashPassword(newPassword);
  const pwEnc = encrypt(newPassword, OTP_SECRET);
  await store.setJSON(result.email, { ...account, salt, hash, pwEnc });

  return json(200, { ok: true });
}

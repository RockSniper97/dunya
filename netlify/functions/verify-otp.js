import { env, json, checkOtpToken, makeSession, isAdminEmail } from './_lib.js';

export async function handler(event) {
  if (event.httpMethod !== 'POST') return json(405, { error: 'Method not allowed' });

  try {
    const { OTP_SECRET } = env();
    if (!OTP_SECRET) return json(500, { error: 'Verification is not configured on the server.' });

    let token, code;
    try {
      ({ token, code } = JSON.parse(event.body || '{}'));
    } catch {
      return json(400, { error: 'Invalid request body.' });
    }
    if (!token || !code) return json(400, { error: 'Missing code.' });

    const result = checkOtpToken(token, code, OTP_SECRET);
    if (!result.ok) return json(401, { error: result.error });

    // 2FA passed — issue a session token.
    const session = makeSession(result.email, OTP_SECRET);
    return json(200, { ok: true, email: result.email, session, isAdmin: isAdminEmail(result.email) });
  } catch (err) {
    console.error('verify-otp crashed:', err);
    return json(500, { error: `Server error: ${err.message}` });
  }
}

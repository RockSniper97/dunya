import crypto from 'node:crypto';

function sign(payload, secret) {
  return crypto.createHmac('sha256', secret).update(payload).digest('hex');
}

// Constant-time compare to avoid leaking timing info.
function safeEqual(a, b) {
  const ba = Buffer.from(a);
  const bb = Buffer.from(b);
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

export async function handler(event) {
  if (event.httpMethod !== 'POST') {
    return json(405, { error: 'Method not allowed' });
  }

  const { OTP_SECRET } = process.env;
  if (!OTP_SECRET) {
    return json(500, { error: 'Verification is not configured on the server.' });
  }

  let token, code, email;
  try {
    ({ token, code, email } = JSON.parse(event.body || '{}'));
  } catch {
    return json(400, { error: 'Invalid request body.' });
  }

  if (!token || !code) {
    return json(400, { error: 'Missing code.' });
  }

  let payload;
  try {
    payload = JSON.parse(Buffer.from(token, 'base64url').toString('utf8'));
  } catch {
    return json(400, { error: 'Invalid token.' });
  }

  if (Date.now() > payload.exp) {
    return json(400, { error: 'This code has expired. Request a new one.' });
  }

  if (email && email !== payload.email) {
    return json(400, { error: 'Code does not match this email.' });
  }

  const expected = sign(`${payload.email}:${code}:${payload.exp}`, OTP_SECRET);
  if (!safeEqual(expected, payload.hash)) {
    return json(401, { error: 'Incorrect code.' });
  }

  return json(200, { ok: true, email: payload.email });
}

function json(statusCode, body) {
  return { statusCode, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) };
}

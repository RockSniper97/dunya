import crypto from 'node:crypto';
import { getStore } from '@netlify/blobs';

// ---------------------------------------------------------------------------
// Env
// ---------------------------------------------------------------------------
export function env() {
  const { GMAIL_USER, GMAIL_APP_PASSWORD, OTP_SECRET } = process.env;
  return { GMAIL_USER, GMAIL_APP_PASSWORD, OTP_SECRET };
}

// ---------------------------------------------------------------------------
// HTTP helper
// ---------------------------------------------------------------------------
export function json(statusCode, body) {
  return { statusCode, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) };
}

// ---------------------------------------------------------------------------
// Stores (Netlify Blobs — no external database)
// ---------------------------------------------------------------------------
// On Netlify, Blobs is usually auto-configured. If the runtime doesn't inject
// that context (the "environment has not been configured" error), fall back to
// explicit credentials from env vars: BLOBS_SITE_ID + BLOBS_TOKEN.
function makeStore(name) {
  const siteID = process.env.BLOBS_SITE_ID || process.env.NETLIFY_SITE_ID;
  const token = process.env.BLOBS_TOKEN || process.env.NETLIFY_AUTH_TOKEN;
  if (siteID && token) return getStore({ name, siteID, token });
  return getStore(name);
}

export const accountsStore = () => makeStore('accounts'); // key: email -> {email, salt, hash}
export const vaultStore = () => makeStore('vaults');       // key: email -> [entries]

// ---------------------------------------------------------------------------
// Account passwords: scrypt hash (never stored in plain text)
// ---------------------------------------------------------------------------
export function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return { salt, hash };
}

export function verifyPassword(password, salt, hash) {
  const candidate = crypto.scryptSync(password, salt, 64).toString('hex');
  const a = Buffer.from(candidate);
  const b = Buffer.from(hash);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

// The default manager account.
export const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || 'dunyawaleedambusaidi@gmail.com').toLowerCase();
export const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'admin';

export const isAdminEmail = (e) => (e || '').toLowerCase() === ADMIN_EMAIL;

// Seed the default manager account once.
export async function ensureAdmin() {
  const store = accountsStore();
  const existing = await store.get(ADMIN_EMAIL, { type: 'json' });
  if (!existing) {
    const { salt, hash } = hashPassword(ADMIN_PASSWORD);
    const pwEnc = process.env.OTP_SECRET ? encrypt(ADMIN_PASSWORD, process.env.OTP_SECRET) : null;
    await store.setJSON(ADMIN_EMAIL, { email: ADMIN_EMAIL, salt, hash, pwEnc, isAdmin: true, createdAt: Date.now() });
  }
}

// ---------------------------------------------------------------------------
// Vault entry encryption: AES-256-GCM. Key derived from OTP_SECRET.
// ---------------------------------------------------------------------------
function vaultKey(secret) {
  return crypto.scryptSync(secret, 'dunya-vault-v1', 32);
}

export function encrypt(plain, secret) {
  const key = vaultKey(secret);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([cipher.update(String(plain), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return [iv.toString('base64'), ct.toString('base64'), tag.toString('base64')].join(':');
}

export function decrypt(blob, secret) {
  const key = vaultKey(secret);
  const [iv, ct, tag] = blob.split(':').map((p) => Buffer.from(p, 'base64'));
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
}

// ---------------------------------------------------------------------------
// OTP token (stateless) + session token (after 2FA)
// ---------------------------------------------------------------------------
function sign(payload, secret) {
  return crypto.createHmac('sha256', secret).update(payload).digest('hex');
}

export function makeOtpToken(email, code, exp, secret) {
  const hash = sign(`${email}:${code}:${exp}`, secret);
  return Buffer.from(JSON.stringify({ email, exp, hash })).toString('base64url');
}

export function checkOtpToken(token, code, secret) {
  let payload;
  try {
    payload = JSON.parse(Buffer.from(token, 'base64url').toString('utf8'));
  } catch {
    return { ok: false, error: 'Invalid token.' };
  }
  if (Date.now() > payload.exp) return { ok: false, error: 'This code has expired. Request a new one.' };
  const expected = sign(`${payload.email}:${code}:${payload.exp}`, secret);
  const a = Buffer.from(expected);
  const b = Buffer.from(payload.hash);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return { ok: false, error: 'Incorrect code.' };
  return { ok: true, email: payload.email };
}

const SESSION_TTL_MS = 8 * 60 * 60 * 1000; // 8 hours

export function makeSession(email, secret) {
  const exp = Date.now() + SESSION_TTL_MS;
  const hash = sign(`session:${email}:${exp}`, secret);
  return Buffer.from(JSON.stringify({ email, exp, hash })).toString('base64url');
}

export function checkSession(authHeader, secret) {
  const token = (authHeader || '').replace(/^Bearer\s+/i, '').trim();
  if (!token) return { ok: false };
  let payload;
  try {
    payload = JSON.parse(Buffer.from(token, 'base64url').toString('utf8'));
  } catch {
    return { ok: false };
  }
  if (Date.now() > payload.exp) return { ok: false };
  const expected = sign(`session:${payload.email}:${payload.exp}`, secret);
  const a = Buffer.from(expected);
  const b = Buffer.from(payload.hash);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return { ok: false };
  return { ok: true, email: payload.email };
}

export function sixDigit() {
  return String(crypto.randomInt(0, 1000000)).padStart(6, '0');
}

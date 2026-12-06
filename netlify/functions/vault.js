import crypto from 'node:crypto';
import { env, json, vaultStore, checkSession, encrypt, decrypt } from './_lib.js';

export async function handler(event) {
  try {
  const { OTP_SECRET } = env();
  if (!OTP_SECRET) return json(500, { error: 'Vault is not configured on the server.' });

  // Every request must carry a valid session (issued after 2FA).
  const auth = event.headers.authorization || event.headers.Authorization;
  const session = checkSession(auth, OTP_SECRET);
  if (!session.ok) return json(401, { error: 'Not signed in.' });

  const store = vaultStore();
  const key = session.email;
  const entries = (await store.get(key, { type: 'json' })) || [];

  // GET — return entries with decrypted passwords (owner only).
  if (event.httpMethod === 'GET') {
    const out = entries.map((e) => ({
      id: e.id,
      site: e.site,
      username: e.username,
      password: safeDecrypt(e.password, OTP_SECRET),
      createdAt: e.createdAt,
    }));
    return json(200, { entries: out });
  }

  // POST — add an encrypted entry.
  if (event.httpMethod === 'POST') {
    let site, username, password;
    try {
      ({ site, username, password } = JSON.parse(event.body || '{}'));
    } catch {
      return json(400, { error: 'Invalid request body.' });
    }
    if (!site || !password) return json(400, { error: 'Site and password are required.' });

    const entry = {
      id: crypto.randomUUID(),
      site: String(site).slice(0, 200),
      username: String(username || '').slice(0, 200),
      password: encrypt(password, OTP_SECRET),
      createdAt: Date.now(),
    };
    entries.push(entry);
    await store.setJSON(key, entries);
    return json(200, { ok: true, id: entry.id });
  }

  // DELETE — remove an entry by id.
  if (event.httpMethod === 'DELETE') {
    let id;
    try {
      ({ id } = JSON.parse(event.body || '{}'));
    } catch {
      return json(400, { error: 'Invalid request body.' });
    }
    const next = entries.filter((e) => e.id !== id);
    await store.setJSON(key, next);
    return json(200, { ok: true });
  }

  return json(405, { error: 'Method not allowed' });
  } catch (err) {
    console.error('vault crashed:', err);
    return json(500, { error: `Server error: ${err.message}` });
  }
}

function safeDecrypt(blob, secret) {
  try {
    return decrypt(blob, secret);
  } catch {
    return '••••••'; // if the key changed, don't crash the list
  }
}

import { env, json, checkSession, accountsStore, vaultStore, isAdminEmail } from './_lib.js';

// Admin-only: list and manage the accounts that have signed up.
export async function handler(event) {
  try {
    const { OTP_SECRET } = env();
    if (!OTP_SECRET) return json(500, { error: 'Server is not configured.' });

    const auth = event.headers.authorization || event.headers.Authorization;
    const session = checkSession(auth, OTP_SECRET);
    if (!session.ok) return json(401, { error: 'Not signed in.' });
    if (!isAdminEmail(session.email)) return json(403, { error: 'Admins only.' });

    const store = accountsStore();

    if (event.httpMethod === 'GET') {
      const { blobs } = await store.list();
      const accounts = [];
      for (const b of blobs) {
        const rec = await store.get(b.key, { type: 'json' });
        if (rec) {
          accounts.push({
            email: rec.email,
            createdAt: rec.createdAt || null,
            isAdmin: !!rec.isAdmin || isAdminEmail(rec.email),
            encrypted: rec.pwEnc || null, // AES-256-GCM ciphertext of the password
          });
        }
      }
      accounts.sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0));
      return json(200, { accounts, admin: session.email });
    }

    if (event.httpMethod === 'DELETE') {
      let email;
      try { ({ email } = JSON.parse(event.body || '{}')); }
      catch { return json(400, { error: 'Invalid request body.' }); }
      email = (email || '').trim().toLowerCase();
      if (!email) return json(400, { error: 'Missing email.' });
      if (isAdminEmail(email)) return json(400, { error: 'You cannot delete the admin account.' });
      await store.delete(email);
      await vaultStore().delete(email).catch(() => {}); // clean up any stored data
      return json(200, { ok: true });
    }

    return json(405, { error: 'Method not allowed' });
  } catch (err) {
    console.error('accounts crashed:', err);
    return json(500, { error: `Server error: ${err.message}` });
  }
}

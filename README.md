# Dunya Vault — Simple password manager (React + Netlify)

A small, secure password manager built entirely on Netlify:

1. **Log in / sign up** with email + password.
2. A **real 6-digit code** is emailed to you (2FA) via Gmail.
3. You reach your **vault**, where you store credentials. Each saved password is
   **encrypted (AES-256-GCM)** before it is stored. Account passwords are hashed
   with scrypt and never stored in plain text.

No external database — storage uses **Netlify Blobs**. Email uses **Netlify
Functions** + Gmail. That's the whole stack.

## Default account

Seeded automatically on first use:

- **dunyawaleedambusaidi@gmail.com** / **admin**

The 2FA code is emailed to that address (a real inbox). You can override the
default with `ADMIN_EMAIL` / `ADMIN_PASSWORD` environment variables. Change the
admin password after first login via "Forgot password".

## Pieces

| File | Role |
| ---- | ---- |
| `src/App.jsx` | UI: auth → 2FA code → vault manager |
| `netlify/functions/_lib.js` | Shared crypto, sessions, Netlify Blobs stores |
| `netlify/functions/send-otp.js` | Checks the account, emails the 6-digit code |
| `netlify/functions/verify-otp.js` | Verifies the code, issues an 8-hour session |
| `netlify/functions/vault.js` | Encrypted vault: list / add / delete (auth required) |

## Configure (Netlify → Site settings → Environment variables)

| Key | Value |
| --- | ----- |
| `GMAIL_USER` | the Gmail that sends codes, e.g. `dunyawaleedambusaidi@gmail.com` |
| `GMAIL_APP_PASSWORD` | your 16-char Gmail App Password, **no spaces** |
| `OTP_SECRET` | a long random string (signs codes/sessions **and** derives the encryption key) |

Generate `OTP_SECRET`:

```powershell
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

> ⚠️ Keep `OTP_SECRET` stable. It derives the vault encryption key — if you change
> it later, previously stored passwords can no longer be decrypted.

### If you see "The environment has not been configured to use Netlify Blobs"

Some deploys don't auto-wire Blobs. Add two more environment variables and
redeploy:

| Key | Where to find it |
| --- | ---------------- |
| `BLOBS_SITE_ID` | Netlify → **Site configuration → General → Site information → Site ID** |
| `BLOBS_TOKEN` | Netlify → your avatar → **User settings → Applications → Personal access tokens → New access token** |

The functions use these automatically when present.

## Run locally

```powershell
npm install
npm install -g netlify-cli
```

Copy `.env.example` to `.env`, fill in the three values, then:

```powershell
netlify dev
```

Open http://localhost:8888. (`netlify dev` is required locally so the Functions
and Blobs run — plain `vite` only serves the UI.)

## Deploy

Push to GitHub, connect the repo in Netlify (settings come from `netlify.toml`),
set the three environment variables, and deploy.

---

The original SecureVault HTML app is preserved in `_legacy/`.

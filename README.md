# Dunya — Simple email-OTP login (React + Netlify)

A very simple login: enter any email + any password, receive a **6-digit code by
email**, enter it, and you're in. The email sending and form handling run
entirely on **Netlify** (Netlify Functions + Netlify Forms). No database.

## How it works

1. **`src/App.jsx`** — the React UI: login form → OTP screen → success.
2. **`netlify/functions/send-otp.js`** — generates a random 6-digit code, emails
   it via Gmail (nodemailer), and returns a *signed token* (HMAC) that binds the
   code + email + a 10-minute expiry. The code itself is never stored anywhere.
3. **`netlify/functions/verify-otp.js`** — recomputes the HMAC to check the code.
4. **Netlify Forms** — each login email is also recorded under the form named
   `login` (the hidden form in `index.html`), visible in Netlify → Forms.

## Configure (do this once)

Your Gmail App Password and a signing secret are set as **environment
variables** — they are never written into the code or committed.

In **Netlify → Site settings → Environment variables**, add:

| Key                  | Value                                               |
| -------------------- | --------------------------------------------------- |
| `GMAIL_USER`         | the Gmail address that sends the codes              |
| `GMAIL_APP_PASSWORD` | your 16-char Gmail App Password, **no spaces**      |
| `OTP_SECRET`         | a long random string (see below)                    |

Generate an `OTP_SECRET`:

```powershell
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

> Your App Password `vgdp sbgd jgut cyuu` → enter it as `vgdpsbgdjgutcyuu`
> (Gmail shows it with spaces for readability; paste it without them).

## Run locally

```powershell
npm install
npm install -g netlify-cli
```

Copy `.env.example` to `.env`, fill in the three values, then:

```powershell
netlify dev
```

Open http://localhost:8888.

## Deploy

Push to GitHub and connect the repo in Netlify (build command `npm run build`,
publish dir `dist`, functions dir `netlify/functions` — already in
`netlify.toml`). Set the three environment variables above, then deploy.

---

The original SecureVault HTML app is preserved in `_legacy/`.

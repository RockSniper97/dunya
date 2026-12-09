import { useState, useRef, useEffect, useCallback } from 'react';

const STEP = { AUTH: 'auth', OTP: 'otp', RESET: 'reset', HOME: 'home' };
const SESSION_KEY = 'dunya.session';
const EMAIL_KEY = 'dunya.email';
const ADMIN_KEY = 'dunya.isAdmin';

export default function App() {
  const [step, setStep] = useState(STEP.AUTH);
  const [session, setSession] = useState(() => localStorage.getItem(SESSION_KEY) || '');
  const [email, setEmail] = useState(() => localStorage.getItem(EMAIL_KEY) || '');
  const [isAdmin, setIsAdmin] = useState(() => localStorage.getItem(ADMIN_KEY) === '1');

  useEffect(() => {
    if (session) setStep(STEP.HOME);
  }, []); // eslint-disable-line

  function onSignedIn(sess, addr, admin) {
    localStorage.setItem(SESSION_KEY, sess);
    localStorage.setItem(EMAIL_KEY, addr);
    localStorage.setItem(ADMIN_KEY, admin ? '1' : '0');
    setSession(sess);
    setEmail(addr);
    setIsAdmin(!!admin);
    setStep(STEP.HOME);
  }

  function signOut() {
    localStorage.removeItem(SESSION_KEY);
    localStorage.removeItem(EMAIL_KEY);
    localStorage.removeItem(ADMIN_KEY);
    setSession('');
    setEmail('');
    setIsAdmin(false);
    setStep(STEP.AUTH);
  }

  return (
    <div className="page">
      <div className="orbs" aria-hidden="true"><span /><span /><span /></div>
      {step === STEP.AUTH && (
        <Auth
          toOtp={(addr) => { setEmail(addr); setStep(STEP.OTP); }}
          toReset={() => setStep(STEP.RESET)}
        />
      )}
      {step === STEP.OTP && <Otp email={email} onVerified={onSignedIn} back={() => setStep(STEP.AUTH)} />}
      {step === STEP.RESET && <ResetFlow back={() => setStep(STEP.AUTH)} />}
      {step === STEP.HOME && (isAdmin
        ? <AdminDashboard session={session} email={email} signOut={signOut} />
        : <Welcome email={email} signOut={signOut} />)}
    </div>
  );
}

/* ------------------------------------------------------------------ Auth */
function Auth({ toOtp, toReset }) {
  const [mode, setMode] = useState('login'); // 'login' | 'signup'
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPw, setShowPw] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  function switchMode(m) { setMode(m); setError(''); setNotice(''); }

  async function submit(e) {
    e.preventDefault();
    setError(''); setNotice('');
    if (!email.trim() || !password) { setError('Enter an email and a password.'); return; }
    setLoading(true);
    try {
      const res = await fetch('/.netlify/functions/send-otp', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: email.trim(), password, mode }),
      });
      const data = await res.json();
      if (!res.ok) {
        // Logging in but no account yet → send them to Sign up.
        if (mode === 'login' && res.status === 404) {
          setMode('signup');
          setNotice("No account with that email yet — create one below.");
          return;
        }
        throw new Error(data.error || 'Something went wrong.');
      }
      sessionStorage.setItem('dunya.otpToken', data.token);
      sessionStorage.setItem('dunya.sentTo', data.sentTo || email.trim());
      toOtp(email.trim().toLowerCase());
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <main className="card">
      <Brand />
      <div className="tabs">
        <button className={mode === 'login' ? 'tab active' : 'tab'} onClick={() => switchMode('login')} type="button">Sign in</button>
        <button className={mode === 'signup' ? 'tab active' : 'tab'} onClick={() => switchMode('signup')} type="button">Sign up</button>
      </div>

      <form onSubmit={submit} noValidate>
        <h1>{mode === 'login' ? 'Welcome back' : 'Create your vault'}</h1>
        <p className="sub">We'll email you a 6-digit code to confirm it's you.</p>

        <label className="field">
          <span>Email</span>
          <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="you@example.com" autoComplete="email" required />
        </label>
        <label className="field">
          <span>{mode === 'login' ? 'Password' : 'Choose a password'}</span>
          <div className="pw">
            <input type={showPw ? 'text' : 'password'} value={password} onChange={(e) => setPassword(e.target.value)} placeholder="••••••••" autoComplete={mode === 'login' ? 'current-password' : 'new-password'} required />
            <button type="button" className="ghost" onClick={() => setShowPw((v) => !v)}>{showPw ? 'Hide' : 'Show'}</button>
          </div>
        </label>

        {notice && <p className="notice">{notice}</p>}
        {error && <p className="error">{error}</p>}
        <button className="btn" type="submit" disabled={loading}>{loading ? 'Sending code…' : 'Continue'}</button>

        {mode === 'login' && (
          <div className="row"><button type="button" className="link" onClick={toReset}>Forgot password?</button></div>
        )}
      </form>
    </main>
  );
}

/* ------------------------------------------------------------- ResetFlow */
function ResetFlow({ back }) {
  const [phase, setPhase] = useState('request'); // 'request' | 'confirm' | 'done'
  const [email, setEmail] = useState('');
  const [code, setCode] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [sentTo, setSentTo] = useState('');

  async function requestCode(e) {
    e.preventDefault();
    setError('');
    if (!email.trim()) { setError('Enter your email.'); return; }
    setLoading(true);
    try {
      const res = await fetch('/.netlify/functions/send-otp', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: email.trim(), mode: 'reset' }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Could not send the code.');
      sessionStorage.setItem('dunya.resetToken', data.token);
      setSentTo(data.sentTo || email.trim());
      setPhase('confirm');
    } catch (err) { setError(err.message); }
    finally { setLoading(false); }
  }

  async function confirm(e) {
    e.preventDefault();
    setError('');
    if (code.length !== 6) { setError('Enter the 6-digit code.'); return; }
    if (!newPassword) { setError('Enter a new password.'); return; }
    setLoading(true);
    try {
      const res = await fetch('/.netlify/functions/reset-password', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: sessionStorage.getItem('dunya.resetToken'), code, newPassword }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Could not reset the password.');
      sessionStorage.removeItem('dunya.resetToken');
      setPhase('done');
    } catch (err) { setError(err.message); }
    finally { setLoading(false); }
  }

  return (
    <main className="card">
      <Brand />
      {phase === 'request' && (
        <form onSubmit={requestCode} noValidate>
          <h1>Reset password</h1>
          <p className="sub">Enter your email and we'll send a 6-digit code.</p>
          <label className="field">
            <span>Email</span>
            <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="you@example.com" autoComplete="email" required />
          </label>
          {error && <p className="error">{error}</p>}
          <button className="btn" type="submit" disabled={loading}>{loading ? 'Sending code…' : 'Send reset code'}</button>
          <div className="row"><button type="button" className="link" onClick={back}>← Back to sign in</button></div>
        </form>
      )}

      {phase === 'confirm' && (
        <form onSubmit={confirm} noValidate>
          <h1>Enter code & new password</h1>
          <p className="sub">We sent a 6-digit code to <b>{sentTo}</b>.</p>
          <OtpInput value={code} onChange={setCode} />
          <label className="field">
            <span>New password</span>
            <input type="password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} placeholder="New password" autoComplete="new-password" required />
          </label>
          {error && <p className="error">{error}</p>}
          <button className="btn" type="submit" disabled={loading}>{loading ? 'Saving…' : 'Reset password'}</button>
          <div className="row"><button type="button" className="link" onClick={back}>← Cancel</button></div>
        </form>
      )}

      {phase === 'done' && (
        <div className="done">
          <div className="check">✓</div>
          <h1>Password updated</h1>
          <p className="sub">You can now sign in with your new password.</p>
          <button className="btn" type="button" onClick={back}>Back to sign in</button>
        </div>
      )}
    </main>
  );
}

/* ------------------------------------------------------------------ OTP */
function Otp({ email, onVerified, back }) {
  const [code, setCode] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const sentTo = sessionStorage.getItem('dunya.sentTo') || email;

  async function verify(e) {
    e.preventDefault();
    setError('');
    if (code.length !== 6) { setError('Enter the 6-digit code.'); return; }
    setLoading(true);
    try {
      const res = await fetch('/.netlify/functions/verify-otp', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: sessionStorage.getItem('dunya.otpToken'), code }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Invalid or expired code.');
      sessionStorage.removeItem('dunya.otpToken');
      onVerified(data.session, data.email, data.isAdmin);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <main className="card">
      <Brand />
      <form onSubmit={verify} noValidate>
        <h1>Enter your code</h1>
        <p className="sub">We sent a 6-digit code to <b>{sentTo}</b>.</p>
        <OtpInput value={code} onChange={setCode} />
        {error && <p className="error">{error}</p>}
        <button className="btn" type="submit" disabled={loading}>{loading ? 'Verifying…' : 'Verify & unlock'}</button>
        <div className="row"><button type="button" className="link" onClick={back}>← Back</button></div>
      </form>
    </main>
  );
}

function OtpInput({ value, onChange }) {
  const refs = useRef([]);
  useEffect(() => { refs.current[0]?.focus(); }, []);
  const digits = value.padEnd(6, ' ').slice(0, 6).split('');
  function setDigit(i, d) {
    const clean = d.replace(/\D/g, '').slice(-1);
    const arr = value.padEnd(6, ' ').split('');
    arr[i] = clean || ' ';
    onChange(arr.join('').replace(/\s/g, ''));
    if (clean && i < 5) refs.current[i + 1]?.focus();
  }
  function onKeyDown(i, e) { if (e.key === 'Backspace' && !digits[i].trim() && i > 0) refs.current[i - 1]?.focus(); }
  function onPaste(e) {
    const t = (e.clipboardData.getData('text') || '').replace(/\D/g, '').slice(0, 6);
    if (t) { e.preventDefault(); onChange(t); refs.current[Math.min(t.length, 5)]?.focus(); }
  }
  return (
    <div className="otp" onPaste={onPaste}>
      {[0, 1, 2, 3, 4, 5].map((i) => (
        <input key={i} ref={(el) => (refs.current[i] = el)} inputMode="numeric" maxLength={1} value={digits[i].trim()} onChange={(e) => setDigit(i, e.target.value)} onKeyDown={(e) => onKeyDown(i, e)} />
      ))}
    </div>
  );
}

/* ------------------------------------------------------------- Welcome */
// Regular (non-admin) users: a simple welcome screen.
function Welcome({ email, signOut }) {
  return (
    <main className="card">
      <div className="vault-head">
        <span className="who-email">{email}</span>
        <button className="link" onClick={signOut}>Sign out</button>
      </div>
      <div className="done" style={{ marginTop: 10 }}>
        <div className="check">👋</div>
        <h1>Welcome, {email.split('@')[0]}!</h1>
        <p className="sub">You're signed in to Dunya. Thanks for joining.</p>
        <button className="btn" type="button" onClick={signOut}>Sign out</button>
      </div>
    </main>
  );
}

/* --------------------------------------------------------- AdminDashboard */
// Admin only: list of accounts that signed up, with delete.
function AdminDashboard({ session, email, signOut }) {
  const [accounts, setAccounts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const api = useCallback(async (method, body) => {
    const res = await fetch('/.netlify/functions/accounts', {
      method,
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${session}` },
      body: body ? JSON.stringify(body) : undefined,
    });
    if (res.status === 401) { signOut(); throw new Error('Session expired. Please sign in again.'); }
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Request failed.');
    return data;
  }, [session, signOut]);

  const load = useCallback(async () => {
    setLoading(true); setError('');
    try { const d = await api('GET'); setAccounts(d.accounts); }
    catch (e) { setError(e.message); }
    finally { setLoading(false); }
  }, [api]);

  useEffect(() => { load(); }, [load]);

  async function remove(addr) {
    if (!window.confirm(`Delete account ${addr}?`)) return;
    try { await api('DELETE', { email: addr }); setAccounts((x) => x.filter((a) => a.email !== addr)); }
    catch (err) { setError(err.message); }
  }

  function copy(text) { navigator.clipboard?.writeText(text); }

  const fmt = (ts) => (ts ? new Date(ts).toLocaleString() : '—');

  return (
    <main className="card vault">
      <div className="vault-head">
        <span className="badge">ADMIN</span>
        <div className="who">
          <span className="who-email">{email}</span>
          <button className="link" onClick={signOut}>Sign out</button>
        </div>
      </div>

      <div className="welcome">👋 Welcome back, admin — <b>{email}</b></div>

      <div className="vault-title">
        <h1>Accounts</h1>
        <button className="btn-mini" onClick={load}>Refresh</button>
      </div>
      <p className="sub">{accounts.length} registered account{accounts.length === 1 ? '' : 's'}. Passwords are stored hashed (scrypt) and are never shown.</p>

      {error && <p className="error">{error}</p>}
      {loading ? (
        <p className="sub">Loading…</p>
      ) : accounts.length === 0 ? (
        <p className="empty">No accounts yet.</p>
      ) : (
        <ul className="list">
          {accounts.map((a) => (
            <li key={a.email} className="item">
              <div className="item-main">
                <div className="item-site">{a.email} {a.isAdmin && <span className="badge small">admin</span>}</div>
                <div className="item-user">Signed up: {fmt(a.createdAt)}</div>
                <div className="item-pw">
                  <span className="pw-label">Encrypted password (AES-256-GCM):</span>
                  <code title={a.encrypted || ''}>{a.encrypted || '— (created before encryption)'}</code>
                </div>
              </div>
              <div className="item-actions">
                {a.encrypted && <button className="chip" onClick={() => copy(a.encrypted)}>Copy</button>}
                {!a.isAdmin && <button className="chip danger" onClick={() => remove(a.email)}>Delete</button>}
              </div>
            </li>
          ))}
        </ul>
      )}
    </main>
  );
}

/* ------------------------------------------------------------------ bits */
// Brand label intentionally removed per request — renders nothing.
function Brand() {
  return null;
}

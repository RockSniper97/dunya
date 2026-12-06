import { useState, useRef, useEffect } from 'react';

// Two steps: the credentials form, then the 6-digit OTP screen.
const STEP_LOGIN = 'login';
const STEP_OTP = 'otp';
const STEP_DONE = 'done';

export default function App() {
  const [step, setStep] = useState(STEP_LOGIN);
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPw, setShowPw] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  // The signed token returned by send-otp; carries the hashed OTP + expiry.
  const [token, setToken] = useState('');
  const [code, setCode] = useState('');

  // Also record the attempt in Netlify Forms (non-blocking, optional).
  async function recordInNetlifyForms(addr) {
    try {
      const body = new URLSearchParams({ 'form-name': 'login', email: addr, 'bot-field': '' });
      await fetch('/', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: body.toString() });
    } catch {
      /* ignore — form logging is best-effort */
    }
  }

  async function handleLogin(e) {
    e.preventDefault();
    setError('');
    setNotice('');
    if (!email.trim() || !password) {
      setError('Please enter an email and a password.');
      return;
    }
    setLoading(true);
    try {
      const res = await fetch('/.netlify/functions/send-otp', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: email.trim() }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Could not send the code.');
      setToken(data.token);
      recordInNetlifyForms(email.trim());
      setStep(STEP_OTP);
      setNotice(`We sent a 6-digit code to ${email.trim()}.`);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  async function handleVerify(e) {
    e.preventDefault();
    setError('');
    if (code.length !== 6) {
      setError('Enter the 6-digit code.');
      return;
    }
    setLoading(true);
    try {
      const res = await fetch('/.netlify/functions/verify-otp', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token, code, email: email.trim() }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Invalid or expired code.');
      setStep(STEP_DONE);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  async function resend() {
    setCode('');
    setError('');
    await handleLogin({ preventDefault() {} });
  }

  return (
    <div className="page">
      <div className="orbs" aria-hidden="true"><span /><span /><span /></div>

      <main className="card">
        <div className="brand">
          <span className="dot" />
          <span className="brand-name">Dunya</span>
        </div>

        {step === STEP_LOGIN && (
          <form onSubmit={handleLogin} noValidate>
            <h1>Welcome back</h1>
            <p className="sub">Sign in and we'll email you a 6-digit code.</p>

            <label className="field">
              <span>Email</span>
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@example.com"
                autoComplete="email"
                required
              />
            </label>

            <label className="field">
              <span>Password</span>
              <div className="pw">
                <input
                  type={showPw ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Your password"
                  autoComplete="current-password"
                  required
                />
                <button type="button" className="ghost" onClick={() => setShowPw((v) => !v)}>
                  {showPw ? 'Hide' : 'Show'}
                </button>
              </div>
            </label>

            {error && <p className="error">{error}</p>}

            <button className="btn" type="submit" disabled={loading}>
              {loading ? 'Sending code…' : 'Continue'}
            </button>
          </form>
        )}

        {step === STEP_OTP && (
          <form onSubmit={handleVerify} noValidate>
            <h1>Enter your code</h1>
            <p className="sub">{notice}</p>

            <OtpInput value={code} onChange={setCode} />

            {error && <p className="error">{error}</p>}

            <button className="btn" type="submit" disabled={loading}>
              {loading ? 'Verifying…' : 'Verify & sign in'}
            </button>

            <div className="row">
              <button type="button" className="link" onClick={() => { setStep(STEP_LOGIN); setCode(''); setError(''); }}>
                ← Back
              </button>
              <button type="button" className="link" onClick={resend} disabled={loading}>
                Resend code
              </button>
            </div>
          </form>
        )}

        {step === STEP_DONE && (
          <div className="done">
            <div className="check">✓</div>
            <h1>You're in</h1>
            <p className="sub">Signed in as {email.trim()}.</p>
            <button className="btn" type="button" onClick={() => { setStep(STEP_LOGIN); setEmail(''); setPassword(''); setCode(''); setToken(''); setNotice(''); }}>
              Sign out
            </button>
          </div>
        )}
      </main>
    </div>
  );
}

// Six single-digit boxes that behave like one input.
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

  function onKeyDown(i, e) {
    if (e.key === 'Backspace' && !digits[i].trim() && i > 0) refs.current[i - 1]?.focus();
  }

  function onPaste(e) {
    const text = (e.clipboardData.getData('text') || '').replace(/\D/g, '').slice(0, 6);
    if (text) { e.preventDefault(); onChange(text); refs.current[Math.min(text.length, 5)]?.focus(); }
  }

  return (
    <div className="otp" onPaste={onPaste}>
      {[0, 1, 2, 3, 4, 5].map((i) => (
        <input
          key={i}
          ref={(el) => (refs.current[i] = el)}
          inputMode="numeric"
          maxLength={1}
          value={digits[i].trim()}
          onChange={(e) => setDigit(i, e.target.value)}
          onKeyDown={(e) => onKeyDown(i, e)}
        />
      ))}
    </div>
  );
}

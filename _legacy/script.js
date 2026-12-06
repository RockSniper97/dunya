/* ==========================================================
   SecureVault — Password Manager
   ----------------------------------------------------------
   Security model
   • Master password  → PBKDF2-SHA256 (600k iterations, random 16-byte salt)
                      → non-extractable AES-256-GCM CryptoKey (memory only)
   • Each entry's password + notes are encrypted with AES-GCM using a fresh
     random 12-byte IV. The entry id is bound as additional authenticated
     data so ciphertext cannot be swapped between entries.
   • The master password and the key are NEVER stored. A small encrypted
     "verifier" is stored to check the master password on login/unlock.
   • Only encrypted data (plus non-secret labels such as site name, URL and
     username) is saved to localStorage.
   • Passwords are decrypted only on request (reveal / copy / edit) and are
     wiped from memory on lock, logout, auto-hide or tab switch.
   ========================================================== */
'use strict';

(() => {
  /* ---------------------------------------------------------
     1. Constants & state
  --------------------------------------------------------- */
  const STORAGE_KEY = 'securevault.v1';
  const PBKDF2_ITERATIONS = 600000;
  const VERIFIER_AAD = 'verifier';
  const VERIFIER_VALUE = 'securevault-v1';
  const MIN_MASTER_LENGTH = 10;
  const REVEAL_MS = 10000;          // auto-hide revealed passwords
  const CLIPBOARD_CLEAR_MS = 30000; // clear clipboard after copying a password
  const CATEGORIES = ['Social', 'Work', 'Finance', 'Shopping', 'Email', 'Entertainment', 'Other'];
  const CHARSETS = {
    upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    lower: 'abcdefghijklmnopqrstuvwxyz',
    numbers: '0123456789',
    symbols: '!@#$%^&*()-_=+[]{};:,.<>?/~'
  };
  const TYPE_KEYS = ['upper', 'lower', 'numbers', 'symbols'];
  const COMMON = ['password', 'qwerty', 'letmein', 'admin', 'welcome', 'iloveyou', '12345', 'abc123', 'monkey', 'dragon', 'football', 'login'];
  const VIEW_TITLES = { dashboard: 'Dashboard', vault: 'My Vault', generator: 'Password Generator', settings: 'Settings' };

  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const SVG_NS = 'http://www.w3.org/2000/svg';

  const state = {
    userKey: null,           // normalised username of logged-in account
    key: null,               // CryptoKey (memory only) — null when locked
    view: 'dashboard',
    editingId: null,
    revealed: new Map(),     // entry id -> { password, notes, timer }
    filters: { q: '', cat: 'all', strength: 'all', sort: 'newest' },
    lastActivity: Date.now(),
    clipTimer: null
  };
  const genOpts = { length: 16, upper: true, lower: true, numbers: true, symbols: true, avoidAmbiguous: false };
  const failedLogins = new Map();
  let db = { version: 1, lastUser: '', users: {} };

  class UserError extends Error {}

  /* ---------------------------------------------------------
     2. Small DOM helpers
  --------------------------------------------------------- */
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  /** Create an element. Text is always inserted as text nodes (no innerHTML => no XSS). */
  function h(tag, props = {}, ...children) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) {
      if (v == null || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'text') el.textContent = v;
      else if (k.startsWith('on')) el.addEventListener(k.slice(2).toLowerCase(), v);
      else el.setAttribute(k, v === true ? '' : v);
    }
    for (const c of children.flat()) {
      if (c == null || c === false) continue;
      el.append(c.nodeType ? c : document.createTextNode(String(c)));
    }
    return el;
  }

  function icon(name, cls = 'icon') {
    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('class', cls);
    svg.setAttribute('aria-hidden', 'true');
    const use = document.createElementNS(SVG_NS, 'use');
    use.setAttribute('href', '#i-' + name);
    svg.append(use);
    return svg;
  }

  function iconBtn(name, label, onClick, extra = '') {
    return h('button', { class: ('btn-icon ' + extra).trim(), type: 'button', 'aria-label': label, title: label, onClick }, icon(name));
  }

  function toast(message, type = 'info') {
    const t = h('div', { class: 'toast ' + type, role: 'status' },
      icon(type === 'error' ? 'alert' : type === 'success' ? 'check' : 'shield'),
      h('span', { text: message }));
    $('#toasts').append(t);
    setTimeout(() => { t.classList.add('out'); setTimeout(() => t.remove(), 300); }, 3500);
  }

  async function withBusy(btn, fn) {
    btn.classList.add('busy');
    btn.disabled = true;
    try { return await fn(); }
    finally { btn.classList.remove('busy'); btn.disabled = false; }
  }

  function errMsg(e) {
    if (e instanceof UserError) return e.message;
    console.error(e);
    return 'Something went wrong. Please try again.';
  }

  const fmtDate = (ts) => new Date(ts).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
  function timeAgo(ts) {
    const s = Math.max(0, Math.floor((Date.now() - ts) / 1000));
    if (s < 60) return 'just now';
    if (s < 3600) return Math.floor(s / 60) + ' min ago';
    if (s < 86400) return Math.floor(s / 3600) + ' h ago';
    if (s < 86400 * 30) return Math.floor(s / 86400) + ' d ago';
    return fmtDate(ts);
  }
  function hashString(str) { let x = 0; for (let i = 0; i < str.length; i++) x = (x * 31 + str.charCodeAt(i)) >>> 0; return x; }

  function makeAvatar(name, small = false) {
    const hue = hashString(name) % 360;
    const el = h('div', { class: 'avatar' + (small ? ' sm' : ''), text: (name.trim()[0] || '?').toUpperCase(), 'aria-hidden': 'true' });
    el.style.background = `linear-gradient(135deg, hsl(${hue} 72% 56%), hsl(${(hue + 55) % 360} 72% 40%))`;
    return el;
  }

  /* ---------------------------------------------------------
     3. Cryptography (Web Crypto API)
  --------------------------------------------------------- */
  const b64 = {
    enc(buf) {
      const bytes = new Uint8Array(buf);
      let s = '';
      for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
      return btoa(s);
    },
    dec(str) {
      const s = atob(str);
      const out = new Uint8Array(s.length);
      for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
      return out;
    }
  };

  const randomBytes = (n) => crypto.getRandomValues(new Uint8Array(n));

  /** Unbiased secure random integer in [0, max) using rejection sampling. */
  function randomInt(max) {
    const limit = Math.floor(0x100000000 / max) * max;
    const buf = new Uint32Array(1);
    do { crypto.getRandomValues(buf); } while (buf[0] >= limit);
    return buf[0] % max;
  }

  /** PBKDF2-SHA256 -> AES-GCM 256 key. The key is non-extractable. */
  async function deriveKey(password, salt, iterations) {
    const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
      base,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  /** Encrypt a JSON value. Output = base64(iv[12] || ciphertext+tag). */
  async function encryptJSON(key, obj, aad) {
    const iv = randomBytes(12);
    const ct = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: enc.encode(aad) }, key, enc.encode(JSON.stringify(obj)));
    const out = new Uint8Array(12 + ct.byteLength);
    out.set(iv);
    out.set(new Uint8Array(ct), 12);
    return b64.enc(out);
  }

  async function decryptJSON(key, data, aad) {
    const bytes = b64.dec(data);
    const pt = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: bytes.slice(0, 12), additionalData: enc.encode(aad) }, key, bytes.slice(12));
    return JSON.parse(dec.decode(pt));
  }

  /* ---------------------------------------------------------
     4. Password strength & generator
  --------------------------------------------------------- */
  function assessStrength(pw) {
    if (!pw) return { label: 'Weak', score: 0, pct: 0, empty: true };
    let pool = 0;
    if (/[a-z]/.test(pw)) pool += 26;
    if (/[A-Z]/.test(pw)) pool += 26;
    if (/\d/.test(pw)) pool += 10;
    if (/[^A-Za-z0-9]/.test(pw)) pool += 32;
    let bits = pw.length * Math.log2(pool || 1);
    // Penalise repetition, sequences and common words
    bits *= Math.min(1, new Set(pw).size / (pw.length * 0.6));
    if (/(.)\1{2,}/.test(pw)) bits -= 10;
    if (/(012|123|234|345|456|567|678|789|abc|bcd|cde|def|qwe|wer|ert|asd|sdf|zxc)/i.test(pw)) bits -= 10;
    const lower = pw.toLowerCase();
    if (COMMON.some((c) => lower.includes(c))) bits -= 20;
    if (COMMON.includes(lower)) bits = Math.min(bits, 8);
    bits = Math.max(0, bits);
    const label = bits >= 65 ? 'Strong' : bits >= 40 ? 'Medium' : 'Weak';
    return { label, score: Math.min(100, Math.round((bits / 80) * 100)), pct: Math.min(100, Math.max(6, (bits / 80) * 100)) };
  }

  function generatePassword(opts) {
    const sets = TYPE_KEYS.filter((k) => opts[k]).map((k) => (opts.avoidAmbiguous ? CHARSETS[k].replace(/[O0Il1]/g, '') : CHARSETS[k]));
    if (!sets.length) throw new UserError('Select at least one character type.');
    const length = Math.max(opts.length, sets.length);
    const all = sets.join('');
    const chars = sets.map((s) => s[randomInt(s.length)]); // guarantee one of each chosen type
    while (chars.length < length) chars.push(all[randomInt(all.length)]);
    for (let i = chars.length - 1; i > 0; i--) { // Fisher–Yates with secure RNG
      const j = randomInt(i + 1);
      [chars[i], chars[j]] = [chars[j], chars[i]];
    }
    return chars.join('');
  }

  /** Strength meter widget. Call .update(password) to refresh it. */
  function createMeter() {
    const fill = h('span');
    const bar = h('div', { class: 'meter', role: 'presentation' }, fill);
    const label = h('span', { class: 'meter-label' });
    const wrap = h('div', { class: 'meter-wrap', 'aria-live': 'polite' }, bar, label);
    wrap.update = (pw) => {
      const s = assessStrength(pw);
      fill.style.width = (s.empty ? 0 : s.pct) + '%';
      bar.dataset.level = s.label.toLowerCase();
      label.textContent = s.empty ? '' : s.label;
    };
    return wrap;
  }
  const badge = (label) => h('span', { class: 'badge ' + label.toLowerCase(), text: label });

  /* ---------------------------------------------------------
     5. Storage (localStorage — encrypted data only)
  --------------------------------------------------------- */
  function loadDB() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      const parsed = raw ? JSON.parse(raw) : null;
      if (parsed && typeof parsed === 'object' && parsed.users && typeof parsed.users === 'object') return parsed;
    } catch (e) { console.error(e); }
    return { version: 1, lastUser: '', users: {} };
  }
  function saveDB() {
    try { localStorage.setItem(STORAGE_KEY, JSON.stringify(db)); return true; }
    catch (e) { console.error(e); toast('Could not save data. Browser storage may be full or disabled.', 'error'); return false; }
  }
  const acct = () => db.users[state.userKey];
  const normUser = (u) => u.trim().toLowerCase();

  /* ---------------------------------------------------------
     6. Authentication
  --------------------------------------------------------- */
  function checkThrottle(k) {
    const f = failedLogins.get(k);
    if (f && f.until > Date.now()) {
      throw new UserError(`Too many failed attempts. Try again in ${Math.ceil((f.until - Date.now()) / 1000)}s.`);
    }
  }
  function registerFail(k) {
    const f = failedLogins.get(k) || { count: 0, until: 0 };
    f.count++;
    if (f.count >= 5) f.until = Date.now() + Math.min(300000, 15000 * 2 ** (f.count - 5));
    failedLogins.set(k, f);
  }

  /** Verify a master password; returns the derived CryptoKey on success. */
  async function verifyMaster(userKey, password) {
    checkThrottle(userKey);
    const acc = db.users[userKey];
    if (!acc) {
      await deriveKey(password, randomBytes(16), PBKDF2_ITERATIONS); // equalise timing
      registerFail(userKey);
      throw new UserError('Incorrect username or master password.');
    }
    const key = await deriveKey(password, b64.dec(acc.salt), acc.iterations);
    try {
      const v = await decryptJSON(key, acc.verifier, VERIFIER_AAD);
      if (v.check !== VERIFIER_VALUE) throw new Error('bad verifier');
    } catch {
      registerFail(userKey);
      throw new UserError('Incorrect username or master password.');
    }
    failedLogins.delete(userKey);
    return key;
  }

  function validateNewMaster(pw, confirm) {
    if (pw.length < MIN_MASTER_LENGTH) throw new UserError(`Master password must be at least ${MIN_MASTER_LENGTH} characters.`);
    if (assessStrength(pw).label === 'Weak') throw new UserError('That master password is too weak. Add length, mixed case, numbers or symbols.');
    if (pw !== confirm) throw new UserError('Passwords do not match.');
  }

  async function signUp(username, password, confirm, ack) {
    const name = username.trim();
    if (name.length < 3) throw new UserError('Username must be at least 3 characters.');
    if (/[\u0000-\u001f]/.test(name)) throw new UserError('Username contains invalid characters.');
    validateNewMaster(password, confirm);
    if (!ack) throw new UserError('Please confirm that you understand the master password cannot be recovered.');
    const userKey = normUser(name);
    if (db.users[userKey]) throw new UserError('An account with this username already exists on this device.');
    const salt = randomBytes(16);
    const key = await deriveKey(password, salt, PBKDF2_ITERATIONS);
    const verifier = await encryptJSON(key, { check: VERIFIER_VALUE }, VERIFIER_AAD);
    db.users[userKey] = {
      username: name, salt: b64.enc(salt), iterations: PBKDF2_ITERATIONS, verifier,
      entries: [], settings: { autoLockMin: 5 }, createdAt: Date.now()
    };
    db.lastUser = name;
    if (!saveDB()) { delete db.users[userKey]; throw new UserError('Could not create the account.'); }
    return { userKey, key };
  }

  /* ---------------------------------------------------------
     7. Screens, lock, logout, inactivity
  --------------------------------------------------------- */
  function showScreen(which) {
    $('#auth-screen').hidden = which !== 'auth';
    $('#lock-screen').hidden = which !== 'lock';
    $('#app').hidden = which !== 'app';
  }

  function setInputVisible(input, visible) {
    input.type = visible ? 'text' : 'password';
    const btn = $(`[data-toggle="${input.id}"]`);
    if (btn) {
      btn.querySelector('use').setAttribute('href', visible ? '#i-eye-off' : '#i-eye');
      btn.setAttribute('aria-label', visible ? 'Hide password' : 'Show password');
    }
  }

  /** Clear every password field and re-mask it. */
  function resetSecretFields() {
    $$('.pw-input').forEach((i) => { i.value = ''; setInputVisible(i, false); });
    ['#signup-meter', '#cp-meter', '#e-meter'].forEach((s) => $(s).firstChild && $(s).firstChild.update(''));
  }

  function clearRevealed() {
    state.revealed.forEach((r) => clearTimeout(r.timer));
    state.revealed.clear();
  }

  function wipeSensitiveUI() {
    clearRevealed();
    ['#vault-grid', '#recent-list', '#gen-dashboard', '#gen-page'].forEach((s) => $(s).replaceChildren());
    ['#entry-dialog', '#confirm-dialog'].forEach((s) => { const d = $(s); if (d.open) d.close(); });
    $('#entry-form').reset();
    resetSecretFields();
    closeSidebar();
  }

  function lock(reason) {
    if (!state.key) return;
    state.key = null;
    wipeSensitiveUI();
    $('#lock-user').textContent = acct().username;
    $('#lock-reason').textContent = reason || 'Enter your master password to continue.';
    $('#unlock-error').textContent = '';
    showScreen('lock');
    $('#unlock-pass').focus();
  }

  function logout(message) {
    state.key = null;
    state.userKey = null;
    wipeSensitiveUI();
    $('#login-form').reset();
    $('#login-user').value = db.lastUser || '';
    $('#login-error').textContent = '';
    showScreen('auth');
    switchTab('login');
    if (message) toast(message, 'info');
  }

  function bumpActivity() { state.lastActivity = Date.now(); }
  ['mousemove', 'mousedown', 'keydown', 'touchstart', 'scroll', 'wheel'].forEach((ev) =>
    document.addEventListener(ev, bumpActivity, { passive: true, capture: true }));

  setInterval(() => {
    if (!state.key) return;
    const limit = acct().settings.autoLockMin * 60000;
    const left = limit - (Date.now() - state.lastActivity);
    if (left <= 0) { lock('Locked automatically after inactivity.'); return; }
    const s = Math.ceil(left / 1000);
    $('#autolock-timer').textContent = `Auto-lock in ${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
  }, 1000);

  // Hide revealed passwords whenever the tab is hidden.
  document.addEventListener('visibilitychange', () => {
    if (document.hidden && state.key && state.revealed.size) { clearRevealed(); renderVault(); }
  });

  function enterApp(userKey, key) {
    state.userKey = userKey;
    state.key = key;
    state.filters = { q: '', cat: 'all', strength: 'all', sort: 'newest' };
    $('#vault-search').value = '';
    $('#vault-cat').value = 'all';
    $('#vault-strength').value = 'all';
    $('#vault-sort').value = 'newest';
    bumpActivity();
    const acc = acct();
    $('#side-user').textContent = acc.username;
    const old = $('#side-avatar');
    old.replaceWith(Object.assign(makeAvatar(acc.username, true), { id: 'side-avatar' }));
    showScreen('app');
    renderAll();
    setView('dashboard');
  }

  /* ---------------------------------------------------------
     8. Clipboard
  --------------------------------------------------------- */
  async function copyText(text, label, sensitive = false) {
    let ok = false;
    try { await navigator.clipboard.writeText(text); ok = true; }
    catch {
      const ta = h('textarea', { class: 'sr-copy', readonly: true });
      ta.value = text;
      document.body.append(ta);
      ta.select();
      try { ok = document.execCommand('copy'); } catch { ok = false; }
      ta.remove();
    }
    if (!ok) { toast('Could not copy to the clipboard.', 'error'); return; }
    toast(sensitive ? `${label} copied. Clipboard clears in 30s.` : `${label} copied.`, 'success');
    if (sensitive) {
      clearTimeout(state.clipTimer);
      state.clipTimer = setTimeout(() => { navigator.clipboard?.writeText('').catch(() => {}); }, CLIPBOARD_CLEAR_MS);
    }
  }

  /* ---------------------------------------------------------
     9. Password generator widget
  --------------------------------------------------------- */
  function createGenerator(container, { saveButton = false } = {}) {
    container.replaceChildren();
    const output = h('input', { class: 'gen-output', type: 'text', readonly: true, spellcheck: 'false', autocomplete: 'off', 'aria-label': 'Generated password' });
    const meter = createMeter();
    const err = h('p', { class: 'form-error', role: 'alert' });
    const lenVal = h('strong', { text: String(genOpts.length) });
    const slider = h('input', { type: 'range', min: 8, max: 64, value: genOpts.length, 'aria-label': 'Password length' });

    const regen = () => {
      err.textContent = '';
      try { output.value = generatePassword(genOpts); meter.update(output.value); }
      catch (e) { err.textContent = errMsg(e); }
    };
    slider.addEventListener('input', () => { genOpts.length = +slider.value; lenVal.textContent = slider.value; regen(); });

    const options = [
      ['upper', 'Uppercase (A–Z)'], ['lower', 'Lowercase (a–z)'], ['numbers', 'Numbers (0–9)'],
      ['symbols', 'Symbols (!@#$)'], ['avoidAmbiguous', 'Avoid look-alikes (O/0, l/1)']
    ].map(([k, label]) => {
      const cb = h('input', { type: 'checkbox' });
      cb.checked = genOpts[k];
      cb.addEventListener('change', () => {
        genOpts[k] = cb.checked;
        if (!TYPE_KEYS.some((t) => genOpts[t])) {
          genOpts[k] = true; cb.checked = true;
          toast('At least one character type must be selected.', 'error');
        }
        regen();
      });
      return h('label', { class: 'chip' }, cb, h('span', { text: label }));
    });

    const actions = h('div', { class: 'btn-row' },
      h('button', { class: 'btn btn-primary', type: 'button', onClick: () => output.value && copyText(output.value, 'Password', true) }, icon('copy'), 'Copy Password'),
      h('button', { class: 'btn btn-ghost', type: 'button', onClick: regen }, icon('refresh'), 'Regenerate'),
      saveButton && h('button', { class: 'btn btn-ghost', type: 'button', onClick: () => output.value && openEntryDialog(null, output.value) }, icon('plus'), 'Save to vault'));

    container.append(
      h('div', { class: 'gen-output-row' }, output, iconBtn('refresh', 'Generate new password', regen)),
      meter,
      h('div', { class: 'gen-body' },
        h('div', { class: 'range-row' }, h('label', { text: 'Length' }), slider, lenVal),
        h('div', { class: 'chips' }, options),
        err),
      actions);
    regen();
  }

  /* ---------------------------------------------------------
     10. Vault: rendering
  --------------------------------------------------------- */
  function parseUrl(value) {
    let v = value.trim();
    if (!v) return null;
    if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(v)) v = 'https://' + v;
    try {
      const u = new URL(v);
      if (!['http:', 'https:'].includes(u.protocol)) return false;
      if (!u.hostname.includes('.') && u.hostname !== 'localhost') return false;
      return u;
    } catch { return false; }
  }

  function getFiltered() {
    const f = state.filters;
    const q = f.q.trim().toLowerCase();
    const list = acct().entries.filter((e) => {
      if (f.cat !== 'all' && e.category !== f.cat) return false;
      if (f.strength !== 'all' && e.strength.toLowerCase() !== f.strength) return false;
      if (q && ![e.name, e.url, e.username, e.category].some((v) => (v || '').toLowerCase().includes(q))) return false;
      return true;
    });
    const sorters = {
      newest: (a, b) => b.createdAt - a.createdAt,
      oldest: (a, b) => a.createdAt - b.createdAt,
      name: (a, b) => a.name.localeCompare(b.name),
      weakest: (a, b) => a.score - b.score
    };
    return list.sort(sorters[f.sort] || sorters.newest);
  }

  function renderAll() {
    $('#nav-count').textContent = String(acct().entries.length);
    renderDashboard();
    renderVault();
    renderSettings();
  }

  function renderDashboard() {
    const list = acct().entries;
    const count = (l) => list.filter((e) => e.strength === l).length;
    const strong = count('Strong'), medium = count('Medium'), weak = count('Weak'), total = list.length;
    $('#stat-total').textContent = total;
    $('#stat-strong').textContent = strong;
    $('#stat-medium').textContent = medium;
    $('#stat-weak').textContent = weak;

    const score = total ? Math.round(list.reduce((s, e) => s + e.score, 0) / total) : 0;
    $('#health-score').textContent = score;
    const bar = $('#health-bar');
    bar.replaceChildren();
    if (total) {
      [['s', strong], ['m', medium], ['w', weak]].forEach(([c, n]) => {
        const seg = h('span', { class: c });
        seg.style.width = (n / total) * 100 + '%';
        bar.append(seg);
      });
    }
    $('#health-text').textContent = !total ? 'Add passwords to see your security overview.'
      : weak ? `${weak} weak password${weak > 1 ? 's' : ''} should be updated.`
      : medium ? `${medium} password${medium > 1 ? 's' : ''} could be stronger.`
      : 'Excellent! All your passwords are strong.';

    const recent = $('#recent-list');
    recent.replaceChildren();
    const items = [...list].sort((a, b) => b.createdAt - a.createdAt).slice(0, 5);
    if (!items.length) recent.append(h('p', { class: 'muted', text: 'Nothing saved yet. Use “Add password” to create your first entry.' }));
    items.forEach((e) => recent.append(
      h('button', { class: 'recent-item', type: 'button', onClick: () => { state.filters.q = e.name; $('#vault-search').value = e.name; renderVault(); setView('vault'); } },
        makeAvatar(e.name, true),
        h('div', { class: 'meta' }, h('strong', { text: e.name }), h('small', { text: `${e.username} · ${timeAgo(e.createdAt)}` })),
        badge(e.strength))));
  }

  function renderVault() {
    if (!state.key) return;
    const grid = $('#vault-grid');
    grid.replaceChildren();
    const total = acct().entries.length;
    const list = getFiltered();
    $('#nav-count').textContent = String(total);
    const empty = $('#vault-empty');
    empty.hidden = list.length > 0;
    if (!list.length) {
      $('#empty-title').textContent = total ? 'No passwords match' : 'Your vault is empty';
      $('#empty-text').textContent = total ? 'Try a different search or filter.' : 'Add your first password to get started.';
      $('#vault-empty-add').hidden = total > 0;
    }
    list.forEach((e) => grid.append(entryCard(e)));
  }

  function entryCard(e) {
    const rev = state.revealed.get(e.id);
    const url = e.url ? parseUrl(e.url) : null;
    const pwVal = h('span', { class: 'val pw' + (rev ? '' : ' masked'), text: rev ? rev.password : '••••••••••••' });

    const card = h('article', { class: 'entry' },
      h('div', { class: 'entry-top' },
        makeAvatar(e.name),
        h('div', { class: 'entry-title' },
          h('h3', { text: e.name }),
          url ? h('a', { href: url.href, target: '_blank', rel: 'noopener noreferrer' }, url.hostname, icon('external'))
              : h('span', { class: 'muted', text: 'No URL' })),
        h('div', { class: 'entry-actions' },
          iconBtn('edit', 'Edit', () => openEntryDialog(e)),
          iconBtn('trash', 'Delete', () => deleteEntry(e), 'danger'))),
      h('div', { class: 'cred' }, h('span', { class: 'lbl', text: 'Username' }),
        h('span', { class: 'val', text: e.username, title: e.username }),
        iconBtn('copy', 'Copy username', () => copyText(e.username, 'Username'))),
      h('div', { class: 'cred' }, h('span', { class: 'lbl', text: 'Password' }), pwVal,
        iconBtn(rev ? 'eye-off' : 'eye', rev ? 'Hide password' : 'Reveal password', () => toggleReveal(e)),
        iconBtn('copy', 'Copy password', () => copyPassword(e))),
      rev && rev.notes ? h('div', { class: 'notes', text: rev.notes }) : null,
      rev ? h('span', { class: 'reveal-hint', text: 'Visible for 10 seconds, then hidden automatically.' }) : null,
      h('div', { class: 'entry-foot' }, badge(e.strength), h('span', { class: 'tag', text: e.category }),
        h('span', { class: 'when', text: 'Updated ' + fmtDate(e.updatedAt) })));
    return card;
  }

  function renderSettings() {
    const acc = acct();
    $('#autolock-select').value = String(acc.settings.autoLockMin);
    const info = $('#settings-info');
    info.replaceChildren();
    [['Account', acc.username], ['Created', fmtDate(acc.createdAt)], ['Saved passwords', acc.entries.length],
     ['Encryption', 'AES-256-GCM'], ['Key derivation', `PBKDF2-SHA256 · ${acc.iterations.toLocaleString()} iterations`]]
      .forEach(([k, v]) => info.append(h('div', { class: 'info-row' }, h('span', { text: k }), h('span', { text: String(v) }))));
  }

  function setView(v) {
    state.view = v;
    $$('.view').forEach((s) => { s.hidden = s.id !== 'view-' + v; });
    $$('.nav-item[data-view]').forEach((b) => b.classList.toggle('active', b.dataset.view === v));
    $('#view-title').textContent = VIEW_TITLES[v];
    if (v === 'dashboard') { renderDashboard(); createGenerator($('#gen-dashboard')); }
    if (v === 'generator') createGenerator($('#gen-page'), { saveButton: true });
    if (v === 'vault') renderVault();
    if (v === 'settings') renderSettings();
    closeSidebar();
    window.scrollTo(0, 0);
  }

  /* ---------------------------------------------------------
     11. Vault: reveal / copy / add / edit / delete
  --------------------------------------------------------- */
  async function decryptEntry(e) {
    try { return await decryptJSON(state.key, e.secret, e.id); }
    catch (err) { console.error(err); throw new UserError('Could not decrypt this entry. The data may be corrupted.'); }
  }

  async function toggleReveal(e) {
    if (state.revealed.has(e.id)) { clearTimeout(state.revealed.get(e.id).timer); state.revealed.delete(e.id); renderVault(); return; }
    try {
      const s = await decryptEntry(e);
      const timer = setTimeout(() => { state.revealed.delete(e.id); renderVault(); }, REVEAL_MS);
      state.revealed.set(e.id, { password: s.password, notes: s.notes || '', timer });
      renderVault();
    } catch (err) { toast(errMsg(err), 'error'); }
  }

  async function copyPassword(e) {
    try {
      const cached = state.revealed.get(e.id);
      const pw = cached ? cached.password : (await decryptEntry(e)).password;
      await copyText(pw, 'Password', true);
    } catch (err) { toast(errMsg(err), 'error'); }
  }

  function confirmAction({ title, message, confirmText = 'Delete' }) {
    return new Promise((resolve) => {
      $('#confirm-title').textContent = title;
      $('#confirm-message').textContent = message;
      $('#confirm-ok').textContent = confirmText;
      const d = $('#confirm-dialog');
      d.returnValue = '';
      d.addEventListener('close', () => resolve(d.returnValue === 'ok'), { once: true });
      d.showModal();
    });
  }

  async function deleteEntry(e) {
    const ok = await confirmAction({
      title: 'Delete this password?',
      message: `“${e.name}” will be permanently removed from your vault. This cannot be undone.`,
      confirmText: 'Delete'
    });
    if (!ok || !state.key) return;
    const acc = acct();
    const before = acc.entries;
    acc.entries = before.filter((x) => x.id !== e.id);
    if (!saveDB()) { acc.entries = before; return; }
    const r = state.revealed.get(e.id);
    if (r) { clearTimeout(r.timer); state.revealed.delete(e.id); }
    renderAll();
    toast('Password deleted.', 'success');
  }

  async function openEntryDialog(entry, prefillPassword = '') {
    if (!state.key) return;
    const form = $('#entry-form');
    form.reset();
    $('#entry-error').textContent = '';
    resetSecretFields();
    state.editingId = entry ? entry.id : null;
    $('#entry-title').textContent = entry ? 'Edit password' : 'Add password';
    if (entry) {
      let secret;
      try { secret = await decryptEntry(entry); } catch (err) { toast(errMsg(err), 'error'); return; }
      $('#e-name').value = entry.name;
      $('#e-url').value = entry.url || '';
      $('#e-user').value = entry.username;
      $('#e-pass').value = secret.password;
      $('#e-category').value = entry.category;
      $('#e-notes').value = secret.notes || '';
    } else {
      $('#e-pass').value = prefillPassword;
      $('#e-category').value = 'Other';
    }
    $('#e-meter').firstChild.update($('#e-pass').value);
    $('#entry-dialog').showModal();
    $('#e-name').focus();
  }

  async function saveEntry(ev) {
    ev.preventDefault();
    const err = $('#entry-error');
    err.textContent = '';
    const name = $('#e-name').value.trim();
    const urlRaw = $('#e-url').value.trim();
    const username = $('#e-user').value.trim();
    const password = $('#e-pass').value;
    const category = $('#e-category').value;
    const notes = $('#e-notes').value.trim();

    if (!name) { err.textContent = 'Please enter a website or application name.'; $('#e-name').focus(); return; }
    let url = '';
    if (urlRaw) {
      const u = parseUrl(urlRaw);
      if (!u) { err.textContent = 'Please enter a valid http(s) URL, e.g. https://example.com'; $('#e-url').focus(); return; }
      url = u.href;
    }
    if (!username) { err.textContent = 'Please enter a username or email.'; $('#e-user').focus(); return; }
    if (!password) { err.textContent = 'Please enter or generate a password.'; $('#e-pass').focus(); return; }
    if (!CATEGORIES.includes(category)) { err.textContent = 'Invalid category.'; return; }
    if (!state.key) return;

    const submit = $('#entry-form button[type="submit"]');
    await withBusy(submit, async () => {
      try {
        const acc = acct();
        const existing = state.editingId ? acc.entries.find((x) => x.id === state.editingId) : null;
        const id = existing ? existing.id : crypto.randomUUID();
        const secret = await encryptJSON(state.key, { password, notes }, id);
        const st = assessStrength(password);
        const now = Date.now();
        const record = {
          id, name, url, username, category, strength: st.label, score: st.score, secret,
          createdAt: existing ? existing.createdAt : now, updatedAt: now
        };
        const before = acc.entries;
        acc.entries = existing ? before.map((x) => (x.id === id ? record : x)) : [...before, record];
        if (!saveDB()) { acc.entries = before; return; }
        const r = state.revealed.get(id);
        if (r) { clearTimeout(r.timer); state.revealed.delete(id); }
        $('#entry-dialog').close();
        renderAll();
        toast(existing ? 'Password updated.' : 'Password saved and encrypted.', 'success');
      } catch (e) { err.textContent = errMsg(e); }
    });
  }

  /* ---------------------------------------------------------
     12. Settings actions
  --------------------------------------------------------- */
  async function changeMaster(current, next, confirm) {
    if (!current) throw new UserError('Enter your current master password.');
    validateNewMaster(next, confirm);
    if (next === current) throw new UserError('The new master password must be different from the current one.');
    await verifyMaster(state.userKey, current);
    const acc = acct();
    const plain = [];
    for (const e of acc.entries) plain.push(await decryptEntry(e));
    const salt = randomBytes(16);
    const newKey = await deriveKey(next, salt, PBKDF2_ITERATIONS);
    const verifier = await encryptJSON(newKey, { check: VERIFIER_VALUE }, VERIFIER_AAD);
    const entries = [];
    for (let i = 0; i < acc.entries.length; i++) {
      entries.push({ ...acc.entries[i], secret: await encryptJSON(newKey, plain[i], acc.entries[i].id) });
    }
    const backup = { salt: acc.salt, iterations: acc.iterations, verifier: acc.verifier, entries: acc.entries };
    Object.assign(acc, { salt: b64.enc(salt), iterations: PBKDF2_ITERATIONS, verifier, entries });
    if (!saveDB()) { Object.assign(acc, backup); throw new UserError('Could not save the new master password.'); }
    state.key = newKey;
    clearRevealed();
  }

  function exportBackup() {
    const acc = acct();
    const payload = {
      app: 'SecureVault', version: 1, exportedAt: new Date().toISOString(), username: acc.username,
      kdf: { name: 'PBKDF2-SHA256', iterations: acc.iterations, salt: acc.salt },
      verifier: acc.verifier, entries: acc.entries
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const a = h('a', { href: URL.createObjectURL(blob), download: `securevault-backup-${new Date().toISOString().slice(0, 10)}.json` });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    toast('Encrypted backup downloaded.', 'success');
  }

  function sanitizeEntry(r) {
    if (!r || typeof r !== 'object') return null;
    const s = (v, max) => (typeof v === 'string' ? v.slice(0, max) : '');
    const id = s(r.id, 64);
    if (!id || typeof r.secret !== 'string') return null;
    const num = (v, d) => (Number.isFinite(v) ? v : d);
    return {
      id, name: s(r.name, 100) || 'Untitled', url: s(r.url, 2048), username: s(r.username, 200),
      category: CATEGORIES.includes(r.category) ? r.category : 'Other',
      strength: ['Weak', 'Medium', 'Strong'].includes(r.strength) ? r.strength : 'Weak',
      score: Math.min(100, Math.max(0, num(r.score, 0))), secret: r.secret,
      createdAt: num(r.createdAt, Date.now()), updatedAt: num(r.updatedAt, Date.now())
    };
  }

  async function importBackup(file) {
    if (file.size > 5 * 1024 * 1024) throw new UserError('That file is too large.');
    let data;
    try { data = JSON.parse(await file.text()); } catch { throw new UserError('That file is not valid JSON.'); }
    const acc = acct();
    if (!data || data.app !== 'SecureVault' || !Array.isArray(data.entries)) throw new UserError('Not a SecureVault backup file.');
    if (!data.kdf || data.kdf.salt !== acc.salt) throw new UserError('This backup was made with a different master password, so it cannot be merged into this vault.');
    let added = 0;
    for (const raw of data.entries) {
      const e = sanitizeEntry(raw);
      if (!e || acc.entries.some((x) => x.id === e.id)) continue;
      try { await decryptJSON(state.key, e.secret, e.id); } catch { continue; } // skip anything that fails authentication
      acc.entries.push(e);
      added++;
    }
    if (added && !saveDB()) throw new UserError('Could not save imported entries.');
    return added;
  }

  /* ---------------------------------------------------------
     13. Event wiring
  --------------------------------------------------------- */
  function switchTab(which) {
    const login = which === 'login';
    $('#tab-login').classList.toggle('active', login);
    $('#tab-signup').classList.toggle('active', !login);
    $('#tab-login').setAttribute('aria-selected', String(login));
    $('#tab-signup').setAttribute('aria-selected', String(!login));
    $('#login-form').hidden = !login;
    $('#signup-form').hidden = login;
    (login ? $('#login-user') : $('#signup-user')).focus();
  }

  function closeSidebar() { $('#sidebar').classList.remove('open'); $('#scrim').classList.remove('show'); }

  function wireEvents() {
    // Show / hide password toggles (event delegation)
    document.addEventListener('click', (ev) => {
      const btn = ev.target.closest('[data-toggle]');
      if (!btn) return;
      const input = document.getElementById(btn.dataset.toggle);
      setInputVisible(input, input.type === 'password');
    });

    // Strength meters on password inputs
    const signupMeter = createMeter(); $('#signup-meter').append(signupMeter);
    const cpMeter = createMeter(); $('#cp-meter').append(cpMeter);
    const entryMeter = createMeter(); $('#e-meter').append(entryMeter);
    $('#signup-pass').addEventListener('input', (e) => signupMeter.update(e.target.value));
    $('#cp-new').addEventListener('input', (e) => cpMeter.update(e.target.value));
    $('#e-pass').addEventListener('input', (e) => entryMeter.update(e.target.value));

    // Auth tabs
    $('#tab-login').addEventListener('click', () => switchTab('login'));
    $('#tab-signup').addEventListener('click', () => switchTab('signup'));

    // Login
    $('#login-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const err = $('#login-error');
      err.textContent = '';
      const user = $('#login-user').value;
      const pass = $('#login-pass').value;
      if (!user.trim() || !pass) { err.textContent = 'Enter your username and master password.'; return; }
      await withBusy(ev.submitter || $('#login-form button[type="submit"]'), async () => {
        try {
          const userKey = normUser(user);
          const key = await verifyMaster(userKey, pass);
          db.lastUser = db.users[userKey].username;
          saveDB();
          $('#login-form').reset();
          resetSecretFields();
          enterApp(userKey, key);
        } catch (e) { err.textContent = errMsg(e); }
      });
    });

    // Sign up
    $('#signup-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const err = $('#signup-error');
      err.textContent = '';
      await withBusy(ev.submitter || $('#signup-form button[type="submit"]'), async () => {
        try {
          const { userKey, key } = await signUp($('#signup-user').value, $('#signup-pass').value, $('#signup-confirm').value, $('#signup-ack').checked);
          $('#signup-form').reset();
          resetSecretFields();
          enterApp(userKey, key);
          toast('Vault created. Welcome to SecureVault!', 'success');
        } catch (e) { err.textContent = errMsg(e); }
      });
    });

    // Unlock
    $('#unlock-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const err = $('#unlock-error');
      err.textContent = '';
      const pass = $('#unlock-pass').value;
      if (!pass) { err.textContent = 'Enter your master password.'; return; }
      await withBusy(ev.submitter || $('#unlock-form button[type="submit"]'), async () => {
        try {
          const key = await verifyMaster(state.userKey, pass);
          state.key = key;
          bumpActivity();
          resetSecretFields();
          showScreen('app');
          renderAll();
          setView(state.view);
        } catch (e) { err.textContent = errMsg(e).replace('username or ', ''); $('#unlock-pass').select(); }
      });
    });
    $('#lock-logout').addEventListener('click', () => logout());

    // Sidebar / navigation
    $$('.nav-item[data-view]').forEach((b) => b.addEventListener('click', () => setView(b.dataset.view)));
    $('#btn-lock').addEventListener('click', () => lock('Vault locked manually.'));
    $('#btn-logout').addEventListener('click', () => logout('You have been logged out.'));
    $('#btn-menu').addEventListener('click', () => { $('#sidebar').classList.add('open'); $('#scrim').classList.add('show'); });
    $('#scrim').addEventListener('click', closeSidebar);
    $('#btn-view-all').addEventListener('click', () => setView('vault'));
    $('#btn-add').addEventListener('click', () => openEntryDialog(null));
    $('#vault-empty-add').addEventListener('click', () => openEntryDialog(null));

    // Vault filters
    const catSel = $('#vault-cat');
    catSel.append(h('option', { value: 'all', text: 'All categories' }), ...CATEGORIES.map((c) => h('option', { value: c, text: c })));
    $('#e-category').append(...CATEGORIES.map((c) => h('option', { value: c, text: c })));
    $('#vault-search').addEventListener('input', (e) => { state.filters.q = e.target.value; renderVault(); });
    catSel.addEventListener('change', (e) => { state.filters.cat = e.target.value; renderVault(); });
    $('#vault-strength').addEventListener('change', (e) => { state.filters.strength = e.target.value; renderVault(); });
    $('#vault-sort').addEventListener('change', (e) => { state.filters.sort = e.target.value; renderVault(); });

    // Entry dialog
    $('#entry-form').addEventListener('submit', saveEntry);
    $('#entry-cancel').addEventListener('click', () => $('#entry-dialog').close());
    $('#entry-close').addEventListener('click', () => $('#entry-dialog').close());
    $('#btn-gen-entry').addEventListener('click', () => {
      try {
        const pw = generatePassword(genOpts);
        $('#e-pass').value = pw;
        setInputVisible($('#e-pass'), true);
        entryMeter.update(pw);
      } catch (e) { toast(errMsg(e), 'error'); }
    });
    $$('dialog').forEach((d) => d.addEventListener('mousedown', (e) => { if (e.target === d) d.close(); }));
    $('#entry-dialog').addEventListener('close', () => { $('#entry-form').reset(); resetSecretFields(); state.editingId = null; });

    // Settings
    $('#autolock-select').addEventListener('change', (e) => {
      acct().settings.autoLockMin = +e.target.value;
      if (saveDB()) { bumpActivity(); toast(`Auto-lock set to ${e.target.value} minute${e.target.value === '1' ? '' : 's'}.`, 'success'); }
    });
    $('#cp-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const err = $('#cp-error');
      err.textContent = '';
      await withBusy(ev.submitter || $('#cp-form button[type="submit"]'), async () => {
        try {
          await changeMaster($('#cp-current').value, $('#cp-new').value, $('#cp-confirm').value);
          $('#cp-form').reset();
          resetSecretFields();
          toast('Master password updated. All entries were re-encrypted.', 'success');
        } catch (e) { err.textContent = errMsg(e).replace('username or ', ''); }
      });
    });
    $('#btn-export').addEventListener('click', exportBackup);
    $('#btn-import').addEventListener('click', () => $('#import-file').click());
    $('#import-file').addEventListener('change', async (e) => {
      const file = e.target.files[0];
      e.target.value = '';
      if (!file) return;
      try {
        const n = await importBackup(file);
        renderAll();
        toast(n ? `Imported ${n} entr${n === 1 ? 'y' : 'ies'}.` : 'No new entries to import.', n ? 'success' : 'info');
      } catch (err) { toast(errMsg(err), 'error'); }
    });
    $('#btn-delete-account').addEventListener('click', async (ev) => {
      const err = $('#del-error');
      err.textContent = '';
      const pass = $('#del-pass').value;
      if (!pass) { err.textContent = 'Enter your master password to confirm.'; return; }
      await withBusy(ev.currentTarget, async () => {
        try {
          await verifyMaster(state.userKey, pass);
          const ok = await confirmAction({ title: 'Delete your entire vault?', message: 'Every saved password will be permanently erased from this device. This cannot be undone.', confirmText: 'Delete everything' });
          if (!ok) return;
          delete db.users[state.userKey];
          if (db.lastUser && !Object.values(db.users).some((u) => u.username === db.lastUser)) db.lastUser = '';
          saveDB();
          logout('Your vault was deleted.');
        } catch (e) { err.textContent = errMsg(e).replace('username or ', ''); }
      });
    });
  }

  /* ---------------------------------------------------------
     14. Init
  --------------------------------------------------------- */
  function init() {
    if (!window.crypto || !crypto.subtle || !crypto.randomUUID) {
      const f = $('#fatal');
      f.hidden = false;
      f.textContent = 'This browser does not support the Web Crypto API in this context. Open the app over HTTPS or localhost in a modern browser.';
      return;
    }
    db = loadDB();
    wireEvents();
    $('#login-user').value = db.lastUser || '';
    showScreen('auth');
    switchTab(Object.keys(db.users).length ? 'login' : 'signup');
  }

  init();
})();

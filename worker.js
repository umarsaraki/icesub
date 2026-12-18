import html from './index.html';
import { SERVICES, price, run } from './provider.js';

const E = new TextEncoder(), now = () => Date.now();
const J = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { 'content-type': 'application/json' } });
const err = (m, s = 400) => J({ error: m }, s);
const b64 = b => btoa(String.fromCharCode(...new Uint8Array(b)));
const key = (s, a, u) => crypto.subtle.importKey('raw', E.encode(s), a, false, u);
const pbk = async (v, salt, env) => b64(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: E.encode(salt + env.SECRET), iterations: 100000 }, await key(v, 'PBKDF2', ['deriveBits']), 256));
const mac = async (d, env) => b64(await crypto.subtle.sign('HMAC', await key(env.SECRET, { name: 'HMAC', hash: 'SHA-256' }, ['sign']), E.encode(d)));
const rnd = () => b64(crypto.getRandomValues(new Uint8Array(12)));
const rid = p => p + now().toString(36).toUpperCase() + Math.random().toString(36).slice(2, 6).toUpperCase();
const phoneOk = p => /^0(2[0-9]|5[0-9])\d{7}$/.test(p || '');
const sign = async (id, env) => { const p = id + '.' + (now() + 2592e6); return p + '.' + await mac(p, env); };
// ---- WebAuthn (device fingerprint) helpers ----
const u8 = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - s.length % 4) % 4)), c => c.charCodeAt(0));
const b64u = b => b64(b).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const sha = d => crypto.subtle.digest('SHA-256', d);
const derToRaw = d => { const o = new Uint8Array(64); let i = 2; for (let k = 0; k < 2; k++) { i++; const l = d[i++]; let s = d.slice(i, i + l); i += l; while (s.length > 32) s = s.slice(1); o.set(s, k * 32 + 32 - s.length); } return o; };
const newChal = async (DB, uid) => { const c = b64u(crypto.getRandomValues(new Uint8Array(32))); await DB.prepare('INSERT INTO chal VALUES(?,?,?)').bind(c, uid, now() + 12e4).run(); return c; };
// checks clientDataJSON and burns the one-time challenge
async function clientOk(DB, u, cdB64, type, uid) {
  let cd; try { cd = JSON.parse(new TextDecoder().decode(u8(cdB64))); } catch { return null; }
  if (cd.type !== type || cd.origin !== u.origin) return null;
  const r = await DB.prepare('DELETE FROM chal WHERE c=? AND uid=? AND exp>?').bind(cd.challenge, uid, now()).run();
  return r.meta.changes === 1 ? cd : null;
}

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT,phone TEXT UNIQUE,pw TEXT,pws TEXT,pin TEXT,pins TEXT,pw_fails INT DEFAULT 0,pin_fails INT DEFAULT 0,status TEXT DEFAULT 'active',created INT,email TEXT,username TEXT,ref_code TEXT,referred_by INT)`,
  `CREATE TABLE IF NOT EXISTS wallets(user_id INT,type TEXT,bal INT DEFAULT 0 CHECK(bal>=0),PRIMARY KEY(user_id,type))`,
  `CREATE TABLE IF NOT EXISTS ledger(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INT,wallet TEXT,amount INT,ref TEXT,kind TEXT,created INT,bal_after INT,note TEXT)`,
  `CREATE TABLE IF NOT EXISTS txns(id TEXT PRIMARY KEY,user_id INT,kind TEXT,title TEXT,amount INT,status TEXT,wallet TEXT,pref TEXT,created INT,meta TEXT,rcpt TEXT)`,
  `CREATE TABLE IF NOT EXISTS deposits(ref TEXT PRIMARY KEY,user_id INT,kind TEXT,ghs INT,cur TEXT,pay TEXT,status TEXT,created INT)`,
  `CREATE TABLE IF NOT EXISTS quotes(id TEXT PRIMARY KEY,user_id INT,cur TEXT,amt TEXT,rate REAL,fee INT,ghs INT,exp INT,used INT DEFAULT 0)`,
  `CREATE TABLE IF NOT EXISTS withdrawals(id TEXT PRIMARY KEY,user_id INT,amount INT,fee INT,method TEXT,account TEXT,status TEXT,note TEXT,created INT)`,
  `CREATE TABLE IF NOT EXISTS tickets(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INT,subject TEXT,msg TEXT,status TEXT DEFAULT 'open',reply TEXT,created INT)`,
  `CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INT,msg TEXT,created INT)`,
  `CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY,v TEXT)`,
  `CREATE TABLE IF NOT EXISTS creds(id TEXT PRIMARY KEY,user_id INT,pub TEXT,created INT)`,
  `CREATE TABLE IF NOT EXISTS chal(c TEXT PRIMARY KEY,uid INT,exp INT)`,
  `CREATE INDEX IF NOT EXISTS i_tx ON txns(user_id,created)`,
];
const IDX = [
  'CREATE UNIQUE INDEX IF NOT EXISTS u_email ON users(email)',
  'CREATE UNIQUE INDEX IF NOT EXISTS u_user ON users(username)',
  'CREATE UNIQUE INDEX IF NOT EXISTS u_ref ON users(ref_code)',
  'CREATE INDEX IF NOT EXISTS i_led ON ledger(user_id,wallet,id)',
  'CREATE INDEX IF NOT EXISTS i_ledref ON ledger(ref)',
];
let ready;

// ---- wallet helpers (atomic: D1 batch runs as one transaction) ----
const ledgerSql = `INSERT INTO ledger(user_id,wallet,amount,ref,kind,created,bal_after,note) SELECT ?,?,?,?,?,?,(SELECT bal FROM wallets WHERE user_id=? AND type=?),? WHERE changes()=1`;
const led = (DB, uid, w, amt, ref, kind, note = null) => DB.prepare(ledgerSql).bind(uid, w, amt, ref, kind, now(), uid, w, note);
const debit = async (DB, uid, w, amt, ref, kind) => (await DB.batch([
  DB.prepare('UPDATE wallets SET bal=bal-? WHERE user_id=? AND type=? AND bal>=?').bind(amt, uid, w, amt),
  led(DB, uid, w, -amt, ref, kind),
]))[0].meta.changes === 1;
// returns money once only: guarded by the transaction status change
const refundTx = (DB, t, kind = 'refund') => DB.batch([
  DB.prepare("UPDATE txns SET status='failed' WHERE id=? AND status IN('processing','pending')").bind(t.id),
  DB.prepare('UPDATE wallets SET bal=bal+? WHERE user_id=? AND type=? AND changes()=1').bind(t.amount, t.user_id, t.wallet),
  led(DB, t.user_id, t.wallet, t.amount, t.id, kind),
]);
const notify = (DB, uid, msg) => DB.prepare('INSERT INTO notes(user_id,msg,created) VALUES(?,?,?)').bind(uid, msg, now()).run();
const setting = async (DB, k, d) => (await DB.prepare('SELECT v FROM settings WHERE k=?').bind(k).first())?.v ?? d;

// ---- Flutterwave ----
async function flwInit(env, u, ref, amount, cur) {
  if (!env.FLW_SECRET) throw new Error('nokey');
  const r = await fetch('https://api.flutterwave.com/v3/payments', {
    method: 'POST', headers: { Authorization: 'Bearer ' + env.FLW_SECRET, 'content-type': 'application/json' },
    body: JSON.stringify({ tx_ref: ref, amount, currency: cur, redirect_url: env.APP_URL + '/', customer: { email: u.phone + '@icesub.app', phonenumber: u.phone, name: u.name }, customizations: { title: 'icesub' } }),
  }).then(r => r.json());
  if (!r.data?.link) throw new Error('flw');
  return r.data.link;
}
// Verifies with Flutterwave server-side, then credits exactly once.
async function settle(env, ref) {
  const DB = env.DB, d = await DB.prepare('SELECT * FROM deposits WHERE ref=?').bind(ref).first();
  if (!d || d.status !== 'pending') return d?.status || 'unknown';
  const r = await fetch('https://api.flutterwave.com/v3/transactions/verify_by_reference?tx_ref=' + encodeURIComponent(ref), { headers: { Authorization: 'Bearer ' + env.FLW_SECRET } }).then(r => r.json()).catch(() => ({}));
  const x = r.data;
  if (!x) return 'pending';
  if (x.status === 'failed') { await DB.batch([DB.prepare("UPDATE deposits SET status='failed' WHERE ref=? AND status='pending'").bind(ref), DB.prepare("UPDATE txns SET status='failed' WHERE id=?").bind(ref)]); return 'failed'; }
  if (x.status !== 'successful' || x.currency !== d.cur || +x.amount < +d.pay) return 'pending';
  const w = d.kind === 'fund' ? 'main' : 'exchange';
  const res = await DB.batch([
    DB.prepare("UPDATE deposits SET status='success' WHERE ref=? AND status='pending'").bind(ref),
    DB.prepare('UPDATE wallets SET bal=bal+? WHERE user_id=? AND type=? AND changes()=1').bind(d.ghs, d.user_id, w),
    led(DB, d.user_id, w, d.ghs, ref, d.kind === 'fund' ? 'deposit' : 'exchange_credit'),
    DB.prepare("UPDATE txns SET status='success' WHERE id=?").bind(ref),
  ]);
  if (res[0].meta.changes === 1) await notify(DB, d.user_id, (w === 'main' ? 'Main Wallet funded: GH₵ ' : 'Exchange Wallet credited: GH₵ ') + (d.ghs / 100).toFixed(2));
  return 'success';
}

async function checkPin(env, u, pin) {
  if (u.pin_fails >= 5) return 'PIN locked. Contact support.';
  if (!/^\d{4}$/.test(pin || '') || await pbk(pin, u.pins, env) !== u.pin) {
    await env.DB.prepare('UPDATE users SET pin_fails=pin_fails+1 WHERE id=?').bind(u.id).run();
    return 'Wrong PIN';
  }
  if (u.pin_fails) await env.DB.prepare('UPDATE users SET pin_fails=0 WHERE id=?').bind(u.id).run();
  return null;
}

// ---- search + wallet history helpers ----
const like = s => '%' + String(s).replace(/[\\%_]/g, '\\$&') + '%';
const dayMs = (d, end) => /^\d{4}-\d{2}-\d{2}$/.test(d || '') ? Date.parse(d + (end ? 'T23:59:59.999Z' : 'T00:00:00Z')) : null; // Ghana runs on GMT (UTC+0)
const SN = { data: 'Data Bundle', airtime: 'Airtime', electricity: 'Electricity', water: 'Water Bills', tv: 'Cable TV', education: 'Education / Exam PIN', sms: 'Bulk SMS' };
// One wallet ledger row joined to its service transaction / withdrawal. `st` is the history status.
const HSQL = `SELECT l.id,l.wallet,l.amount,l.ref,l.kind,l.created,l.bal_after ba,l.note,t.title ttl,t.kind tk,w.id wid,w.amount wamt,w.fee wfee,w.method wmeth,w.status wst,CASE l.kind WHEN 'purchase' THEN CASE t.status WHEN 'success' THEN 'completed' WHEN 'failed' THEN 'reversed' WHEN 'pending' THEN 'pending' WHEN 'processing' THEN 'pending' ELSE 'completed' END WHEN 'withdrawal_reserved' THEN CASE w.status WHEN 'paid' THEN 'completed' WHEN 'rejected' THEN 'reversed' ELSE 'reserved' END ELSE 'completed' END st FROM ledger l LEFT JOIN txns t ON t.id=l.ref LEFT JOIN withdrawals w ON w.id=l.ref WHERE l.user_id=?`;
function hrow(r) {
  const sv = SERVICES[r.tk] ? r.tk : null, nm = SN[r.tk] || r.ttl || 'Service', paid = r.wst === 'paid';
  const T = {
    deposit: ['Wallet Deposit', 'Deposit', 'Main Wallet funded through Flutterwave.'],
    exchange_credit: ['International Payment Credit', 'Exchange Credit', 'Verified international payment credited to your Exchange Wallet.'],
    purchase: [nm + ' Purchase', 'Purchase', 'Payment for ' + nm + ' from your Main Wallet.'],
    refund: ['Refund - ' + nm, 'Refund', 'Money returned to your wallet after the request failed.'],
    withdrawal_reserved: [paid ? 'Withdrawal' : 'Withdrawal Hold', paid ? 'Withdrawal' : 'Withdrawal Hold', paid ? 'Withdrawal paid out.' : r.wst === 'rejected' ? 'Funds were held for a withdrawal that was rejected. They have been released.' : 'Funds are reserved for your withdrawal request. This is not a completed payout yet.'],
    withdrawal_reversed: ['Withdrawal Release', 'Withdrawal Release', 'Reserved funds returned to your Exchange Wallet.'],
    adjustment: ['Wallet Adjustment', 'Adjustment', r.note || 'Authorized wallet adjustment.'],
  }[r.kind] || [r.kind, r.kind, ''];
  return {
    id: r.id, ref: r.ref, kind: r.kind, title: T[0], type: T[1], desc: T[2], wallet: r.wallet, amount: r.amount, dir: r.amount > 0 ? 'in' : 'out',
    status: r.st, created: r.created, svc: sv, txn: sv ? r.ref : null, pay: ['deposit', 'exchange_credit'].includes(r.kind) ? r.ref : null,
    before: r.ba == null ? null : r.ba - r.amount, after: r.ba,
    wd: r.wid ? { amount: r.wamt, fee: r.wfee, net: r.wamt - r.wfee, method: r.wmeth, status: r.wst } : null,
  };
}

export default {
  async fetch(req, env) {
    const u = new URL(req.url);
    if (!u.pathname.startsWith('/api/')) return new Response(html, { headers: { 'content-type': 'text/html;charset=utf-8' } });
    if (!ready) {
      await env.DB.batch(SCHEMA.map(s => env.DB.prepare(s)));
      for (const c of ['email TEXT', 'username TEXT', 'ref_code TEXT', 'referred_by INT']) await env.DB.prepare('ALTER TABLE users ADD COLUMN ' + c).run().catch(() => {}); // for databases made before these columns
      for (const c of ['ledger ADD COLUMN bal_after INT', 'ledger ADD COLUMN note TEXT', 'txns ADD COLUMN meta TEXT', 'txns ADD COLUMN rcpt TEXT']) await env.DB.prepare('ALTER TABLE ' + c).run().catch(() => {}); // for databases made before history
      await env.DB.batch(IDX.map(s => env.DB.prepare(s)));
      ready = 1;
    }
    try { return await route(req, env, u); } catch (e) { console.log(String(e)); return err('Something went wrong. Try again.', 500); }
  },
};

async function route(req, env, u) {
  const DB = env.DB, p = u.pathname;
  const b = req.method === 'POST' ? await req.json().catch(() => ({})) : {};

  if (p === '/api/register') {
    const name = String(b.name || '').trim(), phone = String(b.phone || '').trim(), em = String(b.email || '').trim().toLowerCase(), un = String(b.username || '').trim().toLowerCase(), { password, pin } = b;
    if (name.length < 2) return err('Enter your full name');
    if (!phoneOk(phone)) return err('Enter a valid Ghana phone number');
    if (!/^[a-z][a-z0-9_]{2,19}$/.test(un)) return err('Username: 3-20 characters, start with a letter, use letters, numbers or _');
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(em)) return err('Enter a valid email address');
    if (!password || password.length < 6) return err('Password must be at least 6 characters');
    if (!/^\d{4}$/.test(pin || '')) return err('PIN must be 4 digits');
    const dup = await DB.prepare('SELECT phone,email,username FROM users WHERE phone=? OR email=? OR username=?').bind(phone, em, un).first();
    if (dup) return err(dup.phone === phone ? 'This phone number is already registered' : dup.email === em ? 'This email is already registered' : 'This username is taken');
    let rb = null; const rc = String(b.referral || '').trim().toUpperCase();
    if (rc) {
      const r = await DB.prepare('SELECT id,phone,email,username FROM users WHERE ref_code=?').bind(rc).first();
      if (!r) return err('Referral code not found');
      if (r.phone === phone || r.email === em || r.username === un) return err('You cannot use your own referral code');
      rb = r.id;
    }
    const s1 = rnd(), s2 = rnd(), h1 = await pbk(password, s1, env), h2 = await pbk(pin, s2, env); let id;
    for (let i = 0; i < 3 && !id; i++) try { id = (await DB.prepare('INSERT INTO users(name,phone,email,username,ref_code,referred_by,pw,pws,pin,pins,created) VALUES(?,?,?,?,?,?,?,?,?,?,?)').bind(name, phone, em, un, Math.random().toString(36).slice(2, 8).toUpperCase(), rb, h1, s1, h2, s2, now()).run()).meta.last_row_id; } catch {}
    if (!id) return err('Could not create the account. Try again.');
    await DB.batch([DB.prepare("INSERT INTO wallets(user_id,type) VALUES(?,'main')").bind(id), DB.prepare("INSERT INTO wallets(user_id,type) VALUES(?,'exchange')").bind(id)]);
    return J({ token: await sign(id, env) });
  }
  if (p === '/api/login') { // b.id = phone, email or username
    const k = String(b.id || '').trim().toLowerCase();
    const x = k && await DB.prepare('SELECT * FROM users WHERE phone=? OR email=? OR username=?').bind(k, k, k).first();
    if (!x) return err('Wrong login details or password');
    if (x.status !== 'active') return err('Account suspended. Contact support.');
    if (x.pw_fails >= 5) return err('Account locked. Tap Forgot Password to contact support.');
    if (await pbk(b.password || '', x.pws, env) !== x.pw) { await DB.prepare('UPDATE users SET pw_fails=pw_fails+1 WHERE id=?').bind(x.id).run(); return err('Wrong login details or password'); }
    await DB.prepare('UPDATE users SET pw_fails=0 WHERE id=?').bind(x.id).run();
    return J({ token: await sign(x.id, env) });
  }
  if (p === '/api/forgot') { // opens a support ticket; same reply whether or not the account exists
    const k = String(b.id || '').trim().toLowerCase();
    const x = k && await DB.prepare('SELECT id FROM users WHERE phone=? OR email=? OR username=?').bind(k, k, k).first();
    if (x && !await DB.prepare("SELECT 1 a FROM tickets WHERE user_id=? AND subject='Password reset request' AND status='open'").bind(x.id).first())
      await DB.prepare('INSERT INTO tickets(user_id,subject,msg,created) VALUES(?,?,?,?)').bind(x.id, 'Password reset request', 'Customer asked for help to reset password or PIN. Verify identity before resetting.', now()).run();
    return J({ ok: 1 });
  }
  // ---- fingerprint login (WebAuthn). Only a public key is stored; the fingerprint never leaves the phone. ----
  if (p === '/api/bio/challenge') {
    const c = await DB.prepare('SELECT user_id FROM creds WHERE id=?').bind(b.id || '').first();
    if (!c) return err('Fingerprint login is not set up on this phone', 404);
    return J({ challenge: await newChal(DB, c.user_id) });
  }
  if (p === '/api/bio/login') {
    const c = await DB.prepare('SELECT * FROM creds WHERE id=?').bind(b.id || '').first();
    if (!c) return err('Fingerprint login is not set up on this phone', 404);
    try {
      if (!await clientOk(DB, u, b.clientDataJSON, 'webauthn.get', c.user_id)) return err('Fingerprint check expired. Try again.', 401);
      const ad = u8(b.authData), rp = new Uint8Array(await sha(E.encode(u.hostname)));
      if (!rp.every((v, i) => v === ad[i]) || !(ad[32] & 1) || !(ad[32] & 4)) return err('Fingerprint check failed', 401);
      const data = new Uint8Array([...ad, ...new Uint8Array(await sha(u8(b.clientDataJSON)))]);
      const k = await crypto.subtle.importKey('spki', u8(c.pub), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
      if (!await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, k, derToRaw(u8(b.sig)), data)) return err('Fingerprint check failed', 401);
    } catch { return err('Fingerprint check failed', 401); }
    const x = await DB.prepare('SELECT status FROM users WHERE id=?').bind(c.user_id).first();
    if (!x || x.status !== 'active') return err('Account suspended. Contact support.', 403);
    return J({ token: await sign(c.user_id, env) });
  }

  // ---- Flutterwave webhook (signature header checked, then re-verified with Flutterwave) ----
  if (p === '/api/flw/webhook') {
    if (!env.FLW_HASH || req.headers.get('verif-hash') !== env.FLW_HASH) return err('forbidden', 401);
    if (b.data?.tx_ref) await settle(env, b.data.tx_ref);
    return J({ ok: 1 });
  }

  // ---- Admin (header x-admin-key) ----
  if (p.startsWith('/api/admin/')) {
    if (!env.ADMIN_KEY || req.headers.get('x-admin-key') !== env.ADMIN_KEY) return err('forbidden', 403);
    if (p === '/api/admin/overview') {
      const q = s => DB.prepare(s).first();
      return J({
        users: (await q('SELECT COUNT(*) n FROM users')).n,
        wallets: (await DB.prepare('SELECT type,SUM(bal) s FROM wallets GROUP BY type').all()).results,
        txns: (await DB.prepare('SELECT status,COUNT(*) n FROM txns GROUP BY status').all()).results,
        pending_withdrawals: (await q("SELECT COUNT(*) n FROM withdrawals WHERE status IN('pending','approved','processing')")).n,
        open_tickets: (await q("SELECT COUNT(*) n FROM tickets WHERE status='open'")).n,
      });
    }
    if (p === '/api/admin/withdrawals') return J((await DB.prepare('SELECT w.*,u.name,u.phone FROM withdrawals w JOIN users u ON u.id=w.user_id ORDER BY w.created DESC LIMIT 200').all()).results);
    if (p === '/api/admin/withdrawal') { // {id,status:approved|processing|paid|rejected,note}
      const w = await DB.prepare('SELECT * FROM withdrawals WHERE id=?').bind(b.id).first();
      if (!w || ['paid', 'rejected'].includes(w.status)) return err('Not found or already closed');
      if (b.status === 'rejected') {
        await DB.batch([
          DB.prepare("UPDATE withdrawals SET status='rejected',note=? WHERE id=? AND status NOT IN('paid','rejected')").bind(b.note || '', w.id),
          DB.prepare('UPDATE wallets SET bal=bal+? WHERE user_id=? AND type=? AND changes()=1').bind(w.amount, w.user_id, 'exchange'),
          led(DB, w.user_id, 'exchange', w.amount, w.id, 'withdrawal_reversed'),
          DB.prepare("UPDATE txns SET status='failed' WHERE id=?").bind(w.id),
        ]);
      } else if (['approved', 'processing', 'paid'].includes(b.status)) {
        await DB.batch([DB.prepare('UPDATE withdrawals SET status=?,note=? WHERE id=?').bind(b.status, b.note || '', w.id), DB.prepare('UPDATE txns SET status=? WHERE id=?').bind(b.status === 'paid' ? 'success' : 'pending', w.id)]);
      } else return err('Bad status');
      await notify(DB, w.user_id, 'Withdrawal ' + w.id + ': ' + b.status);
      return J({ ok: 1 });
    }
    if (p === '/api/admin/settings') { // {rates:{USD:..},fee_pct,wd_fee_pct}
      for (const k of ['rates', 'fee_pct', 'wd_fee_pct']) if (b[k] !== undefined) await DB.prepare('INSERT OR REPLACE INTO settings VALUES(?,?)').bind(k, JSON.stringify(b[k])).run();
      return J({ ok: 1 });
    }
    if (p === '/api/admin/user') { // {phone,status?,password?,pin?} also unlocks
      const x = await DB.prepare('SELECT * FROM users WHERE phone=?').bind(b.phone).first();
      if (!x) return err('No such user');
      if (b.status) await DB.prepare('UPDATE users SET status=? WHERE id=?').bind(b.status, x.id).run();
      if (b.password) { const s = rnd(); await DB.prepare('UPDATE users SET pw=?,pws=? WHERE id=?').bind(await pbk(b.password, s, env), s, x.id).run(); }
      if (b.pin) { const s = rnd(); await DB.prepare('UPDATE users SET pin=?,pins=? WHERE id=?').bind(await pbk(b.pin, s, env), s, x.id).run(); }
      await DB.prepare('UPDATE users SET pw_fails=0,pin_fails=0 WHERE id=?').bind(x.id).run();
      return J({ ok: 1 });
    }
    if (p === '/api/admin/adjust') { // {phone,wallet:"main|exchange",amount:+/-GH₵,reason} - audited, never below zero
      const x = await DB.prepare('SELECT id FROM users WHERE phone=?').bind(b.phone).first();
      if (!x) return err('No such user');
      const wl = b.wallet === 'exchange' ? 'exchange' : b.wallet === 'main' ? 'main' : null, amt = Math.round(+b.amount * 100), why = String(b.reason || '').trim().slice(0, 200);
      if (!wl || !amt || !why) return err('wallet, amount and reason are required');
      const ref = rid('A');
      const r = await DB.batch([DB.prepare('UPDATE wallets SET bal=bal+? WHERE user_id=? AND type=? AND bal+?>=0').bind(amt, x.id, wl, amt), led(DB, x.id, wl, amt, ref, 'adjustment', why)]);
      if (r[0].meta.changes !== 1) return err('The wallet balance cannot go below zero');
      await notify(DB, x.id, (wl === 'main' ? 'Main' : 'Exchange') + ' Wallet adjustment: ' + (amt > 0 ? '+' : '-') + 'GH₵ ' + (Math.abs(amt) / 100).toFixed(2) + ' · ' + ref);
      return J({ ok: 1, ref });
    }
    if (p === '/api/admin/transactions') { // ?q=&status=&limit=  all customers (id, provider ref, recipient or phone)
      const q = u.searchParams, s = (q.get('q') || '').trim(), w = ['1=1'], a = [];
      if (['success', 'pending', 'processing', 'failed'].includes(q.get('status'))) { w.push('t.status=?'); a.push(q.get('status')); }
      if (s) { w.push("(t.id LIKE ? ESCAPE '\\' OR t.pref LIKE ? ESCAPE '\\' OR t.rcpt LIKE ? ESCAPE '\\' OR us.phone LIKE ? ESCAPE '\\')"); a.push(like(s), like(s), like(s), like(s)); }
      return J((await DB.prepare(`SELECT t.id,t.kind,t.amount,t.status,t.created,t.pref,t.rcpt,us.name,us.phone FROM txns t JOIN users us ON us.id=t.user_id WHERE ${w.join(' AND ')} ORDER BY t.created DESC LIMIT ?`).bind(...a, Math.min(+q.get('limit') || 50, 200)).all()).results);
    }
    if (p === '/api/admin/ledger') { // ?phone=  balances and last 100 wallet movements of one customer
      const x = await DB.prepare('SELECT id,name FROM users WHERE phone=?').bind(u.searchParams.get('phone') || '').first();
      if (!x) return err('No such user');
      return J({ name: x.name, wallets: (await DB.prepare('SELECT type,bal FROM wallets WHERE user_id=?').bind(x.id).all()).results, ledger: (await DB.prepare('SELECT id,wallet,amount,ref,kind,bal_after,note,created FROM ledger WHERE user_id=? ORDER BY id DESC LIMIT 100').bind(x.id).all()).results });
    }
    if (p === '/api/admin/tickets') return J((await DB.prepare('SELECT t.*,u.name,u.phone FROM tickets t JOIN users u ON u.id=t.user_id ORDER BY t.id DESC LIMIT 200').all()).results);
    if (p === '/api/admin/ticket') { await DB.prepare("UPDATE tickets SET reply=?,status='closed' WHERE id=?").bind(b.reply, b.id).run(); return J({ ok: 1 }); }
    return err('Not found', 404);
  }

  // ---- Customer routes (token required) ----
  const [uid, exp, sig] = (req.headers.get('authorization') || '').slice(7).split('.');
  if (!sig || +exp < now() || sig !== await mac(uid + '.' + exp, env)) return err('Please log in again', 401);
  const user = await DB.prepare('SELECT * FROM users WHERE id=?').bind(+uid).first();
  if (!user || user.status !== 'active') return err('Account suspended', 403);

  if (p === '/api/me') {
    const w = (await DB.prepare('SELECT type,bal FROM wallets WHERE user_id=?').bind(user.id).all()).results;
    const bal = t => w.find(x => x.type === t)?.bal || 0;
    const bio = (await DB.prepare('SELECT COUNT(*) n FROM creds WHERE user_id=?').bind(user.id).first()).n > 0;
    return J({ name: user.name, phone: user.phone, email: user.email, username: user.username, ref_code: user.ref_code, bio, main: bal('main'), exchange: bal('exchange') });
  }
  if (p === '/api/bio/begin') {
    const bad = await checkPin(env, user, b.pin); if (bad) return err(bad);
    return J({ challenge: await newChal(DB, user.id), uid: user.id });
  }
  if (p === '/api/bio/enable') {
    if (!b.id || !b.pub || !await clientOk(DB, u, b.clientDataJSON, 'webauthn.create', user.id)) return err('Could not enable fingerprint login. Try again.');
    await DB.prepare('INSERT OR REPLACE INTO creds VALUES(?,?,?,?)').bind(b.id, user.id, b.pub, now()).run();
    return J({ ok: 1 });
  }
  if (p === '/api/bio/disable') {
    const bad = await checkPin(env, user, b.pin); if (bad) return err(bad);
    await (b.id ? DB.prepare('DELETE FROM creds WHERE id=? AND user_id=?').bind(b.id, user.id) : DB.prepare('DELETE FROM creds WHERE user_id=?').bind(user.id)).run();
    return J({ ok: 1 });
  }
  // ---- TRANSACTION: service purchases and delivery ----
  if (p === '/api/transactions') {
    const q = u.searchParams, lim = Math.min(+q.get('limit') || 15, 50), SV = Object.keys(SERVICES);
    const bw = ['user_id=?', 'kind IN(' + SV.map(() => '?').join() + ')'], ba = [user.id, ...SV];
    if (SERVICES[q.get('cat')]) { bw.push('kind=?'); ba.push(q.get('cat')); }
    const sm = await DB.prepare(`SELECT COUNT(*) n,COALESCE(SUM(status='success'),0) s,COALESCE(SUM(status IN('pending','processing')),0) p,COALESCE(SUM(status='failed'),0) f FROM txns WHERE ${bw.join(' AND ')}`).bind(...ba).first();
    const w = bw.map(x => 't.' + x), a = [...ba], st = q.get('status');
    if (st === 'success' || st === 'failed') { w.push('t.status=?'); a.push(st); } else if (st === 'pending') w.push("t.status IN('pending','processing')");
    const f = dayMs(q.get('from')), t2 = dayMs(q.get('to'), 1);
    if (f) { w.push('t.created>=?'); a.push(f); }
    if (t2) { w.push('t.created<=?'); a.push(t2); }
    if (+q.get('min') > 0) { w.push('t.amount>=?'); a.push(Math.round(+q.get('min') * 100)); }
    if (+q.get('max') > 0) { w.push('t.amount<=?'); a.push(Math.round(+q.get('max') * 100)); }
    const s = (q.get('q') || '').trim().slice(0, 60);
    if (s) { w.push("(t.id LIKE ? ESCAPE '\\' OR t.pref LIKE ? ESCAPE '\\' OR t.rcpt LIKE ? ESCAPE '\\')"); a.push(like(s), like(s), like(s)); }
    const c = (q.get('cursor') || '').split('_').map(Number);
    if (c.length === 2 && c[0] > 0 && c[1] > 0) { w.push('(t.created<? OR (t.created=? AND t.rowid<?))'); a.push(c[0], c[0], c[1]); }
    const rows = (await DB.prepare(`SELECT t.rowid rw,t.id,t.kind,t.amount,t.status,t.created,t.pref,EXISTS(SELECT 1 FROM ledger l WHERE l.ref=t.id AND l.kind='refund') refunded FROM txns t WHERE ${w.join(' AND ')} ORDER BY t.created DESC,t.rowid DESC LIMIT ?`).bind(...a, lim + 1).all()).results;
    const items = rows.slice(0, lim), last = items[items.length - 1];
    return J({ items: items.map(({ rw, ...x }) => ({ ...x, refunded: !!x.refunded })), summary: { n: sm.n, s: sm.s, p: sm.p, f: sm.f }, next: rows.length > lim ? last.created + '_' + last.rw : null });
  }
  if (p === '/api/transaction') {
    const t = await DB.prepare('SELECT * FROM txns WHERE id=? AND user_id=?').bind(u.searchParams.get('id') || '', user.id).first();
    if (!t || !SERVICES[t.kind]) return err('Transaction not found', 404);
    let m = {}; try { m = JSON.parse(t.meta || '{}'); } catch { }
    const fields = SERVICES[t.kind].fields.filter(f => f.k !== 'amount' && m.fields?.[f.k]).map(f => ({ l: f.l, v: m.fields[f.k] }));
    const refunded = !!await DB.prepare("SELECT 1 a FROM ledger WHERE ref=? AND kind='refund'").bind(t.id).first();
    return J({ id: t.id, kind: t.kind, amount: t.amount, status: t.status, created: t.created, wallet: t.wallet, pref: t.pref, provider: m.provider || null, fields, message: m.message || '', delivery: m.delivery || '', refunded });
  }

  // ---- HISTORY: money movements inside the Main and Exchange wallets (from the ledger) ----
  if (p === '/api/history') {
    const q = u.searchParams, wl = q.get('wallet') === 'exchange' ? 'exchange' : 'main', lim = Math.min(+q.get('limit') || 15, 50);
    const w = [], a = [user.id, wl];
    const K = { deposits: ['deposit'], purchases: ['purchase'], exchange: ['exchange_credit'], withdrawals: ['withdrawal_reserved', 'withdrawal_reversed'], refunds: ['refund'], adjustments: ['adjustment'] }[q.get('type')];
    if (K) { w.push('kind IN(' + K.map(() => '?').join() + ')'); a.push(...K); }
    if (q.get('dir') === 'in') w.push('amount>0'); else if (q.get('dir') === 'out') w.push('amount<0');
    if (['completed', 'pending', 'reserved', 'reversed'].includes(q.get('status'))) { w.push('st=?'); a.push(q.get('status')); }
    const f = dayMs(q.get('from')), t2 = dayMs(q.get('to'), 1);
    if (f) { w.push('created>=?'); a.push(f); }
    if (t2) { w.push('created<=?'); a.push(t2); }
    const s = (q.get('q') || '').trim().slice(0, 60);
    if (s) { w.push("(ref LIKE ? ESCAPE '\\' OR ttl LIKE ? ESCAPE '\\' OR note LIKE ? ESCAPE '\\' OR kind LIKE ? ESCAPE '\\')"); a.push(like(s), like(s), like(s), like(s)); }
    const c = +q.get('cursor');
    if (c > 0) { w.push('id<?'); a.push(c); }
    const rows = (await DB.prepare(`SELECT * FROM (${HSQL} AND l.wallet=?) ${w.length ? 'WHERE ' + w.join(' AND ') : ''} ORDER BY id DESC LIMIT ?`).bind(...a, lim + 1).all()).results;
    const sm = await DB.prepare('SELECT COALESCE(SUM(CASE WHEN amount>0 THEN amount END),0) i,COALESCE(SUM(CASE WHEN amount<0 THEN -amount END),0) o FROM ledger WHERE user_id=? AND wallet=?').bind(user.id, wl).first();
    const bal = (await DB.prepare('SELECT bal FROM wallets WHERE user_id=? AND type=?').bind(user.id, wl).first())?.bal || 0;
    return J({ items: rows.slice(0, lim).map(hrow), summary: { balance: bal, in: sm.i, out: sm.o }, next: rows.length > lim ? rows[lim - 1].id : null });
  }
  if (p === '/api/history/item') {
    const r = await DB.prepare(HSQL + ' AND l.id=?').bind(user.id, +u.searchParams.get('id') || 0).first();
    return r ? J(hrow(r)) : err('Record not found', 404);
  }
  if (p === '/api/notes') return J((await DB.prepare('SELECT * FROM notes WHERE user_id=? ORDER BY id DESC LIMIT 50').bind(user.id).all()).results);
  if (p === '/api/services') return J(Object.entries(SERVICES).map(([id, s]) => ({ id, name: s.name, icon: s.icon, enabled: !!s.enabled, fields: s.fields })));

  if (p === '/api/wallet/fund') {
    const amt = Math.round(+b.amount * 100);
    if (!(amt >= 100 && amt <= 5e6)) return err('Enter an amount from GH₵ 1 to GH₵ 50,000');
    const ref = rid('F');
    let link; try { link = await flwInit(env, user, ref, amt / 100, 'GHS'); } catch { return err('Payments are not active yet'); }
    await DB.batch([DB.prepare("INSERT INTO deposits VALUES(?,?,?,?,?,?,?,?)").bind(ref, user.id, 'fund', amt, 'GHS', (amt / 100).toFixed(2), 'pending', now()), DB.prepare("INSERT INTO txns(id,user_id,kind,title,amount,status,wallet,pref,created) VALUES(?,?,?,?,?,?,?,?,?)").bind(ref, user.id, 'deposit', 'Wallet Deposit', amt, 'pending', 'main', null, now())]);
    return J({ link });
  }
  if (p === '/api/wallet/verify') {
    const d = await DB.prepare('SELECT user_id FROM deposits WHERE ref=?').bind(u.searchParams.get('ref')).first();
    if (!d || d.user_id !== user.id) return err('Not found', 404);
    return J({ status: await settle(env, u.searchParams.get('ref')) });
  }

  if (p === '/api/exchange/rates') return J({ rates: JSON.parse(await setting(DB, 'rates', '{}')), fee: +await setting(DB, 'fee_pct', 3) });
  if (p === '/api/exchange/quote') {
    const rate = JSON.parse(await setting(DB, 'rates', '{}'))[b.currency], a = +b.amount, pct = +await setting(DB, 'fee_pct', 3);
    if (!rate || !(a > 0)) return err('This currency is not available');
    const gross = Math.floor(a * rate * 100), fee = Math.ceil(gross * pct / 100), q = { id: rid('Q'), exp: now() + 6e5 };
    await DB.prepare('INSERT INTO quotes(id,user_id,cur,amt,rate,fee,ghs,exp) VALUES(?,?,?,?,?,?,?,?)').bind(q.id, user.id, b.currency, String(a), rate, fee, gross - fee, q.exp).run();
    return J({ ...q, rate, fee, ghs: gross - fee });
  }
  if (p === '/api/exchange/pay') {
    const q = await DB.prepare('SELECT * FROM quotes WHERE id=? AND user_id=?').bind(b.quote, user.id).first();
    if (!q || q.used) return err('Quote not found');
    if (q.exp < now()) return err('Quote expired. Get a new quote.');
    if ((await DB.prepare('UPDATE quotes SET used=1 WHERE id=? AND used=0').bind(q.id).run()).meta.changes !== 1) return err('Quote already used');
    const ref = rid('X');
    let link; try { link = await flwInit(env, user, ref, +q.amt, q.cur); } catch { return err('Payments are not active yet'); }
    await DB.batch([DB.prepare('INSERT INTO deposits VALUES(?,?,?,?,?,?,?,?)').bind(ref, user.id, 'exchange', q.ghs, q.cur, q.amt, 'pending', now()), DB.prepare('INSERT INTO txns(id,user_id,kind,title,amount,status,wallet,pref,created) VALUES(?,?,?,?,?,?,?,?,?)').bind(ref, user.id, 'exchange', 'Exchange Payment', q.ghs, 'pending', 'exchange', null, now())]);
    return J({ link });
  }

  if (p === '/api/withdraw') {
    const amt = Math.round(+b.amount * 100);
    if (!(amt >= 1000)) return err('Minimum withdrawal is GH₵ 10');
    if (!b.method || !b.account || String(b.account).length < 5) return err('Enter your payout details');
    const bad = await checkPin(env, user, b.pin); if (bad) return err(bad);
    const id = rid('W'), fee = Math.ceil(amt * +await setting(DB, 'wd_fee_pct', 1) / 100);
    if (!await debit(DB, user.id, 'exchange', amt, id, 'withdrawal_reserved')) return err('Not enough in Exchange Wallet');
    await DB.batch([DB.prepare('INSERT INTO withdrawals VALUES(?,?,?,?,?,?,?,?,?)').bind(id, user.id, amt, fee, b.method, b.account, 'pending', '', now()), DB.prepare('INSERT INTO txns(id,user_id,kind,title,amount,status,wallet,pref,created) VALUES(?,?,?,?,?,?,?,?,?)').bind(id, user.id, 'withdrawal', 'Withdrawal', amt, 'pending', 'exchange', null, now())]);
    return J({ id, net: amt - fee });
  }

  if (p === '/api/buy') {
    const sv = SERVICES[b.service];
    if (!sv?.enabled) return err('This service is not available yet');
    const amt = await price(env, b.service, b);
    if (!(amt > 0)) return err('Invalid amount');
    const bad = await checkPin(env, user, b.pin); if (bad) return err(bad);
    const id = rid('T'), fields = {};
    for (const f of sv.fields) if (f.k !== 'amount' && b[f.k] !== undefined) fields[f.k] = String(b[f.k]).slice(0, 200); // only the service's own fields, never the PIN
    const meta = { fields, provider: b.network || b.provider || null }, rcpt = Object.values(fields).join(' ');
    if (!await debit(DB, user.id, 'main', amt, id, 'purchase')) return err('Not enough in Main Wallet');
    await DB.prepare('INSERT INTO txns(id,user_id,kind,title,amount,status,wallet,pref,created,meta,rcpt) VALUES(?,?,?,?,?,?,?,?,?,?,?)').bind(id, user.id, b.service, sv.name, amt, 'processing', 'main', null, now(), JSON.stringify(meta), rcpt).run();
    let r; try { r = await run(env, b.service, b, id); } catch { r = { status: 'pending' }; } // unknown result = pending, never auto-refund
    meta.message = String(r.message || '').slice(0, 300);
    if (r.token) meta.delivery = String(r.token).slice(0, 300); // token / PIN returned by the provider, shown only to the owner
    const ms = JSON.stringify(meta);
    if (r.status === 'success') await DB.prepare("UPDATE txns SET status='success',pref=?,meta=? WHERE id=?").bind(r.ref || null, ms, id).run();
    else if (r.status === 'failed') { await DB.prepare('UPDATE txns SET meta=? WHERE id=?').bind(ms, id).run(); await refundTx(DB, { id, user_id: user.id, amount: amt, wallet: 'main' }); }
    else await DB.prepare("UPDATE txns SET status='pending',pref=?,meta=? WHERE id=?").bind(r.ref || null, ms, id).run();
        await notify(DB, user.id, sv.name + ' ' + (r.status === 'success' ? 'successful' : r.status === 'failed' ? 'failed (refunded)' : 'is pending') + ' · ' + id);
    return J({ id, status: r.status, message: r.message || '' });
  }

  if (p === '/api/support' && req.method === 'POST') {
    if (!b.subject || !b.msg) return err('Fill in all fields');
    await DB.prepare('INSERT INTO tickets(user_id,subject,msg,created) VALUES(?,?,?,?)').bind(user.id, String(b.subject).slice(0, 100), String(b.msg).slice(0, 1000), now()).run();
    return J({ ok: 1 });
  }
  if (p === '/api/support') return J((await DB.prepare('SELECT * FROM tickets WHERE user_id=? ORDER BY id DESC').bind(user.id).all()).results);
  return err('Not found', 404);
}

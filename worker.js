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
  `CREATE TABLE IF NOT EXISTS secrets(k TEXT PRIMARY KEY,v TEXT,updated INT)`,
  `CREATE TABLE IF NOT EXISTS vaccounts(user_id INTEGER PRIMARY KEY,tx_ref TEXT UNIQUE,acct_no TEXT UNIQUE,bank TEXT,acct_name TEXT,flw_ref TEXT,order_ref TEXT,cur TEXT,created INT)`,
  `CREATE TABLE IF NOT EXISTS webhook_events(id TEXT PRIMARY KEY,event TEXT,ref TEXT,status TEXT,note TEXT,created INT)`,
  `CREATE TABLE IF NOT EXISTS transfers(id TEXT PRIMARY KEY,kind TEXT,from_user INT,to_user INT,from_wallet TEXT,to_wallet TEXT,amount INT,idem TEXT,status TEXT,created INT)`,
  `CREATE UNIQUE INDEX IF NOT EXISTS u_xf ON transfers(from_user,idem)`,
  `CREATE TABLE IF NOT EXISTS bank_accounts(id TEXT PRIMARY KEY,user_id INT,bank_code TEXT,bank_name TEXT,acct_no TEXT,acct_name TEXT,verified INT DEFAULT 0,created INT,deleted INT DEFAULT 0)`,
  `CREATE TABLE IF NOT EXISTS referral_rewards(id TEXT PRIMARY KEY,referred_id INT,user_id INT,role TEXT,amount INT,wallet TEXT,status TEXT,created INT,UNIQUE(referred_id,role))`,
  `CREATE TABLE IF NOT EXISTS referral_review(referred_id INTEGER PRIMARY KEY,status TEXT,note TEXT,created INT)`,
  `CREATE TABLE IF NOT EXISTS devices(user_id INT,id TEXT,name TEXT,type TEXT,created INT,last_active INT,revoked INT DEFAULT 0,PRIMARY KEY(user_id,id))`,
  `CREATE TABLE IF NOT EXISTS security_events(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INT,kind TEXT,detail TEXT,created INT)`,
  `CREATE TABLE IF NOT EXISTS login_events(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INT,method TEXT,ok INT,device TEXT,created INT)`,
  `CREATE TABLE IF NOT EXISTS bio_tokens(t TEXT PRIMARY KEY,user_id INT,exp INT,used INT DEFAULT 0)`,
  `CREATE TABLE IF NOT EXISTS avatars(user_id INTEGER PRIMARY KEY,mime TEXT,data TEXT,updated INT)`,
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
const notifCat = m => /password|PIN|device|login|logged/i.test(m) ? 'security' : /Referral/i.test(m) ? 'referral' : /support|chat|conversation/i.test(m) ? 'support' : /Deposit|funded|static account/i.test(m) ? 'wallet' : /\bsent\b|received .* from|Moved|transfer/i.test(m) ? 'transfers' : 'transactions';
const notify = async (DB, uid, msg) => {
  const c = notifCat(String(msg));
  if (c !== 'security') { const u = await DB.prepare('SELECT notif_prefs p FROM users WHERE id=?').bind(uid).first(); try { if (u && u.p && JSON.parse(u.p)[c] === false) return; } catch { } }
  return DB.prepare('INSERT INTO notes(user_id,msg,created) VALUES(?,?,?)').bind(uid, msg, now()).run();
};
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
  if (x.status !== 'successful') return 'pending';
  if (x.currency !== d.cur || (x.tx_ref && x.tx_ref !== ref) || !(+x.amount >= +d.pay - 0.005)) { // paid something other than the quote: never credit, hold for review
    await DB.prepare("UPDATE deposits SET status='review',note=? WHERE ref=? AND status='pending'").bind('Payment did not match the quote: paid ' + x.amount + ' ' + x.currency + ', expected ' + d.pay + ' ' + d.cur, ref).run();
    return 'review';
  }
  const w = d.kind === 'fund' ? 'main' : 'exchange';
  const res = await DB.batch([
    DB.prepare("UPDATE deposits SET status='success',note=? WHERE ref=? AND status='pending'").bind(+x.amount > +d.pay + 0.005 ? 'Customer paid ' + x.amount + ' ' + x.currency + ' (quote ' + d.pay + ')' : null, ref),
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
const HSQL = `SELECT l.id,l.wallet,l.amount,l.ref,l.kind,l.created,l.bal_after ba,l.note,t.title ttl,t.kind tk,w.id wid,w.amount wamt,w.fee wfee,w.method wmeth,w.status wst,CASE l.kind WHEN 'purchase' THEN CASE t.status WHEN 'success' THEN 'completed' WHEN 'failed' THEN 'reversed' WHEN 'pending' THEN 'pending' WHEN 'processing' THEN 'pending' ELSE 'completed' END WHEN 'withdrawal_reserved' THEN CASE w.status WHEN 'paid' THEN 'completed' WHEN 'rejected' THEN 'reversed' ELSE 'reserved' END ELSE 'completed' END st,tr.kind trk,uo.name cpn,uo.username cpu FROM ledger l LEFT JOIN txns t ON t.id=l.ref LEFT JOIN withdrawals w ON w.id=l.ref LEFT JOIN transfers tr ON tr.id=l.ref LEFT JOIN users uo ON uo.id=(CASE WHEN tr.from_user=l.user_id THEN tr.to_user ELSE tr.from_user END) WHERE l.user_id=?`;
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
    transfer_out: ['Transfer to ' + (r.cpn || 'ICEsub user'), 'Transfer Sent', 'Free and instant transfer to ' + (r.cpn || 'another ICEsub user') + (r.cpu ? ' (@' + r.cpu + ')' : '') + '.'],
    transfer_in: ['Transfer from ' + (r.cpn || 'ICEsub user'), 'Transfer Received', 'Free and instant transfer from ' + (r.cpn || 'another ICEsub user') + (r.cpu ? ' (@' + r.cpu + ')' : '') + '.'],
    move_out: ['Moved to Main Wallet', 'Wallet Transfer', 'Moved from your Exchange Wallet to your Main Wallet. Free and instant.'],
    move_in: ['Received from Exchange Wallet', 'Wallet Transfer', 'Moved from your Exchange Wallet to your Main Wallet. Free and instant.'],
    referral_reward: ['Referral Reward', 'Referral Reward', 'Reward from the ICEsub referral program.'],
  }[r.kind] || [r.kind, r.kind, ''];
  return {
    id: r.id, ref: r.ref, kind: r.kind, title: T[0], type: T[1], desc: T[2], wallet: r.wallet, amount: r.amount, dir: r.amount > 0 ? 'in' : 'out',
    status: r.st, created: r.created, svc: sv, txn: sv ? r.ref : null, pay: ['deposit', 'exchange_credit'].includes(r.kind) ? r.ref : null,
    before: r.ba == null ? null : r.ba - r.amount, after: r.ba,
    wd: r.wid ? { amount: r.wamt, fee: r.wfee, net: r.wamt - r.wfee, method: r.wmeth, status: r.wst } : null,
  };
}

// ---- keys saved from the Admin panel (AES-GCM encrypted at rest with the SECRET variable) ----
const RESERVED = new Set(['SECRET', 'ADMIN_KEY', 'ADMIN_EMAIL', 'DB', 'APP_URL']);
const CORE = { FLW_SECRET: ['Flutterwave Secret Key', 1], FLW_PUBLIC: ['Flutterwave Public Key', 0], FLW_HASH: ['Webhook Secret Hash', 1] };
let cfgCache = { t: 0, m: {} };
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const aesKey = async env => crypto.subtle.importKey('raw', await crypto.subtle.digest('SHA-256', new TextEncoder().encode('icesub-keys:' + env.SECRET)), 'AES-GCM', false, ['encrypt', 'decrypt']);
async function encS(env, text) { const iv = crypto.getRandomValues(new Uint8Array(12)); return b64(iv) + '.' + b64(new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await aesKey(env), new TextEncoder().encode(text)))); }
async function decS(env, s) { const [i, c] = s.split('.'); return new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(i) }, await aesKey(env), unb64(c))); }
async function loadCfg(env, force) {
  if (!force && now() - cfgCache.t < 15000) return cfgCache.m;
  const m = {};
  for (const r of (await env.DB.prepare('SELECT k,v FROM secrets').all()).results) { try { m[r.k] = await decS(env, r.v); } catch { } }
  cfgCache = { t: now(), m };
  return m;
}
async function withCfg(env, u) { // env + keys from the panel. APP_URL always follows the domain in use.
  const m = await loadCfg(env), E = Object.create(env);
  for (const k in m) if (!RESERVED.has(k)) Object.defineProperty(E, k, { value: m[k], enumerable: true });
  Object.defineProperty(E, 'APP_URL', { value: u.origin, enumerable: true });
  return E;
}
const auditLog = (DB, action, target, detail) => DB.prepare('INSERT INTO audit(actor,action,target,detail,created) VALUES(?,?,?,?,?)').bind('super', action, target || null, detail ? String(detail).slice(0, 300) : null, now()).run();
// Super Admin = ADMIN_KEY (+ the ADMIN_EMAIL variable when it is set). Wrong attempts are counted per IP.
async function isAdmin(req, env) {
  const ak = req.headers.get('x-admin-key');
  if (!ak || !env.ADMIN_KEY) return false;
  const ip = req.headers.get('cf-connecting-ip') || 'x', w = Math.floor(now() / 600000);
  const f = await env.DB.prepare('SELECT n FROM rl WHERE k=? AND w=?').bind('adm:' + ip, w).first();
  if (f && f.n >= 20) return false;
  const email = String(env.ADMIN_EMAIL || '').trim().toLowerCase();
  const okKey = await mac(ak, env) === await mac(env.ADMIN_KEY, env);
  const okMail = !email || await mac(String(req.headers.get('x-admin-email') || '').trim().toLowerCase(), env) === await mac(email, env);
  if (okKey && okMail) return true;
  await limit(env.DB, 'adm:' + ip, 9999, 600000);
  return false;
}
// ---- Main Wallet funding: one static GHS virtual account per customer (Flutterwave) ----
async function vaDeposit(env, d) { // returns [status, note]; throws when Flutterwave cannot be reached (webhook is retried)
  const DB = env.DB, va = d.tx_ref ? await DB.prepare('SELECT * FROM vaccounts WHERE tx_ref=?').bind(d.tx_ref).first() : null;
  if (!va || !d.id) return ['unmatched', 'No customer owns reference ' + (d.tx_ref || '-')];
  if (d.status && d.status !== 'successful') return ['done', 'payment not successful'];
  const ref = 'V' + d.id;
  if (await DB.prepare('SELECT 1 a FROM deposits WHERE ref=?').bind(ref).first()) return ['done', 'duplicate'];
  if (!env.FLW_SECRET) throw new Error('Flutterwave secret key is not set');
  const v = await fetch('https://api.flutterwave.com/v3/transactions/' + encodeURIComponent(d.id) + '/verify', { headers: { Authorization: 'Bearer ' + env.FLW_SECRET } }).then(r => r.json()).catch(() => null);
  if (!v) throw new Error('Flutterwave verification unreachable');
  const x = v.data || {}, amt = Math.round(+x.amount * 100) || 0, t = now();
  const bad = v.status !== 'success' ? 'verification failed' : x.status !== 'successful' ? 'status ' + x.status : x.currency !== 'GHS' ? 'currency ' + x.currency : String(x.id) !== String(d.id) ? 'transaction id mismatch' : x.tx_ref !== va.tx_ref ? 'reference mismatch' : !(amt > 0) ? 'bad amount' : null;
  if (bad) {
    await DB.prepare("INSERT OR IGNORE INTO deposits(ref,user_id,kind,ghs,cur,pay,status,created,note,flw_ref) VALUES(?,?,'fund',?,?,?,'review',?,?,?)").bind(ref, va.user_id, Math.round(+d.amount * 100) || 0, d.currency || 'GHS', String(d.amount || ''), t, 'Could not verify: ' + bad, d.flw_ref || null).run();
    return ['review', bad];
  }
  const res = await DB.batch([
    DB.prepare("INSERT OR IGNORE INTO deposits(ref,user_id,kind,ghs,cur,pay,status,created,flw_ref) VALUES(?,?,'fund',?,'GHS',?,'success',?,?)").bind(ref, va.user_id, amt, String(x.amount), t, x.flw_ref || null),
    DB.prepare("UPDATE wallets SET bal=bal+? WHERE user_id=? AND type='main' AND changes()=1").bind(amt, va.user_id),
    led(DB, va.user_id, 'main', amt, ref, 'deposit'),
    DB.prepare("INSERT OR IGNORE INTO txns(id,user_id,kind,title,amount,status,wallet,pref,created) VALUES(?,?,'deposit','Wallet Deposit',?,'success','main',?,?)").bind(ref, va.user_id, amt, x.flw_ref || null, t),
  ]);
  if (res[0].meta.changes === 1) { await notify(DB, va.user_id, 'Deposit received: GH₵ ' + (amt / 100).toFixed(2) + ' added to your Main Wallet. Ref ' + (x.flw_ref || ref)); await evalReferral(env, va.user_id).catch(() => { }); }
  return ['done', 'credited'];
}

// ---- Wallet movements, bank accounts, referral and security helpers ----
const fm = c => 'GH₵ ' + (c / 100).toFixed(2);
const secEvent = (DB, uid, kind, detail) => DB.prepare('INSERT INTO security_events(user_id,kind,detail,created) VALUES(?,?,?,?)').bind(uid, kind, detail ? String(detail).slice(0, 200) : null, now()).run();
async function feeRule(DB) { // the withdrawal fee rule set by Admin (falls back to the old percentage setting)
  const r = JSON.parse(await setting(DB, 'wd_fee', 'null'));
  return r || { enabled: true, type: 'percent', value: +await setting(DB, 'wd_fee_pct', 1), min: 0, max: 0 };
}
function calcFee(rule, amt) { // amounts in pesewas, rule values in GH₵ or %
  if (!rule || !rule.enabled) return 0;
  let f = rule.type === 'fixed' ? Math.round(+rule.value * 100) : Math.ceil(amt * (+rule.value || 0) / 100);
  if (+rule.min > 0) f = Math.max(f, Math.round(rule.min * 100));
  if (+rule.max > 0) f = Math.min(f, Math.round(rule.max * 100));
  return Math.max(0, Math.min(f, amt - 1));
}
async function findUser(DB, q) { // email, username or phone number
  q = String(q || '').trim().toLowerCase().replace(/^@/, '');
  if (!q) return null;
  let col = 'username', val = q;
  if (q.includes('@')) col = 'email';
  else if (/^\+?\d[\d\s-]{7,}$/.test(q)) { col = 'phone'; const d = q.replace(/\D/g, ''); val = d.startsWith('233') ? '0' + d.slice(3) : d.startsWith('0') ? d : '0' + d; }
  return DB.prepare(`SELECT id,name,username,status FROM users WHERE ${col}=?`).bind(val).first();
}
const maskName = s => { s = String(s || ''); return s.slice(0, 2) + '***'; };
// ---- Referral program (rules come from Admin; nothing is hard-coded) ----
async function refSettings(DB) {
  return { enabled: false, mode: 'deposit', min_deposit: 0, deposit_rule: 'single', referrer: { type: 'fixed', value: 0, max: 0 }, referred: { type: 'fixed', value: 0, max: 0 }, wallet: 'main', start: null, end: null, max_per_referrer: 0, ...JSON.parse(await setting(DB, 'referral', '{}')) };
}
const calcReward = (r, base) => { let a = r.type === 'percent' ? Math.floor(base * (+r.value || 0) / 100) : Math.round((+r.value || 0) * 100); if (+r.max > 0) a = Math.min(a, Math.round(r.max * 100)); return Math.max(0, a); };
async function refQual(DB, S, uid) { // checks VERIFIED deposits in the ledger, never what the customer typed
  const dep = S.mode === 'deposit' || S.mode === 'both';
  if (!dep) return { ok: true, amount: 0 };
  const rows = (await DB.prepare("SELECT amount FROM ledger WHERE user_id=? AND wallet='main' AND kind='deposit' ORDER BY id").bind(uid).all()).results.map(r => r.amount), min = Math.max(Math.round((+S.min_deposit || 0) * 100), 1);
  if (S.deposit_rule === 'cumulative') { const t = rows.reduce((a, b) => a + b, 0); return { ok: t >= min, amount: t }; }
  if (S.deposit_rule === 'first') return { ok: rows.length > 0 && rows[0] >= min, amount: rows[0] || 0 };
  const q = rows.find(a => a >= min); return { ok: !!q, amount: q || 0 };
}
async function evalReferral(env, uid) { // pays the reward once, only when every configured condition is verified
  const DB = env.DB, u = await DB.prepare('SELECT id,referred_by,created FROM users WHERE id=?').bind(uid).first();
  if (!u || !u.referred_by) return;
  const S = await refSettings(DB);
  if (!S.enabled || (S.start && u.created < +S.start) || (S.end && u.created > +S.end)) return;
  if (await DB.prepare("SELECT 1 a FROM referral_rewards WHERE referred_id=? AND role='referrer'").bind(uid).first()) return;
  const rv = await DB.prepare('SELECT status FROM referral_review WHERE referred_id=?').bind(uid).first();
  if (rv && rv.status === 'rejected') return;
  if (!rv || rv.status !== 'approved') { // the same device used by referrer and referred = suspicious, goes to Admin review
    if (await DB.prepare('SELECT 1 a FROM devices a JOIN devices b ON a.id=b.id WHERE a.user_id=? AND b.user_id=?').bind(uid, u.referred_by).first()) {
      await DB.prepare("INSERT OR IGNORE INTO referral_review(referred_id,status,note,created) VALUES(?,'pending','Referrer and referred customer use the same device',?)").bind(uid, now()).run();
      return;
    }
  }
  const q = await refQual(DB, S, uid);
  if (!q.ok) return;
  if (+S.max_per_referrer > 0 && (await DB.prepare("SELECT COUNT(*) n FROM referral_rewards WHERE user_id=? AND role='referrer' AND status='paid'").bind(u.referred_by).first()).n >= +S.max_per_referrer) return;
  const w = S.wallet === 'exchange' ? 'exchange' : 'main';
  for (const [role, who, amt] of [['referrer', u.referred_by, calcReward(S.referrer, q.amount)], ['referred', uid, calcReward(S.referred, q.amount)]]) {
    if (!(amt > 0)) continue;
    const id = rid('R'), res = await DB.batch([
      DB.prepare("INSERT OR IGNORE INTO referral_rewards(id,referred_id,user_id,role,amount,wallet,status,created) VALUES(?,?,?,?,?,?,'paid',?)").bind(id, uid, who, role, amt, w, now()),
      DB.prepare('UPDATE wallets SET bal=bal+? WHERE user_id=? AND type=? AND changes()=1').bind(amt, who, w),
      led(DB, who, w, amt, id, 'referral_reward'),
    ]);
    if (res[0].meta.changes === 1) await notify(DB, who, 'Referral reward: ' + fm(amt) + ' added to your ' + (w === 'main' ? 'Main' : 'Exchange') + ' Wallet.');
  }
}
async function refRows(DB, where, args, lim) { // referred customers with their reward and review state
  return (await DB.prepare(`SELECT u.id,u.username,u.name,u.created,u.referred_by,r.username rusername,r.name rname,r.ref_code,rr.amount ramt,rr.created rdate,rr.status rst,rv.status rvs,rv.note rvn FROM users u JOIN users r ON r.id=u.referred_by LEFT JOIN referral_rewards rr ON rr.referred_id=u.id AND rr.role='referrer' LEFT JOIN referral_review rv ON rv.referred_id=u.id WHERE ${where} ORDER BY u.id DESC LIMIT ?`).bind(...args, lim).all()).results;
}
async function refStatus(DB, S, x) { // Registered / Pending Qualification / Qualified / Reward Pending / Rewarded / Rejected
  if (x.rvs === 'rejected') return { st: 'rejected', q: 0 };
  const q = await refQual(DB, S, x.id);
  if (x.ramt != null) return { st: 'rewarded', q: q.amount };
  if (x.rvs === 'pending') return { st: 'reward_pending', q: q.amount };
  if (q.ok && (S.mode !== 'registration')) return { st: 'qualified', q: q.amount };
  return { st: S.mode === 'registration' ? 'registered' : 'pending_qualification', q: q.amount };
}

// ---- Fingerprint (or PIN) confirmation, Exchange rates from Flutterwave, admin roles ----
async function confirmAuth(env, u, b) { // Transaction PIN, or a one-time fingerprint confirmation made a moment ago
  if (b.bt) {
    const r = await env.DB.prepare('UPDATE bio_tokens SET used=1 WHERE t=? AND user_id=? AND used=0 AND exp>?').bind(String(b.bt), u.id, now()).run();
    return r.meta.changes === 1 ? null : 'Fingerprint confirmation expired. Please try again or use your PIN.';
  }
  return checkPin(env, u, b.pin);
}
const r2 = x => Math.round(x * 100) / 100;
async function exSettings(DB) {
  const S = JSON.parse(await setting(DB, 'exchange', '{}')), legacy = +await setting(DB, 'fee_pct', 3);
  return { enabled: false, currencies: {}, ...S, fee: { enabled: true, type: 'percent', value: legacy, per: {}, ...(S.fee || {}) } };
}
function exFee(S, cur, amt) { // fee is charged in the paying currency and shown before the customer confirms
  const r = S.fee.per[cur] || S.fee;
  if (!S.fee.enabled) return 0;
  return r.type === 'fixed' ? +r.value || 0 : Math.ceil(amt * (+r.value || 0)) / 100;
}
async function fxRate(env, cur) { // Flutterwave's transfer rate: GHS you get for 1 unit of the paying currency. Never typed in by Admin.
  if (!env.FLW_SECRET) throw new Error('nokey');
  const r = await fetch('https://api.flutterwave.com/v3/transfers/rates?amount=1000&destination_currency=GHS&source_currency=' + encodeURIComponent(cur), { headers: { Authorization: 'Bearer ' + env.FLW_SECRET } }).then(x => x.json()).catch(() => null);
  const rate = r && r.status === 'success' && r.data ? +r.data.rate : 0;
  if (!(rate > 0)) throw new Error('norate');
  return rate;
}
async function adminRole(req, env) { // Super Admin (ADMIN_KEY) or a Finance / Read-only staff account
  if (await isAdmin(req, env)) return 'super';
  const [id, exp, sig] = (req.headers.get('x-agent-token') || '').split('.');
  if (!sig || +exp < now() || sig !== await mac('agent:' + id + '.' + exp, env)) return null;
  const a = await env.DB.prepare('SELECT role,active FROM agents WHERE id=?').bind(+id).first();
  return a && a.active && ['finance', 'readonly'].includes(a.role) ? a.role : null;
}
const FIN_RE = /^\/api\/admin\/(overview|withdrawals?|deposits?-review|fees|bank-accounts|bank-verify|transfers|referral-[a-z]+|referrals(\.csv)?|exchange-[a-z]+|webhooks|ledger|transactions)$/;

const part = t => html.split(`<!--${t}-->`)[1].split(`<!--/${t}-->`)[0].trim();
const APP = part('ICESUB_APP'), ADMIN = part('ICESUB_ADMIN');

const { SUPPORT_SCHEMA, seedFaq, customerSupport, agentApi, chatUnread, readImg, limit } = (() => {
// ===== LIVE CHAT SUPPORT: customer chat, the support bot and the agent dashboard API (kept in its own scope) =====
// Names shown to customers are ONLY "ICEsub Support Bot" (who='bot') and "ICEsub Support Human" (who='human').
const now = () => Date.now();
const AV_MS = 45000, TYPE_MS = 5000, REOPEN_MS = 7 * 864e5, FILE_KEEP_MS = 90 * 864e5;
const SN = { data: 'Data Bundle', airtime: 'Airtime', electricity: 'Electricity', water: 'Water Bills', tv: 'Cable TV', education: 'Education / Exam PIN', sms: 'Bulk SMS', deposit: 'Wallet Deposit', exchange: 'Exchange payment', withdrawal: 'Withdrawal' };
const SAFE = 'For your safety, never share your PIN, password or OTP in this chat. ICEsub staff will never ask for them.';
const CT = ['Check my transaction status', 'Money deducted but not received', 'How long does it take?', 'Talk to a human'];
const CATS = {
  data: ['Data Bundle Problem', 'Check that the network, phone number and plan are correct. A failed data purchase is refunded to your Main Wallet automatically.', CT],
  airtime: ['Airtime Problem', 'A failed airtime purchase is refunded to your Main Wallet automatically. A Pending one is still being confirmed, so please wait a few minutes before trying again.', CT],
  electricity: ['Electricity Payment', 'Keep your meter number ready. When the provider returns a prepaid token it appears in the transaction details.', CT],
  water: ['Water Bills', 'Keep your water account number ready. Failed payments are refunded to your Main Wallet automatically.', CT],
  tv: ['Cable TV Subscription', 'Keep your smartcard or IUC number ready. Failed payments are refunded to your Main Wallet automatically.', CT],
  education: ['Education / Exam PIN', 'Exam PINs, when the provider returns one, appear in the transaction details. Failed payments are refunded automatically.', CT],
  sms: ['Bulk SMS', 'Tell me what happened with your bulk SMS order. Failed orders are refunded to your Main Wallet automatically.', CT],
  main: ['Main Wallet', 'Your Main Wallet pays for services. It is credited only after your payment is verified.', ['How do I fund my wallet?', 'I paid but my wallet was not credited', 'Check my transaction status', 'Talk to a human']],
  exchange: ['Exchange Wallet', 'Your Exchange Wallet holds Ghana Cedis from verified international payments and is used for withdrawals.', ['How does Exchange work?', 'How do I withdraw?', 'Check my transaction status', 'Talk to a human']],
  intl: ['International Payment', 'International payments are converted at the quote you accepted and credited to your Exchange Wallet after verification.', ['How does Exchange work?', 'I paid but my wallet was not credited', 'Check my transaction status', 'Talk to a human']],
  withdrawal: ['Withdrawal', 'Withdrawals are paid out by our team. Your funds are held in the Exchange Wallet until the payout is confirmed.', ['How do I withdraw?', 'Check my transaction status', 'Talk to a human']],
  account: ['Account and Login', 'I can explain password and PIN help here. A human agent will verify your identity before any reset.', ['I forgot my password', 'My account is locked', 'How do I change my PIN?', 'Talk to a human']],
  other: ['Other Issues', 'Tell me what happened in a few words and I will point you in the right direction.', CT],
};
const MAIN_CHIPS = ['Check my transaction status', 'Money deducted but not received', 'How do I fund my wallet?', 'Talk to a human'];

const SUPPORT_SCHEMA = [
  `CREATE TABLE IF NOT EXISTS agents(id INTEGER PRIMARY KEY AUTOINCREMENT,username TEXT UNIQUE,name TEXT,pw TEXT,pws TEXT,role TEXT DEFAULT 'agent',status TEXT DEFAULT 'offline',active INT DEFAULT 1,max_chats INT DEFAULT 3,shift TEXT,last_seen INT DEFAULT 0,created INT)`,
  `CREATE TABLE IF NOT EXISTS convs(id TEXT PRIMARY KEY,user_id INT,cat TEXT,txn TEXT,status TEXT,agent_id INT,offline INT DEFAULT 0,created INT,queued INT,accepted INT,human_at INT,closed INT,closed_by TEXT,last_msg INT,c_typing INT DEFAULT 0,a_typing INT DEFAULT 0)`,
  `CREATE TABLE IF NOT EXISTS msgs(id INTEGER PRIMARY KEY AUTOINCREMENT,mid TEXT,conv TEXT,who TEXT,agent_id INT,body TEXT,att TEXT,meta TEXT,created INT,delivered INT,read_at INT)`,
  `CREATE TABLE IF NOT EXISTS attach(id TEXT PRIMARY KEY,conv TEXT,user_id INT,mime TEXT,size INT,data TEXT,created INT)`,
  `CREATE TABLE IF NOT EXISTS cnotes(id INTEGER PRIMARY KEY AUTOINCREMENT,conv TEXT,agent_id INT,body TEXT,created INT)`,
  `CREATE TABLE IF NOT EXISTS cassign(id INTEGER PRIMARY KEY AUTOINCREMENT,conv TEXT,from_agent INT,to_agent INT,by_actor TEXT,kind TEXT,created INT)`,
  `CREATE TABLE IF NOT EXISTS ratings(conv TEXT PRIMARY KEY,user_id INT,agent_id INT,stars INT,comment TEXT,created INT)`,
  `CREATE TABLE IF NOT EXISTS faq(id INTEGER PRIMARY KEY AUTOINCREMENT,cat TEXT,q TEXT,a TEXT,kw TEXT,sort INT DEFAULT 0,active INT DEFAULT 1)`,
  `CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT,actor TEXT,action TEXT,target TEXT,detail TEXT,created INT)`,
  `CREATE TABLE IF NOT EXISTS rl(k TEXT PRIMARY KEY,n INT,w INT)`,
  'CREATE INDEX IF NOT EXISTS i_cv_user ON convs(user_id,last_msg)',
  'CREATE INDEX IF NOT EXISTS i_cv_st ON convs(status,queued)',
  'CREATE INDEX IF NOT EXISTS i_cv_ag ON convs(agent_id,status)',
  'CREATE UNIQUE INDEX IF NOT EXISTS u_msg ON msgs(conv,mid)',
  'CREATE INDEX IF NOT EXISTS i_msg ON msgs(conv,id)',
];

// What the bot knows. Seeded once; Super Admin can edit it in the dashboard (FAQ tab).
const FAQ = [
  ['main', 'How do I fund my Main Wallet?', 'Go to Home and tap Fund Wallet (or Deposit). The first time, tap Generate Static Account Number to get your own bank account number. Then transfer money to it from any bank or mobile money app. Use the same account number every time. Your Main Wallet is credited after the payment is verified with Flutterwave.', 'fund deposit top add load credit wallet main pay'],
  ['data', 'How do I buy a data bundle?', 'Tap Data Bundle on Home, choose the network, enter the phone number and the plan, then enter your Transaction PIN and confirm. The money is taken from your Main Wallet. A service marked Soon is not open yet.', 'data bundle mtn telecel vodafone airteltigo internet gb buy purchase'],
  ['airtime', 'How do I buy airtime?', 'Tap Airtime on Home, choose the network, enter the phone number and the amount, then enter your Transaction PIN. The money is taken from your Main Wallet. A service marked Soon is not open yet.', 'airtime credit recharge topup buy'],
  ['electricity', 'How do I pay my electricity bill?', 'Tap Electricity on Home, choose your provider, enter your meter number and the amount, then enter your Transaction PIN. When the provider returns a prepaid token, you will see it in the transaction details.', 'electricity ecg nedco meter token light prepaid power'],
  ['water', 'How do I pay my water bill?', 'Tap Water Bills on Home, enter your water account number and the amount, then enter your Transaction PIN. Failed payments are refunded to your Main Wallet automatically.', 'water bill account ghana'],
  ['tv', 'How do I renew my TV subscription?', 'Tap DStv / GOtv on Home, choose the provider, enter your smartcard or IUC number and the package, then enter your Transaction PIN.', 'tv dstv gotv startimes cable smartcard iuc subscription renew'],
  ['exchange', 'How does Exchange work?', 'Exchange lets you pay in a foreign currency such as USD, GBP or EUR and receive Ghana Cedis in your Exchange Wallet. Tap Exchange, choose the currency and amount, and you get a quote showing the rate and fee. The quote is valid for 10 minutes. Your Exchange Wallet is credited only after the payment is verified. Exchange stays closed until the team has set the rates.', 'exchange dollar dollars usd gbp euro foreign currency rate international quote'],
  ['withdrawal', 'How do I withdraw from my Exchange Wallet?', 'Tap Withdraw, enter the amount (minimum GH₵ 10), choose Mobile Money or Bank, enter your payout details and your Transaction PIN. The amount is held in your Exchange Wallet while our team pays it out. It is marked paid only after the payout is confirmed. A small withdrawal fee applies and the amount you receive is shown when you submit.', 'withdraw withdrawal cashout payout momo bank hold'],
  ['account', 'I forgot my password. How do I reset it?', 'On the login screen tap Forgot Password and enter your phone, email or username. A human agent will verify that it is you and reset the password. Never share your password or PIN with anyone, including us.', 'forgot reset password login signin cannot access'],
  ['account', 'How do I change my Transaction PIN?', 'Changing the PIN inside the app is not available yet. Type "agent" to reach a human, who will verify your identity and arrange a reset. Never type your PIN in this chat.', 'pin change transaction reset forgot'],
  ['other', 'What if my transaction failed or is pending?', 'If a purchase fails, the amount is refunded to your Main Wallet automatically. Pending means the provider has not confirmed yet, so please wait a few minutes and do not pay twice. Open Transaction to see the status. If you were charged but did not receive the service, send us the Transaction ID.', 'failed fail pending deducted charged debited received delivered refund money stuck not working problem'],
  ['account', 'My account or PIN is locked', 'For security, repeated wrong password or PIN attempts lock the login or the PIN for a while. Wait for the lock to end, or type "agent" and a human will verify you and help.', 'locked lock suspended blocked attempts wrong'],
  ['other', 'How long does a purchase take?', 'Purchases are usually confirmed quickly. If the provider is slow, the transaction stays Pending and is refunded automatically if the provider reports a failure. If it stays Pending for a long time, send us the Transaction ID.', 'long take time wait delivery slow minutes duration'],
  ['main', 'I paid but my wallet was not credited', 'Wallets are credited only after Flutterwave confirms the payment. Check that you sent the money to your own ICEsub account number (Home, Fund Wallet). If it is still not credited after a few minutes, send us the transfer amount, time and reference and a human agent will check.', 'paid payment credited wallet balance missing reference flutterwave'],
  ['other', 'Are there any fees?', 'Purchases cost the price shown before you confirm. Exchange shows its fee in your quote. Withdrawals have a small fee shown when you submit.', 'fee fees charge charges cost price commission'],
  ['other', 'How does the referral code work?', 'Every account has a referral code in Profile. Friends can enter it when registering or use your invite link. Referral rewards are not active yet.', 'refer referral invite code friend bonus reward'],
  ['sms', 'How do I use Bulk SMS or Exam PINs?', 'Tap Bulk SMS or Education on Home and follow the steps. These services open when their providers are connected. Anything marked Soon is not open yet.', 'sms bulk bundle exam waec bece pin voucher education'],
];
const FUND_NEW = 'Go to Home and tap Fund Wallet (or Deposit). The first time, tap Generate Static Account Number to get your own bank account number. Then transfer money to it from any bank or mobile money app. Use the same account number every time. Your Main Wallet is credited after the payment is verified with Flutterwave.', FUND_OLD = 'Go to Home and tap Fund Wallet (or Deposit). Enter an amount from GH₵ 1 to GH₵ 50,000 and continue to the secure Flutterwave page to pay with Mobile Money or card. Your wallet is credited only after the payment is verified, usually within a minute. If you paid and the balance has not changed, open the app again or send us your payment reference.', PAID_NEW = 'Wallets are credited only after Flutterwave confirms the payment. Check that you sent the money to your own ICEsub account number (Home, Fund Wallet). If it is still not credited after a few minutes, send us the transfer amount, time and reference and a human agent will check.', PAID_OLD = 'Wallets are credited only after Flutterwave confirms the payment. Open the app again so it can verify the payment. If it is still not credited after a few minutes, send us the payment reference or Transaction ID and a human agent will check.';
async function seedFaq(DB) {
  if ((await DB.prepare('SELECT COUNT(*) n FROM faq').first()).n) { // databases made before the static account: refresh the two funding answers only if nobody edited them
    await DB.prepare('UPDATE faq SET a=? WHERE a=?').bind(FUND_NEW, FUND_OLD).run();
    await DB.prepare('UPDATE faq SET a=? WHERE a=?').bind(PAID_NEW, PAID_OLD).run();
    return;
  }
  await DB.batch(FAQ.map((f, i) => DB.prepare('INSERT INTO faq(cat,q,a,kw,sort,active) VALUES(?,?,?,?,?,1)').bind(f[0], f[1], f[2], f[3], i)));
}

const norm = s => String(s || '').toLowerCase().replace(/[^a-z0-9\s]/g, ' ');
const STOP = new Set('the a an is to my i me how do can what of in on for and it you your please with am are this that have has be at from there any'.split(' '));
const first = n => String(n || '').trim().split(/\s+/)[0] || 'there';
const pj = (s, d = {}) => { try { return JSON.parse(s) ?? d; } catch { return d; } };
const money = c => 'GH₵ ' + (c / 100).toFixed(2);

async function limit(DB, k, max, win) {
  const w = Math.floor(now() / win);
  const r = await DB.prepare('INSERT INTO rl(k,n,w) VALUES(?,1,?) ON CONFLICT(k) DO UPDATE SET n=CASE WHEN w=? THEN n+1 ELSE 1 END,w=? RETURNING n').bind(k, w, w, w).first();
  return r.n <= max;
}
function readImg(img) { // data URL -> validated image or null (type, size, real file signature)
  const m = /^data:(image\/(?:jpeg|png|webp));base64,([A-Za-z0-9+/=]+)$/.exec(img || '');
  if (!m) return null;
  const b = m[2], size = Math.floor(b.length * 3 / 4);
  if (size > 700000 || b.length < 24) return null;
  const h = atob(b.slice(0, 24));
  const ok = m[1] === 'image/jpeg' ? h.startsWith('\xff\xd8\xff') : m[1] === 'image/png' ? h.startsWith('\x89PNG') : h.startsWith('RIFF') && h.slice(8, 12) === 'WEBP';
  return ok ? { mime: m[1], b64: b, size } : null;
}
async function saveAtt(DB, conv, uid, im) {
  const id = crypto.randomUUID().replace(/-/g, '');
  await DB.prepare('INSERT INTO attach(id,conv,user_id,mime,size,data,created) VALUES(?,?,?,?,?,?,?)').bind(id, conv, uid, im.mime, im.size, im.b64, now()).run();
  return id;
}
async function fileResp(DB, id, allow) {
  const a = await DB.prepare('SELECT * FROM attach WHERE id=?').bind(String(id || '')).first();
  if (!a || !a.data || !(await allow(a))) return null;
  const bin = atob(a.data), u8 = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
  return new Response(u8, { headers: { 'content-type': a.mime, 'x-content-type-options': 'nosniff', 'cache-control': 'private, max-age=3600' } });
}
async function addMsg(DB, conv, who, body, o = {}) {
  const t = now();
  const r = await DB.prepare('INSERT OR IGNORE INTO msgs(mid,conv,who,agent_id,body,att,meta,created) VALUES(?,?,?,?,?,?,?,?)').bind(o.mid || null, conv, who, o.agent ?? null, body || '', o.att || null, o.meta ? JSON.stringify(o.meta) : null, t).run();
  if (r.meta.changes === 1) await DB.prepare('UPDATE convs SET last_msg=? WHERE id=?').bind(t, conv).run();
  return r.meta.changes === 1 ? r.meta.last_row_id : null;
}

// ---------- agent availability + automatic assignment ----------
async function avail(DB) {
  const rows = (await DB.prepare("SELECT a.id,a.status,a.last_seen,a.max_chats,(SELECT COUNT(*) FROM convs c WHERE c.agent_id=a.id AND c.status='active') n FROM agents a WHERE a.active=1 AND a.role IN('agent','supervisor')").all()).results;
  const fresh = rows.filter(r => r.last_seen > now() - AV_MS), on = fresh.filter(r => r.status === 'online');
  return { state: on.length ? 'online' : fresh.some(r => r.status === 'away') ? 'away' : 'offline', online: on.length, free: on.filter(r => r.n < r.max_chats), rows: fresh };
}
async function assign(DB, H, cid, agent, by, kind) {
  const cv = await DB.prepare('SELECT user_id,agent_id FROM convs WHERE id=?').bind(cid).first();
  await DB.batch([
    DB.prepare("UPDATE convs SET agent_id=?,status='active',accepted=COALESCE(accepted,?) WHERE id=?").bind(agent, now(), cid),
    DB.prepare('INSERT INTO cassign(conv,from_agent,to_agent,by_actor,kind,created) VALUES(?,?,?,?,?,?)').bind(cid, cv.agent_id ?? null, agent, by, kind, now()),
  ]);
  return cv;
}
async function dispatch(DB, H) {
  const av = await avail(DB);
  if (!av.free.length) return;
  const load = Object.fromEntries(av.free.map(a => [a.id, a.n])), cap = Object.fromEntries(av.free.map(a => [a.id, a.max_chats]));
  const q = (await DB.prepare("SELECT id,user_id FROM convs WHERE status='waiting' AND agent_id IS NULL ORDER BY queued LIMIT 20").all()).results;
  for (const c of q) {
    const pick = Object.keys(load).filter(k => load[k] < cap[k]).sort((x, y) => load[x] - load[y])[0];
    if (!pick) break;
    const r = await DB.prepare("UPDATE convs SET agent_id=?,status='active',accepted=? WHERE id=? AND status='waiting' AND agent_id IS NULL").bind(+pick, now(), c.id).run();
    if (r.meta.changes !== 1) continue;
    load[pick]++;
    await DB.prepare('INSERT INTO cassign(conv,from_agent,to_agent,by_actor,kind,created) VALUES(?,?,?,?,?,?)').bind(c.id, null, +pick, 'auto', 'auto', now()).run();
    await addMsg(DB, c.id, 'system', 'A support agent has joined this chat and will reply shortly.');
    await H.notify(DB, c.user_id, 'A support agent has accepted your chat.');
  }
}

// ---------- the support bot ----------
async function txnSay(DB, uid, id) {
  const t = await DB.prepare('SELECT id,kind,title,amount,status FROM txns WHERE id=? AND user_id=?').bind(id, uid).first();
  if (!t) return null;
  const nm = SN[t.kind] || t.title || 'Transaction', a = money(t.amount);
  if (t.status === 'success') return `${nm} ${t.id} for ${a} is marked Successful. If the service did not arrive, send me the recipient number and a human agent will check it with the provider.`;
  if (t.status === 'pending' || t.status === 'processing') return `${nm} ${t.id} (${a}) is still ${t.status}. We are waiting for the provider to confirm. If the provider reports a failure, the amount is refunded to your wallet automatically. Please wait a few minutes and do not pay twice.`;
  const rf = await DB.prepare("SELECT 1 a FROM ledger WHERE ref=? AND kind='refund'").bind(t.id).first();
  return rf ? `${nm} ${t.id} (${a}) failed and the amount was returned to your Main Wallet. You can try again.` : `${nm} ${t.id} (${a}) is marked Failed. If you were charged, a human agent will confirm what happened to the money. Please type "agent".`;
}
async function humanSay(DB, cv) {
  const f = await DB.prepare('SELECT agent_id,queued FROM convs WHERE id=?').bind(cv.id).first();
  if (f.agent_id) return 'A human agent is assigned to your chat and will reply here shortly. You can keep adding details meanwhile.';
  const av = await avail(DB);
  if (av.state !== 'online') return 'Our human team is offline right now. Your message is saved and a human will reply in this chat when they are back. You will get a notification.';
  const pos = (await DB.prepare("SELECT COUNT(*) n FROM convs WHERE status='waiting' AND queued<=?").bind(f.queued).first()).n;
  return `A human agent will join as soon as one is free. You are number ${pos} in the queue.`;
}
async function botReply(DB, cv, user, text, hasImg) {
  const t = norm(text), toks = [...new Set(t.split(/\s+/).filter(w => w.length > 1 && !STOP.has(w)))];
  if (/\b\d{4,6}\b/.test(text) && /\b(pin|password|otp|code)\b/.test(t)) return { body: 'Please do not share your PIN, password or OTP here. ICEsub staff will never ask for them. If you already shared one, tell a human agent so we can secure your account.' };
  if (hasImg && !text) return { body: 'Thanks, I have saved your screenshot for our team. Please describe what happened and include the Transaction ID if you have it.' };
  const id = (text.toUpperCase().match(/\b[TFXW](?=[0-9A-Z]*\d)[0-9A-Z]{9,13}\b/) || [])[0];
  if (id) return { body: (await txnSay(DB, cv.user_id, id)) || `I could not find ${id} on your account. Please open Transaction, tap the purchase, and send the exact ID.` };
  if (/\b(agent|human|representative|operator|staff|customer care|real person)\b/.test(t)) return { body: await humanSay(DB, cv) };
  if (/\b(thank|thanks|thx)\b/.test(t)) return { body: 'You are welcome! If you need anything else, just type it here.' };
  if (/^(hi|hello|hey|good (morning|afternoon|evening)|salam|sannu)\b/.test(t) && toks.length <= 3) return { body: `Hello ${first(user.name)}! Tell me what you need help with, or tap an option below.`, meta: { chips: MAIN_CHIPS } };
  if (/\b(status|check|track)\b/.test(t) && /\b(transaction|order|purchase|payment)\b/.test(t)) {
    if (cv.txn) return { body: (await txnSay(DB, cv.user_id, cv.txn)) || 'Please send me the Transaction ID.' };
    return { body: 'Please send me the Transaction ID. Open Transaction, tap the purchase and copy the ID that starts with T.' };
  }
  const faqs = (await DB.prepare('SELECT id,cat,q,a,kw FROM faq WHERE active=1').all()).results;
  let best = null, bs = 0;
  for (const f of faqs) {
    const kw = norm(f.kw).split(/\s+/).filter(Boolean), qs = norm(f.q).split(/\s+/).filter(w => w.length > 1 && !STOP.has(w));
    let s = 0;
    for (const w of toks) { const st = w.slice(0, 5); if (kw.some(k => k.slice(0, 5) === st)) s += 2; else if (qs.some(k => k.slice(0, 5) === st)) s += 1; }
    if (s && f.cat === cv.cat) s += 0.5;
    if (s > bs) { bs = s; best = f; }
  }
  if (best && bs >= 2) return { body: best.a + '\n\nIf that did not solve it, type "agent" and a human will help.', meta: { chips: ['Talk to a human'] } };
  return { body: 'I am not sure I understood. Please pick an option below or describe the problem in a few words. A human agent will also read this chat.', meta: { chips: MAIN_CHIPS } };
}

async function chatUnread(DB, uid) {
  return (await DB.prepare("SELECT COUNT(*) n FROM msgs m JOIN convs c ON c.id=m.conv WHERE c.user_id=? AND m.who='human' AND m.read_at IS NULL").bind(uid).first()).n;
}

// ---------- customer API ----------
async function customerSupport({ req, env, u, b, user, H }) {
  const DB = env.DB, p = u.pathname, q = u.searchParams, { J, err } = H;
  if (p === '/api/faq') return J((await DB.prepare('SELECT id,cat,q,a FROM faq WHERE active=1 ORDER BY sort,id').all()).results);
  if (!p.startsWith('/api/support/')) return null;
  const own = id => DB.prepare('SELECT * FROM convs WHERE id=? AND user_id=?').bind(String(id || ''), user.id).first();

  if (p === '/api/support/home') {
    const av = await avail(DB);
    const convs = (await DB.prepare(`SELECT c.id,c.cat,c.status,c.created,c.last_msg,c.offline,c.human_at,
      (SELECT COUNT(*) FROM msgs m WHERE m.conv=c.id AND m.who='human' AND m.read_at IS NULL) unread,
      (SELECT CASE WHEN m.att IS NOT NULL THEN 'Photo' ELSE m.body END FROM msgs m WHERE m.conv=c.id AND m.who<>'system' ORDER BY m.id DESC LIMIT 1) prev
      FROM convs c WHERE c.user_id=? ORDER BY c.last_msg DESC LIMIT 50`).bind(user.id).all()).results;
    return J({ av: { state: av.state, busy: av.state === 'online' && !av.free.length }, contact: pj(await H.setting(DB, 'contact', '{}')), convs, cats: Object.fromEntries(Object.entries(CATS).map(([k, v]) => [k, v[0]])) });
  }
  if (p === '/api/support/start') {
    const cat = CATS[b.cat] ? b.cat : null;
    if (!cat) return err('Please choose a topic');
    const open = await DB.prepare("SELECT id FROM convs WHERE user_id=? AND status IN('waiting','active') LIMIT 1").bind(user.id).first();
    if (open) return J({ id: open.id, resumed: true });
    if (!await limit(DB, 'cs:' + user.id, 6, 3600000)) return err('Too many chats started. Please try again later.', 429);
    let txn = String(b.txn || '').trim().toUpperCase().slice(0, 24) || null;
    if (txn && !await DB.prepare('SELECT 1 a FROM txns WHERE id=? AND user_id=?').bind(txn, user.id).first()) return err('That Transaction ID was not found on your account');
    const av = await avail(DB), id = H.rid('C'), offline = av.state === 'online' ? 0 : 1, t = now();
    await DB.prepare("INSERT INTO convs(id,user_id,cat,txn,status,offline,created,queued,last_msg) VALUES(?,?,?,?,'waiting',?,?,?,?)").bind(id, user.id, cat, txn, offline, t, t, t).run();
    await addMsg(DB, id, 'bot', `Hello ${first(user.name)}! I am ICEsub Support Bot. I can help right away, and a human agent will join when one is available.` + (offline ? '\n\nOur human team is offline right now. Leave your message here and a human will reply in this chat when they are back.' : '') + `\n\n${CATS[cat][1]}\n\n${SAFE}`, { meta: { chips: CATS[cat][2] } });
    if (txn) await addMsg(DB, id, 'bot', (await txnSay(DB, user.id, txn)) || '');
    await dispatch(DB, H);
    return J({ id });
  }
  if (p === '/api/support/poll') {
    const cv = await own(q.get('c'));
    if (!cv) return err('Conversation not found', 404);
    const after = +q.get('after') || 0, t = now();
    const rows = (await DB.prepare('SELECT id,mid,who,body,att,meta,created FROM msgs WHERE conv=? AND id>? ORDER BY id LIMIT 100').bind(cv.id, after).all()).results;
    const upTo = Math.max(after, rows.length ? rows[rows.length - 1].id : 0), ops = [];
    if (upTo) ops.push(DB.prepare("UPDATE msgs SET delivered=? WHERE conv=? AND who<>'customer' AND delivered IS NULL AND id<=?").bind(t, cv.id, upTo));
    if (q.get('seen') === '1' && upTo) ops.push(DB.prepare("UPDATE msgs SET read_at=?,delivered=COALESCE(delivered,?) WHERE conv=? AND who<>'customer' AND read_at IS NULL AND id<=?").bind(t, t, cv.id, upTo));
    if (ops.length) await DB.batch(ops);
    const rc = await DB.prepare("SELECT MAX(CASE WHEN delivered IS NOT NULL THEN id END) d,MAX(CASE WHEN read_at IS NOT NULL THEN id END) r FROM msgs WHERE conv=? AND who='customer'").bind(cv.id).first();
    const av = await avail(DB);
    const pos = cv.status === 'waiting' && av.state === 'online' ? (await DB.prepare("SELECT COUNT(*) n FROM convs WHERE status='waiting' AND queued<=?").bind(cv.queued).first()).n : null;
    const rated = !!await DB.prepare('SELECT 1 a FROM ratings WHERE conv=?').bind(cv.id).first();
    return J({ msgs: rows.map(m => ({ ...m, meta: pj(m.meta, null) })), rc: { d: rc.d || 0, r: rc.r || 0 }, conv: { id: cv.id, status: cv.status, cat: cv.cat, offline: !!cv.offline, human: !!cv.human_at, agent: !!cv.agent_id, pos, av: av.state, typing: cv.a_typing > t - TYPE_MS, rated, canReopen: cv.status === 'resolved' && (cv.closed || 0) > t - REOPEN_MS } });
  }
  if (p === '/api/support/send') {
    const cv = await own(b.c);
    if (!cv) return err('Conversation not found', 404);
    if (cv.status === 'resolved' || cv.status === 'closed') return err('This conversation is closed', 409);
    const mid = String(b.mid || ''), body = String(b.body || '').trim().slice(0, 2000);
    if (!/^[A-Za-z0-9_-]{8,40}$/.test(mid)) return err('Bad message id');
    if (!body && !b.img) return err('Type a message first');
    if (!await limit(DB, 'sm:' + user.id, 40, 60000)) return err('You are sending messages too fast. Please slow down.', 429);
    let att = null;
    if (b.img) {
      const im = readImg(b.img);
      if (!im) return err('Only JPG, PNG or WebP images up to 700 KB are allowed');
      if (!await limit(DB, 'su:' + user.id, 10, 600000)) return err('Too many uploads. Please wait a few minutes.', 429);
      const dup = await DB.prepare('SELECT id FROM msgs WHERE conv=? AND mid=?').bind(cv.id, mid).first();
      if (!dup) att = await saveAtt(DB, cv.id, user.id, im);
    }
    const id = await addMsg(DB, cv.id, 'customer', body, { mid, att });
    if (id === null) return J({ dup: true, id: (await DB.prepare('SELECT id FROM msgs WHERE conv=? AND mid=?').bind(cv.id, mid).first()).id });
    await DB.prepare('UPDATE convs SET c_typing=0 WHERE id=?').bind(cv.id).run();
    if (!cv.human_at) {
      const r = await botReply(DB, cv, user, body, !!att);
      await addMsg(DB, cv.id, 'bot', r.body, { meta: r.meta });
    }
    return J({ id });
  }
  if (p === '/api/support/typing') { await DB.prepare("UPDATE convs SET c_typing=? WHERE id=? AND user_id=? AND status IN('waiting','active')").bind(now(), String(b.c || ''), user.id).run(); return J({ ok: 1 }); }
  if (p === '/api/support/end') {
    const cv = await own(b.c);
    if (!cv) return err('Conversation not found', 404);
    if (cv.status !== 'waiting' && cv.status !== 'active') return J({ ok: 1 });
    const st = cv.status === 'waiting' && !cv.agent_id ? 'closed' : 'resolved';
    await DB.prepare('UPDATE convs SET status=?,closed=?,closed_by=? WHERE id=?').bind(st, now(), 'customer', cv.id).run();
    await addMsg(DB, cv.id, 'system', st === 'closed' ? 'You cancelled your support request.' : 'You ended this chat.');
    await dispatch(DB, H);
    return J({ ok: 1, status: st });
  }
  if (p === '/api/support/reopen') {
    const cv = await own(b.c);
    if (!cv || cv.status !== 'resolved' || (cv.closed || 0) < now() - REOPEN_MS) return err('This conversation cannot be reopened. Please start a new chat.', 409);
    if (await DB.prepare("SELECT 1 a FROM convs WHERE user_id=? AND status IN('waiting','active')").bind(user.id).first()) return err('You already have an open conversation', 409);
    const av = await avail(DB), t = now();
    await DB.prepare("UPDATE convs SET status='waiting',agent_id=NULL,queued=?,closed=NULL,closed_by=NULL,offline=? WHERE id=?").bind(t, av.state === 'online' ? 0 : 1, cv.id).run();
    await addMsg(DB, cv.id, 'system', 'You reopened this conversation.');
    await dispatch(DB, H);
    return J({ ok: 1 });
  }
  if (p === '/api/support/rate') {
    const cv = await own(b.c), stars = Math.round(+b.stars);
    if (!cv || (cv.status !== 'resolved' && cv.status !== 'closed')) return err('Conversation not found', 404);
    if (!(stars >= 1 && stars <= 5)) return err('Choose 1 to 5 stars');
    await DB.prepare('INSERT OR IGNORE INTO ratings(conv,user_id,agent_id,stars,comment,created) VALUES(?,?,?,?,?,?)').bind(cv.id, user.id, cv.agent_id ?? null, stars, String(b.comment || '').trim().slice(0, 500), now()).run();
    return J({ ok: 1 });
  }
  if (p === '/api/support/file') {
    const r = await fileResp(DB, q.get('id'), a => a.user_id === user.id);
    return r || err('File not found', 404);
  }
  return null;
}

// ---------- agent + admin API ----------
async function actor(req, env, H) {
  const ak = req.headers.get('x-admin-key');
  if (ak && await H.isAdmin(req, env)) return { role: 'super', id: 0, name: 'Super Admin', tag: 'super' };
  const [id, exp, sig] = (req.headers.get('x-agent-token') || '').split('.');
  if (!sig || +exp < now() || sig !== await H.mac('agent:' + id + '.' + exp, env)) return null;
  const a = await env.DB.prepare('SELECT id,username,name,role,active FROM agents WHERE id=?').bind(+id).first();
  return a && a.active ? { role: a.role, id: a.id, name: a.name, tag: 'agent:' + a.id + ':' + a.username } : null;
}
async function agentApi({ req, env, u, b, H }) {
  const DB = env.DB, p = u.pathname, q = u.searchParams, { J, err } = H;
  if (p === '/api/agent/login') {
    const un = String(b.username || '').trim().toLowerCase().slice(0, 30), ip = req.headers.get('cf-connecting-ip') || 'x';
    if (!await limit(DB, 'al:' + un, 8, 600000) || !await limit(DB, 'ai:' + ip, 30, 600000)) return err('Too many attempts. Try again in a few minutes.', 429);
    const a = await DB.prepare('SELECT * FROM agents WHERE username=?').bind(un).first();
    if (!a || !a.active || await H.pbk(String(b.password || ''), a.pws, env) !== a.pw) return err('Wrong username or password', 401);
    const exp = now() + 12 * 3600000;
    return J({ token: `${a.id}.${exp}.${await H.mac('agent:' + a.id + '.' + exp, env)}`, name: a.name, role: a.role });
  }
  const act = await actor(req, env, H);
  if (!act) return err('Please sign in', 401);
  if (['finance', 'readonly'].includes(act.role) && p !== '/api/agent/me') return err('Not allowed', 403); // finance staff do not use the support desk
  const sup = act.role === 'super' || act.role === 'supervisor', isSuper = act.role === 'super', t = now();
  const log = (action, target, detail) => DB.prepare('INSERT INTO audit(actor,action,target,detail,created) VALUES(?,?,?,?,?)').bind(act.tag, action, target || null, detail ? String(detail).slice(0, 300) : null, now()).run();
  const getConv = id => DB.prepare('SELECT * FROM convs WHERE id=?').bind(String(id || '')).first();
  const canAct = cv => cv && (sup || cv.agent_id === act.id);
  const canView = cv => cv && (sup || cv.agent_id === act.id || cv.status === 'waiting');

  if (p === '/api/agent/me') {
    const me = act.id ? await DB.prepare('SELECT status,max_chats,shift FROM agents WHERE id=?').bind(act.id).first() : {};
    return J({ id: act.id, name: act.name, role: act.role, ...me, contact: pj(await H.setting(DB, 'contact', '{}')), cats: Object.fromEntries(Object.entries(CATS).map(([k, v]) => [k, v[0]])) });
  }
  if (p === '/api/agent/poll') {
    if (act.id) await DB.prepare('UPDATE agents SET last_seen=? WHERE id=?').bind(t, act.id).run();
    await dispatch(DB, H);
    if (Math.random() < 0.01) await DB.prepare('UPDATE attach SET data=\'\' WHERE created<? AND data<>\'\'').bind(t - FILE_KEEP_MS).run(); // retention: image files are removed after 90 days
    const cnt = Object.fromEntries((await DB.prepare('SELECT status,COUNT(*) n FROM convs GROUP BY status').all()).results.map(r => [r.status, r.n]));
    const av = await avail(DB);
    const base = `SELECT c.id,c.cat,c.status,c.agent_id,c.created,c.closed,c.last_msg,u.name,a.name aname,
      (SELECT COUNT(*) FROM msgs m WHERE m.conv=c.id AND m.who='customer' AND m.read_at IS NULL) unread,
      (SELECT CASE WHEN m.att IS NOT NULL THEN 'Photo' ELSE m.body END FROM msgs m WHERE m.conv=c.id AND m.who IN('customer','human') ORDER BY m.id DESC LIMIT 1) prev
      FROM convs c JOIN users u ON u.id=c.user_id LEFT JOIN agents a ON a.id=c.agent_id`;
    const own = sup ? '' : ' AND c.agent_id=?', ob = sup ? [] : [act.id];
    const waiting = (await DB.prepare(base.replace('c.id,', 'c.id,c.queued,c.offline,') + " WHERE c.status='waiting' ORDER BY c.queued LIMIT 50").all()).results;
    const active = (await DB.prepare(base + " WHERE c.status='active'" + own + ' ORDER BY c.last_msg DESC LIMIT 100').bind(...ob).all()).results;
    const recent = (await DB.prepare(base + " WHERE c.status IN('resolved','closed')" + own + ' ORDER BY c.closed DESC LIMIT 40').bind(...ob).all()).results;
    const out = { stats: { active: cnt.active || 0, waiting: cnt.waiting || 0, resolved: cnt.resolved || 0, closed: cnt.closed || 0, online: av.online, agents: av.rows.length }, waiting, active, recent };
    const cid = q.get('conv');
    if (cid) {
      const cv = await getConv(cid);
      if (!canView(cv)) return err('Conversation not found', 404);
      const after = +q.get('after') || 0, mine = cv.agent_id === act.id;
      const msgs = (await DB.prepare("SELECT m.id,m.mid,m.who,m.agent_id,m.body,m.att,m.meta,m.created,m.delivered,m.read_at,a.name an FROM msgs m LEFT JOIN agents a ON a.id=m.agent_id WHERE m.conv=? AND m.id>? ORDER BY m.id LIMIT 200").bind(cv.id, after).all()).results;
      if (mine) await DB.prepare("UPDATE msgs SET delivered=COALESCE(delivered,?),read_at=? WHERE conv=? AND who='customer' AND read_at IS NULL").bind(t, t, cv.id).run();
      const notes = (await DB.prepare('SELECT n.id,n.body,n.created,a.name an FROM cnotes n LEFT JOIN agents a ON a.id=n.agent_id WHERE n.conv=? AND n.id>? ORDER BY n.id').bind(cv.id, +q.get('na') || 0).all()).results;
      const rc = await DB.prepare("SELECT MAX(CASE WHEN delivered IS NOT NULL THEN id END) d,MAX(CASE WHEN read_at IS NOT NULL THEN id END) r FROM msgs WHERE conv=? AND who='human'").bind(cv.id).first();
      out.conv = { id: cv.id, status: cv.status, cat: cv.cat, agent_id: cv.agent_id, human: !!cv.human_at, typing: cv.c_typing > t - TYPE_MS, mine, canAct: !!canAct(cv), rc: { d: rc.d || 0, r: rc.r || 0 } };
      out.msgs = msgs.map(m => ({ ...m, meta: pj(m.meta, null) }));
      out.notes = notes;
    }
    return J(out);
  }
  if (p === '/api/agent/conv') { // customer details for the agent (no passwords, PINs, OTPs, secrets or biometrics)
    const cv = await getConv(q.get('id'));
    if (!canView(cv)) return err('Conversation not found', 404);
    const cu = await DB.prepare('SELECT id,name,phone,status,created FROM users WHERE id=?').bind(cv.user_id).first();
    const history = (await DB.prepare("SELECT id,cat,status,created FROM convs WHERE user_id=? AND id<>? ORDER BY created DESC LIMIT 10").bind(cv.user_id, cv.id).all()).results;
    const rating = await DB.prepare('SELECT stars,comment FROM ratings WHERE conv=?').bind(cv.id).first();
    const out = { customer: { id: cu.id, name: cu.name, phone: cv.agent_id === act.id || sup ? cu.phone : null, status: cu.status, since: cu.created }, cat: CATS[cv.cat]?.[0] || cv.cat, txn: cv.txn, history, rating };
    if (isSuper) out.wallets = (await DB.prepare('SELECT type,bal FROM wallets WHERE user_id=?').bind(cv.user_id).all()).results; // balances for supervisors only, read-only
    return J(out);
  }
  if (p === '/api/agent/txn') { // transaction of THIS conversation's customer; delivery tokens/PINs are never shown to agents
    const cv = await getConv(q.get('conv'));
    if (!canView(cv)) return err('Conversation not found', 404);
    const x = await DB.prepare('SELECT id,kind,title,amount,status,wallet,pref,created,meta FROM txns WHERE id=? AND user_id=?').bind(String(q.get('id') || '').trim().toUpperCase(), cv.user_id).first();
    if (!x) return err('No such transaction for this customer', 404);
    const m = pj(x.meta);
    return J({ id: x.id, kind: SN[x.kind] || x.title, amount: x.amount, status: x.status, created: x.created, pref: x.pref, provider: m.provider || null, fields: m.fields || {}, message: m.message || '' });
  }
  if (p === '/api/agent/file') {
    const r = await fileResp(DB, q.get('id'), async a => canView(await getConv(a.conv)));
    return r || err('File not found', 404);
  }
  if (p === '/api/agent/agents') {
    const rows = (await DB.prepare(`SELECT a.id,a.username,a.name,a.role,a.status,a.active,a.max_chats,a.shift,a.last_seen,
      (SELECT COUNT(*) FROM convs c WHERE c.agent_id=a.id AND c.status='active') open,
      (SELECT COUNT(*) FROM convs c WHERE c.agent_id=a.id AND c.status IN('resolved','closed')) done,
      (SELECT AVG(c.human_at-c.queued) FROM convs c WHERE c.agent_id=a.id AND c.human_at IS NOT NULL) resp,
      (SELECT AVG(r.stars) FROM ratings r WHERE r.agent_id=a.id) stars FROM agents a ORDER BY a.name`).all()).results;
    return J(rows.map(r => ({ ...r, live: r.last_seen > t - AV_MS, resp: sup ? r.resp : undefined, done: sup ? r.done : undefined, stars: sup ? r.stars : undefined, username: sup ? r.username : undefined, shift: sup ? r.shift : undefined, last_seen: undefined })));
  }
  if (p === '/api/agent/ratings') {
    if (!sup) return err('Not allowed', 403);
    return J((await DB.prepare('SELECT r.conv,r.stars,r.comment,r.created,a.name agent FROM ratings r LEFT JOIN agents a ON a.id=r.agent_id ORDER BY r.created DESC LIMIT 100').all()).results);
  }
  if (p === '/api/agent/faq') { if (!isSuper) return err('Not allowed', 403); return J((await DB.prepare('SELECT * FROM faq ORDER BY sort,id').all()).results); }
  if (p === '/api/agent/audit') { if (!isSuper) return err('Not allowed', 403); return J((await DB.prepare('SELECT * FROM audit ORDER BY id DESC LIMIT 150').all()).results); }

  // ----- actions (POST) -----
  if (p === '/api/agent/status') {
    const st = ['online', 'away', 'offline'].includes(b.status) ? b.status : null, self = !(isSuper && b.agent), id = self ? act.id : +b.agent;
    if (!st || !id) return err('Choose a status');
    await DB.prepare(self ? 'UPDATE agents SET status=?,last_seen=? WHERE id=?' : 'UPDATE agents SET status=?,last_seen=last_seen WHERE id=?').bind(...(self ? [st, t, id] : [st, id])).run(); // an admin cannot fake another agent's presence
    await log('status', 'agent:' + id, st);
    await dispatch(DB, H);
    return J({ ok: 1 });
  }
  if (p === '/api/agent/accept') {
    if (!act.id) return err('Use Assign to give this chat to an agent');
    const me = await DB.prepare("SELECT status,max_chats,(SELECT COUNT(*) FROM convs c WHERE c.agent_id=agents.id AND c.status='active') n FROM agents WHERE id=?").bind(act.id).first();
    if (me.status !== 'online') return err('Set your status to Online to accept chats');
    if (me.n >= me.max_chats) return err('You have reached your maximum number of chats');
    const r = await DB.prepare("UPDATE convs SET agent_id=?,status='active',accepted=? WHERE id=? AND status='waiting' AND agent_id IS NULL").bind(act.id, t, String(b.conv || '')).run();
    if (r.meta.changes !== 1) return err('Another agent already took this chat', 409);
    const cv = await getConv(b.conv);
    await DB.prepare('INSERT INTO cassign(conv,from_agent,to_agent,by_actor,kind,created) VALUES(?,?,?,?,?,?)').bind(cv.id, null, act.id, act.tag, 'accept', t).run();
    await addMsg(DB, cv.id, 'system', 'A support agent has joined this chat and will reply shortly.');
    await H.notify(DB, cv.user_id, 'A support agent has accepted your chat.');
    await log('accept', cv.id);
    return J({ ok: 1 });
  }
  if (p === '/api/agent/send') {
    const cv = await getConv(b.conv);
    if (!canAct(cv)) return err('Conversation not found', 404);
    if (cv.status !== 'active') return err('Accept the chat first. Replies are only sent to active chats.', 409);
    const mid = String(b.mid || ''), body = String(b.body || '').trim().slice(0, 2000);
    if (!/^[A-Za-z0-9_-]{8,40}$/.test(mid) || (!body && !b.img)) return err('Type a message first');
    if (!await limit(DB, 'ag:' + act.tag, 120, 60000)) return err('Slow down', 429);
    let att = null;
    if (b.img) {
      const im = readImg(b.img);
      if (!im) return err('Only JPG, PNG or WebP images up to 700 KB are allowed');
      if (!await DB.prepare('SELECT 1 a FROM msgs WHERE conv=? AND mid=?').bind(cv.id, mid).first()) att = await saveAtt(DB, cv.id, cv.user_id, im);
    }
    const id = await addMsg(DB, cv.id, 'human', body, { mid, att, agent: act.id });
    if (id === null) return J({ dup: true });
    await DB.prepare('UPDATE convs SET human_at=COALESCE(human_at,?),a_typing=0 WHERE id=?').bind(t, cv.id).run();
    if (await limit(DB, 'cn:' + cv.id, 1, 60000)) await H.notify(DB, cv.user_id, 'New reply from ICEsub Support.');
    return J({ id });
  }
  if (p === '/api/agent/typing') { await DB.prepare("UPDATE convs SET a_typing=? WHERE id=? AND status='active'").bind(t, String(b.conv || '')).run(); return J({ ok: 1 }); }
  if (p === '/api/agent/note') {
    const cv = await getConv(b.conv), body = String(b.body || '').trim().slice(0, 1000);
    if (!canAct(cv) || !body) return err('Write a note first');
    await DB.prepare('INSERT INTO cnotes(conv,agent_id,body,created) VALUES(?,?,?,?)').bind(cv.id, act.id, body, t).run();
    await log('note', cv.id);
    return J({ ok: 1 });
  }
  if (p === '/api/agent/close') {
    const cv = await getConv(b.conv), st = b.kind === 'closed' ? 'closed' : 'resolved';
    if (!canAct(cv) || (cv.status !== 'active' && cv.status !== 'waiting')) return err('Conversation not found', 404);
    await DB.prepare('UPDATE convs SET status=?,closed=?,closed_by=? WHERE id=?').bind(st, t, 'agent', cv.id).run();
    await addMsg(DB, cv.id, 'system', st === 'resolved' ? 'This conversation was marked resolved.' : 'This conversation was closed.');
    await H.notify(DB, cv.user_id, st === 'resolved' ? 'Your support chat was resolved. Tell us how we did.' : 'Your support chat was closed.');
    await log(st === 'resolved' ? 'resolve' : 'close', cv.id);
    await dispatch(DB, H);
    return J({ ok: 1 });
  }
  if (p === '/api/agent/transfer' || p === '/api/agent/assign') {
    const cv = await getConv(b.conv), to = +b.to, isAssign = p.endsWith('assign');
    if (!cv || (isAssign ? !sup : !canAct(cv))) return err('Not allowed', 403);
    if (cv.status !== 'active' && !(isAssign && cv.status === 'waiting')) return err('Conversation not found', 404);
    if (to === cv.agent_id) return err('Choose a different agent');
    const av = await avail(DB);
    if (!av.free.some(a => a.id === to)) return err('That agent is not available (offline, away or at their chat limit)');
    const old = cv.agent_id;
    await assign(DB, H, cv.id, to, act.tag, isAssign ? 'assign' : 'transfer');
    if (old) { await addMsg(DB, cv.id, 'system', 'Your chat was transferred to another support agent.'); await H.notify(DB, cv.user_id, 'Your chat was transferred to another support agent.'); }
    else { await addMsg(DB, cv.id, 'system', 'A support agent has joined this chat and will reply shortly.'); await H.notify(DB, cv.user_id, 'A support agent has accepted your chat.'); }
    await log(isAssign ? 'assign' : 'transfer', cv.id, 'to agent ' + to);
    return J({ ok: 1 });
  }
  if (p === '/api/agent/reopen') {
    if (!sup) return err('Not allowed', 403);
    const cv = await getConv(b.conv);
    if (!cv || (cv.status !== 'resolved' && cv.status !== 'closed')) return err('Conversation not found', 404);
    if (await DB.prepare("SELECT 1 a FROM convs WHERE user_id=? AND status IN('waiting','active')").bind(cv.user_id).first()) return err('The customer already has an open chat', 409);
    const av = await avail(DB);
    await DB.prepare("UPDATE convs SET status='waiting',agent_id=NULL,queued=?,closed=NULL,closed_by=NULL,offline=? WHERE id=?").bind(t, av.state === 'online' ? 0 : 1, cv.id).run();
    await addMsg(DB, cv.id, 'system', 'This conversation was reopened by support.');
    await H.notify(DB, cv.user_id, 'Support reopened your conversation.');
    await log('reopen', cv.id);
    await dispatch(DB, H);
    return J({ ok: 1 });
  }
  // ----- Super Admin only -----
  if (p === '/api/agent/agent-save') {
    if (!isSuper) return err('Only the Super Admin can manage agents', 403);
    const un = String(b.username || '').trim().toLowerCase(), name = String(b.name || '').trim().slice(0, 60), role = ['supervisor', 'finance', 'readonly'].includes(b.role) ? b.role : 'agent';
    const max = Math.min(Math.max(Math.round(+b.max_chats) || 3, 1), 20), shift = String(b.shift || '').slice(0, 80), pw = String(b.password || '');
    if (pw && pw.length < 8) return err('Password must be at least 8 characters');
    if (b.id) {
      const sets = ['name=?', 'role=?', 'max_chats=?', 'shift=?', 'active=?'], args = [name, role, max, shift, b.active === false || b.active === 0 ? 0 : 1];
      if (pw) { const s = H.rnd(); sets.push('pw=?', 'pws=?'); args.push(await H.pbk(pw, s, env), s); }
      await DB.prepare(`UPDATE agents SET ${sets.join(',')} WHERE id=?`).bind(...args, +b.id).run();
      if (b.active === false || b.active === 0) await DB.prepare("UPDATE agents SET status='offline' WHERE id=?").bind(+b.id).run();
      await log('agent-update', 'agent:' + b.id);
    } else {
      if (!/^[a-z][a-z0-9_]{2,19}$/.test(un) || !name || !pw) return err('Username (3-20 letters/numbers), name and a password of 8+ characters are required');
      const s = H.rnd();
      try { await DB.prepare('INSERT INTO agents(username,name,pw,pws,role,max_chats,shift,created) VALUES(?,?,?,?,?,?,?,?)').bind(un, name, await H.pbk(pw, s, env), s, role, max, shift, t).run(); } catch { return err('That username is taken'); }
      await log('agent-create', 'agent:' + un);
    }
    return J({ ok: 1 });
  }
  if (p === '/api/agent/faq-save') {
    if (!isSuper) return err('Not allowed', 403);
    const f = [String(b.cat || 'other').slice(0, 20), String(b.q || '').trim().slice(0, 200), String(b.a || '').trim().slice(0, 2000), String(b.kw || '').slice(0, 300), Math.round(+b.sort) || 0, b.active === false || b.active === 0 ? 0 : 1];
    if (!f[1] || !f[2]) return err('Question and answer are required');
    if (b.id) await DB.prepare('UPDATE faq SET cat=?,q=?,a=?,kw=?,sort=?,active=? WHERE id=?').bind(...f, +b.id).run();
    else await DB.prepare('INSERT INTO faq(cat,q,a,kw,sort,active) VALUES(?,?,?,?,?,?)').bind(...f).run();
    await log('faq-save', 'faq:' + (b.id || 'new'));
    return J({ ok: 1 });
  }
  if (p === '/api/agent/faq-del') { if (!isSuper) return err('Not allowed', 403); await DB.prepare('DELETE FROM faq WHERE id=?').bind(+b.id).run(); await log('faq-delete', 'faq:' + b.id); return J({ ok: 1 }); }
  if (p === '/api/agent/contact') {
    if (!isSuper) return err('Not allowed', 403);
    const c = Object.fromEntries(['phone', 'whatsapp', 'email', 'hours'].map(k => [k, String(b[k] || '').trim().slice(0, 80)]));
    await DB.prepare("INSERT INTO settings(k,v) VALUES('contact',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v").bind(JSON.stringify(c)).run();
    await log('contact-save');
    return J({ ok: 1 });
  }
  return err('Not found', 404);
}

return { SUPPORT_SCHEMA, seedFaq, customerSupport, agentApi, chatUnread, readImg, limit };
})();

const H = { J, err, now, rid, pbk, mac, rnd, notify, setting, isAdmin }; // shared with the support code above

const VERSION = { v: '2.1', built: '2026-12-24' };
export default {
  async fetch(req, env) {
    const u = new URL(req.url);
    if (u.pathname === '/version') { // open this in the browser to see which version is really live and which setup items are missing (no secrets are shown)
      let database = 'missing', schema = 'unknown';
      if (env.DB) { try { await env.DB.prepare('SELECT 1 a').first(); database = 'connected'; schema = (await env.DB.prepare("SELECT name FROM sqlite_master WHERE name='transfers'").first()) ? 'up to date' : 'will update on the first app use'; } catch (e) { database = 'error: ' + String(e.message || e).slice(0, 120); } }
      return new Response(JSON.stringify({ app: 'ICEsub', version: VERSION.v, built: VERSION.built, features: ['card', 'referral', 'static-account', 'exchange-flutterwave', 'login-pause', 'fingerprint-confirm', 'roles'], setup: { database, schema, SECRET: !!env.SECRET, ADMIN_KEY: !!env.ADMIN_KEY, ADMIN_EMAIL: !!String(env.ADMIN_EMAIL || '').trim() } }, null, 2), { headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });
    }
    if (!u.pathname.startsWith('/api/')) { // index.html holds the customer app AND the support dashboard (/admin)
      const adm = u.pathname.replace(/\/+$/, '') === '/admin';
      return new Response(adm ? ADMIN : APP, { headers: { 'content-type': 'text/html;charset=utf-8', 'cache-control': adm ? 'no-store' : 'no-cache', ...(adm ? { 'x-frame-options': 'DENY' } : {}) } });
    }
    if (!env.DB || !env.SECRET) return err('Setup needed: ' + (!env.DB ? 'the DB database binding is missing' : 'the SECRET variable is missing') + '. Add it in Cloudflare (Settings, Variables and Secrets) and deploy again.', 503);
    if (!ready) {
      await env.DB.batch([...SCHEMA, ...SUPPORT_SCHEMA].map(s => env.DB.prepare(s)));
      for (const c of ['email TEXT', 'username TEXT', 'ref_code TEXT', 'referred_by INT']) await env.DB.prepare('ALTER TABLE users ADD COLUMN ' + c).run().catch(() => {}); // for databases made before these columns
      for (const c of ['ledger ADD COLUMN bal_after INT', 'ledger ADD COLUMN note TEXT', 'txns ADD COLUMN meta TEXT', 'users ADD COLUMN sess_min INT DEFAULT 0', 'txns ADD COLUMN rcpt TEXT', 'deposits ADD COLUMN note TEXT', 'deposits ADD COLUMN flw_ref TEXT', 'withdrawals ADD COLUMN payref TEXT', 'withdrawals ADD COLUMN paid_at INT', 'withdrawals ADD COLUMN bank_id TEXT', 'withdrawals ADD COLUMN fee_rule TEXT', 'users ADD COLUMN pw_locked_until INT DEFAULT 0', 'users ADD COLUMN notif_prefs TEXT', 'quotes ADD COLUMN fee_amt TEXT', 'quotes ADD COLUMN total TEXT', 'quotes ADD COLUMN fee_rule TEXT', 'deposits ADD COLUMN quote_id TEXT']) await env.DB.prepare('ALTER TABLE ' + c).run().catch(() => {}); // for databases made before history
      await env.DB.batch(IDX.map(s => env.DB.prepare(s)));
      await seedFaq(env.DB);
      ready = 1;
    }
    try { env = await withCfg(env, u); return await route(req, env, u); } catch (e) { console.log(String(e)); return err('Something went wrong. Try again.', 500); }
  },
};

async function route(req, env, u) {
  const DB = env.DB, p = u.pathname;
  const b = req.method === 'POST' ? await req.json().catch(() => ({})) : {};
  if (p.startsWith('/api/agent/')) return agentApi({ req, env, u, b, H }); // support agents and the Super Admin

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
  if (p === '/api/login') { // b.id = phone, email or username. After 5 wrong passwords login is paused for 15 minutes.
    const k = String(b.id || '').trim().toLowerCase();
    const x = k && await DB.prepare('SELECT * FROM users WHERE phone=? OR email=? OR username=?').bind(k, k, k).first();
    if (!x) return err('Wrong login details or password');
    if (x.status !== 'active') return err('Account suspended. Contact support.');
    const dev = String(req.headers.get('x-device-name') || '').replace(/[^\w .()/-]/g, '').slice(0, 60);
    if ((x.pw_locked_until || 0) > now()) return err('Too many wrong passwords. Login is paused. Try again in ' + Math.ceil((x.pw_locked_until - now()) / 60000) + ' minutes.', 429);
    if (await pbk(b.password || '', x.pws, env) !== x.pw) {
      const f = (x.pw_fails || 0) + 1, lock = f >= 5;
      await DB.prepare('UPDATE users SET pw_fails=?,pw_locked_until=? WHERE id=?').bind(lock ? 0 : f, lock ? now() + 15 * 60000 : 0, x.id).run();
      await DB.prepare('INSERT INTO login_events(user_id,method,ok,device,created) VALUES(?,?,0,?,?)').bind(x.id, 'password', dev, now()).run();
      await secEvent(DB, x.id, lock ? 'login_paused' : 'login_failed', lock ? 'Login paused for 15 minutes after 5 wrong passwords' : dev);
      return err(lock ? 'Too many wrong passwords. Login is paused for 15 minutes.' : 'Wrong login details or password', lock ? 429 : 400);
    }
    await DB.prepare('UPDATE users SET pw_fails=0,pw_locked_until=0 WHERE id=?').bind(x.id).run();
    await DB.prepare('INSERT INTO login_events(user_id,method,ok,device,created) VALUES(?,?,1,?,?)').bind(x.id, 'password', dev, now()).run();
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
    await DB.prepare('INSERT INTO login_events(user_id,method,ok,device,created) VALUES(?,?,1,?,?)').bind(c.user_id, 'fingerprint', String(req.headers.get('x-device-name') || '').replace(/[^\w .()/-]/g, '').slice(0, 60), now()).run();
    return J({ token: await sign(c.user_id, env) });
  }

  // ---- Flutterwave webhook: signature header checked, then every payment is re-verified with Flutterwave ----
  if (p === '/api/flw/webhook') {
    const got = req.headers.get('verif-hash') || '';
    if (!env.FLW_HASH || await mac(got, env) !== await mac(env.FLW_HASH, env)) return err('forbidden', 401);
    const ev = String(b.event || ''), d = b.data || {};
    if (!d.id && !d.tx_ref) return J({ ok: 1 });
    const id = ev + ':' + (d.id || d.tx_ref);
    if ((await DB.prepare('SELECT status FROM webhook_events WHERE id=?').bind(id).first())?.status === 'done') return J({ ok: 1, dup: 1 });
    await DB.prepare('INSERT OR IGNORE INTO webhook_events(id,event,ref,status,created) VALUES(?,?,?,?,?)').bind(id, ev, d.tx_ref || null, 'received', now()).run();
    let st = 'done', note = null;
    try {
      if (ev === 'charge.completed' || !ev) {
        if (d.tx_ref && await DB.prepare('SELECT 1 a FROM deposits WHERE ref=?').bind(d.tx_ref).first()) await settle(env, d.tx_ref); // Exchange payments (checkout)
        else [st, note] = await vaDeposit(env, d); // bank transfers into a customer's static account
      } else note = 'ignored';
    } catch (e) { st = 'error'; note = String(e.message || e).slice(0, 200); }
    await DB.prepare('UPDATE webhook_events SET status=?,note=? WHERE id=?').bind(st, note, id).run();
    return st === 'error' ? err('retry later', 500) : J({ ok: 1 });
  }

  // ---- Admin (header x-admin-key) ----
  if (p.startsWith('/api/admin/')) {
    const role = await adminRole(req, env);
    if (!role || (role !== 'super' && (!FIN_RE.test(p) || (role === 'readonly' && req.method !== 'GET')))) return err('forbidden', 403); // Finance Admin and Read-only Admin only reach the finance pages
    // ---- Integrations: keys, webhook, admin email (values are never sent back to the browser) ----
    if (p === '/api/admin/config') {
      const own = await loadCfg(env, true), base = Object.getPrototypeOf(env) || env;
      const upd = Object.fromEntries((await DB.prepare('SELECT k,updated FROM secrets').all()).results.map(r => [r.k, r.updated]));
      const show = (k, secret) => { const v = own[k] ?? base[k]; return { k, set: !!v, source: own[k] ? 'panel' : v ? 'variable' : null, hint: v ? (secret ? '••••' + String(v).slice(-4) : v) : '', updated: upd[k] || null }; };
      const sk = own.FLW_SECRET ?? base.FLW_SECRET ?? '';
      return J({
        origin: u.origin, webhook: u.origin + '/api/flw/webhook', admin_email: String(env.ADMIN_EMAIL || ''), email_enforced: !!String(env.ADMIN_EMAIL || '').trim(),
        flutterwave: Object.entries(CORE).map(([k, [label, secret]]) => ({ ...show(k, secret), label })),
        mode: sk ? (/^FLWSECK_TEST/.test(sk) ? 'test' : 'live') : null,
        custom: Object.keys(own).filter(k => !CORE[k]).map(k => ({ ...show(k, 1), label: k })),
        accounts: (await DB.prepare('SELECT COUNT(*) n FROM vaccounts').first()).n,
        va_error: JSON.parse(await setting(DB, 'va_last_error', 'null')),
      });
    }
    if (p === '/api/admin/config-save') { // {k,v}  Flutterwave keys or any provider key (letters, numbers, _)
      const k = String(b.k || '').trim().toUpperCase(), v = String(b.v || '').trim();
      if (!/^[A-Z][A-Z0-9_]{2,39}$/.test(k) || RESERVED.has(k)) return err('Use a name like MY_PROVIDER_KEY (capital letters, numbers and _). That name is reserved.');
      if (v.length < 4 || v.length > 400) return err('Enter the key value');
      await DB.prepare('INSERT INTO secrets(k,v,updated) VALUES(?,?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v,updated=excluded.updated').bind(k, await encS(env, v), now()).run();
      cfgCache.t = 0;
      await auditLog(DB, 'config-save', k);
      return J({ ok: 1, warn: k === 'FLW_SECRET' && !/^FLWSECK(_TEST)?-/.test(v) ? 'This does not look like a Flutterwave secret key (it should start with FLWSECK). Saved anyway.' : null });
    }
    if (p === '/api/admin/config-del') {
      const k = String(b.k || '').toUpperCase();
      await DB.prepare('DELETE FROM secrets WHERE k=?').bind(k).run(); cfgCache.t = 0;
      await auditLog(DB, 'config-delete', k);
      return J({ ok: 1 });
    }
    if (p === '/api/admin/config-hash') { // new random webhook secret hash. Shown once: paste it into Flutterwave > Settings > Webhooks
      const hash = [...crypto.getRandomValues(new Uint8Array(20))].map(x => x.toString(16).padStart(2, '0')).join('');
      await DB.prepare("INSERT INTO secrets(k,v,updated) VALUES('FLW_HASH',?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v,updated=excluded.updated").bind(await encS(env, hash), now()).run(); cfgCache.t = 0;
      await auditLog(DB, 'config-hash-regenerated', 'FLW_HASH');
      return J({ hash });
    }
    if (p === '/api/admin/config-test') { // proves the saved secret key works (lists Ghana banks)
      if (!env.FLW_SECRET) return J({ ok: false, message: 'No Flutterwave secret key saved yet.' });
      const r = await fetch('https://api.flutterwave.com/v3/banks/GH', { headers: { Authorization: 'Bearer ' + env.FLW_SECRET } }).then(x => x.json()).catch(() => null);
      return J(r && r.status === 'success' ? { ok: true, message: 'Connected to Flutterwave (' + (/^FLWSECK_TEST/.test(env.FLW_SECRET) ? 'test' : 'live') + ' keys).' } : { ok: false, message: r ? String(r.message || 'Flutterwave rejected the key') : 'Could not reach Flutterwave' });
    }
    if (p === '/api/admin/webhooks') return J((await DB.prepare('SELECT id,event,ref,status,note,created FROM webhook_events ORDER BY created DESC LIMIT 30').all()).results);
    // ---- Finance: deposits that need a decision ----
    if (p === '/api/admin/deposits-review') return J((await DB.prepare("SELECT d.ref,d.kind,d.ghs,d.pay,d.cur,d.note,d.flw_ref,d.created,u.name,u.phone FROM deposits d JOIN users u ON u.id=d.user_id WHERE d.status='review' ORDER BY d.created DESC LIMIT 100").all()).results);
    if (p === '/api/admin/deposit-review') { // {ref,action:credit|reject,note}  credit needs a written reason and is ledgered + audited
      const d = await DB.prepare("SELECT * FROM deposits WHERE ref=? AND status='review'").bind(String(b.ref || '')).first(), note = String(b.note || '').trim().slice(0, 300);
      if (!d) return err('Not found or already decided');
      if (note.length < 3) return err('Write the reason for your decision');
      if (b.action === 'reject') { await DB.prepare("UPDATE deposits SET status='rejected',note=? WHERE ref=? AND status='review'").bind(note, d.ref).run(); await auditLog(DB, 'deposit-reject', d.ref, note); return J({ ok: 1 }); }
      if (b.action !== 'credit' || !(d.ghs > 0)) return err('Bad request');
      const res = await DB.batch([
        DB.prepare("UPDATE deposits SET status='success',note=? WHERE ref=? AND status='review'").bind(note, d.ref),
        DB.prepare('UPDATE wallets SET bal=bal+? WHERE user_id=? AND type=? AND changes()=1').bind(d.ghs, d.user_id, d.kind === 'exchange' ? 'exchange' : 'main'),
        led(DB, d.user_id, d.kind === 'exchange' ? 'exchange' : 'main', d.ghs, d.ref, d.kind === 'exchange' ? 'exchange_credit' : 'deposit'),
        DB.prepare("INSERT OR IGNORE INTO txns(id,user_id,kind,title,amount,status,wallet,pref,created) VALUES(?,?,'deposit','Wallet Deposit',?,'success','main',?,?)").bind(d.ref, d.user_id, d.ghs, d.flw_ref, now()),
        DB.prepare("UPDATE txns SET status='success' WHERE id=?").bind(d.ref),
      ]);
      if (res[0].meta.changes === 1) { await notify(DB, d.user_id, d.kind === 'exchange' ? 'Exchange Wallet credited: GH₵ ' + (d.ghs / 100).toFixed(2) : 'Deposit received: GH₵ ' + (d.ghs / 100).toFixed(2) + ' added to your Main Wallet.'); await auditLog(DB, 'deposit-credit', d.ref, note); await evalReferral(env, d.user_id).catch(() => { }); }
      return J({ ok: 1 });
    }
    // ---- Exchange management (Admin never sets rates: they come from Flutterwave) ----
    if (p === '/api/admin/exchange-settings') {
      if (req.method === 'POST') {
        const cur = {}; for (const [k, v] of Object.entries(b.currencies || {})) if (/^[A-Z]{3}$/.test(k)) cur[k] = { enabled: !!v.enabled, min: Math.max(0, +v.min || 0), max: Math.max(0, +v.max || 0) };
        const f = b.fee || {}, per = {}; for (const [k, v] of Object.entries(f.per || {})) if (/^[A-Z]{3}$/.test(k) && v && v.value !== '' && v.value != null) per[k] = { type: v.type === 'fixed' ? 'fixed' : 'percent', value: Math.max(0, +v.value || 0) };
        const fee = { enabled: !!f.enabled, type: f.type === 'fixed' ? 'fixed' : 'percent', value: Math.max(0, +f.value || 0), per };
        if ((fee.type === 'percent' && fee.value > 50) || Object.values(per).some(x => x.type === 'percent' && x.value > 50)) return err('Percentage fee is too high');
        await DB.prepare("INSERT INTO settings(k,v) VALUES('exchange',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v").bind(JSON.stringify({ enabled: !!b.enabled, currencies: cur, fee })).run();
        await auditLog(DB, 'exchange-settings', 'exchange', JSON.stringify({ enabled: !!b.enabled, currencies: Object.keys(cur).filter(k => cur[k].enabled), fee })); return J({ ok: 1 });
      }
      return J(await exSettings(DB));
    }
    if (p === '/api/admin/exchange-check') { // which currencies Flutterwave can give a GHS rate for, right now
      if (!env.FLW_SECRET) return err('Save the Flutterwave secret key first (Integrations)');
      return J(await Promise.all(['USD', 'GBP', 'EUR', 'CAD', 'AUD', 'CHF', 'AED', 'ZAR', 'NGN', 'KES', 'UGX', 'TZS', 'RWF', 'XOF', 'XAF'].map(async c => { try { return { code: c, available: true, rate: await fxRate(env, c) }; } catch { return { code: c, available: false }; } })));
    }
    if (p === '/api/admin/exchange-txns') return J((await DB.prepare("SELECT d.ref,d.status,d.cur,d.pay,d.ghs,d.note,d.created,u.name,u.phone,q.rate,q.amt,q.fee_amt,q.total FROM deposits d JOIN users u ON u.id=d.user_id LEFT JOIN quotes q ON q.id=d.quote_id WHERE d.kind='exchange' ORDER BY d.created DESC LIMIT 100").all()).results);
    // ---- Fees and financial settings ----
    if (p === '/api/admin/fees') {
      if (req.method === 'POST') {
        const r = b.wd_fee || {}, rule = { enabled: !!r.enabled, type: r.type === 'fixed' ? 'fixed' : 'percent', value: Math.max(0, +r.value || 0), min: Math.max(0, +r.min || 0), max: Math.max(0, +r.max || 0) };
        if (rule.type === 'percent' && rule.value > 50) return err('Percentage fee is too high');
        const set = (k, v) => DB.prepare('INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').bind(k, JSON.stringify(v)).run();
        await set('wd_fee', rule);
        if (b.exchange_fee_pct != null) await set('fee_pct', Math.min(50, Math.max(0, +b.exchange_fee_pct || 0)));
        await set('allow_unverified_bank', !!b.allow_unverified_bank);
        await auditLog(DB, 'fees-save', 'fees', JSON.stringify(rule));
        return J({ ok: 1 });
      }
      return J({ wd_fee: await feeRule(DB), exchange_fee_pct: +await setting(DB, 'fee_pct', 3), allow_unverified_bank: JSON.parse(await setting(DB, 'allow_unverified_bank', 'false')) });
    }
    if (p === '/api/admin/docs') { // Terms & Conditions and Privacy Policy text shown to customers
      if (req.method === 'POST') {
        for (const [k, key] of [['terms', 'doc_terms'], ['privacy', 'doc_privacy']]) if (typeof b[k] === 'string') await DB.prepare('INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').bind(key, b[k].slice(0, 60000)).run();
        await auditLog(DB, 'docs-save', 'documents'); return J({ ok: 1 });
      }
      return J({ terms: await setting(DB, 'doc_terms', ''), privacy: await setting(DB, 'doc_privacy', '') });
    }
    if (p === '/api/admin/bank-accounts') return J((await DB.prepare('SELECT b.id,b.bank_name,b.acct_no,b.acct_name,b.verified,b.created,u.name,u.phone FROM bank_accounts b JOIN users u ON u.id=b.user_id WHERE b.deleted=0 ORDER BY b.verified,b.created DESC LIMIT 100').all()).results);
    if (p === '/api/admin/bank-verify') { await DB.prepare('UPDATE bank_accounts SET verified=? WHERE id=?').bind(b.verified === false ? 0 : 1, String(b.id || '')).run(); await auditLog(DB, 'bank-verify', b.id, b.verified === false ? 'unverified' : 'verified'); return J({ ok: 1 }); }
    if (p === '/api/admin/transfers') return J((await DB.prepare("SELECT t.id,t.kind,t.from_wallet wallet,t.amount,t.status,t.created,f.name fname,f.phone fphone,o.name oname,o.phone ophone FROM transfers t JOIN users f ON f.id=t.from_user JOIN users o ON o.id=t.to_user ORDER BY t.rowid DESC LIMIT 100").all()).results);
    // ---- Referral management ----
    if (p === '/api/admin/referral-settings') {
      if (req.method === 'POST') {
        const nr = r => ({ type: r && r.type === 'percent' ? 'percent' : 'fixed', value: Math.max(0, +(r && r.value) || 0), max: Math.max(0, +(r && r.max) || 0) });
        const S = { enabled: !!b.enabled, mode: ['registration', 'deposit', 'both'].includes(b.mode) ? b.mode : 'deposit', min_deposit: Math.max(0, +b.min_deposit || 0), deposit_rule: ['single', 'cumulative', 'first'].includes(b.deposit_rule) ? b.deposit_rule : 'single', referrer: nr(b.referrer), referred: nr(b.referred), wallet: b.wallet === 'exchange' ? 'exchange' : 'main', start: b.start ? Date.parse(b.start + 'T00:00:00Z') || null : null, end: b.end ? Date.parse(b.end + 'T23:59:59.999Z') || null : null, max_per_referrer: Math.max(0, Math.round(+b.max_per_referrer || 0)) };
        if ((S.referrer.type === 'percent' && S.referrer.value > 100) || (S.referred.type === 'percent' && S.referred.value > 100)) return err('A percentage reward cannot be above 100');
        await DB.prepare("INSERT INTO settings(k,v) VALUES('referral',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v").bind(JSON.stringify(S)).run();
        await auditLog(DB, 'referral-settings', 'referral', JSON.stringify(S));
        return J({ ok: 1 });
      }
      const S = await refSettings(DB); return J({ ...S, start: S.start ? new Date(+S.start).toISOString().slice(0, 10) : '', end: S.end ? new Date(+S.end).toISOString().slice(0, 10) : '' });
    }
    if (p === '/api/admin/referrals' || p === '/api/admin/referrals.csv' || p === '/api/admin/referral-stats') {
      const S = await refSettings(DB), q = (u.searchParams.get('q') || '').trim(), fl = u.searchParams.get('status') || '';
      const where = q ? "(u.username LIKE ? ESCAPE '\\' OR u.name LIKE ? ESCAPE '\\' OR r.username LIKE ? ESCAPE '\\' OR r.ref_code LIKE ? ESCAPE '\\' OR CAST(u.id AS TEXT)=?)" : '1=1', args = q ? [like(q), like(q), like(q), like(q), q] : [];
      const rows = await refRows(DB, where, args, p.endsWith('stats') ? 2000 : 300), out = [];
      for (const x of rows) { const s = await refStatus(DB, S, x); out.push({ id: x.id, referred: x.username, referred_name: x.name, referrer: x.rusername, referrer_name: x.rname, code: x.ref_code, registered: x.created, status: s.st, qualified_amount: s.q, reward: x.ramt, reward_date: x.rdate, review: x.rvs || null, note: x.rvn || null }); }
      if (p.endsWith('stats')) {
        const paid = await DB.prepare("SELECT COALESCE(SUM(amount),0) n,COUNT(*) c FROM referral_rewards WHERE status='paid'").first(), qual = out.filter(x => ['qualified', 'reward_pending', 'rewarded'].includes(x.status)), by = {};
        for (const x of out) { const e = by[x.referrer] || (by[x.referrer] = { referrer: x.referrer, total: 0, qualified: 0, rewarded: 0, earnings: 0 }); e.total++; if (['qualified', 'reward_pending', 'rewarded'].includes(x.status)) e.qualified++; if (x.status === 'rewarded') { e.rewarded++; e.earnings += x.reward || 0; } }
        return J({ enabled: S.enabled, total: out.length, qualified: qual.length, pending: out.filter(x => ['registered', 'pending_qualification'].includes(x.status)).length, suspicious: out.filter(x => x.review === 'pending').length, rejected: out.filter(x => x.status === 'rejected').length, conversion: out.length ? Math.round(qual.length * 1000 / out.length) / 10 : 0, rewards_paid: paid.n, rewards_count: paid.c, rewards_pending: out.filter(x => ['qualified', 'reward_pending'].includes(x.status)).reduce((a, x) => a + calcReward(S.referrer, x.qualified_amount), 0), campaign: { start: S.start, end: S.end, enabled: S.enabled, total: out.length, rewarded: out.filter(x => x.status === 'rewarded').length, rewards_paid: paid.n }, top: Object.values(by).sort((a, b2) => b2.total - a.total).slice(0, 10) });
      }
      const list = out.filter(x => !fl || x.status === fl || (fl === 'suspicious' && x.review === 'pending'));
      if (p.endsWith('.csv')) {
        const esc = v => '"' + String(v ?? '').replace(/"/g, '""') + '"', head = ['referrer', 'referred', 'registered', 'status', 'qualified_amount_ghs', 'reward_ghs', 'reward_date'];
        return new Response([head.join(','), ...list.map(x => [x.referrer, x.referred, new Date(x.registered).toISOString(), x.status, (x.qualified_amount / 100).toFixed(2), x.reward == null ? '' : (x.reward / 100).toFixed(2), x.reward_date ? new Date(x.reward_date).toISOString() : ''].map(esc).join(','))].join('\n'), { headers: { 'content-type': 'text/csv;charset=utf-8', 'content-disposition': 'attachment; filename="referrals.csv"' } });
      }
      return J(list);
    }
    if (p === '/api/admin/referral-review') { // {id: referred customer id, action: approve|reject, note}
      const id = +b.id, note = String(b.note || '').trim().slice(0, 300);
      if (!id || note.length < 3 || !['approve', 'reject'].includes(b.action)) return err('Write the reason for your decision');
      await DB.prepare("INSERT INTO referral_review(referred_id,status,note,created) VALUES(?,?,?,?) ON CONFLICT(referred_id) DO UPDATE SET status=excluded.status,note=excluded.note").bind(id, b.action === 'approve' ? 'approved' : 'rejected', note, now()).run();
      await auditLog(DB, 'referral-' + b.action, 'user:' + id, note);
      if (b.action === 'approve') await evalReferral(env, id);
      return J({ ok: 1 });
    }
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
    if (p === '/api/admin/withdrawal') { // {id,status:approved|processing|paid|rejected, ref: bank transfer reference (needed for paid), note: reason (needed for rejected)}
      const x = await DB.prepare('SELECT * FROM withdrawals WHERE id=?').bind(b.id).first();
      if (!x || ['paid', 'rejected'].includes(x.status)) return err('Not found or already closed');
      const ref = String(b.ref || '').trim().slice(0, 80), note = String(b.note || '').trim().slice(0, 300);
      if (b.status === 'rejected') {
        if (note.length < 3) return err('Enter the reason for rejecting this request');
        await DB.batch([
          DB.prepare("UPDATE withdrawals SET status='rejected',note=? WHERE id=? AND status NOT IN('paid','rejected')").bind(note, x.id),
          DB.prepare('UPDATE wallets SET bal=bal+? WHERE user_id=? AND type=? AND changes()=1').bind(x.amount, x.user_id, 'exchange'),
          led(DB, x.user_id, 'exchange', x.amount, x.id, 'withdrawal_reversed'),
          DB.prepare("UPDATE txns SET status='failed' WHERE id=?").bind(x.id),
        ]);
      } else if (b.status === 'paid') {
        if (ref.length < 4) return err('Enter the bank transfer reference after you have sent the money');
        await DB.batch([DB.prepare("UPDATE withdrawals SET status='paid',payref=?,paid_at=?,note=CASE WHEN ?='' THEN note ELSE ? END WHERE id=? AND status NOT IN('paid','rejected')").bind(ref, now(), note, note, x.id), DB.prepare("UPDATE txns SET status='success' WHERE id=?").bind(x.id)]);
      } else if (['approved', 'processing'].includes(b.status)) {
        await DB.batch([DB.prepare('UPDATE withdrawals SET status=?,note=? WHERE id=?').bind(b.status, note || x.note || '', x.id), DB.prepare("UPDATE txns SET status='pending' WHERE id=?").bind(x.id)]);
      } else return err('Bad status');
      await auditLog(DB, 'withdrawal-' + b.status, x.id, ref || note);
      await notify(DB, x.user_id, 'Withdrawal ' + x.id + ': ' + (b.status === 'paid' ? 'paid. Transfer reference ' + ref : b.status === 'rejected' ? 'rejected. ' + note : b.status));
      return J({ ok: 1 });
    }
    if (p === '/api/admin/settings') { // {rates:{USD:..},fee_pct,wd_fee_pct}
      for (const k of ['fee_pct', 'wd_fee_pct']) if (b[k] !== undefined) await DB.prepare('INSERT OR REPLACE INTO settings VALUES(?,?)').bind(k, JSON.stringify(b[k])).run();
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
  if (+exp - 2592e6 < (user.sess_min || 0)) return err('Please log in again', 401); // session ended by Log Out
  const dv = String(req.headers.get('x-device-id') || ''); // registered devices: a removed device is signed out
  if (/^[A-Za-z0-9_-]{8,64}$/.test(dv)) {
    const d = await DB.prepare('SELECT revoked,last_active FROM devices WHERE user_id=? AND id=?').bind(user.id, dv).first();
    if (!d) { await DB.prepare('INSERT OR IGNORE INTO devices(user_id,id,name,type,created,last_active) VALUES(?,?,?,?,?,?)').bind(user.id, dv, String(req.headers.get('x-device-name') || 'Unknown phone').replace(/[^\w .()/-]/g, '').slice(0, 60), String(req.headers.get('x-device-type') || 'phone').replace(/[^\w]/g, '').slice(0, 12), now(), now()).run(); await secEvent(DB, user.id, 'device_added'); }
    else if (d.revoked && +exp - 2592e6 <= d.revoked) return err('This device was removed. Please log in again.', 401);
    else if (d.revoked || now() - d.last_active > 600000) await DB.prepare('UPDATE devices SET revoked=0,last_active=? WHERE user_id=? AND id=?').bind(now(), user.id, dv).run();
  }
  if (p.startsWith('/api/support/') || p === '/api/faq') { const r = await customerSupport({ req, env, u, b, user, H }); if (r) return r; }

  // ---- Wallet overview, internal transfers, bank accounts, withdrawals ----
  if (p === '/api/wallets') {
    const s = w => DB.prepare('SELECT COALESCE(SUM(CASE WHEN amount>0 THEN amount END),0) i,COALESCE(SUM(CASE WHEN amount<0 THEN -amount END),0) o FROM ledger WHERE user_id=? AND wallet=?').bind(user.id, w).first();
    const bal = async w => (await DB.prepare('SELECT bal FROM wallets WHERE user_id=? AND type=?').bind(user.id, w).first())?.bal || 0;
    const m = await s('main'), x = await s('exchange');
    const pend = (await DB.prepare("SELECT COALESCE(SUM(amount),0) n FROM withdrawals WHERE user_id=? AND status IN('pending','approved','processing')").bind(user.id).first()).n;
    const cred = (await DB.prepare("SELECT COALESCE(SUM(amount),0) n FROM ledger WHERE user_id=? AND wallet='exchange' AND kind='exchange_credit'").bind(user.id).first()).n;
    return J({ main: { balance: await bal('main'), in: m.i, out: m.o }, exchange: { balance: await bal('exchange'), in: x.i, out: x.o, pending_withdrawals: pend, total_credits: cred } });
  }
  if (p === '/api/transfer/lookup') {
    if (!await limit(DB, 'tl:' + user.id, 30, 600000)) return err('Too many searches. Please wait a few minutes.', 429);
    const f = await findUser(DB, b.q);
    if (!f || f.status !== 'active') return err('No ICEsub account found');
    if (f.id === user.id) return err('That is your own account');
    return J({ name: f.name, username: f.username });
  }
  if (p === '/api/transfer' || p === '/api/wallet/move') { // free and instant; the wallet type never changes (Main to Main, Exchange to Exchange). move = Exchange to my own Main Wallet
    const self = p === '/api/wallet/move', wl = self ? 'exchange' : b.wallet === 'exchange' ? 'exchange' : b.wallet === 'main' ? 'main' : null, amt = Math.round(+b.amount * 100), key = String(b.key || '');
    if (!wl || !(amt >= 100) || amt > 5000000) return err('Enter an amount from GH₵ 1 to GH₵ 50,000');
    if (!/^[A-Za-z0-9_-]{8,40}$/.test(key)) return err('Bad request');
    const dup = await DB.prepare('SELECT id FROM transfers WHERE from_user=? AND idem=?').bind(user.id, key).first();
    if (dup) return J({ ok: 1, id: dup.id, dup: true });
    let to = user;
    if (!self) { to = await findUser(DB, b.q); if (!to || to.status !== 'active') return err('No ICEsub account found'); if (to.id === user.id) return err('You cannot send money to yourself'); }
    const bad = await confirmAuth(env, user, b); if (bad) return err(bad);
    if (!await limit(DB, 'xf:' + user.id, 30, 3600000)) return err('Too many transfers. Please try again later.', 429);
    const id = rid('X'), tw = self ? 'main' : wl;
    let res;
    try {
      res = await DB.batch([
        DB.prepare('UPDATE wallets SET bal=bal-? WHERE user_id=? AND type=? AND bal>=?').bind(amt, user.id, wl, amt),
        led(DB, user.id, wl, -amt, id, self ? 'move_out' : 'transfer_out'),
        DB.prepare('UPDATE wallets SET bal=bal+? WHERE user_id=? AND type=? AND changes()=1').bind(amt, to.id, tw),
        led(DB, to.id, tw, amt, id, self ? 'move_in' : 'transfer_in'),
        DB.prepare("INSERT INTO transfers(id,kind,from_user,to_user,from_wallet,to_wallet,amount,idem,status,created) SELECT ?,?,?,?,?,?,?,?,'success',? WHERE changes()=1").bind(id, self ? 'self' : 'user', user.id, to.id, wl, tw, amt, key, now()),
      ]);
    } catch { const d2 = await DB.prepare('SELECT id FROM transfers WHERE from_user=? AND idem=?').bind(user.id, key).first(); return d2 ? J({ ok: 1, id: d2.id, dup: true }) : err('Transfer failed. Nothing was sent.'); }
    if (res[0].meta.changes !== 1) return err('Not enough in your ' + (wl === 'main' ? 'Main' : 'Exchange') + ' Wallet');
    if (self) await notify(DB, user.id, 'Moved ' + fm(amt) + ' from Exchange Wallet to Main Wallet. Ref ' + id);
    else { await notify(DB, user.id, 'You sent ' + fm(amt) + ' to ' + to.name + ' (@' + to.username + ') from your ' + (wl === 'main' ? 'Main' : 'Exchange') + ' Wallet. Ref ' + id); await notify(DB, to.id, 'You received ' + fm(amt) + ' from ' + user.name + ' (@' + user.username + ') in your ' + (wl === 'main' ? 'Main' : 'Exchange') + ' Wallet. Ref ' + id); }
    return J({ ok: 1, id });
  }
  if (p === '/api/transfers') {
    const dir = u.searchParams.get('dir'), lim = Math.min(+u.searchParams.get('limit') || 15, 50), c = +u.searchParams.get('cursor') || 0;
    const cond = dir === 'sent' ? "t.from_user=? AND t.kind='user'" : dir === 'received' ? "t.to_user=? AND t.kind='user'" : '(t.from_user=? OR t.to_user=?)', args = dir === 'sent' || dir === 'received' ? [user.id] : [user.id, user.id];
    const rows = (await DB.prepare(`SELECT t.rowid rw,t.id,t.kind,t.from_user,t.from_wallet wallet,t.amount,t.status,t.created,f.name fname,f.username funame,o.name oname,o.username ouname FROM transfers t JOIN users f ON f.id=t.from_user JOIN users o ON o.id=t.to_user WHERE ${cond} ${c ? 'AND t.rowid<?' : ''} ORDER BY t.rowid DESC LIMIT ?`).bind(...args, ...(c ? [c] : []), lim + 1).all()).results;
    return J({ items: rows.slice(0, lim).map(r => { const sent = r.from_user === user.id; return { id: r.id, dir: r.kind === 'self' ? 'move' : sent ? 'sent' : 'received', name: r.kind === 'self' ? null : sent ? r.oname : r.fname, username: r.kind === 'self' ? null : sent ? r.ouname : r.funame, wallet: r.wallet, amount: r.amount, status: r.status, created: r.created }; }), next: rows.length > lim ? rows[lim - 1].rw : null });
  }
  if (p === '/api/banks') {
    let list = JSON.parse(await setting(DB, 'banks', '{"t":0,"l":[]}'));
    if ((!list.l.length || now() - list.t > 864e5) && env.FLW_SECRET) {
      const r = await fetch('https://api.flutterwave.com/v3/banks/GH', { headers: { Authorization: 'Bearer ' + env.FLW_SECRET } }).then(x => x.json()).catch(() => null);
      if (r && r.status === 'success' && Array.isArray(r.data)) { list = { t: now(), l: r.data.map(x => ({ code: String(x.code), name: String(x.name) })).slice(0, 300) }; await DB.prepare("INSERT INTO settings(k,v) VALUES('banks',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v").bind(JSON.stringify(list)).run(); }
    }
    return J({ banks: list.l });
  }
  if (p === '/api/bank-accounts') return J((await DB.prepare('SELECT id,bank_code,bank_name,acct_no,acct_name,verified,created FROM bank_accounts WHERE user_id=? AND deleted=0 ORDER BY created DESC').bind(user.id).all()).results);
  if (p === '/api/bank-accounts/add') {
    const no = String(b.acct_no || '').replace(/\s/g, ''), bn = String(b.bank_name || '').trim().slice(0, 60), bc = String(b.bank_code || '').trim().slice(0, 20);
    let nm = String(b.acct_name || '').trim().slice(0, 80);
    if (!/^\d{6,20}$/.test(no)) return err('Enter a valid account number');
    if (bn.length < 2) return err('Choose your bank');
    if (nm.length < 2) return err('Enter the account name');
    if ((await DB.prepare('SELECT COUNT(*) n FROM bank_accounts WHERE user_id=? AND deleted=0').bind(user.id).first()).n >= 5) return err('You can save up to 5 bank accounts');
    if (await DB.prepare('SELECT 1 a FROM bank_accounts WHERE user_id=? AND acct_no=? AND bank_name=? AND deleted=0').bind(user.id, no, bn).first()) return err('This account is already saved');
    if (!await limit(DB, 'ba:' + user.id, 10, 3600000)) return err('Too many attempts. Try again later.', 429);
    let verified = 0;
    if (env.FLW_SECRET && bc) { // account name check with Flutterwave where it is supported
      const r = await fetch('https://api.flutterwave.com/v3/accounts/resolve', { method: 'POST', headers: { Authorization: 'Bearer ' + env.FLW_SECRET, 'content-type': 'application/json' }, body: JSON.stringify({ account_number: no, account_bank: bc }) }).then(x => x.json()).catch(() => null);
      if (r && r.status === 'success' && r.data && r.data.account_name) { verified = 1; nm = String(r.data.account_name).slice(0, 80); }
      else if (r && /invalid|not found|could not|unable to resolve/i.test(String(r.message || ''))) return err('We could not verify this account. Check the bank and account number.');
    }
    const id = rid('B');
    await DB.prepare('INSERT INTO bank_accounts(id,user_id,bank_code,bank_name,acct_no,acct_name,verified,created) VALUES(?,?,?,?,?,?,?,?)').bind(id, user.id, bc || null, bn, no, nm, verified, now()).run();
    await secEvent(DB, user.id, 'bank_added', bn + ' ••••' + no.slice(-4));
    return J({ ok: 1, id, verified: !!verified, name: nm });
  }
  if (p === '/api/bank-accounts/remove') { await DB.prepare('UPDATE bank_accounts SET deleted=1 WHERE id=? AND user_id=?').bind(String(b.id || ''), user.id).run(); return J({ ok: 1 }); }
  if (p === '/api/withdraw/preview') {
    const amt = Math.round(+b.amount * 100);
    if (!(amt >= 1000)) return err('Minimum withdrawal is GH₵ 10');
    const fee = calcFee(await feeRule(DB), amt);
    return J({ amount: amt, fee, net: amt - fee });
  }
  if (p === '/api/withdraw') { // Exchange Wallet to a bank account. Never automatic: Admin pays it by hand.
    const amt = Math.round(+b.amount * 100);
    if (!(amt >= 1000)) return err('Minimum withdrawal is GH₵ 10');
    const bank = await DB.prepare('SELECT * FROM bank_accounts WHERE id=? AND user_id=? AND deleted=0').bind(String(b.bank_id || ''), user.id).first();
    if (!bank) return err('Choose a bank account');
    if (!bank.verified && !JSON.parse(await setting(DB, 'allow_unverified_bank', 'false'))) return err('This bank account is not verified yet. Please contact support.');
    const bad = await confirmAuth(env, user, b); if (bad) return err(bad);
    const rule = await feeRule(DB), fee = calcFee(rule, amt), id = rid('W');
    if (!await debit(DB, user.id, 'exchange', amt, id, 'withdrawal_reserved')) return err('Not enough in Exchange Wallet');
    await DB.batch([
      DB.prepare('INSERT INTO withdrawals(id,user_id,amount,fee,method,account,status,note,created,bank_id,fee_rule) VALUES(?,?,?,?,?,?,?,?,?,?,?)').bind(id, user.id, amt, fee, bank.bank_name, bank.acct_no + ' · ' + bank.acct_name, 'pending', '', now(), bank.id, JSON.stringify({ ...rule, applied: fee })),
      DB.prepare("INSERT INTO txns(id,user_id,kind,title,amount,status,wallet,pref,created) VALUES(?,?,'withdrawal','Withdrawal',?,'pending','exchange',NULL,?)").bind(id, user.id, amt, now()),
    ]);
    await notify(DB, user.id, 'Withdrawal ' + id + ' received: ' + fm(amt) + ', fee ' + fm(fee) + '. You will receive ' + fm(amt - fee) + ' once Admin has paid it.');
    return J({ id, fee, net: amt - fee });
  }
  if (p === '/api/withdrawals') {
    const lim = Math.min(+u.searchParams.get('limit') || 15, 50), c = +u.searchParams.get('cursor') || 0;
    const rows = (await DB.prepare(`SELECT rowid rw,id,amount,fee,method,account,status,payref,note,created,paid_at FROM withdrawals WHERE user_id=? ${c ? 'AND rowid<?' : ''} ORDER BY rowid DESC LIMIT ?`).bind(user.id, ...(c ? [c] : []), lim + 1).all()).results;
    return J({ items: rows.slice(0, lim).map(({ rw, ...x }) => ({ ...x, net: x.amount - x.fee })), next: rows.length > lim ? rows[lim - 1].rw : null });
  }
  if (p === '/api/withdrawal') { const x = await DB.prepare('SELECT id,amount,fee,method,account,status,payref,note,created,paid_at FROM withdrawals WHERE id=? AND user_id=?').bind(String(u.searchParams.get('id') || ''), user.id).first(); return x ? J({ ...x, net: x.amount - x.fee }) : err('Not found', 404); }
  // ---- Referral (customer) ----
  if (p === '/api/referral' || p === '/api/referral/history') {
    const S = await refSettings(DB);
    if (!user.ref_code) for (let i = 0; i < 4 && !user.ref_code; i++) { const c = [...crypto.getRandomValues(new Uint8Array(6))].map(x => 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'[x % 32]).join(''); try { await DB.prepare('UPDATE users SET ref_code=? WHERE id=? AND ref_code IS NULL').bind(c, user.id).run(); user.ref_code = c; } catch { } }
    let rows = await refRows(DB, 'u.referred_by=?', [user.id], 200);
    for (const x of rows.slice(0, 100)) if (x.ramt == null && x.rvs !== 'rejected') await evalReferral(env, x.id);
    rows = await refRows(DB, 'u.referred_by=?', [user.id], 200);
    const list = []; for (const x of rows) { const s = await refStatus(DB, S, x); list.push({ name: maskName(x.username), registered: x.created, status: s.st, qualified_amount: s.q, reward: x.ramt, reward_date: x.rdate, base: s.q }); }
    if (p === '/api/referral/history') return J(list.slice(0, 100));
    const paid = (await DB.prepare("SELECT COALESCE(SUM(amount),0) n FROM referral_rewards WHERE user_id=? AND status='paid'").bind(user.id).first()).n;
    const waiting = list.filter(x => ['qualified', 'reward_pending'].includes(x.status)).reduce((a, x) => a + calcReward(S.referrer, x.base), 0);
    return J({ code: user.ref_code, link: u.origin + '/?ref=' + user.ref_code + '#register', enabled: S.enabled, rules: { mode: S.mode, min_deposit: S.min_deposit, deposit_rule: S.deposit_rule, referrer: S.referrer, referred: S.referred, wallet: S.wallet, start: S.start, end: S.end },
      stats: { total: list.length, successful: list.filter(x => x.status === 'rewarded').length, pending: list.filter(x => ['registered', 'pending_qualification'].includes(x.status)).length, qualified: list.filter(x => ['qualified', 'reward_pending', 'rewarded'].includes(x.status)).length, earnings: paid, available: waiting, paid } });
  }
  // ---- Security and privacy ----
  if (p === '/api/security/pin') {
    const nx = String(b.next || '');
    if (!/^\d{4}$/.test(nx)) return err('The new PIN must be 4 digits');
    if (nx === String(b.current || '')) return err('Choose a different PIN');
    const bad = await checkPin(env, user, b.current); if (bad) return err(bad);
    const s = rnd(); await DB.prepare('UPDATE users SET pin=?,pins=?,pin_fails=0 WHERE id=?').bind(await pbk(nx, s, env), s, user.id).run();
    await secEvent(DB, user.id, 'pin_changed'); await notify(DB, user.id, 'Your Transaction PIN was changed. If this was not you, contact support now.');
    return J({ ok: 1 });
  }
  if (p === '/api/security/password') {
    const nx = String(b.next || '');
    if (!await limit(DB, 'cp:' + user.id, 6, 600000)) return err('Too many attempts. Please wait a few minutes.', 429);
    if (await pbk(String(b.current || ''), user.pws, env) !== user.pw) return err('Your current password is wrong');
    if (nx.length < 8 || !/[A-Za-z]/.test(nx) || !/\d/.test(nx)) return err('Use at least 8 characters with letters and numbers');
    if (nx === String(b.current)) return err('Choose a different password');
    const s = rnd(); await DB.prepare('UPDATE users SET pw=?,pws=?,pw_fails=0,sess_min=? WHERE id=?').bind(await pbk(nx, s, env), s, now(), user.id).run(); // every other session is signed out
    await secEvent(DB, user.id, 'password_changed'); await notify(DB, user.id, 'Your password was changed. If this was not you, contact support now.');
    return J({ ok: 1, token: await sign(user.id, env) });
  }
  if (p === '/api/security/overview') {
    const last = await DB.prepare('SELECT method,device,created FROM login_events WHERE user_id=? AND ok=1 ORDER BY id DESC LIMIT 1').bind(user.id).first();
    return J({ signed_in_at: +exp - 2592e6, last_login: last || null, pin_set: !!user.pin, pin_locked: user.pin_fails >= 5, pw_paused_until: (user.pw_locked_until || 0) > now() ? user.pw_locked_until : 0, devices: (await DB.prepare('SELECT COUNT(*) n FROM devices WHERE user_id=? AND revoked=0').bind(user.id).first()).n });
  }
  if (p === '/api/security/activity') return J((await DB.prepare('SELECT kind,detail,created FROM security_events WHERE user_id=? ORDER BY id DESC LIMIT 50').bind(user.id).all()).results);
  if (p === '/api/security/devices') { const cur = req.headers.get('x-device-id') || ''; return J((await DB.prepare('SELECT id,name,type,created,last_active FROM devices WHERE user_id=? AND revoked=0 ORDER BY last_active DESC').bind(user.id).all()).results.map(d => ({ ...d, current: d.id === cur }))); }
  if (p === '/api/security/device-remove') {
    const id = String(b.id || '');
    if (id === (req.headers.get('x-device-id') || '')) return err('Use Log Out to leave this phone');
    const r = await DB.prepare('UPDATE devices SET revoked=? WHERE user_id=? AND id=? AND revoked=0').bind(now(), user.id, id).run();
    if (r.meta.changes === 1) await secEvent(DB, user.id, 'device_removed');
    return J({ ok: 1 });
  }
  // ---- Profile information ----
  if (p === '/api/profile/update') {
    const name = String(b.name ?? user.name).trim(), un = String(b.username ?? user.username ?? '').trim().toLowerCase(), em = String(b.email ?? user.email ?? '').trim().toLowerCase(), ph = String(b.phone ?? user.phone).trim();
    if (name.length < 2 || name.length > 60) return err('Enter your full name');
    if (!/^[a-z][a-z0-9_]{2,19}$/.test(un)) return err('Username: 3-20 characters, start with a letter, use letters, numbers or _');
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(em)) return err('Enter a valid email address');
    if (!phoneOk(ph)) return err('Enter a valid Ghana phone number');
    const changed = [un !== user.username && 'username', em !== user.email && 'email', ph !== user.phone && 'phone number'].filter(Boolean);
    if (changed.length) { // these are login details, so the current password is asked first
      if (!await limit(DB, 'pu:' + user.id, 8, 600000)) return err('Too many attempts. Please wait a few minutes.', 429);
      if (await pbk(String(b.password || ''), user.pws, env) !== user.pw) return err('Enter your current password to change your ' + changed.join(' and '));
      const d = await DB.prepare('SELECT phone,email FROM users WHERE id<>? AND (phone=? OR email=? OR username=?)').bind(user.id, ph, em, un).first();
      if (d) return err(d.phone === ph ? 'This phone number is already registered' : d.email === em ? 'This email is already registered' : 'This username is taken');
    }
    try { await DB.prepare('UPDATE users SET name=?,username=?,email=?,phone=? WHERE id=?').bind(name, un, em, ph, user.id).run(); } catch { return err('Those details are already used by another account'); }
    if (changed.length || name !== user.name) await secEvent(DB, user.id, 'profile_changed', [name !== user.name && 'name', ...changed].filter(Boolean).join(', '));
    return J({ ok: 1, name, username: un, email: em, phone: ph });
  }
  if (p === '/api/docs') return J({ terms: await setting(DB, 'doc_terms', ''), privacy: await setting(DB, 'doc_privacy', '') });

  // ---- Fingerprint confirmation for one transaction (the PIN always works too) ----
  if (p === '/api/bio/confirm') {
    const c = await DB.prepare('SELECT * FROM creds WHERE id=? AND user_id=?').bind(b.id || '', user.id).first();
    if (!c) return err('Fingerprint is not set up on this phone', 404);
    try {
      if (!await clientOk(DB, u, b.clientDataJSON, 'webauthn.get', user.id)) return err('Fingerprint check expired. Try again.', 401);
      const ad = u8(b.authData), rp = new Uint8Array(await sha(E.encode(u.hostname)));
      if (!rp.every((v, i) => v === ad[i]) || !(ad[32] & 1) || !(ad[32] & 4)) return err('Fingerprint check failed', 401);
      const data = new Uint8Array([...ad, ...new Uint8Array(await sha(u8(b.clientDataJSON)))]);
      const k = await crypto.subtle.importKey('spki', u8(c.pub), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
      if (!await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, k, derToRaw(u8(b.sig)), data)) return err('Fingerprint check failed', 401);
    } catch { return err('Fingerprint check failed', 401); }
    const t = crypto.randomUUID().replace(/-/g, '');
    await DB.prepare('INSERT INTO bio_tokens(t,user_id,exp,used) VALUES(?,?,?,0)').bind(t, user.id, now() + 120000).run();
    return J({ bt: t });
  }
  if (p === '/api/settings/notifications') { // which notifications this customer wants (security alerts are always sent)
    const cats = ['transactions', 'wallet', 'transfers', 'referral', 'support'];
    if (req.method === 'POST') { const o = {}; for (const c of cats) o[c] = b[c] !== false; await DB.prepare('UPDATE users SET notif_prefs=? WHERE id=?').bind(JSON.stringify(o), user.id).run(); return J({ ok: 1 }); }
    let o = {}; try { o = JSON.parse(user.notif_prefs || '{}'); } catch { }
    return J(Object.fromEntries(cats.map(c => [c, o[c] !== false])));
  }
  // ---- Exchange: Flutterwave rate, Admin fee, locked quote, PIN or fingerprint, verified credit ----
  if (p === '/api/exchange/rates') {
    const S = await exSettings(DB);
    return J({ enabled: S.enabled, currencies: Object.entries(S.currencies).filter(([, c]) => c.enabled).map(([code, c]) => ({ code, min: c.min || 0, max: c.max || 0 })), fee: S.fee });
  }
  if (p === '/api/exchange/quote') {
    const S = await exSettings(DB), c = S.currencies[b.currency], a = r2(+b.amount);
    if (!S.enabled || !c || !c.enabled) return err('This currency is not available');
    if (!(a > 0) || (c.min > 0 && a < c.min) || (c.max > 0 && a > c.max)) return err('Enter an amount from ' + (c.min || 0.01) + (c.max > 0 ? ' to ' + c.max : '') + ' ' + b.currency);
    let rate; try { rate = await fxRate(env, b.currency); } catch (e) { return err(e.message === 'nokey' ? 'Exchange is not active yet.' : 'The exchange rate is not available right now. Please try again in a moment.'); }
    const fee = r2(exFee(S, b.currency, a)), total = r2(a + fee), ghs = Math.floor(a * rate * 100), rule = S.fee.per[b.currency] || S.fee, id = rid('Q'), exp = now() + 6e5;
    await DB.prepare('INSERT INTO quotes(id,user_id,cur,amt,rate,fee,ghs,exp,fee_amt,total,fee_rule) VALUES(?,?,?,?,?,0,?,?,?,?,?)').bind(id, user.id, b.currency, String(a), rate, ghs, exp, String(fee), String(total), JSON.stringify({ enabled: S.fee.enabled, type: rule.type, value: rule.value })).run();
    return J({ id, currency: b.currency, amount: a, rate, fee, total, ghs, exp });
  }
  if (p === '/api/exchange/pay') {
    const q = await DB.prepare('SELECT * FROM quotes WHERE id=? AND user_id=?').bind(String(b.quote || ''), user.id).first();
    if (!q || q.used) return err('Quote not found');
    if (q.exp < now()) return err('Quote expired. Get a new quote.');
    const bad = await confirmAuth(env, user, b); if (bad) return err(bad);
    if ((await DB.prepare('UPDATE quotes SET used=1 WHERE id=? AND used IS NOT 1').bind(q.id).run()).meta.changes !== 1) return err('Quote already used');
    const ref = rid('X');
    let link; try { link = await flwInit(env, user, ref, +q.total, q.cur); } catch { await DB.prepare('UPDATE quotes SET used=0 WHERE id=?').bind(q.id).run(); return err('Payments are not active yet'); }
    await DB.batch([DB.prepare("INSERT INTO deposits(ref,user_id,kind,ghs,cur,pay,status,created,quote_id) VALUES(?,?,'exchange',?,?,?,'pending',?,?)").bind(ref, user.id, q.ghs, q.cur, q.total, now(), q.id), DB.prepare("INSERT INTO txns(id,user_id,kind,title,amount,status,wallet,pref,created) VALUES(?,?,'exchange','Exchange Payment',?,'pending','exchange',NULL,?)").bind(ref, user.id, q.ghs, now())]);
    return J({ link });
  }
  // ---- Profile: picture and Log Out (a customer can only ever touch their own record) ----
  if (p === '/api/profile/avatar') {
    if (req.method === 'POST') {
      const im = readImg(b.img);
      if (!im || im.size > 400000) return err('Please choose a JPG, PNG or WebP picture under 400 KB');
      if (!await limit(DB, 'av:' + user.id, 10, 3600000)) return err('Too many changes. Please try again later.', 429);
      const t = now();
      await DB.prepare('INSERT INTO avatars(user_id,mime,data,updated) VALUES(?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET mime=excluded.mime,data=excluded.data,updated=excluded.updated').bind(user.id, im.mime, im.b64, t).run();
      return J({ ok: 1, v: t });
    }
    const a = await DB.prepare('SELECT mime,data FROM avatars WHERE user_id=?').bind(user.id).first();
    if (!a) return err('No profile picture', 404);
    const bin = atob(a.data), px = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) px[i] = bin.charCodeAt(i);
    return new Response(px, { headers: { 'content-type': a.mime, 'x-content-type-options': 'nosniff', 'cache-control': 'private, no-cache' } });
  }
  if (p === '/api/profile/avatar-remove') { await DB.prepare('DELETE FROM avatars WHERE user_id=?').bind(user.id).run(); return J({ ok: 1 }); }
  if (p === '/api/logout') { await DB.prepare('UPDATE users SET sess_min=? WHERE id=?').bind(now(), user.id).run(); return J({ ok: 1 }); }

  if (p === '/api/me') {
    if (user.referred_by) await evalReferral(env, user.id).catch(() => { });
    const w = (await DB.prepare('SELECT type,bal FROM wallets WHERE user_id=?').bind(user.id).all()).results;
    const bal = t => w.find(x => x.type === t)?.bal || 0;
    const bio = (await DB.prepare('SELECT COUNT(*) n FROM creds WHERE user_id=?').bind(user.id).first()).n > 0;
    return J({ name: user.name, phone: user.phone, email: user.email, username: user.username, ref_code: user.ref_code, bio, status: user.status, avatar: (await DB.prepare('SELECT updated FROM avatars WHERE user_id=?').bind(user.id).first())?.updated || null, main: bal('main'), exchange: bal('exchange'), chat_unread: await chatUnread(DB, user.id) });
  }
  if (p === '/api/bio/begin') {
    const bad = await confirmAuth(env, user, b); if (bad) return err(bad);
    return J({ challenge: await newChal(DB, user.id), uid: user.id });
  }
  if (p === '/api/bio/enable') {
    if (!b.id || !b.pub || !await clientOk(DB, u, b.clientDataJSON, 'webauthn.create', user.id)) return err('Could not enable fingerprint login. Try again.');
    await DB.prepare('INSERT OR REPLACE INTO creds VALUES(?,?,?,?)').bind(b.id, user.id, b.pub, now()).run();
    return J({ ok: 1 });
  }
  if (p === '/api/bio/disable') {
    const bad = await confirmAuth(env, user, b); if (bad) return err(bad);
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
    const q = u.searchParams, wl = ['exchange', 'all'].includes(q.get('wallet')) ? q.get('wallet') : 'main', lim = Math.min(+q.get('limit') || 15, 50);
    const w = [], a = wl === 'all' ? [user.id] : [user.id, wl];
    const K = { transfers: ['transfer_out', 'transfer_in', 'move_out', 'move_in'], referrals: ['referral_reward'], deposits: ['deposit'], purchases: ['purchase'], exchange: ['exchange_credit'], withdrawals: ['withdrawal_reserved', 'withdrawal_reversed'], refunds: ['refund'], adjustments: ['adjustment'] }[q.get('type')];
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
    const rows = (await DB.prepare(`SELECT * FROM (${HSQL}${wl === 'all' ? '' : ' AND l.wallet=?'}) ${w.length ? 'WHERE ' + w.join(' AND ') : ''} ORDER BY id DESC LIMIT ?`).bind(...a, lim + 1).all()).results;
    const sm = await DB.prepare('SELECT COALESCE(SUM(CASE WHEN amount>0 THEN amount END),0) i,COALESCE(SUM(CASE WHEN amount<0 THEN -amount END),0) o FROM ledger WHERE user_id=?' + (wl === 'all' ? '' : ' AND wallet=?')).bind(...(wl === 'all' ? [user.id] : [user.id, wl])).first();
    const bal = wl === 'all' ? (await DB.prepare('SELECT COALESCE(SUM(bal),0) bal FROM wallets WHERE user_id=?').bind(user.id).first()).bal : (await DB.prepare('SELECT bal FROM wallets WHERE user_id=? AND type=?').bind(user.id, wl).first())?.bal || 0;
    return J({ items: rows.slice(0, lim).map(hrow), summary: { balance: bal, in: sm.i, out: sm.o }, next: rows.length > lim ? rows[lim - 1].id : null });
  }
  if (p === '/api/history/item') {
    const r = await DB.prepare(HSQL + ' AND l.id=?').bind(user.id, +u.searchParams.get('id') || 0).first();
    if (!r) return err('Record not found', 404);
    const row = hrow(r);
    if (r.kind === 'exchange_credit') row.ex = (await DB.prepare('SELECT q.cur currency,q.amt amount,q.rate,q.fee_amt fee,q.total,q.ghs FROM deposits d JOIN quotes q ON q.id=d.quote_id WHERE d.ref=?').bind(r.ref).first()) || null;
    return J(row);
  }
  if (p === '/api/notes') return J((await DB.prepare('SELECT * FROM notes WHERE user_id=? ORDER BY id DESC LIMIT 50').bind(user.id).all()).results);
  if (p === '/api/services') return J(Object.entries(SERVICES).map(([id, s]) => ({ id, name: s.name, icon: s.icon, enabled: !!s.enabled, fields: s.fields })));

  // ---- Fund Wallet / Deposit: the customer's own static GHS account number ----
  if (p === '/api/deposit/account') {
    const a = await DB.prepare('SELECT bank,acct_name,acct_no FROM vaccounts WHERE user_id=?').bind(user.id).first();
    if (req.method !== 'POST') return J({ account: a, ready: !!env.FLW_SECRET });
    if (a) return J({ account: a, existing: true });
    if (!env.FLW_SECRET) return err('Bank transfer funding is not active yet. Please try again later.');
    if (!await limit(DB, 'va:' + user.id, 3, 3600000)) return err('Please wait a while before trying again.', 429);
    const tx = rid('VA'), [fn, ...rest] = String(user.name).trim().split(/\s+/);
    const r = await fetch('https://api.flutterwave.com/v3/virtual-account-numbers', {
      method: 'POST', headers: { Authorization: 'Bearer ' + env.FLW_SECRET, 'content-type': 'application/json' },
      body: JSON.stringify({ email: user.email || user.phone + '@icesub.app', tx_ref: tx, currency: 'GHS', is_permanent: true, firstname: fn, lastname: rest.join(' ') || fn, phonenumber: '233' + String(user.phone).replace(/^0/, ''), narration: ('ICEsub ' + user.name).slice(0, 40) }),
    }).then(x => x.json()).catch(() => null);
    const d = r && r.data;
    if (!r || r.status !== 'success' || !d || !d.account_number) {
      await DB.prepare("INSERT OR REPLACE INTO settings(k,v) VALUES('va_last_error',?)").bind(JSON.stringify({ msg: String(r?.message || 'Flutterwave could not be reached').slice(0, 200), at: now() })).run();
      return err('We could not create your account number right now. Please try again later.');
    }
    const nm = d.account_name || (String(d.note || '').match(/transfer to (.+)$/i) || [])[1] || null;
    await DB.prepare('INSERT OR IGNORE INTO vaccounts(user_id,tx_ref,acct_no,bank,acct_name,flw_ref,order_ref,cur,created) VALUES(?,?,?,?,?,?,?,?,?)').bind(user.id, tx, String(d.account_number), d.bank_name || null, nm, d.flw_ref || null, d.order_ref || null, 'GHS', now()).run();
    await DB.prepare("DELETE FROM settings WHERE k='va_last_error'").run();
    await notify(DB, user.id, 'Your static account number has been generated. Use it any time to fund your Main Wallet.');
    return J({ account: await DB.prepare('SELECT bank,acct_name,acct_no FROM vaccounts WHERE user_id=?').bind(user.id).first() });
  }
  if (p === '/api/wallet/fund') return err('Fund your Main Wallet by bank transfer to your static account number (Fund Wallet).', 410);
  if (p === '/api/wallet/verify') {
    const d = await DB.prepare('SELECT user_id FROM deposits WHERE ref=?').bind(u.searchParams.get('ref')).first();
    if (!d || d.user_id !== user.id) return err('Not found', 404);
    return J({ status: await settle(env, u.searchParams.get('ref')) });
  }

  if (p === '/api/buy') {
    const sv = SERVICES[b.service];
    if (!sv?.enabled) return err('This service is not available yet');
    const amt = await price(env, b.service, b);
    if (!(amt > 0)) return err('Invalid amount');
    const bad = await confirmAuth(env, user, b); if (bad) return err(bad);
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

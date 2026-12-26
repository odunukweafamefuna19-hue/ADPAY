// ADPAY SERVER: accounts, balances, ads, referrals, withdrawals and admin rules.
// The screens are in adpay.html, which must be in the same folder.
//
// RUN:    node adpay.js          (Node.js 22.13 or newer, no packages to install)
// USERS:  http://localhost:3000
// ADMIN:  http://localhost:3000/admin
//
// SET THESE as environment variables on your host (or in a .env file beside this one):
//   ADMIN_EMAIL, ADMIN_PASSWORD (12+ characters)  creates the admin on first start
//   BASE_URL=https://yourdomain    NODE_ENV=production    TRUST_PROXY=1
//   DATA_DIR=/path/on/a/persistent/disk   (database and uploaded ads are saved here)
//   RESEND_API_KEY, MAIL_FROM      optional, for password-reset emails
// Never type your admin password into this file.
//
// FIND A SECTION by searching for its number:
//   [1] Database and default settings (rewards, minimum withdrawal)
//   [2] Security, sessions, files      [3] TikTok links
//   [9] Server rules, ads, referrals, withdrawals
//
// Money is stored in kobo (100 kobo = 1 naira). After the first start,
// change rewards and limits in Admin > Settings, not in the code.

const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');
try { process.loadEnvFile(path.join(__dirname, '.env')); } catch {}

/* ==================================================================
   [1] DATABASE
   ================================================================== */
const D = (() => {

const DATA_DIR = path.resolve(process.env.DATA_DIR || './data');
const UPLOAD_DIR = path.join(DATA_DIR, 'uploads');
fs.mkdirSync(UPLOAD_DIR, { recursive: true });
const db = new DatabaseSync(path.join(DATA_DIR, 'adpay.db'));

// All money is stored as integer kobo.
// Open viewing sessions are temporary, so an older table layout can simply be rebuilt.
const cols = db.prepare('PRAGMA table_info(views)').all();
if (cols.length && !cols.some(c => c.name === 'confirmed')) db.exec('DROP TABLE views');
db.exec(`
PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, account_id TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
  email TEXT UNIQUE NOT NULL, phone TEXT DEFAULT '', pass TEXT NOT NULL,
  ref_code TEXT UNIQUE NOT NULL, referred_by INTEGER REFERENCES users(id),
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN('active','suspended')),
  signup_ip TEXT, created INTEGER NOT NULL, last_seen INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS admins(id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, pass TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(hash TEXT PRIMARY KEY, kind TEXT NOT NULL, owner INTEGER NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS resets(hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS ads(
  id INTEGER PRIMARY KEY, title TEXT NOT NULL, description TEXT DEFAULT '', url TEXT DEFAULT '',
  media TEXT NOT NULL, media_type TEXT NOT NULL CHECK(media_type IN('image','video')),
  reward INTEGER NOT NULL CHECK(reward>0), duration INTEGER NOT NULL CHECK(duration>0),
  max_completions INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'draft' CHECK(status IN('draft','published','paused','deleted')),
  views INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS views(
  check_at INTEGER NOT NULL, code TEXT NOT NULL, confirmed INTEGER NOT NULL DEFAULT 0,
  
  id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), ad_id INTEGER NOT NULL REFERENCES ads(id),
  reward INTEGER NOT NULL, duration INTEGER NOT NULL, watched_ms INTEGER NOT NULL DEFAULT 0,
  last_beat INTEGER NOT NULL, playing INTEGER NOT NULL DEFAULT 0, started INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS completions(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), ad_id INTEGER NOT NULL REFERENCES ads(id),
  reward INTEGER NOT NULL, created INTEGER NOT NULL, UNIQUE(user_id, ad_id));
CREATE TABLE IF NOT EXISTS ledger(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
  type TEXT NOT NULL CHECK(type IN('ad_reward','referral_reward','withdrawal','withdrawal_refund','admin_adjustment')),
  amount INTEGER NOT NULL, note TEXT NOT NULL, ref TEXT UNIQUE, created INTEGER NOT NULL);
CREATE TRIGGER IF NOT EXISTS ledger_no_update BEFORE UPDATE ON ledger BEGIN SELECT RAISE(ABORT,'ledger is append-only'); END;
CREATE TRIGGER IF NOT EXISTS ledger_no_delete BEFORE DELETE ON ledger BEGIN SELECT RAISE(ABORT,'ledger is append-only'); END;
CREATE TABLE IF NOT EXISTS referrals(
  id INTEGER PRIMARY KEY, referrer_id INTEGER NOT NULL REFERENCES users(id),
  referred_id INTEGER UNIQUE NOT NULL REFERENCES users(id),
  reward INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'pending', created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS withdrawals(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), amount INTEGER NOT NULL,
  bank TEXT NOT NULL, account_number TEXT NOT NULL, account_name TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN('pending','approved','rejected','paid')),
  note TEXT DEFAULT '', payment_ref TEXT DEFAULT '', created INTEGER NOT NULL, updated INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, admin_id INTEGER, action TEXT, created INTEGER);
`);

const DEFAULTS = {
  site_name: 'ADPAY', announcement: '', support_contact: '',
  min_withdrawal: '100000', default_reward: '50000', referral_reward: '5000', referral_required_ads: '3',
  daily_goal: '10', daily_limit: '50', registrations_open: '1',
  tiktok_enabled: '1', tiktok_autoplay: '0'
};
const ins = db.prepare('INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)');
for (const [k, v] of Object.entries(DEFAULTS)) ins.run(k, v);

const q = (sql, ...a) => db.prepare(sql).all(...a);
const one = (sql, ...a) => db.prepare(sql).get(...a);
const run = (sql, ...a) => db.prepare(sql).run(...a);
// Synchronous, so no other request can interleave inside a transaction.
function tx(fn) {
  db.exec('BEGIN IMMEDIATE');
  try { const r = fn(); db.exec('COMMIT'); return r; }
  catch (e) { db.exec('ROLLBACK'); throw e; }
}
const settings = () => Object.fromEntries(q('SELECT key,value FROM settings').map(r => [r.key, r.value]));

function hashPassword(p) {
  const salt = crypto.randomBytes(16);
  return salt.toString('hex') + ':' + crypto.scryptSync(p, salt, 64).toString('hex');
}
function checkPassword(p, stored) {
  const [s, h] = stored.split(':');
  return crypto.timingSafeEqual(Buffer.from(h, 'hex'), crypto.scryptSync(p, Buffer.from(s, 'hex'), 64));
}
return { db, q, one, run, tx, settings, hashPassword, checkPassword, DATA_DIR, UPLOAD_DIR, DEFAULTS };
})();
const { db, q, one, run, tx } = D;

/* ==================================================================
   [2] SECURITY, SESSIONS, FILES
   ================================================================== */
const H = (() => {

const PROD = process.env.NODE_ENV === 'production';
class Fail extends Error { constructor(msg, status = 400) { super(msg); this.status = status; } }
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const token = (n = 32) => crypto.randomBytes(n).toString('base64url');

const cookies = req => Object.fromEntries((req.headers.cookie || '').split(';').map(c => c.trim().split('=')).filter(c => c[1]));
const COOKIE = { user: 'ap_s', admin: 'ap_a' };
function setSession(res, kind, owner) {
  const t = token(), age = kind === 'admin' ? 8 * 3600 : 30 * 86400;
  run('INSERT INTO sessions VALUES(?,?,?,?)', sha(t), kind, owner, Date.now() + age * 1000);
  res.setHeader('Set-Cookie', `${COOKIE[kind]}=${t}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${age}${PROD ? '; Secure' : ''}`);
}
function session(req, kind) {
  const t = cookies(req)[COOKIE[kind]];
  return t && one('SELECT * FROM sessions WHERE hash=? AND kind=? AND expires>?', sha(t), kind, Date.now());
}
function endSession(req, res, kind) {
  const t = cookies(req)[COOKIE[kind]];
  if (t) run('DELETE FROM sessions WHERE hash=?', sha(t));
  res.setHeader('Set-Cookie', `${COOKIE[kind]}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0`);
}

const buckets = new Map();
function limit(key, max, windowMs) {
  const now = Date.now();
  let b = buckets.get(key);
  if (!b || b.reset < now) buckets.set(key, b = { n: 0, reset: now + windowMs });
  if (++b.n > max) throw new Fail('Too many attempts. Please wait a little and try again.', 429);
}
setInterval(() => { const n = Date.now(); for (const [k, b] of buckets) if (b.reset < n) buckets.delete(k); run('DELETE FROM sessions WHERE expires<?', n); }, 60000).unref();

const ip = req => (process.env.TRUST_PROXY === '1' && req.headers['x-forwarded-for']?.split(',').pop().trim()) || req.socket.remoteAddress;

async function readJson(req) {
  let size = 0; const chunks = [];
  for await (const c of req) { if ((size += c.length) > 20000) throw new Fail('Request too large', 413); chunks.push(c); }
  if (!chunks.length) return {};
  try { const v = JSON.parse(Buffer.concat(chunks)); if (v && typeof v === 'object') return v; } catch {}
  throw new Fail('Invalid request');
}
function json(res, status, data) {
  res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(data));
}

const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.jpg': 'image/jpeg', '.png': 'image/png', '.webp': 'image/webp', '.gif': 'image/gif', '.mp4': 'video/mp4', '.webm': 'video/webm' };
// Supports byte ranges, which iPhone Safari requires for video.
function sendFile(req, res, file) {
  let st; try { st = fs.statSync(file); if (!st.isFile()) throw 0; } catch { return json(res, 404, { error: 'Not found' }); }
  const head = { 'Content-Type': TYPES[path.extname(file)] || 'application/octet-stream', 'Accept-Ranges': 'bytes', 'Cache-Control': 'no-cache' };
  const m = /^bytes=(\d*)-(\d*)$/.exec(req.headers.range || '');
  let start = 0, end = st.size - 1, status = 200;
  if (m && (m[1] || m[2])) {
    if (m[1]) { start = +m[1]; if (m[2]) end = Math.min(+m[2], end); } else start = Math.max(0, st.size - +m[2]);
    if (start > end) { res.writeHead(416, { 'Content-Range': `bytes */${st.size}` }); return res.end(); }
    status = 206; head['Content-Range'] = `bytes ${start}-${end}/${st.size}`;
  }
  head['Content-Length'] = end - start + 1;
  res.writeHead(status, head);
  if (req.method === 'HEAD' || !st.size) return res.end();
  fs.createReadStream(file, { start, end }).pipe(res);
}
return { Fail, sha, token, setSession, session, endSession, limit, ip, readJson, json, sendFile };
})();

/* ==================================================================
   [3] TIKTOK LINKS
   ================================================================== */
const { Fail } = H;
const tiktok = (() => {
const HOSTS = new Set(['tiktok.com', 'www.tiktok.com', 'm.tiktok.com', 'vm.tiktok.com', 'vt.tiktok.com']);
const INVALID = 'That is not a valid TikTok video link.';

function parse(input) {
  let s = String(input || '').trim();
  if (!s || s.length > 500) throw new Fail(INVALID);
  if (!/^https?:\/\//i.test(s)) s = 'https://' + s;
  let u; try { u = new URL(s); } catch { throw new Fail(INVALID); }
  // Only TikTok hosts are ever requested, so this cannot be used to probe other servers.
  if (!HOSTS.has(u.hostname) || u.port || u.username) throw new Fail(INVALID);
  u.protocol = 'https:';
  return u;
}
const videoId = u => /\/(?:@[^/]*\/(?:video|photo)|v|player\/v1|embed\/v2|embed)\/(\d{8,25})(?:\.html)?\/?$/.exec(u.pathname)?.[1];
const isShort = u => /^v[mt]\.tiktok\.com$/.test(u.hostname) || /^\/t\/[\w-]+/.test(u.pathname);

async function resolve(input) {
  let u = parse(input), id = videoId(u);
  for (let i = 0; !id && isShort(u) && i < 4; i++) {
    let r;
    try { r = await fetch(u, { redirect: 'manual', signal: AbortSignal.timeout(8000) }); }
    catch { throw new Fail('Could not reach TikTok to open that short link. Try again, or paste the full video link.', 502); }
    r.body?.cancel();
    const next = r.headers.get('location');
    if (!next) break;
    u = parse(new URL(next, u).href);
    id = videoId(u);
  }
  if (!id) throw new Fail(INVALID);
  // Availability check through TikTok's oEmbed. If TikTok cannot be reached, the player reports errors itself.
  let title = '';
  try {
    const page = u.pathname.includes('/video/') ? `https://www.tiktok.com${u.pathname}` : `https://www.tiktok.com/@_/video/${id}`;
    const r = await fetch('https://www.tiktok.com/oembed?url=' + encodeURIComponent(page), { signal: AbortSignal.timeout(6000) });
    if (r.status === 400 || r.status === 404) throw new Fail('This video is unavailable. It may be private or deleted.', 404);
    if (r.ok) title = String((await r.json()).title || '').slice(0, 200);
    else r.body?.cancel();
  } catch (e) { if (e instanceof Fail) throw e; }
  return { id, title };
}
return { resolve, parse, videoId };
})();

/* ==================================================================
   [9] SERVER: ACCOUNTS, ADS, REWARDS, REFERRALS, WITHDRAWALS, ADMIN
   ================================================================== */

const PORT = +process.env.PORT || 3000;
const BASE = (process.env.BASE_URL || `http://localhost:${PORT}`).replace(/\/$/, '');
const DAY = 86400000;
// Nigeria is UTC+1 all year.
const dayStart = () => Math.floor((Date.now() + 3600000) / DAY) * DAY - 3600000;
const PAGE_FILE = path.join(__dirname, 'adpay.html');
const BANKS = ['Access Bank', 'Citibank', 'Ecobank', 'Fidelity Bank', 'First Bank of Nigeria', 'First City Monument Bank (FCMB)', 'Globus Bank', 'Guaranty Trust Bank (GTBank)', 'Jaiz Bank', 'Keystone Bank', 'Kuda Bank', 'Moniepoint MFB', 'OPay', 'PalmPay', 'Polaris Bank', 'PremiumTrust Bank', 'Providus Bank', 'Stanbic IBTC Bank', 'Standard Chartered', 'Sterling Bank', 'SunTrust Bank', 'Titan Trust Bank', 'Union Bank', 'United Bank for Africa (UBA)', 'Unity Bank', 'Wema Bank / ALAT', 'Zenith Bank'];

const str = (v, name, min = 1, max = 200) => {
  v = typeof v === 'string' ? v.trim() : '';
  if (v.length < min || v.length > max) throw new Fail(min > 1 ? `${name} must be ${min} to ${max} characters.` : `${name} is required (up to ${max} characters).`);
  return v;
};
const int = (v, name, min, max) => { const n = Number(v); if (!Number.isInteger(n) || n < min || n > max) throw new Fail(`${name} must be a whole number from ${min} to ${max}.`); return n; };
const kobo = (v, name, { min = 1, max = 1e10, signed = false } = {}) => {
  const s = String(v ?? '').trim();
  if (!(signed ? /^-?\d+(\.\d{1,2})?$/ : /^\d+(\.\d{1,2})?$/).test(s)) throw new Fail(`Enter a valid ${name} in naira.`);
  const n = Math.round(Number(s) * 100);
  if (Math.abs(n) < min || Math.abs(n) > max) throw new Fail(`${name} must be between ₦${min / 100} and ₦${max / 100}.`);
  return n;
};
const email = v => { const e = str(v, 'Email', 5, 120).toLowerCase(); if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e)) throw new Fail('Enter a valid email address.'); return e; };
const password = (v, min = 8) => { if (typeof v !== 'string' || v.length < min || v.length > 100) throw new Fail(`Password must be at least ${min} characters.`); return v; };

const balance = id => one('SELECT COALESCE(SUM(amount),0) n FROM ledger WHERE user_id=?', id).n;
const addLedger = (user, type, amount, note, ref) => run('INSERT INTO ledger(user_id,type,amount,note,ref,created) VALUES(?,?,?,?,?,?)', user, type, amount, note, ref, Date.now());
const todayCount = id => one('SELECT COUNT(*) n FROM completions WHERE user_id=? AND created>=?', id, dayStart()).n;

function summary(u) {
  const available = balance(u.id);
  const held = one("SELECT COALESCE(SUM(amount),0) n FROM withdrawals WHERE user_id=? AND status IN('pending','approved')", u.id).n;
  const sum = type => one('SELECT COALESCE(SUM(amount),0) n FROM ledger WHERE user_id=? AND type=?', u.id, type).n;
  const s = D.settings();
  return {
    total_balance: available + held, available, held,
    total_earnings: sum('ad_reward') + sum('referral_reward'), referral_earnings: sum('referral_reward'),
    ads_completed: one('SELECT COUNT(*) n FROM completions WHERE user_id=?', u.id).n,
    today_count: todayCount(u.id), daily_goal: +s.daily_goal, daily_limit: +s.daily_limit,
    today_earned: one("SELECT COALESCE(SUM(amount),0) n FROM ledger WHERE user_id=? AND type IN('ad_reward','referral_reward') AND created>=?", u.id, dayStart()).n,
    recent: q('SELECT type,amount,note,created FROM ledger WHERE user_id=? ORDER BY id DESC LIMIT 5', u.id)
  };
}
const profile = u => ({ account_id: u.account_id, name: u.name, email: u.email, phone: u.phone, created: u.created, ref_link: `${BASE}/#/register?ref=${u.ref_code}` });
const availableAds = uid => q(`SELECT id,title,description,url,media,media_type,reward,duration FROM ads a WHERE status='published'
  AND NOT EXISTS(SELECT 1 FROM completions c WHERE c.ad_id=a.id AND c.user_id=?)
  AND (max_completions=0 OR (SELECT COUNT(*) FROM completions c WHERE c.ad_id=a.id)<max_completions) ORDER BY id DESC`, uid);

function payReferral(uid) {
  const r = one("SELECT r.*,u.status ref_status FROM referrals r JOIN users u ON u.id=r.referrer_id WHERE referred_id=? AND r.status='pending'", uid);
  if (!r || r.ref_status !== 'active') return;
  const s = D.settings();
  if (one('SELECT COUNT(*) n FROM completions WHERE user_id=?', uid).n < +s.referral_required_ads) return;
  // Shared network with the referrer or an earlier paid referral: hold for admin review.
  // (Nigerian mobile networks share addresses, so this is a review, not an automatic rejection.)
  const shared = one(`SELECT 1 FROM users me WHERE me.id=? AND (me.signup_ip=(SELECT signup_ip FROM users WHERE id=?)
    OR EXISTS(SELECT 1 FROM referrals x JOIN users o ON o.id=x.referred_id WHERE x.referrer_id=? AND x.status='rewarded' AND o.signup_ip=me.signup_ip))`, uid, r.referrer_id, r.referrer_id);
  if (shared) return run("UPDATE referrals SET status='held' WHERE id=?", r.id);
  creditReferral(r);
}
function creditReferral(r) {
  const amount = +D.settings().referral_reward;
  run("UPDATE referrals SET status='rewarded', reward=? WHERE id=?", amount, r.id);
  if (amount > 0) addLedger(r.referrer_id, 'referral_reward', amount, 'Referral reward', 'ref:' + r.id);
}

async function sendReset(user, link) {
  if (!process.env.RESEND_API_KEY) return false;
  const r = await fetch('https://api.resend.com/emails', {
    method: 'POST', signal: AbortSignal.timeout(8000),
    headers: { Authorization: 'Bearer ' + process.env.RESEND_API_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify({ from: process.env.MAIL_FROM, to: user.email, subject: 'Reset your ADPAY password', text: `Open this link within 1 hour to set a new password:\n${link}\n\nIf you did not ask for this, ignore this email.` })
  });
  if (!r.ok) console.error('Reset email failed with status', r.status);
  return r.ok;
}
function resetLink(userId) {
  const t = H.token();
  run('DELETE FROM resets WHERE user_id=?', userId);
  run('INSERT INTO resets VALUES(?,?,?)', H.sha(t), userId, Date.now() + 3600000);
  return `${BASE}/#/reset?token=${t}`;
}

const routes = [];
const route = (method, pattern, auth, fn) => routes.push({ method, re: new RegExp('^' + pattern.replace(/:id/g, '([\\w-]+)') + '$'), auth, fn });

/* ---------- public ---------- */
route('GET', '/api/config', null, () => {
  const s = D.settings();
  return { site_name: s.site_name, announcement: s.announcement, support_contact: s.support_contact, min_withdrawal: +s.min_withdrawal, referral_reward: +s.referral_reward, referral_required_ads: +s.referral_required_ads, daily_limit: +s.daily_limit, tiktok_enabled: s.tiktok_enabled === '1', tiktok_autoplay: s.tiktok_autoplay === '1', banks: BANKS, email_reset: !!process.env.RESEND_API_KEY };
});
route('POST', '/api/register', null, ({ req, res, body }) => {
  H.limit('reg:' + H.ip(req), 10, 3600000);
  if (D.settings().registrations_open !== '1') throw new Fail('Registration is currently closed.', 403);
  const name = str(body.name, 'Full name', 2, 80), mail = email(body.email), pass = password(body.password);
  if (one('SELECT 1 FROM users WHERE email=?', mail)) throw new Fail('An account with this email already exists.', 409);
  const ref = body.ref ? one("SELECT id FROM users WHERE ref_code=? AND status='active'", String(body.ref).toUpperCase()) : null;
  const id = tx(() => {
    const uid = Number(run('INSERT INTO users(account_id,name,email,pass,ref_code,referred_by,signup_ip,created,last_seen) VALUES(?,?,?,?,?,?,?,?,?)',
      'ADP-' + crypto.randomBytes(5).toString('hex').toUpperCase(), name, mail, D.hashPassword(pass), crypto.randomBytes(5).toString('hex').toUpperCase(), ref?.id ?? null, H.ip(req), Date.now(), Date.now()).lastInsertRowid);
    if (ref) run('INSERT INTO referrals(referrer_id,referred_id,created) VALUES(?,?,?)', ref.id, uid, Date.now());
    return uid;
  });
  H.setSession(res, 'user', id);
  return { ok: true };
});
route('POST', '/api/login', null, ({ req, res, body }) => {
  const mail = email(body.email);
  H.limit('login:' + H.ip(req), 30, 900000); H.limit('login:' + mail, 8, 900000);
  const u = one('SELECT * FROM users WHERE email=?', mail);
  if (!u || !D.checkPassword(String(body.password || ''), u.pass)) throw new Fail('Wrong email or password.', 401);
  if (u.status !== 'active') throw new Fail('This account is suspended. Contact support.', 403);
  H.setSession(res, 'user', u.id);
  return { ok: true };
});
route('POST', '/api/logout', null, ({ req, res }) => { H.endSession(req, res, 'user'); return { ok: true }; });
route('POST', '/api/forgot', null, ({ req, body }) => {
  H.limit('forgot:' + H.ip(req), 5, 3600000);
  const u = one('SELECT * FROM users WHERE email=?', email(body.email));
  // Not awaited: the response is the same whether or not the account exists.
  if (u && process.env.RESEND_API_KEY) sendReset(u, resetLink(u.id)).catch(e => console.error('Reset email failed', e.message));
  return { ok: true };
});
route('POST', '/api/reset', null, ({ req, body }) => {
  H.limit('reset:' + H.ip(req), 10, 3600000);
  const pass = password(body.password);
  const r = one('SELECT * FROM resets WHERE hash=? AND expires>?', H.sha(String(body.token || '')), Date.now());
  if (!r) throw new Fail('This reset link is invalid or has expired.');
  tx(() => {
    run('UPDATE users SET pass=? WHERE id=?', D.hashPassword(pass), r.user_id);
    run('DELETE FROM resets WHERE user_id=?', r.user_id);
    run("DELETE FROM sessions WHERE kind='user' AND owner=?", r.user_id);
  });
  return { ok: true };
});

/* ---------- user ---------- */
route('GET', '/api/me', 'user', ({ user }) => ({ profile: profile(user), summary: summary(user) }));
route('PUT', '/api/profile', 'user', ({ user, body }) => {
  const phone = String(body.phone || '').trim();
  if (phone && !/^\+?\d{7,15}$/.test(phone)) throw new Fail('Enter a valid phone number.');
  run('UPDATE users SET name=?, phone=? WHERE id=?', str(body.name, 'Full name', 2, 80), phone, user.id);
  return { ok: true };
});
route('PUT', '/api/password', 'user', ({ req, res, user, body }) => {
  H.limit('pw:' + user.id, 8, 900000);
  if (!D.checkPassword(String(body.current || ''), user.pass)) throw new Fail('Your current password is wrong.');
  run('UPDATE users SET pass=? WHERE id=?', D.hashPassword(password(body.password)), user.id);
  run("DELETE FROM sessions WHERE kind='user' AND owner=?", user.id);
  H.setSession(res, 'user', user.id);
  return { ok: true };
});
route('GET', '/api/ads', 'user', ({ user }) => {
  const s = D.settings();
  return {
    ads: availableAds(user.id), today_count: todayCount(user.id), daily_limit: +s.daily_limit,
    history: q('SELECT a.title,c.reward,c.created FROM completions c JOIN ads a ON a.id=c.ad_id WHERE c.user_id=? ORDER BY c.id DESC LIMIT 100', user.id)
  };
});
route('POST', '/api/ads/:id/start', 'user', ({ user, params }) => {
  H.limit('start:' + user.id, 60, 600000);
  if (todayCount(user.id) >= +D.settings().daily_limit) throw new Fail('You have reached today\'s limit. Come back tomorrow.', 429);
  const ad = availableAds(user.id).find(a => a.id === +params[0]);
  if (!ad) throw new Fail('This advertisement is no longer available.', 404);
  const id = H.token(18), now = Date.now();
  tx(() => {
    // One open view per user, so ads cannot be watched in parallel.
    run('DELETE FROM views WHERE user_id=?', user.id);
    // The confirmation code is released only after the full viewing time.
    run('INSERT INTO views(id,user_id,ad_id,reward,duration,last_beat,started,check_at,code) VALUES(?,?,?,?,?,?,?,?,?)', id, user.id, ad.id, ad.reward, ad.duration, now, now, ad.duration * 1000, H.token(9));
    run('UPDATE ads SET views=views+1 WHERE id=?', ad.id);
  });
  return { view_id: id, ad };
});
// Watched time is counted by the server clock. The browser only says whether the ad is on screen and playing.
route('POST', '/api/views/:id/beat', 'user', ({ user, params, body }) => {
  const v = one('SELECT * FROM views WHERE id=? AND user_id=?', params[0], user.id);
  if (!v) throw new Fail('This viewing session ended. Open the ad again.', 404);
  const now = Date.now(), gap = now - v.last_beat;
  const add = v.playing && gap <= 4000 ? gap : 0;
  const watched = Math.min(v.confirmed ? v.duration * 1000 : v.check_at, v.watched_ms + add);
  run('UPDATE views SET watched_ms=?, last_beat=?, playing=? WHERE id=?', watched, now, body.playing === true ? 1 : 0, v.id);
  return { remaining_ms: v.duration * 1000 - watched, check: !v.confirmed && watched >= v.check_at ? v.code : null };
});
route('POST', '/api/views/:id/confirm', 'user', ({ user, params, body }) => {
  const v = one('SELECT * FROM views WHERE id=? AND user_id=?', params[0], user.id);
  if (!v || v.watched_ms < v.check_at || body.code !== v.code) throw new Fail('Watching check failed. Open the ad again.');
  run('UPDATE views SET confirmed=1, last_beat=? WHERE id=?', Date.now(), v.id);
  return { ok: true };
});
route('POST', '/api/views/:id/claim', 'user', ({ user, params }) => tx(() => {
  const v = one('SELECT * FROM views WHERE id=? AND user_id=?', params[0], user.id);
  if (!v) throw new Fail('This reward was already claimed or the session ended.', 409);
  if (!v.confirmed || v.watched_ms < v.duration * 1000) throw new Fail('Finish watching before claiming.');
  const ad = one("SELECT * FROM ads WHERE id=? AND status='published'", v.ad_id);
  if (!ad) throw new Fail('This advertisement was withdrawn.', 409);
  if (one('SELECT 1 FROM completions WHERE user_id=? AND ad_id=?', user.id, ad.id)) throw new Fail('You already claimed this reward.', 409);
  if (ad.max_completions && one('SELECT COUNT(*) n FROM completions WHERE ad_id=?', ad.id).n >= ad.max_completions) throw new Fail('This advertisement has used up its rewards.', 409);
  if (todayCount(user.id) >= +D.settings().daily_limit) throw new Fail('You have reached today\'s limit.', 429);
  const c = run('INSERT INTO completions(user_id,ad_id,reward,created) VALUES(?,?,?,?)', user.id, ad.id, v.reward, Date.now());
  addLedger(user.id, 'ad_reward', v.reward, 'Watched: ' + ad.title, 'ad:' + c.lastInsertRowid);
  run('DELETE FROM views WHERE id=?', v.id);
  payReferral(user.id);
  return { reward: v.reward, available: balance(user.id) };
}));
route('GET', '/api/transactions', 'user', ({ user }) => ({ items: q('SELECT type,amount,note,created FROM ledger WHERE user_id=? ORDER BY id DESC LIMIT 200', user.id) }));
route('GET', '/api/referrals', 'user', ({ user }) => {
  const items = q('SELECT u.name,r.status,r.reward,r.created FROM referrals r JOIN users u ON u.id=r.referred_id WHERE r.referrer_id=? ORDER BY r.id DESC', user.id)
    .map(r => ({ ...r, name: r.name.split(' ')[0] }));
  return { link: profile(user).ref_link, invited: items.length, valid: items.filter(i => i.status === 'rewarded').length, earned: summary(user).referral_earnings, items };
});
route('GET', '/api/withdrawals', 'user', ({ user }) => ({ items: q('SELECT id,amount,bank,account_number,account_name,status,note,created,updated FROM withdrawals WHERE user_id=? ORDER BY id DESC', user.id) }));
route('POST', '/api/withdrawals', 'user', ({ user, body }) => {
  H.limit('wd:' + user.id, 10, 3600000);
  const min = +D.settings().min_withdrawal;
  const amount = kobo(body.amount, 'amount');
  if (amount < min) throw new Fail(`Minimum withdrawal is ₦${(min / 100).toLocaleString('en-NG')}.`);
  const bank = str(body.bank, 'Bank');
  if (!BANKS.includes(bank)) throw new Fail('Choose a bank from the list.');
  const num = String(body.account_number || '').trim();
  if (!/^\d{10}$/.test(num)) throw new Fail('Account number must be 10 digits.');
  const name = str(body.account_name, 'Account name', 3, 100);
  tx(() => {
    if (one("SELECT 1 FROM withdrawals WHERE user_id=? AND status='pending'", user.id)) throw new Fail('You already have a pending withdrawal.', 409);
    if (balance(user.id) < amount) throw new Fail('Your available balance is too low.');
    const id = run('INSERT INTO withdrawals(user_id,amount,bank,account_number,account_name,created,updated) VALUES(?,?,?,?,?,?,?)', user.id, amount, bank, num, name, Date.now(), Date.now()).lastInsertRowid;
    addLedger(user.id, 'withdrawal', -amount, `Withdrawal request #${id}`, 'wd:' + id);
  });
  return { ok: true };
});
route('POST', '/api/tiktok', 'user', async ({ user, body }) => {
  if (D.settings().tiktok_enabled !== '1') throw new Fail('TikTok videos are turned off at the moment.', 403);
  H.limit('tt:' + user.id, 30, 600000);
  return tiktok.resolve(body.url);
});

/* ---------- admin ---------- */
route('POST', '/api/admin/login', null, ({ req, res, body }) => {
  H.limit('admin:' + H.ip(req), 8, 900000);
  const a = one('SELECT * FROM admins WHERE email=?', email(body.email));
  if (!a || !D.checkPassword(String(body.password || ''), a.pass)) throw new Fail('Wrong email or password.', 401);
  H.setSession(res, 'admin', a.id);
  return { ok: true };
});
route('POST', '/api/admin/logout', null, ({ req, res }) => { H.endSession(req, res, 'admin'); return { ok: true }; });
route('GET', '/api/admin/overview', 'admin', () => {
  const n = (sql, ...a) => one(sql, ...a).n;
  const wd = st => one('SELECT COUNT(*) count, COALESCE(SUM(amount),0) total FROM withdrawals WHERE status=?', st);
  return {
    users: n('SELECT COUNT(*) n FROM users'), active_users: n("SELECT COUNT(*) n FROM users WHERE status='active' AND last_seen>?", Date.now() - 7 * DAY),
    published_ads: n("SELECT COUNT(*) n FROM ads WHERE status='published'"), completions: n('SELECT COUNT(*) n FROM completions'),
    total_ads: n("SELECT COUNT(*) n FROM ads WHERE status!='deleted'"), distributed: n("SELECT COALESCE(SUM(amount),0) n FROM ledger WHERE type IN('ad_reward','referral_reward')"),
    pending: wd('pending'), approved: wd('approved'), paid: wd('paid'),
    owed: n('SELECT COALESCE(SUM(amount),0) n FROM ledger') + wd('pending').total + wd('approved').total
  };
});

const EXT = { 'image/jpeg': ['jpg', b => b[0] === 0xff && b[1] === 0xd8], 'image/png': ['png', b => b.toString('latin1', 1, 4) === 'PNG'], 'image/webp': ['webp', b => b.toString('latin1', 8, 12) === 'WEBP'], 'image/gif': ['gif', b => b.toString('latin1', 0, 4) === 'GIF8'], 'video/mp4': ['mp4', b => b.toString('latin1', 4, 8) === 'ftyp'], 'video/quicktime': ['mp4', b => b.toString('latin1', 4, 8) === 'ftyp'], 'video/webm': ['webm', b => b.readUInt32BE(0) === 0x1a45dfa3] };
route('POST', '/api/admin/upload', 'admin', async ({ req }) => {
  const type = EXT[req.headers['content-type']];
  if (!type) throw new Fail('Upload a JPG, PNG, WebP, GIF, MP4, MOV or WebM file.');
  const [ext, check] = type, max = (ext === 'mp4' || ext === 'webm' ? 60 : 8) * 1048576;
  const chunks = []; let size = 0;
  for await (const c of req) { if ((size += c.length) > max) throw new Fail(`File is too large (limit ${max / 1048576} MB).`, 413); chunks.push(c); }
  const buf = Buffer.concat(chunks);
  if (buf.length < 12 || !check(buf)) throw new Fail('The file does not match its type.');
  const name = crypto.randomBytes(12).toString('hex') + '.' + ext;
  fs.writeFileSync(path.join(D.UPLOAD_DIR, name), buf);
  return { media: '/uploads/' + name, media_type: req.headers['content-type'].split('/')[0] };
}, );

function adFields(b) {
  const media = String(b.media || '');
  if (!/^\/uploads\/[a-f0-9]{24}\.(jpg|png|webp|gif|mp4|webm)$/.test(media) || !fs.existsSync(path.join(D.UPLOAD_DIR, path.basename(media)))) throw new Fail('Upload an image or video first.');
  let url = String(b.url || '').trim();
  if (url) { try { const u = new URL(url); if (!/^https?:$/.test(u.protocol)) throw 0; url = u.href; } catch { throw new Fail('Destination URL must start with http:// or https://'); } }
  return [str(b.title, 'Title', 2, 100), String(b.description || '').trim().slice(0, 500), url, media, /\.(mp4|webm)$/.test(media) ? 'video' : 'image',
    kobo(b.reward, 'reward', { max: 1e7 }), int(b.duration, 'Viewing duration (seconds)', 3, 3600), int(b.max_completions || 0, 'Maximum completions', 0, 1e7)];
}
const statusOf = s => { if (!['draft', 'published', 'paused'].includes(s)) throw new Fail('Unknown status.'); return s; };
route('GET', '/api/admin/ads', 'admin', () => ({ items: q("SELECT a.*, (SELECT COUNT(*) FROM completions c WHERE c.ad_id=a.id) completed FROM ads a WHERE status!='deleted' ORDER BY id DESC") }));
route('POST', '/api/admin/ads', 'admin', ({ body }) => {
  run('INSERT INTO ads(title,description,url,media,media_type,reward,duration,max_completions,status,created) VALUES(?,?,?,?,?,?,?,?,?,?)', ...adFields(body), statusOf(body.status), Date.now());
  return { ok: true };
});
const getAd = id => one("SELECT * FROM ads WHERE id=? AND status!='deleted'", +id) || (() => { throw new Fail('Advertisement not found.', 404); })();
route('PUT', '/api/admin/ads/:id', 'admin', ({ params, body }) => {
  const ad = getAd(params[0]);
  run('UPDATE ads SET title=?,description=?,url=?,media=?,media_type=?,reward=?,duration=?,max_completions=?,status=? WHERE id=?', ...adFields(body), statusOf(body.status), ad.id);
  return { ok: true };
});
route('POST', '/api/admin/ads/:id/status', 'admin', ({ params, body }) => { run('UPDATE ads SET status=? WHERE id=?', statusOf(body.status), getAd(params[0]).id); return { ok: true }; });
// Soft delete keeps completion and payment history intact.
route('DELETE', '/api/admin/ads/:id', 'admin', ({ params }) => { run("UPDATE ads SET status='deleted' WHERE id=?", getAd(params[0]).id); return { ok: true }; });

route('GET', '/api/admin/users', 'admin', ({ url }) => {
  const s = '%' + (url.searchParams.get('q') || '').slice(0, 80) + '%';
  return { items: q(`SELECT id,account_id,name,email,status,created,signup_ip,
    (SELECT COALESCE(SUM(amount),0) FROM ledger l WHERE l.user_id=u.id) balance,
    (SELECT COUNT(*) FROM users x WHERE x.signup_ip=u.signup_ip) same_ip
    FROM users u WHERE name LIKE ? OR email LIKE ? OR account_id LIKE ? ORDER BY id DESC LIMIT 200`, s, s, s) };
});
const getUser = id => one('SELECT * FROM users WHERE id=?', +id) || (() => { throw new Fail('User not found.', 404); })();
route('GET', '/api/admin/users/:id', 'admin', ({ params }) => {
  const u = getUser(params[0]);
  return { user: { id: u.id, account_id: u.account_id, name: u.name, email: u.email, phone: u.phone, status: u.status }, summary: summary(u), transactions: q('SELECT type,amount,note,created FROM ledger WHERE user_id=? ORDER BY id DESC LIMIT 200', u.id) };
});
route('POST', '/api/admin/users/:id/status', 'admin', ({ params, body }) => {
  const u = getUser(params[0]);
  if (!['active', 'suspended'].includes(body.status)) throw new Fail('Unknown status.');
  run('UPDATE users SET status=? WHERE id=?', body.status, u.id);
  if (body.status === 'suspended') { run("DELETE FROM sessions WHERE kind='user' AND owner=?", u.id); run('DELETE FROM views WHERE user_id=?', u.id); }
  return { ok: true };
});
route('POST', '/api/admin/users/:id/adjust', 'admin', ({ params, body }) => {
  const u = getUser(params[0]), amount = kobo(body.amount, 'amount', { signed: true }), note = str(body.note, 'Reason', 3, 200);
  tx(() => {
    if (balance(u.id) + amount < 0) throw new Fail('This would make the balance negative.');
    addLedger(u.id, 'admin_adjustment', amount, note, null);
  });
  return { ok: true };
});
route('POST', '/api/admin/users/:id/reset-link', 'admin', ({ params }) => ({ link: resetLink(getUser(params[0]).id) }));

route('GET', '/api/admin/withdrawals', 'admin', () => ({ items: q('SELECT w.*,u.name,u.account_id,u.status user_status FROM withdrawals w JOIN users u ON u.id=w.user_id ORDER BY w.id DESC LIMIT 500') }));
const NEXT = { pending: ['approved', 'rejected'], approved: ['paid', 'rejected'] };
route('POST', '/api/admin/withdrawals/:id', 'admin', ({ params, body }) => {
  tx(() => {
    const w = one('SELECT * FROM withdrawals WHERE id=?', +params[0]);
    if (!w) throw new Fail('Withdrawal not found.', 404);
    if (!NEXT[w.status]?.includes(body.status)) throw new Fail(`A ${w.status} withdrawal cannot be changed to that status.`, 409);
    if (body.status !== 'rejected' && getUser(w.user_id).status !== 'active') throw new Fail('This account is suspended.', 409);
    const note = String(body.note || '').trim().slice(0, 200);
    const ref = body.status === 'paid' ? str(body.payment_ref, 'Bank transfer reference', 3, 100) : w.payment_ref;
    run('UPDATE withdrawals SET status=?,note=?,payment_ref=?,updated=? WHERE id=?', body.status, note, ref, Date.now(), w.id);
    if (body.status === 'rejected') addLedger(w.user_id, 'withdrawal_refund', w.amount, `Refund: withdrawal #${w.id} rejected`, 'wdr:' + w.id);
  });
  return { ok: true };
});

route('GET', '/api/admin/referrals', 'admin', () => ({ items: q(`SELECT r.id,r.status,r.reward,r.created,a.name referrer,b.name referred,b.email referred_email
  FROM referrals r JOIN users a ON a.id=r.referrer_id JOIN users b ON b.id=r.referred_id ORDER BY r.status='held' DESC, r.id DESC LIMIT 500`) }));
route('POST', '/api/admin/referrals/:id', 'admin', ({ params, body }) => {
  tx(() => {
    const r = one("SELECT * FROM referrals WHERE id=? AND status='held'", +params[0]);
    if (!r) throw new Fail('This referral is not waiting for review.', 409);
    if (body.approve === true) creditReferral(r); else run("UPDATE referrals SET status='rejected' WHERE id=?", r.id);
  });
  return { ok: true };
});
route('GET', '/api/admin/transactions', 'admin', () => ({ items: q('SELECT l.type,l.amount,l.note,l.created,u.name,u.account_id FROM ledger l JOIN users u ON u.id=l.user_id ORDER BY l.id DESC LIMIT 500') }));
route('POST', '/api/admin/backup', 'admin', () => ({ file: backup() }));
route('GET', '/api/admin/settings', 'admin', () => D.settings());
route('PUT', '/api/admin/settings', 'admin', ({ body }) => {
  const money = new Set(['min_withdrawal', 'default_reward', 'referral_reward']);
  const out = {};
  for (const k of Object.keys(D.DEFAULTS)) {
    if (body[k] === undefined) continue;
    if (money.has(k)) out[k] = String(kobo(body[k], k.replace(/_/g, ' '), { min: k === 'referral_reward' ? 0 : k === 'min_withdrawal' ? 100 : 1 }));
    else if (k === 'referral_required_ads') out[k] = String(int(body[k], 'Ads required for a referral', 1, 1000));
    else if (k === 'daily_goal' || k === 'daily_limit') out[k] = String(int(body[k], k.replace('_', ' '), 1, 10000));
    else if (/_enabled$|_autoplay$|_open$/.test(k)) out[k] = body[k] === true || body[k] === '1' ? '1' : '0';
    else out[k] = String(body[k]).trim().slice(0, k === 'site_name' ? 30 : 300) || (k === 'site_name' ? 'ADPAY' : '');
  }
  tx(() => { for (const [k, v] of Object.entries(out)) run('UPDATE settings SET value=? WHERE key=?', v, k); });
  return { ok: true };
});
route('POST', '/api/admin/rewards', 'admin', ({ body }) => ({ updated: Number(run("UPDATE ads SET reward=? WHERE status!='deleted'", kobo(body.reward, 'reward', { max: 1e7 })).changes) }));

/* ---------- backups ---------- */
const BACKUP_DIR = path.join(D.DATA_DIR, 'backups');
// A consistent copy of the database, one file per day, newest 14 kept.
function backup() {
  fs.mkdirSync(BACKUP_DIR, { recursive: true });
  const name = 'adpay-' + new Date().toISOString().slice(0, 10) + '.db', file = path.join(BACKUP_DIR, name);
  fs.rmSync(file + '.tmp', { force: true });
  db.exec(`VACUUM INTO '${(file + '.tmp').replace(/'/g, "''")}'`);
  fs.renameSync(file + '.tmp', file);
  for (const old of fs.readdirSync(BACKUP_DIR).filter(f => /^adpay-.*\.db$/.test(f)).sort().slice(0, -14)) fs.rmSync(path.join(BACKUP_DIR, old));
  return name;
}
const safeBackup = () => { try { backup(); } catch (e) { console.error('Backup failed:', e.message); } };
safeBackup();
setInterval(safeBackup, 6 * 3600000).unref();

/* ---------- server ---------- */
function headers(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; media-src 'self' blob:; frame-src https://www.tiktok.com; object-src 'none'; base-uri 'none'; form-action 'self'");
}
async function handle(req, res) {
  headers(res);
  if (process.env.NODE_ENV === 'production') {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000');
    if (process.env.TRUST_PROXY === '1' && req.headers['x-forwarded-proto'] === 'http') { res.writeHead(308, { Location: BASE + req.url.replace(/^\/+/, '/') }); return res.end(); }
  }
  const url = new URL(req.url, 'http://x');
  const p = url.pathname;
  if (!p.startsWith('/api/')) {
    if (!['GET', 'HEAD'].includes(req.method)) return H.json(res, 405, { error: 'Not allowed' });
    const up = /^\/uploads\/([a-f0-9]{24}\.\w{3,4})$/.exec(p);
    if (up) return H.sendFile(req, res, path.join(D.UPLOAD_DIR, up[1]));
    if (p !== '/' && p !== '/admin') return H.json(res, 404, { error: 'Not found' });
    // Allow exactly the script inside adpay.html, and no other inline script.
    const page = fs.readFileSync(PAGE_FILE, 'utf8').replace(/\r\n/g, '\n');
    const script = page.slice(page.indexOf('<script>') + 8, page.lastIndexOf('</script>'));
    const hash = crypto.createHash('sha256').update(script).digest('base64');
    res.setHeader('Content-Security-Policy', res.getHeader('Content-Security-Policy').replace("script-src 'self'", `script-src 'sha256-${hash}'`));
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' });
    return res.end(req.method === 'HEAD' ? '' : page);
  }
  const r = routes.find(r => r.method === req.method && r.re.test(p));
  if (!r) throw new Fail('Not found', 404);
  // Cross-site request forgery guard: a custom header cannot be sent cross-origin without CORS, which is not enabled.
  if (req.method !== 'GET' && req.headers['x-adpay'] !== '1') throw new Fail('Blocked request', 403);
  const ctx = { req, res, url, params: r.re.exec(p).slice(1) };
  if (r.auth) {
    const s = H.session(req, r.auth);
    if (!s) throw new Fail('Please log in.', 401);
    if (r.auth === 'user') {
      ctx.user = one("SELECT * FROM users WHERE id=? AND status='active'", s.owner);
      if (!ctx.user) throw new Fail('Please log in.', 401);
      run('UPDATE users SET last_seen=? WHERE id=?', Date.now(), ctx.user.id);
    } else ctx.admin = s.owner;
  }
  if (p !== '/api/admin/upload' && req.method !== 'GET') ctx.body = await H.readJson(req);
  const out = await r.fn(ctx);
  if (r.auth === 'admin' && req.method !== 'GET') run('INSERT INTO audit(admin_id,action,created) VALUES(?,?,?)', ctx.admin, `${req.method} ${p}`, Date.now());
  H.json(res, 200, out);
}

function ensureAdmin() {
  if (one('SELECT 1 FROM admins')) return;
  const { ADMIN_EMAIL: e, ADMIN_PASSWORD: p } = process.env;
  if (!e || !p) return console.warn('No admin yet. Set ADMIN_EMAIL and ADMIN_PASSWORD, then restart.');
  run('INSERT INTO admins(email,pass) VALUES(?,?)', email(e), D.hashPassword(password(p, 12)));
  console.log('Admin account created for', e);
}
ensureAdmin();
if (process.env.NODE_ENV === 'production' && !BASE.startsWith('https://')) { console.error('In production, BASE_URL must start with https://'); process.exit(1); }
for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, () => { db.close(); process.exit(0); });
if (!fs.existsSync(PAGE_FILE)) { console.error('adpay.html is missing. Put it in the same folder as adpay.js.'); process.exit(1); }
const server = http.createServer((req, res) => handle(req, res).catch(e => {
  if (!e.status) console.error(e);
  if (!res.headersSent) H.json(res, e.status || 500, { error: e.status ? e.message : 'Something went wrong. Please try again.' });
}));
server.listen(PORT, () => console.log(`ADPAY running at ${BASE}  (admin: ${BASE}/admin)`));

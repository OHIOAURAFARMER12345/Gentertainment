/* =====================================================================
   GChat - community chat + G-Coins + casino + admin panel
   Single file: Node server (trusted logic) + embedded web app (front end)
   Stack: Node/Express, Firebase Auth, Firestore (free "Spark" plan is enough)
   ===================================================================== */

const express = require('express');
const admin = require('firebase-admin');
const crypto = require('crypto');

/* ---------------------------------------------------------------------
   STEP 1 - PASTE YOUR FIREBASE *WEB* KEYS HERE
   Firebase console > Project settings (gear icon) > General > Your apps
   > Web app (</>) > "SDK setup and configuration" > Config
   These values are safe to be public; security comes from the rules + server.
   --------------------------------------------------------------------- */
const FIREBASE_WEB_CONFIG = {
  apiKey: "AIzaSyAjXeR_OHlvipm9ifdCRmiPsRwVLuUgrSg",
  authDomain: "gchat-d842d.firebaseapp.com",
  projectId: "gchat-d842d",
  storageBucket: "gchat-d842d.firebasestorage.app",
  messagingSenderId: "732844893002",
  appId: "1:732844893002:web:1458527d9345bdab28d7b3"
};

/* ---------------------------------------------------------------------
   STEP 2 - SERVICE ACCOUNT (SECRET, never paste it in this file!)
   Put the whole downloaded JSON key in an environment variable named
   FIREBASE_SERVICE_ACCOUNT (Render: Environment tab; Replit: Secrets).
   --------------------------------------------------------------------- */

// ---- Game settings (all enforced on the server) ----
const START_COINS = 100;       // coins every new account starts with
const MSG_REWARD = 1;          // coins earned per chat message...
const REWARD_COOLDOWN_MS = 5000; // ...at most once every 5 seconds (anti-spam farming)
const MSG_COOLDOWN_MS = 1000;  // minimum time between messages
const MSG_MAX_LEN = 300;
const MIN_BET = 10;
const MAX_BET = 1000;
const BET_COOLDOWN_MS = 700;
const EMAIL_DOMAIN = 'gchat.user'; // usernames become username@gchat.user inside Firebase Auth

const ROLES = ['OWNER', 'ADMIN', 'AUTHOR', 'MEMBER'];

// ---------------------------------------------------------------------
// Firebase Admin setup
// ---------------------------------------------------------------------
if (!process.env.FIREBASE_SERVICE_ACCOUNT) {
  console.error('\nMissing FIREBASE_SERVICE_ACCOUNT environment variable.\n' +
    'Paste the full contents of your Firebase service account JSON file into it.\n');
  process.exit(1);
}
let serviceAccount;
try {
  serviceAccount = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT);
  if (serviceAccount.private_key) serviceAccount.private_key = serviceAccount.private_key.replace(/\\n/g, '\n');
} catch (e) {
  console.error('FIREBASE_SERVICE_ACCOUNT is not valid JSON.');
  process.exit(1);
}
admin.initializeApp({ credential: admin.credential.cert(serviceAccount) });
const db = admin.firestore();
const FieldValue = admin.firestore.FieldValue;

// ---------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------
class HttpError extends Error {
  constructor(status, message, extra) { super(message); this.status = status; this.extra = extra || {}; }
}
const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch((e) => {
  if (e instanceof HttpError) return res.status(e.status).json(Object.assign({ error: e.message }, e.extra));
  console.error(e);
  res.status(500).json({ error: 'Server error. Please try again.' });
});
const toEmail = (lowerName) => lowerName + '@' + EMAIL_DOMAIN;
const userRef = (uid) => db.collection('users').doc(uid);

// Small in-memory cache of profiles (username/role/banned) to save Firestore reads.
// It is cleared whenever an admin changes a user, so bans apply immediately.
const profileCache = new Map();
const PROFILE_TTL = 15000;
async function getProfile(uid) {
  const hit = profileCache.get(uid);
  if (hit && Date.now() - hit.t < PROFILE_TTL) return hit.data;
  const snap = await userRef(uid).get();
  if (!snap.exists) return null;
  const data = snap.data();
  profileCache.set(uid, { t: Date.now(), data });
  return data;
}
const dropProfile = (uid) => profileCache.delete(uid);

// Presence (who is online) - kept in memory, refreshed by each client every ~20s
const presence = new Map();
const ONLINE_WINDOW_MS = 60000;

// Simple rate limiters
const lastBet = new Map();
const regAttempts = new Map();

function canManage(actorRole, targetRole) {
  if (actorRole === 'OWNER') return true;
  if (actorRole === 'ADMIN') return targetRole === 'MEMBER' || targetRole === 'AUTHOR';
  return false;
}

// ---------------------------------------------------------------------
// Express app + auth middleware
// ---------------------------------------------------------------------
const app = express();
app.set('trust proxy', 1);
app.use(/^\/api\/books\/[A-Za-z0-9]+\/chunk$/, express.json({ limit: '1.5mb' }));
app.use(express.json({ limit: '10kb' }));

async function requireAuth(req, res, next) {
  try {
    const header = req.headers.authorization || '';
    const token = header.startsWith('Bearer ') ? header.slice(7) : null;
    if (!token) throw new HttpError(401, 'Please sign in.');
    let decoded;
    try {
      decoded = await admin.auth().verifyIdToken(token, true); // true = reject revoked sessions (bans)
    } catch (e) {
      throw new HttpError(401, 'Session expired. Please sign in again.');
    }
    const profile = await getProfile(decoded.uid);
    if (!profile) throw new HttpError(403, 'Account profile not found.');
    if (profile.banned) throw new HttpError(403, 'You are banned from GChat.', { banned: true });
    req.uid = decoded.uid;
    req.profile = profile;
    next();
  } catch (e) {
    wrap(() => { throw e; })(req, res, next);
  }
}
function requireStaff(req, res, next) {
  if (req.profile.role !== 'OWNER' && req.profile.role !== 'ADMIN') {
    return res.status(403).json({ error: 'Admins only.' });
  }
  next();
}

// ---------------------------------------------------------------------
// Accounts
// ---------------------------------------------------------------------
app.post('/api/register', wrap(async (req, res) => {
  const ip = req.ip;
  const rec = regAttempts.get(ip) || { n: 0, t: Date.now() };
  if (Date.now() - rec.t > 3600000) { rec.n = 0; rec.t = Date.now(); }
  if (rec.n >= 8) throw new HttpError(429, 'Too many sign-ups from this network. Try again later.');
  rec.n++; regAttempts.set(ip, rec);

  const { username, password } = req.body || {};
  if (typeof username !== 'string' || !/^[A-Za-z0-9_]{3,20}$/.test(username)) {
    throw new HttpError(400, 'Username must be 3-20 characters: letters, numbers or _');
  }
  if (typeof password !== 'string' || password.length < 6 || password.length > 100) {
    throw new HttpError(400, 'Password must be at least 6 characters.');
  }
  const lower = username.toLowerCase();
  let record;
  try {
    record = await admin.auth().createUser({ email: toEmail(lower), password, displayName: username });
  } catch (e) {
    if (e.code === 'auth/email-already-exists') throw new HttpError(409, 'That username is already taken.');
    throw e;
  }
  try {
    await db.runTransaction(async (tx) => {
      const metaRef = db.collection('meta').doc('owner');
      const meta = await tx.get(metaRef);
      let role = 'MEMBER';
      if (!meta.exists) { role = 'OWNER'; tx.set(metaRef, { uid: record.uid }); } // first account = OWNER
      tx.set(userRef(record.uid), {
        username, usernameLower: lower, role, coins: START_COINS, banned: false,
        createdAt: FieldValue.serverTimestamp(), lastMsgAt: 0, lastRewardAt: 0
      });
    });
  } catch (e) {
    await admin.auth().deleteUser(record.uid).catch(() => {});
    throw e;
  }
  res.json({ ok: true });
}));

app.get('/api/me', requireAuth, wrap(async (req, res) => {
  const p = req.profile;
  res.json({ uid: req.uid, username: p.username, role: p.role, coins: p.coins });
}));

// Heartbeat + online list
app.get('/api/online', requireAuth, wrap(async (req, res) => {
  presence.set(req.uid, { username: req.profile.username, role: req.profile.role, t: Date.now() });
  const cutoff = Date.now() - ONLINE_WINDOW_MS;
  const list = [];
  for (const [uid, v] of presence) {
    if (v.t < cutoff) { presence.delete(uid); continue; }
    list.push({ uid, username: v.username, role: v.role });
  }
  const rank = { OWNER: 0, ADMIN: 1, AUTHOR: 2, MEMBER: 3 };
  list.sort((a, b) => rank[a.role] - rank[b.role] || a.username.localeCompare(b.username));
  res.json({ online: list });
}));

// ---------------------------------------------------------------------
// Chat (message + coin reward happen together in one transaction)
// ---------------------------------------------------------------------
app.post('/api/chat', requireAuth, wrap(async (req, res) => {
  let text = (req.body && req.body.text);
  if (typeof text !== 'string') throw new HttpError(400, 'Message must be text.');
  text = text.replace(/[\u0000-\u0008\u000B-\u001F\u007F]/g, '').trim();
  if (!text) throw new HttpError(400, 'Message is empty.');
  if (text.length > MSG_MAX_LEN) throw new HttpError(400, 'Message too long (max ' + MSG_MAX_LEN + ').');

  const result = await db.runTransaction(async (tx) => {
    const ref = userRef(req.uid);
    const snap = await tx.get(ref);
    const u = snap.data();
    if (!u || u.banned) throw new HttpError(403, 'You are banned from GChat.', { banned: true });
    const now = Date.now();
    if (now - (u.lastMsgAt || 0) < MSG_COOLDOWN_MS) throw new HttpError(429, 'Slow down a little!');
    let reward = 0;
    if (now - (u.lastRewardAt || 0) >= REWARD_COOLDOWN_MS) reward = MSG_REWARD;
    const update = { lastMsgAt: now };
    if (reward) { update.lastRewardAt = now; update.coins = u.coins + reward; }
    tx.update(ref, update);
    tx.set(db.collection('messages').doc(), {
      uid: req.uid, username: u.username, role: u.role, text, createdAt: FieldValue.serverTimestamp()
    });
    return { reward, coins: u.coins + reward };
  });
  res.json(result);
}));

// ---------------------------------------------------------------------
// Casino - the server rolls the dice, checks the balance and pays out
// ---------------------------------------------------------------------
const SLOT_SYMBOLS = [ // [symbol, weight out of 100, payout multiplier for 3 in a row]
  ['\uD83C\uDF52', 30, 5],   // cherry
  ['\uD83C\uDF4B', 28, 8],   // lemon
  ['\uD83D\uDD14', 20, 20],  // bell
  ['\uD83D\uDC8E', 14, 50],  // diamond
  ['\u2B50', 8, 200]         // star
];
function spinReel() {
  let r = crypto.randomInt(100);
  for (const s of SLOT_SYMBOLS) { if (r < s[1]) return s[0]; r -= s[1]; }
  return SLOT_SYMBOLS[0][0];
}

app.post('/api/casino/:game', requireAuth, wrap(async (req, res) => {
  const game = req.params.game;
  const body = req.body || {};
  const bet = body.bet;
  if (!Number.isInteger(bet) || bet < MIN_BET || bet > MAX_BET) {
    throw new HttpError(400, 'Bet must be a whole number from ' + MIN_BET + ' to ' + MAX_BET + '.');
  }
  const last = lastBet.get(req.uid) || 0;
  if (Date.now() - last < BET_COOLDOWN_MS) throw new HttpError(429, 'One bet at a time, please.');
  lastBet.set(req.uid, Date.now());

  let outcome, totalReturn;
  if (game === 'coinflip') {
    if (body.choice !== 'heads' && body.choice !== 'tails') throw new HttpError(400, 'Pick heads or tails.');
    const flip = crypto.randomInt(2) === 0 ? 'heads' : 'tails';
    const win = flip === body.choice;
    totalReturn = win ? Math.floor(bet * 1.9) : 0;
    outcome = { flip, win };
  } else if (game === 'dice') {
    const pick = body.choice;
    if (!Number.isInteger(pick) || pick < 1 || pick > 6) throw new HttpError(400, 'Pick a number from 1 to 6.');
    const roll = crypto.randomInt(1, 7);
    const win = roll === pick;
    totalReturn = win ? Math.floor(bet * 5.4) : 0;
    outcome = { roll, win };
  } else if (game === 'slots') {
    const reels = [spinReel(), spinReel(), spinReel()];
    let mult = 0;
    if (reels[0] === reels[1] && reels[1] === reels[2]) {
      mult = SLOT_SYMBOLS.find((s) => s[0] === reels[0])[2];
    } else if (reels.filter((x) => x === SLOT_SYMBOLS[0][0]).length === 2) {
      mult = 1; // two cherries = bet back
    }
    totalReturn = Math.floor(bet * mult);
    outcome = { reels, mult, win: totalReturn > bet };
  } else {
    throw new HttpError(404, 'Unknown game.');
  }
  const net = totalReturn - bet;

  const coins = await db.runTransaction(async (tx) => {
    const ref = userRef(req.uid);
    const snap = await tx.get(ref);
    const u = snap.data();
    if (!u || u.banned) throw new HttpError(403, 'You are banned from GChat.', { banned: true });
    if (!Number.isSafeInteger(u.coins) || u.coins < bet) throw new HttpError(400, 'Not enough G-Coins.');
    const newCoins = u.coins + net;
    tx.update(ref, { coins: newCoins });
    tx.set(db.collection('casino_log').doc(), {
      uid: req.uid, username: u.username, game, bet, net, at: FieldValue.serverTimestamp()
    });
    return newCoins;
  });
  res.json({ outcome, net, bet, coins });
}));

// ---------------------------------------------------------------------
// Admin
// ---------------------------------------------------------------------
app.get('/api/admin/users', requireAuth, requireStaff, wrap(async (req, res) => {
  const q = String(req.query.q || '').toLowerCase().trim().slice(0, 40);
  const snap = await db.collection('users').limit(1000).get();
  let rows = snap.docs.map((d) => {
    const u = d.data();
    return { uid: d.id, username: u.username, usernameLower: u.usernameLower, role: u.role, coins: u.coins, banned: !!u.banned };
  });
  if (q) rows = rows.filter((r) => r.usernameLower.includes(q));
  rows.sort((a, b) => a.usernameLower.localeCompare(b.usernameLower));
  res.json({ users: rows.slice(0, 100).map(({ usernameLower, ...r }) => r), total: rows.length });
}));

async function loadTarget(req) {
  const uid = req.body && req.body.uid;
  if (typeof uid !== 'string' || !uid) throw new HttpError(400, 'Missing user.');
  const snap = await userRef(uid).get();
  if (!snap.exists) throw new HttpError(404, 'User not found.');
  const target = snap.data();
  if (!canManage(req.profile.role, target.role)) throw new HttpError(403, 'You cannot manage this user.');
  return { uid, target };
}

app.post('/api/admin/coins', requireAuth, requireStaff, wrap(async (req, res) => {
  const { uid } = await loadTarget(req);
  const { mode, amount } = req.body;
  if (mode !== 'add' && mode !== 'set') throw new HttpError(400, 'Bad mode.');
  if (!Number.isInteger(amount) || Math.abs(amount) > 1000000000) throw new HttpError(400, 'Amount must be a whole number.');
  const coins = await db.runTransaction(async (tx) => {
    const snap = await tx.get(userRef(uid));
    const next = mode === 'set' ? amount : snap.data().coins + amount;
    if (next < 0) throw new HttpError(400, 'Balance cannot go below 0.');
    tx.update(userRef(uid), { coins: next });
    return next;
  });
  res.json({ ok: true, coins });
}));

app.post('/api/admin/ban', requireAuth, requireStaff, wrap(async (req, res) => {
  const { uid } = await loadTarget(req);
  if (uid === req.uid) throw new HttpError(400, 'You cannot ban yourself.');
  const banned = !!req.body.banned;
  await userRef(uid).update({ banned });
  await admin.auth().updateUser(uid, { disabled: banned });   // blocks login at Firebase level
  if (banned) await admin.auth().revokeRefreshTokens(uid);    // kicks existing sessions
  dropProfile(uid);
  if (banned) presence.delete(uid);
  res.json({ ok: true, banned });
}));

app.post('/api/admin/role', requireAuth, wrap(async (req, res) => {
  if (req.profile.role !== 'OWNER') throw new HttpError(403, 'Only the owner can change roles.');
  const { uid, target } = await loadTarget(req);
  const role = req.body.role;
  if (target.role === 'OWNER') throw new HttpError(400, 'The owner role cannot be changed.');
  if (!ROLES.includes(role) || role === 'OWNER') throw new HttpError(400, 'Bad role.');
  await userRef(uid).update({ role });
  dropProfile(uid);
  const p = presence.get(uid); if (p) p.role = role;
  res.json({ ok: true, role });
}));

// ---------------------------------------------------------------------
// Movies - link based (YouTube, Vimeo or a direct https .mp4/.webm link)
// ---------------------------------------------------------------------
const canPostMovies = (role) => role === 'OWNER' || role === 'ADMIN' || role === 'AUTHOR';

function cleanUrl(raw, max) {
  if (typeof raw !== 'string') return null;
  raw = raw.trim();
  if (!raw || raw.length > (max || 500)) return null;
  let u;
  try { u = new URL(raw); } catch (e) { return null; }
  if (u.protocol !== 'https:') return null;
  return u;
}
function parseVideo(raw) {
  const u = cleanUrl(raw);
  if (!u) return null;
  const host = u.hostname.replace(/^www\./, '');
  let id = null;
  if (host === 'youtu.be') id = u.pathname.slice(1);
  else if (host === 'youtube.com' || host === 'm.youtube.com') {
    if (u.pathname === '/watch') id = u.searchParams.get('v');
    else { const m = u.pathname.match(/^\/(embed|shorts|live)\/([^/?]+)/); if (m) id = m[2]; }
  }
  if (id !== null) {
    if (!/^[A-Za-z0-9_-]{11}$/.test(id)) return null;
    return { kind: 'youtube', src: 'https://www.youtube-nocookie.com/embed/' + id, poster: 'https://i.ytimg.com/vi/' + id + '/hqdefault.jpg' };
  }
  if (host === 'vimeo.com' || host === 'player.vimeo.com') {
    const m = u.pathname.match(/(\d{6,12})/);
    return m ? { kind: 'vimeo', src: 'https://player.vimeo.com/video/' + m[1], poster: '' } : null;
  }
  if (/\.(mp4|webm|ogv|m4v)$/i.test(u.pathname)) return { kind: 'file', src: u.toString(), poster: '' };
  return null;
}

app.get('/api/movies', requireAuth, wrap(async (req, res) => {
  const snap = await db.collection('movies').orderBy('createdAt', 'desc').limit(100).get();
  const movies = snap.docs.map((d) => {
    const m = d.data();
    return { id: d.id, title: m.title, description: m.description || '', poster: m.poster || '', kind: m.kind, src: m.src, by: m.byName, byUid: m.byUid };
  });
  res.json({ movies, canPost: canPostMovies(req.profile.role) });
}));

app.post('/api/movies', requireAuth, wrap(async (req, res) => {
  if (!canPostMovies(req.profile.role)) throw new HttpError(403, 'Only the owner, admins and authors can add movies.');
  const b = req.body || {};
  const title = typeof b.title === 'string' ? b.title.trim() : '';
  if (title.length < 1 || title.length > 80) throw new HttpError(400, 'Title must be 1-80 characters.');
  const description = (typeof b.description === 'string' ? b.description.trim() : '').slice(0, 500);
  const video = parseVideo(b.url);
  if (!video) throw new HttpError(400, 'Use a https link from YouTube, Vimeo, or a direct .mp4 / .webm file.');
  let poster = video.poster;
  if (typeof b.poster === 'string' && b.poster.trim()) {
    const pu = cleanUrl(b.poster);
    if (!pu) throw new HttpError(400, 'Poster must be a https image link.');
    poster = pu.toString();
  }
  const ref = await db.collection('movies').add({
    title, description, poster, kind: video.kind, src: video.src,
    byUid: req.uid, byName: req.profile.username, createdAt: FieldValue.serverTimestamp()
  });
  res.json({ ok: true, id: ref.id });
}));

app.delete('/api/movies/:id', requireAuth, wrap(async (req, res) => {
  const id = req.params.id;
  if (!/^[A-Za-z0-9]{10,40}$/.test(id)) throw new HttpError(400, 'Bad id.');
  const ref = db.collection('movies').doc(id);
  const snap = await ref.get();
  if (!snap.exists) throw new HttpError(404, 'Movie not found.');
  const isStaff = req.profile.role === 'OWNER' || req.profile.role === 'ADMIN';
  if (!isStaff && snap.data().byUid !== req.uid) throw new HttpError(403, 'You can only remove your own movies.');
  await ref.delete();
  res.json({ ok: true });
}));

// ---------------------------------------------------------------------
// Reading - PDF library. Files are stored in Firestore as ~700 KB chunks.
// ---------------------------------------------------------------------
const BOOK_CHUNK = 700 * 1024;
const BOOK_MAX_BYTES = 10 * 1024 * 1024;
const BOOK_LIMIT = 100;
const isDocId = (s) => typeof s === 'string' && /^[A-Za-z0-9]{10,40}$/.test(s);
const str = (v, max) => (typeof v === 'string' ? v.trim().slice(0, max) : '');

async function loadOwnBook(req) {
  if (!isDocId(req.params.id)) throw new HttpError(400, 'Bad id.');
  const ref = db.collection('books').doc(req.params.id);
  const snap = await ref.get();
  if (!snap.exists) throw new HttpError(404, 'Book not found.');
  return { ref, b: snap.data() };
}

app.get('/api/books', requireAuth, wrap(async (req, res) => {
  const snap = await db.collection('books').where('status', '==', 'ready').limit(200).get();
  const ms = (d) => (d.createdAt && d.createdAt.toMillis ? d.createdAt.toMillis() : 0);
  const books = snap.docs.map((d) => ({ id: d.id, ...d.data() }))
    .sort((a, b) => ms(b) - ms(a))
    .map((b) => ({ id: b.id, title: b.title, author: b.author || '', description: b.description || '', bytes: b.bytes || 0, by: b.byName, byUid: b.byUid }));
  res.json({ books, canPost: canPostMovies(req.profile.role) });
}));

app.post('/api/books', requireAuth, wrap(async (req, res) => {
  if (!canPostMovies(req.profile.role)) throw new HttpError(403, 'Only the owner, admins and authors can add PDFs.');
  const b = req.body || {};
  const title = str(b.title, 80);
  if (!title) throw new HttpError(400, 'Title must be 1-80 characters.');
  const size = b.size;
  if (!Number.isInteger(size) || size < 1 || size > BOOK_MAX_BYTES) throw new HttpError(400, 'PDF must be 10 MB or smaller.');
  // throw away this user's unfinished uploads
  const stale = await db.collection('books').where('byUid', '==', req.uid).where('status', '==', 'uploading').get();
  for (const d of stale.docs) await db.recursiveDelete(d.ref);
  const count = (await db.collection('books').where('status', '==', 'ready').count().get()).data().count;
  if (count >= BOOK_LIMIT) throw new HttpError(400, 'The library is full. Remove a PDF first.');
  const total = Math.ceil(size / BOOK_CHUNK);
  const ref = db.collection('books').doc();
  await ref.set({
    title, author: str(b.author, 80), description: str(b.description, 300), size, total, status: 'uploading',
    byUid: req.uid, byName: req.profile.username, createdAt: FieldValue.serverTimestamp()
  });
  res.json({ id: ref.id, total, chunk: BOOK_CHUNK });
}));

app.post('/api/books/:id/chunk', requireAuth, wrap(async (req, res) => {
  const { ref, b } = await loadOwnBook(req);
  if (b.byUid !== req.uid || b.status !== 'uploading') throw new HttpError(403, 'Not allowed.');
  const body = req.body || {};
  const i = body.i;
  if (!Number.isInteger(i) || i < 0 || i >= b.total) throw new HttpError(400, 'Bad chunk.');
  if (typeof body.data !== 'string') throw new HttpError(400, 'Bad chunk.');
  const buf = Buffer.from(body.data, 'base64');
  if (!buf.length || buf.length > BOOK_CHUNK) throw new HttpError(400, 'Bad chunk size.');
  if (i === 0 && buf.slice(0, 5).toString('latin1') !== '%PDF-') throw new HttpError(400, 'That file is not a PDF.');
  await ref.collection('chunks').doc(String(i)).set({ i, n: buf.length, data: buf });
  res.json({ ok: true });
}));

app.post('/api/books/:id/finish', requireAuth, wrap(async (req, res) => {
  const { ref, b } = await loadOwnBook(req);
  if (b.byUid !== req.uid || b.status !== 'uploading') throw new HttpError(403, 'Not allowed.');
  const cs = await ref.collection('chunks').select('n').get();
  if (cs.size !== b.total) throw new HttpError(400, 'Upload was incomplete. Please try again.');
  let sum = 0;
  cs.forEach((d) => { sum += d.data().n; });
  if (sum < 1 || sum > BOOK_MAX_BYTES) throw new HttpError(400, 'Bad file size.');
  await ref.update({ status: 'ready', bytes: sum });
  res.json({ ok: true });
}));

app.get('/api/books/:id/file', requireAuth, wrap(async (req, res) => {
  const { ref, b } = await loadOwnBook(req);
  if (b.status !== 'ready') throw new HttpError(404, 'Book not found.');
  const cs = await ref.collection('chunks').orderBy('i').get();
  const buf = Buffer.concat(cs.docs.map((d) => d.data().data));
  res.set({
    'Content-Type': 'application/pdf',
    'Content-Length': String(buf.length),
    'Content-Disposition': 'inline; filename="book.pdf"',
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'private, max-age=300'
  });
  res.end(buf);
}));

app.delete('/api/books/:id', requireAuth, wrap(async (req, res) => {
  const { ref, b } = await loadOwnBook(req);
  const isStaff = req.profile.role === 'OWNER' || req.profile.role === 'ADMIN';
  if (!isStaff && b.byUid !== req.uid) throw new HttpError(403, 'You can only remove your own PDFs.');
  await db.recursiveDelete(ref);
  res.json({ ok: true });
}));

// ---------------------------------------------------------------------
// Front end (served as one page)
// ---------------------------------------------------------------------
const PAGE = String.raw`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GChat</title>
<style>
:root{--bg:#ffffff;--panel:#f6f7f9;--line:#e6e8ec;--text:#1b1f27;--muted:#6b7280;--brand:#4f46e5;--brand-soft:#eef0ff;--gold:#b45309;--gold-bg:#fff7e0;--ok:#15803d;--bad:#b91c1c;--radius:12px}
*{box-sizing:border-box}
html,body{height:100%;margin:0}
body{font-family:Inter,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--text);font-size:15px}
button,input,select{font:inherit}
[hidden]{display:none!important}
.btn{border:1px solid var(--line);background:#fff;border-radius:8px;padding:8px 14px;cursor:pointer;color:var(--text)}
.btn:hover{background:var(--panel)}
.btn.primary{background:var(--brand);border-color:var(--brand);color:#fff;font-weight:600}
.btn.primary:hover{filter:brightness(1.08)}
.btn.danger{color:var(--bad);border-color:#f3c5c5}
.btn.danger:hover{background:#fdeeee}
.btn:disabled{opacity:.55;cursor:not-allowed}
input,select{border:1px solid var(--line);border-radius:8px;padding:9px 11px;background:#fff;color:var(--text);outline:none;min-width:0}
input:focus,select:focus{border-color:var(--brand);box-shadow:0 0 0 3px var(--brand-soft)}
.badge{font-size:10px;font-weight:700;letter-spacing:.04em;padding:2px 7px;border-radius:999px;vertical-align:middle}
.badge.OWNER{background:#fee2e2;color:#b91c1c}
.badge.ADMIN{background:#ffedd5;color:#c2410c}
.badge.AUTHOR{background:#ede9fe;color:#6d28d9}
.badge.MEMBER{background:#eef0f3;color:#4b5563}

/* auth */
#authView{min-height:100%;display:flex;align-items:center;justify-content:center;background:linear-gradient(180deg,#f5f6ff,#fff);padding:20px}
.auth-card{width:100%;max-width:380px;background:#fff;border:1px solid var(--line);border-radius:16px;padding:28px;box-shadow:0 10px 30px rgba(30,30,80,.07)}
.logo{font-size:26px;font-weight:800;letter-spacing:-.02em}
.logo span{color:var(--brand)}
.tabs2{display:flex;gap:4px;background:var(--panel);padding:4px;border-radius:10px;margin:18px 0}
.tabs2 button{flex:1;border:0;background:transparent;padding:8px;border-radius:8px;cursor:pointer;color:var(--muted);font-weight:600}
.tabs2 button.on{background:#fff;color:var(--text);box-shadow:0 1px 3px rgba(0,0,0,.08)}
.auth-card label{display:block;font-size:13px;color:var(--muted);margin:12px 0 5px}
.auth-card input{width:100%}
.auth-card .btn{width:100%;margin-top:18px;padding:11px}
.msg-err{color:var(--bad);font-size:13px;margin-top:12px;min-height:18px}

/* app shell */
#appView{height:100%;display:flex;flex-direction:column}
header{display:flex;align-items:center;gap:18px;padding:0 20px;height:58px;border-bottom:1px solid var(--line);background:#fff;flex:none}
header .logo{font-size:21px}
nav{display:flex;gap:4px;flex:1}
nav button{border:0;background:transparent;padding:8px 14px;border-radius:8px;cursor:pointer;color:var(--muted);font-weight:600}
nav button:hover{background:var(--panel)}
nav button.on{background:var(--brand-soft);color:var(--brand)}
.right{display:flex;align-items:center;gap:12px}
.coin{display:flex;align-items:center;gap:7px;background:var(--gold-bg);color:var(--gold);font-weight:700;padding:7px 13px;border-radius:999px;border:1px solid #fde7a8;transition:transform .2s}
.coin.bump{transform:scale(1.12)}
.me{display:flex;align-items:center;gap:8px;font-weight:600}
main{flex:1;min-height:0}
.tab{height:100%}

/* chat */
.chat-grid{display:grid;grid-template-columns:250px 1fr;height:100%}
.side{background:var(--panel);border-right:1px solid var(--line);padding:16px 12px;overflow:auto}
.side h4{margin:14px 8px 8px;font-size:11px;letter-spacing:.08em;color:var(--muted);text-transform:uppercase}
.room{padding:8px 10px;border-radius:8px;font-weight:600}
.room.on{background:var(--brand-soft);color:var(--brand)}
.who{display:flex;align-items:center;gap:8px;padding:6px 10px;border-radius:8px}
.dot{width:8px;height:8px;border-radius:50%;background:#22c55e;flex:none}
.chat-main{display:flex;flex-direction:column;min-height:0}
.chat-head{padding:14px 20px;border-bottom:1px solid var(--line);font-weight:700}
#msgs{flex:1;overflow:auto;padding:16px 20px;display:flex;flex-direction:column;gap:12px}
.m .meta{font-size:13px;display:flex;align-items:center;gap:7px}
.m .meta b{font-weight:700}
.m .time{color:var(--muted);font-size:12px}
.m .txt{margin-top:2px;white-space:pre-wrap;word-break:break-word;line-height:1.4}
.composer{display:flex;gap:10px;padding:14px 20px;border-top:1px solid var(--line)}
.composer input{flex:1}
.hint{padding:0 20px 10px;font-size:12px;color:var(--muted)}

/* casino */
.page{padding:24px;max-width:1100px;margin:0 auto;height:100%;overflow:auto}
.page h2{margin:0 0 4px}
.sub{color:var(--muted);margin:0 0 20px}
.games{display:grid;grid-template-columns:repeat(auto-fit,minmax(290px,1fr));gap:16px}
.game{border:1px solid var(--line);border-radius:var(--radius);padding:18px;background:#fff}
.game h3{margin:0 0 2px}
.game p{margin:0 0 14px;color:var(--muted);font-size:13px}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:12px}
.row input[type=number]{width:110px}
.chip{padding:5px 10px;font-size:12px}
.seg{display:flex;gap:6px}
.seg button{flex:1}
.seg button.on{background:var(--brand-soft);border-color:var(--brand);color:var(--brand);font-weight:700}
.stage{height:78px;display:flex;align-items:center;justify-content:center;font-size:38px;background:var(--panel);border-radius:10px;margin:6px 0 12px;gap:10px}
.result{min-height:22px;font-weight:700;margin-top:10px}
.result.win{color:var(--ok)}.result.lose{color:var(--bad)}
.game .btn.primary{width:100%}

/* admin */
.toolbar{display:flex;gap:10px;margin-bottom:14px}
.toolbar input{flex:1;max-width:340px}
table{width:100%;border-collapse:collapse;border:1px solid var(--line);border-radius:var(--radius);overflow:hidden}
th,td{padding:10px 12px;text-align:left;border-bottom:1px solid var(--line);font-size:14px;vertical-align:middle}
th{background:var(--panel);font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.05em}
td.act{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
td.act input{width:92px;padding:6px 8px}
td.act .btn{padding:6px 10px;font-size:13px}
.status.ok{color:var(--ok)}.status.ban{color:var(--bad);font-weight:700}
.tablewrap{overflow-x:auto}

/* movies */
.addbox{border:1px solid var(--line);border-radius:var(--radius);padding:16px;margin-bottom:20px;background:var(--panel)}
.addbox h3{margin:0 0 10px;font-size:15px}
.addbox form{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.addbox .full{grid-column:1/-1}
.addbox input{width:100%}
.addbox .note{grid-column:1/-1;font-size:12px;color:var(--muted)}
.mgrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(190px,1fr));gap:16px}
.movie{display:flex;flex-direction:column;gap:6px}
.thumb{position:relative;aspect-ratio:16/10;border:1px solid var(--line);border-radius:10px;overflow:hidden;background:linear-gradient(135deg,#eef0ff,#f6f7f9);cursor:pointer;padding:0;display:flex;align-items:center;justify-content:center}
.thumb img{width:100%;height:100%;object-fit:cover;display:block}
.thumb .ph{font-size:34px}
.thumb .play{position:absolute;right:8px;bottom:8px;background:rgba(0,0,0,.65);color:#fff;border-radius:999px;width:30px;height:30px;display:flex;align-items:center;justify-content:center;font-size:12px}
.mt{font-weight:700;line-height:1.25;word-break:break-word}
.mby{font-size:12px;color:var(--muted)}
.movie .btn{align-self:flex-start;padding:4px 9px;font-size:12px}
.empty{color:var(--muted);padding:30px 0}
.modal{position:fixed;inset:0;background:rgba(15,18,30,.72);display:flex;align-items:center;justify-content:center;padding:16px;z-index:40}
.modal-card{background:#fff;border-radius:14px;width:100%;max-width:900px;max-height:94vh;overflow:auto;padding:16px}
.modal-head{display:flex;justify-content:space-between;align-items:center;gap:10px;margin-bottom:10px}
.modal-head h3{margin:0}
.player{aspect-ratio:16/9;background:#000;border-radius:10px;overflow:hidden}
.player iframe,.player video{width:100%;height:100%;border:0;display:block}
.mdesc{margin-top:10px;color:var(--muted);white-space:pre-wrap;word-break:break-word}
@media(max-width:760px){.addbox form{grid-template-columns:1fr}}

/* reading */
.blist{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:14px}
.book{border:1px solid var(--line);border-radius:12px;padding:14px;display:flex;flex-direction:column;gap:6px;background:#fff}
.book .ico{font-size:30px}
.book .bt{font-weight:700;line-height:1.25;word-break:break-word}
.book .bd{font-size:13px;color:var(--muted);word-break:break-word}
.book .brow{display:flex;gap:6px;flex-wrap:wrap;margin-top:4px}
.book .btn{padding:5px 10px;font-size:13px}
.reader{height:78vh;background:#e5e7eb;border-radius:10px;overflow:hidden;display:flex;align-items:center;justify-content:center;color:var(--muted)}
.reader iframe{width:100%;height:100%;border:0;display:block}
.addbox input[type=file]{padding:7px}

/* toast */
#toast{position:fixed;left:50%;bottom:26px;transform:translateX(-50%);background:#1f2937;color:#fff;padding:10px 16px;border-radius:10px;font-size:14px;opacity:0;pointer-events:none;transition:opacity .2s;z-index:50;max-width:90%}
#toast.show{opacity:1}

@media(max-width:760px){
  .chat-grid{grid-template-columns:1fr}
  .side{display:none}
  header{gap:8px;padding:0 10px}
  .me .uname{display:none}
  header .logo{font-size:18px}
  nav button{padding:8px 9px}
}
</style>
</head>
<body>

<div id="authView">
  <div class="auth-card">
    <div class="logo">G<span>Chat</span></div>
    <div style="color:var(--muted);margin-top:4px">Chat, earn G-Coins, play games.</div>
    <div class="tabs2">
      <button id="tabLogin" class="on" type="button">Log in</button>
      <button id="tabReg" type="button">Sign up</button>
    </div>
    <form id="authForm" autocomplete="on">
      <label for="aUser">Username</label>
      <input id="aUser" autocomplete="username" maxlength="20" required>
      <label for="aPass">Password</label>
      <input id="aPass" type="password" autocomplete="current-password" minlength="6" required>
      <div id="aErr" class="msg-err"></div>
      <button id="aGo" class="btn primary" type="submit">Log in</button>
    </form>
  </div>
</div>

<div id="appView" hidden>
  <header>
    <div class="logo">G<span>Chat</span></div>
    <nav>
      <button data-tab="chat" class="on" type="button">Chat</button>
      <button data-tab="casino" type="button">Casino</button>
      <button data-tab="movies" type="button">Movies</button>
      <button data-tab="reading" type="button">Reading</button>
      <button data-tab="admin" id="navAdmin" type="button" hidden>Admin</button>
    </nav>
    <div class="right">
      <div class="coin" id="coinPill" title="Your G-Coins"><span>&#x1FA99;</span><span id="coinVal">0</span></div>
      <div class="me"><span class="uname" id="meName"></span><span class="badge MEMBER" id="meBadge">MEMBER</span></div>
      <button class="btn" id="logoutBtn" type="button">Log out</button>
    </div>
  </header>

  <main>
    <section id="tab-chat" class="tab">
      <div class="chat-grid">
        <aside class="side">
          <h4>Rooms</h4>
          <div class="room on"># General</div>
          <h4>Online &mdash; <span id="onlineCount">0</span></h4>
          <div id="onlineList"></div>
        </aside>
        <div class="chat-main">
          <div class="chat-head"># General</div>
          <div id="msgs"></div>
          <div class="hint">You earn G-Coins for chatting (up to once every few seconds).</div>
          <form class="composer" id="chatForm" autocomplete="off">
            <input id="chatInput" maxlength="300" placeholder="Message # General">
            <button class="btn primary" id="sendBtn" type="submit">Send</button>
          </form>
        </div>
      </div>
    </section>

    <section id="tab-casino" class="tab" hidden>
      <div class="page">
        <h2>Casino</h2>
        <p class="sub">Bets from 10 to 1,000 G-Coins. Every roll is decided and paid by the server.</p>
        <div class="games">

          <div class="game" id="g-coin">
            <h3>Coin Flip</h3>
            <p>Pick a side. Win pays 1.9&times; your bet.</p>
            <div class="seg" id="coinChoice">
              <button class="btn on" data-v="heads" type="button">Heads</button>
              <button class="btn" data-v="tails" type="button">Tails</button>
            </div>
            <div class="stage" id="coinStage">&#x1FA99;</div>
            <div class="row"><input type="number" id="coinBet" value="10" min="10" max="1000" step="1">
              <button class="btn chip" data-bet="coinBet" data-act="half" type="button">&frac12;</button>
              <button class="btn chip" data-bet="coinBet" data-act="double" type="button">2&times;</button>
              <button class="btn chip" data-bet="coinBet" data-act="max" type="button">Max</button></div>
            <button class="btn primary" id="coinGo" type="button">Flip</button>
            <div class="result" id="coinRes"></div>
          </div>

          <div class="game" id="g-dice">
            <h3>Dice</h3>
            <p>Guess the number (1&ndash;6). A hit pays 5.4&times;.</p>
            <div class="row"><select id="diceChoice">
              <option value="1">1</option><option value="2">2</option><option value="3">3</option>
              <option value="4">4</option><option value="5">5</option><option value="6">6</option></select></div>
            <div class="stage" id="diceStage">&#x1F3B2;</div>
            <div class="row"><input type="number" id="diceBet" value="10" min="10" max="1000" step="1">
              <button class="btn chip" data-bet="diceBet" data-act="half" type="button">&frac12;</button>
              <button class="btn chip" data-bet="diceBet" data-act="double" type="button">2&times;</button>
              <button class="btn chip" data-bet="diceBet" data-act="max" type="button">Max</button></div>
            <button class="btn primary" id="diceGo" type="button">Roll</button>
            <div class="result" id="diceRes"></div>
          </div>

          <div class="game" id="g-slots">
            <h3>Slots</h3>
            <p>3 match: &#x1F352;5&times; &#x1F34B;8&times; &#x1F514;20&times; &#x1F48E;50&times; &#x2B50;200&times;. Two cherries = bet back.</p>
            <div class="stage" id="slotStage"><span>&#x1F352;</span><span>&#x1F34B;</span><span>&#x1F514;</span></div>
            <div class="row"><input type="number" id="slotBet" value="10" min="10" max="1000" step="1">
              <button class="btn chip" data-bet="slotBet" data-act="half" type="button">&frac12;</button>
              <button class="btn chip" data-bet="slotBet" data-act="double" type="button">2&times;</button>
              <button class="btn chip" data-bet="slotBet" data-act="max" type="button">Max</button></div>
            <button class="btn primary" id="slotGo" type="button">Spin</button>
            <div class="result" id="slotRes"></div>
          </div>

        </div>
      </div>
    </section>

    <section id="tab-movies" class="tab" hidden>
      <div class="page">
        <h2>Movies</h2>
        <p class="sub">Watch together inside GChat. Click a movie to play it.</p>
        <div class="addbox" id="movieAdd" hidden>
          <h3>Add a movie</h3>
          <form id="movieForm" autocomplete="off">
            <input id="mvT" placeholder="Title" maxlength="80" required>
            <input id="mvU" placeholder="Video link (YouTube, Vimeo or .mp4/.webm)" maxlength="500" required>
            <input id="mvP" class="full" placeholder="Poster image link (optional)" maxlength="500">
            <input id="mvD" class="full" placeholder="Description (optional)" maxlength="500">
            <div class="full"><button class="btn primary" id="mvSubmit" type="submit">Add movie</button></div>
            <div class="note">Only add videos you own or have permission to share. Links must start with https://</div>
          </form>
        </div>
        <div class="mgrid" id="movieGrid"></div>
        <div class="empty" id="movieEmpty" hidden>No movies yet.</div>
      </div>
    </section>

    <section id="tab-reading" class="tab" hidden>
      <div class="page">
        <h2>Reading</h2>
        <p class="sub">PDFs you can read right here. Click Read to open one.</p>
        <div class="addbox" id="bookAdd" hidden>
          <h3>Upload a PDF</h3>
          <form id="bookForm" autocomplete="off">
            <input id="bkT" placeholder="Title (optional, uses file name)" maxlength="80">
            <input id="bkA" placeholder="Author (optional)" maxlength="80">
            <input id="bkF" class="full" type="file" accept="application/pdf,.pdf">
            <input id="bkD" class="full" placeholder="Description (optional)" maxlength="300">
            <div class="full"><button class="btn primary" id="bkSubmit" type="submit">Upload PDF</button></div>
            <div class="note">PDF files only, up to 10 MB each. Only upload things you own or have permission to share.</div>
          </form>
        </div>
        <div class="blist" id="bookList"></div>
        <div class="empty" id="bookEmpty" hidden>No PDFs yet.</div>
      </div>
    </section>

    <section id="tab-admin" class="tab" hidden>
      <div class="page">
        <h2>Admin Dashboard</h2>
        <p class="sub">Search users, adjust G-Coins, ban or unban. Banned users cannot log in, chat or gamble.</p>
        <div class="toolbar">
          <input id="adminSearch" placeholder="Search username...">
          <button class="btn" id="adminRefresh" type="button">Refresh</button>
        </div>
        <div class="tablewrap">
          <table>
            <thead><tr><th>User</th><th>Role</th><th>G-Coins</th><th>Status</th><th>Actions</th></tr></thead>
            <tbody id="adminRows"></tbody>
          </table>
        </div>
        <div class="sub" id="adminInfo" style="margin-top:10px"></div>
      </div>
    </section>
  </main>
</div>

<div class="modal" id="movieModal" hidden>
  <div class="modal-card">
    <div class="modal-head"><h3 id="mvTitle"></h3><button class="btn" id="mvClose" type="button">Close</button></div>
    <div class="player" id="mvPlayer"></div>
    <div class="mdesc" id="mvDesc"></div>
  </div>
</div>

<div class="modal" id="bookModal" hidden>
  <div class="modal-card">
    <div class="modal-head"><h3 id="bkTitle"></h3>
      <div style="display:flex;gap:8px"><a class="btn" id="bkOpen" target="_blank" rel="noopener">Open in new tab</a><button class="btn" id="bkClose" type="button">Close</button></div></div>
    <div class="reader" id="bkBox"></div>
  </div>
</div>

<div id="toast"></div>

<script type="module">
import { initializeApp } from "https://www.gstatic.com/firebasejs/10.12.2/firebase-app.js";
import { getAuth, signInWithEmailAndPassword, signOut, onAuthStateChanged } from "https://www.gstatic.com/firebasejs/10.12.2/firebase-auth.js";
import { getFirestore, collection, query, orderBy, limit, onSnapshot, doc } from "https://www.gstatic.com/firebasejs/10.12.2/firebase-firestore.js";

const firebaseConfig = /*CONFIG*/null;
const EMAIL_DOMAIN = "/*DOMAIN*/";
const app = initializeApp(firebaseConfig);
const auth = getAuth(app);
const db = getFirestore(app);

const $ = (id) => document.getElementById(id);
const state = { me: null, unsubs: [], timers: [], mode: "login", busy: false };

function toast(msg){
  const t = $("toast"); t.textContent = msg; t.classList.add("show");
  clearTimeout(toast._t); toast._t = setTimeout(function(){ t.classList.remove("show"); }, 2800);
}
function el(tag, cls, text){
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}
function badge(role){ return el("span", "badge " + role, role); }
function fmt(n){ return Number(n).toLocaleString(); }
function isStaff(){ return state.me && (state.me.role === "OWNER" || state.me.role === "ADMIN"); }

/* ---------- API helper ---------- */
async function api(path, method, body){
  const user = auth.currentUser;
  if (!user) throw new Error("Not signed in");
  let token;
  try { token = await user.getIdToken(); }
  catch (e) { await forceLogout("Your session ended. Please log in again."); throw new Error("Session ended"); }
  const r = await fetch(path, {
    method: method || "GET",
    headers: { "Content-Type": "application/json", "Authorization": "Bearer " + token },
    body: body ? JSON.stringify(body) : undefined
  });
  let data = {};
  try { data = await r.json(); } catch (e) {}
  if (!r.ok) {
    if (data.banned) { await forceLogout("You are banned from GChat."); }
    const err = new Error(data.error || "Request failed"); err.status = r.status; throw err;
  }
  return data;
}

/* ---------- Auth screen ---------- */
function setMode(m){
  state.mode = m;
  $("tabLogin").classList.toggle("on", m === "login");
  $("tabReg").classList.toggle("on", m === "register");
  $("aGo").textContent = m === "login" ? "Log in" : "Create account";
  $("aPass").autocomplete = m === "login" ? "current-password" : "new-password";
  $("aErr").textContent = "";
}
$("tabLogin").onclick = function(){ setMode("login"); };
$("tabReg").onclick = function(){ setMode("register"); };

$("authForm").addEventListener("submit", async function(ev){
  ev.preventDefault();
  if (state.busy) return;
  const username = $("aUser").value.trim();
  const password = $("aPass").value;
  $("aErr").textContent = "";
  state.busy = true; $("aGo").disabled = true;
  try {
    if (state.mode === "register") {
      const r = await fetch("/api/register", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username: username, password: password }) });
      const d = await r.json().catch(function(){ return {}; });
      if (!r.ok) throw new Error(d.error || "Could not sign up");
    }
    await signInWithEmailAndPassword(auth, username.toLowerCase() + "@" + EMAIL_DOMAIN, password);
  } catch (e) {
    const c = e && e.code;
    if (c === "auth/user-disabled") $("aErr").textContent = "This account is banned.";
    else if (c === "auth/invalid-credential" || c === "auth/wrong-password" || c === "auth/user-not-found" || c === "auth/invalid-email") $("aErr").textContent = "Wrong username or password.";
    else if (c === "auth/too-many-requests") $("aErr").textContent = "Too many attempts. Try again in a bit.";
    else $("aErr").textContent = (e && e.message) || "Something went wrong.";
  } finally { state.busy = false; $("aGo").disabled = false; }
});

async function forceLogout(message){
  stopSession();
  try { await signOut(auth); } catch (e) {}
  showAuth();
  if (message) $("aErr").textContent = message;
}
$("logoutBtn").onclick = function(){ forceLogout(""); };

function showAuth(){ $("appView").hidden = true; $("authView").hidden = false; }
function showApp(){ $("authView").hidden = true; $("appView").hidden = false; }

/* ---------- Session ---------- */
function stopSession(){
  state.unsubs.forEach(function(u){ try { u(); } catch (e) {} });
  state.unsubs = [];
  state.timers.forEach(function(t){ clearInterval(t); });
  state.timers = [];
  closeMovie();
  closeBook();
  state.me = null;
}

onAuthStateChanged(auth, async function(user){
  if (!user) { stopSession(); showAuth(); return; }
  try {
    const me = await api("/api/me");
    state.me = me;
    $("meName").textContent = me.username;
    applyRole();
    $("coinVal").textContent = fmt(me.coins);
    showApp();
    startSession(user.uid);
  } catch (e) {
    if (auth.currentUser) await forceLogout(e.message);
  }
});

function applyRole(){
  const b = $("meBadge"); b.className = "badge " + state.me.role; b.textContent = state.me.role;
  $("navAdmin").hidden = !isStaff();
}

function startSession(uid){
  state.unsubs.push(onSnapshot(doc(db, "users", uid), function(snap){
    if (!snap.exists() || !state.me) return;
    const d = snap.data();
    if (d.banned) { forceLogout("You are banned from GChat."); return; }
    const pill = $("coinPill");
    if (String($("coinVal").textContent) !== fmt(d.coins)) {
      $("coinVal").textContent = fmt(d.coins);
      pill.classList.add("bump"); setTimeout(function(){ pill.classList.remove("bump"); }, 220);
    }
    if (d.role !== state.me.role) { state.me.role = d.role; applyRole(); if (!isStaff() && !$("tab-admin").hidden) showTab("chat"); }
  }, function(){}));

  const q = query(collection(db, "messages"), orderBy("createdAt", "desc"), limit(75));
  state.unsubs.push(onSnapshot(q, function(snap){ renderMessages(snap.docs.slice().reverse()); }, function(){}));

  refreshOnline();
  state.timers.push(setInterval(refreshOnline, 20000));
}

/* ---------- Tabs ---------- */
function showTab(name){
  ["chat", "casino", "movies", "reading", "admin"].forEach(function(t){ $("tab-" + t).hidden = t !== name; });
  document.querySelectorAll("nav button").forEach(function(b){ b.classList.toggle("on", b.dataset.tab === name); });
  if (name === "admin") loadAdmin();
  if (name === "movies") loadMovies();
  if (name === "reading") loadBooks();
}
document.querySelectorAll("nav button").forEach(function(b){ b.onclick = function(){ showTab(b.dataset.tab); }; });

/* ---------- Chat ---------- */
function renderMessages(docs){
  const box = $("msgs");
  const near = box.scrollHeight - box.scrollTop - box.clientHeight < 90;
  box.textContent = "";
  docs.forEach(function(d){
    const m = d.data();
    const wrap = el("div", "m");
    const meta = el("div", "meta");
    meta.appendChild(el("b", "", m.username));
    meta.appendChild(badge(m.role));
    let t = "";
    if (m.createdAt && m.createdAt.toDate) t = m.createdAt.toDate().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    meta.appendChild(el("span", "time", t));
    wrap.appendChild(meta);
    wrap.appendChild(el("div", "txt", m.text));
    box.appendChild(wrap);
  });
  if (near || !box.dataset.init) { box.scrollTop = box.scrollHeight; box.dataset.init = "1"; }
}

$("chatForm").addEventListener("submit", async function(ev){
  ev.preventDefault();
  const input = $("chatInput");
  const text = input.value.trim();
  if (!text) return;
  $("sendBtn").disabled = true;
  try { await api("/api/chat", "POST", { text: text }); input.value = ""; }
  catch (e) { toast(e.message); }
  finally { $("sendBtn").disabled = false; input.focus(); }
});

async function refreshOnline(){
  try {
    const d = await api("/api/online");
    const list = $("onlineList"); list.textContent = "";
    $("onlineCount").textContent = d.online.length;
    d.online.forEach(function(u){
      const row = el("div", "who");
      row.appendChild(el("span", "dot"));
      row.appendChild(el("span", "", u.username));
      row.appendChild(badge(u.role));
      list.appendChild(row);
    });
  } catch (e) {}
}

/* ---------- Casino ---------- */
function readBet(id){
  const v = Number($(id).value);
  if (!Number.isInteger(v) || v < 10 || v > 1000) { toast("Bet must be a whole number from 10 to 1000."); return null; }
  return v;
}
document.querySelectorAll("[data-bet]").forEach(function(b){
  b.onclick = function(){
    const i = $(b.dataset.bet);
    let v = Number(i.value) || 10;
    if (b.dataset.act === "half") v = Math.max(10, Math.floor(v / 2));
    if (b.dataset.act === "double") v = Math.min(1000, v * 2);
    if (b.dataset.act === "max") v = Math.min(1000, Math.max(10, parseInt($("coinVal").textContent.replace(/,/g, ""), 10) || 10));
    i.value = v;
  };
});
let coinChoice = "heads";
document.querySelectorAll("#coinChoice button").forEach(function(b){
  b.onclick = function(){
    coinChoice = b.dataset.v;
    document.querySelectorAll("#coinChoice button").forEach(function(x){ x.classList.toggle("on", x === b); });
  };
});
function showResult(id, net, text){
  const r = $(id);
  r.className = "result " + (net > 0 ? "win" : (net < 0 ? "lose" : ""));
  r.textContent = text;
}
function delay(ms){ return new Promise(function(r){ setTimeout(r, ms); }); }
async function play(btnId, game, payload, resId, animate, finish){
  const btn = $(btnId);
  btn.disabled = true; $(resId).textContent = "";
  try {
    const p = api("/api/casino/" + game, "POST", payload);
    await Promise.all([animate(), p]);
    const d = await p;
    finish(d);
  } catch (e) { toast(e.message); }
  finally { btn.disabled = false; }
}
function netText(d, win){
  if (d.net > 0) return "You won +" + fmt(d.net) + " G-Coins!";
  if (d.net === 0) return "Bet returned.";
  return "You lost " + fmt(-d.net) + " G-Coins.";
}

$("coinGo").onclick = function(){
  const bet = readBet("coinBet"); if (bet === null) return;
  play("coinGo", "coinflip", { bet: bet, choice: coinChoice }, "coinRes", async function(){
    $("coinStage").textContent = "\u{1F300}"; await delay(700);
  }, function(d){
    $("coinStage").textContent = d.outcome.flip === "heads" ? "\u{1F451} Heads" : "\u{1F985} Tails";
    showResult("coinRes", d.net, netText(d));
  });
};
$("diceGo").onclick = function(){
  const bet = readBet("diceBet"); if (bet === null) return;
  const choice = Number($("diceChoice").value);
  play("diceGo", "dice", { bet: bet, choice: choice }, "diceRes", async function(){
    for (let i = 0; i < 6; i++) { $("diceStage").textContent = String(1 + Math.floor(Math.random() * 6)); await delay(110); }
  }, function(d){
    $("diceStage").textContent = "\u{1F3B2} " + d.outcome.roll;
    showResult("diceRes", d.net, netText(d));
  });
};
$("slotGo").onclick = function(){
  const bet = readBet("slotBet"); if (bet === null) return;
  const syms = ["\u{1F352}", "\u{1F34B}", "\u{1F514}", "\u{1F48E}", "\u2B50"];
  play("slotGo", "slots", { bet: bet }, "slotRes", async function(){
    const spans = $("slotStage").children;
    for (let i = 0; i < 7; i++) {
      for (let k = 0; k < 3; k++) spans[k].textContent = syms[Math.floor(Math.random() * syms.length)];
      await delay(100);
    }
  }, function(d){
    const spans = $("slotStage").children;
    for (let k = 0; k < 3; k++) spans[k].textContent = d.outcome.reels[k];
    showResult("slotRes", d.net, netText(d));
  });
};

/* ---------- Movies ---------- */
let moviesCache = [];
async function loadMovies(){
  try {
    const d = await api("/api/movies");
    moviesCache = d.movies;
    $("movieAdd").hidden = !d.canPost;
    renderMovies();
  } catch (e) { toast(e.message); }
}
function renderMovies(){
  const grid = $("movieGrid"); grid.textContent = "";
  $("movieEmpty").hidden = moviesCache.length > 0;
  moviesCache.forEach(function(m){
    const card = el("div", "movie");
    const thumb = el("button", "thumb"); thumb.type = "button";
    function placeholder(){ thumb.insertBefore(el("span", "ph", "\u{1F3AC}"), thumb.firstChild); }
    if (m.poster) {
      const img = el("img"); img.alt = ""; img.loading = "lazy"; img.referrerPolicy = "no-referrer";
      img.onerror = function(){ img.remove(); placeholder(); };
      img.src = m.poster; thumb.appendChild(img);
    } else placeholder();
    thumb.appendChild(el("span", "play", "▶"));
    thumb.onclick = function(){ openMovie(m); };
    card.appendChild(thumb);
    card.appendChild(el("div", "mt", m.title));
    card.appendChild(el("div", "mby", "Added by " + m.by));
    if (isStaff() || m.byUid === state.me.uid) {
      const del = el("button", "btn danger", "Remove"); del.type = "button";
      del.onclick = async function(){
        if (!confirm("Remove \"" + m.title + "\"?")) return;
        try { await api("/api/movies/" + m.id, "DELETE"); toast("Removed"); loadMovies(); }
        catch (e) { toast(e.message); }
      };
      card.appendChild(del);
    }
    grid.appendChild(card);
  });
}
function openMovie(m){
  $("mvTitle").textContent = m.title;
  $("mvDesc").textContent = m.description || "";
  const box = $("mvPlayer"); box.textContent = "";
  if (m.kind === "file") {
    const v = document.createElement("video");
    v.controls = true; v.autoplay = true; v.playsInline = true; v.preload = "metadata"; v.src = m.src;
    box.appendChild(v);
  } else {
    const f = document.createElement("iframe");
    f.allow = "autoplay; fullscreen; picture-in-picture"; f.allowFullscreen = true;
    f.referrerPolicy = "strict-origin-when-cross-origin"; f.src = m.src;
    box.appendChild(f);
  }
  $("movieModal").hidden = false;
}
function closeMovie(){
  const mm = $("movieModal"); if (mm) mm.hidden = true;
  const b = $("mvPlayer"); if (b) b.textContent = "";
}
$("mvClose").onclick = closeMovie;
$("movieModal").addEventListener("click", function(ev){ if (ev.target === $("movieModal")) closeMovie(); });
document.addEventListener("keydown", function(ev){ if (ev.key === "Escape") closeMovie(); });
$("movieForm").addEventListener("submit", async function(ev){
  ev.preventDefault();
  const btn = $("mvSubmit"); btn.disabled = true;
  try {
    await api("/api/movies", "POST", { title: $("mvT").value, url: $("mvU").value, poster: $("mvP").value, description: $("mvD").value });
    $("movieForm").reset(); toast("Movie added"); loadMovies();
  } catch (e) { toast(e.message); }
  finally { btn.disabled = false; }
});

/* ---------- Reading ---------- */
let booksCache = [];
let bookUrl = null;
function fmtSize(n){ return n >= 1048576 ? (n / 1048576).toFixed(1) + " MB" : Math.max(1, Math.round(n / 1024)) + " KB"; }
async function loadBooks(){
  try {
    const d = await api("/api/books");
    booksCache = d.books;
    $("bookAdd").hidden = !d.canPost;
    renderBooks();
  } catch (e) { toast(e.message); }
}
function renderBooks(){
  const list = $("bookList"); list.textContent = "";
  $("bookEmpty").hidden = booksCache.length > 0;
  booksCache.forEach(function(b){
    const c = el("div", "book");
    c.appendChild(el("div", "ico", "\u{1F4D8}"));
    c.appendChild(el("div", "bt", b.title));
    if (b.author) c.appendChild(el("div", "bd", "by " + b.author));
    if (b.description) c.appendChild(el("div", "bd", b.description));
    c.appendChild(el("div", "bd", fmtSize(b.bytes) + " · added by " + b.by));
    const row = el("div", "brow");
    const read = el("button", "btn primary", "Read"); read.type = "button";
    read.onclick = function(){ openBook(b); };
    const dl = el("button", "btn", "Download"); dl.type = "button";
    dl.onclick = async function(){
      dl.disabled = true;
      try {
        const blob = await fetchBook(b);
        const u = URL.createObjectURL(blob);
        const a = document.createElement("a"); a.href = u; a.download = b.title.replace(/[^A-Za-z0-9 _-]/g, "") + ".pdf";
        document.body.appendChild(a); a.click(); a.remove();
        setTimeout(function(){ URL.revokeObjectURL(u); }, 4000);
      } catch (e) { toast(e.message); }
      finally { dl.disabled = false; }
    };
    row.appendChild(read); row.appendChild(dl);
    if (isStaff() || b.byUid === state.me.uid) {
      const del = el("button", "btn danger", "Remove"); del.type = "button";
      del.onclick = async function(){
        if (!confirm("Remove \"" + b.title + "\"?")) return;
        try { await api("/api/books/" + b.id, "DELETE"); toast("Removed"); loadBooks(); }
        catch (e) { toast(e.message); }
      };
      row.appendChild(del);
    }
    c.appendChild(row);
    list.appendChild(c);
  });
}
async function fetchBook(b){
  const user = auth.currentUser;
  if (!user) throw new Error("Not signed in");
  const token = await user.getIdToken();
  const r = await fetch("/api/books/" + b.id + "/file", { headers: { "Authorization": "Bearer " + token } });
  if (!r.ok) {
    let m = "Could not load the PDF.";
    try { m = (await r.json()).error || m; } catch (e) {}
    throw new Error(m);
  }
  return await r.blob();
}
async function openBook(b){
  $("bkTitle").textContent = b.title;
  $("bkBox").textContent = "Loading...";
  $("bookModal").hidden = false;
  try {
    const blob = await fetchBook(b);
    if (bookUrl) URL.revokeObjectURL(bookUrl);
    bookUrl = URL.createObjectURL(blob);
    const f = document.createElement("iframe"); f.src = bookUrl;
    $("bkBox").textContent = ""; $("bkBox").appendChild(f);
    $("bkOpen").href = bookUrl;
  } catch (e) { closeBook(); toast(e.message); }
}
function closeBook(){
  const m = $("bookModal"); if (m) m.hidden = true;
  const box = $("bkBox"); if (box) box.textContent = "";
  if (bookUrl) { URL.revokeObjectURL(bookUrl); bookUrl = null; }
}
$("bkClose").onclick = closeBook;
$("bookModal").addEventListener("click", function(ev){ if (ev.target === $("bookModal")) closeBook(); });
document.addEventListener("keydown", function(ev){ if (ev.key === "Escape") closeBook(); });
function sliceB64(blob){
  return new Promise(function(res, rej){
    const r = new FileReader();
    r.onload = function(){ res(String(r.result).split(",")[1] || ""); };
    r.onerror = function(){ rej(new Error("Could not read the file.")); };
    r.readAsDataURL(blob);
  });
}
$("bookForm").addEventListener("submit", async function(ev){
  ev.preventDefault();
  const f = $("bkF").files[0];
  if (!f) { toast("Choose a PDF first."); return; }
  if (!/\.pdf$/i.test(f.name) && f.type !== "application/pdf") { toast("That is not a PDF."); return; }
  if (f.size > 10 * 1024 * 1024) { toast("PDF must be 10 MB or smaller."); return; }
  const btn = $("bkSubmit"); btn.disabled = true;
  try {
    const title = $("bkT").value.trim() || f.name.replace(/\.pdf$/i, "").slice(0, 80);
    const init = await api("/api/books", "POST", { title: title, author: $("bkA").value, description: $("bkD").value, size: f.size });
    for (let i = 0; i < init.total; i++) {
      btn.textContent = "Uploading " + (i + 1) + " / " + init.total + "...";
      const data = await sliceB64(f.slice(i * init.chunk, (i + 1) * init.chunk));
      await api("/api/books/" + init.id + "/chunk", "POST", { i: i, data: data });
    }
    await api("/api/books/" + init.id + "/finish", "POST", {});
    $("bookForm").reset(); toast("PDF added"); loadBooks();
  } catch (e) { toast(e.message); }
  finally { btn.disabled = false; btn.textContent = "Upload PDF"; }
});

/* ---------- Admin ---------- */
let searchTimer = null;
$("adminSearch").addEventListener("input", function(){ clearTimeout(searchTimer); searchTimer = setTimeout(loadAdmin, 300); });
$("adminRefresh").onclick = function(){ loadAdmin(); };

async function loadAdmin(){
  if (!isStaff()) return;
  try {
    const d = await api("/api/admin/users?q=" + encodeURIComponent($("adminSearch").value.trim()));
    renderAdmin(d.users, d.total);
  } catch (e) { toast(e.message); }
}

function renderAdmin(users, total){
  const body = $("adminRows"); body.textContent = "";
  $("adminInfo").textContent = users.length < total ? "Showing " + users.length + " of " + total + " users. Refine your search." : total + " user(s)";
  const myRole = state.me.role;
  users.forEach(function(u){
    const tr = el("tr");
    tr.appendChild(el("td", "", u.username));
    const tdRole = el("td");
    if (myRole === "OWNER" && u.role !== "OWNER") {
      const sel = el("select");
      ["ADMIN", "AUTHOR", "MEMBER"].forEach(function(r){ const o = el("option", "", r); o.value = r; if (r === u.role) o.selected = true; sel.appendChild(o); });
      sel.onchange = async function(){
        try { await api("/api/admin/role", "POST", { uid: u.uid, role: sel.value }); toast("Role updated"); loadAdmin(); }
        catch (e) { toast(e.message); loadAdmin(); }
      };
      tdRole.appendChild(sel);
    } else tdRole.appendChild(badge(u.role));
    tr.appendChild(tdRole);
    tr.appendChild(el("td", "", fmt(u.coins)));
    tr.appendChild(el("td", "status " + (u.banned ? "ban" : "ok"), u.banned ? "BANNED" : "Active"));

    const act = el("td", "act");
    const manageable = myRole === "OWNER" || (myRole === "ADMIN" && (u.role === "MEMBER" || u.role === "AUTHOR"));
    if (!manageable) { act.appendChild(el("span", "", "\u2014")); }
    else {
      const amt = el("input"); amt.type = "number"; amt.placeholder = "Amount"; amt.step = "1";
      const add = el("button", "btn", "Add"); add.type = "button";
      const set = el("button", "btn", "Set"); set.type = "button";
      async function coins(mode){
        const n = Number(amt.value);
        if (amt.value === "" || !Number.isInteger(n)) { toast("Enter a whole number."); return; }
        try { await api("/api/admin/coins", "POST", { uid: u.uid, mode: mode, amount: n }); toast("Balance updated"); amt.value = ""; loadAdmin(); }
        catch (e) { toast(e.message); }
      }
      add.onclick = function(){ coins("add"); };
      set.onclick = function(){ coins("set"); };
      act.appendChild(amt); act.appendChild(add); act.appendChild(set);
      if (u.uid !== state.me.uid) {
        const ban = el("button", "btn " + (u.banned ? "" : "danger"), u.banned ? "Unban" : "Ban"); ban.type = "button";
        ban.onclick = async function(){
          if (!u.banned && !confirm("Ban " + u.username + "?")) return;
          try { await api("/api/admin/ban", "POST", { uid: u.uid, banned: !u.banned }); toast(u.banned ? "Unbanned" : "Banned"); loadAdmin(); }
          catch (e) { toast(e.message); }
        };
        act.appendChild(ban);
      }
    }
    tr.appendChild(act);
    body.appendChild(tr);
  });
}
</script>
</body>
</html>`.replace('/*CONFIG*/null', JSON.stringify(FIREBASE_WEB_CONFIG)).replace('/*DOMAIN*/', EMAIL_DOMAIN);

app.get('/', (req, res) => res.type('html').send(PAGE));
app.get('/healthz', (req, res) => res.send('ok'));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log('GChat running on port ' + PORT));

/* =====================================================================
   Gentertainment - community chat + G-Coins + casino + admin panel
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
const MAX_COINS = 1e300; // practically infinite. (Above ~9 quadrillion balances are stored approximately, which is fine for a game.)
const MAX_BET = MAX_COINS; // no betting limit: the only limit is your balance // no real limit: you can bet everything you own (this only keeps the maths exact)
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

// ---- Device bans ----
// Each browser gets a random device ID (kept in localStorage + a cookie) that is sent with every request.
// Banning someone also bans every device ID seen on their account, and any other account on those devices.
const DEVICE_RE = /^[a-f0-9]{32}$/;
const deviceCache = new Map();
async function isDeviceBanned(dev) {
  if (!dev) return false;
  const hit = deviceCache.get(dev);
  if (hit && Date.now() - hit.t < 30000) return hit.banned;
  const snap = await db.collection('banned_devices').doc(dev).get();
  deviceCache.set(dev, { t: Date.now(), banned: snap.exists });
  return snap.exists;
}
async function banDevices(devs, byUid, username) {
  for (const d of devs) {
    await db.collection('banned_devices').doc(d).set({ byUid, username, at: FieldValue.serverTimestamp() });
    deviceCache.set(d, { t: Date.now(), banned: true });
  }
}
async function unbanDevices(devs) {
  for (const d of devs) {
    await db.collection('banned_devices').doc(d).delete();
    deviceCache.set(d, { t: Date.now(), banned: false });
  }
}
// ---- IP bans (catches other browsers on the same computer / Wi-Fi) ----
const cleanIp = (ip) => String(ip || '').replace(/^::ffff:/, '').slice(0, 60);
const ipKey = (ip) => ip.replace(/[^A-Za-z0-9.:_-]/g, '_');
const ipCache = new Map();
async function isIpBanned(ip) {
  if (!ip) return false;
  const hit = ipCache.get(ip);
  if (hit && Date.now() - hit.t < 30000) return hit.banned;
  const snap = await db.collection('banned_ips').doc(ipKey(ip)).get();
  ipCache.set(ip, { t: Date.now(), banned: snap.exists });
  return snap.exists;
}
async function banIps(ips, byUid, username) {
  for (const ip of ips) {
    await db.collection('banned_ips').doc(ipKey(ip)).set({ ip, byUid, username, at: FieldValue.serverTimestamp() });
    ipCache.set(ip, { t: Date.now(), banned: true });
  }
}
async function unbanIps(ips) {
  for (const ip of ips) {
    await db.collection('banned_ips').doc(ipKey(ip)).delete();
    ipCache.set(ip, { t: Date.now(), banned: false });
  }
}
async function disableAccount(uid) {
  await userRef(uid).update({ banned: true });
  await admin.auth().updateUser(uid, { disabled: true }).catch(() => {});
  await admin.auth().revokeRefreshTokens(uid).catch(() => {});
  dropProfile(uid);
}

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
app.use(/^\/api\/(books\/[A-Za-z0-9]+\/chunk|movies\/[A-Za-z0-9]+\/chunk|movies\/upload\/start|songs\/[A-Za-z0-9]+\/chunk|songs\/upload\/start|games)$/, express.json({ limit: '1.5mb' }));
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
    if (profile.banned) throw new HttpError(403, 'You are banned from Gentertainment.', { banned: true });
    const devHeader = String(req.headers['x-device'] || '');
    const device = DEVICE_RE.test(devHeader) ? devHeader : '';
    if (device) {
      const staffRole = profile.role === 'OWNER' || profile.role === 'ADMIN';
      if (!staffRole && await isDeviceBanned(device)) {
        await disableAccount(decoded.uid);
        throw new HttpError(403, 'This device is banned from Gentertainment.', { banned: true });
      }
      const known = Array.isArray(profile.devices) ? profile.devices : [];
      if (!known.includes(device) && known.length < 20) {
        await userRef(decoded.uid).update({ devices: FieldValue.arrayUnion(device) });
        dropProfile(decoded.uid);
        profile.devices = known.concat(device);
      }
    }
    const ip = cleanIp(req.ip);
    if (ip) {
      const isStaffRole = profile.role === 'OWNER' || profile.role === 'ADMIN';
      if (!isStaffRole && await isIpBanned(ip)) {
        await disableAccount(decoded.uid);
        throw new HttpError(403, 'This network is banned from Gentertainment.', { banned: true });
      }
      const knownIps = Array.isArray(profile.ips) ? profile.ips : [];
      if (!knownIps.includes(ip) && knownIps.length < 20) {
        await userRef(decoded.uid).update({ ips: FieldValue.arrayUnion(ip) });
        dropProfile(decoded.uid);
        profile.ips = knownIps.concat(ip);
      }
    }
    req.uid = decoded.uid;
    req.profile = profile;
    next();
  } catch (e) {
    if (e instanceof HttpError) return res.status(e.status).json(Object.assign({ error: e.message }, e.extra));
    console.error(e);
    res.status(500).json({ error: 'Server error. Please try again.' });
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
  const regDevice = DEVICE_RE.test(String((req.body || {}).device || '')) ? req.body.device : '';
  if (regDevice && await isDeviceBanned(regDevice)) throw new HttpError(403, 'This device is banned from Gentertainment.');
  const regIp = cleanIp(req.ip);
  if (regIp && await isIpBanned(regIp)) throw new HttpError(403, 'This network is banned from Gentertainment.');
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
        createdAt: FieldValue.serverTimestamp(), lastMsgAt: 0, lastRewardAt: 0, devices: regDevice ? [regDevice] : [], ips: regIp ? [regIp] : []
      });
    });
  } catch (e) {
    await admin.auth().deleteUser(record.uid).catch(() => {});
    throw e;
  }
  res.json({ ok: true });
}));

// ---------------------------------------------------------------------
// Daily bonus with streaks - the way to earn G-Coins (checked on the server)
// Claim once every 24h. Claim again within 48h to keep the streak going.
// Day 1 = 100, each streak day adds 25, up to 250 on day 7 and after.
// ---------------------------------------------------------------------
const DAILY_BONUS = 100;
const STREAK_STEP = 25;
const STREAK_MAX_DAYS = 7;
const BONUS_COOLDOWN_MS = 24 * 3600 * 1000;
const STREAK_WINDOW_MS = 48 * 3600 * 1000;
function bonusFor(streak) {
  return DAILY_BONUS + STREAK_STEP * (Math.min(Math.max(streak, 1), STREAK_MAX_DAYS) - 1);
}
function streakView(u, now) {
  const last = u.lastBonusAt || 0;
  const alive = last > 0 && now < last + STREAK_WINDOW_MS;
  const streak = alive ? (u.streak || 1) : 0;
  return { streak, nextAmount: bonusFor(streak + 1), nextBonusAt: last + BONUS_COOLDOWN_MS };
}

app.get('/api/me', requireAuth, wrap(async (req, res) => {
  const snap = await userRef(req.uid).get();
  const u = snap.data() || req.profile;
  const v = streakView(u, Date.now());
  res.json({ uid: req.uid, username: u.username, role: u.role, coins: u.coins, nextBonusAt: v.nextBonusAt, streak: v.streak, bonusAmount: v.nextAmount });
}));

app.post('/api/bonus', requireAuth, wrap(async (req, res) => {
  const out = await db.runTransaction(async (tx) => {
    const ref = userRef(req.uid);
    const u = (await tx.get(ref)).data();
    if (!u || u.banned) throw new HttpError(403, 'You are banned from Gentertainment.', { banned: true });
    const now = Date.now();
    const v = streakView(u, now);
    if (now < v.nextBonusAt) throw new HttpError(429, 'Your next bonus is not ready yet.');
    const streak = v.streak + 1;
    const amount = bonusFor(streak);
    tx.update(ref, { coins: u.coins + amount, lastBonusAt: now, streak });
    return { coins: u.coins + amount, nextAt: now + BONUS_COOLDOWN_MS, amount, streak, nextAmount: bonusFor(streak + 1) };
  });
  res.json(out);
}));

// ---------------------------------------------------------------------
// Leaderboard - richest players (cached for 30 seconds to save reads)
// ---------------------------------------------------------------------
let lbCache = { at: 0, rows: [] };
app.get('/api/leaderboard', requireAuth, wrap(async (req, res) => {
  if (Date.now() - lbCache.at > 30000) {
    const snap = await db.collection('users').orderBy('coins', 'desc').limit(40).get();
    const now = Date.now();
    lbCache = {
      at: now,
      rows: snap.docs.map((d) => d.data()).filter((u) => !u.banned).slice(0, 25)
        .map((u) => ({ username: u.username, role: u.role, coins: u.coins, streak: streakView(u, now).streak }))
    };
  }
  res.json({ rows: lbCache.rows });
}));

// ---------------------------------------------------------------------
// Suggestions - anyone can post and vote, staff can set the status
// ---------------------------------------------------------------------
const SUG_STATUS = ['open', 'planned', 'done', 'rejected'];
const lastSug = new Map();
app.get('/api/suggestions', requireAuth, wrap(async (req, res) => {
  const snap = await db.collection('suggestions').orderBy('createdAt', 'desc').limit(100).get();
  const items = snap.docs.map((d) => {
    const s = d.data();
    const voters = Array.isArray(s.voters) ? s.voters : [];
    return {
      id: d.id, text: s.text, by: s.byName, byUid: s.byUid, status: s.status || 'open',
      votes: voters.length, voted: voters.includes(req.uid),
      at: s.createdAt && s.createdAt.toMillis ? s.createdAt.toMillis() : 0
    };
  });
  items.sort((a, b) => (b.votes - a.votes) || (b.at - a.at));
  res.json({ items });
}));

app.post('/api/suggestions', requireAuth, wrap(async (req, res) => {
  const text = str((req.body || {}).text, 500);
  if (text.length < 5) throw new HttpError(400, 'Please write at least 5 characters.');
  const last = lastSug.get(req.uid) || 0;
  if (Date.now() - last < 20000) throw new HttpError(429, 'Please wait a few seconds before sending another.');
  lastSug.set(req.uid, Date.now());
  await db.collection('suggestions').add({
    text, byUid: req.uid, byName: req.profile.username, status: 'open', voters: [req.uid], createdAt: FieldValue.serverTimestamp()
  });
  res.json({ ok: true });
}));

app.post('/api/suggestions/:id/vote', requireAuth, wrap(async (req, res) => {
  if (!isDocId(req.params.id)) throw new HttpError(400, 'Bad id.');
  const ref = db.collection('suggestions').doc(req.params.id);
  const out = await db.runTransaction(async (tx) => {
    const snap = await tx.get(ref);
    if (!snap.exists) throw new HttpError(404, 'Suggestion not found.');
    const voters = Array.isArray(snap.data().voters) ? snap.data().voters.slice() : [];
    const i = voters.indexOf(req.uid);
    if (i >= 0) voters.splice(i, 1); else voters.push(req.uid);
    tx.update(ref, { voters });
    return { votes: voters.length, voted: i < 0 };
  });
  res.json(out);
}));

app.post('/api/suggestions/:id/status', requireAuth, requireStaff, wrap(async (req, res) => {
  if (!isDocId(req.params.id)) throw new HttpError(400, 'Bad id.');
  const status = (req.body || {}).status;
  if (!SUG_STATUS.includes(status)) throw new HttpError(400, 'Bad status.');
  await db.collection('suggestions').doc(req.params.id).update({ status });
  res.json({ ok: true });
}));

app.delete('/api/suggestions/:id', requireAuth, wrap(async (req, res) => {
  if (!isDocId(req.params.id)) throw new HttpError(400, 'Bad id.');
  const ref = db.collection('suggestions').doc(req.params.id);
  const snap = await ref.get();
  if (!snap.exists) throw new HttpError(404, 'Suggestion not found.');
  const staff = req.profile.role === 'OWNER' || req.profile.role === 'ADMIN';
  if (!staff && snap.data().byUid !== req.uid) throw new HttpError(403, 'You can only remove your own suggestions.');
  await ref.delete();
  res.json({ ok: true });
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
    throw new HttpError(400, 'Bet must be a whole number of at least ' + MIN_BET + '.');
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
  } else if (game === 'roulette') {
    const RED = [1, 3, 5, 7, 9, 12, 14, 16, 18, 19, 21, 23, 25, 27, 30, 32, 34, 36];
    const c = body.choice;
    if (['red', 'black', 'green', 'odd', 'even', 'low', 'high'].indexOf(c) < 0) throw new HttpError(400, 'Pick a roulette bet.');
    const number = crypto.randomInt(37);
    const color = number === 0 ? 'green' : (RED.includes(number) ? 'red' : 'black');
    let win;
    if (c === 'red' || c === 'black' || c === 'green') win = color === c;
    else if (number === 0) win = false;
    else if (c === 'odd') win = number % 2 === 1;
    else if (c === 'even') win = number % 2 === 0;
    else if (c === 'low') win = number <= 18;
    else win = number >= 19;
    totalReturn = win ? bet * (c === 'green' ? 36 : 2) : 0;
    outcome = { number, color, win };
  } else if (game === 'crash') {
    const target = body.target;
    if (typeof target !== 'number' || !Number.isFinite(target) || target < 1.1 || target > 100) throw new HttpError(400, 'Cash-out must be from 1.10 to 100.');
    const t = Math.round(target * 100) / 100;
    const u = crypto.randomInt(1, 1000000001) / 1e9;            // (0, 1]
    const crash = Math.min(1000, Math.max(1, Math.floor(96 / u) / 100)); // ~4% house edge
    const win = crash >= t;
    totalReturn = win ? Math.floor(bet * t) : 0;
    outcome = { crash, target: t, win };
  } else if (game === 'plinko') {
    const path = [];
    for (let i = 0; i < PLINKO_ROWS; i++) path.push(crypto.randomInt(2));
    const slot = path.reduce((a, b) => a + b, 0);
    const mult = PLINKO_MULTS[slot];
    totalReturn = Math.floor(bet * mult);
    outcome = { path, slot, mult, mults: PLINKO_MULTS, win: totalReturn > bet };
  } else {
    throw new HttpError(404, 'Unknown game.');
  }
  const net = totalReturn - bet;

  const coins = await db.runTransaction(async (tx) => {
    const ref = userRef(req.uid);
    const snap = await tx.get(ref);
    const u = snap.data();
    if (!u || u.banned) throw new HttpError(403, 'You are banned from Gentertainment.', { banned: true });
    if (!Number.isFinite(u.coins) || u.coins < bet) throw new HttpError(400, 'Not enough G-Coins.');
    const newCoins = Math.min(MAX_COINS, u.coins + net);
    tx.update(ref, { coins: newCoins });
    tx.set(db.collection('casino_log').doc(), {
      uid: req.uid, username: u.username, game, bet, net, at: FieldValue.serverTimestamp()
    });
    return newCoins;
  });
  res.json({ outcome, net, bet, coins });
}));

const PLINKO_ROWS = 8;
const PLINKO_MULTS = [5.6, 2.1, 1.1, 1, 0.4, 1, 1.1, 2.1, 5.6];

// Recent big wins shown at the top of the casino (cached for 8 seconds)
let feedCache = { at: 0, rows: [] };
app.get('/api/casino/feed', requireAuth, wrap(async (req, res) => {
  if (Date.now() - feedCache.at > 8000) {
    const snap = await db.collection('casino_log').orderBy('at', 'desc').limit(40).get();
    feedCache = {
      at: Date.now(),
      rows: snap.docs.map((d) => d.data()).filter((x) => x.net > 0).slice(0, 10)
        .map((x) => ({ username: x.username, game: x.game, net: x.net }))
    };
  }
  res.json({ rows: feedCache.rows });
}));

// ---------------------------------------------------------------------
// Blackjack - the deck lives on the server, so the player can never see
// the dealer's hidden card or the next card. Pays 3:2 on blackjack.
// ---------------------------------------------------------------------
function bjValue(hand) {
  let total = 0, aces = 0;
  for (const c of hand) {
    const r = c % 13;
    if (r === 0) { aces++; total += 11; } else total += r >= 9 ? 10 : r + 1;
  }
  while (total > 21 && aces > 0) { total -= 10; aces--; }
  return total;
}
function bjNewDeck() {
  const d = Array.from({ length: 52 }, (_, i) => i);
  for (let i = 51; i > 0; i--) { const j = crypto.randomInt(i + 1); const t = d[i]; d[i] = d[j]; d[j] = t; }
  return d;
}
function bjFinish(h) {
  const pv = bjValue(h.player);
  if (pv <= 21) { while (bjValue(h.dealer) < 17) h.dealer.push(h.deck.pop()); }
  const dv = bjValue(h.dealer);
  const dealerNatural = h.dealer.length === 2 && dv === 21;
  let result, payout;
  if (pv > 21) { result = 'bust'; payout = 0; }
  else if (h.natural && dealerNatural) { result = 'push'; payout = h.bet; }
  else if (h.natural) { result = 'blackjack'; payout = Math.floor(h.bet * 2.5); }
  else if (dealerNatural) { result = 'lose'; payout = 0; }
  else if (dv > 21 || pv > dv) { result = 'win'; payout = h.bet * 2; }
  else if (pv === dv) { result = 'push'; payout = h.bet; }
  else { result = 'lose'; payout = 0; }
  h.done = true; h.result = result; h.payout = payout;
}
function bjView(h) {
  return {
    player: h.player, dealer: h.done ? h.dealer : [h.dealer[0]], bet: h.bet, done: !!h.done,
    result: h.result || null, payout: h.payout || 0, pv: bjValue(h.player), dv: h.done ? bjValue(h.dealer) : null
  };
}

app.get('/api/blackjack', requireAuth, wrap(async (req, res) => {
  const snap = await db.collection('bj').doc(req.uid).get();
  const h = snap.exists ? snap.data() : null;
  res.json({ hand: h && !h.done ? bjView(h) : null });
}));

app.post('/api/blackjack/:action', requireAuth, wrap(async (req, res) => {
  const action = req.params.action;
  if (['deal', 'hit', 'stand', 'double'].indexOf(action) < 0) throw new HttpError(404, 'Unknown action.');
  const bet = (req.body || {}).bet;
  if (action === 'deal') {
    if (!Number.isInteger(bet) || bet < MIN_BET || bet > MAX_BET) throw new HttpError(400, 'Bet must be a whole number of at least ' + MIN_BET + '.');
    const last = lastBet.get(req.uid) || 0;
    if (Date.now() - last < BET_COOLDOWN_MS) throw new HttpError(429, 'One bet at a time, please.');
    lastBet.set(req.uid, Date.now());
  }
  const out = await db.runTransaction(async (tx) => {
    const uref = userRef(req.uid);
    const href = db.collection('bj').doc(req.uid);
    const [us, hs] = await Promise.all([tx.get(uref), tx.get(href)]);
    const u = us.data();
    if (!u || u.banned) throw new HttpError(403, 'You are banned from Gentertainment.', { banned: true });
    let coins = u.coins;
    let h = hs.exists ? hs.data() : null;
    if (action === 'deal') {
      if (h && !h.done) throw new HttpError(400, 'Finish your current hand first.');
      if (!Number.isFinite(coins) || coins < bet) throw new HttpError(400, 'Not enough G-Coins.');
      coins -= bet;
      h = { deck: bjNewDeck(), player: [], dealer: [], bet, done: false, natural: false };
      h.player.push(h.deck.pop()); h.dealer.push(h.deck.pop());
      h.player.push(h.deck.pop()); h.dealer.push(h.deck.pop());
      h.natural = bjValue(h.player) === 21;
      if (h.natural || bjValue(h.dealer) === 21) bjFinish(h);
    } else {
      if (!h || h.done) throw new HttpError(400, 'No hand in progress.');
      if (action === 'hit') {
        h.player.push(h.deck.pop());
        if (bjValue(h.player) >= 21) bjFinish(h);
      } else if (action === 'stand') {
        bjFinish(h);
      } else {
        if (h.player.length !== 2) throw new HttpError(400, 'You can only double down on your first move.');
        if (coins < h.bet) throw new HttpError(400, 'Not enough G-Coins to double.');
        coins -= h.bet; h.bet *= 2;
        h.player.push(h.deck.pop());
        bjFinish(h);
      }
    }
    if (h.done) {
      coins = Math.min(MAX_COINS, coins + h.payout);
      tx.set(db.collection('casino_log').doc(), {
        uid: req.uid, username: u.username, game: 'blackjack', bet: h.bet, net: h.payout - h.bet, at: FieldValue.serverTimestamp()
      });
    }
    tx.update(uref, { coins });
    tx.set(href, h);
    return { coins, hand: bjView(h) };
  });
  res.json(out);
}));

// ---------------------------------------------------------------------
// Admin
// ---------------------------------------------------------------------
app.get('/api/admin/users', requireAuth, requireStaff, wrap(async (req, res) => {
  const q = String(req.query.q || '').toLowerCase().trim().slice(0, 40);
  const snap = await db.collection('users').limit(1000).get();
  let rows = snap.docs.map((d) => {
    const u = d.data();
    return { uid: d.id, username: u.username, usernameLower: u.usernameLower, role: u.role, coins: u.coins, banned: !!u.banned, devices: Array.isArray(u.devices) ? u.devices.length : 0 };
  });
  if (q) rows = rows.filter((r) => r.usernameLower.includes(q));
  rows.sort((a, b) => a.usernameLower.localeCompare(b.usernameLower));
  res.json({ users: rows.slice(0, 100).map(({ usernameLower, ...r }) => r), total: rows.length });
}));

async function loadTarget(req, forCoins) {
  const uid = req.body && req.body.uid;
  if (typeof uid !== 'string' || !uid) throw new HttpError(400, 'Missing user.');
  const snap = await userRef(uid).get();
  if (!snap.exists) throw new HttpError(404, 'User not found.');
  const target = snap.data();
  if (forCoins) {
    const ok = req.profile.role === 'OWNER' || (req.profile.role === 'ADMIN' && target.role !== 'OWNER');
    if (!ok) throw new HttpError(403, "Only the owner can change the owner's G-Coins.");
  } else if (!canManage(req.profile.role, target.role)) throw new HttpError(403, 'You cannot manage this user.');
  return { uid, target };
}

app.post('/api/admin/coins', requireAuth, requireStaff, wrap(async (req, res) => {
  const { uid } = await loadTarget(req, true);
  const { mode, amount } = req.body;
  if (mode !== 'add' && mode !== 'set') throw new HttpError(400, 'Bad mode.');
  if (typeof amount !== 'number' || !Number.isInteger(amount) || Math.abs(amount) > MAX_COINS) throw new HttpError(400, 'Amount must be a whole number (up to 1e300).');
  const coins = await db.runTransaction(async (tx) => {
    const snap = await tx.get(userRef(uid));
    let next = mode === 'set' ? amount : snap.data().coins + amount;
    if (next > MAX_COINS) next = MAX_COINS;
    if (next < 0) throw new HttpError(400, 'Balance cannot go below 0.');
    tx.update(userRef(uid), { coins: next });
    return next;
  });
  res.json({ ok: true, coins });
}));

app.post('/api/admin/ban', requireAuth, requireStaff, wrap(async (req, res) => {
  const { uid, target } = await loadTarget(req);
  if (uid === req.uid) throw new HttpError(400, 'You cannot ban yourself.');
  const banned = !!req.body.banned;
  const blockIp = !!req.body.blockIp;
  await userRef(uid).update({ banned });
  await admin.auth().updateUser(uid, { disabled: banned });   // blocks login at Firebase level
  if (banned) await admin.auth().revokeRefreshTokens(uid);    // kicks existing sessions
  dropProfile(uid);
  if (banned) presence.delete(uid);
  const devs = (Array.isArray(target.devices) ? target.devices : []).filter((d) => DEVICE_RE.test(d));
  const ips = (Array.isArray(target.ips) ? target.ips : []).filter((x) => typeof x === 'string' && x).slice(0, 20);
  let alts = 0;
  const seen = new Set([uid]);
  async function banOthers(field, values) {
    for (let i = 0; i < values.length; i += 10) {
      const q = await db.collection('users').where(field, 'array-contains-any', values.slice(i, i + 10)).get();
      for (const d of q.docs) {
        const u = d.data();
        if (seen.has(d.id)) continue;
        seen.add(d.id);
        if (u.banned || u.role === 'OWNER' || u.role === 'ADMIN') continue;
        await disableAccount(d.id); presence.delete(d.id); alts++;
      }
    }
  }
  if (banned) {
    await banDevices(devs, req.uid, target.username);
    await banOthers('devices', devs);
    if (blockIp && ips.length) {
      await banIps(ips, req.uid, target.username);
      await banOthers('ips', ips);
    }
  } else {
    await unbanDevices(devs);
    await unbanIps(ips);
  }
  res.json({ ok: true, banned, devices: devs.length, ips: blockIp ? ips.length : 0, alts });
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

// Movies can have a price (set by staff). Pay once to unlock forever. Staff and the uploader watch free.
const isStaffRole = (r) => r === 'OWNER' || r === 'ADMIN';
const buyId = (uid, movieId) => uid + '_' + movieId;
async function movieAccess(req, id, m) {
  if (!(m.price > 0) || isStaffRole(req.profile.role) || m.byUid === req.uid) return true;
  return (await db.collection('movie_buys').doc(buyId(req.uid, id)).get()).exists;
}
app.get('/api/movies', requireAuth, wrap(async (req, res) => {
  const [snap, buys] = await Promise.all([
    db.collection('movies').orderBy('createdAt', 'desc').limit(100).get(),
    db.collection('movie_buys').where('uid', '==', req.uid).get()
  ]);
  const owned = new Set(buys.docs.map((d) => d.data().movieId));
  const staff = isStaffRole(req.profile.role);
  const movies = snap.docs.filter((d) => d.data().status !== 'uploading').map((d) => {
    const m = d.data();
    const price = m.price > 0 ? m.price : 0;
    const has = price === 0 || staff || m.byUid === req.uid || owned.has(d.id);
    return { id: d.id, title: m.title, description: m.description || '', poster: m.posterData || m.poster || '', kind: m.kind, src: has ? (m.src || '') : '', size: m.kind === 'upload' ? (m.bytes || 0) : 0, by: m.byName, byUid: m.byUid, price, owned: has };
  });
  res.json({ movies, canPost: canPostMovies(req.profile.role) });
}));

app.post('/api/movies/:id/buy', requireAuth, wrap(async (req, res) => {
  if (!isDocId(req.params.id)) throw new HttpError(400, 'Bad id.');
  const out = await db.runTransaction(async (tx) => {
    const mref = db.collection('movies').doc(req.params.id);
    const bref = db.collection('movie_buys').doc(buyId(req.uid, req.params.id));
    const uref = userRef(req.uid);
    const [ms, bs, us] = await Promise.all([tx.get(mref), tx.get(bref), tx.get(uref)]);
    if (!ms.exists) throw new HttpError(404, 'Movie not found.');
    const m = ms.data(), u = us.data();
    if (!u || u.banned) throw new HttpError(403, 'You are banned from Gentertainment.', { banned: true });
    const price = m.price > 0 ? m.price : 0;
    if (price === 0 || bs.exists || isStaffRole(u.role) || m.byUid === req.uid) return { coins: u.coins, already: true };
    if (!Number.isFinite(u.coins) || u.coins < price) throw new HttpError(400, 'Not enough G-Coins. This movie costs ' + price.toLocaleString('en-US') + '.');
    const coins = u.coins - price;
    tx.update(uref, { coins });
    tx.set(bref, { uid: req.uid, movieId: req.params.id, price, at: FieldValue.serverTimestamp() });
    return { coins, already: false };
  });
  res.json(out);
}));

app.post('/api/movies/:id/price', requireAuth, requireStaff, wrap(async (req, res) => {
  if (!isDocId(req.params.id)) throw new HttpError(400, 'Bad id.');
  const price = (req.body || {}).price;
  if (typeof price !== 'number' || !Number.isInteger(price) || price < 0 || price > MAX_COINS) throw new HttpError(400, 'Price must be a whole number, 0 or more (0 = free).');
  const ref = db.collection('movies').doc(req.params.id);
  if (!(await ref.get()).exists) throw new HttpError(404, 'Movie not found.');
  await ref.update({ price });
  res.json({ ok: true, price });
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
  await db.recursiveDelete(ref);
  mediaMeta.delete('movies:' + id);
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
// Movies: upload from your device. Files are stored in Firestore in
// 700 KB pieces and streamed back with Range support so seeking works.
// ---------------------------------------------------------------------
const MV_CHUNK = 700 * 1024;
const MV_MAX_BYTES = 150 * 1024 * 1024;
const STORAGE_CAP = 900 * 1024 * 1024;       // movies + PDFs together (free Firestore is 1 GiB)
const MV_MIME = { mp4: 'video/mp4', m4v: 'video/mp4', webm: 'video/webm', mov: 'video/quicktime' };
const STREAM_SECRET = crypto.createHash('sha256').update(String(serviceAccount.private_key || 'gentertainment')).digest();
const mediaMeta = new Map();
const chunkCache = new Map();
const CHUNK_CACHE_MAX = 30;

function signStream(id, exp) { return crypto.createHmac('sha256', STREAM_SECRET).update(id + '.' + exp).digest('hex'); }
function streamUrl(id) {
  const exp = Date.now() + 3 * 3600 * 1000;
  return '/media/' + id + '?e=' + exp + '&s=' + signStream(id, exp);
}
function validStream(id, e, s) {
  const exp = parseInt(e, 10);
  if (!exp || exp < Date.now() || typeof s !== 'string' || !/^[0-9a-f]{64}$/.test(s)) return false;
  return crypto.timingSafeEqual(Buffer.from(signStream(id, exp)), Buffer.from(s));
}
// "bytes=a-b" -> { start, end } or null when the header is bad / outside the file
function parseRange(header, size) {
  const m = /^bytes=(\d*)-(\d*)$/.exec(header || '');
  if (!m || (m[1] === '' && m[2] === '')) return null;
  let start, end = size - 1;
  if (m[1] === '') start = Math.max(0, size - parseInt(m[2], 10));
  else { start = parseInt(m[1], 10); if (m[2] !== '') end = Math.min(parseInt(m[2], 10), size - 1); }
  if (!(start <= end) || start >= size) return null;
  return { start, end };
}
function rangeParts(start, end, chunk) {
  const parts = [];
  for (let i = Math.floor(start / chunk); i <= Math.floor(end / chunk); i++) {
    const cs = i * chunk;
    parts.push({ i, from: Math.max(start, cs) - cs, to: Math.min(end, cs + chunk - 1) - cs });
  }
  return parts;
}
async function usedStorage() {
  const [ms, ss, bs] = await Promise.all([
    db.collection('movies').where('kind', '==', 'upload').get(),
    db.collection('songs').where('kind', '==', 'upload').get(),
    db.collection('books').where('status', '==', 'ready').get()
  ]);
  let used = 0;
  [ms, ss].forEach((q) => q.forEach((d) => { const x = d.data(); if (x.status === 'ready') used += x.bytes || 0; }));
  bs.forEach((d) => { used += d.data().bytes || 0; });
  return used;
}
async function checkStorage(size) {
  if ((await usedStorage()) + size > STORAGE_CAP) throw new HttpError(400, 'Storage is full. Remove a video, song or PDF first.');
}
async function getMediaMeta(coll, id) {
  const key = coll + ':' + id;
  const hit = mediaMeta.get(key);
  if (hit) return hit;
  const snap = await db.collection(coll).doc(id).get();
  if (!snap.exists) return null;
  const d = snap.data();
  if (d.kind !== 'upload' || d.status !== 'ready') return null;
  const meta = { bytes: d.bytes, mime: d.mime, chunk: d.chunk, total: d.total };
  mediaMeta.set(key, meta);
  return meta;
}
async function getMediaChunk(coll, id, i) {
  const key = coll + ':' + id + ':' + i;
  const hit = chunkCache.get(key);
  if (hit) { chunkCache.delete(key); chunkCache.set(key, hit); return hit; }
  const snap = await db.collection(coll).doc(id).collection('chunks').doc(String(i)).get();
  if (!snap.exists) throw new Error('missing chunk ' + i);
  const buf = snap.data().data;
  chunkCache.set(key, buf);
  if (chunkCache.size > CHUNK_CACHE_MAX) chunkCache.delete(chunkCache.keys().next().value);
  return buf;
}

// The browser's <video>/<audio> tag cannot send a login header, so playback uses a short-lived signed link.
app.post('/api/movies/:id/play', requireAuth, wrap(async (req, res) => {
  if (!isDocId(req.params.id)) throw new HttpError(400, 'Bad id.');
  const meta = await getMediaMeta('movies', req.params.id);
  if (!meta) throw new HttpError(404, 'Movie not found.');
  const msnap = await db.collection('movies').doc(req.params.id).get();
  if (!(await movieAccess(req, req.params.id, msnap.data()))) throw new HttpError(402, 'Unlock this movie first.');
  res.json({ url: streamUrl(req.params.id) });
}));
app.post('/api/songs/:id/play', requireAuth, wrap(async (req, res) => {
  if (!isDocId(req.params.id)) throw new HttpError(400, 'Bad id.');
  const meta = await getMediaMeta('songs', req.params.id);
  if (!meta) throw new HttpError(404, 'Song not found.');
  res.json({ url: streamUrl(req.params.id).replace('/media/', '/song/') });
}));

async function serveMedia(coll, req, res) {
  try {
    const id = req.params.id;
    if (!isDocId(id) || !validStream(id, req.query.e, req.query.s)) return res.status(403).send('This link expired. Reopen it.');
    const meta = await getMediaMeta(coll, id);
    if (!meta) return res.status(404).send('Not found');
    const size = meta.bytes;
    let start = 0, end = size - 1, status = 200;
    if (req.headers.range) {
      const r = parseRange(req.headers.range, size);
      if (!r) { res.set('Content-Range', 'bytes */' + size); return res.status(416).end(); }
      start = r.start;
      end = Math.min(r.end, start + MV_CHUNK * 8 - 1);
      status = 206;
    }
    res.status(status);
    res.set({
      'Content-Type': meta.mime, 'Accept-Ranges': 'bytes', 'Content-Length': String(end - start + 1),
      'Cache-Control': 'private, max-age=3600', 'X-Content-Type-Options': 'nosniff'
    });
    if (status === 206) res.set('Content-Range', 'bytes ' + start + '-' + end + '/' + size);
    let gone = false;
    res.on('close', () => { if (!res.writableEnded) gone = true; });
    for (const p of rangeParts(start, end, meta.chunk)) {
      if (gone) return;
      const buf = await getMediaChunk(coll, id, p.i);
      if (!res.write(buf.subarray(p.from, p.to + 1))) await new Promise((ok) => res.once('drain', ok));
    }
    res.end();
  } catch (e) {
    console.error('media error:', e.message);
    if (!res.headersSent) res.status(500).send('Error'); else res.end();
  }
}
app.get('/media/:id', (req, res) => serveMedia('movies', req, res));
app.get('/song/:id', (req, res) => serveMedia('songs', req, res));

app.post('/api/movies/upload/start', requireAuth, wrap(async (req, res) => {
  if (!canPostMovies(req.profile.role)) throw new HttpError(403, 'Only the owner, admins and authors can add movies.');
  const b = req.body || {};
  const title = str(b.title, 80);
  if (!title) throw new HttpError(400, 'Title must be 1-80 characters.');
  const size = b.size;
  if (!Number.isInteger(size) || size < 1 || size > MV_MAX_BYTES) throw new HttpError(400, 'Video must be 150 MB or smaller.');
  const mime = MV_MIME[String(b.ext || '').toLowerCase()];
  if (!mime) throw new HttpError(400, 'Use an MP4 or WebM video.');
  let posterData = '';
  if (typeof b.posterData === 'string' && b.posterData.length < 60000 && /^data:image\/jpeg;base64,[A-Za-z0-9+\/=]+$/.test(b.posterData)) posterData = b.posterData;

  const stale = await db.collection('movies').where('byUid', '==', req.uid).where('status', '==', 'uploading').get();
  for (const d of stale.docs) await db.recursiveDelete(d.ref);

  await checkStorage(size);

  const total = Math.ceil(size / MV_CHUNK);
  const ref = db.collection('movies').doc();
  await ref.set({
    title, description: str(b.description, 500), poster: '', posterData, kind: 'upload', status: 'uploading',
    mime, size, bytes: 0, chunk: MV_CHUNK, total, byUid: req.uid, byName: req.profile.username, createdAt: FieldValue.serverTimestamp()
  });
  res.json({ id: ref.id, total, chunk: MV_CHUNK });
}));

async function loadOwnMovie(req) {
  if (!isDocId(req.params.id)) throw new HttpError(400, 'Bad id.');
  const ref = db.collection('movies').doc(req.params.id);
  const snap = await ref.get();
  if (!snap.exists) throw new HttpError(404, 'Movie not found.');
  const m = snap.data();
  if (m.kind !== 'upload' || m.status !== 'uploading' || m.byUid !== req.uid) throw new HttpError(403, 'Not allowed.');
  return { ref, m };
}

app.post('/api/movies/:id/chunk', requireAuth, wrap(async (req, res) => {
  const { ref, m } = await loadOwnMovie(req);
  const body = req.body || {};
  const i = body.i;
  if (!Number.isInteger(i) || i < 0 || i >= m.total || typeof body.data !== 'string') throw new HttpError(400, 'Bad chunk.');
  const buf = Buffer.from(body.data, 'base64');
  const expected = i < m.total - 1 ? MV_CHUNK : m.size - (m.total - 1) * MV_CHUNK;
  if (buf.length !== expected) throw new HttpError(400, 'Bad chunk size.');
  if (i === 0) {
    const ok = m.mime === 'video/webm'
      ? (buf[0] === 0x1A && buf[1] === 0x45 && buf[2] === 0xDF && buf[3] === 0xA3)
      : (buf.length >= 12 && buf.slice(4, 8).toString('latin1') === 'ftyp');
    if (!ok) throw new HttpError(400, 'That does not look like a valid MP4 or WebM video.');
  }
  await ref.collection('chunks').doc(String(i)).set({ i, n: buf.length, data: buf });
  res.json({ ok: true });
}));

app.post('/api/movies/:id/finish', requireAuth, wrap(async (req, res) => {
  const { ref, m } = await loadOwnMovie(req);
  const cs = await ref.collection('chunks').select('n').get();
  if (cs.size !== m.total) throw new HttpError(400, 'Upload was incomplete. Please try again.');
  let sum = 0;
  cs.forEach((d) => { sum += d.data().n; });
  if (sum !== m.size) throw new HttpError(400, 'Upload was incomplete. Please try again.');
  await ref.update({ status: 'ready', bytes: sum });
  mediaMeta.delete('movies:' + ref.id);
  res.json({ ok: true });
}));

// ---------------------------------------------------------------------
// Music - MP3 uploads (stored in Firestore pieces) and YouTube / direct links
// ---------------------------------------------------------------------
const SONG_MAX_BYTES = 25 * 1024 * 1024;
const SONG_MIME = { mp3: 'audio/mpeg', m4a: 'audio/mp4', ogg: 'audio/ogg', wav: 'audio/wav' };
function parseSong(raw) {
  const u = cleanUrl(raw);
  if (!u) return null;
  const v = parseVideo(raw);
  if (v && v.kind === 'youtube') return { kind: 'youtube', src: v.src, poster: v.poster };
  if (/\.(mp3|m4a|ogg|wav|aac)$/i.test(u.pathname)) return { kind: 'file', src: u.toString(), poster: '' };
  return null;
}
function songMagicOk(mime, buf) {
  if (mime === 'audio/mpeg') return buf.slice(0, 3).toString('latin1') === 'ID3' || (buf[0] === 0xFF && (buf[1] & 0xE0) === 0xE0);
  if (mime === 'audio/mp4') return buf.length >= 12 && buf.slice(4, 8).toString('latin1') === 'ftyp';
  if (mime === 'audio/ogg') return buf.slice(0, 4).toString('latin1') === 'OggS';
  if (mime === 'audio/wav') return buf.slice(0, 4).toString('latin1') === 'RIFF';
  return false;
}

app.get('/api/songs', requireAuth, wrap(async (req, res) => {
  const snap = await db.collection('songs').orderBy('createdAt', 'desc').limit(200).get();
  const songs = snap.docs.filter((d) => d.data().status !== 'uploading').map((d) => {
    const s = d.data();
    return { id: d.id, title: s.title, artist: s.artist || '', kind: s.kind, src: s.src || '', size: s.kind === 'upload' ? (s.bytes || 0) : 0, by: s.byName, byUid: s.byUid };
  });
  res.json({ songs, canPost: canPostMovies(req.profile.role) });
}));

app.post('/api/songs', requireAuth, wrap(async (req, res) => {
  if (!canPostMovies(req.profile.role)) throw new HttpError(403, 'Only the owner, admins and authors can add music.');
  const b = req.body || {};
  const title = str(b.title, 80);
  if (!title) throw new HttpError(400, 'Title must be 1-80 characters.');
  const song = parseSong(b.url);
  if (!song) throw new HttpError(400, 'Use a https YouTube link or a direct .mp3 / .m4a / .ogg / .wav link.');
  const ref = await db.collection('songs').add({
    title, artist: str(b.artist, 80), kind: song.kind, src: song.src,
    byUid: req.uid, byName: req.profile.username, createdAt: FieldValue.serverTimestamp()
  });
  res.json({ ok: true, id: ref.id });
}));

app.post('/api/songs/upload/start', requireAuth, wrap(async (req, res) => {
  if (!canPostMovies(req.profile.role)) throw new HttpError(403, 'Only the owner, admins and authors can add music.');
  const b = req.body || {};
  const title = str(b.title, 80);
  if (!title) throw new HttpError(400, 'Title must be 1-80 characters.');
  const size = b.size;
  if (!Number.isInteger(size) || size < 1 || size > SONG_MAX_BYTES) throw new HttpError(400, 'Song must be 25 MB or smaller.');
  const mime = SONG_MIME[String(b.ext || '').toLowerCase()];
  if (!mime) throw new HttpError(400, 'Use an MP3, M4A, OGG or WAV file.');
  const stale = await db.collection('songs').where('byUid', '==', req.uid).where('status', '==', 'uploading').get();
  for (const d of stale.docs) await db.recursiveDelete(d.ref);
  await checkStorage(size);
  const total = Math.ceil(size / MV_CHUNK);
  const ref = db.collection('songs').doc();
  await ref.set({
    title, artist: str(b.artist, 80), kind: 'upload', status: 'uploading', mime, size, bytes: 0, chunk: MV_CHUNK, total,
    byUid: req.uid, byName: req.profile.username, createdAt: FieldValue.serverTimestamp()
  });
  res.json({ id: ref.id, total, chunk: MV_CHUNK });
}));

async function loadOwnSong(req) {
  if (!isDocId(req.params.id)) throw new HttpError(400, 'Bad id.');
  const ref = db.collection('songs').doc(req.params.id);
  const snap = await ref.get();
  if (!snap.exists) throw new HttpError(404, 'Song not found.');
  const m = snap.data();
  if (m.kind !== 'upload' || m.status !== 'uploading' || m.byUid !== req.uid) throw new HttpError(403, 'Not allowed.');
  return { ref, m };
}
app.post('/api/songs/:id/chunk', requireAuth, wrap(async (req, res) => {
  const { ref, m } = await loadOwnSong(req);
  const body = req.body || {};
  const i = body.i;
  if (!Number.isInteger(i) || i < 0 || i >= m.total || typeof body.data !== 'string') throw new HttpError(400, 'Bad chunk.');
  const buf = Buffer.from(body.data, 'base64');
  const expected = i < m.total - 1 ? MV_CHUNK : m.size - (m.total - 1) * MV_CHUNK;
  if (buf.length !== expected) throw new HttpError(400, 'Bad chunk size.');
  if (i === 0 && !songMagicOk(m.mime, buf)) throw new HttpError(400, 'That does not look like a valid audio file.');
  await ref.collection('chunks').doc(String(i)).set({ i, n: buf.length, data: buf });
  res.json({ ok: true });
}));
app.post('/api/songs/:id/finish', requireAuth, wrap(async (req, res) => {
  const { ref, m } = await loadOwnSong(req);
  const cs = await ref.collection('chunks').select('n').get();
  if (cs.size !== m.total) throw new HttpError(400, 'Upload was incomplete. Please try again.');
  let sum = 0;
  cs.forEach((d) => { sum += d.data().n; });
  if (sum !== m.size) throw new HttpError(400, 'Upload was incomplete. Please try again.');
  await ref.update({ status: 'ready', bytes: sum });
  mediaMeta.delete('songs:' + ref.id);
  res.json({ ok: true });
}));
app.delete('/api/songs/:id', requireAuth, wrap(async (req, res) => {
  if (!isDocId(req.params.id)) throw new HttpError(400, 'Bad id.');
  const ref = db.collection('songs').doc(req.params.id);
  const snap = await ref.get();
  if (!snap.exists) throw new HttpError(404, 'Song not found.');
  const staff = req.profile.role === 'OWNER' || req.profile.role === 'ADMIN';
  if (!staff && snap.data().byUid !== req.uid) throw new HttpError(403, 'You can only remove your own songs.');
  await db.recursiveDelete(ref);
  mediaMeta.delete('songs:' + req.params.id);
  res.json({ ok: true });
}));

// ---------------------------------------------------------------------
// Games - built-in games plus games the team adds (a link or pasted HTML).
// Pasted HTML games run inside a locked-down sandboxed frame.
// ---------------------------------------------------------------------
const SNAKE_HTML = String.raw`<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><style>
html,body{margin:0;height:100%;background:#1e1f22;color:#dbdee1;font-family:system-ui,sans-serif;display:flex;flex-direction:column;align-items:center;justify-content:center}
canvas{background:#2b2d31;border:2px solid #e5333f;border-radius:8px;max-width:94vw;max-height:66vh;touch-action:none}
#hud{margin:8px;font-weight:700}
button{background:#e5333f;color:#fff;border:0;border-radius:8px;padding:9px 16px;font-size:15px;cursor:pointer}
small{color:#949ba4;margin-top:6px}
</style></head><body>
<div id="hud">Score: <span id="sc">0</span> &nbsp; Best: <span id="bs">0</span></div>
<canvas id="c" width="400" height="400"></canvas>
<div style="margin:8px"><button id="go">Start</button></div>
<small>Arrow keys / WASD, or swipe on the board</small>
<script>
(function(){
var c=document.getElementById('c'),x=c.getContext('2d'),N=20,S=20;
var snake=[{x:10,y:10}],dir={x:1,y:0},nd=dir,food={x:5,y:5},score=0,best=0,timer=null,alive=false;
function place(){do{food={x:Math.floor(Math.random()*N),y:Math.floor(Math.random()*N)};}while(snake.some(function(s){return s.x===food.x&&s.y===food.y;}));}
function start(){snake=[{x:10,y:10},{x:9,y:10},{x:8,y:10}];dir={x:1,y:0};nd=dir;score=0;place();alive=true;
 document.getElementById('sc').textContent=0;document.getElementById('go').textContent='Restart';
 clearInterval(timer);timer=setInterval(step,110);draw();}
function step(){dir=nd;var h={x:snake[0].x+dir.x,y:snake[0].y+dir.y};
 if(h.x<0||h.y<0||h.x>=N||h.y>=N||snake.some(function(s){return s.x===h.x&&s.y===h.y;})){
  alive=false;clearInterval(timer);if(score>best){best=score;document.getElementById('bs').textContent=best;}draw();return;}
 snake.unshift(h);
 if(h.x===food.x&&h.y===food.y){score++;document.getElementById('sc').textContent=score;place();}else{snake.pop();}
 draw();}
function draw(){x.fillStyle='#2b2d31';x.fillRect(0,0,400,400);
 x.fillStyle='#f0b232';x.fillRect(food.x*S+3,food.y*S+3,S-6,S-6);
 snake.forEach(function(s,i){x.fillStyle=i?'#e5333f':'#ff6b75';x.fillRect(s.x*S+1,s.y*S+1,S-2,S-2);});
 if(!alive){x.fillStyle='rgba(0,0,0,.6)';x.fillRect(0,0,400,400);x.fillStyle='#fff';x.font='bold 26px system-ui';x.textAlign='center';
  x.fillText(score?('Game over - '+score):'Press Start',200,205);}}
function turn(a,b){if(a===-dir.x&&b===-dir.y)return;nd={x:a,y:b};}
document.addEventListener('keydown',function(e){var k=e.key;
 if(k==='ArrowUp'||k==='w'){turn(0,-1);}else if(k==='ArrowDown'||k==='s'){turn(0,1);}
 else if(k==='ArrowLeft'||k==='a'){turn(-1,0);}else if(k==='ArrowRight'||k==='d'){turn(1,0);}else return;
 e.preventDefault();});
var tx=0,ty=0;
c.addEventListener('touchstart',function(e){tx=e.touches[0].clientX;ty=e.touches[0].clientY;},{passive:true});
c.addEventListener('touchend',function(e){var dx=e.changedTouches[0].clientX-tx,dy=e.changedTouches[0].clientY-ty;
 if(Math.abs(dx)>Math.abs(dy)){turn(dx>0?1:-1,0);}else{turn(0,dy>0?1:-1);}},{passive:true});
document.getElementById('go').onclick=start;
draw();
})();
</script></body></html>`;

const MEMORY_HTML = String.raw`<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><style>
html,body{margin:0;height:100%;background:#1e1f22;color:#dbdee1;font-family:system-ui,sans-serif;display:flex;flex-direction:column;align-items:center;justify-content:center}
#g{display:grid;grid-template-columns:repeat(4,72px);gap:10px;margin:10px}
.cd{width:72px;height:72px;font-size:32px;border-radius:10px;border:2px solid #e5333f;background:#2b2d31;color:#fff;cursor:pointer}
.cd.up{background:#404249}.cd.done{background:#1f5a3a;border-color:#23a55a}
#hud{font-weight:700;margin:6px}#msg{min-height:24px;color:#f0b232;font-weight:700}
button.n{background:#e5333f;color:#fff;border:0;border-radius:8px;padding:9px 16px;font-size:15px;cursor:pointer;margin-top:6px}
</style></head><body>
<div id="hud">Moves: <span id="mv">0</span></div><div id="g"></div><div id="msg"></div><button class="n" id="go">New game</button>
<script>
(function(){
var ems=['🍒','🍋','🔔','💎','⭐','🎲','🎵','🎬'];
var g=document.getElementById('g'),mv=document.getElementById('mv'),msg=document.getElementById('msg');
var first=null,lock=false,moves=0,found=0;
function shuffle(a){for(var i=a.length-1;i>0;i--){var j=Math.floor(Math.random()*(i+1));var t=a[i];a[i]=a[j];a[j]=t;}return a;}
function flip(b){
 if(lock||b.classList.contains('up')||b.classList.contains('done'))return;
 b.classList.add('up');b.textContent=b.dataset.e;
 if(!first){first=b;return;}
 moves++;mv.textContent=moves;
 if(first.dataset.e===b.dataset.e){first.classList.add('done');b.classList.add('done');first=null;found++;
  if(found===8)msg.textContent='You won in '+moves+' moves!';}
 else{lock=true;var a=first;first=null;setTimeout(function(){a.classList.remove('up');b.classList.remove('up');a.textContent='?';b.textContent='?';lock=false;},700);}
}
function start(){g.textContent='';first=null;lock=false;moves=0;found=0;mv.textContent='0';msg.textContent='';
 shuffle(ems.concat(ems)).forEach(function(e){var b=document.createElement('button');b.className='cd';b.dataset.e=e;b.textContent='?';
  b.onclick=function(){flip(b);};g.appendChild(b);});}
document.getElementById('go').onclick=start;start();
})();
</script></body></html>`;

const BUILTIN_GAMES = [
  { id: 'b-snake', title: 'Snake', icon: '🐍', description: 'Eat, grow, and do not hit the walls.', html: SNAKE_HTML },
  { id: 'b-memory', title: 'Memory Match', icon: '🧠', description: 'Find all 8 pairs in as few moves as you can.', html: MEMORY_HTML }
];
const GAME_HTML_MAX = 700000;

app.get('/api/games', requireAuth, wrap(async (req, res) => {
  const snap = await db.collection('games').orderBy('createdAt', 'desc').limit(100).get();
  const custom = snap.docs.map((d) => {
    const g = d.data();
    return { id: d.id, title: g.title, description: g.description || '', icon: g.icon || '🎮', kind: g.kind, url: g.kind === 'link' ? g.url : '', by: g.byName, byUid: g.byUid, builtin: false };
  });
  const builtin = BUILTIN_GAMES.map((g) => ({ id: g.id, title: g.title, description: g.description, icon: g.icon, kind: 'html', url: '', by: 'Gentertainment', byUid: '', builtin: true }));
  res.json({ games: builtin.concat(custom), canPost: canPostMovies(req.profile.role) });
}));

app.get('/api/games/:id/play', requireAuth, wrap(async (req, res) => {
  const id = req.params.id;
  const b = BUILTIN_GAMES.find((g) => g.id === id);
  if (b) return res.json({ kind: 'html', html: b.html });
  if (!isDocId(id)) throw new HttpError(400, 'Bad id.');
  const snap = await db.collection('games').doc(id).get();
  if (!snap.exists) throw new HttpError(404, 'Game not found.');
  const g = snap.data();
  if (g.kind === 'link') return res.json({ kind: 'link', url: g.url });
  res.json({ kind: 'html', html: g.html || '' });
}));

app.post('/api/games', requireAuth, wrap(async (req, res) => {
  if (!canPostMovies(req.profile.role)) throw new HttpError(403, 'Only the owner, admins and authors can add games.');
  const b = req.body || {};
  const title = str(b.title, 60);
  if (!title) throw new HttpError(400, 'Title must be 1-60 characters.');
  const doc = {
    title, description: str(b.description, 300), icon: str(b.icon, 8) || '🎮',
    byUid: req.uid, byName: req.profile.username, createdAt: FieldValue.serverTimestamp()
  };
  if (b.kind === 'link') {
    const u = cleanUrl(b.url, 600);
    if (!u) throw new HttpError(400, 'The game link must start with https://');
    doc.kind = 'link'; doc.url = u.toString();
  } else if (b.kind === 'html') {
    const html = typeof b.html === 'string' ? b.html : '';
    if (html.trim().length < 20) throw new HttpError(400, 'Paste the game HTML code or choose an .html file.');
    if (Buffer.byteLength(html, 'utf8') > GAME_HTML_MAX) throw new HttpError(400, 'Game code must be under 700 KB.');
    doc.kind = 'html'; doc.html = html;
  } else throw new HttpError(400, 'Bad game type.');
  const ref = await db.collection('games').add(doc);
  res.json({ ok: true, id: ref.id });
}));

app.delete('/api/games/:id', requireAuth, wrap(async (req, res) => {
  if (!isDocId(req.params.id)) throw new HttpError(400, 'Bad id.');
  const ref = db.collection('games').doc(req.params.id);
  const snap = await ref.get();
  if (!snap.exists) throw new HttpError(404, 'Game not found.');
  const staff = req.profile.role === 'OWNER' || req.profile.role === 'ADMIN';
  if (!staff && snap.data().byUid !== req.uid) throw new HttpError(403, 'You can only remove your own games.');
  await ref.delete();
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
<title>Gentertainment</title>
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

/* movies upload + bonus */
.mtabs{display:flex;gap:6px;margin-bottom:12px}
.mtabs button{flex:1;border:1px solid var(--line);background:#fff;padding:8px;border-radius:8px;cursor:pointer;font-weight:600;color:var(--muted)}
.mtabs button.on{background:var(--brand-soft);border-color:var(--brand);color:var(--brand)}
.pbar{height:8px;background:#e5e7eb;border-radius:999px;overflow:hidden;margin-bottom:10px}
.pbar div{height:100%;width:0;background:var(--brand);transition:width .2s}
.player{display:flex;align-items:center;justify-content:center;color:#fff;font-size:14px;text-align:center;padding:0}
.bonus{background:var(--gold-bg)!important;color:var(--gold)!important;border-color:#fde7a8!important;font-weight:700}
.bonus:disabled{opacity:.75;cursor:default}
@media(max-width:760px){
  header{overflow-x:auto}
  header .logo{font-size:15px}
  nav,.right{flex:none}
}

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
/* ===== Discord-style dark theme ===== */
:root{color-scheme:dark;--bg:#313338;--panel:#2b2d31;--line:#3f4147;--text:#dbdee1;--muted:#949ba4;--brand:#e5333f;--brand-soft:rgba(229,51,63,.2);--gold:#f0b232;--gold-bg:rgba(240,178,50,.12);--ok:#23a55a;--bad:#f23f43;--deep:#1e1f22;--hover:#35373c;--sel:#404249}
::selection{background:rgba(229,51,63,.45)}
*{scrollbar-width:thin;scrollbar-color:#1a1b1e transparent}
::-webkit-scrollbar{width:10px;height:10px}
::-webkit-scrollbar-thumb{background:#1a1b1e;border-radius:8px;border:2px solid transparent;background-clip:padding-box}
::-webkit-scrollbar-track{background:transparent}

.btn{background:var(--sel);border-color:transparent;color:var(--text);transition:background .12s}
.btn:hover{background:#4e5058}
.btn.primary{background:var(--brand);color:#fff}
.btn.primary:hover{background:#c1272f;filter:none}
.btn.danger{background:transparent;color:#ff7a7c;border-color:rgba(242,63,67,.5)}
.btn.danger:hover{background:var(--bad);color:#fff}
.btn:disabled{opacity:.5}
input,select{background:var(--deep);border-color:transparent;color:var(--text)}
input::placeholder{color:#6d6f78}
input:focus,select:focus{border-color:var(--brand);box-shadow:0 0 0 3px rgba(229,51,63,.25)}
input[type=file]{color:var(--muted)}
input[type=file]::file-selector-button{background:var(--sel);color:var(--text);border:0;border-radius:6px;padding:6px 12px;margin-right:10px;cursor:pointer}

.badge.OWNER{background:rgba(242,63,67,.2);color:#ff8a8c}
.badge.ADMIN{background:rgba(240,130,50,.2);color:#ffb06b}
.badge.AUTHOR{background:rgba(150,110,255,.22);color:#c4a8ff}
.badge.MEMBER{background:rgba(148,155,164,.18);color:#b5bac1}

/* login */
#authView{background:radial-gradient(circle at 18% 12%,rgba(229,51,63,.35),transparent 42%),radial-gradient(circle at 85% 92%,rgba(229,51,63,.2),transparent 40%),#1e1f22}
.auth-card{background:var(--bg);border-color:var(--deep);box-shadow:0 14px 44px rgba(0,0,0,.5)}
.logo{color:#f2f3f5}
.logo span{color:var(--brand)}
.tabs2{background:var(--deep)}
.tabs2 button{color:var(--muted)}
.tabs2 button.on{background:var(--sel);color:#fff;box-shadow:none}
.auth-card label{color:var(--muted);text-transform:uppercase;font-size:11px;font-weight:700;letter-spacing:.04em}

/* top bar pieces */
header{background:var(--panel);border-bottom-color:var(--deep)}
nav button{color:var(--muted)}
nav button:hover{background:var(--hover);color:var(--text)}
nav button.on{background:var(--sel);color:#fff}
.me{color:#f2f3f5}
.coin{border-color:rgba(240,178,50,.35)}
.bonus{background:var(--brand-soft)!important;color:#ffb4ba!important;border-color:transparent!important}
.bonus:hover:not(:disabled){background:rgba(229,51,63,.35)!important}
.pagetitle{display:none}

/* pages */
main{background:var(--bg)}
.page h2{color:#f2f3f5}
.game,.book,.addbox{background:var(--panel);border:1px solid var(--deep)}
.game h3,.addbox h3{color:#f2f3f5}
.stage{background:var(--deep)}
.seg button.on{background:var(--brand-soft);border-color:var(--brand);color:#ffb4ba}
.thumb{background:linear-gradient(135deg,#2b2d31,#1e1f22);border-color:var(--deep);transition:transform .15s,border-color .15s}
.thumb:hover{transform:translateY(-2px);border-color:var(--brand)}
.mt,.book .bt{color:#f2f3f5}
.mtabs button{background:var(--deep);border-color:transparent}
.mtabs button.on{background:var(--brand-soft);border-color:var(--brand);color:#ffb4ba}
.pbar{background:var(--deep)}
.reader{background:var(--deep)}
.modal{background:rgba(0,0,0,.78)}
.modal-card{background:var(--bg);border:1px solid var(--deep)}
.modal-head h3{color:#f2f3f5}
table{border-color:var(--deep)}
th{background:var(--panel)}
th,td{border-bottom-color:var(--deep)}
tbody tr:hover td{background:rgba(255,255,255,.025)}
#toast{background:#111214;border:1px solid var(--deep)}

/* desktop: Discord-style sidebar + top bar */
@media(min-width:761px){
  #appView{display:grid;grid-template-columns:240px 1fr;grid-template-rows:56px 1fr;height:100%}
  header{display:contents}
  header .logo{grid-area:1/1;display:flex;align-items:center;padding:0 18px;background:var(--panel);border-bottom:1px solid var(--deep);box-shadow:0 1px 0 rgba(0,0,0,.18);font-size:19px}
  nav{grid-area:2/1;flex-direction:column;flex:none;gap:2px;padding:14px 8px;background:var(--panel);overflow:auto}
  nav button{text-align:left;text-transform:lowercase;padding:9px 12px;border-radius:6px;font-weight:500}
  nav button::before{content:"# ";opacity:.55}
  .pagetitle{grid-area:1/2;display:flex;align-items:center;height:100%;padding:0 20px;border-bottom:1px solid var(--deep);box-shadow:0 1px 0 rgba(0,0,0,.18);font-weight:700;color:#f2f3f5;text-transform:lowercase;background:var(--bg)}
  .right{grid-area:1/2;justify-self:end;align-self:center;position:relative;z-index:1;padding-right:18px}
  main{grid-area:2/2;min-width:0}
}
/* phones: two-row top bar so the coin balance stays visible */
@media(max-width:760px){
  header{flex-wrap:wrap;height:auto;padding:8px 10px;gap:6px 8px;overflow:visible}
  header .logo{order:1;flex:1;font-size:17px}
  .right{order:2;flex:none;gap:6px}
  .me{display:none}
  nav{order:3;flex:1 1 100%;overflow-x:auto}
  .bonus{padding:7px 10px}
}
/* red rims */
.game,.book,.addbox,.modal-card{border-color:rgba(229,51,63,.4)}
.thumb{border-color:rgba(229,51,63,.35)}
.thumb:hover{border-color:#e5333f;box-shadow:0 0 14px rgba(229,51,63,.35)}
.auth-card{border-color:rgba(229,51,63,.5);box-shadow:0 14px 44px rgba(0,0,0,.5),0 0 28px rgba(229,51,63,.18)}
input,select{border:1px solid rgba(229,51,63,.28)}
input:focus,select:focus{border-color:#e5333f}
.btn{border-color:rgba(229,51,63,.3)}
.btn.primary{border-color:#e5333f}
.coin{border-color:rgba(229,51,63,.5)}
table{border-color:rgba(229,51,63,.4)}
th,td{border-bottom-color:rgba(229,51,63,.18)}
nav button.on{box-shadow:inset 3px 0 0 #e5333f}
header{border-bottom-color:rgba(229,51,63,.55)}
@media(min-width:761px){
  header .logo,.pagetitle{border-bottom:1px solid rgba(229,51,63,.6)}
  header .logo,nav{border-right:1px solid rgba(229,51,63,.45)}
}
/* ===== new sections ===== */
.mprice{font-size:12px;font-weight:700;color:var(--gold)}
.mprice.own{color:var(--ok)}
td.act span{font-size:12px;color:var(--muted)}
textarea{font:inherit;background:var(--deep);color:var(--text);border:1px solid rgba(229,51,63,.28);border-radius:8px;padding:9px 11px;outline:none;width:100%;resize:vertical;min-height:84px;box-sizing:border-box}
textarea:focus{border-color:#e5333f;box-shadow:0 0 0 3px rgba(229,51,63,.25)}
textarea::placeholder{color:#6d6f78}
.addbox textarea{grid-column:1/-1}
.modal-card.wide{max-width:1100px}

/* casino extras */
.feed{display:flex;gap:8px;overflow-x:auto;margin:0 0 16px;padding-bottom:4px;min-height:32px}
.feed .f{flex:none;background:var(--panel);border:1px solid rgba(229,51,63,.3);border-radius:999px;padding:5px 12px;font-size:12.5px;color:var(--muted);white-space:nowrap}
.feed .f b{color:var(--text)}
.feed .f i{color:var(--ok);font-style:normal;font-weight:700}
.stage.big{height:110px;font-size:30px;font-weight:800}
.rball{display:inline-flex;align-items:center;justify-content:center;width:54px;height:54px;border-radius:50%;font-size:22px;font-weight:800;color:#fff}
.rball.red{background:#c1272f}.rball.black{background:#0f0f10;border:2px solid #444}.rball.green{background:#1a8f4d}
canvas.plinko{display:block;margin:6px auto 12px;max-width:100%;background:var(--deep);border-radius:10px}
.bjtable{background:var(--deep);border-radius:10px;padding:10px;margin:6px 0 12px;min-height:170px}
.bjrow{display:flex;gap:6px;align-items:center;flex-wrap:wrap;margin:4px 0 8px;min-height:58px}
.bjlbl{font-size:12px;color:var(--muted)}
.pc{width:40px;height:56px;border-radius:6px;background:#f2f3f5;color:#111;display:flex;align-items:center;justify-content:center;font-weight:800;font-size:15px}
.pc.r{color:#c1272f}
.pc.back{background:repeating-linear-gradient(45deg,#c1272f,#c1272f 5px,#8e1c23 5px,#8e1c23 10px);color:transparent}
.bjbtns{display:flex;gap:6px}
.bjbtns .btn{flex:1;width:auto}

/* music */
.songs{display:flex;flex-direction:column;gap:6px}
.song{display:flex;align-items:center;gap:12px;background:var(--panel);border:1px solid rgba(229,51,63,.3);border-radius:10px;padding:8px 12px}
.song.on{border-color:#e5333f;background:rgba(229,51,63,.1)}
.song .pbtn{flex:none;width:36px;height:36px;border-radius:50%;border:0;background:var(--brand);color:#fff;cursor:pointer;font-size:13px}
.song .sm{flex:1;min-width:0}
.song .st{font-weight:700;color:#f2f3f5;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.song .sa{font-size:12px;color:var(--muted)}
.song .btn{padding:4px 9px;font-size:12px}
#npBar{position:fixed;left:0;right:0;bottom:0;z-index:30;background:var(--panel);border-top:1px solid rgba(229,51,63,.6);padding:8px 14px;display:flex;align-items:center;gap:10px;flex-wrap:wrap}
@media(min-width:761px){#npBar{left:240px}}
#npBar .npt{flex:1 1 150px;min-width:120px;font-weight:700;color:#f2f3f5;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
#npAudio{flex:2 1 200px;min-width:180px;height:36px}
#npYt{width:224px;height:126px;border:0;border-radius:8px;background:#000}
#appView.np-on .page{padding-bottom:180px}

/* games */
.ggrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:14px}
.gcard{background:var(--panel);border:1px solid rgba(229,51,63,.4);border-radius:12px;padding:14px;display:flex;flex-direction:column;gap:6px}
.gcard .gi{font-size:38px}
.gcard .gt{font-weight:700;color:#f2f3f5;word-break:break-word}
.gcard .gd{font-size:13px;color:var(--muted);word-break:break-word}
.gcard .gb{display:flex;gap:6px;margin-top:auto;padding-top:8px}
.gcard .btn{padding:5px 10px;font-size:13px}
.gbox{height:72vh;background:#000;border-radius:10px;overflow:hidden}
.gbox iframe{width:100%;height:100%;border:0;display:block;background:#fff}

/* leaderboard */
table.lb td.rk{width:56px;font-weight:800;color:#f2f3f5}
table.lb tr.mine td{background:rgba(229,51,63,.14)}

/* suggestions */
.sform{display:grid;gap:10px;margin-bottom:20px;max-width:760px}
.sugs{display:flex;flex-direction:column;gap:10px;max-width:760px}
.sug{display:flex;gap:12px;background:var(--panel);border:1px solid rgba(229,51,63,.3);border-radius:10px;padding:12px}
.vote{flex:none;display:flex;flex-direction:column;align-items:center;justify-content:center;min-width:48px;border:1px solid rgba(229,51,63,.35);background:var(--deep);color:var(--muted);border-radius:8px;cursor:pointer;padding:6px;font-weight:700}
.vote.on{background:var(--brand-soft);color:#ffb4ba;border-color:#e5333f}
.sug .sb{flex:1;min-width:0}
.sug .sx{color:#f2f3f5;white-space:pre-wrap;word-break:break-word}
.sug .sm2{font-size:12px;color:var(--muted);margin-top:6px;display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.sug .sm2 select{padding:3px 6px;font-size:12px}
.sug .sm2 .btn{padding:3px 8px;font-size:12px}
.pill{font-size:10px;font-weight:700;padding:2px 8px;border-radius:999px;text-transform:uppercase;letter-spacing:.04em}
.pill.open{background:rgba(148,155,164,.2);color:#b5bac1}
.pill.planned{background:rgba(88,150,255,.2);color:#9cc2ff}
.pill.done{background:rgba(35,165,90,.2);color:#5fd68e}
.pill.rejected{background:rgba(242,63,67,.2);color:#ff8a8c}
</style>
</head>
<body>

<div id="authView">
  <div class="auth-card">
    <div class="logo">G<span>entertainment</span></div>
    <div style="color:var(--muted);margin-top:4px">Watch, read, play and earn G-Coins.</div>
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
    <div class="logo">G<span>entertainment</span></div>
    <nav>
      <button data-tab="movies" class="on" type="button">Movies</button>
      <button data-tab="music" type="button">Music</button>
      <button data-tab="games" type="button">Games</button>
      <button data-tab="casino" type="button">Casino</button>
      <button data-tab="reading" type="button">Reading</button>
      <button data-tab="leaderboard" type="button">Leaderboard</button>
      <button data-tab="suggestions" type="button">Suggestions</button>
      <button data-tab="admin" id="navAdmin" type="button" hidden>Admin</button>
    </nav>
    <div class="pagetitle" id="pageTitle"># movies</div>
    <div class="right">
      <button class="btn bonus" id="bonusBtn" type="button">&#x1F381; Daily +100</button>
      <div class="coin" id="coinPill" title="Your G-Coins"><span>&#x1FA99;</span><span id="coinVal">0</span></div>
      <div class="me"><span class="uname" id="meName"></span><span class="badge MEMBER" id="meBadge">MEMBER</span></div>
      <button class="btn" id="logoutBtn" type="button">Log out</button>
    </div>
  </header>

  <main>
    <section id="tab-casino" class="tab" hidden>
      <div class="page">
        <h2>Casino</h2>
        <p class="sub">Minimum bet 10 G-Coins, no maximum: bet as much as you own. Every roll, spin and card is decided and paid by the server.</p>
        <div class="feed" id="feed"></div>
        <div class="games">

          <div class="game" id="g-coin">
            <h3>Coin Flip</h3>
            <p>Pick a side. Win pays 1.9&times; your bet.</p>
            <div class="seg" id="coinChoice">
              <button class="btn on" data-v="heads" type="button">Heads</button>
              <button class="btn" data-v="tails" type="button">Tails</button>
            </div>
            <div class="stage" id="coinStage">&#x1FA99;</div>
            <div class="row"><input type="number" id="coinBet" value="10" min="10" step="1">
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
            <div class="row"><input type="number" id="diceBet" value="10" min="10" step="1">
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
            <div class="row"><input type="number" id="slotBet" value="10" min="10" step="1">
              <button class="btn chip" data-bet="slotBet" data-act="half" type="button">&frac12;</button>
              <button class="btn chip" data-bet="slotBet" data-act="double" type="button">2&times;</button>
              <button class="btn chip" data-bet="slotBet" data-act="max" type="button">Max</button></div>
            <button class="btn primary" id="slotGo" type="button">Spin</button>
            <div class="result" id="slotRes"></div>
          </div>

          <div class="game" id="g-roulette">
            <h3>Roulette</h3>
            <p>Red, Black, Odd, Even, 1&ndash;18 or 19&ndash;36 pay 2&times;. Green 0 pays 36&times;.</p>
            <div class="row"><select id="rouChoice">
              <option value="red">Red</option><option value="black">Black</option><option value="green">Green (0)</option>
              <option value="odd">Odd</option><option value="even">Even</option>
              <option value="low">1 &ndash; 18</option><option value="high">19 &ndash; 36</option></select></div>
            <div class="stage" id="rouStage"><span class="rball green">0</span></div>
            <div class="row"><input type="number" id="rouBet" value="10" min="10" step="1">
              <button class="btn chip" data-bet="rouBet" data-act="half" type="button">&frac12;</button>
              <button class="btn chip" data-bet="rouBet" data-act="double" type="button">2&times;</button>
              <button class="btn chip" data-bet="rouBet" data-act="max" type="button">Max</button></div>
            <button class="btn primary" id="rouGo" type="button">Spin</button>
            <div class="result" id="rouRes"></div>
          </div>

          <div class="game" id="g-crash">
            <h3>Crash</h3>
            <p>Pick a cash-out multiplier. If the rocket flies past it you win bet &times; target. If it crashes first, you lose.</p>
            <div class="row"><span>Cash out at</span><input type="number" id="crTarget" value="2" min="1.1" max="100" step="0.1"><span>&times;</span></div>
            <div class="stage big" id="crStage">&#x1F680; 1.00&times;</div>
            <div class="row"><input type="number" id="crBet" value="10" min="10" step="1">
              <button class="btn chip" data-bet="crBet" data-act="half" type="button">&frac12;</button>
              <button class="btn chip" data-bet="crBet" data-act="double" type="button">2&times;</button>
              <button class="btn chip" data-bet="crBet" data-act="max" type="button">Max</button></div>
            <button class="btn primary" id="crGo" type="button">Launch</button>
            <div class="result" id="crRes"></div>
          </div>

          <div class="game" id="g-plinko">
            <h3>Plinko</h3>
            <p>Drop the ball and win the multiplier of the slot it lands in. The edges pay the most.</p>
            <canvas class="plinko" id="plCanvas" width="300" height="236"></canvas>
            <div class="row"><input type="number" id="plBet" value="10" min="10" step="1">
              <button class="btn chip" data-bet="plBet" data-act="half" type="button">&frac12;</button>
              <button class="btn chip" data-bet="plBet" data-act="double" type="button">2&times;</button>
              <button class="btn chip" data-bet="plBet" data-act="max" type="button">Max</button></div>
            <button class="btn primary" id="plGo" type="button">Drop</button>
            <div class="result" id="plRes"></div>
          </div>

          <div class="game" id="g-bj">
            <h3>Blackjack</h3>
            <p>Beat the dealer without going over 21. Blackjack pays 3:2. Dealer stands on 17.</p>
            <div class="bjtable">
              <div class="bjlbl" id="bjDL">Dealer</div>
              <div class="bjrow" id="bjDealer"></div>
              <div class="bjlbl" id="bjPL">You</div>
              <div class="bjrow" id="bjPlayer"></div>
            </div>
            <div id="bjBetRow">
              <div class="row"><input type="number" id="bjBet" value="10" min="10" step="1">
                <button class="btn chip" data-bet="bjBet" data-act="half" type="button">&frac12;</button>
                <button class="btn chip" data-bet="bjBet" data-act="double" type="button">2&times;</button>
                <button class="btn chip" data-bet="bjBet" data-act="max" type="button">Max</button></div>
              <button class="btn primary" id="bjDeal" type="button">Deal</button>
            </div>
            <div class="bjbtns" id="bjActs" hidden>
              <button class="btn primary" id="bjHit" type="button">Hit</button>
              <button class="btn" id="bjStand" type="button">Stand</button>
              <button class="btn" id="bjDouble" type="button">Double</button>
            </div>
            <div class="result" id="bjRes"></div>
          </div>


        </div>
      </div>
    </section>

    <section id="tab-movies" class="tab" hidden>
      <div class="page">
        <h2>Movies</h2>
        <p class="sub">Watch together inside Gentertainment. Click a movie to play it.</p>
        <div class="addbox" id="movieAdd" hidden>
          <div class="mtabs">
            <button type="button" class="on" id="mtUp">Upload from device</button>
            <button type="button" id="mtLink">Paste a link</button>
          </div>
          <form id="movieUpForm" autocomplete="off">
            <input id="muT" placeholder="Title (optional, uses file name)" maxlength="80">
            <input id="muF" type="file" accept="video/mp4,video/webm,video/quicktime,.mp4,.m4v,.webm,.mov">
            <input id="muD" class="full" placeholder="Description (optional)" maxlength="500">
            <div class="full">
              <div class="pbar" id="muBar" hidden><div id="muFill"></div></div>
              <button class="btn primary" id="muSubmit" type="submit">Upload video</button>
            </div>
            <div class="note">MP4 or WebM, up to 150 MB each. Videos are kept in your free Firebase database (about 900 MB in total, shared with PDFs). Only upload videos you own or have permission to share.</div>
          </form>
          <form id="movieForm" autocomplete="off" hidden>
            <input id="mvT" placeholder="Title" maxlength="80" required>
            <input id="mvU" placeholder="Video link (YouTube, Vimeo or .mp4/.webm)" maxlength="500" required>
            <input id="mvP" class="full" placeholder="Poster image link (optional)" maxlength="500">
            <input id="mvD" class="full" placeholder="Description (optional)" maxlength="500">
            <div class="full"><button class="btn primary" id="mvSubmit" type="submit">Add movie</button></div>
            <div class="note">Links must start with https://</div>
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

    <section id="tab-music" class="tab" hidden>
      <div class="page">
        <h2>Music</h2>
        <p class="sub">Upload MP3s or add YouTube links. Music keeps playing while you browse other tabs.</p>
        <div class="addbox" id="songAdd" hidden>
          <div class="mtabs">
            <button type="button" class="on" id="stUp">Upload MP3</button>
            <button type="button" id="stLink">YouTube / link</button>
          </div>
          <form id="songUpForm" autocomplete="off">
            <input id="spT" placeholder="Song title (optional, uses file name)" maxlength="80">
            <input id="spA" placeholder="Artist (optional)" maxlength="80">
            <input id="spF" class="full" type="file" accept="audio/mpeg,audio/mp4,audio/ogg,audio/wav,.mp3,.m4a,.ogg,.wav">
            <div class="full">
              <div class="pbar" id="spBar" hidden><div id="spFill"></div></div>
              <button class="btn primary" id="spSubmit" type="submit">Upload song</button>
            </div>
            <div class="note">MP3, M4A, OGG or WAV, up to 25 MB each. Stored in your free Firebase database (shared with movies and PDFs). Only upload music you have permission to share.</div>
          </form>
          <form id="songLinkForm" autocomplete="off" hidden>
            <input id="slT" placeholder="Song title" maxlength="80" required>
            <input id="slA" placeholder="Artist (optional)" maxlength="80">
            <input id="slU" class="full" placeholder="YouTube link, or direct .mp3 link" maxlength="500" required>
            <div class="full"><button class="btn primary" id="slSubmit" type="submit">Add song</button></div>
            <div class="note">Links must start with https://</div>
          </form>
        </div>
        <div class="songs" id="songList"></div>
        <div class="empty" id="songEmpty" hidden>No songs yet.</div>
      </div>
    </section>

    <section id="tab-games" class="tab" hidden>
      <div class="page">
        <h2>Games</h2>
        <p class="sub">Play right here. Owners, admins and authors can add more games.</p>
        <div class="addbox" id="gameAdd" hidden>
          <div class="mtabs">
            <button type="button" class="on" id="gtHtml">Paste code / .html file</button>
            <button type="button" id="gtLink">Game link</button>
          </div>
          <form id="gameHtmlForm" autocomplete="off">
            <input id="ghT" placeholder="Game title" maxlength="60" required>
            <input id="ghI" placeholder="Icon emoji (optional)" maxlength="8">
            <input id="ghD" class="full" placeholder="Description (optional)" maxlength="300">
            <input id="ghF" class="full" type="file" accept=".html,.htm,text/html">
            <textarea id="ghC" placeholder="...or paste the full game HTML code here"></textarea>
            <div class="full"><button class="btn primary" id="ghSubmit" type="submit">Add game</button></div>
            <div class="note">One single HTML file (with its CSS and JavaScript inside), under 700 KB. It runs in a locked sandbox: it cannot see accounts or coins.</div>
          </form>
          <form id="gameLinkForm" autocomplete="off" hidden>
            <input id="glT" placeholder="Game title" maxlength="60" required>
            <input id="glI" placeholder="Icon emoji (optional)" maxlength="8">
            <input id="glU" class="full" placeholder="Game link (https://...)" maxlength="600" required>
            <input id="glD" class="full" placeholder="Description (optional)" maxlength="300">
            <div class="full"><button class="btn primary" id="glSubmit" type="submit">Add game</button></div>
            <div class="note">Some sites refuse to be shown inside another site. If a game stays blank, use "Open in new tab".</div>
          </form>
        </div>
        <div class="ggrid" id="gameGrid"></div>
      </div>
    </section>

    <section id="tab-leaderboard" class="tab" hidden>
      <div class="page">
        <h2>Leaderboard</h2>
        <p class="sub">The richest players on Gentertainment. Claim your daily bonus every day to build a streak.</p>
        <div class="tablewrap">
          <table class="lb">
            <thead><tr><th>#</th><th>Player</th><th>G-Coins</th><th>Streak</th></tr></thead>
            <tbody id="lbRows"></tbody>
          </table>
        </div>
        <div class="toolbar" style="margin-top:12px"><button class="btn" id="lbRefresh" type="button">Refresh</button></div>
      </div>
    </section>

    <section id="tab-suggestions" class="tab" hidden>
      <div class="page">
        <h2>Suggestions</h2>
        <p class="sub">Got an idea for Gentertainment? Post it here and upvote the ones you like.</p>
        <form class="sform" id="sugForm" autocomplete="off">
          <textarea id="sugT" maxlength="500" placeholder="Your suggestion (movie requests, new games, features...)" required></textarea>
          <div><button class="btn primary" id="sugSubmit" type="submit">Send suggestion</button></div>
        </form>
        <div class="sugs" id="sugList"></div>
        <div class="empty" id="sugEmpty" hidden>No suggestions yet. Be the first!</div>
      </div>
    </section>

    <section id="tab-admin" class="tab" hidden>
      <div class="page">
        <h2>Admin Dashboard</h2>
        <p class="sub">Search users, give or take G-Coins (admins can adjust other admins, never the owner), ban or unban. Banned users cannot log in, chat or gamble.</p>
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
        <h3 style="margin:28px 0 6px;color:#f2f3f5">Movie prices</h3>
        <p class="sub">Set how many G-Coins a movie costs. Members pay once and keep access. Owner, admins and the uploader always watch free. 0 = free for everyone.</p>
        <div class="tablewrap">
          <table>
            <thead><tr><th>Movie</th><th>Price</th></tr></thead>
            <tbody id="priceRows"></tbody>
          </table>
        </div>
        <div class="empty" id="priceEmpty" hidden>No movies yet.</div>
      </div>
    </section>
  </main>
  <div id="npBar" hidden>
    <div class="npt" id="npTitle">Nothing playing</div>
    <button class="btn" id="npPrev" type="button">&#9198;</button>
    <audio id="npAudio" controls preload="none"></audio>
    <iframe id="npYt" title="YouTube player" allow="autoplay; encrypted-media; picture-in-picture" referrerpolicy="strict-origin-when-cross-origin" hidden></iframe>
    <button class="btn" id="npNext" type="button">&#9197;</button>
    <button class="btn danger" id="npClose" type="button">Stop</button>
  </div>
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

<div class="modal" id="gameModal" hidden>
  <div class="modal-card wide">
    <div class="modal-head"><h3 id="gmTitle"></h3>
      <div style="display:flex;gap:8px"><a class="btn" id="gmOpen" target="_blank" rel="noopener noreferrer" hidden>Open in new tab</a><button class="btn" id="gmClose" type="button">Close</button></div></div>
    <div class="gbox" id="gmBox"></div>
    <div class="mdesc" id="gmDesc"></div>
  </div>
</div>

<div id="toast"></div>

<script type="module">
import { initializeApp } from "https://www.gstatic.com/firebasejs/10.12.2/firebase-app.js";
import { getAuth, signInWithEmailAndPassword, signOut, onAuthStateChanged } from "https://www.gstatic.com/firebasejs/10.12.2/firebase-auth.js";

const firebaseConfig = /*CONFIG*/null;
const EMAIL_DOMAIN = "/*DOMAIN*/";
const app = initializeApp(firebaseConfig);
const auth = getAuth(app);

const $ = (id) => document.getElementById(id);
function deviceId(){
  const ok = /^[a-f0-9]{32}$/;
  let id = "";
  try { id = localStorage.getItem("gdev") || ""; } catch (e) {}
  if (!ok.test(id)) { const m = document.cookie.match(/(?:^|; )gdev=([a-f0-9]{32})/); id = m ? m[1] : ""; }
  if (!ok.test(id)) { const a = new Uint8Array(16); crypto.getRandomValues(a); id = Array.from(a, function(x){ return x.toString(16).padStart(2, "0"); }).join(""); }
  try { localStorage.setItem("gdev", id); } catch (e) {}
  document.cookie = "gdev=" + id + "; max-age=315360000; path=/; SameSite=Lax";
  return id;
}
const DEVICE = deviceId();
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
function fmt(n){ n = Number(n); return Math.abs(n) >= 1e18 ? n.toExponential(2).replace("e+", "e") : n.toLocaleString(); }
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
    headers: { "Content-Type": "application/json", "Authorization": "Bearer " + token, "X-Device": DEVICE },
    body: body ? JSON.stringify(body) : undefined
  });
  let data = {};
  try { data = await r.json(); } catch (e) {}
  if (!r.ok) {
    if (data.banned) { await forceLogout("You are banned from Gentertainment."); }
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
      const r = await fetch("/api/register", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username: username, password: password, device: DEVICE }) });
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
  closeGame();
  stopPlayer();
  state.me = null;
}

onAuthStateChanged(auth, async function(user){
  if (!user) { stopSession(); showAuth(); return; }
  try {
    const me = await api("/api/me");
    state.me = me;
    $("meName").textContent = me.username;
    applyRole();
    setCoins(me.coins);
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
  showTab("movies");
  refreshMe();
  state.timers.push(setInterval(function(){ if (!document.hidden) refreshMe(); }, 60000));
}

/* ---------- Tabs ---------- */
function showTab(name){
  ["movies", "music", "games", "casino", "reading", "leaderboard", "suggestions", "admin"].forEach(function(t){ $("tab-" + t).hidden = t !== name; });
  $("pageTitle").textContent = "# " + name;
  document.querySelectorAll("nav button").forEach(function(b){ b.classList.toggle("on", b.dataset.tab === name); });
  if (name === "admin") loadAdmin();
  if (name === "movies") loadMovies();
  if (name === "reading") loadBooks();
  if (name === "music") loadSongs();
  if (name === "games") loadGames();
  if (name === "leaderboard") loadBoard();
  if (name === "suggestions") loadSugs();
  if (name === "casino") { loadFeed(); bjResume(); }
}
document.querySelectorAll("nav button").forEach(function(b){ b.onclick = function(){ showTab(b.dataset.tab); }; });

/* ---------- Coins and daily bonus ---------- */
let bonusAt = 0, bonusAmt = 100, streakNow = 0;
let coinsRaw = 0;
function setCoins(n){
  if (typeof n !== "number") return;
  coinsRaw = n;
  const t = fmt(n);
  if ($("coinVal").textContent !== t) {
    $("coinVal").textContent = t;
    const pill = $("coinPill"); pill.classList.add("bump");
    setTimeout(function(){ pill.classList.remove("bump"); }, 220);
  }
}
function renderBonus(){
  const b = $("bonusBtn");
  const left = bonusAt - Date.now();
  const fire = streakNow > 0 ? " · \u{1F525}" + streakNow : "";
  b.title = "Claim every day to build a streak: +25 more each day, up to +250.";
  if (left <= 0) { b.disabled = false; b.textContent = "\u{1F381} Daily +" + bonusAmt + fire; }
  else {
    b.disabled = true;
    b.textContent = "\u{1F381} " + Math.floor(left / 3600000) + "h " + Math.floor((left % 3600000) / 60000) + "m" + fire;
  }
}
setInterval(renderBonus, 30000);
async function refreshMe(){
  if (!state.me) return;
  try {
    const me = await api("/api/me");
    setCoins(me.coins);
    bonusAt = me.nextBonusAt || 0;
    bonusAmt = me.bonusAmount || 100;
    streakNow = me.streak || 0;
    renderBonus();
    if (state.me && me.role !== state.me.role) {
      state.me.role = me.role; applyRole();
      if (!isStaff() && !$("tab-admin").hidden) showTab("movies");
    }
  } catch (e) { /* ignore, try again later */ }
}
$("bonusBtn").onclick = async function(){
  $("bonusBtn").disabled = true;
  try {
    const d = await api("/api/bonus", "POST", {});
    setCoins(d.coins); bonusAt = d.nextAt; bonusAmt = d.nextAmount; streakNow = d.streak; renderBonus();
    toast("+" + d.amount + " G-Coins!  \u{1F525} " + d.streak + "-day streak");
  } catch (e) { toast(e.message); refreshMe(); }
};

/* ---------- Casino ---------- */
function readBet(id){
  const v = Number($(id).value);
  if (!Number.isInteger(v) || v < 10) { toast("Bet must be a whole number of at least 10."); return null; }
  return v;
}
document.querySelectorAll("[data-bet]").forEach(function(b){
  b.onclick = function(){
    const i = $(b.dataset.bet);
    let v = Number(i.value) || 10;
    if (b.dataset.act === "half") v = Math.max(10, Math.floor(v / 2));
    if (b.dataset.act === "double") v = v * 2;
    if (b.dataset.act === "max") v = Math.max(10, Math.floor(coinsRaw) || 10);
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
    await finish(d);
    if (d && typeof d.coins === "number") setCoins(d.coins);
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

/* ---------- Casino: more games ---------- */
const GAME_NAMES = { coinflip: "Coin Flip", dice: "Dice", slots: "Slots", roulette: "Roulette", crash: "Crash", plinko: "Plinko", blackjack: "Blackjack" };
async function loadFeed(){
  try {
    const d = await api("/api/casino/feed");
    const f = $("feed"); f.textContent = "";
    if (!d.rows.length) { f.appendChild(el("div", "f", "No big wins yet. Be the first!")); return; }
    d.rows.forEach(function(r){
      const c = el("div", "f");
      c.appendChild(el("b", "", r.username));
      c.appendChild(document.createTextNode(" won "));
      c.appendChild(el("i", "", "+" + fmt(r.net)));
      c.appendChild(document.createTextNode(" on " + (GAME_NAMES[r.game] || r.game)));
      f.appendChild(c);
    });
  } catch (e) { /* ignore */ }
}

$("rouGo").onclick = function(){
  const bet = readBet("rouBet"); if (bet === null) return;
  play("rouGo", "roulette", { bet: bet, choice: $("rouChoice").value }, "rouRes", async function(){
    const s = $("rouStage"); s.textContent = "";
    const b = el("span", "rball black", "?"); s.appendChild(b);
    for (let i = 0; i < 12; i++) { b.textContent = String(Math.floor(Math.random() * 37)); await delay(90); }
  }, function(d){
    const s = $("rouStage"); s.textContent = "";
    s.appendChild(el("span", "rball " + d.outcome.color, String(d.outcome.number)));
    showResult("rouRes", d.net, netText(d));
  });
};

$("crGo").onclick = function(){
  const bet = readBet("crBet"); if (bet === null) return;
  const target = Number($("crTarget").value);
  if (!(target >= 1.1 && target <= 100)) { toast("Cash-out must be from 1.10 to 100."); return; }
  const st = $("crStage");
  play("crGo", "crash", { bet: bet, target: target }, "crRes", async function(){
    st.textContent = "\u{1F680} 1.00×"; await delay(450);
  }, async function(d){
    const o = d.outcome;
    const end = o.win ? o.target : o.crash;
    const steps = 22;
    for (let i = 1; i <= steps; i++) {
      const v = 1 + (end - 1) * Math.pow(i / steps, 2);
      st.textContent = "\u{1F680} " + v.toFixed(2) + "×"; await delay(45);
    }
    st.textContent = o.win ? ("✅ Cashed out at " + o.target.toFixed(2) + "×") : ("\u{1F4A5} Crashed at " + o.crash.toFixed(2) + "×");
    showResult("crRes", d.net, netText(d) + (o.win ? " (it crashed at " + o.crash.toFixed(2) + "×)" : ""));
  });
};

/* Plinko board */
const PL = { cx: 150, gap: 15, top: 22, rowH: 20, rows: 8, mults: [5.6, 2.1, 1.1, 1, 0.4, 1, 1.1, 2.1, 5.6] };
function plDraw(ball, hit){
  const c = $("plCanvas"), x = c.getContext("2d");
  x.clearRect(0, 0, c.width, c.height);
  x.fillStyle = "#6b6e76";
  for (let k = 0; k < PL.rows; k++) {
    for (let j = 0; j <= k; j++) {
      x.beginPath(); x.arc(PL.cx + (2 * j - k) * PL.gap, PL.top + k * PL.rowH + 8, 2.6, 0, 6.3); x.fill();
    }
  }
  const y0 = PL.top + PL.rows * PL.rowH + 10;
  x.font = "bold 11px system-ui"; x.textAlign = "center";
  for (let s = 0; s <= PL.rows; s++) {
    const sx = PL.cx + (2 * s - PL.rows) * PL.gap;
    const m = PL.mults[s];
    x.fillStyle = hit === s ? "#e5333f" : (m >= 2 ? "rgba(229,51,63,.35)" : (m >= 1 ? "#3a3c42" : "#2b2d31"));
    x.fillRect(sx - 13, y0, 26, 22);
    x.fillStyle = "#fff"; x.fillText(m + "×", sx, y0 + 15);
  }
  if (ball) { x.fillStyle = "#f0b232"; x.beginPath(); x.arc(ball.x, ball.y, 6, 0, 6.3); x.fill(); }
}
plDraw(null, -1);
$("plGo").onclick = function(){
  const bet = readBet("plBet"); if (bet === null) return;
  play("plGo", "plinko", { bet: bet }, "plRes", async function(){ plDraw(null, -1); await delay(200); }, async function(d){
    const path = d.outcome.path;
    let pos = 0;
    let px = PL.cx, py = 6;
    for (let k = 0; k < path.length; k++) {
      pos += path[k];
      const nx = PL.cx + (2 * pos - (k + 1)) * PL.gap;
      const ny = PL.top + (k + 1) * PL.rowH - 2;
      for (let f = 1; f <= 5; f++) {
        plDraw({ x: px + (nx - px) * f / 5, y: py + (ny - py) * f / 5 }, -1); await delay(18);
      }
      px = nx; py = ny;
    }
    plDraw({ x: px, y: PL.top + PL.rows * PL.rowH + 4 }, d.outcome.slot);
    showResult("plRes", d.net, d.outcome.mult + "× — " + netText(d));
  });
};

/* Blackjack */
const RANKS = ["A", "2", "3", "4", "5", "6", "7", "8", "9", "10", "J", "Q", "K"];
const SUITS = ["♠", "♥", "♦", "♣"];
function pcard(c, back){
  const d = el("div", "pc" + (back ? " back" : ""), "");
  if (!back) {
    const s = Math.floor(c / 13);
    d.textContent = RANKS[c % 13] + SUITS[s];
    if (s === 1 || s === 2) d.classList.add("r");
  } else d.textContent = "?";
  return d;
}
function bjRender(h){
  const dl = $("bjDealer"), pl = $("bjPlayer");
  dl.textContent = ""; pl.textContent = "";
  if (!h) {
    $("bjDL").textContent = "Dealer"; $("bjPL").textContent = "You";
    $("bjBetRow").hidden = false; $("bjActs").hidden = true;
    return;
  }
  h.dealer.forEach(function(c){ dl.appendChild(pcard(c, false)); });
  if (!h.done) dl.appendChild(pcard(0, true));
  h.player.forEach(function(c){ pl.appendChild(pcard(c, false)); });
  $("bjDL").textContent = "Dealer" + (h.done && h.dv !== null ? " (" + h.dv + ")" : "");
  $("bjPL").textContent = "You (" + h.pv + ")  ·  bet " + fmt(h.bet);
  $("bjBetRow").hidden = !h.done;
  $("bjActs").hidden = h.done;
  $("bjDouble").disabled = h.player.length !== 2;
}
async function bjCall(action, body){
  ["bjDeal", "bjHit", "bjStand", "bjDouble"].forEach(function(i){ $(i).disabled = true; });
  try {
    const d = await api("/api/blackjack/" + action, "POST", body || {});
    bjRender(d.hand);
    if (d.hand.done) {
      const net = d.hand.payout - d.hand.bet;
      const names = { blackjack: "Blackjack!", win: "You win!", push: "Push.", lose: "Dealer wins.", bust: "Bust!" };
      let t = names[d.hand.result] || "";
      t += net > 0 ? " +" + fmt(net) + " G-Coins" : (net < 0 ? " −" + fmt(-net) + " G-Coins" : " Bet returned.");
      showResult("bjRes", net, t);
      loadFeed();
    } else $("bjRes").textContent = "";
    setCoins(d.coins);
  } catch (e) { toast(e.message); }
  finally { ["bjDeal", "bjHit", "bjStand", "bjDouble"].forEach(function(i){ $(i).disabled = false; }); if ($("bjActs").hidden === false) $("bjDouble").disabled = $("bjPlayer").children.length !== 2; }
}
$("bjDeal").onclick = function(){ const bet = readBet("bjBet"); if (bet === null) return; $("bjRes").textContent = ""; bjCall("deal", { bet: bet }); };
$("bjHit").onclick = function(){ bjCall("hit"); };
$("bjStand").onclick = function(){ bjCall("stand"); };
$("bjDouble").onclick = function(){ bjCall("double"); };
async function bjResume(){
  try { const d = await api("/api/blackjack"); if (d.hand) bjRender(d.hand); } catch (e) { /* ignore */ }
}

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
    card.appendChild(el("div", "mby", "Added by " + m.by + (m.size ? " \u00B7 " + fmtSize(m.size) : "")));
    if (m.price > 0) card.appendChild(el("div", "mprice" + (m.owned ? " own" : ""), (m.owned ? "\u2705 Unlocked \u00B7 " : "\u{1F512} ") + "\u{1FA99} " + fmt(m.price)));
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
async function openMovie(m){
  if (m.price > 0 && !m.owned) {
    if (!confirm("Unlock \"" + m.title + "\" for " + fmt(m.price) + " G-Coins? You keep access forever.")) return;
    try {
      const d = await api("/api/movies/" + m.id + "/buy", "POST", {});
      setCoins(d.coins); toast("Unlocked!");
      await loadMovies();
      m = moviesCache.find(function(x){ return x.id === m.id; }) || m;
    } catch (e) { toast(e.message); return; }
  }
  $("mvTitle").textContent = m.title;
  $("mvDesc").textContent = m.description || "";
  const box = $("mvPlayer"); box.textContent = "";
  $("movieModal").hidden = false;
  if (m.kind === "upload") {
    box.textContent = "Loading...";
    try {
      const d = await api("/api/movies/" + m.id + "/play", "POST", {});
      if ($("movieModal").hidden) return;
      const v = document.createElement("video");
      v.controls = true; v.autoplay = true; v.playsInline = true; v.preload = "metadata";
      v.onerror = function(){ box.textContent = "This video could not be played. Try an MP4 (H.264) file."; };
      v.src = d.url;
      box.textContent = ""; box.appendChild(v);
    } catch (e) { closeMovie(); toast(e.message); }
    return;
  }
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

/* ---------- Movie upload ---------- */
function setMovieMode(m){
  $("mtUp").classList.toggle("on", m === "up");
  $("mtLink").classList.toggle("on", m === "link");
  $("movieUpForm").hidden = m !== "up";
  $("movieForm").hidden = m !== "link";
}
$("mtUp").onclick = function(){ setMovieMode("up"); };
$("mtLink").onclick = function(){ setMovieMode("link"); };

function grabPoster(file){
  return new Promise(function(resolve){
    let done = false;
    const url = URL.createObjectURL(file);
    const v = document.createElement("video");
    function finish(val){ if (done) return; done = true; URL.revokeObjectURL(url); resolve(val); }
    v.muted = true; v.preload = "metadata"; v.playsInline = true;
    v.onloadedmetadata = function(){ try { v.currentTime = Math.min(1, (v.duration || 2) / 2); } catch (e) { finish(""); } };
    v.onseeked = function(){
      try {
        const c = document.createElement("canvas"); c.width = 240; c.height = 150;
        const x = c.getContext("2d");
        const s = Math.max(240 / v.videoWidth, 150 / v.videoHeight);
        const w = v.videoWidth * s, h = v.videoHeight * s;
        x.drawImage(v, (240 - w) / 2, (150 - h) / 2, w, h);
        const u = c.toDataURL("image/jpeg", 0.6);
        finish(u.length < 60000 ? u : "");
      } catch (e) { finish(""); }
    };
    v.onerror = function(){ finish(""); };
    setTimeout(function(){ finish(""); }, 8000);
    v.src = url;
  });
}

$("movieUpForm").addEventListener("submit", async function(ev){
  ev.preventDefault();
  const f = $("muF").files[0];
  if (!f) { toast("Choose a video first."); return; }
  const ext = (f.name.split(".").pop() || "").toLowerCase();
  if (["mp4", "m4v", "webm", "mov"].indexOf(ext) < 0) { toast("Use an MP4 or WebM video."); return; }
  if (f.size > 150 * 1024 * 1024) { toast("Video must be 150 MB or smaller."); return; }
  const btn = $("muSubmit");
  btn.disabled = true; $("muBar").hidden = false; $("muFill").style.width = "0%";
  try {
    btn.textContent = "Preparing...";
    const poster = await grabPoster(f);
    const title = $("muT").value.trim() || f.name.replace(/\.[^.]+$/, "").slice(0, 80);
    const init = await api("/api/movies/upload/start", "POST", { title: title, description: $("muD").value, size: f.size, ext: ext, posterData: poster });
    for (let i = 0; i < init.total; i++) {
      const data = await sliceB64(f.slice(i * init.chunk, (i + 1) * init.chunk));
      let tries = 0;
      for (;;) {
        try { await api("/api/movies/" + init.id + "/chunk", "POST", { i: i, data: data }); break; }
        catch (e) { tries++; if (tries >= 3) throw e; await delay(800 * tries); }
      }
      const pct = Math.round(((i + 1) / init.total) * 100);
      $("muFill").style.width = pct + "%";
      btn.textContent = "Uploading " + pct + "%";
    }
    btn.textContent = "Finishing...";
    await api("/api/movies/" + init.id + "/finish", "POST", {});
    $("movieUpForm").reset(); toast("Video uploaded"); loadMovies();
  } catch (e) { toast(e.message); }
  finally { btn.disabled = false; btn.textContent = "Upload video"; $("muBar").hidden = true; }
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

/* ---------- Music ---------- */
let songs = [], playingId = null, songIdx = -1;
function setSongMode(m){
  $("stUp").classList.toggle("on", m === "up");
  $("stLink").classList.toggle("on", m === "link");
  $("songUpForm").hidden = m !== "up";
  $("songLinkForm").hidden = m !== "link";
}
$("stUp").onclick = function(){ setSongMode("up"); };
$("stLink").onclick = function(){ setSongMode("link"); };

async function loadSongs(){
  try {
    const d = await api("/api/songs");
    songs = d.songs;
    songIdx = songs.findIndex(function(s){ return s.id === playingId; });
    $("songAdd").hidden = !d.canPost;
    renderSongs();
  } catch (e) { toast(e.message); }
}
function renderSongs(){
  const list = $("songList"); list.textContent = "";
  $("songEmpty").hidden = songs.length > 0;
  songs.forEach(function(s, i){
    const row = el("div", "song" + (s.id === playingId ? " on" : ""));
    const pb = el("button", "pbtn", s.id === playingId ? "♫" : "▶"); pb.type = "button";
    pb.onclick = function(){ playTrack(i); };
    row.appendChild(pb);
    const m = el("div", "sm");
    m.appendChild(el("div", "st", s.title));
    m.appendChild(el("div", "sa", (s.artist ? s.artist + " · " : "") + (s.kind === "youtube" ? "YouTube" : (s.size ? fmtSize(s.size) : "Link")) + " · added by " + s.by));
    row.appendChild(m);
    if (isStaff() || s.byUid === state.me.uid) {
      const del = el("button", "btn danger", "Remove"); del.type = "button";
      del.onclick = async function(){
        if (!confirm("Remove \"" + s.title + "\"?")) return;
        try { if (s.id === playingId) stopPlayer(); await api("/api/songs/" + s.id, "DELETE"); toast("Removed"); loadSongs(); }
        catch (e) { toast(e.message); }
      };
      row.appendChild(del);
    }
    list.appendChild(row);
  });
}
async function playTrack(i){
  const s = songs[i]; if (!s) return;
  songIdx = i; playingId = s.id;
  $("npBar").hidden = false; $("appView").classList.add("np-on");
  $("npTitle").textContent = s.title + (s.artist ? " — " + s.artist : "");
  const a = $("npAudio"), yt = $("npYt");
  if (s.kind === "youtube") {
    a.pause(); a.removeAttribute("src"); a.hidden = true;
    yt.hidden = false; yt.src = s.src + "?autoplay=1&rel=0";
  } else {
    yt.hidden = true; yt.src = "about:blank"; a.hidden = false;
    try {
      let url = s.src;
      if (s.kind === "upload") { const d = await api("/api/songs/" + s.id + "/play", "POST", {}); url = d.url; }
      if (playingId !== s.id) return;
      a.src = url;
      const p = a.play(); if (p && p.catch) p.catch(function(){});
    } catch (e) { toast(e.message); }
  }
  renderSongs();
}
function stopPlayer(){
  const a = $("npAudio"), yt = $("npYt");
  try { a.pause(); a.removeAttribute("src"); a.load(); } catch (e) {}
  yt.src = "about:blank";
  $("npBar").hidden = true; $("appView").classList.remove("np-on");
  playingId = null; songIdx = -1;
  renderSongs();
}
function stepTrack(d){ if (songs.length) playTrack((songIdx + d + songs.length) % songs.length); }
$("npNext").onclick = function(){ stepTrack(1); };
$("npPrev").onclick = function(){ stepTrack(-1); };
$("npClose").onclick = stopPlayer;
$("npAudio").addEventListener("ended", function(){ stepTrack(1); });
$("npAudio").addEventListener("error", function(){ if ($("npAudio").getAttribute("src")) toast("This song could not be played."); });

$("songLinkForm").addEventListener("submit", async function(ev){
  ev.preventDefault();
  const btn = $("slSubmit"); btn.disabled = true;
  try {
    await api("/api/songs", "POST", { title: $("slT").value, artist: $("slA").value, url: $("slU").value });
    $("songLinkForm").reset(); toast("Song added"); loadSongs();
  } catch (e) { toast(e.message); }
  finally { btn.disabled = false; }
});
$("songUpForm").addEventListener("submit", async function(ev){
  ev.preventDefault();
  const f = $("spF").files[0];
  if (!f) { toast("Choose an audio file first."); return; }
  const ext = (f.name.split(".").pop() || "").toLowerCase();
  if (["mp3", "m4a", "ogg", "wav"].indexOf(ext) < 0) { toast("Use an MP3, M4A, OGG or WAV file."); return; }
  if (f.size > 25 * 1024 * 1024) { toast("Song must be 25 MB or smaller."); return; }
  const btn = $("spSubmit");
  btn.disabled = true; $("spBar").hidden = false; $("spFill").style.width = "0%";
  try {
    const title = $("spT").value.trim() || f.name.replace(/\.[^.]+$/, "").slice(0, 80);
    const init = await api("/api/songs/upload/start", "POST", { title: title, artist: $("spA").value, size: f.size, ext: ext });
    for (let i = 0; i < init.total; i++) {
      const data = await sliceB64(f.slice(i * init.chunk, (i + 1) * init.chunk));
      let tries = 0;
      for (;;) {
        try { await api("/api/songs/" + init.id + "/chunk", "POST", { i: i, data: data }); break; }
        catch (e) { tries++; if (tries >= 3) throw e; await delay(800 * tries); }
      }
      const pct = Math.round(((i + 1) / init.total) * 100);
      $("spFill").style.width = pct + "%"; btn.textContent = "Uploading " + pct + "%";
    }
    btn.textContent = "Finishing...";
    await api("/api/songs/" + init.id + "/finish", "POST", {});
    $("songUpForm").reset(); toast("Song uploaded"); loadSongs();
  } catch (e) { toast(e.message); }
  finally { btn.disabled = false; btn.textContent = "Upload song"; $("spBar").hidden = true; }
});

/* ---------- Games ---------- */
let gamesCache = [];
function setGameMode(m){
  $("gtHtml").classList.toggle("on", m === "html");
  $("gtLink").classList.toggle("on", m === "link");
  $("gameHtmlForm").hidden = m !== "html";
  $("gameLinkForm").hidden = m !== "link";
}
$("gtHtml").onclick = function(){ setGameMode("html"); };
$("gtLink").onclick = function(){ setGameMode("link"); };
async function loadGames(){
  try {
    const d = await api("/api/games");
    gamesCache = d.games;
    $("gameAdd").hidden = !d.canPost;
    renderGames();
  } catch (e) { toast(e.message); }
}
function renderGames(){
  const grid = $("gameGrid"); grid.textContent = "";
  gamesCache.forEach(function(g){
    const c = el("div", "gcard");
    c.appendChild(el("div", "gi", g.icon));
    c.appendChild(el("div", "gt", g.title));
    if (g.description) c.appendChild(el("div", "gd", g.description));
    c.appendChild(el("div", "gd", "Added by " + g.by));
    const row = el("div", "gb");
    const play = el("button", "btn primary", "Play"); play.type = "button";
    play.onclick = function(){ openGame(g); };
    row.appendChild(play);
    if (!g.builtin && (isStaff() || g.byUid === state.me.uid)) {
      const del = el("button", "btn danger", "Remove"); del.type = "button";
      del.onclick = async function(){
        if (!confirm("Remove \"" + g.title + "\"?")) return;
        try { await api("/api/games/" + g.id, "DELETE"); toast("Removed"); loadGames(); }
        catch (e) { toast(e.message); }
      };
      row.appendChild(del);
    }
    c.appendChild(row);
    grid.appendChild(c);
  });
}
async function openGame(g){
  $("gmTitle").textContent = g.title;
  $("gmDesc").textContent = g.description || "";
  const box = $("gmBox"); box.textContent = "";
  $("gmOpen").hidden = true;
  $("gameModal").hidden = false;
  try {
    const d = await api("/api/games/" + g.id + "/play");
    if ($("gameModal").hidden) return;
    const f = document.createElement("iframe");
    f.allowFullscreen = true; f.allow = "fullscreen; gamepad";
    if (d.kind === "link") {
      f.setAttribute("sandbox", "allow-scripts allow-same-origin allow-popups allow-forms allow-pointer-lock");
      f.referrerPolicy = "no-referrer";
      f.src = d.url;
      $("gmOpen").href = d.url; $("gmOpen").hidden = false;
    } else {
      f.setAttribute("sandbox", "allow-scripts allow-pointer-lock");
      f.srcdoc = d.html;
    }
    box.appendChild(f);
    f.onload = function(){ try { f.focus(); } catch (e) {} };
  } catch (e) { closeGame(); toast(e.message); }
}
function closeGame(){
  const m = $("gameModal"); if (m) m.hidden = true;
  const b = $("gmBox"); if (b) b.textContent = "";
}
$("gmClose").onclick = closeGame;
$("gameModal").addEventListener("click", function(ev){ if (ev.target === $("gameModal")) closeGame(); });
document.addEventListener("keydown", function(ev){ if (ev.key === "Escape") closeGame(); });
$("gameHtmlForm").addEventListener("submit", async function(ev){
  ev.preventDefault();
  const btn = $("ghSubmit"); btn.disabled = true;
  try {
    let html = $("ghC").value;
    const f = $("ghF").files[0];
    if (f) {
      if (f.size > 700000) throw new Error("Game file must be under 700 KB.");
      html = await f.text();
    }
    await api("/api/games", "POST", { kind: "html", title: $("ghT").value, icon: $("ghI").value, description: $("ghD").value, html: html });
    $("gameHtmlForm").reset(); toast("Game added"); loadGames();
  } catch (e) { toast(e.message); }
  finally { btn.disabled = false; }
});
$("gameLinkForm").addEventListener("submit", async function(ev){
  ev.preventDefault();
  const btn = $("glSubmit"); btn.disabled = true;
  try {
    await api("/api/games", "POST", { kind: "link", title: $("glT").value, icon: $("glI").value, description: $("glD").value, url: $("glU").value });
    $("gameLinkForm").reset(); toast("Game added"); loadGames();
  } catch (e) { toast(e.message); }
  finally { btn.disabled = false; }
});

/* ---------- Leaderboard ---------- */
async function loadBoard(){
  try {
    const d = await api("/api/leaderboard");
    const body = $("lbRows"); body.textContent = "";
    d.rows.forEach(function(r, i){
      const tr = el("tr", r.username === state.me.username ? "mine" : "");
      const medal = ["\u{1F947}", "\u{1F948}", "\u{1F949}"][i];
      tr.appendChild(el("td", "rk", medal || String(i + 1)));
      const t = el("td"); t.appendChild(document.createTextNode(r.username + " ")); t.appendChild(badge(r.role)); tr.appendChild(t);
      tr.appendChild(el("td", "", "\u{1FA99} " + fmt(r.coins)));
      tr.appendChild(el("td", "", r.streak > 0 ? "\u{1F525} " + r.streak : "—"));
      body.appendChild(tr);
    });
  } catch (e) { toast(e.message); }
}
$("lbRefresh").onclick = loadBoard;

/* ---------- Suggestions ---------- */
async function loadSugs(){
  try {
    const d = await api("/api/suggestions");
    const list = $("sugList"); list.textContent = "";
    $("sugEmpty").hidden = d.items.length > 0;
    d.items.forEach(function(s){
      const row = el("div", "sug");
      const v = el("button", "vote" + (s.voted ? " on" : ""), ""); v.type = "button";
      v.appendChild(el("span", "", "▲")); v.appendChild(el("span", "", String(s.votes)));
      v.onclick = async function(){
        try { await api("/api/suggestions/" + s.id + "/vote", "POST", {}); loadSugs(); } catch (e) { toast(e.message); }
      };
      row.appendChild(v);
      const b = el("div", "sb");
      b.appendChild(el("div", "sx", s.text));
      const m = el("div", "sm2");
      m.appendChild(el("span", "pill " + s.status, s.status));
      m.appendChild(el("span", "", "by " + s.by));
      if (isStaff()) {
        const sel = el("select");
        ["open", "planned", "done", "rejected"].forEach(function(x){ const o = el("option", "", x); o.value = x; if (x === s.status) o.selected = true; sel.appendChild(o); });
        sel.onchange = async function(){
          try { await api("/api/suggestions/" + s.id + "/status", "POST", { status: sel.value }); loadSugs(); } catch (e) { toast(e.message); loadSugs(); }
        };
        m.appendChild(sel);
      }
      if (isStaff() || s.byUid === state.me.uid) {
        const del = el("button", "btn danger", "Delete"); del.type = "button";
        del.onclick = async function(){
          if (!confirm("Delete this suggestion?")) return;
          try { await api("/api/suggestions/" + s.id, "DELETE"); loadSugs(); } catch (e) { toast(e.message); }
        };
        m.appendChild(del);
      }
      b.appendChild(m);
      row.appendChild(b);
      list.appendChild(row);
    });
  } catch (e) { toast(e.message); }
}
$("sugForm").addEventListener("submit", async function(ev){
  ev.preventDefault();
  const btn = $("sugSubmit"); btn.disabled = true;
  try {
    await api("/api/suggestions", "POST", { text: $("sugT").value });
    $("sugForm").reset(); toast("Thanks! Suggestion sent."); loadSugs();
  } catch (e) { toast(e.message); }
  finally { btn.disabled = false; }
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
  loadPrices();
}
async function loadPrices(){
  try {
    const d = await api("/api/movies");
    const body = $("priceRows"); body.textContent = "";
    $("priceEmpty").hidden = d.movies.length > 0;
    d.movies.forEach(function(m){
      const tr = el("tr");
      tr.appendChild(el("td", "", m.title));
      const td = el("td", "act");
      const inp = el("input"); inp.type = "number"; inp.min = "0"; inp.step = "1"; inp.value = String(m.price || 0);
      const save = el("button", "btn", "Save"); save.type = "button";
      save.onclick = async function(){
        const n = Number(inp.value);
        if (inp.value === "" || !Number.isInteger(n) || n < 0) { toast("Price must be a whole number, 0 or more."); return; }
        try { await api("/api/movies/" + m.id + "/price", "POST", { price: n }); toast(n > 0 ? "Price set to " + fmt(n) : "Movie is now free"); }
        catch (e) { toast(e.message); }
      };
      td.appendChild(inp); td.appendChild(el("span", "", "G-Coins (0 = free)")); td.appendChild(save);
      tr.appendChild(td);
      body.appendChild(tr);
    });
  } catch (e) { /* ignore */ }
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
    tr.appendChild(el("td", "status " + (u.banned ? "ban" : "ok"), (u.banned ? "BANNED" : "Active") + " \u00B7 " + (u.devices || 0) + (u.devices === 1 ? " device" : " devices")));

    const act = el("td", "act");
    const manageable = myRole === "OWNER" || (myRole === "ADMIN" && (u.role === "MEMBER" || u.role === "AUTHOR"));
    const coinOk = myRole === "OWNER" || (myRole === "ADMIN" && u.role !== "OWNER");
    if (!manageable && !coinOk) { act.appendChild(el("span", "", "\u2014")); }
    else {
      if (coinOk) {
        const amt = el("input"); amt.type = "number"; amt.placeholder = "Amount"; amt.step = "1";
        const add = el("button", "btn", "Give"); add.type = "button";
        const take = el("button", "btn", "Take"); take.type = "button";
        const set = el("button", "btn", "Set"); set.type = "button";
        async function coins(mode, sign){
          const n = Number(amt.value);
          if (amt.value === "" || !Number.isInteger(n) || (sign && n < 0)) { toast("Enter a whole number (0 or more)."); return; }
          try { await api("/api/admin/coins", "POST", { uid: u.uid, mode: mode, amount: sign * n }); toast("Balance updated"); amt.value = ""; loadAdmin(); }
          catch (e) { toast(e.message); }
        }
        add.onclick = function(){ coins("add", 1); };
        take.onclick = function(){ coins("add", -1); };
        set.onclick = function(){ coins("set", 1); };
        act.appendChild(amt); act.appendChild(add); act.appendChild(take); act.appendChild(set);
      }
      if (manageable && u.uid !== state.me.uid) {
        const ban = el("button", "btn " + (u.banned ? "" : "danger"), u.banned ? "Unban" : "Ban"); ban.type = "button";
        ban.onclick = async function(){
          if (!u.banned && !confirm("Ban " + u.username + " and block their device (other accounts on it get banned too)?")) return;
          try { const blockIp = !u.banned && confirm("Also block their internet connection (IP address)?\n\nOK = yes: stops them on other browsers on the same Wi-Fi/computer, but also blocks other regular members on that same connection.\nCancel = only block this browser."); const r = await api("/api/admin/ban", "POST", { uid: u.uid, banned: !u.banned, blockIp: blockIp }); toast(u.banned ? "Unbanned (device unblocked)" : (r.devices || r.ips ? "Banned + " + r.devices + " device(s)" + (r.ips ? " + " + r.ips + " IP(s)" : "") + (r.alts ? ", " + r.alts + " other account(s)" : "") : "Banned, but NO device was recorded for this account yet (they have not opened the site since the update), so only the account is blocked.")); loadAdmin(); }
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
app.listen(PORT, () => console.log('Gentertainment running on port ' + PORT));

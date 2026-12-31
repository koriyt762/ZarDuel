'use strict';
/* DUEL sosyal sunucusu — Netlify Server giriş dosyası */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');

const DATA_FILE = process.env.DATA_FILE || path.join('/tmp', 'data.json');
const INDEX_FILE = path.join(__dirname, '..', '..', 'public', 'index.html');
const ADMIN_USER = 'Hzc0ri';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'kartalZeytinn2828';
const TRUST_PROXY = process.env.TRUST_PROXY === '1';
const ICE_SERVERS = process.env.ICE_SERVERS
  ? JSON.parse(process.env.ICE_SERVERS)
  : [{ urls: 'stun:stun.l.google.com:19302' }];

const CHANNELS = ['ZarDuel1', 'ZarDuel2', 'ZarDuel3', 'ZarDuel4', 'ZarDuel5'];
const CHANNEL_LIMIT = 3;
const HISTORY_LIMIT = 200;
const USERNAME_RE = /^[A-Za-z0-9_.\-çğıöşüÇĞİÖŞÜ]{3,20}$/;
const COLORS = ['#B026FF', '#FF007F', '#22c55e', '#f59e0b', '#3b82f6', '#ef4444', '#14b8a6'];

function defaultState() {
  return {
    _updatedAt: 0,
    users: [{ username: ADMIN_USER, balance: 0, isAdmin: true, displayName: ADMIN_USER, createdAt: Date.now() }],
    requests: [],
    transactions: [],
    games: [],
    house: { earnings: 0 }
  };
}

let data = { users: {}, messages: [], state: defaultState() };
try {
  if (fs.existsSync(DATA_FILE)) {
    const parsed = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
    data = {
      users: parsed.users && typeof parsed.users === 'object' ? parsed.users : {},
      messages: Array.isArray(parsed.messages) ? parsed.messages : [],
      state: { ...defaultState(), ...(parsed.state && typeof parsed.state === 'object' ? parsed.state : {}) }
    };
  }
} catch (e) {}

let saveTimer = null;
function writeData() {
  clearTimeout(saveTimer); saveTimer = null;
  try {
    fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
    fs.writeFileSync(DATA_FILE + '.tmp', JSON.stringify(data), { mode: 0o600 });
    fs.renameSync(DATA_FILE + '.tmp', DATA_FILE);
  } catch (e) {}
}
function save() { if (!saveTimer) saveTimer = setTimeout(writeData, 250); }

const keyOf = name => name.toLowerCase();
const findUser = name => { const k = keyOf(String(name)); return Object.prototype.hasOwnProperty.call(data.users, k) ? data.users[k] : null; };
const scrypt = (password, salt) => new Promise((resolve, reject) =>
  crypto.scrypt(password, salt, 64, (err, buf) => err ? reject(err) : resolve(buf)));

async function createUser(username, password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = (await scrypt(password, salt)).toString('hex');
  if (findUser(username)) return null;
  const user = { username, salt, hash, displayName: username, bio: '', color: COLORS[crypto.randomInt(COLORS.length)], createdAt: Date.now() };
  data.users[keyOf(username)] = user;
  if (!data.state.users.some(u => keyOf(u.username) === keyOf(username))) {
    data.state.users.push({ username, balance: 0, isAdmin: keyOf(username) === keyOf(ADMIN_USER), displayName: username, createdAt: user.createdAt });
  }
  save(); return user;
}
async function checkPassword(user, password) {
  const hash = await scrypt(password, user.salt);
  return crypto.timingSafeEqual(hash, Buffer.from(user.hash, 'hex'));
}

const sessions = new Map();
const buckets = new Map();
function allow(key, max, windowMs) {
  const now = Date.now(); let b = buckets.get(key);
  if (!b || now > b.reset) { b = { n: 0, reset: now + windowMs }; buckets.set(key, b); }
  return ++b.n <= max;
}
setInterval(() => { const now = Date.now(); for (const [k, b] of buckets) if (now > b.reset) buckets.delete(k); }, 60000).unref();

function sendJSON(res, status, body) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(body));
}
function readBody(req, maxBytes = 4096) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => { size += c.length; if (size > maxBytes) { reject(new Error('too large')); req.destroy(); return; } chunks.push(c); });
    req.on('end', () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}')); } catch (e) { reject(e); } });
    req.on('error', reject);
  });
}
function getBearerUserKey(req) {
  const auth = String(req.headers.authorization || '');
  if (!auth.startsWith('Bearer ')) return null;
  const token = auth.slice(7).trim();
  return sessions.get(token) || null;
}

async function handleAuth(req, res, mode) {
  const forwarded = TRUST_PROXY && String(req.headers['x-forwarded-for'] || '').split(',').pop().trim();
  const ip = forwarded || req.socket.remoteAddress;
  if (!allow('auth:' + ip, 30, 60000)) return sendJSON(res, 429, { error: 'Çok fazla deneme, bir dakika bekle.' });
  let body;
  try { body = await readBody(req); } catch { return sendJSON(res, 400, { error: 'Geçersiz istek.' }); }
  const username = typeof body?.username === 'string' ? body.username.trim() : '';
  const password = typeof body?.password === 'string' ? body.password : '';
  if (!username || !password || password.length > 128) return sendJSON(res, 400, { error: 'Kullanıcı adı ve şifre gerekli.' });

  let user;
  if (mode === 'register') {
    if (!USERNAME_RE.test(username)) return sendJSON(res, 400, { error: 'Kullanıcı adı 3-20 karakter: harf, rakam, _ . -' });
    if (password.length < 4) return sendJSON(res, 400, { error: 'Şifre en az 4 karakter.' });
    if (keyOf(username) === keyOf(ADMIN_USER) || findUser(username)) return sendJSON(res, 409, { error: 'Bu kullanıcı adı alınmış.', code: 'taken' });
    user = await createUser(username, password);
    if (!user) return sendJSON(res, 409, { error: 'Bu kullanıcı adı alınmış.', code: 'taken' });
  } else {
    user = findUser(username);
    if (!user) return sendJSON(res, 401, { error: 'Kullanıcı adı veya şifre hatalı.', code: 'nouser' });
    if (!await checkPassword(user, password)) return sendJSON(res, 401, { error: 'Kullanıcı adı veya şifre hatalı.' });
  }
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(token, keyOf(user.username));
  sendJSON(res, 200, { token, username: user.username });
}

function mergeStateUsers(incomingUsers, currentUsers, actorKey) {
  const isAdmin = actorKey === keyOf(ADMIN_USER);
  const currentMap = new Map((currentUsers || []).map(u => [keyOf(u.username), u]));
  const nextMap = new Map();

  for (const u of (currentUsers || [])) nextMap.set(keyOf(u.username), { ...u });
  for (const u of (Array.isArray(incomingUsers) ? incomingUsers : [])) {
    if (!u || typeof u.username !== 'string') continue;
    const k = keyOf(u.username);
    const prev = currentMap.get(k);
    const nextBal = isAdmin
      ? (Number.isFinite(Number(u.balance)) ? Number(u.balance) : (prev ? prev.balance : 0))
      : (prev ? prev.balance : 0);
    nextMap.set(k, {
      username: prev ? prev.username : u.username,
      balance: nextBal,
      isAdmin: k === keyOf(ADMIN_USER) || Boolean(prev && prev.isAdmin),
      displayName: typeof u.displayName === 'string' && u.displayName.trim() ? u.displayName.trim() : (prev ? prev.displayName : u.username),
      createdAt: prev ? prev.createdAt : (u.createdAt || Date.now())
    });
  }
  return [...nextMap.values()];
}

async function handleApiState(req, res, url) {
  if (url !== '/api/state') return false;
  const actorKey = getBearerUserKey(req);
  if (!actorKey) { sendJSON(res, 401, { error: 'Yetkisiz.' }); return true; }

  if (req.method === 'GET') {
    sendJSON(res, 200, data.state);
    return true;
  }

  if (req.method === 'POST') {
    let incoming;
    try { incoming = await readBody(req, 512 * 1024); }
    catch { sendJSON(res, 400, { error: 'Geçersiz JSON veya boyut sınırı aşıldı.' }); return true; }

    const currentTs = Number(data.state._updatedAt || 0);
    const incomingTs = Number(incoming.updatedAt || Date.now());
    if (incomingTs >= currentTs) {
      data.state = {
        _updatedAt: incomingTs,
        users: mergeStateUsers(incoming.users, data.state.users, actorKey),
        requests: Array.isArray(incoming.requests) ? incoming.requests : data.state.requests,
        transactions: Array.isArray(incoming.transactions) ? incoming.transactions : data.state.transactions,
        games: Array.isArray(incoming.games) ? incoming.games : data.state.games,
        house: incoming.house && typeof incoming.house === 'object' ? incoming.house : data.state.house
      };
      writeData();
      broadcast({ type: 'state', state: data.state });
    }
    sendJSON(res, 200, data.state);
    return true;
  }

  sendJSON(res, 405, { error: 'Method not allowed' });
  return true;
}

const server = http.createServer((req, res) => {
  const url = req.url.split('?')[0];
  if (url === '/api/state') {
    handleApiState(req, res, url).catch(err => { console.error(err); if (!res.headersSent) sendJSON(res, 500, { error: 'Sunucu hatası.' }); });
    return;
  }
  if (req.method === 'POST' && (url === '/api/login' || url === '/api/register')) {
    handleAuth(req, res, url.slice(5)).catch(err => { console.error(err); if (!res.headersSent) sendJSON(res, 500, { error: 'Sunucu hatası.' }); });
    return;
  }
  if (req.method === 'GET' && (url === '/' || url === '/index.html')) {
    fs.readFile(INDEX_FILE, (err, html) => {
      if (err) { res.writeHead(500); return res.end('index.html okunamadi'); }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY' });
      res.end(html);
    });
    return;
  }
  res.writeHead(404); res.end('Not found');
});

const wss = new WebSocketServer({ server, path: '/ws', maxPayload: 64 * 1024 });
const clients = new Set();
const send = (ws, msg) => { if (ws.readyState === 1) ws.send(JSON.stringify(msg)); };
const broadcast = msg => { for (const c of clients) send(c, msg); };
const publicProfile = u => ({ username: u.username, displayName: u.displayName, bio: u.bio, color: u.color, createdAt: u.createdAt });
const userList = () => { const online = new Set([...clients].map(c => c.userKey)); return Object.entries(data.users).map(([k, u]) => ({ ...publicProfile(u), online: online.has(k) })); };
const voiceState = () => Object.fromEntries(CHANNELS.map(ch => [ch, [...clients].filter(c => c.channel === ch).map(c => ({ peerId: c.peerId, username: data.users[c.userKey].username, muted: c.muted }))]));
const pushUsers = () => broadcast({ type: 'users', users: userList() });
const pushVoice = () => broadcast({ type: 'voice', channels: voiceState() });

function leaveVoice(ws) {
  if (!ws.channel) return false;
  const channel = ws.channel; ws.channel = null;
  for (const c of clients) if (c.channel === channel) send(c, { type: 'peer-left', peerId: ws.peerId });
  return true;
}

const handlers = {
  chat(ws, m) {
    const text = typeof m.text === 'string' ? m.text.trim().slice(0, 500) : '';
    if (!text) return;
    if (!allow('chat:' + ws.userKey, 8, 5000)) return send(ws, { type: 'error', message: 'Çok hızlı yazıyorsun.' });
    const msg = { id: crypto.randomUUID(), username: data.users[ws.userKey].username, text, ts: Date.now() };
    data.messages.push(msg);
    if (data.messages.length > HISTORY_LIMIT) data.messages.splice(0, data.messages.length - HISTORY_LIMIT);
    save(); broadcast({ type: 'chat', message: msg });
  },
  profile(ws, m) {
    const u = data.users[ws.userKey];
    const displayName = typeof m.displayName === 'string' ? m.displayName.trim().slice(0, 24) : '';
    if (!displayName) return send(ws, { type: 'error', message: 'Görünen ad boş olamaz.' });
    if (!allow('profile:' + ws.userKey, 10, 60000)) return send(ws, { type: 'error', message: 'Profili çok sık değiştiriyorsun.' });
    const wanted = keyOf(displayName);
    const clash = Object.entries(data.users).some(([k, o]) => k !== ws.userKey && (k === wanted || keyOf(o.displayName) === wanted));
    if (clash || (wanted === keyOf(ADMIN_USER) && ws.userKey !== wanted)) return send(ws, { type: 'error', message: 'Bu ad başkasına ait.' });
    u.displayName = displayName;
    u.bio = typeof m.bio === 'string' ? m.bio.trim().slice(0, 160) : '';
    if (COLORS.includes(m.color)) u.color = m.color;
    save(); send(ws, { type: 'profile-saved' }); pushUsers();
  },
  'voice-join'(ws, m) {
    if (!CHANNELS.includes(m.channel) || ws.channel === m.channel) return;
    const others = [...clients].filter(c => c !== ws && c.channel === m.channel && c.userKey !== ws.userKey);
    if (others.length >= CHANNEL_LIMIT) return send(ws, { type: 'error', message: `${m.channel} dolu (${CHANNEL_LIMIT}/${CHANNEL_LIMIT}).`, voiceFailed: true });
    for (const c of clients) { if (c !== ws && c.userKey === ws.userKey && c.channel) { leaveVoice(c); send(c, { type: 'voice-kicked' }); } }
    leaveVoice(ws);
    const peers = [...clients].filter(c => c.channel === m.channel).map(c => c.peerId);
    ws.channel = m.channel; ws.muted = !!m.muted;
    send(ws, { type: 'voice-joined', channel: m.channel, peers });
    pushVoice();
  },
  'voice-leave'(ws) { if (leaveVoice(ws)) pushVoice(); },
  'voice-mute'(ws, m) { ws.muted = !!m.muted; if (ws.channel) pushVoice(); },
  signal(ws, m) {
    if (!ws.channel || !m.data || typeof m.data !== 'object') return;
    const target = [...clients].find(c => c.peerId === m.to && c.channel === ws.channel);
    if (target) send(target, { type: 'signal', from: ws.peerId, data: m.data });
  }
};

wss.on('connection', ws => {
  ws.isAlive = true;
  ws.on('pong', () => { ws.isAlive = true; });
  ws.on('error', () => {});
  const authTimer = setTimeout(() => ws.close(4001, 'auth timeout'), 5000);

  ws.on('message', raw => {
    let m; try { m = JSON.parse(raw); } catch { return; }
    if (!m || typeof m.type !== 'string') return;
    if (!ws.userKey) {
      const key = m.type === 'auth' && sessions.get(m.token);
      if (!key) return ws.close(4001, 'unauthorized');
      clearTimeout(authTimer);
      ws.userKey = key; ws.token = m.token; ws.peerId = crypto.randomUUID();
      ws.channel = null; ws.muted = false;
      clients.add(ws);
      send(ws, { type: 'welcome', peerId: ws.peerId, messages: data.messages, users: userList(), channels: voiceState(), limit: CHANNEL_LIMIT, colors: COLORS, iceServers: ICE_SERVERS, state: data.state });
      pushUsers();
      return;
    }
    if (m.type === 'logout') { sessions.delete(ws.token); return ws.close(1000); }
    if (Object.prototype.hasOwnProperty.call(handlers, m.type)) handlers[m.type](ws, m);
  });

  ws.on('close', () => {
    clearTimeout(authTimer);
    if (!clients.delete(ws)) return;
    if (leaveVoice(ws)) pushVoice();
    pushUsers();
  });
});

setInterval(() => {
  for (const ws of wss.clients) {
    if (!ws.isAlive) { ws.terminate(); continue; }
    ws.isAlive = false; ws.ping();
  }
}, 30000).unref();

(async () => {
  if (ADMIN_PASSWORD) {
    const admin = findUser(ADMIN_USER);
    if (!admin) await createUser(ADMIN_USER, ADMIN_PASSWORD);
    else if (!await checkPassword(admin, ADMIN_PASSWORD)) {
      admin.salt = crypto.randomBytes(16).toString('hex');
      admin.hash = (await scrypt(ADMIN_PASSWORD, admin.salt)).toString('hex');
      save();
    }
  }
})();

/* Netlify Server: server örneğini dışa aktar, listen() ÇAĞIRMA */
module.exports = server;
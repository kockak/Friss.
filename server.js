// Friss — a szerver (Express + SQLite)
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const express = require('express');
const multer = require('multer');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const db = require('./db');

const app = express();
const PORT = process.env.PORT || 3000;
const HOST = process.env.HOST || '0.0.0.0';

// JWT-titok: fájlban tárolva, hogy szerverújraindítás se érvénytelenítse a munkameneteket
function loadSecret() {
  if (process.env.JWT_SECRET) return process.env.JWT_SECRET;
  const file = path.join(__dirname, 'data', 'secret.key');
  try {
    const s = fs.readFileSync(file, 'utf8').trim();
    if (s.length >= 32) return s;
  } catch {}
  const s = crypto.randomBytes(32).toString('hex');
  try {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, s, { mode: 0o600 });
  } catch {}
  return s;
}
const SECRET = loadSecret();

const UPLOAD_DIR = path.join(__dirname, 'uploads');
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

app.use(express.json({ limit: '2mb' }));

// ---------- Biztonsági fejlécek ----------
app.disable('x-powered-by');
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(self), microphone=(self), geolocation=()');
  // frame-anesztors szándékosan nincs: a preview iframe-ből töltődik be az app
  res.setHeader('Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
    "img-src 'self' data: blob:; media-src 'self' blob:; font-src 'self'; " +
    "connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'");
  next();
});

app.use('/uploads', express.static(UPLOAD_DIR, { maxAge: '7d', immutable: true }));
app.use(express.static(path.join(__dirname, 'public')));

// Kérelemnapló (csak API) — token nélkül, hogy lássuk, mit csinál a böngésző
app.use('/api', (req, res, next) => {
  const t = Date.now();
  res.on('finish', () => {
    const cleanUrl = req.originalUrl.replace(/([?&]t=)[^&]+/, '$1***');
    console.log(`[api] ${req.method} ${cleanUrl} -> ${res.statusCode} (${Date.now() - t}ms) auth:${req.headers.authorization || req.query.t ? 'igen' : 'nem'}`);
  });
  next();
});

// ---------- Feltöltés ----------
const ALLOWED = new Set([
  'image/jpeg', 'image/png', 'image/webp', 'image/gif',
  'video/mp4', 'video/webm', 'video/ogg', 'video/quicktime'
]);
// MIME → megengedett kiterjesztések (hamis MIME kiszűrésére)
const EXT_FOR_MIME = {
  'image/jpeg': ['.jpg', '.jpeg'], 'image/png': ['.png'], 'image/webp': ['.webp'], 'image/gif': ['.gif'],
  'video/mp4': ['.mp4', '.m4v'], 'video/webm': ['.webm'], 'video/ogg': ['.ogv', '.ogg'], 'video/quicktime': ['.mov']
};
const IMAGE_EXT = new Set(['.jpg', '.jpeg', '.png', '.webp', '.gif']);
function validateFile(file) {
  const ext = path.extname(file.originalname).toLowerCase();
  if (!ALLOWED.has(file.mimetype)) return 'Csak kép (jpg, png, webp, gif) vagy videó (mp4, webm, ogg) tölthető fel.';
  const okExts = EXT_FOR_MIME[file.mimetype] || [];
  if (!ext || !okExts.includes(ext)) return 'A fájl kiterjesztése nem egyezik a típusával.';
  return null;
}
const storage = multer.diskStorage({
  destination: UPLOAD_DIR,
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase() || '';
    cb(null, Date.now() + '-' + crypto.randomBytes(4).toString('hex') + ext);
  }
});
const upload = multer({
  storage,
  limits: { fileSize: 200 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const err = validateFile(file);
    if (err) cb(new Error(err));
    else cb(null, true);
  }
});
// Profilkép: kisebb limit, csak kép
const avatarUpload = multer({
  storage,
  limits: { fileSize: 8 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    if (!file.mimetype.startsWith('image/') || !IMAGE_EXT.has(ext))
      return cb(new Error('Profilképnek csak kép (jpg, png, webp, gif) tölthető fel.'));
    cb(null, true);
  }
});

// ---------- Auth segédek ----------
function sign(user) {
  return jwt.sign({ id: user.id, username: user.username }, SECRET, { expiresIn: '30d' });
}
function auth(req, res, next) {
  // Token: fejlécből, vagy tartalékként query paraméterből
  // (előfordul, hogy a proxy levágja az Authorization fejlécet)
  const headerToken = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  const token = headerToken || String(req.query.t || '');
  if (!token) return res.status(401).json({ error: 'Bejelentkezés szükséges.' });
  try {
    const payload = jwt.verify(token, SECRET);
    const user = db.prepare('SELECT id, username, name, bio, avatar, email, is_admin FROM users WHERE id = ?').get(payload.id);
    if (!user) return res.status(401).json({ error: 'Érvénytelen munkamenet.' });
    req.user = user;
    next();
  } catch {
    return res.status(401).json({ error: 'Lejárt vagy érvénytelen munkamenet.' });
  }
}
// Csak adminoknak
function adminOnly(req, res, next) {
  if (!req.user || !req.user.is_admin)
    return res.status(403).json({ error: 'Ehhez admin jogosultság kell.' });
  next();
}
const publicUser = (u) => ({ id: u.id, username: u.username, name: u.name, bio: u.bio, avatar: u.avatar || null, email: u.email || null, is_admin: !!u.is_admin });

// ---------- Rate limit (brute-force védelem) ----------
// Egyszerű memória-alapú korlátozás: kulcs = IP + útvonal
const rateBuckets = new Map();
function rateLimit(limit, windowMs) {
  return (req, res, next) => {
    const ip = (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.ip || '?';
    const key = `${ip}|${req.baseUrl || ''}${req.path}`;
    const now = Date.now();
    let b = rateBuckets.get(key);
    if (!b || now > b.reset) { b = { count: 0, reset: now + windowMs }; rateBuckets.set(key, b); }
    b.count += 1;
    if (rateBuckets.size > 5000) rateBuckets.clear(); // memóriavédelem
    if (b.count > limit)
      return res.status(429).json({ error: 'Túl sok próbálkozás. Próbáld újra később.' });
    next();
  };
}
// Login: 10 próbálkozás / perc / IP+felhasználónév
const loginLimiter = rateLimit(10, 60 * 1000);
// Regisztráció: 5 / 10 perc / IP
const registerLimiter = rateLimit(5, 10 * 60 * 1000);

// ---------- Robotellenőrzés: eltávolítva a felhasználó kérésére (2026-12) ----------
// A regisztrációhoz nem kell captcha; a biztonságot a rate-limit, a jelszó-hash
// és a szerver-oldali validálás adja.

// ---------- Jogi oldalak ----------
app.get('/aszf', (req, res) => res.sendFile(path.join(__dirname, 'public', 'aszf.html')));
app.get('/adatvedelem', (req, res) => res.sendFile(path.join(__dirname, 'public', 'adatvedelem.html')));

// ---------- Üzenetek (chat) ----------
const msgLimiter = rateLimit(60, 60 * 1000); // max 60 üzenet / perc
function userBrief(id) {
  return db.prepare('SELECT id, username, name, avatar, is_admin FROM users WHERE id = ?').get(id);
}

// Beszélgetéslista: legutóbbi üzenet + olvasatlan számláló partnerekenként
app.get('/api/messages', auth, (req, res) => {
  const uid = req.user.id;
  const rows = db.prepare(
    'SELECT id, sender_id, receiver_id, text, seen, created_at FROM messages WHERE sender_id = ? OR receiver_id = ? ORDER BY id DESC'
  ).all(uid, uid);
  const convs = new Map();
  for (const m of rows) {
    const partner = m.sender_id === uid ? m.receiver_id : m.sender_id;
    let c = convs.get(partner);
    if (!c) { c = { user_id: partner, last: m, unread: 0 }; convs.set(partner, c); }
    if (m.receiver_id === uid && !m.seen) c.unread++;
  }
  const list = [...convs.values()].map((c) => ({ ...c, user: userBrief(c.user_id) }));
  res.json({ conversations: list, unread_total: list.reduce((s, c) => s + c.unread, 0) });
});

// Egy beszélgetés betöltése + olvasottá tétel
app.get('/api/messages/:uid', auth, (req, res) => {
  const uid = req.user.id;
  const other = Number(req.params.uid);
  if (!Number.isInteger(other)) return res.status(400).json({ error: 'Érvénytelen azonosító.' });
  const partner = userBrief(other);
  if (!partner) return res.status(404).json({ error: 'Ez a felhasználó nem található.' });
  db.prepare('UPDATE messages SET seen = 1 WHERE sender_id = ? AND receiver_id = ? AND seen = 0').run(other, uid);
  const messages = db.prepare(
    'SELECT id, sender_id, receiver_id, text, seen, created_at FROM messages WHERE (sender_id = ? AND receiver_id = ?) OR (sender_id = ? AND receiver_id = ?) ORDER BY id ASC'
  ).all(uid, other, other, uid);
  res.json({ partner, messages });
});

// Üzenet küldése
app.post('/api/messages/:uid', msgLimiter, auth, (req, res) => {
  const uid = req.user.id;
  const other = Number(req.params.uid);
  if (!Number.isInteger(other)) return res.status(400).json({ error: 'Érvénytelen azonosító.' });
  if (other === uid) return res.status(400).json({ error: 'Saját magadnak nem küldhetsz üzenetet.' });
  if (!userBrief(other)) return res.status(404).json({ error: 'Ez a felhasználó nem található.' });
  const text = String((req.body || {}).text || '').trim().slice(0, 2000);
  if (!text) return res.status(400).json({ error: 'Az üres üzenet nem küldhető.' });
  const info = db.prepare('INSERT INTO messages (sender_id, receiver_id, text) VALUES (?, ?, ?)').run(uid, other, text);
  res.json({ message: db.prepare('SELECT id, sender_id, receiver_id, text, seen, created_at FROM messages WHERE id = ?').get(info.lastInsertRowid) });
});

// Beszélgetés olvasottá tétele (a megnyitáskor hívja a kliens)
app.post('/api/messages/:uid/read', auth, (req, res) => {
  const other = Number(req.params.uid);
  if (!Number.isInteger(other)) return res.status(400).json({ error: 'Érvénytelen azonosító.' });
  db.prepare('UPDATE messages SET seen = 1 WHERE receiver_id = ? AND sender_id = ? AND seen = 0')
    .run(req.user.id, other);
  res.json({ ok: true });
});

// Profil QR-kód — szándékosan NYILVÁNOS (csak a /u/<név> profillinket ábrázolja),
// hogy a <img> tag is tudja kérni (az Authorization fejléc nem megy a képkérésekkel)
const QRCode = require('qrcode');
const qrLimiter = rateLimit(60, 60 * 1000);
app.get('/api/users/:username/qr.png', qrLimiter, (req, res) => {
  const u = db.prepare('SELECT username FROM users WHERE username = ?').get(String(req.params.username).toLowerCase());
  if (!u) return res.status(404).json({ error: 'Nem található felhasználó.' });
  const proto = (req.headers['x-forwarded-proto'] || req.protocol || 'http').split(',')[0].trim();
  const host = (req.headers['x-forwarded-host'] || req.headers.host || 'localhost:3000').split(',')[0].trim();
  const url = `${proto}://${host}/u/${u.username}`;
  QRCode.toBuffer(url, { width: 360, margin: 2, errorCorrectionLevel: 'M', color: { dark: '#0a0a0b', light: '#c6f24e' } })
    .then((buf) => { res.type('png').send(buf); })
    .catch(() => res.status(500).json({ error: 'QR-kód generálása nem sikerült.' }));
});

// SPA útvonal: /u/<felhasználó> — QR-ból megnyitva is betölt az app
app.get('/u/:username', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

// ---------- Hívások (ingyenes, WebRTC — a média P2P megy, a szerver csak egyeztet) ----------
const callLimiter = rateLimit(30, 60 * 1000);
const sigLimiter = rateLimit(300, 60 * 1000);

app.post('/api/calls', callLimiter, auth, (req, res) => {
  const { to, kind } = req.body || {};
  const target = db.prepare('SELECT id, username FROM users WHERE username = ?').get(String(to || '').toLowerCase());
  if (!target) return res.status(404).json({ error: 'Ez a felhasználó nem található.' });
  if (target.id === req.user.id) return res.status(400).json({ error: 'Saját magadat nem hívhatod.' });
  const busy = db.prepare(
    `SELECT id FROM calls WHERE ((caller_id = ? AND callee_id = ?) OR (caller_id = ? AND callee_id = ?)) AND status IN ('ringing','active')`
  ).get(req.user.id, target.id, target.id, req.user.id);
  if (busy) return res.status(409).json({ error: 'Már van folyamatban lévő hívásotok.' });
  const k = kind === 'voice' ? 'voice' : 'video';
  const info = db.prepare('INSERT INTO calls (caller_id, callee_id, kind) VALUES (?, ?, ?)').run(req.user.id, target.id, k);
  res.json({ call: db.prepare('SELECT * FROM calls WHERE id = ?').get(info.lastInsertRowid) });
});

// Bejövő hívás (a hívó adataival); 120 mp nem felvétel = missed
app.get('/api/calls/incoming', auth, (req, res) => {
  db.prepare(
    `UPDATE calls SET status = 'missed', ended_at = datetime('now')
     WHERE callee_id = ? AND status = 'ringing' AND created_at <= datetime('now', '-120 seconds')`
  ).run(req.user.id);
  const incoming = db.prepare(
    `SELECT * FROM calls WHERE callee_id = ? AND status = 'ringing' ORDER BY id DESC LIMIT 1`
  ).get(req.user.id);
  if (!incoming) return res.json({ call: null });
  res.json({ call: incoming, caller: userBrief(incoming.caller_id) });
});

// WebRTC egyeztető jelzések olvasása — a /api/calls/:id ELŐTT kell regisztrálni,
// különben a Express a "signals"-t id-ként értelmezné
app.get('/api/calls/signals', auth, (req, res) => {
  const callId = Number(req.query.call) || 0;
  const after = Number(req.query.after) || 0;
  if (!callId) return res.json({ signals: [] });
  const rows = db.prepare(
    'SELECT id, from_id, kind, payload FROM signals WHERE to_id = ? AND call_id = ? AND id > ? ORDER BY id ASC LIMIT 100'
  ).all(req.user.id, callId, after);
  res.json({
    signals: rows.map((r) => {
      let payload = null;
      try { payload = JSON.parse(r.payload); } catch {}
      return { id: r.id, from_id: r.from_id, kind: r.kind, payload };
    }),
  });
});

// Hívás állapota (hívó fél figyeli: felvették-e)
app.get('/api/calls/:id', auth, (req, res) => {
  const c = db.prepare('SELECT * FROM calls WHERE id = ?').get(Number(req.params.id));
  if (!c || (c.caller_id !== req.user.id && c.callee_id !== req.user.id))
    return res.status(404).json({ error: 'A hívás nem található.' });
  res.json({ call: c });
});

// Felvétel (csak a hívott fél)
app.post('/api/calls/:id/accept', auth, (req, res) => {
  const c = db.prepare('SELECT * FROM calls WHERE id = ?').get(Number(req.params.id));
  if (!c || c.callee_id !== req.user.id) return res.status(404).json({ error: 'A hívás nem található.' });
  if (c.status !== 'ringing') return res.status(409).json({ error: 'A hívás már nem cseng.' });
  db.prepare(`UPDATE calls SET status = 'active', answered_at = datetime('now') WHERE id = ?`).run(c.id);
  res.json({ call: db.prepare('SELECT * FROM calls WHERE id = ?').get(c.id) });
});

// Befejezés / elutasítás (bármelyik fél)
app.post('/api/calls/:id/end', auth, (req, res) => {
  const c = db.prepare('SELECT * FROM calls WHERE id = ?').get(Number(req.params.id));
  if (!c || (c.caller_id !== req.user.id && c.callee_id !== req.user.id))
    return res.status(404).json({ error: 'A hívás nem található.' });
  const status = c.status === 'ringing' ? (req.user.id === c.callee_id ? 'rejected' : 'missed') : 'ended';
  db.prepare(`UPDATE calls SET status = ?, ended_at = datetime('now') WHERE id = ? AND status IN ('ringing','active')`).run(status, c.id);
  res.json({ ok: true });
});

// WebRTC egyeztető jelzések (kínálat, válasz, ICE jelöltek, búcsú) — poll-rólOlvasás
app.post('/api/calls/signals', sigLimiter, auth, (req, res) => {
  const { call: callId, to, kind, payload } = req.body || {};
  const target = db.prepare('SELECT id FROM users WHERE username = ?').get(String(to || '').toLowerCase());
  if (!target) return res.status(404).json({ error: 'Ez a felhasználó nem található.' });
  const k = String(kind || '');
  if (!['offer', 'answer', 'ice', 'bye'].includes(k)) return res.status(400).json({ error: 'Ismeretlen jelzés.' });
  const c = db.prepare('SELECT id FROM calls WHERE id = ?').get(Number(callId));
  if (!c) return res.status(404).json({ error: 'A hívás nem található.' });
  const pl = JSON.stringify(payload ?? null);
  if (pl.length > 400000) return res.status(413).json({ error: 'Túl nagy jelzés.' });
  db.prepare('INSERT INTO signals (call_id, from_id, to_id, kind, payload) VALUES (?, ?, ?, ?, ?)')
    .run(c.id, req.user.id, target.id, k, pl);
  res.json({ ok: true });
});

// ---------- Bejelentések (poszt vagy fiók) + admin értesítés ----------
const reportLimiter = rateLimit(10, 60 * 60 * 1000);
app.post('/api/reports', reportLimiter, auth, (req, res) => {
  const { target_type, target_id, reason } = req.body || {};
  if (target_type !== 'user' && target_type !== 'post')
    return res.status(400).json({ error: 'Érvénytelen bejelentési típus.' });
  const rid = req.user.id;
  let targetUserId = null;
  let postId = null;
  if (target_type === 'post') {
    const post = db.prepare('SELECT id, user_id FROM posts WHERE id = ?').get(Number(target_id));
    if (!post) return res.status(404).json({ error: 'A poszt nem található.' });
    if (post.user_id === rid) return res.status(400).json({ error: 'Saját posztodat nem jelentheted.' });
    targetUserId = post.user_id;
    postId = post.id;
  } else {
    const u = db.prepare('SELECT id FROM users WHERE id = ?').get(Number(target_id));
    if (!u) return res.status(404).json({ error: 'A felhasználó nem található.' });
    if (u.id === rid) return res.status(400).json({ error: 'Saját magadat nem jelentheted.' });
    targetUserId = u.id;
  }
  const text = String(reason || '').trim().slice(0, 500);
  if (!text) return res.status(400).json({ error: 'Írd le röviden, mi a probléma.' });
  db.prepare(
    'INSERT INTO reports (reporter_id, target_type, target_id, target_user_id, reason) VALUES (?, ?, ?, ?, ?)'
  ).run(rid, target_type, Number(target_id), targetUserId, text);
  // Értesítés minden adminnak (a jelentő admin kivételével)
  const admins = db.prepare('SELECT id FROM users WHERE is_admin = 1').all();
  const insN = db.prepare('INSERT INTO notifications (user_id, actor_id, type, post_id) VALUES (?, ?, ?, ?)');
  admins.forEach((a) => { if (a.id !== rid) insN.run(a.id, rid, 'report', postId); });
  res.json({ ok: true });
});

// Admin: bejelentések listája
app.get('/api/admin/reports', auth, adminOnly, (req, res) => {
  const rows = db.prepare(`SELECT * FROM reports ORDER BY (status = 'open') DESC, id DESC`).all();
  const list = rows.map((r) => {
    const reporter = userBrief(r.reporter_id);
    let target = null;
    if (r.target_type === 'post') {
      const p = db.prepare('SELECT id, user_id, type, caption, media FROM posts WHERE id = ?').get(r.target_id);
      target = p
        ? { exists: true, caption: String(p.caption || '').slice(0, 140), media: p.media, type: p.type, user: userBrief(p.user_id) }
        : { exists: false };
    } else {
      const u = userBrief(r.target_id);
      target = u ? { exists: true, user: u } : { exists: false };
    }
    return { ...r, reporter, target };
  });
  res.json({ reports: list, open: list.filter((r) => r.status === 'open').length });
});

// Admin: bejelentés státusza (megoldva / elutasítva)
app.patch('/api/admin/reports/:id', auth, adminOnly, (req, res) => {
  const status = (req.body || {}).status;
  if (!['open', 'resolved', 'dismissed'].includes(status))
    return res.status(400).json({ error: 'Érvénytelen státusz.' });
  const r = db.prepare('SELECT id FROM reports WHERE id = ?').get(Number(req.params.id));
  if (!r) return res.status(404).json({ error: 'A bejelentés nem található.' });
  db.prepare('UPDATE reports SET status = ? WHERE id = ?').run(status, r.id);
  res.json({ ok: true });
});

// ---------- Végpontok: auth ----------
app.post('/api/register', registerLimiter, (req, res) => {
  const { username, name, password, email, terms_accepted } = req.body || {};
  if (terms_accepted !== true && terms_accepted !== 'true')
    return res.status(400).json({ error: 'Az ÁSZF és az adatvédelmi tájékoztató elfogadása kötelező.' });
  if (!username || !name || !password || !email)
    return res.status(400).json({ error: 'Minden mező kitöltése kötelező.' });
  if (!/^[a-z0-9_.]{3,20}$/.test(username))
    return res.status(400).json({ error: 'A felhasználónév 3-20 karakter, kisbetű/szám/._ lehet.' });
  if (String(name).trim().length < 2 || String(name).trim().length > 60)
    return res.status(400).json({ error: 'A megjelenő név 2-60 karakter legyen.' });
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(email)))
    return res.status(400).json({ error: 'Adj meg egy érvényes e-mail címet.' });
  if (password.length < 6)
    return res.status(400).json({ error: 'A jelszó legalább 6 karakter legyen.' });
  try {
    const info = db.prepare(
      'INSERT INTO users (username, name, password_hash, email) VALUES (?, ?, ?, ?)')
      .run(username.toLowerCase(), name.trim(), bcrypt.hashSync(password, 10), String(email).trim().toLowerCase());
    const user = db.prepare('SELECT id, username, name, bio, avatar, email, is_admin FROM users WHERE id = ?').get(info.lastInsertRowid);
    res.json({ token: sign(user), user: publicUser(user) });
  } catch (e) {
    const msg = String(e.message);
    if (msg.includes('UNIQUE') && msg.includes('users.username'))
      return res.status(409).json({ error: 'Ez a felhasználónév már foglalt.' });
    if (msg.includes('UNIQUE'))
      return res.status(409).json({ error: 'Ez az e-mail cím már regisztrálva van.' });
    throw e;
  }
});

app.post('/api/login', loginLimiter, (req, res) => {
  const { username, password } = req.body || {};
  const id = String(username || '').trim().toLowerCase();
  const user = db.prepare('SELECT * FROM users WHERE username = ? OR email = ?').get(id, id);
  if (!user || !bcrypt.compareSync(password || '', user.password_hash))
    return res.status(401).json({ error: 'Hibás felhasználónév/e-mail vagy jelszó.' });
  res.json({ token: sign(user), user: publicUser(user) });
});

app.get('/api/me', auth, (req, res) => res.json({ user: publicUser(req.user) }));

// Profil adatainak szerkesztése (név, bio, e-mail, jelszó)
app.patch('/api/me', auth, (req, res) => {
  const { name, bio, email, new_password } = req.body || {};
  const upd = {};
  if (new_password !== undefined && new_password !== '') {
    const p = String(new_password);
    if (p.length < 8)
      return res.status(400).json({ error: 'Az új jelszó legalább 8 karakter legyen.' });
    upd.password_hash = bcrypt.hashSync(p, 10);
  }
  if (name !== undefined) {
    const n = String(name).trim();
    if (n.length < 2 || n.length > 60)
      return res.status(400).json({ error: 'A megjelenő név 2-60 karakter legyen.' });
    upd.name = n;
  }
  if (bio !== undefined) {
    const b = String(bio).trim().slice(0, 200);
    upd.bio = b;
  }
  if (email !== undefined) {
    const e = String(email).trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e))
      return res.status(400).json({ error: 'Adj meg egy érvényes e-mail címet.' });
    upd.email = e;
  }
  if (!Object.keys(upd).length)
    return res.status(400).json({ error: 'Nincs módosítandó mező.' });
  try {
    const sets = Object.keys(upd).map((k) => `${k} = ?`).join(', ');
    db.prepare(`UPDATE users SET ${sets} WHERE id = ?`)
      .run(...Object.values(upd), req.user.id);
  } catch (e) {
    if (String(e.message).includes('UNIQUE'))
      return res.status(409).json({ error: 'Ez az e-mail cím már foglalt.' });
    throw e;
  }
  const user = db.prepare('SELECT id, username, name, bio, avatar, email, is_admin FROM users WHERE id = ?').get(req.user.id);
  res.json({ user: publicUser(user) });
});

// Profilkép feltöltése / cseréje
app.post('/api/me/avatar', auth, avatarUpload.single('avatar'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'Nincs kép a kérésben.' });
  const old = req.user.avatar;
  db.prepare('UPDATE users SET avatar = ? WHERE id = ?').run(req.file.filename, req.user.id);
  if (old && old !== req.file.filename) fs.rmSync(path.join(UPLOAD_DIR, old), { force: true });
  res.json({ avatar: req.file.filename });
});

// Saját fiók törlése (GDPR: törléshez való jog) — mindennel együtt, visszafordíthatatlanul
app.delete('/api/me', auth, (req, res) => {
  const user = db.prepare('SELECT avatar FROM users WHERE id = ?').get(req.user.id);
  const ownMedia = [
    ...db.prepare('SELECT media FROM posts WHERE user_id = ? AND media IS NOT NULL').all(req.user.id),
    ...db.prepare('SELECT media FROM stories WHERE user_id = ?').all(req.user.id),
  ];
  db.prepare('DELETE FROM users WHERE id = ?').run(req.user.id); // kaszkád: posztok, kommentek, lájkok, követések, értesítések
  const files = new Set(ownMedia.map((m) => m.media).filter(Boolean));
  if (user && user.avatar) files.add(user.avatar);
  files.forEach((f) => fs.rmSync(path.join(UPLOAD_DIR, f), { force: true }));
  res.json({ ok: true });
});

// ---------- Végpontok: story-k (24 óra) ----------
app.get('/api/stories', auth, (req, res) => {
  const rows = db.prepare(`
    SELECT s.id, s.type, s.media, s.created_at, s.user_id,
           u.username, u.name, u.avatar,
           EXISTS(SELECT 1 FROM story_views v WHERE v.story_id = s.id AND v.user_id = ?) AS seen
    FROM stories s JOIN users u ON u.id = s.user_id
    WHERE s.created_at > datetime('now', '-1 day')
    ORDER BY s.created_at ASC`).all(req.user.id);
  // Csoportosítás felhasználónként
  const groups = [];
  for (const r of rows) {
    let g = groups.find((x) => x.user_id === r.user_id);
    if (!g) {
      g = { user_id: r.user_id, username: r.username, name: r.name, avatar: r.avatar, stories: [], seen: true };
      groups.push(g);
    }
    g.stories.push({ id: r.id, type: r.type, media: r.media, created_at: r.created_at, seen: !!r.seen });
    if (!r.seen) g.seen = false;
  }
  res.json({ groups });
});

app.post('/api/stories', auth, upload.single('media'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'Adj hozzá egy képet vagy videót.' });
  const type = req.file.mimetype.startsWith('video/') ? 'video' : 'image';
  const info = db.prepare('INSERT INTO stories (user_id, type, media) VALUES (?, ?, ?)')
    .run(req.user.id, type, req.file.filename);
  res.json({ id: info.lastInsertRowid, type, media: req.file.filename });
});

app.post('/api/stories/:id/view', auth, (req, res) => {
  const s = db.prepare('SELECT id FROM stories WHERE id = ?').get(req.params.id);
  if (!s) return res.status(404).json({ error: 'A sztori nem található.' });
  db.prepare('INSERT OR IGNORE INTO story_views (story_id, user_id) VALUES (?, ?)').run(s.id, req.user.id);
  res.json({ ok: true });
});

app.delete('/api/stories/:id', auth, (req, res) => {
  const s = db.prepare('SELECT * FROM stories WHERE id = ?').get(req.params.id);
  if (!s) return res.status(404).json({ error: 'A sztori nem található.' });
  if (s.user_id !== req.user.id) return res.status(403).json({ error: 'Ez nem a te sztorid.' });
  fs.rmSync(path.join(UPLOAD_DIR, s.media), { force: true });
  db.prepare('DELETE FROM stories WHERE id = ?').run(s.id);
  res.json({ ok: true });
});

// ---------- Keresés ----------
app.get('/api/search', auth, (req, res) => {
  const q = String(req.query.q || '').trim();
  if (!q) return res.json({ users: [], posts: [] });
  const like = '%' + q.replace(/[%_]/g, ' ') + '%';
  const users = db.prepare(`
    SELECT id, username, name, bio, avatar,
      (SELECT COUNT(*) FROM follows f WHERE f.following_id = users.id) AS follower_count
    FROM users WHERE username LIKE ? OR name LIKE ? ORDER BY username LIMIT 12`).all(like, like);
  const posts = db.prepare(postSelect + " WHERE p.caption LIKE ? ORDER BY p.created_at DESC LIMIT 20")
    .all(req.user.id, req.user.id, req.user.id, like);
  res.json({ users, posts });
});

// ---------- Végpontok: posztok ----------
const postSelect = `
  SELECT p.*, u.username, u.name, u.avatar, u.is_admin AS author_is_admin,
    (SELECT COUNT(*) FROM likes l WHERE l.post_id = p.id) AS like_count,
    (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comment_count,
    EXISTS(SELECT 1 FROM likes l WHERE l.post_id = p.id AND l.user_id = ?) AS liked,
    EXISTS(SELECT 1 FROM follows f WHERE f.follower_id = ? AND f.following_id = u.id) AS following,
    EXISTS(SELECT 1 FROM saves s WHERE s.post_id = p.id AND s.user_id = ?) AS saved
  FROM posts p JOIN users u ON u.id = p.user_id`;

app.get('/api/feed', auth, (req, res) => {
  const rows = db.prepare(postSelect + ' ORDER BY p.created_at DESC, p.id DESC').all(req.user.id, req.user.id, req.user.id);
  res.json({ posts: rows });
});

app.get('/api/reels', auth, (req, res) => {
  const rows = db.prepare(postSelect + " WHERE p.type = 'video' ORDER BY p.created_at DESC, p.id DESC").all(req.user.id, req.user.id, req.user.id);
  res.json({ posts: rows });
});

app.post('/api/posts', auth, upload.single('media'), (req, res) => {
  const caption = String(req.body.caption || '').slice(0, 2000);
  let type = req.body.type;
  let media = null;
  if (req.file) {
    const isVideo = req.file.mimetype.startsWith('video/');
    type = isVideo ? 'video' : 'image';
    media = req.file.filename;
  } else {
    type = 'text';
  }
  if (type === 'text' && !caption.trim())
    return res.status(400).json({ error: 'Írj valami szöveget a poszthoz.' });
  const info = db.prepare('INSERT INTO posts (user_id, type, caption, media) VALUES (?, ?, ?, ?)')
    .run(req.user.id, type, caption, media);
  const post = db.prepare(postSelect + ' WHERE p.id = ?').get(req.user.id, req.user.id, req.user.id, info.lastInsertRowid);
  res.json({ post });
});

app.delete('/api/posts/:id', auth, (req, res) => {
  const post = db.prepare('SELECT * FROM posts WHERE id = ?').get(req.params.id);
  if (!post) return res.status(404).json({ error: 'A poszt nem található.' });
  if (post.user_id !== req.user.id && !req.user.is_admin)
    return res.status(403).json({ error: 'Ez nem a te posztod.' });
  if (post.media) fs.rmSync(path.join(UPLOAD_DIR, post.media), { force: true });
  db.prepare('DELETE FROM posts WHERE id = ?').run(post.id);
  res.json({ ok: true });
});

// Értesítés létrehozása (nem a saját magunknak)
function notify(userId, actorId, type, postId = null) {
  if (userId === actorId) return;
  db.prepare('INSERT INTO notifications (user_id, actor_id, type, post_id) VALUES (?, ?, ?, ?)')
    .run(userId, actorId, type, postId);
}

app.post('/api/posts/:id/like', auth, (req, res) => {
  const post = db.prepare('SELECT id, user_id FROM posts WHERE id = ?').get(req.params.id);
  if (!post) return res.status(404).json({ error: 'A poszt nem található.' });
  const exists = db.prepare('SELECT 1 FROM likes WHERE post_id = ? AND user_id = ?')
    .get(post.id, req.user.id);
  if (exists) db.prepare('DELETE FROM likes WHERE post_id = ? AND user_id = ?').run(post.id, req.user.id);
  else {
    db.prepare('INSERT INTO likes (post_id, user_id) VALUES (?, ?)').run(post.id, req.user.id);
    notify(post.user_id, req.user.id, 'like', post.id);
  }
  const count = db.prepare('SELECT COUNT(*) AS c FROM likes WHERE post_id = ?').get(post.id).c;
  res.json({ liked: !exists, like_count: count });
});

// Mentés (könyvjelző) ki/bekapcsolása
app.post('/api/posts/:id/save', auth, (req, res) => {
  const post = db.prepare('SELECT id FROM posts WHERE id = ?').get(req.params.id);
  if (!post) return res.status(404).json({ error: 'A poszt nem található.' });
  const exists = db.prepare('SELECT 1 FROM saves WHERE post_id = ? AND user_id = ?')
    .get(post.id, req.user.id);
  if (exists) db.prepare('DELETE FROM saves WHERE post_id = ? AND user_id = ?').run(post.id, req.user.id);
  else db.prepare('INSERT INTO saves (post_id, user_id) VALUES (?, ?)').run(post.id, req.user.id);
  res.json({ saved: !exists });
});

// Mentett posztjaim
app.get('/api/me/saved', auth, (req, res) => {
  const rows = db.prepare(postSelect + ` WHERE EXISTS(SELECT 1 FROM saves s WHERE s.post_id = p.id AND s.user_id = ?)
    ORDER BY p.created_at DESC`)
    .all(req.user.id, req.user.id, req.user.id, req.user.id);
  res.json({ posts: rows });
});

app.get('/api/posts/:id/comments', auth, (req, res) => {
  const rows = db.prepare(`
    SELECT c.*, u.username, u.name, u.avatar FROM comments c
    JOIN users u ON u.id = c.user_id
    WHERE c.post_id = ? ORDER BY c.created_at ASC`).all(req.params.id);
  res.json({ comments: rows });
});

app.post('/api/posts/:id/comments', auth, (req, res) => {
  const text = String(req.body.text || '').trim().slice(0, 1000);
  if (!text) return res.status(400).json({ error: 'A komment nem lehet üres.' });
  const post = db.prepare('SELECT id, user_id FROM posts WHERE id = ?').get(req.params.id);
  if (!post) return res.status(404).json({ error: 'A poszt nem található.' });
  const info = db.prepare('INSERT INTO comments (post_id, user_id, text) VALUES (?, ?, ?)')
    .run(post.id, req.user.id, text);
  notify(post.user_id, req.user.id, 'comment', post.id);
  const comment = db.prepare(`
    SELECT c.*, u.username, u.name, u.avatar FROM comments c
    JOIN users u ON u.id = c.user_id WHERE c.id = ?`).get(info.lastInsertRowid);
  const count = db.prepare('SELECT COUNT(*) AS c FROM comments WHERE post_id = ?').get(post.id).c;
  res.json({ comment, comment_count: count });
});

// Saját komment törlése (vagy admin bármelyiket)
app.delete('/api/posts/:id/comments/:cid', auth, (req, res) => {
  const c = db.prepare('SELECT * FROM comments WHERE id = ? AND post_id = ?')
    .get(req.params.cid, req.params.id);
  if (!c) return res.status(404).json({ error: 'A komment nem található.' });
  if (c.user_id !== req.user.id && !req.user.is_admin)
    return res.status(403).json({ error: 'Ez nem a te kommented.' });
  db.prepare('DELETE FROM comments WHERE id = ?').run(c.id);
  const count = db.prepare('SELECT COUNT(*) AS c FROM comments WHERE post_id = ?').get(req.params.id).c;
  res.json({ ok: true, comment_count: count });
});

// Poszt szerkesztése (csak a szerző)
app.patch('/api/posts/:id', auth, (req, res) => {
  const post = db.prepare('SELECT * FROM posts WHERE id = ?').get(req.params.id);
  if (!post) return res.status(404).json({ error: 'A poszt nem található.' });
  if (post.user_id !== req.user.id)
    return res.status(403).json({ error: 'Ez nem a te posztod.' });
  const caption = String(req.body.caption || '').slice(0, 2000);
  if (post.type === 'text' && !caption.trim())
    return res.status(400).json({ error: 'A szöveges poszt nem lehet üres.' });
  db.prepare('UPDATE posts SET caption = ? WHERE id = ?').run(caption, post.id);
  const updated = db.prepare(postSelect + ' WHERE p.id = ?')
    .get(req.user.id, req.user.id, req.user.id, post.id);
  res.json({ post: updated });
});

// ---------- Végpontok: profil / követés ----------
function profileQuery(meId, username) {
  return db.prepare(`
    SELECT u.id, u.username, u.name, u.bio, u.avatar, u.is_admin, u.created_at,
      (SELECT COUNT(*) FROM posts p WHERE p.user_id = u.id) AS post_count,
      (SELECT COUNT(*) FROM follows f WHERE f.following_id = u.id) AS follower_count,
      (SELECT COUNT(*) FROM follows f WHERE f.follower_id = u.id) AS following_count,
      EXISTS(SELECT 1 FROM follows f WHERE f.follower_id = ? AND f.following_id = u.id) AS following
    FROM users u WHERE u.username = ?`).get(meId, username);
}

app.get('/api/users/:username', auth, (req, res) => {
  const user = profileQuery(req.user.id, req.params.username.toLowerCase());
  if (!user) return res.status(404).json({ error: 'A felhasználó nem található.' });
  const posts = db.prepare(postSelect + ' WHERE p.user_id = ? ORDER BY p.created_at DESC')
    .all(req.user.id, req.user.id, req.user.id, user.id);
  res.json({ user, posts });
});

app.post('/api/users/:username/follow', auth, (req, res) => {
  const target = db.prepare('SELECT id FROM users WHERE username = ?').get(req.params.username.toLowerCase());
  if (!target) return res.status(404).json({ error: 'A felhasználó nem található.' });
  if (target.id === req.user.id) return res.status(400).json({ error: 'Saját magad nem követheted.' });
  const exists = db.prepare('SELECT 1 FROM follows WHERE follower_id = ? AND following_id = ?')
    .get(req.user.id, target.id);
  if (exists) db.prepare('DELETE FROM follows WHERE follower_id = ? AND following_id = ?')
    .run(req.user.id, target.id);
  else {
    db.prepare('INSERT INTO follows (follower_id, following_id) VALUES (?, ?)')
      .run(req.user.id, target.id);
    notify(target.id, req.user.id, 'follow');
  }
  const followers = db.prepare('SELECT COUNT(*) AS c FROM follows WHERE following_id = ?')
    .get(target.id).c;
  res.json({ following: !exists, follower_count: followers });
});

// ---------- Értesítések ----------
app.get('/api/notifications', auth, (req, res) => {
  const rows = db.prepare(`
    SELECT n.id, n.type, n.post_id, n.seen, n.created_at,
      a.username AS actor_username, a.name AS actor_name, a.avatar AS actor_avatar,
      p.caption AS post_caption, p.type AS post_type, p.media AS post_media
    FROM notifications n
    JOIN users a ON a.id = n.actor_id
    LEFT JOIN posts p ON p.id = n.post_id
    WHERE n.user_id = ?
    ORDER BY n.created_at DESC, n.id DESC
    LIMIT 50`).all(req.user.id);
  const unread = db.prepare('SELECT COUNT(*) AS c FROM notifications WHERE user_id = ? AND seen = 0')
    .get(req.user.id).c;
  res.json({ notifications: rows, unread });
});

app.post('/api/notifications/read', auth, (req, res) => {
  db.prepare('UPDATE notifications SET seen = 1 WHERE user_id = ? AND seen = 0').run(req.user.id);
  res.json({ ok: true, unread: 0 });
});

// ---------- Követő / követett listák ----------
const userListSQL = `
  SELECT u.id, u.username, u.name, u.bio, u.avatar,
    (SELECT COUNT(*) FROM follows f WHERE f.following_id = u.id) AS follower_count,
    EXISTS(SELECT 1 FROM follows f WHERE f.follower_id = ? AND f.following_id = u.id) AS following
  FROM users u`;

app.get('/api/users/:username/followers', auth, (req, res) => {
  const target = db.prepare('SELECT id FROM users WHERE username = ?').get(req.params.username.toLowerCase());
  if (!target) return res.status(404).json({ error: 'A felhasználó nem található.' });
  const users = db.prepare(userListSQL + `
    WHERE u.id IN (SELECT follower_id FROM follows WHERE following_id = ?)
    ORDER BY u.name`).all(req.user.id, target.id);
  res.json({ users });
});

app.get('/api/users/:username/following', auth, (req, res) => {
  const target = db.prepare('SELECT id FROM users WHERE username = ?').get(req.params.username.toLowerCase());
  if (!target) return res.status(404).json({ error: 'A felhasználó nem található.' });
  const users = db.prepare(userListSQL + `
    WHERE u.id IN (SELECT following_id FROM follows WHERE follower_id = ?)
    ORDER BY u.name`).all(req.user.id, target.id);
  res.json({ users });
});

// ---------- Admin felület ----------
// Összesítő statisztika
app.get('/api/admin/stats', auth, adminOnly, (req, res) => {
  const c = (sql) => db.prepare(sql).get().c;
  res.json({
    users: c('SELECT COUNT(*) AS c FROM users'),
    admins: c('SELECT COUNT(*) AS c FROM users WHERE is_admin = 1'),
    posts: c('SELECT COUNT(*) AS c FROM posts'),
    images: c("SELECT COUNT(*) AS c FROM posts WHERE type = 'image'"),
    videos: c("SELECT COUNT(*) AS c FROM posts WHERE type = 'video'"),
    texts: c("SELECT COUNT(*) AS c FROM posts WHERE type = 'text'"),
    comments: c('SELECT COUNT(*) AS c FROM comments'),
    likes: c('SELECT COUNT(*) AS c FROM likes'),
    follows: c('SELECT COUNT(*) AS c FROM follows'),
    stories: c('SELECT COUNT(*) AS c FROM stories'),
    saves: c('SELECT COUNT(*) AS c FROM saves'),
    new_users_24h: c("SELECT COUNT(*) AS c FROM users WHERE created_at > datetime('now', '-1 day')"),
    new_posts_24h: c("SELECT COUNT(*) AS c FROM posts WHERE created_at > datetime('now', '-1 day')")
  });
});

// Összes felhasználó részletesen
app.get('/api/admin/users', auth, adminOnly, (req, res) => {
  const users = db.prepare(`
    SELECT u.id, u.username, u.name, u.email, u.avatar, u.bio, u.is_admin, u.created_at,
      (SELECT COUNT(*) FROM posts p WHERE p.user_id = u.id) AS post_count,
      (SELECT COUNT(*) FROM follows f WHERE f.following_id = u.id) AS follower_count,
      (SELECT COUNT(*) FROM follows f WHERE f.follower_id = u.id) AS following_count,
      (SELECT COUNT(*) FROM comments c WHERE c.user_id = u.id) AS comment_count
    FROM users u ORDER BY u.created_at DESC`).all();
  res.json({ users });
});

// Jogosultság módosítása (admin ki/be)
app.patch('/api/admin/users/:id', auth, adminOnly, (req, res) => {
  const id = Number(req.params.id);
  const target = db.prepare('SELECT id, username, is_admin FROM users WHERE id = ?').get(id);
  if (!target) return res.status(404).json({ error: 'A felhasználó nem található.' });
  if (target.id === req.user.id)
    return res.status(400).json({ error: 'Saját magad adminjogát nem változtathatod meg.' });
  const makeAdmin = req.body && (req.body.is_admin === true || req.body.is_admin === 1);
  db.prepare('UPDATE users SET is_admin = ? WHERE id = ?').run(makeAdmin ? 1 : 0, id);
  res.json({ id, is_admin: !!makeAdmin });
});

// Felhasználó törlése (posztokkal, sztorikkal együtt)
app.delete('/api/admin/users/:id', auth, adminOnly, (req, res) => {
  const id = Number(req.params.id);
  const target = db.prepare('SELECT id, username, avatar FROM users WHERE id = ?').get(id);
  if (!target) return res.status(404).json({ error: 'A felhasználó nem található.' });
  if (target.id === req.user.id)
    return res.status(400).json({ error: 'Saját magad nem törölheted.' });
  // Fájlok begyűjtése törléshez
  const files = db.prepare('SELECT media FROM posts WHERE user_id = ? AND media IS NOT NULL').all(id)
    .concat(db.prepare('SELECT media FROM stories WHERE user_id = ?').all(id))
    .map((r) => r.media).filter(Boolean);
  if (target.avatar) files.push(target.avatar);
  db.prepare('DELETE FROM users WHERE id = ?').run(id); // cascade: posztok, lájkok, kommentek, követések, sztorik
  files.forEach((f) => fs.rmSync(path.join(UPLOAD_DIR, f), { force: true }));
  res.json({ ok: true, deleted_files: files.length });
});

// Összes poszt (moderációhoz)
app.get('/api/admin/posts', auth, adminOnly, (req, res) => {
  const rows = db.prepare(postSelect + ' ORDER BY p.created_at DESC, p.id DESC LIMIT 100')
    .all(req.user.id, req.user.id, req.user.id);
  res.json({ posts: rows });
});

// Bárkinek a posztjának törlése (moderáció)
app.delete('/api/admin/posts/:id', auth, adminOnly, (req, res) => {
  const post = db.prepare('SELECT * FROM posts WHERE id = ?').get(req.params.id);
  if (!post) return res.status(404).json({ error: 'A poszt nem található.' });
  if (post.media) fs.rmSync(path.join(UPLOAD_DIR, post.media), { force: true });
  db.prepare('DELETE FROM posts WHERE id = ?').run(post.id);
  res.json({ ok: true });
});

// ---------- Letöltés (publikus) ----------
const WIN_ZIP = path.join(__dirname, 'dist', 'friss-windows.zip');
const SRC_ZIP = path.join(__dirname, 'dist', 'friss-forras.zip');

app.get('/letoltes', (req, res) => {
  const hasWin = fs.existsSync(WIN_ZIP);
  const hasSrc = fs.existsSync(SRC_ZIP);
  const winSize = hasWin ? (fs.statSync(WIN_ZIP).size / 1024 / 1024).toFixed(0) : null;
  const srcSize = hasSrc ? (fs.statSync(SRC_ZIP).size / 1024 / 1024).toFixed(1) : null;
  res.type('html').send(`<!doctype html>
<html lang="hu">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Friss — letöltés</title>
<link rel="stylesheet" href="/fonts.css">
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { background: #0a0a0b; color: #f2f2f0; font-family: 'Space Grotesk', system-ui, sans-serif;
         min-height: 100vh; display: flex; flex-direction: column; align-items: center; justify-content: center;
         padding: 40px 18px; }
  .kicker { font-family: 'IBM Plex Mono', monospace; font-size: .72rem; letter-spacing: .22em;
            color: #c6f24e; text-transform: uppercase; margin-bottom: 14px; }
  h1 { font-size: clamp(2rem, 6vw, 3.2rem); font-weight: 700; letter-spacing: -.03em; line-height: 1.05; }
  h1 em { font-style: normal; color: #c6f24e; }
  .sub { color: #9a9a97; margin: 14px 0 34px; max-width: 520px; text-align: center; line-height: 1.55; }
  .cards { display: flex; gap: 18px; flex-wrap: wrap; justify-content: center; width: 100%; max-width: 860px; }
  .card { background: #131315; border: 1px solid #232326; border-radius: 18px; padding: 26px 24px;
          flex: 1 1 260px; max-width: 380px; display: flex; flex-direction: column; gap: 10px; }
  .card h2 { font-size: 1.15rem; letter-spacing: -.01em; }
  .card p { color: #9a9a97; font-size: .9rem; line-height: 1.55; flex: 1; }
  .meta { font-family: 'IBM Plex Mono', monospace; font-size: .72rem; color: #6d6d6a; }
  .btn { display: inline-block; background: #c6f24e; color: #0a0a0b; text-decoration: none; text-align: center;
         font-weight: 700; padding: 13px 18px; border-radius: 12px; font-size: .95rem; transition: transform .15s; }
  .btn:hover { transform: translateY(-2px); }
  .btn.ghost { background: transparent; color: #c6f24e; border: 1px solid #c6f24e; }
  .steps { margin-top: 6px; padding-left: 18px; color: #9a9a97; font-size: .85rem; line-height: 1.7; }
  footer { margin-top: 36px; font-family: 'IBM Plex Mono', monospace; font-size: .72rem; color: #55555;
           text-align: center; line-height: 1.8; }
  footer a { color: #c6f24e; text-decoration: none; }
</style>
</head>
<body>
  <span class="kicker">/// Friss — letöltés</span>
  <h1>Vidd magaddal a <em>Friss</em>-et.</h1>
  <p class="sub">Telepíthető asztali app Windowsra, vagy azonnal használható webes verzió — a választás a tiéd.</p>

  <div class="cards">
    <div class="card">
      <h2>💻 Asztali app — Windows</h2>
      <p>Önálló alkalmazás: nem kell hozzá böngésző, a saját gépeden fut, az adataid is ott maradnak. Csomagold ki, és futtasd a <b>Friss.exe</b>-t.</p>
      <span class="meta">Friss-Windows.zip · ${winSize ? winSize + ' MB' : 'előkészítés alatt'} · Windows 10/11 64-bit</span>
      ${hasWin ? '<a class="btn" href="/letoltes/friss-windows.zip">Letöltés ↓</a>' : '<span class="btn ghost" style="opacity:.5">Előkészítés alatt…</span>'}
    </div>
    <div class="card">
      <h2>📱 Telepíthető app — Android és számítógép</h2>
      <p>Az app ikonja a kezdőképernyődön landol, önálló ablakban nyílik — mintha igazi app lenne. Bármilyen Android telefonon működik.</p>
      <ol class="steps">
        <li><b>Android:</b> nyisd meg Chrome-ban a linket → ⋮ menü → <b>Hozzáadás a kezdőképernyőhöz</b></li>
        <li><b>Számítógép (Chrome/Edge):</b> címsor végén a <b>Telepítés</b> ikon</li>
        <li><b>iPhone/iPad:</b> Megosztás → <b>Hozzáadás a kezdőképernyőhöz</b></li>
        <li>Az ikon megjelenik a kezdőképernyőn — az app külön ablakban nyílik</li>
      </ol>
      <a class="btn ghost" href="/">Megnyitás a böngészőben →</a>
    </div>
    <div class="card">
      <h2>⚙️ Forráskód — saját szerverre</h2>
      <p>Telepítsd a saját gépedre vagy szerveredre: Node.js 18+ szükséges, két parancs az induláshoz.</p>
      <ol class="steps">
        <li><code>npm install</code></li>
        <li><code>npm start</code></li>
        <li>Megnyitás: localhost:3000</li>
      </ol>
      <span class="meta">friss-forras.zip · ${srcSize ? srcSize + ' MB' : 'előkészítés alatt'}</span>
      ${hasSrc ? '<a class="btn ghost" href="/letoltes/friss-forras.zip">Forráskód letöltése ↓</a>' : ''}
    </div>
  </div>

  <footer>
    verzió 1.0 · 2026. december<br>
    <a href="/aszf">ÁSZF</a> · <a href="/adatvedelem">Adatvédelem</a> · <a href="/">← Vissza az apphoz</a>
  </footer>
</body>
</html>`);
});

function sendZip(res, file, name) {
  if (!fs.existsSync(file)) return res.status(404).send('A csomag még nem érhető el.');
  res.download(file, name);
}
app.get('/letoltes/friss-windows.zip', (req, res) => sendZip(res, WIN_ZIP, 'Friss-Windows.zip'));
app.get('/letoltes/friss-forras.zip', (req, res) => sendZip(res, SRC_ZIP, 'Friss-forras.zip'));

// ---------- Hibakezelés ----------
app.use((err, req, res, next) => {
  if (err) return res.status(400).json({ error: err.message || 'Szerverhiba.' });
  next();
});

// Indítás: az adatbázis-réteg inicializálása után (sql.js betöltés)
db.init()
  .then(() => {
    app.listen(PORT, HOST, () => {
      console.log(`🚀 Friss szerver fut: http://localhost:${PORT} (${HOST})`);
    });
  })
  .catch((e) => {
    console.error('❌ Adatbázis-hiba:', e);
    process.exit(1);
  });

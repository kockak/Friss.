// Friss — adatbázis-réteg: sql.js (WASM SQLite)
// Platformfüggetlen: ugyanaz a kód fut a webes szerveren és az asztali (Electron) appban is,
// natív fordítás nélkül. Minden írás után azonnal, atomikusan a lemezre kerül.
const path = require('path');
const fs = require('fs');
const bcrypt = require('bcryptjs');
const initSqlJs = require('sql.js');

const DATA_DIR = process.env.FRISS_DATA_DIR || path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'app.db');

let db = null; // sql.js Database példány (init() után)

// Atomikus mentés: írás ideiglenes fájlba, majd átnevezés —
// így összeomlás sem tud sérült (félig írt) adatbázist hagyni maga után.
function persist() {
  if (!db) return;
  const tmp = DB_FILE + '.tmp';
  fs.writeFileSync(tmp, Buffer.from(db.export()));
  fs.renameSync(tmp, DB_FILE);
}

// jobb-sqlite3-kompatibilis réteg: prepare().get/.run/.all, exec, pragma
function makeParams(params) {
  // JSON-ból érkező bool → 1/0 (SQLite nem köt booleant)
  return params.map((p) => (typeof p === 'boolean' ? (p ? 1 : 0) : p));
}
function shimPrepare(sql) {
  return {
    get(...params) {
      const stmt = db.prepare(sql);
      try {
        if (params.length) stmt.bind(makeParams(params));
        if (stmt.step()) return stmt.getAsObject();
        return undefined;
      } finally {
        stmt.free();
      }
    },
    all(...params) {
      const rows = [];
      const stmt = db.prepare(sql);
      try {
        if (params.length) stmt.bind(makeParams(params));
        while (stmt.step()) rows.push(stmt.getAsObject());
        return rows;
      } finally {
        stmt.free();
      }
    },
    run(...params) {
      if (params.length) db.run(sql, makeParams(params));
      else db.run(sql);
      const changes = db.getRowsModified();
      const r = db.exec('SELECT last_insert_rowid() AS id');
      const lastInsertRowid = r.length && r[0].values.length ? r[0].values[0][0] : 0;
      persist();
      return { changes, lastInsertRowid };
    },
  };
}
function shimExec(sql) {
  db.exec(sql);
  persist();
}
function shimPragma(s) {
  try {
    db.exec('PRAGMA ' + s);
  } catch {
    // pl. journal_mode WAL nem értelmezés memória-alapú SQLite-ban — nem baj
  }
}

async function init() {
  if (db) return;
  const SQL = await initSqlJs();
  fs.mkdirSync(DATA_DIR, { recursive: true });
  let bytes = null;
  try {
    bytes = fs.readFileSync(DB_FILE);
  } catch {}
  db = bytes && bytes.length ? new SQL.Database(bytes) : new SQL.Database();
  shimPragma('foreign_keys = ON');

  // ---------- Séma ----------
  shimExec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  bio TEXT DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS posts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  type TEXT NOT NULL CHECK (type IN ('image','video','text')),
  caption TEXT DEFAULT '',
  media TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS likes (
  post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  PRIMARY KEY (post_id, user_id)
);

CREATE TABLE IF NOT EXISTS comments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  text TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS follows (
  follower_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  following_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  PRIMARY KEY (follower_id, following_id)
);

CREATE TABLE IF NOT EXISTS stories (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  type TEXT NOT NULL CHECK (type IN ('image','video')),
  media TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS story_views (
  story_id INTEGER NOT NULL REFERENCES stories(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  PRIMARY KEY (story_id, user_id)
);
`);

  // Migrációk a régebbi adatbázisokhoz
  const userCols = shimPrepare('PRAGMA table_info(users)').all().map((c) => c.name);
  if (!userCols.includes('avatar')) shimExec('ALTER TABLE users ADD COLUMN avatar TEXT');
  if (!userCols.includes('email')) shimExec('ALTER TABLE users ADD COLUMN email TEXT');
  if (!userCols.includes('is_admin')) shimExec('ALTER TABLE users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0');
  shimExec('CREATE UNIQUE INDEX IF NOT EXISTS users_email_idx ON users(email) WHERE email IS NOT NULL');
  shimExec(`CREATE TABLE IF NOT EXISTS saves (
  post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (post_id, user_id)
)`);
  shimExec(`CREATE TABLE IF NOT EXISTS notifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  actor_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  type TEXT NOT NULL CHECK (type IN ('like','comment','follow')),
  post_id INTEGER REFERENCES posts(id) ON DELETE CASCADE,
  seen INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
)`);
  shimExec('CREATE INDEX IF NOT EXISTS notif_user_idx ON notifications(user_id, seen, created_at)');

  // ---------- Új táblák: üzenetek, hívások, WebRTC jelzések, bejelentések ----------
  shimExec(`CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  receiver_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  text TEXT NOT NULL,
  seen INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
)`);
  shimExec('CREATE INDEX IF NOT EXISTS msg_pair_idx ON messages(sender_id, receiver_id, id)');
  shimExec('CREATE INDEX IF NOT EXISTS msg_recv_idx ON messages(receiver_id, seen, id)');

  shimExec(`CREATE TABLE IF NOT EXISTS calls (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  caller_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  callee_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('voice','video')),
  status TEXT NOT NULL DEFAULT 'ringing' CHECK (status IN ('ringing','active','ended','missed','rejected')),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  answered_at TEXT,
  ended_at TEXT
)`);
  shimExec('CREATE INDEX IF NOT EXISTS calls_callee_idx ON calls(callee_id, status, created_at)');

  shimExec(`CREATE TABLE IF NOT EXISTS signals (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  call_id INTEGER,
  from_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  to_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,
  payload TEXT NOT NULL,
  seen INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
)`);
  shimExec('CREATE INDEX IF NOT EXISTS sig_to_idx ON signals(to_id, call_id, id)');

  shimExec(`CREATE TABLE IF NOT EXISTS reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  reporter_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  target_type TEXT NOT NULL CHECK (target_type IN ('user','post')),
  target_id INTEGER NOT NULL,
  target_user_id INTEGER,
  reason TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','resolved','dismissed')),
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
)`);

  // Értesítés-típus bővítés: 'report' (a CHECK korlátozás miatt tábla-áépítés kell)
  const notifRow = shimPrepare(`SELECT sql FROM sqlite_master WHERE type='table' AND name='notifications'`).get();
  if (notifRow && !String(notifRow.sql || '').includes("'report'")) {
    shimPragma('foreign_keys = OFF');
    shimExec(`CREATE TABLE notifications_new (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  actor_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  type TEXT NOT NULL CHECK (type IN ('like','comment','follow','report')),
  post_id INTEGER REFERENCES posts(id) ON DELETE CASCADE,
  seen INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
)`);
    shimExec(`INSERT INTO notifications_new (id, user_id, actor_id, type, post_id, seen, created_at)
              SELECT id, user_id, actor_id, type, post_id, seen, created_at FROM notifications`);
    shimExec('DROP TABLE notifications');
    shimExec('ALTER TABLE notifications_new RENAME TO notifications');
    shimExec('CREATE INDEX IF NOT EXISTS notif_user_idx ON notifications(user_id, seen, created_at)');
    shimPragma('foreign_keys = ON');
    console.log('🧩 Értesítések bővítve: report típus');
  }

  // Migráció: régi emailek kitöltése
  shimPrepare(`UPDATE users SET email = username || '@friss.hu'
            WHERE email IS NULL AND username IN ('demo','anna','david','zsofi','teszt')`).run();

  // Nincs alapértelmezett vagy nyilvánosan ismert admin-fiók.

  persist();
}

module.exports = {
  init,
  prepare: (sql) => {
    if (!db) throw new Error('Az adatbázis nincs inicializálva (hívd meg: await db.init()).');
    return shimPrepare(sql);
  },
  exec: (sql) => {
    if (!db) throw new Error('Az adatbázis nincs inicializálva.');
    shimExec(sql);
  },
  pragma: (s) => {
    if (!db) throw new Error('Az adatbázis nincs inicializálva.');
    shimPragma(s);
  },
};

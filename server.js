const express = require('express'), bcrypt = require('bcryptjs'), jwt = require('jsonwebtoken'), Database = require('better-sqlite3');
const db = new Database('snappy.db'), SECRET = process.env.JWT_SECRET || 'change-me-in-production';

db.exec(`
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL COLLATE NOCASE, password TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS friends(from_id INTEGER, to_id INTEGER, status TEXT DEFAULT 'pending', PRIMARY KEY(from_id, to_id));
CREATE TABLE IF NOT EXISTS dismissed(user_id INTEGER, other_id INTEGER, PRIMARY KEY(user_id, other_id));
CREATE TABLE IF NOT EXISTS posts(id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, content TEXT, norm TEXT, created_at INTEGER);
`);
// Extra user columns (safe to run every time, and upgrades an older snappy.db)
for (const c of ['birthday TEXT', 'bio TEXT', 'email TEXT', 'phone TEXT', 'hidden INTEGER DEFAULT 0', 'allow_requests INTEGER DEFAULT 1',
  'show_birthday INTEGER DEFAULT 0', 'show_age INTEGER DEFAULT 0', 'created_at INTEGER', 'last_login INTEGER', 'login_count INTEGER DEFAULT 0', 'banned INTEGER DEFAULT 0']) {
  try { db.exec('ALTER TABLE users ADD COLUMN ' + c); } catch (e) { /* column already exists */ }
}

const app = express();
app.use(express.json({ limit: '10kb' }));
app.use(express.static('public'));
const bad = (res, m, c = 400) => res.status(c).json({ error: m });

const ageOf = b => {
  const d = new Date(b), n = new Date();
  let a = n.getFullYear() - d.getFullYear();
  const m = n.getMonth() - d.getMonth();
  if (m < 0 || (m === 0 && n.getDate() < d.getDate())) a--;
  return a;
};

// ---------- Login check ----------
function auth(req, res, next) {
  try { req.user = jwt.verify((req.headers.authorization || '').replace('Bearer ', ''), SECRET); }
  catch (e) { return bad(res, 'Please log in', 401); }
  const u = db.prepare('SELECT banned FROM users WHERE id=?').get(req.user.id);
  if (!u || u.banned) return bad(res, 'Please log in', 401);
  next();
}
const token = (id, username) => ({ token: jwt.sign({ id, username }, SECRET, { expiresIn: '7d' }), username });

// ---------- Register and login ----------
function passwordProblem(p, username) {
  if (p.length < 8) return 'Password must be at least 8 characters';
  if (!/[a-z]/.test(p) || !/[A-Z]/.test(p)) return 'Password needs a capital letter and a small letter';
  if (!/[0-9]/.test(p)) return 'Password needs at least one number';
  if (p.toLowerCase().includes(username.toLowerCase())) return 'Password can’t contain your username';
  return null;
}
app.post('/api/register', (req, res) => {
  const u = String(req.body.username || '').trim(), p = String(req.body.password || '');
  if (!/^[a-zA-Z][a-zA-Z0-9_]{2,19}$/.test(u)) return bad(res, 'Username must be 3-20 characters, start with a letter, and use only letters, numbers or _');
  const problem = passwordProblem(p, u);
  if (problem) return bad(res, problem);
  try {
    const r = db.prepare('INSERT INTO users(username,password,created_at) VALUES(?,?,?)').run(u, bcrypt.hashSync(p, 10), Date.now());
    res.json(token(r.lastInsertRowid, u));
  } catch (e) { bad(res, 'Username already taken'); }
});
app.post('/api/login', (req, res) => {
  const u = db.prepare('SELECT * FROM users WHERE username=?').get(String(req.body.username || '').trim());
  if (!u || !bcrypt.compareSync(String(req.body.password || ''), u.password)) return bad(res, 'Wrong username or password', 401);
  if (u.banned) return bad(res, 'This account has been suspended', 403);
  db.prepare('UPDATE users SET last_login=?, login_count=COALESCE(login_count,0)+1 WHERE id=?').run(Date.now(), u.id);
  res.json(token(u.id, u.username));
});

// ---------- GRAPH + BFS ----------
class Graph {
  constructor() { this.adj = new Map(); }
  addEdge(a, b) {
    if (!this.adj.has(a)) this.adj.set(a, new Set());
    if (!this.adj.has(b)) this.adj.set(b, new Set());
    this.adj.get(a).add(b); this.adj.get(b).add(a);
  }
  neighbors(v) { return this.adj.get(v) || new Set(); }
  bfs(start, maxDepth = 2) {
    const level = new Map([[start, 0]]), queue = [start];
    while (queue.length) {
      const u = queue.shift();
      if (level.get(u) === maxDepth) continue;
      for (const v of this.neighbors(u)) if (!level.has(v)) { level.set(v, level.get(u) + 1); queue.push(v); }
    }
    return level;
  }
  suggestions(start) {
    const level = this.bfs(start, 2), out = [];
    for (const [v, l] of level) if (l === 2) out.push({ id: v, mutual: [...this.neighbors(v)].filter(n => level.get(n) === 1) });
    return out;
  }
}
function loadGraph() {
  const g = new Graph();
  for (const r of db.prepare("SELECT from_id,to_id FROM friends WHERE status='accepted'").all()) g.addEdge(r.from_id, r.to_id);
  return g;
}
const nameOf = id => db.prepare('SELECT username FROM users WHERE id=?').get(id).username;

// ---------- Friends ----------
app.get('/api/people', auth, (req, res) => {
  const q = String(req.query.q || '').trim().replace(/[%_]/g, ''), me = req.user.id;
  if (!q) return res.json([]);
  const rows = db.prepare('SELECT id,username FROM users WHERE username LIKE ? AND id!=? AND hidden=0 LIMIT 20').all(q + '%', me);
  res.json(rows.map(u => {
    const r = db.prepare('SELECT from_id,status FROM friends WHERE (from_id=? AND to_id=?) OR (from_id=? AND to_id=?)').get(me, u.id, u.id, me);
    return { ...u, rel: !r ? 'none' : r.status === 'accepted' ? 'friend' : r.from_id === me ? 'sent' : 'received' };
  }));
});
app.post('/api/friends/:id', auth, (req, res) => {
  const me = req.user.id, o = +req.params.id;
  if (o === me || !db.prepare('SELECT 1 FROM users WHERE id=?').get(o)) return bad(res, 'Invalid user');
  if (db.prepare('SELECT 1 FROM friends WHERE from_id=? AND to_id=?').get(o, me))
    db.prepare("UPDATE friends SET status='accepted' WHERE from_id=? AND to_id=?").run(o, me);
  else {
    if (!db.prepare('SELECT allow_requests FROM users WHERE id=?').get(o).allow_requests) return bad(res, 'This user is not accepting friend requests', 403);
    db.prepare('INSERT OR IGNORE INTO friends(from_id,to_id) VALUES(?,?)').run(me, o);
  }
  res.json({ ok: true });
});
app.delete('/api/friends/:id', auth, (req, res) => {
  const me = req.user.id, o = +req.params.id;
  db.prepare('DELETE FROM friends WHERE (from_id=? AND to_id=?) OR (from_id=? AND to_id=?)').run(me, o, o, me);
  res.json({ ok: true });
});
app.get('/api/friends', auth, (req, res) => {
  const me = req.user.id, g = loadGraph(), mine = g.neighbors(me);
  const friends = [...mine].map(id => {
    const mutual = [...g.neighbors(id)].filter(x => mine.has(x));
    const u = db.prepare('SELECT bio,birthday,show_birthday,show_age FROM users WHERE id=?').get(id);
    return {
      id, username: nameOf(id), mutual: mutual.length, via: mutual.slice(0, 3).map(nameOf), bio: u.bio || '',
      birthday: u.show_birthday ? u.birthday : null,
      age: u.show_age && u.birthday ? ageOf(u.birthday) : null
    };
  });
  const requests = db.prepare("SELECT u.id,u.username FROM friends f JOIN users u ON u.id=f.from_id WHERE f.to_id=? AND f.status='pending'").all(me);
  res.json({ friends, requests });
});

// ---------- Suggestions (BFS, 2 levels deep) ----------
app.get('/api/suggestions', auth, (req, res) => {
  const me = req.user.id, g = loadGraph();
  const related = db.prepare('SELECT 1 FROM friends WHERE (from_id=? AND to_id=?) OR (from_id=? AND to_id=?)');
  const dis = db.prepare('SELECT 1 FROM dismissed WHERE user_id=? AND other_id=?');
  const out = [];
  for (const s of g.suggestions(me)) {
    const su = db.prepare('SELECT hidden,allow_requests FROM users WHERE id=?').get(s.id);
    if (su.hidden || !su.allow_requests || related.get(me, s.id, s.id, me) || dis.get(me, s.id)) continue;
    out.push({ id: s.id, username: nameOf(s.id), mutual: s.mutual.length, via: s.mutual.slice(0, 3).map(nameOf) });
  }
  res.json(out.sort((a, b) => b.mutual - a.mutual).slice(0, 10));
});
app.post('/api/suggestions/:id/dismiss', auth, (req, res) => {
  db.prepare('INSERT OR IGNORE INTO dismissed(user_id,other_id) VALUES(?,?)').run(req.user.id, +req.params.id);
  res.json({ ok: true });
});
app.get('/api/graph', auth, (req, res) => {
  const me = req.user.id, g = loadGraph(), level = g.bfs(me, 2);
  const dis = db.prepare('SELECT 1 FROM dismissed WHERE user_id=? AND other_id=?');
  const all = [...level]
    .filter(([id, l]) => !(l === 2 && (dis.get(me, id) || db.prepare('SELECT hidden FROM users WHERE id=?').get(id).hidden)))
    .map(([id, l]) => ({ id, username: nameOf(id), level: l }));
  const nodes = all.filter(n => n.level < 2).concat(all.filter(n => n.level === 2).slice(0, 12));
  const ids = new Set(nodes.map(n => n.id)), edges = [];
  for (const n of nodes) for (const v of g.neighbors(n.id))
    if (ids.has(v) && n.id < v && !(level.get(n.id) === 2 && level.get(v) === 2)) edges.push([n.id, v]);
  res.json({ nodes, edges });
});

// ---------- Posts and feed (with anti-spam) ----------
const HOUR = 36e5, norm = s => s.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
app.post('/api/posts', auth, (req, res) => {
  const me = req.user.id, c = String(req.body.content || '').trim(), n = Date.now(), nm = norm(c);
  if (!c) return bad(res, 'Write something first');
  if (c.length > 280) return bad(res, 'Max 280 characters');
  const mine = db.prepare('SELECT norm,created_at FROM posts WHERE user_id=?').all(me);
  const last = Math.max(0, ...mine.map(p => p.created_at));
  if (n - last < 15000) return bad(res, 'Slow down! Wait ' + Math.ceil((15000 - (n - last)) / 1000) + 's to post again.');
  if (mine.filter(p => n - p.created_at < HOUR).length >= 10) return bad(res, 'Limit reached: 10 posts per hour.');
  if (mine.some(p => p.norm === nm)) return bad(res, 'You already posted that. Write something new!');
  if (/(.)\1{7,}/.test(c) || /\b(\w+)(\s+\1\b){3,}/i.test(c)) return bad(res, 'Please avoid repeating the same character or word.');
  db.prepare('INSERT INTO posts(user_id,content,norm,created_at) VALUES(?,?,?,?)').run(me, c, nm, n);
  res.json({ ok: true });
});
app.get('/api/feed', auth, (req, res) => {
  const me = req.user.id, ids = [me, ...loadGraph().neighbors(me)];
  res.json(db.prepare(`SELECT p.content,p.created_at,u.username FROM posts p JOIN users u ON u.id=p.user_id
    WHERE p.user_id IN (${ids.map(() => '?').join()}) ORDER BY p.created_at DESC LIMIT 50`).all(...ids));
});

// ---------- Settings ----------
app.get('/api/settings', auth, (req, res) => {
  const u = db.prepare('SELECT birthday,bio,email,phone,hidden,allow_requests,show_birthday,show_age FROM users WHERE id=?').get(req.user.id);
  res.json({ ...u, age: u.birthday ? ageOf(u.birthday) : null });
});
app.put('/api/settings/profile', auth, (req, res) => {
  const b = String(req.body.birthday || '').trim(), bio = String(req.body.bio || '').trim().slice(0, 150);
  if (b) {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(b) || isNaN(new Date(b))) return bad(res, 'Please enter a valid birthday');
    if (new Date(b) > new Date()) return bad(res, 'Your birthday can’t be in the future');
    const a = ageOf(b);
    if (a < 13) return bad(res, 'You must be at least 13 to use Snappy');
    if (a > 120) return bad(res, 'Please enter a valid birthday');
  }
  db.prepare('UPDATE users SET birthday=?, bio=? WHERE id=?').run(b || null, bio, req.user.id);
  res.json({ ok: true });
});
app.put('/api/settings/privacy', auth, (req, res) => {
  const f = k => (req.body[k] ? 1 : 0);
  db.prepare('UPDATE users SET hidden=?, allow_requests=?, show_birthday=?, show_age=? WHERE id=?')
    .run(f('hidden'), f('allow_requests'), f('show_birthday'), f('show_age'), req.user.id);
  res.json({ ok: true });
});
app.put('/api/settings/private', auth, (req, res) => {
  const e = String(req.body.email || '').trim().slice(0, 100), p = String(req.body.phone || '').trim().slice(0, 20);
  if (e && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e)) return bad(res, 'That email doesn’t look right');
  if (p && !/^\+?[0-9 ()-]{7,20}$/.test(p)) return bad(res, 'That phone number doesn’t look right');
  db.prepare('UPDATE users SET email=?, phone=? WHERE id=?').run(e || null, p || null, req.user.id);
  res.json({ ok: true });
});
app.put('/api/password', auth, (req, res) => {
  const u = db.prepare('SELECT password FROM users WHERE id=?').get(req.user.id), cur = String(req.body.current || ''), n = String(req.body.next || '');
  if (!bcrypt.compareSync(cur, u.password)) return bad(res, 'Current password is wrong', 403);
  const problem = passwordProblem(n, req.user.username);
  if (problem) return bad(res, problem);
  if (n === cur) return bad(res, 'Choose a different password than your current one');
  db.prepare('UPDATE users SET password=? WHERE id=?').run(bcrypt.hashSync(n, 10), req.user.id);
  res.json({ ok: true });
});

// ---------- Admin (only the usernames listed in ADMIN_USERNAMES) ----------
const ADMINS = (process.env.ADMIN_USERNAMES || '').toLowerCase().split(',').map(s => s.trim()).filter(Boolean);
function admin(req, res, next) {
  const u = db.prepare('SELECT username FROM users WHERE id=?').get(req.user.id);
  if (!u || !ADMINS.includes(u.username.toLowerCase())) return bad(res, 'Admins only', 403);
  next();
}
app.get('/api/admin/ping', auth, admin, (req, res) => res.json({ ok: true }));
app.get('/api/admin/users', auth, admin, (req, res) => {
  res.json(db.prepare(`SELECT u.id,u.username,u.created_at,u.last_login,u.login_count,u.banned,
    (SELECT COUNT(*) FROM posts p WHERE p.user_id=u.id) AS posts,
    (SELECT COUNT(*) FROM friends f WHERE f.status='accepted' AND (f.from_id=u.id OR f.to_id=u.id)) AS friends
    FROM users u ORDER BY COALESCE(u.last_login,0) DESC`).all());
});
app.post('/api/admin/users/:id/reset', auth, admin, (req, res) => {
  const temp = require('crypto').randomBytes(5).toString('hex');
  const r = db.prepare('UPDATE users SET password=? WHERE id=?').run(bcrypt.hashSync(temp, 10), +req.params.id);
  if (!r.changes) return bad(res, 'User not found', 404);
  res.json({ temp });
});
app.post('/api/admin/users/:id/ban', auth, admin, (req, res) => {
  const id = +req.params.id;
  if (id === req.user.id) return bad(res, 'You can’t suspend yourself');
  db.prepare('UPDATE users SET banned = 1 - COALESCE(banned,0) WHERE id=?').run(id);
  res.json({ ok: true });
});

// ---------- Errors and start ----------
app.use('/api', (req, res) => bad(res, 'The server doesn’t have this feature yet. Stop it with Ctrl+C and start it again with node server.js', 404));
app.use((err, req, res, next) => { console.error(err); bad(res, 'Server error. Check the terminal where server.js is running.', 500); });
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log('Snappy running on http://localhost:' + PORT));
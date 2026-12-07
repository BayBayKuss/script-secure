const express = require('express');
const mysql = require('mysql2');
const jwt = require('jsonwebtoken');
const path = require('path');
const escapeHtml = require('escape-html');
const { execFile } = require('child_process');

const app = express();
app.use(express.json({ limit: '100kb' }));

const db = mysql.createPool({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: 'blog',
});
const UPLOAD_DIR = path.join(__dirname, 'uploads');
const SAFE_FILE = /^[\w-]{1,80}\.(png|jpe?g|gif)$/i;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function auth(req, res, next) {
  const token = (req.headers.authorization || '').replace('Bearer ', '');
  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] });
    next();
  } catch {
    res.status(401).json({ error: 'unauthorized' });
  }
}

app.get('/api/posts', (req, res) => {
  const tag = String(req.query.tag || 'general');
  db.query('SELECT id, title FROM posts WHERE tag = ? AND published = 1', [tag], (err, rows) => {
    if (err) return res.status(500).json({ error: 'db error' });
    res.json(rows);
  });
});

app.get('/search', (req, res) => {
  const q = escapeHtml(String(req.query.q || ''));
  res.send(`<html><body><h1>Search results for: ${q}</h1></body></html>`);
});

app.get('/api/files', auth, (req, res) => {
  const name = path.basename(String(req.query.name || ''));
  if (!SAFE_FILE.test(name)) return res.status(400).json({ error: 'invalid file name' });
  res.sendFile(name, { root: UPLOAD_DIR });
});

app.post('/api/images/resize', auth, (req, res) => {
  const file = path.basename(String(req.body.file || ''));
  const width = Number.parseInt(req.body.width, 10);
  if (!SAFE_FILE.test(file) || !Number.isInteger(width) || width < 16 || width > 2048) {
    return res.status(400).json({ error: 'invalid input' });
  }
  const src = path.join(UPLOAD_DIR, file);
  const dst = path.join(UPLOAD_DIR, `small_${file}`);
  execFile('convert', [src, '-resize', String(width), dst], (err) => {
    if (err) return res.status(500).json({ error: 'resize failed' });
    res.json({ ok: true });
  });
});

function mergeDeep(target, source) {
  for (const key of Object.keys(source)) {
    if (FORBIDDEN_KEYS.has(key)) continue;
    const value = source[key];
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      if (!Object.hasOwn(target, key) || typeof target[key] !== 'object') target[key] = {};
      mergeDeep(target[key], value);
    } else {
      target[key] = value;
    }
  }
  return target;
}

app.put('/api/preferences', auth, (req, res) => {
  res.json(mergeDeep({ theme: 'light', notifications: { email: true } }, req.body));
});

app.delete('/api/posts/:id', auth, (req, res) => {
  db.query('DELETE FROM posts WHERE id = ? AND author_id = ?', [req.params.id, req.user.sub], (err, result) => {
    if (err) return res.status(500).json({ error: 'db error' });
    if (result.affectedRows === 0) return res.status(404).end();
    res.status(204).end();
  });
});

app.listen(3000);

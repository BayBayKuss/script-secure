const express = require('express');
const mysql = require('mysql2');
const jwt = require('jsonwebtoken');
const path = require('path');
const { exec } = require('child_process');

const app = express();
app.use(express.json());

const db = mysql.createPool({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: 'blog',
});
const UPLOAD_DIR = path.join(__dirname, 'uploads');

function auth(req, res, next) {
  const token = (req.headers.authorization || '').replace('Bearer ', '');
  const payload = jwt.decode(token); // VULN:CWE-347
  if (!payload) return res.status(401).json({ error: 'unauthorized' });
  req.user = payload;
  next();
}

app.get('/api/posts', (req, res) => {
  const tag = req.query.tag || 'general';
  db.query(`SELECT id, title FROM posts WHERE tag = '${tag}' AND published = 1`, (err, rows) => { // VULN:CWE-89
    if (err) return res.status(500).json({ error: 'db error' });
    res.json(rows);
  });
});

app.get('/search', (req, res) => {
  const q = req.query.q || '';
  res.send(`<html><body><h1>Search results for: ${q}</h1></body></html>`); // VULN:CWE-79
});

app.get('/api/files', auth, (req, res) => {
  res.sendFile(path.join(UPLOAD_DIR, req.query.name)); // VULN:CWE-22
});

app.post('/api/images/resize', auth, (req, res) => {
  const { file, width } = req.body;
  exec(`convert ${UPLOAD_DIR}/${file} -resize ${width} ${UPLOAD_DIR}/small_${file}`, (err) => { // VULN:CWE-78
    if (err) return res.status(500).json({ error: 'resize failed' });
    res.json({ ok: true });
  });
});

function mergeDeep(target, source) {
  for (const key in source) {
    if (source[key] && typeof source[key] === 'object') {
      target[key] = target[key] || {};
      mergeDeep(target[key], source[key]); // VULN:CWE-1321
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

app.put('/api/preferences', auth, (req, res) => {
  const prefs = mergeDeep({ theme: 'light', notifications: { email: true } }, req.body);
  res.json(prefs);
});

app.delete('/api/posts/:id', auth, (req, res) => {
  db.query('DELETE FROM posts WHERE id = ?', [req.params.id], (err) => { // VULN:CWE-639
    if (err) return res.status(500).json({ error: 'db error' });
    res.status(204).end();
  });
});

app.listen(3000);

'use strict';

/*
 * Portal de registro/licencia de DexShield.
 *
 * DexShield es open-source: esto NO es DRM. Sirve para que el autor sepa quién
 * usa la herramienta (registro cortés + analítica de uso). El cliente CLI envía
 * solo: license key, un hash del equipo (no reversible a datos personales), la
 * versión y el SO. Nunca recibe el APK, su código, cadenas ni material de llave.
 *
 * Endpoints:
 *   POST /api/register {name,email,company?}  -> { key }
 *   POST /api/validate {key,machineId,version,os} -> { valid }
 *   GET  /admin           (Authorization: Bearer <ADMIN_TOKEN>)  -> tablero HTML
 *   GET  /api/stats       (Authorization: Bearer <ADMIN_TOKEN>)  -> JSON
 */

const path = require('path');
const crypto = require('crypto');
const express = require('express');
const Database = require('better-sqlite3');

const PORT = process.env.PORT || 8080;
const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'data', 'dexshield.db');
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || '';

// --- DB ---
require('fs').mkdirSync(path.dirname(DB_PATH), { recursive: true });
const db = new Database(DB_PATH);
db.pragma('journal_mode = WAL');
db.exec(`
  CREATE TABLE IF NOT EXISTS licenses (
    key        TEXT PRIMARY KEY,
    name       TEXT NOT NULL,
    email      TEXT NOT NULL,
    company    TEXT,
    created_at INTEGER NOT NULL,
    revoked    INTEGER NOT NULL DEFAULT 0
  );
  CREATE TABLE IF NOT EXISTS activations (
    key        TEXT NOT NULL,
    machine_id TEXT NOT NULL,
    version    TEXT,
    os         TEXT,
    first_seen INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL,
    count      INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (key, machine_id)
  );
`);

const app = express();
app.use(express.json({ limit: '16kb' }));
app.use(express.static(path.join(__dirname, 'public')));

const isEmail = (s) => typeof s === 'string' && /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(s) && s.length <= 200;
const clip = (s, n) => (typeof s === 'string' ? s.trim().slice(0, n) : '');

// --- Registro: emite una license key gratuita ---
app.post('/api/register', (req, res) => {
  const name = clip(req.body && req.body.name, 120);
  const email = clip(req.body && req.body.email, 200);
  const company = clip(req.body && req.body.company, 160);
  if (!name || !isEmail(email)) {
    return res.status(400).json({ error: 'Nombre y email válido son obligatorios.' });
  }
  // Una key por email: si ya existe, la devolvemos (idempotente).
  const existing = db.prepare('SELECT key FROM licenses WHERE email = ? AND revoked = 0').get(email);
  if (existing) return res.json({ key: existing.key, existing: true });

  const key = 'DXS-' + crypto.randomUUID().toUpperCase();
  db.prepare('INSERT INTO licenses (key,name,email,company,created_at) VALUES (?,?,?,?,?)')
    .run(key, name, email, company || null, Date.now());
  res.json({ key, existing: false });
});

// --- Validación + registro de uso (llamado por el CLI) ---
app.post('/api/validate', (req, res) => {
  const key = clip(req.body && req.body.key, 80);
  const machineId = clip(req.body && req.body.machineId, 64);
  const version = clip(req.body && req.body.version, 40);
  const os = clip(req.body && req.body.os, 80);
  if (!key) return res.status(400).json({ valid: false, error: 'key requerida' });

  const lic = db.prepare('SELECT key, revoked FROM licenses WHERE key = ?').get(key);
  if (!lic || lic.revoked) return res.json({ valid: false });

  if (machineId) {
    const now = Date.now();
    db.prepare(`
      INSERT INTO activations (key,machine_id,version,os,first_seen,last_seen,count)
      VALUES (?,?,?,?,?,?,1)
      ON CONFLICT(key,machine_id) DO UPDATE SET
        version=excluded.version, os=excluded.os, last_seen=excluded.last_seen, count=count+1
    `).run(key, machineId, version || null, os || null, now, now);
  }
  res.json({ valid: true });
});

// --- Admin: quién usa DexShield ---
function requireAdmin(req, res, next) {
  if (!ADMIN_TOKEN) return res.status(503).send('ADMIN_TOKEN no configurado en el servidor.');
  const auth = req.get('authorization') || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : req.query.token;
  if (token !== ADMIN_TOKEN) return res.status(401).send('No autorizado.');
  next();
}

app.get('/api/stats', requireAdmin, (_req, res) => {
  const licenses = db.prepare('SELECT * FROM licenses ORDER BY created_at DESC').all();
  const rows = db.prepare(`
    SELECT l.key, l.name, l.email, l.company, l.created_at, l.revoked,
           COUNT(a.machine_id) AS machines,
           COALESCE(SUM(a.count),0) AS runs,
           MAX(a.last_seen) AS last_seen
    FROM licenses l LEFT JOIN activations a ON a.key = l.key
    GROUP BY l.key ORDER BY last_seen DESC NULLS LAST, l.created_at DESC
  `).all();
  res.json({ total: licenses.length, users: rows });
});

app.get('/admin', requireAdmin, (_req, res) => {
  const rows = db.prepare(`
    SELECT l.name, l.email, l.company, l.revoked,
           COUNT(a.machine_id) AS machines,
           COALESCE(SUM(a.count),0) AS runs,
           MAX(a.last_seen) AS last_seen
    FROM licenses l LEFT JOIN activations a ON a.key = l.key
    GROUP BY l.key ORDER BY last_seen DESC NULLS LAST, l.created_at DESC
  `).all();
  const fmt = (t) => (t ? new Date(t).toISOString().slice(0, 19).replace('T', ' ') : '—');
  const esc = (s) => String(s == null ? '' : s).replace(/[&<>]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]));
  const trs = rows.map((r) => `<tr>
    <td>${esc(r.name)}</td><td>${esc(r.email)}</td><td>${esc(r.company)}</td>
    <td style="text-align:right">${r.machines}</td><td style="text-align:right">${r.runs}</td>
    <td>${fmt(r.last_seen)}</td><td>${r.revoked ? 'sí' : ''}</td></tr>`).join('');
  res.send(`<!doctype html><meta charset="utf-8"><title>DexShield — usuarios</title>
    <style>body{font:14px system-ui;margin:2rem;color:#111}table{border-collapse:collapse;width:100%}
    th,td{border:1px solid #ddd;padding:6px 10px}th{background:#f4f4f5;text-align:left}h1{font-size:18px}</style>
    <h1>DexShield — ${rows.length} registrados</h1>
    <table><thead><tr><th>Nombre</th><th>Email</th><th>Empresa</th><th>Equipos</th><th>Ejec.</th><th>Último uso (UTC)</th><th>Revocada</th></tr></thead>
    <tbody>${trs || '<tr><td colspan="7">Sin registros aún.</td></tr>'}</tbody></table>`);
});

app.get('/healthz', (_req, res) => res.json({ ok: true }));

app.listen(PORT, () => console.log(`DexShield portal escuchando en :${PORT}  (db: ${DB_PATH})`));

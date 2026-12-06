const express = require('express');
const { Pool } = require('pg');
const { createMirageGuard } = require('@miragenet/guard');

const app = express();
const PORT = 4002;

const pool = new Pool({
  connectionString: process.env.DATABASE_URL || 'postgresql://postgres:postgres@localhost:5432/miragenet_db'
});

const { issueCanary } = createMirageGuard({ pool });

app.use(express.json());

app.get('/api/records', async (req, res) => {
  try {
    const sessionHash = req.headers['x-session-hash'] || '';
    const token = await issueCanary(sessionHash, req.originalUrl);
    res.json({
      source: 'DECOY_HONEYPOT',
      records: [
        { id: 901, name: 'Executive Payroll Dump 2026.xlsx', status: 'INTERNAL_CONFIDENTIAL' },
        { id: 902, name: 'Production Root Vault Backup', status: 'RESTRICTED' }
      ],
      service_token: token
    });
  } catch (err) {
    res.status(500).json({ error: 'Internal error' });
  }
});

app.get('/api/keys', async (req, res) => {
  try {
    const sessionHash = req.headers['x-session-hash'] || '';
    const token = await issueCanary(sessionHash, req.originalUrl);
    res.json({
      source: 'DECOY_HONEYPOT',
      api_key: token,
      role: 'ADMIN_OVERRIDE'
    });
  } catch (err) {
    res.status(500).json({ error: 'Internal error' });
  }
});

const server = app.listen(PORT, () => {
  console.log(`[DECOY-API] Listening on http://localhost:${PORT}`);
});

process.on('SIGTERM', () => server.close(async () => { await pool.end(); process.exit(0); }));
process.on('SIGINT', () => server.close(async () => { await pool.end(); process.exit(0); }));
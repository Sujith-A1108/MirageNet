const express = require('express');
const { Pool } = require('pg');
const { createClient } = require('redis');
const { createMirageGuard } = require('@miragenet/guard');

const app = express();
const PORT = 4000;

const pool = new Pool({
  connectionString: process.env.DATABASE_URL || 'postgresql://postgres:postgres@localhost:5432/miragenet_db'
});

const redis = createClient({
  url: process.env.REDIS_URL || 'redis://localhost:6379'
});
redis.on('error', (err) => console.error('[PROXY] Redis Error:', err.message));

app.use(express.json({ limit: '1mb' }));

app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, x-api-key, authorization');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

const guard = createMirageGuard({
  pool,
  redis,
  realUrl: process.env.REAL_API_URL || 'http://localhost:4001',
  decoyUrl: process.env.DECOY_API_URL || 'http://localhost:4002',
  threshold: 50
});

app.get('/_mirage/state', async (req, res) => {
  try {
    const [sessions, canaries, events] = await Promise.all([
      pool.query('SELECT * FROM sessions ORDER BY last_seen DESC LIMIT 20'),
      pool.query('SELECT * FROM canary_tokens ORDER BY triggered_at DESC NULLS LAST LIMIT 20'),
      pool.query('SELECT * FROM security_events ORDER BY event_id DESC LIMIT 25')
    ]);
    res.json({
      sessions: sessions.rows,
      canaryTokens: canaries.rows,
      events: events.rows
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.use(guard.middleware);

let server;
(async () => {
  await redis.connect();
  server = app.listen(PORT, () => {
    console.log(`[PROXY] MirageNet Guard running on http://localhost:${PORT}`);
  });
})();

async function shutdown() {
  if (server) {
    server.close(async () => {
      if (redis.isOpen) await redis.quit();
      await pool.end();
      process.exit(0);
    });
  } else {
    process.exit(0);
  }
}

process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
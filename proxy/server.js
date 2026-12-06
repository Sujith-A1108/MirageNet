const express = require('express');
const cors = require('cors');
const { Pool } = require('pg');
const { createClient } = require('redis');
const { createMirageGuard } = require('@miragenet/guard');

const app = express();
const PORT = process.env.PROXY_PORT || 4000;

app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL
});
const redis = createClient({
  url: process.env.REDIS_URL || 'redis://localhost:6379'
});

const guard = createMirageGuard({
  pool,
  redis,
  realUrl: process.env.REAL_API_URL || 'http://localhost:4001',
  decoyUrl: process.env.DECOY_API_URL || 'http://localhost:4002',
  threshold: Number(process.env.THREAT_THRESHOLD || 50),
  rateWindowSec: Number(process.env.RATE_WINDOW_SEC || 10),
  rateMaxRequests: Number(process.env.RATE_MAX_REQUESTS || 12),
  autoInitSchema: true
});

// Telemetry endpoint for dashboards & SOC inspection
app.get('/_mirage/state', async (_req, res) => {
  try {
    const [sessions, canaries, events] = await Promise.all([
      pool.query('SELECT * FROM sessions ORDER BY last_seen DESC LIMIT 50'),
      pool.query('SELECT * FROM canary_tokens ORDER BY created_at DESC LIMIT 50'),
      pool.query('SELECT * FROM security_events ORDER BY created_at DESC LIMIT 100')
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

// Divert bots & suspicious sessions; forward clean traffic to REAL_API_URL
app.use(guard.middleware);

async function start() {
  await redis.connect();
  const server = app.listen(PORT, () => {
    console.log(`[PROXY] MirageNet Gateway listening on http://localhost:${PORT}`);
    console.log(`[PROXY] Clean traffic -> ${process.env.REAL_API_URL || 'http://localhost:4001'}`);
    console.log(`[PROXY] Bot traffic   -> ${process.env.DECOY_API_URL || 'http://localhost:4002'}`);
  });

  const shutdown = async () => {
    server.close(async () => {
      await redis.quit().catch(() => {});
      await pool.end().catch(() => {});
      process.exit(0);
    });
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

start();
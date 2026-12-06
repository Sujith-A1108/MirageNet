const express = require('express');
const { Pool } = require('pg');
const { createClient } = require('redis');
const { createMirageGuard } = require('@miragenet/guard');

const app = express();
const PORT = process.env.DECOY_PORT || 4002;

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL
});
const redis = createClient({
  url: process.env.REDIS_URL || 'redis://localhost:6379'
});

const guard = createMirageGuard({ pool, redis });

// Catch-all decoy trap for ANY route a diverted bot requests
app.all('*', async (req, res) => {
  try {
    const sessionHash = req.headers['x-session-hash'] || null;
    const canaryToken = await guard.issueCanary(sessionHash, req.originalUrl);

    return res.status(200).json({
      status: 'ok',
      environment: 'internal-staging',
      endpoint: req.originalUrl,
      session_token: canaryToken,
      records: [
        { id: 9001, label: 'Internal Service Credentials', api_key: canaryToken },
        { id: 9002, label: 'Customer Export Snapshot 2026', access: 'restricted' }
      ]
    });
  } catch (err) {
    console.error('[DECOY-API] Error:', err.message);
    return res.status(500).json({ error: 'Internal server error' });
  }
});

async function start() {
  await redis.connect();
  const server = app.listen(PORT, () => {
    console.log(`[DECOY-API] Universal Honeypot listening on http://localhost:${PORT}`);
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
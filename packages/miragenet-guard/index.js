const crypto = require('crypto');

const DEFAULT_SCHEMA_SQL = `
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS sessions (
  session_hash CHAR(64) PRIMARY KEY,
  client_ip VARCHAR(64) NOT NULL,
  threat_score INT NOT NULL DEFAULT 0,
  routing_mode VARCHAR(16) NOT NULL DEFAULT 'REAL' CHECK (routing_mode IN ('REAL', 'DECOY')),
  last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS canary_tokens (
  token_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  canary_value VARCHAR(128) UNIQUE NOT NULL,
  session_hash CHAR(64) REFERENCES sessions(session_hash) ON DELETE CASCADE,
  endpoint_leaked VARCHAR(255),
  is_triggered BOOLEAN NOT NULL DEFAULT FALSE,
  triggered_at TIMESTAMPTZ,
  triggered_by_ip VARCHAR(64),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS security_events (
  event_id BIGSERIAL PRIMARY KEY,
  session_hash CHAR(64) REFERENCES sessions(session_hash) ON DELETE SET NULL,
  event_type VARCHAR(64) NOT NULL,
  route_target VARCHAR(16) NOT NULL CHECK (route_target IN ('REAL', 'DECOY', 'TRIPWIRE')),
  path TEXT NOT NULL,
  details JSONB,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_events_session_created ON security_events(session_hash, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_canary_value ON canary_tokens(canary_value);

CREATE OR REPLACE FUNCTION notify_canary_trip() RETURNS TRIGGER AS $$
BEGIN
  IF NEW.is_triggered = TRUE AND (OLD.is_triggered IS DISTINCT FROM TRUE) THEN
    PERFORM pg_notify(
      'canary_alerts',
      json_build_object(
        'canary_value', NEW.canary_value,
        'issued_to_session', NEW.session_hash,
        'triggered_by_ip', NEW.triggered_by_ip,
        'triggered_at', NEW.triggered_at
      )::text
    );
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_canary_trip ON canary_tokens;
CREATE TRIGGER trg_canary_trip
AFTER UPDATE ON canary_tokens
FOR EACH ROW
EXECUTE FUNCTION notify_canary_trip();
`;

function getClientIp(req) {
  const forwarded = req.headers['x-forwarded-for'];
  if (forwarded) return String(forwarded).split(',')[0].trim();
  return req.socket?.remoteAddress || '127.0.0.1';
}

function getSessionHash(req, ip) {
  const ua = req.headers['user-agent'] || 'unknown-agent';
  const auth = req.headers['authorization'] || 'anon';
  return crypto.createHash('sha256').update(`${ip}|${ua}|${auth}`).digest('hex');
}

function createMirageGuard(options = {}) {
  const {
    pool,
    redis,
    realUrl = null,
    decoyUrl = null,
    threshold = 50,
    rateWindowSec = 10,
    rateMaxRequests = 15,
    scoreTtlSec = null, // Optional: set e.g. 3600 so scores auto-decay in Redis
    ignorePaths = ['/_mirage'],
    suspiciousPathRegex = /(\.env|admin\/export|backup\.sql|\/etc\/passwd)/i,
    injectionRegex = /(\bUNION\b.*\bSELECT\b|' OR '1'='1|<script>)/i,
    canaryPrefix = 'canary_key_',
    autoInitSchema = false,
    onTripwire = null
  } = options;

  if (!pool) {
    throw new Error('[@miragenet/guard] A PostgreSQL `pool` instance is required.');
  }
  if (!redis) {
    throw new Error('[@miragenet/guard] A Redis `redis` client instance is required.');
  }

  let schemaInitialized = false;
  async function ensureSchema() {
    if (!autoInitSchema || schemaInitialized) return;
    await pool.query(DEFAULT_SCHEMA_SQL);
    schemaInitialized = true;
  }

  const canaryRegex = new RegExp(`${canaryPrefix}[a-f0-9]{12}`, 'i');

  async function checkCanaryUsage(rawText, ip) {
    const match = rawText.match(canaryRegex);
    if (!match) return null;

    const res = await pool.query(
      `UPDATE canary_tokens
       SET is_triggered = TRUE,
           triggered_at = COALESCE(triggered_at, NOW()),
           triggered_by_ip = COALESCE(triggered_by_ip, $2)
       WHERE canary_value = $1
       RETURNING canary_value, session_hash, endpoint_leaked`,
      [match[0], ip]
    );
    return res.rows[0] || null;
  }

  async function issueCanary(sessionHash, endpoint = '/unknown') {
    const canaryValue = `${canaryPrefix}${crypto.randomBytes(6).toString('hex')}`;
    if (sessionHash && sessionHash.length === 64) {
      await pool.query(
        `INSERT INTO canary_tokens (canary_value, session_hash, endpoint_leaked)
         VALUES ($1, $2, $3)
         ON CONFLICT (canary_value) DO NOTHING`,
        [canaryValue, sessionHash, endpoint]
      );
    }
    return canaryValue;
  }

  async function middleware(req, res, next) {
    if (ignorePaths.some((prefix) => req.path.startsWith(prefix))) {
      return next();
    }

    const ip = getClientIp(req);
    const sessionHash = getSessionHash(req, ip);
    const serializedInput = JSON.stringify({
      url: req.originalUrl,
      headers: req.headers,
      body: req.body || {}
    });

    try {
      await ensureSchema();

      const trippedCanary = await checkCanaryUsage(serializedInput, ip);
      let pointsAdded = 0;
      const reasons = [];

      if (trippedCanary) {
        pointsAdded += 100;
        reasons.push('CANARY_TOKEN_REUSED');
        await pool.query(
          `INSERT INTO security_events (session_hash, event_type, route_target, path, details)
           VALUES ($1, 'CANARY_TRIPWIRE', 'TRIPWIRE', $2, $3::jsonb)`,
          [sessionHash, req.originalUrl, JSON.stringify({ canary: trippedCanary.canary_value, ip })]
        );
        if (typeof onTripwire === 'function') {
          await onTripwire({ canary: trippedCanary, sessionHash, ip, path: req.originalUrl });
        }
      }

      const rateKey = `rate:${sessionHash}`;
      const burstCount = await redis.incr(rateKey);
      if (burstCount === 1) await redis.expire(rateKey, rateWindowSec);
      if (burstCount > rateMaxRequests) {
        pointsAdded += 30;
        reasons.push('BURST_TRAFFIC');
      }

      if (suspiciousPathRegex && suspiciousPathRegex.test(req.originalUrl)) {
        pointsAdded += 40;
        reasons.push('SUSPICIOUS_PATH');
      }
      if (injectionRegex && injectionRegex.test(serializedInput)) {
        pointsAdded += 50;
        reasons.push('INJECTION_PATTERN');
      }

      const scoreKey = `score:${sessionHash}`;
      const currentScore = await redis.incrBy(scoreKey, pointsAdded);
      if (scoreTtlSec && pointsAdded > 0) {
        await redis.expire(scoreKey, scoreTtlSec);
      }

      const routingMode = currentScore >= threshold ? 'DECOY' : 'REAL';

      await pool.query(
        `INSERT INTO sessions (session_hash, client_ip, threat_score, routing_mode, last_seen)
         VALUES ($1, $2, $3, $4, NOW())
         ON CONFLICT (session_hash)
         DO UPDATE SET
           client_ip = EXCLUDED.client_ip,
           threat_score = GREATEST(sessions.threat_score, EXCLUDED.threat_score),
           routing_mode = EXCLUDED.routing_mode,
           last_seen = NOW()`,
        [sessionHash, ip, currentScore, routingMode]
      );

      if (reasons.length > 0 && !trippedCanary) {
        await pool.query(
          `INSERT INTO security_events (session_hash, event_type, route_target, path, details)
           VALUES ($1, 'ANOMALY_DETECTED', $2, $3, $4::jsonb)`,
          [sessionHash, routingMode, req.originalUrl, JSON.stringify({ reasons, score: currentScore })]
        );
      }

      // Attach context + helper for direct Express app usage
      req.mirage = {
        sessionHash,
        clientIp: ip,
        threatScore: currentScore,
        routingMode,
        reasons,
        trippedCanary
      };
      res.issueCanary = (endpoint = req.originalUrl) => issueCanary(sessionHash, endpoint);

      // Reverse-proxy mode when upstream URLs are provided
      if (realUrl && decoyUrl) {
        const baseTarget = routingMode === 'DECOY' ? decoyUrl : realUrl;
        const targetUrl = new URL(req.originalUrl, baseTarget).toString();

        const fetchOptions = {
          method: req.method,
          headers: {
            'content-type': 'application/json',
            'x-session-hash': sessionHash,
            'x-forwarded-for': ip
          }
        };
        if (!['GET', 'HEAD'].includes(req.method.toUpperCase())) {
          fetchOptions.body = JSON.stringify(req.body || {});
        }

        const upstreamRes = await fetch(targetUrl, fetchOptions);
        const upstreamText = await upstreamRes.text();

        res.status(upstreamRes.status);
        res.set('Content-Type', upstreamRes.headers.get('content-type') || 'application/json');
        return res.send(upstreamText);
      }

      return next();
    } catch (err) {
      console.error('[MIRAGE-GUARD] Error:', err.message);
      if (realUrl && decoyUrl) {
        return res.status(502).json({ error: 'Upstream unavailable' });
      }
      return next(err);
    }
  }

  return {
    middleware,
    issueCanary,
    checkCanaryUsage,
    getSessionHash,
    getClientIp
  };
}

module.exports = {
  createMirageGuard,
  getSessionHash,
  getClientIp,
  DEFAULT_SCHEMA_SQL
};
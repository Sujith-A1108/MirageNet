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

const DEFAULT_BOT_UA_REGEX =
  /(bot|crawler|spider|scraper|python-requests|aiohttp|httpx|curl|wget|libwww|go-http-client|java\/|okhttp|sqlmap|nikto|nmap|masscan|gobuster|ffuf|dirbuster|wfuzz|nuclei|hydra|burp|zaproxy|headless|phantomjs|selenium|puppeteer|playwright)/i;

const DEFAULT_SUSPICIOUS_PATH_REGEX =
  /(\.env|\.git|\.aws|\.ssh|wp-admin|wp-login|phpmyadmin|admin\/export|backup\.sql|dump\.sql|\/etc\/passwd|\.\.\/|actuator|swagger\.json|graphql)/i;

const DEFAULT_INJECTION_REGEX =
  /(\bUNION\b.*\bSELECT\b|' OR '1'='1|" OR "1"="1|<script>|javascript:|;\s*(cat|ls|whoami|id|wget|curl)\b)/i;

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
    rateMaxRequests = 12,
    scoreTtlSec = 3600,
    ignorePaths = ['/_mirage'],
    trapPaths = ['/admin/debug', '/.env', '/api/internal/keys', '/backup.sql'],
    botUserAgentRegex = DEFAULT_BOT_UA_REGEX,
    suspiciousPathRegex = DEFAULT_SUSPICIOUS_PATH_REGEX,
    injectionRegex = DEFAULT_INJECTION_REGEX,
    canaryPrefix = 'canary_key_',
    autoInitSchema = true,
    failOpen = true,
    onDivert = null,
    onTripwire = null
  } = options;

  if (!pool) throw new Error('[@miragenet/guard] PostgreSQL `pool` is required.');
  if (!redis) throw new Error('[@miragenet/guard] Redis `redis` client is required.');

  let schemaReady = false;
  async function ensureSchema() {
    if (!autoInitSchema || schemaReady) return;
    await pool.query(DEFAULT_SCHEMA_SQL);
    schemaReady = true;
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

  async function forwardRequest(req, res, baseTarget, sessionHash, ip, threatScore) {
    const targetUrl = new URL(req.originalUrl, baseTarget).toString();
    const forwardHeaders = { ...req.headers };
    delete forwardHeaders.host;
    delete forwardHeaders['content-length'];
    forwardHeaders['x-session-hash'] = sessionHash;
    forwardHeaders['x-forwarded-for'] = ip;
    forwardHeaders['x-mirage-score'] = String(threatScore);

    const fetchOptions = {
      method: req.method,
      headers: forwardHeaders
    };

    if (!['GET', 'HEAD'].includes(req.method.toUpperCase()) && req.body !== undefined) {
      fetchOptions.body =
        typeof req.body === 'string' ? req.body : JSON.stringify(req.body);
      if (!forwardHeaders['content-type']) {
        forwardHeaders['content-type'] = 'application/json';
      }
    }

    const upstreamRes = await fetch(targetUrl, fetchOptions);
    const bodyBuffer = Buffer.from(await upstreamRes.arrayBuffer());

    res.status(upstreamRes.status);
    upstreamRes.headers.forEach((value, key) => {
      if (!['transfer-encoding', 'content-encoding', 'content-length'].includes(key.toLowerCase())) {
        res.setHeader(key, value);
      }
    });
    return res.send(bodyBuffer);
  }

  async function middleware(req, res, next) {
    if (ignorePaths.some((prefix) => req.path.startsWith(prefix))) {
      return next();
    }

    const ip = getClientIp(req);
    const sessionHash = getSessionHash(req, ip);
    const ua = req.headers['user-agent'] || '';
    const serializedInput = JSON.stringify({
      url: req.originalUrl,
      headers: req.headers,
      body: req.body || {}
    });

    try {
      await ensureSchema();

      let pointsAdded = 0;
      const reasons = [];

      // 1. Canary Tripwire Check
      const trippedCanary = await checkCanaryUsage(serializedInput, ip);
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

      // 2. Bot & Automation Heuristics
      if (!ua.trim()) {
        pointsAdded += 35;
        reasons.push('MISSING_USER_AGENT');
      } else if (botUserAgentRegex && botUserAgentRegex.test(ua)) {
        pointsAdded += 45;
        reasons.push('BOT_USER_AGENT');
      }

      // Missing Accept header is common in basic HTTP bots/scripts
      if (!req.headers['accept']) {
        pointsAdded += 15;
        reasons.push('MISSING_ACCEPT_HEADER');
      }

      // 3. Honeypot Trap Paths (instant diversion)
      if (trapPaths.some((trap) => req.path.toLowerCase() === trap.toLowerCase())) {
        pointsAdded += threshold;
        reasons.push('HONEYPOT_TRAP_HIT');
      }

      // 4. Sliding-Window Burst Rate Check
      const rateKey = `rate:${sessionHash}`;
      const burstCount = await redis.incr(rateKey);
      if (burstCount === 1) await redis.expire(rateKey, rateWindowSec);
      if (burstCount > rateMaxRequests) {
        pointsAdded += 35;
        reasons.push('BOT_BURST_SCRAPING');
      }

      // 5. Recon Path & Injection Payload Inspection
      if (suspiciousPathRegex && suspiciousPathRegex.test(req.originalUrl)) {
        pointsAdded += 40;
        reasons.push('SUSPICIOUS_PATH');
      }
      if (injectionRegex && injectionRegex.test(serializedInput)) {
        pointsAdded += 50;
        reasons.push('INJECTION_PATTERN');
      }

      // 6. Update Cumulative Score in Redis
      const scoreKey = `score:${sessionHash}`;
      const currentScore = await redis.incrBy(scoreKey, pointsAdded);
      if (scoreTtlSec && pointsAdded > 0) {
        await redis.expire(scoreKey, scoreTtlSec);
      }

      const routingMode = currentScore >= threshold ? 'DECOY' : 'REAL';

      // 7. Persist Session & Events to PostgreSQL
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
           VALUES ($1, 'BOT_OR_ANOMALY_DETECTED', $2, $3, $4::jsonb)`,
          [sessionHash, routingMode, req.originalUrl, JSON.stringify({ reasons, score: currentScore, ua })]
        );
      }

      if (routingMode === 'DECOY' && typeof onDivert === 'function') {
        await onDivert({ sessionHash, ip, score: currentScore, reasons, path: req.originalUrl });
      }

      // Attach context for developers mounting directly in Express
      req.mirage = {
        sessionHash,
        clientIp: ip,
        threatScore: currentScore,
        routingMode,
        isBotOrSuspicious: routingMode === 'DECOY',
        reasons,
        trippedCanary
      };
      res.issueCanary = (endpoint = req.originalUrl) => issueCanary(sessionHash, endpoint);

      // Reverse-proxy forwarding if upstream URLs are configured
      if (realUrl && decoyUrl) {
        const targetBase = routingMode === 'DECOY' ? decoyUrl : realUrl;
        return await forwardRequest(req, res, targetBase, sessionHash, ip, currentScore);
      }

      return next();
    } catch (err) {
      console.error('[MIRAGE-GUARD] Error:', err.message);
      if (failOpen) {
        req.mirage = {
          sessionHash,
          clientIp: ip,
          threatScore: 0,
          routingMode: 'REAL',
          isBotOrSuspicious: false,
          reasons: ['FAIL_OPEN_FALLBACK'],
          trippedCanary: null
        };
        res.issueCanary = (endpoint = req.originalUrl) => issueCanary(sessionHash, endpoint);
        if (realUrl) {
          return forwardRequest(req, res, realUrl, sessionHash, ip, 0);
        }
        return next();
      }
      return res.status(502).json({ error: 'Upstream unavailable' });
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
  DEFAULT_SCHEMA_SQL,
  DEFAULT_BOT_UA_REGEX,
  DEFAULT_SUSPICIOUS_PATH_REGEX,
  DEFAULT_INJECTION_REGEX
};
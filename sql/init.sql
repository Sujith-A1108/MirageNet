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
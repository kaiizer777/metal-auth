-- Migration: 20240101000009_create_shared_state.sql
-- Backend-agnostic shared rate-limit windows and consumed OAuth states.
-- `attempts` holds a JSON array of epoch-microsecond integers.

CREATE TABLE IF NOT EXISTS rate_limit_windows (
    key           VARCHAR(512) PRIMARY KEY,
    attempts      JSONB NOT NULL DEFAULT '[]',
    locked_until  TIMESTAMPTZ,
    expires_at    TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rate_limit_windows_expires_at
    ON rate_limit_windows (expires_at);

CREATE TABLE IF NOT EXISTS consumed_oauth_states (
    token_hash  BYTEA PRIMARY KEY,
    expires_at  TIMESTAMPTZ NOT NULL,
    CONSTRAINT chk_consumed_oauth_states_hash_len CHECK (octet_length(token_hash) = 32)
);

CREATE INDEX IF NOT EXISTS idx_consumed_oauth_states_expires_at
    ON consumed_oauth_states (expires_at);

CREATE TABLE IF NOT EXISTS sessions (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id             UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash          VARCHAR(64) NOT NULL,
    session_type        VARCHAR(16) NOT NULL DEFAULT 'cookie',
    csrf_token          VARCHAR(64),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_active_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    absolute_expires_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_sessions_token_hash UNIQUE (token_hash),
    CONSTRAINT chk_sessions_type CHECK (session_type IN ('cookie', 'bearer'))
);

-- Capacity eviction orders by last_active_at within a user; the TTL sweep seeks absolute_expires_at.
CREATE INDEX IF NOT EXISTS idx_sessions_user_id_active
    ON sessions (user_id, last_active_at);

CREATE INDEX IF NOT EXISTS idx_sessions_absolute_expires_at
    ON sessions (absolute_expires_at);

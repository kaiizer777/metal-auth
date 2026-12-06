-- Migration: 20240101000008_create_totp.sql
-- Encrypted TOTP secrets, replay log, and intermediate challenge tokens.

CREATE TABLE IF NOT EXISTS totp_secrets (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id           UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    -- AES-256-GCM blob: nonce (12 bytes) || ciphertext || tag (16 bytes)
    encrypted_secret  BYTEA NOT NULL,
    -- JSON array of Argon2id PHC strings; raw codes are never stored
    backup_codes      JSONB NOT NULL DEFAULT '[]',
    enabled           BOOLEAN NOT NULL DEFAULT FALSE,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_totp_secrets_user_id UNIQUE (user_id)
);

CREATE OR REPLACE TRIGGER trigger_totp_secrets_updated_at
BEFORE UPDATE ON totp_secrets
FOR EACH ROW
EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS totp_used_codes (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    -- SHA-256 of (code_string || "::" || step_window_number)
    code_hash  BYTEA NOT NULL,
    used_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_totp_used_codes UNIQUE (user_id, code_hash),
    CONSTRAINT chk_totp_used_codes_hash_len CHECK (octet_length(code_hash) = 32)
);

-- Replay lookup and per-user TTL pruning both seek on this composite.
CREATE INDEX IF NOT EXISTS idx_totp_used_codes_user_used
    ON totp_used_codes (user_id, used_at);

-- Global TTL prune filters on used_at alone.
CREATE INDEX IF NOT EXISTS idx_totp_used_codes_used_at
    ON totp_used_codes (used_at);

CREATE TABLE IF NOT EXISTS two_factor_tokens (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id          UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    -- SHA-256 of the raw 32-byte challenge token
    token_hash       BYTEA NOT NULL,
    -- Snapshot of `users.password_hash` at mint time; redemption compares it under the user row lock.
    credential_hash  TEXT NOT NULL,
    expires_at       TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_two_factor_tokens_hash UNIQUE (token_hash),
    CONSTRAINT chk_two_factor_tokens_hash_len CHECK (octet_length(token_hash) = 32)
);

CREATE INDEX IF NOT EXISTS idx_two_factor_tokens_user_id ON two_factor_tokens (user_id);
CREATE INDEX IF NOT EXISTS idx_two_factor_tokens_expires ON two_factor_tokens (expires_at);

-- Down Migration (Documentation / Rollback Reference)
-- DROP INDEX IF EXISTS idx_two_factor_tokens_expires;
-- DROP INDEX IF EXISTS idx_two_factor_tokens_user_id;
-- DROP TABLE IF EXISTS two_factor_tokens;
-- DROP INDEX IF EXISTS idx_totp_used_codes_used_at;
-- DROP INDEX IF EXISTS idx_totp_used_codes_user_used;
-- DROP TABLE IF EXISTS totp_used_codes;
-- DROP TABLE IF EXISTS totp_secrets;

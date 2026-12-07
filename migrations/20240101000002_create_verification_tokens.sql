CREATE TABLE IF NOT EXISTS verification_tokens (
    token_hash  BYTEA NOT NULL PRIMARY KEY,
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at  TIMESTAMPTZ NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_vt_token_hash_len CHECK (octet_length(token_hash) = 32)
);

CREATE INDEX IF NOT EXISTS idx_verification_tokens_user_id
    ON verification_tokens (user_id);

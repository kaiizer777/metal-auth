-- Migration: Index token expiry columns for the per-tick reapers.
-- The reapers filter on expires_at alone, so the user_id indexes cannot serve them.

CREATE INDEX IF NOT EXISTS idx_verification_tokens_expires_at
    ON verification_tokens (expires_at);

CREATE INDEX IF NOT EXISTS idx_password_reset_tokens_expires_at
    ON password_reset_tokens (expires_at);

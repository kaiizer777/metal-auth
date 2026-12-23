-- Migration: Index token expiry columns for the per-tick reapers.
-- The reapers filter on expires_at alone, so the user_id indexes cannot serve them.
-- MySQL DDL is not transactional: if this file fails midway, drop the created
-- index and re-run (the migration row is only written on success).

ALTER TABLE verification_tokens
    ADD INDEX idx_verification_tokens_expires_at (expires_at);

ALTER TABLE password_reset_tokens
    ADD INDEX idx_password_reset_tokens_expires_at (expires_at);

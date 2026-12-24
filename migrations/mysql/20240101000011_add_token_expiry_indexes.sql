-- Migration: Index token expiry columns for the per-tick reapers.
-- The reapers filter on expires_at alone, so the user_id indexes cannot serve them.
-- MySQL DDL is not transactional and implicitly commits sqlx's open migration
-- transaction, so a failed run can leave a dirty `_sqlx_migrations` row
-- (version 20240101000011, success=FALSE) committed. Recovery: drop any index
-- this file created and delete that version row before re-running.

ALTER TABLE verification_tokens
    ADD INDEX idx_verification_tokens_expires_at (expires_at);

ALTER TABLE password_reset_tokens
    ADD INDEX idx_password_reset_tokens_expires_at (expires_at);

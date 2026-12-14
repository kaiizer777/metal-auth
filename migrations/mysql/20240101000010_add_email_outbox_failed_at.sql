-- Migration: Add email_outbox.failed_at for failure-age retention purge.
-- Rows that failed before this column existed keep NULL and stay
-- excluded from the failed-row purge. No backfill is applied.

ALTER TABLE email_outbox
    ADD COLUMN failed_at DATETIME(6) NULL,
    ADD INDEX idx_email_outbox_status_failed_at (status, failed_at);

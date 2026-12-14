-- Migration: Add email_outbox.failed_at for failure-age retention purge.
-- Rows that failed before this column existed keep NULL and stay
-- excluded from the failed-row purge. No backfill is applied.

ALTER TABLE email_outbox ADD COLUMN failed_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_email_outbox_status_failed_at
    ON email_outbox (status, failed_at);

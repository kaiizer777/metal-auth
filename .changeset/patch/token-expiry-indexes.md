Index `verification_tokens.expires_at` and `password_reset_tokens.expires_at` so the periodic token reapers seek instead of scanning the tables on both SQL backends.

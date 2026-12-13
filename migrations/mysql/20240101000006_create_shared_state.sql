CREATE TABLE IF NOT EXISTS rate_limit_windows (
    `key`         VARCHAR(512) NOT NULL PRIMARY KEY,
    attempts      JSON NOT NULL DEFAULT (JSON_ARRAY()),
    locked_until  DATETIME(6),
    expires_at    DATETIME(6) NOT NULL,
    KEY idx_rate_limit_windows_expires_at (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE IF NOT EXISTS consumed_oauth_states (
    token_hash  VARBINARY(32) NOT NULL PRIMARY KEY,
    expires_at  DATETIME(6) NOT NULL,
    KEY idx_consumed_oauth_states_expires_at (expires_at),
    CONSTRAINT chk_consumed_oauth_states_hash_len CHECK (OCTET_LENGTH(token_hash) = 32)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

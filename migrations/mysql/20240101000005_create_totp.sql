CREATE TABLE IF NOT EXISTS totp_secrets (
    id                BINARY(16) NOT NULL PRIMARY KEY,
    user_id           BINARY(16) NOT NULL,
    encrypted_secret  VARBINARY(255) NOT NULL,
    backup_codes      JSON NOT NULL DEFAULT (JSON_ARRAY()),
    enabled           BOOLEAN NOT NULL DEFAULT FALSE,
    created_at        DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at        DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    UNIQUE KEY uq_totp_secrets_user_id (user_id),
    CONSTRAINT fk_totp_secrets_user_id FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE IF NOT EXISTS totp_used_codes (
    id         BINARY(16) NOT NULL PRIMARY KEY,
    user_id    BINARY(16) NOT NULL,
    code_hash  VARBINARY(32) NOT NULL,
    used_at    DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    UNIQUE KEY uq_totp_used_codes (user_id, code_hash),
    KEY idx_totp_used_codes_user_used (user_id, used_at),
    KEY idx_totp_used_codes_used_at (used_at),
    CONSTRAINT chk_totp_used_codes_hash_len CHECK (OCTET_LENGTH(code_hash) = 32),
    CONSTRAINT fk_totp_used_codes_user_id FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE IF NOT EXISTS two_factor_tokens (
    id               BINARY(16) NOT NULL PRIMARY KEY,
    user_id          BINARY(16) NOT NULL,
    token_hash       VARBINARY(32) NOT NULL,
    credential_hash  TEXT NOT NULL,
    expires_at       DATETIME(6) NOT NULL,
    UNIQUE KEY uq_two_factor_tokens_hash (token_hash),
    KEY idx_two_factor_tokens_user_id (user_id),
    KEY idx_two_factor_tokens_expires (expires_at),
    CONSTRAINT chk_two_factor_tokens_hash_len CHECK (OCTET_LENGTH(token_hash) = 32),
    CONSTRAINT fk_two_factor_tokens_user_id FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

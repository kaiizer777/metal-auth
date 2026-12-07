-- Byte-wise email collation plus a functional unique index: the same folding as PostgreSQL's
-- `UNIQUE (LOWER(email))`, so case folds while accents, ß/ss and fullwidth forms stay distinct.
CREATE TABLE IF NOT EXISTS users (
    id              BINARY(16) NOT NULL PRIMARY KEY,
    email           VARCHAR(255) NOT NULL COLLATE utf8mb4_0900_bin,
    password_hash   TEXT NOT NULL,
    email_verified  BOOLEAN NOT NULL DEFAULT FALSE,
    created_at      DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    updated_at      DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
    UNIQUE KEY uq_users_email ((LOWER(email)))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

-- +goose Up
-- Phase 1 tables (PLAN.md §7). Timestamps are Unix milliseconds (UTC).
CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE local_users (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    username            TEXT    NOT NULL UNIQUE,
    password_hash       TEXT    NOT NULL,
    must_change         INTEGER NOT NULL DEFAULT 1 CHECK (must_change IN (0, 1)),
    password_changed_at INTEGER,
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL
);

CREATE TABLE settings (
    key        TEXT    PRIMARY KEY,
    value_json TEXT    NOT NULL,
    updated_at INTEGER NOT NULL
);

-- id is the SHA-256 of the session cookie value, never the value itself.
CREATE TABLE sessions (
    id           TEXT    PRIMARY KEY,
    user_kind    TEXT    NOT NULL CHECK (user_kind IN ('local', 'oidc')),
    subject      TEXT    NOT NULL,
    data_enc     BLOB    NOT NULL,
    created_at   INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL
);
CREATE INDEX sessions_subject ON sessions (user_kind, subject);
CREATE INDEX sessions_expires ON sessions (expires_at);

CREATE TABLE audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    at          INTEGER NOT NULL,
    actor       TEXT    NOT NULL,
    action      TEXT    NOT NULL,
    detail_json TEXT    NOT NULL DEFAULT '{}'
);
CREATE INDEX audit_log_at ON audit_log (at);

-- +goose Down
DROP TABLE audit_log;
DROP TABLE sessions;
DROP TABLE settings;
DROP TABLE local_users;
DROP TABLE meta;

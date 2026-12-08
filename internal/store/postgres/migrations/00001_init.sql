-- +goose Up
-- Phase 1 tables (PLAN.md §7).
CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE local_users (
    id                  BIGINT      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username            TEXT        NOT NULL UNIQUE,
    password_hash       TEXT        NOT NULL,
    must_change         BOOLEAN     NOT NULL DEFAULT TRUE,
    password_changed_at TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL,
    updated_at          TIMESTAMPTZ NOT NULL
);

CREATE TABLE settings (
    key        TEXT        PRIMARY KEY,
    value_json JSONB       NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

-- id is the SHA-256 of the session cookie value, never the value itself.
CREATE TABLE sessions (
    id           TEXT        PRIMARY KEY,
    user_kind    TEXT        NOT NULL CHECK (user_kind IN ('local', 'oidc')),
    subject      TEXT        NOT NULL,
    data_enc     BYTEA       NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL,
    expires_at   TIMESTAMPTZ NOT NULL
);
CREATE INDEX sessions_subject ON sessions (user_kind, subject);
CREATE INDEX sessions_expires ON sessions (expires_at);

CREATE TABLE audit_log (
    id          BIGINT      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at          TIMESTAMPTZ NOT NULL,
    actor       TEXT        NOT NULL,
    action      TEXT        NOT NULL,
    detail_json JSONB       NOT NULL DEFAULT '{}'
);
CREATE INDEX audit_log_at ON audit_log (at);

-- +goose Down
DROP TABLE audit_log;
DROP TABLE sessions;
DROP TABLE settings;
DROP TABLE local_users;
DROP TABLE meta;

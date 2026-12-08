-- +goose Up
-- Phase 2 tables (PLAN.md §4.2, §7). Timestamps are Unix milliseconds (UTC).

-- At most one draft and one confirmed row; older confirmed rows become
-- 'superseded' and are kept for the audit trail.
CREATE TABLE oidc_configs (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    state             TEXT    NOT NULL CHECK (state IN ('draft', 'confirmed', 'superseded')),
    issuer_url        TEXT    NOT NULL,
    client_id         TEXT    NOT NULL,
    client_secret_enc BLOB,
    scopes            TEXT    NOT NULL,
    claim_map_json    TEXT    NOT NULL DEFAULT '{}',
    admin_groups_json TEXT    NOT NULL DEFAULT '[]',
    ak_base_url       TEXT    NOT NULL DEFAULT '',
    ak_token_enc      BLOB,
    ak_app_slug       TEXT    NOT NULL DEFAULT '',
    -- Last test run (§4.2): tested_at is set only when every check passed.
    test_result_json  TEXT    NOT NULL DEFAULT '',
    tested_at         INTEGER,
    tested_by         TEXT    NOT NULL DEFAULT '',
    confirmed_at      INTEGER,
    confirmed_by      TEXT    NOT NULL DEFAULT '',
    created_by        TEXT    NOT NULL DEFAULT '',
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL
);
CREATE UNIQUE INDEX oidc_configs_one_active ON oidc_configs (state) WHERE state IN ('draft', 'confirmed');

-- OIDC users, as last seen at sign-in. Hearthport keeps no credentials for
-- them; Authentik decides who can sign in (§4.5).
CREATE TABLE users (
    sub           TEXT    PRIMARY KEY,
    username      TEXT    NOT NULL,
    display_name  TEXT    NOT NULL DEFAULT '',
    email         TEXT    NOT NULL DEFAULT '',
    ak_pk         INTEGER,
    groups_json   TEXT    NOT NULL DEFAULT '[]',
    last_login_at INTEGER NOT NULL,
    created_at    INTEGER NOT NULL
);

-- Uploaded files (logo, later service icons) live in the database so a
-- PostgreSQL install needs no volume (§7).
CREATE TABLE uploads (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    kind         TEXT    NOT NULL,
    content_type TEXT    NOT NULL,
    bytes        BLOB    NOT NULL,
    sha256       TEXT    NOT NULL,
    created_at   INTEGER NOT NULL
);

-- +goose Down
DROP TABLE uploads;
DROP TABLE users;
DROP TABLE oidc_configs;

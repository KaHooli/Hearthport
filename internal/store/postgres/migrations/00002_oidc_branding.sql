-- +goose Up
-- Phase 2 tables (PLAN.md §4.2, §7).

-- At most one draft and one confirmed row; older confirmed rows become
-- 'superseded' and are kept for the audit trail.
CREATE TABLE oidc_configs (
    id                BIGINT      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    state             TEXT        NOT NULL CHECK (state IN ('draft', 'confirmed', 'superseded')),
    issuer_url        TEXT        NOT NULL,
    client_id         TEXT        NOT NULL,
    client_secret_enc BYTEA,
    scopes            TEXT        NOT NULL,
    claim_map_json    JSONB       NOT NULL DEFAULT '{}',
    admin_groups_json JSONB       NOT NULL DEFAULT '[]',
    ak_base_url       TEXT        NOT NULL DEFAULT '',
    ak_token_enc      BYTEA,
    ak_app_slug       TEXT        NOT NULL DEFAULT '',
    -- Last test run (§4.2): tested_at is set only when every check passed.
    test_result_json  TEXT        NOT NULL DEFAULT '',
    tested_at         TIMESTAMPTZ,
    tested_by         TEXT        NOT NULL DEFAULT '',
    confirmed_at      TIMESTAMPTZ,
    confirmed_by      TEXT        NOT NULL DEFAULT '',
    created_by        TEXT        NOT NULL DEFAULT '',
    created_at        TIMESTAMPTZ NOT NULL,
    updated_at        TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX oidc_configs_one_active ON oidc_configs (state) WHERE state IN ('draft', 'confirmed');

-- OIDC users, as last seen at sign-in. Hearthport keeps no credentials for
-- them; Authentik decides who can sign in (§4.5).
CREATE TABLE users (
    sub           TEXT        PRIMARY KEY,
    username      TEXT        NOT NULL,
    display_name  TEXT        NOT NULL DEFAULT '',
    email         TEXT        NOT NULL DEFAULT '',
    ak_pk         BIGINT,
    groups_json   JSONB       NOT NULL DEFAULT '[]',
    last_login_at TIMESTAMPTZ NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL
);

-- Uploaded files (logo, later service icons) live in the database so a
-- PostgreSQL install needs no volume (§7).
CREATE TABLE uploads (
    id           BIGINT      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind         TEXT        NOT NULL,
    content_type TEXT        NOT NULL,
    bytes        BYTEA       NOT NULL,
    sha256       TEXT        NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL
);

-- +goose Down
DROP TABLE uploads;
DROP TABLE users;
DROP TABLE oidc_configs;

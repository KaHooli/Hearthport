-- +goose Up
-- Catalog (PLAN.md §5.1, §7).

-- A service is an Authentik app (by slug; shown only if Authentik lists it for
-- the user) or a custom link (shown to everyone, or to the listed groups).
-- icon is a built-in icon name or an http(s) image URL; icon_upload_id, when
-- set, wins over both. url overrides the Authentik launch URL.
CREATE TABLE services (
    id              BIGINT      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    source          TEXT    NOT NULL CHECK (source IN ('authentik', 'link')),
    ak_slug         TEXT    UNIQUE,
    name            TEXT    NOT NULL,
    url             TEXT    NOT NULL DEFAULT '',
    icon            TEXT    NOT NULL DEFAULT '',
    icon_upload_id  BIGINT REFERENCES uploads (id) ON DELETE SET NULL,
    description     TEXT    NOT NULL DEFAULT '',
    instructions_md TEXT    NOT NULL DEFAULT '',
    new_tab         BOOLEAN NOT NULL DEFAULT TRUE,
    visibility      TEXT    NOT NULL DEFAULT 'all' CHECK (visibility IN ('all', 'groups')),
    enabled         BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL,
    updated_at      TIMESTAMPTZ NOT NULL,
    CHECK ((source = 'authentik') = (ak_slug IS NOT NULL)),
    CHECK (source = 'authentik' OR url <> '')
);

CREATE TABLE service_groups (
    service_id BIGINT NOT NULL REFERENCES services (id) ON DELETE CASCADE,
    group_name TEXT    NOT NULL,
    PRIMARY KEY (service_id, group_name)
);

CREATE TABLE service_app_links (
    id         BIGINT      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    service_id BIGINT NOT NULL REFERENCES services (id) ON DELETE CASCADE,
    platform   TEXT    NOT NULL,
    url        TEXT    NOT NULL,
    sort_order INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX service_app_links_service ON service_app_links (service_id);

CREATE TABLE categories (
    id         BIGINT      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    slug       TEXT    NOT NULL UNIQUE,
    name       TEXT    NOT NULL,
    icon       TEXT    NOT NULL DEFAULT '',
    intro_md   TEXT    NOT NULL DEFAULT '',
    sort_order INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE sections (
    id          BIGINT      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    category_id BIGINT NOT NULL REFERENCES categories (id) ON DELETE CASCADE,
    title       TEXT    NOT NULL,
    kind        TEXT    NOT NULL CHECK (kind IN ('request', 'consume', 'other')),
    sort_order  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX sections_category ON sections (category_id);

CREATE TABLE placements (
    section_id BIGINT NOT NULL REFERENCES sections (id) ON DELETE CASCADE,
    service_id BIGINT NOT NULL REFERENCES services (id) ON DELETE CASCADE,
    note_md    TEXT    NOT NULL DEFAULT '',
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (section_id, service_id)
);
CREATE INDEX placements_service ON placements (service_id);

-- Per-user favourites (§5.2), filled in by the portal.
CREATE TABLE favourites (
    sub        TEXT    NOT NULL REFERENCES users (sub) ON DELETE CASCADE,
    service_id BIGINT NOT NULL REFERENCES services (id) ON DELETE CASCADE,
    sort_order INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (sub, service_id)
);

-- +goose Down
DROP TABLE favourites;
DROP TABLE placements;
DROP TABLE sections;
DROP TABLE categories;
DROP TABLE service_app_links;
DROP TABLE service_groups;
DROP TABLE services;

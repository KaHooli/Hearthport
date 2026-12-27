-- name: GetMeta :one
SELECT value FROM meta WHERE key = sqlc.arg(key);

-- name: SetMeta :exec
INSERT INTO meta (key, value) VALUES (sqlc.arg(key), sqlc.arg(value))
ON CONFLICT (key) DO UPDATE SET value = excluded.value;

-- name: GetLocalUser :one
SELECT * FROM local_users WHERE username = sqlc.arg(username);

-- name: CreateLocalUser :one
INSERT INTO local_users (username, password_hash, must_change, created_at, updated_at)
VALUES (sqlc.arg(username), sqlc.arg(password_hash), sqlc.arg(must_change), sqlc.arg(now), sqlc.arg(now))
RETURNING *;

-- name: SetLocalPassword :execrows
UPDATE local_users
SET password_hash = sqlc.arg(password_hash), must_change = sqlc.arg(must_change),
    password_changed_at = sqlc.narg(password_changed_at), updated_at = sqlc.arg(now)
WHERE id = sqlc.arg(id);

-- name: SetMustChange :execrows
UPDATE local_users SET must_change = sqlc.arg(must_change), updated_at = sqlc.arg(now)
WHERE username = sqlc.arg(username);

-- name: CreateSession :exec
INSERT INTO sessions (id, user_kind, subject, data_enc, created_at, last_seen_at, expires_at)
VALUES (sqlc.arg(id), sqlc.arg(user_kind), sqlc.arg(subject), sqlc.arg(data_enc), sqlc.arg(created_at), sqlc.arg(last_seen_at), sqlc.arg(expires_at));

-- name: GetSession :one
SELECT * FROM sessions WHERE id = sqlc.arg(id);

-- name: TouchSession :exec
UPDATE sessions SET last_seen_at = sqlc.arg(last_seen_at) WHERE id = sqlc.arg(id);

-- name: UpdateSessionData :exec
UPDATE sessions SET data_enc = sqlc.arg(data_enc) WHERE id = sqlc.arg(id);

-- name: DeleteSession :exec
DELETE FROM sessions WHERE id = sqlc.arg(id);

-- name: DeleteSessionsFor :execrows
DELETE FROM sessions WHERE user_kind = sqlc.arg(user_kind) AND subject = sqlc.arg(subject);

-- name: DeleteExpiredSessions :execrows
DELETE FROM sessions WHERE expires_at <= sqlc.arg(now) OR last_seen_at <= sqlc.arg(idle_cutoff);

-- name: AddAudit :exec
INSERT INTO audit_log (at, actor, action, detail_json)
VALUES (sqlc.arg(at), sqlc.arg(actor), sqlc.arg(action), sqlc.arg(detail_json));

-- name: ListAudit :many
SELECT * FROM audit_log ORDER BY id DESC LIMIT sqlc.arg(max_rows);

-- name: GetSetting :one
SELECT value_json FROM settings WHERE key = sqlc.arg(key);

-- name: SetSetting :exec
INSERT INTO settings (key, value_json, updated_at) VALUES (sqlc.arg(key), sqlc.arg(value_json), sqlc.arg(now))
ON CONFLICT (key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at;

-- name: GetOIDCConfig :one
SELECT * FROM oidc_configs WHERE state = sqlc.arg(state);

-- name: InsertOIDCDraft :one
INSERT INTO oidc_configs (state, issuer_url, client_id, client_secret_enc, scopes, claim_map_json,
    admin_groups_json, ak_base_url, ak_token_enc, ak_app_slug, created_by, created_at, updated_at)
VALUES ('draft', sqlc.arg(issuer_url), sqlc.arg(client_id), sqlc.arg(client_secret_enc), sqlc.arg(scopes),
    sqlc.arg(claim_map_json), sqlc.arg(admin_groups_json), sqlc.arg(ak_base_url), sqlc.arg(ak_token_enc),
    sqlc.arg(ak_app_slug), sqlc.arg(created_by), sqlc.arg(now), sqlc.arg(now))
RETURNING *;

-- Saving always clears the last test: a changed draft must be tested again.
-- name: UpdateOIDCDraft :one
UPDATE oidc_configs
SET issuer_url = sqlc.arg(issuer_url), client_id = sqlc.arg(client_id), client_secret_enc = sqlc.arg(client_secret_enc),
    scopes = sqlc.arg(scopes), claim_map_json = sqlc.arg(claim_map_json), admin_groups_json = sqlc.arg(admin_groups_json),
    ak_base_url = sqlc.arg(ak_base_url), ak_token_enc = sqlc.arg(ak_token_enc), ak_app_slug = sqlc.arg(ak_app_slug),
    test_result_json = '', tested_at = NULL, tested_by = '', updated_at = sqlc.arg(now)
WHERE state = 'draft'
RETURNING *;

-- name: RecordOIDCTest :execrows
UPDATE oidc_configs
SET test_result_json = sqlc.arg(test_result_json), tested_at = sqlc.narg(tested_at), tested_by = sqlc.arg(tested_by)
WHERE id = sqlc.arg(id) AND state = 'draft';

-- name: SupersedeConfirmedOIDC :exec
UPDATE oidc_configs SET state = 'superseded', updated_at = sqlc.arg(now) WHERE state = 'confirmed';

-- name: ConfirmOIDCDraft :execrows
UPDATE oidc_configs
SET state = 'confirmed', confirmed_at = sqlc.arg(now), confirmed_by = sqlc.arg(confirmed_by), updated_at = sqlc.arg(now)
WHERE id = sqlc.arg(id) AND state = 'draft' AND tested_at IS NOT NULL;

-- name: DeleteOIDCDraft :execrows
DELETE FROM oidc_configs WHERE state = 'draft';

-- name: UpsertUser :exec
INSERT INTO users (sub, username, display_name, email, ak_pk, groups_json, last_login_at, created_at)
VALUES (sqlc.arg(sub), sqlc.arg(username), sqlc.arg(display_name), sqlc.arg(email), sqlc.narg(ak_pk),
    sqlc.arg(groups_json), sqlc.arg(now), sqlc.arg(now))
ON CONFLICT (sub) DO UPDATE SET username = excluded.username, display_name = excluded.display_name,
    email = excluded.email, ak_pk = excluded.ak_pk, groups_json = excluded.groups_json,
    last_login_at = excluded.last_login_at;

-- name: GetUser :one
SELECT * FROM users WHERE sub = sqlc.arg(sub);

-- name: CreateUpload :one
INSERT INTO uploads (kind, content_type, bytes, sha256, created_at)
VALUES (sqlc.arg(kind), sqlc.arg(content_type), sqlc.arg(bytes), sqlc.arg(sha256), sqlc.arg(now))
RETURNING id;

-- name: GetUpload :one
SELECT * FROM uploads WHERE id = sqlc.arg(id);

-- name: DeleteUpload :exec
DELETE FROM uploads WHERE id = sqlc.arg(id);

-- name: ListServices :many
SELECT * FROM services ORDER BY name, id;

-- name: ListServiceGroups :many
SELECT * FROM service_groups ORDER BY service_id, group_name;

-- name: ListAppLinks :many
SELECT * FROM service_app_links ORDER BY service_id, sort_order, id;

-- name: ListCategories :many
SELECT * FROM categories ORDER BY sort_order, id;

-- name: ListSections :many
SELECT * FROM sections ORDER BY category_id, sort_order, id;

-- name: ListPlacements :many
SELECT * FROM placements ORDER BY section_id, sort_order, service_id;

-- name: InsertService :one
INSERT INTO services (source, ak_slug, name, url, icon, icon_upload_id, description, instructions_md,
    new_tab, visibility, enabled, created_at, updated_at)
VALUES (sqlc.arg(source), sqlc.narg(ak_slug), sqlc.arg(name), sqlc.arg(url), sqlc.arg(icon),
    sqlc.narg(icon_upload_id), sqlc.arg(description), sqlc.arg(instructions_md), sqlc.arg(new_tab),
    sqlc.arg(visibility), sqlc.arg(enabled), sqlc.arg(now), sqlc.arg(now))
RETURNING id;

-- name: UpdateService :execrows
UPDATE services SET source = sqlc.arg(source), ak_slug = sqlc.narg(ak_slug), name = sqlc.arg(name),
    url = sqlc.arg(url), icon = sqlc.arg(icon), icon_upload_id = sqlc.narg(icon_upload_id),
    description = sqlc.arg(description), instructions_md = sqlc.arg(instructions_md),
    new_tab = sqlc.arg(new_tab), visibility = sqlc.arg(visibility), enabled = sqlc.arg(enabled),
    updated_at = sqlc.arg(now)
WHERE id = sqlc.arg(id);

-- name: DeleteService :execrows
DELETE FROM services WHERE id = sqlc.arg(id);

-- name: DeleteServiceGroups :exec
DELETE FROM service_groups WHERE service_id = sqlc.arg(service_id);

-- name: InsertServiceGroup :exec
INSERT INTO service_groups (service_id, group_name) VALUES (sqlc.arg(service_id), sqlc.arg(group_name));

-- name: DeleteAppLinks :exec
DELETE FROM service_app_links WHERE service_id = sqlc.arg(service_id);

-- name: InsertAppLink :exec
INSERT INTO service_app_links (service_id, platform, url, sort_order)
VALUES (sqlc.arg(service_id), sqlc.arg(platform), sqlc.arg(url), sqlc.arg(sort_order));

-- name: DeleteServicePlacements :exec
DELETE FROM placements WHERE service_id = sqlc.arg(service_id);

-- name: InsertPlacement :exec
INSERT INTO placements (section_id, service_id, note_md, sort_order)
VALUES (sqlc.arg(section_id), sqlc.arg(service_id), sqlc.arg(note_md), sqlc.arg(sort_order));

-- name: SetPlacementOrder :exec
UPDATE placements SET sort_order = sqlc.arg(sort_order)
WHERE section_id = sqlc.arg(section_id) AND service_id = sqlc.arg(service_id);

-- name: CountCategories :one
SELECT COUNT(*) FROM categories;

-- name: InsertCategory :one
INSERT INTO categories (slug, name, icon, intro_md, sort_order)
VALUES (sqlc.arg(slug), sqlc.arg(name), sqlc.arg(icon), sqlc.arg(intro_md),
    (SELECT COALESCE(MAX(sort_order), 0) + 1 FROM categories))
RETURNING id;

-- name: UpdateCategory :execrows
UPDATE categories SET slug = sqlc.arg(slug), name = sqlc.arg(name), icon = sqlc.arg(icon),
    intro_md = sqlc.arg(intro_md)
WHERE id = sqlc.arg(id);

-- name: DeleteCategory :execrows
DELETE FROM categories WHERE id = sqlc.arg(id);

-- name: SetCategoryOrder :exec
UPDATE categories SET sort_order = sqlc.arg(sort_order) WHERE id = sqlc.arg(id);

-- name: InsertSection :one
INSERT INTO sections (category_id, title, kind, sort_order)
VALUES (sqlc.arg(category_id), sqlc.arg(title), sqlc.arg(kind),
    (SELECT COALESCE(MAX(sort_order), 0) + 1 FROM sections WHERE category_id = sqlc.arg(category_id)))
RETURNING id;

-- name: UpdateSection :execrows
UPDATE sections SET title = sqlc.arg(title), kind = sqlc.arg(kind) WHERE id = sqlc.arg(id);

-- name: DeleteSection :execrows
DELETE FROM sections WHERE id = sqlc.arg(id);

-- name: SetSectionOrder :exec
UPDATE sections SET sort_order = sqlc.arg(sort_order) WHERE id = sqlc.arg(id);

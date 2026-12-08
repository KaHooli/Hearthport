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

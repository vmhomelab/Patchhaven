-- name: InsertAuditLog :exec
INSERT INTO audit_logs (id, event, user_id, target_user_id, ip_address, user_agent, request_id, details, success, user_name, target_name, created_at)
VALUES (
    @id, @event, sqlc.narg('user_id'), sqlc.narg('target_user_id'), sqlc.narg('ip_address'), sqlc.narg('user_agent'), sqlc.narg('request_id'), sqlc.narg('details'), @success,
    COALESCE(sqlc.narg('user_name')::text, (SELECT u.username FROM users u WHERE u.id = sqlc.narg('user_id'))),
    COALESCE(sqlc.narg('target_name')::text, (SELECT u.username FROM users u WHERE u.id = sqlc.narg('target_user_id'))),
    NOW()
);

-- name: GetHostFriendlyName :one
SELECT friendly_name FROM hosts WHERE id = $1;

-- name: ListAuditLogs :many
SELECT sqlc.embed(a), COUNT(*) OVER () AS total
FROM audit_logs a
WHERE (sqlc.narg('user_name')::text IS NULL OR a.user_name = sqlc.narg('user_name'))
  AND (sqlc.narg('event')::text IS NULL OR a.event = sqlc.narg('event'))
  AND (sqlc.narg('since')::timestamp IS NULL OR a.created_at >= sqlc.narg('since'))
  AND (sqlc.narg('until')::timestamp IS NULL OR a.created_at < sqlc.narg('until'))
  AND (sqlc.narg('search')::text IS NULL
    OR strpos(lower(concat_ws(' ', a.user_name, a.target_name, a.ip_address, replace(a.event, '_', ' '), a.details)), lower(sqlc.narg('search'))) > 0)
ORDER BY a.created_at DESC, a.id DESC
LIMIT @page_limit OFFSET @page_offset;

-- name: ListAuditLogEvents :many
SELECT DISTINCT event FROM audit_logs ORDER BY event;

-- name: ListAuditLogUserNames :many
SELECT DISTINCT user_name::text FROM audit_logs WHERE user_name IS NOT NULL ORDER BY 1;

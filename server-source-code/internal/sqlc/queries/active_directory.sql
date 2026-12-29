-- name: GetADConnection :one
SELECT * FROM ad_connection;

-- name: SaveADConnection :one
INSERT INTO ad_connection (host, port, cert_fingerprint, username, password, base_dn)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (id) DO UPDATE
SET host = $1, port = $2, cert_fingerprint = $3, username = $4, password = $5, base_dn = $6, updated_at = clock_timestamp()
RETURNING *;

-- name: DeleteADConnection :execrows
DELETE FROM ad_connection;

-- name: LockADConnection :one
-- Keeps two reads of the domain from replacing the computers at the same time.
SELECT updated_at FROM ad_connection FOR UPDATE;

-- name: SetADReadSucceeded :exec
UPDATE ad_connection SET last_success_at = NOW(), last_error = NULL;

-- name: SetADReadFailed :exec
UPDATE ad_connection SET last_error = $1 WHERE updated_at = $2;

-- name: ListADComputers :many
SELECT * FROM ad_computers ORDER BY lower(name), id;

-- name: DeleteADComputers :exec
DELETE FROM ad_computers;

-- name: ListADHosts :many
SELECT h.id, h.friendly_name, h.hostname, (l.host_id IS NOT NULL)::boolean AS by_hand, l.computer_id
FROM hosts h
LEFT JOIN ad_host_links l ON l.host_id = h.id
ORDER BY h.friendly_name, h.id;

-- name: SetADHostLink :exec
INSERT INTO ad_host_links (host_id, computer_id) VALUES ($1, $2)
ON CONFLICT (host_id) DO UPDATE SET computer_id = $2;

-- name: DeleteADHostLink :exec
DELETE FROM ad_host_links WHERE host_id = $1;

-- name: DeleteADHostLinks :exec
DELETE FROM ad_host_links;

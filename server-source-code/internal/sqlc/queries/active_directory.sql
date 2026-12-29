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

-- name: SetADGroupOU :execrows
UPDATE ad_connection SET group_ou_id = $1;

-- name: ListADOUs :many
SELECT * FROM ad_ous ORDER BY path, id;

-- name: DeleteADOUs :exec
DELETE FROM ad_ous;

-- name: ListADOUGroups :many
SELECT * FROM ad_ou_groups;

-- name: SaveADOUGroup :exec
INSERT INTO ad_ou_groups (ou_id, host_group_id) VALUES ($1, $2)
ON CONFLICT (ou_id) DO UPDATE SET host_group_id = $2;

-- name: ForgetDeletedADOUGroups :exec
DELETE FROM ad_ou_groups WHERE host_group_id IS NULL;

-- name: ListADGroupHosts :many
SELECT * FROM ad_group_hosts;

-- name: AddADGroupHost :exec
-- Puts a host into a group and remembers whether it was there before.
WITH inserted AS (
    INSERT INTO host_group_memberships (id, host_id, host_group_id)
    VALUES (gen_random_uuid()::text, sqlc.arg('host_id'), sqlc.arg('host_group_id'))
    ON CONFLICT (host_id, host_group_id) DO NOTHING
    RETURNING id
)
INSERT INTO ad_group_hosts (host_id, host_group_id, added)
VALUES (sqlc.arg('host_id'), sqlc.arg('host_group_id'), EXISTS (SELECT 1 FROM inserted));

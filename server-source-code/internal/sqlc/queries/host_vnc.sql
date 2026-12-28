-- name: GetHostVNC :one
SELECT * FROM host_vnc WHERE host_id = $1;

-- name: SetHostVNC :exec
INSERT INTO host_vnc (host_id, address, password)
VALUES ($1, $2, $3)
ON CONFLICT (host_id) DO UPDATE
SET address = EXCLUDED.address, password = EXCLUDED.password, updated_at = NOW();

-- name: DeleteHostVNC :execrows
DELETE FROM host_vnc WHERE host_id = $1;

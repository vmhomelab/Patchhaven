-- name: ListPRTGServers :many
SELECT * FROM prtg_servers ORDER BY name, id;

-- name: GetPRTGServer :one
SELECT * FROM prtg_servers WHERE id = $1;

-- name: CreatePRTGServer :one
INSERT INTO prtg_servers (id, name, url, api_key, cert_fingerprint, max_pause_minutes)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING *;

-- name: UpdatePRTGServer :one
UPDATE prtg_servers
SET name = $2, url = $3, api_key = $4, cert_fingerprint = $5, max_pause_minutes = $6, updated_at = NOW()
WHERE id = $1
RETURNING *;

-- name: DeletePRTGServer :execrows
DELETE FROM prtg_servers WHERE id = $1;

-- name: ListPRTGHosts :many
SELECT h.id, h.friendly_name, h.hostname, h.ip, h.network_interfaces, h.boot_time,
    EXISTS (SELECT 1 FROM prtg_excluded_hosts e WHERE e.host_id = h.id) AS excluded
FROM hosts h
ORDER BY h.friendly_name, h.id;

-- name: ListPRTGHostDevices :many
SELECT * FROM prtg_host_devices ORDER BY host_id, device_name, device_id;

-- name: AddPRTGHostDevice :exec
INSERT INTO prtg_host_devices (host_id, server_id, device_id, device_name) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING;

-- name: ClearPRTGHostDevices :exec
DELETE FROM prtg_host_devices WHERE host_id = $1;

-- name: ExcludePRTGHost :exec
INSERT INTO prtg_excluded_hosts (host_id) VALUES ($1) ON CONFLICT DO NOTHING;

-- name: IncludePRTGHost :exec
DELETE FROM prtg_excluded_hosts WHERE host_id = $1;

-- name: InsertPRTGPause :exec
INSERT INTO prtg_pauses (id, server_id, device_id, device_name, host_id, host_name, patch_run_id, command_id, status, error_message, restart_at, boot_time, paused_until, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14);

-- name: ListActivePRTGPausesOfDevice :many
SELECT * FROM prtg_pauses WHERE server_id = $1 AND device_id = $2 AND status = 'active' ORDER BY created_at;

-- name: PRTGDeviceResumedSince :one
SELECT EXISTS (
    SELECT 1 FROM prtg_pauses WHERE server_id = $1 AND device_id = $2 AND status = 'resumed' AND resumed_at >= $3
);

-- name: ContinuePRTGPause :exec
-- Lets a pause go on for a restart, or for another try to start its run.
UPDATE prtg_pauses
SET command_id = sqlc.narg('command_id'), restart_at = sqlc.narg('restart_at'), boot_time = sqlc.narg('boot_time'), paused_until = sqlc.arg('paused_until'),
    created_at = sqlc.arg('created_at'), ended_at = NULL
WHERE id = sqlc.arg('id');

-- name: SetPRTGPauseEnded :exec
UPDATE prtg_pauses SET ended_at = $2 WHERE id = $1;

-- name: SetPRTGPauseError :exec
UPDATE prtg_pauses SET error_message = $2 WHERE id = $1;

-- name: FinishPRTGPause :exec
UPDATE prtg_pauses SET status = $2, error_message = $3, resumed_at = $4 WHERE id = $1;

-- name: ListActivePRTGPauseIDs :many
SELECT id, server_id, device_id FROM prtg_pauses WHERE status = 'active' ORDER BY created_at, id;

-- name: GetActivePRTGPause :one
-- A pause with what decides whether it can end. A run is queued for a moment after its pause.
SELECT sqlc.embed(p), h.api_id, h.boot_time AS host_boot_time, c.status AS command_status,
    EXISTS (
        SELECT 1 FROM patch_runs r
        WHERE r.host_id = p.host_id AND NOT r.dry_run
          AND (r.status = 'running' OR (r.id = p.patch_run_id AND r.status = 'queued' AND p.created_at > sqlc.arg('queued_since')))
        UNION ALL
        -- The containers of the host are updated after the run. A lost command does not count.
        SELECT 1 FROM host_commands hc
        WHERE hc.patch_run_id = p.patch_run_id
          AND ((hc.status = 'pending' AND hc.created_at > NOW() - INTERVAL '2 minutes')
            OR (hc.status = 'running' AND hc.started_at > NOW() - make_interval(secs => hc.timeout_seconds) - INTERVAL '10 minutes'))
    ) AS patching,
    EXISTS (
        SELECT 1 FROM patch_runs r
        WHERE r.host_id = p.host_id AND r.reboot_if_needed AND r.status = 'completed' AND r.completed_at > sqlc.arg('completed_since')
    ) AS restart_due
FROM prtg_pauses p
LEFT JOIN hosts h ON h.id = p.host_id
LEFT JOIN host_commands c ON c.id = p.command_id
WHERE p.id = sqlc.arg('id') AND p.status = 'active';

-- name: ListRecentPRTGPauses :many
SELECT p.*, s.name AS server_name
FROM prtg_pauses p
JOIN prtg_servers s ON s.id = p.server_id
ORDER BY (p.status = 'active') DESC, p.created_at DESC, p.id
LIMIT $1;

-- name: ListPRTGPausesOfRun :many
SELECT * FROM prtg_pauses WHERE patch_run_id = sqlc.arg('patch_run_id')::text ORDER BY device_name, created_at, id;

-- name: PrunePRTGPauses :exec
DELETE FROM prtg_pauses WHERE status <> 'active' AND created_at < $1;

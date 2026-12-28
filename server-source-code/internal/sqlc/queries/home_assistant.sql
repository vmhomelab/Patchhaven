-- name: GetHomeAssistantSettings :one
SELECT * FROM home_assistant_settings WHERE id = 1;

-- name: UpdateHomeAssistantSettings :one
UPDATE home_assistant_settings
SET enabled = $1, host = $2, port = $3, use_tls = $4, cert_fingerprint = $5, username = $6, password = $7,
    discovery_prefix = $8, allow_install = $9, snapshot_keep_days = $10, snapshot_required = $11, updated_at = NOW()
WHERE id = 1
RETURNING *;

-- name: SetHomeAssistantStatus :exec
UPDATE home_assistant_settings SET connected = $1, last_error = $2 WHERE id = 1;

-- name: ListHomeAssistantHosts :many
-- A run counts as in progress until the host has reported what is left to update, but not for
-- long, because a host that went offline never reports.
SELECT h.id, h.friendly_name, h.api_id, h.os_type, h.os_version, h.agent_version, h.last_update,
    COALESCE(h.needs_reboot, false)::boolean AS needs_reboot,
    EXISTS (
        SELECT 1 FROM patch_runs pr
        WHERE pr.host_id = h.id
          AND (pr.status IN ('queued', 'running') AND NOT pr.dry_run
               OR pr.id = h.awaiting_post_patch_report_run_id AND pr.completed_at > NOW() - INTERVAL '5 minutes')
    ) AS patching
FROM hosts h
WHERE h.status <> 'pending'
ORDER BY h.friendly_name, h.id;

-- name: ListHomeAssistantUpdates :many
-- What patching all of a host would install. Exclusions are left to the caller. On Windows some
-- programs cannot be updated by the agent.
SELECT hp.host_id, p.name, COALESCE(hp.available_version, '')::text AS available_version, hp.is_security_update
FROM host_packages hp
JOIN packages p ON p.id = hp.package_id
JOIN hosts h ON h.id = hp.host_id
WHERE hp.needs_update
  AND (h.os_type NOT ILIKE '%windows%'
       OR (hp.wua_guid IS NOT NULL OR hp.winget_id IS NOT NULL)
          AND NOT COALESCE(hp.winget_pinned, false) AND NOT COALESCE(hp.winget_store_app, false))
ORDER BY hp.host_id, p.name;

-- name: ListHomeAssistantExclusions :many
SELECT DISTINCT h.id AS host_id, unnest(e.patterns)::text AS pattern
FROM hosts h
JOIN package_exclusions e ON e.all_hosts
    OR h.id = ANY(e.host_ids)
    OR EXISTS (
        SELECT 1 FROM host_group_memberships m
        WHERE m.host_id = h.id AND m.host_group_id = ANY(e.host_group_ids)
    )
WHERE h.os_type NOT ILIKE '%windows%';

-- name: HasScheduledPatchAll :one
SELECT EXISTS (
    SELECT 1 FROM patch_runs WHERE host_id = $1 AND patch_type = 'patch_all' AND status = 'scheduled'
);

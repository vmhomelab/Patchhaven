-- PRTG servers whose devices are paused while a host is patched or restarted.
CREATE TABLE IF NOT EXISTS prtg_servers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    url TEXT NOT NULL,
    api_key TEXT NOT NULL,
    cert_fingerprint TEXT NOT NULL DEFAULT '',
    max_pause_minutes INTEGER NOT NULL DEFAULT 240,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Devices chosen by hand. The devices of other hosts are found by address.
CREATE TABLE IF NOT EXISTS prtg_host_devices (
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    server_id TEXT NOT NULL REFERENCES prtg_servers(id) ON DELETE CASCADE,
    device_id BIGINT NOT NULL,
    device_name TEXT NOT NULL,
    PRIMARY KEY (host_id, server_id, device_id)
);

-- Hosts whose devices are never paused.
CREATE TABLE IF NOT EXISTS prtg_excluded_hosts (
    host_id TEXT PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE
);

-- Outlives the run and the host, so that a device is still resumed when they are gone.
CREATE TABLE IF NOT EXISTS prtg_pauses (
    id TEXT PRIMARY KEY,
    server_id TEXT NOT NULL REFERENCES prtg_servers(id) ON DELETE CASCADE,
    device_id BIGINT NOT NULL DEFAULT 0,
    device_name TEXT NOT NULL DEFAULT '',
    host_id TEXT REFERENCES hosts(id) ON DELETE SET NULL,
    host_name TEXT NOT NULL,
    patch_run_id TEXT REFERENCES patch_runs(id) ON DELETE SET NULL,
    command_id TEXT REFERENCES host_commands(id) ON DELETE SET NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'resumed', 'expired', 'failed', 'skipped')),
    error_message TEXT,
    restart_at TIMESTAMP(3),
    boot_time TIMESTAMPTZ,
    paused_until TIMESTAMP(3),
    ended_at TIMESTAMP(3),
    resumed_at TIMESTAMP(3),
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_prtg_pauses_active ON prtg_pauses (server_id, device_id) WHERE status = 'active';
CREATE INDEX IF NOT EXISTS idx_prtg_pauses_patch_run_id ON prtg_pauses (patch_run_id);

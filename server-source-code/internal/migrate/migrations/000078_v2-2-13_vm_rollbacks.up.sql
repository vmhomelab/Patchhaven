-- Rollbacks of VMs to one of their snapshots.
CREATE TABLE IF NOT EXISTS vm_rollbacks (
    id TEXT PRIMARY KEY,
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    hypervisor_id TEXT NOT NULL REFERENCES hypervisors(id) ON DELETE CASCADE,
    vm_ref TEXT NOT NULL,
    vm_name TEXT NOT NULL,
    snapshot_ref TEXT NOT NULL,
    snapshot_name TEXT NOT NULL,
    start_vm BOOLEAN NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'rolling_back', 'starting', 'done', 'failed')),
    task_ref TEXT NOT NULL DEFAULT '',
    message TEXT, -- why it failed, or what is left to do by hand
    requested_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMP(3) NOT NULL,
    status_since TIMESTAMP(3) NOT NULL,
    completed_at TIMESTAMP(3)
);

CREATE INDEX IF NOT EXISTS idx_vm_rollbacks_host ON vm_rollbacks (host_id, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS vm_rollbacks_one_active_per_host ON vm_rollbacks (host_id) WHERE completed_at IS NULL;

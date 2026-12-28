ALTER TABLE hypervisors DROP CONSTRAINT IF EXISTS hypervisors_kind_check;
ALTER TABLE hypervisors ADD CONSTRAINT hypervisors_kind_check CHECK (kind IN ('proxmox', 'vsphere', 'contabo'));

ALTER TABLE hypervisors
    ADD COLUMN IF NOT EXISTS client_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS client_secret TEXT NOT NULL DEFAULT '';

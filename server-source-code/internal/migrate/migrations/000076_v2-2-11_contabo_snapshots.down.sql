DELETE FROM hypervisors WHERE kind = 'contabo';

ALTER TABLE hypervisors
    DROP COLUMN IF EXISTS client_id,
    DROP COLUMN IF EXISTS client_secret;

ALTER TABLE hypervisors DROP CONSTRAINT IF EXISTS hypervisors_kind_check;
ALTER TABLE hypervisors ADD CONSTRAINT hypervisors_kind_check CHECK (kind IN ('proxmox', 'vsphere'));

-- Lets a patch run update the containers of its host once it has succeeded.
ALTER TABLE patch_runs
    ADD COLUMN IF NOT EXISTS update_containers BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS remove_old_images BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE host_commands
    ADD COLUMN IF NOT EXISTS patch_run_id TEXT REFERENCES patch_runs(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_host_commands_patch_run_id ON host_commands (patch_run_id) WHERE patch_run_id IS NOT NULL;

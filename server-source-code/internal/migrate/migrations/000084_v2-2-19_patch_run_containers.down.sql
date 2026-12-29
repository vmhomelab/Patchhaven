ALTER TABLE host_commands DROP COLUMN IF EXISTS patch_run_id;

ALTER TABLE patch_runs
    DROP COLUMN IF EXISTS remove_old_images,
    DROP COLUMN IF EXISTS update_containers;

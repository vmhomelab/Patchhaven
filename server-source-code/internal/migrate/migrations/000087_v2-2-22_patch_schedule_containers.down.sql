ALTER TABLE patch_schedules
    DROP COLUMN IF EXISTS remove_old_images,
    DROP COLUMN IF EXISTS update_containers;

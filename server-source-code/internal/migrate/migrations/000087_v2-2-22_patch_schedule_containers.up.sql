-- Lets a patch schedule update the containers of its hosts after patching.
ALTER TABLE patch_schedules
    ADD COLUMN IF NOT EXISTS update_containers BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS remove_old_images BOOLEAN NOT NULL DEFAULT false;

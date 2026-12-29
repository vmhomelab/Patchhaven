DROP TABLE IF EXISTS ad_group_hosts;
DROP TABLE IF EXISTS ad_ou_groups;
DROP TABLE IF EXISTS ad_ous;
ALTER TABLE ad_computers DROP COLUMN IF EXISTS ou_id;
ALTER TABLE ad_connection DROP COLUMN IF EXISTS group_ou_id;

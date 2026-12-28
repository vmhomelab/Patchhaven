DROP INDEX IF EXISTS idx_audit_logs_created_at;
ALTER TABLE audit_logs DROP COLUMN IF EXISTS target_name;
ALTER TABLE audit_logs DROP COLUMN IF EXISTS user_name;

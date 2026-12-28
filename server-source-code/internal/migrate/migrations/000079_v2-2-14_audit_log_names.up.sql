-- Who did what, readable after the user or the thing they changed is deleted.
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS user_name TEXT;
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS target_name TEXT;
UPDATE audit_logs a SET user_name = u.username FROM users u WHERE u.id = a.user_id AND a.user_name IS NULL;
UPDATE audit_logs a SET target_name = u.username FROM users u WHERE u.id = a.target_user_id AND a.target_name IS NULL;
CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs (created_at DESC, id DESC);

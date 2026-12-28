INSERT INTO alert_config (id, alert_type, is_enabled, default_severity, auto_assign_enabled, notification_enabled, metadata, category, check_interval_minutes, updated_at)
VALUES
    (gen_random_uuid()::TEXT, 'host_os_support_ending', true, 'warning', false, true, '{"threshold": 180}', 'host', 60, NOW()),
    (gen_random_uuid()::TEXT, 'host_os_support_resolved', true, 'informational', false, true, NULL, 'host', NULL, NOW())
ON CONFLICT (alert_type) DO NOTHING;

-- Show the warning in Reporting out of the box, as migration 000069 does for disk space.
INSERT INTO notification_routes (id, destination_id, event_types, min_severity, host_group_ids, host_ids, match_rules, enabled, created_at, updated_at)
SELECT 'internal-os-support', 'internal-alerts', '["host_os_support_ending"]'::jsonb, 'informational', '[]'::jsonb, '[]'::jsonb, NULL, true, NOW(), NOW()
WHERE EXISTS (SELECT 1 FROM notification_destinations WHERE id = 'internal-alerts')
ON CONFLICT (id) DO NOTHING;

DELETE FROM notification_routes WHERE id = 'internal-os-support';
DELETE FROM alert_config WHERE alert_type IN ('host_os_support_ending', 'host_os_support_resolved');

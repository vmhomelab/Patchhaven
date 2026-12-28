-- The connection to the MQTT broker of Home Assistant. There is only one row.
CREATE TABLE IF NOT EXISTS home_assistant_settings (
    id INTEGER PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    enabled BOOLEAN NOT NULL DEFAULT false,
    host TEXT NOT NULL DEFAULT '',
    port INTEGER NOT NULL DEFAULT 1883,
    use_tls BOOLEAN NOT NULL DEFAULT false,
    cert_fingerprint TEXT NOT NULL DEFAULT '',
    username TEXT NOT NULL DEFAULT '',
    password TEXT NOT NULL DEFAULT '',
    discovery_prefix TEXT NOT NULL DEFAULT 'homeassistant',
    allow_install BOOLEAN NOT NULL DEFAULT false,
    snapshot_keep_days INTEGER,
    snapshot_required BOOLEAN NOT NULL DEFAULT true,
    -- Keeps the topics of several servers on one broker apart.
    instance_id TEXT NOT NULL DEFAULT substr(md5(random()::text || clock_timestamp()::text), 1, 8),
    connected BOOLEAN NOT NULL DEFAULT false,
    last_error TEXT,
    updated_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO home_assistant_settings (id) VALUES (1) ON CONFLICT DO NOTHING;

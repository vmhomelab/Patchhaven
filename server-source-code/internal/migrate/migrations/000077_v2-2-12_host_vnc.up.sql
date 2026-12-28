-- The VNC server that shows the screen of a host, for hosts whose provider has no API for it.
CREATE TABLE IF NOT EXISTS host_vnc (
    host_id TEXT PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
    address TEXT NOT NULL, -- host:port
    password TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP
);

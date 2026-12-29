-- The domain whose computer accounts are compared with the hosts. There is only one row, or none.
CREATE TABLE IF NOT EXISTS ad_connection (
    id INTEGER PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    cert_fingerprint TEXT NOT NULL,
    username TEXT NOT NULL,
    password TEXT NOT NULL,
    -- Where to look for computers; empty for the whole domain.
    base_dn TEXT NOT NULL,
    last_success_at TIMESTAMP(3),
    last_error TEXT,
    updated_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- The computer accounts as they were when the domain was last read.
CREATE TABLE IF NOT EXISTS ad_computers (
    id TEXT PRIMARY KEY, -- objectGUID, which stays the same when the account is renamed or moved
    name TEXT NOT NULL,
    dns_name TEXT NOT NULL,
    ou TEXT NOT NULL,
    description TEXT NOT NULL,
    managed_by TEXT NOT NULL,
    os TEXT NOT NULL,
    os_version TEXT NOT NULL,
    enabled BOOLEAN NOT NULL,
    last_logon_at TIMESTAMP(3),
    created_at TIMESTAMP(3)
);

-- Hosts whose account was chosen by hand. The others are matched by name. computer_id is NULL for
-- a host without an account, and may name one that is gone.
CREATE TABLE IF NOT EXISTS ad_host_links (
    host_id TEXT PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
    computer_id TEXT UNIQUE
);

-- Host groups made from the organizational units below one that was chosen.
ALTER TABLE ad_connection ADD COLUMN IF NOT EXISTS group_ou_id TEXT;
ALTER TABLE ad_computers ADD COLUMN IF NOT EXISTS ou_id TEXT;

CREATE TABLE IF NOT EXISTS ad_ous (
    id TEXT PRIMARY KEY, -- objectGUID
    path TEXT[] NOT NULL -- the names from the top down, its own last
);

-- Both tables outlive the connection, so that connecting again does not make everything twice.
-- host_group_id is NULL once the group was deleted, so that it does not come back by itself.
CREATE TABLE IF NOT EXISTS ad_ou_groups (
    ou_id TEXT PRIMARY KEY,
    host_group_id TEXT REFERENCES host_groups(id) ON DELETE SET NULL
);

-- The group each host was put into. A host is put into a group only once, so that taking it out
-- by hand lasts. added is false if it was in the group already.
CREATE TABLE IF NOT EXISTS ad_group_hosts (
    host_id TEXT PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
    host_group_id TEXT NOT NULL REFERENCES host_groups(id) ON DELETE CASCADE,
    added BOOLEAN NOT NULL
);

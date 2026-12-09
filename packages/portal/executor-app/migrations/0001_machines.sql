CREATE TABLE machines (
  id TEXT PRIMARY KEY NOT NULL,
  machine TEXT NOT NULL UNIQUE,
  portal_domain TEXT NOT NULL,
  tunnel_id TEXT NOT NULL,
  dns_ids TEXT NOT NULL DEFAULT '[]',
  created_at INTEGER NOT NULL,
  revoked_at INTEGER
);

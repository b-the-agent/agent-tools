CREATE TABLE file (
  id TEXT PRIMARY KEY NOT NULL,
  ownerId TEXT NOT NULL REFERENCES user(id),
  name TEXT NOT NULL,
  size INTEGER NOT NULL,
  sha256 TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('uploading', 'ready', 'deleted')),
  createdAt INTEGER NOT NULL,
  expiresAt INTEGER NOT NULL
);
CREATE INDEX file_owner ON file(ownerId, id);
CREATE INDEX file_expiry ON file(expiresAt);
CREATE TABLE maintenance (name TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL);

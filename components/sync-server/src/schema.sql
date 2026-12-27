CREATE TABLE invitations (
  hash BLOB PRIMARY KEY,
  expires INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE groups (
  id BLOB PRIMARY KEY,
  -- Never goes down, also when batches are deleted.
  last_position INTEGER NOT NULL DEFAULT 0
) STRICT, WITHOUT ROWID;

CREATE TABLE members (
  id BLOB PRIMARY KEY,
  group_id BLOB NOT NULL REFERENCES groups ON DELETE CASCADE,
  last_batch INTEGER NOT NULL DEFAULT 0,
  removed INTEGER NOT NULL DEFAULT 0
) STRICT, WITHOUT ROWID;
CREATE INDEX members_by_group ON members (group_id);

CREATE TABLE entries (
  group_id BLOB NOT NULL REFERENCES groups ON DELETE CASCADE,
  number INTEGER NOT NULL,
  data BLOB NOT NULL,
  PRIMARY KEY (group_id, number)
) STRICT;

CREATE TABLE batches (
  group_id BLOB NOT NULL REFERENCES groups ON DELETE CASCADE,
  position INTEGER NOT NULL,
  author BLOB NOT NULL,
  number INTEGER NOT NULL,
  kind BLOB NOT NULL,
  data BLOB NOT NULL,
  PRIMARY KEY (group_id, position),
  UNIQUE (group_id, author, number)
) STRICT;

CREATE TABLE snapshots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  group_id BLOB NOT NULL REFERENCES groups ON DELETE CASCADE,
  kind BLOB NOT NULL,
  -- The highest position of all batches that it and the ones before replaced.
  replaces_to INTEGER NOT NULL,
  data BLOB NOT NULL,
  UNIQUE (group_id, kind)
) STRICT;

-- The last batch of each device that is in the snapshot of a kind.
CREATE TABLE covers (
  group_id BLOB NOT NULL REFERENCES groups ON DELETE CASCADE,
  kind BLOB NOT NULL,
  device BLOB NOT NULL,
  number INTEGER NOT NULL,
  PRIMARY KEY (group_id, kind, device)
) STRICT, WITHOUT ROWID;

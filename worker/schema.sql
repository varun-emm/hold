CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS files (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  size INTEGER NOT NULL,
  chunks INTEGER NOT NULL,
  crc INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL,            -- uploading | ready | deleting
  held INTEGER NOT NULL DEFAULT 0,
  once INTEGER NOT NULL DEFAULT 0, -- remove shortly after the first full download
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS parts (file_id TEXT NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (file_id, n));
CREATE TABLE IF NOT EXISTS sessions (hash TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS tickets (hash TEXT PRIMARY KEY, ids TEXT NOT NULL, expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS attempts (ip TEXT NOT NULL, at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS attempts_at ON attempts (at);
INSERT OR IGNORE INTO settings (k, v) VALUES ('rev', '0');

CREATE TABLE IF NOT EXISTS sessions (
  state_hash TEXT PRIMARY KEY NOT NULL,
  poll_hash TEXT NOT NULL,
  expires INTEGER NOT NULL,
  actor TEXT NOT NULL,
  result TEXT
);
CREATE INDEX IF NOT EXISTS sessions_expires ON sessions(expires);
CREATE INDEX IF NOT EXISTS sessions_actor ON sessions(actor);

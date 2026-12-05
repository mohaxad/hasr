-- hasr hosted service. Apply: wrangler d1 execute hasr --remote --file schema.sql
CREATE TABLE IF NOT EXISTS jobs (
  id         TEXT PRIMARY KEY,          -- unguessable, also the report URL
  domain     TEXT NOT NULL,
  status     TEXT NOT NULL,             -- running | done | failed
  token_hash TEXT NOT NULL,             -- sha256 of the per-job callback token
  created    INTEGER NOT NULL,          -- unix ms
  updated    INTEGER NOT NULL,
  progress   TEXT,                      -- latest snapshot from hasr serve (JSON)
  files      TEXT,                      -- JSON array of file names in R2 under jobs/<id>/
  error      TEXT
);
CREATE INDEX IF NOT EXISTS jobs_domain_created ON jobs (domain, created);
-- One running job per domain: concurrent identical requests cannot both start a scan.
CREATE UNIQUE INDEX IF NOT EXISTS jobs_one_running ON jobs (domain) WHERE status = 'running';

-- Domains whose owners asked not to be scanned. Covers subdomains.
CREATE TABLE IF NOT EXISTS optout (
  domain  TEXT PRIMARY KEY,
  created INTEGER NOT NULL
);

-- Fixed-window counters. key = "ip:<sha256>", "domain:<name>" or "global"; no raw IPs stored.
CREATE TABLE IF NOT EXISTS rate (
  key   TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  reset INTEGER NOT NULL                -- unix ms when the window ends
);

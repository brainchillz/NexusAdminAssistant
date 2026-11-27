-- Agent runs, persisted. Run state used to live only in the worker's memory, so
-- a restart (deploy, crash, cert reload) lost every trace that a run had been
-- in flight: the conversation just stopped. A row here outlives the process,
-- which is what lets boot detect an interrupted run and say so, lets a deploy
-- script see that work is in progress, and gives token usage somewhere to live.
CREATE TABLE runs (
  id               TEXT PRIMARY KEY,
  conversation_id  TEXT REFERENCES conversations(id) ON DELETE CASCADE,
  user_id          TEXT DEFAULT '',
  host_id          TEXT DEFAULT '',
  kind             TEXT NOT NULL DEFAULT 'chat',     -- chat | job
  status           TEXT NOT NULL DEFAULT 'running',  -- running | done | error | stopped | interrupted
  steps            INTEGER NOT NULL DEFAULT 0,       -- tool calls executed
  tokens_in        INTEGER NOT NULL DEFAULT 0,
  tokens_out       INTEGER NOT NULL DEFAULT 0,
  started_at       TEXT NOT NULL,
  finished_at      TEXT DEFAULT ''
);
CREATE INDEX idx_runs_status ON runs(status);
CREATE INDEX idx_runs_conv ON runs(conversation_id);

-- Bounded persistent Rego decision audit log for operator diagnostics.

CREATE TABLE IF NOT EXISTS rego_decision_log (
    id INTEGER PRIMARY KEY,
    timestamp INTEGER NOT NULL,
    phase TEXT NOT NULL,
    bundle_id TEXT NOT NULL,
    source TEXT NOT NULL,
    destination TEXT NOT NULL,
    peer_eid TEXT,
    action TEXT NOT NULL,
    reason TEXT NOT NULL,
    route_key TEXT
);

CREATE INDEX IF NOT EXISTS idx_rego_decision_log_id_desc
    ON rego_decision_log(id DESC);

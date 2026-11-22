-- Persistent per-bundle working state for dtnpm-mod-rego-routing.
-- Encapsulated behind WorkingStateStore / RegoRoutingEngine to align cleanly
-- with upstream ricktaylor/hardy#798 migration seam.

CREATE TABLE IF NOT EXISTS rego_bundle_state (
    canonical_id TEXT PRIMARY KEY,
    spray_quota INTEGER,
    delivered_local INTEGER NOT NULL DEFAULT 0,
    expires_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rego_bundle_state_expires
    ON rego_bundle_state(expires_at_ms);
CREATE INDEX IF NOT EXISTS idx_rego_bundle_state_updated
    ON rego_bundle_state(updated_at_ms);

CREATE TABLE IF NOT EXISTS rego_bundle_delivered_peers (
    canonical_id TEXT NOT NULL,
    peer_eid TEXT NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (canonical_id, peer_eid)
);

CREATE INDEX IF NOT EXISTS idx_rego_delivered_peers_expires
    ON rego_bundle_delivered_peers(expires_at_ms);

CREATE TABLE IF NOT EXISTS rego_seen_bundles (
    canonical_id TEXT PRIMARY KEY,
    expires_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rego_seen_bundles_expires
    ON rego_seen_bundles(expires_at_ms);
CREATE INDEX IF NOT EXISTS idx_rego_seen_bundles_updated
    ON rego_seen_bundles(updated_at_ms);

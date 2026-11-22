//! SQLite-backed persistence for per-bundle working state (`spray_tracker`,
//! `delivered_peers`, `delivered_local`, `seen_cache`).
//!
//! All storage details are encapsulated behind [`WorkingStateStore`] so
//! [`crate::RegoRoutingEngine`] can later migrate onto upstream Hardy BPA
//! per-bundle working-state APIs without modifying Rego policies.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use hardy_bpa::bundle::BundleMetadata;
use hardy_bpv7::bundle::Bundle;
use rusqlite::{Connection, params};
use time::OffsetDateTime;

/// Number of write operations between periodic SQLite cap-enforcement sweeps.
const CAP_ENFORCE_INTERVAL: u64 = 64;

/// SQLite migration for per-bundle working state tables.
pub const WORKING_STATE_SCHEMA_SQL: &str =
    include_str!("../migrations/0002_bundle_working_state.sql");

/// SQLite migration for persistent bounded Rego decision audit log.
pub const DECISION_LOG_SCHEMA_SQL: &str = include_str!("../migrations/0003_decision_audit_log.sql");

/// Hard upper bound on working-state retention (30 days in milliseconds, CRA anti-DoS).
pub const MAX_WORKING_STATE_TTL_MS: i64 = 30 * 24 * 60 * 60 * 1000;

/// Minimum working-state TTL floor (60 seconds in milliseconds).
const MIN_WORKING_STATE_TTL_MS: i64 = 60_000;

/// Exact offset in milliseconds between Unix epoch (1970-01-01) and DTN epoch (2000-01-01).
const DTN_EPOCH_OFFSET_MS: i64 = 946_684_800_000;

/// Current UTC time in Unix epoch milliseconds.
#[must_use]
pub fn now_unix_ms() -> i64 {
    i64::try_from(OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000).unwrap_or(i64::MAX)
}

/// Computes a bounded Unix-epoch expiration timestamp (ms) for working state
/// associated with `bundle`, clamped to `[now + 60s, now + 30d]`.
#[must_use]
pub fn compute_bundle_expiry_ms(
    bundle: &Bundle,
    metadata: Option<&BundleMetadata>,
    now_ms: i64,
) -> i64 {
    let lifetime_ms = i64::try_from(bundle.primary.lifetime.as_millis()).unwrap_or(i64::MAX);
    let raw_expiry = if let Some(creation) = bundle.primary.id.timestamp.creation_time() {
        let dtn_ms = i64::try_from(creation.millisecs()).unwrap_or(i64::MAX);
        DTN_EPOCH_OFFSET_MS
            .saturating_add(dtn_ms)
            .saturating_add(lifetime_ms)
    } else {
        let age_ms = metadata
            .and_then(|m| m.extensions.age)
            .and_then(|d| i64::try_from(d.as_millis()).ok())
            .unwrap_or(0);
        now_ms.saturating_add(lifetime_ms.saturating_sub(age_ms))
    };

    let min_exp = now_ms.saturating_add(MIN_WORKING_STATE_TTL_MS);
    let max_exp = now_ms.saturating_add(MAX_WORKING_STATE_TTL_MS);
    raw_expiry.clamp(min_exp, max_exp)
}

/// Snapshot of persisted working state loaded at startup before BPA recovery.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct WorkingStateSnapshot {
    pub seen: Vec<String>,
    pub spray_quotas: Vec<(String, u32)>,
    pub delivered_local: Vec<String>,
    pub delivered_peers: Vec<(String, String)>,
}

/// Thread-safe SQLite store for per-bundle routing working state.
#[derive(Clone)]
pub struct WorkingStateStore {
    conn: Arc<Mutex<Connection>>,
    write_ops: Arc<AtomicU64>,
}

impl std::fmt::Debug for WorkingStateStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkingStateStore").finish()
    }
}

impl WorkingStateStore {
    /// Wraps a shared SQLite [`Connection`].
    #[must_use]
    pub fn new(conn: Arc<Mutex<Connection>>) -> Self {
        Self {
            conn,
            write_ops: Arc::new(AtomicU64::new(0)),
        }
    }

    fn should_enforce_caps_periodic(&self) -> bool {
        let count = self
            .write_ops
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        count.is_multiple_of(CAP_ENFORCE_INTERVAL)
    }

    /// Runs working-state and decision-audit SQLite table migrations idempotently.
    pub fn migrate(conn: &Connection) -> anyhow::Result<()> {
        conn.execute_batch(WORKING_STATE_SCHEMA_SQL)?;
        conn.execute_batch(DECISION_LOG_SCHEMA_SQL)?;
        Ok(())
    }

    /// Prunes expired rows, enforces caps, and returns an oldest-to-newest snapshot.
    pub fn load_snapshot(
        &self,
        now_ms: i64,
        max_seen: usize,
        max_state: usize,
    ) -> anyhow::Result<WorkingStateSnapshot> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Database lock poisoned during load_snapshot"))?;

        prune_expired_locked(&conn, now_ms)?;
        enforce_caps_locked(&conn, max_seen, max_state)?;

        let mut snapshot = WorkingStateSnapshot::default();

        {
            let mut stmt = conn.prepare(
                "SELECT canonical_id FROM rego_seen_bundles
                 ORDER BY updated_at_ms ASC, rowid ASC",
            )?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            for r in rows {
                snapshot.seen.push(r?);
            }
        }

        {
            let mut stmt = conn.prepare(
                "SELECT canonical_id, spray_quota, delivered_local
                 FROM rego_bundle_state
                 ORDER BY updated_at_ms ASC, rowid ASC",
            )?;
            let rows = stmt.query_map([], |row| {
                let id: String = row.get(0)?;
                let quota: Option<i64> = row.get(1)?;
                let deliv_local: i64 = row.get(2)?;
                Ok((id, quota, deliv_local != 0))
            })?;
            for r in rows {
                let (id, quota, deliv_local) = r?;
                if let Some(q) = quota
                    && let Ok(q_u32) = u32::try_from(q)
                {
                    snapshot.spray_quotas.push((id.clone(), q_u32));
                }
                if deliv_local {
                    snapshot.delivered_local.push(id);
                }
            }
        }

        {
            let mut stmt = conn.prepare(
                "SELECT canonical_id, peer_eid
                 FROM rego_bundle_delivered_peers
                 ORDER BY updated_at_ms ASC, rowid ASC",
            )?;
            let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
            for r in rows {
                snapshot.delivered_peers.push(r?);
            }
        }

        Ok(snapshot)
    }

    /// Persists a seen bundle key with bounded table size.
    pub fn record_seen(
        &self,
        canonical_id: &str,
        expires_at_ms: i64,
        now_ms: i64,
        max_seen: usize,
    ) -> anyhow::Result<()> {
        let enforce = self.should_enforce_caps_periodic();
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Database lock poisoned during record_seen"))?;
        insert_seen_locked(&conn, canonical_id, expires_at_ms, now_ms)?;
        if enforce {
            enforce_seen_cap_locked(&conn, max_seen)?;
        }
        Ok(())
    }

    /// Persists or updates the local Spray-and-Wait remaining quota while preserving `delivered_local`.
    pub fn upsert_spray_quota(
        &self,
        canonical_id: &str,
        quota: u32,
        expires_at_ms: i64,
        now_ms: i64,
        max_state: usize,
    ) -> anyhow::Result<()> {
        let enforce = self.should_enforce_caps_periodic();
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Database lock poisoned during upsert_spray_quota"))?;
        upsert_spray_quota_locked(&conn, canonical_id, quota, expires_at_ms, now_ms)?;
        if enforce {
            enforce_state_cap_locked(&conn, max_state)?;
        }
        Ok(())
    }

    /// Persists that `canonical_id` was delivered to `peer_eid`, keeping parent state bounded.
    pub fn record_delivered_peer(
        &self,
        canonical_id: &str,
        peer_eid: &str,
        expires_at_ms: i64,
        now_ms: i64,
        max_state: usize,
    ) -> anyhow::Result<()> {
        let enforce = self.should_enforce_caps_periodic();
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Database lock poisoned during record_delivered_peer"))?;
        record_delivered_peer_locked(&conn, canonical_id, peer_eid, expires_at_ms, now_ms)?;
        if enforce {
            enforce_state_cap_locked(&conn, max_state)?;
        }
        Ok(())
    }

    /// Marks `canonical_id` as locally delivered while preserving any tracked `spray_quota`.
    pub fn mark_delivered_local(
        &self,
        canonical_id: &str,
        expires_at_ms: i64,
        now_ms: i64,
        max_state: usize,
    ) -> anyhow::Result<()> {
        let enforce = self.should_enforce_caps_periodic();
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Database lock poisoned during mark_delivered_local"))?;
        conn.execute(
            "INSERT INTO rego_bundle_state (canonical_id, spray_quota, delivered_local, expires_at_ms, updated_at_ms)
             VALUES (?1, NULL, 1, ?2, ?3)
             ON CONFLICT(canonical_id) DO UPDATE SET
                 delivered_local = 1,
                 expires_at_ms = MAX(expires_at_ms, excluded.expires_at_ms),
                 updated_at_ms = excluded.updated_at_ms",
            params![canonical_id, expires_at_ms, now_ms],
        )?;
        if enforce {
            enforce_state_cap_locked(&conn, max_state)?;
        }
        Ok(())
    }

    /// Atomically persists all ingress working-state and audit updates in one SQLite transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn persist_ingress_batch(
        &self,
        canonical_id: &str,
        seen: bool,
        spray_quota: Option<u32>,
        prev_peer: Option<&str>,
        audit_entry: Option<&crate::engine::DecisionAuditEntry>,
        expires_at_ms: i64,
        now_ms: i64,
        max_seen: usize,
        max_state: usize,
        max_audit: usize,
    ) -> anyhow::Result<()> {
        let enforce = self.should_enforce_caps_periodic();
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Database lock poisoned during persist_ingress_batch"))?;
        let tx = conn.unchecked_transaction()?;
        if seen {
            insert_seen_locked(&tx, canonical_id, expires_at_ms, now_ms)?;
            if enforce {
                enforce_seen_cap_locked(&tx, max_seen)?;
            }
        }
        if let Some(quota) = spray_quota {
            upsert_spray_quota_locked(&tx, canonical_id, quota, expires_at_ms, now_ms)?;
        }
        if let Some(peer_eid) = prev_peer {
            record_delivered_peer_locked(&tx, canonical_id, peer_eid, expires_at_ms, now_ms)?;
        }
        if enforce && (spray_quota.is_some() || prev_peer.is_some()) {
            enforce_state_cap_locked(&tx, max_state)?;
        }
        if let Some(entry) = audit_entry {
            insert_audit_locked(&tx, entry)?;
            if enforce {
                enforce_audit_cap_locked(&tx, max_audit)?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Atomically persists all egress working-state and audit updates in one SQLite transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn persist_egress_batch(
        &self,
        canonical_id: &str,
        delivered_peer: Option<&str>,
        spray_quota: Option<u32>,
        audit_entry: &crate::engine::DecisionAuditEntry,
        expires_at_ms: i64,
        now_ms: i64,
        max_state: usize,
        max_audit: usize,
    ) -> anyhow::Result<()> {
        let enforce = self.should_enforce_caps_periodic();
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Database lock poisoned during persist_egress_batch"))?;
        let tx = conn.unchecked_transaction()?;
        if let Some(peer_eid) = delivered_peer {
            record_delivered_peer_locked(&tx, canonical_id, peer_eid, expires_at_ms, now_ms)?;
        }
        if let Some(quota) = spray_quota {
            upsert_spray_quota_locked(&tx, canonical_id, quota, expires_at_ms, now_ms)?;
        }
        if enforce && (delivered_peer.is_some() || spray_quota.is_some()) {
            enforce_state_cap_locked(&tx, max_state)?;
        }
        insert_audit_locked(&tx, audit_entry)?;
        if enforce {
            enforce_audit_cap_locked(&tx, max_audit)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Deletes all working-state rows whose `expires_at_ms <= now_ms`.
    pub fn prune_expired(&self, now_ms: i64) -> anyhow::Result<usize> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Database lock poisoned during prune_expired"))?;
        prune_expired_locked(&conn, now_ms)
    }

    /// Enforces hard row-count limits across all working-state tables.
    pub fn enforce_caps(&self, max_seen: usize, max_state: usize) -> anyhow::Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Database lock poisoned during enforce_caps"))?;
        enforce_caps_locked(&conn, max_seen, max_state)
    }

    /// Loads up to `max_entries` recent Rego decision audit entries ordered newest first.
    pub fn load_decision_log(
        &self,
        max_entries: usize,
    ) -> anyhow::Result<Vec<crate::engine::DecisionAuditEntry>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Database lock poisoned during load_decision_log"))?;
        let cap = i64::try_from(max_entries.max(10)).unwrap_or(i64::MAX);
        let mut stmt = conn.prepare(
            "SELECT id, timestamp, phase, bundle_id, source, destination, peer_eid, action, reason, route_key
             FROM rego_decision_log
             ORDER BY id DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![cap], |row| {
            let raw_id: i64 = row.get(0)?;
            Ok(crate::engine::DecisionAuditEntry {
                id: u64::try_from(raw_id).unwrap_or(0),
                timestamp: row.get(1)?,
                phase: row.get(2)?,
                bundle_id: row.get(3)?,
                source: row.get(4)?,
                destination: row.get(5)?,
                peer_eid: row.get(6)?,
                action: row.get(7)?,
                reason: row.get(8)?,
                route_key: row.get(9)?,
            })
        })?;
        let mut entries = Vec::new();
        for row in rows {
            entries.push(row?);
        }
        Ok(entries)
    }

    /// Persists a Rego decision audit entry and trims the log to `max_entries`.
    pub fn append_decision_audit(
        &self,
        entry: &crate::engine::DecisionAuditEntry,
        max_entries: usize,
    ) -> anyhow::Result<()> {
        let enforce = self.should_enforce_caps_periodic();
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Database lock poisoned during append_decision_audit"))?;
        insert_audit_locked(&conn, entry)?;
        if enforce {
            enforce_audit_cap_locked(&conn, max_entries)?;
        }
        Ok(())
    }

    /// Clears all persisted Rego decision audit entries.
    pub fn clear_decision_log(&self) -> anyhow::Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Database lock poisoned during clear_decision_log"))?;
        conn.execute("DELETE FROM rego_decision_log", [])?;
        Ok(())
    }
}

fn insert_seen_locked(
    conn: &Connection,
    canonical_id: &str,
    expires_at_ms: i64,
    now_ms: i64,
) -> anyhow::Result<()> {
    conn.execute(
        "INSERT INTO rego_seen_bundles (canonical_id, expires_at_ms, updated_at_ms)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(canonical_id) DO UPDATE SET
             expires_at_ms = MAX(expires_at_ms, excluded.expires_at_ms),
             updated_at_ms = excluded.updated_at_ms",
        params![canonical_id, expires_at_ms, now_ms],
    )?;
    Ok(())
}

fn upsert_spray_quota_locked(
    conn: &Connection,
    canonical_id: &str,
    quota: u32,
    expires_at_ms: i64,
    now_ms: i64,
) -> anyhow::Result<()> {
    conn.execute(
        "INSERT INTO rego_bundle_state (canonical_id, spray_quota, delivered_local, expires_at_ms, updated_at_ms)
         VALUES (?1, ?2, 0, ?3, ?4)
         ON CONFLICT(canonical_id) DO UPDATE SET
             spray_quota = excluded.spray_quota,
             expires_at_ms = MAX(expires_at_ms, excluded.expires_at_ms),
             updated_at_ms = excluded.updated_at_ms",
        params![canonical_id, i64::from(quota), expires_at_ms, now_ms],
    )?;
    Ok(())
}

fn record_delivered_peer_locked(
    conn: &Connection,
    canonical_id: &str,
    peer_eid: &str,
    expires_at_ms: i64,
    now_ms: i64,
) -> anyhow::Result<()> {
    conn.execute(
        "INSERT INTO rego_bundle_state (canonical_id, spray_quota, delivered_local, expires_at_ms, updated_at_ms)
         VALUES (?1, NULL, 0, ?2, ?3)
         ON CONFLICT(canonical_id) DO UPDATE SET
             expires_at_ms = MAX(expires_at_ms, excluded.expires_at_ms),
             updated_at_ms = excluded.updated_at_ms",
        params![canonical_id, expires_at_ms, now_ms],
    )?;
    conn.execute(
        "INSERT INTO rego_bundle_delivered_peers (canonical_id, peer_eid, expires_at_ms, updated_at_ms)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(canonical_id, peer_eid) DO UPDATE SET
             expires_at_ms = MAX(expires_at_ms, excluded.expires_at_ms),
             updated_at_ms = excluded.updated_at_ms",
        params![canonical_id, peer_eid, expires_at_ms, now_ms],
    )?;
    Ok(())
}

fn insert_audit_locked(
    conn: &Connection,
    entry: &crate::engine::DecisionAuditEntry,
) -> anyhow::Result<()> {
    let id_i64 = i64::try_from(entry.id).unwrap_or(i64::MAX);
    conn.execute(
        "INSERT OR REPLACE INTO rego_decision_log
         (id, timestamp, phase, bundle_id, source, destination, peer_eid, action, reason, route_key)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            id_i64,
            entry.timestamp,
            entry.phase,
            entry.bundle_id,
            entry.source,
            entry.destination,
            entry.peer_eid,
            entry.action,
            entry.reason,
            entry.route_key,
        ],
    )?;
    Ok(())
}

fn enforce_audit_cap_locked(conn: &Connection, max_entries: usize) -> anyhow::Result<()> {
    let cap = i64::try_from(max_entries.max(10)).unwrap_or(i64::MAX);
    conn.execute(
        "DELETE FROM rego_decision_log
         WHERE id NOT IN (
             SELECT id FROM rego_decision_log
             ORDER BY id DESC
             LIMIT ?1
         )",
        params![cap],
    )?;
    Ok(())
}

fn prune_expired_locked(conn: &Connection, now_ms: i64) -> anyhow::Result<usize> {
    let a = conn.execute(
        "DELETE FROM rego_seen_bundles WHERE expires_at_ms <= ?1",
        params![now_ms],
    )?;
    let b = conn.execute(
        "DELETE FROM rego_bundle_delivered_peers WHERE expires_at_ms <= ?1",
        params![now_ms],
    )?;
    let c = conn.execute(
        "DELETE FROM rego_bundle_state WHERE expires_at_ms <= ?1",
        params![now_ms],
    )?;
    Ok(a + b + c)
}

fn enforce_caps_locked(conn: &Connection, max_seen: usize, max_state: usize) -> anyhow::Result<()> {
    enforce_seen_cap_locked(conn, max_seen)?;
    enforce_state_cap_locked(conn, max_state)?;
    Ok(())
}

fn enforce_seen_cap_locked(conn: &Connection, max_seen: usize) -> anyhow::Result<()> {
    let cap = i64::try_from(max_seen.max(16)).unwrap_or(i64::MAX);
    conn.execute(
        "DELETE FROM rego_seen_bundles
         WHERE canonical_id NOT IN (
             SELECT canonical_id FROM rego_seen_bundles
             ORDER BY updated_at_ms DESC, rowid DESC
             LIMIT ?1
         )",
        params![cap],
    )?;
    Ok(())
}

fn enforce_state_cap_locked(conn: &Connection, max_state: usize) -> anyhow::Result<()> {
    let cap = i64::try_from(max_state.max(16)).unwrap_or(i64::MAX);
    conn.execute(
        "DELETE FROM rego_bundle_state
         WHERE canonical_id NOT IN (
             SELECT canonical_id FROM rego_bundle_state
             ORDER BY updated_at_ms DESC, rowid DESC
             LIMIT ?1
         )",
        params![cap],
    )?;
    conn.execute(
        "DELETE FROM rego_bundle_delivered_peers
         WHERE canonical_id NOT IN (SELECT canonical_id FROM rego_bundle_state)",
        [],
    )?;
    let peers_cap = i64::try_from(max_state.max(16).saturating_mul(16)).unwrap_or(i64::MAX);
    conn.execute(
        "DELETE FROM rego_bundle_delivered_peers
         WHERE rowid NOT IN (
             SELECT rowid FROM rego_bundle_delivered_peers
             ORDER BY updated_at_ms DESC, rowid DESC
             LIMIT ?1
         )",
        params![peers_cap],
    )?;
    Ok(())
}

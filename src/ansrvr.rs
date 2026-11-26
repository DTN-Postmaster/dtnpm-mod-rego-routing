//! ANSRVR-style group subscription and announcement service (`dtn://<node>/ansrvr`).
//!
//! Manages persistent SQLite group subscriptions (`J`, `U`, `K`, `L`),
//! feeds active group memberships into [`RegoRoutingEngine`] for Block 200
//! group alias routing, and fans out `CQ <group> <message>` announcements
//! to subscribed member EIDs.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, RwLock};

use anyhow::Context;
use dtnpm_core::config::AnsrvrYamlConfig;
use dtnpm_core::security::{
    AuthStatus, DirectionalKeyStore, VerifyPolicy, sign_bundle_with_key, verify_parsed_bundle,
};
use hardy_async::{CancellationToken, async_trait};
use hardy_bpa::Bytes;
use hardy_bpa::services::{Result as ServiceResult, Service, ServiceSink, StatusNotify};
use hardy_bpa::stream::{Receiver, Segment, buffer_stream};
use hardy_bpv7::builder::Builder;
use hardy_bpv7::bundle::Id;
use hardy_bpv7::creation_timestamp::CreationTimestamp;
use hardy_bpv7::eid::Eid;
use hardy_bpv7::parse::parse;
use hardy_bpv7::status_report::ReasonCode;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tracing::{debug, info, warn};

use crate::engine::{RegoRoutingEngine, resolve_next_hop_eid};
use crate::working_state::now_unix_ms;

/// SQLite schema for ANSRVR group subscriptions.
pub const ANSRVR_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS ansrvr_subscriptions (
    group_name TEXT NOT NULL,
    member_eid TEXT NOT NULL,
    member_node_eid TEXT NOT NULL,
    subscribed_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    PRIMARY KEY (group_name, member_node_eid)
);
CREATE INDEX IF NOT EXISTS idx_ansrvr_sub_expires ON ansrvr_subscriptions(expires_at_ms);
CREATE INDEX IF NOT EXISTS idx_ansrvr_sub_group ON ansrvr_subscriptions(group_name);
"#;

const MIN_TTL_SECS: u64 = 60;
const MAX_TTL_SECS: u64 = 30 * 86_400;
const MAX_GROUP_NAME_LEN: usize = 32;
const MAX_RATE_LIMIT_ENTRIES: usize = 4096;
const MAX_LIST_REPLY_BYTES: usize = 1024;

/// Runtime configuration for [`AnsrvrService`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnsrvrConfig {
    pub enabled: bool,
    pub service_name: String,
    pub default_ttl_secs: u64,
    pub max_groups: usize,
    pub max_members_per_group: usize,
    pub max_payload_bytes: u64,
    pub cq_rate_limit_secs: u64,
}

impl Default for AnsrvrConfig {
    fn default() -> Self {
        Self::from_yaml(&AnsrvrYamlConfig::default())
    }
}

impl AnsrvrConfig {
    /// Converts [`AnsrvrYamlConfig`] into a bounded [`AnsrvrConfig`].
    #[must_use]
    pub fn from_yaml(yaml: &AnsrvrYamlConfig) -> Self {
        let service_name = yaml.service_name.trim();
        Self {
            enabled: yaml.enabled,
            service_name: if service_name.is_empty() {
                "ansrvr".to_string()
            } else {
                service_name.to_string()
            },
            default_ttl_secs: yaml.default_ttl_secs.clamp(MIN_TTL_SECS, MAX_TTL_SECS),
            max_groups: yaml.max_groups.max(1),
            max_members_per_group: yaml.max_members_per_group.max(1),
            max_payload_bytes: yaml.max_payload_bytes.clamp(64, 1024 * 1024),
            cq_rate_limit_secs: yaml.cq_rate_limit_secs,
        }
    }
}

/// Active ANSRVR group subscription record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnsrvrSubscription {
    pub group_name: String,
    pub member_eid: String,
    pub member_node_eid: String,
    pub subscribed_at_ms: i64,
    pub expires_at_ms: i64,
}

/// Group summary returned by REST API and status queries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnsrvrGroupSummary {
    pub group_name: String,
    pub members: Vec<AnsrvrSubscription>,
}

/// Parsed ANSRVR command from an incoming bundle payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnsrvrCommand {
    Join(String),
    Unjoin(String),
    Keepalive(String),
    List(Option<String>),
    Cq { group: String, message: String },
    Help,
}

/// Validates and normalizes an ANSRVR group name (`[A-Z0-9_]`, `1..=32` chars)
/// and rejects reserved CLA / transport / trapped aliases.
pub fn validate_group_name(raw: &str, reserved_aliases: &[String]) -> Result<String, String> {
    let normalized = raw.trim().to_ascii_uppercase();
    if normalized.is_empty() || normalized.len() > MAX_GROUP_NAME_LEN {
        return Err(format!(
            "Group name must be 1..={MAX_GROUP_NAME_LEN} ASCII characters"
        ));
    }
    if !normalized
        .chars()
        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
    {
        return Err("Group name must contain only [A-Za-z0-9_] characters".to_string());
    }
    if reserved_aliases
        .iter()
        .any(|r| r.eq_ignore_ascii_case(&normalized))
    {
        return Err(format!(
            "Group name '{normalized}' is reserved for a CLA or transport alias"
        ));
    }
    Ok(normalized)
}

/// Parses an ANSRVR plain-text command (`J`, `U`, `K`, `L`, `CQ`, `H`).
pub fn parse_ansrvr_command(text: &str) -> Result<AnsrvrCommand, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("Empty ANSRVR command (send HELP for usage)".to_string());
    }

    let mut split = trimmed.splitn(2, char::is_whitespace);
    let verb = split.next().unwrap_or("").to_ascii_uppercase();
    let rest = split.next().unwrap_or("").trim();

    match verb.as_str() {
        "J" | "JOIN" => {
            let group = single_group_arg(rest, "JOIN")?;
            Ok(AnsrvrCommand::Join(group))
        }
        "U" | "UNJOIN" => {
            let group = single_group_arg(rest, "UNJOIN")?;
            Ok(AnsrvrCommand::Unjoin(group))
        }
        "K" | "KEEPALIVE" => {
            let group = single_group_arg(rest, "KEEPALIVE")?;
            Ok(AnsrvrCommand::Keepalive(group))
        }
        "L" | "LIST" => {
            if rest.is_empty() {
                Ok(AnsrvrCommand::List(None))
            } else {
                let group = single_group_arg(rest, "LIST")?;
                Ok(AnsrvrCommand::List(Some(group)))
            }
        }
        "CQ" => {
            let mut parts = rest.splitn(2, char::is_whitespace);
            let group = parts.next().unwrap_or("").trim();
            let message = parts.next().unwrap_or("").trim();
            if group.is_empty() || message.is_empty() {
                return Err("Usage: CQ <GROUP> <MESSAGE>".to_string());
            }
            Ok(AnsrvrCommand::Cq {
                group: group.to_string(),
                message: message.to_string(),
            })
        }
        "H" | "HELP" | "?" => Ok(AnsrvrCommand::Help),
        other => Err(format!(
            "Unknown ANSRVR command '{other}' (supported: J, U, K, L, CQ, HELP)"
        )),
    }
}

fn single_group_arg(rest: &str, cmd_name: &str) -> Result<String, String> {
    let mut tokens = rest.split_whitespace();
    let Some(first) = tokens.next() else {
        return Err(format!("Usage: {cmd_name} <GROUP>"));
    };
    if tokens.next().is_some() {
        return Err(format!(
            "Usage: {cmd_name} <GROUP> (unexpected extra arguments)"
        ));
    }
    Ok(first.to_string())
}

/// Persistent SQLite store for ANSRVR group subscriptions.
#[derive(Clone)]
pub struct AnsrvrStore {
    conn: Arc<Mutex<Connection>>,
}

impl AnsrvrStore {
    /// Creates an [`AnsrvrStore`] wrapping an existing SQLite connection.
    #[must_use]
    pub fn new(conn: Arc<Mutex<Connection>>) -> Self {
        Self { conn }
    }

    /// Runs idempotent schema migrations for `ansrvr_subscriptions`.
    pub fn migrate(conn: &Connection) -> anyhow::Result<()> {
        conn.execute_batch(ANSRVR_SCHEMA_SQL)
            .context("Failed to migrate ANSRVR subscriptions schema")?;
        Ok(())
    }

    /// Deletes expired subscriptions and returns the number of rows removed.
    pub fn prune_expired(&self, now_ms: i64) -> anyhow::Result<usize> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("ANSRVR database lock poisoned"))?;
        let deleted = guard.execute(
            "DELETE FROM ansrvr_subscriptions WHERE expires_at_ms <= ?1",
            params![now_ms],
        )?;
        Ok(deleted)
    }

    /// Inserts or refreshes a group subscription for `member_node_eid`.
    /// Returns `Ok(true)` if newly inserted, `Ok(false)` if an existing subscription was refreshed.
    #[allow(clippy::too_many_arguments)]
    pub fn join_or_refresh(
        &self,
        group_name: &str,
        member_eid: &str,
        member_node_eid: &str,
        now_ms: i64,
        ttl_ms: i64,
        max_groups: usize,
        max_members_per_group: usize,
    ) -> anyhow::Result<bool> {
        let expires_at_ms = now_ms.saturating_add(ttl_ms.max(1_000));
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("ANSRVR database lock poisoned"))?;
        Self::join_or_refresh_conn(
            &mut guard,
            group_name,
            member_eid,
            member_node_eid,
            now_ms,
            expires_at_ms,
            max_groups,
            max_members_per_group,
        )
    }

    /// Inserts or refreshes a subscription and returns `(inserted, active_group_node_map)`
    /// in a single SQLite lock acquisition and transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn join_or_refresh_and_snapshot(
        &self,
        group_name: &str,
        member_eid: &str,
        member_node_eid: &str,
        now_ms: i64,
        ttl_ms: i64,
        max_groups: usize,
        max_members_per_group: usize,
    ) -> anyhow::Result<(bool, HashMap<String, Vec<String>>)> {
        let expires_at_ms = now_ms.saturating_add(ttl_ms.max(1_000));
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("ANSRVR database lock poisoned"))?;
        let inserted = Self::join_or_refresh_conn(
            &mut guard,
            group_name,
            member_eid,
            member_node_eid,
            now_ms,
            expires_at_ms,
            max_groups,
            max_members_per_group,
        )?;
        let map = Self::active_group_node_map_conn(&guard, now_ms)?;
        Ok((inserted, map))
    }

    #[allow(clippy::too_many_arguments)]
    fn join_or_refresh_conn(
        conn: &mut Connection,
        group_name: &str,
        member_eid: &str,
        member_node_eid: &str,
        now_ms: i64,
        expires_at_ms: i64,
        max_groups: usize,
        max_members_per_group: usize,
    ) -> anyhow::Result<bool> {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        tx.execute(
            "DELETE FROM ansrvr_subscriptions WHERE expires_at_ms <= ?1",
            params![now_ms],
        )?;

        let existing: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM ansrvr_subscriptions WHERE group_name = ?1 AND member_node_eid = ?2",
                params![group_name, member_node_eid],
                |row| row.get(0),
            )
            .optional()?;

        if existing.is_none() {
            let group_exists: bool = tx
                .query_row(
                    "SELECT 1 FROM ansrvr_subscriptions WHERE group_name = ?1 LIMIT 1",
                    params![group_name],
                    |_| Ok(true),
                )
                .optional()?
                .unwrap_or(false);

            if !group_exists {
                let group_count: i64 = tx.query_row(
                    "SELECT COUNT(DISTINCT group_name) FROM ansrvr_subscriptions",
                    [],
                    |row| row.get(0),
                )?;
                if usize::try_from(group_count).unwrap_or(usize::MAX) >= max_groups {
                    anyhow::bail!("Maximum number of ANSRVR groups ({max_groups}) reached");
                }
            }

            let member_count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM ansrvr_subscriptions WHERE group_name = ?1",
                params![group_name],
                |row| row.get(0),
            )?;
            if usize::try_from(member_count).unwrap_or(usize::MAX) >= max_members_per_group {
                anyhow::bail!(
                    "Group '{group_name}' reached maximum member limit ({max_members_per_group})"
                );
            }
        }

        tx.execute(
            "INSERT INTO ansrvr_subscriptions
             (group_name, member_eid, member_node_eid, subscribed_at_ms, expires_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(group_name, member_node_eid) DO UPDATE SET
               member_eid = excluded.member_eid,
               expires_at_ms = excluded.expires_at_ms",
            params![
                group_name,
                member_eid,
                member_node_eid,
                now_ms,
                expires_at_ms
            ],
        )?;
        tx.commit()?;

        Ok(existing.is_none())
    }

    /// Removes `member_node_eid` from `group_name`, returning `true` if a row existed.
    pub fn unjoin(
        &self,
        group_name: &str,
        member_node_eid: &str,
        now_ms: i64,
    ) -> anyhow::Result<bool> {
        let (removed, _) = self.unjoin_and_snapshot(group_name, member_node_eid, now_ms)?;
        Ok(removed)
    }

    /// Removes `member_node_eid` from `group_name` and returns `(removed, active_group_node_map)`
    /// in a single SQLite lock acquisition.
    pub fn unjoin_and_snapshot(
        &self,
        group_name: &str,
        member_node_eid: &str,
        now_ms: i64,
    ) -> anyhow::Result<(bool, HashMap<String, Vec<String>>)> {
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("ANSRVR database lock poisoned"))?;
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM ansrvr_subscriptions WHERE expires_at_ms <= ?1",
            params![now_ms],
        )?;
        let deleted = tx.execute(
            "DELETE FROM ansrvr_subscriptions WHERE group_name = ?1 AND member_node_eid = ?2",
            params![group_name, member_node_eid],
        )?;
        tx.commit()?;
        let map = Self::active_group_node_map_conn(&guard, now_ms)?;
        Ok((deleted > 0, map))
    }

    /// Removes `member_node_eid` from `group_name` regardless of current timestamp (admin API).
    pub fn remove_member(&self, group_name: &str, member_node_eid: &str) -> anyhow::Result<bool> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("ANSRVR database lock poisoned"))?;
        let deleted = guard.execute(
            "DELETE FROM ansrvr_subscriptions WHERE group_name = ?1 AND member_node_eid = ?2",
            params![group_name, member_node_eid],
        )?;
        Ok(deleted > 0)
    }

    /// Lists all active groups and their subscribers.
    pub fn list_groups(&self, now_ms: i64) -> anyhow::Result<Vec<AnsrvrGroupSummary>> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("ANSRVR database lock poisoned"))?;
        Self::list_groups_conn(&guard, now_ms)
    }

    fn list_groups_conn(conn: &Connection, now_ms: i64) -> anyhow::Result<Vec<AnsrvrGroupSummary>> {
        let mut stmt = conn.prepare(
            "SELECT group_name, member_eid, member_node_eid, subscribed_at_ms, expires_at_ms
             FROM ansrvr_subscriptions
             WHERE expires_at_ms > ?1
             ORDER BY group_name ASC, member_node_eid ASC",
        )?;
        let rows = stmt.query_map(params![now_ms], row_to_subscription)?;

        let mut grouped: BTreeMap<String, Vec<AnsrvrSubscription>> = BTreeMap::new();
        for r in rows {
            let sub = r?;
            grouped.entry(sub.group_name.clone()).or_default().push(sub);
        }
        Ok(grouped
            .into_iter()
            .map(|(group_name, members)| AnsrvrGroupSummary {
                group_name,
                members,
            })
            .collect())
    }

    /// Lists active subscribers for a single group.
    pub fn list_group_members(
        &self,
        group_name: &str,
        now_ms: i64,
    ) -> anyhow::Result<Vec<AnsrvrSubscription>> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("ANSRVR database lock poisoned"))?;
        let mut stmt = guard.prepare(
            "SELECT group_name, member_eid, member_node_eid, subscribed_at_ms, expires_at_ms
             FROM ansrvr_subscriptions
             WHERE group_name = ?1 AND expires_at_ms > ?2
             ORDER BY member_node_eid ASC",
        )?;
        let rows = stmt.query_map(params![group_name, now_ms], row_to_subscription)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Returns `{GROUP_NAME -> [member_node_eid, ...]}` for [`RegoRoutingEngine`].
    pub fn active_group_node_map(
        &self,
        now_ms: i64,
    ) -> anyhow::Result<HashMap<String, Vec<String>>> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("ANSRVR database lock poisoned"))?;
        Self::active_group_node_map_conn(&guard, now_ms)
    }

    fn active_group_node_map_conn(
        conn: &Connection,
        now_ms: i64,
    ) -> anyhow::Result<HashMap<String, Vec<String>>> {
        let summaries = Self::list_groups_conn(conn, now_ms)?;
        let mut map = HashMap::with_capacity(summaries.len());
        for summary in summaries {
            let members = summary
                .members
                .into_iter()
                .map(|m| m.member_node_eid)
                .collect();
            map.insert(summary.group_name, members);
        }
        Ok(map)
    }
}

fn row_to_subscription(row: &rusqlite::Row<'_>) -> rusqlite::Result<AnsrvrSubscription> {
    Ok(AnsrvrSubscription {
        group_name: row.get(0)?,
        member_eid: row.get(1)?,
        member_node_eid: row.get(2)?,
        subscribed_at_ms: row.get(3)?,
        expires_at_ms: row.get(4)?,
    })
}

/// Built-in DTN BPv7 ANSRVR service (`dtn://<node>/ansrvr`).
#[derive(Clone)]
pub struct AnsrvrService {
    config: AnsrvrConfig,
    store: AnsrvrStore,
    engine: Arc<RegoRoutingEngine>,
    keystore: Arc<DirectionalKeyStore>,
    sink: Arc<tokio::sync::RwLock<Option<Arc<dyn ServiceSink>>>>,
    service_eid: Arc<RwLock<Option<Eid>>>,
    cq_last_sent: Arc<Mutex<HashMap<String, i64>>>,
}

impl std::fmt::Debug for AnsrvrService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnsrvrService")
            .field("service_name", &self.config.service_name)
            .finish()
    }
}

impl AnsrvrService {
    /// Creates a new [`AnsrvrService`] bound to `store`, `engine`, and `keystore`.
    #[must_use]
    pub fn new(
        config: AnsrvrConfig,
        store: AnsrvrStore,
        engine: Arc<RegoRoutingEngine>,
        keystore: Arc<DirectionalKeyStore>,
    ) -> Self {
        Self {
            config,
            store,
            engine,
            keystore,
            sink: Arc::new(tokio::sync::RwLock::new(None)),
            service_eid: Arc::new(RwLock::new(None)),
            cq_last_sent: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Prunes expired subscriptions from SQLite and updates [`RegoRoutingEngine`].
    pub fn sync_engine(&self) -> anyhow::Result<()> {
        let now_ms = now_unix_ms();
        let _ = self.store.prune_expired(now_ms)?;
        let map = self.store.active_group_node_map(now_ms)?;
        self.engine.set_group_members(map);
        Ok(())
    }

    /// Runs the 60-second expiry pruner loop until `cancel` is triggered.
    pub async fn run_expiry_pruner(&self, cancel: CancellationToken) {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = interval.tick() => {
                    let svc = self.clone();
                    match tokio::task::spawn_blocking(move || svc.sync_engine()).await {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => warn!("ANSRVR expiry pruner sync failed: {err}"),
                        Err(err) => warn!("ANSRVR expiry pruner task panicked: {err}"),
                    }
                }
            }
        }
    }

    /// Spawns a background task that prunes expired subscriptions every 60 seconds.
    #[must_use]
    pub fn spawn_expiry_pruner(&self, cancel: CancellationToken) -> tokio::task::JoinHandle<()> {
        let svc = self.clone();
        tokio::spawn(async move {
            svc.run_expiry_pruner(cancel).await;
        })
    }

    fn check_cq_rate_limit(&self, sender_node_eid: &str, now_ms: i64) -> Result<(), u64> {
        let limit_ms =
            i64::try_from(self.config.cq_rate_limit_secs.saturating_mul(1000)).unwrap_or(i64::MAX);
        if limit_ms <= 0 {
            return Ok(());
        }
        let Ok(mut guard) = self.cq_last_sent.lock() else {
            return Ok(());
        };
        if let Some(&last_ms) = guard.get(sender_node_eid) {
            let elapsed = now_ms.saturating_sub(last_ms);
            if elapsed < limit_ms {
                let remaining_ms = limit_ms.saturating_sub(elapsed);
                let wait_secs = u64::try_from((remaining_ms + 999) / 1000).unwrap_or(1);
                return Err(wait_secs.max(1));
            }
        }
        if guard.len() >= MAX_RATE_LIMIT_ENTRIES {
            guard.retain(|_, ts| now_ms.saturating_sub(*ts) < limit_ms);
            if guard.len() >= MAX_RATE_LIMIT_ENTRIES
                && let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, ts)| **ts)
                    .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
        }
        guard.insert(sender_node_eid.to_string(), now_ms);
        Ok(())
    }

    async fn send_text_bundle(
        &self,
        destination: &Eid,
        text: String,
        reply_routing: Option<&dtnpm_core::mesh_blocks::ReplyRoutingPlan>,
    ) {
        let src_opt = self.service_eid.read().ok().and_then(|g| g.clone());
        let Some(source_eid) = src_opt else {
            warn!("AnsrvrService: cannot send bundle before registration");
            return;
        };
        let sink_opt = self.sink.read().await.clone();
        let Some(sink) = sink_opt else {
            warn!("AnsrvrService: ServiceSink unavailable");
            return;
        };

        let mut builder = Builder::new(source_eid, destination.clone())
            .with_payload(text.into_bytes().into())
            .with_lifetime(std::time::Duration::from_secs(3600));
        if let Some(plan) = reply_routing {
            builder = match dtnpm_core::mesh_blocks::apply_reply_routing(builder, plan) {
                Ok(b) => b,
                Err(err) => {
                    warn!("AnsrvrService: failed to attach reply routing: {err}");
                    return;
                }
            };
        }

        let built = builder.build(CreationTimestamp::now());
        let (bundle, raw_bytes) = match built {
            Ok(v) => v,
            Err(err) => {
                warn!("AnsrvrService: failed to build bundle for {destination}: {err}");
                return;
            }
        };

        let dest_str = destination.to_string();
        let wire_bytes = if let Some(out_key) = self.keystore.find_outbound_key(&dest_str) {
            match sign_bundle_with_key(&bundle, &raw_bytes, &out_key, None) {
                Ok(signed) => signed,
                Err(err) => {
                    warn!("AnsrvrService: failed to BPSec sign bundle for {destination}: {err}");
                    return;
                }
            }
        } else {
            raw_bytes.into_vec()
        };

        if let Err(err) = sink.send(&mut Bytes::from(wire_bytes)).await {
            warn!("AnsrvrService: failed to send bundle to {destination}: {err}");
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_join_or_keepalive(
        &self,
        source_eid: &Eid,
        sender_node_eid: &str,
        raw_group: &str,
        reserved: &[String],
        now_ms: i64,
        ttl_ms: i64,
        is_keepalive: bool,
        reply_routing: Option<&dtnpm_core::mesh_blocks::ReplyRoutingPlan>,
    ) {
        let group = match validate_group_name(raw_group, reserved) {
            Ok(g) => g,
            Err(err) => {
                self.send_text_bundle(source_eid, format!("ERR: {err}"), reply_routing)
                    .await;
                return;
            }
        };
        let store = self.store.clone();
        let group_clone = group.clone();
        let member_eid = source_eid.to_string();
        let member_node = sender_node_eid.to_string();
        let max_groups = self.config.max_groups;
        let max_members = self.config.max_members_per_group;
        let res = tokio::task::spawn_blocking(move || {
            store.join_or_refresh_and_snapshot(
                &group_clone,
                &member_eid,
                &member_node,
                now_ms,
                ttl_ms,
                max_groups,
                max_members,
            )
        })
        .await;
        match res {
            Ok(Ok((inserted, map))) => {
                self.engine.set_group_members(map);
                let verb = if is_keepalive {
                    "Keepalive"
                } else if inserted {
                    "Joined"
                } else {
                    "Refreshed"
                };
                let ttl_display = format_ttl(self.config.default_ttl_secs);
                self.send_text_bundle(
                    source_eid,
                    format!("OK: {verb} {group} (TTL {ttl_display})"),
                    reply_routing,
                )
                .await;
            }
            Ok(Err(err)) => {
                self.send_text_bundle(source_eid, format!("ERR: {err}"), reply_routing)
                    .await;
            }
            Err(err) => {
                warn!("ANSRVR join/keepalive task failed: {err}");
            }
        }
    }

    async fn handle_command(
        &self,
        source_eid: &Eid,
        sender_node_eid: &str,
        payload_text: &str,
        reply_routing: Option<&dtnpm_core::mesh_blocks::ReplyRoutingPlan>,
    ) {
        let cmd = match parse_ansrvr_command(payload_text) {
            Ok(c) => c,
            Err(msg) => {
                self.send_text_bundle(source_eid, format!("ERR: {msg}"), reply_routing)
                    .await;
                return;
            }
        };

        let now_ms = now_unix_ms();
        let reserved = self.engine.reserved_cla_aliases();
        let ttl_ms =
            i64::try_from(self.config.default_ttl_secs.saturating_mul(1000)).unwrap_or(86_400_000);

        match cmd {
            AnsrvrCommand::Help => {
                let help = "ANSRVR commands: J <GROUP> | U <GROUP> | K <GROUP> | L [GROUP] | CQ <GROUP> <MSG>";
                self.send_text_bundle(source_eid, help.to_string(), reply_routing)
                    .await;
            }
            AnsrvrCommand::Join(raw_group) => {
                self.handle_join_or_keepalive(
                    source_eid,
                    sender_node_eid,
                    &raw_group,
                    &reserved,
                    now_ms,
                    ttl_ms,
                    false,
                    reply_routing,
                )
                .await;
            }
            AnsrvrCommand::Keepalive(raw_group) => {
                self.handle_join_or_keepalive(
                    source_eid,
                    sender_node_eid,
                    &raw_group,
                    &reserved,
                    now_ms,
                    ttl_ms,
                    true,
                    reply_routing,
                )
                .await;
            }
            AnsrvrCommand::Unjoin(raw_group) => {
                let group = match validate_group_name(&raw_group, &reserved) {
                    Ok(g) => g,
                    Err(err) => {
                        self.send_text_bundle(source_eid, format!("ERR: {err}"), reply_routing)
                            .await;
                        return;
                    }
                };
                let store = self.store.clone();
                let group_clone = group.clone();
                let member_node = sender_node_eid.to_string();
                let res = tokio::task::spawn_blocking(move || {
                    store.unjoin_and_snapshot(&group_clone, &member_node, now_ms)
                })
                .await;
                match res {
                    Ok(Ok((true, map))) => {
                        self.engine.set_group_members(map);
                        self.send_text_bundle(
                            source_eid,
                            format!("OK: Left {group}"),
                            reply_routing,
                        )
                        .await;
                    }
                    Ok(Ok((false, _))) => {
                        self.send_text_bundle(
                            source_eid,
                            format!("OK: Not subscribed to {group}"),
                            reply_routing,
                        )
                        .await;
                    }
                    Ok(Err(err)) => {
                        self.send_text_bundle(source_eid, format!("ERR: {err}"), reply_routing)
                            .await;
                    }
                    Err(err) => warn!("ANSRVR unjoin task failed: {err}"),
                }
            }
            AnsrvrCommand::List(None) => {
                let store = self.store.clone();
                let res = tokio::task::spawn_blocking(move || {
                    let _ = store.prune_expired(now_ms);
                    store.list_groups(now_ms)
                })
                .await;
                match res {
                    Ok(Ok(groups)) if groups.is_empty() => {
                        self.send_text_bundle(
                            source_eid,
                            "GROUPS: (none)".to_string(),
                            reply_routing,
                        )
                        .await;
                    }
                    Ok(Ok(groups)) => {
                        let summary: Vec<String> = groups
                            .into_iter()
                            .map(|g| format!("{}({})", g.group_name, g.members.len()))
                            .collect();
                        self.send_text_bundle(
                            source_eid,
                            format_bounded_list("GROUPS: ", &summary, MAX_LIST_REPLY_BYTES),
                            reply_routing,
                        )
                        .await;
                    }
                    Ok(Err(err)) => {
                        self.send_text_bundle(source_eid, format!("ERR: {err}"), reply_routing)
                            .await;
                    }
                    Err(err) => warn!("ANSRVR list_groups task failed: {err}"),
                }
            }
            AnsrvrCommand::List(Some(raw_group)) => {
                let group = match validate_group_name(&raw_group, &reserved) {
                    Ok(g) => g,
                    Err(err) => {
                        self.send_text_bundle(source_eid, format!("ERR: {err}"), reply_routing)
                            .await;
                        return;
                    }
                };
                let store = self.store.clone();
                let group_clone = group.clone();
                let res = tokio::task::spawn_blocking(move || {
                    let _ = store.prune_expired(now_ms);
                    store.list_group_members(&group_clone, now_ms)
                })
                .await;
                match res {
                    Ok(Ok(members)) if members.is_empty() => {
                        self.send_text_bundle(
                            source_eid,
                            format!("GROUP {group}: (empty)"),
                            reply_routing,
                        )
                        .await;
                    }
                    Ok(Ok(members)) => {
                        let list: Vec<String> = members.into_iter().map(|m| m.member_eid).collect();
                        let prefix = format!("GROUP {group}: ");
                        self.send_text_bundle(
                            source_eid,
                            format_bounded_list(&prefix, &list, MAX_LIST_REPLY_BYTES),
                            reply_routing,
                        )
                        .await;
                    }
                    Ok(Err(err)) => {
                        self.send_text_bundle(source_eid, format!("ERR: {err}"), reply_routing)
                            .await;
                    }
                    Err(err) => warn!("ANSRVR list_group_members task failed: {err}"),
                }
            }
            AnsrvrCommand::Cq {
                group: raw_group,
                message,
            } => {
                let group = match validate_group_name(&raw_group, &reserved) {
                    Ok(g) => g,
                    Err(err) => {
                        self.send_text_bundle(source_eid, format!("ERR: {err}"), reply_routing)
                            .await;
                        return;
                    }
                };
                if let Err(wait_secs) = self.check_cq_rate_limit(sender_node_eid, now_ms) {
                    self.send_text_bundle(
                        source_eid,
                        format!("ERR: CQ rate limit exceeded, retry in {wait_secs}s"),
                        reply_routing,
                    )
                    .await;
                    return;
                }
                let store = self.store.clone();
                let group_clone = group.clone();
                let members_res = tokio::task::spawn_blocking(move || {
                    let _ = store.prune_expired(now_ms);
                    store.list_group_members(&group_clone, now_ms)
                })
                .await;
                let members = match members_res {
                    Ok(Ok(m)) => m,
                    Ok(Err(err)) => {
                        self.send_text_bundle(source_eid, format!("ERR: {err}"), reply_routing)
                            .await;
                        return;
                    }
                    Err(err) => {
                        warn!("ANSRVR CQ list_group_members task failed: {err}");
                        return;
                    }
                };
                let targets: Vec<AnsrvrSubscription> = members
                    .into_iter()
                    .filter(|m| m.member_node_eid != sender_node_eid)
                    .collect();
                let mut sent_count = 0usize;
                for target in targets {
                    if let Ok(dest_eid) = target.member_eid.parse::<Eid>() {
                        let body = format!("[{group}] {source_eid}: {message}");
                        self.send_text_bundle(&dest_eid, body, None).await;
                        sent_count += 1;
                    }
                }
                self.send_text_bundle(
                    source_eid,
                    format!("OK: CQ {group} delivered to {sent_count} subscriber(s)"),
                    reply_routing,
                )
                .await;
            }
        }
    }
}

fn format_ttl(secs: u64) -> String {
    if secs >= 3600 {
        let h = secs / 3600;
        let m = (secs % 3600) / 60;
        if m == 0 {
            format!("{h}h")
        } else {
            format!("{h}h{m}m")
        }
    } else if secs >= 60 {
        let m = secs / 60;
        let s = secs % 60;
        if s == 0 {
            format!("{m}m")
        } else {
            format!("{m}m{s}s")
        }
    } else {
        format!("{secs}s")
    }
}

fn format_bounded_list(prefix: &str, items: &[String], max_bytes: usize) -> String {
    let mut out = String::from(prefix);
    for (idx, item) in items.iter().enumerate() {
        let sep = if idx == 0 { "" } else { ", " };
        let remaining = items.len().saturating_sub(idx);
        let suffix_reserve = if remaining > 1 { 24 } else { 0 };
        if idx > 0 && out.len() + sep.len() + item.len() + suffix_reserve > max_bytes {
            out.push_str(&format!(", ... (+{remaining} more)"));
            return out;
        }
        out.push_str(sep);
        out.push_str(item);
    }
    out
}

#[async_trait]
impl Service for AnsrvrService {
    async fn on_register(&self, source: &Eid, sink: Box<dyn ServiceSink>) {
        if let Ok(mut guard) = self.service_eid.write() {
            *guard = Some(source.clone());
        }
        let arc_sink: Arc<dyn ServiceSink> = Arc::from(sink);
        *self.sink.write().await = Some(arc_sink);
        info!("AnsrvrService registered with BPA at {source}");
    }

    async fn on_unregister(&self) {
        *self.sink.write().await = None;
        info!("AnsrvrService unregistered from BPA");
    }

    async fn on_status_notify(
        &self,
        _bundle_id: &Id,
        _from: &Eid,
        _kind: StatusNotify,
        _reason: ReasonCode,
        _timestamp: Option<OffsetDateTime>,
    ) {
    }

    async fn on_deliver(
        &self,
        _bundle_id: &Id,
        _expiry: OffsetDateTime,
        total_len: u64,
        stream: &mut dyn Receiver<Segment>,
    ) -> ServiceResult<()> {
        if total_len > self.config.max_payload_bytes {
            return Err(hardy_bpa::services::Error::PayloadTooLarge {
                size: total_len,
                max: self.config.max_payload_bytes,
            });
        }

        let data = buffer_stream(stream, total_len).await?;
        let Ok(parsed) = parse(data) else {
            debug!("AnsrvrService: failed to parse delivered bundle");
            return Ok(());
        };

        let auth_status = verify_parsed_bundle(&parsed, &self.keystore);
        let policy = self.keystore.get_policy();
        if policy == VerifyPolicy::Strict && auth_status != AuthStatus::Valid {
            warn!(
                auth_status = ?auth_status,
                "AnsrvrService: dropping bundle due to strict BPSec policy without valid signature"
            );
            return Ok(());
        }

        let bundle = &parsed.bundle;
        let source_eid = &bundle.primary.id.source;
        if source_eid.is_null() || bundle.primary.flags.is_admin_record {
            debug!("AnsrvrService: ignoring null source or admin record bundle");
            return Ok(());
        }

        let is_self = self
            .service_eid
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s == source_eid))
            .unwrap_or(false);
        if is_self {
            return Ok(());
        }

        let Some(payload_slice) = bundle
            .blocks
            .get(&1)
            .and_then(|blk| blk.payload(&parsed.data))
        else {
            debug!("AnsrvrService: delivered bundle has no payload block");
            return Ok(());
        };

        let local_eid = self
            .service_eid
            .read()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_else(|| bundle.primary.destination.clone());
        let reply_routing =
            dtnpm_core::mesh_blocks::derive_reply_routing(bundle, &parsed.data, &local_eid);

        let payload_text = String::from_utf8_lossy(payload_slice).to_string();
        let sender_node_eid = resolve_next_hop_eid(&source_eid.to_string())
            .map(|e| e.to_string())
            .unwrap_or_else(|| source_eid.to_string());

        self.handle_command(
            source_eid,
            &sender_node_eid,
            &payload_text,
            Some(&reply_routing),
        )
        .await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_store() -> AnsrvrStore {
        let conn = Connection::open_in_memory().expect("open in-memory sqlite");
        AnsrvrStore::migrate(&conn).expect("migrate ansrvr schema");
        AnsrvrStore::new(Arc::new(Mutex::new(conn)))
    }

    #[test]
    fn parse_and_validate_ansrvr_commands() {
        assert_eq!(
            parse_ansrvr_command("j ares").unwrap(),
            AnsrvrCommand::Join("ares".to_string())
        );
        assert_eq!(
            parse_ansrvr_command("JOIN EMCOMM_FR").unwrap(),
            AnsrvrCommand::Join("EMCOMM_FR".to_string())
        );
        assert_eq!(
            parse_ansrvr_command("u ares").unwrap(),
            AnsrvrCommand::Unjoin("ares".to_string())
        );
        assert_eq!(
            parse_ansrvr_command("k ares").unwrap(),
            AnsrvrCommand::Keepalive("ares".to_string())
        );
        assert_eq!(
            parse_ansrvr_command("L").unwrap(),
            AnsrvrCommand::List(None)
        );
        assert_eq!(
            parse_ansrvr_command("list ARES").unwrap(),
            AnsrvrCommand::List(Some("ARES".to_string()))
        );
        assert_eq!(
            parse_ansrvr_command("cq ares Hello   44Net!").unwrap(),
            AnsrvrCommand::Cq {
                group: "ares".to_string(),
                message: "Hello   44Net!".to_string(),
            }
        );
        assert_eq!(parse_ansrvr_command("?").unwrap(), AnsrvrCommand::Help);

        assert!(parse_ansrvr_command("").is_err());
        assert!(parse_ansrvr_command("J").is_err());
        assert!(parse_ansrvr_command("J ares extra").is_err());
        assert!(parse_ansrvr_command("CQ ares").is_err());
        assert!(parse_ansrvr_command("NOPE foo").is_err());

        let reserved = vec![
            "TCPCL".to_string(),
            "FILE".to_string(),
            "VHF".to_string(),
            "QO100".to_string(),
        ];
        assert_eq!(validate_group_name("ares_1", &reserved).unwrap(), "ARES_1");
        assert!(validate_group_name("tcpcl", &reserved).is_err());
        assert!(validate_group_name("file", &reserved).is_err());
        assert!(validate_group_name("vhf", &reserved).is_err());
        assert!(validate_group_name("bad-name", &reserved).is_err());
        assert!(validate_group_name("", &reserved).is_err());
    }

    #[test]
    fn ansrvr_store_lifecycle_ttl_and_caps() {
        let store = test_store();
        let t0 = 1_000_000;

        assert!(
            store
                .join_or_refresh("ARES", "dtn://peera/chat", "dtn://peera/", t0, 60_000, 2, 2)
                .unwrap()
        );
        // Refreshing existing member succeeds and returns false
        assert!(
            !store
                .join_or_refresh(
                    "ARES",
                    "dtn://peera/files",
                    "dtn://peera/",
                    t0 + 100,
                    60_000,
                    2,
                    2
                )
                .unwrap()
        );
        assert!(
            store
                .join_or_refresh(
                    "ARES",
                    "dtn://peerb/chat",
                    "dtn://peerb/",
                    t0 + 200,
                    60_000,
                    2,
                    2
                )
                .unwrap()
        );
        // Member cap (2) enforced
        assert!(
            store
                .join_or_refresh(
                    "ARES",
                    "dtn://peerc/chat",
                    "dtn://peerc/",
                    t0 + 300,
                    60_000,
                    2,
                    2
                )
                .is_err()
        );

        assert!(
            store
                .join_or_refresh(
                    "EMCOMM",
                    "dtn://peera/chat",
                    "dtn://peera/",
                    t0 + 300,
                    120_000,
                    2,
                    2
                )
                .unwrap()
        );
        // Group cap (2) enforced
        assert!(
            store
                .join_or_refresh(
                    "CLUB",
                    "dtn://peera/chat",
                    "dtn://peera/",
                    t0 + 400,
                    60_000,
                    2,
                    2
                )
                .is_err()
        );

        let map = store.active_group_node_map(t0 + 500).unwrap();
        assert_eq!(
            map.get("ARES").unwrap(),
            &vec!["dtn://peera/".to_string(), "dtn://peerb/".to_string()]
        );

        // Unjoin removes peerb
        assert!(store.unjoin("ARES", "dtn://peerb/", t0 + 600).unwrap());
        assert!(!store.unjoin("ARES", "dtn://peerb/", t0 + 600).unwrap());

        // TTL expiration prunes ARES at t0 + 70_000 while EMCOMM (120s) remains
        let pruned = store.prune_expired(t0 + 70_000).unwrap();
        assert_eq!(pruned, 1);
        let groups_after = store.list_groups(t0 + 70_000).unwrap();
        assert_eq!(groups_after.len(), 1);
        assert_eq!(groups_after[0].group_name, "EMCOMM");
    }

    #[test]
    fn format_ttl_and_bounded_list_and_rate_limit_eviction() {
        assert_eq!(format_ttl(45), "45s");
        assert_eq!(format_ttl(90), "1m30s");
        assert_eq!(format_ttl(1800), "30m");
        assert_eq!(format_ttl(3600), "1h");
        assert_eq!(format_ttl(5400), "1h30m");
        assert_eq!(format_ttl(86_400), "24h");

        let items: Vec<String> = (0..10).map(|i| format!("dtn://node-{i}/chat")).collect();
        let bounded = format_bounded_list("GROUP ARES: ", &items, 80);
        assert!(bounded.len() <= 96);
        assert!(bounded.contains("... (+"));

        let store = test_store();
        let engine = Arc::new(RegoRoutingEngine::new(Default::default()).unwrap());
        let keystore = Arc::new(DirectionalKeyStore::empty());
        let svc = AnsrvrService::new(
            AnsrvrConfig {
                cq_rate_limit_secs: 60,
                ..Default::default()
            },
            store,
            engine,
            keystore,
        );
        // Fill rate-limit map to capacity with active entries and ensure recent sender is NOT wiped.
        let now_ms = 1_000_000;
        for i in 0..MAX_RATE_LIMIT_ENTRIES {
            assert!(
                svc.check_cq_rate_limit(
                    &format!("dtn://n{i}/"),
                    now_ms + i64::try_from(i).unwrap()
                )
                .is_ok()
            );
        }
        let newest = format!("dtn://n{}/", MAX_RATE_LIMIT_ENTRIES - 1);
        assert!(
            svc.check_cq_rate_limit("dtn://attacker/", now_ms + 5_000)
                .is_ok()
        );
        assert!(svc.check_cq_rate_limit(&newest, now_ms + 5_001).is_err());
    }
}

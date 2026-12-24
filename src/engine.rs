//! Core stateful Rego routing evaluation engine shared between Hardy BPA filters
//! and the DTN Postmaster REST/SQLite administration plane.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use hardy_bpa::bundle::BundleMetadata;
use hardy_bpa::cla::ClaAddress;
use hardy_bpa::routing::RouteAction;
use hardy_bpv7::{
    block, bundle::Bundle, bundle_age::BundleAge, dtn_time::DtnTime, eid::Eid, eid::NodeId,
    hop_info::HopInfo, reader::Reader, reader::ReaderExt,
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tracing::warn;

use crate::blocks::{
    BLOCK_TYPE_BUNDLE_AGE, BLOCK_TYPE_HOP_COUNT, BLOCK_TYPE_MESH_ROUTING, BLOCK_TYPE_PREVIOUS_NODE,
    BLOCK_TYPE_SPRAY_PERMIT, DEFAULT_BLOCK_TYPE_TREB, MeshRoutingData, TrebData,
    decode_cbor_to_json, decode_spray_permit,
};
use crate::error::RegoRoutingError;
use crate::policy::{DesiredRoute, PolicySources, PolicySuite, RegoDecision, RibDecision};
use crate::working_state::{WorkingStateStore, compute_bundle_expiry_ms, now_unix_ms};

/// Maximum accepted EID pattern length (anti-DoS / SQLite hygiene).
pub const MAX_EID_PATTERN_LEN: usize = 256;

/// Persistent source blacklist entry editable from WebUI / REST API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlacklistEntry {
    pub id: String,
    pub eid_pattern: String,
    pub reason: String,
    pub enabled: bool,
    pub created_at: i64,
    pub created_by: String,
}

/// Recent Rego evaluation audit entry exposed to the WebUI audit table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionAuditEntry {
    pub id: u64,
    pub timestamp: i64,
    pub phase: String,
    pub bundle_id: String,
    pub source: String,
    pub destination: String,
    pub peer_eid: Option<String>,
    pub action: String,
    pub reason: String,
    pub route_key: Option<String>,
}

/// Runtime configuration for the Rego routing engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegoRoutingConfig {
    pub local_eid: String,
    pub node_eids: Vec<String>,
    pub callsign: Option<String>,
    pub is_digipeater: bool,
    pub supported_aliases: Vec<String>,
    pub trapped_aliases: Vec<String>,
    pub hop_limit: u8,
    pub treb_block_type: u64,
    pub record_treb: bool,
    pub active_profile: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_ingress_rego: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_egress_rego: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_routing_rego: Option<String>,
    pub max_seen_cache: usize,
    pub max_spray_tracker: usize,
    pub max_audit_entries: usize,
}

impl Default for RegoRoutingConfig {
    fn default() -> Self {
        Self {
            local_eid: "ipn:1.0".to_string(),
            node_eids: vec!["ipn:1.0".to_string()],
            callsign: None,
            is_digipeater: false,
            supported_aliases: Vec::new(),
            trapped_aliases: Vec::new(),
            hop_limit: 16,
            treb_block_type: DEFAULT_BLOCK_TYPE_TREB,
            record_treb: false,
            active_profile: "default".to_string(),
            policy_dir: None,
            custom_ingress_rego: None,
            custom_egress_rego: None,
            custom_routing_rego: None,
            max_seen_cache: 4096,
            max_spray_tracker: 4096,
            max_audit_entries: 500,
        }
    }
}

fn same_node_eid(a: &Eid, b: &Eid) -> bool {
    match (a, b) {
        (Eid::Dtn { node_name: na, .. }, Eid::Dtn { node_name: nb, .. }) => {
            na.node_name.eq_ignore_ascii_case(&nb.node_name)
        }
        (Eid::Ipn { fqnn: fa, .. }, Eid::Ipn { fqnn: fb, .. }) => fa == fb,
        _ => a == b,
    }
}

/// Resolves a Rego `route_key` (either a full EID like `"dtn://statc/files"` or a
/// callsign like `"STATB"`) into the administrative node EID (`"dtn://statc/"` / `"dtn://statb/"`).
#[must_use]
pub fn resolve_next_hop_eid(route_key: &str) -> Option<Eid> {
    let trimmed = route_key.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(eid) = trimmed.parse::<Eid>() {
        return Some(match eid {
            Eid::Dtn { node_name, .. } => Eid::Dtn {
                node_name,
                service_name: "".into(),
            },
            Eid::Ipn { fqnn, .. } => Eid::Ipn {
                fqnn,
                service_number: 0,
            },
            other => other,
        });
    }
    format!("dtn://{}/", trimmed.to_ascii_lowercase())
        .parse::<Eid>()
        .ok()
}

/// Validates and normalizes an EID or wildcard pattern before storage or Rego injection.
pub fn validate_eid_pattern(pattern: &str) -> Result<String, RegoRoutingError> {
    let trimmed = pattern.trim();
    if trimmed.is_empty() {
        return Err(RegoRoutingError::InvalidEidPattern(
            "EID pattern must not be empty".to_string(),
        ));
    }
    if trimmed.len() > MAX_EID_PATTERN_LEN {
        return Err(RegoRoutingError::InvalidEidPattern(format!(
            "EID pattern exceeds {MAX_EID_PATTERN_LEN} characters"
        )));
    }
    if !trimmed.is_ascii()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(RegoRoutingError::InvalidEidPattern(
            "EID pattern must contain printable non-whitespace ASCII characters".to_string(),
        ));
    }
    if !trimmed.contains(':') {
        return Err(RegoRoutingError::InvalidEidPattern(
            "EID pattern must include a BPv7 URI scheme (e.g., dtn://... or ipn:...)".to_string(),
        ));
    }
    if trimmed == "*:*" {
        return Err(RegoRoutingError::InvalidEidPattern(
            "Wildcard-all scheme patterns are rejected for operational safety".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

struct BoundedSeenCache {
    order: VecDeque<String>,
    set: HashSet<String>,
    cap: usize,
}

impl BoundedSeenCache {
    fn new(cap: usize) -> Self {
        Self {
            order: VecDeque::new(),
            set: HashSet::new(),
            cap: cap.max(16),
        }
    }

    fn insert(&mut self, key: String) {
        if self.set.contains(&key) {
            return;
        }
        if self.order.len() >= self.cap
            && let Some(oldest) = self.order.pop_front()
        {
            self.set.remove(&oldest);
        }
        self.set.insert(key.clone());
        self.order.push_back(key);
    }

    fn contains(&self, key: &str) -> bool {
        self.set.contains(key)
    }

    fn remove(&mut self, key: &str) -> bool {
        if self.set.remove(key) {
            if let Some(pos) = self.order.iter().position(|k| k == key) {
                self.order.remove(pos);
            }
            true
        } else {
            false
        }
    }

    fn snapshot(&self) -> Vec<String> {
        self.order.iter().cloned().collect()
    }
}

struct BoundedSprayTracker {
    order: VecDeque<String>,
    quotas: HashMap<String, u32>,
    cap: usize,
}

impl BoundedSprayTracker {
    fn new(cap: usize) -> Self {
        Self {
            order: VecDeque::new(),
            quotas: HashMap::new(),
            cap: cap.max(16),
        }
    }

    fn get(&self, key: &str) -> Option<u32> {
        self.quotas.get(key).copied()
    }

    fn set(&mut self, key: String, quota: u32) {
        if !self.quotas.contains_key(&key) {
            if self.order.len() >= self.cap
                && let Some(oldest) = self.order.pop_front()
            {
                self.quotas.remove(&oldest);
            }
            self.order.push_back(key.clone());
        }
        self.quotas.insert(key, quota);
    }
}

struct BoundedDeliveredPeers {
    order: VecDeque<String>,
    peers: HashMap<String, HashSet<String>>,
    cap: usize,
}

impl BoundedDeliveredPeers {
    fn new(cap: usize) -> Self {
        Self {
            order: VecDeque::new(),
            peers: HashMap::new(),
            cap: cap.max(16),
        }
    }

    fn insert(&mut self, key: String, peer_eid: String) -> bool {
        if !self.peers.contains_key(&key) {
            if self.order.len() >= self.cap
                && let Some(oldest) = self.order.pop_front()
            {
                self.peers.remove(&oldest);
            }
            self.order.push_back(key.clone());
        }
        self.peers.entry(key).or_default().insert(peer_eid)
    }

    fn snapshot(&self, key: &str) -> Vec<String> {
        let mut out: Vec<String> = self
            .peers
            .get(key)
            .map(|set| set.iter().cloned().collect())
            .unwrap_or_default();
        out.sort();
        out
    }
}

/// Dynamic RIB update command dispatched from Rego policy evaluation to [`crate::agent::RegoRoutingAgent`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DynamicRouteCommand {
    Add { pattern: Eid, action: RouteAction },
    Remove { pattern: Eid, action: RouteAction },
}

/// Connected neighbor peer discovered via a CLA wrapper or registered manually.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NeighborPeer {
    pub peer_eid: String,
    pub cla_name: String,
    pub cla_type: String,
    pub cla_addr: String,
    #[serde(default)]
    pub cla_aliases: Vec<String>,
}

struct RegoRoutingState {
    config: RegoRoutingConfig,
    suite: PolicySuite,
    blacklist: Vec<BlacklistEntry>,
    seen_cache: BoundedSeenCache,
    spray_tracker: BoundedSprayTracker,
    delivered_peers: BoundedDeliveredPeers,
    delivered_local: BoundedSeenCache,
    pending_retained_wake: BoundedSeenCache,
    decision_log: VecDeque<DecisionAuditEntry>,
    next_audit_id: u64,
    route_tx: Option<tokio::sync::mpsc::Sender<DynamicRouteCommand>>,
    peers: HashMap<(String, String), Vec<NeighborPeer>>,
    cla_aliases: HashMap<String, Vec<String>>,
    group_members: HashMap<String, Vec<String>>,
    reconcile_notify: Arc<tokio::sync::Notify>,
    rib_policy_notify: Arc<tokio::sync::Notify>,
    policy_version: Arc<AtomicU64>,
}

impl RegoRoutingState {
    fn enabled_blacklist_sources(&self) -> Vec<String> {
        self.blacklist
            .iter()
            .filter(|b| b.enabled)
            .map(|b| b.eid_pattern.clone())
            .collect()
    }

    fn bump_policy_version(&self) -> (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
        self.policy_version.fetch_add(1, Ordering::Release);
        (
            self.reconcile_notify.clone(),
            self.rib_policy_notify.clone(),
        )
    }
}

struct HeardCacheState {
    store: Option<Arc<dtnpm_core::heard_store::HeardStore>>,
    version: u64,
    refreshed_at: std::time::Instant,
    obs: Arc<Vec<dtnpm_core::heard_store::HeardObservation>>,
    json_epoch_sec: i64,
    json: Arc<Vec<serde_json::Value>>,
}

impl HeardCacheState {
    fn empty() -> Self {
        Self {
            store: None,
            version: 0,
            refreshed_at: std::time::Instant::now(),
            obs: Arc::new(Vec::new()),
            json_epoch_sec: -1,
            json: Arc::new(Vec::new()),
        }
    }
}

/// Snapshot of node-level Atlas metadata from [`RegoRoutingEngine`].
#[derive(Debug, Clone)]
pub struct RegoAtlasSnapshot {
    pub is_digipeater: bool,
    pub supported_aliases: Vec<String>,
    pub trapped_aliases: Vec<String>,
    pub groups: Vec<dtnpm_core::atlas::AtlasGroupSummary>,
}

/// Thread-safe facade used concurrently by Hardy BPA pipeline filters and the REST API.
#[derive(Clone)]
pub struct RegoRoutingEngine {
    state: Arc<RwLock<RegoRoutingState>>,
    working_store: Arc<RwLock<Option<WorkingStateStore>>>,
    heard_cache: Arc<RwLock<HeardCacheState>>,
}

impl std::fmt::Debug for RegoRoutingEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegoRoutingEngine").finish()
    }
}

impl RegoRoutingEngine {
    /// Initializes a new [`RegoRoutingEngine`] and compiles initial Rego policies.
    pub fn new(config: RegoRoutingConfig) -> Result<Self, RegoRoutingError> {
        let base = PolicySources::from_dir_or_default(config.policy_dir.as_deref())?;
        let sources = base.with_all_overrides(
            config.custom_ingress_rego.as_deref(),
            config.custom_egress_rego.as_deref(),
            config.custom_routing_rego.as_deref(),
        )?;
        let suite = PolicySuite::compile(sources)?;
        let seen_cap = config.max_seen_cache;
        let spray_cap = config.max_spray_tracker;

        Ok(Self {
            state: Arc::new(RwLock::new(RegoRoutingState {
                config,
                suite,
                blacklist: Vec::new(),
                seen_cache: BoundedSeenCache::new(seen_cap),
                spray_tracker: BoundedSprayTracker::new(spray_cap),
                delivered_peers: BoundedDeliveredPeers::new(seen_cap),
                delivered_local: BoundedSeenCache::new(spray_cap),
                pending_retained_wake: BoundedSeenCache::new(seen_cap),
                decision_log: VecDeque::new(),
                next_audit_id: 1,
                route_tx: None,
                peers: HashMap::new(),
                cla_aliases: HashMap::new(),
                group_members: HashMap::new(),
                reconcile_notify: Arc::new(tokio::sync::Notify::new()),
                rib_policy_notify: Arc::new(tokio::sync::Notify::new()),
                policy_version: Arc::new(AtomicU64::new(0)),
            })),
            working_store: Arc::new(RwLock::new(None)),
            heard_cache: Arc::new(RwLock::new(HeardCacheState::empty())),
        })
    }

    /// Attaches a [`dtnpm_core::heard_store::HeardStore`] so `input.heard` is
    /// exposed to `dtn.routing` and `dtn.egress` Rego rules.
    pub fn set_heard_store(&self, store: Arc<dtnpm_core::heard_store::HeardStore>) {
        let mut guard = self.heard_cache.write().unwrap_or_else(|e| e.into_inner());
        *guard = HeardCacheState {
            store: Some(store),
            version: 0,
            refreshed_at: std::time::Instant::now(),
            obs: Arc::new(Vec::new()),
            json_epoch_sec: -1,
            json: Arc::new(Vec::new()),
        };
    }

    /// Returns whether this node acts as an APRS digipeater.
    #[must_use]
    pub fn is_digipeater(&self) -> bool {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        guard.config.is_digipeater
    }

    /// Returns effective supported APRS aliases.
    #[must_use]
    pub fn supported_aliases(&self) -> Vec<String> {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        effective_supported_aliases(&guard.config, &guard.cla_aliases, &guard.group_members)
    }

    /// Returns trapped APRS aliases.
    #[must_use]
    pub fn trapped_aliases(&self) -> Vec<String> {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        guard.config.trapped_aliases.clone()
    }

    /// Returns sorted ANSRVR group summaries.
    #[must_use]
    pub fn ansrvr_groups(&self) -> Vec<dtnpm_core::atlas::AtlasGroupSummary> {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        let mut groups: Vec<dtnpm_core::atlas::AtlasGroupSummary> = guard
            .group_members
            .iter()
            .map(|(name, members)| dtnpm_core::atlas::AtlasGroupSummary {
                name: name.clone(),
                member_count: members.len(),
            })
            .collect();
        groups.sort_by(|a, b| a.name.cmp(&b.name));
        groups
    }

    /// Returns a snapshot of node-level Atlas metadata from this engine.
    #[must_use]
    pub fn atlas_snapshot(&self) -> RegoAtlasSnapshot {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        let supported_aliases =
            effective_supported_aliases(&guard.config, &guard.cla_aliases, &guard.group_members);
        let mut groups: Vec<dtnpm_core::atlas::AtlasGroupSummary> = guard
            .group_members
            .iter()
            .map(|(name, members)| dtnpm_core::atlas::AtlasGroupSummary {
                name: name.clone(),
                member_count: members.len(),
            })
            .collect();
        groups.sort_by(|a, b| a.name.cmp(&b.name));
        RegoAtlasSnapshot {
            is_digipeater: guard.config.is_digipeater,
            supported_aliases,
            trapped_aliases: guard.config.trapped_aliases.clone(),
            groups,
        }
    }

    fn heard_json(&self) -> Arc<Vec<serde_json::Value>> {
        const TTL_REFRESH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);
        let now_ms = dtnpm_core::heard_store::now_unix_ms();
        let now_sec = now_ms / 1000;

        let (store, cached_json) = {
            let guard = self.heard_cache.read().unwrap_or_else(|e| e.into_inner());
            let Some(ref store) = guard.store else {
                return Arc::new(Vec::new());
            };
            let ver = store.version();
            let stale_obs =
                guard.version != ver || guard.refreshed_at.elapsed() >= TTL_REFRESH_INTERVAL;
            let cached = if !stale_obs && guard.json_epoch_sec == now_sec {
                Some(Arc::clone(&guard.json))
            } else {
                None
            };
            (Arc::clone(store), cached)
        };

        if let Some(json) = cached_json {
            return json;
        }

        let mut guard = self.heard_cache.write().unwrap_or_else(|e| e.into_inner());
        // Re-check that the store wasn't swapped while upgrading lock.
        if !guard.store.as_ref().is_some_and(|s| Arc::ptr_eq(s, &store)) {
            return Arc::clone(&guard.json);
        }

        let ver = store.version();
        let stale_obs =
            guard.version != ver || guard.refreshed_at.elapsed() >= TTL_REFRESH_INTERVAL;
        if stale_obs {
            match store.list(None, None) {
                Ok(fresh) => {
                    guard.obs = Arc::new(fresh);
                    guard.version = ver;
                    guard.refreshed_at = std::time::Instant::now();
                    guard.json_epoch_sec = -1;
                }
                Err(e) => {
                    tracing::warn!(
                        "RegoRoutingEngine: HeardStore::list failed ({e}); keeping cached heard list"
                    );
                }
            }
        }

        if guard.json_epoch_sec != now_sec {
            let built: Vec<serde_json::Value> = guard
                .obs
                .iter()
                .map(|h| {
                    let age_sec =
                        u64::try_from(now_ms.saturating_sub(h.last_seen_ms).max(0) / 1000)
                            .unwrap_or(0);
                    serde_json::json!({
                        "callsign": h.callsign,
                        "node_id": h.node_id,
                        "cla_name": h.cla_name,
                        "cla_type": h.cla_type,
                        "source": h.source.as_str(),
                        "verified": h.verified,
                        "age_sec": age_sec,
                        "snr_db": h.snr_db.filter(|v| v.is_finite()),
                        "freq_hz": h.freq_hz,
                        "bw_hz": h.bw_hz,
                        "grid": h.grid,
                        "mode": h.mode,
                        "heard_count": h.heard_count,
                    })
                })
                .collect();
            guard.json = Arc::new(built);
            guard.json_epoch_sec = now_sec;
        }

        Arc::clone(&guard.json)
    }

    /// Attaches a persistent [`WorkingStateStore`] and hydrates in-memory caches
    /// from SQLite before Hardy BPA recovery starts. Idempotent if already attached.
    pub fn attach_working_store(&self, store: WorkingStateStore) -> anyhow::Result<()> {
        if self.current_working_store().is_some() {
            return Ok(());
        }
        let (max_seen, max_spray, max_audit) = {
            let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
            (
                guard.config.max_seen_cache,
                guard.config.max_spray_tracker,
                guard.config.max_audit_entries,
            )
        };

        let now_ms = now_unix_ms();
        let snapshot = store.load_snapshot(now_ms, max_seen, max_spray)?;
        let audit_entries = store.load_decision_log(max_audit)?;

        {
            let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
            guard.seen_cache = BoundedSeenCache::new(max_seen);
            for key in snapshot.seen {
                guard.seen_cache.insert(key);
            }

            guard.spray_tracker = BoundedSprayTracker::new(max_spray);
            for (key, quota) in snapshot.spray_quotas {
                guard.spray_tracker.set(key, quota);
            }

            guard.delivered_peers = BoundedDeliveredPeers::new(max_seen);
            for (key, peer) in snapshot.delivered_peers {
                guard.delivered_peers.insert(key, peer);
            }

            guard.delivered_local = BoundedSeenCache::new(max_spray);
            for key in snapshot.delivered_local {
                guard.delivered_local.insert(key);
            }

            let next_id = audit_entries
                .iter()
                .map(|e| e.id)
                .max()
                .unwrap_or(0)
                .saturating_add(1);
            guard.next_audit_id = next_id.max(1);
            guard.decision_log = VecDeque::from(audit_entries);
        }

        let mut store_guard = self
            .working_store
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *store_guard = Some(store);
        Ok(())
    }

    fn current_working_store(&self) -> Option<WorkingStateStore> {
        self.working_store
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Returns the [`tokio::sync::Notify`] handle signaled whenever neighbor peers,
    /// blacklist rules, or `routing.rego` policies change.
    pub fn reconcile_notifier(&self) -> Arc<tokio::sync::Notify> {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        guard.reconcile_notify.clone()
    }

    /// Returns the [`tokio::sync::Notify`] handle signaled whenever blacklist rules
    /// or Rego policies change (dedicated to `RegoRib::start`).
    pub fn rib_policy_notifier(&self) -> Arc<tokio::sync::Notify> {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        guard.rib_policy_notify.clone()
    }

    /// Returns the monotonic policy/blacklist version counter for `RegoRib` snapshots.
    pub fn policy_version(&self) -> u64 {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        guard.policy_version.load(Ordering::Acquire)
    }

    /// Registers canonical APRS aliases for a CLA (`cla_name`, `cla_type`) and updates
    /// any currently connected neighbor peers on that CLA.
    pub fn register_cla_aliases(&self, cla_name: &str, cla_type: &str, aliases: &[String]) {
        let canonical = canonical_cla_aliases_with_aprs(cla_type, aliases);
        let (reconcile_notify, rib_notify) = {
            let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
            guard
                .cla_aliases
                .insert(cla_name.to_string(), canonical.clone());
            for ((peer_cla_name, _), entries) in &mut guard.peers {
                if peer_cla_name == cla_name {
                    for peer in entries {
                        peer.cla_aliases = canonical.clone();
                    }
                }
            }
            guard.bump_policy_version()
        };
        reconcile_notify.notify_one();
        rib_notify.notify_one();
    }

    /// Replaces the active ANSRVR group -> member node EIDs map and notifies RIB pollers.
    pub fn set_group_members(&self, groups: HashMap<String, Vec<String>>) {
        let mut normalized: HashMap<String, Vec<String>> = HashMap::with_capacity(groups.len());
        for (raw_group, members) in groups {
            let group_key = raw_group.trim().to_ascii_uppercase();
            if group_key.is_empty() {
                continue;
            }
            let mut set = BTreeSet::new();
            for raw_member in members {
                let trimmed = raw_member.trim();
                if let Some(eid) = resolve_next_hop_eid(trimmed) {
                    set.insert(eid.to_string());
                } else if !trimmed.is_empty() {
                    set.insert(trimmed.to_string());
                }
            }
            if !set.is_empty() {
                normalized.insert(group_key, set.into_iter().collect());
            }
        }
        let (reconcile_notify, rib_notify) = {
            let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
            guard.group_members = normalized;
            guard.bump_policy_version()
        };
        reconcile_notify.notify_one();
        rib_notify.notify_one();
    }

    /// Returns a snapshot of active ANSRVR group -> member node EIDs.
    #[must_use]
    pub fn group_members_snapshot(&self) -> HashMap<String, Vec<String>> {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        guard.group_members.clone()
    }

    /// Returns all reserved transport, CLA, and trapped aliases that cannot be used as group names.
    #[must_use]
    pub fn reserved_cla_aliases(&self) -> Vec<String> {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        let mut set = BTreeSet::new();
        for builtin in dtnpm_core::config::cla::BUILTIN_CLA_TRANSPORT_ALIASES {
            set.insert((*builtin).to_string());
        }
        set.insert("APRS".to_string());
        for aliases in guard.cla_aliases.values() {
            for a in aliases {
                let t = a.trim();
                if !t.is_empty() {
                    set.insert(t.to_ascii_uppercase());
                }
            }
        }
        for a in &guard.config.trapped_aliases {
            let t = a.trim();
            if !t.is_empty() {
                set.insert(t.to_ascii_uppercase());
            }
        }
        set.into_iter().collect()
    }

    /// Records or updates connected neighbor peers for `(cla_name, cla_addr)` and
    /// triggers declarative RIB reconciliation.
    pub fn upsert_peers(
        &self,
        cla_name: &str,
        cla_type: &str,
        cla_addr: &str,
        peer_eids: Vec<String>,
    ) {
        let notify = {
            let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
            let cla_aliases = guard
                .cla_aliases
                .get(cla_name)
                .cloned()
                .unwrap_or_else(|| canonical_cla_aliases_with_aprs(cla_type, &[]));
            let key = (cla_name.to_string(), cla_addr.to_string());
            if peer_eids.is_empty() {
                guard.peers.remove(&key);
            } else {
                let entries = peer_eids
                    .into_iter()
                    .map(|peer_eid| NeighborPeer {
                        peer_eid,
                        cla_name: cla_name.to_string(),
                        cla_type: cla_type.to_string(),
                        cla_addr: cla_addr.to_string(),
                        cla_aliases: cla_aliases.clone(),
                    })
                    .collect();
                guard.peers.insert(key, entries);
            }
            guard.reconcile_notify.clone()
        };
        notify.notify_one();
    }

    /// Removes neighbor peers associated with `(cla_name, cla_addr)` and
    /// triggers declarative RIB reconciliation.
    pub fn remove_peers(&self, cla_name: &str, cla_addr: &str) {
        let notify = {
            let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
            guard
                .peers
                .remove(&(cla_name.to_string(), cla_addr.to_string()));
            guard.reconcile_notify.clone()
        };
        notify.notify_one();
    }

    /// Returns a deterministic snapshot of all currently connected neighbor peers.
    pub fn peers_snapshot(&self) -> Vec<NeighborPeer> {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<NeighborPeer> = guard.peers.values().flatten().cloned().collect();
        out.sort_by(|a, b| {
            a.peer_eid
                .cmp(&b.peer_eid)
                .then_with(|| a.cla_name.cmp(&b.cla_name))
                .then_with(|| a.cla_addr.cmp(&b.cla_addr))
        });
        out
    }

    /// Evaluates `data.dtn.routing.routes` against the current node state and connected neighbor peers.
    pub fn evaluate_routing_table(&self) -> Result<Vec<DesiredRoute>, RegoRoutingError> {
        let (suite, config, blacklist_sources, peers, supported_aliases, group_members) = {
            let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
            let blacklist_sources = guard.enabled_blacklist_sources();
            let mut peers: Vec<NeighborPeer> = guard.peers.values().flatten().cloned().collect();
            peers.sort_by(|a, b| a.peer_eid.cmp(&b.peer_eid));
            let supported_aliases = effective_supported_aliases(
                &guard.config,
                &guard.cla_aliases,
                &guard.group_members,
            );
            (
                guard.suite.clone(),
                guard.config.clone(),
                blacklist_sources,
                peers,
                supported_aliases,
                guard.group_members.clone(),
            )
        };

        let input = serde_json::json!({
            "node": build_routing_node_json(&config, &blacklist_sources, &supported_aliases, &group_members),
            "peers": peers,
            "heard": self.heard_json(),
            "current_dtn_time_ms": DtnTime::now().millisecs(),
        });

        suite.evaluate_routing(&input)
    }

    /// Evaluates per-bundle `data.dtn.routing.decide` for `RegoRib::decide`.
    pub fn evaluate_rib_decide(
        &self,
        bundle: &hardy_bpa::bundle::Bundle,
        connected_peers: &[(NodeId, u32)],
    ) -> Result<Option<RibDecision>, RegoRoutingError> {
        self.evaluate_rib_decide_with_fallback(bundle, connected_peers, None)
    }

    /// Evaluates per-bundle `data.dtn.routing.decide` for `RegoRib::decide`, optionally
    /// exposing the `DefaultRib` fallback forward target so Rego can filter ineligible CLAs
    /// (such as APRS KISS links for non-`/chat` or `> 67`-byte bundles) before falling back.
    pub fn evaluate_rib_decide_with_fallback(
        &self,
        bundle: &hardy_bpa::bundle::Bundle,
        connected_peers: &[(NodeId, u32)],
        fallback_forward: Option<(u32, &Eid)>,
    ) -> Result<Option<RibDecision>, RegoRoutingError> {
        let bundle_id_str = bundle.bpv7.primary.id.to_string();
        let canonical_id = canonical_bundle_key(&bundle.bpv7);
        let (
            suite,
            config,
            blacklist_sources,
            neighbor_peers,
            supported_aliases,
            group_members,
            spray_quota,
            delivered_peers,
            delivered_local,
        ) = {
            let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
            if !guard.suite.has_custom_decide() {
                return Ok(None);
            }
            let blacklist_sources = guard.enabled_blacklist_sources();
            let mut neighbor_peers: Vec<NeighborPeer> =
                guard.peers.values().flatten().cloned().collect();
            neighbor_peers.sort_by(|a, b| {
                a.peer_eid
                    .cmp(&b.peer_eid)
                    .then_with(|| a.cla_name.cmp(&b.cla_name))
                    .then_with(|| a.cla_addr.cmp(&b.cla_addr))
            });
            let supported_aliases = effective_supported_aliases(
                &guard.config,
                &guard.cla_aliases,
                &guard.group_members,
            );
            let spray_quota = guard.spray_tracker.get(&canonical_id);
            let delivered_peers = guard.delivered_peers.snapshot(&canonical_id);
            let delivered_local = guard.delivered_local.contains(&canonical_id);
            (
                guard.suite.clone(),
                guard.config.clone(),
                blacklist_sources,
                neighbor_peers,
                supported_aliases,
                guard.group_members.clone(),
                spray_quota,
                delivered_peers,
                delivered_local,
            )
        };

        let mut peer_match_counts: HashMap<String, usize> = HashMap::new();
        let mut peers_json: Vec<serde_json::Value> = connected_peers
            .iter()
            .map(|(node_id, peer_id)| {
                let peer_eid = Eid::from(node_id.clone()).to_string();
                let occ = peer_match_counts.entry(peer_eid.clone()).or_insert(0);
                let idx = *occ;
                *occ += 1;
                let matching: Vec<&NeighborPeer> = neighbor_peers
                    .iter()
                    .filter(|p| p.peer_eid == peer_eid)
                    .collect();
                let meta = matching.get(idx).or_else(|| matching.first()).copied();
                let peer_norm = resolve_next_hop_eid(&peer_eid);
                let mut peer_groups: Vec<String> = group_members
                    .iter()
                    .filter_map(|(grp, members)| {
                        let in_group = members.iter().any(|m| {
                            m == &peer_eid
                                || (peer_norm.is_some() && resolve_next_hop_eid(m) == peer_norm)
                        });
                        in_group.then(|| grp.clone())
                    })
                    .collect();
                peer_groups.sort();
                serde_json::json!({
                    "peer_eid": peer_eid,
                    "node_id": node_id.to_string(),
                    "peer_id": peer_id,
                    "cla_name": meta.map(|m| m.cla_name.as_str()).unwrap_or(""),
                    "cla_type": meta.map(|m| m.cla_type.as_str()).unwrap_or(""),
                    "cla_addr": meta.map(|m| m.cla_addr.as_str()).unwrap_or(""),
                    "cla_aliases": meta.map(|m| m.cla_aliases.clone()).unwrap_or_default(),
                    "groups": peer_groups,
                })
            })
            .collect();
        peers_json.sort_by(|a, b| {
            let ea = a.get("peer_eid").and_then(|v| v.as_str()).unwrap_or("");
            let eb = b.get("peer_eid").and_then(|v| v.as_str()).unwrap_or("");
            ea.cmp(eb).then_with(|| {
                let pa = a.get("peer_id").and_then(|v| v.as_u64()).unwrap_or(0);
                let pb = b.get("peer_id").and_then(|v| v.as_u64()).unwrap_or(0);
                pa.cmp(&pb)
            })
        });

        let payload_len = bundle
            .bpv7
            .blocks
            .get(&1)
            .map(|b| b.data.end.saturating_sub(b.data.start))
            .unwrap_or(0);
        let block_types: Vec<u64> = bundle
            .bpv7
            .blocks
            .values()
            .map(|b| u64::from(b.block_type))
            .collect();
        let staged_decision = bundle.metadata.slot(&crate::filter::REGO_BUNDLE_DECISION);
        let route_key = staged_decision
            .as_ref()
            .and_then(|s| s.selected_route_key.clone());
        let has_aprs_trajectory = staged_decision
            .as_ref()
            .is_some_and(|s| s.has_aprs_trajectory);
        let aprs_strict_next_hop = staged_decision
            .as_ref()
            .and_then(|s| s.aprs_strict_next_hop.clone());
        let aprs_active_alias = staged_decision
            .as_ref()
            .and_then(|s| s.aprs_active_alias.clone());
        let treb_visited_nodes = staged_decision
            .as_ref()
            .map(|s| s.treb_visited_nodes.clone())
            .unwrap_or_default();
        let spray_quota =
            spray_quota.or_else(|| staged_decision.as_ref().and_then(|s| s.spray_quota));
        let previous_node = bundle
            .metadata
            .extensions
            .previous_node
            .as_ref()
            .map(ToString::to_string);

        let fallback_json = fallback_forward.map(|(fb_peer_id, fb_next_hop)| {
            let matched = peers_json.iter().find(|p| {
                p.get("peer_id")
                    .and_then(|v| v.as_u64())
                    .is_some_and(|pid| pid == u64::from(fb_peer_id))
            });
            serde_json::json!({
                "peer_id": fb_peer_id,
                "next_hop": fb_next_hop.to_string(),
                "cla_name": matched.and_then(|m| m.get("cla_name")).and_then(|v| v.as_str()).unwrap_or(""),
                "cla_type": matched.and_then(|m| m.get("cla_type")).and_then(|v| v.as_str()).unwrap_or(""),
                "cla_aliases": matched.and_then(|m| m.get("cla_aliases")).cloned().unwrap_or_else(|| serde_json::json!([])),
            })
        });

        let input = serde_json::json!({
            "bundle": {
                "id": bundle_id_str,
                "canonical_id": canonical_id,
                "source": bundle.bpv7.primary.id.source.to_string(),
                "destination": bundle.bpv7.primary.destination.to_string(),
                "report_to": bundle.bpv7.primary.report_to.to_string(),
                "route_key": route_key,
                "has_aprs_trajectory": has_aprs_trajectory,
                "aprs_strict_next_hop": aprs_strict_next_hop,
                "aprs_active_alias": aprs_active_alias,
                "treb_visited_nodes": treb_visited_nodes,
                "delivered_peers": delivered_peers,
                "delivered_local": delivered_local,
                "payload_len": payload_len,
                "block_types": block_types,
                "previous_node": previous_node,
                "staged_decision": staged_decision,
                "spray_quota": spray_quota,
            },
            "peers": peers_json,
            "fallback": fallback_json,
            "heard": self.heard_json(),
            "node": build_routing_node_json(&config, &blacklist_sources, &supported_aliases, &group_members),
            "current_dtn_time_ms": DtnTime::now().millisecs(),
        });

        suite.evaluate_rib_decide(&input)
    }

    /// Registers the channel used by [`crate::filter::RegoIngressClassifier`] to ask [`crate::agent::RegoRoutingAgent`]
    /// to install or remove dynamic RIB entries (`RouteAction::Via` / `RouteAction::ForwardReplicate`).
    pub fn set_route_sender(&self, tx: tokio::sync::mpsc::Sender<DynamicRouteCommand>) {
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        guard.route_tx = Some(tx);
    }

    /// Clears the dynamic route channel when [`crate::agent::RegoRoutingAgent`] unregisters,
    /// stopping its background RIB installer task.
    pub fn clear_route_sender(&self) {
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        guard.route_tx = None;
    }

    /// Enqueues a non-blocking dynamic `RouteAction::Via(next_hop_eid)` request for `pattern_eid`.
    pub fn request_dynamic_route(&self, pattern_eid: Eid, next_hop_eid: Eid) {
        self.request_dynamic_action(pattern_eid, RouteAction::Via(next_hop_eid));
    }

    /// Enqueues a non-blocking dynamic RIB route installation (`Via` or `ForwardReplicate`) for `pattern_eid`.
    pub fn request_dynamic_action(&self, pattern_eid: Eid, action: RouteAction) {
        self.send_route_command(DynamicRouteCommand::Add {
            pattern: pattern_eid,
            action,
        });
    }

    /// Enqueues a non-blocking dynamic RIB route removal for `pattern_eid`.
    pub fn request_remove_dynamic_action(&self, pattern_eid: Eid, action: RouteAction) {
        self.send_route_command(DynamicRouteCommand::Remove {
            pattern: pattern_eid,
            action,
        });
    }

    fn send_route_command(&self, cmd: DynamicRouteCommand) {
        let tx_opt = {
            let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
            guard.route_tx.clone()
        };
        if let Some(tx) = tx_opt
            && let Err(err) = tx.try_send(cmd)
        {
            warn!("Failed to enqueue dynamic Rego route request: {err}");
        }
    }

    /// Returns a snapshot of configured blacklist entries.
    pub fn blacklist(&self) -> Vec<BlacklistEntry> {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        guard.blacklist.clone()
    }

    /// Replaces the entire in-memory blacklist (typically after SQLite load).
    pub fn replace_blacklist(&self, entries: Vec<BlacklistEntry>) {
        let (reconcile_notify, rib_notify) = {
            let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
            guard.blacklist = entries;
            guard.bump_policy_version()
        };
        reconcile_notify.notify_one();
        rib_notify.notify_one();
    }

    /// Inserts or replaces an entry in the live blacklist.
    pub fn upsert_blacklist_entry(&self, entry: BlacklistEntry) {
        let (reconcile_notify, rib_notify) = {
            let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = guard
                .blacklist
                .iter_mut()
                .find(|e| e.id == entry.id || e.eid_pattern == entry.eid_pattern)
            {
                *existing = entry;
            } else {
                guard.blacklist.insert(0, entry);
            }
            guard.bump_policy_version()
        };
        reconcile_notify.notify_one();
        rib_notify.notify_one();
    }

    /// Removes a blacklist entry by `id`, returning `true` if found.
    pub fn remove_blacklist_entry(&self, id: &str) -> bool {
        let (removed, reconcile_notify, rib_notify) = {
            let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
            let before = guard.blacklist.len();
            guard.blacklist.retain(|e| e.id != id);
            let (rn, rbn) = guard.bump_policy_version();
            (guard.blacklist.len() != before, rn, rbn)
        };
        if removed {
            reconcile_notify.notify_one();
            rib_notify.notify_one();
        }
        removed
    }

    /// Updates `enabled` on an existing blacklist entry, returning `true` if found.
    pub fn set_blacklist_enabled(&self, id: &str, enabled: bool) -> bool {
        let (updated, reconcile_notify, rib_notify) = {
            let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
            let updated = if let Some(entry) = guard.blacklist.iter_mut().find(|e| e.id == id) {
                entry.enabled = enabled;
                true
            } else {
                false
            };
            let (rn, rbn) = guard.bump_policy_version();
            (updated, rn, rbn)
        };
        if updated {
            reconcile_notify.notify_one();
            rib_notify.notify_one();
        }
        updated
    }

    /// Returns a clone of the current configuration.
    pub fn config(&self) -> RegoRoutingConfig {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        guard.config.clone()
    }

    /// Updates node local EIDs discovered when Hardy BPA registers the module.
    pub fn set_node_eids(&self, node_eids: Vec<String>) {
        if node_eids.is_empty() {
            return;
        }
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        guard.config.local_eid = node_eids[0].clone();
        guard.config.node_eids = node_eids;
    }

    /// Returns active Rego policy source texts.
    pub fn policy_sources(&self) -> PolicySources {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        guard.suite.sources().clone()
    }

    /// Validates, compiles, and atomically swaps active Rego policies and tuning parameters.
    pub fn update_policy(
        &self,
        active_profile: String,
        hop_limit: u8,
        treb_block_type: u64,
        custom_ingress_rego: Option<String>,
        custom_egress_rego: Option<String>,
    ) -> Result<(), RegoRoutingError> {
        let current_routing = {
            let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
            guard.config.custom_routing_rego.clone()
        };
        self.update_policy_with_routing(
            active_profile,
            hop_limit,
            treb_block_type,
            custom_ingress_rego,
            custom_egress_rego,
            current_routing,
        )
    }

    /// Validates, compiles, and atomically swaps active Rego policies (including `routing.rego`)
    /// and triggers declarative RIB reconciliation.
    pub fn update_policy_with_routing(
        &self,
        active_profile: String,
        hop_limit: u8,
        treb_block_type: u64,
        custom_ingress_rego: Option<String>,
        custom_egress_rego: Option<String>,
        custom_routing_rego: Option<String>,
    ) -> Result<(), RegoRoutingError> {
        if !(1..=255).contains(&hop_limit) {
            return Err(RegoRoutingError::InvalidConfig(
                "hop_limit must be between 1 and 255".to_string(),
            ));
        }
        if !(192..=255).contains(&treb_block_type) {
            return Err(RegoRoutingError::InvalidConfig(
                "treb_block_type must reside in IANA experimental range 192..=255".to_string(),
            ));
        }

        let policy_dir = {
            let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
            guard.config.policy_dir.clone()
        };

        let base = PolicySources::from_dir_or_default(policy_dir.as_deref())?;
        let sources = base.with_all_overrides(
            custom_ingress_rego.as_deref(),
            custom_egress_rego.as_deref(),
            custom_routing_rego.as_deref(),
        )?;
        let compiled = PolicySuite::compile(sources)?;

        let (reconcile_notify, rib_notify) = {
            let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
            guard.config.active_profile = active_profile;
            guard.config.hop_limit = hop_limit;
            guard.config.treb_block_type = treb_block_type;
            guard.config.custom_ingress_rego = custom_ingress_rego;
            guard.config.custom_egress_rego = custom_egress_rego;
            guard.config.custom_routing_rego = custom_routing_rego;
            guard.suite = compiled;
            guard.bump_policy_version()
        };
        reconcile_notify.notify_one();
        rib_notify.notify_one();
        Ok(())
    }

    /// Evaluates the Ingress Rego policy for an arriving BPv7 bundle.
    ///
    /// When `commit_state` is `true` (classifier stage), accepted bundle IDs are
    /// recorded in the bounded `seen_cache` and initial Spray-and-Wait quotas are
    /// registered in `spray_tracker`.
    pub fn evaluate_ingress_bundle<'a>(
        &self,
        bundle: &Bundle,
        reader: &'a dyn Reader<'a>,
        metadata: &BundleMetadata,
        commit_state: bool,
    ) -> Result<RegoDecision, RegoRoutingError> {
        let is_recovered = matches!(metadata.origin(), hardy_bpa::bundle::Origin::Recovered);
        let (suite, config, blacklist_sources, seen_for_eval, supported_aliases) = {
            let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
            let blacklist_sources: Vec<String> = guard
                .blacklist
                .iter()
                .filter(|b| b.enabled)
                .map(|b| b.eid_pattern.clone())
                .collect();
            let supported_aliases = effective_supported_aliases(
                &guard.config,
                &guard.cla_aliases,
                &guard.group_members,
            );
            let seen_for_eval = if is_recovered {
                Vec::new()
            } else {
                guard.seen_cache.snapshot()
            };
            (
                guard.suite.clone(),
                guard.config.clone(),
                blacklist_sources,
                seen_for_eval,
                supported_aliases,
            )
        };

        let canonical_id = canonical_bundle_key(bundle);
        let bundle_json = build_bundle_json(bundle, reader, metadata, config.treb_block_type, None);
        let input = serde_json::json!({
            "bundle": bundle_json,
            "node": {
                "local_eid": config.local_eid,
                "node_eids": config.node_eids,
                "callsign": config.callsign.as_deref().unwrap_or(""),
                "is_digipeater": config.is_digipeater,
                "supported_aliases": supported_aliases,
                "trapped_aliases": config.trapped_aliases,
                "hop_limit": config.hop_limit,
                "treb_block_type": config.treb_block_type,
                "record_treb": config.record_treb,
                "blacklist_sources": blacklist_sources,
                "seen_cache": seen_for_eval,
            },
            "is_recovered": is_recovered,
            "current_dtn_time_ms": DtnTime::now().millisecs(),
            "ingress": {
                "cla_type": "bpa",
            }
        });

        let decision = suite.evaluate_ingress(&input)?;

        let should_audit = commit_state || decision.action == "DROP";
        let mut persist_seen = false;
        let mut persist_quota: Option<u32> = None;
        let mut persist_prev_peer: Option<String> = None;
        let mut persist_audit: Option<DecisionAuditEntry> = None;
        let (max_seen, max_spray, max_audit) = if commit_state || should_audit {
            let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
            if commit_state && (decision.action == "ACCEPT" || decision.action == "DELIVER_LOCAL") {
                guard.seen_cache.insert(canonical_id.clone());
                persist_seen = true;
                if (!is_recovered || guard.spray_tracker.get(&canonical_id).is_none())
                    && let Some(quota) = extract_spray_quota(bundle, reader)
                {
                    guard.spray_tracker.set(canonical_id.clone(), quota);
                    persist_quota = Some(quota);
                }
                if let Some(prev) = &metadata.extensions.previous_node {
                    let prev_str = prev.to_string();
                    guard
                        .delivered_peers
                        .insert(canonical_id.clone(), prev_str.clone());
                    persist_prev_peer = Some(prev_str);
                }
            }
            if should_audit {
                persist_audit = Some(push_audit_locked(
                    &mut guard,
                    "ingress",
                    &canonical_id,
                    &bundle.primary.id.source.to_string(),
                    &bundle.primary.destination.to_string(),
                    None,
                    &decision.action,
                    &decision.reason,
                    decision.route_key.clone(),
                ));
            }
            (
                guard.config.max_seen_cache,
                guard.config.max_spray_tracker,
                guard.config.max_audit_entries,
            )
        } else {
            (0, 0, 0)
        };

        if (persist_seen
            || persist_quota.is_some()
            || persist_prev_peer.is_some()
            || persist_audit.is_some())
            && let Some(store) = self.current_working_store()
        {
            let now_ms = now_unix_ms();
            let expires_at_ms = compute_bundle_expiry_ms(bundle, Some(metadata), now_ms);
            if let Err(err) = store.persist_ingress_batch(
                &canonical_id,
                persist_seen,
                persist_quota,
                persist_prev_peer.as_deref(),
                persist_audit.as_ref(),
                expires_at_ms,
                now_ms,
                max_seen,
                max_spray,
                max_audit,
            ) {
                warn!(bundle_id = %canonical_id, "Failed to persist ingress working state batch: {err}");
            }
        }

        Ok(decision)
    }

    /// Reads the tracked remaining local Spray-and-Wait quota for `bundle`, if any.
    pub fn tracked_spray_quota(&self, bundle: &Bundle) -> Option<u32> {
        let key = canonical_bundle_key(bundle);
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        guard.spray_tracker.get(&key)
    }

    /// Returns `true` if `bundle` has already been delivered to `peer_eid`.
    pub fn is_peer_delivered(&self, bundle: &Bundle, peer_eid: &str) -> bool {
        let key = canonical_bundle_key(bundle);
        let target_norm = resolve_next_hop_eid(peer_eid);
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        guard.delivered_peers.peers.get(&key).is_some_and(|set| {
            set.iter().any(|p| {
                p == peer_eid || (target_norm.is_some() && resolve_next_hop_eid(p) == target_norm)
            })
        })
    }

    /// Returns `true` if `bundle` has already been tapped/delivered locally.
    pub fn is_delivered_local(&self, bundle: &Bundle) -> bool {
        let key = canonical_bundle_key(bundle);
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        guard.delivered_local.contains(&key)
    }

    /// Marks `bundle` as locally delivered in memory and persists the flag to SQLite.
    pub fn mark_delivered_local(&self, bundle: &Bundle, metadata: Option<&BundleMetadata>) {
        let key = canonical_bundle_key(bundle);
        let max_spray = {
            let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
            guard.delivered_local.insert(key.clone());
            guard.config.max_spray_tracker
        };
        if let Some(store) = self.current_working_store() {
            let now_ms = now_unix_ms();
            let expires_at_ms = compute_bundle_expiry_ms(bundle, metadata, now_ms);
            if let Err(err) = store.mark_delivered_local(&key, expires_at_ms, now_ms, max_spray) {
                warn!(bundle_id = %key, "Failed to persist delivered_local state: {err}");
            }
        }
    }

    /// Returns `true` if `eid` belongs to the local BPA node (admin EID or any local service).
    pub fn is_local_eid(&self, eid: &Eid) -> bool {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        if resolve_next_hop_eid(&guard.config.local_eid)
            .is_some_and(|local| same_node_eid(eid, &local))
        {
            return true;
        }
        guard
            .config
            .node_eids
            .iter()
            .any(|raw| resolve_next_hop_eid(raw).is_some_and(|local| same_node_eid(eid, &local)))
    }

    /// Returns `true` if `peer_eid` matches any enabled source blacklist pattern.
    pub fn is_peer_blacklisted(&self, peer_eid: &str) -> bool {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        guard
            .enabled_blacklist_sources()
            .iter()
            .any(|pattern| wildcard_match(pattern, peer_eid))
    }

    /// Resolves a forwarding action directly from the persisted `REGO_BUNDLE_DECISION` slot
    /// when `DefaultRib` has no route (e.g. parked APRS bundles after restart when
    /// `RegoRoutingAgent`'s ephemeral `Via` map was wiped).
    pub fn resolve_staged_rib_fallback(
        &self,
        bundle: &hardy_bpa::bundle::Bundle,
        connected_peers: &[(NodeId, u32)],
    ) -> Option<hardy_bpa::routing::DispatchAction> {
        let staged = bundle.metadata.slot(&crate::filter::REGO_BUNDLE_DECISION)?;
        let target_eid = staged
            .aprs_strict_next_hop
            .as_deref()
            .and_then(resolve_next_hop_eid)
            .or_else(|| {
                staged
                    .selected_route_key
                    .as_deref()
                    .and_then(resolve_next_hop_eid)
            })?;
        let target_node = NodeId::try_from(target_eid).ok()?;
        let canonical_target_eid = Eid::from(target_node.clone());
        let canonical_target_str = canonical_target_eid.to_string();

        if self.is_peer_blacklisted(&canonical_target_str) {
            return None;
        }
        if self.is_peer_delivered(&bundle.bpv7, &canonical_target_str) {
            return None;
        }
        if let Some(prev) = &bundle.metadata.extensions.previous_node
            && resolve_next_hop_eid(&prev.to_string()).as_ref() == Some(&canonical_target_eid)
        {
            return None;
        }
        if resolve_next_hop_eid(&bundle.bpv7.primary.id.source.to_string()).as_ref()
            == Some(&canonical_target_eid)
        {
            return None;
        }
        if staged
            .treb_visited_nodes
            .iter()
            .any(|visited| resolve_next_hop_eid(visited).as_ref() == Some(&canonical_target_eid))
        {
            return None;
        }

        let (_, peer) = connected_peers.iter().find(|(n, _)| *n == target_node)?;
        let retain = staged.selected_route_action.as_deref() == Some("FORWARD_REPLICATE");
        Some(hardy_bpa::routing::DispatchAction::Forward {
            peer: *peer,
            next_hop: canonical_target_eid,
            retain,
        })
    }

    /// Seeds or updates the local Spray-and-Wait quota tracker for `bundle`.
    pub fn set_tracked_spray_quota(&self, bundle: &Bundle, quota: u32) {
        let key = canonical_bundle_key(bundle);
        let max_spray = {
            let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
            guard.spray_tracker.set(key.clone(), quota);
            guard.config.max_spray_tracker
        };
        if let Some(store) = self.current_working_store() {
            let now_ms = now_unix_ms();
            let expires_at_ms = compute_bundle_expiry_ms(bundle, None, now_ms);
            if let Err(err) =
                store.upsert_spray_quota(&key, quota, expires_at_ms, now_ms, max_spray)
            {
                warn!(bundle_id = %key, "Failed to persist Spray quota update: {err}");
            }
        }
    }

    /// Evaluates the Egress Rego policy before transmission toward `next_hop`.
    pub fn evaluate_egress_bundle<'a>(
        &self,
        bundle: &Bundle,
        reader: &'a dyn Reader<'a>,
        metadata: &BundleMetadata,
        next_hop: &Eid,
    ) -> Result<RegoDecision, RegoRoutingError> {
        let canonical_id = canonical_bundle_key(bundle);
        let next_hop_str = next_hop.to_string();
        let next_hop_norm = resolve_next_hop_eid(&next_hop_str);
        let (suite, config, tracked_quota, supported_aliases, contact_cla_type) = {
            let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
            let supported_aliases = effective_supported_aliases(
                &guard.config,
                &guard.cla_aliases,
                &guard.group_members,
            );
            let mut matched_types: BTreeSet<&str> = BTreeSet::new();
            for peer in guard.peers.values().flatten() {
                if !peer.cla_type.is_empty()
                    && (peer.peer_eid == next_hop_str
                        || (next_hop_norm.is_some()
                            && resolve_next_hop_eid(&peer.peer_eid) == next_hop_norm))
                {
                    matched_types.insert(peer.cla_type.as_str());
                }
            }
            let contact_cla_type = if matched_types.len() == 1 {
                matched_types
                    .into_iter()
                    .next()
                    .unwrap_or("bpa")
                    .to_string()
            } else {
                "bpa".to_string()
            };
            (
                guard.suite.clone(),
                guard.config.clone(),
                guard.spray_tracker.get(&canonical_id),
                supported_aliases,
                contact_cla_type,
            )
        };

        let bundle_json = build_bundle_json(
            bundle,
            reader,
            metadata,
            config.treb_block_type,
            tracked_quota,
        );
        let input = serde_json::json!({
            "bundle": bundle_json,
            "node": {
                "local_eid": config.local_eid,
                "node_eids": config.node_eids,
                "callsign": config.callsign.as_deref().unwrap_or(""),
                "is_digipeater": config.is_digipeater,
                "supported_aliases": supported_aliases,
                "trapped_aliases": config.trapped_aliases,
                "hop_limit": config.hop_limit,
                "treb_block_type": config.treb_block_type,
                "record_treb": config.record_treb,
                "blacklist_sources": Vec::<String>::new(),
                "seen_cache": Vec::<String>::new(),
            },
            "current_dtn_time_ms": DtnTime::now().millisecs(),
            "heard": self.heard_json(),
            "contact": {
                "peer_eid": next_hop_str,
                "cla_type": contact_cla_type,
                "is_broadcast": false,
                "held_bundle_ids": Vec::<String>::new(),
            }
        });

        let decision = suite.evaluate_egress(&input)?;

        let mut persist_peer: Option<String> = None;
        let mut persist_quota: Option<u32> = None;
        let is_retained_mode = metadata
            .slot(&crate::filter::REGO_BUNDLE_DECISION)
            .is_some_and(|s| {
                s.aprs_active_alias.is_some()
                    || s.spray_quota.is_some()
                    || s.selected_route_action.as_deref() == Some("FORWARD_REPLICATE")
            });
        let (max_spray, max_audit, audit_entry, rib_notify) = {
            let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
            let mut newly_delivered = false;
            if !matches!(decision.action.as_str(), "DROP" | "SKIP") {
                let peer_str = next_hop.to_string();
                newly_delivered = guard
                    .delivered_peers
                    .insert(canonical_id.clone(), peer_str.clone());
                persist_peer = Some(peer_str);
            }
            for m in &decision.mutations {
                if m.operation == "MUTATE_SPRAY_QUOTA"
                    && let Some(local_q) = m.local_quota
                {
                    guard.spray_tracker.set(canonical_id.clone(), local_q);
                    persist_quota = Some(local_q);
                }
            }
            let rib_notify = if (newly_delivered && is_retained_mode) || persist_quota.is_some() {
                guard.pending_retained_wake.insert(canonical_id.clone());
                Some(guard.bump_policy_version().1)
            } else {
                None
            };
            let entry = push_audit_locked(
                &mut guard,
                "egress",
                &canonical_id,
                &bundle.primary.id.source.to_string(),
                &bundle.primary.destination.to_string(),
                Some(next_hop.to_string()),
                &decision.action,
                &decision.reason,
                None,
            );
            (
                guard.config.max_spray_tracker,
                guard.config.max_audit_entries,
                entry,
                rib_notify,
            )
        };
        if let Some(notify) = rib_notify {
            notify.notify_one();
        }

        if let Some(store) = self.current_working_store() {
            let now_ms = now_unix_ms();
            let expires_at_ms = compute_bundle_expiry_ms(bundle, Some(metadata), now_ms);
            if let Err(err) = store.persist_egress_batch(
                &canonical_id,
                persist_peer.as_deref(),
                persist_quota,
                &audit_entry,
                expires_at_ms,
                now_ms,
                max_spray,
                max_audit,
            ) {
                warn!(bundle_id = %canonical_id, "Failed to persist egress working state batch: {err}");
            }
        }

        Ok(decision)
    }

    /// Returns recent Rego policy evaluation records ordered newest first.
    pub fn decision_log(&self) -> Vec<DecisionAuditEntry> {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        guard.decision_log.iter().cloned().collect()
    }

    /// Clears the in-memory and persisted decision audit ring buffer.
    pub fn clear_decision_log(&self) {
        {
            let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
            guard.decision_log.clear();
        }
        if let Some(store) = self.current_working_store()
            && let Err(err) = store.clear_decision_log()
        {
            warn!("Failed to clear persisted decision audit log: {err}");
        }
    }
}

impl dtnpm_core::cla_observer::PeerObserver for RegoRoutingEngine {
    fn on_cla_registered(&self, cla_name: &str, cla_type: &str, aliases: &[String]) {
        self.register_cla_aliases(cla_name, cla_type, aliases);
    }

    fn on_peer_up(&self, cla_name: &str, cla_type: &str, addr: &ClaAddress, node_ids: &[NodeId]) {
        let peer_eids: Vec<String> = node_ids
            .iter()
            .map(|nid| Eid::from(nid.clone()).to_string())
            .collect();
        self.upsert_peers(cla_name, cla_type, &addr.to_string(), peer_eids);
    }

    fn on_peer_down(&self, cla_name: &str, addr: &ClaAddress) {
        self.remove_peers(cla_name, &addr.to_string());
    }

    fn on_transfer_completed(&self, bundle_id: &hardy_bpv7::bundle::Id) {
        let key = canonical_bundle_id_key(bundle_id);
        let rib_notify = {
            let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
            if guard.pending_retained_wake.remove(&key) {
                Some(guard.bump_policy_version().1)
            } else {
                None
            }
        };
        if let Some(notify) = rib_notify {
            notify.notify_one();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn push_audit_locked(
    state: &mut RegoRoutingState,
    phase: &str,
    bundle_id: &str,
    source: &str,
    destination: &str,
    peer_eid: Option<String>,
    action: &str,
    reason: &str,
    route_key: Option<String>,
) -> DecisionAuditEntry {
    let cap = state.config.max_audit_entries.max(10);
    while state.decision_log.len() >= cap {
        state.decision_log.pop_back();
    }
    let id = state.next_audit_id;
    state.next_audit_id = state.next_audit_id.saturating_add(1);
    let entry = DecisionAuditEntry {
        id,
        timestamp: OffsetDateTime::now_utc().unix_timestamp(),
        phase: phase.to_string(),
        bundle_id: bundle_id.to_string(),
        source: source.to_string(),
        destination: destination.to_string(),
        peer_eid,
        action: action.to_string(),
        reason: reason.to_string(),
        route_key,
    };
    state.decision_log.push_front(entry.clone());
    entry
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Builds canonical deduplication identifier `<source>@<time>#<seq>` from a [`hardy_bpv7::bundle::Id`].
pub fn canonical_bundle_id_key(id: &hardy_bpv7::bundle::Id) -> String {
    let time_ms = id.timestamp.creation_time().map_or(0, |t| t.millisecs());
    let seq = id.timestamp.sequence_number();
    format!("{}@{time_ms}#{seq}", id.source)
}

/// Builds canonical deduplication identifier `<source>@<time>#<seq>`.
pub fn canonical_bundle_key(bundle: &Bundle) -> String {
    canonical_bundle_id_key(&bundle.primary.id)
}

fn read_block_bytes<'a>(reader: &'a dyn Reader<'a>, block_num: u64) -> Option<Vec<u8>> {
    let (_, avail) = reader.block(block_num)?;
    let payload = avail.available()?;
    Some(payload.as_ref().to_vec())
}

pub(crate) fn extract_spray_quota<'a>(bundle: &Bundle, reader: &'a dyn Reader<'a>) -> Option<u32> {
    let mut block_nums: BTreeSet<u64> = bundle.blocks.keys().copied().collect();
    block_nums.remove(&0);
    block_nums.remove(&1);

    for bn in block_nums {
        let Some(blk) = bundle.blocks.get(&bn) else {
            continue;
        };
        let btype = u64::from(blk.block_type);
        if btype == BLOCK_TYPE_MESH_ROUTING
            && let Some(bytes) = read_block_bytes(reader, bn)
            && let Ok(mesh) = MeshRoutingData::decode_cbor(&bytes)
            && let Some(rep) = mesh.replication_control
        {
            return Some(rep.quota);
        }
        if btype == BLOCK_TYPE_SPRAY_PERMIT
            && let Some(bytes) = read_block_bytes(reader, bn)
            && let Ok(q) = decode_spray_permit(&bytes)
        {
            return Some(q);
        }
    }
    None
}

pub(crate) fn extract_aprs_active_alias<'a>(
    bundle: &Bundle,
    reader: &'a dyn Reader<'a>,
    effective_hop_index: Option<usize>,
) -> Option<String> {
    let mut block_nums: BTreeSet<u64> = bundle.blocks.keys().copied().collect();
    block_nums.remove(&0);
    block_nums.remove(&1);

    for bn in block_nums {
        let Some(blk) = bundle.blocks.get(&bn) else {
            continue;
        };
        if u64::from(blk.block_type) == BLOCK_TYPE_MESH_ROUTING
            && let Some(bytes) = read_block_bytes(reader, bn)
            && let Ok(mesh) = MeshRoutingData::decode_cbor(&bytes)
            && let Some(traj) = mesh.trajectory_control
            && let Some(crate::blocks::PathElement::Alias(alias)) = traj
                .path_elements
                .get(effective_hop_index.unwrap_or(traj.active_hop_index as usize))
            && !alias.completed
            && alias.remaining_count > 0
        {
            return Some(alias.scope_name.to_ascii_uppercase());
        }
    }
    None
}

pub(crate) fn has_aprs_trajectory<'a>(bundle: &Bundle, reader: &'a dyn Reader<'a>) -> bool {
    let mut block_nums: BTreeSet<u64> = bundle.blocks.keys().copied().collect();
    block_nums.remove(&0);
    block_nums.remove(&1);

    for bn in block_nums {
        let Some(blk) = bundle.blocks.get(&bn) else {
            continue;
        };
        if u64::from(blk.block_type) == BLOCK_TYPE_MESH_ROUTING
            && let Some(bytes) = read_block_bytes(reader, bn)
            && let Ok(mesh) = MeshRoutingData::decode_cbor(&bytes)
            && mesh.trajectory_control.is_some()
        {
            return true;
        }
    }
    false
}

pub(crate) fn extract_treb_visited_nodes<'a>(
    bundle: &Bundle,
    reader: &'a dyn Reader<'a>,
    treb_block_type: u64,
) -> Vec<String> {
    let mut block_nums: BTreeSet<u64> = bundle.blocks.keys().copied().collect();
    block_nums.remove(&0);
    block_nums.remove(&1);

    for bn in block_nums {
        let Some(blk) = bundle.blocks.get(&bn) else {
            continue;
        };
        if u64::from(blk.block_type) == treb_block_type
            && let Some(bytes) = read_block_bytes(reader, bn)
            && let Ok(treb) = TrebData::decode_cbor(&bytes)
        {
            return treb.hops.into_iter().map(|h| h.node_eid).collect();
        }
    }
    Vec::new()
}

/// Converts a live Hardy [`Bundle`], its readable extension blocks, and [`BundleMetadata`]
/// into the structured `input.bundle` JSON document expected by OPA/Rego policies.
pub fn build_bundle_json<'a>(
    bundle: &Bundle,
    reader: &'a dyn Reader<'a>,
    metadata: &BundleMetadata,
    treb_block_type: u64,
    tracked_spray_quota: Option<u32>,
) -> serde_json::Value {
    let creation_time = bundle
        .primary
        .id
        .timestamp
        .creation_time()
        .map_or(0, |t| t.millisecs());
    let sequence_number = bundle.primary.id.timestamp.sequence_number();
    let lifetime_ms = u64::try_from(bundle.primary.lifetime.as_millis()).unwrap_or(u64::MAX);

    let block_nums: BTreeSet<u64> = bundle.blocks.keys().copied().collect();
    let mut extension_blocks = Vec::new();

    for bn in block_nums {
        let Some(blk) = bundle.blocks.get(&bn) else {
            continue;
        };
        if matches!(blk.block_type, block::Type::Primary | block::Type::Payload) {
            continue;
        }
        let btype = u64::from(blk.block_type);
        match btype {
            BLOCK_TYPE_PREVIOUS_NODE => {
                let prev = reader
                    .extract::<Eid>(bn)
                    .ok()
                    .flatten()
                    .map(|e| e.to_string())
                    .or_else(|| {
                        metadata
                            .extensions
                            .previous_node
                            .as_ref()
                            .map(ToString::to_string)
                    });
                if let Some(eid_str) = prev {
                    extension_blocks.push(serde_json::json!({
                        "block_type": BLOCK_TYPE_PREVIOUS_NODE,
                        "block_number": bn,
                        "previous_node_eid": eid_str,
                    }));
                }
            }
            BLOCK_TYPE_BUNDLE_AGE => {
                let age_ms = reader
                    .extract::<BundleAge>(bn)
                    .ok()
                    .flatten()
                    .map(u64::from)
                    .or_else(|| {
                        metadata
                            .extensions
                            .age
                            .and_then(|d| u64::try_from(d.as_millis()).ok())
                    })
                    .unwrap_or(0);
                extension_blocks.push(serde_json::json!({
                    "block_type": BLOCK_TYPE_BUNDLE_AGE,
                    "block_number": bn,
                    "age_ms": age_ms,
                }));
            }
            BLOCK_TYPE_HOP_COUNT => {
                let hop = reader
                    .extract::<HopInfo>(bn)
                    .ok()
                    .flatten()
                    .or(metadata.extensions.hop_count);
                if let Some(h) = hop {
                    extension_blocks.push(serde_json::json!({
                        "block_type": BLOCK_TYPE_HOP_COUNT,
                        "block_number": bn,
                        "hop_limit": h.limit.get(),
                        "hop_count": h.count,
                    }));
                }
            }
            BLOCK_TYPE_SPRAY_PERMIT => {
                if let Some(bytes) = read_block_bytes(reader, bn) {
                    match decode_spray_permit(&bytes) {
                        Ok(wire_quota) => {
                            let effective_quota = tracked_spray_quota.unwrap_or(wire_quota);
                            extension_blocks.push(serde_json::json!({
                                "block_type": BLOCK_TYPE_SPRAY_PERMIT,
                                "block_number": bn,
                                "payload": { "quota": effective_quota, "wire_quota": wire_quota },
                            }));
                        }
                        Err(e) => {
                            warn!("Failed to decode Spray Permit block {bn}: {e}");
                        }
                    }
                }
            }
            BLOCK_TYPE_MESH_ROUTING => {
                if let Some(bytes) = read_block_bytes(reader, bn) {
                    match MeshRoutingData::decode_cbor(&bytes) {
                        Ok(mut data) => {
                            if let (Some(tracked), Some(rep)) =
                                (tracked_spray_quota, data.replication_control.as_mut())
                            {
                                rep.quota = tracked;
                            }
                            extension_blocks.push(serde_json::json!({
                                "block_type": BLOCK_TYPE_MESH_ROUTING,
                                "block_number": bn,
                                "payload": data,
                            }));
                        }
                        Err(e) => {
                            warn!("Failed to decode Mesh Routing block {bn}: {e}");
                        }
                    }
                }
            }
            t if t == treb_block_type => {
                if let Some(bytes) = read_block_bytes(reader, bn) {
                    match TrebData::decode_cbor(&bytes) {
                        Ok(treb) => {
                            extension_blocks.push(serde_json::json!({
                                "block_type": t,
                                "block_number": bn,
                                "payload": treb,
                            }));
                        }
                        Err(e) => {
                            warn!("Failed to decode TREB block {bn} (type {t}): {e}");
                        }
                    }
                }
            }
            other_type => {
                if let Some(bytes) = read_block_bytes(reader, bn) {
                    let payload = match decode_cbor_to_json(&bytes) {
                        Ok(val) => val,
                        Err(_) => serde_json::json!({ "raw_len": bytes.len() }),
                    };
                    extension_blocks.push(serde_json::json!({
                        "block_type": other_type,
                        "block_number": bn,
                        "payload": payload,
                    }));
                }
            }
        }
    }

    let payload_len = bundle
        .blocks
        .get(&1)
        .map(|b| b.data.end.saturating_sub(b.data.start))
        .unwrap_or(0);

    serde_json::json!({
        "primary": {
            "source": bundle.primary.id.source.to_string(),
            "destination": bundle.primary.destination.to_string(),
            "report_to": bundle.primary.report_to.to_string(),
            "creation_timestamp": {
                "time": creation_time,
                "sequence_number": sequence_number,
            },
            "lifetime": lifetime_ms,
            "processing_flags": {
                "delete_report_requested": bundle.primary.flags.delete_report_requested,
                "is_fragment": bundle.primary.flags.is_fragment,
                "is_admin_record": bundle.primary.flags.is_admin_record,
            },
        },
        "payload_len": payload_len,
        "extension_blocks": extension_blocks,
    })
}

fn canonical_cla_aliases_with_aprs(cla_type: &str, configured: &[String]) -> Vec<String> {
    let mut set: BTreeSet<String> =
        dtnpm_core::config::cla::canonical_cla_aliases(cla_type, configured)
            .into_iter()
            .collect();
    if matches!(
        cla_type.trim().to_ascii_lowercase().as_str(),
        "aprs-kiss" | "aprs"
    ) {
        set.insert("APRS".to_string());
    }
    set.into_iter().collect()
}

fn effective_supported_aliases(
    config: &RegoRoutingConfig,
    cla_aliases: &HashMap<String, Vec<String>>,
    group_members: &HashMap<String, Vec<String>>,
) -> Vec<String> {
    let mut set = BTreeSet::new();
    for raw in &config.supported_aliases {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            set.insert(trimmed.to_ascii_uppercase());
        }
    }
    for aliases in cla_aliases.values() {
        for raw in aliases {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                set.insert(trimmed.to_ascii_uppercase());
            }
        }
    }
    for group_name in group_members.keys() {
        let trimmed = group_name.trim();
        if !trimmed.is_empty() {
            set.insert(trimmed.to_ascii_uppercase());
        }
    }
    set.into_iter().collect()
}

fn build_routing_node_json(
    config: &RegoRoutingConfig,
    blacklist_sources: &[String],
    supported_aliases: &[String],
    group_members: &HashMap<String, Vec<String>>,
) -> serde_json::Value {
    serde_json::json!({
        "local_eid": config.local_eid,
        "node_eids": config.node_eids,
        "callsign": config.callsign.as_deref().unwrap_or(""),
        "is_digipeater": config.is_digipeater,
        "supported_aliases": supported_aliases,
        "trapped_aliases": config.trapped_aliases,
        "group_members": group_members,
        "hop_limit": config.hop_limit,
        "treb_block_type": config.treb_block_type,
        "record_treb": config.record_treb,
        "blacklist_sources": blacklist_sources,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_cla_aliases_includes_all_builtin_transport_tags() {
        let engine = RegoRoutingEngine::new(RegoRoutingConfig::default()).unwrap();
        let reserved = engine.reserved_cla_aliases();
        for builtin in ["TCPCL", "LTP", "HQFBP", "MERCURY", "FILE"] {
            assert!(
                reserved.contains(&builtin.to_string()),
                "reserved_cla_aliases missing built-in tag '{builtin}': {reserved:?}"
            );
        }
    }

    #[test]
    fn input_heard_is_exposed_to_routing_and_egress_rego() {
        use dtnpm_core::heard_store::{HeardObservation, HeardSource, HeardStore};
        use hardy_bpv7::builder::Builder;

        let mut cfg = RegoRoutingConfig::default();
        cfg.custom_routing_rego = Some(
            r#"package dtn.routing
import rego.v1

default routes := []

decide := {"action": "FORWARD", "next_hop": "dtn://statb/"} if {
    some h in input.heard
    h.callsign == "STATB"
    h.snr_db > 5
    h.age_sec < 600
} else := {"action": "FALLBACK"}
"#
            .to_string(),
        );
        cfg.custom_egress_rego = Some(
            r#"package dtn.egress
import rego.v1

decision := {"action": "SKIP", "reason": "unverified_rf"} if {
    some h in input.heard
    h.callsign == "STATB"
    not h.verified
} else := {"action": "CONTINUE", "reason": "ok"}
"#
            .to_string(),
        );

        let engine = RegoRoutingEngine::new(cfg).unwrap();
        let store = Arc::new(HeardStore::open_in_memory(32, 3600).unwrap());
        let mut obs = HeardObservation::new("STATB", "merc_hf", "mercury-arq", HeardSource::Beacon);
        obs.snr_db = Some(8.5);
        obs.verified = false;
        store.record(obs).unwrap();
        engine.set_heard_store(store);

        let (bpv7_bundle, raw_bytes) = Builder::new(
            "dtn://stata/app".parse().unwrap(),
            "dtn://statc/app".parse().unwrap(),
        )
        .with_payload(std::borrow::Cow::Borrowed(b"ping"))
        .build(hardy_bpv7::creation_timestamp::CreationTimestamp::now())
        .unwrap();
        let metadata = hardy_bpa::bundle::BundleMetadata::originated();
        let bpa_bundle = hardy_bpa::bundle::Bundle {
            bpv7: bpv7_bundle,
            metadata: metadata.clone(),
            status: hardy_bpa::bundle::BundleStatus::Waiting,
        };

        let rib_dec = engine
            .evaluate_rib_decide(&bpa_bundle, &[("dtn://statb/".parse().unwrap(), 1)])
            .unwrap()
            .expect("custom decide");
        assert_eq!(rib_dec.action, "FORWARD");
        assert_eq!(rib_dec.next_hop.as_deref(), Some("dtn://statb/"));

        let next_hop: Eid = "dtn://statb/".parse().unwrap();
        let reader = hardy_bpv7::reader::PlainReader {
            blocks: &bpa_bundle.bpv7.blocks,
            source_data: &raw_bytes,
        };
        let egress_dec = engine
            .evaluate_egress_bundle(&bpa_bundle.bpv7, &reader, &metadata, &next_hop)
            .unwrap();
        assert_eq!(egress_dec.action, "SKIP");
        assert_eq!(egress_dec.reason, "unverified_rf");
    }

    #[test]
    fn test_input_heard_in_routing_table_with_mode() {
        use dtnpm_core::heard_store::{HeardObservation, HeardSource, HeardStore};
        let mut cfg = RegoRoutingConfig::default();
        cfg.custom_routing_rego = Some(
            r#"package dtn.routing
import rego.v1

routes contains r if {
    some h in input.heard
    h.mode == "DATAC16"
    r := {"pattern": "dtn://beacon/**", "action": "via", "next_hop": sprintf("dtn://%s/", [lower(h.callsign)]), "priority": 10}
}
"#
            .to_string(),
        );
        let engine = RegoRoutingEngine::new(cfg).unwrap();
        let store = Arc::new(HeardStore::open_in_memory(32, 3600).unwrap());
        let mut obs = HeardObservation::new("K6ORJ", "merc_hf", "mercury-arq", HeardSource::Beacon);
        obs.mode = Some("DATAC16".to_string());
        store.record(obs).unwrap();
        engine.set_heard_store(store);

        let routes = engine.evaluate_routing_table().unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].next_hop.as_deref(), Some("dtn://k6orj/"));
    }
}

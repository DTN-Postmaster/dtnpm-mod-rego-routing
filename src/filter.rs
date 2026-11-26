//! Hardy BPA [`FilterPack`] adapters executing OPA/Rego policies at Ingress
//! (`Verifier` + `Classifier`) and Egress (`Rewriter`).

use std::sync::Arc;

use hardy_bpa::filter::{
    Boundary, Classifier, ClassifyContext, RewriteContext, Rewriter, Verdict, Verifier,
    VerifyContext, pack::FilterPack, slots::MetadataDelta,
};
use hardy_bpa::routing::RouteAction;
use hardy_bpv7::{block, crc, status_report::ReasonCode};
use tracing::{debug, warn};

use crate::blocks::{
    BLOCK_TYPE_MESH_ROUTING, BLOCK_TYPE_SPRAY_PERMIT, MeshRoutingData, PathElement, PolicyMutation,
    StagedBundleDecision, TrebData, TrebHopEntry, encode_spray_permit,
};
use crate::engine::{
    RegoRoutingEngine, extract_aprs_active_alias, extract_spray_quota, extract_treb_visited_nodes,
    has_aprs_trajectory, resolve_next_hop_eid,
};
use crate::policy::RegoDecision;

hardy_bpa::slot!(pub static REGO_BUNDLE_DECISION: StagedBundleDecision);

/// Ingress verifier enforcing fail-closed Rego drops (blacklist, Hop Count Type 10,
/// expired lifetime, storm prevention / duplicate & APRS loop guard).
#[derive(Clone)]
pub struct RegoIngressVerifier {
    engine: Arc<RegoRoutingEngine>,
}

impl RegoIngressVerifier {
    pub fn new(engine: Arc<RegoRoutingEngine>) -> Self {
        Self { engine }
    }
}

impl Verifier for RegoIngressVerifier {
    fn verify(&self, ctx: &VerifyContext<'_>) -> Verdict {
        match self
            .engine
            .evaluate_ingress_bundle(ctx.bundle(), ctx.reader(), ctx.metadata(), false)
        {
            Ok(decision) => decision_to_drop_verdict(&decision).unwrap_or(Verdict::Continue(())),
            Err(err) => {
                warn!("Rego ingress verifier error (fail-closed drop): {err}");
                Verdict::Drop(None)
            }
        }
    }
}

/// Ingress classifier committing deduplication state, Spray-and-Wait tracking,
/// staged extension mutations, and dynamic `route_key` overrides into Hardy slots.
#[derive(Clone)]
pub struct RegoIngressClassifier {
    engine: Arc<RegoRoutingEngine>,
}

impl RegoIngressClassifier {
    pub fn new(engine: Arc<RegoRoutingEngine>) -> Self {
        Self { engine }
    }
}

impl Classifier for RegoIngressClassifier {
    fn classify(&self, ctx: &ClassifyContext<'_>) -> Verdict<MetadataDelta> {
        let decision = match self.engine.evaluate_ingress_bundle(
            ctx.bundle(),
            ctx.reader(),
            ctx.metadata(),
            true,
        ) {
            Ok(d) => d,
            Err(err) => {
                warn!("Rego ingress classifier error (fail-closed drop): {err}");
                return Verdict::Drop(None);
            }
        };

        if let Some(Verdict::Drop(reason)) = decision_to_drop_verdict::<MetadataDelta>(&decision) {
            return Verdict::Drop(reason);
        }

        let aprs_strict_next_hop = decision
            .aprs_strict_next_hop
            .as_deref()
            .and_then(resolve_next_hop_eid)
            .map(|e| e.to_string());
        let strict_next_hop_idx = decision
            .mutations
            .iter()
            .filter(|m| m.operation == "MUTATE_APRS_STRICT")
            .filter_map(|m| {
                m.value
                    .as_ref()
                    .and_then(|v| v.get("hop_index"))
                    .and_then(|v| v.as_u64())
                    .and_then(|u| usize::try_from(u).ok())
                    .map(|idx| idx.saturating_add(1))
            })
            .max();
        let aprs_active_alias = if aprs_strict_next_hop.is_none() {
            extract_aprs_active_alias(ctx.bundle(), ctx.reader(), strict_next_hop_idx)
        } else {
            None
        };
        let treb_block_type = self.engine.config().treb_block_type;
        let has_aprs = has_aprs_trajectory(ctx.bundle(), ctx.reader());
        let spray_quota = extract_spray_quota(ctx.bundle(), ctx.reader());
        let treb_visited_nodes =
            extract_treb_visited_nodes(ctx.bundle(), ctx.reader(), treb_block_type);

        let staged = StagedBundleDecision {
            policy_action: decision.action.clone(),
            reason: Some(decision.reason.clone()),
            reason_code: decision.reason_code,
            generate_status_report: decision.generate_status_report,
            ingress_mutations: decision.mutations.clone(),
            selected_route_key: decision.route_key.clone(),
            selected_route_action: decision.route_action.clone(),
            has_aprs_trajectory: has_aprs,
            aprs_strict_next_hop,
            aprs_active_alias,
            treb_visited_nodes,
            spray_quota,
            spray_mode: None,
        };

        let mut delta = MetadataDelta::default();
        delta.set(&REGO_BUNDLE_DECISION, &staged);

        if decision.action == "ACCEPT"
            && !self.engine.is_local_eid(&ctx.bundle().primary.destination)
            && let Some(rk) = &decision.route_key
        {
            match resolve_next_hop_eid(rk) {
                Some(next_hop_eid) if self.engine.is_local_eid(&next_hop_eid) => {
                    debug!(
                        route_key = %rk,
                        "Ignoring local route_key override so DefaultRib delivers to destination service"
                    );
                }
                Some(next_hop_eid) => {
                    delta.route_key = Some(next_hop_eid.clone());
                    let action = match decision.route_action.as_deref() {
                        Some("FORWARD_REPLICATE") => {
                            RouteAction::ForwardReplicate(next_hop_eid.clone())
                        }
                        _ => RouteAction::Via(next_hop_eid.clone()),
                    };
                    self.engine.request_dynamic_action(next_hop_eid, action);
                }
                None => {
                    debug!("Ignoring unresolvable route_key '{rk}'");
                }
            }
        }

        Verdict::Continue(delta)
    }
}

/// Egress rewriter executing Rego egress rules (Spray-and-Wait quota splitting,
/// APRS future path consumption, and TREB past path hop recording).
#[derive(Clone)]
pub struct RegoEgressRewriter {
    engine: Arc<RegoRoutingEngine>,
}

impl RegoEgressRewriter {
    pub fn new(engine: Arc<RegoRoutingEngine>) -> Self {
        Self { engine }
    }
}

impl Rewriter for RegoEgressRewriter {
    fn rewrite(&self, ctx: &mut RewriteContext<'_>) {
        let Boundary::Egress { next_hop } = ctx.boundary() else {
            return;
        };
        let next_hop_eid = next_hop.clone();

        let staged = ctx.metadata().slot(&REGO_BUNDLE_DECISION);
        let egress_decision = match self.engine.evaluate_egress_bundle(
            ctx.bundle(),
            ctx.reader(),
            ctx.metadata(),
            &next_hop_eid,
        ) {
            Ok(d) => d,
            Err(err) => {
                warn!("Rego egress rewriter evaluation failed: {err}");
                return;
            }
        };

        if matches!(egress_decision.action.as_str(), "DROP" | "SKIP") {
            warn!(
                action = %egress_decision.action,
                next_hop = %next_hop_eid,
                reason = %egress_decision.reason,
                "Rego egress policy returned DROP/SKIP; suppressing staged mutations (Hardy Rewriter cannot suppress forwarding)"
            );
            return;
        }

        let staged_has_active_alias = staged
            .as_ref()
            .and_then(|s| s.aprs_active_alias.as_ref())
            .is_some();
        let mut all_mutations = staged.map(|s| s.ingress_mutations).unwrap_or_default();
        all_mutations.extend(egress_decision.mutations);

        if staged_has_active_alias
            && egress_decision.action != "FORWARD_DIRECT"
            && !all_mutations.iter().any(|m| {
                matches!(
                    m.operation.as_str(),
                    "MUTATE_APRS_ALIAS" | "MUTATE_APRS_STRICT"
                )
            })
        {
            let cfg = self.engine.config();
            let actor_id = cfg
                .callsign
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .unwrap_or(cfg.local_eid);
            all_mutations.push(PolicyMutation {
                block_type: BLOCK_TYPE_MESH_ROUTING,
                operation: "MUTATE_APRS_ALIAS".to_string(),
                field: Some("trajectory_control".to_string()),
                value: Some(serde_json::Value::String(actor_id)),
                local_quota: None,
                local_phase: None,
                transmitted_quota: None,
                transmitted_phase: None,
            });
        }

        if all_mutations.is_empty() {
            return;
        }

        let treb_block_type = self.engine.config().treb_block_type;
        let mut treb_entries: Vec<TrebHopEntry> = Vec::new();
        let mut mesh_mutations: Vec<&PolicyMutation> = Vec::new();
        for mutation in &all_mutations {
            match mutation.operation.as_str() {
                "APPEND_TREB_HOP" | "APPEND_TREB_DEPARTURE" => {
                    if let Some(val) = &mutation.value
                        && let Ok(entry) = serde_json::from_value::<TrebHopEntry>(val.clone())
                    {
                        treb_entries.push(entry);
                    }
                }
                "MUTATE_SPRAY_QUOTA" | "MUTATE_APRS_ALIAS" | "MUTATE_APRS_STRICT" => {
                    mesh_mutations.push(mutation);
                }
                _ => {
                    apply_mutation(ctx, mutation);
                }
            }
        }
        if !mesh_mutations.is_empty() {
            apply_mesh_mutations(ctx, &mesh_mutations);
        }
        if !treb_entries.is_empty() {
            apply_treb_entries(ctx, treb_block_type, treb_entries);
        }
    }
}

/// Constructs Hardy's unified [`FilterPack`] wiring the Rego Classifier
/// and Egress Rewriter into Hardy's BPA pipeline.
///
/// `RegoIngressClassifier` enforces fail-closed `Verdict::Drop` decisions and
/// commits deduplication/routing state in a single pass, avoiding duplicate
/// Rego evaluation per bundle.
pub fn build_filter_pack(engine: Arc<RegoRoutingEngine>) -> FilterPack {
    let mut pack = FilterPack::new("dtnpm-rego-routing");
    pack.ingress_classifier(
        "rego-ingress-classifier",
        RegoIngressClassifier::new(engine.clone()),
    )
    .originate_classifier(
        "rego-originate-classifier",
        RegoIngressClassifier::new(engine.clone()),
    )
    .egress_rewriter("rego-egress-rewriter", RegoEgressRewriter::new(engine));
    pack
}

fn decision_to_drop_verdict<T>(decision: &RegoDecision) -> Option<Verdict<T>> {
    if decision.action != "DROP" {
        return None;
    }
    if !decision.generate_status_report {
        return Some(Verdict::Drop(None));
    }
    let reason = decision
        .reason_code
        .and_then(|c| ReasonCode::try_from(c).ok())
        .or(Some(ReasonCode::NoAdditionalInformation));
    Some(Verdict::Drop(reason))
}

fn find_block_by_type(ctx: &RewriteContext<'_>, target_type: u64) -> Option<(u64, Vec<u8>)> {
    let mut block_nums: Vec<u64> = ctx.bundle().blocks.keys().copied().collect();
    block_nums.sort_unstable();
    for bn in block_nums {
        let Some(blk) = ctx.bundle().blocks.get(&bn) else {
            continue;
        };
        if u64::from(blk.block_type) == target_type
            && let Some((_, avail)) = ctx.reader().block(bn)
            && let Some(payload) = avail.available()
        {
            return Some((bn, payload.as_ref().to_vec()));
        }
    }
    None
}

fn apply_mutation(_ctx: &mut RewriteContext<'_>, mutation: &PolicyMutation) {
    match mutation.operation.as_str() {
        "SET_FIELD" => {
            // Hop Count Block (Type 10) is incremented by Hardy BPA's update_extension_blocks
            // immediately after egress rewriters run; avoid double-incrementing here.
            debug!(
                "Logged SET_FIELD mutation on block {} ({:?})",
                mutation.block_type, mutation.field
            );
        }
        other => {
            debug!("Ignoring unknown Rego mutation operation '{other}'");
        }
    }
}

/// Applies all Spray-and-Wait and APRS mutations targeting Block 200 (and Block 194)
/// in a single decode/encode pass so multiple mutations on Block 200 never overwrite each other.
fn apply_mesh_mutations(ctx: &mut RewriteContext<'_>, mutations: &[&PolicyMutation]) {
    if let Some((bn, bytes)) = find_block_by_type(ctx, BLOCK_TYPE_MESH_ROUTING) {
        match MeshRoutingData::decode_cbor(&bytes) {
            Ok(mut mesh) => {
                let mut changed = false;
                for mutation in mutations {
                    match mutation.operation.as_str() {
                        "MUTATE_SPRAY_QUOTA" => {
                            if let Some(tx_quota) = mutation.transmitted_quota
                                && let Some(rep) = mesh.replication_control.as_mut()
                            {
                                rep.quota = tx_quota;
                                if let Some(phase) = mutation.transmitted_phase {
                                    rep.phase = Some(phase);
                                }
                                changed = true;
                            }
                        }
                        "MUTATE_APRS_ALIAS" | "MUTATE_APRS_STRICT"
                            if mutate_aprs_in_mesh(&mut mesh, mutation) =>
                        {
                            changed = true;
                        }
                        _ => {}
                    }
                }
                if changed {
                    match mesh.encode_cbor() {
                        Ok(encoded) => {
                            if let Err(err) = ctx.editor().replace(bn, encoded) {
                                warn!("Failed to rewrite Mesh Block {bn}: {err}");
                            }
                        }
                        Err(err) => warn!("Failed to encode mutated Mesh Block {bn}: {err}"),
                    }
                }
            }
            Err(err) => warn!("Failed to decode Mesh Block {bn} during mesh mutations: {err}"),
        }
    }

    if let Some(tx_quota) = mutations
        .iter()
        .rev()
        .find(|m| m.operation == "MUTATE_SPRAY_QUOTA")
        .and_then(|m| m.transmitted_quota)
        && let Some((bn, _bytes)) = find_block_by_type(ctx, BLOCK_TYPE_SPRAY_PERMIT)
    {
        let encoded = encode_spray_permit(tx_quota);
        if let Err(err) = ctx.editor().replace(bn, encoded) {
            warn!("Failed to rewrite Spray Permit Block {bn}: {err}");
        }
    }
}

fn mutate_aprs_in_mesh(mesh: &mut MeshRoutingData, mutation: &PolicyMutation) -> bool {
    let Some(traj) = mesh.trajectory_control.as_mut() else {
        return false;
    };
    let active_idx = traj.active_hop_index as usize;
    let (actor_id, requested_hop_index) = match mutation.value.as_ref() {
        Some(serde_json::Value::Object(obj)) => {
            let actor = obj
                .get("actor_id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let hop_idx = obj
                .get("hop_index")
                .and_then(|v| v.as_u64())
                .and_then(|u| usize::try_from(u).ok());
            (actor, hop_idx)
        }
        Some(serde_json::Value::String(s)) => (s.clone(), None),
        _ => (String::new(), None),
    };

    let mut advance_to: Option<u32> = None;
    let mut changed = false;
    match mutation.operation.as_str() {
        "MUTATE_APRS_ALIAS" => {
            if let Some(PathElement::Alias(alias)) = traj.path_elements.get_mut(active_idx) {
                alias.remaining_count = alias.remaining_count.saturating_sub(1);
                if !actor_id.is_empty() {
                    alias.serviced_by = Some(actor_id);
                }
                if alias.remaining_count == 0 {
                    alias.completed = true;
                    advance_to = Some(traj.active_hop_index.saturating_add(1));
                }
                changed = true;
            }
        }
        "MUTATE_APRS_STRICT" => {
            let target_idx = requested_hop_index.unwrap_or(active_idx);
            if target_idx >= active_idx
                && let Some(PathElement::Strict(strict)) = traj.path_elements.get_mut(target_idx)
            {
                strict.completed = true;
                advance_to = Some(
                    u32::try_from(target_idx)
                        .unwrap_or(u32::MAX)
                        .saturating_add(1),
                );
                changed = true;
            }
        }
        _ => {}
    }

    if let Some(next_idx) = advance_to {
        traj.active_hop_index = next_idx;
    }
    changed
}

fn apply_treb_entries(
    ctx: &mut RewriteContext<'_>,
    treb_block_type: u64,
    entries: Vec<TrebHopEntry>,
) {
    let existing = find_block_by_type(ctx, treb_block_type);
    let mut treb = match &existing {
        Some((_, bytes)) => TrebData::decode_cbor(bytes).unwrap_or_default(),
        None => TrebData::default(),
    };

    for entry in entries {
        // Merge ingress arrival + egress departure into one hop record per node when applicable.
        if let Some(last) = treb.hops.last_mut()
            && last.node_eid == entry.node_eid
            && last.departure_time_ms.is_none()
            && entry.departure_time_ms.is_some()
        {
            last.departure_time_ms = entry.departure_time_ms;
            if entry.cla_info.is_some() {
                last.cla_info = entry.cla_info;
            }
        } else {
            treb.push_hop(entry);
        }
    }

    let Ok(encoded) = treb.encode_cbor() else {
        warn!("Failed to encode updated TREB block");
        return;
    };

    match existing {
        Some((bn, _)) => {
            if let Err(err) = ctx.editor().replace(bn, encoded) {
                warn!("Failed to replace TREB block {bn}: {err}");
            }
        }
        None => {
            let flags = block::Flags {
                report_on_failure: !ctx.bundle().primary.flags.is_admin_record,
                must_replicate: true,
                ..Default::default()
            };
            if let Err(err) = ctx.editor().insert(
                block::Type::Unrecognised(treb_block_type),
                flags,
                crc::CrcType::None,
                encoded,
            ) {
                warn!("Failed to insert TREB block type {treb_block_type}: {err}");
            }
        }
    }
}

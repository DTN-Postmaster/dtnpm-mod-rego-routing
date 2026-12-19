# ADR-0002: Single-Pass Ingress Classifier and Per-Bundle `RegoRib`

- **Status**: Accepted
- **Date**: 2026-12-19
- **Supersedes**: Partially supersedes [ADR-0001](0001-rego-opa-routing-and-extension-blocks.md) (Decision 2: Hardy BPA Integration)

## Context

[ADR-0001](0001-rego-opa-routing-and-extension-blocks.md) established the embedded `regorus` engine, BPv7 extension block codecs, and initial Hardy BPA integration via a dual-stage ingress filter (`RegoIngressVerifier` + `RegoIngressClassifier`) and `RegoRoutingAgent` backed by `RouteAction::ForwardReplicate`.

Operational deployment and upstream Hardy routing evolution revealed two architectural gaps:

1. **Duplicate Ingress Rego Evaluation**: Wiring both `RegoIngressVerifier` (`commit_state = false`) and `RegoIngressClassifier` (`commit_state = true`) into `FilterPack` evaluated `data.dtn.ingress.decision` twice for every arriving bundle, doubling JSON serialization and Rego evaluation overhead without improving safety because `Classifier::classify` already returns `Verdict<MetadataDelta>` and enforces fail-closed `Verdict::Drop` prior to storage admission.
2. **Wildcard `DefaultRib` Bounce-Back and Upstream Hardy Alignment (`ricktaylor/hardy#798`)**:
   - Installing blanket wildcard routes (e.g., `dtn:**`) from `routing.rego` into Hardy's `DefaultRib` cannot inspect per-bundle metadata (`previous_node`, `source`, `treb_visited_nodes`, `delivered_peers`, `aprs_strict_next_hop`, `aprs_active_alias`, `spray_quota`), causing bounce-back loops and cross-CLA leaks; `RegoEgressRewriter` runs after route selection and cannot suppress a forward.
   - Upstream Hardy (`ricktaylor/hardy#798`; `RouteAction::ForwardReplicate` closed in `ricktaylor/hardy#813`) established that retention is a bundle-level property paired with persistent per-bundle working state and per-bundle `Rib` decisions rather than a route-level action.

## Decision

1. **Single-Pass `RegoIngressClassifier` Pipeline (`src/filter.rs`)**:
   - `build_filter_pack` registers only three hooks:
     - `ingress_classifier("rego-ingress-classifier", RegoIngressClassifier)`
     - `originate_classifier("rego-originate-classifier", RegoIngressClassifier)`
     - `egress_rewriter("rego-egress-rewriter", RegoEgressRewriter)`
   - The unused `RegoIngressVerifier` type and re-export are removed.
   - `RegoIngressClassifier::classify` evaluates `data.dtn.ingress.decision` once per bundle with `commit_state = true`, preserving:
     - Fail-closed `Verdict::Drop(None)` on Rego engine errors and policy-directed `Verdict::Drop(reason)` (with optional RFC 9171 status report `ReasonCode`).
     - Bounded deduplication (`seen_cache`), Spray-and-Wait quota tracking (`spray_tracker`), and write-through persistence via `WorkingStateStore`.
     - Staging of deferred block mutations, APRS strict next-hop / active alias, TREB visited nodes, Spray quota, and `route_key` into the `REGO_BUNDLE_DECISION` slot (`hardy_bpa::slot!`).
   - Wiring `originate_classifier` with `RegoIngressClassifier` ensures locally originated bundles (APRS trajectories, Spray-and-Wait quotas, TREB tracing) receive identical slot staging and policy checks.

2. **Per-Bundle `RegoRib` Decorator (`src/rib.rs`) and Unified `policies/routing.rego`**:
   - `RegoRib` wraps Hardy's `DefaultRib` and implements `hardy_bpa::routing::Rib`, tracking connected peers (`add_forward` / `remove_forward`), combining `RibSnapshot` versions (`inner + peer_version + engine.policy_version()`), and waking Hardy's `WaitingPoller` via `rib_policy_notifier` on policy, blacklist, or ANSRVR group updates.
   - `policies/routing.rego` defines `default routes := []` so `RegoRoutingAgent` never installs blanket wildcards into `DefaultRib` by default; operator static routes stay in `DefaultRib` as the `FALLBACK` layer.
   - `RegoRib::decide(&bundle)` evaluates `data.dtn.routing.decide` using the staged `REGO_BUNDLE_DECISION` slot and per-bundle working state in the 9-step precedence specified by [`dtnpm` `docs/adr/0001-aprs-cla-and-group-aliases.md`](https://github.com/DTN-Postmaster/dtnpm/blob/main/docs/adr/0001-aprs-cla-and-group-aliases.md):
     1. **Registered local service / admin endpoint** (short-circuited in Rust `RegoRib::decide` before Rego) -> `Deliver` / `AdminEndpoint`.
     2. **Unregistered local-node destination** (`is_local_node(destination)`) -> `WAIT` (never leaks local destinations outward).
     3. **Direct connected destination peer** (`is_same_node(peer.peer_eid, destination)`) -> `FORWARD` (`retain: false`).
     4. **APRS strict next-hop** (`aprs_strict_next_hop != null`) -> `FORWARD` (`retain: false`).
     5. **APRS CLA / band alias hop** (`aprs_active_alias` matching peer `cla_aliases`) -> `FORWARD` (`retain: true`, pinned to matching `peer_id`).
     6. **APRS ANSRVR group alias hop** (`aprs_active_alias` matching peer `groups`) -> `FORWARD` (`retain: true`); if an alias is active and neither CLA nor group peers match -> `WAIT` (no cross-CLA leakage).
     7. **Spray-and-Wait Spray phase** (`spray_quota > 1`) with eligible unvisited peers -> `FORWARD` (`retain: true`, quota split in `egress.rego`).
     8. **Spray-and-Wait Wait phase** (`spray_quota != null`, `L <= 1` or all relays already delivered) -> `WAIT`.
     9. **Plain bundle** -> `FALLBACK` to `DefaultRib` (operator static routes or Hardy Default-to-Wait), with staged-slot fallback when `DefaultRib` returns `None`.
   - Every non-direct relay candidate filters out local node EIDs, blacklisted peers, `previous_node` (Block 6), `source`, `treb_visited_nodes`, and `delivered_peers`.

3. **Upstream Hardy `#798` Migration Seam (No New `RouteAction::ForwardReplicate` Dependencies)**:
   - Multi-copy retention is expressed via bundle-level classification (`RegoIngressClassifier` / `REGO_BUNDLE_DECISION`), persistent per-bundle working state (`delivered_peers`, `delivered_local`, `spray_tracker` in `WorkingStateStore`), and per-bundle `RegoRib::decide` (`DispatchAction::Forward { retain, .. }`).
   - New multicast, broadcast, or multi-copy routing features MUST NOT depend on `RouteAction::ForwardReplicate`. Legacy `RegoRoutingAgent` helpers (`add_spray_route`, `add_spray_route_for_bundle`, `remove_spray_route`) remain only for backwards compatibility with Hardy's `main-dtnpm` branch while keeping the `RegoRoutingEngine` / `RegoRib` encapsulation clean for migration onto upstream Hardy `#798` (`MetadataDelta` retention, persistent working state, and `Rib::on_forwarded`).

## Consequences

- Halves per-bundle ingress Rego evaluation cost while maintaining identical fail-closed drop behavior and `REGO_BUNDLE_DECISION` slot staging.
- Hub and leaf `dtnpm` stations share a single default `policies/routing.rego` without wildcard bounce-back loops or cross-CLA leaks.
- Preserves a clean migration seam to upstream Hardy `#798` without changing Rego policy contracts or SQLite schemas.

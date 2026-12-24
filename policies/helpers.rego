package dtn.helpers

import rego.v1

import data.dtn.constants

# Extracts the first extension block matching block_type.
get_extension_block(blocks, block_type) := block if {
	some b in blocks
	b.block_type == block_type
	block := b
}

# Extracts any custom/unrecognized block payload by block_type.
get_custom_block(bundle, block_type) := b.payload if {
	b := get_extension_block(bundle.extension_blocks, block_type)
}

# Extracts the Hop Count Block (Type 10).
get_hop_count_block(bundle) := get_extension_block(bundle.extension_blocks, constants.block_type_hop_count)

# RFC 9171 §4.3.3: true when hop_count already equals or exceeds hop_limit.
is_hop_limit_reached(bundle) if {
	hcb := get_hop_count_block(bundle)
	hcb.hop_count >= hcb.hop_limit
}

# RFC 9171 §4.3.3: true when incrementing hop_count at ingress would reach or exceed hop_limit.
will_exceed_hop_limit(bundle) if {
	hcb := get_hop_count_block(bundle)
	(hcb.hop_count + 1) >= hcb.hop_limit
}

# Checks whether Bundle Deletion Status Report flag is requested.
is_deletion_report_requested(bundle) if {
	bundle.primary.processing_flags.delete_report_requested == true
}

# Checks bundle lifetime expiration using DTN clock or Bundle Age Block (Type 7).
is_lifetime_expired(bundle, current_dtn_time_ms) if {
	bundle.primary.creation_timestamp.time > 0
	elapsed := current_dtn_time_ms - bundle.primary.creation_timestamp.time
	elapsed >= bundle.primary.lifetime
}

is_lifetime_expired(bundle, _current_dtn_time_ms) if {
	bundle.primary.creation_timestamp.time == 0
	age_block := get_extension_block(bundle.extension_blocks, constants.block_type_bundle_age)
	age_block.age_ms >= bundle.primary.lifetime
}

# Returns true if an EID matches an exact pattern or wildcard pattern (e.g. dtn://spam/*, ipn:99.*).
eid_matches_pattern(eid, pattern) if {
	eid == pattern
}

eid_matches_pattern(eid, pattern) if {
	contains(pattern, "*")
	glob.match(pattern, [], eid)
}

# Checks whether source EID matches any configured node blacklist pattern.
is_source_blacklisted(source_eid, node) if {
	blacklist := object.get(node, "blacklist_sources", [])
	some pattern in blacklist
	eid_matches_pattern(source_eid, pattern)
}

# Returns true if two EIDs refer to the same DTN/IPN node (e.g. ipn:0.99.0 == ipn:0.99.1, dtn://statc/ == dtn://statc/files).
is_same_node(eid_a, eid_b) if {
	eid_a == eid_b
}

is_same_node(eid_a, eid_b) if {
	startswith(eid_a, "dtn://")
	startswith(eid_b, "dtn://")
	node_a := split(trim_prefix(eid_a, "dtn://"), "/")[0]
	node_b := split(trim_prefix(eid_b, "dtn://"), "/")[0]
	node_a != ""
	lower(node_a) == lower(node_b)
}

is_same_node(eid_a, eid_b) if {
	startswith(eid_a, "ipn:")
	startswith(eid_b, "ipn:")
	parts_a := split(trim_prefix(eid_a, "ipn:"), ".")
	parts_b := split(trim_prefix(eid_b, "ipn:"), ".")
	count(parts_a) == 3
	count(parts_b) == 3
	parts_a[0] == parts_b[0]
	parts_a[1] == parts_b[1]
}

is_same_node(eid_a, eid_b) if {
	startswith(eid_a, "ipn:")
	startswith(eid_b, "ipn:")
	parts_a := split(trim_prefix(eid_a, "ipn:"), ".")
	parts_b := split(trim_prefix(eid_b, "ipn:"), ".")
	count(parts_a) == 2
	count(parts_b) == 2
	parts_a[0] == parts_b[0]
}

is_same_node(eid_a, eid_b) if {
	startswith(eid_a, "ipn:")
	startswith(eid_b, "ipn:")
	parts_a := split(trim_prefix(eid_a, "ipn:"), ".")
	parts_b := split(trim_prefix(eid_b, "ipn:"), ".")
	count(parts_a) == 3
	count(parts_b) == 2
	parts_a[0] == "0"
	parts_a[1] == parts_b[0]
}

is_same_node(eid_a, eid_b) if {
	startswith(eid_a, "ipn:")
	startswith(eid_b, "ipn:")
	parts_a := split(trim_prefix(eid_a, "ipn:"), ".")
	parts_b := split(trim_prefix(eid_b, "ipn:"), ".")
	count(parts_a) == 2
	count(parts_b) == 3
	parts_b[0] == "0"
	parts_a[0] == parts_b[1]
}

# Returns true when `dest_eid` belongs to the local BPA node (admin EID or any local service).
is_local_destination(dest_eid, node) if {
	is_same_node(dest_eid, node.local_eid)
}

is_local_destination(dest_eid, node) if {
	some local_id in object.get(node, "node_eids", [])
	is_same_node(dest_eid, local_id)
}

# Canonical bundle deduplication key.
canonical_bundle_id(bundle) := sprintf("%s@%d#%d", [
	bundle.primary.source,
	bundle.primary.creation_timestamp.time,
	bundle.primary.creation_timestamp.sequence_number,
])

# Storm prevention: checks duplicate bundle against local seen_cache.
is_duplicate(bundle, node) if {
	seen := object.get(node, "seen_cache", [])
	cid := canonical_bundle_id(bundle)
	cid in seen
}

# Checks Previous Node Block (Type 6) for split-horizon loop avoidance.
is_from_peer(bundle, peer_eid) if {
	pib := get_extension_block(bundle.extension_blocks, constants.block_type_previous_node)
	is_same_node(pib.previous_node_eid, peer_eid)
}

# Checks primary source EID against peer EID (guards senders omitting Block 6).
is_from_source(bundle, peer_eid) if {
	is_same_node(bundle.primary.source, peer_eid)
}

# Returns true if `peer` is reachable via a CLA advertising `alias_name` (case-insensitive).
peer_matches_alias(peer, alias_name) if {
	some a in object.get(peer, "cla_aliases", [])
	lower(a) == lower(alias_name)
}

# Returns true if `peer` is currently subscribed to ANSRVR group `group_name` (case-insensitive).
peer_in_group(peer, group_name) if {
	some g in object.get(peer, "groups", [])
	lower(g) == lower(group_name)
}

# Configurable TREB block type (default 201).
treb_block_type(node) := object.get(node, "treb_block_type", constants.default_block_type_treb)

get_treb_block(bundle, node) := block if {
	btype := treb_block_type(node)
	block := get_extension_block(bundle.extension_blocks, btype)
}

has_treb_block(bundle, node) if {
	_ := get_treb_block(bundle, node)
}

# Checks whether eid appears in recorded TREB hops (past path loop detection).
has_visited_node(bundle, node, eid) if {
	eid != ""
	treb := get_treb_block(bundle, node)
	hops := object.get(treb.payload, "hops", [])
	some hop in hops
	is_same_node(hop.node_eid, eid)
}

# Mesh Routing Block (Type 200) helpers.
get_mesh_block(bundle) := get_extension_block(bundle.extension_blocks, constants.block_type_mesh_routing)

has_spray_block(bundle) if {
	mesh := get_mesh_block(bundle)
	_ := mesh.payload.replication_control
}

has_spray_block(bundle) if {
	_ := get_extension_block(bundle.extension_blocks, constants.block_type_spray_permit)
}

get_spray_quota(bundle) := quota if {
	mesh := get_mesh_block(bundle)
	quota := mesh.payload.replication_control.quota
}

get_spray_quota(bundle) := quota if {
	not mesh_has_replication(bundle)
	b194 := get_extension_block(bundle.extension_blocks, constants.block_type_spray_permit)
	quota := b194.payload.quota
}

mesh_has_replication(bundle) if {
	mesh := get_mesh_block(bundle)
	_ := mesh.payload.replication_control
}

get_spray_mode(bundle) := mode if {
	mesh := get_mesh_block(bundle)
	mode := object.get(mesh.payload.replication_control, "mode", constants.spray_mode_binary)
}

get_spray_mode(bundle) := constants.spray_mode_binary if {
	not mesh_has_replication(bundle)
	_ := get_extension_block(bundle.extension_blocks, constants.block_type_spray_permit)
}

calculate_binary_spray(quota) := {
	"send_quota": send_q,
	"keep_quota": keep_q,
	"new_local_phase": local_phase,
	"transmitted_phase": tx_phase,
} if {
	send_q := floor(quota / 2)
	keep_q := quota - send_q
	local_phase := phase_for_quota(keep_q)
	tx_phase := phase_for_quota(send_q)
}

phase_for_quota(q) := constants.spray_phase_wait if {
	q <= 1
}

phase_for_quota(q) := constants.spray_phase_disseminate if {
	q > 1
}

# APRS / Trajectory Control helpers (Block Type 200 future path).
has_aprs_trajectory(bundle) if {
	mesh := get_mesh_block(bundle)
	_ := mesh.payload.trajectory_control
}

get_trajectory_payload(bundle) := traj if {
	mesh := get_mesh_block(bundle)
	traj := mesh.payload.trajectory_control
}

get_active_hop(traj) := hop if {
	idx := traj.active_hop_index
	idx < count(traj.path_elements)
	hop := traj.path_elements[idx]
}

is_strict_hop(hop) if {
	kind := object.get(hop, "target_type", object.get(hop, "hop_kind", 0))
	kind == constants.hop_kind_strict
}

is_alias_hop(hop) if {
	kind := object.get(hop, "target_type", object.get(hop, "hop_kind", 0))
	kind == constants.hop_kind_alias
}

get_local_aprs_id(node) := cid if {
	cid := node.callsign
	cid != ""
}

get_local_aprs_id(node) := node.local_eid if {
	not has_nonempty_callsign(node)
}

has_nonempty_callsign(node) if {
	node.callsign != ""
}

is_strict_match(hop, node) if {
	is_strict_hop(hop)
	target := object.get(hop, "target_id", "")
	target != ""
	strict_target_matches_peer(target, node.local_eid)
}

is_strict_match(hop, node) if {
	is_strict_hop(hop)
	target := object.get(hop, "target_id", "")
	target != ""
	some local_id in object.get(node, "node_eids", [])
	strict_target_matches_peer(target, local_id)
}

is_strict_match(hop, node) if {
	is_strict_hop(hop)
	target := object.get(hop, "target_id", "")
	target != ""
	has_nonempty_callsign(node)
	lower(target) == lower(node.callsign)
}

# Normalizes a strict APRS target ("STATC", "dtn://statc/", or "ipn:0.3.0") into an EID string.
strict_target_to_eid(target) := target if {
	startswith(target, "dtn://")
} else := target if {
	startswith(target, "ipn:")
} else := sprintf("dtn://%s/", [lower(target)]) if {
	target != ""
}

# Returns true when an APRS strict target refers to the same node as `peer_eid`.
strict_target_matches_peer(target, peer_eid) if {
	target_eid := strict_target_to_eid(target)
	is_same_node(target_eid, peer_eid)
}

# Returns the earliest index >= active_hop_index matching `node` as an uncompleted strict hop.
# Allows fast-forwarding when an upstream node skipped mutating the APRS trajectory
# (e.g., [A, B, C] or [WIDE1-1, B, C] arriving at B with active_hop_index == 0 -> returns 1).
find_matching_strict_hop_index(traj, node) := min(matches) if {
	matches := {i |
		some i, elem in traj.path_elements
		i >= traj.active_hop_index
		not object.get(elem, "completed", false)
		is_strict_match(elem, node)
	}
	count(matches) > 0
}

has_matching_strict_hop(traj, node) if {
	_ := find_matching_strict_hop_index(traj, node)
}

# Returns the next strict APRS hop target after this node processes `traj`, if one exists.
# Undefined when the APRS trajectory completes at this node or when the next element is an alias.
aprs_expected_strict_next_hop(traj, node) := next_hop.target_id if {
	match_idx := find_matching_strict_hop_index(traj, node)
	next_idx := match_idx + 1
	next_idx < count(traj.path_elements)
	next_hop := traj.path_elements[next_idx]
	is_strict_hop(next_hop)
} else := hop.target_id if {
	not has_matching_strict_hop(traj, node)
	hop := get_active_hop(traj)
	is_strict_hop(hop)
	not is_strict_match(hop, node)
} else := next_hop.target_id if {
	not has_matching_strict_hop(traj, node)
	cur := get_active_hop(traj)
	is_alias_hop(cur)
	cur.remaining_count <= 1
	is_alias_supported(cur.scope_name, node)
	next_idx := traj.active_hop_index + 1
	next_idx < count(traj.path_elements)
	next_hop := traj.path_elements[next_idx]
	is_strict_hop(next_hop)
}

is_alias_supported(alias_name, node) if {
	some a in object.get(node, "supported_aliases", [])
	lower(a) == lower(alias_name)
}

is_trapped_alias(alias_name, node) if {
	some a in object.get(node, "trapped_aliases", [])
	lower(a) == lower(alias_name)
}

# New n-N Paradigm validation: 1 <= remaining_count <= max_count <= 7.
is_valid_nn_alias_hop(hop) if {
	is_alias_hop(hop)
	max_c := object.get(hop, "max_count", 0)
	rem_c := object.get(hop, "remaining_count", 0)
	max_c >= 1
	max_c <= 7
	rem_c >= 1
	rem_c <= max_c
}

# Traps configured aliases (e.g., "WIDE" or specific n-level "WIDE3" for WIDE3-3)
# as well as invalid New n-N alias counts on uncompleted active hops.
is_trapped_alias_hop(hop, node) if {
	is_trapped_alias(hop.scope_name, node)
}

is_trapped_alias_hop(hop, node) if {
	max_c := object.get(hop, "max_count", 0)
	max_c > 0
	is_trapped_alias(sprintf("%s%d", [hop.scope_name, max_c]), node)
}

is_trapped_alias_hop(hop, _node) if {
	is_alias_hop(hop)
	not object.get(hop, "completed", false)
	not is_valid_nn_alias_hop(hop)
}

# Dire Wolf Rule 6.1(b): packet originated from our own station.
is_own_packet(bundle, node) if {
	is_same_node(bundle.primary.source, node.local_eid)
}

is_own_packet(bundle, node) if {
	some local_id in object.get(node, "node_eids", [])
	is_same_node(bundle.primary.source, local_id)
}

is_own_packet(bundle, node) if {
	has_nonempty_callsign(node)
	bundle.primary.source == node.callsign
}

# Dire Wolf Rule 6.3(c): alias hop already serviced by this digipeater.
is_already_serviced_by_us(traj, node) if {
	my_id := get_local_aprs_id(node)
	some elem in traj.path_elements
	object.get(elem, "serviced_by", "") == my_id
}

# Detects storm/loop conditions (duplicate bundle, TREB visited node, or APRS digipeat loop/trap).
is_aprs_loop_or_trap(bundle, node) if {
	has_aprs_trajectory(bundle)
	traj := get_trajectory_payload(bundle)
	hop := get_active_hop(traj)
	is_alias_hop(hop)
	is_trapped_alias_hop(hop, node)
}

is_externally_received(bundle, _node) if {
	get_extension_block(bundle.extension_blocks, constants.block_type_previous_node)
}

is_externally_received(bundle, node) if {
	treb := get_treb_block(bundle, node)
	count(object.get(treb.payload, "hops", [])) > 0
}

is_aprs_loop_or_trap(bundle, node) if {
	has_aprs_trajectory(bundle)
	is_own_packet(bundle, node)
	is_externally_received(bundle, node)
}

is_aprs_loop_or_trap(bundle, node) if {
	has_aprs_trajectory(bundle)
	traj := get_trajectory_payload(bundle)
	is_already_serviced_by_us(traj, node)
}

is_storm_or_loop(bundle, node) if {
	is_duplicate(bundle, node)
}

is_storm_or_loop(bundle, node) if {
	has_visited_node(bundle, node, node.local_eid)
}

is_storm_or_loop(bundle, node) if {
	is_aprs_loop_or_trap(bundle, node)
}

# Checks whether a neighbor peer is not blacklisted on the local node.
peer_allowed(peer, node) if {
	not is_source_blacklisted(peer.peer_eid, node)
}

# Extracts the bundle destination EID from either `dtn.routing` (`bundle.destination`)
# or `dtn.ingress` / `dtn.egress` (`bundle.primary.destination`) inputs.
bundle_destination(bundle) := dest if {
	dest := bundle.destination
	is_string(dest)
} else := dest if {
	dest := bundle.primary.destination
	is_string(dest)
}

# Returns true when a peer or contact uses an APRS KISS CLA (`aprs-kiss` or `aprs`).
is_aprs_cla(peer_or_contact) if {
	cla_type := lower(object.get(peer_or_contact, "cla_type", ""))
	cla_type in {"aprs-kiss", "aprs"}
}

# Returns true when `bundle` is eligible for APRS 1.01 messaging:
# destination strictly matches `dtn://<non-empty-node>/chat` and payload fits within 67 bytes (1..=67).
is_aprs_chat_eligible(bundle) if {
	dest := bundle_destination(bundle)
	startswith(dest, "dtn://")
	parts := split(trim_prefix(dest, "dtn://"), "/")
	count(parts) == 2
	parts[0] != ""
	parts[1] == "chat"
	plen := object.get(bundle, "payload_len", -1)
	is_number(plen)
	plen > 0
	plen <= constants.aprs_max_message_len
}

# Returns true when `peer` is eligible to carry `bundle` given CLA constraints.
# Non-APRS CLAs are unrestricted; APRS CLA peers only admit `/chat` bundles <= 67 bytes.
peer_eligible_for_bundle(peer, _bundle) if {
	not is_aprs_cla(peer)
}

peer_eligible_for_bundle(peer, bundle) if {
	is_aprs_cla(peer)
	is_aprs_chat_eligible(bundle)
}

# Returns true when `peer` is allowed for Spray-and-Wait replication given `aprs_allowlist`.
# Non-APRS CLAs are unrestricted; APRS CLA peers must appear in `aprs_allowlist`.
peer_allowed_for_snw(peer, _aprs_allowlist) if {
	not is_aprs_cla(peer)
}

peer_allowed_for_snw(peer, aprs_allowlist) if {
	is_aprs_cla(peer)
	peer.peer_eid in aprs_allowlist
}

# Returns true when `input_doc.fallback` targets an APRS CLA for a bundle ineligible for APRS RF.
fallback_targets_ineligible_aprs_peer(input_doc) if {
	fb := object.get(input_doc, "fallback", null)
	fb != null
	is_aprs_cla(fb)
	not is_aprs_chat_eligible(input_doc.bundle)
}

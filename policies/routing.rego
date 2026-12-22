package dtn.routing

import rego.v1

import data.dtn.helpers

# Declarative RIB routes driven by neighbor peer changes (input.peers) and
# local node state (input.node, including blacklist_sources).
#
# By default, dtnpm keeps `routes` empty so DefaultRib never installs blanket
# wildcards (e.g. `dtn:**`) that cannot inspect `previous_node` or `source`.
# Static routes in config.yaml / config.toml live in DefaultRib as the FALLBACK
# layer for plain bundles.
#
# Each entry in `routes` (if overridden) may specify:
#   {
#     "pattern": "dtn:**" | "dtn://node5/**" | "ipn:**",
#     "action": "FORWARD_REPLICATE" | "VIA" | "DROP" | "REFLECT",
#     "next_hop": peer.peer_eid,   # required for VIA / FORWARD_REPLICATE
#     "priority": 100,             # optional, defaults to 100
#     "reason_code": 6             # optional, for DROP
#   }
default routes := []

# Example helper: check whether a neighbor peer is not blacklisted.
peer_allowed(peer) if {
	helpers.peer_allowed(peer, input.node)
}

is_local_node(eid) if {
	helpers.is_local_destination(eid, input.node)
}

is_local_node(eid) if {
	helpers.is_same_node(eid, input.node.local_eid)
}

peer_already_visited_or_delivered(peer) if {
	prev := object.get(input.bundle, "previous_node", "")
	is_string(prev)
	prev != ""
	helpers.is_same_node(peer.peer_eid, prev)
}

peer_already_visited_or_delivered(peer) if {
	src := object.get(input.bundle, "source", "")
	is_string(src)
	src != ""
	helpers.is_same_node(peer.peer_eid, src)
}

peer_already_visited_or_delivered(peer) if {
	some h in object.get(input.bundle, "treb_visited_nodes", [])
	helpers.is_same_node(peer.peer_eid, h)
}

peer_already_visited_or_delivered(peer) if {
	some d in object.get(input.bundle, "delivered_peers", [])
	helpers.is_same_node(peer.peer_eid, d)
}

# Explicit allowlist of APRS CLA peer EIDs permitted for Spray-and-Wait replication.
# Empty by default so opportunistic multi-copy replication never leaks onto APRS RF.
aprs_snw_allowed_peers := set()

# 1. Direct delivery when the destination node is connected.
eligible_dest_peers := [peer |
	some peer in input.peers
	helpers.peer_allowed(peer, input.node)
	not is_local_node(peer.peer_eid)
	helpers.is_same_node(peer.peer_eid, input.bundle.destination)
	helpers.peer_eligible_for_bundle(peer, input.bundle)
]

# 2. Active APRS strict next-hop (if present).
eligible_aprs_strict_peers := [peer |
	strict_hop := object.get(input.bundle, "aprs_strict_next_hop", null)
	is_string(strict_hop)
	strict_hop != ""
	some peer in input.peers
	helpers.peer_allowed(peer, input.node)
	not is_local_node(peer.peer_eid)
	helpers.strict_target_matches_peer(strict_hop, peer.peer_eid)
	helpers.peer_eligible_for_bundle(peer, input.bundle)
	not peer_already_visited_or_delivered(peer)
]

# 3. Active APRS CLA/band alias hop: strictly constrained to peers on a matching CLA.
eligible_aprs_alias_peers := [peer |
	active_alias := object.get(input.bundle, "aprs_active_alias", null)
	is_string(active_alias)
	active_alias != ""
	some peer in input.peers
	helpers.peer_allowed(peer, input.node)
	not is_local_node(peer.peer_eid)
	helpers.peer_matches_alias(peer, active_alias)
	helpers.peer_eligible_for_bundle(peer, input.bundle)
	not peer_already_visited_or_delivered(peer)
]

# 3b. Active APRS ANSRVR group alias hop: constrained to peers subscribed to that group.
eligible_aprs_group_peers := [peer |
	active_alias := object.get(input.bundle, "aprs_active_alias", null)
	is_string(active_alias)
	active_alias != ""
	some peer in input.peers
	helpers.peer_allowed(peer, input.node)
	not is_local_node(peer.peer_eid)
	helpers.peer_in_group(peer, active_alias)
	helpers.peer_eligible_for_bundle(peer, input.bundle)
	not peer_already_visited_or_delivered(peer)
]

# 4. Any non-blacklisted, unvisited connected relay for Spray-and-Wait
# (APRS CLA peers are excluded by default unless listed in `aprs_snw_allowed_peers`).
eligible_snw_peers := [peer |
	some peer in input.peers
	helpers.peer_allowed(peer, input.node)
	not is_local_node(peer.peer_eid)
	helpers.peer_allowed_for_snw(peer, aprs_snw_allowed_peers)
	helpers.peer_eligible_for_bundle(peer, input.bundle)
	not peer_already_visited_or_delivered(peer)
]

# Per-bundle routing decision evaluated by `RegoRib::decide(&bundle)`:
#   1. Unregistered local-node destination -> WAIT (do not leak outward).
#   2. Direct destination peer connected -> FORWARD (retain: false).
#   3. APRS strict next-hop connected -> FORWARD (retain: false).
#   4a. APRS CLA/band alias active -> FORWARD over matching CLA (retain: true).
#   4b. APRS ANSRVR group alias active -> FORWARD to subscribed peer (retain: true), else WAIT.
#   5. Spray-and-Wait (L > 1) -> FORWARD_REPLICATE (retain: true).
#   6. Spray-and-Wait Wait phase (L <= 1 or all peers delivered) -> WAIT.
#   7. Plain bundle -> WAIT if static fallback targets an APRS CLA for non-/chat or >67B,
#      otherwise FALLBACK to DefaultRib static routes / Default-to-Wait.
decide := {"action": "WAIT"} if {
	is_local_node(input.bundle.destination)
} else := {
	"action": "FORWARD",
	"next_hop": eligible_dest_peers[0].peer_eid,
	"peer_id": object.get(eligible_dest_peers[0], "peer_id", null),
	"retain": false,
} if {
	count(eligible_dest_peers) > 0
} else := {
	"action": "FORWARD",
	"next_hop": eligible_aprs_strict_peers[0].peer_eid,
	"peer_id": object.get(eligible_aprs_strict_peers[0], "peer_id", null),
	"retain": false,
} if {
	count(eligible_aprs_strict_peers) > 0
} else := {
	"action": "FORWARD",
	"next_hop": eligible_aprs_alias_peers[0].peer_eid,
	"peer_id": object.get(eligible_aprs_alias_peers[0], "peer_id", null),
	"retain": true,
} if {
	active_alias := object.get(input.bundle, "aprs_active_alias", null)
	is_string(active_alias)
	active_alias != ""
	count(eligible_aprs_alias_peers) > 0
} else := {
	"action": "FORWARD",
	"next_hop": eligible_aprs_group_peers[0].peer_eid,
	"peer_id": object.get(eligible_aprs_group_peers[0], "peer_id", null),
	"retain": true,
} if {
	active_alias := object.get(input.bundle, "aprs_active_alias", null)
	is_string(active_alias)
	active_alias != ""
	count(eligible_aprs_group_peers) > 0
} else := {"action": "WAIT"} if {
	active_alias := object.get(input.bundle, "aprs_active_alias", null)
	is_string(active_alias)
	active_alias != ""
} else := {
	"action": "FORWARD",
	"next_hop": eligible_snw_peers[0].peer_eid,
	"peer_id": object.get(eligible_snw_peers[0], "peer_id", null),
	"retain": true,
} if {
	quota := object.get(input.bundle, "spray_quota", null)
	quota != null
	quota > 1
	count(eligible_snw_peers) > 0
} else := {"action": "WAIT"} if {
	quota := object.get(input.bundle, "spray_quota", null)
	quota != null
} else := {"action": "WAIT"} if {
	helpers.fallback_targets_ineligible_aprs_peer(input)
} else := {"action": "FALLBACK"}

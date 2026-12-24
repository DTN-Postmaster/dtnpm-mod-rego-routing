package dtn.routing

import rego.v1

import data.dtn.helpers

# Combined APRS-like + Spray-and-Wait routing policy (Hardy least-privilege).
#
# Priority ordering (lower number = checked first by Hardy's RIB):
#   - Priority 90 : APRS-like `VIA` routes toward authorized IGates / digipeaters
#                   for explicit `aprs_destinations`.
#   - Priority 100: Spray-and-Wait `FORWARD_REPLICATE` routes toward authorized
#                   relays for explicit `snw_destinations`.
#
# Hardy philosophy:
#   - Only explicitly authorized destination patterns and allowed neighbor peers
#     receive routes; unmatched traffic stays in Hardy's `Waiting` state.
#   - Per-bundle APRS trajectory (`ingress.rego`) and Spray-and-Wait quota
#     splitting / Wait-phase enforcement (`egress.rego`) apply automatically.
#
# Usage:
#   1. Customize `aprs_destinations`, `aprs_relays`, `snw_destinations`, and
#      `snw_relays` below.
#   2. Copy this file as `routing.rego` in your `--policy-dir`, OR paste its
#      contents into `rego_routing.custom_routing_rego` (YAML) / the WebUI.

aprs_destinations := {
	"dtn://aprs-igate/**",
}

aprs_relays := {
	"dtn://digipeater-1/",
	"dtn://aprs-igate/",
}

snw_destinations := {
	"dtn://dest-node/**",
	"ipn:0.99.*",
}

# Leave empty (`set()`) to allow any non-blacklisted non-APRS neighbor peer for SnW.
snw_relays := set()

# Explicit allowlist of APRS CLA peer EIDs permitted for Spray-and-Wait replication.
# Empty by default so opportunistic multi-copy replication never leaks onto APRS RF.
aprs_snw_allowed_peers := set()

relay_in_allowlist(peer, allowlist) if {
	count(allowlist) == 0
}

relay_in_allowlist(peer, allowlist) if {
	peer.peer_eid in allowlist
}

routes contains {
	"pattern": pattern,
	"action": "VIA",
	"next_hop": peer.peer_eid,
	"priority": 90,
} if {
	some peer in input.peers
	helpers.peer_allowed(peer, input.node)
	not helpers.is_local_destination(peer.peer_eid, input.node)
	relay_in_allowlist(peer, aprs_relays)
	some pattern in aprs_destinations
}

routes contains {
	"pattern": pattern,
	"action": "FORWARD_REPLICATE",
	"next_hop": peer.peer_eid,
	"priority": 100,
} if {
	some peer in input.peers
	helpers.peer_allowed(peer, input.node)
	not helpers.is_local_destination(peer.peer_eid, input.node)
	helpers.peer_allowed_for_snw(peer, aprs_snw_allowed_peers)
	relay_in_allowlist(peer, snw_relays)
	some pattern in snw_destinations
}

# Per-bundle mixed APRS + Spray-and-Wait precedence & fallback for `RegoRib::decide`:
#   1. Direct delivery when the destination node is connected.
#   2. Active APRS strict next-hop takes precedence without splitting `L` (even when `L <= 1`).
#   3. Spray-and-Wait (`L > 1`) takes over after APRS path completion or when the APRS strict hop is offline.
#   4. `WAIT` when `spray_quota` is present (Wait phase `L <= 1` or all relays already delivered).
#   5. `FALLBACK` to DefaultRib / `routes` for plain bundles.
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

snw_destination_allowed(dest) if {
	count(snw_destinations) == 0
}

snw_destination_allowed(dest) if {
	some p in snw_destinations
	helpers.eid_matches_pattern(dest, p)
}

snw_destination_allowed(dest) if {
	some p in aprs_destinations
	helpers.eid_matches_pattern(dest, p)
}

eligible_dest_peers := [peer |
	some peer in input.peers
	helpers.peer_allowed(peer, input.node)
	not helpers.is_local_destination(peer.peer_eid, input.node)
	helpers.is_same_node(peer.peer_eid, input.bundle.destination)
	helpers.peer_eligible_for_bundle(peer, input.bundle)
]

eligible_aprs_peers := [peer |
	strict_hop := object.get(input.bundle, "aprs_strict_next_hop", null)
	is_string(strict_hop)
	strict_hop != ""
	some peer in input.peers
	helpers.peer_allowed(peer, input.node)
	not helpers.is_local_destination(peer.peer_eid, input.node)
	helpers.strict_target_matches_peer(strict_hop, peer.peer_eid)
	helpers.peer_eligible_for_bundle(peer, input.bundle)
	not peer_already_visited_or_delivered(peer)
]

eligible_snw_peers := [peer |
	some peer in input.peers
	helpers.peer_allowed(peer, input.node)
	not helpers.is_local_destination(peer.peer_eid, input.node)
	helpers.peer_allowed_for_snw(peer, aprs_snw_allowed_peers)
	helpers.peer_eligible_for_bundle(peer, input.bundle)
	relay_in_allowlist(peer, snw_relays)
	not peer_already_visited_or_delivered(peer)
]

decide := {
	"action": "FORWARD",
	"next_hop": eligible_dest_peers[0].peer_eid,
	"retain": false,
} if {
	count(eligible_dest_peers) > 0
} else := {
	"action": "FORWARD",
	"next_hop": eligible_aprs_peers[0].peer_eid,
	"retain": false,
} if {
	count(eligible_aprs_peers) > 0
} else := {
	"action": "FORWARD",
	"next_hop": eligible_snw_peers[0].peer_eid,
	"retain": true,
} if {
	quota := object.get(input.bundle, "spray_quota", null)
	quota != null
	quota > 1
	snw_destination_allowed(input.bundle.destination)
	count(eligible_snw_peers) > 0
} else := {"action": "WAIT"} if {
	quota := object.get(input.bundle, "spray_quota", null)
	quota != null
} else := {"action": "WAIT"} if {
	helpers.fallback_targets_ineligible_aprs_peer(input)
} else := {"action": "FALLBACK"}

package dtn.ingress

import rego.v1

import data.dtn.constants
import data.dtn.helpers

default decision := {
	"action": "DROP",
	"reason_code": 6,
	"reason": "Default drop rule",
	"generate_status_report": false,
	"route_key": null,
	"aprs_strict_next_hop": null,
	"mutations": [],
}

deny_blacklist if {
	helpers.is_source_blacklisted(input.bundle.primary.source, input.node)
}

is_local_dest if {
	not deny_blacklist
	helpers.is_local_destination(input.bundle.primary.destination, input.node)
}

deny_expired if {
	not deny_blacklist
	not is_local_dest
	helpers.is_lifetime_expired(input.bundle, input.current_dtn_time_ms)
}

is_recovered if {
	object.get(input, "is_recovered", false) == true
}

deny_hop_limit if {
	not deny_blacklist
	not is_local_dest
	not deny_expired
	not is_recovered
	helpers.will_exceed_hop_limit(input.bundle)
}

deny_hop_limit if {
	not deny_blacklist
	not is_local_dest
	not deny_expired
	is_recovered
	helpers.is_hop_limit_reached(input.bundle)
}

deny_storm if {
	not deny_blacklist
	not is_local_dest
	not deny_expired
	not deny_hop_limit
	not is_recovered
	helpers.is_storm_or_loop(input.bundle, input.node)
}

transit_allowed if {
	not deny_blacklist
	not is_local_dest
	not deny_expired
	not deny_hop_limit
	not deny_storm
}

# Compute mutations triggered at ingress (hop count increment, APRS future hop consumption, TREB arrival).
hop_count_mutations := [
	{
		"block_type": constants.block_type_hop_count,
		"operation": "SET_FIELD",
		"field": "hop_count",
		"value": hcb.hop_count + 1,
	},
] if {
	not is_recovered
	hcb := helpers.get_hop_count_block(input.bundle)
} else := []

should_record_treb if {
	not is_recovered
	helpers.has_treb_block(input.bundle, input.node)
}

should_record_treb if {
	not is_recovered
	object.get(input.node, "record_treb", false) == true
}

treb_mutations := [
	{
		"block_type": helpers.treb_block_type(input.node),
		"operation": "APPEND_TREB_HOP",
		"field": "hops",
		"value": {
			"node_eid": input.node.local_eid,
			"arrival_time_ms": input.current_dtn_time_ms,
		},
	},
] if {
	should_record_treb
} else := []

# 0. Blacklist filter: silent drop without generating any status report (anti-amplification).
decision := {
	"action": "DROP",
	"reason_code": constants.reason_depleted_storage,
	"reason": "Source EID is blacklisted on this node",
	"generate_status_report": false,
	"route_key": null,
	"aprs_strict_next_hop": null,
	"mutations": [],
} if {
	deny_blacklist
}

# 1. Local delivery takes priority over transit hop count (RFC 9171 §5.3 Step 1).
decision := {
	"action": "DELIVER_LOCAL",
	"reason": "Destination endpoint matches local node",
	"generate_status_report": false,
	"route_key": null,
	"aprs_strict_next_hop": null,
	"mutations": [],
} if {
	is_local_dest
}

# 2. Bundle lifetime expiration on arrival.
decision := {
	"action": "DROP",
	"reason_code": constants.reason_lifetime_expired,
	"reason": "Bundle lifetime expired upon arrival",
	"generate_status_report": helpers.is_deletion_report_requested(input.bundle),
	"route_key": null,
	"aprs_strict_next_hop": null,
	"mutations": [],
} if {
	deny_expired
}

# 3. Hop Count Block (Type 10) limit exceeded (RFC 9171 §4.3.3).
decision := {
	"action": "DROP",
	"reason_code": constants.reason_hop_limit_exceeded,
	"reason": "Hop limit exceeded after ingress hop increment",
	"generate_status_report": helpers.is_deletion_report_requested(input.bundle),
	"route_key": null,
	"aprs_strict_next_hop": null,
	"mutations": [],
} if {
	deny_hop_limit
}

# 4. Storm prevention / routing loop detected (duplicate bundle, TREB visited, APRS trap/loop).
decision := {
	"action": "DROP",
	"reason_code": constants.reason_hop_limit_exceeded,
	"reason": "Storm or routing loop prevented at ingress",
	"generate_status_report": false,
	"route_key": null,
	"aprs_strict_next_hop": null,
	"mutations": [],
} if {
	deny_storm
}

# Compute next hop route key and strict APRS next hop for trajectory control.
aprs_strict_next_hop_or_null(traj) := target if {
	target := helpers.aprs_expected_strict_next_hop(traj, input.node)
} else := null

aprs_completed_entire_path(traj) if {
	match_idx := helpers.find_matching_strict_hop_index(traj, input.node)
	(match_idx + 1) >= count(traj.path_elements)
} else if {
	not helpers.has_matching_strict_hop(traj, input.node)
	hop := helpers.get_active_hop(traj)
	helpers.is_alias_hop(hop)
	hop.remaining_count <= 1
	helpers.is_alias_supported(hop.scope_name, input.node)
	(traj.active_hop_index + 1) >= count(traj.path_elements)
}

aprs_next_strict_target(traj) := target if {
	target := helpers.aprs_expected_strict_next_hop(traj, input.node)
} else := input.bundle.primary.destination if {
	aprs_completed_entire_path(traj)
	not helpers.is_local_destination(input.bundle.primary.destination, input.node)
} else := null

aprs_can_consume_strict if {
	helpers.has_aprs_trajectory(input.bundle)
	traj := helpers.get_trajectory_payload(input.bundle)
	helpers.has_matching_strict_hop(traj, input.node)
}

aprs_can_service_alias if {
	not aprs_can_consume_strict
	helpers.has_aprs_trajectory(input.bundle)
	traj := helpers.get_trajectory_payload(input.bundle)
	hop := helpers.get_active_hop(traj)
	helpers.is_valid_nn_alias_hop(hop)
	helpers.is_alias_supported(hop.scope_name, input.node)
}

aprs_route_mutations := [
	{
		"block_type": constants.block_type_mesh_routing,
		"operation": "MUTATE_APRS_STRICT",
		"field": "trajectory_control",
		"value": {
			"actor_id": helpers.get_local_aprs_id(input.node),
			"hop_index": helpers.find_matching_strict_hop_index(traj, input.node),
		},
	},
] if {
	not is_recovered
	aprs_can_consume_strict
	traj := helpers.get_trajectory_payload(input.bundle)
} else := [
	{
		"block_type": constants.block_type_mesh_routing,
		"operation": "MUTATE_APRS_ALIAS",
		"field": "trajectory_control",
		"value": helpers.get_local_aprs_id(input.node),
	},
] if {
	not is_recovered
	aprs_can_service_alias
} else := []

# 5. Valid APRS / trajectory bundle accepted with path mutations + TREB + Hop Count.
decision := {
	"action": "ACCEPT",
	"reason": "APRS trajectory bundle accepted",
	"generate_status_report": false,
	"route_key": aprs_next_strict_target(traj),
	"aprs_strict_next_hop": aprs_strict_next_hop_or_null(traj),
	"mutations": array.concat(hop_count_mutations, array.concat(aprs_route_mutations, treb_mutations)),
} if {
	transit_allowed
	helpers.has_aprs_trajectory(input.bundle)
	traj := helpers.get_trajectory_payload(input.bundle)
}

# 6. Standard / Spray-and-Wait / custom bundle transit acceptance.
decision := {
	"action": "ACCEPT",
	"reason": "Bundle accepted for forwarding / storage",
	"generate_status_report": false,
	"route_key": null,
	"aprs_strict_next_hop": null,
	"mutations": array.concat(hop_count_mutations, treb_mutations),
} if {
	transit_allowed
	not helpers.has_aprs_trajectory(input.bundle)
}

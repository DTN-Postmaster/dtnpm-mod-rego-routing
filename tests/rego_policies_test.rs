//! Unit tests for OPA/Rego routing policies, CBOR extension block codecs,
//! blacklist matching, RFC 9171 §4.3.3 Hop Count, Spray-and-Wait, APRS, and TREB.

use std::collections::BTreeMap;

use dtnpm_mod_rego_routing::blocks::{
    LegacyBridgeId, MeshRoutingData, PathElement, ReplicationControl, ScopedAlias, StrictTarget,
    TrajectoryControl, TrebData, TrebHopEntry, decode_cbor_to_json, decode_spray_permit,
    encode_spray_permit,
};
use dtnpm_mod_rego_routing::policy::{PolicySources, PolicySuite};

fn base_node() -> serde_json::Value {
    serde_json::json!({
        "local_eid": "dtn://node-b/",
        "node_eids": ["dtn://node-b/", "F4XYZ-1"],
        "callsign": "F4XYZ-1",
        "is_digipeater": true,
        "supported_aliases": ["WIDE"],
        "trapped_aliases": ["WIDE3", "WIDE4"],
        "hop_limit": 16,
        "treb_block_type": 201,
        "record_treb": false,
        "blacklist_sources": [],
        "seen_cache": [],
    })
}

fn base_bundle(source: &str, dest: &str, ext_blocks: Vec<serde_json::Value>) -> serde_json::Value {
    serde_json::json!({
        "primary": {
            "source": source,
            "destination": dest,
            "report_to": source,
            "creation_timestamp": {
                "time": 1000,
                "sequence_number": 1,
            },
            "lifetime": 60_000,
            "processing_flags": {
                "delete_report_requested": true,
                "is_fragment": false,
                "is_admin_record": false,
            }
        },
        "extension_blocks": ext_blocks,
    })
}

#[test]
fn embedded_policies_compile_cleanly() {
    PolicySuite::compile(PolicySources::default()).expect("default Rego policies must compile");
}

#[test]
fn ingress_blacklist_exact_and_wildcard_drop_silently() {
    let suite = PolicySuite::compile(PolicySources::default()).expect("compile");
    let mut node = base_node();
    node["blacklist_sources"] = serde_json::json!(["dtn://evil/app", "dtn://spam/*", "ipn:99.*"]);

    for bad_src in ["dtn://evil/app", "dtn://spam/beacon", "ipn:99.42"] {
        let input = serde_json::json!({
            "bundle": base_bundle(bad_src, "dtn://node-b/", vec![]),
            "node": node,
            "current_dtn_time_ms": 2000,
            "ingress": { "cla_type": "tcpcl" }
        });
        let dec = suite.evaluate_ingress(&input).expect("eval");
        assert_eq!(dec.action, "DROP", "source {bad_src} must be dropped");
        assert!(
            !dec.generate_status_report,
            "blacklisted source must drop silently without status report"
        );
    }

    let ok_input = serde_json::json!({
        "bundle": base_bundle("dtn://friend/app", "dtn://node-c/", vec![]),
        "node": node,
        "current_dtn_time_ms": 2000,
        "ingress": { "cla_type": "tcpcl" }
    });
    let ok_dec = suite.evaluate_ingress(&ok_input).expect("eval");
    assert_eq!(ok_dec.action, "ACCEPT");
}

#[test]
fn hop_count_block_rfc9171_and_local_delivery_priority() {
    let suite = PolicySuite::compile(PolicySources::default()).expect("compile");
    let node = base_node();

    // Transit bundle with hop_count=4, hop_limit=5 -> (4+1)>=5 -> DROP (reason_code 9)
    let drop_input = serde_json::json!({
        "bundle": base_bundle("dtn://src/1", "dtn://remote/1", vec![
            serde_json::json!({ "block_type": 10, "hop_count": 4, "hop_limit": 5 })
        ]),
        "node": node,
        "current_dtn_time_ms": 2000,
    });
    let drop_dec = suite.evaluate_ingress(&drop_input).expect("eval");
    assert_eq!(drop_dec.action, "DROP");
    assert_eq!(drop_dec.reason_code, Some(9));
    assert!(drop_dec.generate_status_report);

    // Local destination with hop_count=5, hop_limit=5 -> DELIVER_LOCAL takes priority (RFC 9171 §5.3 Step 1)
    let local_input = serde_json::json!({
        "bundle": base_bundle("dtn://src/1", "dtn://node-b/", vec![
            serde_json::json!({ "block_type": 10, "hop_count": 5, "hop_limit": 5 })
        ]),
        "node": node,
        "current_dtn_time_ms": 2000,
    });
    let local_dec = suite.evaluate_ingress(&local_input).expect("eval");
    assert_eq!(local_dec.action, "DELIVER_LOCAL");

    // Transit bundle with hop_count=2, hop_limit=5 -> ACCEPT + SET_FIELD hop_count=3
    let accept_input = serde_json::json!({
        "bundle": base_bundle("dtn://src/1", "dtn://remote/1", vec![
            serde_json::json!({ "block_type": 10, "hop_count": 2, "hop_limit": 5 })
        ]),
        "node": node,
        "current_dtn_time_ms": 2000,
    });
    let accept_dec = suite.evaluate_ingress(&accept_input).expect("eval");
    assert_eq!(accept_dec.action, "ACCEPT");
    assert_eq!(accept_dec.mutations.len(), 1);
    assert_eq!(accept_dec.mutations[0].operation, "SET_FIELD");
    assert_eq!(accept_dec.mutations[0].value, Some(serde_json::json!(3)));
}

#[test]
fn storm_prevention_rejects_duplicate_bundle() {
    let suite = PolicySuite::compile(PolicySources::default()).expect("compile");
    let mut node = base_node();
    node["seen_cache"] = serde_json::json!(["dtn://src/1@1000#1"]);

    let dup_input = serde_json::json!({
        "bundle": base_bundle("dtn://src/1", "dtn://remote/1", vec![]),
        "node": node,
        "current_dtn_time_ms": 2000,
    });
    let dec = suite.evaluate_ingress(&dup_input).expect("eval");
    assert_eq!(dec.action, "DROP");
}

#[test]
fn spray_and_wait_type_200_and_type_194_egress_splitting() {
    let suite = PolicySuite::compile(PolicySources::default()).expect("compile");
    let node = base_node();

    // Binary Spray on Block 200 (L=6 -> tx=3, keep=3)
    let binary_input = serde_json::json!({
        "bundle": base_bundle("dtn://src/1", "dtn://dest/1", vec![
            serde_json::json!({
                "block_type": 200,
                "payload": {
                    "replication_control": { "quota": 6, "mode": 2, "phase": 1 }
                }
            })
        ]),
        "node": node,
        "current_dtn_time_ms": 2000,
        "contact": { "peer_eid": "dtn://relay-c/", "cla_type": "tcpcl", "is_broadcast": false }
    });
    let bin_dec = suite.evaluate_egress(&binary_input).expect("eval");
    assert_eq!(bin_dec.action, "FORWARD_REPLICATE");
    assert_eq!(bin_dec.mutations[0].operation, "MUTATE_SPRAY_QUOTA");
    assert_eq!(bin_dec.mutations[0].block_type, 200);
    assert_eq!(bin_dec.mutations[0].transmitted_quota, Some(3));
    assert_eq!(bin_dec.mutations[0].local_quota, Some(3));

    // Binary Spray on Block 194 (L=4 -> tx=2, keep=2)
    let b194_input = serde_json::json!({
        "bundle": base_bundle("dtn://src/1", "dtn://dest/1", vec![
            serde_json::json!({ "block_type": 194, "payload": { "quota": 4 } })
        ]),
        "node": node,
        "current_dtn_time_ms": 2000,
        "contact": { "peer_eid": "dtn://relay-c/", "cla_type": "tcpcl", "is_broadcast": false }
    });
    let b194_dec = suite.evaluate_egress(&b194_input).expect("eval");
    assert_eq!(b194_dec.action, "FORWARD_REPLICATE");
    assert_eq!(b194_dec.mutations[0].block_type, 194);
    assert_eq!(b194_dec.mutations[0].transmitted_quota, Some(2));
    assert_eq!(b194_dec.mutations[0].local_quota, Some(2));

    // WAIT phase (L=1) -> SKIP for relay, FORWARD_DIRECT for destination
    let wait_relay = serde_json::json!({
        "bundle": base_bundle("dtn://src/1", "dtn://dest/1", vec![
            serde_json::json!({ "block_type": 194, "payload": { "quota": 1 } })
        ]),
        "node": node,
        "current_dtn_time_ms": 2000,
        "contact": { "peer_eid": "dtn://relay-c/", "cla_type": "tcpcl", "is_broadcast": false }
    });
    assert_eq!(
        suite.evaluate_egress(&wait_relay).expect("eval").action,
        "SKIP"
    );

    let wait_dest = serde_json::json!({
        "bundle": base_bundle("dtn://src/1", "dtn://dest/1", vec![
            serde_json::json!({ "block_type": 194, "payload": { "quota": 1 } })
        ]),
        "node": node,
        "current_dtn_time_ms": 2000,
        "contact": { "peer_eid": "dtn://dest/1", "cla_type": "tcpcl", "is_broadcast": false }
    });
    assert_eq!(
        suite.evaluate_egress(&wait_dest).expect("eval").action,
        "FORWARD_DIRECT"
    );
}

#[test]
fn aprs_trajectory_and_treb_past_path_loop_prevention() {
    let suite = PolicySuite::compile(PolicySources::default()).expect("compile");
    let mut node = base_node();
    node["record_treb"] = serde_json::json!(true);

    // Valid WIDE1-1 alias hop + no loop in TREB -> ACCEPT with MUTATE_APRS_ALIAS & APPEND_TREB_HOP
    let aprs_input = serde_json::json!({
        "bundle": base_bundle("dtn://f4abc/aprs", "dtn://aprs-igate/", vec![
            serde_json::json!({
                "block_type": 200,
                "payload": {
                    "trajectory_control": {
                        "active_hop_index": 0,
                        "path_elements": [
                            { "target_type": 2, "scope_name": "WIDE", "max_count": 1, "remaining_count": 1, "completed": false },
                            { "target_type": 1, "target_id": "dtn://aprs-igate/", "completed": false }
                        ]
                    }
                }
            })
        ]),
        "node": node,
        "current_dtn_time_ms": 5000,
    });
    let dec = suite.evaluate_ingress(&aprs_input).expect("eval");
    assert_eq!(dec.action, "ACCEPT");
    assert_eq!(dec.route_key.as_deref(), Some("dtn://aprs-igate/"));
    assert!(
        dec.mutations
            .iter()
            .any(|m| m.operation == "MUTATE_APRS_ALIAS")
    );
    assert!(
        dec.mutations
            .iter()
            .any(|m| m.operation == "APPEND_TREB_HOP")
    );

    // Trapped alias WIDE3 -> DROP
    let trapped_input = serde_json::json!({
        "bundle": base_bundle("dtn://f4abc/aprs", "dtn://aprs-igate/", vec![
            serde_json::json!({
                "block_type": 200,
                "payload": {
                    "trajectory_control": {
                        "active_hop_index": 0,
                        "path_elements": [
                            { "target_type": 2, "scope_name": "WIDE", "max_count": 3, "remaining_count": 3, "completed": false }
                        ]
                    }
                }
            })
        ]),
        "node": node,
        "current_dtn_time_ms": 5000,
    });
    assert_eq!(
        suite.evaluate_ingress(&trapped_input).expect("eval").action,
        "DROP"
    );

    // TREB loop detection: local node already in TREB hops -> DROP
    let loop_input = serde_json::json!({
        "bundle": base_bundle("dtn://f4abc/aprs", "dtn://aprs-igate/", vec![
            serde_json::json!({
                "block_type": 201,
                "payload": {
                    "hops": [{ "node_eid": "dtn://node-b/", "arrival_time_ms": 4000 }]
                }
            })
        ]),
        "node": node,
        "current_dtn_time_ms": 5000,
    });
    assert_eq!(
        suite.evaluate_ingress(&loop_input).expect("eval").action,
        "DROP"
    );
}

#[test]
fn cbor_codecs_and_custom_extension_block_policy() {
    // 1. Block 200 roundtrip
    let mut custom_attrs = BTreeMap::new();
    custom_attrs.insert("priority".to_string(), serde_json::json!("emergency"));
    let mesh = MeshRoutingData {
        legacy_bridge_id: Some(LegacyBridgeId::Uint(42)),
        replication_control: Some(ReplicationControl {
            quota: 8,
            mode: Some(2),
            phase: Some(1),
            generation: Some(1),
        }),
        trajectory_control: Some(TrajectoryControl {
            path_elements: vec![
                PathElement::Alias(ScopedAlias {
                    scope_name: "WIDE1".to_string(),
                    max_count: 1,
                    remaining_count: 1,
                    completed: false,
                    serviced_by: None,
                }),
                PathElement::Strict(StrictTarget {
                    target_id: "dtn://igate/".to_string(),
                    completed: false,
                }),
            ],
            active_hop_index: 0,
            allow_substitution: Some(true),
        }),
        opportunistic_threshold: Some(0.65),
        spatial_scope: None,
        custom_attributes: Some(custom_attrs),
    };
    let encoded = mesh.encode_cbor().expect("encode mesh");
    let decoded = MeshRoutingData::decode_cbor(&encoded).expect("decode mesh");
    assert_eq!(decoded, mesh);

    // 2. Block 194 roundtrip
    let p194 = encode_spray_permit(12);
    assert_eq!(decode_spray_permit(&p194).expect("decode 194"), 12);

    // 3. TREB roundtrip
    let treb = TrebData {
        hops: vec![TrebHopEntry {
            node_eid: "dtn://node-a/".to_string(),
            arrival_time_ms: Some(1000),
            departure_time_ms: Some(1020),
            cla_info: Some("lora".to_string()),
        }],
    };
    let enc_treb = treb.encode_cbor().expect("encode treb");
    let dec_treb = TrebData::decode_cbor(&enc_treb).expect("decode treb");
    assert_eq!(dec_treb, treb);

    // 4. Arbitrary custom CBOR block (e.g., Block Type 222) inspected by a custom Rego rule
    let mut raw_custom = Vec::new();
    let val = ciborium::Value::Map(vec![
        (
            ciborium::Value::Integer(1.into()),
            ciborium::Value::Text("sar-emergency".to_string()),
        ),
        (
            ciborium::Value::Text("ttl_hint".to_string()),
            ciborium::Value::Integer(99.into()),
        ),
    ]);
    ciborium::into_writer(&val, &mut raw_custom).expect("cbor write");
    let json_val = decode_cbor_to_json(&raw_custom).expect("decode custom");
    assert_eq!(json_val["1"], "sar-emergency");
    assert_eq!(json_val["ttl_hint"], 99);

    let custom_ingress = r#"
package dtn.ingress
import rego.v1
import data.dtn.helpers

default decision := {
    "action": "DROP",
    "reason_code": 6,
    "reason": "Missing SAR tag",
    "generate_status_report": false,
    "route_key": null,
    "mutations": []
}

decision := {
    "action": "ACCEPT",
    "reason": "SAR emergency custom block verified",
    "generate_status_report": false,
    "route_key": null,
    "mutations": []
} if {
    blk := helpers.get_custom_block(input.bundle, 222)
    blk["1"] == "sar-emergency"
}
"#;
    let sources = PolicySources::default()
        .with_overrides(Some(custom_ingress), None)
        .expect("override");
    let custom_suite = PolicySuite::compile(sources).expect("compile custom");
    let custom_input = serde_json::json!({
        "bundle": base_bundle("dtn://src/1", "dtn://dest/1", vec![
            serde_json::json!({ "block_type": 222, "payload": json_val })
        ]),
        "node": base_node(),
        "current_dtn_time_ms": 2000,
    });
    let res = custom_suite.evaluate_ingress(&custom_input).expect("eval");
    assert_eq!(res.action, "ACCEPT");
}

#[test]
fn egress_direct_delivery_matches_node_eid_to_service_eid() {
    let suite = PolicySuite::compile(PolicySources::default()).expect("compile");
    let node = base_node();

    // IPN node peer (ipn:0.99.0) delivering to service EID (ipn:0.99.1) in WAIT phase (quota = 1)
    let ipn_input = serde_json::json!({
        "bundle": base_bundle("ipn:0.1.1", "ipn:0.99.1", vec![
            serde_json::json!({ "block_type": 194, "payload": { "quota": 1 } })
        ]),
        "node": node,
        "current_dtn_time_ms": 2000,
        "contact": {
            "peer_eid": "ipn:0.99.0",
            "cla_type": "bpa",
            "is_broadcast": false,
            "held_bundle_ids": [],
        }
    });
    let ipn_dec = suite.evaluate_egress(&ipn_input).expect("eval ipn");
    assert_eq!(
        ipn_dec.action, "FORWARD_DIRECT",
        "ipn:0.99.0 must match ipn:0.99.1 as direct destination even in WAIT phase"
    );

    // DTN node peer (dtn://statc/) delivering to service EID (dtn://statc/files) in WAIT phase
    let dtn_input = serde_json::json!({
        "bundle": base_bundle("dtn://stata/app", "dtn://statc/files", vec![
            serde_json::json!({ "block_type": 194, "payload": { "quota": 1 } })
        ]),
        "node": node,
        "current_dtn_time_ms": 2000,
        "contact": {
            "peer_eid": "dtn://statc/",
            "cla_type": "bpa",
            "is_broadcast": false,
            "held_bundle_ids": [],
        }
    });
    let dtn_dec = suite.evaluate_egress(&dtn_input).expect("eval dtn");
    assert_eq!(
        dtn_dec.action, "FORWARD_DIRECT",
        "dtn://statc/ must match dtn://statc/files as direct destination"
    );
}

#[test]
fn spray_and_wait_binary_odd_source_mode_and_loop_guards() {
    let suite = PolicySuite::compile(PolicySources::default()).expect("compile");
    let node = base_node();

    // 1. Binary Spray with odd L=5 -> tx=floor(5/2)=2 (disseminate), keep=3 (disseminate)
    let odd_input = serde_json::json!({
        "bundle": base_bundle("dtn://src/1", "dtn://dest/1", vec![
            serde_json::json!({
                "block_type": 200,
                "payload": { "replication_control": { "quota": 5, "mode": 2, "phase": 1 } }
            })
        ]),
        "node": node,
        "current_dtn_time_ms": 2000,
        "contact": { "peer_eid": "dtn://relay-1/", "cla_type": "tcpcl", "is_broadcast": false }
    });
    let odd_dec = suite.evaluate_egress(&odd_input).expect("eval odd binary");
    assert_eq!(odd_dec.action, "FORWARD_REPLICATE");
    assert_eq!(odd_dec.mutations[0].transmitted_quota, Some(2));
    assert_eq!(odd_dec.mutations[0].local_quota, Some(3));
    assert_eq!(odd_dec.mutations[0].transmitted_phase, Some(1));
    assert_eq!(odd_dec.mutations[0].local_phase, Some(1));

    // 2. Source Spray (mode=1) with L=5 -> tx=1 (wait), keep=4 (disseminate)
    let source_input = serde_json::json!({
        "bundle": base_bundle("dtn://src/1", "dtn://dest/1", vec![
            serde_json::json!({
                "block_type": 200,
                "payload": { "replication_control": { "quota": 5, "mode": 1, "phase": 1 } }
            })
        ]),
        "node": node,
        "current_dtn_time_ms": 2000,
        "contact": { "peer_eid": "dtn://relay-1/", "cla_type": "tcpcl", "is_broadcast": false }
    });
    let src_dec = suite.evaluate_egress(&source_input).expect("eval source");
    assert_eq!(src_dec.action, "FORWARD_REPLICATE");
    assert_eq!(src_dec.mutations[0].transmitted_quota, Some(1));
    assert_eq!(src_dec.mutations[0].local_quota, Some(4));
    assert_eq!(src_dec.mutations[0].transmitted_phase, Some(2));
    assert_eq!(src_dec.mutations[0].local_phase, Some(1));

    // 3. Peer already holds bundle copy -> SKIP
    let held_input = serde_json::json!({
        "bundle": base_bundle("dtn://src/1", "dtn://dest/1", vec![
            serde_json::json!({ "block_type": 194, "payload": { "quota": 4 } })
        ]),
        "node": node,
        "current_dtn_time_ms": 2000,
        "contact": {
            "peer_eid": "dtn://relay-1/",
            "cla_type": "tcpcl",
            "is_broadcast": false,
            "held_bundle_ids": ["dtn://src/1@1000#1"]
        }
    });
    assert_eq!(
        suite
            .evaluate_egress(&held_input)
            .expect("eval held")
            .action,
        "SKIP"
    );

    // 4. Split-horizon Previous Node (Block 6) -> SKIP for relay
    let prev_node_input = serde_json::json!({
        "bundle": base_bundle("dtn://src/1", "dtn://dest/1", vec![
            serde_json::json!({ "block_type": 6, "previous_node_eid": "dtn://relay-1/" }),
            serde_json::json!({ "block_type": 194, "payload": { "quota": 4 } })
        ]),
        "node": node,
        "current_dtn_time_ms": 2000,
        "contact": { "peer_eid": "dtn://relay-1/", "cla_type": "tcpcl", "is_broadcast": false }
    });
    assert_eq!(
        suite
            .evaluate_egress(&prev_node_input)
            .expect("eval prev")
            .action,
        "SKIP"
    );
}

#[test]
fn spray_and_wait_engine_stateful_quota_progression() {
    use dtnpm_mod_rego_routing::{RegoRoutingConfig, RegoRoutingEngine};
    use hardy_bpa::bundle::BundleMetadata;
    use hardy_bpv7::block::{Flags as BlockFlags, Type as BlockType};
    use hardy_bpv7::builder::Builder;
    use hardy_bpv7::crc::CrcType;
    use hardy_bpv7::creation_timestamp::CreationTimestamp;
    use hardy_bpv7::eid::Eid;
    use hardy_bpv7::reader::PlainReader;
    use std::borrow::Cow;

    let engine = RegoRoutingEngine::new(RegoRoutingConfig {
        local_eid: "dtn://node1/".to_string(),
        node_eids: vec!["dtn://node1/".to_string()],
        ..Default::default()
    })
    .expect("engine");

    let mut bldr = Builder::new(
        "dtn://node1/app".parse().unwrap(),
        "dtn://node5/incoming".parse().unwrap(),
    )
    .with_payload(Cow::Borrowed(b"snw-test"));
    bldr = bldr
        .add_extension_block(BlockType::Unrecognised(194))
        .unwrap()
        .with_flags(BlockFlags {
            must_replicate: true,
            ..Default::default()
        })
        .with_crc_type(CrcType::None)
        .build(Cow::Owned(encode_spray_permit(8).into_vec()));
    let (bundle, raw) = bldr.build(CreationTimestamp::now()).unwrap();

    let reader = PlainReader {
        blocks: &bundle.blocks,
        source_data: &raw,
    };
    let meta = BundleMetadata::originated();

    // Ingress seeds spray_tracker with L = 8
    let in_dec = engine
        .evaluate_ingress_bundle(&bundle, &reader, &meta, true)
        .expect("ingress");
    assert_eq!(in_dec.action, "ACCEPT");
    assert_eq!(engine.tracked_spray_quota(&bundle), Some(8));

    // Egress 1 -> node2: L=8 splits to tx=4, local=4
    let r2: Eid = "dtn://node2/".parse().unwrap();
    let e1 = engine
        .evaluate_egress_bundle(&bundle, &reader, &meta, &r2)
        .expect("egress 1");
    assert_eq!(e1.action, "FORWARD_REPLICATE");
    assert_eq!(e1.mutations[0].transmitted_quota, Some(4));
    assert_eq!(engine.tracked_spray_quota(&bundle), Some(4));

    // Egress 2 -> node3: L=4 splits to tx=2, local=2
    let r3: Eid = "dtn://node3/".parse().unwrap();
    let e2 = engine
        .evaluate_egress_bundle(&bundle, &reader, &meta, &r3)
        .expect("egress 2");
    assert_eq!(e2.action, "FORWARD_REPLICATE");
    assert_eq!(e2.mutations[0].transmitted_quota, Some(2));
    assert_eq!(engine.tracked_spray_quota(&bundle), Some(2));

    // Egress 3 -> node4: L=2 splits to tx=1, local=1
    let r4: Eid = "dtn://node4/".parse().unwrap();
    let e3 = engine
        .evaluate_egress_bundle(&bundle, &reader, &meta, &r4)
        .expect("egress 3");
    assert_eq!(e3.action, "FORWARD_REPLICATE");
    assert_eq!(e3.mutations[0].transmitted_quota, Some(1));
    assert_eq!(engine.tracked_spray_quota(&bundle), Some(1));

    // Egress 4 -> another relay in WAIT phase (L=1): SKIP
    let r6: Eid = "dtn://node6/".parse().unwrap();
    let e4 = engine
        .evaluate_egress_bundle(&bundle, &reader, &meta, &r6)
        .expect("egress 4");
    assert_eq!(e4.action, "SKIP");

    // Egress 5 -> destination node (dtn://node5/) in WAIT phase (L=1): FORWARD_DIRECT
    let r5: Eid = "dtn://node5/".parse().unwrap();
    let e5 = engine
        .evaluate_egress_bundle(&bundle, &reader, &meta, &r5)
        .expect("egress 5");
    assert_eq!(e5.action, "FORWARD_DIRECT");
}

#[test]
fn routing_policy_evaluates_default_and_custom_rules() {
    let default_sources = PolicySources::from_dir_or_default(None).expect("embedded sources");
    let default_suite = PolicySuite::compile(default_sources.clone()).expect("embedded suite");
    let routing_input = serde_json::json!({
        "node": {
            "eid": "dtn://node1/",
            "blacklist_sources": ["dtn://blocked/"],
        },
        "peers": [
            {
                "cla_name": "tcpcl-1",
                "cla_type": "tcpclv4",
                "peer_id": 1,
                "peer_eid": "dtn://node2/",
                "cla_addr": "127.0.0.1:4556",
            },
            {
                "cla_name": "tcpcl-1",
                "cla_type": "tcpclv4",
                "peer_id": 2,
                "peer_eid": "dtn://blocked/",
                "cla_addr": "127.0.0.1:4557",
            },
        ],
    });
    assert!(
        default_suite
            .evaluate_routing(&routing_input)
            .expect("eval default routing")
            .is_empty()
    );

    let custom_routing = r#"
package dtn.routing

import data.dtn.helpers

routes contains {
    "pattern": "dtn://node5/**",
    "action": "FORWARD_REPLICATE",
    "next_hop": peer.peer_eid,
    "priority": 100,
    "reason_code": 1,
} if {
    some peer in input.peers
    helpers.peer_allowed(peer, input.node)
}

routes contains {
    "pattern": "dtn://blocked/**",
    "action": "DROP",
    "reason_code": 2,
} if {
    some peer in input.peers
    not helpers.peer_allowed(peer, input.node)
}
"#;
    let custom_suite = PolicySuite::compile(
        default_sources
            .with_all_overrides(None, None, Some(custom_routing))
            .expect("override sources"),
    )
    .expect("custom routing suite");

    let desired = custom_suite
        .evaluate_routing(&routing_input)
        .expect("eval custom routing");
    assert_eq!(desired.len(), 2);
    assert!(desired.iter().any(|r| {
        r.pattern == "dtn://node5/**"
            && r.action == "FORWARD_REPLICATE"
            && r.next_hop.as_deref() == Some("dtn://node2/")
            && r.priority == 100
            && r.reason_code == Some(1)
    }));
    assert!(desired.iter().any(|r| {
        r.pattern == "dtn://blocked/**"
            && r.action == "DROP"
            && r.next_hop.is_none()
            && r.reason_code == Some(2)
    }));
}

#[test]
fn spray_and_wait_routing_example_compiles_and_evaluates() {
    let base = PolicySources::from_dir_or_default(None).expect("embedded sources");
    let snw_rego = include_str!("../policies/spray-and-wait-routing.rego");
    let suite = PolicySuite::compile(
        base.with_all_overrides(None, None, Some(snw_rego))
            .expect("override sources"),
    )
    .expect("compile spray-and-wait-routing.rego");

    let input = serde_json::json!({
        "node": {
            "local_eid": "dtn://node1/",
            "node_eids": ["dtn://node1/"],
            "blacklist_sources": ["dtn://blocked/"],
        },
        "peers": [
            {
                "cla_name": "tcpcl-1",
                "cla_type": "tcpclv4",
                "peer_id": 1,
                "peer_eid": "dtn://node2/",
                "cla_addr": "127.0.0.1:4556",
            },
            {
                "cla_name": "tcpcl-1",
                "cla_type": "tcpclv4",
                "peer_id": 2,
                "peer_eid": "dtn://blocked/",
                "cla_addr": "127.0.0.1:4557",
            },
            {
                "cla_name": "tcpcl-1",
                "cla_type": "tcpclv4",
                "peer_id": 3,
                "peer_eid": "dtn://node1/",
                "cla_addr": "127.0.0.1:4558",
            },
        ],
    });

    let desired = suite.evaluate_routing(&input).expect("eval snw routing");
    assert_eq!(desired.len(), 2);
    assert!(desired.iter().any(|r| {
        r.pattern == "dtn://dest-node/**"
            && r.action == "FORWARD_REPLICATE"
            && r.next_hop.as_deref() == Some("dtn://node2/")
            && r.priority == 100
    }));
    assert!(desired.iter().any(|r| {
        r.pattern == "ipn:0.99.*"
            && r.action == "FORWARD_REPLICATE"
            && r.next_hop.as_deref() == Some("dtn://node2/")
            && r.priority == 100
    }));
}

#[test]
fn aprs_routing_example_compiles_and_evaluates() {
    let base = PolicySources::from_dir_or_default(None).expect("embedded sources");
    let aprs_rego = include_str!("../policies/aprs-routing.rego");
    let suite = PolicySuite::compile(
        base.with_all_overrides(None, None, Some(aprs_rego))
            .expect("override sources"),
    )
    .expect("compile aprs-routing.rego");

    let input = serde_json::json!({
        "node": {
            "local_eid": "dtn://node1/",
            "node_eids": ["dtn://node1/"],
            "blacklist_sources": ["dtn://blocked/"],
        },
        "peers": [
            {
                "cla_name": "kiss-1",
                "cla_type": "ltp",
                "peer_id": 1,
                "peer_eid": "dtn://digipeater-1/",
                "cla_addr": "kiss:1",
            },
            {
                "cla_name": "tcpcl-1",
                "cla_type": "tcpclv4",
                "peer_id": 2,
                "peer_eid": "dtn://unrelated-node/",
                "cla_addr": "127.0.0.1:4556",
            },
            {
                "cla_name": "tcpcl-1",
                "cla_type": "tcpclv4",
                "peer_id": 3,
                "peer_eid": "dtn://blocked/",
                "cla_addr": "127.0.0.1:4557",
            },
        ],
    });

    let desired = suite.evaluate_routing(&input).expect("eval aprs routing");
    assert_eq!(desired.len(), 1);
    assert_eq!(desired[0].pattern, "dtn://aprs-igate/**");
    assert_eq!(desired[0].action, "VIA");
    assert_eq!(desired[0].next_hop.as_deref(), Some("dtn://digipeater-1/"));
    assert_eq!(desired[0].priority, 90);
}

#[test]
fn aprs_and_spray_and_wait_combined_example_compiles_and_evaluates() {
    let base = PolicySources::from_dir_or_default(None).expect("embedded sources");
    let combined_rego = include_str!("../policies/aprs-spray-and-wait-routing.rego");
    let suite = PolicySuite::compile(
        base.with_all_overrides(None, None, Some(combined_rego))
            .expect("override sources"),
    )
    .expect("compile aprs-spray-and-wait-routing.rego");

    let input = serde_json::json!({
        "node": {
            "local_eid": "dtn://node1/",
            "node_eids": ["dtn://node1/"],
            "blacklist_sources": ["dtn://blocked/"],
        },
        "peers": [
            {
                "cla_name": "kiss-1",
                "cla_type": "ltp",
                "peer_id": 1,
                "peer_eid": "dtn://digipeater-1/",
                "cla_addr": "kiss:1",
            },
            {
                "cla_name": "tcpcl-1",
                "cla_type": "tcpclv4",
                "peer_id": 2,
                "peer_eid": "dtn://node2/",
                "cla_addr": "127.0.0.1:4556",
            },
            {
                "cla_name": "tcpcl-1",
                "cla_type": "tcpclv4",
                "peer_id": 3,
                "peer_eid": "dtn://blocked/",
                "cla_addr": "127.0.0.1:4557",
            },
        ],
    });

    let desired = suite
        .evaluate_routing(&input)
        .expect("eval combined routing");

    // 1 APRS VIA route (for digipeater-1) + 4 SnW FORWARD_REPLICATE routes
    // (2 allowed destinations x 2 allowed peers: digipeater-1 & node2)
    assert_eq!(desired.len(), 5);
    assert!(desired.iter().any(|r| {
        r.pattern == "dtn://aprs-igate/**"
            && r.action == "VIA"
            && r.next_hop.as_deref() == Some("dtn://digipeater-1/")
            && r.priority == 90
    }));
    assert!(desired.iter().any(|r| {
        r.pattern == "dtn://dest-node/**"
            && r.action == "FORWARD_REPLICATE"
            && r.next_hop.as_deref() == Some("dtn://node2/")
            && r.priority == 100
    }));
    assert!(desired.iter().any(|r| {
        r.pattern == "ipn:0.99.*"
            && r.action == "FORWARD_REPLICATE"
            && r.next_hop.as_deref() == Some("dtn://node2/")
            && r.priority == 100
    }));
    assert!(
        !desired
            .iter()
            .any(|r| r.next_hop.as_deref() == Some("dtn://blocked/"))
    );
}

#[test]
fn aprs_fast_forward_when_upstream_hop_unmodified_at_b() {
    let suite = PolicySuite::compile(PolicySources::default()).expect("compile");
    let mut node_b = base_node();
    node_b["local_eid"] = serde_json::json!("dtn://statb/");
    node_b["node_eids"] = serde_json::json!(["dtn://statb/"]);
    node_b["callsign"] = serde_json::json!("STATB");
    node_b["record_treb"] = serde_json::json!(true);

    // 1. Strict path [STATA, STATB, STATC] arriving at STATB with active_hop_index=0
    //    must fast-forward to STATB (hop_index=1) and route to STATC.
    let strict_ff_input = serde_json::json!({
        "bundle": base_bundle("dtn://src/app", "dtn://statd/files", vec![
            serde_json::json!({
                "block_type": 200,
                "payload": {
                    "trajectory_control": {
                        "active_hop_index": 0,
                        "path_elements": [
                            { "target_type": 1, "target_id": "STATA", "completed": false },
                            { "target_type": 1, "target_id": "STATB", "completed": false },
                            { "target_type": 1, "target_id": "STATC", "completed": false }
                        ]
                    }
                }
            })
        ]),
        "node": node_b,
        "current_dtn_time_ms": 5000,
    });
    let dec = suite.evaluate_ingress(&strict_ff_input).expect("eval");
    assert_eq!(dec.action, "ACCEPT");
    assert_eq!(dec.route_key.as_deref(), Some("STATC"));
    assert_eq!(dec.aprs_strict_next_hop.as_deref(), Some("STATC"));
    let strict_mut = dec
        .mutations
        .iter()
        .find(|m| m.operation == "MUTATE_APRS_STRICT")
        .expect("MUTATE_APRS_STRICT expected");
    assert_eq!(
        strict_mut.value,
        Some(serde_json::json!({ "actor_id": "STATB", "hop_index": 1 }))
    );
    assert!(
        dec.mutations
            .iter()
            .any(|m| m.operation == "APPEND_TREB_HOP")
    );

    // Egress from STATB: STATC -> FORWARD_UNICAST, unrelated STATX -> SKIP
    let egress_to_c = serde_json::json!({
        "bundle": strict_ff_input["bundle"],
        "node": node_b,
        "current_dtn_time_ms": 5000,
        "contact": { "peer_eid": "dtn://statc/", "cla_type": "tcpcl", "is_broadcast": false }
    });
    assert_eq!(
        suite.evaluate_egress(&egress_to_c).expect("eval c").action,
        "FORWARD_UNICAST"
    );

    let egress_to_x = serde_json::json!({
        "bundle": strict_ff_input["bundle"],
        "node": node_b,
        "current_dtn_time_ms": 5000,
        "contact": { "peer_eid": "dtn://statx/", "cla_type": "tcpcl", "is_broadcast": false }
    });
    assert_eq!(
        suite.evaluate_egress(&egress_to_x).expect("eval x").action,
        "SKIP"
    );

    // 2. Alias + strict path [WIDE1-1, STATB, STATC] arriving at STATB with active_hop_index=0
    //    must fast-forward to STATB (strict hop_index=1) rather than consuming WIDE1-1.
    let alias_ff_input = serde_json::json!({
        "bundle": base_bundle("dtn://src/app", "dtn://statd/files", vec![
            serde_json::json!({
                "block_type": 200,
                "payload": {
                    "trajectory_control": {
                        "active_hop_index": 0,
                        "path_elements": [
                            { "target_type": 2, "scope_name": "WIDE", "max_count": 1, "remaining_count": 1, "completed": false },
                            { "target_type": 1, "target_id": "STATB", "completed": false },
                            { "target_type": 1, "target_id": "STATC", "completed": false }
                        ]
                    }
                }
            })
        ]),
        "node": node_b,
        "current_dtn_time_ms": 5000,
    });
    let alias_dec = suite
        .evaluate_ingress(&alias_ff_input)
        .expect("eval alias ff");
    assert_eq!(alias_dec.action, "ACCEPT");
    assert_eq!(alias_dec.route_key.as_deref(), Some("STATC"));
    assert!(
        alias_dec
            .mutations
            .iter()
            .any(|m| m.operation == "MUTATE_APRS_STRICT"
                && m.value == Some(serde_json::json!({ "actor_id": "STATB", "hop_index": 1 }))),
        "must fast-forward to STATB strict hop instead of mutating WIDE1"
    );
    assert!(
        !alias_dec
            .mutations
            .iter()
            .any(|m| m.operation == "MUTATE_APRS_ALIAS")
    );

    // 3. Final strict hop [STATA, STATB] at STATB -> consumes STATB (hop_index=1),
    //    route_key becomes destination, aprs_strict_next_hop is None.
    let final_ff_input = serde_json::json!({
        "bundle": base_bundle("dtn://src/app", "dtn://statc/files", vec![
            serde_json::json!({
                "block_type": 200,
                "payload": {
                    "trajectory_control": {
                        "active_hop_index": 0,
                        "path_elements": [
                            { "target_type": 1, "target_id": "STATA", "completed": false },
                            { "target_type": 1, "target_id": "STATB", "completed": false }
                        ]
                    }
                }
            })
        ]),
        "node": node_b,
        "current_dtn_time_ms": 5000,
    });
    let final_dec = suite
        .evaluate_ingress(&final_ff_input)
        .expect("eval final ff");
    assert_eq!(final_dec.action, "ACCEPT");
    assert_eq!(final_dec.route_key.as_deref(), Some("dtn://statc/files"));
    assert_eq!(final_dec.aprs_strict_next_hop, None);
}

#[test]
fn mixed_aprs_and_spray_and_wait_egress_precedence_and_fallback() {
    let suite = PolicySuite::compile(PolicySources::default()).expect("compile");
    let mut node_b = base_node();
    node_b["local_eid"] = serde_json::json!("dtn://statb/");
    node_b["node_eids"] = serde_json::json!(["dtn://statb/"]);
    node_b["callsign"] = serde_json::json!("STATB");

    let mk_mixed = |quota: u32, active_idx: u32, completed_b: bool, completed_c: bool| {
        base_bundle(
            "dtn://src/app",
            "dtn://dest-node/files",
            vec![serde_json::json!({
                "block_type": 200,
                "payload": {
                    "replication_control": { "quota": quota, "mode": 2, "phase": if quota > 1 { 1 } else { 2 } },
                    "trajectory_control": {
                        "active_hop_index": active_idx,
                        "path_elements": [
                            { "target_type": 1, "target_id": "STATA", "completed": false },
                            { "target_type": 1, "target_id": "STATB", "completed": completed_b },
                            { "target_type": 1, "target_id": "STATC", "completed": completed_c }
                        ]
                    }
                }
            })],
        )
    };

    // 1. Active strict APRS hop STATC with L=4 -> FORWARD_UNICAST without splitting L
    let active_l4 = mk_mixed(4, 0, false, false);
    let eg_c_l4 = suite
        .evaluate_egress(&serde_json::json!({
            "bundle": active_l4,
            "node": node_b,
            "current_dtn_time_ms": 5000,
            "contact": { "peer_eid": "dtn://statc/", "cla_type": "tcpcl", "is_broadcast": false }
        }))
        .expect("eval c l4");
    assert_eq!(eg_c_l4.action, "FORWARD_UNICAST");
    assert!(
        !eg_c_l4
            .mutations
            .iter()
            .any(|m| m.operation == "MUTATE_SPRAY_QUOTA"),
        "APRS strict hop must preserve full Spray quota"
    );

    // 2. Active strict APRS hop STATC even in WAIT phase (L=1) -> STILL FORWARD_UNICAST
    let active_l1 = mk_mixed(1, 0, false, false);
    let eg_c_l1 = suite
        .evaluate_egress(&serde_json::json!({
            "bundle": active_l1,
            "node": node_b,
            "current_dtn_time_ms": 5000,
            "contact": { "peer_eid": "dtn://statc/", "cla_type": "tcpcl", "is_broadcast": false }
        }))
        .expect("eval c l1");
    assert_eq!(
        eg_c_l1.action, "FORWARD_UNICAST",
        "Wait phase (L<=1) must not block explicit APRS strict hop"
    );

    // 3. Fallback relay STATR when L=4 -> FORWARD_REPLICATE (tx=2, keep=2)
    let eg_r_l4 = suite
        .evaluate_egress(&serde_json::json!({
            "bundle": active_l4,
            "node": node_b,
            "current_dtn_time_ms": 5000,
            "contact": { "peer_eid": "dtn://statr/", "cla_type": "tcpcl", "is_broadcast": false }
        }))
        .expect("eval r l4");
    assert_eq!(eg_r_l4.action, "FORWARD_REPLICATE");
    assert_eq!(eg_r_l4.mutations[0].transmitted_quota, Some(2));
    assert_eq!(eg_r_l4.mutations[0].local_quota, Some(2));

    // 4. Fallback relay STATR when L=1 -> SKIP
    let eg_r_l1 = suite
        .evaluate_egress(&serde_json::json!({
            "bundle": active_l1,
            "node": node_b,
            "current_dtn_time_ms": 5000,
            "contact": { "peer_eid": "dtn://statr/", "cla_type": "tcpcl", "is_broadcast": false }
        }))
        .expect("eval r l1");
    assert_eq!(eg_r_l1.action, "SKIP");

    // 5. Completed APRS path (active_hop_index=3) + L=4 toward STATR -> FORWARD_REPLICATE (tx=2, keep=2)
    let done_l4 = mk_mixed(4, 3, true, true);
    let eg_done_r = suite
        .evaluate_egress(&serde_json::json!({
            "bundle": done_l4,
            "node": node_b,
            "current_dtn_time_ms": 5000,
            "contact": { "peer_eid": "dtn://statr/", "cla_type": "tcpcl", "is_broadcast": false }
        }))
        .expect("eval done r");
    assert_eq!(eg_done_r.action, "FORWARD_REPLICATE");
    assert_eq!(eg_done_r.mutations[0].transmitted_quota, Some(2));
    assert_eq!(eg_done_r.mutations[0].local_quota, Some(2));
}

#[test]
fn aprs_spray_and_wait_combined_decide_precedence_and_fallback() {
    let base = PolicySources::from_dir_or_default(None).expect("embedded sources");
    let combined_rego = include_str!("../policies/aprs-spray-and-wait-routing.rego");
    let suite = PolicySuite::compile(
        base.with_all_overrides(None, None, Some(combined_rego))
            .expect("override"),
    )
    .expect("compile combined");
    assert!(suite.has_custom_decide());

    let node = serde_json::json!({
        "local_eid": "dtn://statb/",
        "node_eids": ["dtn://statb/"],
        "callsign": "STATB",
        "blacklist_sources": [],
    });

    // 1. Destination connected -> direct FORWARD (retain=false)
    let dec_dest = suite
        .evaluate_rib_decide(&serde_json::json!({
            "bundle": {
                "destination": "dtn://dest-node/files",
                "aprs_strict_next_hop": "dtn://statc/",
                "spray_quota": 4,
                "treb_visited_nodes": [],
                "delivered_peers": [],
            },
            "peers": [
                { "peer_eid": "dtn://dest-node/" },
                { "peer_eid": "dtn://statc/" },
                { "peer_eid": "dtn://statr/" }
            ],
            "node": node,
        }))
        .expect("eval dest")
        .expect("Some(decide)");
    assert_eq!(dec_dest.action, "FORWARD");
    assert_eq!(dec_dest.next_hop.as_deref(), Some("dtn://dest-node/"));
    assert_eq!(dec_dest.retain, Some(false));

    // 2. APRS strict hop connected alongside SnW relay (even at L=1) -> APRS wins (retain=false)
    let dec_aprs = suite
        .evaluate_rib_decide(&serde_json::json!({
            "bundle": {
                "destination": "dtn://dest-node/files",
                "aprs_strict_next_hop": "dtn://statc/",
                "spray_quota": 1,
                "treb_visited_nodes": [],
                "delivered_peers": [],
            },
            "peers": [
                { "peer_eid": "dtn://statc/" },
                { "peer_eid": "dtn://statr/" }
            ],
            "node": node,
        }))
        .expect("eval aprs")
        .expect("Some(decide)");
    assert_eq!(dec_aprs.action, "FORWARD");
    assert_eq!(dec_aprs.next_hop.as_deref(), Some("dtn://statc/"));
    assert_eq!(dec_aprs.retain, Some(false));

    // 3. APRS strict hop offline, 2 SnW relays connected, L=4 -> deterministic FORWARD (retain=true)
    //    skipping peers already in delivered_peers / treb_visited_nodes / previous_node
    let dec_snw = suite
        .evaluate_rib_decide(&serde_json::json!({
            "bundle": {
                "destination": "dtn://dest-node/files",
                "aprs_strict_next_hop": "dtn://statc/",
                "spray_quota": 4,
                "previous_node": "dtn://stata/",
                "treb_visited_nodes": ["dtn://statr1/"],
                "delivered_peers": ["dtn://statr2/"],
            },
            "peers": [
                { "peer_eid": "dtn://stata/" },
                { "peer_eid": "dtn://statr1/" },
                { "peer_eid": "dtn://statr2/" },
                { "peer_eid": "dtn://statr3/" },
                { "peer_eid": "dtn://statr4/" }
            ],
            "node": node,
        }))
        .expect("eval snw")
        .expect("Some(decide)");
    assert_eq!(dec_snw.action, "FORWARD");
    assert_eq!(dec_snw.next_hop.as_deref(), Some("dtn://statr3/"));
    assert_eq!(dec_snw.retain, Some(true));

    // 4. APRS strict hop offline, L=1 (Wait phase) -> WAIT
    let dec_wait = suite
        .evaluate_rib_decide(&serde_json::json!({
            "bundle": {
                "destination": "dtn://dest-node/files",
                "aprs_strict_next_hop": "dtn://statc/",
                "spray_quota": 1,
                "treb_visited_nodes": [],
                "delivered_peers": [],
            },
            "peers": [
                { "peer_eid": "dtn://statr/" }
            ],
            "node": node,
        }))
        .expect("eval wait")
        .expect("Some(decide)");
    assert_eq!(dec_wait.action, "WAIT");
}

#[test]
fn unified_default_routing_cla_aliases_source_exclusion_and_fallback() {
    let suite = PolicySuite::compile(PolicySources::default()).expect("compile default");
    assert!(suite.has_custom_decide());

    let node = serde_json::json!({
        "local_eid": "dtn://f4jxq/",
        "node_eids": ["dtn://f4jxq/"],
        "callsign": "F4JXQ",
        "blacklist_sources": [],
        "supported_aliases": ["TCPCL", "VHF", "10M", "QO100"],
        "trapped_aliases": [],
    });

    // 1. Unregistered local-node destination -> WAIT (never leaked outward)
    let dec_local = suite
        .evaluate_rib_decide(&serde_json::json!({
            "bundle": {
                "source": "dtn://f4jxq-3/chat",
                "destination": "dtn://f4jxq/typo",
                "spray_quota": 4,
            },
            "peers": [
                { "peer_eid": "dtn://kc1hag/", "peer_id": 2, "cla_aliases": ["TCPCL"] }
            ],
            "node": node,
        }))
        .expect("eval local")
        .expect("Some(decide)");
    assert_eq!(dec_local.action, "WAIT");

    // 2. CLA/band alias active ("VHF", case-insensitive) -> strictly chooses peer on VHF CLA
    let dec_vhf = suite
        .evaluate_rib_decide(&serde_json::json!({
            "bundle": {
                "source": "dtn://f4jxq-2/chat",
                "destination": "dtn://remote/chat",
                "aprs_active_alias": "vhf",
                "treb_visited_nodes": [],
                "delivered_peers": [],
            },
            "peers": [
                { "peer_eid": "dtn://kc1hag/", "peer_id": 1, "cla_aliases": ["TCPCL"] },
                { "peer_eid": "dtn://f4klo/", "peer_id": 2, "cla_aliases": ["HQFBP", "VHF"] }
            ],
            "node": node,
        }))
        .expect("eval vhf")
        .expect("Some(decide)");
    assert_eq!(dec_vhf.action, "FORWARD");
    assert_eq!(dec_vhf.next_hop.as_deref(), Some("dtn://f4klo/"));
    assert_eq!(dec_vhf.peer_id, Some(2));
    assert_eq!(dec_vhf.retain, Some(true));

    // 3. CLA/band alias active ("QO100") with no matching CLA peer connected -> WAIT
    let dec_qo100_wait = suite
        .evaluate_rib_decide(&serde_json::json!({
            "bundle": {
                "source": "dtn://f4jxq-2/chat",
                "destination": "dtn://remote/chat",
                "aprs_active_alias": "QO100",
                "treb_visited_nodes": [],
                "delivered_peers": [],
            },
            "peers": [
                { "peer_eid": "dtn://kc1hag/", "peer_id": 1, "cla_aliases": ["TCPCL"] }
            ],
            "node": node,
        }))
        .expect("eval qo100 wait")
        .expect("Some(decide)");
    assert_eq!(dec_qo100_wait.action, "WAIT");

    // 4. Spray-and-Wait without Block 6 previous_node must still exclude `source` node
    let dec_snw = suite
        .evaluate_rib_decide(&serde_json::json!({
            "bundle": {
                "source": "dtn://f4jxq-3/chat",
                "destination": "dtn://remote/chat",
                "spray_quota": 4,
                "treb_visited_nodes": [],
                "delivered_peers": [],
            },
            "peers": [
                { "peer_eid": "dtn://f4jxq-3/", "peer_id": 1, "cla_aliases": ["TCPCL"] },
                { "peer_eid": "dtn://kc1hag/", "peer_id": 2, "cla_aliases": ["TCPCL"] }
            ],
            "node": node,
        }))
        .expect("eval snw")
        .expect("Some(decide)");
    assert_eq!(dec_snw.action, "FORWARD");
    assert_eq!(dec_snw.next_hop.as_deref(), Some("dtn://kc1hag/"));
    assert_eq!(dec_snw.retain, Some(true));

    // 5. Plain bundle with offline destination -> FALLBACK to DefaultRib static routes
    let dec_plain = suite
        .evaluate_rib_decide(&serde_json::json!({
            "bundle": {
                "source": "dtn://f4jxq-3/chat",
                "destination": "dtn://remote/chat",
            },
            "peers": [
                { "peer_eid": "dtn://kc1hag/", "peer_id": 2, "cla_aliases": ["TCPCL"] }
            ],
            "node": node,
        }))
        .expect("eval plain")
        .expect("Some(decide)");
    assert_eq!(dec_plain.action, "FALLBACK");

    // 6. Legacy WIDE1-1 is NOT matched by default when supported_aliases is empty
    let default_cfg = dtnpm_mod_rego_routing::RegoRoutingConfig::default();
    assert!(default_cfg.supported_aliases.is_empty());
    assert!(default_cfg.trapped_aliases.is_empty());
    let wide_ing = suite
        .evaluate_ingress(&serde_json::json!({
            "bundle": {
                "primary": {
                    "source": "dtn://stata/app",
                    "destination": "dtn://statc/app",
                    "creation_timestamp": { "time": 1000, "sequence_number": 1 },
                    "lifetime": 60000,
                    "processing_flags": { "delete_report_requested": false }
                },
                "extension_blocks": [{
                    "block_type": 200,
                    "payload": {
                        "trajectory_control": {
                            "active_hop_index": 0,
                            "path_elements": [
                                { "target_type": 2, "scope_name": "WIDE1", "max_count": 1, "remaining_count": 1, "completed": false }
                            ]
                        }
                    }
                }]
            },
            "node": {
                "local_eid": "dtn://f4jxq/",
                "node_eids": ["dtn://f4jxq/"],
                "callsign": "F4JXQ",
                "supported_aliases": default_cfg.supported_aliases,
                "trapped_aliases": default_cfg.trapped_aliases,
                "blacklist_sources": [],
                "seen_cache": [],
            },
            "current_dtn_time_ms": 5000
        }))
        .expect("eval wide ingress");
    assert!(
        !wide_ing
            .mutations
            .iter()
            .any(|m| m.operation == "MUTATE_APRS_ALIAS"),
        "WIDE1-1 must not be serviced by default when supported_aliases is empty"
    );

    // 7. New n-N bounds enforcement in Rego: max_count > 7 or remaining_count > max_count -> DROP
    let mut nn_node = base_node();
    nn_node["supported_aliases"] = serde_json::json!(["VHF", "WIDE"]);
    nn_node["trapped_aliases"] = serde_json::json!(["WIDE3"]);
    for (scope, max_c, rem_c, expected_action) in [
        ("VHF", 2, 2, "ACCEPT"),
        ("WIDE", 2, 2, "ACCEPT"),
        ("WIDE", 3, 3, "DROP"), // trapped by "WIDE3"
        ("VHF", 8, 8, "DROP"),  // violates New n-N max_count <= 7
        ("VHF", 2, 3, "DROP"),  // violates New n-N remaining_count <= max_count
    ] {
        let dec = suite
            .evaluate_ingress(&serde_json::json!({
                "bundle": base_bundle("dtn://stata/app", "dtn://statc/app", vec![
                    serde_json::json!({
                        "block_type": 200,
                        "payload": {
                            "trajectory_control": {
                                "active_hop_index": 0,
                                "path_elements": [
                                    { "target_type": 2, "scope_name": scope, "max_count": max_c, "remaining_count": rem_c, "completed": false }
                                ]
                            }
                        }
                    })
                ]),
                "node": nn_node,
                "current_dtn_time_ms": 5000,
            }))
            .expect("eval nn");
        assert_eq!(
            dec.action, expected_action,
            "failed for {scope}{max_c}-{rem_c}"
        );
    }
}

#[test]
fn local_service_destination_triggers_deliver_local_even_with_aprs_path_and_hop_limit() {
    let suite = PolicySuite::compile(PolicySources::default()).expect("compile");

    // Node with bare admin EID and no explicit callsign (default dtnpm config)
    let f4jxq_node = serde_json::json!({
        "local_eid": "dtn://f4jxq/",
        "node_eids": ["dtn://f4jxq/"],
        "callsign": "",
        "is_digipeater": false,
        "supported_aliases": [],
        "trapped_aliases": [],
        "hop_limit": 16,
        "treb_block_type": 201,
        "record_treb": false,
        "blacklist_sources": [],
        "seen_cache": [],
    });

    // 1. Ping to local service dtn://f4jxq/echo with --aprs-path "f4jxq" and exhausted hop count
    let local_ping = suite
        .evaluate_ingress(&serde_json::json!({
            "bundle": base_bundle("dtn://f4jxq-2/dtnping-1", "dtn://f4jxq/echo", vec![
                serde_json::json!({ "block_type": 10, "hop_count": 5, "hop_limit": 5 }),
                serde_json::json!({
                    "block_type": 200,
                    "payload": {
                        "trajectory_control": {
                            "active_hop_index": 0,
                            "path_elements": [
                                { "target_type": 1, "target_id": "f4jxq", "completed": false }
                            ]
                        }
                    }
                })
            ]),
            "node": f4jxq_node,
            "current_dtn_time_ms": 5000,
        }))
        .expect("eval local ping");
    assert_eq!(local_ping.action, "DELIVER_LOCAL");
    assert_eq!(local_ping.route_key, None);

    // 2. IPN service destination ipn:1.7 on node ipn:1.0
    let ipn_node = serde_json::json!({
        "local_eid": "ipn:1.0",
        "node_eids": ["ipn:1.0"],
        "callsign": "",
        "supported_aliases": [],
        "trapped_aliases": [],
        "blacklist_sources": [],
        "seen_cache": [],
    });
    let local_ipn = suite
        .evaluate_ingress(&serde_json::json!({
            "bundle": base_bundle("ipn:2.1", "ipn:1.7", vec![]),
            "node": ipn_node,
            "current_dtn_time_ms": 5000,
        }))
        .expect("eval local ipn");
    assert_eq!(local_ipn.action, "DELIVER_LOCAL");
    assert_eq!(local_ipn.route_key, None);

    // 2b. 3-element IPN (ipn:0.1.7) matches 2-element node EID (ipn:1.0) per RFC 9758 allocator-0
    let local_ipn_3 = suite
        .evaluate_ingress(&serde_json::json!({
            "bundle": base_bundle("ipn:2.1", "ipn:0.1.7", vec![]),
            "node": ipn_node,
            "current_dtn_time_ms": 5000,
        }))
        .expect("eval local ipn 3-part");
    assert_eq!(local_ipn_3.action, "DELIVER_LOCAL");
    assert_eq!(local_ipn_3.route_key, None);

    // 3. Relay with empty callsign still matches bare strict hop "f4jxq" when destination is remote
    let transit_dec = suite
        .evaluate_ingress(&serde_json::json!({
            "bundle": base_bundle("dtn://f4jxq-2/dtnping-1", "dtn://remote/echo", vec![
                serde_json::json!({
                    "block_type": 200,
                    "payload": {
                        "trajectory_control": {
                            "active_hop_index": 0,
                            "path_elements": [
                                { "target_type": 1, "target_id": "f4jxq", "completed": false },
                                { "target_type": 1, "target_id": "statb", "completed": false }
                            ]
                        }
                    }
                })
            ]),
            "node": f4jxq_node,
            "current_dtn_time_ms": 5000,
        }))
        .expect("eval transit bare strict");
    assert_eq!(transit_dec.action, "ACCEPT");
    assert_eq!(transit_dec.route_key.as_deref(), Some("statb"));
    assert!(
        transit_dec
            .mutations
            .iter()
            .any(|m| m.operation == "MUTATE_APRS_STRICT")
    );
}

#[test]
fn default_routing_aprs_exhausted_falls_back_to_spray_and_wait() {
    let suite = PolicySuite::compile(PolicySources::default()).expect("compile default");
    assert!(suite.has_custom_decide());

    let node = serde_json::json!({
        "local_eid": "dtn://statc/",
        "node_eids": ["dtn://statc/"],
        "callsign": "STATC",
        "blacklist_sources": [],
        "supported_aliases": ["TCPCL", "VHF"],
        "trapped_aliases": [],
    });

    // 1. Active APRS strict hop alongside Spray-and-Wait (L=8) -> APRS strict hop wins (retain=false)
    let dec_aprs = suite
        .evaluate_rib_decide(&serde_json::json!({
            "bundle": {
                "source": "dtn://stata/app",
                "destination": "dtn://state/files",
                "aprs_strict_next_hop": "dtn://statd/",
                "spray_quota": 8,
                "treb_visited_nodes": [],
                "delivered_peers": [],
            },
            "peers": [
                { "peer_eid": "dtn://statr/" },
                { "peer_eid": "dtn://statd/" }
            ],
            "node": node,
        }))
        .expect("eval aprs")
        .expect("Some(decide)");
    assert_eq!(dec_aprs.action, "FORWARD");
    assert_eq!(dec_aprs.next_hop.as_deref(), Some("dtn://statd/"));
    assert_eq!(dec_aprs.retain, Some(false));

    // 2. Exhausted APRS path (aprs_strict_next_hop: null) + L=8 -> Spray-and-Wait takes over (retain=true),
    //    skipping previous_node, treb_visited_nodes, and delivered_peers.
    let dec_snw = suite
        .evaluate_rib_decide(&serde_json::json!({
            "bundle": {
                "source": "dtn://stata/app",
                "destination": "dtn://state/files",
                "aprs_strict_next_hop": null,
                "spray_quota": 8,
                "previous_node": "dtn://statb/",
                "treb_visited_nodes": ["dtn://stata/", "dtn://statb/"],
                "delivered_peers": ["dtn://statd1/"],
            },
            "peers": [
                { "peer_eid": "dtn://statb/" },
                { "peer_eid": "dtn://statd1/" },
                { "peer_eid": "dtn://statd2/" }
            ],
            "node": node,
        }))
        .expect("eval exhausted aprs -> snw")
        .expect("Some(decide)");
    assert_eq!(dec_snw.action, "FORWARD");
    assert_eq!(dec_snw.next_hop.as_deref(), Some("dtn://statd2/"));
    assert_eq!(dec_snw.retain, Some(true));

    // 3. Exhausted APRS path + Wait phase (L=1) -> WAIT when destination is offline,
    //    then direct FORWARD (retain=false) once destination connects.
    let dec_wait = suite
        .evaluate_rib_decide(&serde_json::json!({
            "bundle": {
                "source": "dtn://stata/app",
                "destination": "dtn://state/files",
                "aprs_strict_next_hop": null,
                "spray_quota": 1,
                "treb_visited_nodes": ["dtn://stata/", "dtn://statb/", "dtn://statc/"],
                "delivered_peers": [],
            },
            "peers": [
                { "peer_eid": "dtn://statd2/" }
            ],
            "node": node,
        }))
        .expect("eval exhausted aprs wait")
        .expect("Some(decide)");
    assert_eq!(dec_wait.action, "WAIT");

    let dec_direct = suite
        .evaluate_rib_decide(&serde_json::json!({
            "bundle": {
                "source": "dtn://stata/app",
                "destination": "dtn://state/files",
                "aprs_strict_next_hop": null,
                "spray_quota": 1,
                "treb_visited_nodes": ["dtn://stata/", "dtn://statb/", "dtn://statc/"],
                "delivered_peers": [],
            },
            "peers": [
                { "peer_eid": "dtn://statd2/" },
                { "peer_eid": "dtn://state/" }
            ],
            "node": node,
        }))
        .expect("eval exhausted aprs direct")
        .expect("Some(decide)");
    assert_eq!(dec_direct.action, "FORWARD");
    assert_eq!(dec_direct.next_hop.as_deref(), Some("dtn://state/"));
    assert_eq!(dec_direct.retain, Some(false));

    // 4. Active APRS alias confines forwarding (WAIT if no matching CLA peer),
    //    whereas once alias is exhausted (null), Spray-and-Wait takes over (retain=true).
    let dec_alias_wait = suite
        .evaluate_rib_decide(&serde_json::json!({
            "bundle": {
                "source": "dtn://stata/app",
                "destination": "dtn://state/files",
                "aprs_active_alias": "VHF",
                "spray_quota": 8,
                "treb_visited_nodes": [],
                "delivered_peers": [],
            },
            "peers": [
                { "peer_eid": "dtn://statd2/", "cla_aliases": ["TCPCL"] }
            ],
            "node": node,
        }))
        .expect("eval active alias wait")
        .expect("Some(decide)");
    assert_eq!(dec_alias_wait.action, "WAIT");

    let dec_alias_done = suite
        .evaluate_rib_decide(&serde_json::json!({
            "bundle": {
                "source": "dtn://stata/app",
                "destination": "dtn://state/files",
                "aprs_active_alias": null,
                "spray_quota": 8,
                "treb_visited_nodes": [],
                "delivered_peers": [],
            },
            "peers": [
                { "peer_eid": "dtn://statd2/", "cla_aliases": ["TCPCL"] }
            ],
            "node": node,
        }))
        .expect("eval exhausted alias -> snw")
        .expect("Some(decide)");
    assert_eq!(dec_alias_done.action, "FORWARD");
    assert_eq!(dec_alias_done.next_hop.as_deref(), Some("dtn://statd2/"));
    assert_eq!(dec_alias_done.retain, Some(true));
}

#[test]
fn recovered_hop_limit_only_drops_when_already_reached() {
    let suite = PolicySuite::compile(PolicySources::default()).expect("compile");
    let node = base_node();

    // Recovered bundle already had its hop_count incremented on original arrival (4 < 5): must ACCEPT without mutating.
    let accept_input = serde_json::json!({
        "bundle": base_bundle("dtn://src/1", "dtn://remote/1", vec![
            serde_json::json!({ "block_type": 10, "hop_count": 4, "hop_limit": 5 })
        ]),
        "node": node,
        "is_recovered": true,
        "current_dtn_time_ms": 2000,
    });
    let accept_dec = suite.evaluate_ingress(&accept_input).expect("eval");
    assert_eq!(accept_dec.action, "ACCEPT");
    assert!(accept_dec.mutations.is_empty());

    // Recovered bundle whose hop_count already reached hop_limit (5 >= 5): must DROP.
    let drop_input = serde_json::json!({
        "bundle": base_bundle("dtn://src/1", "dtn://remote/1", vec![
            serde_json::json!({ "block_type": 10, "hop_count": 5, "hop_limit": 5 })
        ]),
        "node": node,
        "is_recovered": true,
        "current_dtn_time_ms": 2000,
    });
    let drop_dec = suite.evaluate_ingress(&drop_input).expect("eval");
    assert_eq!(drop_dec.action, "DROP");
}

#[test]
fn aprs_cla_routing_filters_chat_size_service_and_spray_and_wait() {
    let suite = PolicySuite::compile(PolicySources::default()).expect("compile default");
    let node = serde_json::json!({
        "local_eid": "dtn://n0call-10/",
        "node_eids": ["dtn://n0call-10/"],
        "callsign": "N0CALL-10",
        "blacklist_sources": [],
        "supported_aliases": ["APRS", "TCPCL"],
        "trapped_aliases": [],
    });

    for aprs_cla_type in ["aprs-kiss", "aprs"] {
        let aprs_peer = serde_json::json!({
            "peer_eid": "dtn://aprs-gw/",
            "peer_id": 7,
            "cla_name": "aprs0",
            "cla_type": aprs_cla_type,
            "cla_aliases": ["APRS", "2M"],
        });
        let tcp_peer = serde_json::json!({
            "peer_eid": "dtn://tcp-relay/",
            "peer_id": 8,
            "cla_name": "tcp0",
            "cla_type": "tcpclv4",
            "cla_aliases": ["TCPCL"],
        });

        // 1. `/chat` bundle <= 67 bytes (including exact 67B boundary) routes to APRS peer via APRS alias.
        for plen in [1usize, 42, 67] {
            let dec = suite
                .evaluate_rib_decide(&serde_json::json!({
                    "bundle": {
                        "source": "dtn://n0call-10/chat",
                        "destination": "dtn://f4abc-7/chat",
                        "payload_len": plen,
                        "aprs_active_alias": "APRS",
                        "treb_visited_nodes": [],
                        "delivered_peers": [],
                    },
                    "peers": [aprs_peer.clone(), tcp_peer.clone()],
                    "node": node,
                }))
                .expect("eval chat <= 67B")
                .expect("Some(decide)");
            assert_eq!(
                dec.action, "FORWARD",
                "cla_type={aprs_cla_type} plen={plen}"
            );
            assert_eq!(dec.next_hop.as_deref(), Some("dtn://aprs-gw/"));
            assert_eq!(dec.peer_id, Some(7));
        }

        // 2. `/chat` bundle > 67 bytes (68B) must NOT select the APRS peer (waits when only APRS peer matches).
        let oversized_wait = suite
            .evaluate_rib_decide(&serde_json::json!({
                "bundle": {
                    "source": "dtn://n0call-10/chat",
                    "destination": "dtn://f4abc-7/chat",
                    "payload_len": 68,
                    "aprs_active_alias": "APRS",
                    "treb_visited_nodes": [],
                    "delivered_peers": [],
                },
                "peers": [aprs_peer.clone(), tcp_peer.clone()],
                "node": node,
            }))
            .expect("eval chat > 67B")
            .expect("Some(decide)");
        assert_eq!(
            oversized_wait.action, "WAIT",
            "oversized >67B /chat must not select {aprs_cla_type} peer"
        );

        // 2b. Oversized `/chat` bundle falls back to a non-APRS peer advertising the same alias if present.
        let tcp_aprs_relay = serde_json::json!({
            "peer_eid": "dtn://tcp-aprs-relay/",
            "peer_id": 9,
            "cla_name": "tcp1",
            "cla_type": "tcpclv4",
            "cla_aliases": ["TCPCL", "APRS"],
        });
        let oversized_fallback = suite
            .evaluate_rib_decide(&serde_json::json!({
                "bundle": {
                    "source": "dtn://n0call-10/chat",
                    "destination": "dtn://f4abc-7/chat",
                    "payload_len": 68,
                    "aprs_active_alias": "APRS",
                    "treb_visited_nodes": [],
                    "delivered_peers": [],
                },
                "peers": [aprs_peer.clone(), tcp_aprs_relay.clone()],
                "node": node,
            }))
            .expect("eval oversized fallback")
            .expect("Some(decide)");
        assert_eq!(oversized_fallback.action, "FORWARD");
        assert_eq!(
            oversized_fallback.next_hop.as_deref(),
            Some("dtn://tcp-aprs-relay/")
        );

        // 3. Non-`/chat` bundles (`/files`, `/echo`) <= 67B must NOT select the APRS peer.
        for non_chat_dest in [
            "dtn://f4abc-7/files",
            "dtn://f4abc-7/echo",
            "dtn://f4abc-7/chat2",
        ] {
            let dec = suite
                .evaluate_rib_decide(&serde_json::json!({
                    "bundle": {
                        "source": "dtn://n0call-10/app",
                        "destination": non_chat_dest,
                        "payload_len": 16,
                        "aprs_active_alias": "APRS",
                        "treb_visited_nodes": [],
                        "delivered_peers": [],
                    },
                    "peers": [aprs_peer.clone()],
                    "node": node,
                }))
                .expect("eval non-chat")
                .expect("Some(decide)");
            assert_eq!(
                dec.action, "WAIT",
                "non-/chat destination {non_chat_dest} must not select {aprs_cla_type} peer"
            );
        }

        // 4. Plain Spray-and-Wait bundle excludes the APRS peer by default (even for `/chat` <= 67B).
        let snw_only_aprs = suite
            .evaluate_rib_decide(&serde_json::json!({
                "bundle": {
                    "source": "dtn://n0call-10/chat",
                    "destination": "dtn://f4abc-7/chat",
                    "payload_len": 20,
                    "spray_quota": 4,
                    "treb_visited_nodes": [],
                    "delivered_peers": [],
                },
                "peers": [aprs_peer.clone()],
                "node": node,
            }))
            .expect("eval snw only aprs")
            .expect("Some(decide)");
        assert_eq!(
            snw_only_aprs.action, "WAIT",
            "SnW must exclude {aprs_cla_type} peer by default"
        );

        // 4b. Spray-and-Wait with both APRS and TCPCL peers picks the TCPCL peer, skipping APRS.
        let snw_prefers_tcp = suite
            .evaluate_rib_decide(&serde_json::json!({
                "bundle": {
                    "source": "dtn://n0call-10/chat",
                    "destination": "dtn://f4abc-7/chat",
                    "payload_len": 20,
                    "spray_quota": 4,
                    "treb_visited_nodes": [],
                    "delivered_peers": [],
                },
                "peers": [aprs_peer.clone(), tcp_peer.clone()],
                "node": node,
            }))
            .expect("eval snw prefers tcp")
            .expect("Some(decide)");
        assert_eq!(snw_prefers_tcp.action, "FORWARD");
        assert_eq!(
            snw_prefers_tcp.next_hop.as_deref(),
            Some("dtn://tcp-relay/")
        );

        // 5. Fallback static route targeting an APRS CLA peer allows `/chat` <= 67B and blocks >67B or `/files`.
        let fb_ok = suite
            .evaluate_rib_decide(&serde_json::json!({
                "bundle": {
                    "source": "dtn://n0call-10/chat",
                    "destination": "dtn://f4abc-7/chat",
                    "payload_len": 67,
                },
                "peers": [aprs_peer.clone()],
                "fallback": {
                    "peer_id": 7,
                    "next_hop": "dtn://aprs-gw/",
                    "cla_type": aprs_cla_type,
                },
                "node": node,
            }))
            .expect("eval fallback ok")
            .expect("Some(decide)");
        assert_eq!(fb_ok.action, "FALLBACK");

        let fb_oversized = suite
            .evaluate_rib_decide(&serde_json::json!({
                "bundle": {
                    "source": "dtn://n0call-10/chat",
                    "destination": "dtn://f4abc-7/chat",
                    "payload_len": 68,
                },
                "peers": [aprs_peer.clone()],
                "fallback": {
                    "peer_id": 7,
                    "next_hop": "dtn://aprs-gw/",
                    "cla_type": aprs_cla_type,
                },
                "node": node,
            }))
            .expect("eval fallback oversized")
            .expect("Some(decide)");
        assert_eq!(fb_oversized.action, "WAIT");

        let fb_non_chat = suite
            .evaluate_rib_decide(&serde_json::json!({
                "bundle": {
                    "source": "dtn://n0call-10/files",
                    "destination": "dtn://f4abc-7/files",
                    "payload_len": 12,
                },
                "peers": [aprs_peer.clone()],
                "fallback": {
                    "peer_id": 7,
                    "next_hop": "dtn://aprs-gw/",
                    "cla_type": aprs_cla_type,
                },
                "node": node,
            }))
            .expect("eval fallback non-chat")
            .expect("Some(decide)");
        assert_eq!(fb_non_chat.action, "WAIT");
    }
}

#[test]
fn aprs_cla_snw_explicit_allowlist_and_egress_defense_in_depth() {
    // Explicit SnW allowlist policy permits APRS CLA peer for `/chat` <= 67B only.
    let custom_routing = dtnpm_mod_rego_routing::policy::EMBEDDED_ROUTING_REGO.replace(
        "aprs_snw_allowed_peers := set()",
        "aprs_snw_allowed_peers := {\"dtn://aprs-gw/\"}",
    );
    let suite = PolicySuite::compile(
        PolicySources::default()
            .with_all_overrides(None, None, Some(&custom_routing))
            .expect("override"),
    )
    .expect("compile allowlist policy");

    let node = serde_json::json!({
        "local_eid": "dtn://n0call-10/",
        "node_eids": ["dtn://n0call-10/"],
        "callsign": "N0CALL-10",
        "blacklist_sources": [],
    });
    let aprs_peer = serde_json::json!({
        "peer_eid": "dtn://aprs-gw/",
        "peer_id": 7,
        "cla_name": "aprs0",
        "cla_type": "aprs-kiss",
        "cla_aliases": ["APRS"],
    });

    let allow_chat = suite
        .evaluate_rib_decide(&serde_json::json!({
            "bundle": {
                "source": "dtn://n0call-10/chat",
                "destination": "dtn://f4abc-7/chat",
                "payload_len": 30,
                "spray_quota": 4,
            },
            "peers": [aprs_peer.clone()],
            "node": node,
        }))
        .expect("eval allowlisted snw chat")
        .expect("Some(decide)");
    assert_eq!(allow_chat.action, "FORWARD");
    assert_eq!(allow_chat.next_hop.as_deref(), Some("dtn://aprs-gw/"));

    // Even when allowlisted for SnW, `/files` or >67B must still be excluded from APRS CLA.
    let block_files = suite
        .evaluate_rib_decide(&serde_json::json!({
            "bundle": {
                "source": "dtn://n0call-10/files",
                "destination": "dtn://f4abc-7/files",
                "payload_len": 30,
                "spray_quota": 4,
            },
            "peers": [aprs_peer.clone()],
            "node": node,
        }))
        .expect("eval allowlisted snw files")
        .expect("Some(decide)");
    assert_eq!(block_files.action, "WAIT");

    // Defense-in-depth egress guard in `egress.rego`.
    let default_suite = PolicySuite::compile(PolicySources::default()).expect("default suite");
    let mut chat_67 = base_bundle("dtn://n0call-10/chat", "dtn://f4abc-7/chat", vec![]);
    chat_67["payload_len"] = serde_json::json!(67);
    let eg_ok = default_suite
        .evaluate_egress(&serde_json::json!({
            "bundle": chat_67,
            "node": base_node(),
            "current_dtn_time_ms": 2000,
            "contact": {
                "peer_eid": "dtn://aprs-gw/",
                "cla_type": "aprs-kiss",
                "is_broadcast": false,
            }
        }))
        .expect("eval egress ok");
    assert_eq!(eg_ok.action, "FORWARD");

    let mut chat_68 = base_bundle("dtn://n0call-10/chat", "dtn://f4abc-7/chat", vec![]);
    chat_68["payload_len"] = serde_json::json!(68);
    let eg_big = default_suite
        .evaluate_egress(&serde_json::json!({
            "bundle": chat_68,
            "node": base_node(),
            "current_dtn_time_ms": 2000,
            "contact": {
                "peer_eid": "dtn://aprs-gw/",
                "cla_type": "aprs-kiss",
                "is_broadcast": false,
            }
        }))
        .expect("eval egress oversized");
    assert_eq!(eg_big.action, "SKIP");

    let mut files_10 = base_bundle("dtn://n0call-10/files", "dtn://f4abc-7/files", vec![]);
    files_10["payload_len"] = serde_json::json!(10);
    let eg_files = default_suite
        .evaluate_egress(&serde_json::json!({
            "bundle": files_10,
            "node": base_node(),
            "current_dtn_time_ms": 2000,
            "contact": {
                "peer_eid": "dtn://aprs-gw/",
                "cla_type": "aprs-kiss",
                "is_broadcast": false,
            }
        }))
        .expect("eval egress files");
    assert_eq!(eg_files.action, "SKIP");

    // Combined `aprs-spray-and-wait-routing.rego` policy also excludes APRS CLA from SnW by default.
    let combined_rego = include_str!("../policies/aprs-spray-and-wait-routing.rego");
    let combined_suite = PolicySuite::compile(
        PolicySources::default()
            .with_all_overrides(None, None, Some(combined_rego))
            .expect("override combined"),
    )
    .expect("compile combined");
    let combined_routes = combined_suite
        .evaluate_routing(&serde_json::json!({
            "node": node,
            "peers": [aprs_peer.clone()],
        }))
        .expect("eval combined routes");
    assert!(
        combined_routes
            .iter()
            .all(|r| r.action != "FORWARD_REPLICATE"),
        "combined routing must exclude APRS CLA from SnW FORWARD_REPLICATE routes by default"
    );
    let combined_snw = combined_suite
        .evaluate_rib_decide(&serde_json::json!({
            "bundle": {
                "source": "dtn://n0call-10/chat",
                "destination": "dtn://dest-node/chat",
                "payload_len": 20,
                "spray_quota": 4,
            },
            "peers": [aprs_peer],
            "node": node,
        }))
        .expect("eval combined snw")
        .expect("Some(decide)");
    assert_eq!(combined_snw.action, "WAIT");
}

#[test]
fn aprs_chat_eligibility_rejects_zero_payload_and_nested_or_non_dtn_chat_eids() {
    let suite = PolicySuite::compile(PolicySources::default()).expect("default suite");
    let node = serde_json::json!({
        "local_eid": "dtn://n0call-10/",
        "node_eids": ["dtn://n0call-10/"],
        "callsign": "N0CALL-10",
        "blacklist_sources": [],
    });
    let aprs_peer = serde_json::json!({
        "peer_eid": "dtn://aprs-gw/",
        "peer_id": 7,
        "cla_name": "aprs0",
        "cla_type": "aprs-kiss",
        "cla_aliases": ["APRS"],
    });

    // 1. payload_len == 0 must be rejected in both RIB decide and egress.
    let zero_rib = suite
        .evaluate_rib_decide(&serde_json::json!({
            "bundle": {
                "source": "dtn://n0call-10/chat",
                "destination": "dtn://f4abc-7/chat",
                "payload_len": 0,
                "aprs_active_alias": "APRS",
            },
            "peers": [aprs_peer.clone()],
            "node": node,
        }))
        .expect("eval zero payload rib")
        .expect("Some(decide)");
    assert_eq!(zero_rib.action, "WAIT");

    let mut zero_egress_bundle = base_bundle("dtn://n0call-10/chat", "dtn://f4abc-7/chat", vec![]);
    zero_egress_bundle["payload_len"] = serde_json::json!(0);
    let zero_egress = suite
        .evaluate_egress(&serde_json::json!({
            "bundle": zero_egress_bundle,
            "node": base_node(),
            "current_dtn_time_ms": 2000,
            "contact": {
                "peer_eid": "dtn://aprs-gw/",
                "cla_type": "aprs-kiss",
                "is_broadcast": false,
            }
        }))
        .expect("eval zero payload egress");
    assert_eq!(zero_egress.action, "SKIP");

    // 2. Nested `dtn://f4abc-7/sub/chat`, empty-node `dtn:///chat`, and non-dtn `/chat` EIDs
    //    must all be rejected even when payload_len is within 1..=67.
    for invalid_dest in [
        "dtn://f4abc-7/sub/chat",
        "dtn:///chat",
        "ipn:0.1.0/chat",
        "dtn://f4abc-7/chat/extra",
    ] {
        let rib_dec = suite
            .evaluate_rib_decide(&serde_json::json!({
                "bundle": {
                    "source": "dtn://n0call-10/chat",
                    "destination": invalid_dest,
                    "payload_len": 12,
                    "aprs_active_alias": "APRS",
                },
                "peers": [aprs_peer.clone()],
                "node": node,
            }))
            .expect("eval invalid dest rib")
            .expect("Some(decide)");
        assert_eq!(
            rib_dec.action, "WAIT",
            "RIB must reject non-canonical chat destination '{invalid_dest}'"
        );

        let mut eg_bundle = base_bundle("dtn://n0call-10/chat", invalid_dest, vec![]);
        eg_bundle["payload_len"] = serde_json::json!(12);
        let eg_dec = suite
            .evaluate_egress(&serde_json::json!({
                "bundle": eg_bundle,
                "node": base_node(),
                "current_dtn_time_ms": 2000,
                "contact": {
                    "peer_eid": "dtn://aprs-gw/",
                    "cla_type": "aprs-kiss",
                    "is_broadcast": false,
                }
            }))
            .expect("eval invalid dest egress");
        assert_eq!(
            eg_dec.action, "SKIP",
            "egress must skip non-canonical chat destination '{invalid_dest}'"
        );
    }
}

//! Integration tests verifying persistent per-bundle working state across
//! Hardy BPA restarts (`spray_tracker`, `delivered_peers`, `seen_cache`, `delivered_local`).

use core::num::NonZeroU64;
use std::borrow::Cow;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dtnpm_core::internal_storage::InternalStorage;
use dtnpm_core::mesh_blocks::{apply_routing_extensions, extract_routing_extensions};
use dtnpm_mod_rego_routing::{
    INITIAL_SCHEMA_SQL, RegoRib, RegoRoutingConfig, RegoRoutingModule, WORKING_STATE_SCHEMA_SQL,
    WorkingStateStore, build_filter_pack,
};
use hardy_async::async_trait;
use hardy_async::sync::spin::Once;
use hardy_bpa::Bytes;
use hardy_bpa::bpa::Bpa;
use hardy_bpa::cla::{
    Acceptance, Cla, ClaAddress, ClaInit, ForwardBundleResult, Result as ClaResult, Sink as ClaSink,
};
use hardy_bpa::stream::{Receiver, Segment, buffer_stream};
use hardy_bpv7::builder::Builder;
use hardy_bpv7::creation_timestamp::CreationTimestamp;
use hardy_bpv7::eid::{Eid, NodeId};
use hardy_bpv7::parse::parse;
use hardy_localdisk_storage::LocalDiskStorage;
use hardy_sqlite_storage::SqliteStorage;
use rusqlite::Connection;
use tokio::sync::mpsc::{Receiver as MpscReceiver, Sender as MpscSender, channel};
use tokio::time::timeout;

struct MockCla {
    sink: Once<Box<dyn ClaSink>>,
    forwarded_tx: MpscSender<(String, Bytes)>,
}

impl MockCla {
    fn new() -> (Arc<Self>, MpscReceiver<(String, Bytes)>) {
        let (tx, rx) = channel(32);
        (
            Arc::new(Self {
                sink: Once::new(),
                forwarded_tx: tx,
            }),
            rx,
        )
    }

    async fn connect_peer(&self, node_id: NodeId) {
        let sink = self.sink.get().expect("CLA not registered");
        sink.add_peer(
            ClaAddress::Private(Bytes::from(node_id.to_string())),
            &[node_id],
        )
        .await
        .expect("add_peer failed");
    }
}

#[async_trait]
impl Cla for MockCla {
    async fn on_register(
        &self,
        sink: Box<dyn ClaSink>,
        _node_ids: &[NodeId],
        _max_bundle_size: Option<NonZeroU64>,
    ) {
        self.sink.call_once(|| sink);
    }

    async fn on_unregister(&self) {}

    async fn forward(
        &self,
        _lane: Option<u32>,
        cla_addr: &ClaAddress,
        _bundle_id: &hardy_bpv7::bundle::Id,
        total_len: u64,
        stream: &mut dyn Receiver<Segment>,
    ) -> ClaResult<ForwardBundleResult> {
        let data = buffer_stream(stream, total_len).await?;
        let addr_str = match cla_addr {
            ClaAddress::Private(b) => String::from_utf8_lossy(b).into_owned(),
            other => format!("{other:?}"),
        };
        let _ = self.forwarded_tx.send((addr_str, data)).await;
        Ok(ForwardBundleResult::Sent)
    }
}

fn extract_tx_spray_quota(raw: &Bytes) -> Option<u32> {
    let parsed = parse(raw.clone()).ok()?;
    let summary = extract_routing_extensions(&parsed.bundle, raw);
    summary
        .mesh_routing
        .and_then(|m| m.replication_control)
        .map(|r| r.quota)
        .or(summary.spray_permit)
}

#[test]
fn working_state_store_roundtrip_ttl_prune_and_caps() {
    let conn = Connection::open_in_memory().expect("open in-memory sqlite");
    conn.execute_batch(INITIAL_SCHEMA_SQL)
        .expect("initial schema");
    conn.execute_batch(WORKING_STATE_SCHEMA_SQL)
        .expect("working state schema");
    let conn = Arc::new(Mutex::new(conn));
    let store = WorkingStateStore::new(conn.clone());

    let now_ms = 1_700_000_000_000_i64;
    let short_exp = now_ms + 5_000;
    let long_exp = now_ms + 60_000;

    store
        .record_seen("dtn://src/1@100#1", short_exp, now_ms, 100)
        .expect("record seen 1");
    store
        .record_seen("dtn://src/2@200#2", long_exp, now_ms + 1, 100)
        .expect("record seen 2");
    store
        .upsert_spray_quota("dtn://src/1@100#1", 3, short_exp, now_ms, 100)
        .expect("upsert quota 1");
    store
        .upsert_spray_quota("dtn://src/2@200#2", 7, long_exp, now_ms + 1, 100)
        .expect("upsert quota 2");
    store
        .record_delivered_peer("dtn://src/1@100#1", "dtn://relay1/", short_exp, now_ms, 100)
        .expect("record peer 1");
    store
        .record_delivered_peer(
            "dtn://src/2@200#2",
            "dtn://relay2/",
            long_exp,
            now_ms + 1,
            100,
        )
        .expect("record peer 2");
    store
        .mark_delivered_local("dtn://src/2@200#2", long_exp, now_ms + 2, 100)
        .expect("mark delivered local");

    let snap = store
        .load_snapshot(now_ms, 100, 100)
        .expect("load snapshot");
    assert_eq!(snap.seen.len(), 2);
    assert_eq!(snap.spray_quotas.len(), 2);
    assert_eq!(snap.delivered_peers.len(), 2);
    assert_eq!(snap.delivered_local, vec!["dtn://src/2@200#2".to_string()]);

    // Prune expired rows past short_exp
    let pruned = store.prune_expired(short_exp + 1).expect("prune expired");
    assert!(pruned >= 3);
    let snap_after_prune = store
        .load_snapshot(short_exp + 1, 100, 100)
        .expect("load after prune");
    assert_eq!(snap_after_prune.seen, vec!["dtn://src/2@200#2".to_string()]);
    assert_eq!(
        snap_after_prune.spray_quotas,
        vec![("dtn://src/2@200#2".to_string(), 7)]
    );
    assert_eq!(
        snap_after_prune.delivered_peers,
        vec![("dtn://src/2@200#2".to_string(), "dtn://relay2/".to_string())]
    );
    assert_eq!(
        snap_after_prune.delivered_local,
        vec!["dtn://src/2@200#2".to_string()]
    );

    // Verify hard row-count bounding (minimum cap enforced at 16)
    for i in 0..25_i64 {
        let key = format!("dtn://flood/{i}@{}#{i}", now_ms + i);
        store
            .record_seen(&key, long_exp, now_ms + 100 + i, 16)
            .expect("record bounded seen");
        store
            .upsert_spray_quota(
                &key,
                u32::try_from(i).unwrap_or(1),
                long_exp,
                now_ms + 100 + i,
                16,
            )
            .expect("upsert bounded state");
    }

    let snap_capped = store
        .load_snapshot(now_ms + 200, 16, 16)
        .expect("load capped");
    assert_eq!(snap_capped.seen.len(), 16);
    assert_eq!(snap_capped.spray_quotas.len(), 16);
    assert!(!snap_capped.seen.contains(&"dtn://src/2@200#2".to_string()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spray_and_wait_quota_delivered_peers_and_seen_cache_survive_bpa_restart() {
    let temp = tempfile::tempdir().expect("tempdir");
    let db_dir = temp.path().join("meta");
    let payload_dir = temp.path().join("payloads");
    let app_dir = temp.path().join("app");
    std::fs::create_dir_all(&db_dir).expect("mkdir meta");
    std::fs::create_dir_all(&payload_dir).expect("mkdir payloads");
    std::fs::create_dir_all(&app_dir).expect("mkdir app");

    let routing_rego = include_str!("../policies/aprs-spray-and-wait-routing.rego").to_string();
    let local_node: NodeId = "dtn://relay-a/".parse().expect("local node");
    let relay1: NodeId = "dtn://relay1/".parse().expect("relay1");
    let relay2: NodeId = "dtn://relay2/".parse().expect("relay2");
    let relay3: NodeId = "dtn://relay3/".parse().expect("relay3");
    let dest_node: NodeId = "dtn://dest-node/".parse().expect("dest node");

    let src_node: NodeId = "dtn://src/".parse().expect("src node");
    let src_eid: Eid = "dtn://src/app".parse().expect("src eid");
    let dst_eid: Eid = "dtn://dest-node/files".parse().expect("dst eid");

    let mut builder = Builder::new(src_eid, dst_eid)
        .with_lifetime(Duration::from_secs(3600))
        .with_payload(Cow::Borrowed(b"spray-restart-payload"));
    builder =
        apply_routing_extensions(builder, None, None, Some(4)).expect("apply routing extensions");
    let (bundle_obj, raw_vec) = builder
        .build(CreationTimestamp::now())
        .expect("build snw bundle");
    let raw_bytes = Bytes::from(raw_vec);

    // --- Run 1: ingest L=4, spray to relay1 (tx=2, remaining L=2), then shut down ---
    {
        let internal_storage = InternalStorage::new_disk(&app_dir).expect("app storage 1");
        let meta_store = Arc::new(
            SqliteStorage::new(Some(db_dir.clone()), Some("bundles.db".to_string()), true)
                .expect("sqlite metadata storage"),
        );
        let bundle_store = Arc::new(LocalDiskStorage::new(
            Some(payload_dir.clone()),
            Some(false),
            true,
        ));
        let cfg = RegoRoutingConfig {
            local_eid: "dtn://relay-a/".to_string(),
            node_eids: vec!["dtn://relay-a/".to_string()],
            custom_routing_rego: Some(routing_rego.clone()),
            ..Default::default()
        };
        let module = Arc::new(RegoRoutingModule::with_config(cfg).expect("module 1"));
        module
            .attach_storage(internal_storage.connection())
            .expect("attach storage 1");

        let (cla, mut forwarded_rx) = MockCla::new();
        let engine = module.engine().clone();
        let bpa = Arc::new(
            Bpa::builder()
                .node_ids([local_node.clone()].as_slice().try_into().unwrap())
                .metadata_storage(meta_store)
                .bundle_storage(bundle_store)
                .poll_channel_depth(NonZeroU64::new(16).unwrap().try_into().unwrap())
                .add_filters(build_filter_pack(module.engine().clone()))
                .cla("mock", cla.clone(), None, ClaInit::default())
                .routing_agent("rego_routing".to_string(), module.routing_agent().clone())
                .rib(move |default_rib| Arc::new(RegoRib::new(default_rib, engine)))
                .build()
                .await
                .expect("build bpa 1"),
        );

        bpa.start(true).await;

        let mut inbound = raw_bytes.clone();
        let sink = cla.sink.get().expect("cla sink 1");
        assert_eq!(
            sink.dispatch(Some(&src_node), None, &mut inbound)
                .await
                .expect("dispatch 1"),
            Acceptance::Accepted
        );
        assert_eq!(module.engine().tracked_spray_quota(&bundle_obj), Some(4));

        cla.connect_peer(relay1.clone()).await;
        let (peer_addr, fwd_bytes) = timeout(Duration::from_secs(3), forwarded_rx.recv())
            .await
            .expect("relay1 forward timeout")
            .expect("relay1 channel");
        assert_eq!(peer_addr, "dtn://relay1/");
        assert_eq!(extract_tx_spray_quota(&fwd_bytes), Some(2));
        assert_eq!(module.engine().tracked_spray_quota(&bundle_obj), Some(2));

        bpa.shutdown().await;
    }

    // --- Run 2: fresh BPA & RegoRoutingModule on same disk storage ---
    {
        let internal_storage = InternalStorage::new_disk(&app_dir).expect("app storage 2");
        let meta_store = Arc::new(
            SqliteStorage::new(Some(db_dir.clone()), Some("bundles.db".to_string()), true)
                .expect("sqlite metadata storage"),
        );
        let bundle_store = Arc::new(LocalDiskStorage::new(
            Some(payload_dir.clone()),
            Some(false),
            true,
        ));
        let cfg = RegoRoutingConfig {
            local_eid: "dtn://relay-a/".to_string(),
            node_eids: vec!["dtn://relay-a/".to_string()],
            custom_routing_rego: Some(routing_rego),
            ..Default::default()
        };
        let module = Arc::new(RegoRoutingModule::with_config(cfg).expect("module 2"));
        module
            .attach_storage(internal_storage.connection())
            .expect("attach storage 2");

        // Hydrated from SQLite BEFORE bpa.start(true)
        assert_eq!(module.engine().tracked_spray_quota(&bundle_obj), Some(2));

        let (cla, mut forwarded_rx) = MockCla::new();
        let engine = module.engine().clone();
        let bpa = Arc::new(
            Bpa::builder()
                .node_ids([local_node].as_slice().try_into().unwrap())
                .metadata_storage(meta_store)
                .bundle_storage(bundle_store)
                .poll_channel_depth(NonZeroU64::new(16).unwrap().try_into().unwrap())
                .add_filters(build_filter_pack(module.engine().clone()))
                .cla("mock", cla.clone(), None, ClaInit::default())
                .routing_agent("rego_routing".to_string(), module.routing_agent().clone())
                .rib(move |default_rib| Arc::new(RegoRib::new(default_rib, engine)))
                .build()
                .await
                .expect("build bpa 2"),
        );

        bpa.start(true).await;

        // Reconnect relay1 -> must NOT get a duplicate copy!
        cla.connect_peer(relay1).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            forwarded_rx.try_recv().is_err(),
            "relay1 must not receive duplicate copy after restart"
        );
        assert_eq!(module.engine().tracked_spray_quota(&bundle_obj), Some(2));

        // Connect relay2 -> receives tx=1 (floor(2/2)), local drops to Wait phase (L=1)
        cla.connect_peer(relay2).await;
        let (peer_addr, fwd_bytes) = timeout(Duration::from_secs(3), forwarded_rx.recv())
            .await
            .expect("relay2 forward timeout")
            .expect("relay2 channel");
        assert_eq!(peer_addr, "dtn://relay2/");
        assert_eq!(extract_tx_spray_quota(&fwd_bytes), Some(1));
        assert_eq!(module.engine().tracked_spray_quota(&bundle_obj), Some(1));

        // Connect relay3 -> Wait phase L=1, must NOT spray to another relay
        cla.connect_peer(relay3).await;
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(
            forwarded_rx.try_recv().is_err(),
            "relay3 must not receive copy when local quota L == 1"
        );

        // Re-inject exact same bundle at ingress -> seen_cache survived restart, must drop!
        let mut dup_inbound = raw_bytes.clone();
        let sink = cla.sink.get().expect("cla sink 2");
        assert_eq!(
            sink.dispatch(Some(&src_node), None, &mut dup_inbound)
                .await
                .expect("dispatch dup"),
            Acceptance::Accepted
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            module
                .engine()
                .decision_log()
                .iter()
                .any(|entry| entry.phase == "ingress" && entry.action == "DROP"),
            "duplicate bundle must be dropped by ingress policy after restart"
        );

        // Connect destination -> direct delivery succeeds!
        cla.connect_peer(dest_node).await;
        let (dest_addr, _) = timeout(Duration::from_secs(3), forwarded_rx.recv())
            .await
            .expect("dest direct delivery timeout")
            .expect("dest channel");
        assert_eq!(dest_addr, "dtn://dest-node/");

        bpa.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aprs_strict_path_parked_bundle_survives_bpa_restart_with_default_routing_rego() {
    let temp = tempfile::tempdir().expect("tempdir");
    let db_dir = temp.path().join("meta");
    let payload_dir = temp.path().join("payloads");
    let app_dir = temp.path().join("app");
    std::fs::create_dir_all(&db_dir).expect("mkdir meta");
    std::fs::create_dir_all(&payload_dir).expect("mkdir payloads");
    std::fs::create_dir_all(&app_dir).expect("mkdir app");

    let local_node: NodeId = "dtn://statb/".parse().expect("local node");
    let statc_node: NodeId = "dtn://statc/".parse().expect("statc node");
    let stata_node: NodeId = "dtn://stata/".parse().expect("stata node");
    let src_eid: Eid = "dtn://stata/files".parse().expect("src eid");
    let dst_eid: Eid = "dtn://statd/files".parse().expect("dst eid");

    let mut builder = Builder::new(src_eid, dst_eid)
        .with_lifetime(Duration::from_secs(3600))
        .with_payload(Cow::Borrowed(b"aprs-restart-payload"));
    builder = apply_routing_extensions(builder, Some(16), Some("STATA,STATB,STATC"), None)
        .expect("apply aprs extensions");
    let (_bundle_obj, raw_vec) = builder
        .build(CreationTimestamp::now())
        .expect("build aprs bundle");
    let raw_bytes = Bytes::from(raw_vec);

    // --- Run 1: STATC offline, default routing.rego (has_custom_decide == false) -> bundle parks in Waiting ---
    {
        let internal_storage = InternalStorage::new_disk(&app_dir).expect("app storage 1");
        let meta_store = Arc::new(
            SqliteStorage::new(Some(db_dir.clone()), Some("bundles.db".to_string()), true)
                .expect("sqlite metadata storage"),
        );
        let bundle_store = Arc::new(LocalDiskStorage::new(
            Some(payload_dir.clone()),
            Some(false),
            true,
        ));
        let cfg = RegoRoutingConfig {
            local_eid: "dtn://statb/".to_string(),
            node_eids: vec!["dtn://statb/".to_string()],
            callsign: Some("STATB".to_string()),
            record_treb: true,
            ..Default::default()
        };
        let module = Arc::new(RegoRoutingModule::with_config(cfg).expect("module 1"));
        module
            .attach_storage(internal_storage.connection())
            .expect("attach storage 1");

        let (cla, mut forwarded_rx) = MockCla::new();
        let engine = module.engine().clone();
        let bpa = Arc::new(
            Bpa::builder()
                .node_ids([local_node.clone()].as_slice().try_into().unwrap())
                .metadata_storage(meta_store)
                .bundle_storage(bundle_store)
                .poll_channel_depth(NonZeroU64::new(16).unwrap().try_into().unwrap())
                .add_filters(build_filter_pack(module.engine().clone()))
                .cla("mock", cla.clone(), None, ClaInit::default())
                .routing_agent("rego_routing".to_string(), module.routing_agent().clone())
                .rib(move |default_rib| Arc::new(RegoRib::new(default_rib, engine)))
                .build()
                .await
                .expect("build bpa 1"),
        );

        bpa.start(true).await;

        let mut inbound = raw_bytes;
        let sink = cla.sink.get().expect("cla sink 1");
        assert_eq!(
            sink.dispatch(Some(&stata_node), None, &mut inbound)
                .await
                .expect("dispatch 1"),
            Acceptance::Accepted
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            forwarded_rx.try_recv().is_err(),
            "bundle must remain parked while STATC is offline"
        );

        bpa.shutdown().await;
    }

    // --- Run 2: fresh BPA + empty RegoRoutingAgent dynamic Via table, STATC connects -> forwards! ---
    {
        let internal_storage = InternalStorage::new_disk(&app_dir).expect("app storage 2");
        let meta_store = Arc::new(
            SqliteStorage::new(Some(db_dir.clone()), Some("bundles.db".to_string()), true)
                .expect("sqlite metadata storage"),
        );
        let bundle_store = Arc::new(LocalDiskStorage::new(
            Some(payload_dir.clone()),
            Some(false),
            true,
        ));
        let cfg = RegoRoutingConfig {
            local_eid: "dtn://statb/".to_string(),
            node_eids: vec!["dtn://statb/".to_string()],
            callsign: Some("STATB".to_string()),
            record_treb: true,
            ..Default::default()
        };
        let module = Arc::new(RegoRoutingModule::with_config(cfg).expect("module 2"));
        module
            .attach_storage(internal_storage.connection())
            .expect("attach storage 2");

        let (cla, mut forwarded_rx) = MockCla::new();
        let engine = module.engine().clone();
        let bpa = Arc::new(
            Bpa::builder()
                .node_ids([local_node].as_slice().try_into().unwrap())
                .metadata_storage(meta_store)
                .bundle_storage(bundle_store)
                .poll_channel_depth(NonZeroU64::new(16).unwrap().try_into().unwrap())
                .add_filters(build_filter_pack(module.engine().clone()))
                .cla("mock", cla.clone(), None, ClaInit::default())
                .routing_agent("rego_routing".to_string(), module.routing_agent().clone())
                .rib(move |default_rib| Arc::new(RegoRib::new(default_rib, engine)))
                .build()
                .await
                .expect("build bpa 2"),
        );

        bpa.start(true).await;

        cla.connect_peer(statc_node).await;
        let (peer_addr, fwd_bytes) = timeout(Duration::from_secs(3), forwarded_rx.recv())
            .await
            .expect("statc wakeup timeout")
            .expect("statc channel");
        assert_eq!(peer_addr, "dtn://statc/");

        let parsed = parse(fwd_bytes.clone()).expect("parse forwarded aprs bundle");
        let summary = extract_routing_extensions(&parsed.bundle, &fwd_bytes);
        assert_eq!(
            summary.aprs_path_formatted.as_deref(),
            Some("STATA,STATB*,STATC")
        );
        let treb = summary.treb.expect("expected TREB block on egress");
        assert!(
            treb.hops.iter().any(|h| h.node_eid == "dtn://statb/"),
            "expected dtn://statb/ in TREB hops: {:?}",
            treb.hops
        );

        bpa.shutdown().await;
    }
}

#[test]
fn delivered_local_working_state_survives_restart_and_exposed_to_rib_decide() {
    let temp = tempfile::tempdir().expect("tempdir");
    let app_dir = temp.path().join("app");
    std::fs::create_dir_all(&app_dir).expect("mkdir app");

    let custom_routing = r#"
package dtn.routing

import rego.v1

default routes := []

decide := {"action": "WAIT"} if {
    input.bundle.delivered_local == true
} else := {"action": "FALLBACK"}
"#
    .to_string();

    let (bpv7_bundle, _) = Builder::new(
        "dtn://src/app".parse().expect("src"),
        "dtn://dst/app".parse().expect("dst"),
    )
    .with_payload(Cow::Borrowed(b"tap"))
    .build(CreationTimestamp::now())
    .expect("build test bundle");

    // --- Run 1: mark delivered_local in engine #1 ---
    {
        let storage1 = InternalStorage::new_disk(&app_dir).expect("app storage 1");
        let cfg1 = RegoRoutingConfig {
            custom_routing_rego: Some(custom_routing.clone()),
            ..Default::default()
        };
        let module1 = RegoRoutingModule::with_config(cfg1).expect("module 1");
        module1
            .attach_storage(storage1.connection())
            .expect("attach storage 1");

        assert!(!module1.engine().is_delivered_local(&bpv7_bundle));
        module1.engine().mark_delivered_local(&bpv7_bundle, None);
        assert!(module1.engine().is_delivered_local(&bpv7_bundle));
    }

    // --- Run 2: fresh engine #2 on same SQLite DB sees delivered_local == true ---
    {
        let storage2 = InternalStorage::new_disk(&app_dir).expect("app storage 2");
        let cfg2 = RegoRoutingConfig {
            custom_routing_rego: Some(custom_routing),
            ..Default::default()
        };
        let module2 = RegoRoutingModule::with_config(cfg2).expect("module 2");
        module2
            .attach_storage(storage2.connection())
            .expect("attach storage 2");

        assert!(module2.engine().is_delivered_local(&bpv7_bundle));

        let bpa_bundle = hardy_bpa::bundle::Bundle {
            bpv7: bpv7_bundle,
            metadata: hardy_bpa::bundle::BundleMetadata::originated(),
            status: hardy_bpa::bundle::BundleStatus::New,
        };
        let decision = module2
            .engine()
            .evaluate_rib_decide(&bpa_bundle, &[])
            .expect("evaluate_rib_decide")
            .expect("custom decide result");
        assert_eq!(decision.action, "WAIT");
    }
}

#[test]
fn decision_audit_log_survives_restart_bounded_and_clearable() {
    use hardy_bpv7::reader::PlainReader;

    let temp = tempfile::tempdir().expect("tempdir");
    let app_dir = temp.path().join("app");
    std::fs::create_dir_all(&app_dir).expect("mkdir app");

    let max_entries = 12;
    let first_max_id: u64;

    // --- Run 1: record 18 decisions -> bounded to 12 in memory & SQLite ---
    {
        let storage1 = InternalStorage::new_disk(&app_dir).expect("app storage 1");
        let cfg1 = RegoRoutingConfig {
            local_eid: "dtn://audit-node/".to_string(),
            node_eids: vec!["dtn://audit-node/".to_string()],
            max_audit_entries: max_entries,
            ..Default::default()
        };
        let module1 = RegoRoutingModule::with_config(cfg1).expect("module 1");
        module1
            .attach_storage(storage1.connection())
            .expect("attach storage 1");

        let meta = hardy_bpa::bundle::BundleMetadata::originated();
        for seq in 1..=18_u64 {
            let (bundle, raw) = Builder::new(
                format!("dtn://src-{seq}/app").parse().expect("src"),
                "dtn://dest/app".parse().expect("dst"),
            )
            .with_payload(Cow::Borrowed(b"audit"))
            .build(CreationTimestamp::now())
            .expect("build bundle");
            let reader = PlainReader {
                blocks: &bundle.blocks,
                source_data: &raw,
            };
            module1
                .engine()
                .evaluate_ingress_bundle(&bundle, &reader, &meta, true)
                .expect("eval ingress");
        }

        let log1 = module1.engine().decision_log();
        assert_eq!(log1.len(), max_entries);
        first_max_id = log1[0].id;
        assert!(log1[0].id > log1[max_entries - 1].id);
    }

    // --- Run 2: restart hydrates the 12 newest decisions and continues monotonic IDs ---
    {
        let storage2 = InternalStorage::new_disk(&app_dir).expect("app storage 2");
        let cfg2 = RegoRoutingConfig {
            local_eid: "dtn://audit-node/".to_string(),
            node_eids: vec!["dtn://audit-node/".to_string()],
            max_audit_entries: max_entries,
            ..Default::default()
        };
        let module2 = RegoRoutingModule::with_config(cfg2).expect("module 2");
        module2
            .attach_storage(storage2.connection())
            .expect("attach storage 2");

        let log2 = module2.engine().decision_log();
        assert_eq!(log2.len(), max_entries);
        assert_eq!(log2[0].id, first_max_id);

        let meta = hardy_bpa::bundle::BundleMetadata::originated();
        let (bundle, raw) = Builder::new(
            "dtn://src-after-restart/app".parse().expect("src"),
            "dtn://dest/app".parse().expect("dst"),
        )
        .with_payload(Cow::Borrowed(b"audit-2"))
        .build(CreationTimestamp::now())
        .expect("build bundle");
        let reader = PlainReader {
            blocks: &bundle.blocks,
            source_data: &raw,
        };
        module2
            .engine()
            .evaluate_ingress_bundle(&bundle, &reader, &meta, true)
            .expect("eval ingress after restart");

        let log2_after = module2.engine().decision_log();
        assert_eq!(log2_after.len(), max_entries);
        assert!(log2_after[0].id > first_max_id);

        module2.engine().clear_decision_log();
        assert!(module2.engine().decision_log().is_empty());
    }

    // --- Run 3: restart after clear remains empty ---
    {
        let storage3 = InternalStorage::new_disk(&app_dir).expect("app storage 3");
        let cfg3 = RegoRoutingConfig {
            local_eid: "dtn://audit-node/".to_string(),
            node_eids: vec!["dtn://audit-node/".to_string()],
            max_audit_entries: max_entries,
            ..Default::default()
        };
        let module3 = RegoRoutingModule::with_config(cfg3).expect("module 3");
        module3
            .attach_storage(storage3.connection())
            .expect("attach storage 3");
        assert!(module3.engine().decision_log().is_empty());
    }
}

#[test]
fn attach_working_store_is_idempotent_when_called_twice() {
    use hardy_bpv7::reader::PlainReader;

    let temp = tempfile::tempdir().expect("tempdir");
    let app_dir = temp.path().join("app");
    std::fs::create_dir_all(&app_dir).expect("mkdir app");
    let storage = InternalStorage::new_disk(&app_dir).expect("app storage");

    let cfg = RegoRoutingConfig {
        local_eid: "dtn://idempotent/".to_string(),
        node_eids: vec!["dtn://idempotent/".to_string()],
        ..Default::default()
    };
    let module = RegoRoutingModule::with_config(cfg).expect("module");
    module
        .attach_storage(storage.connection())
        .expect("first attach_storage");

    let (bundle, raw) = Builder::new(
        "dtn://src/app".parse().expect("src"),
        "dtn://dst/app".parse().expect("dst"),
    )
    .with_payload(Cow::Borrowed(b"idempotent"))
    .build(CreationTimestamp::now())
    .expect("build");
    let reader = PlainReader {
        blocks: &bundle.blocks,
        source_data: &raw,
    };
    let meta = hardy_bpa::bundle::BundleMetadata::originated();
    module
        .engine()
        .evaluate_ingress_bundle(&bundle, &reader, &meta, true)
        .expect("eval ingress");
    module.engine().set_tracked_spray_quota(&bundle, 5);

    let first_id = module.engine().decision_log()[0].id;

    // Simulate WebModule::register_bpa calling attach_storage a second time
    module
        .attach_storage(storage.connection())
        .expect("second attach_storage");

    assert_eq!(module.engine().tracked_spray_quota(&bundle), Some(5));
    assert_eq!(module.engine().decision_log().len(), 1);
    assert_eq!(module.engine().decision_log()[0].id, first_id);

    // Next audit ID remains strictly monotonic
    let (bundle2, raw2) = Builder::new(
        "dtn://src2/app".parse().expect("src2"),
        "dtn://dst/app".parse().expect("dst2"),
    )
    .with_payload(Cow::Borrowed(b"idempotent-2"))
    .build(CreationTimestamp::now())
    .expect("build2");
    let reader2 = PlainReader {
        blocks: &bundle2.blocks,
        source_data: &raw2,
    };
    module
        .engine()
        .evaluate_ingress_bundle(&bundle2, &reader2, &meta, true)
        .expect("eval ingress 2");
    assert!(module.engine().decision_log()[0].id > first_id);
}

#[test]
fn working_state_store_batched_ingress_egress_persists_and_caps() {
    let conn = Connection::open_in_memory().expect("open in-memory sqlite");
    conn.execute_batch(INITIAL_SCHEMA_SQL)
        .expect("initial schema");
    WorkingStateStore::migrate(&conn).expect("migrate working state");
    let store = WorkingStateStore::new(Arc::new(Mutex::new(conn)));

    let now_ms = 1_700_000_000_000_i64;
    let exp = now_ms + 60_000;
    let in_audit = dtnpm_mod_rego_routing::DecisionAuditEntry {
        id: 1,
        timestamp: 1_700_000_000,
        phase: "ingress".to_string(),
        bundle_id: "dtn://src/1@100#1".to_string(),
        source: "dtn://src/1".to_string(),
        destination: "dtn://dst/1".to_string(),
        peer_eid: None,
        action: "ACCEPT".to_string(),
        reason: "ok".to_string(),
        route_key: None,
    };

    store
        .persist_ingress_batch(
            "dtn://src/1@100#1",
            true,
            Some(6),
            Some("dtn://prev/"),
            Some(&in_audit),
            exp,
            now_ms,
            100,
            100,
            100,
        )
        .expect("persist_ingress_batch");

    let eg_audit = dtnpm_mod_rego_routing::DecisionAuditEntry {
        id: 2,
        phase: "egress".to_string(),
        peer_eid: Some("dtn://relay1/".to_string()),
        action: "FORWARD_REPLICATE".to_string(),
        ..in_audit
    };
    store
        .persist_egress_batch(
            "dtn://src/1@100#1",
            Some("dtn://relay1/"),
            Some(3),
            &eg_audit,
            exp,
            now_ms + 1,
            100,
            100,
        )
        .expect("persist_egress_batch");

    let snap = store.load_snapshot(now_ms, 100, 100).expect("snapshot");
    assert_eq!(snap.seen, vec!["dtn://src/1@100#1".to_string()]);
    assert_eq!(
        snap.spray_quotas,
        vec![("dtn://src/1@100#1".to_string(), 3)]
    );
    assert_eq!(
        snap.delivered_peers,
        vec![
            ("dtn://src/1@100#1".to_string(), "dtn://prev/".to_string()),
            ("dtn://src/1@100#1".to_string(), "dtn://relay1/".to_string()),
        ]
    );
    let log = store.load_decision_log(100).expect("load log");
    assert_eq!(log.len(), 2);
    assert_eq!(log[0].id, 2);

    // Burst > CAP_ENFORCE_INTERVAL (64) writes must trigger periodic cap enforcement
    for i in 3..=80_u64 {
        let key = format!("dtn://burst/{i}@{}#{i}", now_ms + i as i64);
        let entry = dtnpm_mod_rego_routing::DecisionAuditEntry {
            id: i,
            timestamp: 1_700_000_000 + i as i64,
            phase: "ingress".to_string(),
            bundle_id: key.clone(),
            source: "dtn://burst/".to_string(),
            destination: "dtn://dst/".to_string(),
            peer_eid: None,
            action: "ACCEPT".to_string(),
            reason: "burst".to_string(),
            route_key: None,
        };
        store
            .persist_ingress_batch(
                &key,
                true,
                Some(2),
                None,
                Some(&entry),
                exp,
                now_ms + i as i64,
                16,
                16,
                16,
            )
            .expect("burst persist_ingress_batch");
    }
    store.enforce_caps(16, 16).expect("enforce_caps");
    let capped_snap = store
        .load_snapshot(now_ms + 100, 16, 16)
        .expect("capped snap");
    assert_eq!(capped_snap.seen.len(), 16);
    assert_eq!(capped_snap.spray_quotas.len(), 16);
    assert_eq!(store.load_decision_log(16).expect("capped log").len(), 16);
}

#[test]
fn recovered_bundle_is_not_dropped_as_duplicate_or_double_mutated() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = InternalStorage::new_disk(dir.path()).expect("app storage");
    let cfg = RegoRoutingConfig {
        local_eid: "dtn://f4jxq/".to_string(),
        node_eids: vec!["dtn://f4jxq/".to_string()],
        record_treb: true,
        ..Default::default()
    };
    let module = RegoRoutingModule::with_config(cfg).expect("module");
    module
        .attach_storage(storage.connection())
        .expect("attach storage");

    let (bundle, raw) = Builder::new(
        "dtn://va3nb-10/chat".parse().expect("src"),
        "dtn://kc1hag/chat".parse().expect("dst"),
    )
    .with_payload(Cow::Borrowed(b"hello"))
    .build(CreationTimestamp::now())
    .expect("build bundle");
    let reader = hardy_bpv7::reader::PlainReader {
        blocks: &bundle.blocks,
        source_data: &raw,
    };

    // 1. First network arrival is accepted and recorded in seen_cache.
    let net_meta = hardy_bpa::bundle::BundleMetadata::new(
        time::OffsetDateTime::now_utc(),
        hardy_bpa::bundle::Origin::Ingress {
            peer_node: None,
            peer_addr: None,
            cla: Arc::from("tcp-cla-1"),
        },
    );
    let first = module
        .engine()
        .evaluate_ingress_bundle(&bundle, &reader, &net_meta, true)
        .expect("first ingress eval");
    assert_eq!(first.action, "ACCEPT");
    assert!(!first.mutations.is_empty());

    // 2. A true network duplicate over a CLA is still dropped.
    let dup = module
        .engine()
        .evaluate_ingress_bundle(&bundle, &reader, &net_meta, true)
        .expect("duplicate ingress eval");
    assert_eq!(dup.action, "DROP");

    // 3. Re-ingestion during store recovery (Origin::Recovered) must ACCEPT without mutating again.
    let rec_meta = hardy_bpa::bundle::BundleMetadata::new(
        time::OffsetDateTime::now_utc(),
        hardy_bpa::bundle::Origin::Recovered,
    );
    let recovered = module
        .engine()
        .evaluate_ingress_bundle(&bundle, &reader, &rec_meta, true)
        .expect("recovered ingress eval");
    assert_eq!(recovered.action, "ACCEPT");
    assert!(
        recovered.mutations.is_empty(),
        "recovered bundle must not be double-mutated"
    );
}

#[test]
fn recovered_spray_and_wait_bundle_preserves_remaining_quota() {
    let dir = tempfile::tempdir().expect("tempdir");
    let storage = InternalStorage::new_disk(dir.path()).expect("app storage");
    let cfg = RegoRoutingConfig {
        local_eid: "dtn://f4jxq/".to_string(),
        node_eids: vec!["dtn://f4jxq/".to_string()],
        ..Default::default()
    };
    let module = RegoRoutingModule::with_config(cfg).expect("module");
    module
        .attach_storage(storage.connection())
        .expect("attach storage");

    let builder = Builder::new(
        "dtn://va3nb-10/chat".parse().expect("src"),
        "dtn://kc1hag/chat".parse().expect("dst"),
    )
    .with_payload(Cow::Borrowed(b"snw-recover"));
    let builder =
        apply_routing_extensions(builder, None, None, Some(8)).expect("apply routing extensions");
    let (bundle, raw) = builder
        .build(CreationTimestamp::now())
        .expect("build bundle");
    let reader = hardy_bpv7::reader::PlainReader {
        blocks: &bundle.blocks,
        source_data: &raw,
    };

    let net_meta = hardy_bpa::bundle::BundleMetadata::new(
        time::OffsetDateTime::now_utc(),
        hardy_bpa::bundle::Origin::Ingress {
            peer_node: None,
            peer_addr: None,
            cla: Arc::from("tcp-cla-1"),
        },
    );
    assert_eq!(
        module
            .engine()
            .evaluate_ingress_bundle(&bundle, &reader, &net_meta, true)
            .expect("ingress")
            .action,
        "ACCEPT"
    );

    // Forward once to a relay -> binary split halves local tracked quota 8 -> 4.
    let next_hop: Eid = "dtn://relay1/".parse().expect("relay1");
    let egress1 = module
        .engine()
        .evaluate_egress_bundle(&bundle, &reader, &net_meta, &next_hop)
        .expect("egress 1");
    assert_eq!(egress1.action, "FORWARD_REPLICATE");

    // Simulate store recovery re-ingesting the same wire bundle (which still has L=8 on disk).
    let rec_meta = hardy_bpa::bundle::BundleMetadata::new(
        time::OffsetDateTime::now_utc(),
        hardy_bpa::bundle::Origin::Recovered,
    );
    assert_eq!(
        module
            .engine()
            .evaluate_ingress_bundle(&bundle, &reader, &rec_meta, true)
            .expect("recovered ingress")
            .action,
        "ACCEPT"
    );

    // Next egress must split from the preserved quota 4 -> 2, NOT reset to 8 -> 4.
    let next_hop2: Eid = "dtn://relay2/".parse().expect("relay2");
    let egress2 = module
        .engine()
        .evaluate_egress_bundle(&bundle, &reader, &net_meta, &next_hop2)
        .expect("egress 2");
    assert_eq!(egress2.action, "FORWARD_REPLICATE");
    let updated_quota = egress2
        .mutations
        .iter()
        .find_map(|m| m.local_quota)
        .expect("snw egress local_quota");
    assert_eq!(updated_quota, 2, "quota must split 4 -> 2, not reset to 8");
}

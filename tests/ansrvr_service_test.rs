//! End-to-end integration tests for [`AnsrvrService`], SQLite persistence,
//! BPSec verification, New n-N APRS alias parsing, and Block 200 ANSRVR group
//! alias routing in [`RegoRib`].

use core::num::NonZeroU64;
use std::borrow::Cow;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dtnpm_core::config::AnsrvrYamlConfig;
use dtnpm_core::mesh_blocks::{
    BLOCK_TYPE_MESH_ROUTING, MeshRoutingData, PathElement, TrajectoryControl, parse_aprs_path,
};
use dtnpm_core::routing::RouteManager;
use dtnpm_core::security::{DirectionalKeyStore, VerifyPolicy};
use dtnpm_mod_rego_routing::{
    AnsrvrConfig, AnsrvrService, AnsrvrStore, RegoRib, RegoRoutingConfig, RegoRoutingModule,
    build_filter_pack,
};
use hardy_async::async_trait;
use hardy_async::sync::spin::Once;
use hardy_bpa::Bytes;
use hardy_bpa::bpa::Bpa;
use hardy_bpa::cla::{
    Acceptance, Cla, ClaAddress, ClaInit, ForwardBundleResult, Result as ClaResult, Sink as ClaSink,
};
use hardy_bpa::stream::{Receiver, Segment, buffer_stream};
use hardy_bpv7::block;
use hardy_bpv7::builder::Builder;
use hardy_bpv7::creation_timestamp::CreationTimestamp;
use hardy_bpv7::eid::{Eid, NodeId, Service as ServiceId};
use hardy_bpv7::parse::parse;
use rusqlite::Connection;
use tokio::sync::mpsc::{Receiver as MpscReceiver, Sender as MpscSender, channel};
use tokio::time::timeout;

#[derive(Debug, Clone)]
struct ForwardedBundle {
    peer_addr: String,
    destination: Eid,
    payload: String,
    mesh: Option<MeshRoutingData>,
}

struct MockCla {
    sink: Once<Box<dyn ClaSink>>,
    forwarded_tx: MpscSender<ForwardedBundle>,
}

impl MockCla {
    fn new() -> (Arc<Self>, MpscReceiver<ForwardedBundle>) {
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
        let parsed = parse(data).expect("parse forwarded bundle");
        let addr_str = match cla_addr {
            ClaAddress::Private(b) => String::from_utf8_lossy(b).into_owned(),
            other => format!("{other:?}"),
        };
        let payload = parsed
            .bundle
            .blocks
            .get(&1)
            .and_then(|blk| blk.payload(&parsed.data))
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
            .unwrap_or_default();
        let mesh = parsed
            .bundle
            .blocks
            .values()
            .find(|blk| u64::from(blk.block_type) == BLOCK_TYPE_MESH_ROUTING)
            .and_then(|blk| blk.payload(&parsed.data))
            .and_then(|bytes| MeshRoutingData::decode_cbor(bytes).ok());
        let _ = self
            .forwarded_tx
            .send(ForwardedBundle {
                peer_addr: addr_str,
                destination: parsed.bundle.primary.destination,
                payload,
                mesh,
            })
            .await;
        Ok(ForwardBundleResult::Sent)
    }
}

fn build_bundle(src: &Eid, dst: &Eid, payload: &[u8]) -> Bytes {
    Builder::new(src.clone(), dst.clone())
        .with_payload(Cow::Borrowed(payload))
        .build(CreationTimestamp::now())
        .expect("build bundle")
        .1
        .into()
}

fn build_aprs_path_bundle(src: &Eid, dst: &Eid, aprs_path: &str, payload: &[u8]) -> Bytes {
    let path_elements = parse_aprs_path(aprs_path).expect("parse New n-N APRS path");
    let mesh = MeshRoutingData {
        legacy_bridge_id: None,
        replication_control: None,
        trajectory_control: Some(TrajectoryControl {
            path_elements,
            active_hop_index: 0,
            allow_substitution: Some(true),
        }),
        opportunistic_threshold: None,
        spatial_scope: None,
        custom_attributes: None,
    };
    let encoded = mesh.encode_cbor().expect("encode mesh block 200");
    Builder::new(src.clone(), dst.clone())
        .add_extension_block(block::Type::Unrecognised(BLOCK_TYPE_MESH_ROUTING))
        .expect("add block 200")
        .build(Cow::Borrowed(&encoded))
        .with_payload(Cow::Borrowed(payload))
        .build(CreationTimestamp::now())
        .expect("build block 200 bundle")
        .1
        .into()
}

async fn recv_forwarded(rx: &mut MpscReceiver<ForwardedBundle>) -> ForwardedBundle {
    timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("timed out waiting for forwarded bundle")
        .expect("forwarded channel closed")
}

#[tokio::test]
async fn ansrvr_join_list_cq_rate_limit_and_group_alias_routing() {
    let local_node: NodeId = "dtn://local/".parse().expect("local node");
    let peer_a_node: NodeId = "dtn://peera/".parse().expect("peera node");
    let peer_b_node: NodeId = "dtn://peerb/".parse().expect("peerb node");
    let peer_c_node: NodeId = "dtn://peerc/".parse().expect("peerc node");

    let cfg = RegoRoutingConfig {
        local_eid: "dtn://local/".to_string(),
        node_eids: vec!["dtn://local/".to_string()],
        ..Default::default()
    };
    let module = Arc::new(RegoRoutingModule::with_config(cfg).expect("module"));
    module
        .engine()
        .register_cla_aliases("mock", "tcpcl", &["VHF".to_string()]);

    let conn = Connection::open_in_memory().expect("in-memory sqlite");
    AnsrvrStore::migrate(&conn).expect("migrate ansrvr");
    let store = AnsrvrStore::new(Arc::new(Mutex::new(conn)));

    let keystore = Arc::new(DirectionalKeyStore::empty());
    keystore
        .set_policy(VerifyPolicy::Ignore)
        .expect("set ignore policy");

    let ansrvr_cfg = AnsrvrConfig::from_yaml(&AnsrvrYamlConfig {
        cq_rate_limit_secs: 60,
        ..Default::default()
    });
    let ansrvr = Arc::new(AnsrvrService::new(
        ansrvr_cfg,
        store,
        module.engine().clone(),
        keystore,
    ));

    let (cla, mut forwarded_rx) = MockCla::new();
    let engine = module.engine().clone();
    let bpa = Bpa::builder()
        .node_ids([local_node].as_slice().try_into().unwrap())
        .poll_channel_depth(NonZeroU64::new(16).unwrap().try_into().unwrap())
        .add_filters(build_filter_pack(module.engine().clone()))
        .cla("mock", cla.clone(), None, ClaInit::default())
        .service(ansrvr.clone(), ServiceId::Dtn("ansrvr".into()))
        .routing_agent("rego_routing".to_string(), module.routing_agent().clone())
        .rib(move |default_rib| Arc::new(RegoRib::new(default_rib, engine)))
        .build()
        .await
        .expect("build BPA");

    bpa.start(false).await;
    cla.connect_peer(peer_a_node.clone()).await;
    cla.connect_peer(peer_b_node.clone()).await;
    cla.connect_peer(peer_c_node.clone()).await;

    let sink = cla.sink.get().expect("CLA sink");
    let ansrvr_dst: Eid = "dtn://local/ansrvr".parse().unwrap();
    let peera_chat: Eid = "dtn://peera/chat".parse().unwrap();
    let peerb_chat: Eid = "dtn://peerb/chat".parse().unwrap();

    // 1. J ARES from peera -> reply OK + engine group_members updated
    let mut j_a = build_bundle(&peera_chat, &ansrvr_dst, b"J ARES");
    assert_eq!(
        sink.dispatch(Some(&peer_a_node), None, &mut j_a)
            .await
            .unwrap(),
        Acceptance::Accepted
    );
    let reply_a = recv_forwarded(&mut forwarded_rx).await;
    assert_eq!(reply_a.peer_addr, "dtn://peera/");
    assert_eq!(reply_a.destination, peera_chat);
    assert!(
        reply_a.payload.starts_with("OK: Joined ARES"),
        "unexpected reply: {}",
        reply_a.payload
    );
    assert_eq!(
        module.engine().group_members_snapshot().get("ARES"),
        Some(&vec!["dtn://peera/".to_string()])
    );

    // 2. J ARES from peerb
    let mut j_b = build_bundle(&peerb_chat, &ansrvr_dst, b"J ARES");
    assert_eq!(
        sink.dispatch(Some(&peer_b_node), None, &mut j_b)
            .await
            .unwrap(),
        Acceptance::Accepted
    );
    let reply_b = recv_forwarded(&mut forwarded_rx).await;
    assert_eq!(reply_b.destination, peerb_chat);
    assert!(reply_b.payload.starts_with("OK: Joined ARES"));

    // 3. L ARES from peera
    let mut list_req = build_bundle(&peera_chat, &ansrvr_dst, b"L ARES");
    assert_eq!(
        sink.dispatch(Some(&peer_a_node), None, &mut list_req)
            .await
            .unwrap(),
        Acceptance::Accepted
    );
    let list_reply = recv_forwarded(&mut forwarded_rx).await;
    assert!(list_reply.payload.contains("GROUP ARES:"));
    assert!(list_reply.payload.contains("dtn://peera/chat"));
    assert!(list_reply.payload.contains("dtn://peerb/chat"));

    // 4. CQ ARES Hello mesh from peerb -> peera gets announcement, peerb gets ack (no echo)
    let mut cq1 = build_bundle(&peerb_chat, &ansrvr_dst, b"CQ ARES Hello mesh");
    assert_eq!(
        sink.dispatch(Some(&peer_b_node), None, &mut cq1)
            .await
            .unwrap(),
        Acceptance::Accepted
    );
    let mut cq_msgs = vec![
        recv_forwarded(&mut forwarded_rx).await,
        recv_forwarded(&mut forwarded_rx).await,
    ];
    cq_msgs.sort_by(|a, b| a.destination.to_string().cmp(&b.destination.to_string()));
    assert_eq!(cq_msgs[0].destination, peera_chat);
    assert_eq!(cq_msgs[0].payload, "[ARES] dtn://peerb/chat: Hello mesh");
    assert_eq!(cq_msgs[1].destination, peerb_chat);
    assert_eq!(
        cq_msgs[1].payload,
        "OK: CQ ARES delivered to 1 subscriber(s)"
    );

    // 5. Immediate second CQ from peerb -> rate-limited
    let mut cq2 = build_bundle(&peerb_chat, &ansrvr_dst, b"CQ ARES Second");
    assert_eq!(
        sink.dispatch(Some(&peer_b_node), None, &mut cq2)
            .await
            .unwrap(),
        Acceptance::Accepted
    );
    let rate_reply = recv_forwarded(&mut forwarded_rx).await;
    assert_eq!(rate_reply.destination, peerb_chat);
    assert!(
        rate_reply
            .payload
            .starts_with("ERR: CQ rate limit exceeded"),
        "expected rate limit error, got: {}",
        rate_reply.payload
    );

    // 6. Reserved transport & CLA aliases cannot be hijacked as group names
    for reserved in ["J TCPCL", "J VHF"] {
        let mut req = build_bundle(&peera_chat, &ansrvr_dst, reserved.as_bytes());
        assert_eq!(
            sink.dispatch(Some(&peer_a_node), None, &mut req)
                .await
                .unwrap(),
            Acceptance::Accepted
        );
        let err_reply = recv_forwarded(&mut forwarded_rx).await;
        assert!(
            err_reply.payload.starts_with("ERR:") && err_reply.payload.contains("reserved"),
            "expected reserved error for '{reserved}', got: {}",
            err_reply.payload
        );
    }
    assert!(
        !module
            .engine()
            .group_members_snapshot()
            .contains_key("TCPCL")
    );
    assert!(!module.engine().group_members_snapshot().contains_key("VHF"));

    // 7. U ARES from peerb -> only peera remains subscribed
    let mut unjoin_b = build_bundle(&peerb_chat, &ansrvr_dst, b"U ARES");
    assert_eq!(
        sink.dispatch(Some(&peer_b_node), None, &mut unjoin_b)
            .await
            .unwrap(),
        Acceptance::Accepted
    );
    let unjoin_reply = recv_forwarded(&mut forwarded_rx).await;
    assert_eq!(unjoin_reply.payload, "OK: Left ARES");
    assert_eq!(
        module.engine().group_members_snapshot().get("ARES"),
        Some(&vec!["dtn://peera/".to_string()])
    );

    // 8. Block 200 New n-N ARES2-2 bundle routes ONLY to subscribed peera (and decrements to ARES2-1)
    let remote_dst: Eid = "dtn://remote/alert".parse().unwrap();
    let mut group_bundle = build_aprs_path_bundle(&peerb_chat, &remote_dst, "ARES2-2", b"alert");
    assert_eq!(
        sink.dispatch(Some(&peer_b_node), None, &mut group_bundle)
            .await
            .unwrap(),
        Acceptance::Accepted
    );
    let routed = recv_forwarded(&mut forwarded_rx).await;
    assert_eq!(routed.peer_addr, "dtn://peera/");
    assert_eq!(routed.destination, remote_dst);
    let traj = routed
        .mesh
        .expect("block 200")
        .trajectory_control
        .expect("traj");
    assert!(matches!(
        &traj.path_elements[0],
        PathElement::Alias(a) if a.scope_name == "ARES" && a.max_count == 2 && a.remaining_count == 1
    ));
    assert!(
        timeout(Duration::from_millis(250), forwarded_rx.recv())
            .await
            .is_err(),
        "unsubscribed peers must not receive group-alias bundle"
    );

    // 9. U ARES from peera -> 0 subscribers -> ARES2-2 parks in WAIT (no forwarding)
    let mut unjoin_a = build_bundle(&peera_chat, &ansrvr_dst, b"U ARES");
    assert_eq!(
        sink.dispatch(Some(&peer_a_node), None, &mut unjoin_a)
            .await
            .unwrap(),
        Acceptance::Accepted
    );
    let _ = recv_forwarded(&mut forwarded_rx).await;

    let remote_dst2: Eid = "dtn://remote/alert2".parse().unwrap();
    let mut group_bundle2 =
        build_aprs_path_bundle(&peerb_chat, &remote_dst2, "ARES2-2", b"alert 2");
    assert_eq!(
        sink.dispatch(Some(&peer_b_node), None, &mut group_bundle2)
            .await
            .unwrap(),
        Acceptance::Accepted
    );
    assert!(
        timeout(Duration::from_millis(250), forwarded_rx.recv())
            .await
            .is_err(),
        "group-alias bundle with zero subscribers must park in WAIT"
    );

    bpa.shutdown().await;
}

#[tokio::test]
async fn ansrvr_zero_subscriber_alias_does_not_leak_to_fallback_and_wakes_on_join() {
    let local_node: NodeId = "dtn://local/".parse().expect("local node");
    let peer_a_node: NodeId = "dtn://peera/".parse().expect("peera node");
    let peer_b_node: NodeId = "dtn://peerb/".parse().expect("peerb node");
    let peer_c_node: NodeId = "dtn://peerc/".parse().expect("peerc node");

    let cfg = RegoRoutingConfig {
        local_eid: "dtn://local/".to_string(),
        node_eids: vec!["dtn://local/".to_string()],
        ..Default::default()
    };
    let module = Arc::new(RegoRoutingModule::with_config(cfg).expect("module"));

    let conn = Connection::open_in_memory().expect("in-memory sqlite");
    AnsrvrStore::migrate(&conn).expect("migrate ansrvr");
    let store = AnsrvrStore::new(Arc::new(Mutex::new(conn)));

    let keystore = Arc::new(DirectionalKeyStore::empty());
    keystore
        .set_policy(VerifyPolicy::Ignore)
        .expect("set ignore policy");

    let ansrvr = Arc::new(AnsrvrService::new(
        AnsrvrConfig::default(),
        store,
        module.engine().clone(),
        keystore,
    ));

    // Install a static DefaultRib fallback route dtn://** -> dtn://peerc/
    let fallback_agent = Arc::new(RouteManager::new(
        vec![dtnpm_core::config::RouteConfig {
            pattern: "dtn://**".to_string(),
            next_hop: Some("dtn://peerc/".to_string()),
            cla: "mock".to_string(),
            action: None,
        }],
        None,
    ));

    let (cla, mut forwarded_rx) = MockCla::new();
    let engine = module.engine().clone();
    let bpa = Bpa::builder()
        .node_ids([local_node].as_slice().try_into().unwrap())
        .poll_channel_depth(NonZeroU64::new(16).unwrap().try_into().unwrap())
        .add_filters(build_filter_pack(module.engine().clone()))
        .cla("mock", cla.clone(), None, ClaInit::default())
        .service(ansrvr, ServiceId::Dtn("ansrvr".into()))
        .routing_agent("rego_routing".to_string(), module.routing_agent().clone())
        .routing_agent("static_fallback".to_string(), fallback_agent)
        .rib(move |default_rib| Arc::new(RegoRib::new(default_rib, engine)))
        .build()
        .await
        .expect("build BPA");

    bpa.start(false).await;
    cla.connect_peer(peer_a_node.clone()).await;
    cla.connect_peer(peer_b_node.clone()).await;
    cla.connect_peer(peer_c_node.clone()).await;

    let sink = cla.sink.get().expect("CLA sink");
    let ansrvr_dst: Eid = "dtn://local/ansrvr".parse().unwrap();
    let peera_chat: Eid = "dtn://peera/chat".parse().unwrap();
    let peerb_chat: Eid = "dtn://peerb/chat".parse().unwrap();
    let remote_dst: Eid = "dtn://remote/parked".parse().unwrap();

    // 1. With 0 ARES subscribers, ARES2-2 must NOT leak onto static fallback route (peerc);
    //    it must park in WAIT.
    let mut parked = build_aprs_path_bundle(&peerb_chat, &remote_dst, "ARES2-2", b"parked");
    assert_eq!(
        sink.dispatch(Some(&peer_b_node), None, &mut parked)
            .await
            .unwrap(),
        Acceptance::Accepted
    );
    assert!(
        timeout(Duration::from_millis(250), forwarded_rx.recv())
            .await
            .is_err(),
        "0-subscriber alias bundle must NOT leak onto DefaultRib fallback route"
    );

    // 2. When peera subscribes to ARES, the parked bundle wakes up, forwards to peera,
    //    and decrements ARES2-2 -> ARES2-1 on egress.
    let mut j_a = build_bundle(&peera_chat, &ansrvr_dst, b"J ARES");
    assert_eq!(
        sink.dispatch(Some(&peer_a_node), None, &mut j_a)
            .await
            .unwrap(),
        Acceptance::Accepted
    );
    let mut received = vec![
        recv_forwarded(&mut forwarded_rx).await,
        recv_forwarded(&mut forwarded_rx).await,
    ];
    received.sort_by(|a, b| a.destination.to_string().cmp(&b.destination.to_string()));
    assert_eq!(received[0].destination, peera_chat);
    assert!(received[0].payload.starts_with("OK: Joined ARES"));
    assert_eq!(received[1].peer_addr, "dtn://peera/");
    assert_eq!(received[1].destination, remote_dst);
    let traj = received[1]
        .mesh
        .clone()
        .expect("block 200")
        .trajectory_control
        .expect("traj");
    assert!(matches!(
        &traj.path_elements[0],
        PathElement::Alias(a) if a.scope_name == "ARES" && a.max_count == 2 && a.remaining_count == 1
    ));

    bpa.shutdown().await;
}

#[tokio::test]
async fn ansrvr_simultaneous_two_subscribers_fanout_and_ssid_disambiguation() {
    // Verify New n-N SSID disambiguation before BPA dispatch
    let parsed = parse_aprs_path("F4JXQ-9,ARES2-2").expect("parse path");
    assert_eq!(parsed.len(), 2);
    assert!(matches!(&parsed[0], PathElement::Strict(s) if s.target_id == "F4JXQ-9"));
    assert!(matches!(
        &parsed[1],
        PathElement::Alias(a) if a.scope_name == "ARES" && a.max_count == 2 && a.remaining_count == 2
    ));

    let local_node: NodeId = "dtn://local/".parse().expect("local node");
    let peer_a_node: NodeId = "dtn://peera/".parse().expect("peera node");
    let peer_b_node: NodeId = "dtn://peerb/".parse().expect("peerb node");
    let peer_c_node: NodeId = "dtn://peerc/".parse().expect("peerc node");

    let cfg = RegoRoutingConfig {
        local_eid: "dtn://local/".to_string(),
        node_eids: vec!["dtn://local/".to_string()],
        ..Default::default()
    };
    let module = Arc::new(RegoRoutingModule::with_config(cfg).expect("module"));

    let conn = Connection::open_in_memory().expect("in-memory sqlite");
    AnsrvrStore::migrate(&conn).expect("migrate ansrvr");
    let store = AnsrvrStore::new(Arc::new(Mutex::new(conn)));

    let keystore = Arc::new(DirectionalKeyStore::empty());
    keystore
        .set_policy(VerifyPolicy::Ignore)
        .expect("set ignore policy");

    let ansrvr = Arc::new(AnsrvrService::new(
        AnsrvrConfig::default(),
        store,
        module.engine().clone(),
        keystore,
    ));

    let (cla, mut forwarded_rx) = MockCla::new();
    let engine = module.engine().clone();
    let bpa = Bpa::builder()
        .node_ids([local_node].as_slice().try_into().unwrap())
        .poll_channel_depth(NonZeroU64::new(16).unwrap().try_into().unwrap())
        .add_filters(build_filter_pack(module.engine().clone()))
        .cla("mock", cla.clone(), None, ClaInit::default())
        .service(ansrvr, ServiceId::Dtn("ansrvr".into()))
        .routing_agent("rego_routing".to_string(), module.routing_agent().clone())
        .rib(move |default_rib| Arc::new(RegoRib::new(default_rib, engine)))
        .build()
        .await
        .expect("build BPA");

    bpa.start(false).await;
    cla.connect_peer(peer_a_node.clone()).await;
    cla.connect_peer(peer_b_node.clone()).await;
    cla.connect_peer(peer_c_node.clone()).await;

    let sink = cla.sink.get().expect("CLA sink");
    let ansrvr_dst: Eid = "dtn://local/ansrvr".parse().unwrap();
    let peera_chat: Eid = "dtn://peera/chat".parse().unwrap();
    let peerb_chat: Eid = "dtn://peerb/chat".parse().unwrap();
    let peerc_chat: Eid = "dtn://peerc/chat".parse().unwrap();

    for (node, src) in [(&peer_a_node, &peera_chat), (&peer_b_node, &peerb_chat)] {
        let mut join = build_bundle(src, &ansrvr_dst, b"J ARES");
        assert_eq!(
            sink.dispatch(Some(node), None, &mut join).await.unwrap(),
            Acceptance::Accepted
        );
        let _ = recv_forwarded(&mut forwarded_rx).await;
    }

    // Dispatch ARES2-2 from peerc -> BOTH peera and peerb must receive it automatically
    let remote_dst: Eid = "dtn://remote/fanout".parse().unwrap();
    let mut fanout = build_aprs_path_bundle(&peerc_chat, &remote_dst, "ARES2-2", b"fanout");
    assert_eq!(
        sink.dispatch(Some(&peer_c_node), None, &mut fanout)
            .await
            .unwrap(),
        Acceptance::Accepted
    );

    let first = recv_forwarded(&mut forwarded_rx).await;
    let second = recv_forwarded(&mut forwarded_rx).await;
    let mut addrs = vec![first.peer_addr.clone(), second.peer_addr.clone()];
    addrs.sort();
    assert_eq!(
        addrs,
        vec!["dtn://peera/".to_string(), "dtn://peerb/".to_string()]
    );
    for fwd in [first, second] {
        let traj = fwd
            .mesh
            .expect("block 200")
            .trajectory_control
            .expect("traj");
        assert!(matches!(
            &traj.path_elements[0],
            PathElement::Alias(a) if a.scope_name == "ARES" && a.max_count == 2 && a.remaining_count == 1
        ));
    }

    // Also verify strict-hop -> alias-hop transition ("dtn://local/,ARES2-2"):
    // local must consume its own strict hop (completed=true, active_hop_index=1),
    // route strictly to subscribed ARES peers (not peerc), and preserve ARES2-2 (remaining=2).
    let mut unjoin_b = build_bundle(&peerb_chat, &ansrvr_dst, b"U ARES");
    assert_eq!(
        sink.dispatch(Some(&peer_b_node), None, &mut unjoin_b)
            .await
            .unwrap(),
        Acceptance::Accepted
    );
    let _ = recv_forwarded(&mut forwarded_rx).await;

    let strict_then_alias_dst: Eid = "dtn://remote/strict-then-alias".parse().unwrap();
    let mut strict_then_alias = build_aprs_path_bundle(
        &peerc_chat,
        &strict_then_alias_dst,
        "dtn://local/,ARES2-2",
        b"strict-alias",
    );
    assert_eq!(
        sink.dispatch(Some(&peer_c_node), None, &mut strict_then_alias)
            .await
            .unwrap(),
        Acceptance::Accepted
    );
    let routed = recv_forwarded(&mut forwarded_rx).await;
    assert_eq!(routed.peer_addr, "dtn://peera/");
    assert_eq!(routed.destination, strict_then_alias_dst);
    let traj = routed
        .mesh
        .expect("block 200")
        .trajectory_control
        .expect("traj");
    assert_eq!(traj.active_hop_index, 1);
    assert!(matches!(
        &traj.path_elements[0],
        PathElement::Strict(s) if s.target_id == "dtn://local/" && s.completed
    ));
    assert!(matches!(
        &traj.path_elements[1],
        PathElement::Alias(a) if a.scope_name == "ARES" && a.max_count == 2 && a.remaining_count == 2
    ));
    assert!(
        timeout(Duration::from_millis(250), forwarded_rx.recv())
            .await
            .is_err(),
        "unsubscribed peers must not receive strict->alias bundle"
    );

    bpa.shutdown().await;
}

#[tokio::test]
async fn ansrvr_strict_bpsec_drops_unsigned_commands() {
    let local_node: NodeId = "dtn://local/".parse().expect("local node");
    let peer_a_node: NodeId = "dtn://peera/".parse().expect("peera node");

    let cfg = RegoRoutingConfig {
        local_eid: "dtn://local/".to_string(),
        node_eids: vec!["dtn://local/".to_string()],
        ..Default::default()
    };
    let module = Arc::new(RegoRoutingModule::with_config(cfg).expect("module"));

    let conn = Connection::open_in_memory().expect("in-memory sqlite");
    AnsrvrStore::migrate(&conn).expect("migrate ansrvr");
    let store = AnsrvrStore::new(Arc::new(Mutex::new(conn)));

    let keystore = Arc::new(DirectionalKeyStore::empty());
    keystore
        .set_policy(VerifyPolicy::Strict)
        .expect("set strict policy");

    let ansrvr = Arc::new(AnsrvrService::new(
        AnsrvrConfig::default(),
        store,
        module.engine().clone(),
        keystore,
    ));

    let (cla, mut forwarded_rx) = MockCla::new();
    let engine = module.engine().clone();
    let bpa = Bpa::builder()
        .node_ids([local_node].as_slice().try_into().unwrap())
        .poll_channel_depth(NonZeroU64::new(16).unwrap().try_into().unwrap())
        .add_filters(build_filter_pack(module.engine().clone()))
        .cla("mock", cla.clone(), None, ClaInit::default())
        .service(ansrvr, ServiceId::Dtn("ansrvr".into()))
        .routing_agent("rego_routing".to_string(), module.routing_agent().clone())
        .rib(move |default_rib| Arc::new(RegoRib::new(default_rib, engine)))
        .build()
        .await
        .expect("build BPA");

    bpa.start(false).await;
    cla.connect_peer(peer_a_node.clone()).await;

    let sink = cla.sink.get().expect("CLA sink");
    let ansrvr_dst: Eid = "dtn://local/ansrvr".parse().unwrap();
    let peera_chat: Eid = "dtn://peera/chat".parse().unwrap();

    let mut unsigned_join = build_bundle(&peera_chat, &ansrvr_dst, b"J SECRET");
    assert_eq!(
        sink.dispatch(Some(&peer_a_node), None, &mut unsigned_join)
            .await
            .unwrap(),
        Acceptance::Accepted
    );

    assert!(
        timeout(Duration::from_millis(250), forwarded_rx.recv())
            .await
            .is_err(),
        "unsigned command under VerifyPolicy::Strict must not produce a reply"
    );
    assert!(
        !module
            .engine()
            .group_members_snapshot()
            .contains_key("SECRET")
    );

    bpa.shutdown().await;
}

//! Unit/integration test simulating 3-node APRS forward-path routing
//! (`STATA -> STATB -> STATC`) driven exclusively by `RegoRoutingAgent` and
//! OPA/Rego policies (no static routes), modeled after Hardy's `spray_and_wait.rs`.

use core::num::NonZeroU64;
use std::sync::Arc;
use std::time::Duration;

use dtnpm_core::mesh_blocks::{HopCountInfo, apply_routing_extensions, extract_routing_extensions};
use dtnpm_mod_rego_routing::{RegoRib, RegoRoutingConfig, RegoRoutingModule, build_filter_pack};
use dtnpm_web_core::module::WebModule;
use hardy_async::async_trait;
use hardy_async::sync::spin::Once;
use hardy_bpa::Bytes;
use hardy_bpa::bpa::{Bpa, BpaRegistration};
use hardy_bpa::cla::{
    Acceptance, Cla, ClaAddress, ClaInit, ForwardBundleResult, Result as ClaResult, Sink as ClaSink,
};
use hardy_bpa::services::{Service, ServiceSink, StatusNotify};
use hardy_bpa::stream::{Receiver, Segment, buffer_stream};
use hardy_bpv7::builder::Builder;
use hardy_bpv7::creation_timestamp::CreationTimestamp;
use hardy_bpv7::eid::{Eid, NodeId, Service as ServiceId};
use hardy_bpv7::parse::parse;
use hardy_bpv7::status_report::ReasonCode;
use tokio::sync::mpsc::{Receiver as MpscReceiver, Sender as MpscSender, channel};
use tokio::time::timeout;

struct MockCla {
    sink: Once<Box<dyn ClaSink>>,
    forwarded_tx: MpscSender<Bytes>,
}

impl MockCla {
    fn new() -> (Arc<Self>, MpscReceiver<Bytes>) {
        let (tx, rx) = channel(16);
        (
            Arc::new(Self {
                sink: Once::new(),
                forwarded_tx: tx,
            }),
            rx,
        )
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
        _cla_addr: &ClaAddress,
        _bundle_id: &hardy_bpv7::bundle::Id,
        total_len: u64,
        stream: &mut dyn Receiver<Segment>,
    ) -> ClaResult<ForwardBundleResult> {
        let bundle = buffer_stream(stream, total_len).await?;
        let _ = self.forwarded_tx.send(bundle).await;
        Ok(ForwardBundleResult::Sent)
    }
}

struct MockFileService {
    sink: Once<Box<dyn ServiceSink>>,
    delivered_tx: MpscSender<Bytes>,
}

#[async_trait]
impl Service for MockFileService {
    async fn on_register(&self, _source: &Eid, sink: Box<dyn ServiceSink>) {
        self.sink.call_once(|| sink);
    }

    async fn on_unregister(&self) {}

    async fn on_deliver(
        &self,
        _bundle_id: &hardy_bpv7::bundle::Id,
        _expiry: time::OffsetDateTime,
        total_len: u64,
        stream: &mut dyn Receiver<Segment>,
    ) -> hardy_bpa::services::Result<()> {
        let bundle = buffer_stream(stream, total_len).await?;
        let _ = self.delivered_tx.send(bundle).await;
        Ok(())
    }

    async fn on_status_notify(
        &self,
        _bundle_id: &hardy_bpv7::bundle::Id,
        _from: &Eid,
        _kind: StatusNotify,
        _reason: ReasonCode,
        _timestamp: Option<time::OffsetDateTime>,
    ) {
    }
}

async fn start_rego_node(callsign: &str, node_id_str: &str) -> Arc<Bpa> {
    let node_id: NodeId = node_id_str.parse().expect("valid node id");
    let cfg = RegoRoutingConfig {
        local_eid: node_id_str.to_string(),
        node_eids: vec![node_id_str.to_string()],
        callsign: Some(callsign.to_string()),
        record_treb: true,
        ..Default::default()
    };
    let module = RegoRoutingModule::with_config(cfg).expect("rego module");
    let mut builder = Bpa::builder()
        .node_ids([node_id].as_slice().try_into().expect("node ids"))
        .routing_agent("rego_routing".to_string(), module.routing_agent().clone());
    for pack in module.filter_packs() {
        builder = builder.add_filters(pack);
    }
    let bpa = Arc::new(builder.build().await.expect("bpa build"));
    bpa.start(false).await;
    bpa
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aprs_three_node_dynamic_via_routing_simulation() {
    let bpa_a = start_rego_node("STATA", "dtn://stata/").await;
    let bpa_b = start_rego_node("STATB", "dtn://statb/").await;
    let bpa_c = start_rego_node("STATC", "dtn://statc/").await;

    // 1. Register MockCla on STATA and inject bundle with APRS forward path "STATB",
    //    hop-limit 10, destination "dtn://statc/files" (no static routes anywhere!).
    let (cla_a_in, _) = MockCla::new();
    bpa_a
        .register_cla(
            "cla_a_in".to_string(),
            cla_a_in.clone(),
            None,
            ClaInit::default(),
        )
        .await
        .expect("cla_a_in");

    let src_eid: Eid = "dtn://stata/".parse().expect("src");
    let dst_eid: Eid = "dtn://statc/files".parse().expect("dst");
    let payload_text = b"Hello from STATA via STATB to STATC!";
    let builder = Builder::new(src_eid, dst_eid).with_payload(payload_text.as_slice().into());
    let builder = apply_routing_extensions(builder, Some(10), Some("STATB"), None)
        .expect("apply routing extensions");
    let (_bundle, raw_bundle) = builder
        .build(CreationTimestamp::now())
        .expect("build bundle");

    let mut wire_a = Bytes::from(raw_bundle.into_vec());
    let acceptance = cla_a_in
        .sink
        .get()
        .expect("cla_a_in sink")
        .dispatch(None, None, &mut wire_a)
        .await
        .expect("dispatch on STATA");
    assert_eq!(acceptance, Acceptance::Accepted);

    // 2. STATB connects to STATA over MockCla (simulating TCPCLv4).
    //    STATA's RegoRoutingAgent dynamically installed Via(dtn://statb/) from APRS path "STATB".
    let (cla_a_to_b, mut rx_at_b) = MockCla::new();
    bpa_a
        .register_cla(
            "cla_a_to_b".to_string(),
            cla_a_to_b.clone(),
            None,
            ClaInit::default(),
        )
        .await
        .expect("cla_a_to_b");
    let statb_node: NodeId = "dtn://statb/".parse().expect("statb node");
    cla_a_to_b
        .sink
        .get()
        .expect("cla_a_to_b sink")
        .add_peer(
            ClaAddress::Private(Bytes::from_static(b"statb")),
            &[statb_node],
        )
        .await
        .expect("add_peer statb on STATA");

    let wire_at_b = timeout(Duration::from_secs(5), rx_at_b.recv())
        .await
        .expect("timeout waiting for STATA -> STATB")
        .expect("rx_at_b closed");

    // 3. STATB ingests the bundle: Rego consumes "STATB" (MUTATE_APRS_STRICT) and
    //    STATB's RegoRoutingAgent dynamically adds Via(dtn://statc/).
    let (cla_b_in, _) = MockCla::new();
    bpa_b
        .register_cla(
            "cla_b_in".to_string(),
            cla_b_in.clone(),
            None,
            ClaInit::default(),
        )
        .await
        .expect("cla_b_in");
    let stata_node: NodeId = "dtn://stata/".parse().expect("stata node");
    let mut wire_b_in = wire_at_b;
    let acceptance_b = cla_b_in
        .sink
        .get()
        .expect("cla_b_in sink")
        .dispatch(Some(&stata_node), None, &mut wire_b_in)
        .await
        .expect("dispatch on STATB");
    assert_eq!(acceptance_b, Acceptance::Accepted);

    // 4. STATC connects to STATB over MockCla (simulating TCPCLv4).
    let (cla_b_to_c, mut rx_at_c) = MockCla::new();
    bpa_b
        .register_cla(
            "cla_b_to_c".to_string(),
            cla_b_to_c.clone(),
            None,
            ClaInit::default(),
        )
        .await
        .expect("cla_b_to_c");
    let statc_node: NodeId = "dtn://statc/".parse().expect("statc node");
    cla_b_to_c
        .sink
        .get()
        .expect("cla_b_to_c sink")
        .add_peer(
            ClaAddress::Private(Bytes::from_static(b"statc")),
            &[statc_node],
        )
        .await
        .expect("add_peer statc on STATB");

    let wire_at_c = timeout(Duration::from_secs(5), rx_at_c.recv())
        .await
        .expect("timeout waiting for STATB -> STATC")
        .expect("rx_at_c closed");

    // 5. STATC registers service "files" (dtn://statc/files) and ingests the bundle.
    let (delivered_tx, mut delivered_rx) = channel(4);
    let file_svc = Arc::new(MockFileService {
        sink: Once::new(),
        delivered_tx,
    });
    bpa_c
        .register_service(ServiceId::Dtn("files".into()), file_svc)
        .await
        .expect("register files service on STATC");

    let (cla_c_in, _) = MockCla::new();
    bpa_c
        .register_cla(
            "cla_c_in".to_string(),
            cla_c_in.clone(),
            None,
            ClaInit::default(),
        )
        .await
        .expect("cla_c_in");
    let statb_node_for_c: NodeId = "dtn://statb/".parse().expect("statb node");
    let mut wire_c_in = wire_at_c;
    let acceptance_c = cla_c_in
        .sink
        .get()
        .expect("cla_c_in sink")
        .dispatch(Some(&statb_node_for_c), None, &mut wire_c_in)
        .await
        .expect("dispatch on STATC");
    assert_eq!(acceptance_c, Acceptance::Accepted);

    let delivered_wire = timeout(Duration::from_secs(5), delivered_rx.recv())
        .await
        .expect("timeout waiting for delivery on STATC")
        .expect("delivered_rx closed");

    // 6. Inspect delivered bundle (just like `dtnprint` does).
    let parsed = parse(delivered_wire).expect("valid BPv7 bundle delivered at STATC");
    let payload = parsed
        .bundle
        .blocks
        .get(&1)
        .and_then(|b| b.payload(&parsed.data))
        .expect("payload block");
    assert_eq!(payload, payload_text);

    let ext = extract_routing_extensions(&parsed.bundle, &parsed.data);
    assert_eq!(
        ext.hop_count,
        Some(HopCountInfo {
            count: 2,
            limit: 10
        }),
        "STATA->STATB->STATC must increment hop_count to 2/10"
    );
    assert_eq!(
        ext.aprs_path_formatted.as_deref(),
        Some("STATB*"),
        "STATB must mark its APRS strict hop as completed"
    );
    let treb = ext.treb.expect("TREB trace block 201 must be present");
    let visited: Vec<&str> = treb.hops.iter().map(|h| h.node_eid.as_str()).collect();
    assert_eq!(visited, vec!["dtn://stata/", "dtn://statb/"]);
}

async fn register_inbound_cla(bpa: &Bpa, name: &str) -> Arc<MockCla> {
    let (cla, _) = MockCla::new();
    bpa.register_cla(name.to_string(), cla.clone(), None, ClaInit::default())
        .await
        .expect("register inbound cla");
    cla
}

async fn connect_outbound_peer(
    bpa: &Bpa,
    cla_name: &str,
    peer_node_id: &str,
) -> MpscReceiver<Bytes> {
    let (cla, rx) = MockCla::new();
    bpa.register_cla(cla_name.to_string(), cla.clone(), None, ClaInit::default())
        .await
        .expect("register outbound cla");
    let peer: NodeId = peer_node_id.parse().expect("valid peer node id");
    cla.sink
        .get()
        .expect("outbound cla sink")
        .add_peer(
            ClaAddress::Private(Bytes::from(peer_node_id.as_bytes().to_vec())),
            &[peer],
        )
        .await
        .expect("add_peer");
    rx
}

async fn dispatch_bundle(cla: &MockCla, from_node: Option<&str>, mut wire: Bytes) {
    let peer_node = from_node.map(|s| s.parse::<NodeId>().expect("valid from_node"));
    let acceptance = cla
        .sink
        .get()
        .expect("inbound cla sink")
        .dispatch(peer_node.as_ref(), None, &mut wire)
        .await
        .expect("dispatch");
    assert_eq!(acceptance, Acceptance::Accepted);
}

fn build_aprs_bundle(
    src: &str,
    dst: &str,
    aprs_path: &str,
    hop_limit: u8,
    payload: &[u8],
) -> Bytes {
    let src_eid: Eid = src.parse().expect("src");
    let dst_eid: Eid = dst.parse().expect("dst");
    let builder = Builder::new(src_eid, dst_eid).with_payload(payload.into());
    let builder = apply_routing_extensions(builder, Some(hop_limit), Some(aprs_path), None)
        .expect("apply routing extensions");
    let (_bundle, raw_bundle) = builder
        .build(CreationTimestamp::now())
        .expect("build bundle");
    Bytes::from(raw_bundle.into_vec())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aprs_multi_hop_divergent_per_bundle_paths_simulation() {
    // 6-node mesh with zero static routes:
    //   Path 1: STATA -> STATB -> STATC -> STATD -> STATE (aprs_path = "STATB,STATC,STATD")
    //   Path 2: STATA -> STATF -> STATD -> STATE          (aprs_path = "STATF,STATD")
    // Both bundles target the exact same destination "dtn://state/files".
    let bpa_a = start_rego_node("STATA", "dtn://stata/").await;
    let bpa_b = start_rego_node("STATB", "dtn://statb/").await;
    let bpa_c = start_rego_node("STATC", "dtn://statc/").await;
    let bpa_d = start_rego_node("STATD", "dtn://statd/").await;
    let bpa_e = start_rego_node("STATE", "dtn://state/").await;
    let bpa_f = start_rego_node("STATF", "dtn://statf/").await;

    let cla_a_in = register_inbound_cla(&bpa_a, "cla_a_in").await;
    let cla_b_in = register_inbound_cla(&bpa_b, "cla_b_in").await;
    let cla_c_in = register_inbound_cla(&bpa_c, "cla_c_in").await;
    let cla_d_in = register_inbound_cla(&bpa_d, "cla_d_in").await;
    let cla_e_in = register_inbound_cla(&bpa_e, "cla_e_in").await;
    let cla_f_in = register_inbound_cla(&bpa_f, "cla_f_in").await;

    let mut rx_a_to_b = connect_outbound_peer(&bpa_a, "a_to_b", "dtn://statb/").await;
    let mut rx_a_to_f = connect_outbound_peer(&bpa_a, "a_to_f", "dtn://statf/").await;
    let mut rx_b_to_c = connect_outbound_peer(&bpa_b, "b_to_c", "dtn://statc/").await;
    let mut rx_c_to_d = connect_outbound_peer(&bpa_c, "c_to_d", "dtn://statd/").await;
    let mut rx_f_to_d = connect_outbound_peer(&bpa_f, "f_to_d", "dtn://statd/").await;
    let mut rx_d_to_e = connect_outbound_peer(&bpa_d, "d_to_e", "dtn://state/").await;

    let (delivered_tx, mut delivered_rx) = channel(4);
    let file_svc = Arc::new(MockFileService {
        sink: Once::new(),
        delivered_tx,
    });
    bpa_e
        .register_service(ServiceId::Dtn("files".into()), file_svc)
        .await
        .expect("register files service on STATE");

    // --- Bundle 1: STATA -> STATB -> STATC -> STATD -> STATE ---
    let payload_1 = b"Bundle 1 via B-C-D";
    let wire_1 = build_aprs_bundle(
        "dtn://stata/",
        "dtn://state/files",
        "STATB,STATC,STATD",
        10,
        payload_1,
    );
    dispatch_bundle(&cla_a_in, None, wire_1).await;

    let b1_at_b = timeout(Duration::from_secs(5), rx_a_to_b.recv())
        .await
        .expect("B1 A->B timeout")
        .expect("rx_a_to_b closed");
    dispatch_bundle(&cla_b_in, Some("dtn://stata/"), b1_at_b).await;

    let b1_at_c = timeout(Duration::from_secs(5), rx_b_to_c.recv())
        .await
        .expect("B1 B->C timeout")
        .expect("rx_b_to_c closed");
    dispatch_bundle(&cla_c_in, Some("dtn://statb/"), b1_at_c).await;

    let b1_at_d = timeout(Duration::from_secs(5), rx_c_to_d.recv())
        .await
        .expect("B1 C->D timeout")
        .expect("rx_c_to_d closed");
    dispatch_bundle(&cla_d_in, Some("dtn://statc/"), b1_at_d).await;

    let b1_at_e = timeout(Duration::from_secs(5), rx_d_to_e.recv())
        .await
        .expect("B1 D->E timeout")
        .expect("rx_d_to_e closed");
    dispatch_bundle(&cla_e_in, Some("dtn://statd/"), b1_at_e).await;

    let delivered_1 = timeout(Duration::from_secs(5), delivered_rx.recv())
        .await
        .expect("B1 delivery timeout")
        .expect("delivered_rx closed");
    let parsed_1 = parse(delivered_1).expect("parse delivered B1");
    assert_eq!(
        parsed_1
            .bundle
            .blocks
            .get(&1)
            .and_then(|b| b.payload(&parsed_1.data)),
        Some(payload_1.as_slice())
    );
    let ext_1 = extract_routing_extensions(&parsed_1.bundle, &parsed_1.data);
    assert_eq!(
        ext_1.hop_count,
        Some(HopCountInfo {
            count: 4,
            limit: 10
        })
    );
    assert_eq!(
        ext_1.aprs_path_formatted.as_deref(),
        Some("STATB*,STATC*,STATD*")
    );
    let treb_1 = ext_1.treb.expect("TREB for B1");
    let visited_1: Vec<&str> = treb_1.hops.iter().map(|h| h.node_eid.as_str()).collect();
    assert_eq!(
        visited_1,
        vec![
            "dtn://stata/",
            "dtn://statb/",
            "dtn://statc/",
            "dtn://statd/"
        ]
    );

    // --- Bundle 2: same destination dtn://state/files, divergent path STATF,STATD ---
    // Must NOT go through STATB even though STATA already has Via(dtn://statb/) installed!
    let payload_2 = b"Bundle 2 via F-D";
    let wire_2 = build_aprs_bundle(
        "dtn://stata/",
        "dtn://state/files",
        "STATF,STATD",
        10,
        payload_2,
    );
    dispatch_bundle(&cla_a_in, None, wire_2).await;

    let b2_at_f = timeout(Duration::from_secs(5), rx_a_to_f.recv())
        .await
        .expect("B2 A->F timeout")
        .expect("rx_a_to_f closed");
    assert!(
        rx_a_to_b.try_recv().is_err(),
        "Bundle 2 must NOT be forwarded to STATB"
    );
    dispatch_bundle(&cla_f_in, Some("dtn://stata/"), b2_at_f).await;

    let b2_at_d = timeout(Duration::from_secs(5), rx_f_to_d.recv())
        .await
        .expect("B2 F->D timeout")
        .expect("rx_f_to_d closed");
    dispatch_bundle(&cla_d_in, Some("dtn://statf/"), b2_at_d).await;

    let b2_at_e = timeout(Duration::from_secs(5), rx_d_to_e.recv())
        .await
        .expect("B2 D->E timeout")
        .expect("rx_d_to_e closed");
    dispatch_bundle(&cla_e_in, Some("dtn://statd/"), b2_at_e).await;

    let delivered_2 = timeout(Duration::from_secs(5), delivered_rx.recv())
        .await
        .expect("B2 delivery timeout")
        .expect("delivered_rx closed");
    let parsed_2 = parse(delivered_2).expect("parse delivered B2");
    assert_eq!(
        parsed_2
            .bundle
            .blocks
            .get(&1)
            .and_then(|b| b.payload(&parsed_2.data)),
        Some(payload_2.as_slice())
    );
    let ext_2 = extract_routing_extensions(&parsed_2.bundle, &parsed_2.data);
    assert_eq!(
        ext_2.hop_count,
        Some(HopCountInfo {
            count: 3,
            limit: 10
        })
    );
    assert_eq!(ext_2.aprs_path_formatted.as_deref(), Some("STATF*,STATD*"));
    let treb_2 = ext_2.treb.expect("TREB for B2");
    let visited_2: Vec<&str> = treb_2.hops.iter().map(|h| h.node_eid.as_str()).collect();
    assert_eq!(
        visited_2,
        vec!["dtn://stata/", "dtn://statf/", "dtn://statd/"]
    );
}

async fn start_plain_node_with_route(node_id_str: &str, pattern: &str, next_hop: &str) -> Arc<Bpa> {
    let node_id: NodeId = node_id_str.parse().expect("valid node id");
    let static_agent = Arc::new(hardy_bpa::routing::StaticRoutingAgent::new(&[(
        pattern.parse().expect("valid pattern"),
        hardy_bpa::routing::RouteAction::Via(next_hop.parse().expect("valid next hop")),
        100,
    )]));
    let bpa = Arc::new(
        Bpa::builder()
            .node_ids([node_id].as_slice().try_into().expect("node ids"))
            .routing_agent("static".to_string(), static_agent)
            .build()
            .await
            .expect("plain bpa build"),
    );
    bpa.start(false).await;
    bpa
}

async fn start_combined_rib_node(
    callsign: &str,
    node_id_str: &str,
    custom_routing: &str,
) -> (Arc<Bpa>, Arc<RegoRoutingModule>) {
    let node_id: NodeId = node_id_str.parse().expect("valid node id");
    let cfg = RegoRoutingConfig {
        local_eid: node_id_str.to_string(),
        node_eids: vec![node_id_str.to_string()],
        callsign: Some(callsign.to_string()),
        record_treb: true,
        custom_routing_rego: Some(custom_routing.to_string()),
        ..Default::default()
    };
    let module = Arc::new(RegoRoutingModule::with_config(cfg).expect("rego module"));
    let engine = module.engine().clone();
    let bpa = Arc::new(
        Bpa::builder()
            .status_reports(false)
            .node_ids([node_id].as_slice().try_into().expect("node ids"))
            .poll_channel_depth(NonZeroU64::new(16).expect("nz").try_into().expect("nz"))
            .add_filters(build_filter_pack(module.engine().clone()))
            .routing_agent("rego_routing".to_string(), module.routing_agent().clone())
            .rib(move |default_rib| Arc::new(RegoRib::new(default_rib, engine)))
            .build()
            .await
            .expect("combined rib bpa build"),
    );
    bpa.start(false).await;
    (bpa, module)
}

async fn connect_observed_outbound_peer(
    bpa: &Bpa,
    module: &RegoRoutingModule,
    cla_name: &str,
    peer_node_id: &str,
) -> MpscReceiver<Bytes> {
    let (cla, rx) = MockCla::new();
    let observed: Arc<dyn Cla> = dtnpm_core::cla_observer::ObservedCla::wrap(
        cla_name,
        "mock",
        cla.clone(),
        module.engine().clone(),
    );
    bpa.register_cla(cla_name.to_string(), observed, None, ClaInit::default())
        .await
        .expect("register observed outbound cla");
    let peer: NodeId = peer_node_id.parse().expect("valid peer node id");
    cla.sink
        .get()
        .expect("outbound cla sink")
        .add_peer(
            ClaAddress::Private(Bytes::from(peer_node_id.as_bytes().to_vec())),
            &[peer],
        )
        .await
        .expect("add_peer");
    rx
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aprs_unmodified_path_at_b_fast_forwards_to_c_with_factual_treb() {
    // Sub-test 1: Bundle with APRS path "STATA,STATB,STATC" arrives unmodified at STATB
    // (bypassing STATA directly from SRC), while STATB is connected to BOTH STATA and STATC.
    let bpa_b = start_rego_node("STATB", "dtn://statb/").await;
    let bpa_c = start_rego_node("STATC", "dtn://statc/").await;
    let bpa_d = start_rego_node("STATD", "dtn://statd/").await;

    let cla_b_in = register_inbound_cla(&bpa_b, "cla_b_in").await;
    let cla_c_in = register_inbound_cla(&bpa_c, "cla_c_in").await;
    let cla_d_in = register_inbound_cla(&bpa_d, "cla_d_in").await;

    let mut rx_b_to_a = connect_outbound_peer(&bpa_b, "b_to_a", "dtn://stata/").await;
    let mut rx_b_to_c = connect_outbound_peer(&bpa_b, "b_to_c", "dtn://statc/").await;
    let mut rx_c_to_d = connect_outbound_peer(&bpa_c, "c_to_d", "dtn://statd/").await;

    let (delivered_tx, mut delivered_rx) = channel(4);
    bpa_d
        .register_service(
            ServiceId::Dtn("files".into()),
            Arc::new(MockFileService {
                sink: Once::new(),
                delivered_tx,
            }),
        )
        .await
        .expect("register files on STATD");

    let wire_1 = build_aprs_bundle(
        "dtn://src/app",
        "dtn://statd/files",
        "STATA,STATB,STATC",
        10,
        b"bypass-A-payload",
    );
    dispatch_bundle(&cla_b_in, Some("dtn://src/"), wire_1).await;

    let at_c = timeout(Duration::from_secs(5), rx_b_to_c.recv())
        .await
        .expect("STATB -> STATC timeout")
        .expect("rx_b_to_c closed");
    assert!(
        rx_b_to_a.try_recv().is_err(),
        "STATB must NOT forward backwards to STATA"
    );

    let parsed_c_in = parse(at_c.clone()).expect("parse at C");
    let ext_c_in = extract_routing_extensions(&parsed_c_in.bundle, &parsed_c_in.data);
    assert_eq!(
        ext_c_in.aprs_path_formatted.as_deref(),
        Some("STATA,STATB*,STATC"),
        "STATB must mark only STATB* and leave STATA unmarked"
    );
    assert_eq!(
        ext_c_in
            .mesh_routing
            .as_ref()
            .and_then(|m| m.trajectory_control.as_ref())
            .map(|t| t.active_hop_index),
        Some(2)
    );

    dispatch_bundle(&cla_c_in, Some("dtn://statb/"), at_c).await;
    let at_d = timeout(Duration::from_secs(5), rx_c_to_d.recv())
        .await
        .expect("STATC -> STATD timeout")
        .expect("rx_c_to_d closed");
    dispatch_bundle(&cla_d_in, Some("dtn://statc/"), at_d).await;

    let delivered_1 = timeout(Duration::from_secs(5), delivered_rx.recv())
        .await
        .expect("STATD delivery timeout")
        .expect("delivered_rx closed");
    let parsed_1 = parse(delivered_1).expect("parse delivered 1");
    let ext_1 = extract_routing_extensions(&parsed_1.bundle, &parsed_1.data);
    assert_eq!(
        ext_1.aprs_path_formatted.as_deref(),
        Some("STATA,STATB*,STATC*")
    );
    let treb_1 = ext_1.treb.expect("TREB present");
    let visited_1: Vec<&str> = treb_1.hops.iter().map(|h| h.node_eid.as_str()).collect();
    assert_eq!(
        visited_1,
        vec!["dtn://statb/", "dtn://statc/"],
        "TREB must remain strictly factual (STATA was bypassed)"
    );

    // Sub-test 2: Plain non-APRS Hardy BPA relay STATA forwards without mutating APRS/TREB,
    // then Rego-enabled STATB receives unmodified path from STATA and forwards to STATC.
    let bpa_a_plain =
        start_plain_node_with_route("dtn://stata/", "dtn://statd/**", "dtn://statb/").await;
    let cla_a_in = register_inbound_cla(&bpa_a_plain, "cla_a_in").await;
    let mut rx_a_to_b = connect_outbound_peer(&bpa_a_plain, "a_to_b", "dtn://statb/").await;

    let wire_2 = build_aprs_bundle(
        "dtn://src/app",
        "dtn://statd/files",
        "STATA,STATB,STATC",
        10,
        b"plain-A-relay-payload",
    );
    dispatch_bundle(&cla_a_in, Some("dtn://src/"), wire_2).await;

    let from_a_to_b = timeout(Duration::from_secs(5), rx_a_to_b.recv())
        .await
        .expect("plain STATA -> STATB timeout")
        .expect("rx_a_to_b closed");
    dispatch_bundle(&cla_b_in, Some("dtn://stata/"), from_a_to_b).await;

    let b2_at_c = timeout(Duration::from_secs(5), rx_b_to_c.recv())
        .await
        .expect("STATB -> STATC subtest 2 timeout")
        .expect("rx_b_to_c closed");
    assert!(
        rx_b_to_a.try_recv().is_err(),
        "STATB must NOT bounce bundle back to plain STATA"
    );
    dispatch_bundle(&cla_c_in, Some("dtn://statb/"), b2_at_c).await;

    let b2_at_d = timeout(Duration::from_secs(5), rx_c_to_d.recv())
        .await
        .expect("STATC -> STATD subtest 2 timeout")
        .expect("rx_c_to_d closed");
    dispatch_bundle(&cla_d_in, Some("dtn://statc/"), b2_at_d).await;

    let delivered_2 = timeout(Duration::from_secs(5), delivered_rx.recv())
        .await
        .expect("STATD delivery 2 timeout")
        .expect("delivered_rx closed");
    let parsed_2 = parse(delivered_2).expect("parse delivered 2");
    let ext_2 = extract_routing_extensions(&parsed_2.bundle, &parsed_2.data);
    assert_eq!(
        ext_2.hop_count,
        Some(HopCountInfo {
            count: 3,
            limit: 10
        }),
        "Plain STATA + STATB + STATC must increment hop_count to 3/10"
    );
    assert_eq!(
        ext_2.aprs_path_formatted.as_deref(),
        Some("STATA,STATB*,STATC*")
    );
    let treb_2 = ext_2.treb.expect("TREB present");
    let visited_2: Vec<&str> = treb_2.hops.iter().map(|h| h.node_eid.as_str()).collect();
    assert_eq!(
        visited_2,
        vec!["dtn://statb/", "dtn://statc/"],
        "TREB only records nodes that actually wrote TREB (plain STATA did not)"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mixed_aprs_and_spray_and_wait_bypass_precedence_and_post_path_fallback() {
    let combined_rego = include_str!("../policies/aprs-spray-and-wait-routing.rego");

    let (bpa_src, mod_src) = start_combined_rib_node("SRC", "dtn://src/", combined_rego).await;
    let (bpa_b, mod_b) = start_combined_rib_node("STATB", "dtn://statb/", combined_rego).await;
    let (bpa_c, mod_c) = start_combined_rib_node("STATC", "dtn://statc/", combined_rego).await;
    let (bpa_r, mod_r) = start_combined_rib_node("STATR", "dtn://statr/", combined_rego).await;
    let bpa_dst = start_rego_node("DEST", "dtn://dest-node/").await;

    let cla_src_in = register_inbound_cla(&bpa_src, "cla_src_in").await;
    let cla_b_in = register_inbound_cla(&bpa_b, "cla_b_in").await;
    let cla_c_in = register_inbound_cla(&bpa_c, "cla_c_in").await;
    let cla_r_in = register_inbound_cla(&bpa_r, "cla_r_in").await;
    let cla_dst_in = register_inbound_cla(&bpa_dst, "cla_dst_in").await;

    // SRC only sees STATB (STATA is offline) -> Spray-and-Wait fallback sends unmodified APRS path to STATB
    let mut rx_src_to_b =
        connect_observed_outbound_peer(&bpa_src, &mod_src, "src_to_b", "dtn://statb/").await;
    // STATB sees both STATC and STATR -> APRS strict hop STATC must win with L preserved
    let mut rx_b_to_c =
        connect_observed_outbound_peer(&bpa_b, &mod_b, "b_to_c", "dtn://statc/").await;
    let mut rx_b_to_r =
        connect_observed_outbound_peer(&bpa_b, &mod_b, "b_to_r", "dtn://statr/").await;
    // STATC sees STATR (dest-node offline) -> SnW takes over after APRS path completes
    let mut rx_c_to_r =
        connect_observed_outbound_peer(&bpa_c, &mod_c, "c_to_r", "dtn://statr/").await;
    // STATR sees STATZ first (L=1 Wait phase -> must NOT forward to STATZ), then DEST connects
    let mut rx_r_to_z =
        connect_observed_outbound_peer(&bpa_r, &mod_r, "r_to_z", "dtn://statz/").await;

    let (delivered_tx, mut delivered_rx) = channel(4);
    bpa_dst
        .register_service(
            ServiceId::Dtn("files".into()),
            Arc::new(MockFileService {
                sink: Once::new(),
                delivered_tx,
            }),
        )
        .await
        .expect("register files on DEST");

    // --- Bundle 1: mixed APRS ("STATA,STATB,STATC") + Spray-and-Wait (L=4) ---
    let b1_builder = Builder::new(
        "dtn://src/app".parse().expect("src"),
        "dtn://dest-node/files".parse().expect("dst"),
    )
    .with_payload(b"mixed-aprs-snw-payload".as_slice().into());
    let b1_builder =
        apply_routing_extensions(b1_builder, Some(10), Some("STATA,STATB,STATC"), Some(4))
            .expect("extensions");
    let (_b1, raw_b1) = b1_builder
        .build(CreationTimestamp::now())
        .expect("build b1");
    dispatch_bundle(&cla_src_in, None, Bytes::from(raw_b1.into_vec())).await;

    // 1. SRC -> STATB (SnW fallback splits L=4 -> tx=2, unmodified APRS path)
    let b1_at_b = match timeout(Duration::from_secs(5), rx_src_to_b.recv()).await {
        Ok(Some(b)) => b,
        Ok(None) => panic!("rx_src_to_b closed"),
        Err(_) => panic!(
            "SRC -> STATB timeout; src_log={:?}, src_peers={:?}",
            mod_src.engine().decision_log(),
            mod_src.engine().peers_snapshot()
        ),
    };
    let parsed_at_b = parse(b1_at_b.clone()).expect("parse at B");
    let ext_at_b = extract_routing_extensions(&parsed_at_b.bundle, &parsed_at_b.data);
    assert_eq!(ext_at_b.spray_permit, Some(2));
    assert_eq!(
        ext_at_b.aprs_path_formatted.as_deref(),
        Some("STATA,STATB,STATC")
    );
    dispatch_bundle(&cla_b_in, Some("dtn://src/"), b1_at_b).await;

    // 2. STATB -> STATC (APRS fast-forward & strict precedence, L=2 preserved!)
    let b1_at_c = timeout(Duration::from_secs(5), rx_b_to_c.recv())
        .await
        .expect("STATB -> STATC timeout")
        .expect("rx_b_to_c closed");
    assert!(
        rx_b_to_r.try_recv().is_err(),
        "STATB must take APRS strict hop STATC and not split to STATR"
    );
    let parsed_at_c = parse(b1_at_c.clone()).expect("parse at C");
    let ext_at_c = extract_routing_extensions(&parsed_at_c.bundle, &parsed_at_c.data);
    assert_eq!(
        ext_at_c.spray_permit,
        Some(2),
        "APRS hop must preserve L=2 without splitting"
    );
    assert_eq!(
        ext_at_c.aprs_path_formatted.as_deref(),
        Some("STATA,STATB*,STATC")
    );
    dispatch_bundle(&cla_c_in, Some("dtn://statb/"), b1_at_c).await;

    // 3. STATC -> STATR (APRS completed at STATC*, SnW takes over and splits L=2 -> tx=1)
    let b1_at_r = timeout(Duration::from_secs(5), rx_c_to_r.recv())
        .await
        .expect("STATC -> STATR timeout")
        .expect("rx_c_to_r closed");
    let parsed_at_r = parse(b1_at_r.clone()).expect("parse at R");
    let ext_at_r = extract_routing_extensions(&parsed_at_r.bundle, &parsed_at_r.data);
    assert_eq!(ext_at_r.spray_permit, Some(1));
    assert_eq!(
        ext_at_r.aprs_path_formatted.as_deref(),
        Some("STATA,STATB*,STATC*")
    );
    dispatch_bundle(&cla_r_in, Some("dtn://statc/"), b1_at_r).await;

    // 4. STATR is in Wait phase (L=1): must NOT forward to STATZ
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        rx_r_to_z.try_recv().is_err(),
        "STATR in Wait phase (L=1) must not relay to STATZ"
    );

    // DEST connects to STATR -> direct delivery!
    let mut rx_r_to_dst =
        connect_observed_outbound_peer(&bpa_r, &mod_r, "r_to_dst", "dtn://dest-node/").await;
    let b1_at_dst = timeout(Duration::from_secs(5), rx_r_to_dst.recv())
        .await
        .expect("STATR -> DEST timeout")
        .expect("rx_r_to_dst closed");
    dispatch_bundle(&cla_dst_in, Some("dtn://statr/"), b1_at_dst).await;

    let delivered = timeout(Duration::from_secs(5), delivered_rx.recv())
        .await
        .expect("DEST delivery timeout")
        .expect("delivered_rx closed");
    let parsed_dst = parse(delivered).expect("parse at DEST");
    let ext_dst = extract_routing_extensions(&parsed_dst.bundle, &parsed_dst.data);
    assert_eq!(
        ext_dst.aprs_path_formatted.as_deref(),
        Some("STATA,STATB*,STATC*")
    );
    let treb_dst = ext_dst.treb.expect("TREB at DEST");
    let visited: Vec<&str> = treb_dst.hops.iter().map(|h| h.node_eid.as_str()).collect();
    assert_eq!(
        visited,
        vec!["dtn://src/", "dtn://statb/", "dtn://statc/", "dtn://statr/"],
        "TREB must record exact actual path taken"
    );

    // --- Bundle 2: Wait phase (L=1) with unmodified APRS path at STATB ---
    // Must STILL forward along explicit APRS strict hop STATC!
    let b2_builder = Builder::new(
        "dtn://src/app".parse().expect("src"),
        "dtn://dest-node/files".parse().expect("dst"),
    )
    .with_payload(b"mixed-wait-phase-aprs".as_slice().into());
    let b2_builder =
        apply_routing_extensions(b2_builder, Some(10), Some("STATA,STATB,STATC"), Some(1))
            .expect("extensions b2");
    let (_b2, raw_b2) = b2_builder
        .build(CreationTimestamp::now())
        .expect("build b2");
    dispatch_bundle(
        &cla_b_in,
        Some("dtn://src/"),
        Bytes::from(raw_b2.into_vec()),
    )
    .await;

    let b2_at_c = timeout(Duration::from_secs(5), rx_b_to_c.recv())
        .await
        .expect("Wait-phase APRS STATB -> STATC timeout")
        .expect("rx_b_to_c closed");
    assert!(
        rx_b_to_r.try_recv().is_err(),
        "STATB must forward to STATC, not STATR"
    );
    let parsed_b2_c = parse(b2_at_c).expect("parse b2 at C");
    let ext_b2_c = extract_routing_extensions(&parsed_b2_c.bundle, &parsed_b2_c.data);
    assert_eq!(ext_b2_c.spray_permit, Some(1));
    assert_eq!(
        ext_b2_c.aprs_path_formatted.as_deref(),
        Some("STATA,STATB*,STATC")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aprs_strict_path_targeting_final_destination_delivers_to_local_service() {
    for target_callsign in [None, Some("F4JXQ")] {
        let node_a_id: NodeId = "dtn://f4jxq-2/".parse().expect("node_a_id");
        let node_b_id: NodeId = "dtn://f4jxq/".parse().expect("node_b_id");

        let mod_a = RegoRoutingModule::with_config(RegoRoutingConfig {
            local_eid: "dtn://f4jxq-2/".to_string(),
            node_eids: vec!["dtn://f4jxq-2/".to_string()],
            ..Default::default()
        })
        .expect("mod_a");
        let mut bpa_a_builder = Bpa::builder()
            .node_ids([node_a_id].as_slice().try_into().expect("node_a_ids"))
            .routing_agent("rego_routing".to_string(), mod_a.routing_agent().clone())
            .rib({
                let eng = mod_a.engine().clone();
                move |default_rib| Arc::new(RegoRib::new(default_rib, eng))
            });
        for pack in mod_a.filter_packs() {
            bpa_a_builder = bpa_a_builder.add_filters(pack);
        }
        let bpa_a = Arc::new(bpa_a_builder.build().await.expect("bpa_a"));
        bpa_a.start(false).await;

        let mod_b = RegoRoutingModule::with_config(RegoRoutingConfig {
            local_eid: "dtn://f4jxq/".to_string(),
            node_eids: vec!["dtn://f4jxq/".to_string()],
            callsign: target_callsign.map(ToString::to_string),
            ..Default::default()
        })
        .expect("mod_b");
        let mut bpa_b_builder = Bpa::builder()
            .node_ids([node_b_id].as_slice().try_into().expect("node_b_ids"))
            .routing_agent("rego_routing".to_string(), mod_b.routing_agent().clone())
            .rib({
                let eng = mod_b.engine().clone();
                move |default_rib| Arc::new(RegoRib::new(default_rib, eng))
            });
        for pack in mod_b.filter_packs() {
            bpa_b_builder = bpa_b_builder.add_filters(pack);
        }
        let bpa_b = Arc::new(bpa_b_builder.build().await.expect("bpa_b"));
        bpa_b.start(false).await;

        let (delivered_tx, mut delivered_rx) = channel(4);
        let echo_svc = Arc::new(MockFileService {
            sink: Once::new(),
            delivered_tx,
        });
        bpa_b
            .register_service(ServiceId::Dtn("echo".into()), echo_svc)
            .await
            .expect("register echo service on dtn://f4jxq/");

        let mut rx_a_to_b = connect_outbound_peer(&bpa_a, "a_to_b", "dtn://f4jxq/").await;
        let cla_b_in = register_inbound_cla(&bpa_b, "cla_b_in").await;

        let src_eid: Eid = "dtn://f4jxq-2/dtnping-1".parse().expect("src");
        let dst_eid: Eid = "dtn://f4jxq/echo".parse().expect("dst");
        let builder = Builder::new(src_eid, dst_eid).with_payload(b"ping-aprs".as_slice().into());
        let builder = apply_routing_extensions(builder, None, Some("f4jxq"), None)
            .expect("apply aprs-path f4jxq");
        let (_bundle, raw_bundle) = builder.build(CreationTimestamp::now()).expect("build");

        let cla_a_in = register_inbound_cla(&bpa_a, "cla_a_in").await;
        dispatch_bundle(&cla_a_in, None, Bytes::from(raw_bundle.into_vec())).await;

        let wire_at_b = timeout(Duration::from_secs(5), rx_a_to_b.recv())
            .await
            .expect("timeout waiting for f4jxq-2 -> f4jxq")
            .expect("rx_a_to_b closed");
        dispatch_bundle(&cla_b_in, Some("dtn://f4jxq-2/"), wire_at_b).await;

        let delivered = timeout(Duration::from_secs(5), delivered_rx.recv())
            .await
            .expect("timeout waiting for delivery to dtn://f4jxq/echo")
            .expect("delivered_rx closed");
        let parsed = parse(delivered).expect("parse delivered bundle");
        let payload = parsed
            .bundle
            .blocks
            .get(&1)
            .and_then(|b| b.payload(&parsed.data))
            .expect("payload block");
        assert_eq!(payload, b"ping-aprs");
    }
}

async fn start_default_rib_node(
    callsign: &str,
    node_id_str: &str,
) -> (Arc<Bpa>, Arc<RegoRoutingModule>) {
    let node_id: NodeId = node_id_str.parse().expect("valid node id");
    let cfg = RegoRoutingConfig {
        local_eid: node_id_str.to_string(),
        node_eids: vec![node_id_str.to_string()],
        callsign: Some(callsign.to_string()),
        record_treb: true,
        custom_routing_rego: None,
        ..Default::default()
    };
    let module = Arc::new(RegoRoutingModule::with_config(cfg).expect("rego module"));
    let engine = module.engine().clone();
    let bpa = Arc::new(
        Bpa::builder()
            .status_reports(false)
            .node_ids([node_id].as_slice().try_into().expect("node ids"))
            .poll_channel_depth(NonZeroU64::new(16).expect("nz").try_into().expect("nz"))
            .add_filters(build_filter_pack(module.engine().clone()))
            .routing_agent("rego_routing".to_string(), module.routing_agent().clone())
            .rib(move |default_rib| Arc::new(RegoRib::new(default_rib, engine)))
            .build()
            .await
            .expect("default rib bpa build"),
    );
    bpa.start(false).await;
    (bpa, module)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn default_routing_aprs_directed_then_spray_and_wait_branching_discovery() {
    let (bpa_a, mod_a) = start_default_rib_node("STATA", "dtn://stata/").await;
    let (bpa_b, mod_b) = start_default_rib_node("STATB", "dtn://statb/").await;
    let (bpa_c, mod_c) = start_default_rib_node("STATC", "dtn://statc/").await;
    let (bpa_d1, mod_d1) = start_default_rib_node("STATD1", "dtn://statd1/").await;
    let (bpa_d2, mod_d2) = start_default_rib_node("STATD2", "dtn://statd2/").await;
    let (bpa_e, _mod_e) = start_default_rib_node("STATE", "dtn://state/").await;
    let (bpa_f, _mod_f) = start_default_rib_node("STATF", "dtn://statf/").await;
    let (bpa_x, _mod_x) = start_default_rib_node("STATX", "dtn://statx/").await;

    let cla_a_in = register_inbound_cla(&bpa_a, "cla_a_in").await;
    let cla_b_in = register_inbound_cla(&bpa_b, "cla_b_in").await;
    let cla_c_in = register_inbound_cla(&bpa_c, "cla_c_in").await;
    let cla_d1_in = register_inbound_cla(&bpa_d1, "cla_d1_in").await;
    let cla_d2_in = register_inbound_cla(&bpa_d2, "cla_d2_in").await;
    let cla_e_in = register_inbound_cla(&bpa_e, "cla_e_in").await;

    let mut rx_a_to_b =
        connect_observed_outbound_peer(&bpa_a, &mod_a, "a_to_b", "dtn://statb/").await;
    let mut rx_b_to_x =
        connect_observed_outbound_peer(&bpa_b, &mod_b, "b_to_x", "dtn://statx/").await;
    let mut rx_b_to_c =
        connect_observed_outbound_peer(&bpa_b, &mod_b, "b_to_c", "dtn://statc/").await;
    let mut rx_c_to_d1 =
        connect_observed_outbound_peer(&bpa_c, &mod_c, "c_to_d1", "dtn://statd1/").await;
    let mut rx_c_to_d2 =
        connect_observed_outbound_peer(&bpa_c, &mod_c, "c_to_d2", "dtn://statd2/").await;
    let mut rx_d1_to_f =
        connect_observed_outbound_peer(&bpa_d1, &mod_d1, "d1_to_f", "dtn://statf/").await;
    let mut rx_d2_to_e =
        connect_observed_outbound_peer(&bpa_d2, &mod_d2, "d2_to_e", "dtn://state/").await;

    let (delivered_tx, mut delivered_rx) = channel(4);
    bpa_e
        .register_service(
            ServiceId::Dtn("files".into()),
            Arc::new(MockFileService {
                sink: Once::new(),
                delivered_tx,
            }),
        )
        .await
        .expect("register files on STATE");

    // Inject bundle at STATA with APRS path "STATB,STATC" and Spray-and-Wait L=8.
    let builder = Builder::new(
        "dtn://stata/app".parse().expect("src"),
        "dtn://state/files".parse().expect("dst"),
    )
    .with_payload(b"directed-aprs-then-snw".as_slice().into());
    let builder = apply_routing_extensions(builder, Some(10), Some("STATB,STATC"), Some(8))
        .expect("apply extensions");
    let (_bundle, raw_bundle) = builder.build(CreationTimestamp::now()).expect("build");
    dispatch_bundle(&cla_a_in, None, Bytes::from(raw_bundle.into_vec())).await;

    // 1. STATA -> STATB: APRS strict hop keeps full L=8.
    let at_b = timeout(Duration::from_secs(5), rx_a_to_b.recv())
        .await
        .expect("STATA -> STATB timeout")
        .expect("rx_a_to_b closed");
    let parsed_b = parse(at_b.clone()).expect("parse at B");
    let ext_b = extract_routing_extensions(&parsed_b.bundle, &parsed_b.data);
    assert_eq!(ext_b.spray_permit, Some(8));
    assert_eq!(ext_b.aprs_path_formatted.as_deref(), Some("STATB,STATC"));
    dispatch_bundle(&cla_b_in, Some("dtn://stata/"), at_b).await;

    // 2. STATB -> STATC: APRS strict hop wins without spraying to STATX; L=8 preserved.
    let at_c = timeout(Duration::from_secs(5), rx_b_to_c.recv())
        .await
        .expect("STATB -> STATC timeout")
        .expect("rx_b_to_c closed");
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        rx_b_to_x.try_recv().is_err(),
        "STATB must follow APRS strict hop STATC without spraying to STATX"
    );
    let parsed_c = parse(at_c.clone()).expect("parse at C");
    let ext_c = extract_routing_extensions(&parsed_c.bundle, &parsed_c.data);
    assert_eq!(ext_c.spray_permit, Some(8));
    assert_eq!(ext_c.aprs_path_formatted.as_deref(), Some("STATB*,STATC"));
    dispatch_bundle(&cla_c_in, Some("dtn://statb/"), at_c).await;

    // 3. STATC exhausts APRS ("STATB*,STATC*") and hands over to binary SnW (L=8 -> 4/4 -> 2/2).
    let at_d1 = timeout(Duration::from_secs(5), rx_c_to_d1.recv())
        .await
        .expect("STATC -> STATD1 timeout")
        .expect("rx_c_to_d1 closed");
    let at_d2 = timeout(Duration::from_secs(5), rx_c_to_d2.recv())
        .await
        .expect("STATC -> STATD2 timeout")
        .expect("rx_c_to_d2 closed");

    let parsed_d1 = parse(at_d1.clone()).expect("parse at D1");
    let ext_d1 = extract_routing_extensions(&parsed_d1.bundle, &parsed_d1.data);
    assert_eq!(ext_d1.aprs_path_formatted.as_deref(), Some("STATB*,STATC*"));
    let q_d1 = ext_d1.spray_permit.expect("spray_permit at D1");

    let parsed_d2 = parse(at_d2.clone()).expect("parse at D2");
    let ext_d2 = extract_routing_extensions(&parsed_d2.bundle, &parsed_d2.data);
    assert_eq!(ext_d2.aprs_path_formatted.as_deref(), Some("STATB*,STATC*"));
    let q_d2 = ext_d2.spray_permit.expect("spray_permit at D2");

    let mut split_quotas = [q_d1, q_d2];
    split_quotas.sort_unstable();
    assert_eq!(
        split_quotas,
        [2, 4],
        "expected binary SnW split from L=8 across STATD1 and STATD2"
    );

    // 4. STATD1 continues binary SnW forwarding toward STATF on the exhausted-APRS bundle.
    dispatch_bundle(&cla_d1_in, Some("dtn://statc/"), at_d1).await;
    let at_f = timeout(Duration::from_secs(5), rx_d1_to_f.recv())
        .await
        .expect("STATD1 -> STATF timeout")
        .expect("rx_d1_to_f closed");
    let parsed_f = parse(at_f).expect("parse at F");
    let ext_f = extract_routing_extensions(&parsed_f.bundle, &parsed_f.data);
    assert_eq!(ext_f.aprs_path_formatted.as_deref(), Some("STATB*,STATC*"));
    assert_eq!(ext_f.spray_permit, Some(q_d1 / 2));

    // 5. STATD2 directly delivers to STATE without splitting q_d2.
    dispatch_bundle(&cla_d2_in, Some("dtn://statc/"), at_d2).await;
    let at_e = timeout(Duration::from_secs(5), rx_d2_to_e.recv())
        .await
        .expect("STATD2 -> STATE timeout")
        .expect("rx_d2_to_e closed");
    dispatch_bundle(&cla_e_in, Some("dtn://statd2/"), at_e).await;

    let delivered = timeout(Duration::from_secs(5), delivered_rx.recv())
        .await
        .expect("STATE delivery timeout")
        .expect("delivered_rx closed");
    let parsed_e = parse(delivered).expect("parse delivered at STATE");
    let ext_e = extract_routing_extensions(&parsed_e.bundle, &parsed_e.data);
    assert_eq!(ext_e.aprs_path_formatted.as_deref(), Some("STATB*,STATC*"));
    assert_eq!(ext_e.spray_permit, Some(q_d2));
    let treb_e = ext_e.treb.expect("TREB at STATE");
    let visited: Vec<&str> = treb_e.hops.iter().map(|h| h.node_eid.as_str()).collect();
    assert_eq!(
        visited,
        vec![
            "dtn://stata/",
            "dtn://statb/",
            "dtn://statc/",
            "dtn://statd2/"
        ]
    );

    bpa_a.shutdown().await;
    bpa_b.shutdown().await;
    bpa_c.shutdown().await;
    bpa_d1.shutdown().await;
    bpa_d2.shutdown().await;
    bpa_e.shutdown().await;
    bpa_f.shutdown().await;
    bpa_x.shutdown().await;
}

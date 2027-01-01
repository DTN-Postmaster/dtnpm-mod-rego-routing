//! Web API, SQLite persistence, and PBAC integration tests using `TestServerBuilder`.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use dtnpm_mod_rego_routing::working_state::now_unix_ms;
use dtnpm_mod_rego_routing::{AnsrvrGroupSummary, AnsrvrStore, BlacklistEntry, RegoRoutingModule};
use dtnpm_web_core::TestServerBuilder;
use serde_json::Value;

#[tokio::test]
async fn web_api_blacklist_policy_and_decisions_lifecycle() {
    let module = Arc::new(RegoRoutingModule::new().expect("create module"));
    let srv = TestServerBuilder::new()
        .node_id("dtn://node-a/")
        .callsign("F4TEST-1")
        .with_module(module.clone())
        .build()
        .await
        .expect("build test server");

    // 1. Capabilities expose rego_routing
    let caps_res = srv.get("/api/capabilities").await;
    assert_eq!(caps_res.status(), StatusCode::OK);
    let caps_bytes = axum::body::to_bytes(caps_res.into_body(), 1024 * 1024)
        .await
        .expect("caps body");
    let caps: Value = serde_json::from_slice(&caps_bytes).expect("caps json");
    assert_eq!(caps["modules"][0]["id"], "rego_routing");

    // 2. Reject invalid EID pattern without scheme
    let bad_bl = srv
        .post_json(
            "/api/rego_routing/v1/blacklist",
            serde_json::json!({ "eid_pattern": "not-an-eid", "reason": "bad" }),
        )
        .await;
    assert_eq!(bad_bl.status(), StatusCode::BAD_REQUEST);

    // 3. Create valid blacklist entry -> 201 Created and live engine updated
    let add_bl = srv
        .post_json(
            "/api/rego_routing/v1/blacklist",
            serde_json::json!({ "eid_pattern": "dtn://spam/*", "reason": "Spam beacon" }),
        )
        .await;
    assert_eq!(add_bl.status(), StatusCode::CREATED);
    let created_bytes = axum::body::to_bytes(add_bl.into_body(), 1024 * 1024)
        .await
        .expect("created body");
    let created: BlacklistEntry = serde_json::from_slice(&created_bytes).expect("entry json");
    assert_eq!(created.eid_pattern, "dtn://spam/*");
    assert!(created.enabled);
    assert_eq!(module.engine().blacklist().len(), 1);

    // 4. Duplicate pattern -> 409 Conflict
    let dup_bl = srv
        .post_json(
            "/api/rego_routing/v1/blacklist",
            serde_json::json!({ "eid_pattern": "dtn://spam/*", "reason": "Duplicate" }),
        )
        .await;
    assert_eq!(dup_bl.status(), StatusCode::CONFLICT);

    // 5. Toggle blacklist entry via PATCH -> disabled
    let patch_req = Request::builder()
        .method(Method::PATCH)
        .uri(format!("/api/rego_routing/v1/blacklist/{}", created.id))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({ "enabled": false }).to_string(),
        ))
        .expect("build patch");
    let patch_res = srv.oneshot(patch_req).await;
    assert_eq!(patch_res.status(), StatusCode::OK);
    assert!(!module.engine().blacklist()[0].enabled);

    // 6. Delete blacklist entry via DELETE -> 204 No Content
    let del_req = Request::builder()
        .method(Method::DELETE)
        .uri(format!("/api/rego_routing/v1/blacklist/{}", created.id))
        .body(Body::empty())
        .expect("build delete");
    let del_res = srv.oneshot(del_req).await;
    assert_eq!(del_res.status(), StatusCode::NO_CONTENT);
    assert!(module.engine().blacklist().is_empty());

    // 7. Invalid custom Rego policy rejected with 400 BAD_REQUEST
    let bad_pol_req = Request::builder()
        .method(Method::PUT)
        .uri("/api/rego_routing/v1/policy")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "custom_ingress_rego": "package dtn.ingress\nthis is invalid rego {{{"
            })
            .to_string(),
        ))
        .expect("build bad policy req");
    let bad_pol_res = srv.oneshot(bad_pol_req).await;
    assert_eq!(bad_pol_res.status(), StatusCode::BAD_REQUEST);

    // 8. Valid custom policy & configurable TREB block type 205 persisted
    let ok_pol_req = Request::builder()
        .method(Method::PUT)
        .uri("/api/rego_routing/v1/policy")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "active_profile": "custom",
                "hop_limit": 12,
                "treb_block_type": 205
            })
            .to_string(),
        ))
        .expect("build ok policy req");
    let ok_pol_res = srv.oneshot(ok_pol_req).await;
    assert_eq!(ok_pol_res.status(), StatusCode::OK);
    assert_eq!(module.engine().config().hop_limit, 12);
    assert_eq!(module.engine().config().treb_block_type, 205);

    // 9. Decisions endpoint responds 200 OK and POST /decisions/clear clears SQLite + memory
    let dec_res = srv.get("/api/rego_routing/v1/decisions").await;
    assert_eq!(dec_res.status(), StatusCode::OK);

    let clear_req = Request::builder()
        .method(Method::POST)
        .uri("/api/rego_routing/v1/decisions/clear")
        .body(Body::empty())
        .expect("build clear req");
    let clear_res = srv.oneshot(clear_req).await;
    assert_eq!(clear_res.status(), StatusCode::NO_CONTENT);

    let dec_after = srv.get("/api/rego_routing/v1/decisions").await;
    assert_eq!(dec_after.status(), StatusCode::OK);
    let dec_bytes = axum::body::to_bytes(dec_after.into_body(), 1024 * 1024)
        .await
        .expect("dec body");
    let dec_json: Vec<Value> = serde_json::from_slice(&dec_bytes).expect("dec json");
    assert!(dec_json.is_empty());
}

#[tokio::test]
async fn web_api_ansrvr_groups_lifecycle() {
    let module = Arc::new(RegoRoutingModule::new().expect("create module"));
    let srv = TestServerBuilder::new()
        .node_id("dtn://node-a/")
        .callsign("F4TEST-1")
        .with_module(module.clone())
        .build()
        .await
        .expect("build test server");

    // 1. Initially empty
    let empty_res = srv.get("/api/rego_routing/v1/groups").await;
    assert_eq!(empty_res.status(), StatusCode::OK);
    let empty_bytes = axum::body::to_bytes(empty_res.into_body(), 1024 * 1024)
        .await
        .expect("empty groups body");
    let empty_groups: Vec<AnsrvrGroupSummary> =
        serde_json::from_slice(&empty_bytes).expect("empty groups json");
    assert!(empty_groups.is_empty());

    // 2. Seed two ANSRVR subscriptions in SQLite and sync live engine
    let store = AnsrvrStore::new(srv.ctx.internal_storage.connection());
    let now_ms = now_unix_ms();
    store
        .join_or_refresh(
            "ARES",
            "dtn://peera/chat",
            "dtn://peera/",
            now_ms,
            3_600_000,
            64,
            128,
        )
        .expect("seed peera");
    store
        .join_or_refresh(
            "ARES",
            "dtn://peerb/chat",
            "dtn://peerb/",
            now_ms,
            3_600_000,
            64,
            128,
        )
        .expect("seed peerb");
    module
        .engine()
        .set_group_members(store.active_group_node_map(now_ms).expect("group map"));

    // 3. GET /groups returns ARES with 2 subscribers
    let list_res = srv.get("/api/rego_routing/v1/groups").await;
    assert_eq!(list_res.status(), StatusCode::OK);
    let list_bytes = axum::body::to_bytes(list_res.into_body(), 1024 * 1024)
        .await
        .expect("groups body");
    let groups: Vec<AnsrvrGroupSummary> = serde_json::from_slice(&list_bytes).expect("groups json");
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].group_name, "ARES");
    assert_eq!(groups[0].members.len(), 2);

    // 4. DELETE /groups/ares?member=dtn://peera/chat canonicalizes EID and updates engine
    let del_req = Request::builder()
        .method(Method::DELETE)
        .uri("/api/rego_routing/v1/groups/ares?member=dtn%3A%2F%2Fpeera%2Fchat")
        .body(Body::empty())
        .expect("build delete group member req");
    let del_res = srv.oneshot(del_req).await;
    assert_eq!(del_res.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        module.engine().group_members_snapshot().get("ARES"),
        Some(&vec!["dtn://peerb/".to_string()])
    );

    // 5. Repeating DELETE returns 404 Not Found
    let del_again_req = Request::builder()
        .method(Method::DELETE)
        .uri("/api/rego_routing/v1/groups/ares?member=dtn%3A%2F%2Fpeera%2Fchat")
        .body(Body::empty())
        .expect("build repeat delete req");
    let del_again_res = srv.oneshot(del_again_req).await;
    assert_eq!(del_again_res.status(), StatusCode::NOT_FOUND);

    // 6. Empty member query parameter returns 400 Bad Request
    let bad_del_req = Request::builder()
        .method(Method::DELETE)
        .uri("/api/rego_routing/v1/groups/ARES?member=")
        .body(Body::empty())
        .expect("build empty member req");
    let bad_del_res = srv.oneshot(bad_del_req).await;
    assert_eq!(bad_del_res.status(), StatusCode::BAD_REQUEST);

    // 7. GET /groups now shows only dtn://peerb/
    let after_res = srv.get("/api/rego_routing/v1/groups").await;
    assert_eq!(after_res.status(), StatusCode::OK);
    let after_bytes = axum::body::to_bytes(after_res.into_body(), 1024 * 1024)
        .await
        .expect("after groups body");
    let after_groups: Vec<AnsrvrGroupSummary> =
        serde_json::from_slice(&after_bytes).expect("after groups json");
    assert_eq!(after_groups.len(), 1);
    assert_eq!(after_groups[0].members.len(), 1);
    assert_eq!(after_groups[0].members[0].member_node_eid, "dtn://peerb/");
}

#[tokio::test]
async fn web_api_internal_errors_do_not_leak_sqlite_details() {
    let module = Arc::new(RegoRoutingModule::new().expect("create module"));
    let srv = TestServerBuilder::new()
        .node_id("dtn://node-a/")
        .callsign("F4TEST-1")
        .with_module(module)
        .build()
        .await
        .expect("build test server");

    // Break rego_blacklist table to trigger an internal SQLite error
    {
        let conn_arc = srv.ctx.internal_storage.connection();
        let conn = conn_arc.lock().expect("lock sqlite");
        conn.execute_batch("DROP TABLE rego_blacklist;")
            .expect("drop rego_blacklist");
    }

    let list_res = srv.get("/api/rego_routing/v1/blacklist").await;
    assert_eq!(list_res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let list_body = axum::body::to_bytes(list_res.into_body(), 1024 * 1024)
        .await
        .expect("body");
    let list_text = String::from_utf8_lossy(&list_body);
    assert!(
        !list_text.contains("rego_blacklist") && !list_text.contains("no such table"),
        "GET /blacklist 500 leaked internal details: {list_text}"
    );
    let list_json: Value = serde_json::from_slice(&list_body).expect("json");
    assert_eq!(
        list_json,
        serde_json::json!({ "error": "Internal server error" })
    );

    let create_res = srv
        .post_json(
            "/api/rego_routing/v1/blacklist",
            serde_json::json!({ "eid_pattern": "dtn://spam/*", "reason": "test" }),
        )
        .await;
    assert_eq!(create_res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let create_body = axum::body::to_bytes(create_res.into_body(), 1024 * 1024)
        .await
        .expect("body");
    let create_text = String::from_utf8_lossy(&create_body);
    assert!(
        !create_text.contains("rego_blacklist") && !create_text.contains("no such table"),
        "POST /blacklist 500 leaked internal details: {create_text}"
    );
    let create_json: Value = serde_json::from_slice(&create_body).expect("json");
    assert_eq!(
        create_json,
        serde_json::json!({ "error": "Internal server error" })
    );
}

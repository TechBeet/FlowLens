//! End-to-end coverage for the eight product tools (plan §9.3).
//!
//! Every tool answers from a **real mock capture**: raw TCP frames go
//! through reassembly + the HTTP parser + the pipeline into the store,
//! then the tool core reads them back. That exercises the whole path
//! (ids, paging, filters, curl rendering, search, stats, findings)
//! instead of asserting against hand-built fixtures.

use flowlens_capture::{create_engine, CaptureMode, Direction, EngineConfig, RawPacket};
use flowlens_core::CaptureController;
use flowlens_mcp::{Mcp, ToolOutput};
use flowlens_reassembly::ip::ipv4_tcp_packet;
use flowlens_reassembly::TcpFlags;
use flowlens_types::status::EngineKind;
use serde_json::{json, Value};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const SERVER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
/// Ephemeral server port: the mock engine replays the script verbatim
/// (no port filter), so any port works - kept out of80/443 to make
/// that explicit rather than accidentally matching the HttpOnly range.
const SERVER_PORT: u16 = 8080;

/// SYN/SYN-ACK + GET +200 response + FINs, host `e2e.test`.
fn get_conversation() -> Vec<RawPacket> {
    let req = b"GET /e2e HTTP/1.1\r\nHost: e2e.test\r\nUser-Agent: mcp-e2e\r\n\r\n";
    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok";
    let req_end = 1_001 + req.len() as u32;
    let resp_end = 5_001 + resp.len() as u32;
    vec![
        RawPacket {
            timestamp_micros: 0,
            direction: Direction::Outbound,
            data: ipv4_tcp_packet(
                CLIENT_IP,
                SERVER_IP,
                40_000,
                SERVER_PORT,
                1_000,
                0,
                TcpFlags::SYN,
                &[],
            ),
        },
        RawPacket {
            timestamp_micros: 10,
            direction: Direction::Inbound,
            data: ipv4_tcp_packet(
                SERVER_IP,
                CLIENT_IP,
                SERVER_PORT,
                40_000,
                5_000,
                1_001,
                TcpFlags::SYN | TcpFlags::ACK,
                &[],
            ),
        },
        RawPacket {
            timestamp_micros: 20,
            direction: Direction::Outbound,
            data: ipv4_tcp_packet(
                CLIENT_IP,
                SERVER_IP,
                40_000,
                SERVER_PORT,
                1_001,
                5_001,
                TcpFlags::PSH | TcpFlags::ACK,
                req,
            ),
        },
        RawPacket {
            timestamp_micros: 30,
            direction: Direction::Inbound,
            data: ipv4_tcp_packet(
                SERVER_IP,
                CLIENT_IP,
                SERVER_PORT,
                40_000,
                5_001,
                req_end,
                TcpFlags::PSH | TcpFlags::ACK,
                resp,
            ),
        },
        RawPacket {
            timestamp_micros: 40,
            direction: Direction::Outbound,
            data: ipv4_tcp_packet(
                CLIENT_IP,
                SERVER_IP,
                40_000,
                SERVER_PORT,
                req_end,
                resp_end,
                TcpFlags::FIN | TcpFlags::ACK,
                &[],
            ),
        },
        RawPacket {
            timestamp_micros: 50,
            direction: Direction::Inbound,
            data: ipv4_tcp_packet(
                SERVER_IP,
                CLIENT_IP,
                SERVER_PORT,
                40_000,
                resp_end,
                req_end,
                TcpFlags::FIN | TcpFlags::ACK,
                &[],
            ),
        },
    ]
}

/// A second flow with a POST body so `export_as_curl`, `search` and the
/// body paging of `get_transaction` all see a real payload.
fn post_conversation() -> Vec<RawPacket> {
    let body = r#"{"user":"ada","n":42}"#;
    let head = format!(
        "POST /submit HTTP/1.1\r\nHost: post.test\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let req = [head.as_bytes(), body.as_bytes()].concat();
    // Content-Length must match the payload exactly or the parser keeps
    // waiting for bytes that never arrive and the transaction never lands.
    let resp_body = r#"{"ok":true}"#;
    let resp = format!(
        "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        resp_body.len(),
        resp_body
    );
    let resp = resp.as_bytes();
    let req_end = 2_001 + req.len() as u32;
    let resp_end = 9_001 + resp.len() as u32;
    vec![
        RawPacket {
            timestamp_micros: 100,
            direction: Direction::Outbound,
            data: ipv4_tcp_packet(
                CLIENT_IP,
                SERVER_IP,
                41_000,
                SERVER_PORT,
                2_000,
                0,
                TcpFlags::SYN,
                &[],
            ),
        },
        RawPacket {
            timestamp_micros: 110,
            direction: Direction::Inbound,
            data: ipv4_tcp_packet(
                SERVER_IP,
                CLIENT_IP,
                SERVER_PORT,
                41_000,
                9_000,
                2_001,
                TcpFlags::SYN | TcpFlags::ACK,
                &[],
            ),
        },
        RawPacket {
            timestamp_micros: 120,
            direction: Direction::Outbound,
            data: ipv4_tcp_packet(
                CLIENT_IP,
                SERVER_IP,
                41_000,
                SERVER_PORT,
                2_001,
                9_001,
                TcpFlags::PSH | TcpFlags::ACK,
                &req,
            ),
        },
        RawPacket {
            timestamp_micros: 130,
            direction: Direction::Inbound,
            data: ipv4_tcp_packet(
                SERVER_IP,
                CLIENT_IP,
                SERVER_PORT,
                41_000,
                9_001,
                req_end,
                TcpFlags::PSH | TcpFlags::ACK,
                resp,
            ),
        },
        RawPacket {
            timestamp_micros: 140,
            direction: Direction::Outbound,
            data: ipv4_tcp_packet(
                CLIENT_IP,
                SERVER_IP,
                41_000,
                SERVER_PORT,
                req_end,
                resp_end,
                TcpFlags::FIN | TcpFlags::ACK,
                &[],
            ),
        },
        RawPacket {
            timestamp_micros: 150,
            direction: Direction::Inbound,
            data: ipv4_tcp_packet(
                SERVER_IP,
                CLIENT_IP,
                SERVER_PORT,
                41_000,
                resp_end,
                req_end,
                TcpFlags::FIN | TcpFlags::ACK,
                &[],
            ),
        },
    ]
}

/// Start a mock capture carrying both conversations and wait until the
/// store holds the transactions the tools read.
async fn seeded_mcp() -> Mcp {
    let controller = CaptureController::new(EngineKind::Mock);
    let mcp = Mcp::new(controller.clone(), controller.rules(), EngineKind::Mock);

    let mut script = get_conversation();
    script.extend(post_conversation());
    let engine = create_engine(EngineKind::Mock, None).expect("mock engine");
    let cfg = EngineConfig {
        mode: CaptureMode::HttpOnly,
        ..Default::default()
    };
    mcp.controller
        .start(engine, EngineKind::Mock, cfg, script)
        .await
        .expect("capture start");

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let txs = mcp.controller.all_transactions();
        if txs.len() >= 2 {
            break;
        }
        if Instant::now() >= deadline {
            panic!(
                "capture never produced transactions: stats={:?} tx={} held={:?}",
                mcp.controller.stats(),
                txs.len(),
                mcp.controller
                    .all_transactions()
                    .iter()
                    .map(|t| format!("{} {}", t.method, t.path))
                    .collect::<Vec<_>>()
            );
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    mcp
}

async fn call(mcp: &Mcp, name: &str, args: Value) -> ToolOutput {
    mcp.call(name, args)
        .await
        .unwrap_or_else(|| panic!("tool {name} must exist"))
}

fn str_of(v: &Value, path: &[&str]) -> String {
    let mut cur = v;
    for key in path {
        cur = &cur[*key];
    }
    cur.as_str().unwrap_or_default().to_string()
}

#[tokio::test]
async fn all_eight_tools_answer_against_a_live_capture() {
    let mcp = seeded_mcp().await;

    //1. get_capture_status (the mock script finishes immediately, so the
    // capture may already be idle - assert the shape, not the state).
    let out = call(&mcp, "get_capture_status", json!({})).await;
    assert!(!out.is_error);
    assert!(out.structured["capturing"].is_boolean(), "{out:?}");
    assert!(
        out.structured["transactionCount"].as_u64().unwrap() >= 2,
        "{out:?}"
    );
    assert!(out.structured["findings"].as_array().is_some());

    //2. list_transactions (both rows, newest sessions first)
    let out = call(&mcp, "list_transactions", json!({})).await;
    let total = out.structured["total"].as_u64().unwrap();
    assert!(total >= 2, "two flows expected: {out:?}");
    let rows = out.structured["transactions"].as_array().unwrap();
    assert_eq!(
        rows.len() as u64,
        out.structured["returned"].as_u64().unwrap()
    );
    let hosts: Vec<&str> = rows.iter().map(|r| r["host"].as_str().unwrap()).collect();
    assert!(hosts.contains(&"e2e.test"), "{hosts:?}");
    assert!(hosts.contains(&"post.test"), "{hosts:?}");
    // The row vocabulary the original uses (M5 §6.3 / M6 §9.3).
    for key in [
        "id",
        "clientId",
        "serverId",
        "method",
        "host",
        "path",
        "scheme",
        "status",
        "version",
        "isClient",
        "outcome",
        "durationMs",
        "requestBodySize",
    ] {
        assert!(rows[0].get(key).is_some(), "row misses {key}: {}", rows[0]);
    }

    //3. get_transaction: response body + paging + request side
    let id = rows
        .iter()
        .find(|r| r["host"] == "e2e.test")
        .map(|r| r["id"].as_str().unwrap().to_string())
        .expect("e2e row");
    let out = call(
        &mcp,
        "get_transaction",
        json!({ "id": id, "side": "response" }),
    )
    .await;
    assert!(!out.is_error);
    assert_eq!(str_of(&out.structured, &["body", "content"]), "ok");
    assert_eq!(out.structured["body"]["total"], 2);
    assert_eq!(out.structured["body"]["byteOffset"], 0);
    assert_eq!(out.structured["body"]["isText"], true);

    // Byte window: one byte of a two-byte body is not the whole body.
    let out = call(
        &mcp,
        "get_transaction",
        json!({ "id": id, "side": "response", "byteOffset": 0, "maxBytes": 1 }),
    )
    .await;
    assert_eq!(out.structured["body"]["returned"], 1);
    assert_eq!(out.structured["body"]["truncated"], true);

    // Reading to the end reports no truncation.
    let out = call(
        &mcp,
        "get_transaction",
        json!({ "id": id, "side": "response", "byteOffset": 1, "maxBytes": 64 }),
    )
    .await;
    assert_eq!(out.structured["body"]["returned"], 1);
    assert_eq!(out.structured["body"]["truncated"], false);

    // Request side carries the headers (redacted where sensitive).
    let out = call(
        &mcp,
        "get_transaction",
        json!({ "id": id, "side": "request" }),
    )
    .await;
    assert!(!out.is_error);
    let headers = out.structured["request"]["headers"].as_array().unwrap();
    assert!(headers.iter().any(|h| h["name"] == "host"));
    // Unknown id is a tool-level error, not a panic.
    let out = call(&mcp, "get_transaction", json!({ "id": "4242-1" })).await;
    assert!(out.is_error, "unknown id must be an error");

    //4. export_as_curl
    let out = call(&mcp, "export_as_curl", json!({ "id": id })).await;
    assert!(!out.is_error);
    let cmd = out.structured["command"].as_str().unwrap();
    assert!(cmd.starts_with("curl"), "{cmd}");
    assert!(cmd.contains("e2e.test"), "{cmd}");
    assert!(cmd.contains("-H '"), "{cmd}");

    //5. search_transactions
    let out = call(&mcp, "search_transactions", json!({ "query": "e2e.test" })).await;
    assert!(!out.is_error);
    assert!(out.structured["returned"].as_u64().unwrap() >= 1, "{out:?}");
    let hit = &out.structured["matches"][0];
    assert!(hit["preview"].as_str().unwrap().contains("e2e.test"));

    //6. list_endpoints
    let out = call(&mcp, "list_endpoints", json!({})).await;
    assert!(!out.is_error);
    let endpoints = out.structured["endpoints"].as_array().unwrap();
    assert_eq!(
        out.structured["total"].as_u64().unwrap() as usize,
        endpoints.len()
    );
    assert!(
        endpoints.iter().any(|e| e["method"] == "GET"),
        "{endpoints:?}"
    );
    assert!(
        endpoints.iter().any(|e| e["method"] == "POST"),
        "{endpoints:?}"
    );
    for key in [
        "host",
        "method",
        "pathTemplate",
        "count",
        "averageDurationMs",
    ] {
        assert!(endpoints[0].get(key).is_some(), "endpoint misses {key}");
    }

    //7. get_session_stats
    let out = call(&mcp, "get_session_stats", json!({})).await;
    assert!(!out.is_error);
    assert!(out.structured["transactionCount"].as_u64().unwrap() >= 2);
    assert!(out.structured["requestBytes"].as_u64().unwrap() > 0);
    assert!(out.structured["hosts"].as_object().unwrap().len() >= 2);
    assert!(out.structured["methods"]
        .as_object()
        .unwrap()
        .contains_key("POST"));

    //8. diagnose_capture (same idle-capture caveat as get_capture_status)
    let out = call(&mcp, "diagnose_capture", json!({})).await;
    assert!(!out.is_error);
    assert!(out.structured["capturing"].is_boolean(), "{out:?}");
    assert!(out.structured["transactionCount"].as_u64().unwrap() >= 2);
    assert!(!out.structured["findings"].as_array().unwrap().is_empty());

    // Unknown names fall through instead of inventing an answer.
    assert!(mcp.call("definitely_not_a_tool", json!({})).await.is_none());

    let _ = mcp.controller.stop().await;
}

#[tokio::test]
async fn filters_paging_and_bodies_are_exercised() {
    let mcp = seeded_mcp().await;

    // Host filter keeps only the POST flow.
    let out = call(
        &mcp,
        "list_transactions",
        json!({ "filter": { "host": "post.test" } }),
    )
    .await;
    assert_eq!(out.structured["total"], 1);
    assert_eq!(out.structured["transactions"][0]["method"], "POST");

    // Method + status filters.
    let out = call(
        &mcp,
        "list_transactions",
        json!({ "filter": { "method": "GET", "status": 200 } }),
    )
    .await;
    assert_eq!(out.structured["total"], 1);
    assert_eq!(out.structured["transactions"][0]["path"], "/e2e");

    // isClient narrows the rows: our mock transactions are all recorded
    // from the client's view, so the two filters must disagree.
    let as_client = call(
        &mcp,
        "list_transactions",
        json!({ "filter": { "isClient": true } }),
    )
    .await
    .structured["total"]
        .as_u64()
        .unwrap();
    let as_server = call(
        &mcp,
        "list_transactions",
        json!({ "filter": { "isClient": false } }),
    )
    .await
    .structured["total"]
        .as_u64()
        .unwrap();
    assert!(as_client >= 1, "client-viewed rows expected");
    assert_eq!(as_server, 0, "mock transactions are client-viewed");
    assert_ne!(as_client, as_server, "the isClient filter is applied");

    // Paging: skip past the first row.
    let out = call(&mcp, "list_transactions", json!({ "skip": 1, "limit": 1 })).await;
    assert_eq!(out.structured["returned"], 1);
    assert_eq!(out.structured["skip"], 1);

    // The POST flow exposes a body through search and curl.
    let post = call(
        &mcp,
        "list_transactions",
        json!({ "filter": { "host": "post.test" } }),
    )
    .await;
    let post_id = post.structured["transactions"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let out = call(
        &mcp,
        "get_transaction",
        json!({ "id": post_id, "side": "request" }),
    )
    .await;
    assert_eq!(
        out.structured["body"]["content"],
        r#"{"user":"ada","n":42}"#
    );

    let out = call(&mcp, "export_as_curl", json!({ "id": post_id })).await;
    let cmd = out.structured["command"].as_str().unwrap();
    assert!(cmd.contains("-X POST"), "{cmd}");
    assert!(cmd.contains("--data-binary"), "{cmd}");
    assert!(cmd.contains(r#"{"user":"ada","n":42}"#), "{cmd}");

    let out = call(
        &mcp,
        "search_transactions",
        json!({ "query": "ada", "caseSensitive": false }),
    )
    .await;
    assert!(out.structured["returned"].as_u64().unwrap() >= 1, "{out:?}");

    // Cursor + limit: a bounded scan reports where to resume. The scan
    // covers url, headers and bodies (not the status line), so query a
    // header name that both flows carry.
    let out = call(
        &mcp,
        "search_transactions",
        json!({ "query": "content-type", "limit": 1 }),
    )
    .await;
    assert_eq!(out.structured["returned"], 1, "{out:?}");
    if out.structured["complete"] == false {
        assert!(out.structured["cursor"].as_str().is_some(), "{out:?}");
    }
    // A query that matches nothing reports an empty page, not an error.
    let out = call(
        &mcp,
        "search_transactions",
        json!({ "query": "no-such-token" }),
    )
    .await;
    assert_eq!(out.structured["returned"], 0);
    assert_eq!(out.structured["complete"], true);

    let _ = mcp.controller.stop().await;
}

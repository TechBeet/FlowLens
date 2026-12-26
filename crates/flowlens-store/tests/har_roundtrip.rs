//! HAR1.2 round-trip (plan 搂13 DoD: "HAR round-trip 鏍￠獙"):
//! HttpEvent -> HAR JSON -> HttpEvent preserves everything HAR carries.

use flowlens_store::{export_har, import_har};
use flowlens_types::events::{EventDirection, EventMeta, HttpDetail, HttpEvent};

fn sample_event(micros: i64) -> HttpEvent {
    HttpEvent {
        meta: EventMeta::new(Some(7), micros, EventDirection::Outbound),
        host: Some("api.example.com".into()),
        method: "POST".into(),
        path: "/v1/upload?fast=1&zone=eu".into(),
        status: Some(201),
        content_type: Some("application/json".into()),
        request_bytes: 123,
        response_bytes: 456,
        duration_micros: Some(12_345),
        detail: Some(HttpDetail {
            request_headers: vec![
                ("host".into(), "api.example.com".into()),
                ("content-type".into(), "application/json".into()),
            ],
            response_headers: vec![
                ("content-type".into(), "application/json".into()),
                ("x-trace".into(), "abc-123".into()),
            ],
            request_body: Some(r#"{"fast":true}"#.into()),
            response_body: Some(r#"{"id":"up-1"}"#.into()),
            request_body_ref: None,
            response_body_ref: None,
            request_truncated: false,
            response_truncated: false,
            hdp: None,
        }),
        protocol: flowlens_types::events::HttpProtocol::Http1,
        stream_id: None,
        tx: None,
        replayed_from: None,
        mocked: false,
        engine: flowlens_types::status::EngineKind::Mock,
    }
}

#[test]
fn export_produces_a_well_formed_har_1_2_document() {
    let json = export_har(&[sample_event(1_700_000_000_000_000)]).expect("export");
    let doc: serde_json::Value = serde_json::from_str(&json).expect("valid json");

    assert_eq!(doc["log"]["version"], "1.2");
    assert_eq!(doc["log"]["creator"]["name"], "FlowLens");
    let entry = &doc["log"]["entries"][0];
    assert_eq!(entry["request"]["method"], "POST");
    assert_eq!(
        entry["request"]["url"],
        "http://api.example.com/v1/upload?fast=1&zone=eu"
    );
    assert_eq!(entry["response"]["status"], 201);
    assert_eq!(entry["response"]["content"]["mimeType"], "application/json");
    assert_eq!(entry["response"]["content"]["text"], r#"{"id":"up-1"}"#);
    assert_eq!(entry["timings"]["receive"], 12.345);
    assert!(
        entry["startedDateTime"]
            .as_str()
            .unwrap()
            .starts_with("2023-11-14T22:13:20"),
        "startedDateTime is RFC3339 UTC, got {}",
        entry["startedDateTime"]
    );
    // queryString is derived from the path, not invented.
    assert_eq!(entry["request"]["queryString"][0]["name"], "fast");
    assert_eq!(entry["request"]["queryString"][1]["value"], "eu");
}

#[test]
fn round_trip_preserves_transport_level_fields() {
    let original = sample_event(1_700_000_000_123_456);
    let json = export_har(std::slice::from_ref(&original)).expect("export");
    let imported = import_har(&json).expect("import");
    assert_eq!(imported.len(), 1);
    let got = &imported[0];

    assert_eq!(got.method, original.method);
    assert_eq!(got.path, original.path, "path keeps its query string");
    assert_eq!(got.host, original.host);
    assert_eq!(got.status, original.status);
    assert_eq!(got.content_type, original.content_type);
    assert_eq!(
        got.meta.timestamp_micros, original.meta.timestamp_micros,
        "RFC3339 carries full microsecond precision"
    );
    assert!(
        got.meta.session_id.is_none(),
        "imported rows are unattributed"
    );

    let a = original.detail.as_ref().unwrap();
    let b = got.detail.as_ref().expect("detail survives");
    assert_eq!(b.request_headers, a.request_headers);
    assert_eq!(b.response_headers, a.response_headers);
    assert_eq!(b.request_body, a.request_body, "request body text intact");
    assert_eq!(
        b.response_body, a.response_body,
        "response body text intact"
    );

    // HAR has no byte-counter concept: derived from the bodies instead.
    assert_eq!(
        got.request_bytes,
        a.request_body.as_ref().unwrap().len() as u64
    );
    assert_eq!(
        got.response_bytes,
        a.response_body.as_ref().unwrap().len() as u64
    );
    // Timing maps through HAR's millisecond `time` field.
    let delta = (got.duration_micros.unwrap() - original.duration_micros.unwrap()).abs();
    assert!(delta <= 1_000, "duration within1ms, got {delta}us");
}

#[test]
fn round_trip_handles_entries_without_bodies_or_detail() {
    let bare = HttpEvent {
        meta: EventMeta::new(None, 0, EventDirection::Outbound),
        host: None,
        method: "GET".into(),
        path: "/".into(),
        status: Some(204),
        content_type: None,
        request_bytes: 0,
        response_bytes: 0,
        duration_micros: None,
        detail: None,
        protocol: flowlens_types::events::HttpProtocol::Http1,
        stream_id: None,
        tx: None,
        replayed_from: None,
        mocked: false,
        engine: flowlens_types::status::EngineKind::Mock,
    };
    let json = export_har(std::slice::from_ref(&bare)).expect("export");
    let imported = import_har(&json).expect("import");
    assert_eq!(imported.len(), 1);
    let got = &imported[0];
    assert_eq!(got.method, "GET");
    assert_eq!(got.path, "/");
    assert_eq!(got.status, Some(204));
    assert!(got.host.is_none());
    assert!(got.duration_micros.is_none() || got.duration_micros == Some(0));
    let detail = got.detail.as_ref().expect("empty detail is still present");
    assert!(detail.request_headers.is_empty());
    assert!(detail.response_body.is_none());
}

#[test]
fn import_rejects_malformed_documents() {
    assert!(import_har("not json at all").is_err());
    assert!(
        import_har(r#"{"log":{"version":"1.2"}}"#).is_err(),
        "missing entries"
    );
    assert!(export_har(&[])
        .expect("empty export")
        .contains("\"entries\": []"));
}

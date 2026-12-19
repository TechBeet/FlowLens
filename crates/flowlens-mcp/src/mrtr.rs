//! SEP-2322 input-required (MRTR) structural tools and the SEP-2575
//! capability probe — the reference implementations the official
//! conformance suite calls by name (plan §13 M6 DoD).
//!
//! Everything here is advertised and dispatched only while
//! `FLOWLENS_MCP_CONFORMANCE` is set: they exist to be *scored*, not to
//! be useful, and production tool lists stay FlowLens's own eight.
//!
//! Round 1 of a tool answers an `InputRequiredResult` with an
//! `inputRequests` map plus an integrity-protected `requestState`; round
//! 2 arrives with `inputResponses` (and the echoed state) and either
//! completes, re-requests what is still missing (SEP-2322 recommends a
//! fresh `InputRequiredResult` over an error), or fails the state check.

use std::sync::OnceLock;

use rust_mcp_sdk::mcp_server::RequestStateCodec;
use rust_mcp_sdk::schema::{
    CallToolRequestParams, CallToolResult, ContentBlock, InputRequiredResult, InputResponses,
    RpcError, ServerResult,
};
use serde_json::{json, Value};

use crate::tools::Mcp;

/// Every structural tool: `(name, description)` for `tools/list`.
pub const TOOLS: &[(&str, &str)] = &[
    (
        "test_missing_capability",
        "Conformance fixture: fails unless the client declared the sampling capability (SEP-2575).",
    ),
    (
        "test_input_required_result_elicitation",
        "Conformance fixture: single elicitation input request (SEP-2322 A1).",
    ),
    (
        "test_input_required_result_sampling",
        "Conformance fixture: single sampling input request (SEP-2322 A2).",
    ),
    (
        "test_input_required_result_list_roots",
        "Conformance fixture: single roots/list input request (SEP-2322 A3).",
    ),
    (
        "test_input_required_result_request_state",
        "Conformance fixture: requestState round-trip (SEP-2322 A4).",
    ),
    (
        "test_input_required_result_multiple_inputs",
        "Conformance fixture: elicitation + sampling + roots in one result (SEP-2322 A5).",
    ),
    (
        "test_input_required_result_multi_round",
        "Conformance fixture: two input rounds before completing (SEP-2322 A6).",
    ),
    (
        "test_input_required_result_tampered_state",
        "Conformance fixture: rejects a tampered requestState (SEP-2322 A11).",
    ),
    (
        "test_input_required_result_capabilities",
        "Conformance fixture: only asks for capabilities the client declared (SEP-2322 A12).",
    ),
];

#[cfg(test)]
/// The elicitation tool's name (round 1 / round 2 share the shape).
const ELICITATION: &str = "test_input_required_result_elicitation";

/// Process-local HMAC key for `requestState`.
///
/// A conformance fixture, not a security boundary: the key only has to
/// outlive one service process so an echoed state can be verified and a
/// tampered one rejected.
fn codec() -> &'static RequestStateCodec {
    static CODEC: OnceLock<RequestStateCodec> = OnceLock::new();
    CODEC.get_or_init(|| {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mix = nanos as u64 ^ u64::from(std::process::id()).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let mut key = [0u8; 32];
        for (i, byte) in key.iter_mut().enumerate() {
            *byte = ((mix >> ((i % 8) * 8)) as u8).wrapping_add(i as u8)
                ^ ((nanos >> ((i % 16) * 4)) as u8);
        }
        RequestStateCodec::with_key(key)
    })
}

/// Sign `(tool, round, seq)` into an opaque `requestState`.
///
/// `seq` is a per-process counter so two round-1 answers for the same
/// tool are different blobs (the verifier only reads `tool`/`round`).
fn encode_state(tool: &str, round: u32) -> String {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    codec().encode_str(&json!({ "tool": tool, "round": round, "seq": seq }).to_string())
}

/// Verify a returned `requestState`, yielding `(tool, round)`.
fn decode_state(tool: &str, state: &str) -> Result<u32, RpcError> {
    let bad = || RpcError::invalid_params().with_message("requestState integrity check failed");
    let bytes = codec().decode(state).ok_or_else(bad)?;
    let payload: Value = serde_json::from_slice(&bytes).map_err(|_| bad())?;
    if payload.get("tool").and_then(Value::as_str) != Some(tool) {
        return Err(bad());
    }
    Ok(payload.get("round").and_then(Value::as_u64).unwrap_or(0) as u32)
}

/// An `elicitation/create` input request for one required property.
fn elicitation(message: &str, property: &str, kind: &str) -> Value {
    json!({
        "method": "elicitation/create",
        "params": {
            "message": message,
            "requestedSchema": {
                "type": "object",
                "properties": { property: { "type": kind } },
                "required": [property],
            }
        }
    })
}

/// A `sampling/createMessage` input request.
fn sampling(text: &str, max_tokens: i64) -> Value {
    json!({
        "method": "sampling/createMessage",
        "params": {
            "messages": [{ "role": "user", "content": { "type": "text", "text": text } }],
            "maxTokens": max_tokens,
        }
    })
}

/// A `roots/list` input request (no parameters).
fn roots() -> Value {
    json!({ "method": "roots/list", "params": {} })
}

/// The `inputRequests` map each tool asks for in round 1.
fn round_one_requests(
    tool: &str,
    caps: Option<&rust_mcp_sdk::schema::ClientCapabilities>,
) -> Value {
    match tool {
        "test_input_required_result_elicitation" => json!({
            "user_name": elicitation("What is your name?", "name", "string")
        }),
        "test_input_required_result_sampling" => json!({
            "capital_question": sampling("What is the capital of France?", 100)
        }),
        "test_input_required_result_list_roots" => json!({
            "client_roots": roots()
        }),
        "test_input_required_result_request_state" => json!({
            "confirm": elicitation("Please confirm", "ok", "boolean")
        }),
        "test_input_required_result_multiple_inputs" => json!({
            "user_name": elicitation("What is your name?", "name", "string"),
            "greeting": sampling("Generate a greeting", 50),
            "client_roots": roots(),
        }),
        "test_input_required_result_multi_round" => json!({
            "step1": elicitation("Step 1: What is your name?", "name", "string")
        }),
        "test_input_required_result_tampered_state" => json!({
            "confirm": elicitation("Please confirm", "ok", "boolean")
        }),
        // Only ask for what the client said it supports (SEP-2322 A12).
        "test_input_required_result_capabilities" => {
            let mut map = serde_json::Map::new();
            if let Some(caps) = caps {
                if caps.sampling.is_some() {
                    map.insert(
                        "capital_question".into(),
                        sampling("What is the capital of France?", 100),
                    );
                }
                if caps.elicitation.is_some() {
                    map.insert(
                        "user_name".into(),
                        elicitation("What is your name?", "name", "string"),
                    );
                }
                if caps.roots.is_some() {
                    map.insert("client_roots".into(), roots());
                }
            }
            Value::Object(map)
        }
        _ => Value::Object(serde_json::Map::new()),
    }
}

/// Build round 1's answer.
fn input_required(tool: &str, round: u32, requests: Value) -> Result<ServerResult, RpcError> {
    let value = json!({
        "resultType": "input_required",
        "inputRequests": requests,
        "requestState": encode_state(tool, round),
    });
    let parsed: InputRequiredResult = serde_json::from_value(value)
        .map_err(|e| RpcError::internal_error().with_message(format!("fixture shape: {e}")))?;
    Ok(ServerResult::InputRequiredResult(parsed))
}

/// `prompts/get` round 1 for `test_input_required_result_prompt`
/// (SEP-2322: `InputRequiredResult` is not tool-specific).
pub fn prompt_input_required() -> Result<ServerResult, RpcError> {
    input_required(
        "test_input_required_result_prompt",
        1,
        json!({
            "user_context": elicitation(
                "What context should the prompt use?",
                "context",
                "string"
            )
        }),
    )
}

/// `tools/list` entries for the structural fixtures.
pub fn defs() -> Vec<Value> {
    TOOLS
        .iter()
        .map(|(name, description)| {
            json!({
                "name": name,
                "title": name.replace('_', " ").to_uppercase(),
                "description": description,
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false,
                },
            })
        })
        .collect()
}

/// The pipe transport's view of the same fixtures: dispatch on the tool
/// core and hand the result back as content blocks, so both transports
/// answer identically.
pub fn call_as_output(name: &str, args: &Value) -> Option<crate::tools::ToolOutput> {
    if !Mcp::conformance_tools_enabled() || !TOOLS.iter().any(|(tool, _)| *tool == name) {
        return None;
    }
    let params: CallToolRequestParams = serde_json::from_value(json!({
        "name": name,
        "arguments": args.as_object().cloned().unwrap_or_default(),
        "_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
        },
    }))
    .ok()?;
    let result = call(&params)?;
    Some(match result {
        Ok(server_result) => {
            let value = serde_json::to_value(server_result).unwrap_or(Value::Null);
            let content = value
                .get("content")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let structured = value
                .get("structuredContent")
                .cloned()
                .unwrap_or_else(|| value.clone());
            let is_error = value
                .get("isError")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            crate::tools::ToolOutput {
                structured,
                content,
                is_error,
            }
        }
        Err(err) => crate::tools::ToolOutput::error(err.message),
    })
}

/// A complete `tools/call` answer with one text block.
fn complete(text: &str) -> Result<ServerResult, RpcError> {
    let block: ContentBlock = serde_json::from_value(json!({ "type": "text", "text": text }))
        .map_err(|e| RpcError::internal_error().with_message(format!("text block: {e}")))?;
    Ok(ServerResult::CallToolResult(CallToolResult {
        content: vec![block],
        is_error: None,
        meta: None,
        result_type: "complete".to_string(),
        structured_content: None,
    }))
}

/// The responses as JSON, so field shapes are read once, not re-typed.
fn responses_json(responses: &InputResponses) -> Value {
    serde_json::to_value(responses).unwrap_or(Value::Null)
}

/// `true` when the entry is an accepted (`action: "accept"`) answer.
fn accepted(response: &Value) -> bool {
    response.get("action").and_then(Value::as_str) == Some("accept")
}

/// The user's answer as text: strings verbatim, primitives rendered.
fn answer_text(response: &Value) -> Option<String> {
    let content = response.get("content")?;
    if let Some(text) = content.as_str() {
        return Some(text.to_string());
    }
    content.as_object()?.values().find_map(|value| match value {
        Value::String(text) => Some(text.clone()),
        Value::Bool(flag) => Some(flag.to_string()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    })
}

/// An accepted elicitation answer, rendered as text.
fn elicited(response: &Value) -> Option<String> {
    accepted(response).then(|| answer_text(response)).flatten()
}

/// The text of a sampling response (`CreateMessageResult.content.text`).
fn sampled(response: &Value) -> Option<String> {
    response
        .get("content")?
        .get("text")?
        .as_str()
        .map(str::to_string)
}

/// The first root's URI of a `roots/list` response.
fn rooted(response: &Value) -> Option<String> {
    response
        .get("roots")?
        .as_array()?
        .first()?
        .get("uri")?
        .as_str()
        .map(str::to_string)
}

/// Dispatch one structural tool call.
///
/// `Ok(None)` means "not one of mine" (the caller falls through to the
/// product tools).
pub fn call(params: &CallToolRequestParams) -> Option<Result<ServerResult, RpcError>> {
    if !Mcp::conformance_tools_enabled() {
        return None;
    }
    let name = params.name.as_str();
    if !TOOLS.iter().any(|(tool, _)| *tool == name) {
        return None;
    }
    if name == "test_missing_capability" {
        // The runtime's `required_capabilities_for_tool_call` gate has
        // already rejected the call unless the client declared sampling;
        // reaching here means it did.
        return Some(complete("Client declared the sampling capability."));
    }
    Some(dispatch(params))
}

fn dispatch(params: &CallToolRequestParams) -> Result<ServerResult, RpcError> {
    let tool = params.name.as_str();
    let state = params.request_state.as_deref();

    // Every echoed state must verify; a tampered one is rejected with
    // -32602 (SEP-2322 A11). A call with no state is a fresh round.
    let round = match state {
        Some(state) => Some(decode_state(tool, state)?),
        None => None,
    };

    // Round 1: no answers yet.
    let Some(responses) = params.input_responses.as_ref() else {
        let requests = round_one_requests(tool, Some(&params.meta.client_capabilities));
        if requests.as_object().map(|m| m.is_empty()).unwrap_or(true) {
            // Nothing the client supports: the state alone carries the
            // request (the schema requires at least one of the two).
            return input_required(tool, 1, json!({}));
        }
        return input_required(tool, 1, requests);
    };

    let answers = responses_json(responses);
    let get = |key: &str| answers.get(key).cloned().unwrap_or(Value::Null);
    let again = |requests: Value| input_required(tool, 1, requests);

    match tool {
        "test_input_required_result_elicitation" => match elicited(&get("user_name")) {
            Some(name) => complete(&format!("Hello, {name}!")),
            // Missing or declined: re-request (SEP-2322 A9).
            None => again(round_one_requests(tool, None)),
        },
        "test_input_required_result_sampling" => match sampled(&get("capital_question")) {
            Some(text) => complete(&text),
            None => again(round_one_requests(tool, None)),
        },
        "test_input_required_result_list_roots" => match rooted(&get("client_roots")) {
            Some(uri) => complete(&format!("Client roots: {uri}")),
            None => again(round_one_requests(tool, None)),
        },
        "test_input_required_result_request_state" => {
            if accepted(&get("confirm")) {
                // The state came back intact: prove it in the content.
                complete("state-ok: requestState verified.")
            } else {
                again(round_one_requests(tool, None))
            }
        }
        "test_input_required_result_multiple_inputs" => {
            let (user, greeting, roots_answer) =
                (get("user_name"), get("greeting"), get("client_roots"));
            if let (Some(name), Some(text), Some(root)) =
                (elicited(&user), sampled(&greeting), rooted(&roots_answer))
            {
                complete(&format!("{text} Roots for {name}: {root}"))
            } else {
                input_required(tool, 1, round_one_requests(tool, None))
            }
        }
        "test_input_required_result_multi_round" => match round.unwrap_or(1) {
            1 if accepted(&get("step1")) => input_required(
                tool,
                2,
                json!({ "step2": elicitation("Step 2: What is your favorite color?", "color", "string") }),
            ),
            1 => again(round_one_requests(tool, None)),
            _ => match elicited(&get("step2")) {
                Some(color) => complete(&format!("Your favorite color is {color}.")),
                None => input_required(
                    tool,
                    2,
                    json!({ "step2": elicitation("Step 2: What is your favorite color?", "color", "string") }),
                ),
            },
        },
        "test_input_required_result_tampered_state" => {
            if accepted(&get("confirm")) {
                complete("state-ok: requestState verified.")
            } else {
                again(round_one_requests(tool, None))
            }
        }
        "test_input_required_result_capabilities" => {
            // Round 2 completes once every declared capability answered.
            let answered = answers.as_object().is_some_and(|map| {
                !map.is_empty()
                    && map
                        .values()
                        .all(|v| accepted(v) || sampled(v).is_some() || rooted(v).is_some())
            });
            if answered {
                complete("All declared capabilities answered.")
            } else {
                input_required(
                    tool,
                    1,
                    round_one_requests(tool, Some(&params.meta.client_capabilities)),
                )
            }
        }
        _ => unreachable!("dispatch only reaches known tools"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rust_mcp_sdk::schema::ClientCapabilities;

    fn params(name: &str) -> CallToolRequestParams {
        serde_json::from_value(json!({
            "name": name,
            "arguments": {},
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": { "sampling": {} },
            }
        }))
        .expect("params")
    }

    fn as_value(result: ServerResult) -> Value {
        serde_json::to_value(result).expect("serialize result")
    }

    #[test]
    fn round_one_shapes_match_the_suite_fixtures() {
        let _flag = crate::flag_guard();
        std::env::set_var("FLOWLENS_MCP_CONFORMANCE", "1");
        for (tool, _) in TOOLS {
            if *tool == "test_missing_capability" {
                continue;
            }
            let result = call(&params(tool))
                .expect("structural tool answers")
                .expect("ok");
            let value = as_value(result);
            assert_eq!(value["resultType"], "input_required", "{tool}");
            assert!(
                value["requestState"].as_str().is_some(),
                "{tool} carries a requestState"
            );
            let requests = value["inputRequests"].as_object().expect("inputRequests");
            assert!(!requests.is_empty(), "{tool} asks for at least one input");
            for (key, request) in requests {
                assert!(request["method"].is_string(), "{tool}/{key} method");
            }
        }
        std::env::remove_var("FLOWLENS_MCP_CONFORMANCE");
    }

    #[test]
    fn elicitation_round_two_completes_and_re_requests() {
        let _flag = crate::flag_guard();
        std::env::set_var("FLOWLENS_MCP_CONFORMANCE", "1");
        let first = call(&params(ELICITATION)).expect("answers").expect("ok");
        let state = as_value(first)["requestState"]
            .as_str()
            .unwrap()
            .to_string();

        // Wrong key only: SEP-2322 A9 wants a fresh InputRequiredResult.
        let mut p = params(ELICITATION);
        p.input_responses = Some(
            serde_json::from_value(
                json!({ "wrong_key": { "action": "accept", "content": { "data": "wrong" } } }),
            )
            .expect("responses"),
        );
        let again = as_value(call(&p).expect("answers").expect("ok"));
        assert_eq!(again["resultType"], "input_required");
        assert_ne!(again["requestState"], state, "a re-request is a new round");

        // Right key with the echoed state: complete.
        p.input_responses = Some(
            serde_json::from_value(
                json!({ "user_name": { "action": "accept", "content": { "name": "Alice" } } }),
            )
            .expect("responses"),
        );
        p.request_state = Some(state);
        let done = as_value(call(&p).expect("answers").expect("ok"));
        assert_eq!(done["resultType"], "complete");
        assert_eq!(done["content"][0]["text"], "Hello, Alice!");
        std::env::remove_var("FLOWLENS_MCP_CONFORMANCE");
    }

    #[test]
    fn tampered_state_is_rejected_with_invalid_params() {
        let _flag = crate::flag_guard();
        std::env::set_var("FLOWLENS_MCP_CONFORMANCE", "1");
        let tool = "test_input_required_result_tampered_state";
        let first = call(&params(tool)).expect("answers").expect("ok");
        let state = as_value(first)["requestState"]
            .as_str()
            .unwrap()
            .to_string();

        let mut p = params(tool);
        p.input_responses = Some(
            serde_json::from_value(
                json!({ "confirm": { "action": "accept", "content": { "ok": true } } }),
            )
            .expect("responses"),
        );
        p.request_state = Some(format!("{state}-TAMPERED"));
        let err = call(&p).expect("answers").expect_err("must reject");
        assert_eq!(err.code, -32602, "integrity failure is invalid params");

        // The untampered echo completes.
        p.request_state = Some(state);
        let done = as_value(call(&p).expect("answers").expect("ok"));
        assert_eq!(done["resultType"], "complete");
        std::env::remove_var("FLOWLENS_MCP_CONFORMANCE");
    }

    #[test]
    fn multi_round_walks_both_steps() {
        let _flag = crate::flag_guard();
        std::env::set_var("FLOWLENS_MCP_CONFORMANCE", "1");
        let tool = "test_input_required_result_multi_round";
        let mut p = params(tool);
        let first = as_value(call(&p).expect("answers").expect("ok"));
        assert!(
            first["inputRequests"]
                .as_object()
                .unwrap()
                .contains_key("step1"),
            "round 1 asks for step1"
        );

        p.input_responses = Some(
            serde_json::from_value(
                json!({ "step1": { "action": "accept", "content": { "name": "Ada" } } }),
            )
            .expect("responses"),
        );
        p.request_state = Some(first["requestState"].as_str().unwrap().to_string());
        let second = as_value(call(&p).expect("answers").expect("ok"));
        assert_eq!(second["resultType"], "input_required");
        assert!(second["inputRequests"]
            .as_object()
            .unwrap()
            .contains_key("step2"));
        assert_ne!(
            second["requestState"], first["requestState"],
            "state evolves"
        );

        p.input_responses = Some(
            serde_json::from_value(
                json!({ "step2": { "action": "accept", "content": { "color": "blue" } } }),
            )
            .expect("responses"),
        );
        p.request_state = Some(second["requestState"].as_str().unwrap().to_string());
        let third = as_value(call(&p).expect("answers").expect("ok"));
        assert_eq!(third["resultType"], "complete");
        assert!(third["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("blue"));
        std::env::remove_var("FLOWLENS_MCP_CONFORMANCE");
    }

    #[test]
    fn capability_gate_only_asks_for_declared_capabilities() {
        let _flag = crate::flag_guard();
        std::env::set_var("FLOWLENS_MCP_CONFORMANCE", "1");
        let mut p = params("test_input_required_result_capabilities");
        // Declares sampling only (no elicitation, no roots).
        p.meta.client_capabilities = ClientCapabilities::default();
        p.meta.client_capabilities.sampling = Some(Default::default());
        let result = as_value(call(&p).expect("answers").expect("ok"));
        assert_eq!(result["resultType"], "input_required");
        let requests = result["inputRequests"].as_object().unwrap();
        assert!(requests.contains_key("capital_question"), "sampling asked");
        assert!(
            !requests.contains_key("user_name"),
            "elicitation not declared, never asked"
        );
        assert!(!requests.contains_key("client_roots"), "roots not asked");

        // Nothing declared: the state alone carries the request.
        p.meta.client_capabilities = ClientCapabilities::default();
        let result = as_value(call(&p).expect("answers").expect("ok"));
        assert_eq!(result["resultType"], "input_required");
        assert!(result["inputRequests"].as_object().unwrap().is_empty());
        assert!(result["requestState"].as_str().is_some());
        std::env::remove_var("FLOWLENS_MCP_CONFORMANCE");
    }

    #[test]
    fn fixtures_stay_hidden_without_the_flag() {
        let _flag = crate::flag_guard();
        std::env::remove_var("FLOWLENS_MCP_CONFORMANCE");
        assert!(call(&params(ELICITATION)).is_none());
        assert_eq!(TOOLS.len(), 9);
        std::env::set_var("FLOWLENS_MCP_CONFORMANCE", "1");
        std::env::remove_var("FLOWLENS_MCP_CONFORMANCE");
    }

    /// The four remaining round-2 shapes the suite drives (sampling,
    /// roots, per-tool state and the three-input combo), plus the
    /// re-request branch when answers are missing.
    #[test]
    fn sampling_roots_and_state_tools_complete_on_round_two() {
        let _flag = crate::flag_guard();
        std::env::set_var("FLOWLENS_MCP_CONFORMANCE", "1");

        // sampling: a CreateMessageResult (no `action` key) completes it.
        let mut p = params("test_input_required_result_sampling");
        p.input_responses = Some(
            serde_json::from_value(json!({
                "capital_question": {
                    "role": "assistant",
                    "content": { "type": "text", "text": "The capital of France is Paris." },
                    "model": "test-model",
                    "stopReason": "endTurn",
                }
            }))
            .expect("sampling responses"),
        );
        let done = as_value(call(&p).expect("answers").expect("ok"));
        assert_eq!(done["resultType"], "complete");
        assert!(
            done["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("Paris"),
            "{done}"
        );

        // roots: a ListRootsResult completes it and echoes the roots.
        let mut p = params("test_input_required_result_list_roots");
        p.input_responses = Some(
            serde_json::from_value(json!({
                "client_roots": { "roots": [{ "uri": "file:///test/root", "name": "Test Root" }] }
            }))
            .expect("roots responses"),
        );
        let done = as_value(call(&p).expect("answers").expect("ok"));
        assert_eq!(done["resultType"], "complete");
        assert!(
            done["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("file:///test/root"),
            "{done}"
        );

        // request_state: the echoed state is verified, content proves it.
        let first = as_value(
            call(&params("test_input_required_result_request_state"))
                .expect("answers")
                .expect("ok"),
        );
        let state = first["requestState"].as_str().unwrap().to_string();
        let mut p = params("test_input_required_result_request_state");
        p.input_responses = Some(
            serde_json::from_value(
                json!({ "confirm": { "action": "accept", "content": { "ok": true } } }),
            )
            .expect("confirm responses"),
        );
        p.request_state = Some(state);
        let done = as_value(call(&p).expect("answers").expect("ok"));
        assert_eq!(done["resultType"], "complete");
        assert!(
            done["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("state-ok"),
            "{done}"
        );

        // multiple_inputs: all three answers together complete the round.
        let mut p = params("test_input_required_result_multiple_inputs");
        p.input_responses = Some(
            serde_json::from_value(json!({
                "user_name": { "action": "accept", "content": { "name": "Ada" } },
                "greeting": {
                    "role": "assistant",
                    "content": { "type": "text", "text": "Hello Ada" },
                    "model": "m",
                    "stopReason": "endTurn",
                },
                "client_roots": { "roots": [{ "uri": "file:///x", "name": "x" }] },
            }))
            .expect("multi responses"),
        );
        let done = as_value(call(&p).expect("answers").expect("ok"));
        assert_eq!(done["resultType"], "complete");

        // Missing answers re-request instead of erroring (SEP-2322 A9).
        let mut p = params("test_input_required_result_sampling");
        p.input_responses = Some(
            serde_json::from_value(json!({
                "wrong_key": { "role": "assistant", "content": { "type": "text", "text": "x" }, "model": "m" }
            }))
            .expect("responses"),
        );
        let again = as_value(call(&p).expect("answers").expect("ok"));
        assert_eq!(again["resultType"], "input_required");
        assert!(
            again["inputRequests"]
                .as_object()
                .unwrap()
                .contains_key("capital_question"),
            "the real request comes back: {again}"
        );

        std::env::remove_var("FLOWLENS_MCP_CONFORMANCE");
    }

    /// The named-pipe transport dispatches the same fixtures through
    /// [`call_as_output`], so both transports stay in step.
    #[test]
    fn pipe_transport_answers_the_structural_fixtures() {
        let _flag = crate::flag_guard();

        std::env::remove_var("FLOWLENS_MCP_CONFORMANCE");
        assert!(
            call_as_output(ELICITATION, &json!({})).is_none(),
            "gated off means the pipe falls through to product tools"
        );

        std::env::set_var("FLOWLENS_MCP_CONFORMANCE", "1");
        let out = call_as_output(ELICITATION, &json!({})).expect("fixture answers");
        assert!(!out.is_error);
        assert_eq!(out.structured["resultType"], "input_required");
        assert!(out.structured["requestState"].as_str().is_some());
        assert!(
            out.content.is_empty(),
            "an InputRequiredResult carries no content blocks: {:?}",
            out.content
        );

        // A product tool name is not a fixture: the caller dispatches it.
        assert!(call_as_output("get_capture_status", &json!({})).is_none());

        std::env::remove_var("FLOWLENS_MCP_CONFORMANCE");
    }
}

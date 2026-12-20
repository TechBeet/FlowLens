//! Prompt, resource and completion fixtures — the catalog the official
//! conformance suite reads (plan §13 M6 DoD).
//!
//! Advertised and served only while `FLOWLENS_MCP_CONFORMANCE` is set:
//! FlowLens itself has no prompts or resources, so outside the suite
//! these methods answer `method not found`, exactly as they would if the
//! capability were never declared.
//!
//! Every list/read answer carries SEP-2549's caching hints (`ttlMs`,
//! `cacheScope`) because the suite scores them on all five endpoints.

use rust_mcp_sdk::schema::{
    CompleteRequestParams, CompleteResult, CompleteResultCompletion, GetPromptRequestParams,
    GetPromptResult, ListPromptsResult, ListPromptsResultCacheScope, ListResourceTemplatesResult,
    ListResourceTemplatesResultCacheScope, ListResourcesResult, ListResourcesResultCacheScope,
    Prompt, ReadResourceContent, ReadResourceResult, ReadResourceResultCacheScope, Resource,
    ResourceTemplate, RpcError, RpcErrorCodes, ServerResult,
};
use serde_json::{json, Value};

use crate::fixtures::{base64, tiny_png};
use crate::mrtr;
use crate::tools::Mcp;

/// `ttlMs` on every conformance answer: the fixtures are static, but we
/// claim no caching beyond the request itself.
const TTL_MS: u64 = 0;

fn enabled() -> bool {
    Mcp::conformance_tools_enabled()
}

fn not_found(method: &str) -> RpcError {
    RpcError::method_not_found().with_message(format!("No handler is implemented for '{method}'."))
}

/// The prompts the suite fetches by name (plus the SEP-2322 one).
pub fn list_prompts() -> Result<ListPromptsResult, RpcError> {
    if !enabled() {
        return Err(not_found("prompts/list"));
    }
    let definitions: Vec<Value> = vec![
        json!({
            "name": "test_simple_prompt",
            "description": "A prompt with no arguments.",
        }),
        json!({
            "name": "test_prompt_with_arguments",
            "description": "A prompt with two required arguments.",
            "arguments": [
                { "name": "arg1", "description": "First test argument", "required": true },
                { "name": "arg2", "description": "Second test argument", "required": true },
            ],
        }),
        json!({
            "name": "test_prompt_with_embedded_resource",
            "description": "A prompt that embeds a resource.",
            "arguments": [
                { "name": "resourceUri", "description": "URI of the resource to embed", "required": true },
            ],
        }),
        json!({
            "name": "test_prompt_with_image",
            "description": "A prompt that returns an image.",
        }),
        json!({
            "name": "test_input_required_result_prompt",
            "description": "A prompt that asks for input before completing (SEP-2322).",
        }),
    ];
    let prompts: Vec<Prompt> = definitions
        .into_iter()
        .map(|value| serde_json::from_value(value).expect("prompt shape"))
        .collect();
    Ok(ListPromptsResult {
        prompts,
        meta: None,
        next_cursor: None,
        cache_scope: ListPromptsResultCacheScope::Private,
        ttl_ms: TTL_MS,
        result_type: "complete".to_string(),
    })
}

/// Fetch one of the prompts above (or the SEP-2322 round trip).
pub fn get_prompt(params: &GetPromptRequestParams) -> Result<ServerResult, RpcError> {
    if !enabled() {
        return Err(not_found("prompts/get"));
    }
    let args = params.arguments.clone().unwrap_or_default();
    let arg = |key: &str, fallback: &str| {
        args.get(key)
            .cloned()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| fallback.to_string())
    };

    // SEP-2322: this prompt needs elicited input before it can render.
    if params.name == "test_input_required_result_prompt" {
        return match params.input_responses.as_ref() {
            None => mrtr::prompt_input_required(),
            Some(responses) => {
                let answers = serde_json::to_value(responses).unwrap_or(Value::Null);
                let context = answers
                    .get("user_context")
                    .and_then(|v| v.get("content"))
                    .and_then(|v| v.get("context"))
                    .and_then(Value::as_str)
                    .map(str::to_string);
                match context {
                    Some(context) => prompt_result(vec![text_message(&format!(
                        "Context for the prompt: {context}"
                    ))]),
                    // Missing answers: ask again rather than fail.
                    None => mrtr::prompt_input_required(),
                }
            }
        };
    }

    let messages = match params.name.as_str() {
        "test_simple_prompt" => {
            vec![text_message("This is a simple prompt for testing.")]
        }
        "test_prompt_with_arguments" => {
            let (a1, a2) = (arg("arg1", "hello"), arg("arg2", "world"));
            vec![text_message(&format!(
                "Prompt with arguments: arg1='{a1}', arg2='{a2}'"
            ))]
        }
        "test_prompt_with_embedded_resource" => {
            let uri = arg("resourceUri", "test://static-text");
            vec![
                serde_json::from_value::<rust_mcp_sdk::schema::PromptMessage>(json!({
                    "role": "user",
                    "content": {
                        "type": "resource",
                        "resource": {
                            "uri": uri,
                            "mimeType": "text/plain",
                            "text": "Embedded resource content for testing.",
                        }
                    }
                }))
                .expect("resource message"),
                text_message("Please process the embedded resource above."),
            ]
        }
        "test_prompt_with_image" => {
            vec![
                serde_json::from_value::<rust_mcp_sdk::schema::PromptMessage>(json!({
                    "role": "user",
                    "content": {
                        "type": "image",
                        "data": base64(&tiny_png()),
                        "mimeType": "image/png",
                    }
                }))
                .expect("image message"),
                text_message("Please analyze the image above."),
            ]
        }
        other => {
            return Err(RpcError::invalid_params().with_message(format!("Unknown prompt: {other}")));
        }
    };
    prompt_result(messages)
}

fn text_message(text: &str) -> rust_mcp_sdk::schema::PromptMessage {
    serde_json::from_value(json!({ "role": "user", "content": { "type": "text", "text": text } }))
        .expect("text message")
}

fn prompt_result(
    messages: Vec<rust_mcp_sdk::schema::PromptMessage>,
) -> Result<ServerResult, RpcError> {
    Ok(ServerResult::GetPromptResult(GetPromptResult {
        description: None,
        messages,
        meta: None,
        result_type: "complete".to_string(),
    }))
}

/// The two static resources plus the template catalog.
pub fn list_resources() -> Result<ListResourcesResult, RpcError> {
    if !enabled() {
        return Err(not_found("resources/list"));
    }
    let definitions = vec![
        json!({
            "uri": "test://static-text",
            "name": "static-text",
            "description": "A static text resource.",
            "mimeType": "text/plain",
        }),
        json!({
            "uri": "test://static-binary",
            "name": "static-binary",
            "description": "A static binary resource.",
            "mimeType": "image/png",
        }),
    ];
    let resources: Vec<Resource> = definitions
        .into_iter()
        .map(|value| serde_json::from_value(value).expect("resource shape"))
        .collect();
    Ok(ListResourcesResult {
        resources,
        meta: None,
        next_cursor: None,
        cache_scope: ListResourcesResultCacheScope::Private,
        ttl_ms: TTL_MS,
        result_type: "complete".to_string(),
    })
}

/// The one resource template (`test://template/{id}/data`).
pub fn list_resource_templates() -> Result<ListResourceTemplatesResult, RpcError> {
    if !enabled() {
        return Err(not_found("resources/templates/list"));
    }
    let template: ResourceTemplate = serde_json::from_value(json!({
        "uriTemplate": "test://template/{id}/data",
        "name": "template-data",
        "description": "Substitutes {id} into a JSON document.",
        "mimeType": "application/json",
    }))
    .expect("template shape");
    Ok(ListResourceTemplatesResult {
        resource_templates: vec![template],
        meta: None,
        next_cursor: None,
        cache_scope: ListResourceTemplatesResultCacheScope::Private,
        ttl_ms: TTL_MS,
        result_type: "complete".to_string(),
    })
}

/// Read a static resource, a template instantiation, or fail with the
/// SEP-2164 "not found" error (never an empty `contents` array).
pub fn read_resource(
    params: &rust_mcp_sdk::schema::ReadResourceRequestParams,
) -> Result<ServerResult, RpcError> {
    if !enabled() {
        return Err(not_found("resources/read"));
    }
    let uri = params.uri.as_str();
    let content: Value = if uri == "test://static-text" {
        json!({
            "uri": uri,
            "mimeType": "text/plain",
            "text": "This is the content of the static text resource.",
        })
    } else if uri == "test://static-binary" {
        json!({
            "uri": uri,
            "mimeType": "image/png",
            "blob": base64(&tiny_png()),
        })
    } else if let Some(id) = template_id(uri) {
        json!({
            "uri": uri,
            "mimeType": "application/json",
            "text": format!(
                "{{\"id\":\"{id}\",\"templateTest\":true,\"data\":\"Data for ID: {id}\"}}"
            ),
        })
    } else {
        // SEP-2164: an unknown URI is an error carrying the URI, never
        // a result with an empty contents array.
        return Err(RpcError::new(
            RpcErrorCodes::INVALID_PARAMS,
            "Resource not found".to_string(),
            Some(json!({ "uri": uri })),
        ));
    };
    let contents: Vec<ReadResourceContent> =
        vec![serde_json::from_value(content).expect("resource content shape")];
    Ok(ServerResult::ReadResourceResult(ReadResourceResult {
        contents,
        meta: None,
        cache_scope: ReadResourceResultCacheScope::Private,
        ttl_ms: TTL_MS,
        result_type: "complete".to_string(),
    }))
}

/// `test://template/<id>/data` → `<id>`.
fn template_id(uri: &str) -> Option<String> {
    let rest = uri.strip_prefix("test://template/")?;
    let id = rest.strip_suffix("/data")?;
    if id.is_empty() || id.contains('/') {
        return None;
    }
    Some(id.to_string())
}

/// Completion over the fixture prompt's first argument (SEP: values may
/// be minimal, they only have to be an array).
pub fn complete(params: &CompleteRequestParams) -> Result<CompleteResult, RpcError> {
    if !enabled() {
        return Err(not_found("completion/complete"));
    }
    const SUGGESTIONS: &[&str] = &[
        "paris", "park", "party", "path", "test", "testing", "team", "terminal",
    ];
    let prefix = params.argument.value.to_ascii_lowercase();
    let mut values: Vec<String> = SUGGESTIONS
        .iter()
        .filter(|s| s.starts_with(&prefix))
        .map(|s| (*s).to_string())
        .collect();
    values.sort_by_key(|v| v.len());
    let total = values.len() as i64;
    Ok(CompleteResult {
        completion: CompleteResultCompletion {
            has_more: Some(false),
            total: Some(total),
            values,
        },
        meta: None,
        result_type: "complete".to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn off() {
        std::env::remove_var("FLOWLENS_MCP_CONFORMANCE");
    }
    fn on() {
        std::env::set_var("FLOWLENS_MCP_CONFORMANCE", "1");
    }

    #[test]
    fn everything_is_hidden_without_the_flag() {
        let _flag = crate::flag_guard();
        off();
        assert_eq!(list_prompts().unwrap_err().code, -32601);
        assert_eq!(list_resources().unwrap_err().code, -32601);
        assert_eq!(list_resource_templates().unwrap_err().code, -32601);
        assert_eq!(complete_request().unwrap_err().code, -32601);
    }

    fn complete_request() -> Result<CompleteResult, RpcError> {
        complete(
            &serde_json::from_value(json!({
                "ref": { "type": "ref/prompt", "name": "test_prompt_with_arguments" },
                "argument": { "name": "arg1", "value": "par" },
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {},
                },
            }))
            .expect("complete params"),
        )
    }

    #[test]
    fn lists_carry_caching_hints_and_structure() {
        let _flag = crate::flag_guard();
        on();
        let prompts = list_prompts().expect("prompts");
        // The fixtures claim no caching: the hint is present and zero.
        assert_eq!(prompts.ttl_ms, 0);
        assert!(prompts.prompts.len() >= 5);
        assert!(prompts.prompts.iter().all(|p| !p.name.is_empty()));

        let resources = list_resources().expect("resources");
        assert_eq!(resources.resources.len(), 2);
        assert!(resources.resources.iter().all(|r| !r.uri.is_empty()));

        let templates = list_resource_templates().expect("templates");
        assert_eq!(templates.resource_templates.len(), 1);
        off();
    }

    #[test]
    fn reads_answer_the_suite_fixtures_and_miss_with_32602() {
        let _flag = crate::flag_guard();
        on();
        let read = |uri: &str| {
            read_resource(
                &serde_json::from_value(json!({
                    "uri": uri,
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                        "io.modelcontextprotocol/clientCapabilities": {},
                    },
                }))
                .expect("read params"),
            )
        };
        let value = serde_json::to_value(read("test://static-text").expect("text")).unwrap();
        assert_eq!(value["contents"][0]["mimeType"], "text/plain");
        assert!(value["contents"][0]["text"]
            .as_str()
            .unwrap()
            .contains("static text"));

        let value = serde_json::to_value(read("test://static-binary").expect("binary")).unwrap();
        assert!(value["contents"][0]["blob"].as_str().unwrap().len() > 8);

        let value =
            serde_json::to_value(read("test://template/123/data").expect("template")).unwrap();
        let text = value["contents"][0]["text"].as_str().unwrap();
        assert!(text.contains("123"), "parameter substitution: {text}");

        let err = read("test://nope").expect_err("unknown uri is an error");
        assert_eq!(err.code, -32602);
        off();
    }

    #[test]
    fn completion_filters_by_prefix() {
        let _flag = crate::flag_guard();
        on();
        let result = complete_request().expect("completion");
        assert!(result
            .completion
            .values
            .iter()
            .all(|v| v.starts_with("par")));
        assert!(!result.completion.values.is_empty());
        off();
    }

    #[test]
    fn unknown_prompt_and_template_edges_are_errors() {
        let _flag = crate::flag_guard();
        on();

        // An unknown prompt name is invalid params, not a panic.
        let params: GetPromptRequestParams = serde_json::from_value(json!({
            "name": "does_not_exist",
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
            },
        }))
        .expect("prompt params");
        let err = get_prompt(&params).expect_err("unknown prompt must fail");
        assert_eq!(err.code, -32602);

        // Template URIs are matched strictly: one non-empty segment only.
        assert_eq!(
            template_id("test://template/42/data").as_deref(),
            Some("42")
        );
        assert!(template_id("test://template//data").is_none());
        assert!(template_id("test://template/a/b/data").is_none());
        assert!(template_id("test://other/42/data").is_none());

        off();
    }

    fn prompt_params(name: &str, arguments: Option<Value>) -> GetPromptRequestParams {
        let mut body = json!({
            "name": name,
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
            },
        });
        if let Some(arguments) = arguments {
            body["arguments"] = arguments;
        }
        serde_json::from_value(body).expect("prompt params")
    }

    fn messages(params: GetPromptRequestParams) -> Vec<Value> {
        let value = serde_json::to_value(get_prompt(&params).expect("prompt renders")).unwrap();
        value["messages"]
            .as_array()
            .cloned()
            .expect("a rendered prompt always carries messages")
    }

    fn text_of(message: &Value) -> String {
        message["content"]["text"]
            .as_str()
            .expect("text message")
            .to_string()
    }

    /// Every prompt the suite fetches by name renders a message list:
    /// the plain one, the argument substitution (and its fallbacks), the
    /// embedded resource and the image.
    #[test]
    fn every_prompt_fixture_renders() {
        let _flag = crate::flag_guard();
        on();

        let simple = messages(prompt_params("test_simple_prompt", None));
        assert_eq!(simple.len(), 1);
        assert!(text_of(&simple[0]).contains("simple prompt"));

        // Explicit arguments are echoed back into the rendered text.
        let explicit = messages(prompt_params(
            "test_prompt_with_arguments",
            Some(json!({ "arg1": "alpha", "arg2": "beta" })),
        ));
        assert_eq!(explicit.len(), 1);
        let text = text_of(&explicit[0]);
        assert!(text.contains("arg1='alpha'"), "{text}");
        assert!(text.contains("arg2='beta'"), "{text}");

        // Missing arguments fall back to the documented defaults.
        let fallback = messages(prompt_params("test_prompt_with_arguments", None));
        let text = text_of(&fallback[0]);
        assert!(text.contains("arg1='hello'"), "{text}");
        assert!(text.contains("arg2='world'"), "{text}");

        // The resource prompt embeds the static text resource, then asks
        // the model to process it.
        let embedded = messages(prompt_params("test_prompt_with_embedded_resource", None));
        assert_eq!(embedded.len(), 2);
        assert_eq!(embedded[0]["content"]["type"], "resource");
        assert_eq!(
            embedded[0]["content"]["resource"]["uri"],
            "test://static-text"
        );
        assert!(text_of(&embedded[1]).contains("embedded resource"));

        // The image prompt embeds the hand-built 1x1 PNG.
        let image = messages(prompt_params("test_prompt_with_image", None));
        assert_eq!(image.len(), 2);
        assert_eq!(image[0]["content"]["type"], "image");
        assert_eq!(image[0]["content"]["mimeType"], "image/png");
        assert!(text_of(&image[1]).contains("image"));

        off();
    }

    /// SEP-2322: `test_input_required_result_prompt` asks for input
    /// first, renders the elicited context on round 2, and asks again
    /// when the answers do not carry the expected key.
    #[test]
    fn input_required_prompt_round_trips_through_elicitation() {
        let _flag = crate::flag_guard();
        on();

        // Round 1: no answers yet, so the request state carries it.
        let round_one = get_prompt(&prompt_params("test_input_required_result_prompt", None))
            .expect("the prompt asks for input");
        let value = serde_json::to_value(round_one).expect("serialize");
        assert_eq!(value["resultType"], "input_required");
        assert!(value["requestState"].as_str().is_some());
        assert!(value["inputRequests"]
            .get("user_context")
            .and_then(|v| v.get("method"))
            .is_some());

        // Round 2 with the elicited context: the prompt renders it.
        let answered: GetPromptRequestParams = serde_json::from_value(json!({
            "name": "test_input_required_result_prompt",
            "inputResponses": {
                "user_context": { "action": "accept", "content": { "context": "session-42" } }
            },
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
            },
        }))
        .expect("prompt params with responses");
        let value = serde_json::to_value(get_prompt(&answered).expect("renders")).unwrap();
        assert_eq!(value["resultType"], "complete");
        assert!(value["messages"][0]["content"]["text"]
            .as_str()
            .unwrap()
            .contains("session-42"));

        // Answers without the expected key ask again rather than fail.
        let incomplete: GetPromptRequestParams = serde_json::from_value(json!({
            "name": "test_input_required_result_prompt",
            "inputResponses": {
                "user_context": { "action": "decline" }
            },
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
            },
        }))
        .expect("prompt params with declined response");
        let value = serde_json::to_value(get_prompt(&incomplete).expect("asks again")).unwrap();
        assert_eq!(value["resultType"], "input_required");

        off();
    }

    /// The two endpoints `everything_is_hidden_without_the_flag` does
    /// not reach — `prompts/get` and `resources/read` — must answer
    /// `method not found` outside the suite as well.
    #[test]
    fn prompt_and_resource_reads_are_hidden_without_the_flag() {
        let _flag = crate::flag_guard();
        off();

        let err = get_prompt(&prompt_params("test_simple_prompt", None))
            .expect_err("prompts/get is gated");
        assert_eq!(err.code, -32601);

        let read: rust_mcp_sdk::schema::ReadResourceRequestParams = serde_json::from_value(json!({
            "uri": "test://static-text",
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
            },
        }))
        .expect("read params");
        let err = read_resource(&read).expect_err("resources/read is gated");
        assert_eq!(err.code, -32601);
    }
}

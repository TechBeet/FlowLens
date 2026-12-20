//! SDK adapter: maps `rust-mcp-sdk`'s server traits onto [`Mcp`].
//!
//! The transport (streamable HTTP via `rust-mcp-axum`, or the service's
//! pipe envelope in `flowlens-svc`) stays outside; this module only
//! converts typed requests into tool calls and structured results back
//! into content blocks.
//!
//! The prompt/resource/completion methods and the SEP-2322/SEP-2575
//! structural tools answer only while `FLOWLENS_MCP_CONFORMANCE` is set
//! (see [`crate::catalog`] and [`crate::mrtr`]); otherwise they behave
//! exactly like the trait defaults (`method not found`), which is what a
//! server that never declares those capabilities must do.

use std::sync::Arc;

use async_trait::async_trait;
use rust_mcp_sdk::mcp_server::ServerHandler;
use rust_mcp_sdk::schema::{
    CallToolError, CallToolRequestParams, CallToolResult, CompleteRequestParams, CompleteResult,
    ContentBlock, GetPromptRequestParams, ListPromptsResult, ListResourceTemplatesResult,
    ListResourcesResult, ListToolsResult, PaginatedRequestParams, ReadResourceRequestParams,
    RpcError, ServerResult, Tool,
};
use rust_mcp_sdk::{McpServer, RequestContext, RequiredClientCapability};

use crate::tools::{Mcp, ProgressReporter, ProgressSink, ToolOutput};

/// The handler served on every transport.
#[derive(Clone)]
pub struct FlowMcpHandler {
    pub mcp: Arc<Mcp>,
}

/// Progress reporter backed by the SDK runtime (`notifications/progress`
/// with the request's token; a no-token request degrades to a no-op,
/// per the spec's "no progressToken, just execute").
struct SdkProgress {
    runtime: Arc<dyn McpServer>,
    token: Option<rust_mcp_sdk::schema::ProgressToken>,
}

#[async_trait::async_trait]
impl ProgressReporter for SdkProgress {
    async fn report(&self, value: u64, total: u64) {
        let _ = self
            .runtime
            .report_progress(self.token.clone(), value as f64, Some(total as f64), None)
            .await;
    }
}

impl FlowMcpHandler {
    pub fn new(mcp: Arc<Mcp>) -> Self {
        Self { mcp }
    }

    /// Convert a [`ToolOutput`] into the SDK's result shape: the
    /// structured payload rides as `structuredContent`, the content
    /// blocks (already JSON) deserialize into the typed blocks.
    fn into_result(out: ToolOutput) -> ServerResult {
        let content: Vec<ContentBlock> = out
            .content
            .into_iter()
            .filter_map(|block| serde_json::from_value::<ContentBlock>(block).ok())
            .collect();
        ServerResult::CallToolResult(CallToolResult {
            content,
            is_error: if out.is_error { Some(true) } else { None },
            meta: None,
            result_type: "complete".to_string(),
            structured_content: Some(out.structured),
        })
    }
}

#[async_trait]
impl ServerHandler for FlowMcpHandler {
    /// SEP-2575: a server must not lean on a capability the client never
    /// declared — `test_missing_capability` needs `sampling`, so the
    /// runtime rejects the call with `-32021` (HTTP 400) before it runs.
    fn required_capabilities_for_tool_call(
        &self,
        tool_name: &str,
    ) -> Vec<RequiredClientCapability> {
        if Mcp::conformance_tools_enabled() && tool_name == "test_missing_capability" {
            vec![RequiredClientCapability::Sampling]
        } else {
            Vec::new()
        }
    }

    async fn handle_list_tools_request(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: &RequestContext,
        _runtime: Arc<dyn McpServer>,
    ) -> Result<ListToolsResult, RpcError> {
        let tools: Vec<Tool> = self
            .mcp
            .tool_defs()
            .into_iter()
            .filter_map(|v| serde_json::from_value::<Tool>(v).ok())
            .collect();
        Ok(ListToolsResult {
            tools,
            meta: None,
            next_cursor: None,
            cache_scope: rust_mcp_sdk::schema::ListToolsResultCacheScope::Private,
            result_type: "complete".to_string(),
            ttl_ms: 0,
        })
    }

    async fn handle_call_tool_request(
        &self,
        params: CallToolRequestParams,
        context: &RequestContext,
        runtime: Arc<dyn McpServer>,
    ) -> Result<ServerResult, CallToolError> {
        let args = serde_json::Value::Object(params.arguments.clone().unwrap_or_default());

        // Progress: the conformance fixture reports0/50/100 through the
        // runtime when the request carries a progress token.
        let sink = ProgressSink::new(Arc::new(SdkProgress {
            runtime: Arc::clone(&runtime),
            token: context.progress_token.clone(),
        }));
        let out = self
            .mcp
            .call_with_progress(&params.name, args, Some(&sink))
            .await;
        let out = out.ok_or_else(|| CallToolError::unknown_tool(params.name.clone()))?;
        Ok(Self::into_result(out))
    }

    /// MRTR-aware dispatch (SEP-2322): the structural fixtures may
    /// answer `InputRequiredResult` or reject a tampered `requestState`
    /// with a protocol-level error; everything else behaves like
    /// [`Self::handle_call_tool_request`].
    async fn handle_call_tool_request_mrtr(
        &self,
        params: CallToolRequestParams,
        context: &RequestContext,
        runtime: Arc<dyn McpServer>,
    ) -> Result<ServerResult, RpcError> {
        if let Some(result) = crate::mrtr::call(&params) {
            return result;
        }
        match self
            .handle_call_tool_request(params, context, runtime)
            .await
        {
            Ok(result) => Ok(result),
            Err(tool_error) => {
                let result: CallToolResult = tool_error.into();
                Ok(result.into())
            }
        }
    }

    // ---------------- conformance-only catalogs ----------------

    async fn handle_list_prompts_request(
        &self,
        _params: Option<PaginatedRequestParams>,
        _context: &RequestContext,
        _runtime: Arc<dyn McpServer>,
    ) -> Result<ListPromptsResult, RpcError> {
        crate::catalog::list_prompts()
    }

    async fn handle_get_prompt_request(
        &self,
        params: GetPromptRequestParams,
        _context: &RequestContext,
        _runtime: Arc<dyn McpServer>,
    ) -> Result<ServerResult, RpcError> {
        crate::catalog::get_prompt(&params)
    }

    async fn handle_list_resources_request(
        &self,
        _params: Option<PaginatedRequestParams>,
        _context: &RequestContext,
        _runtime: Arc<dyn McpServer>,
    ) -> Result<ListResourcesResult, RpcError> {
        crate::catalog::list_resources()
    }

    async fn handle_list_resource_templates_request(
        &self,
        _params: Option<PaginatedRequestParams>,
        _context: &RequestContext,
        _runtime: Arc<dyn McpServer>,
    ) -> Result<ListResourceTemplatesResult, RpcError> {
        crate::catalog::list_resource_templates()
    }

    async fn handle_read_resource_request(
        &self,
        params: ReadResourceRequestParams,
        _context: &RequestContext,
        _runtime: Arc<dyn McpServer>,
    ) -> Result<ServerResult, RpcError> {
        crate::catalog::read_resource(&params)
    }

    async fn handle_complete_request(
        &self,
        params: CompleteRequestParams,
        _context: &RequestContext,
        _runtime: Arc<dyn McpServer>,
    ) -> Result<CompleteResult, RpcError> {
        crate::catalog::complete(&params)
    }
}

#[cfg(test)]
mod tests {
    // The `#[tokio::test]` cases below hold `crate::flag_guard()` across
    // their awaits on purpose (mirroring `fixtures::tests`): letting go
    // between steps would let a sibling flip `FLOWLENS_MCP_CONFORMANCE`
    // mid-assertion, so each carries `clippy::await_holding_lock`.
    use super::*;
    use flowlens_core::CaptureController;
    use rust_mcp_sdk::auth::AuthInfo;
    use rust_mcp_sdk::error::SdkResult;
    use rust_mcp_sdk::schema::{
        ClientMessage, Implementation, MessageFromServer, RequestId, ServerCapabilities,
        SubscriptionFilter,
    };
    use rust_mcp_sdk::{ServerDetails, SessionId};
    use serde_json::json;

    fn handler() -> FlowMcpHandler {
        let controller = CaptureController::new(flowlens_types::status::EngineKind::Mock);
        FlowMcpHandler::new(Arc::new(Mcp::new(
            controller.clone(),
            controller.rules(),
            flowlens_types::status::EngineKind::Mock,
        )))
    }

    /// Transport-less [`McpServer`] double: the handler only ever asks
    /// the runtime to emit `notifications/progress`, so every send and
    /// auth hook stays a no-op and no socket or pipe is touched.
    struct StubRuntime {
        details: ServerDetails,
        auth: tokio::sync::RwLock<Option<AuthInfo>>,
    }

    impl StubRuntime {
        fn new() -> Self {
            Self {
                details: ServerDetails {
                    server_info: Implementation {
                        name: "stub".into(),
                        version: "0.0.0".into(),
                        title: None,
                        description: None,
                        icons: Vec::new(),
                        website_url: None,
                    },
                    capabilities: ServerCapabilities::default(),
                    instructions: None,
                    meta: None,
                },
                auth: tokio::sync::RwLock::new(None),
            }
        }
    }

    #[async_trait::async_trait]
    impl McpServer for StubRuntime {
        async fn start(self: Arc<Self>) -> SdkResult<()> {
            Ok(())
        }

        async fn auth_info(&self) -> tokio::sync::RwLockReadGuard<'_, Option<AuthInfo>> {
            self.auth.read().await
        }

        async fn auth_info_cloned(&self) -> Option<AuthInfo> {
            self.auth.read().await.clone()
        }

        async fn update_auth_info(&self, auth_info: Option<AuthInfo>) {
            *self.auth.write().await = auth_info;
        }

        async fn stderr_message(&self, _message: String) -> SdkResult<()> {
            Ok(())
        }

        fn session_id(&self) -> Option<SessionId> {
            None
        }

        fn server_details(&self) -> &ServerDetails {
            &self.details
        }

        fn store_subscription(&self, _filter: SubscriptionFilter) {}

        fn clear_subscription(&self) {}

        fn subscription_filter(&self) -> Option<SubscriptionFilter> {
            None
        }

        async fn send(
            &self,
            _message: MessageFromServer,
            _request_id: Option<RequestId>,
            _request_timeout: Option<std::time::Duration>,
        ) -> SdkResult<Option<ClientMessage>> {
            Ok(None)
        }
    }

    fn context() -> RequestContext {
        RequestContext::empty()
    }

    fn runtime() -> Arc<dyn McpServer> {
        Arc::new(StubRuntime::new())
    }

    /// The wire shape every `tools/call` request carries: the required
    /// `_meta` plus a name/arguments pair.
    fn call_params(name: &str) -> CallToolRequestParams {
        serde_json::from_value(json!({
            "name": name,
            "arguments": {},
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
            },
        }))
        .expect("call params")
    }

    fn meta() -> serde_json::Value {
        json!({
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
        })
    }

    /// `tools/list` is the tool core's catalog, and it honours the same
    /// conformance gate every other entry point does.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn list_tools_request_reflects_the_conformance_gate() {
        let _flag = crate::flag_guard();
        let h = handler();
        let ctx = context();
        let rt = runtime();

        std::env::remove_var("FLOWLENS_MCP_CONFORMANCE");
        let list = h
            .handle_list_tools_request(None, &ctx, Arc::clone(&rt))
            .await
            .expect("the product tools");
        assert_eq!(list.tools.len(), 8, "production list stays the 8 tools");
        assert_eq!(list.result_type, "complete");
        assert!(list.next_cursor.is_none());

        std::env::set_var("FLOWLENS_MCP_CONFORMANCE", "1");
        let list = h
            .handle_list_tools_request(None, &ctx, rt)
            .await
            .expect("the conformance catalog");
        // 8 product + 7 reference fixtures + 9 structural fixtures.
        assert_eq!(list.tools.len(), 8 + 7 + 9);
        std::env::remove_var("FLOWLENS_MCP_CONFORMANCE");
    }

    /// `tools/call` maps onto the tool core: a product tool answers with
    /// a structured result, an unknown name becomes an SDK tool error
    /// rather than a protocol error.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn call_tool_request_dispatches_and_reports_unknown_tools() {
        let _flag = crate::flag_guard();
        let h = handler();
        let ctx = context();
        let rt = runtime();
        std::env::remove_var("FLOWLENS_MCP_CONFORMANCE");

        let result = h
            .handle_call_tool_request(call_params("get_capture_status"), &ctx, Arc::clone(&rt))
            .await
            .expect("the tool answers");
        let value = serde_json::to_value(result).expect("serialize");
        assert_eq!(value["resultType"], "complete");
        assert!(value["structuredContent"]["capturing"].is_boolean());

        // The error path: no such tool, so the SDK's tool error carries it.
        assert!(h
            .handle_call_tool_request(call_params("no_such_tool"), &ctx, rt)
            .await
            .is_err());
    }

    /// The conformance progress fixture reports0/50/100 through the
    /// runtime with the request's token riding along.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn progress_reports_flow_through_the_sdk_runtime() {
        let _flag = crate::flag_guard();
        let h = handler();
        let ctx = RequestContext {
            progress_token: Some(rust_mcp_sdk::schema::ProgressToken::String("tok-1".into())),
            ..RequestContext::empty()
        };
        let rt = runtime();
        std::env::set_var("FLOWLENS_MCP_CONFORMANCE", "1");

        let result = h
            .handle_call_tool_request(call_params("test_tool_with_progress"), &ctx, rt)
            .await
            .expect("the fixture answers");
        let value = serde_json::to_value(result).expect("serialize");
        assert_eq!(value["structuredContent"]["notificationsSent"], true);

        std::env::remove_var("FLOWLENS_MCP_CONFORMANCE");
    }

    /// MRTR-aware dispatch (SEP-2322): a structural fixture answers
    /// `InputRequiredResult` directly, while a tool-level failure is
    /// downgraded into a result carrying `isError` instead of failing
    /// the protocol request.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn mrtr_dispatch_answers_fixtures_and_downgrades_tool_errors() {
        let _flag = crate::flag_guard();
        let h = handler();
        let ctx = context();
        let rt = runtime();
        std::env::set_var("FLOWLENS_MCP_CONFORMANCE", "1");

        let result = h
            .handle_call_tool_request_mrtr(
                call_params("test_input_required_result_elicitation"),
                &ctx,
                Arc::clone(&rt),
            )
            .await
            .expect("the fixture answers");
        let value = serde_json::to_value(result).expect("serialize");
        assert_eq!(value["resultType"], "input_required");
        assert!(value["requestState"].as_str().is_some());

        std::env::remove_var("FLOWLENS_MCP_CONFORMANCE");
        let result = h
            .handle_call_tool_request_mrtr(call_params("no_such_tool"), &ctx, rt)
            .await
            .expect("a tool error is still a result");
        let value = serde_json::to_value(result).expect("serialize");
        assert_eq!(value["isError"], true, "unknown tool surfaces as isError");
    }

    /// Every conformance catalog endpoint is answerable through the SDK
    /// handler while the flag is on (prompts, resources, templates,
    /// reads and completions all ride the same catalog).
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn conformance_catalog_handlers_answer_while_the_flag_is_on() {
        let _flag = crate::flag_guard();
        let h = handler();
        let ctx = context();
        let rt = runtime();
        std::env::set_var("FLOWLENS_MCP_CONFORMANCE", "1");

        let prompts = h
            .handle_list_prompts_request(None, &ctx, Arc::clone(&rt))
            .await
            .expect("prompts");
        assert!(prompts.prompts.len() >= 5);

        let prompt = h
            .handle_get_prompt_request(
                serde_json::from_value(json!({
                    "name": "test_simple_prompt",
                    "_meta": meta(),
                }))
                .expect("prompt params"),
                &ctx,
                Arc::clone(&rt),
            )
            .await
            .expect("prompt render");
        let value = serde_json::to_value(prompt).expect("serialize");
        assert_eq!(value["resultType"], "complete");

        let resources = h
            .handle_list_resources_request(None, &ctx, Arc::clone(&rt))
            .await
            .expect("resources");
        assert_eq!(resources.resources.len(), 2);

        let templates = h
            .handle_list_resource_templates_request(None, &ctx, Arc::clone(&rt))
            .await
            .expect("templates");
        assert_eq!(templates.resource_templates.len(), 1);

        let read = h
            .handle_read_resource_request(
                serde_json::from_value(json!({
                    "uri": "test://static-text",
                    "_meta": meta(),
                }))
                .expect("read params"),
                &ctx,
                Arc::clone(&rt),
            )
            .await
            .expect("resource read");
        let value = serde_json::to_value(read).expect("serialize");
        assert_eq!(value["contents"][0]["mimeType"], "text/plain");

        let completion = h
            .handle_complete_request(
                serde_json::from_value(json!({
                    "ref": { "type": "ref/prompt", "name": "test_prompt_with_arguments" },
                    "argument": { "name": "arg1", "value": "par" },
                    "_meta": meta(),
                }))
                .expect("complete params"),
                &ctx,
                rt,
            )
            .await
            .expect("completion");
        assert!(!completion.completion.values.is_empty());

        std::env::remove_var("FLOWLENS_MCP_CONFORMANCE");
    }

    /// Outside the suite the very same endpoints answer `method not
    /// found` (-32601), exactly like a server that never declared the
    /// capability must behave.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn conformance_catalog_handlers_are_hidden_without_the_flag() {
        let _flag = crate::flag_guard();
        let h = handler();
        let ctx = context();
        let rt = runtime();
        std::env::remove_var("FLOWLENS_MCP_CONFORMANCE");

        let code = |err: &RpcError| err.code;
        assert_eq!(
            code(
                &h.handle_list_prompts_request(None, &ctx, Arc::clone(&rt))
                    .await
                    .expect_err("prompts are gated")
            ),
            -32601
        );
        assert_eq!(
            code(
                &h.handle_get_prompt_request(
                    serde_json::from_value(json!({
                        "name": "test_simple_prompt",
                        "_meta": meta(),
                    }))
                    .expect("prompt params"),
                    &ctx,
                    Arc::clone(&rt)
                )
                .await
                .expect_err("prompt render is gated")
            ),
            -32601
        );
        assert_eq!(
            code(
                &h.handle_list_resources_request(None, &ctx, Arc::clone(&rt))
                    .await
                    .expect_err("resources are gated")
            ),
            -32601
        );
        assert_eq!(
            code(
                &h.handle_list_resource_templates_request(None, &ctx, Arc::clone(&rt))
                    .await
                    .expect_err("templates are gated")
            ),
            -32601
        );
        assert_eq!(
            code(
                &h.handle_read_resource_request(
                    serde_json::from_value(json!({
                        "uri": "test://static-text",
                        "_meta": meta(),
                    }))
                    .expect("read params"),
                    &ctx,
                    Arc::clone(&rt)
                )
                .await
                .expect_err("reads are gated")
            ),
            -32601
        );
        assert_eq!(
            code(
                &h.handle_complete_request(
                    serde_json::from_value(json!({
                        "ref": { "type": "ref/prompt", "name": "test_prompt_with_arguments" },
                        "argument": { "name": "arg1", "value": "par" },
                        "_meta": meta(),
                    }))
                    .expect("complete params"),
                    &ctx,
                    rt
                )
                .await
                .expect_err("completions are gated")
            ),
            -32601
        );
    }

    /// The conformance probe's requirement only exists while the flag is
    /// on (the fixtures themselves are gated), so production calls are
    /// never asked for a capability.
    #[test]
    fn capability_gate_only_bites_the_conformance_probe() {
        let _flag = crate::flag_guard();
        let h = handler();

        std::env::remove_var("FLOWLENS_MCP_CONFORMANCE");
        assert!(h
            .required_capabilities_for_tool_call("test_missing_capability")
            .is_empty());
        assert!(h
            .required_capabilities_for_tool_call("get_capture_status")
            .is_empty());

        std::env::set_var("FLOWLENS_MCP_CONFORMANCE", "1");
        let required = h.required_capabilities_for_tool_call("test_missing_capability");
        assert_eq!(required.len(), 1, "exactly one capability is demanded");
        assert_eq!(required[0].as_str(), "sampling");
        // A product tool never inherits the probe's requirement.
        assert!(h
            .required_capabilities_for_tool_call("get_capture_status")
            .is_empty());
        std::env::remove_var("FLOWLENS_MCP_CONFORMANCE");
    }

    /// `ToolOutput` -> `ServerResult`: content blocks survive, the
    /// structured payload rides as `structuredContent`, and tool-level
    /// errors become `isError` rather than protocol errors.
    #[test]
    fn tool_output_becomes_a_call_tool_result() {
        let result = FlowMcpHandler::into_result(ToolOutput::text(json!({ "a": 1 })));
        let value = serde_json::to_value(result).expect("serialize");
        assert_eq!(value["resultType"], "complete");
        assert_eq!(value["structuredContent"]["a"], 1);
        assert_eq!(value["content"][0]["type"], "text");
        assert!(value.get("isError").is_none(), "success carries no isError");

        let result = FlowMcpHandler::into_result(ToolOutput::error("boom"));
        let value = serde_json::to_value(result).expect("serialize");
        assert_eq!(value["isError"], true);
        assert_eq!(value["content"][0]["text"], "boom");
    }
}

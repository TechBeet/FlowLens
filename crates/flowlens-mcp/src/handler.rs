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
    use super::*;
    use flowlens_core::CaptureController;
    use serde_json::json;

    fn handler() -> FlowMcpHandler {
        let controller = CaptureController::new(flowlens_types::status::EngineKind::Mock);
        FlowMcpHandler::new(Arc::new(Mcp::new(
            controller.clone(),
            controller.rules(),
            flowlens_types::status::EngineKind::Mock,
        )))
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

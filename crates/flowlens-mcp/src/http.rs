//! Optional streamable-HTTP host (plan §9.3).
//!
//! The official conformance suite's server tests speak HTTP only, so
//! the service can open this endpoint (env `FLOWLENS_MCP_HTTP`, default
//! off) next to the named pipe. Both transports serve the same
//! [`Mcp`] core; nothing about the product's tool list differs.

use std::sync::Arc;

use rust_mcp_axum::{create_axum_server, AxumServer, AxumServerOptions};
use rust_mcp_sdk::schema::{
    Implementation, ServerCapabilities, ServerCapabilitiesPrompts, ServerCapabilitiesResources,
    ServerCapabilitiesTools,
};
use rust_mcp_sdk::{ServerDetails, ToMcpServerHandler};

use crate::handler::FlowMcpHandler;
use crate::tools::Mcp;

/// Build (do not start) the streamable-HTTP MCP server on `host:port`.
///
/// The caller spawns it: [`mcp_axum::AxumServer::start`] serves until
/// the process shuts down.
///
/// Capabilities follow the catalogs actually served: the conformance
/// fixtures (prompts, resources, completions) only exist behind
/// `FLOWLENS_MCP_CONFORMANCE`, so they are only advertised there — a
/// production server declares `tools` and nothing it cannot honor.
pub fn http_server(mcp: Arc<Mcp>, host: &str, port: u16) -> AxumServer {
    let conformance = Mcp::conformance_tools_enabled();
    let mut capabilities = ServerCapabilities {
        tools: Some(ServerCapabilitiesTools { list_changed: None }),
        ..Default::default()
    };
    if conformance {
        capabilities.prompts = Some(ServerCapabilitiesPrompts { list_changed: None });
        capabilities.resources = Some(ServerCapabilitiesResources {
            list_changed: None,
            subscribe: None,
        });
        capabilities.completions = Some(rust_mcp_sdk::schema::JsonObject(Default::default()));
    }
    let details = ServerDetails {
        server_info: Implementation {
            name: "flowlens".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            title: Some("FlowLens MCP Server".into()),
            description: Some("FlowLens capture tools over MCP".into()),
            icons: Vec::new(),
            website_url: None,
        },
        capabilities,
        instructions: None,
        meta: None,
    };
    create_axum_server(
        details,
        FlowMcpHandler::new(mcp).to_mcp_server_handler(),
        AxumServerOptions {
            host: host.to_string(),
            port,
            // Health probe for scripts/m6-conformance.ps1's readiness wait.
            health_endpoint: Some("/health".into()),
            ..Default::default()
        },
    )
}

/// Parse the `FLOWLENS_MCP_HTTP` value into a bind address:
/// `127.0.0.1:8080`, `8080` (loopback), or empty/`1` (loopback:8080).
pub fn parse_bind(value: &str) -> Result<(String, u16), String> {
    let value = value.trim();
    if value.is_empty() || value == "1" {
        return Ok(("127.0.0.1".into(), 8080));
    }
    if let Some((host, port)) = value.rsplit_once(':') {
        let port: u16 = port
            .parse()
            .map_err(|_| format!("FLOWLENS_MCP_HTTP: bad port in {value:?}"))?;
        if host.is_empty() {
            return Ok(("127.0.0.1".into(), port));
        }
        return Ok((host.trim_matches('"').to_string(), port));
    }
    let port: u16 = value
        .parse()
        .map_err(|_| format!("FLOWLENS_MCP_HTTP: expected [host:]port, got {value:?}"))?;
    Ok(("127.0.0.1".into(), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_values_parse() {
        assert_eq!(parse_bind("").unwrap(), ("127.0.0.1".into(), 8080));
        assert_eq!(parse_bind("1").unwrap(), ("127.0.0.1".into(), 8080));
        assert_eq!(parse_bind("8093").unwrap(), ("127.0.0.1".into(), 8093));
        assert_eq!(
            parse_bind("127.0.0.1:8093").unwrap(),
            ("127.0.0.1".into(), 8093)
        );
        assert_eq!(
            parse_bind("localhost:9000").unwrap(),
            ("localhost".into(), 9000)
        );
        assert!(parse_bind("nope").is_err());
        assert!(parse_bind("127.0.0.1:x").is_err());
        // An empty host still means loopback; a quoted host is a value the
        // shell handed us with its quotes intact.
        assert_eq!(parse_bind(":9000").unwrap(), ("127.0.0.1".into(), 9000));
        assert_eq!(
            parse_bind("\"db.internal\":7000").unwrap(),
            ("db.internal".into(), 7000)
        );
        // A port that does not fit u16 is an error, not a wrap-around.
        assert!(parse_bind("99999").is_err());
    }

    /// The server is built for exactly the capabilities it serves: the
    /// conformance fixtures only exist behind `FLOWLENS_MCP_CONFORMANCE`,
    /// so only then are they advertised — the health endpoint (m6's
    /// readiness probe) is wired in both modes.
    #[test]
    fn http_server_builds_both_capability_profiles() {
        let _flag = crate::flag_guard();

        let controller =
            flowlens_core::CaptureController::new(flowlens_types::status::EngineKind::Mock);
        let mcp = Arc::new(crate::tools::Mcp::new(
            controller.clone(),
            controller.rules(),
            flowlens_types::status::EngineKind::Mock,
        ));

        std::env::remove_var("FLOWLENS_MCP_CONFORMANCE");
        let product = http_server(Arc::clone(&mcp), "127.0.0.1", 8097);
        assert_eq!(product.options().host, "127.0.0.1");
        assert_eq!(product.options().port, 8097);
        assert_eq!(
            product.options().health_endpoint.as_deref(),
            Some("/health"),
            "scripts/m6-conformance.ps1 waits on this probe"
        );

        std::env::set_var("FLOWLENS_MCP_CONFORMANCE", "1");
        let conformance = http_server(mcp, "localhost", 8098);
        assert_eq!(conformance.options().port, 8098);
        assert_eq!(
            conformance.options().health_endpoint.as_deref(),
            Some("/health")
        );
        std::env::remove_var("FLOWLENS_MCP_CONFORMANCE");
    }
}

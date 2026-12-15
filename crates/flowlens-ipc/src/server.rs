//! JSON-RPC 2.0 server loop over any bidirectional byte stream, plus the
//! Windows named-pipe listener.

use crate::error::IpcError;
use crate::frame::{write_frame, FrameReader};
use flowlens_types::rpc::{RpcErrorBody, RpcErrorCode, RpcRequest, RpcResponse};
use serde_json::{json, Value};
use std::future::Future;
use tokio::io::{AsyncRead, AsyncWrite};

/// Service-side request handler. One instance is shared by all connections.
pub trait RpcHandler: Send + Sync + 'static {
    fn handle(
        &self,
        method: &str,
        params: Option<Value>,
    ) -> impl Future<Output = Result<Value, RpcErrorBody>> + Send;
}

/// Serve one connection until EOF. Parse failures are answered with `-32700`
/// and the loop continues; transport failures end the connection.
pub async fn serve_connection<S, H>(stream: S, handler: &H) -> Result<(), IpcError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    H: RpcHandler,
{
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = FrameReader::new(read_half);

    loop {
        let frame = match reader.read_frame().await {
            Ok(Some(v)) => v,
            Ok(None) => return Ok(()),
            Err(IpcError::BadFrame(msg)) => {
                let resp =
                    RpcResponse::err(None, RpcErrorBody::new(RpcErrorCode::PARSE_ERROR, msg));
                write_frame(
                    &mut write_half,
                    &serde_json::to_value(&resp).unwrap_or(Value::Null),
                )
                .await?;
                continue;
            }
            Err(e) => return Err(e),
        };

        let req: RpcRequest = match serde_json::from_value::<RpcRequest>(frame) {
            Ok(r) if r.jsonrpc == "2.0" => r,
            Ok(r) => {
                // Wrong protocol version: answer and drop the request.
                let resp = RpcResponse::err(
                    r.id,
                    RpcErrorBody::new(RpcErrorCode::INVALID_REQUEST, "jsonrpc must be \"2.0\""),
                );
                write_frame(
                    &mut write_half,
                    &serde_json::to_value(&resp).unwrap_or(Value::Null),
                )
                .await?;
                continue;
            }
            Err(e) => {
                let resp = RpcResponse::err(
                    None,
                    RpcErrorBody::new(
                        RpcErrorCode::INVALID_REQUEST,
                        format!("invalid request: {e}"),
                    ),
                );
                write_frame(
                    &mut write_half,
                    &serde_json::to_value(&resp).unwrap_or(Value::Null),
                )
                .await?;
                continue;
            }
        };

        // Notifications are executed but never answered.
        let id = req.id;
        let result = handler.handle(&req.method, req.params).await;
        if let Some(id) = id {
            let resp = match result {
                Ok(value) => RpcResponse::ok(id, value),
                Err(err) => RpcResponse::err(Some(id), err),
            };
            write_frame(
                &mut write_half,
                &serde_json::to_value(&resp).unwrap_or(Value::Null),
            )
            .await?;
        }
    }
}

/// Serve the named pipe until `shutdown` resolves. Each connection is handled
/// in its own task; a failing connection never takes the listener down.
#[cfg(windows)]
pub async fn serve_named_pipe<H, F>(
    pipe_name: &str,
    handler: H,
    shutdown: F,
) -> Result<(), IpcError>
where
    H: RpcHandler + Clone,
    F: Future<Output = ()>,
{
    use tokio::net::windows::named_pipe::ServerOptions;

    let mut server = ServerOptions::new()
        .first_pipe_instance(true)
        .create(pipe_name)
        .map_err(|e| IpcError::io(format!("create pipe {pipe_name}: {e}")))?;

    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => return Ok(()),
            connected = server.connect() => {
                if let Err(e) = connected {
                    // ERROR_PIPE_CONNECTED (client attached between create and
                    // connect) surfaces as an error but the instance is usable.
                    if e.kind() != std::io::ErrorKind::Other {
                        return Err(IpcError::io(format!("pipe connect: {e}")));
                    }
                }
                let instance = server;
                // Create the next instance before serving this one so a
                // concurrent client is not turned away.
                server = ServerOptions::new()
                    .create(pipe_name)
                    .map_err(|e| IpcError::io(format!("create pipe {pipe_name}: {e}")))?;

                let handler = handler.clone();
                tokio::spawn(async move {
                    if let Err(e) = serve_connection(instance, &handler).await {
                        tracing::debug!(error = %e, "client connection ended");
                    }
                });
            }
        }
    }
}

#[cfg(not(windows))]
pub async fn serve_named_pipe<H, F>(
    _pipe_name: &str,
    _handler: H,
    _shutdown: F,
) -> Result<(), IpcError>
where
    H: RpcHandler + Clone,
    F: Future<Output = ()>,
{
    Err(IpcError::Unsupported(
        "named pipes are Windows-only (D3: Windows-first)".into(),
    ))
}

/// In-memory echo handler used by tests and `--self-test` smoke runs.
#[derive(Debug, Clone, Copy, Default)]
pub struct EchoHandler;

impl RpcHandler for EchoHandler {
    async fn handle(&self, method: &str, params: Option<Value>) -> Result<Value, RpcErrorBody> {
        match method {
            flowlens_types::methods::PING => Ok(json!({"pong": true})),
            "echo" => Ok(params.unwrap_or(Value::Null)),
            other => Err(RpcErrorBody::method_not_found(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::write_frame;
    use crate::Client;
    use tokio::io::duplex;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn serves_requests_and_reports_unknown_methods() {
        let (server_side, client_side) = duplex(4096);
        let handler = EchoHandler;
        let srv = tokio::spawn(async move { serve_connection(server_side, &handler).await });

        let mut client = Client::new(client_side);
        let pong = client.call("ping", None).await.unwrap();
        assert_eq!(pong, json!({"pong": true}));

        let err = client.call("nope", None).await.unwrap_err();
        assert!(matches!(
            err,
            IpcError::Remote {
                code: RpcErrorCode(-32601),
                ..
            }
        ));

        let echoed = client.call("echo", Some(json!({"a": 1}))).await.unwrap();
        assert_eq!(echoed, json!({"a": 1}));
        drop(client);
        srv.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn parse_error_does_not_kill_connection() {
        let (server_side, mut client_side) = duplex(4096);
        let handler = EchoHandler;
        let srv = tokio::spawn(async move { serve_connection(server_side, &handler).await });

        client_side.write_all(b"{bad}\n").await.unwrap();
        let mut reader = FrameReader::new(client_side);
        let first = reader.read_frame().await.unwrap().unwrap();
        let resp: RpcResponse = serde_json::from_value(first).unwrap();
        assert_eq!(resp.error.unwrap().code, RpcErrorCode::PARSE_ERROR);

        // The connection is still alive.
        let mut w = reader.into_inner();
        write_frame(
            &mut w,
            &serde_json::to_value(RpcRequest::call(5, "ping", None)).unwrap(),
        )
        .await
        .unwrap();
        let mut reader = FrameReader::new(w);
        let next = reader.read_frame().await.unwrap().unwrap();
        let resp: RpcResponse = serde_json::from_value(next).unwrap();
        assert_eq!(resp.id, Some(5));
        assert_eq!(resp.result.unwrap(), json!({"pong": true}));

        drop(reader);
        srv.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn notification_gets_no_response() {
        let (server_side, client_side) = duplex(4096);
        let handler = EchoHandler;
        let srv = tokio::spawn(async move { serve_connection(server_side, &handler).await });

        let mut client = Client::new(client_side);
        client.notify("ping", None).await.unwrap();
        // A subsequent call must still work and be the first response.
        assert_eq!(
            client.call("ping", None).await.unwrap(),
            json!({"pong": true})
        );
        drop(client);
        srv.await.unwrap().unwrap();
    }
}

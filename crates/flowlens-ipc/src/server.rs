//! JSON-RPC 2.0 server loop over any bidirectional byte stream, plus the
//! Windows named-pipe listener.
//!
//! Connections are bidirectional (M1): clients that call a method for which
//! [`RpcHandler::wants_events`] returns true become subscribers, and the
//! server pushes notifications from the broadcast bus until the connection
//! closes.

use crate::error::IpcError;
use crate::frame::{write_frame, FrameReader};
use flowlens_types::rpc::{RpcErrorBody, RpcErrorCode, RpcRequest, RpcResponse};
use serde_json::{json, Value};
use std::future::Future;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::broadcast;

/// Service-side request handler. One instance is shared by all connections.
pub trait RpcHandler: Send + Sync + 'static {
    fn handle(
        &self,
        method: &str,
        params: Option<Value>,
    ) -> impl Future<Output = Result<Value, RpcErrorBody>> + Send;

    /// Whether a successful call to `method` subscribes this connection to
    /// pushed notifications. Default: never.
    fn wants_events(&self, _method: &str, _result: &Value) -> bool {
        false
    }
}

/// Optional notification stream: `None` makes the select arm never fire.
async fn next_event(rx: &mut Option<broadcast::Receiver<Value>>) -> Option<Value> {
    match rx {
        Some(r) => match r.recv().await {
            Ok(v) => Some(v),
            // Lagged: the subscriber missed events; the bus keeps going.
            Err(broadcast::error::RecvError::Lagged(n)) => {
                tracing::debug!(skipped = n, "subscriber lagged, events skipped");
                Some(json!({
                    "jsonrpc": "2.0",
                    "method": "events-lagged",
                    "params": {"skipped": n},
                }))
            }
            Err(broadcast::error::RecvError::Closed) => {
                // Bus closed: stop polling notifications for this connection.
                *rx = None;
                None
            }
        },
        None => std::future::pending().await,
    }
}

/// Serve one connection until EOF. Parse failures are answered with `-32700`
/// and the loop continues; transport failures end the connection.
///
/// `notifications` is the broadcast bus the service pushes events into; a
/// connection starts receiving them only after a call for which the handler
/// reports [`RpcHandler::wants_events`] == true (typically `subscribe`).
pub async fn serve_connection<S, H>(
    stream: S,
    handler: &H,
    notifications: Option<broadcast::Sender<Value>>,
) -> Result<(), IpcError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    H: RpcHandler,
{
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = FrameReader::new(read_half);
    let mut event_rx: Option<broadcast::Receiver<Value>> =
        notifications.as_ref().map(|tx| tx.subscribe());
    let mut subscribed = false;

    loop {
        let frame = tokio::select! {
            biased;
            read = reader.read_frame() => match read {
                Ok(Some(v)) => Some(v),
                Ok(None) => return Ok(()),
                Err(IpcError::BadFrame(msg)) => {
                    let resp = RpcResponse::err(
                        None,
                        RpcErrorBody::new(RpcErrorCode::PARSE_ERROR, msg),
                    );
                    write_frame(&mut write_half, &to_value(&resp)).await?;
                    None
                }
                Err(e) => return Err(e),
            },
            event = next_event(&mut event_rx) => {
                if let Some(ev) = event {
                    if subscribed {
                        write_frame(&mut write_half, &ev).await?;
                    }
                }
                None
            }
        };

        let Some(frame) = frame else {
            continue;
        };

        let req: RpcRequest = match serde_json::from_value::<RpcRequest>(frame) {
            Ok(r) if r.jsonrpc == "2.0" => r,
            Ok(r) => {
                let resp = RpcResponse::err(
                    r.id,
                    RpcErrorBody::new(RpcErrorCode::INVALID_REQUEST, "jsonrpc must be \"2.0\""),
                );
                write_frame(&mut write_half, &to_value(&resp)).await?;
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
                write_frame(&mut write_half, &to_value(&resp)).await?;
                continue;
            }
        };

        // Notifications are executed but never answered.
        let id = req.id;
        let result = handler.handle(&req.method, req.params).await;
        if let Some(id) = id {
            let resp = match result {
                Ok(value) => {
                    if handler.wants_events(&req.method, &value) {
                        subscribed = true;
                    }
                    RpcResponse::ok(id, value)
                }
                Err(err) => RpcResponse::err(Some(id), err),
            };
            write_frame(&mut write_half, &to_value(&resp)).await?;
        }
    }
}

fn to_value<T: serde::Serialize>(v: &T) -> Value {
    serde_json::to_value(v).unwrap_or(Value::Null)
}

/// Serve the named pipe until `shutdown` resolves. Each connection is handled
/// in its own task; a failing connection never takes the listener down.
///
/// The pipe is created with an explicit DACL (see [`crate::pipe_acl`]) so
/// unelevated clients can talk to a LocalSystem service.
#[cfg(windows)]
pub async fn serve_named_pipe<H, F>(
    pipe_name: &str,
    handler: H,
    notifications: broadcast::Sender<Value>,
    shutdown: F,
) -> Result<(), IpcError>
where
    H: RpcHandler + Clone,
    F: Future<Output = ()>,
{
    use tokio::net::windows::named_pipe::ServerOptions;

    let mut security = crate::pipe_acl::PipeSecurity::new()
        .map_err(|e| IpcError::io(format!("build pipe security descriptor: {e}")))?;

    let mut server = unsafe {
        ServerOptions::new()
            .first_pipe_instance(true)
            .create_with_security_attributes_raw(pipe_name, security.attributes_ptr())
    }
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
                // concurrent client is not turned away. The same descriptor is
                // reused; the kernel copies it into each new instance.
                server = unsafe {
                    ServerOptions::new()
                        .create_with_security_attributes_raw(pipe_name, security.attributes_ptr())
                }
                .map_err(|e| IpcError::io(format!("create pipe {pipe_name}: {e}")))?;

                let handler = handler.clone();
                let notifications = notifications.clone();
                tokio::spawn(async move {
                    if let Err(e) = serve_connection(instance, &handler, Some(notifications)).await {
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
    _notifications: broadcast::Sender<Value>,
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
            "subscribe" => Ok(json!({"subscribed": true})),
            other => Err(RpcErrorBody::method_not_found(other)),
        }
    }

    fn wants_events(&self, method: &str, result: &Value) -> bool {
        method == "subscribe" && result.get("subscribed") == Some(&json!(true))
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
        let srv = tokio::spawn(async move { serve_connection(server_side, &handler, None).await });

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
        let srv = tokio::spawn(async move { serve_connection(server_side, &handler, None).await });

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
        let srv = tokio::spawn(async move { serve_connection(server_side, &handler, None).await });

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

    #[tokio::test]
    async fn subscribed_client_receives_pushed_notifications() {
        let (server_side, client_side) = duplex(8192);
        let (tx, _) = broadcast::channel::<Value>(16);
        let handler = EchoHandler;
        let srv = tokio::spawn({
            let tx = tx.clone();
            async move { serve_connection(server_side, &handler, Some(tx)).await }
        });

        let mut client = Client::new(client_side);
        // Round-trip first so the connection is fully set up and the server
        // loop is parked in select (it subscribes to the bus on entry).
        assert_eq!(
            client.call("ping", None).await.unwrap(),
            json!({"pong": true})
        );

        // Before subscribe: events are consumed but never forwarded.
        tx.send(json!({"jsonrpc": "2.0", "method": "traffic-event", "params": {"n": 0}}))
            .unwrap();
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(200),
                client.read_incoming()
            )
            .await
            .is_err(),
            "an event leaked to a client that had not subscribed yet"
        );

        let sub = client.call("subscribe", None).await.unwrap();
        assert_eq!(sub, json!({"subscribed": true}));

        tx.send(json!({"jsonrpc": "2.0", "method": "traffic-event", "params": {"n": 1}}))
            .unwrap();
        let ev = client.read_incoming().await.unwrap().unwrap();
        match ev {
            crate::client::Incoming::Notification { method, params } => {
                assert_eq!(method, "traffic-event");
                assert_eq!(params.unwrap()["n"], json!(1));
            }
            other => panic!("expected notification, got {other:?}"),
        }
        // Request/response still works interleaved with pushes.
        assert_eq!(
            client.call("ping", None).await.unwrap(),
            json!({"pong": true})
        );
        drop(client);
        srv.await.unwrap().unwrap();
    }
}

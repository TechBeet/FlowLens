//! JSON-RPC 2.0 client over any bidirectional byte stream, plus the Windows
//! named-pipe connector.

use crate::error::IpcError;
use crate::frame::{write_frame, FrameReader};
use flowlens_types::rpc::{RpcErrorBody, RpcRequest, RpcResponse};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite, ReadHalf, WriteHalf};

/// Anything the server can send on an open connection.
#[derive(Debug, Clone, PartialEq)]
pub enum Incoming {
    Response(RpcResponse),
    /// Server push (e.g. `traffic-event`).
    Notification {
        method: String,
        params: Option<Value>,
    },
}

/// Client connection. Request ids are sequential per client.
pub struct Client<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    reader: FrameReader<ReadHalf<S>>,
    writer: WriteHalf<S>,
    next_id: u64,
    /// Notifications that arrived while a [`Client::call`] was waiting for
    /// its response. Kept in order and returned by the next
    /// [`Client::read_incoming`] — a streaming subscriber must never lose
    /// events just because it issued a request at the wrong moment.
    pending: std::collections::VecDeque<Incoming>,
}

impl<S> Client<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    pub fn new(stream: S) -> Self {
        let (read_half, write_half) = tokio::io::split(stream);
        Self {
            reader: FrameReader::new(read_half),
            writer: write_half,
            next_id: 1,
            pending: std::collections::VecDeque::new(),
        }
    }

    /// Pull one message off the wire (no pending-queue consultation).
    async fn read_wire(&mut self) -> Result<Option<Incoming>, IpcError> {
        let Some(frame) = self.reader.read_frame().await? else {
            return Ok(None);
        };
        if let Some(method) = frame.get("method").and_then(Value::as_str) {
            return Ok(Some(Incoming::Notification {
                method: method.to_string(),
                params: frame.get("params").cloned(),
            }));
        }
        let resp: RpcResponse = serde_json::from_value(frame)
            .map_err(|e| IpcError::Protocol(format!("invalid response: {e}")))?;
        Ok(Some(Incoming::Response(resp)))
    }

    /// Read the next server message. `Ok(None)` = connection closed.
    ///
    /// Notifications buffered during an earlier [`Client::call`] are
    /// returned first, in arrival order.
    pub async fn read_incoming(&mut self) -> Result<Option<Incoming>, IpcError> {
        if let Some(item) = self.pending.pop_front() {
            return Ok(Some(item));
        }
        self.read_wire().await
    }

    /// Send a request and wait for its response. Remote errors come back as
    /// [`IpcError::Remote`]; notifications that arrive while waiting are
    /// buffered (not dropped) for the next [`Client::read_incoming`].
    pub async fn call(&mut self, method: &str, params: Option<Value>) -> Result<Value, IpcError> {
        let id = self.next_id;
        self.next_id += 1;

        let req = RpcRequest::call(id, method, params);
        let value = serde_json::to_value(&req)
            .map_err(|e| IpcError::Protocol(format!("serialize request: {e}")))?;
        write_frame(&mut self.writer, &value).await?;

        loop {
            match self.read_wire().await? {
                Some(Incoming::Response(resp)) => {
                    if resp.id != Some(id) {
                        // Strictly sequential client: any other id is a
                        // protocol violation from the server.
                        return Err(IpcError::Protocol(format!(
                            "response id {:?} does not match request id {id}",
                            resp.id
                        )));
                    }
                    if let Some(err) = resp.error {
                        return Err(IpcError::from_rpc(&err));
                    }
                    return Ok(resp.result.unwrap_or(Value::Null));
                }
                Some(notification @ Incoming::Notification { .. }) => {
                    self.pending.push_back(notification);
                }
                None => {
                    return Err(IpcError::Protocol(
                        "connection closed before response".into(),
                    ))
                }
            }
        }
    }

    /// Send a notification (no response expected).
    pub async fn notify(&mut self, method: &str, params: Option<Value>) -> Result<(), IpcError> {
        let req = RpcRequest::notification(method, params);
        let value = serde_json::to_value(&req)
            .map_err(|e| IpcError::Protocol(format!("serialize notification: {e}")))?;
        write_frame(&mut self.writer, &value).await
    }

    /// Wrap a remote error body into [`IpcError::Remote`] (used by callers that
    /// build their own envelopes).
    pub fn remote_error(body: &RpcErrorBody) -> IpcError {
        IpcError::from_rpc(body)
    }
}

/// Connect to the service named pipe.
#[cfg(windows)]
pub fn connect(
    pipe_name: &str,
) -> Result<Client<tokio::net::windows::named_pipe::NamedPipeClient>, IpcError> {
    use tokio::net::windows::named_pipe::ClientOptions;

    let pipe = ClientOptions::new()
        .open(pipe_name)
        .map_err(|e| IpcError::io(format!("open {pipe_name}: {e}")))?;
    Ok(Client::new(pipe))
}

/// Connect to the service control socket (unix domain socket on
/// non-Windows hosts).
#[cfg(not(windows))]
pub fn connect(pipe_name: &str) -> Result<Client<tokio::net::UnixStream>, IpcError> {
    let path = crate::socket_path(pipe_name);
    let stream = std::os::unix::net::UnixStream::connect(&path)
        .map_err(|e| IpcError::io(format!("connect {path}: {e}")))?;
    stream
        .set_nonblocking(true)
        .map_err(|e| IpcError::io(format!("set_nonblocking {path}: {e}")))?;
    let stream = tokio::net::UnixStream::from_std(stream)
        .map_err(|e| IpcError::io(format!("adopt {path}: {e}")))?;
    Ok(Client::new(stream))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::{serve_connection, EchoHandler};
    use tokio::io::duplex;

    #[tokio::test]
    async fn sequential_calls_increment_ids() {
        let (server_side, client_side) = duplex(4096);
        let handler = EchoHandler;
        let srv = tokio::spawn(async move { serve_connection(server_side, &handler, None).await });
        let mut client = Client::new(client_side);
        for _ in 0..5 {
            assert_eq!(
                client.call("ping", None).await.unwrap(),
                serde_json::json!({"pong": true})
            );
        }
        assert_eq!(client.next_id, 6);
        drop(client);
        srv.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn closed_connection_reports_protocol_error() {
        // Server end dropped: the client must report a closed connection
        // rather than hang or panic.
        let (server_side, client_side) = duplex(4096);
        drop(server_side);
        let mut client = Client::new(client_side);
        assert!(matches!(
            client.call("ping", None).await,
            Err(IpcError::Protocol(_)) | Err(IpcError::Io(_))
        ));
    }

    #[tokio::test]
    async fn notifications_arriving_during_a_call_are_buffered_in_order() {
        // A fake server that answers "subscribe" with two events pushed
        // BEFORE the response — the client must not lose or reorder them.
        let (server_side, client_side) = duplex(4096);
        let srv = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let (r, mut w) = tokio::io::split(server_side);
            let mut reader = FrameReader::new(r);
            while let Some(frame) = reader.read_frame().await.unwrap() {
                let id = frame["id"].as_u64().unwrap_or(0);
                let method = frame["method"].as_str().unwrap_or_default();
                for n in 0..2 {
                    let ev = serde_json::json!({
                        "jsonrpc": "2.0",
                        "method": "traffic-event",
                        "params": {"n": n},
                    });
                    w.write_all(format!("{}\n", serde_json::to_string(&ev).unwrap()).as_bytes())
                        .await
                        .unwrap();
                }
                let resp = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {"subscribed": method == "subscribe"},
                });
                w.write_all(format!("{}\n", serde_json::to_string(&resp).unwrap()).as_bytes())
                    .await
                    .unwrap();
            }
        });

        let mut client = Client::new(client_side);
        let sub = client.call("subscribe", None).await.unwrap();
        assert_eq!(sub["subscribed"], serde_json::json!(true));

        // Both events buffered during the call come back first, in order.
        match client.read_incoming().await.unwrap().unwrap() {
            Incoming::Notification { method, params } => {
                assert_eq!(method, "traffic-event");
                assert_eq!(params.unwrap()["n"], serde_json::json!(0));
            }
            other => panic!("expected notification 0, got {other:?}"),
        }
        match client.read_incoming().await.unwrap().unwrap() {
            Incoming::Notification { params, .. } => {
                assert_eq!(params.unwrap()["n"], serde_json::json!(1));
            }
            other => panic!("expected notification 1, got {other:?}"),
        }
        // And the queue stays empty afterwards.
        assert!(
            client.pending.is_empty(),
            "pending queue should be empty, still has {} item(s)",
            client.pending.len()
        );
        drop(client);
        srv.await.unwrap();
    }
}

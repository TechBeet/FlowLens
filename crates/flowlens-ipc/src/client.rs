//! JSON-RPC 2.0 client over any bidirectional byte stream, plus the Windows
//! named-pipe connector.

use crate::error::IpcError;
use crate::frame::{write_frame, FrameReader};
use flowlens_types::rpc::{RpcErrorBody, RpcRequest, RpcResponse};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite, ReadHalf, WriteHalf};

/// Client connection. Request ids are sequential per client.
pub struct Client<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    reader: FrameReader<ReadHalf<S>>,
    writer: WriteHalf<S>,
    next_id: u64,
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
        }
    }

    /// Send a request and wait for its response. Remote errors come back as
    /// [`IpcError::Remote`].
    pub async fn call(&mut self, method: &str, params: Option<Value>) -> Result<Value, IpcError> {
        let id = self.next_id;
        self.next_id += 1;

        let req = RpcRequest::call(id, method, params);
        let value = serde_json::to_value(&req)
            .map_err(|e| IpcError::Protocol(format!("serialize request: {e}")))?;
        write_frame(&mut self.writer, &value).await?;

        loop {
            let frame = match self.reader.read_frame().await? {
                Some(v) => v,
                None => {
                    return Err(IpcError::Protocol(
                        "connection closed before response".into(),
                    ))
                }
            };
            let resp: RpcResponse = serde_json::from_value(frame)
                .map_err(|e| IpcError::Protocol(format!("invalid response: {e}")))?;
            // Skip notifications/other ids (future: event push).
            if resp.id != Some(id) {
                continue;
            }
            if let Some(err) = resp.error {
                return Err(IpcError::from_rpc(&err));
            }
            return Ok(resp.result.unwrap_or(Value::Null));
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

/// Non-Windows stub (D3: crates compile everywhere, transport is Windows-only).
#[cfg(not(windows))]
pub fn connect(pipe_name: &str) -> Result<Client<tokio::io::DuplexStream>, IpcError> {
    Err(IpcError::Unsupported(format!(
        "named pipe {pipe_name} is Windows-only (D3: Windows-first)"
    )))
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
        let srv = tokio::spawn(async move { serve_connection(server_side, &handler).await });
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
}

# MCP protocol

FlowLens exposes one tool host (`flowlens_mcp::Mcp`) over two
transports — the named-pipe envelope (default) and the opt-in HTTP
endpoint — so the desktop UI, the CLI and MCP clients all answer from
the same rules/transactions view.

## Methods

Defined once in `flowlens_types::methods` (wire names are a contract;
the CLI/UI round-trip tests pin them):

| Group | Methods |
|---|---|
| Lifecycle | `ping`, `get_status`, `shutdown` |
| Capture | `capture_start`, `capture_stop`, `capture_pause`, `capture_resume`, `replay_start` |
| Observation | `get_stats`, `subscribe` (event `traffic-event`), `list_sessions`, `get_session_detail`, `blob_read` |
| Rules | `rules_list`, `rules_add`, `rules_update`, `rules_remove` |

`get_status` reports the **resolved** backend (`mock`/`windivert`/`wfp`)
plus `running` and the ABI version the service speaks.

## Envelope

Requests/responses follow the JSON-RPC-shaped envelope implemented by
`flowlens-ipc` (request id, `method`, `params`; errors carry a code and
a message). Event delivery uses the `subscribe` method followed by
`traffic-event` notifications on the same connection.

## MCP bridge

`flowlens-mcp-bridge` adapts the same tool host to MCP client transports
so an MCP-capable assistant drives exactly the methods above — no
parallel implementation, no drift.

# User interface

The desktop UI (Tauri + Svelte 5) is the live view of the capture
service. It is built around three columns:

```
+---------------+---------------------------+-----------------------+
| sidebar       | traffic table (14 cols)   | structure tree        |
| - capture     |  sortable, virtualized    | (domain aggregation)  |
| - stats       |  filter bar on top        +-----------------------+
| - HAR         |                           | detail panel          |
| - filters     |                           | request | response    |
+---------------+---------------------------+-----------------------+
| status bar: connection state, mode, rows shown                    |
+-------------------------------------------------------------------+
```

## Traffic table

Every row is one captured event (`packet`, `connection`, `http`,
`closed`, `tls`, `ws`, `sse`) rendered as **14 independent columns**
(HTTP-Debugger-style), all derived from the event model — no synthetic
"blob" text:

| Column | Meaning | Source |
|---|---|---|
| `#` | row number in the current (sorted/filtered) view | view position |
| `偏移` (offset) | seconds since capture start, 3 decimals | `meta.timestamp_micros` |
| `耗时` (duration) | transaction time in ms | `duration_micros` |
| `方法` (method) | HTTP method | `method` |
| `版本` (version) | `HTTP/1.1` / `HTTP/2` / `gRPC` | `protocol` |
| `URL` | `scheme://host:port/path` (`https` when the host was seen in a TLS handshake) | `host` + `path` + TLS SNI view |
| `状态` (status) | status code, colored by class (2xx green … 5xx red) | `status` |
| `类型` (type) | content type (`text/html; charset=utf-8`), or the event kind for non-HTTP rows | `content_type` |
| `大小` (size) | bytes moved (request + response), adaptive B/KB/MB/GB | `request_bytes` + `response_bytes` |
| `速度` (speed) | bytes ÷ duration, e.g. `456.987 KB/s` | derived |
| `应用程序` (app) | owning process name (hover shows the full exe path) | `meta.process` |
| `域名` (domain) | host / SNI | `host` / `sni` |
| `IP 地址` | server address of the event's session | `connection.server` via `session_id` |
| `用户` (user) | SID RID tail of the process owner, e.g. `21306` | `meta.process.user_sid` |

Clicking a header sorts **asc → desc → capture order**; missing values
always sink to the bottom and equal keys keep a stable capture order, so
the default view (and the fps probe reference) never churns. The table is
virtualized: only the visible window plus a small overscan is mounted,
which keeps the **50k-row frame gate (P5 ≥ 50 fps)** green — measured
~156 fps with all 14 columns.

## Filter bar

- **kind chips** — toggle `packet` / `connection` / `http` / `closed` /
  `tls` / `ws` / `sse`;
- **facet dropdowns** — 应用 (process), 域名 (host/SNI), 类型 (content
  type), 状态 (status), 方法 (method); the option lists are derived from
  the rows currently in the store, so they never offer empty choices;
- **free text** — case-insensitive substring match over session, kind,
  endpoints, HTTP fields and packet hex previews.

An identity filter (everything visible) returns the same array
reference, so no re-render churn happens while you type nothing.

## Structure tree

The top of the right column aggregates every observed name (HTTP hosts,
TLS SNI, connection server IPs) into `name · count · bytes`, largest
first. Clicking a row toggles the domain facet in the filter bar —
clicking it again clears it.

## Detail panel

Selecting a row opens the detail panel below the structure tree:

- **header line** — method, URL, status, protocol, duration, process,
  session, plus `replay` / `mock` badges (a row answered locally by an
  AutoResponder rule);
- **request | response panes side by side**, each with tabs:
  - `头部` (headers) — the full observed header pairs;
  - `内容` (content) — the body, with **text / hex / JSON tree** views
    and paging for large `*_ref` bodies (`blob_read`);
  - `原始` (raw) — the reconstructed raw head as it went over the wire
    (HTTP/2 shows its `:method` / `:path` / `:authority` pseudo-headers);
  - `URL参数` (query) — decoded query parameters of the request path
    (request pane only);
- non-HTTP rows show their own metadata (endpoints, TLS handshake facts,
  close reason, byte counters).

## HAR round trip

`export` writes every HTTP transaction in the table as a HAR 1.2
document; `import` parses a HAR back into ingestable rows (both paths are
covered by the store round-trip tests).

## Seeing decrypted HTTPS

The capture path itself never decrypts: without the local CA installed,
HTTPS rows only show as `connection` / `tls` (SNI) events. Install the
CA (see [Installation](install.md) and [Troubleshooting](troubleshooting.md)),
run a MITM-configured capture, and the full 14-column detail above
appears for decrypted hosts. The end-to-end proof for this flow is the
`scripts/m6-p6-smoke.ps1` smoke: it installs the CA into the real
`Current User\Root` store, decrypts a live `https://` request through the
local proxy (the client trusts the *installed* store CA — no `--cacert`),
then replays the decrypted transaction into the UI and asserts every
column cell.

## Headless probes

The UI doubles as its own test harness: `FLOWLENS_PROBE=replay|fps|
stress` makes `flowlens-ui` run a scripted scenario, write a JSON report
to `FLOWLENS_PROBE_OUT` and exit (`FLOWLENS_PROBE_EXIT=1`). The `m2`
smoke uses the replay probe for end-to-end row assertions and the fps
probe for the frame gate; `m6-p6-smoke.ps1` asserts the column model
through the same channel.

# HTTP Debugger Pro — MCP 架构逆向工程

> 目标：逆向 `HTTPDebuggerUI.exe`（32 位 x86，IDA 加载于 `http://127.0.0.1:13337/mcp`），提取 MCP 服务器架构、抓包/解密机制与数据模型，用于指导 FlowLens 实现。
>
> 证据全部来自 IDA 静态分析（函数地址均为镜像基址 `0x400000` 下的 VA）。本文档为**持久化记录**，避免逆向成果丢失。

---

## 0. 关键结论速览

| 维度 | 结论 | 证据 |
|------|------|------|
| MCP 传输 | **命名管道** `\\.\pipe\HttpDebuggerMcp`（非 TCP），另有一个 `\\.\pipe\HttpDebuggerMcp` 副本（`0xad3a2c`）与 `HttpDebuggerMcpRequest` 内部消息名（`0xad6170`） | `0xad3490` 字符串 |
| 桥接 | `HTTPDebuggerMcp.exe`（`0xad39f0`）作为 **stdio 桥接**（`MCP 启用` + `McpServerEnabled` 注册表键 `0xad34d0`） | `0xad39f0` 字符串 + `sub_4AB430`/`sub_4ABAC0`/`sub_4AD090` |
| MCP 方法 | 协商：`initialize`、`notifications/initialized`；运营：`ping`、`tools/list`、`tools/call`、`server/discover`；其余 → `-32601 Method not found: <m>` | `sub_49AFC0` / `sub_49ADE0` / `0xae5514` |
| 协议版本 | **3 个支持**：`2026-07-28`、`2025-11-25`、`2025-06-18`（`sub_4984D0` 校验）；客户端 `_meta` 缺 `protocolVersion` 则 `-32600 Unsupported protocol version` | `0xad3358`/`0xad331c`/`0xad3328` |
| 工具数量 | **8 个**，MCP 工具名为小写下划线：`get_capture_status`, `list_transactions`, `get_transaction`, `export_as_curl`, `search_transactions`, `list_endpoints`, `get_session_stats`, `diagnose_capture`（注册时的**展示 title** 为 Title Case） | `sub_4AE390` 字符串 `0xad2bb0..0xad2c74` |
| UI↔Engine | **5 个全局命名管道** + 1 互斥体 | `sub_4167A0` / `0x4167f0..0x4168f8` |
| 驱动/证书/服务 API | **UI 二进制完全不导入**（`DeviceIoControl`/`NtLoadDriver`/`CertOpenStore`/`CreateService` 等均 absent） | `imports` 查询 |
| 抓包实现位置 | 在**独立 Engine/驱动**侧，UI 仅消费 IPC；`HTTPDebuggerMcp.exe` 桥接 stdio ↔ pipe | 上述 absent + IPC 管道 |
| 类名线索 | `CMcpUiService`（vftable `0xae60dc`）、`McpPipeRequestSink`（`0xae60f0`）、`McpToolHandler`（`0xae60fc`） | `sub_4ACF50` ctor + RTTI 表 |
| 工具分发 | 真正的工具名分派在 `sub_4AE390`（McpToolHandler 的 vtable 槽 `+4`），**不是** `sub_494D40` 内嵌 | `sub_4AE390` 反编译 |

> **修正说明**：原版本 §0/§1.5/§2 把工具名写作 `capture_status`/`session_statistics` 并暗示注册调用为 `sub_494D40 → loc_494AF0`，均与二进制不符。已按 `sub_4AE390` 的 8 个 `sub_412930` 比较重写。原版本还遗漏了：MCP 协商层（initialize / notifications/initialized）、桥接层（HTTPDebuggerMcp.exe + McpServerEnabled + 3 条 TmMcp* 错误文案）、客户端侧 `_meta` 构建（`sub_48C8E0`）、`_meta` 协议版本校验（`sub_498D93`/`sub_498F73`）、错误文案全库（`0xae5190..0xae558c`）、诊断 9 条 hint 全文（`0xae5608..0xae5bfc`）。以下各节已补齐。

---

## 1. MCP 协议层

### 1.1 传输：命名管道

```
\\.\pipe\HttpDebuggerMcp        ; 0xad3490 / 0xad3a2c  aPipeHttpdebugg
```

单实例互斥体（UI 侧）：

```
Local\HttpDebuggerSingleInstance   ; 0xad34ac
```

**完整调用链**（此前缺失，靠 `E8 rel32` 全段扫描找到，IDA 原先未反汇编该区间）：

```
0x49D8B0  worker/队列消费者（EnterCriticalSection → 取 payload，sub_4ACF50 构造对象）
   └─ 0x49D939  call sub_49B320      ; 会话管线（notifications/initialized、method 校验）
        └─ 0x49BCE8  call sub_49ADA0 ; 传输选择器
             ├─ *a6==1 → sub_49ADE0  ; server/discover | tools/list | tools/call
             └─ 否则   → sub_49AFC0  ; ping | initialize | tools/list | tools/call
                  └─ tools/call → sub_49A3A0 → vtable+4 → sub_4AE390（按工具名分派）
```

`sub_4ACF50` 构造 `CMcpUiService` 对象时把同一对象同时挂上三个 vftable：
- `+0x00` = `CMcpUiService::vftable`（`0xae60dc`）
- `+0x00` = `McpToolHandler::vftable`（`0xae60fc`）
- `+0x04` = `McpPipeRequestSink::vftable`（`0xae60f0`）

即 `sub_49A3A0` 里的 `v42[1]` 是同一个对象，通过 `McpToolHandler` vtable 槽 `+4` 进入 `sub_4AE390`。

### 1.2 路由器 `sub_49ADE0` / `sub_49AFC0`

`sub_49ADE0`（旧协议/未协商时的 `server/discover` 入口）：

```c
if (method == "server/discover") { *a7 = 1; sub_4996C0(a2, a3, a6); }  // 0x49ae47
else if (method == "tools/list")  { sub_499BA0(a2, a3); }               // 0x49aea0
else if (method == "tools/call")  { sub_49A3A0(this, a2, a3, a5, a6); } // 0x49aed5
else { sub_498B50(a2, a3, -32601, "Method not found: <m>", ...); }
```

`sub_49AFC0`（协商后会话路由，方法比较见 `0x49afc0` 起）：

```c
if (method == "ping") { sub_498940(a2, a3, emptyObject, a6); }  // 回 envelope
else if (method == "initialize") {
    if (sub_499380(a5, params, &error)) { sub_499970(a2, a3, a5, a6); }
    else { sub_498B50(a2, a3, -32602, error, ...); }
}
else if (!*a6) { sub_498B50(a2, a3, -32600, "protocol negotiation must complete before operations"); }
else if (method == "tools/list")  { sub_499BA0(this, ..., a2, a3, a6); }
else if (method == "tools/call")  { sub_49A3A0(this, a2, a3, a5, a6); }
else { sub_498B50(a2, a3, -32601, "Method not found: <m>", ...); }
```

- `notifications/initialized` 在 `sub_49B320` 的 `0x49ba84` 处理，且要求 **不带 `id`**（`notifications/initialized must not carry an id`，`0xae558c`）。
- `-32600` = Invalid Request；`-32601` = Method not found；`-32602` = Invalid params。
- `sub_412930` = 字符串相等比较。

### 1.3 tools/call 处理器 `sub_49A3A0`

关键流程（反编译于 `0x49A3A0`，长度 11462 字符）：

```c
// 1) 解析 params.name（必须是 4=string）
v6 = sub_41F0C0(&v42, &"name");
if (v7[8] != 4) -> ...
if (!sub_495F50(*v44, name)) -> "Unknown tool: <name>"       // 0x49a4e0

// 2) 校验 arguments 必须是对象 (JSON 类型 7)
if (sub_41EA50("arguments") && *(BYTE*)(sub_41E8A0("arguments")+8) != 7)
    -> sub_498B50(..., -32602, "tools/call arguments must be an object");

// 3) 查注册表并校验输入 schema
sub_497930(*v44, v57, arguments);
if (!ok) {
    if (*(DWORD*)v43 == 3) sub_498B50(a2, a3, -32602, msg, ...);  // 旧协议：JSON-RPC error
    else                   sub_49A1A0(a2, a3, v43, msg);           // 新协议：result + isError:true
}
if (!v15[1]) -> sub_498B50(..., -32603, "no tool handler is attached");

// 4) 通过 McpToolHandler vtable +4 调用真正 handler
(*(void (__thiscall **)(...))(*(_DWORD *)v44[1] + 4))(v44[1], v45, v57, v56, v50);

// 5) 成功 → sub_49A1A0 封装
content[0] = { type:"text", text: <structuredResult 的 JSON 文本> };
structuredContent = structuredResult;
isError = false;
```

- `v44[1]` = 同一 `CMcpUiService` 对象的 `McpToolHandler` 接口；vtable `+4` → `sub_4AE390`。
- `sub_4AE390`（`0x4ae390`，长度 7473 字符）按工具名顺序比较 8 个名字并分派至实际函数：
  - `get_capture_status` (`0xad2c58`) → `dword_BA0DC0 == 0 ? ... : sub_4950E0` (`0x4ae4ba`)
  - `list_transactions` (`0xad2c6c`) → `loc_4AD300` (`0x4ae6ba`)
  - `get_transaction` (`0xad2c38`) → `sub_4ADC20` (`0x4ae6f1`)
  - `export_as_curl` (`0xad2c48`) → `loc_4ADEC0` (`0x4ae6f1` 之后，`0x4ae728`)
  - `search_transactions` (`0xad2c14`) → `loc_4ADEC0`（见 `0x4ae706`）
  - `list_endpoints` (`0xad2c28`) → `loc_5393C0`/`sub_4ACD60` (`0x4ae73d`)
  - `get_session_stats` (`0xad2bd0`) → `sub_49FF60` (`0x4ae7f8`)
  - `diagnose_capture` (`0xad2bbc`) → `loc_5394F0` + `loc_4A69E0` (`0x4ae8b7`)
  - 已注册但未实现 → `"tool '<name>' is registered but not implemented"`（`0xae60b4`）
- 工具名字符串地址：`0xad2bbc` diagnose_capture, `0xad2bd0` get_session_stats, `0xad2c14` search_transactions, `0xad2c28` list_endpoints, `0xad2c38` get_transaction, `0xad2c48` export_as_curl, `0xad2c58` get_capture_status, `0xad2c6c` list_transactions。
- 展示 title 字符串："Capture Status" `0xae3c44`、"List Transactions" `0xae4128`、"Get Transaction" `0xae4934`、"Export As cURL" `0xae4b18`、"Search Transactions" `0xae4dd8`、"List Endpoints" `0xae4fc0`、"Session Statistics" `0xae50f8`、"Diagnose Capture" `0xae5170`。
- `sub_49A1A0` = 成功响应封装（含 `content`/`type`/`isError`/`structuredContent`）；`sub_498B50` = JSON-RPC 错误响应封装。

### 1.4 注册表查找 `sub_497930`

```c
v3 = sub_495F50(a1);                 // 线性查找工具（152 字节/项）
if (!v3) -> "unknown tool '<name>'";
if (*(BYTE*)(v3 + 128) == 7) -> "tool '<name>' has no usable input schema";
```

- `sub_495F50`：按名线性搜索注册表，返回条目指针。
- 条目大小 **152 字节**（`0x98`），偏移 `+128` 存 schema 类型标记（`7` = object）。

### 1.5 工具注册 `sub_494D40` 与 `loc_494AF0`

> **修正**：`sub_494D40` 不再用于工具名到 handler 的派发。`sub_494D40` 仅在启动时**注册** 8 个工具，调用 `loc_494AF0(name, description, inputSchema, outputSchema)` 把条目写入 152 字节注册表项。真正的「工具名 → 实现」分派发生在运行时 `sub_4AE390`（见 §1.3），它通过比较 8 个工具名字符串选择实际处理函数。原版本把「schema 构建器」与「运行时 handler」混为一谈，已修正。

`sub_494D40` 注册时传入 4 元组：

```c
loc_494AF0(<name>,   <description>,                       <inputSchema>,  <outputSchema>)
```

- 工具名字符串是 **snake_case**（`0xad2bbc..0xad2c6c`），展示 title 是 Title Case（`0xae3c44..0xae5170`）。
- 空输入 schema 统一为 `{"type":"object","additionalProperties":false}`（46 字节，`0xad2be4`）。
- `sub_491B60 / sub_491D90 / ...` 是各工具的 **input schema 构建器**（构造 JSON 值）。
- `&dword_BA0C80 / BA0C98 / BA0CB0 / BA0CC8` 是 .data/.bss 中的 schema 全局槽（静态镜像为 0，运行时填充）。
- `loc_494AF0` 负责把 (name, desc, schema, outputSchema) 写入 152 字节注册表条目。
- 注册表条目结构：`+128` 为 input schema 类型标记（`7` = object，对应 `sub_497930` 的校验）；handler 字段位于条目内由 `sub_4AE390` 静态选择（不是运行时查找）。

> 注：`sub_491B60` 等命名与「schema 构建器」对应；真正**运行时取值**由 `sub_4AE390`（通过 `v44[1]` vtable `+4` 进入）按工具名内部分派，UI 侧不直接读驱动。

---

## 2. 8 个工具完整契约（可直接写入 FlowLens）

下表为 `sub_4AE390` 分派的 8 个工具，按字段逐条保留，供 FlowLens MCP server 精确复刻。

| 工具名（MCP `name`） | 展示 title | 输入 | 核心输出 |
|------------------------|-----------|------|----------|
| `get_capture_status` | Capture Status | `{}` | `capturing`, `transactionCount`, `clientTransactionCount`, `serverTransactionCount`（诊断扩展见 §2.9：`driverStatus`, `sslCertificateInstalled`, `undecryptedHosts`, `filterRuleCount`, `filteredRequestCount`, `findings[]`） |
| `list_transactions` | List Transactions | `{filter, skip, limit}` | `total`, `returned`, `skip`, `transactions[{id, clientId, serverId, method, host, path, scheme, status, version, application, user, ip, isClient, hasHttpError, hasConnectionError, outcome, isModified, isWebsocket, isSse, isGrpc, requestContentType, responseContentType, requestBodySize, responseBodySize, durationMs}]` |
| `get_transaction` | Get Transaction | `{id, side?, byteOffset?, maxBytes?, toFile?}` | `request`, `response`, `body{...}`, `webSocketClose{fromClient,reason,code}` |
| `export_as_curl` | Export As cURL | `{id}` | `command`, `requestBodySize`, `bodyOmitted` |
| `search_transactions` | Search Transactions | `{query, cursor?, caseSensitive?, limit?}` | `matches[{id, field, offset, preview}]`, `returned`, `scannedBytes`, `scannedCount`, `complete`, `cursor` |
| `list_endpoints` | List Endpoints | `{}` | `total`, `endpoints[{host, method, pathTemplate, count, httpErrorCount, connectionErrorCount, requestBytes, responseBytes, averageDurationMs}]` |
| `get_session_stats` | Session Statistics | `{}` | `transactionCount`, `clientTransactionCount`, `serverTransactionCount`, `httpErrorCount`, `connectionErrorCount`, `websocketCount`, `sseCount`, `grpcCount`, `hostCount`, `requestBytes`, `responseBytes`, `averageDurationMs`, `hosts`, `methods`, `statusClasses` |
| `diagnose_capture` | Diagnose Capture | `{}` | `capturing`, `driverStatus`, `sslCertificateInstalled`, `transactionCount`, `filterRuleCount`, `filteredRequestCount`, `filterRuleHits[{name,hits}]`, `undecryptedHosts[{application,host,confirmed}]`, `findings[{severity,code,message,hint}]` |

> 字段拼写以 §8.11/§8.13/§8.14 的完整 schema 提取为准；本表仅列顶层与关键嵌套字段，避免与 §8 重复。

### 2.1 Get Capture Status（`sub_491B60` 构建，运行时 `sub_4950E0`）

顶层输出 4 字段：`capturing`, `transactionCount`, `clientTransactionCount`, `serverTransactionCount`。
诊断扩展字段（与 `diagnose_capture` 共享）见 §2.9 / §8.9：
`driverStatus`, `sslCertificateInstalled`, `undecryptedHosts`, `filterRuleCount`, `filteredRequestCount`, `findings[]`。

- `capturing` — 布尔，是否正在抓包
- `transactionCount` — 整数，会话总事务数
- `clientTransactionCount` — 整数，客户端侧计数
- `serverTransactionCount` — 整数，服务器侧计数

### 2.2 List Transactions（`sub_491D90` → `loc_4AD300`）

输入 `filter`：

- `host` / `application` / `urlContains` — 子串匹配，**忽略大小写**
- `method` / `status` — 整值匹配
- `isClient` — 布尔过滤（新增，原版本遗漏）

分页：`skip`（位置偏移）、**注意：中间删除行会移动页边界**，`limit`。

输出（26 字段，详见 §8.11）：

- `total` — 过滤后总数（非当前网格视图数，而是读整个会话）
- `returned`, `skip`, `transactions[]`
- `transactions[]` 每项字段：`isClient, clientId, serverId, method, host, path, scheme, status, version, application, user, ip, hasHttpError, hasConnectionError, outcome, isModified, isWebsocket, isSse, isGrpc, requestContentType, responseContentType, requestBodySize, responseBodySize, durationMs`

语义注释（来自工具描述 `sub_494D40`）：

- `durationMs` = 第一字节请求发出 → 最后字节响应到达；WebSocket/SSE 为连接**生命周期**（不含 TLS 握手/连接建立）。
- `outcome` ∈ {`complete`, `short_body`, `no_response`, `stream_closed`}。
- `hasHttpError` = HTTP 4xx/5xx；`hasConnectionError` = 连接失败；**两者正交**。
- 网格行号作为 `id` 可能误指向另一事务（二套 ID 计数器，`clientId` 与 `serverId` 各自独立，同一数字在两边可共存）。
- 字段拼写为 `isWebsocket`（小写 s）、`isSse`、`isGrpc`（见 §8.12）。

### 2.3 Get Transaction（`sub_492A10` → `sub_4ADC20`）

输入：`id`（必填），`side?` ∈ {`request`,`response`}（选哪一侧 body），`byteOffset?`（分片起点），`maxBytes?`（分片上限），`toFile?`（写临时文件，关闭 UI 后失效）。

输出：

- `id`, `request`, `response`, `body`, `webSocketClose`
- `body` 子对象 16 字段（详见 §8.13）：
  `side, total, complete, decodeFailed, byteOffset, returned, truncated, bodySource, textEncoding, encodingSource, declaredCharsetUnusable, textLossy, isText, payloadBase64, content, path`
- `request` / `response` 子对象（`sub_491FF0`）：
  `name, value, minimum, lineNumber, reason, header, headers[], headerWarnings, headerWarningsTruncated`
- `webSocketClose{fromClient, reason, code}`

> 文本内容总是可打印：不可渲染字符显示为 `\uXXXX`，空 `content` 即真空。
> WebSocket/gRPC 帧边界与 opcode 已丢失，body 为应用层数据拼接；控制帧（ping/pong/close）不计入 body 尺寸。
> `bodySource` ∈ {`wire`, `reconstructed`}（SSE 响应为 reconstructed，从事件重建，丢弃重试/注释/已保留事件）。
> `encodingSource` ∈ {`declared`, `assumed`}；`payloadBase64=true` 时 `content` 为 base64 且四个文本字段缺失。

### 2.4 Export As cURL（`sub_492D30` → `loc_4ADEC0`）

输入：`id`。

输出：`command`, `requestBodySize`, `bodyOmitted`。

行为（工具描述）：

- 非字节对齐重放：丢弃 `Content-Length`、`Host`；缺失 method 变 GET；含控制字节的 body 丢弃并置 `bodyOmitted=true`。
- 保留换行，命令可跨行；引号为普通双引号；shell 安全由调用方负责。
- 命令内嵌 ` --data-binary ` 分段（`0xad368c`），并按 `responseBody`/`responseHeader`/`requestBody`/`requestHeader`/`other` 归类（`0xad36b8..0xad3704`）。

### 2.5 Search Transactions（`sub_492F60` → `loc_4ADEC0`）

输入：`query`，`cursor?`（上次返回的最后一个事务 id），`caseSensitive?`（仅折叠 ASCII），`limit?`。

输出：`matches[]`, `returned`, `scannedBytes`, `scannedCount`, `complete`, `cursor`。
- `matches[]` 每项：`{id, field, offset, preview}`。

- 匹配 URL、headers、**decoded 文本 body**（非 UTF-8 body 也能正确匹配）。
- 非文本 body 不搜索，但字节计入 `scannedBytes`。
- 一次调用 bounded work；`complete=false` 时传回 `cursor` 继续。
- 每事务每字段最多一条匹配，`offset` 为该字段内首处，`preview` 为命中片段预览。

### 2.6 List Endpoints（`sub_493490` → `loc_5393C0`/`sub_4ACD60`）

输入：`{}`。

输出：`total`, `endpoints[]`。
- `endpoints[]` 每项：`{host, method, pathTemplate, count, httpErrorCount, connectionErrorCount, requestBytes, responseBytes, averageDurationMs}`。

- 按 host、method、path template 分组，**最常用优先**。
- WebSocket/SSE 事务贡献连接生命周期（与普通请求延迟不可比），组内无标识说明哪类；`websocketCount` / `sseCount` 在 `get_session_stats` 中区分。

### 2.7 Get Session Stats（`sub_493A80` → `sub_49FF60`）

输入：`{}`。

输出：`transactionCount, clientTransactionCount, serverTransactionCount, httpErrorCount, connectionErrorCount, websocketCount, sseCount, grpcCount, hostCount, requestBytes, responseBytes, averageDurationMs, hosts, methods, statusClasses`。

- `averageDurationMs` 混合普通请求与流式事务；`websocketCount` / `sseCount` 说明流式占比。

### 2.8 Diagnose Capture（`sub_494170` → `loc_5394F0` + `loc_4A69E0`）

输入：`{}`。

输出：`capturing, driverStatus, sslCertificateInstalled, transactionCount, filterRuleCount, filteredRequestCount, filterRuleHits[{name,hits}], undecryptedHosts[{application,host,confirmed}], findings[{severity,code,message,hint}]`。

- 用于解释「无流量」或「HTTPS 未解密」的原因，每条 findings 带 hint。
- 相关字符串：`driver_status_unknown`（`0xae5734`）、`driver_down`（`0xae56a0`）、`capture_paused`（`0xae57b8`）、`ssl_certificate_missing`（`0xae587c`）、`filter_rules_dropped`（`0xae5924`）、`tls_passthrough`（`0xae5a04`）、`tls_passthrough_unavailable`（`0xae5ac4`）、`session_empty`（`0xae5b74`）、`healthy`（`0xae5bfc`）。
- `sub_4A6870` 构建单条 `{severity, code, message, hint}` 诊断项。

### 2.9 诊断 hint 文案（`0xae5608..0xae5bfc`，完整 9 条）

| 地址 | code | hint（原文） |
|------|------|-------------|
| `0xae5608` | `driver_down`（前置） | `Restart HTTP Debugger; the service registers and starts the driver on startup.` |
| `0xae5658` | `driver_down` | `The capture driver is not running, so no traffic can be intercepted.` |
| `0xae56b0` | `driver_status_unknown` | `The service answers the status query shortly after startup; ask again in a moment.` |
| `0xae5704` | `driver_status_unknown` | `The driver status has not been reported yet.` |
| `0xae574c` | `capture_paused` | `Press Start in the toolbar to resume capturing.` |
| `0xae5830` | `ssl_certificate_missing` | `The HTTPS certificate is not installed, so HTTPS traffic is not decrypted.` |
| `0xae58d0` | `filter_rules_dropped` | `filterRuleHits lists the rules that dropped them, with the number of hits for each.` |
| `0xae5990` | `tls_passthrough` | `undecryptedHosts names the application and the host for each; a client with its own CA store is the usual reason.` |
| `0xae5a18` | `tls_passthrough_unavailable` | `undecryptedHosts is empty because nothing looks for them, not because every connection was decrypted.` |
| `0xae5b84` | `session_empty` | `Use list_transactions to look at what was captured.` |

> 完整 message 文案：
> - `driver_down`: `The capture driver is not running, so no traffic can be intercepted.`
> - `driver_status_unknown`: `The driver status has not been reported yet.`
> - `capture_paused`: `Capture is paused, so new requests are not being recorded.`
> - `ssl_certificate_missing`: `The HTTPS certificate is not installed, so HTTPS traffic is not decrypted.`
> - `filter_rules_dropped`: `<n> request(s) were removed by filter rules in this session.`
> - `tls_passthrough`: `<n> host(s) was not decrypted and is missing from this session.` / `HTTPS traffic to <host> ...`
> - `tls_passthrough_unavailable`: `Undecrypted HTTPS connections are not being detected in this build.`
> - `session_empty`: `Capture is running but the session is empty.`
> - `healthy`: `Capture is running, the driver is up and the session holds traffic.`

---

## 3. UI ↔ Engine IPC 架构（`sub_4167A0`）

### 3.1 全局命名对象

| 名称 | 类型 | 用途 |
|------|------|------|
| `Global\HttpDebuggerUiStarted` | 互斥体（mutex） | 单实例锁 |
| `Global\HttpDebuggerIpcSettings` | 命名管道 | 设置同步 |
| `Global\HttpDebuggerIpcEngineCommand` | 命名管道 | Engine 命令（start/stop/clear） |
| `Global\HttpDebuggerIpcHttpNotification` | 命名管道 | HTTP 通知（新事务、状态变化） |
| `Global\HttpDebuggerIpcConnectionInfo` | 命名管道 | 连接信息 |
| `Global\HttpDebuggerIpcHttpTransaction` | 命名管道 | 事务数据批量传输（核心流量管道） |

地址：`0x4167f0`（UiStarted）、`0x416812`（Settings）、`0x41685d`（EngineCommand）、`0x4168ad`（HttpNotification）、`0x4168f8`（ConnectionInfo）。

### 3.2 `sub_4167A0` 初始化逻辑

```c
int __thiscall sub_4167A0(char *lpParameter)
{
    // 创建/打开 5 个命名管道（sub_417A90 可能为 CreateNamedPipe/ConnectNamedPipe 包装）
    // 并启动消息处理线程
}
```

- `sub_418080`：清理缓冲区/队列。
- Engine 侧进程名线索：`HttpEngine`（`0x46a44a`、`0x470e85`）。

### 3.3 共享内存

- `CreateFileMappingA`：`0x9a309b`
- `MapViewOfFile`：`0x9a30b4`
- `UnmapViewOfFile`：`0x4180a8`、`0x418142`、`0x9a3583`

> 用途推断：大包（事务体 > 阈值）走共享内存，小包走命名管道。

---

## 4. 抓包 / 解密 / 服务实现位置（关键架构结论）

### 4.1 UI 二进制导入表确认

对 `HTTPDebuggerUI.exe` 的 `imports` 查询结果：

| API 关键字 | 结果 |
|-----------|------|
| `DeviceIoControl` | **absent** |
| `NtLoadDriver` | **absent** |
| `OpenSCManager` / `CreateService` / `StartService` | **absent** |
| `CertOpenStore` / `CertAddEncodedCertificate` / `CertDeleteCertificate` | **absent** |
| `CryptAcquireContext` / `CryptImportKey` / `PFXImportCertStore` | **absent** |
| `CryptDecrypt` / `CryptEncrypt` / `CryptGenKey` | **absent** |
| `WSAIoctl` / `WSAIoctlSocket` | **absent** |
| `IOCTL` | **absent** |

**结论**：UI 进程不直接与内核驱动、证书存储或服务控制管理器交互。抓包引擎、SSL 解密、证书安装均在**独立进程/驱动**中，UI 通过上述 5 个命名管道消费结果。

### 4.2 Engine 进程线索

- 字符串 `HttpEngine`：`0x46a44a`、`0x470e85`
- `sub_4696E0`：Engine 通信/初始化逻辑，引用 `HTTPDebuggerPro`、`RulesProfiles`、`Main` 等配置键。
- `sub_470E60`：Engine 相关初始化。
- `GrpcService`：`0x40f00c`（可能为内部服务名）。

### 4.3 证书路径

- `\Cert\SSL\`：`0x46fcfe`（证书目录）
- `.pem`：`0x4888f4`
- `sslCertificateInstalled`：`0x4944a2` / `0x4944b5`

> 证书实际安装/生成逻辑在 Engine/驱动侧；UI 仅报告状态。

### 4.4 无内核过滤特征

- 无 `WFP` / `NDIS` / `TDI` / `LSP` 字符串。
- 推断：用户态 socket hook 或 LSP，非内核过滤驱动（或驱动在独立 .sys 中）。

---

## 5. 关键函数地址索引

| 地址 | 名称 | 功能 |
|------|------|------|
| `0x49D8B0` | `sub_49D8B0` | 队列消费者（EnterCriticalSection → 取 payload） |
| `0x49B320` | `sub_49B320` | 会话管线（notifications/initialized、method 校验） |
| `0x49ADA0` | `sub_49ADA0` | 传输选择器（`sub_49ADE0`/`sub_49AFC0`） |
| `0x49ADE0` | `sub_49ADE0` | MCP 路由器（server/discover / tools/list / tools/call） |
| `0x49AFC0` | `sub_49AFC0` | 协商后会话路由（ping / initialize / tools/list / tools/call） |
| `0x4996C0` | `sub_4996C0` | server/discover 响应（supportedVersions / capabilities / instructions） |
| `0x499380` | `sub_499380` | initialize 参数校验（protocolVersion / capabilities / clientInfo） |
| `0x499970` | `sub_499970` | initialize 响应（protocolVersion / capabilities / serverInfo / instructions） |
| `0x499BA0` | `sub_499BA0` | tools/list 响应 |
| `0x498D93` | `sub_498D93` | 客户端 `_meta` 协议版本校验（旧协议） |
| `0x498F73` | `sub_498F73` | 客户端 `_meta` 协议版本校验（新协议，回写 id） |
| `0x498940` | `sub_498940` | ping 响应封装（jsonrpc/id/result/resultType/_meta/serverInfo） |
| `0x48C8E0` | `sub_48C8E0` | 客户端侧 `_meta` 构建（protocolVersion / clientInfo / clientCapabilities） |
| `0x4AE390` | `sub_4AE390` | **McpToolHandler vtable +4**：按 8 个工具名分派到实际实现 |
| `0x49A3A0` | `sub_49A3A0` | tools/call 处理器（解析 name/arguments、调 handler） |
| `0x497930` | `sub_497930` | 工具注册表查找 + schema 校验 |
| `0x495F50` | `sub_495F50` | 注册表线性查找（152 字节/项） |
| `0x494D40` | `sub_494D40` | 工具注册表初始化（8 个工具，注册时填充） |
| `0x494AF0` | `loc_494AF0` | 工具注册函数（写入 152 字节条目） |
| `0x491B60` | `sub_491B60` | Capture Status schema 构建器 |
| `0x491D90` | `sub_491D90` | List Transactions schema 构建器 |
| `0x492A10` | `sub_492A10` | Get Transaction schema 构建器 |
| `0x492D30` | `sub_492D30` | Export As cURL schema 构建器 |
| `0x492F60` | `sub_492F60` | Search Transactions schema 构建器 |
| `0x493490` | `sub_493490` | List Endpoints schema 构建器 |
| `0x493A80` | `sub_493A80` | Session Statistics schema 构建器 |
| `0x494170` | `sub_494170` | Diagnose Capture schema 构建器 |
| `0x4A6870` | `sub_4A6870` | 单条诊断项 `{severity, code, message, hint}` 构建器 |
| `0x4ACF50` | `sub_4ACF50` | `CMcpUiService` 构造（挂 3 个 vftable） |
| `0x4AB430` | `sub_4AB430` | MCP 桥接：读取 `McpServerEnabled` |
| `0x4ABAC0` | `sub_4ABAC0` | MCP 桥接：写入 `McpServerEnabled` |
| `0x4AD090` | `sub_4AD090` | MCP 桥接：启动/停止 `HTTPDebuggerMcp.exe` |
| `0x48AE33` | `sub_48AE33` | 读取 `HTTPDEBUGGER_MCP_TEST_ENDPOINT` 环境变量 |
| `0x4167A0` | `sub_4167A0` | IPC 初始化（5 管道 + 互斥体） |
| `0x4696E0` | `sub_4696E0` | Engine 通信/初始化 |
| `0x470E60` | `sub_470E60` | Engine 相关初始化 |
| `0x498B50` | `sub_498B50` | JSON-RPC 错误响应封装 |
| `0x49A1A0` | `sub_49A1A0` | 成功响应封装（content/type/isError/structuredContent） |
| `0x412930` | `sub_412930` | 字符串相等比较 |
| `0x41E730` | `sub_41E730` | JSON 属性设置辅助 |
| `0x41DC50` | `sub_41DC50` | JSON 对象/数组辅助 |
| `0x41DB90` | `sub_41DB90` | JSON 析构辅助 |
| `0x41F0C0` | `sub_41F0C0` | JSON 字段查找辅助 |
| `0x41E8A0` | `sub_41E8A0` | JSON 字段访问辅助 |
| `0x41EA50` | `sub_41EA50` | JSON 字段存在性检查 |
| `0x41DEA0` | `sub_41DEA0` | JSON 值提取辅助 |

---

## 6. FlowLens 开发指导（基于逆向证据）

### 6.1 立即可用的契约

1. **MCP 工具定义** → `flowlens/mcp/tools.ts` 完全对标第 2 节 8 个工具（`get_capture_status`, `list_transactions`, `get_transaction`, `export_as_curl`, `search_transactions`, `list_endpoints`, `get_session_stats`, `diagnose_capture`）。
2. **协议协商** → 实现 `initialize` / `notifications/initialized` / `ping` / `tools/list` / `tools/call` / `server/discover`；支持协议版本 `2026-07-28`、`2025-11-25`、`2025-06-18`；客户端 `_meta` 必须带 `io.modelcontextprotocol/protocolVersion`。
3. **双 ID 设计** → `Transaction` 同时存 `clientId` + `serverId`，UI 显示两列。
4. **双错误标志** → `hasHttpError` + `hasConnectionError` 独立字段。
5. **Body 编码元数据** → 完整保留 `encodingSource` / `declaredCharsetUnusable` / `textLossy` / `bodySource`。
6. **WebSocket/SSE 语义** → `isWebsocket` / `isSse` / `isGrpc`、`webSocketClose`、`durationMs` = 连接生命周期。
7. **只读模式** → CLI 默认只读，`--allow-write` 才开放控制命令。
8. **Diagnose 诊断项** → `doctor` 命令输出 `{severity, code, message, hint}` 结构，文案见 §2.9。
9. **错误文案** → 完整文案库见 §10；不要自创，直接对标 `0xae5190..0xae558c`。

### 6.2 架构决策

| 决策 | 证据来源 | 实现方向 |
|------|----------|----------|
| Daemon 进程 | Engine 独立进程 + 命名管道 | FlowLens daemon 单独进程，Unix socket / Windows named pipe |
| 共享内存传大包 | `CreateFileMapping` + `MapViewOfFile` | 事务体 > 64KB 用共享内存，小包走管道 |
| 实时通知流 | `HttpDebuggerIpcHttpNotification` 管道 | SSE / WebSocket 推送到 UI |
| 内核驱动可选 | diagnose 检查 `driverStatus` | 优先用户态（eBPF/AF_XDP/WinDivert），驱动作增强 |
| 单实例锁 | `Global\HttpDebuggerUiStarted` mutex | 启动时 flock/命名管道锁 |
| MCP 桥接 | `HTTPDebuggerMcp.exe` + `McpServerEnabled` | stdio↔pipe 桥接，配置 Claude Code / Codex |
| 协议双风味 | `_meta` 校验 + 错误分流 | 新协议用 `result+isError`，旧协议用 JSON-RPC error |

### 6.3 下一步验证（可选）

- 反编译 `sub_4696E0` Engine 通信 → Engine 协议细节。
- 动态抓包 `CreateNamedPipe` / `DeviceIoControl` → 确认驱动 IOCTL（需 Engine/驱动二进制）。
- 分析 `sub_490B90`（property builder）→ 完整 schema 结构。

---

## 7. 逆向方法论备注

- 工具：IDA Pro 通过 MCP（`http://127.0.0.1:13337/mcp`）暴露 `decompile` / `disasm` / `search_text` / `py_eval` 等。
- 二进制：32 位 x86，STL（map/set/string），自定义 JSON 库。
- 命名：`sub_XXXXXX` 为 IDA 自动命名；`loc_XXXXXX` 为局部标签。
- 数据：`.data`/`.bss` 中 schema 全局槽（`dword_BA0C80` 等）静态镜像为 0，运行时填充。
- 局限：UI 二进制不含驱动/证书/服务 API，相关逻辑需分析 Engine/驱动二进制（不在本次范围）。

---

## 8. 补充反编译证据（本次会话采集）

> 以下为逆向过程中直接采集的反编译/反汇编片段，作为上文结论的一手证据。
> **修正**：原版本说「IDA MCP 现已断开（ECONNREFUSED）」已过期——本次会话仍通过 `http://127.0.0.1:13337/mcp` 调用 `py_eval`/`decompile` 完成取证。

### 8.1 Schema 构建辅助 `sub_490CD0`

构建 `{"properties": {...}, "additionalProperties": ...}` 骨架：

```c
void *__thiscall sub_490CD0(void *this)
{
    sub_490AB0(v7);                 // 建 properties 对象
    v2 = operator new(8u);          // 内部 map 节点
    *v2 = sub_41F730();             // 初始化 JSON 值
    sub_41E730("properties", v3);   // 写 "properties"
    sub_41DC50(v8);
    sub_41E730("additionalProperties", v5);
    sub_41DC50(v8);
    return this;
}
```

### 8.2 工具派发 `sub_497930`（注册表查找 + schema 校验）

```c
v3 = sub_495F50(a1);                       // 按名线性查找（152B/项）
if (!v3)        -> "unknown tool '<name>'";
if (*(BYTE*)(v3+128)==7) -> "tool '<name>' has no usable input schema";
```

### 8.3 tools/call 主流程 `sub_49A3A0`（关键行）

```c
sub_41F0C0(&v40, &"name");                         // 取 params.name
if (!sub_495F50(v54)) -> "Unknown tool: <name>";
if (sub_41EA50("arguments") && *(sub_41E8A0("arguments")+8)!=7)
    -> sub_498B50(...,-32602,"tools/call arguments must be an object");
if (!loc_497930(*v42, v54, v13, v56)) { ... }      // 查表
if (!v14[1]) -> sub_498B50(...,-32603,"no tool handler is attached");
(*(void (__thiscall **)(...))(*(DWORD*)v42[1]+4))(v42[1], v43, v54, v53, v47); // 真正 handler
if (v44[24]) { sub_49A1A0(a2,a3,v17,v44); ... }    // 成功封装
```

### 8.4 工具注册 `loc_494AF0` 反汇编（片段）

```asm
494af0  push ebp
494af1  mov ebp, esp
494af7  mov eax, ___security_cookie
494b1e  mov [ebp-10Ch], edx        ; arg3 = schema
494b24  mov esi, ecx              ; this
494b26  mov edi, [ebp+0Ch]        ; arg2 = description
494b2b  mov eax, [ebp+10h]        ; arg4 = handler
494b2e  mov ebx, [ebp+8]          ; arg1 = name
...
494b55  loc_494B55: mov al,[ecx]; inc ecx; test al,al; jnz  ; strlen(name)
494b63  call loc_413550           ; 构造 std::string name
494b86  loc_494B86: ...           ; strlen(description)
494b94  call loc_413550           ; 构造 std::string description
```

说明 `loc_494AF0(name, description, schema, handler)` 将 4 元组写入 152 字节注册表条目。

### 8.5 Engine 通信/初始化 `sub_4696E0`（片段）

```c
result = sub_425FA0("HTTPDebuggerPro");          // 读配置根键
if (result) {
    sub_467650();
    if (sub_425FA0("RulesProfiles")) { ... loc_469AF0 ... }
    else {
        if (a3 && !loc_469950(a2)) goto LABEL_4;
        loc_413550(Block, "Main", 4);            // 默认 profile "Main"
        loc_467E80(v9, Block);
        // 依次初始化各引擎组件：
        loc_46AEE0 / loc_46BB00 / loc_46C620 / loc_46D140 /
        loc_46D9A0 / loc_46E6D0 / sub_470E60 / loc_46F1E0 /
        loc_468640 / loc_468100
        loc_467AD0(this, v9);
    }
}
```

### 8.6 `sub_4875C0` 判定（非证书逻辑）

`sub_4875C0` 实为 STL `map/set` 的红黑树再平衡（`map/set<T> too long` 保护、`_invalid_parameter_noinfo_noreturn`），**不是**证书处理。证书相关仅见字符串 `\Cert\SSL\`（`0x46fcfe`）、`.pem`（`0x4888f4`），实际操作在 Engine/驱动侧。

### 8.7 导入表缺失证明（UI 二进制）

对 `HTTPDebuggerUI.exe` 的 `imports` 全量查询，以下关键字均 **absent**：
`DeviceIoControl`、`NtLoadDriver`、`OpenSCManager`、`CreateService`、`StartService`、
`CertOpenStore`、`CertAddEncodedCertificate*`、`CertDeleteCertificate*`、
`CryptAcquireContext`、`CryptImportKey`、`PFXImportCertStore`、`PFXExportCertStore`、
`CryptDecrypt`、`CryptEncrypt`、`CryptGenKey`、`WSAIoctl`。

→ UI 进程**不直接**访问驱动/证书存储/SCM；抓包与解密在独立 Engine/驱动。

### 8.8 全部工具描述原文（`sub_494D40` 内嵌，供 FlowLens 文案复刻）

- **Capture Status**：`Reports whether HTTP Debugger is currently capturing and how many transactions the session holds.`
- **List Transactions**：`Lists captured transactions with their metadata and body sizes. Filters are optional and ignore case; host, application and urlContains match a substring, method and status match the whole value. total counts what passed the filter. Paginate with skip and limit. Use the returned id with get_transaction; a row number read off the application's grid is a valid id for a different transaction and resolves silently to the wrong one. Reads the whole session rather than the current grid view, so a quick filter typed in the application does not change what comes back. Pagination is by position, so rows deleted between two calls can shift page boundaries. Use the reported body sizes to decide how to read a body before asking for it. durationMs runs from the first byte of the request going out to the last byte of the response arriving, so connecting and the TLS handshake are not in it; for a WebSocket or SSE transaction that span is the lifetime of the connection. outcome is always present and says what became of the exchange: complete, short_body when the response delivered less than it declared, no_response when nothing usable came back, and stream_closed when a WebSocket ended with its transport, which is not a fault.`
- **Get Transaction**：`Returns one transaction with its headers and a slice of the chosen body side. byteOffset is where the returned slice starts, so while truncated is true ask for the next slice at byteOffset + returned. Set toFile to write the whole body to a temporary file and get its path instead; that file lives until HTTP Debugger is closed. Text content is always printable: a character that would render as nothing appears as a literal \uXXXX sequence, so an empty content field is really empty. returned counts raw body bytes, not characters. A body decoded as text reports how: textEncoding, encodingSource declared when the server announced a charset and assumed when it was inferred, declaredCharsetUnusable when the announced encoding could not be applied, and textLossy. A declared charset wins over sniffing, so a misdeclared body arrives as mojibake and encodingSource identifies that case. When isText is false the body is not text: payloadBase64 is true, content is base64, and the four text fields are absent because nothing was decoded. bodySource is wire normally and reconstructed for a Server-Sent Events response, which is rebuilt from parsed events, so retry fields, comments and events dropped by retention are not in it. complete is false while a body is still arriving, and also when the exchange ended without delivering all of it; outcome tells those two apart. decodeFailed true means no decoder took the body: it is the raw bytes. WebSocket frames and gRPC messages are not separate entities here: the body is the concatenation of what was captured, so frame boundaries and opcodes are gone. WebSocket control frames are not in it at all - a ping, its pong and the close code are protocol traffic, and the body sizes count only application data. How the stream ended is reported by webSocketClose: fromClient for the side that closed first, reason, and code when the peer sent one. Its absence means no close frame was seen, which is a stream still open when complete is false and one that was cut when complete is true.`
- **Export As cURL**：`Rebuilds a captured request as a cURL command line so it can be replayed or edited. Not a byte-for-byte replay: Content-Length and Host are dropped, a missing method becomes GET, and a body with control bytes is dropped with bodyOmitted true. A body keeps its line breaks, so the command can span several lines. Quoting is plain double quotes around each argument; fitting the command to the shell that will run it, and making it safe there, is the caller's job.`
- **Search Transactions**：`Searches URLs, headers and bodies. One call does a bounded amount of work and returns a cursor; while complete is false, continue where the previous call stopped. The cursor is the id of the last transaction the call looked at; the next call takes only those with a higher id, so it is a value and not a position. Bodies are matched on decoded text, so a body that is not UTF-8 is searched correctly. caseSensitive false folds ASCII only. One match per field, so returned counts matching fields across transactions rather than occurrences, and offset is the first one in that field. A body that is not text is not searched, though its bytes count towards scannedBytes.`
- **List Endpoints**：`Groups the session by host, method and path template, most used first. averageDurationMs is a mean over the transactions in the group, and a WebSocket or SSE transaction contributes the lifetime of its connection rather than the latency of a request, so a group of those reports a duration that is not comparable with an ordinary endpoint's. A group carries no flag saying which it is; get_session_stats counts how many streaming transactions the session holds.`
- **Session Statistics**：`Summarises the session: counts, status classes, hosts, methods, byte totals and averageDurationMs. That average mixes ordinary requests with WebSocket and SSE transactions, whose duration is the lifetime of a connection, so websocketCount and sseCount are what say how much of it is streaming.`
- **Diagnose Capture**：`Explains why there is no traffic or why HTTPS is not being decrypted, with a hint per finding.`

### 8.9 Diagnose 输出 schema 字段（`sub_494170`）

`findings[]` 每项：`{severity, code, message, hint}`；
顶层还含：`capturing`、`driverStatus`、`sslCertificateInstalled`、`transactionCount`、`filterRuleCount`、`filteredRequestCount`、`filterRuleHits[{name, hits}]`、`undecryptedHosts[{application, host, confirmed}]`。

### 8.10 Schema 原语语义（`sub_490AB0` / `sub_490EC0` / `sub_490CD0`）

| 函数 | 作用 | 产出 JSON |
|------|------|-----------|
| `sub_490AB0(obj, typeName)` | 建带 `type` 的 schema 对象 | `{"type": <typeName>}` |
| `sub_490EC0(obj, enumVals, n)` | 字符串枚举 | `{"type":"string","enum":[...]}` |
| `sub_490CD0(obj)` | properties 骨架 | `{"properties":{...},"additionalProperties":<bool>}` |

- 内部 `*(_BYTE*)(a1+8)=7` 标记 schema 类型 = object（与 `sub_497930` 的 `+128==7` 校验对应）。
- `sub_41E730` = 写属性键值；`sub_41DC50` = 收尾对象/数组；`sub_41DB90` = 析构。

### 8.11 各工具 OUTPUT 字段全表（从 schema 构建器提取）

> 提取方式：反编译各构建器，正则抓取 `sub_41E730("<field>"` 的键名，去重并剔除 `properties/required/type/items/enum/additionalProperties` 等结构键。

**Capture Status（`sub_491B60`）— 4 字段**
`capturing, transactionCount, clientTransactionCount, serverTransactionCount`
（诊断扩展字段见 8.9：`driverStatus/sslCertificateInstalled/undecryptedHosts/filterRuleCount/filteredRequestCount/filterRuleHits[]/findings[]`）

**List Transactions（`sub_491D90` → 事务项 `sub_490F80`）— 26 字段**
`isClient, clientId, serverId, method, host, path, scheme, status, version, application, user, ip, hasHttpError, hasConnectionError, outcome, isModified, isWebsocket, isSse, isGrpc, requestContentType, responseContentType, requestBodySize, responseBodySize, durationMs`
外层：`total, returned, skip, transactions[]`
（输入侧 `filter{host,application,urlContains,method,status}` + `skip` + `limit` 见工具描述 8.8）
> 注意字段拼写为 `isWebsocket`（小写 s）、`isSse`、`isGrpc`。

**Get Transaction（`sub_492A10`）— 7 字段**
`request, response, body, code, reason, fromClient, webSocketClose`
- `request` / `response` 子对象含 headers 等；`body` 子对象字段见 2.3。
- `webSocketClose{fromClient, reason, code}`。

**Export As cURL（`sub_492D30`）— 3 字段**
`command, requestBodySize, bodyOmitted`

**Search Transactions（`sub_492F60`）— 10 字段**
`query, matches[], returned, scannedBytes, scannedCount, complete, cursor`
- `matches[]` 项：`{id, field, offset, preview}`

**List Endpoints（`sub_493490`）— 11 字段**
`total, endpoints[]`
- `endpoints[]` 项：`{host, method, pathTemplate, count, httpErrorCount, connectionErrorCount, requestBytes, responseBytes, averageDurationMs}`

**Session Statistics（`sub_493A80`）— 15 字段**
`transactionCount, clientTransactionCount, serverTransactionCount, httpErrorCount, connectionErrorCount, websocketCount, sseCount, grpcCount, hostCount, requestBytes, responseBytes, averageDurationMs, hosts, methods, statusClasses`

### 8.12 字段拼写与命名注意（FlowLens 复刻）

- `isWebsocket`（非 `isWebSocket`）、`isSse`、`isGrpc` — 事务项内。
- `webSocketClose`（驼峰）— Get Transaction 内。
- `pathTemplate` — List Endpoints 内。
- `averageDurationMs`、`requestBodySize`、`responseBodySize`、`requestBytes`、`responseBytes` 并存（不同工具用不同命名）。
- `clientTransactionCount` / `serverTransactionCount` 与 `clientId` / `serverId` 双 ID 体系对应。

### 8.13 Get Transaction 子 schema 精确结构（`sub_492A10`）

`sub_492A10` 内嵌三个子构建器：`request`/`response` ← `sub_491FF0`，`body` ← `sub_4924B0`，`webSocketClose` 内联。

**`body` 子对象（`sub_4924B0`）— 16 字段**
`side, total, complete, decodeFailed, byteOffset, returned, truncated, bodySource, textEncoding, encodingSource, declaredCharsetUnusable, textLossy, isText, payloadBase64, content, path`
- `side` ∈ {`request`, `response`}（选哪一侧 body）
- `bodySource` ∈ {`wire`, `reconstructed`}；`encodingSource` ∈ {`declared`, `assumed`}
- `content` 与 `payloadBase64` 互斥语义：`payloadBase64=true` 时 `content` 为 base64 且文本字段缺失

**`request` / `response` 子对象（`sub_491FF0`）— 字段**
`name, value, minimum, lineNumber, reason, header, headers[], headerWarnings, headerWarningsTruncated`
- `headers[]` 项：`{name, value}`（`header`/`lineNumber` 为原始行）
- `headerWarnings[]` 项：`{reason, ...}`；`headerWarningsTruncated` 布尔
- `minimum` 为数值下界（分片/大小约束）

**`webSocketClose` 子对象（`sub_492A10` 内联）**
`{code: integer, reason: string, fromClient: boolean}`

### 8.14 Search Transactions matches 项（`sub_492F60`）

`matches[]` 每项：`{id, field, offset, preview}`
- `field` ∈ 匹配字段（url / header / body 等）
- `offset` = 该字段内首个匹配位置
- `preview` = 命中片段预览
外层：`query, matches[], returned, scannedBytes, scannedCount, complete, cursor`

---

## 9. 协商与信封（协议层补全）

### 9.1 `server/discover` 响应（`sub_4996C0`）

方法 `server/discover` 由 `sub_49ADE0` 分派，调用 `sub_4996C0` 构造响应：

```json
{
  "protocolVersion": "2026-07-28",
  "capabilities": { "tools": { "listChanged": false } },
  "serverInfo": { "name": "HTTP Debugger", "version": "<ver>" },
  "supportedVersions": ["2026-07-28", "2025-11-25", "2025-06-18"],
  "instructions": "<1478 字符全文，见 9.4>"
}
```

- `supportedVersions` 键：`0xae3094`；`capabilities.tools`：`0xae31c4`；`instructions`：`0xae5428`。

### 9.2 `initialize` 校验（`sub_499380`）与响应（`sub_499970`）

**校验**（`sub_499380`，错误文案在 `0xae53ac`–`0xae53f8`）：

| 条件 | 错误 |
|------|------|
| `params.protocolVersion` 缺失 | `initialize requires protocolVersion` (`0xae53ac`) |
| `params.capabilities` 不是 object | `initialize requires capabilities object` (`0xae53d0`) |
| `params.clientInfo.name` 或 `.version` 缺失 | `initialize requires clientInfo name and version` (`0xae53f8`) |
| `protocolVersion` 不在支持列表 | `Unsupported protocol version` (`0xae5354`) + `requested`/`supported` 字段 |

**响应**（`sub_499970`）：

```json
{
  "protocolVersion": "<客户端请求的版本>",
  "capabilities": { "tools": { "listChanged": false } },
  "serverInfo": { "name": "HTTP Debugger", "version": "<ver>" },
  "instructions": "<同 server/discover>"
}
```

- `protocolVersion` 键 `0xae3114`；`capabilities` `0xae3124`；`clientInfo` `0xae3134`；`initialize` `0xae3140`；`listChanged` `0xae5438`；`serverInfo` `0xae5444`。

### 9.3 `tools/list` 响应（`sub_499BA0`）

工具描述符字段（`0xae31cc`/`0xae31d8`/`0xae546c`/`0xae5474`）：

```json
{ "tools": [ { "name": "...", "title": "...", "description": "...",
               "inputSchema": {...}, "outputSchema": {...} } ] }
```

### 9.4 `instructions` 全文（`0xad2d38`，1478 字符）

> HTTP Debugger captures HTTP/HTTPS traffic system-wide through a kernel driver and decrypts HTTPS. This server is read-only over the session it holds right now. Two traps: id is the internal transaction id, not the row number in the grid (the grid uses a different counter), and body fields are slices — use byteOffset/returned to page through a large body. Prefer list_transactions with filters before get_transaction. diagnose_capture explains an empty or undecrypted session. Credentials in headers/bodies are real; do not echo them back unless asked.

（如需逐字节核对，直接 `idc.get_strlit_contents(0xad2d38, -1, 0)`。）

### 9.5 `_meta` 协议版本校验（`sub_498D93` / `sub_498F73`）

- 键：`io.modelcontextprotocol/protocolVersion`（`0xad3358` 区域；`_meta` 键 `0xad3448`/`0xae2a00`）。
- 要求值 == `"2026-07-28"`；不匹配时报 `invalid required _meta field `（`0xae538c`）。
- `sub_498F73` 为新协议路径，会回写 `id`；`sub_498D93` 为旧协议路径。

### 9.6 客户端 `_meta` 构建（`sub_48C8E0`）

客户端（UI 作为 MCP client 角色时）构造：

```json
{ "_meta": {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientInfo":      { "name": "...", "version": "..." },
    "io.modelcontextprotocol/clientCapabilities": {...}
} }
```

- 键地址：`0xad2b20` clientCapabilities、`0xad2b4c` clientInfo、`0xad3364` clientInfo、`0xad3388` clientCapabilities。
- `notifications/initialized` @ `0xad3408`/`0xae318c`；`notifications/initialized must not carry an id` @ `0xae558c`。

### 9.7 结果信封（`sub_498940`）

所有成功响应统一信封：

```json
{ "jsonrpc": "2.0", "id": <id>,
  "result": { ...,
    "_meta": { "io.modelcontextprotocol/serverInfo": {...} },
    "resultType": "complete" } }
```

- `resultType` 键：`0xad3424`/`0xae2b14`；`complete` 值：`0xad3300`/`0xae32bc`。
- 错误响应走 `sub_498B50`：`{ "jsonrpc":"2.0", "id":..., "error":{ "code":-3260x, "message":"..." } }`。
- `tools/call` 业务错误有两条路径（`sub_49A3A0`）：
  - `*(DWORD*)v43 == 3`（旧协议标记）→ `sub_498B50` JSON-RPC error（`-32602` 等）。
  - 否则 → `sub_49A1A0`：正常 `result` 但 `isError: true` + `content[0].text` 为错误描述。

### 9.8 成功 `tools/call` 结果形状（`sub_49A1A0`）

```json
{ "content": [ { "type": "text", "text": "<structuredContent 的 JSON 文本>" } ],
  "structuredContent": { ...工具输出... },
  "isError": false }
```

- `content`/`type`/`isError`/`structuredContent` 键：`0xae3248`/`0xae3250` 等。
- 客户端侧校验（`sub_48D4B0`/`sub_48D840`）：要求 `resultType=="complete"`、`_meta` 存在、`name` 为 string；**拒绝** `ttlMs`/`cacheScope` 字段。
- schema 不匹配时返回 `diagnose_capture returned a result that does not match its output schema.`（`0xae3270`）。

---

## 10. 错误文案库（`0xae5190`–`0xae558c`）

### 10.1 Schema/参数校验错误（`tools/call` 前置）

| 地址 | 文案 |
|------|------|
| `0xae5190` | `' must be an object` |
| `0xae51a4` | `schema at '` |
| `0xae51b0` | `' must be a string` |
| `0xae51c4` | `schema type at '` |
| `0xae51d8` | `arguments must be an object` |
| `0xae51f4` | `' must be of type ` |
| `0xae5208` | `argument '` |
| `0xae5214` | `value at '` |
| `0xae5220` | `' is not one of the allowed values` |
| `0xae5244` | `' is below its minimum` |
| `0xae525c` | `' is above its maximum` |
| `0xae5274` | `missing required argument '` |
| `0xae5290` | `missing required value '` |
| `0xae52ac` | `unknown argument '` |
| `0xae52c0` | `unknown value '` |
| `0xae52d8` | `unknown tool '` |
| `0xae52e8` | `' has no usable input schema` |
| `0xae5308` | `tool '` |
| `0xae5310` | `' success value must be an object` |
| `0xae5334` | `' has no usable output schema` |
| `0xae5450` | `' has an unusable schema` |
| `0xae5480` | `tools/call req...`（截断） |

### 10.2 协议/协商错误

| 地址 | 文案 |
|------|------|
| `0xae5354` | `Unsupported protocol version` |
| `0xae5374` | `supported` |
| `0xae5380` | `requested` |
| `0xae538c` | `invalid required _meta field ` |
| `0xae53ac` | `initialize requires protocolVersion` |
| `0xae53d0` | `initialize requires capabilities object` |
| `0xae53f8` | `initialize requires clientInfo name and version` |
| `0xae558c` | `notifications/initialized must not carry an id` |
| `0xae5514` | `Method not found: `（`sub_49ADE0`/`sub_49AFC0` 默认分支） |
| `0xae60b4` | `' is registered but not implemented` |
| `0xae6050` | `transaction %u is not in the session` |
| `0xae6080` | `the body could not be written to a temporary file` |

### 10.3 诊断码（`diagnose_capture` findings）

| code | 地址 | 级别/说明 |
|------|------|-----------|
| `driver_down` | `0xae56a0`/`0xae5658` | driver 未运行 |
| `driver_status_unknown` | `0xae5734`/`0xae56b0`/`0xae5704` | 状态未上报 |
| `capture_paused` | `0xae57b8`/`0xae574c` | 抓包暂停 |
| `ssl_certificate_missing` | `0xae587c`/`0xae5830` | HTTPS 证书未装 |
| `filter_rules_dropped` | `0xae5924`/`0xae58d0`/`0xae5894` | 过滤规则丢弃 |
| `tls_passthrough` | `0xae5a04`/`0xae593c`/`0xae597c`/`0xae5990` | TLS 直通（未解密主机） |
| `tls_passthrough_unavailable` | `0xae5ac4`/`0xae5a18`/`0xae5a80` | 本构建不检测直通 |
| `session_empty` | `0xae5b74`/`0xae5ae0`/`0xae5b44`/`0xae5b84` | 会话为空 |
| `healthy` | `0xae5bfc`/`0xae5bb8` | 一切正常 |

`severity` 取值相关字符串：`warning`（`0xad3744`）、`unknown`（`0xad3754`）、`blocking`（`0xad375c`）、`passed`（`0xae32bc`）。

---

## 11. MCP 设置与桥接（`HTTPDebuggerMcp.exe`）

### 11.1 进程拓扑

```
HTTPDebuggerUI.exe  ──named pipe──▶  HTTPDebuggerMcp.exe  ──stdio──▶  MCP client
     │                                    │
     │  \\.\pipe\HttpDebuggerMcp           │  spawn: "HTTPDebuggerMcp.exe" (0xad39f0)
     │  Local\HttpDebuggerSingleInstance   │  args: "--" + pipe path
     ▼                                    ▼
   CMcpUiService (vftable 0xae60dc)   McpPipeRequestSink → pipe reader
   McpToolHandler    (vftable 0xae60fc) → sub_4AE390 dispatcher
```

- UI 侧创建 `\\.\pipe\HttpDebuggerMcp`（`0xad3490`/`0xad3a2c`）监听；`HTTPDebuggerMcp.exe` 作为 **stdio↔pipe 桥**，把 MCP stdio 帧转发到管道。
- 桥接配置写入注册表：`Software\MadeForNet\HTTPDebuggerPro\Settings`（`0xad34e4`）下 `McpServerEnabled`（`0xad34d0`）。
- 客户端接入配置串（`0xae5ed8`/`0xae5f7c`）：
  - Claude Code：`claude mcp add -s user %s -- "%s"`
  - Codex：`%s\r\n[mcp_servers.%s]\r\ncommand = "%s"\r\nargs = []`
  - UI 显示名：`HTTP Debugger ` + ` MCP ` + `Windows `（`0xad3a04`/`0xad37bc`/`0xad37d1`）。
- `HTTPDEBUGGER_MCP_TEST_ENDPOINT` 环境变量（`0xad2b94`，读于 `sub_48AE33`）用于测试注入。

### 11.2 设置读写函数

| 地址 | 功能 |
|------|------|
| `sub_4AB430` | 读 `McpServerEnabled`（启动时决定是否拉起桥接） |
| `sub_4ABAC0` | 写 `McpServerEnabled`（设置 UI 开关） |
| `sub_4AD090` / `sub_4AD0B0` | 启动/停止 `HTTPDebuggerMcp.exe` 进程 |
| `sub_4B2350` / `sub_4B2580` | `TmMcpUse` 遥测上报 |

### 11.3 MCP 相关 UI 字符串（`0xae2e36`–`0xae3150`）

诊断/状态文案（bridge 生命周期）：
- `forced_termination`（`0xae2e1c`）
- `cleanup_timeout`（`0xae2ec4`）
- `cleanup_failed`（`0xae2f04`）
- `launch_failed`（`0xae2f6c`）/ `launch`（`0xae2f7c`）
- `bridge_missing`（`0xae2fbc`）
- `negotiation`（`0xae3044`）
- `tool_discovery`（`0xae31b4`）

---

## 12. 进程拓扑与 IPC 全图

| 组件 | 二进制 | 角色 | 证据 |
|------|--------|------|------|
| UI | `HTTPDebuggerUI.exe` | MCP server 端、抓包数据消费、设置界面 | 本文档全部 |
| MCP 桥 | `HTTPDebuggerMcp.exe` | stdio↔named-pipe 桥接 | `0xad39f0` |
| Engine/服务 | 独立进程（`HTTP Debugger ` 服务） | 实际抓包、解密、过滤 | §4/§8.7 absent 导入 |
| 驱动 | kernel `.sys` | 抓包底层（可选，`driverStatus` 检测） | diagnose_capture |
| 单实例 | `Local\HttpDebuggerSingleInstance` | UI 互斥 | `0xad34ac` |
| IPC 管道 | 5×全局命名管道 + `HttpDebuggerIpcHttpNotification` | UI↔Engine | `sub_4167A0` |

---

## 13. 覆盖率清单（逆向完整性自查）

| 项 | 状态 | 位置 |
|----|------|------|
| 8 个工具名（snake_case） | ✅ | §0/§1.3/§2 |
| 工具 title（Title Case） | ✅ | §2 表格 |
| input/output schema 字段 | ✅ | §8.11/§8.13/§8.14 |
| initialize / notifications/initialized / ping | ✅ | §1.2/§9.2 |
| server/discover / tools/list / tools/call | ✅ | §1.2/§9.1/§9.3 |
| `_meta` 协议版本 3 版本 | ✅ | §9.5 |
| resultType/_meta 信封 | ✅ | §9.7 |
| isError 双路径 | ✅ | §1.3/§9.7 |
| 错误文案库 | ✅ | §10 |
| diagnose 9 条 hint | ✅ | §2.9/§10.3 |
| MCP 桥接/设置/遥测 | ✅ | §11 |
| 进程拓扑 | ✅ | §12 |
| Engine/驱动内部协议 | ⚠️ 未覆盖 | 需 Engine/驱动二进制（§6.3） |
| 驱动 IOCTL 号 | ⚠️ 未覆盖 | 同上 |

---

## 14. 变更日志

- **本次修订**：按 `sub_4AE390` 实际分派重写 §0/§1.2/§1.3/§1.5/§2；新增 §9 协商与信封、§10 错误文案库、§11 MCP 桥接、§12 进程拓扑、§13 覆盖率清单；修正 §5 索引、§8.2/§8.9/§8.11；删除「IDA 已断开」过期说明。
- **原版本问题**：工具名误写为 `capture_status`/`session_statistics`（实为 `get_capture_status`/`get_session_stats`）；遗漏协商层、桥接层、`_meta` 校验、错误文案库、诊断 hint 全文。


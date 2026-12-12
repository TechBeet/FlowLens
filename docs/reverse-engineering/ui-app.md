# UI 应用档案（HTTPDebuggerUI.exe）

> 本轮完成：MCP Server 全链路（管道/协议/8 工具/调度）、Engine IPC 通道、HAR 导入错误码、会话窗口类。
> 生成日期：2026-12-12。

## 1. 目标身份

| 项 | 值 |
|---|---|
| 文件 | `C:\Program Files (x86)\HTTPDebuggerPro\HTTPDebuggerUI.exe` |
| 大小 | 9,480,192 字节（映像 0x914000） |
| 架构 | PE32（x86），基址 0x400000 |
| MD5 | `32e3123c507d6623b656ef9a95f7960b` |
| SHA-256 | `9c87b4cda7f2f15bc44e2c2eb35d98999bea7516c2eab96c6cec7d65a52b7807` |
| 导入 | USER32/GDI32/gdiplus、cximagecrt、ole32/OLEAUT32、WINHTTP、WININET、WS2_32、MFC（CMFCMaskedEdit 等） |
| 规模 | 22,894 函数 / 16,015 字符串 / 920 导入（本轮导出） |

## 2. 角色

UI 进程同时是：
1. **Engine IPC 客户端**：读取服务推送的 HTTP 事务/连接/设置结果；
2. **MCP Server 宿主**：在命名管道上运行 MCP（工具实现就在本进程）；
3. **会话窗口宿主**：窗口类 `HttpDebuggerSession`（0xAD90B8），支持多会话窗口复用/查找。

## 3. Engine IPC（已验证）

命名对象（字符串 0xAE68A8–0xAE6984，与服务端一致）：

`Global\HttpDebuggerUiStarted`、`Global\HttpDebuggerIpcSettings`、`Global\HttpDebuggerIpcSettingsResult`、`Global\HttpDebuggerIpcEngineCommand`、`Global\HttpDebuggerIpcHttpNotification`、`Global\HttpDebuggerIpcConnectionInfo`、`Global\HttpDebuggerIpcHttpTransaction`。

观察者类（RTTI）：`HttpTransactionObserver@HttpReader`（0xB9EA2C）。

## 4. MCP Server（核心，已验证）

### 4.1 传输与开关

- 管道名：`\\.\pipe\HttpDebuggerMcp`（字符串 0xADAF08 / 0xADB4A4；构建函数 @ 0x4ACC30 以模块名 + `HTTPDebuggerMcp` 组装）。
- 开关：设置项 `McpServerEnabled`（0xADAF48），多处引用（0x4AE29A / 0x4AEB94 / 0x4AF07C / `sub_4AF1F0`）。
- 测试入口：环境变量 `HTTPDEBUGGER_MCP_TEST_ENDPOINT`（0xADA60C）；测试工具名（GBK）`HTTP Debugger 本地检测测试`（0xADA5E8）。

### 4.2 协议方法（调度 @ `sub_49E510` = 0x49E510）

| 方法 | 处理 |
|---|---|
| `server/discover` | `sub_49CDF0` |
| `initialize` | `sub_49CAB0`：校验 `protocolVersion`、`capabilities`（object）、`clientInfo.name/version`；缺失返回错误（字符串 0xAECB1C 起） |
| `notifications/initialized` | 校验不得带 id（字符串 0xAECCFC） |
| `tools/list` | `loc_49D2D0`（从注册表输出工具列表） |
| `tools/call` | `loc_49DAD0`：解析 `name`/`arguments`；未知工具返回 `-32602 Invalid params`（"Unknown tool: "，0xAECC10） |
| 其他 | `-32601 Method not found`（`sub_49C280`） |

### 4.3 工具注册（`sub_498470` @ 0x498470）

注册 8 个工具（标题/描述/输入 schema/输出 schema），工具 ID 字符串位于 0xADA634–0xADA6E4；**调度为同一个大函数 0x4B1AC0 内的内联分支**：

| 工具 ID | 标题 | 调度地址 | 语义摘要（来自二进制内描述） |
|---|---|---|---|
| `get_capture_status` | Capture Status | 0x4B1BEB | 是否在捕获、事务计数（含 client/server 计数） |
| `list_transactions` | List Transactions | 0x4B1CA2 | 过滤（host/application/urlContains 子串、method/status 全值）、skip/limit 分页、total 为过滤后总数；durationMs 从请求首字节到响应末字节；outcome ∈ complete/short_body/no_response/stream_closed |
| `get_transaction` | Get Transaction | 0x4B1DC9 | 单事务；`id` 为内部事务 ID；body 按 byteOffset/maxBytes 分片，或 `toFile` 写临时文件；文本编码字段 textEncoding/encodingSource/declaredCharsetUnusable/textLossy；`isText=false` 时 content 为 base64；WebSocket/gRPC 仅拼接字节（无帧边界）；webSocketClose{fromClient,reason,code} |
| `export_as_curl` | Export As cURL | 0x4B1E00 | 重建 cURL：丢弃 Content-Length/Host，缺失 method 变 GET，含控制字节的 body 丢弃并置 bodyOmitted；双引号包裹各参数 |
| `search_transactions` | Search Transactions | 0x4B1E37 | URL/头/body 搜索；cursor = 上次最后事务 id（按 id 递增）；body 按解码文本匹配；caseSensitive 仅折叠 ASCII；每字段最多一条 match，offset 为字段内首次位置 |
| `list_endpoints` | List Endpoints | 0x4B1E6E | 按 host/method/path 模板分组，按使用次数排序；averageDurationMs 为组内均值；WS/SSE 贡献流时长（与普通请求不可比） |
| `get_session_stats` | Session Statistics | 0x4B1F29 | 计数、状态类、hosts、methods、字节总量、平均时长；websocketCount/sseCount 区分流式 |
| `diagnose_capture` | Diagnose Capture | 0x4B1FE8 | 解释无流量/HTTPS 未解密，逐条 findings + hint |

### 4.4 脱敏（重要发现）

- 本二进制中**不存在** `REDACT` / `[REDACTED]` / `Authorization` 相关字符串；`get_transaction` 直接序列化存储的头列表。
- **结论：原版 MCP Server 不做敏感字段脱敏**。FlowLens 规划中的默认脱敏属于**比原版更严格**的增强，需在文档中对齐说明。

### 4.5 错误码

| 场景 | 码 |
|---|---|
| 未知工具 | `-32602 Invalid params`（"Unknown tool: …"） |
| 未知方法 | `-32601 Method not found` |
| initialize 参数缺失 | `-32602` + 具体消息（protocolVersion/capabilities/clientInfo） |

## 5. HAR 导入（已验证存在）

- 错误码字符串（0xAE7ABC 起，经 0x429440+ 的映射函数返回）：`invalid-har-source`、`unsupported-har-version`、`invalid-har-entry`、`unsupported-har-encoding`、`missing-session-scheme`、`unsupported-session-protocol`、`session-limit-exceeded`。
- 设置键 `TmImpHar`（0xAEE214）。
- **结论**：UI 具备 HAR **导入**；HAR 导出路径未在本轮定位（见 §9）。

## 6. 会话窗口

- 窗口类名 `HttpDebuggerSession`（0xAD90B8）；创建/查找（`FindWindow` 类调用 0x426000/0x425600）用于多会话窗口复用。

## 7. 关键地址

| 地址 | 内容 |
|---|---|
| 0x49E510 | JSON-RPC 方法调度（server/discover、initialize、tools/list、tools/call） |
| 0x49CAB0 | initialize 校验 |
| 0x49D2D0 | tools/list 处理 |
| 0x49DAD0 | tools/call 处理（解析 name/arguments） |
| 0x4B1AC0 | 工具内联调度器（8 个分支，见 §4.3） |
| 0x498470 | 工具注册（标题/描述/schema） |
| 0x4ACC30 | MCP 管道名构建 |
| 0xAE68A8–0xAE6984 | Engine IPC 名称 |
| 0xADA634–0xADA6E4 | 8 个工具 ID |
| 0xADAF08 / 0xADB208 | `\\.\pipe\HttpDebuggerMcp` / `HTTPDebuggerMcp` |
| 0xADAF48 | `McpServerEnabled` |
| 0xAD90B8 | `HttpDebuggerSession` |
| 0xAE7ABC+ | HAR 导入错误码 |

## 8. 证据与复现

- 原始证据：`docs/reverse-engineering/_raw_ui/`（本地、不入库）：functions/strings/imports/string_xrefs/call_edges + 300 函数反编译。
- 导出脚本：[tools/export_ui.py](tools/export_ui.py)。
- 复现：IDA 打开 UI.exe → 运行脚本（或 IDA CLI）→ 读取导出文件。

## 9. 覆盖状态与后续

- **已完成**：身份/哈希、Engine IPC 通道、MCP Server 全链路（管道/开关/协议/initialize/tools/错误码）、8 工具语义与调度地址、脱敏结论、HAR 导入错误码、会话窗口类。
- **待补**：① Engine IPC 事务消费路径（`HttpTransactionObserver` 到 UI 表格）；② HAR **导出**细节；③ 会话索引/持久化格式；④ MFC 视图层（表格/详情/过滤 UI）。
- UI 应用层当前估计 **~85%**（MCP 子系统 ~100%）。

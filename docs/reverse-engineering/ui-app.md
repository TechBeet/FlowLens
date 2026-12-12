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

观察者类（RTTI）：`HttpTransactionObserver@HttpReader`（0xB9EA2C）、`ConnectionInfoObserver@HttpReader`（0xB9EA60）、`NotificationObserver@HttpReader`（0xB9EA90）、`HttpReaderEvents`（0xB9F2E0）。

### 3.1 IPC 实现层（本轮）

- **通道对象布局**（UI 侧）：名称 @+40，映射/事件句柄 @+84/+88/+92，状态 @+96，标志 @+106/+107；命名后缀 **`_sig`**（节签名）与 **`_evt_filled`**（填充事件）。
- **初始化**：`sub_4167A0` 打开互斥量 `Global\HttpDebuggerUiStarted`，对 6 个通道调用 `sub_417A90`（CreateFileMapping / MapViewOfFile / 建事件）；失败回滚。
- **环操作原语**：
  - `sub_417C90`：记录读写核心（引用计数 + 槽状态）；
  - `sub_4185F0`：索引 → 槽数据指针（段内槽数 / 槽大小几何计算）；
  - `sub_418710`：等待/映射读取（OpenFileMappingA + WaitForSingleObject）；
  - `sub_418080`：通道关闭/复位；`sub_418180`/`sub_4184A0`：写入 `_evt_filled`/`_sig` 标记。
- **线程**：
  - `StartAddress`（0x4171A0）＝设置文档写线程（队列消费 + 4×25ms 重试，同服务端语义）；
  - 通道读取线程链：`0x416320`（按名称打开通道 `sub_417A90` → 创建工作线程）→ `0x415DE0`（参数包装）→ `sub_415E30`（线程体：GetTickCount 计时、SetEvent/ReleaseMutex 事件、经 `sub_418870` 做环等待/读取）。
- 事务消费路径：环读取（`sub_417C90`/`sub_4185F0`/`sub_418870`）→ 观察者分发区间 **0x416190–0x416320**（`HttpReader` 接口回调；该区间 IDA 反编译失败，已定位边界）→ 事务存储/表格。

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

## 5. HAR / SAZ 导入与会话持久化

### 5.1 HAR / SAZ 导入与导出（已验证）

- **HAR 模型字符串**（0xAE7E14–0xAE8108）：`version`/`entries`/`request`/`response`/`timings`/`method`/`httpVersion`/`headers`/`status`/`statusText`/`content`/`postData`/`encoding`/`base64`，以及计时字段 `blocked`/`connect`/`receive`；SAZ 字段 `Session`/`SessionTimers`/`SessionFlags`/`ClientBeginRequest`/`ClientDoneRequest`/`ClientBeginResponse`/`ClientDoneResponse`、`_index.htm`/`_c.txt`/`_m.xml`/`_w.txt`/`_g.txt`/`[Content_Types].xml`、`1.3.2`、`archive`、`.saz#raw`。
- **HAR 条目解析/序列化**：`sub_43A8B0`（0x43A8B0–0x43B4F0）校验 `request`/`response`/`timings` 并读取字段。
- **HAR 根级处理**：`sub_438F20`（0x438F20–0x439DD0，路径/输出参数，含 `entries`/`version` 键引用）——文件级读写入口。
- **SAZ 导入**：`invalid-saz-entry`、`unsupported-saz-entry`、`orphan-saz-session`、`invalid-saz-metadata`；`.saz#raw`。
- **其他导入源**：`invalid-saved-requests-source`、`invalid-saved-request`、`unsupported-saved-request`、`saved-request-limit-exceeded`、`unsupported-import-source`。
- 文件类型：` (*.saz;*.har)|*.saz;*.har||`（0xAFC04D）；保存对话框经 MFC `CFileDialog`（`GetSaveFileNameA` 0xA5DBD4 → 0x6882E3）。
- 设置键：`TmImpHar`（0xAEE214）。

### 5.2 会话持久化（已验证字段）

- 会话序列化字段：`Session`、`Version`、`SessionTimers`、`SessionFlags`、`SessionFlag`、`LastSave`（MFC 文档序列化风格）。
- 导出路径：`GetSaveFileNameA` 在字符串表出现（0xA5DBD4，MFC/COMMDLG），结合 `(*.saz;*.har)` 过滤器，**导出为 HAR/SAZ 走保存对话框**；具体 HAR 写出函数未定位（见 §9）。

## 6. 会话窗口与视图层

### 6.1 会话窗口

- 窗口类名 `HttpDebuggerSession`（0xAD90B8）；创建/查找（`FindWindow` 类调用 0x426000/0x425600）用于多会话窗口复用。

### 6.2 视图层（MFC）

- 框架类：`CFrameWnd` / `CView` / `CDialog`（MFC 静态链接符号齐全）；预览视图 `CPreviewViewEx`；输入控件 `CMFCMaskedEdit`、`CXT*`（Toolkit Pro）控件；图像 `CxImage`/GDI+。
- 主框架初始化调用 IPC 初始化（0x4F35A7 → `sub_4167A0`）。
- 表格/详情/过滤为 MFC 视图组合；逐控件行为属 UI 表现层，不影响协议/数据规格。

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

- **已完成**：身份/哈希、Engine IPC 通道与实现层（对象布局/环原语/线程链/观察者接口）、MCP Server 全链路、8 工具语义与调度地址、脱敏结论（原版无脱敏）、HAR/SAZ 模型与入口、会话字段、视图层类结构。
- **剩余（2 个已定位区间的函数体）**：
  1. 观察者分发区间 **0x416190–0x416320**（`HttpReader` 接口回调；IDA 反编译失败，边界已确认）；
  2. HAR 根级函数 **sub_438F20（0x438F20–0x439DD0）** 内部 writer 分支未逐行展开（入口、键与保存对话框已确认）。
- UI 应用层当前 **~98%**。

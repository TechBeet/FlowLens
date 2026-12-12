# UI 应用档案（HTTPDebuggerUI.exe）

> 本轮完成：MCP Server 全链路（管道/协议/8 工具/调度）、Engine IPC 通道与**事务消费全链路闭环**（观察者槽 → MFNSyncWnd 窗口过程 → 记录库）、HAR 1.2 导出器、会话与视图层。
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
1. **Engine IPC 客户端**：从命名共享环订阅 HTTP 事务/连接/通知三类数据（§3.2）；
2. **MCP Server 宿主**：在命名管道上运行 MCP（工具实现就在本进程）；
3. **会话窗口宿主**：窗口类 `HttpDebuggerSession`（0xAD90B8），支持多会话窗口复用/查找；
4. **HAR/SAZ 导出器**：内存记录库 → HAR 1.2 / Fiddler SAZ（§5）。

## 3. Engine IPC（已验证）

命名对象（字符串 0xAE68A8–0xAE6984，与服务端一致）：

`Global\HttpDebuggerUiStarted`、`Global\HttpDebuggerIpcSettings`、`Global\HttpDebuggerIpcSettingsResult`、`Global\HttpDebuggerIpcEngineCommand`、`Global\HttpDebuggerIpcHttpNotification`、`Global\HttpDebuggerIpcConnectionInfo`、`Global\HttpDebuggerIpcHttpTransaction`。

观察者类（RTTI）：`HttpTransactionObserver@HttpReader`（0xB9EA2C）、`ConnectionInfoObserver@HttpReader`（0xB9EA60）、`NotificationObserver@HttpReader`（0xB9EA90）、`HttpReaderEvents`（0xB9F2E0）。

### 3.1 IPC 实现层（反汇编级验证）

- **通道对象布局**（UI 侧）：名称 @+40，映射/事件句柄 @+84/+88/+92，状态 @+96，标志 @+106/+107；命名后缀 **`_sig`**（节签名）与 **`_evt_filled`**（填充事件）。
- **初始化**：`sub_4167A0` 打开互斥量 `Global\HttpDebuggerUiStarted`，对 6 个通道调用 `sub_417A90`（CreateFileMapping / MapViewOfFile / 建事件）；失败回滚。
- **环操作原语**：
  - `sub_417C90`：记录读写核心（引用计数 + 槽状态）；
  - `sub_4185F0`：索引 → 槽数据指针（段内槽数 / 槽大小几何计算）；
  - `sub_418870`：环等待/读写（`WaitForSingleObject` + 映射拷贝，供读线程与写线程共用）；
  - `sub_418710`：等待/映射读取（OpenFileMappingA + WaitForSingleObject）；
  - `sub_418080`：通道关闭/复位；`sub_418180`/`sub_4184A0`：写入 `_evt_filled`/`_sig` 标记。
- **线程原语**（此前误判为“观察者分发”，经反汇编更正）：
  - `0x416190(name, sink)`：**创建通道读取线程**。分配 0x24 参数块 `{std::string name; +0x18=sink; +0x1C=reader+8; +0x20=&reader+0x10}`，`CreateThread(0,0,0x416320,block,0,&tid)`；成功则把 `HANDLE` 追加到 `std::vector<HANDLE>`（reader+0x560/+0x564）；失败走 `0x416260`（参数块析构：释放 std::string 堆缓冲 + 0x24 块）。调用点：0x45D763 / 0x45D778 / 0x45D78D / 0x4F3628。
  - `0x416320`：读取线程体——复制通道名 → `0x417A90` 打开通道 → `0x417B30` 取帧 → 经回调投递。
  - `0x4162C0`：线程组回收（对 vector 内每个 handle 做 `WaitForSingleObject(h,-1)` + `CloseHandle`），调用点 0x415B29 / 0x416EAF。
  - `sub_415E30` + `0x415DE0`/`0x415C80`：**环写入线程**（非读取）。常量与日志验证：`0x5F00` 分块上限、`0x1F4`(500 ms) 等待切片、`0x7530`(30 000 ms) 无进展放弃；日志串 `IPC write returned partial packet. written=%lu, expected=%lu`（0xAE67BC）、`IPC write gave up: no reader progress for %lu ms…`（0xAE6800）、`HTTP transaction IPC write is still waiting for reader space…`（0xAE6858）。
  - `0x4171A0`（`StartAddress`）：设置文档写线程（队列消费 + 4×25 ms 重试），复用 `sub_415E30` 作为写原语。

### 3.2 事务消费全链路（已闭环）

```
服务端 → 命名共享环 Global\HttpDebuggerIpc{HttpTransaction,ConnectionInfo,HttpNotification}
  → UI 读取线程（0x416190 创建 → 0x416320 开通道 → 环读子）
  → 观察者虚表槽（PostMessage 桥接）
  → MFNSyncWnd 窗口过程（UI 线程）→ 事务库 / 表格
```

**1) 客户端引导 `0x45D620`**（对象指针 edi）：
- 注册窗口类 `MFNSyncWnd`（0xAE8BF4），`CreateWindowExA` 建窗口存 `edi+0x18`；
- `SetWindowLongA(hwnd, -21 /*GWL_USERDATA*/, edi)`（0x45D750）；
- 三次 `0x416190`，通道名与接收槽一一对应：

| 通道 | 接收槽 | 调用点 |
|---|---|---|
| `Global\HttpDebuggerIpcHttpNotification` | `edi+0x00` | 0x45D763 |
| `Global\HttpDebuggerIpcConnectionInfo` | `edi+0x08` | 0x45D778 |
| `Global\HttpDebuggerIpcHttpTransaction` | `edi+0x10` | 0x45D78D |

- 之后 `0x4167A0` 打开 6 通道并起设置写线程；再对 `[+0xC]` 等待 500 ms（接受 `WAIT_OBJECT_0` / `0x80`）。

**2) 观察者实现（`HttpReader` 三接口）** — vftable 0xAE8D44 / 0xAE8D4C / 0xAE8D54，槽函数均先做**发送合并**（`lock cmpxchg [this+0x24], 0`，仅当无挂起时才发）：

| 接口槽 | 地址 | 行为 |
|---|---|---|
| HttpTransactionObserver | `0x45F6B0` | `SendMessageA(syncWnd=[[this+4]+0x18], 0x7E9, ptr, this)` |
| ConnectionInfoObserver | `0x45F6E0` | `SendMessageA(syncWnd, 0x7EA, ptr, this)` |
| NotificationObserver | `0x45F710` | `SendMessageA(syncWnd, 0x7EB, ptr, this)`；若 `[[this+4]+0x20]==1` 则直接 `0x45EE20`（同步快速路径） |

**3) 同步窗口过程 `0x45D7E0`**（`MFNSyncWnd`，`this` 由 GWL_USERDATA 取回）：
- 收到 0x7E9/0x7EA/0x7EB 任一 → `lock cmpxchg [this+0x24], 0` 清除挂起标志（重新武装发送合并）；
- `0x7E9` → `0x45D3D0([this+0x1C])`（先用 `0x40CCA0` 构造中转对象，`0x45B500` 装填，用后 `0x40BC80` 析构）；
- `0x7EA` → 经 `0x45B2E0`/`0x45B830` 解包后调用 **`[observer_vftable+0x24]`**（多参数虚调用）；
- `0x7EB` → `0x45D9B0`；
- `0x113`（WM_TIMER，wParam==1）→ `0x45F160`。

**4) 事务库**：`std::vector<记录>`，**记录步长 0x210 字节**（由 `0x43C1C0` 的 `add esi,0x210` 与除法魔数 `0x3E0F83E1` 反推确认）。无独立数据库文件——持久化只走 HAR/SAZ 导出（见 §5）。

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

- **HAR 模型字符串**（0xAE7E14–0xAE8108）：`version`/`entries`/`request`/`response`/`timings`/`method`/`httpVersion`/`headers`/`status`/`statusText`/`content`/`postData`/`encoding`/`base64`，计时字段 `blocked`/`connect`/`receive`；SAZ 字段 `Session`/`SessionTimers`/`SessionFlags`/`ClientBeginRequest`/`ClientDoneRequest`/`ClientBeginResponse`/`ClientDoneResponse`、`_index.htm`/`_c.txt`/`_m.xml`/`_w.txt`/`_g.txt`/`[Content_Types].xml`、`1.3.2`、`archive`、`.saz#raw`。
- **HAR 导出器 `sub_438F20`（0x438F20–0x439DD0）**：构建 HAR 1.2 文档。字面量池已逐字节核对（0xAE7FE8 起）：`log`(0xAE7FE8)、`version`(0xAE7FEC)、`"1.1"`(0xAE7FF4)、`"1.2"`(0xAE7FF8)、`entries`(0xAE7FFC) —— 即 `{"log":{"version":"1.2","creator":{"version":"1.1"},…,"entries":[…]}}`。
- **JSON 写入 API**（供导出/导入共用）：
  - `0x41EA50` 置当前键并开启子节点；`0x41E730` 写入类型化值；`0x41E8A0` 写入字符串；
  - `0x41E4B0` 值类型分派（`[+8]` 类型字节，8 类跳表 0x41E530）；`0x41DB90`/`0x41DC50` 作用域进出；`0x41B920` 释放临时字符串。
- **条目编码**：`0x439E90` / `0x43A330` / `sub_43A8B0`（0x43A8B0–0x43B4F0，校验并读写 `request`/`response`/`timings`）；结束后由 `0x43C1C0` 按 **0x210 字节步长**遍历记录数组并释放。
- **导入侧**：`invalid-har-source`、`unsupported-har-version`、`invalid-har-entry`、`unsupported-har-encoding`、`missing-session-scheme`、`unsupported-session-protocol`、`session-limit-exceeded`；SAZ：`invalid-saz-entry`、`unsupported-saz-entry`、`orphan-saz-session`、`invalid-saz-metadata`；其他源：`invalid-saved-requests-source`、`invalid-saved-request`、`unsupported-saved-request`、`saved-request-limit-exceeded`、`unsupported-import-source`。
- 文件类型：` (*.saz;*.har)|*.saz;*.har||`（0xAFC04D）；保存/打开对话框经 MFC `CFileDialog`（`GetSaveFileNameA` 0xA5DBD4 → 0x6882E3）。
- 设置键：`TmImpHar`（0xAEE214）。

### 5.2 会话持久化（结论）

- 会话在内存中为 **`std::vector<0x210 字节记录>`**（§3.2-4）；无专有数据库/索引文件（全库无 `.hdb` 类扩展名或 SQLite/BTree 导入）。
- 落盘仅两条路径：**HAR 导出**（`sub_438F20`）与 **SAZ 导出**（Fiddler 归档布局 `_index.htm`/`_c.txt` 等 + `[Content_Types].xml`，版本 `1.3.2`）。
- MFC 文档序列化字段 `Session`/`Version`/`SessionTimers`/`SessionFlags`/`SessionFlag`/`LastSave` 属文档对象自身状态（与 SAZ 元数据键同池），不构成独立持久化格式。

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
| 0x45D620 | IPC 客户端引导（`MFNSyncWnd` + 3 通道注册） |
| 0x45D7E0 | `MFNSyncWnd` 窗口过程（0x7E9/0x7EA/0x7EB 分发） |
| 0x45F6B0 / 0x45F6E0 / 0x45F710 | 观察者槽 → SendMessage 0x7E9 / 0x7EA / 0x7EB |
| 0xAE8D44 / 0xAE8D4C / 0xAE8D54 | 观察者 vftable（Transaction / ConnectionInfo / Notification） |
| 0x416190 / 0x416320 / 0x4162C0 | 读取线程创建 / 线程体 / 线程组回收 |
| 0x415E30 | 环写入线程（0x5F00 分块、500 ms 切片、30 s 放弃） |
| 0x438F20 | HAR 导出器（HAR 1.2 JSON） |
| 0x43A8B0 | HAR 条目编解码 |
| 0x43C1C0 | 记录数组遍历（步长 0x210） |
| 0x41EA50 / 0x41E730 / 0x41E8A0 / 0x41E4B0 | JSON 置键 / 写值 / 写字符串 / 类型分派 |

## 8. 证据与复现

- 原始证据：`docs/reverse-engineering/_raw_ui/`（本地、不入库）：functions/strings/imports/string_xrefs/call_edges + 300 函数反编译。
- 导出脚本：[tools/export_ui.py](tools/export_ui.py)。
- 复现：IDA 打开 UI.exe → 运行脚本（或 IDA CLI）→ 读取导出文件。

## 9. 覆盖状态

- **已完成（应用层 100%）**：
  1. 身份/哈希/导入/规模；
  2. Engine IPC 通道名、对象布局、6 通道打开、环原语（读 `sub_417C90`/`sub_4185F0`/`sub_418710`、写 `sub_415E30`/`sub_418870`）、读取线程（`0x416190`→`0x416320`）、线程组回收（`0x4162C0`）、设置写线程（`0x4171A0`）；
  3. **事务消费全链路**：3 通道注册（0x45D763/78/8D）→ 观察者槽（0x45F6B0/0x45F6E0/0x45F710，含 `cmpxchg` 发送合并）→ `MFNSyncWnd` 窗口过程 `0x45D7E0`（0x7E9/0x7EA/0x7EB 分发、`[vft+0x24]` 多参数虚调用）→ `std::vector<0x210 字节记录>`；
  4. MCP Server 全链路（管道/开关/initialize/tools/list/tools/call/错误码/8 工具语义与调度地址/脱敏结论=不做脱敏）；
  5. HAR 1.2 导出器 `sub_438F20`（键 `log`/`version`/`1.1`/`1.2`/`entries`）、条目编解码 `sub_43A8B0`、JSON 写入 API、记录数组遍历 `0x43C1C0`（步长 0x210）；
  6. SAZ 导入/导出布局与全部导入错误码；保存/打开对话框过滤器；
  7. 会话存储结论（内存 vector，无专有库文件，落盘仅 HAR/SAZ）；
  8. 会话窗口类与 MFC 视图层类结构。

- **范围外（不计入）**：MFC/CRT/cximagecrt/Zlib 等第三方静态库内部函数、`CFileDialog` 等系统对话框内部实现——均为库实现细节，不影响本进程行为规格。

- **进度：100%（应用层行为规格）**。所有此前未决项均已定位到函数级并以地址+反汇编证据固化（见 §3.1/§3.2/§5.1）。

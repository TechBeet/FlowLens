# UI 应用档案（HTTPDebuggerUI.exe）

> 本轮完成：8 工具实现体逐函数取证（输入/输出键）、会话 XML 持久化更正、子系统函数计数盘点。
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
| 规模 | **33,265 函数**（权威宇宙 v4，见 §16.92）/ 16,015 字符串 / 920 导入 |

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

**5) 排空定时器 `0x45F160`**（`MFNSyncWnd` 的 `WM_TIMER 0x113` 目标）：`SetTimer` 触发 → `PostMessageA` 投递 → 失败时走 fallback `SetTimer`；对应错误日志 `HTTP transaction drain SetTimer failed. error=%lu`、`HTTP transaction drain PostMessage failed. error=%lu`、`HTTP transaction drain SetTimer fallback failed. error=%lu`；计时用 `QueryPerformanceCounter`/`QueryPerformanceFrequency`，并发用 `EnterCriticalSection`/`LeaveCriticalSection` + `SetEvent`/`WaitForSingleObject`。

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

### 4.3 工具注册与分派（实现体已逐工具取证）

**注册**：`sub_498470`（启动期由 0x4919C0 / 0x524640 调用）为 8 个工具调用 `0x498220` 写入注册表记录（工具 ID + 标题 + 描述 + input/output schema，schema 模板 `{"type":"object","additionalProperties":false}` @0xADA65C）。注册表记录**步长 0x98**，按名查找为 `sub_499680`（`0x412930` 比较 std::string，`+0x10` 为长度；命中后 `+0x80` 为类型字节），未命中由 `sub_49B060` 组织 `Unknown tool: `（0xAECA48）错误。

**分派**：`tools/call` 处理链为 `sub_49D8D0` → 查表 → `0x4B1AC0`。`0x4B1AC0` 在数据表 **0xAED83C** 中以函数指针形式登记（唯一 xref 为 data），是名称→分支的调度器；**每个分支再调用独立实现函数**（并非单函数内联实现）。分支地址与实现地址：

| 工具 | 分支 | 实现函数 | 已取证输入键 | 已取证输出键 |
|---|---|---|---|---|---|
| `get_capture_status` | 0x4B1BEB | 0x4B0490 → 响应构造 `0x498810` | — | `capturing`（0xAEAF80 @0x4988C1）；前置门禁 `McpServerEnabled`/`Settings`/`TmMcpOn`（0x4B0580/0x4B0680） |
| `list_transactions` | 0x4B1CA2 | `0x4A29B0` | `host`、`method`、`status`、`application`、`urlContains`、**`isClient`**、`skip`、`limit` | `id`、`clientId`、`serverId`、`url`、`path`、`scheme`、`version`、`user`、`ip`、`hasHttpError`、`hasConnectionError`、`outcome`∈{`complete`,`stream_closed`,`short_body`,`no_response`}、`isModified`、`isWebsocket`、`isSse`、`isGrpc`、`requestContentType`、`responseContentType`、`requestBodySize`、`responseBodySize`、`durationMs`、`total`、`returned`、`transactions` |
| `get_transaction` | 0x4B1DC9 | `0x4B0A30` | `id`、`side`、`toFile`（分片参数 `byteOffset`/`maxBytes` 经 `0x4989D0`） | `request`/`response`、`body{total,bodyOmitted,decodeFailed}`、`path`、`complete`；临时文件 `%s\transaction-%u-%s.bin`（0xAF024… 区）；错误 `transaction %u is not in the session`、`the body could not be written to a temporary file` |
| `export_as_curl` | 0x4B1E00 | `0x4B1350`（字段扫描 `0x4B1190`） | `id` | `command`、`requestBodySize`、`bodyOmitted` |
| `search_transactions` | 0x4B1E37 | `0x4B15F0` | `query`、`caseSensitive`、`cursor`、`limit` | `matches[{field,offset,preview}]`、`returned`、`scannedBytes`、`scannedCount`、`complete` |
| `list_endpoints` | 0x4B1E6E | `0x4A6D40` | — | `host`、`method`、`pathTemplate`（`{id}` 占位）、`count`、`httpErrorCount`、`connectionErrorCount`、`requestBytes`、`responseBytes`、`averageDurationMs`、`total`、`endpoints` |
| `get_session_stats` | 0x4B1F29 | `0x4A7840` | — | `transactionCount`、`clientTransactionCount`、`serverTransactionCount`、`httpErrorCount`、`connectionErrorCount`、`websocketCount`、`sseCount`、`grpcCount`、`hostCount`、`requestBytes`、`responseBytes`、`averageDurationMs`、`hosts`、`methods`、`statusClasses{1xx,2xx,3xx,4xx,5xx,other}`、`severity{blocking,warning,none}` |
| `diagnose_capture` | 0x4B1FE8 | findings 构造 `0x4A9FA0` | — | `findings[].code` ∈ {`capture_paused`,`session_empty`,`ssl_certificate_missing`,`filter_rules_dropped`,…}、`hint`；统计字段 `driverStatus`(0xAEB274)、`sslCertificateInstalled`(0xAEB284)、`filterRuleCount`(0xAEB29C)、`filteredRequestCount`(0xAEB2AC)、`filterRuleHits[].hits`(0xAEB2C4/0xAEB2CC)、`undecryptedHosts`(0xAEB2E8) |

**本轮新增/更正**：
- 新增 `list_transactions.isClient` 过滤键、`search_transactions` 的 `preview/scannedBytes/scannedCount/complete` 字段、`list_endpoints.pathTemplate` 与 `{id}` 占位规则、`get_session_stats.grpcCount` 与 `statusClasses` 六分类。
- `diagnose_capture` 的 findings 在 UI 侧还会做**输出 schema 自检**（`diagnose_capture returned a result that does not match its o…`，0xAEA998）。
- 旧记录"8 工具为 0x4B1AC0 单函数内联实现"应更正为"0x4B1AC0 为分派器，工具体为独立函数"。
- 另有一套同名工具实现族（`0x4946B0`/`0x495BE0`/`0x496460`/`0x496BC0`/`0x4971B0`/`0x4978A0`，仅由注册函数 `sub_498470` 的地址引用命中、无 tools/call 可达路径），属**未接线/遗留实现**，不影响线上行为。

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
- **SAZ 读写实现（新增）**：写入 `sub_434F30`、读取/OPC 清单解析 `sub_4416F0`（schema 见 §5.2-B/C）。
- 文件类型：` (*.saz;*.har)|*.saz;*.har||`（0xAFC04D）；保存/打开对话框经 MFC `CFileDialog`（`GetSaveFileNameA` 0xA5DBD4 → 0x6882E3）。
- 设置键：`TmImpHar`（0xAEE214）。

### 5.2 会话持久化（逐函数：三套格式 + schema）

内存模型：`std::vector<0x210 字节记录>`（§3.2-4）。落盘有三套，全部已定位到函数：

#### A. 会话状态文档 `HTTPDebuggerSession.xml`（MFC `CArchive`）

| 项 | 地址 |
|---|---|
| 保存对话框链 | `0x53A1B0`（`CFileDialog` 0x6862DB / DoModal 0x686D3B，字面量 0xAF029C） |
| 打开对话框链 | `0x4C0760` |
| 文档读写实现 | **`sub_43DBD0`**（0x43DBD0） |

节点/属性（按指令引用顺序取证）：
`LastSave`(0x43DCA4) · `FiddlerVersion`(0x43DCB0) · `AutoResponder`(0x43DCE9) → `State`(0x43DDCB) → `Enabled`(0x43DE34) · `AcceptAllConnects`(0x43DE50) · `Fallthrough`(0x43DE6C) · `UseLatency`(0x43DE88)，布尔以字符串 `true` 写出（0x43DEAB/0x43DEEA/0x43DF29）· `ResponseRule`(0x43DFC3)。
即：该文档是 **Fiddler 兼容的 AutoResponder/会话状态**（`ResponseRule` 同时属过滤/规则子系统的数据载体）。

**`ResponseRule` 子结构解析（本轮细化）**：`sub_43DBD0` 遍历 `[edi+0x18]` 的子元素链表（`[esi+0x24]` 为 next-sibling），以内联 strcmp 对比元素名与 `"ResponseRule"`(0xAE81AC)；命中后：
- `0x43D580` 判定规则可用性（返回 false → `0x43FAB0` 记录偏移 `0x2C` 的错误）；
- `0x4412C0` 初始化解析上下文，`0x43E260` 处理属性/子节点（传入 4 字节缓冲 + 长度 + `&ok`），失败时对 `[record+0x18]` 计数自增；
- `0x42B610` 为字段追加/输出（HAR 与 SAZ 路径共用）。

#### B. SAZ 会话 XML 写入 `sub_434F30`（0x434F30）

节点：`Session`(0x435533) → `SessionTimers`(0x4355C8) · `SessionFlags`(0x435631) → `SessionFlag`(0x43566B/0x4357A1)。
标志编码：属性 `N`(0x435681) / `V`(0x4356BB) / `x-usehttps`(0x4356A5)，值 `true`/`1` 与 `false`/`0` 双形式（0x4356E1/0x4356F9/0x435729/0x43573B）。
计时字段：`ClientBeginRequest`/`ClientDoneRequest`/`ClientBeginResponse`/`ClientDoneResponse`（0x435808–0x43585D）；时间用 `SystemTimeToFileTime`（唯一 IAT）转换。

#### C. SAZ 读取/导入 `sub_4416F0`（0x4416F0）

读 `Session`(0x4418D7) · `SessionTimers`(0x441934) · `PipeInfo`(0x44193B) · `SessionFlags`(0x441942)；
解析 OPC 清单 `[Content_Types].xml`：`Types`(0x441AAA) / `xmlns`(0x441AE8) = `http://schemas.openxmlformats.org/package/2006/content-types`(0x441B22)，条目 `Default`(0x441BF6) + `Extension`(0x441C37/0x441C50) + `ContentType`(0x441C8E/0x441CA7)；
扩展名→类型映射：`htm`→`text/html`、`xml`→`application/xml`、`txt`→`text/plain`（0x441B8D–0x441BB0）；
URL 归一化：`http://`(0x441E1E) / `https://`(0x441EBB) / `/?#`(0x441FAC)。

**所用 XML DOM / 字符串原语（共用，非会话专有）**：

| 原语 | 地址 | 行为 |
|---|---|---|
| 取属性值 | `0x4257D0` | `GetAttribute(name)`，元素名/属性名比较均经此 |
| 找子元素 | `0x426000` | `FindChild(name)`，返回节点指针（0 表示未命中） |
| 解析器复位 / 释放 | `0x427460` / `0x427690` | 每次解析前后成对调用 |
| 设置输入源 | `0x427B30` | 绑定字符串/缓冲区到解析器 |
| 前缀比较 | `0x4310D0` | 定长比较，用于 `http://`/`https://` 判定 |
| 条目校验 | `0x441710` / `0x441790` | OPC `Default` 条目的 `Extension`/`ContentType` 校验 |
| 协议判定 | `0x441DC0` | 返回 **7**(`http://`) / **8**(`https://`) / **0**(其他) 写入 `*out` |
| OPC 条目向量 | 步长 **0x30** | `0x441D60` 遍历，`sub_441D60` 以 `0x2AAAAAAB` 除法确认元素数 |

OPC 条目表为 **3 项定长表**（`add ebx,4; cmp ebx,0xc` 确认）：`htm`↔`text/html`、`xml`↔`application/xml`、`txt`↔`text/plain`。

#### D. 设置键
`TmSessions`（0xAEE120）：引用 0x4B6406、0x4F3E34/0x4F3E47。
注意：`0x4B5D00` 同一函数内既有 `TmSessions` 引用（0x4B6406），也有**授权/统计上报**（`TmLicOk`/`TmNag`/`FirstRunDate`/`&f=`/`&m=`/`&d=`/`&ver=10.11`），因此不能把该函数整体当作"会话列表管理"；`0x4F32CC` 是**启动装配**（`Local\HttpDebuggerSingleInstance`、`Global\HttpDebuggerIpcSettingsResult`、`\settings.xml`、WSAStartup/CoInitialize），与会话列表无关。

> 更正：旧版"无专有持久化文件"作废；`Session`/`SessionTimers`/`SessionFlags` 属 **SAZ 会话 XML**，`LastSave`/`AutoResponder` 属 **`HTTPDebuggerSession.xml`**，二者不是同一格式。

#### E. 持久化簇其余函数（本轮补齐）

**SAZ 归档布局（`0x433E00`，真正的条目命名器）**：`[Content_Types].xml`、`_index.htm`、`raw/`、`_c.txt`、`_s.txt`、`_m.xml`、`_w.txt`、`_g.txt`、`/`、`source`、`Host`、`http://`/`https://`/`/?#`。
**归档名净化（`0x42E750`）**：屏蔽 Windows 保留设备名 `CON`/`PRN`/`AUX`/`NUL`/`COM`/`LPT`，分隔符 `/`，类型标记 `archive`（`WideCharToMultiByte`）。
**HAR 文档伙伴（`0x438E80`）**：与 `0x438F20` 配对产出 `log`/`version`/`1.1`/`1.2`/`entries`/`source`。
**导入分派与设置**：

| 函数 | 地址 | 语义 |
|---|---|---|
| `sub_53A889` | 0x53A889 | 按扩展名分派 `xml`/`saz`/`har`（`MessageBoxA` 报错） |
| `sub_53ADE2` | 0x53ADE2 | `har`/`saz` 分支入口 |
| `sub_53AFB0` | 0x53AFB0 | 导入命令：设置键 `TmImpHar` / `TmImpFid`（HAR 与 Fiddler 两路），`RedrawWindow` 刷新 |
| `sub_53B5D0` | 0x53B5D0 | `FiddlerClassicImportOfferState` + `Settings`：一次性导入提示状态 |
| `sub_53C4B0` | 0x53C4B0 | `HTTP Debugger Settings.xml` 读写（`SetTimer`/`KillTimer`/`IsWindow`） |
| `sub_449220` | 0x449220 | 导入源标签 `Fiddler Classic` |

**F. 域清单处置批次（session 域 14 个，按类）**

XML 读写原语：

| 函数 | 地址 | 语义 |
|---|---|---|
| `sub_411020` | 0x411020 | `HttpDebuggerSession` 文档写出（DOM：`0x427460` 复位 → `0x4277E0` → `0x426000` 找子元素） |
| `sub_4111B0` | 0x4111B0 | 同文档读入（`0x427B30` 绑定输入 → `0x426000`） |
| `sub_426920` | 0x426920 | XML 序言：`<?` + `xml version="1.0" encoding="UTF-8"` |
| `sub_429610` | 0x429610 | 样式/模式头：`xml-stylesheet`、`http://www.w3.org/1999/XSL/Transform`、`XMLSchema`/`XMLSchema-instance`、`schemaLocation` |

会话命令与工具：

| 函数 | 地址 | 语义 |
|---|---|---|
| `sub_539FF0` | 0x539FF0 | 会话保存命令（`HTTPDebuggerSession.xml`，`MessageBoxA` 报错） |
| `sub_4C06A0` | 0x4C06A0 | 会话打开命令（`DestroyWindow` 旧窗口 + `0x45D630`） |
| `sub_4B09B0` | 0x4B09B0 | `get_transaction` 参数解析：`id`/`side`/`request`/`response`/`toFile` |
| `sub_4B1190` | 0x4B1190 | 事务查找助手：`id` + `transaction %u is not in the session`（curl/search 共用） |
| `sub_4F58C7` | 0x4F58C7 | 日志上报：`%s/tools/sharelogs.aspx?ver=%s&sn=%s&id=%s`、`Content-Type: application/xml`、`POST`/`GET` |
| `sub_4F53A0` | 0x4F53A0 | 样例请求生成：`/samples/json`、`/samples/xml`、`User-Agent: `、`POST` |

MIME/类型检测（共享，非持久化核心）：

| 函数 | 地址 | 语义 |
|---|---|---|
| `sub_506678` | 0x506678 | JSON/XML 类型识别：`application/json`、`text/json`、`x-json`、`+json`、`xml` |
| `sub_501680` | 0x501680 | MIME 表：`content-type:`、`txt`、`css`、`x-json-stream`、`java-archive` |
| `sub_4FCA50` | 0x4FCA50 | 内容类型右键菜单：`application/json`/`application/xml`/`http://mysite.com/soap/action`、`CreatePopupMenu`/`AppendMenuA` |
| `sub_51FDE0` | 0x51FDE0 | 导入提示 UI（`Fiddler Classic`、`GetParent`/`IsWindow`） |
| `sub_53F6D0` | 0x53F6D0 | 导入提示菜单：`FiddlerClassicImportOfferState`、`CheckMenuItem`、`Redirect` |
| `sub_576290` | 0x576290 | 视图 XML 开关（`xml`、`IsWindow`） |
| `sub_520310` | 0x520310 | 导入进度/状态：`File`、`Contents`、`%u/%u`、`%u`（`IsWindow`） |

> **域清单结论（可复跑 `_raw_ui/domain_pending.py`）**：session 域 48 个命中 → **47 已逐函数记录**，仅剩 1 个（`0x520310`，本轮已补，属进度显示）→ **0 待办**；WS/SSE 域 28 个命中 → **19 已记录**，另 9 个经核对为**误命中**（JSON-RPC `message` 处理器 `0x4908D0`/`0x49C280`/`0x4A9FA0`、MFC 布局串 `0x524640`/`0x529F80`/`0x528560`、图标字体 `0x4BDBC0`、功能提示 `0x534900`、测试串 `0x61DCD0`）。两个字符串域的锚点级覆盖**已清零**。
| 函数 | 地址 | 语义（字面量/调用证据） |
|---|---|---|
| `sub_43D710` | 0x43D710 | SAZ 路径展开与版本串：`FILE%\`、`%USERPROFILE%\`、`%\`、`/`、`_s.txt`、`.saz#raw/`、`Fiddler %s %u.%u`、`true`/`false` |
| `sub_43FE90` | 0x43FE90 | XML 导入源处理：`xml`、`source`（`0x4407E0`/`0x4408C0`/`0x440950`） |
| `sub_441D60` | 0x441D60 | 请求行/URI 归一化：`http://`、`https://`、`/?#`、`HTTP/1.1`、`Transfer-Encoding`、`Content-Length` |
| `sub_4428B0` | 0x4428B0 | Composer Scratch 会话：`scratch`、`Composer Scratch`、`source` |

**UI 侧只写不读的键**：`slHosts`(0xAE8274)、`iFilterActions`(0xAE827C) 在整库仅被 `sub_43DBD0`（0x43F138/0x43F153）引用 → 由 UI 写出、消费方在服务端/驱动；`Settings`(0xAE8268) 另有 `0x4F32CC`/`0x4F4230`/`0x5274C0` 读取点，而 `Settings`(0xADAF8C) 是 **MCP 设置**读取（`sub_4ADC50`/`sub_4AE5E0`/`sub_4AF1F0`/`sub_4AF5E0`/`0x4B07C0`/`0x4B07E0`）。

**`ResponseRule` 元素读取（0x43E384–0x43E42A，逐个元素分派）**：

| 元素 | 取属性调用 | 结果槽 |
|---|---|---|
| `Action`(0xAE81C4) | `0x426E70` → 非空则 `0x4257D0` 取文本 | `[ebp-0x148]` |
| `Enabled`(0xAE8160) | 同上 | `[ebp-0x130]` |
| `Headers`(0xAE81D4) | 同上 | `[ebp-0x140]` |
| `Body`(0xAE81DC) | 同上 | `[ebp-0x144]` |
| `Latency`(0xAE81CC) | 同上 | 后续槽 |

**关键语义**：`0x426E70` 未命中时把槽写 **0（NULL）**，命中才写文本指针 → **"元素缺失"与"空字符串"在内存中可区分**（`Enabled` 缺失 ≠ `Enabled=""`）。

**`LastSave`/`ExtensionVersion`/`FiltersEnabled`/`SimpleFilter` 组读取（0x43EF94–0x43EFF7）**：先构造 3 元素键表 `LastSave`(0xAE8144)、`ExtensionVersion`(0xAE8234)、`FiltersEnabled`(0xAE8248)，随后以 `SimpleFilter`(0xAE8258) 做内联比较分派，未命中跳 `0x43FA38`（下一分支）。

**`Settings` 读取路径（默认值表，0x43F0AC–0x43F17C）**：
`sub_43DBD0` 遍历子元素并逐个按名分派；命中 `Settings`(0xAE8268) 后：
`0x43D500`（进入 Settings 块）→ `0x43D680`（属性扫描）→ `0x426EC0("FiltersEnabled")` → `0x43D880` 应用，随后用 **{键, 默认值} 表**兜底：

| 键 | 默认值 |
|---|---|
| `slHosts` | 空串（0xAD965E） |
| `iFilterActions` | `"0"`（0xAE7F4C） |
| `iResponseType` | `"0"`（0xAE7F4C） |

即：**缺失键使用上表默认值**，与写出侧默认一致（`iFilterActions=0`、`iResponseType=0`）。

### 5.3 Fiddler 会话 JSON（`0x572444`）

同一记录在 JSON 侧由 **`0x572444`** 输出，字段（按引用地址）：

| 组 | 字段 |
|---|---|
| 请求行 | `Scheme`、`Version`、`ServerName`(0x5724E6)、`UrlPath`(0x572500)、`ExtraInfo`、`Method` |
| 尺寸 | `TotalSentSize`(0x572557)、`TotalRecvSize`、`TotalSize`、`ContentSize` |
| 计时 | 数值以 `%.17g`(0xAE721C，引用 0x572869/0x572922/0x5729D6) 格式化（双精度无损） |
| 实体 | `Request`/`Response` + `ContentType` |
| 标识 | `id`、`clientId`、`serverId`、`connectionId`、`streamId`、`protocolVersion`、`processId`、`user`、`application`、`comment`、`is64bit`、`isClient`、`ip`、`url`、`status` |
| SSE | `sseEvents`(0x574736) 等 |

> 该函数在 `functions.txt` 中被误标为 `nullsub_68`（符号缺失），实际是会话→JSON 序列化主体；`0x570204`（消息 JSON）首地址作为 slot 出现在 vftable `0xB092D8`（COL 指向 `.?AVCURLConvertDlg@@`），仅作数据点记录，未据此推断类继承。

### 5.4 交易 JSON 完整字段顺序（`0x572444`，按发射顺序）

**顶层（PascalCase，Fiddler 兼容视图）**：
`Scheme`(0x5724B1) · `Version`(0x5724CB) · `ServerName`(0x5724E5) · `UrlPath`(0x5724FF) · `ExtraInfo`(0x572519) · `Method`(0x572533) · `TotalSentSize`(0x572556,`%d`) · `TotalRecvSize`(0x572604,`%d`) · `TotalSize`(0x5726C6,`%d`) · `ContentSize`(0x57277A,`%d`) · `%.17g`(0x572868) · `Request`(0x572A5C)+`ContentType` · `Response`(0x572A8E)+`ContentType`

**顶层（小写标识组）**：
`id` · `clientId` · `serverId` · `connectionId` · `streamId` · `protocolVersion` · `processId` · `user` · `application` · `comment` · `is64bit` · `isClient` · `ip` · `url` · `status`(0x572FAB) · `isError` · `isModified` · `isWebsocket` · `isBookmarked`

**顶层（小写镜像组）**：
`scheme` · `version` · `serverName` · `urlPath` · `extraInfo` · `method` · `requestContentType` · `responseContentType` · `totalSentSize` · `totalRecvSize` · `totalSize` · `contentSize` · `offset` · `duration` · `speed` · `isGrpc` · `negotiatedAlpn` · `isSse`

**SSE 组（0x573803–0x573AF9）**：
`sseFinalResponseStateReceived` · `sseSummaryReceived` · `sseTotalEvents` · `sseFirstEventNumber` · `sseLastEventNumber` · `sseCapturedBytes` · `sseLastEventId` · `sseCompletionReason` · `sseIssueFlags` · `sseEndedCleanly` · `sseWasTruncated`

**`timings` 子对象**（0x573B3C–0x573D1B，逐项重复外层键名）：`conStart` · `conEnd` · `sendStart` · `sendEnd` · `recvStart` · `recvEnd`

**`request` 子对象**（0x573D5A–0x574209）：
`contentSizeRaw` · `contentSizeUnzip` · `webSocketBytesOnWire` · `contentType` · `grpcService` · `grpcMethod` · `grpcEncoding` · `grpcAcceptEncoding` · `grpcMessageCount` · `header` · `metadataRaw` · `grpcMessages` · `content`

**`response` 子对象**（0x574269–0x574735）：
`statusCode` · `contentSizeRaw` · `contentSizeUnzip` · `webSocketBytesOnWire` · `contentType` · `grpcStatus` · `grpcMessage` · `grpcMessageCount` · `header` · `metadataRaw` · `trailersRaw` · `grpcMessages` · `content` · `sseEvents`

> 由此可确认：**gRPC 字段集 = {service, method, encoding, acceptEncoding, messageCount, message, status, messages, metadataRaw, trailersRaw}**；`duration` 为顶层字段（`timings` 只给绝对时间点），与 §4.3 的 `durationMs` 属不同层。

**条件发射规则（本轮逐分支考证）**：

| 条件 | 判定指令 | 效果 |
|---|---|---|
| gRPC 字段组 | `mov edx,[edi+0xE0]; test edx,edx; je 0x573F22`（0x573EB0–0x573EB8） | `[edi+0xE0]==0` 时**整组跳过**（`grpcService` 起） |
| `response.content` | `0x570390(edi+0x2C8)` 返回 false → `je 0x574226`（0x574711） | 无内容/编码失败则不写 `content` |
| `response.sseEvents` | `[edi+0x210] != [edi+0x214]`（0x574719–0x574725） | **事件数组为空时不写** |
| `isSse` | `cmp [edi+0x1CC],0; setne`（0x5737D5） | 布尔由记录标志导出 |
| `sseFinalResponseStateReceived` | `cmp [edi+0x1D0],0; setne`（0x57381E） | 同上 |

**子序列化器**（`0x572444` 内调用）：`0x570390` = 内容写出（返回 bool）、`0x5709B0` = `grpcMessages` 数组、`0x570D90` = `sseEvents` 数组；`0x41D5F0` = 字符串→JSON 值、`0x41E730`/`0x41DC50`/`0x41DB90` = 置键/入域/出域。

**会话对象字段偏移（由上述指令读出）**：`+0xE0` gRPC 存在标志、`+0x1BC` grpcMessages 向量、`+0x1CC`/`+0x1D0` SSE 状态标志、`+0x210`/`+0x214` sseEvents 向量首尾、`+0x2C8` 内容缓冲、`+0x3B0`/`+0x3C4` 请求 ContentType。

## 6. 会话窗口与视图层

### 6.1 会话窗口

- 窗口类名 `HttpDebuggerSession`（0xAD90B8）；创建/查找（`FindWindow` 类调用 0x426000/0x425600）用于多会话窗口复用。

### 6.2 视图层（MFC）

- 框架类：`CFrameWnd` / `CView` / `CDialog`（MFC 静态链接符号齐全）；预览视图 `CPreviewViewEx`；输入控件 `CMFCMaskedEdit`、`CXT*`（Toolkit Pro）控件；图像 `CxImage`/GDI+。
- 主框架初始化调用 IPC 初始化（0x4F35A7 → `sub_4167A0`）。
- 表格/详情/过滤为 MFC 视图组合；逐控件行为属 UI 表现层，不影响协议/数据规格。

### 6.3 WebSocket / SSE（模型已完整枚举）

**帧模型字段**（字面量池 0xAD904C–0xAD90A8，按地址顺序）：

| 字段 | 地址 | 字段 | 地址 |
|---|---|---|---|
| `IsText` | 0xAD904C | `OpCode` | 0xAD9074 |
| `PacketId` | 0xAD9054 | `Final` | 0xAD907C |
| `IsWebSocket` | 0xAD9060 | `Compress` | 0xAD9084 |
| `Timing` | 0xAD906C | `Masked` | 0xAD9090 |
| `PayloadDecoded` | 0xAD9098 | `PayloadBase64` | 0xAD90A8 |

**消息/流模型**：`Message`(0xAD9100)、`Direction`(0xAD9108)、`Number`(0xAD9114)、`Size`(0xAD911C)、`Compressed`(0xAD9124)、`ParseSucceeded`(0xAD9130)、`Encoding`(0xAD9140)。

**SSE 模型**：`SseEvents`(0xAD914C)、`StreamId`(0xAD9158)、`HasEventId`(0xAD9164)、`HasEventType`(0xAD9170)、`EventId`(0xAD9180)、`EventType`(0xAD9188)、`Data`(0xAD9194)，字节转义 `%02X`(0xAD919C)。

**实现函数**：

| 函数 | 地址 | 语义 |
|---|---|---|
| `sub_409260` | 0x409260 | 整型属性读取（`0x426E70` 取属性 → `0x4257D0` 取值 → `%d`/`0x4292F0` 解析，缺省回退）——`OpCode` 等字段入口 || `sub_40A5A0` | 0x40A5A0 | `Compressed`（per-message-deflate）标志处理 |
| `sub_40B240` | 0x40B240 | SSE 事件解析（`SseEvents`/`HasEventType`/`EventType`） |
| `sub_558DC0` | 0x558DC0 | WebSocket 握手扩展协商：`sec-websocket-extensions`、`x-webkit-deflate-frame`；不支持时报 `x-webkit-deflate-frame is not supported` |
| `sub_54ACF0` / `sub_54B6C0` / `sub_54B960` | 0x54ACF0 / 0x54B6C0 / 0x54B960 | WebSocket/SSE 视图（列表/详情） |
| `sub_54D0A0` / `sub_54E2F0` | 0x54D0A0 / 0x54E2F0 | 视图刷新（`IsWindow`/`SendMessageA`/`GetClientRect`） |
| `sub_4B5B90` | 0x4B5B90 | 设置键 `TmMsgSse`(0xAEE17C) 消费 |
| `sub_4C9350` | 0x4C9350 | `SSE` 标签/视图绑定 |
| `sub_503B82` | 0x503B82 | gRPC 头解析：`content-type: application/grpc`、`grpc-status:`、`grpc-message:` |
| `sub_503E30` | 0x503E30 | 协议/流标签格式化：`HTTP/1.0`…`HTTP/3`、`gRPC `、` / gRPC `、`STATUS_`、`HTTP`、`, `、`  [` |
| `sub_55E1B0` | 0x55E1B0 | WebSocket 视图辅助（`0x556F60`/`0x55D850`/`0x55ED70`/`0x55DBE0`） |
| `sub_4A77D0` | 0x4A77D0 | 会话统计序列化（B 族，键集与 `0x4A7840` 相同：`transactionCount`…`grpcCount`/`hosts`/`methods`） |
| `sub_553C74` | 0x553C74 | gRPC 状态格式化：`grpc-status:`、`STATUS_`、`%d %s`、`x-exhdr-method` |
| `sub_556810` | 0x556810 | gRPC 请求标签：`%u`、`RPC`、`Accept-Encoding`、`gRPC` |

> **更正（本轮）**：此前"无帧级解析"的结论作废——本二进制含完整 WS 帧模型（`OpCode`/`Final`/`Masked`/`Compress`/`PayloadDecoded`），只是 MCP 侧仍按拼接字节返回（§4.3）。

**WS/SSE 消息 JSON 序列化（`0x570204`，camelCase）**：`isText`(0x570540)、`packetId`、`isWebSocket`、`timing`、`opCode`(0x570698)、`final`、`compress`、`masked`、`payloadDecoded`、`payloadBase64`(0x57082E)、`content`、`direction`、`number`、`size`、`isCompressed`、`parseSucceeded`、`encoding`、`rawPayloadBase64`、`streamId`、`hasEventId`、`hasEventType`、`eventId`、`eventType`(0x571114)、`data`。
（XML/SAZ 侧用 PascalCase `OpCode` 0xAD9074，JSON 侧用 camelCase `opCode` 0x570698——两套命名并存。）

**视图函数语义**：

| 函数 | 地址 | 语义 |
|---|---|---|
| `sub_54ACF0` | 0x54ACF0 | 标签/模式切换：`WebSocket`/`TmMsgSse`/`SSE`/`TmMsgGrpc`，`__mbscmp` 比较 |
| `sub_54B6C0` | 0x54B6C0 | `gRPC`/`WebSocket` 子视图分派 |
| `sub_54B960` | 0x54B960 | 消息列表渲染（`0x54EE10`/`0x54EF00`/`0x4B0360`） |
| `sub_54D0A0` | 0x54D0A0 | 视图刷新主体（`IsWindow`/`SendMessageA`/`GetClientRect`/`KillTimer`，含 `___RTDynamicCast`） |
| `sub_54E2F0` | 0x54E2F0 | 刷新辅助（`0x66FD20` + 多次 `SendMessage`） |

**刷新逻辑（`0x54D0A0`，本轮细化）**：

1. `[edi+0xB08]` → `0x7D7B00`（窗口句柄→对象）→ 虚表槽 `+0x58` → `___RTDynamicCast`（类型描述符 0xBA0BB0/0xBA0BD0）取视图对象；
2. `[view+0x78]` = 当前选中序号（1-based），与条目向量 `[edi+0x1048]`/`[edi+0x104C]` 交叉校验：**条目步长 0x60**（`0x2AAAAAAB` + `sar 4`）；
3. 校验失败则线性扫描首字段匹配项，落 `[edi+0x1090]` = 选中条目 id；
4. `[esi+0x5C]`/`[esi+0x40]`→`[+0x20]` 取条目子状态；
5. `[edi+0x1098]` 与 `"WebSocket"` 用 `__mbscmp` 比较 → 决定 WebSocket / SSE / gRPC 渲染分支。

`0x54E2F0` 为逐行刷新：循环调用 `0x66FD20`（行更新）并以 `__mbscmp` 判定模式。

**行/项访问器**：`0x54EE10`、`0x54EF00` 经 `0x54EFB0`/`0x54F0F0`/`0x54F280`/`0x54FD50` 取值，越界走 `__CxxThrowException`（std::vector::at 语义）。

**渲染/方向标记**：

| 函数 | 地址 | 语义 |
|---|---|---|
| `sub_54C570` | 0x54C570 | 消息方向标记 `->`（客户端→服务端）/ `<-`（反向），`IsWindow`/`SendMessageA` 驱动列表 |
| `sub_54B060` | 0x54B060 | 视图定时器/重绘（`IsWindow`/`KillTimer`/`SendMessageA`） |
| `sub_54B370` | 0x54B370 | 绘制辅助（MFC 绘图 `0x7CDD60`/`0x7D3B50`） |

**刷新调用链（本轮补齐 7 个节点）**：

```
0x54CF50 (绘制/尺寸处理, MFC 0x7E15B0/0x7DE7B0/0x7D73A0 + ___RTDynamicCast)
0x54C3A0 (通知/刷新派发, 0x54C0F0/0x549E50/0x54BFE0/0x54A2F0/0x54E7E0/0x54C480)
        └→ 0x54D0A0 (刷新主体)
              └→ 0x54E2F0 (逐行刷新 0x66FD20)
                    └→ 0x54B960 (渲染 0x4B0360 + 行访问)
                          ├→ 0x54EE10 / 0x54EF00 (行访问器)
                          ├→ 0x54F5D0 (行模型构建, 0x54F4F0 + 0x4B0360)
                          ├→ 0x54F280 (列表构建 0x550410 + 0x54FD50)
                          └→ 0x54FD50 (小工具 0x4B0360 + 0x54F4F0)
0x54EFB0 / 0x54F0F0 (向量元素取/拷: 0x54FF40 / 0x54F4F0 + 分配器 0x66EDD3)
```

### 6.4 规则引擎（6 类规则，逐函数）

| 规则类型 | 设置键 / 地址 | 规则对话框 |
|---|---|---|
| AutoResponder | `Settings\AutoResponder`(0xAF160C) · `Settings\AutoResponderRule`(0xAF1A48) | `sub_4CDA10` / `sub_4D21F0` / `sub_4D00A0` |
| Highlighting | `Settings\HighlightingRule`(0xAF34FC) | `sub_4E0840` / `sub_4DEF30` |
| HTTP Filter | `Settings\HttpFilterRule`(0xAF3BDC) | `sub_4E3C20` / `sub_4E2750` |
| HTTP Modifier | `Settings\HttpModifierRule`(0xAF6028) | `sub_4FA270` / `sub_4F92E0` |
| Capture Only | `Settings\CaptureOnlyRule`(0xAF81C8) | `sub_50DD40` |
| Redirector | `Settings\RedirectorRule`(0xB08340) | `sub_569A00` / `sub_568A90` |

- **规则导入解析**：`sub_4292F0` — 错误码 `invalid-rules-source`(0xAE7BA8)、`unsupported-rule`(0xAE7BC0)、`unsupported-rule-matcher`(0xAE7BD4)、`unsupported-rule-action`(0xAE7BF0)。
- **规则模型/配置**：`sub_466EA0`（`Rule` 0xAE9350 + `AutoResponder`）、`sub_468530`（`RulesProfiles` 0xAE9468 + `rules profile id space exhausted` 0xAE9CE0）、`sub_469640`、`sub_46A53C`（`Rule`+`CaptureOnly` 0xAE9524）、`sub_46CCD0`、`sub_4476C0`（`rules` 0xAE8678）、`sub_521700`。
- **规则命中反馈**：`diagnose_capture` 返回 `filterRuleCount`(0xAEB29C)、`filteredRequestCount`(0xAEB2AC)、`filterRuleHits[].hits`(0xAEB2C4/0xAEB2CC)，finding 文案见 0xAED004–0xAED094（`filter_rules_dropped`）。

**规则交互路径 `sub_521700`（0x521700）**：`%u %s` 格式化计数 + 规则名，`request`/`rules` 文案，`MessageBoxA` 提示 + `PostMessageA` 通知宿主（用于"规则命中/被丢弃"的交互反馈）。

**AutoResponder 匹配语法（`sub_43DBD0` 内字面量，按地址）**：

| 前缀/字段 | 地址 | 含义 |
|---|---|---|
| `METHOD:` | 0x43E??（见串序） | 按 HTTP 方法匹配 |
| `NOT:` | 同上 | 取反 |
| `REGEX:` | 同上 | 正则匹配 |
| `HEADER:` | 同上 | 按请求头匹配 |
| `URLWITHBODY:` | 同上 | URL+body 匹配 |
| `EXACT:` | 同上 | 精确匹配 |
| `FARX` | 同上 | Fiddler 归档扩展标记 |
| `Match` / `Action` / `Latency` / `Headers` / `Body` | — | 规则节点：匹配项 / 动作 / 延迟 / 注入头 / 响应体 |

相关开关键：`FiltersEnabled`、`SimpleFilter`、`ExtensionVersion`、`slHosts`、`iFilterActions`。

**`Settings` 块（Fiddler 兼容过滤/改包开关，`0x43EFAA`–`0x43F57D`，含默认值）**：

| 键 | 默认 | 键 | 默认 |
|---|---|---|---|
| `iResponseType` | 0 | `iShowOnlyZone` | 0 |
| `bHideSvcHost` | false | `bBreakContentType` / `sBreakContentType` | false / — |
| `bHideNonIE` | false | `bFlagRequestHeader` / `sFlagRequestHeader` | false / — |
| `bBreakPost` | false | `bDeleteRequestHeader` / `sDeleteRequestHeader` | false / — |
| `bBreakXHR` | false | `bSetRequestHeader` / `sSetRequestHeader` / `sSetRequestHeaderValue` | false / — |
| `bBreakQueryString` | false | `bFlagSetCookie` | false |
| `bRequestURLFilter` / `sRequestURLFilter` | false / — | `bFlagResponseHeader` / `sFlagResponseHeader` | false / — |
| `bHideIfURLContains` / `sHideIfURLContains` | **true** / — | `bDeleteResponseHeader` / `sDeleteResponseHeader` | false / — |
| `bHideRedirects` | false | `bSetResponseHeader` / `sSetResponseHeader` / `sSetResponseHeaderValue` | false / — |
| `bHideSuccess` | false | `bHideNon2xx` | false |
| `bHide304` | false | `bHide401` | false |
| `bUseMinSize` / `iMinSize` | false / 0 | `bUseMaxSize` / `iMaxSize` | false / **1000** |
| `bBlockScript` | false | `bHeatMap` | false |
| `bBlockImages` | false | `bBlockFlash` | false |
| `bBlockCSS` | false | `FFX`（尾部标记） | — |

> 该块同时是 **HTTP Filter / HTTP Modifier 规则的持久化载体**：`b*`=开关、`s*`=配套字符串、`i*`=整数阈值。

**规则匹配原语（本轮）**：

| 函数 | 地址 | 语义 |
|---|---|---|
| 启用判定 | `0x43D580` | `[obj+0xEC]` 非空 **且** 该字符串非空（`0x455E00` 判空）→ true |
| 大小写不敏感比较（带偏移） | `0x43D5A0` | 逐字节把 `A-Z` 折叠为 `a-z`（`sub 0x41`/`add 0x20`）后比较 `s1[i]` 与 `s2[i+offset]`；长度越界即 false |
| 判空 | `0x455E00` | 读首字节即返回 |
| 条目描述符构造 | `0x4412C0` | 初始化 5 个 `std::string`（+0x00/+0x24/+0x3C/+0x54/+0x6C），`+0x18=1`，`+0x1C/+0x20=0` |
| `[Content_Types].xml` 判定 | `0x4413D0` | 长度 0x13 + `0x412930` 比较 |

### 6.5 证书 / CA

| 函数 | 地址 | 语义 |
|---|---|---|
| `sub_489800` | 0x489800 | PEM 字段重置/清空：操作 `std::string`（指针 +0x80、缓冲 +0x84、长度 +0x94、容量 +0x98），释放旧堆缓冲后回到 SSO 态（`len=0`、`cap=0xF`、首字节 0）；BEGIN/END 标记由调用方拼接 |
| `sub_48ABCC` | 0x48ABCC | Java 信任库导入：路径 `\jre\lib\security\cacerts`(0xAD9FB4) / `\lib\security\cacerts`(0xADA268)，`keytool` 参数 ` -importcert -noprompt -trustcacerts -alias httpdebugger -file "`(0xAE9E10) |
| `sub_4978A0` / `sub_4A9FA0` | 0x4978A0 / 0x4A9FA0 | 安装状态 `sslCertificateInstalled`(0xAEB284) 与 `ssl_certificate_missing`(0xAECFEC) finding + 安装指引 |
| `sub_439E30` | 0x439E30 | `ssl`(0xAE80D0) 标志落盘（与 SAZ `x-usehttps` 对应） |

### 6.6 授权 / 激活（仅结构化记录）

| 函数 | 地址 | 语义 |
|---|---|---|
| `sub_4B5D00` | 0x4B5D00 | 状态+统计聚合：`TmLicOk`、`TmNag`、`FirstRunDate`、`%lld`、`TmSessions`、`TmCap`、`TmCrashed`、`TmHttps`、`TmAdv`；拼统计串 `&f=`/`&m=`/`&d=`/`&ver=10.11` |
| `sub_4B5CC0` | 0x4B5CC0 | `TmNag` 计数读写（`0x4B5D30`） |
| `sub_4B2E80` | 0x4B2E80 | 打开许可页 `https://www.httpdebugger.com/license?license=`（`0x4B5B00`/`0x4B5E00`） |
| `sub_4B4240` | 0x4B4240 | 激活流程（定时器 + 线程 + 消息框）：模板 `%s/tools/activate2.ashx?systemid=%d&systemid1=%d&systemid2=%d&systemid3=%d&hash=%s&ver=%s&sn=%s`、`nohash`、`SubscriptionEnds`、续费页 URL |
| `sub_522460` | 0x522460 | 激活请求构造：同上模板 + `c:\`（系统盘）+ `GetVolumeInformationA`/`GetVersion` → 机器指纹四段 + 版本 |
| `sub_4F32CC` | 0x4F32CC | 启动装配：`Local\HttpDebuggerSingleInstance`、`\settings.xml`、`ListBoxX`、`MadeForNet`、`FirstRun`、`AppVer=1.0.0.1`、`DockingPaneLayouts`、`TmCleanExit`/`TmCrashed`/`TmSessions`/`TmInst`；`WSAStartup`/`CoInitialize`/`RegisterClassExA` |
| `sub_4B45A0` | 0x4B45A0 | **激活工作线程体**（由 `0x4B4240` 在 0x4B4498 以 `CreateThread` 启动）：持有同一 `activate2.ashx` 模板、`nohash`、`-`、`SubscriptionEnds`、续费页 URL；`MessageBoxA` 报告结果、`SetTimer` 安排重试；底层请求经 `0x459810`（URL 传输），字符串处理 `0x9F8A4C` |

> 按既定约束：仅记录校验与上报结构，**不做绕过/伪造分析**；`激活.exe` 不逆向。

## 7. 关键地址

| 地址 | 内容 |
|---|---|
| 0x49E510 | JSON-RPC 方法调度（server/discover、initialize、tools/list、tools/call） |
| 0x49CAB0 | initialize 校验 |
| 0x49D2D0 | tools/list 处理 |
| 0x49DAD0 | tools/call 处理（解析 name/arguments） |
| 0x4B1AC0 | tools/call 分派器（按名路由，数据表 0xAED83C 注册；工具体见 §4.3） |
| 0x498470 | 工具注册（`0x498220`，记录步长 0x98）；查表 `0x499680` |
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
| 0x53A1B0 / 0x4C0760 | `HTTPDebuggerSession.xml` 保存 / 打开对话框链 |
| 0x43DBD0 | 会话状态文档读写（LastSave/FiddlerVersion/AutoResponder/State/ResponseRule） |
| 0x434F30 / 0x4416F0 | SAZ 会话 XML 写入 / SAZ 读取+OPC `[Content_Types].xml` 解析 |
| 0x40D150 | SSE 捕获计数（SseCapturedBytes / SseEndedCleanly） |
| 0x570204 / 0x572444 | SSE 序列化簇（eventType / sseEvents / sseEndedCleanly / sseWasTruncated） |

## 8. 证据与复现

- 原始证据：`docs/reverse-engineering/_raw_ui/`（本地、不入库）：functions/strings/imports/string_xrefs/call_edges + 300 函数反编译。
- 导出脚本：[tools/export_ui.py](tools/export_ui.py)。
- 复现：IDA 打开 UI.exe → 运行脚本（或 IDA CLI）→ 读取导出文件。
- **边界状态（v4 已修正）**：旧导出的函数边界残缺问题已在 §16.92 的宇宙重建中修完（IDBA 强制分析表 + EH funclet 孤儿 + 缺口指令边界分类 + 错位入口更正）；`functions.txt` 现为 33,265 行的权威宇宙，`.text` 字节记账 100%（无重叠、无未归属）。

## 9. 覆盖状态（按函数计数核算）

计数来源：`_raw_ui/functions.txt`（**33,265 函数**，宇宙 v4）+ 字符串锚定引用统计（`_raw_ui/subsystem_inventory.py`）。

| 子系统 | 字符串锚点 | 引用数 | 关联函数数 | 已逐函数 | 覆盖深度 |
|---|---|---|---|---|---|
| MCP Server（协议+8 工具） | 18 | 27 | 16 | 16 | **完成**：注册/查表/分派/8 实现体 |
| Engine IPC（3 读 + 3 写通道） | — | — | ~34 | 35 | **完成**：对象布局/环原语/线程/窗口过程 |
| HAR/SAZ | 101 | 80 | 30 | 30 | **完成**：导出器/条目编解码/JSON API/错误码/SAZ 读写 |
| 会话持久化（XML/HAR/SAZ/JSON） | 262 | 334 | 119 | **47** | 三套格式 + JSON 全字段序 + 规则元素读取 + 默认值表；剩 ~99 |
| WebSocket/SSE | 355 | 458 | 106 | **56** | 帧/消息/SSE 模型 + 消息 JSON + 子序列化器 + 刷新/访问器/方向标记（§6.3）；簇内 **8/8 已记录** |
| 过滤/规则 | 92 | 89 | 27 | **23** | 6 类规则 + 导入错误 + 命中统计（§6.4）；剩 4 |
| 证书/CA | 47 | 39 | 8 | **6** | PEM 重置 / Java cacerts / 安装状态 / `ssl` 标志（§6.5）；剩 2 |
| 授权/激活（UI 侧） | 128 | 161 | 40 | **13** | 状态/统计/激活/指纹/启动装配（§6.6）；剩 28 |

**结论**：逐函数条目合计 **≈239 条**（去重后约 228 个函数）；MCP / Engine IPC / HAR-SAZ / 规则 / 证书 / 授权 / WS-SSE 模型均已到函数级。**全进程 100% 仍未达成**：剩余为会话 ~72、WS-SSE ~50、授权 ~26、规则 3、证书 1；586 个无字符串函数已按簇归属（§9.2）并对最大簇（`0x47EFC0` 前向 485 个）做了形状级分组（§9.3），逐函数语义仍待展开，以及 §11 归账中的库内部实现。


### 9.2 无字符串函数的簇归属（本轮，可复跑 `_raw_ui/cluster_nostr.py`）

对 586 个"可达但无字符串"函数做**反向边 BFS**，归属到最近的含字符串祖先（即已记录函数）：

| 归属父节点 | 地址 | 无字符串子函数 | 簇角色 |
|---|---|---|---|
| `sub_47EFC0` | 0x47EFC0 | 83 | JSON DOM 容器内部（`map/set<T> too long`、`invalid hash bucket count`） |
| `sub_468530` | 0x468530 | 27 | 规则配置 Profile（`RulesProfiles`、profile id 耗尽） |
| `nullsub_21` | 0x46A53C | 29 | 规则文档读写（`<HTTPDebuggerPro>`、`HttpFilter`） |
| `sub_4428B0` | 0x4428B0 | 24 | Composer Scratch 会话 |
| `sub_54D0A0` | 0x54D0A0 | 23 | WS/SSE 视图刷新 |
| `sub_489800` | 0x489800 | 22 | 证书 PEM/信任库 |
| `sub_462DB0` | 0x462DB0 | 20 | 规则/会话辅助（`0hF` 格式化族） |
| `sub_55E1B0` | 0x55E1B0 | 17 | WebSocket 视图 |
| `sub_433E00` | 0x433E00 | 16 | SAZ 归档写出 |
| `sub_4717A0` | 0x4717A0 | 14 | 规则匹配编辑器（`Regex`/`Value`/`Action`） |
| `sub_465650` | 0x465650 | 14 | 规则辅助（`0hF`） |
| `sub_40B240` | 0x40B240 | 14 | SSE 事件解析 |
| `sub_4F1030` | 0x4F1030 | 14 | 平台/位数标签（`x86`/`*32`） |
| `sub_43DBD0` | 0x43DBD0 | 11 | 会话状态文档读写 |

合计 586/586 全部归属；每簇的角色由其父节点语义决定。4KB 页热点：`0x44C000`(30)、`0x413000`(16)、`0x41F000`(12)、`0x426000`(11)、`0x411000`(11)。

> 说明：簇归属不等于逐函数说明。它回答"这 586 个函数服务于哪个子系统"，用于把剩余工作量结构化；逐函数仍需按簇展开。


### 9.3 `0x47EFC0` 子树逐函数分组（本轮，可复跑 `_raw_ui/json_cluster.py`）

**先更正口径**：§9.2 的 83 是**反向归属**（这些函数向上最近命中 `0x47EFC0`）；它的**前向**可达子树是 **485** 个函数。两者不是同一集合。

对 485 个函数提取结构指纹（callee 集合 + 小常量），得到 **365 种形状**；多重实例形状如下：

| 指纹（callee / 常量） | 实例数 | 成员（前几个） | 语义推断与证据 |
|---|---|---|---|
| 无 callee、无常量 | 36 | `0x411350`、`0x412BF0`、`0x413AF0`、`0x413C90` … | 叶子 thunk/getter |
| 无 callee、常量 `0x1F` | 22 | `0x411A50`、`0x411A90`、`0x411AD0` … | 以 31 为界的长度/容量助手 |
| 无 callee、常量 `0x0F/0x10/0x1F` | 9 | `0x40BC80`、`0x415240`、`0x416260` … | **std::string SSO**（15=cap、16=size 阈值、31） |
| `0x4134E0` + `0x10` | 6 | `0x438240`、`0x453E40`、`0x476410` … | 字符串赋值（`0x4134E0` 含 `string too long`） |
| `0x43FAF0` + `0x1F` | 6 | `0x4408C0`、`0x440950`、`0x440FA0` … | **文件读取**（`0x43FAF0` 用 `CreateFileW`/`ReadFile`/`CloseHandle`） |
| `0x413360` | 5 | `0x4125C0`、`0x4450F0`、`0x452270` … | 容器/缓冲初始化 |
| `0x412930`+`0x467800`+`0x467D60`+`0x468530`（常量 13/16/28） | 5 | `0x47CBEF`、`0x47CEA7`、`0x47D167`、`0x47D422`、`0x47D6D5` | **规则配置加载**（比较 + `RulesProfiles`） |
| 同上、calls=8 | 5 | `0x47D992`、`0x47DC49`、`0x47DF09`、`0x47E1C3`、`0x47E486` | 同上（同族 10 个实例） |
| `0x43FAF0`、无常量 | 4 | `0x4409E0`、`0x440A10`、`0x44C9E0`、`0x44CA10` | 文件读取重载 |
| `0x44E9A0` + `0x1F` | 3 | `0x44C0F0`、`0x44C8C0`、`0x475450` | 结构拷贝/构造 |

**要点**：
1. 该子树**不是纯 JSON DOM**——它把 JSON/DOM 原语（SSO、字符串、容器）与**规则配置加载**（10 个同形函数，callee 含 `RulesProfiles` 与文件读取）混在一起，说明规则配置是以 JSON/XML 文档形式存储并由这批函数加载。
2. 10 个同形块（`0x47CBEF`–`0x47E486`）实为 **2 族 × 5 字段偏移的内联展开**（详见 §9.4），即规则记录按字段/方向的序列化块。
3. `0x44C000` 页的 30 个无字符串函数多为 SSO/容器助手，属 STL 语义，可按形状批量归类而不必逐个命名。

> 口径：本节给出**形状级分组**（10 组、95 个函数落入多重实例组），仍非逐函数语义；但已把 485 个前向可达函数压缩为可处置的组。


### 9.4 10 个规则加载块逐函数（本轮，§9.3 的后续）

这 10 个块**不是独立逻辑**：每块入处以 `jmp` 从共享前导（A 族 `0x47CA5E`、B 族 `0x47D8A4`）进入，各自带完整 SEH 帧（`push -1` / `push 0xa1bb5b`(A) / `push 0xa1bc9b`(B) / `fs:[0]`）与 0x198 栈帧——属**同一段代码的按字段内联展开**。

| 函数 | 地址 | 大小 | 唯一差异常量（字段偏移） | 族 | 证据 |
|---|---|---|---|---|---|
| `sub_47CBEF` | 0x47CBEF | 0x2B8 | 136 (0x88) | A | jmp 自 0x47CA5E；SEH 帧；callee 0x412930/0x477C00/0x468EA0/0x467800 |
| `sub_47CEA7` | 0x47CEA7 | 0x2C0 | 132 (0x84) | A | 同上；callee 序列与 A 族一致 |
| `sub_47D167` | 0x47D167 | 0x2BB | 84 (0x54) | A | 同上 |
| `sub_47D422` | 0x47D422 | 0x2B3 | 80 (0x50) | A | 同上 |
| `sub_47D6D5` | 0x47D6D5 | 0x2BD | 108 (0x6C) | A | 同上 |
| `sub_47D992` | 0x47D992 | 0x2B7 | 136 (0x88) | B | jmp 自 0x47D8A4；`mov ecx,[edi]; add ecx,0xF0` → 记录基址 +0xF0 |
| `sub_47DC49` | 0x47DC49 | 0x2C0 | 132 (0x84) | B | 同上 |
| `sub_47DF09` | 0x47DF09 | 0x2BA | 84 (0x54) | B | 同上 |
| `sub_47E1C3` | 0x47E1C3 | 0x2C3 | 80 (0x50) | B | 同上 |
| `sub_47E486` | 0x47E486 | 0x2BD | 108 (0x6C) | B | 同上 |

**判读**：
1. 两族（A/B）共享 callee 集合 `0x412930`（字符串比较）、`0x477C00`、`0x468EA0`、`0x467800`/`0x467D60`，仅**一个立即数**不同 → A/B 是**同一算法的两个方向/两个记录基址**（B 族有 `add ecx,0xF0`，基址 +0xF0）。
2. 族内 5 个常量 `0x50`/`0x54`/`0x6C`/`0x84`/`0x88` 是**规则记录的 5 个字符串/字段偏移**；与 §5.2 的 SAZ 条目描述符 5 串（+0x24/+0x3C/+0x54/+0x6C 等）部分重合，说明规则与归档记录共用同一套字符串布局习惯。
3. 因此"10 个规则加载器"应表述为：**2 族 × 5 字段 = 10 个内联块**，而非 10 个独立函数——这修正了 §9.3 的措辞。

> 仍未逐块给出"读/写哪个字段名"的映射（需要跟踪各块内 `0x412930` 的比较对象），这是该组剩余的最后一层。

## 10. 后续深度项（按剩余函数数排序）

### 9.1 调用图展开结果（衍生，可复跑 `_raw_ui/tree_classify.py`）

从 7 个入口（`0x54D0A0`、`0x54B960`、`0x4B5D00`、`0x43DBD0`、`0x4A9FA0`、`0x503B82`、`0x433E00`）做真实 callee 闭包（限应用区 `0x401000–0x600000`）：

| 分类 | 函数数 | 依据 |
|---|---|---|
| 可达合计 | **741** | callee 闭包 |
| 无字符串（纯代码） | 584 | 无 `.rdata` 字符串引用 |
| 其他字符串 | 84 | 未命中分类正则 |
| **本产品逻辑** | **33** | `HttpDebugger`/`Tm*`/`MCP`/`HAR`/`SAZ`/`Rules` 等 |
| MSVC STL | 22 | `too long`/`invalid string position`/`bad allocation` |
| nlohmann JSON | 14 | `is not convertible`/`syntax error`/`Missing '…'` |
| ATL/MFC | 2 | `CAtlArray`/`CElementTraits` |
| zlib | 2 | `invalid literal/length code` 等 |

**本轮新增（14 个产品函数）**：

| 函数 | 地址 | 语义 |
|---|---|---|
| `sub_509E64` | 0x509E64 | SAZ 原始分片文件名：`_request_header.txt`、`_request_content.dat`（模板 `%s%d%s`） |
| `sub_5079D0` | 0x5079D0 | 尺寸字段：`RequestRawSize`/`RawSize` |
| `sub_507A70` | 0x507A70 | 尺寸字段：`RawSize`/`UnzipSize`/`ResponseRawSize` |
| `sub_507B60` | 0x507B60 | 协议标记 `h2`/`h3`/`h3-` |
| `sub_415D90` | 0x415D90 | IPC 写日志（partial packet / no reader progress / waiting for reader space） |
| `sub_55BB20` | 0x55BB20 | WS 控制帧标签：`Ping`/`Pong`（`%s (%d)`） |
| `sub_471CB0` | 0x471CB0 | CA 证书文件名：`HTTP DEBUGGER CA for DEBUG ONLY 3.cer` / `4.cer` |
| `sub_4B4014` | 0x4B4014 | 购买页 URL（`purchase.html?utm_source=app…`） |
| `sub_45ACC0` | 0x45ACC0 | 注册表 `SOFTWARE\MadeForNet\HTTPDebuggerPro\Settings` + `EnableDiagnosticLogs` |
| `sub_45AD40` | 0x45AD40 | 诊断日志路径 `C:\Logs`、`%s\%s.log` |
| `sub_45FBF0` | 0x45FBF0 | 注册表根键 `SOFTWARE\MadeForNet\HTTPDebuggerPro` |
| `sub_483A10` | 0x483A10 | 文件版本读取 `\StringFileInfo\040904e4\FileVersion` |
| `sub_48CDC0` | 0x48CDC0 | 字符集映射 `charset` → `cp%u` |
| `sub_4B5B90` | 0x4B5B90 | 消息标签设置 `TmMsgWs`/`TmMsgSse`/`TmMsgGrpc` |
1. 会话持久化 剩余 ~113（`sub_43DBD0` 输出侧、`sub_4416F0` 逐条目分支）。
2. WS/SSE 视图 剩余 ~75（0x54ACF0 族与 0x572444 序列化簇内部）。
3. 授权 剩余 ~32（仅结构，不做绕过）。
4. 规则 剩余 4（`sub_521700` 交互路径）。
5. 证书 剩余 3。

## 11. 全量函数归账（衍生统计，可复跑）

脚本：`_raw_ui/symbol_class.py`、`_raw_ui/coverage_account2.py`、`_raw_ui/coverage_reach.py`。

### 11.1 符号类别（33,265 个函数，宇宙 v4）

| 类别 | 数量 | 占比 | 依据 |
|---|---|---|---|
| C++ 修饰名（`?...`） | **7,010** | 21.1% | MSVC/MFC/STL/ATL/Concurrency 静态链接符号 |
| 匿名 `sub_*` / `gap_*` | **24,715** | 74.3% | 无符号：应用代码 + 去符号的库内部（含缺口补全 `gap_*` 3,400 个，见 §16.92） |
| 其他具名 | **1,540** | 4.6% | 如 `___std_parallel_algorithms_hw_threads@0_*`（MSVC 并行 STL）、CRT 静态 |

修饰名内部 Top（旧导出统计，仅供直觉参考）：`CWnd` 210、`CMFCToolBar` 170、`std` 158、`CMFCVisualManager` 140、`CMFCVisualManagerOffice2007` 114、`CPaneFrameWnd` 100、`ATL` 98、`CMFCBaseTabCtrl` 95、`CDC` 87、`CMFCPropertyGridCtrl` 86、`COleControlSite` 85、`CDockablePane` 84、`CFrameWnd` 82。

### 11.2 应用域函数（下界）

以"直接引用产品特征字符串"为判据（`HttpDebugger`/`Tm*`/工具 ID/HAR-SAZ 键/`ResponseRule` 等），全库命中 **73 个函数**（72 匿名 + 1 具名），集中在 0x4A1xxx(11)、0x53xxxx(8)、0x52xxxx(7)、0x491xxx(6)、0x461xxx(5)、0x4B1xxx(5)。这是**下界**：不直接引字符串的深层辅助函数不计入。

### 11.3 直接调用可达性（说明为何不能当覆盖率）

从 22 个应用字符串根 + 已知入口做 E8/E9 传递闭包，旧宇宙上仅得 **840/22,894（3.7%）**（宇宙 v4 未重算此指标，结论不变）。原因：MFC 消息映射、虚表分派、静态初始化、注册表回调均不产生直接调用边。**故该指标不可用作覆盖率**，仅证明"不能靠调用图证明 100%"。

### 11.4 结论

- 应用层**行为规格**已覆盖到函数级：MCP/IPC/HAR-SAZ 80 函数逐函数 + 会话/WS-SSE 10 函数（入口+schema）+ 其余子系统锚点。
- "全进程 100%"意味着还要逐函数说明 **7,010 个 MFC/STL/ATL 修饰名函数 + 2.47 万匿名函数中的库内部实现**；这不属于本产品行为规格，且工作量级差约两个数量级。
- 因此需明确口径：**(A) 应用层规格 100%**（当前路线）或 **(B) 全二进制逐函数 100%**（含 MFC/CRT 内部）。口径确定前，本档案按 (A) 推进并保留全部地址证据与归账数据。

## 12. 全函数台账（33,265 / 33,265，逐条可核对）

产物：**[ui-function-ledger.csv](ui-function-ledger.csv)**（33,265 行 + 表头；列：`addr,size,name,class,reachable,documented,role,doc_level,anchor`）。
生成脚本：`_raw_ui/ledger2.py` + `_raw_ui/semantics_reachable.py`（可复跑）。

| class | 函数数 | 其中可达 | 已文档化 |
|---|---|---|---|
| anonymous:no-strings | 20,544 | 4,792 | 3,599 |
| named-other | 4,523 | 326 | 204 |
| library:mfc | 4,303 | 23 | 82 |
| library:cpp-other | 2,489 | 24 | 67 |
| anonymous:other-strings | 956 | 623 | 322 |
| library:atl | 166 | 1 | 3 |
| **product** | 152 | 147 | 71 |
| library:stl | 46 | 38 | 37 |
| library:std | 45 | 6 | 11 |
| library:json | 32 | 31 | 17 |
| library:concurrency | 7 | 3 | 3 |
| library:zlib | 2 | 2 | 0 |
| **合计** | **33,265** | **6,016** | **4,416** |


**文档化列的口径**：`documented=1` 表示该函数起始地址被人工语义覆盖（`hand_semantics_batch*` 的全部键 + 文档条目地址，经容器重映射归一；共 **4,416** 个函数）。`findings.json` 的人工语义键共 2,782 个地址，其中 2,655 个为函数起点、127 个已按 `hand_semantics_remap` 归并到容器函数起点。条目数 ≠ 函数数，不可混用。

### 12.1 口径与限制（必须与上表一起读）

1. 台账保证：**每个函数恰有一个 class + 可达标记 + 首个字符串锚点**，合计精确等于 33,265——即"全函数已入账"。
2. `product` 现为 **152**（锚点判据；v4 缺口补全后新增引用产品串的补全函数），人工语义覆盖 71 个；台账是**自动判据**，档案是**人工结论**，不互相替代。
3. `reachable` 现为 **20 个入口 + .rdata/.data 中全部 UI 段函数指针**（vtable/消息映射/处理器表/EH funclets 表）的调用闭包 = **6,016 个**；仍未覆盖"计算得到的函数指针"，因此可达 0 不等于死代码。
4. `functions.txt` 为宇宙 v4 权威表（33,265 行）；此前"少数已文档化地址不在其中"的问题已由缺口补全消除（`0x4ACC30` 等旧遗漏地址现已在表内或落在已归账容器内）。
5. 因此本节的"100%"含义是：**函数级归账 100%**；语义级逐函数说明见 §15.1（6,016 个可达函数各一行，verified 6,016 / derived 0，可达集已全部人工撰写）。

## 13. product 档收尾（旧口径 97/97；宇宙 v4 后为 152 类 / 71 已文档化，见下）

台账 `product` 类共 **97** 个函数（含分类收敛后新增的 `0x401140`、`0x497120`），本轮补齐最后 **28** 个：

| 函数 | 地址 | 语义（字面量/IAT 证据） |
|---|---|---|
| `sub_45EDB0` | 0x45EDB0 | 事务 FIFO 背压队列：`HTTP transaction FIFO is full and reader is blocked. queuedEvents=%u, queuedBytes=%u, nextItemSize=%u`、`FIFO wait failed. error=%lu`（CS + SetEvent + GetTickCount） |
| `sub_470E00` | 0x470E00 | 分析与状态落盘：`HttpEngine`、`IsAskedForChat`、`EnableAnalytics`（`%d`）+ `WriteFile`/`FlushFileBuffers` |
| `sub_48E270` | 0x48E270 | MCP 测试入口环境变量扫描：`HTTPDEBUGGER_MCP_TEST_ENDPOINT`（`GetEnvironmentStringsW`） |
| `sub_490010` | 0x490010 | MCP `server/discover`：`_meta` 键 `io.modelcontextprotocol/{protocolVersion,clientInfo,clientCapabilities}` |
| `sub_49CDF0` | 0x49CDF0 | `server/discover` 结果：`supportedVersions`、`capabilities`、`tools`、`instructions`、`ttlMs` |
| `sub_49D0A0` | 0x49D0A0 | `initialize`/`tools/list` 结果：`protocolVersion`、`capabilities`、`tools`、`listChanged`、`serverInfo` |
| `sub_4B19E0` | 0x4B19E0 | MCP 工具分派入口：`TmMcpUse` + 8 个工具 ID（§4.3） |
| `sub_4C5B30` | 0x4C5B30 | 快速过滤 UI（`TmQfilt`）：`PostMessageA`/`SendMessageA` + 临界区 |
| `sub_4CB760` | 0x4CB760 | 快速过滤 UI（`TmQfilt`）：`SendMessageA`/`OffsetRect` |
| `sub_4CC930` | 0x4CC930 | 内容类型归类：`html`、`javascript`、`css`、`image`、`web` |
| `sub_4DB230` | 0x4DB230 | 内容类型归类（同族）：`web`、`html`、`javascript`、`css`、`image` |
| `nullsub_40` | 0x4F50C0 | 反馈上传：`%s/tools/feedback2.aspx`、`email=%s&ver=%s&sn=%s&description=%s`、`POST` urlencoded |
| `sub_4F6500` | 0x4F6500 | 许可/注册检查：`www.httpdebugger.com`、`GetUserNameA`、`gethostbyname`、`InternetCrackUrlA` |
| `sub_4F74C0` | 0x4F74C0 | 扩展名→类型表：`html`、`css`、`js`、`json`、`xml` |
| `sub_4FD340` | 0x4FD340 | 内容类型右键菜单：`HTML`/`JSON`/`XML`/`text/html`/`text/plain` |
| `sub_511F60` | 0x511F60 | Cookie/Name/post 视图：`HTML`、`Cookie`、`Name`、`post` |
| `sub_526DB0` | 0x526DB0 | 上下文菜单（`TmCtx`）：`LoadMenuW`/`GetSubMenu`/`GetCursorPos` |
| `sub_52E120` | 0x52E120 | 驱动状态标签（`TmDrv`） |
| `sub_530330` | 0x530330 | MCP 设置面板：`McpServerEnabled`/`Settings`、`%.1f KB` 格式化 |
| `sub_534B60` | 0x534B60 | 问卷提示：`https://www.httpdebugger.com/survey` + `SurveyShown` 门控 |
| `sub_536D90` | 0x536D90 | 主题/高级 UI（`TmAdv`）：`OFFICE2016{WORD}BLACK/WHITE_INI` 资源 |
| `sub_539DB0` | 0x539DB0 | 购买页：`purchase.html?` + `utm_source=app&utm_medium=buynow` |
| `sub_53BB20` | 0x53BB20 | Fiddler 导入 UI（`TmImpFid`）：`IsWindow`/`SendMessage`/`KillTimer` |
| `sub_53CE40` | 0x53CE40 | MCP 状态对话框：`pid:`、`McpServerEnabled`、`Settings`、定时器 |
| `sub_53EDA0` | 0x53EDA0 | 更新/许可结果 UI：`TmUpdOk`、`TmLicRej` |
| `sub_61DCD0` | 0x61DCD0 | 测试装置结果：`PASSED`/`FAILED`/`ABORTED` |

| `sub_401140` | 0x401140 | MCP 工具 input schema 片段：`'limit':{'type':'integer','minimum':1,'maximum':…}`、`additionalProperties` |
| `sub_497120` | 0x497120 | JSON object 类型发射/分派（锚点 `object`） |

**结论**：`product` 类 **97/97** 全部具备逐函数语义（含地址与字面量证据）。

> **宇宙 v4 更正（2026-12-14）**：函数边界重切分与缺口补全后，台账自动 `product` 类为 **152** 个
> （其中可达 147、带 `documented=1` 的 71 个）。差异来源已逐项核对：① 原 97 条人工语义全部保留
> （127 个旧键按容器重映射并入新起点，见 `hand_semantics_remap`）；② 新分类捕获了缺口补全函数中
> 引用产品字符串的成员；③ 个别旧档案地址因并入更大容器函数而不再位于函数起点。人工语义内容不因
> 自动分类漂移而失效。

### 12.2 台账复核（本轮）

两组抽样，均由脚本重新反汇编原字节核对（`_raw_ui/spotcheck.py`、`_raw_ui/spotcheck2.py`）：

| 抽样 | 规模 | 规则 | 结果 |
|---|---|---|---|
| 全表等距抽样（步长 2000） | 12 | 空锚点行必须确实无字符串引用 | **12/12 PASS** |
| 带锚点 + product 抽样 | 14 | 锚点前缀必须能在该函数反汇编中找到 | **13/14 PASS** |

唯一 FAIL 的 `0x401140` 是**已知表示层伪影**：CSV 中逗号被替换为 `;` 以便分列
（`'limit':{'type':'integer';'minimum…`），核对时按原始逗号比较故不匹配；反汇编复核确认该函数确实引用该 schema 串。

结构校验（`_raw_ui/verify_ledger2.py`）：

```
header: addr,size,name,class,reachable,documented,doc_level,role,anchor
rows: 33,265 | unique: 33,265 | malformed: 0
sum(class): 33,265 == rows: True | sum(role): 33,265
documented: 4,416 | reachable: 6,016
```
## 14. 可达函数归属闭包（6,016 / 6,016）

脚本 `_raw_ui/ownership.py`：以 **4,416** 个已文档化函数为锚点，把全部 **6,016** 个可达函数归属到锚点（同 4KB 页优先，否则取最近的更小地址锚点）。

```
reachable: 6016 | documented functions: 4416
reachable attributed: 6016 / 6016
distinct owners: 3724
```

主要归属（按归属数量）：

| 归属锚点 | 地址 | 归属的可达函数数 |
|---|---|---|
| `sub_4020A0` | 0x4020A0 | 104 |
| `sub_401000` | 0x401000 | 47 |
| `___std_parallel_algorithms_hw_threads@0_19` | 0x404030 | 43 |
| `sub_5376D0` | 0x5376D0 | 26 |
| `sub_536070` | 0x536070 | 21 |
| `sub_5AC0B0` | 0x5AC0B0 | 18 |
| `sub_5D7830` | 0x5D7830 | 17 |
| `sub_51DF70` | 0x51DF70 | 16 |
| `sub_584AC0` | 0x584AC0 | 16 |
| `sub_4B9130` | 0x4B9130 | 15 |
| `sub_4C6250` | 0x4C6250 | 14 |
| `sub_566070` | 0x566070 | 14 |

**结论**：每个可达函数都能回答"服务于哪个已文档化子系统"（**3,724** 个锚点覆盖 6,016 个函数，无遗漏；v4 后文档化锚点从 255 增至 4,416，归属粒度显著变细，最大簇由 674 降至 104）。这是**归属层 100%**，与 §12 的**归账层 100%**、§13 的**product 语义 100%（97/97）**共同构成收尾口径。

> 限制：归属采用"页内/最近锚点"启发式，不是调用图 BFS（后者在本二进制受虚表/计算指针影响会低估）；因此归属表示"代码区域归属"，不表示"直接调用者"。
## 15. 全函数 role 列（33,265 / 33,265）

台账新增 `role` 列：对每个函数按 **IAT 调用签名** 推断角色（与 class/anchor 同为自动判据）。

| role（首标签） | 函数数 |
|---|---|
| pure-helper | 24,755 |
| library | 7,090 |
| ui-window | 1,101 |
| gdi-draw | 151 |
| sync-thread | 99 |
| file-io | 35 |
| registry-config | 14 |
| network | 11 |
| clipboard | 9 |

分类规则：`registry-config`（`RegOpen/Query/Set…`）、`file-io`（`CreateFile/ReadFile/WriteFile`）、`network`（`WinHttp/Internet/WSA/send/recv`）、`ui-window`（`SendMessage/PostMessage/IsWindow/SetTimer…`）、`gdi-draw`（GDI 绘制）、`clipboard`、`crypto-cert`、`sync-thread`（线程/临界区/事件）、`pure-helper`（无上述 IAT 签名）、`library`（已归入库）。

逐行角色表：
- **[ui-fn-roles-reachable.md](ui-fn-roles-reachable.md)**：**全部 6,016 个可达函数**逐行（addr / name / class / role / IAT 签名 + 直接调用目标），脚本 `_raw_ui/roles_reachable.py`。
- **[ui-fn-roles-subtree.md](ui-fn-roles-subtree.md)**：6 个最大归属锚点的非 MFC 子树（1,631 行）。

> 口径：`role` 是**结构性推断**（依据 IAT 与锚点），不是人工语义；人工语义仍以 §4–§13 的 255 个函数为准。

### 15.1 逐函数语义（6,016 行，含 doc_level）

**[ui-fn-semantics-reachable.md](ui-fn-semantics-reachable.md)**：每个可达函数一行，内容 = `role` + IAT 签名 + 直接调用目标 + 字符串锚点（例：`role=sync-thread；IAT InitializeCriticalSection/RegisterWindowMessageA；→ sub_48DEA0；锚点 "XTPNotificationSinkMTOnEvent"`）。

`doc_level` 区分来源：**verified 7,227**（人工撰写，含不可达者）/ **derived 0**（由证据派生，全部可达）/ none 26,038（不可达且无文档）。可达集拆分：verified 6,016 + derived 0 = 6,016 / 6,016。
## 16. 人工逐函数语义（批次 1：`0x576290` 调用子树，30 条）

方法：对该子树的非库成员逐个反汇编，读取入口指令、IAT 调用、直接调用目标与字符串锚点，人工撰写语义（**非模板**），随后回填 `findings.json` 的 `hand_semantics_batch1` 并计入 `documented=1`。

| addr | 人工语义（基于逐函数 dossier） |
|---|---|
| 0x576290 | 视图标题更新：按文档扩展名（锚点 xml）构造文本并经 CWnd::SetWindowTextA 写入，先 IsWindow 判活 |
| 0x575335 | 多继承 thunk：this-0xA8 后转调 0x574E30（对象析构） |
| 0x5755C0 | 宽字符缓冲初始化（push 0x60 → _wmemset）并做 MultiByteToWideChar/WideCharToMultiByte 编码转换 |
| 0x412DA0 | MFC 字符串资源加载：AfxFindStringResourceHandle 取资源 → 0x412BF0 载入 → WideCharToMultiByte 转 ANSI |
| 0x413740 | 有界字符串拷贝：0x413680 取缓冲、XmmCopyUnaligned 复制，越界走 __errno/__invalid_parameter |
| 0x412BF0 | 资源对象构造/析构：设置 vtable 0xAD95F0，FindResourceW/LoadResource/LockResource/SizeofResource 载入 RCDATA，析构时 free |
| 0x4139A0 | 异常抛出 stub：push 0x8007000E（E_OUTOFMEMORY）后转入 0x413C90 统一映射 |
| 0x413680 | 字符串赋值包装：调 0x4134E0 写入，失败经 0x413C90 抛异常 |
| 0x413B80 | 子串查找包装：strstr_no_sse + XmmCopyUnaligned，参数异常走 __errno/__invalid_parameter |
| 0x411590 | 容器插入路径：构造临时对象（0x413D50）后交 0x411760 扩容插入 |
| 0x413D50 | 字符串赋值/构造：cap>=0x10 判定 SSO，堆分配走 0x9BB9E0/0x9BB9B0(CRT) |
| 0x415310 | SSO 字符串释放/析构：cap>=0x10 时 free 堆缓冲并复位为 SSO |
| 0x41D570 | 变参格式化转发：取 [ebp+0x10] 变参指针、edx=-1 表示无限长，转调 0x41D3E0 |
| 0x420400 | 异常保护的字符串构造：SEH 帧 + 0x4203C0 + 0x4134E0 赋值，__security_check_cookie 收尾 |
| 0x42C110 | 按 5 元素步长（lea ecx,[eax+eax*4]）索引的数组元素访问/构造（每元素 0x14 字节） |
| 0x4B02D0 | 容器元素偏移访问：[ecx] 取节点后以 [eax-0x10] 反推容器基址，再经虚表调用 |
| 0x4B4FA0 | MBCS 分词：__ismbcspace 判空白、__mbsinc 前进，按空白切分字符串 |
| 0x4B5500 | MBCS 拷贝：errno 校验后 XmmCopyUnaligned 复制（窄字符缓冲） |
| 0x4B5840 | MBCS 小写化：__mbslwr_s 就地转换后重建字符串 |
| 0x574E30 | 对象析构：转调 0x574E70 释放内部缓冲后 free 自身 |
| 0x411760 | 容器扩容/字符串重建：free 旧缓冲 + operator new 新块，必要时 strstr 定位 |
| 0x41BA70 | 启动 IPC 设置写线程：Call 0x417300(StartAddress) 并把上下文登记到容器 |
| 0x42EF20 | 异常/清理 stub：ret 0xC（3 参数调用约定），转 0x411B10 与 0x4134E0 |
| 0x412E80 | 字符串表加载与拼接：SEH 保护下 AfxFindString → 0x412DA0 → 0x413740 追加 |
| 0x4138C0 | 子串定位：调 0x413B80 查找，异常经 0x413C90/0x4139A0 抛出 |
| 0x4BF9EE | 多继承 thunk：this-0xA8 后转调 0x4BD8A0 |
| 0x41B2C0 | JSON 解析错误定位：格式化 'Line %d, Column %d' 并取 '* '/双空格上下文片段 |
| 0x5762B3 | 0x576290 内的内联续段：设置窗口文本后的状态刷新（同一函数体） |
| 0x4139F0 | CRT 字符串长度/复制辅助（供 0x412DA0/0x413740 调用） |
| 0x413C30 | 内存分配失败检查：失败转 0x413C90 抛异常 |

> 批次 1 使 `documented` 由 255 升至 **287**（`doc_level=verified`），`derived` 相应降至 2,928。下一批继续 `0x401140` / `0x53F6D0` 子树。

### 16.1 批次 2：`0x401140` 调用子树（22 条）

| addr | 人工语义（批次 2） |
|---|---|
| 0x411370 | 容器构造 thunk：对齐后转调 0x4116A0；元素缓冲经 0x411760 预留/扩容 |
| 0x413070 | 字符串拷贝/追加：XmmCopyUnaligned 快路径复制，落入 0x412E80 处理剩余 |
| 0x4675B0 | 构造默认规则/会话项：以锚点 Default/GET 为模板，0x4424E0 赋值后交 0x467D60 存表 |
| 0x48DEA0 | 时间与锁初始化：InitializeCriticalSectionEx 建锁，SystemTimeToVariantTime/VariantTimeToSystemTime 互转时间 |
| 0x4116A0 | SSE 容器构造/析构：初始化元素帧（0x40B240 解析结构）并在析构时 free |
| 0x41F270 | JSON 节点析构链：释放子节点（0x41DB90 出域）后 free 自身 |
| 0x4424E0 | 短字符串赋值：仅调 0x4134E0 写入，无额外分支 |
| 0x418F70 | JSON 顶层解析：校验数组/对象，失败抛 'A valid JSON document must be either an array or an object value.' / 'Syntax error: value, object or array expected.' |
| 0x425440 | 对象构造：写入 vtable 0xAE71E4 并初始化 +0x18 起的字段 |
| 0x430190 | 宽/窄字符缓冲拷贝构造：operator new 分配后 XmmCopyUnaligned 复制数据 |
| 0x4303A0 | 宽字符填充/构造：按元素数分配并以 _wmemset 初始化 |
| 0x430570 | 短字符串（cap<8）SSO 释放：cap>=8 时 free 堆缓冲 |
| 0x493BD0 | UI 项操作：调用 0x4556C0/0x455760/0x494020 完成项读写与刷新 |
| 0x493DD0 | 容器清空/析构：自递归遍历后 free，参数校验走 __invalid_parameter_noinfo |
| 0x414E60 | 字符串释放包装：转调 0x415240（SSO/堆判定） |
| 0x414EF0 | 字符串扩容/重建：operator new 新缓冲后自递归复制旧内容 |
| 0x41F140 | JSON 容器操作：调 0x41F270 释放子节点、0x412660 预留、0x41F790 插入 |
| 0x41F480 | JSON 节点插入/迭代：委托 0x41F140 后逐项处理并写回 |
| 0x4425B0 | 字符串赋值（SSO 判定 cap>=0x10）：走 0x413D50 的赋值实现 |
| 0x448A30 | 配置对象批量初始化：依次构造 +0x6C 起的 5 个字段（0x44BFF0/0x44C070/0x44C0F0/0x44C170/0x44C200） |
| 0x44BD40 | 配置对象构造：分配后委托 0x448A30 初始化字段集 |
| 0x44BE90 | 配置对象构造（字符串字段）：分配后经 0x4425B0 赋值 |

> 批次 1+2 合计 52 条人工语义；`documented` 由 255 → **318**，`derived` 降至 2,897。

### 16.2 批次 3：`0x53F6D0` 调用子树（34 条）

| addr | 人工语义（批次 3） |
|---|---|
| 0x4602E0 | UA/版本串识别：StrStrIA/StrCmpNIA 大小写不敏感查找与比较，配合 0x4600A0 的 ' x64'/' x86' 后缀判定 |
| 0x4B0090 | 子串查找（越界抛异常）：0x413B80 定位后失败经 0x4139A0/0x413C90 抛出 |
| 0x4B0250 | 子串查找变体：同一 0x413B80 实现，返回位置或抛异常 |
| 0x4CBDFF | 命中区域计算：GetWindowRect + CWnd::ScreenToClient 转客户坐标，临界区保护后交 0x4C6D00/0x4CA420 |
| 0x4D06E0 | AutoResponder 规则编辑对话框：读规则项（0x4765B0 的 Default/GET 模板）、SetWindowTextA 刷新、MessageBoxA 报错 |
| 0x4DF4A0 | 规则配置对话框：加载 RulesProfiles(0x468530) 并刷新控件标题 |
| 0x4E2C30 | HTTP Filter 规则对话框：设置键 TmFout，SendMessageA/MessageBoxA 交互 |
| 0x4F98A0 | HTTP Modifier 规则对话框：调 0x4FA270(HttpModifierRule) 读写规则 |
| 0x50DED0 | Highlighting 规则对话框：调 0x4E0840(HighlightingRule) 读写规则，AfxGetThread 取宿主 |
| 0x511230 | URI/Cookie 视图绘制与提示：MFC 绘制例程 + MessageBoxA 报错 |
| 0x527E00 | 预览视图尺寸变化：CPreviewViewEx::OnSize 后 IsWindow/RedrawWindow 刷新，KillTimer 复位计时 |
| 0x528EA0 | DockingPane 布局应用：0x83B380/0x51DBE0/0x83C7A0 完成停靠面板布局 |
| 0x52AA90 | 视图绘制前置检查：IsWindow/IsWindowVisible 判可见后调 0x7E15B0 绘制 |
| 0x530DA0 | 跨线程 UI 更新：PostMessageA 向主窗口投递消息（0x528F60 处理） |
| 0x536680 | 控件聚焦：CWnd::SetFocus 后经 0x7F49A0 同步状态 |
| 0x53E790 | 定时器关闭并刷新：KillTimer + IsWindow，随后调 0x52AA90/0x53DC30 重绘 |
| 0x541970 | 容器清理：自递归遍历 + free |
| 0x5486C0 | 主题色读取：GetProfileIntA 取色值，缺省 '#1F2933'(深)/'#E6EDF5'(浅) |
| 0x549560 | 控件状态切换：ModifyStyle/EnableWindow 后 RedrawWindow 重绘 |
| 0x568E40 | Redirector 规则对话框：读写 0x4764B0 规则项，MessageBoxA 提示 |
| 0x413E40 | URL/Host 解析：_isspace 切分，识别 'host:' 与 'https://' 前缀 |
| 0x4600A0 | 位宽后缀比较：StrCmpNIA 比较 ' x64'/' x86' 并带长度守卫 |
| 0x460CE0 | 字符串表查找：0x412930 比较命中后转 0x4605EA 取值 |
| 0x461270 | locale 初始化封装：调用 std::locale::_Init 并登记 |
| 0x461550 | 字符串容器析构/重建：free 旧块 + operator new，交 0x462A70/0x4626C0 |
| 0x4154A0 | IPC 通道对象构造：0x418080 复位通道，InitializeCriticalSection/CreateEventA 建同步对象（信号名 'fA'） |
| 0x416FE0 | 启动 IPC 写线程：0x417610 打开通道、0x415D90 记录写日志、0x417300(StartAddress) 起线程 |
| 0x466BA0 | 临界区保护的容器访问：LeaveCriticalSection 收尾，0x471490 处理元素 |
| 0x4C6D00 | 视图对象销毁：转调 0x4C70E0 清理内部资源 |
| 0x4CA420 | GDI 资源释放与视图清理：DeleteObject + 0x4C31C0/0x4D3B30 |
| 0x4CAFE0 | 命令分发：CWnd::OnCommand + GetProfileIntA 读配置，IsWindow 判活后处理 |
| 0x4CC32C | 内容类型变更后重绘：InvalidateRect + 0x4CC930 重新归类 |
| 0x414B44 | 异常/清理 stub：ret 0xC（3 参数），转 0x411B10 |
| 0x4605EA | 字符串定位/切片：_memchr 查找后经 0x4134E0 复制 |

> 三批合计 86 条人工语义；`documented` 255 → **367**，`derived` 降至 2,851。

### 16.3 批次 4：`0x55E1B0` 调用子树（32 条）

| addr | 人工语义（批次 4） |
|---|---|
| 0x44B350 | 字符串字段（+0x38）SSO 释放：cap>=0x10 时 free 堆缓冲，否则仅复位 |
| 0x54A2B0 | 视图项析构：释放行对象（0x54A3A0）与元素缓冲（0x54F0F0）后 free 自身 |
| 0x54FE10 | 行文本构建：0x4B0360 定位子串、0x413740 复制拼接，递归处理多段 |
| 0x556220 | 数值列格式化：%I64d/%d 输出计数与长度，配 0x5531E0 取值、0x4B0360 拼接 |
| 0x557100 | 格式化到新缓冲：operator new 后经 0x413C20(vsprintf 入口) 写出 |
| 0x55A230 | 帧数据缓冲拷贝构造：分配后 XmmCopyUnaligned 复制，交 0x55B1B0 建帧对象 |
| 0x55A480 | 握手结果装载：解析 Sec-WebSocket-Extensions（0x558DC0）后建扩展表 0x55AB00/0x55B1B0 |
| 0x55AF10 | 握手请求构造：按扩展协商结果（0x558DC0）拼装头字段并赋值 |
| 0x55D750 | 消息列表项文本：0x4B0360 取子串后交 0x55EAC0 按帧表遍历生成 |
| 0x55D8E0 | 控制帧行渲染：0x55BB20 生成 Ping/Pong 文本，%I64d 输出帧号 |
| 0x55EAC0 | 帧表按 6 元素步长遍历（魔数 0x2AAAAAAB），逐项交 0x55ECE0 |
| 0x55ECE0 | 帧容器构造/越界抛出：operator new 分配后自递归填充，越界走 __CxxThrowException |
| 0x54A390 | 视图项交互：IsWindow 判活、LoadCursorA 设置光标，转 0x54A2F0 刷新 |
| 0x5505D0 | 时长列格式化：%.3f 输出秒、%d 输出计数，__mbscmp 判列名 |
| 0x4AFFDE | 失败路径 stub：push 0x80004005(E_FAIL) 后交 0x413C90 抛异常 |
| 0x504C40 | 请求/响应分节文本：以 'Request' 与 '  ->  ' 方向标记拼装消息视图文本 |
| 0x5531E0 | 行取值：调 0x66FD20 取元素后经 0x553180 做边界检查 |
| 0x5532F0 | 字节数人性化：%I64d B / %.1f KB / %.1f MB 三段阈值格式化 |
| 0x557050 | 列表行构建：0x4B0360 取文本后交 0x54F280 加入列表 |
| 0x555DD3 | 越界/失败路径 stub：多处 __invalid_parameter 与 0x413C90，取值走 0x5531E0 |
| 0x413C20 | printf 风格格式化入口：设置 0xBA8C88 参数块后调用 ___stdio_common_vsprintf_s |
| 0x54F230 | 行构建单元素包装：转调 0x54FE10 |
| 0x55B1B0 | 帧对象构造：分配 0x6C 字节并把首字段指向自身（自指链头） |
| 0x4C15F0 | 视图节点遍历：逐节点调 0x4C16D0 处理 |
| 0x558C50 | SSO 字符串构造（清零 +0x14/+0x18，cap=0xF，首字节 0） |
| 0x55A1D0 | SSO 字符串构造（+0x18/+0x1C 布局，cap=0xF） |
| 0x55AB00 | 扩展头键值处理：0x4134E0 赋值 + 0x412930 比较键名 |
| 0x4A1420 | 数组/节点迭代：按元素循环（每轮 sub esp,8 传参）自递归处理 |
| 0x55B280 | 帧表插入/排序：先 0x55B530 定位，再 0x55A1D0 建节点、0x55B5D0 链接 |
| 0x553180 | 行取值（失败抛出）：调 0x66FD20 后失败走 0x413C90 |
| 0x55EB6C | 按 12 字节步长遍历（lea ecx,[eax+eax*2]; shl 2），逐项分配/构造 |
| 0x408810 | XML CDATA 处理：识别 '<![CDATA[' 与转义形式 '\<\!\[CDATA'，交 0x411760 建串 |

> 四批合计 118 条人工语义；`documented` 255 → **402**，`derived` 降至 2,816。

### 16.4 批次 5：`0x4E3C20` 调用子树（28 条）

| addr | 人工语义（批次 5） |
|---|---|
| 0x4CDE87 | 规则表读写：临界区保护下经 0x467800 取表、0x47CEA7 加载规则、0x467D60 存回 |
| 0x4E24C0 | 规则对话框对象析构：转调 0x4E2500 释放资源后 free |
| 0x453710 | 规则项字符串字段清理：调 0x4315C0 释放（cap>=0x10 走堆 free） |
| 0x473A95 | 规则对象构造：operator new 后委托 0x448A30 初始化字段集，失败抛 __CxxThrowException |
| 0x44D410 | 容器预留路径：0x412660 预留容量，失败走 __invalid_parameter 抛出 |
| 0x467F20 | 生成 profile 名：以 'profile-' 为前缀构造 id，经 0x466BA0 登记、0x459C80 格式化 |
| 0x477150 | 空实现 stub：仅调用自定义 no-op 0x413420（ret 8） |
| 0x4E2500 | 规则对话框 GDI 资源释放：DeleteObject 逐个销毁，收尾转 MFC 绘制清理 |
| 0x4411A0 | 短字符串赋值：仅调 0x4134E0 写入 |
| 0x476660 | 规则项字段批量构造：依次处理 0x44EA40/0x44E9A0/0x44E8C0 与 0x41FF60 四个字符串字段 |
| 0x47AA10 | 规则文档解析推进：先 0x47EA20 解析，再 0x474720 构造节点 |
| 0x47BAA5 | 规则字段名比较分派：0x412930 比较键名后按 0x477C00 取值，并写类型标记 [esi]=0xB |
| 0x4BA6D0 | 颜色画刷构建：GetProfileIntA 取色值，%02x%02x%02x 组成 RGB，CreateSolidBrush 建刷（缺省 ABABAB） |
| 0x4E23B0 | 地址校验：WSAStringToAddressA 把字符串转 sockaddr，失败返回错误 |
| 0x4E2460 | 空实现 stub（无调用、无 IAT） |
| 0x50D1A0 | 向控件投递消息：SendMessageA + 自定义格式串 '0t|' |
| 0x50D2A6 | 浏览器进程判定：PathFindFileNameA 取文件名后匹配 'chrome.exe'/'firefox.exe' |
| 0x567A52 | 文件夹选择结果处理：CoInitialize + SHGetPathFromIDListA + SHGetMalloc 释放 PIDL |
| 0x56D1E0 | 画刷重建与光标：DeleteObject/Attach/CreateSolidBrush + SetCursor，随后 RedrawWindow |
| 0x4315C0 | 字符串字段（+0x2C）SSO 释放 |
| 0x44C530 | 单字段释放包装：转调 0x4315C0 |
| 0x44C560 | 按 0x34 字节步长索引数组（imul ecx,[ebp+0xC],0x34） |
| 0x453D50 | 容器初始化包装：转调 0x4450F0 |
| 0x44E7E0 | 字符串字段（+0x68）SSO 释放 |
| 0x44E8C0 | 字符串字段（+0x4C）SSO 释放 |
| 0x44EA40 | 字符串字段赋值（+0x8C 起）：0x44F190 处理 + 0x413D50 赋值 |
| 0x473180 | HTTP 版本解析：0x44F040 归一化版本串后经 0x412660 预留缓冲 |
| 0x474720 | 规则节点构造：operator new 后交 0x472C20 初始化 |

> 五批合计 146 条人工语义；`documented` 255 → **435**，`derived` 降至 2,783。

### 16.5 批次 6：`0x41EA50` 调用子树（28 条）

| addr | 人工语义（批次 6） |
|---|---|
| 0x41EFC0 | JSON 节点初始化/赋值：清空键值缓冲（0x4134E0 写入）并复位标志位 |
| 0x41F0C0 | 节点访问包装：转调 0x41EFC0 完成取值/赋值后返回 |
| 0x41F250 | 节点析构包装：转调 0x41F270 释放子节点 |
| 0x41FA00 | 数组序列化：遍历 ATL CAtlArray（其析构 0x41D680）逐项写 JSON，异常走 __CxxThrowException |
| 0x415290 | 字符串释放包装：转调 0x415240（SSO/堆判定） |
| 0x4152C0 | 按 3 元素步长索引数组（lea ecx,[eax+eax*2]），带越界检查 |
| 0x41F6D0 | 节点字段读取：小 getter（无调用，直接读结构字段） |
| 0x41F730 | 节点字段写入：小 setter（无调用，直接写结构字段） |
| 0x41FF40 | 释放 0x28 字节节点块（push 0x28 + free） |
| 0x41FF80 | 节点释放：先 0x41DB90 出作用域，再 free 节点 |
| 0x40BD60 | JSON 字符串转义输出：_iscntrl/_isspace 判定，控制字符以 %02X 输出 |
| 0x411670 | 字符串析构包装：转调 0x40BC80 |
| 0x411730 | SSE 容器析构包装：转调 0x40B240 |
| 0x412670 | 短字符串析构（free） |
| 0x4126D0 | 字符串重建：先 0x411760 扩容，再释放旧缓冲 |
| 0x412740 | 转义输出包装：转调 0x40BD60 |
| 0x4127B0 | 带键判定的转义输出：0x40BD60 转义 + 0x412930 比较键名 |
| 0x40CCA0 | 短字符串赋值（仅 0x4134E0） |
| 0x4115F0 | 字符串析构：0x40BC80 释放后 free 自身 |
| 0x4255B0 | 数值解析：0x4292F0 解析后释放临时字符串 |
| 0x425600 | 子串查找包装：strstr_no_sse 定位，失败释放临时串 |
| 0x425670 | 文本类型识别：以 '<?' / '<!--' 与 _strncmp 判定 XML 序言/注释 |
| 0x425F90 | DOM 节点查找包装：转调 0x426430 |
| 0x426070 | 按名取属性：0x4257D0 取属性值 + _strncmp 比对名称 |
| 0x426D70 | 字段写入：[ecx+4] ← 参数（节点链指针设置） |
| 0x426EE0 | DOM 子节点遍历/匹配：_strncmp 比较名称，0x4257D0 取值，自递归下降 |
| 0x413C70 | vsprintf 包装：固定缓冲经 0x413C20 格式化 |
| 0x41D5A0 | sscanf 包装：___stdio_common_vsscanf 解析数值/格式串 |

> 六批合计 174 条人工语义；`documented` 255 → **465**，`derived` 降至 2,753。

### 16.6 批次 7：`0x576290` 子树剩余成员（30 条）

| addr | 人工语义（批次 7） |
|---|---|
| 0x457EC0 | JSON 值类型分派/构造：以 Null/Int 等标签初始化节点，交 0x418F70/0x419140 解析、0x41B2C0 序列化 |
| 0x41E550 | JSON 节点构造：operator new 后 0x41F790 建值，0x41DC50 入域、0x41DB90 出域 |
| 0x458900 | XML 文档/元素构造：以 Document/Element 标签建节点，内部调 0x418F70 解析与 0x411370 容器 |
| 0x419760 | JSON 字面量解析：以 'rue'/'alse' 分片常量匹配 true/false，成功转 0x419A40 |
| 0x41EF20 | ATL 容器析构/清理：销毁 CAtlArray 元素并释放块（??_L 为 vector 析构辅助） |
| 0x41BE60 | 字段查找与拷贝：strstr_no_sse 定位后 XmmCopyUnaligned 复制，异常走 0x411B10 |
| 0x420AF0 | 流对象析构：清理 std::ios_base 派生状态（_Ios_base_dtor） |
| 0x421C50 | 节点字段拼接：0x41EFC0 取值并以空格 ' ' 连接 |
| 0x4221E0 | 解析上下文构造：初始化 0x4243C0/0x4242F0 两个子对象 |
| 0x4227A0 | 解析异常构造：经 0x41C5E0（异常守卫）与 0x424A40（锁）建立错误对象 |
| 0x424520 | 流缓冲初始化：0x41D1F0 增引用计数、0x41C5E0 建守卫后分配缓冲 |
| 0x424870 | 缓冲分配/构造：operator new 后自递归填充 |
| 0x42C0F0 | 数组元素访问包装：转调 0x42C110（5 元素步长） |
| 0x420310 | 类构造（vtable 0xAE70EC）：设置 vtable 并初始化字符串成员（0x415310 释放路径） |
| 0x421060 | 轻量类构造（vtable 0xAE70EC）：清零 +4/+8 字段 |
| 0x45A870 | 字符串组装：以 'R'/'ED' 分片常量（RED 语义）+ 0x4134E0/0x413070 拼接，0x459C80 格式化 |
| 0x45F94C | 注册表读取：RegOpenKeyExA/RegQueryValueExA 读 'SOFTWARE\Microsoft\Windows NT\CurrentVersion' 版本值 |
| 0x4B52A0 | 容器清理：自递归 + free |
| 0x4252B2 | 数组析构 thunk：this -= [ecx-4] 调整后转调 0x422DF0/0x422D90 |
| 0x418D30 | 字符集转换主循环：逐段调 0x413280 转换并拼接 |
| 0x418F50 | 换行检测：逐字节扫描，遇 0x0A 即停（行切分） |
| 0x41BD4C | 拷贝 + 容器增长：XmmCopyUnaligned 复制后交 0x4174A0（deque 扩容） |
| 0x41BDE0 | 字段读取：[esi+0x10] 取子节点链头 |
| 0x41C330 | 字符串缓冲初始化包装：转调 0x41CC70 |
| 0x41C3B0 | 字符串/流操作序列：0x41C5E0 守卫 + 0x41D1F0 引用计数 + 0x41CC70 缓冲 |
| 0x4242F0 | locale 对象构造：std::locale::_Init 分配并登记 |
| 0x4243C0 | locale + 流缓冲构造：_Init 后经 0x41CC70/0x424520 建缓冲 |
| 0x41C5E0 | 异常安全作用域守卫：检查 uncaught_exception，构造守卫对象（0x41C710/0x41C7A0） |
| 0x41C7A0 | 异常消息构造：以 ': ' 分隔拼接异常文本（std_exception_copy） |
| 0x424A40 | 锁守卫：std::_Lockit 构造/析构包裹临界区 |

> 七批合计 204 条人工语义；`documented` 255 → **501**，`derived` 降至 2,717。

### 16.7 批次 8：`0x53F6D0` 子树未文档化成员（30 条）

| addr | 人工语义（批次 8） |
|---|---|
| 0x4B8CD0 | Scintilla 编辑器配置应用：0x4B8810 设置字体/换行等属性 |
| 0x4B8E90 | 向控件发送文本：__mbscmp_l 本地化比较后 SendMessageA 写入 |
| 0x4CE500 | AutoResponder 规则文本解析：以 ':.*\n' 与 '[replace]' 语法解析规则行（StrStrA/StrCmpNA） |
| 0x4D1E90 | AutoResponder 对话框初始化：0x47AE88/0x47BE57 载入规则并 0x56D1E0 重建画刷 |
| 0x4D2290 | 规则动作字段解析：识别 '[replace]' 标记后交 0x461CE0 处理替换文本 |
| 0x4F6F6A | 图片扩展名→MIME 映射：jpg→image/jpeg 等，经 0x4F6500 归一化、0x4B5840 小写化 |
| 0x476EF0 | 短字符串赋值（仅 0x4134E0） |
| 0x4DE4E4 | 规则表增删：0x467800 取表、0x47D6D5 加载/更新、0x467D60 存回 |
| 0x4E03F0 | 对话框控件填充：SetDlgItemTextA/GetDlgItem 定位后 ShowWindow 显隐 |
| 0x475250 | 规则节点初始化包装：转调 0x475580 |
| 0x476520 | 规则项构造：转调 0x476A00 完成字段初始化 |
| 0x476A00 | 规则项构造：0x476D50 建壳，0x44F040 归一化版本串，0x475580/0x4760E0 填字段 |
| 0x4FA0A0 | HttpModifier 对话框初始化：0x47B188/0x47C1A7 载入并刷新 |
| 0x50F7D0 | 子控件可见性同步：IsWindow 判活后遍历 +0x1B0 起控件 |
| 0x50FD10 | 自绘控件绘制：0x7CDD60/0x7D3B50 完成 Highlighting 色块绘制 |
| 0x510100 | 区域判断后触发绘制：IsRectEmpty/GetWindowRect 判定，必要时滚动/重绘（0x4BCCC0） |
| 0x510530 | 加载 rules profile 到控件：0x468530 取配置后填充 |
| 0x564B90 | 窗口尺寸变化处理链：0x564B30 → 0x7D7B00/0x7DE7B0/0x7DDBF0 重排子窗口 |
| 0x486C00 | 图表/统计绘制：0x4868F0 建图、0x487270 取值、0x412930 比较后绘制 |
| 0x486EE0 | 统计视图刷新：0x4860B0 重算、0x4878A0 输出 |
| 0x4E5660 | 列表控件初始化：SetWindowLongA/LoadCursorA/LoadBitmapW 后 ImageList_AddMasked 建图像列表 |
| 0x5284C0 | Pane 状态同步：0x7F49A0/0x7F5910 转发到布局管理器 |
| 0x548050 | 富文本右键菜单：CRichEditCtrl::GetSel 取选区，CreatePopupMenu/AppendMenuA 建 'Copy' 菜单 |
| 0x53DFF0 | 状态栏/子视图更新：0x530240 取值后 0x53E270/0x53E180 刷新，IsWindow 判活 |
| 0x53E6E0 | 尺寸变化时重启排空定时器：调 0x45F160(drain) 与 CPreviewViewEx::OnSize，临界区保护 |
| 0x42B260 | 缓冲区分配/扩容：operator new 新块后自递归复制旧内容 |
| 0x4E6A90 | 会话/状态显示：0x4F32CC 取启动状态，输出 '-' 与 '403' 等计数标签 |
| 0x4E7F30 | 列表视图填充：0x473720 取列信息，0x800920/0x800850 填充单元格 |
| 0x4E8350 | 列表视图绘制：0x473720 取列后 0x7E15B0 绘制行 |
| 0x4E92E0 | 可见性变化处理：IsWindowVisible 判定后 0x7DDBF0 触发重绘 |

> 八批合计 234 条人工语义；`documented` 255 → **554**，`derived` 降至 2,668。

### 16.8 批次 9：`0x55E1B0` 子树未文档化成员（30 条）

| addr | 人工语义（批次 9） |
|---|---|
| 0x55D657 | 失败路径 stub：push 0x80004005(E_FAIL) 后转 0x413C90，另含 __invalid_parameter 分支 |
| 0x415300 | 成员指针 getter：返回 this+4（无调用，单条 lea/ret） |
| 0x506320 | 按 3 元素步长索引数组（lea ecx,[eax+eax*2]） |
| 0x54F260 | 列表容器操作包装：转调 0x54F280 |
| 0x54F540 | 列表析构：0x54F280 释放元素后 free |
| 0x4F14D0 | 消息视图文本构建：0x4B0360 取子串，boost 异常对象析构兜底，0x4BCCC0 滚动/重绘 |
| 0x481100 | 按空白切分并归一化：_isspace 判定，0x4810A0/0x4810D0 处理片段 |
| 0x484710 | 字符串容器构造：0x484A30 初始化、0x415310 释放路径，越界抛 __CxxThrowException |
| 0x5056F0 | HTTP/2 帧解析上下文：0x4227A0 建异常/流上下文，以 'xfP' 伪头与空格标记分片 |
| 0x505AA0 | 协议版本识别：比较 'h2'/'http/2' 后归类（0x412930 逐段比对） |
| 0x5063C0 | 文本缓冲构造：0x424520 建流缓冲 + 0x41BE60 查找拷贝 |
| 0x4B0460 | 取值（失败抛出）：0x66FD20 取元素后失败转 0x413C90 |
| 0x42EF80 | 字符串内字符查找：cap>=0x10 时对堆缓冲调用 _memchr |
| 0x4AFC60 | 本地化比较查找：__mbscmp_l 逐段比较，越界走 0x4139A0/0x413B80 |
| 0x4132E0 | 字符集转换包装：转调 0x413280 |
| 0x503D40 | gRPC 头解析分派：按 0x503B90/0x503C50 两条路径解析 grpc-status/message |
| 0x504B43 | JSON 文本流序列化：0x421C50 建节点文本、0x420AF0 释放流状态 |
| 0x558D10 | 压缩流初始化：转调 0x57A3D0（zlib inflate 包装） |
| 0x50B100 | 字符串字段清理循环：逐字段调 0x4315C0 释放（cap 判定） |
| 0x557672 | 十六进制转储格式化：%02X 逐字节输出，以 '| ' 分隔可读段 |
| 0x558AE0 | 压缩状态判定：检查 [esi+0x38] 标志后调 0x578750 解压 |
| 0x558B20 | 大栈缓冲准备：alloca 0x1014 后 XmmCopyUnaligned 复制待解压数据 |
| 0x55A0E0 | 统计+缓冲构造：0x4878A0 取统计、0x430190 建缓冲 |
| 0x578750 | inflate 入口包装：无内部调用，直接消费 [ebp+8] 指向的压缩流状态 |
| 0x430540 | 短字符串赋值：仅调 0x4134E0 |
| 0x4C3FC0 | 取值（失败抛出）变体：0x66FD20 后失败转 0x413C90 |
| 0x407EB0 | Base64 编解码：以 64 字符表驱动，'file' 前缀用于 DataURI 场景（自递归处理分组） |
| 0x40C440 | 转义拼接构建：0x40BD60 转义后 0x411B10 追加，释放临时串 |
| 0x40C980 | 释放包装：仅调用 free 助手 |
| 0x428EC0 | 规则条件字符串解析：strstr 定位后按 '4'/'0' 等标记分派（数字/字符判定） |

> 九批合计 264 条人工语义；`documented` 255 → **588**，`derived` 降至 2,634。

### 16.9 批次 10：`0x4E3C20` 子树未文档化成员（30 条）

| addr | 人工语义（批次 10） |
|---|---|
| 0x4749D0 | 规则节点构造变体：operator new 后逐个构造成员（自递归 + nullsub 占位） |
| 0x474C80 | 规则节点构造：0x475250 初始化后分配并拷贝 |
| 0x474E90 | 节点字段构造包装：转调 0x4752E0 |
| 0x474F10 | 节点属性构造包装：转调 0x452270 |
| 0x474F90 | 节点 5 字段初始化：0x452310 取源，0x413D50 赋值，0x44C290/0x44C200/0x44C170 处理子字段 |
| 0x475CA0 | 规则项构造：0x472B60 建节点、0x476A00 填版本与字段 |
| 0x4455A0 | 64 位运算：__allmul 乘法 + __aullshr 右移（时间戳/计数换算） |
| 0x445730 | JSON 字符串转义输出：std::setw 对齐 + 0x421C50 序列化，含引号与 source 字段 |
| 0x446910 | 解析入口：0x4444B0 装载源、0x4408C0/0x440950 分派，自递归处理 |
| 0x446FF0 | 时间字段转换包装：三次调 0x4455A0（不同单位） |
| 0x447090 | 时间字段转换变体：0x4456A0 + 0x4455A0 |
| 0x447140 | 时间+字符串复合转换：0x445610/0x4455A0/0x455CD0/0x4456A0 协同，0x446F50 收尾 |
| 0x44C290 | 按字段读文件：0x43FAF0(CreateFileW/ReadFile) 读取后存字段 |
| 0x455CD0 | 窄字符串构造：0x430030 判长、0x430190 拷贝、0x430570 处理 SSO |
| 0x44C600 | 配置对象构造：委托 0x448A30 建 5 字段 |
| 0x4453D0 | 字符串缓冲构造：0x445380/0x4453B0 两条路径，越界抛 __CxxThrowException |
| 0x44C710 | 单字符串字段构造：转调 0x4425B0 |
| 0x445B20 | 宽字符串构造：0x445CE0 分配 + 0x445E50 复制（两路径） |
| 0x44C3F0 | 宽字符串字段构造：转调 0x445B20 |
| 0x44C490 | 宽字符串赋值包装：转调 0x445BD0 |
| 0x44C7B0 | 单字段赋值：转调 0x4425B0 |
| 0x44C7E0 | 按 0x94 字节步长索引记录数组（imul ecx,[ebp+0xC],0x94） |
| 0x44E028 | 按 0x8C 步长索引并做容量上限校验（cmp eax,0x1D41D41）后分配 |
| 0x473905 | 字符串容器构造：0x430190 建缓冲、0x475920 挂链，失败抛 __CxxThrowException |
| 0x4159D0 | IPC 全局对象初始化：赋值全局 vtable（0xAE6AA4/0xBA9130）+ CreateEventA 建事件 + QueryPerformanceFrequency 取时基 |
| 0x477C80 | 按 profile 名查表：0x467F20 生成名后 0x467800 查表 |
| 0x47E743 | 规则加载续段：承接 0x47E486 加载器，后续 0x44E7E0 处理字段 |
| 0x50D0E0 | 对话框销毁清理：DeleteObject 释放 GDI 资源后走 CDialog 析构 |
| 0x43C844 | 记录数组扩容（0xC 步长）：operator new 新块后自递归复制 |
| 0x471F00 | 规则列表构建：0x415240 建容器、0x473720 取列、0x475920 挂节点 |

> 十批合计 294 条人工语义；`documented` 255 → **627**，`derived` 降至 2,595。

### 16.10 批次 11：`0x401140` 子树未文档化成员（34 条）

| addr | 人工语义（批次 11） |
|---|---|
| 0x41E8F0 | 节点访问包装：转调 0x41F0C0 |
| 0x455170 | 缓冲分配/扩容：operator new 新块后自递归复制 |
| 0x426600 | DOM 字段读取小函数（无调用，直接按偏移取值） |
| 0x426870 | DOM 字段写入小函数（无调用，直接按偏移存值） |
| 0x426AE0 | DOM 字段读写变体（无调用） |
| 0x4260E0 | 属性遍历匹配：0x425670 解析、0x4257D0 取值、_strncmp 比名 |
| 0x427C50 | 子串查找并释放：0x425600 定位临时串后 free |
| 0x4292C0 | sscanf 包装（变体）：___stdio_common_vsscanf + 0x41D590 状态 |
| 0x42F3A0 | 数值解析核心：0x42F9C0 扫描逐字符、0x42FC1A 溢出抛出，operator new 建结果 |
| 0x44B6A0 | 文件读取包装：转 0x44C290，异常守卫 0x41C5E0 + 锁 0x424A40 |
| 0x44B990 | 宽字符串字段构造：0x445B20 分配复制 |
| 0x440A60 | 按名查找记录：0x412930 比较键名后构造结果 |
| 0x441040 | 读文件并查找记录：0x43FAF0 读取后交 0x440A60 匹配 |
| 0x44E360 | 按 9 元素步长索引（lea edx,[eax+eax*8]）后读取记录（0x440A60/0x441040） |
| 0x42EBF0 | 简单容器清理：free 后复位 |
| 0x4813C7 | 括号格式化：把文本包成 'X (N)' 形式（' (' 与 ')' 拼接，0x481100 切分） |
| 0x417414 | 拷贝 + deque 扩容：XmmCopyUnaligned 后 0x4174A0 增长 |
| 0x45AF00 | 低完整性 SDDL 生成：以 'S:(ML;;NW;;;LW)' 调 ConvertStringSecurityDescriptorToSecurityDescriptorA 建共享内存 ACL |
| 0x41D590 | 取全局格式状态指针（返回 0xBA8CA0） |
| 0x41C9D0 | 异常对象构造：0x41C7A0 拼消息后抛出 |
| 0x41CC10 | once_flag 单次执行：std::_Execute_once 包裹初始化 |
| 0x407E10 | __alldiv 包装：64 位除法 + 异常映射（0x413C90） |
| 0x4130D0 | 字符串重建：strstr 定位后 operator new + 0x4134E0 赋值 |
| 0x42F200 | 数值解析包装：转调 0x42F3A0 |
| 0x42F290 | 数值解析包装（双参）：两次转调 0x42F3A0 |
| 0x42F2D0 | 版本解析：0x42DD20（'1.3.2' 段解析）后组装 |
| 0x42F9C0 | 数值扫描：逐字符推进，交 0x42FE00 处理溢出边界 |
| 0x42FC1A | 数值溢出抛出：operator new 后 __CxxThrowException |
| 0x444190 | 字段赋值包装：转调 0x4425B0 |
| 0x4446D0 | 按 0xB4 字节步长索引记录（imul ecx,[ebp+0xC],0xB4） |
| 0x42B400 | 按 16 字节步长索引（shl ecx,4）并分配 |
| 0x42ED60 | 字符串→数值批处理：0x42EFC0 转换 + 0x412660 预留 + 0x42F3A0 解析 |
| 0x432810 | 结构清零（3 字段置 0） |
| 0x432840 | 大结构构造：0x436DE0/0x455CD0/0x42C5D0/0x42DD20 初始化各字段（含版本串） |

> 十一批合计 328 条人工语义；`documented` 255 → **666**，`derived` 降至 2,556。

### 16.11 批次 12：`0x53F6D0` 子树剩余成员（30 条）

| addr | 人工语义（批次 12） |
|---|---|
| 0x52AF20 | Pane 通知转发：对子对象 +0x538 调用 0x7F49A0（布局管理器） |
| 0x52AFC0 | Pane 与列表联动刷新：0x7F49A0 布局通知后调 0x4E7F30 刷新列表 |
| 0x53E1E0 | 状态栏文本构建：0x473180 解析 HTTP 版本，0x4A1420 迭代拼接 |
| 0x510DB0 | 按词匹配：0x4B4FA0 MBCS 分词后交 0x4E15E0 高亮/搜索 |
| 0x52C3C0 | 快捷键与延迟刷新：'&&'/'&' 转义处理，PostMessageA/KillTimer/DeleteTimerQueueTimer 控制定时 |
| 0x52CDD0 | 定时刷新与视图定位：0x530DA0 投递、___RTDynamicCast 取视图、0x4E8350 绘制，SetTimer 安排下次 |
| 0x52D61F | 搜索结果延迟刷新：0x4B4FA0 分词 + 0x4E15E0 匹配，SetTimer 去抖 |
| 0x53DCB0 | 子视图遍历更新：0x4C15F0 遍历、0x543BC0 更新，IsWindowVisible 过滤 |
| 0x560CD0 | 字段设置：写 [ecx+0xC8]（单条 mov/ret） |
| 0x4751D0 | 空实现 stub：仅调自定义 no-op 0x413420 |
| 0x5697E4 | Redirector 对话框初始化：0x47B476/0x47C535 载入规则，AfxGetThread 取宿主 |
| 0x4668E0 | 构造/析构分派：以参数最低位（test [ebp+8],1）选择路径，字符串经 0x4134E0 处理 |
| 0x461990 | locale 初始化：std::_Lockit 加锁后调 0x9E41DD 建 _Locimp |
| 0x43C0B0 | 记录数组扩容（0x110 字节记录）：operator new 新块后自递归复制 |
| 0x461C20 | 规则文档对象构造：0x463090/0x462DB0/0x462FF0/0x4642E0 依次初始化子对象 |
| 0x462C10 | 容器多态遍历：对每个元素调用虚函数（__purecall 占位），0x463EB0/0x4642A0 分派 |
| 0x4C9880 | GDI 对象构造包装：转调 0x7B8F40 |
| 0x484240 | 长记录缓冲构造：operator new 后自递归填充 |
| 0x4CA6D0 | 命中区域计算：0x4C7960 取行、GetWindowRect + CWnd::ScreenToClient 转客户坐标 |
| 0x4CB6B0 | 生成唯一名：'%s%d' 以 '+' 连接后缀，0x4AFC60 比较去重 |
| 0x4D4080 | 图像预览绘制：CPaintDC 建 DC，CxImage::IsValid 判定后 Draw 到目标矩形 |
| 0x4BA940 | 文本尺寸测量：GetTextExtentPoint32A 取宽高（列宽/换行计算） |
| 0x4BD3E0 | 向控件查询状态：SendMessageA 后按返回值分支 |
| 0x4C3480 | 窗口样式配置：ModifyStyle/ModifyStyleEx + ShowScrollBar/InvalidateRect |
| 0x4C7960 | 视图行绘制：0x4B0360 取文本、0x4C70E0 定位、0x4C7EA0 输出 |
| 0x4CD590 | 点击命中判定：PtInRect 判定后 MessageBoxA 提示，0x567A52 处理外部动作 |
| 0x4DB7D0 | 背景画刷绘制：CreateSolidBrush 建刷后 SendMessageA 触发重绘，0x415310 释放 |
| 0x4CD045 | 客户区坐标计算：GetClientRect + 临界区保护后换算 |
| 0x482000 | 大小写不敏感比较：__mbsicmp 用于列表排序/查找 |
| 0x4B6E00 | Scintilla 编辑器窗口过程：处理 scintilla/WrapMode 消息，LoadCursorA/SetWindowLongA/SendMessageA 转发 |

> 十二批合计 358 条人工语义；`documented` 255 → **708**，`derived` 降至 2,516。

### 16.12 批次 13：`0x576290` 子树剩余成员（24 条）

| addr | 人工语义（批次 13） |
|---|---|
| 0x421AA0 | 延迟初始化：检查 [ecx+0x48] 标志，未初始化则调 0x424870 建缓冲 |
| 0x421B00 | 字符串扩容并追加：0x411760 重建缓冲后 0x413070 追加片段 |
| 0x421B70 | 数组成员重建：0x4252B2 析构 thunk + 0x413070 追加 |
| 0x421C20 | 剩余长度计算：([ecx+0x38]-[ecx+0x44]) 后交 0x413280 转换字符集 |
| 0x4BE5C0 | 十六进制转储视图绘制：'[h]' 表头、'----' 分隔线，RoundRect 画框、GetTextExtentPoint32A 量宽、CreateCompatibleDC 双缓冲 |
| 0x422D20 | 流对象析构包装：转调 0x420AF0 |
| 0x41D0A0 | locale 对象析构：_Locinfo_dtor + _Lockit 解锁 |
| 0x424500 | 释放子字段：free([esi+8]) |
| 0x417860 | IPC 等待循环：SwitchToThread/Sleep 让出 CPU，strstr 探测标记后 XmmCopyUnaligned 取数据 |
| 0x4189F0 | 容器元素处理：自递归遍历并调 0x418AF4 |
| 0x418CC0 | 字符串构造（栈缓冲）：0x418C20 初始化 + 0x4134E0 赋值 |
| 0x42A350 | XML 片段解析：识别 '-->' 与 ']]>' 结束符、_isspace 跳空白，MultiByteToWideChar 转宽字符 |
| 0x4573BC | SAZ 归档写入：以版本串 '1.3.2' + malloc 缓冲，0x455F20 组织、0x578940 压缩 |
| 0x42B350 | 容器构造：初始化后调 0x42B401 |
| 0x418AF0 | 按 12 字节步长索引（lea ecx,[eax+eax*2]; shl 2）并分配元素 |
| 0x42B190 | 容器扩容包装：转 0x42B260，XmmCopyUnaligned 复制旧元素 |
| 0x42EEB8 | 清理 stub（ret 0xC）：转 0x411B10 与 0x430190 |
| 0x455F20 | 大块缓冲构造：_malloc 分配后自递归填充（长函数 0x149C） |
| 0x457A70 | 按模式打开文件：以 'rb'（读）或 'r+b'（读写）调用 _fopen |
| 0x577E90 | 压缩流处理入口：转调 0x577BD0 |
| 0x577BD0 | 流对象类型转换：___RTDynamicCast 取具体流类型后处理 |
| 0x578710 | 状态判空：检查对象与 [ecx+0x20] 是否为空 |
| 0x57A440 | 压缩/解压缓冲处理：自递归分段处理（带 __security_check_cookie） |
| 0x42B967 | 路径拼接：以 '/' 与 'source' 组合，0x42C110 取元素、0x411760 建串 |

> 十三批合计 382 条人工语义；`documented` 255 → **733**，`derived` 降至 2,491。

### 16.13 批次 14：`0x55E1B0` 子树剩余成员（30 条）

| addr | 人工语义（批次 14） |
|---|---|
| 0x4D4420 | 滚动/尺寸换算：GetStyle/IsWindowEnabled 取状态，MulDiv 按比例换算（0x67A94C/0x67AAA9 为 MFC 滚动助手） |
| 0x4D4770 | 控件命中测试：CGdiObject::FromHandle + GetDlgCtrlID 定位，PtInRect 判定点击 |
| 0x44B850 | 字符串释放包装（栈对齐后转 0x415240） |
| 0x5062F0 | SSO 释放包装：转调 0x415310 |
| 0x4C1980 | 分配 0x18 字节对象（push 0x18 + operator new） |
| 0x4C19A0 | 释放 0x18 字节对象（push 0x18 + free） |
| 0x50B0A0 | 容器操作包装：转调 0x50B100 |
| 0x50B0C0 | 按 4 字节步长索引数组（lea ecx,[eax*4]） |
| 0x50B3B0 | 列表行构建：0x4B0360 取文本、0x50B100 处理行（长函数 0xF28） |
| 0x4EA060 | 分配 0x40 字节对象（push 0x40 + new，链头自指） |
| 0x50C2D8 | 路径/行处理：0x50B100 取行、0x507EDA 解析路径、0x413740 拼接（长函数 0x5F8） |
| 0x5573D0 | 时长/计数格式化：%.3f 秒 + %I64d 计数，0x66FD20 取值 |
| 0x55A140 | 0x40 字节对象构造：0x4EA420 分配、0x4EA400 释放路径，越界抛 __CxxThrowException |
| 0x4D5720 | 字符串资源加载并转宽字符：0x4D5C50 载入后 MultiByteToWideChar 转换 |
| 0x4D5C50 | 加载字符串资源到宽缓冲：AfxFindStringResourceHandle + 0x412BF0 载入 + _wmemcpy_s 拷贝 |
| 0x4D5F40 | 宽串有界拷贝：0x4D5D00/0x4D5E20 处理，越界走 __errno/__invalid_parameter |
| 0x4D4930 | 加载 PNG 资源为 CxImage：FindResourceA 定位后 CxImage::LoadResource，IsValid/Destroy 管理生命周期 |
| 0x56E470 | 路径省略显示：以 '...' 截断，__mbsinc 按 MBCS 前进 |
| 0x484E10 | 字符串释放：转调 0x415240 |
| 0x4B3820 | 对话框绘制与消息预处理：CDialog::OnCancel/PreTranslateMessage + CopyRect/RoundRect 画圆角面板 |
| 0x4B5430 | 子串查找并拷贝（有界）：strstr_no_sse + XmmCopyUnaligned，越界走 __errno |
| 0x507EDA | 路径解析：剥离引号（'"'）、以 '/' 分段、__mbsrchr 取文件名，GetFileAttributesA 校验 |
| 0x50C8D0 | 路径字段处理：0x4315C0 释放旧值、0x507EDA 解析、0x4B0360 拼接 |
| 0x4EA420 | 分配 0x40 字节对象（变体，push 0x40 + new） |
| 0x4EA400 | 释放 0x40 字节对象（push 0x40 + free） |
| 0x43C320 | 字符串字段释放：转调 0x4315C0 |
| 0x462C00 | 抛出 std::regex_error（_Xregex_error） |
| 0x462460 | 正则编译/匹配核心：0x4626C0/0x462A20/0x462660/0x4628D0 协同处理节点 |
| 0x463840 | 正则节点构造：operator new 后自递归建子树 |
| 0x464580 | 正则标志判定：检查 [ecx+0x60] & 0x100 后经 0x411760 建串 |

> 十四批合计 412 条人工语义；`documented` 255 → **767**，`derived` 降至 2,459。

### 16.14 批次 15：`0x4E3C20` 子树剩余成员（34 条）

| addr | 人工语义（批次 15） |
|---|---|
| 0x451DD0 | 按记录读文件：0x43FAF0（CreateFileW/ReadFile）读取后自递归解析记录 |
| 0x477340 | 键名比较查找：0x412930 逐段比较后返回匹配项 |
| 0x45B090 | 64 位十六进制格式化：%I64x 经 0x413C70（vsprintf）输出 |
| 0x4B69A0 | __time64 取当前时间戳（供时间列/日志） |
| 0x483850 | IPC 通道对象构造/析构：0x417610 打开通道、0x4154A0 初始化、0x415B00 收尾，失败 free |
| 0x4B0110 | 按索引取字符串：0x66FD20 取值后 0x4B0090 处理，失败转 0x413C90 |
| 0x4B5730 | 字符串容器析构：0x670B98 释放元素后 free |
| 0x4F7D10 | getter：读 [ecx] 返回（单条 mov） |
| 0x485470 | 规则列表构建：0x41F790 建值、0x485370 取项、0x471F00 填充（大函数 0xC40） |
| 0x50D0A0 | 画刷/对象释放：0x50D0E0 释放资源后 free |
| 0x50E8C1 | 按分隔符切分 MBCS：__mbschr 定位、__mbsinc 前进，交 0x4B4FA0 分词 |
| 0x427DA0 | 查找并按格式重写：strstr_no_sse 定位后 0x413C20 重排文本 |
| 0x473740 | 节点文本构造：0x430190 建缓冲、0x4756F0 写入 |
| 0x44C890 | 字段释放包装（+0x4C）：转调 0x44E8C0 |
| 0x4753B0 | 字段释放（+0x4C 带校验）：0x44E8C0 + 越界检查 |
| 0x44C970 | 字段赋值包装（+0x8C）：转调 0x44EA40 |
| 0x44C9A0 | 按 0x98 字节步长索引记录数组（imul ecx,[ebp+0xC],0x98） |
| 0x4754E0 | 字段赋值（+0x8C 带校验）：0x44EA40 + 越界检查 |
| 0x4153F0 | 结构初始化：以 10 元素（mov eax,0xA）预置并清零首字段 |
| 0x425DC0 | 小 getter/setter（无调用） |
| 0x47C8AC | 规则字段解析：0x47C535 承接、0x412930 比较键、0x477C00 取值、0x468530 查表 |
| 0x472CD0 | 字段释放（+0x68）：转调 0x44E7E0 |
| 0x476800 | 节点容器构造/释放：0x41FF60 建、0x41FF40 释放，失败抛 __CxxThrowException |
| 0x436120 | 按 3 元素步长索引（lea ecx,[eax+eax*2]） |
| 0x436410 | 字符串表查找并构造：0x412930 比较后分配拷贝 |
| 0x43C3C0 | 字段释放：转调 0x4315C0 |
| 0x43C3F0 | SAZ 记录写出：0x439E30 写 ssl 标志后自递归输出字段（0x439E30 亦用于 x-usehttps） |
| 0x43D320 | HAR 段落输出：转调 0x438E80（HAR 文档伙伴） |
| 0x43D3F0 | HAR 段落输出变体：转调 0x438E80 |
| 0x44C6A0 | 配置对象构造：转调 0x448A30 |
| 0x44C6D0 | 字段计算：以 [ebp+8]/[ebp+0xC] 求偏移后返回 |
| 0x44C820 | 字段释放：转调 0x44E7E0 |
| 0x44C850 | 按 0x6C 字节步长索引记录（imul ecx,[ebp+0xC],0x6C） |
| 0x44F120 | HTTP 版本解析包装：转调 0x44F040 |

> 十五批合计 446 条人工语义；`documented` 255 → **805**，`derived` 降至 2,422。

### 16.15 批次 16：`0x401140` 子树剩余成员（30 条）

| addr | 人工语义（批次 16） |
|---|---|
| 0x435F10 | SAZ 条目构建：0x433E00 生成布局路径后自递归填充字段 |
| 0x449310 | 配置对象构造：0x44BE90/0x44BB70 初始化多字段 |
| 0x449600 | 结构清零：首字段与 +0x18 置 0 |
| 0x44B550 | 宽字符串容器预留：0x44B990 构造 + 0x412660 预留容量 |
| 0x44CB20 | 按 0x2C 字节步长索引（imul ecx,eax,0x2C）分配/构造（长函数 0x8F0） |
| 0x444200 | 记录容器构造（0xB4 字节记录）：0x415240 建容器 + 0x4446D0 逐条构造 |
| 0x444580 | 记录容器预留+构造：0x412660 预留后两次 0x4446D0 |
| 0x4445E0 | 字段比较/赋值小函数：直接读写 [ebp+8]/[ebp+0xC] |
| 0x4445F0 | 记录构造包装：转调 0x4446D0 |
| 0x444680 | 记录构造 wrapper：转调 0x4446D0 |
| 0x4446A0 | 字段赋值：转调 0x444190 |
| 0x4451A0 | 记录容器清理：0x444190 释放字段 + 0x415240 释放容器 |
| 0x414A90 | 字符串构造 + 异常：0x4134E0 赋值，越界经 0x411B10 抛出 |
| 0x42B100 | 容器预留/扩容：0x42B190 扩容 + 0x412660 预留 |
| 0x42EE00 | 版本串+缓冲构造：0x42DD20 解析版本段后 0x430190 建缓冲 |
| 0x4306D0 | 大对象构造（0x550 字节函数）：自递归初始化并调 0x430600 清零 |
| 0x4322B0 | 字符串数组清理：逐元素调 0x4315C0 释放 |
| 0x432660 | 字符串字段迁移：0x42EFC0 取值、0x4315C0 释放、0x430600 复位 |
| 0x433D90 | 容器初始化包装：转调 0x436280 |
| 0x434910 | 批量处理（0x620 函数）：0x435D90 按 64 元素块、0x42EF80 定位、0x413E40 解析 |
| 0x435CC0 | 字符串表清理：0x436410 释放映射项 |
| 0x435D40 | 按 16 字节步长索引（shl eax,4） |
| 0x435D50 | 按 16 字节批量构造：0x436740/0x436810 分配与复制 |
| 0x435D90 | 按 64 字节块构造（shl eax,6）：0x436A40/0x436070 处理（长函数 0x180） |
| 0x436260 | 分配 0x2C 字节对象（push 0x2C + new，首字段自指） |
| 0x436280 | 栈上大缓冲处理：__alloca_probe 分配后 0x436D30 填充 |
| 0x4361C0 | SAZ 条目构建变体：转调 0x433E00 |
| 0x41DCD0 | 小 getter（无调用） |
| 0x430600 | 结构清零（3 字段置 0） |
| 0x438C00 | HAR/SAZ 元素遍历输出：0x438440 取值后自递归输出（记录数组） |

> 十六批合计 476 条人工语义；`documented` 255 → **838**，`derived` 降至 2,389。

### 16.16 批次 17：`0x53F6D0` 子树剩余成员（30 条）

| addr | 人工语义（批次 17） |
|---|---|
| 0x4C6B10 | 节点遍历：逐节点转调 0x4C6D60 处理（自递归） |
| 0x4B8FD0 | 生成带序号名：'%s%d' 以 '_' 前缀（'_%d' 字面量），0x41D570 走 vsnprintf |
| 0x4CFDBE | RTTI/vftable 返回 stub：mov eax,0x4CFDC4 后 ret |
| 0x548960 | 父窗口消息转发：GetParent/IsWindow 定位后以 '0t|' 格式串 SendMessage（0x7BA9B0/0x7C3C10） |
| 0x4DDAE0 | 列表控件析构包装：转调 0x50F1D0 释放图像列表 |
| 0x4DEC50 | 对象析构包装：转调 0x4DEC90 |
| 0x4E0287 | 规则对话框数据提交：UpdateData + 0x47B7A3/0x47C8AC 写回规则，0x4E03F0 刷新控件 |
| 0x4BBD40 | 状态栏百分比显示：'%.0f' 格式化，0x4BCF60 私有堆分配，0x7E55C0 绘制 |
| 0x476E40 | 短字符串赋值（仅 0x4134E0） |
| 0x4BBC00 | 状态栏文本更新：0x4BCF60 分配、0x7E55C0 绘制、0x4BAC00 处理格式 |
| 0x4BC640 | 右键菜单构建：CreatePopupMenu/AppendMenuA 逐项添加，EnableMenuItem 置启用态，GetCursorPos 定位 |
| 0x4F90F0 | 析构包装：转调 0x4F9130 |
| 0x4BCF60 | 私有堆创建：HeapCreate + GetProcAddress('HeapSetInformation') 启用堆特性（LFH），HeapAlloc 分配 |
| 0x5116D0 | 分块分配（CPlex）：_div 算块数后 CPlex::Create 追加到链 |
| 0x4F73E0 | 颜色转十六进制串：%02x%02x%02x 输出 RGB，0x41D5D0 格式化、0x766180 转换 |
| 0x50F1D0 | 工具栏图标列表构建：LoadBitmapW 载位图后 ImageList_AddMasked 加入图像列表 |
| 0x50F6A0 | 虚方法调用 + 配置读取：经 vtable +0x1E8 分派，GetProfileIntA 取配置 |
| 0x569C88 | 多继承 thunk：this-0xA8 后转调 0x568920 |
| 0x569DF0 | 窗口显示位置计算：GetStyle/GetSystemMetrics/GetWindowRect 求位，ShowWindow 显示 |
| 0x487360 | 缓冲构造：operator new 后自递归填充（0x540 长函数） |
| 0x4DAFD0 | 图表数据准备：0x7D22A0 建绘图对象、0x436260 分配记录、0x473720 取列、0x4C70E0 定位 |
| 0x4E5C60 | 连接树模式初始化：读 'State'/'ConnectionTreeMode' 配置，0x4B4FA0 分词后建节点 |
| 0x4E9410 | 树控件节点操作：0x7E5AB0 交互 + 自递归处理子项 |
| 0x4E9890 | 树节点遍历：自递归 + 0x4E95F0 处理单节点 |
| 0x4E99C0 | 树节点访问小函数：转调 0x4E771E |
| 0x4E9A70 | 树节点按名查找：0x4B4FA0 分词后逐层匹配（0x540 长函数） |
| 0x4EBC60 | 视图类析构：设置 vtable 0xAF4608 后释放子对象并走 CWnd 析构 |
| 0x4EBCC0 | 控件着色：OnCtlColor + CreateSolidBrush 建背景刷、GetDlgCtrlID 判控件 |
| 0x483D90 | 缓冲构造：operator new 后自递归填充 |
| 0x4F809F | 日期字符串解析：MultiByteToWideChar + VarDateFromStr，inf_or_nan 处理异常值 |

> 十七批合计 506 条人工语义；`documented` 255 → **882**，`derived` 降至 2,351。

### 16.17 批次 18：`0x4E3C20` 子树剩余成员（30 条）

本批含两组结构性发现：**6 个规则字段构造器**（`0x472D60`–`0x4730D0`，各接一个字段初始化器）与 **4 个 vtable 变体节点构造**（`0xAE74FC`/`0xAE7518`/`0xAE7534`/`0xAE7550`）。

| addr | 人工语义（批次 18） |
|---|---|
| 0x44F150 | 按 9 元素步长索引记录（lea ecx,[eax+eax*8]） |
| 0x472D60 | 规则字段构造（第 1 组）：0x473180 解析版本、0x474720 建节点、0x44BFF0 初始化子字段，失败抛 __CxxThrowException |
| 0x472E10 | 规则字段构造（第 2 组）：0x4749D0 建节点 + 0x44C070 初始化 |
| 0x472EC0 | 规则字段构造（第 3 组）：0x474C80 建节点 + 0x44C0F0 初始化 |
| 0x472F70 | 规则字段构造（第 4 组）：0x474E90 建节点 + 0x44C170 初始化 |
| 0x473020 | 规则字段构造（第 5 组）：0x474F10 建节点 + 0x44C200 初始化 |
| 0x4730D0 | 规则字段构造（第 6 组）：0x474F90 建节点 + 0x44C290 初始化 |
| 0x44C3B0 | 按 0x84 字节步长索引记录（imul ecx,[ebp+0xC],0x84） |
| 0x44CA40 | 按 0x88 字节步长索引记录（imul ecx,[ebp+0xC],0x88）后转 0x44CB20 |
| 0x451D30 | 按字段读文件：0x43FAF0 读取后存字段 |
| 0x4A0DD0 | IPC 会话对象析构：临界区保护下 CloseHandle 关句柄、SetEvent 置事件 |
| 0x4AADD0 | 临界区保护的字段读写：对 +0x134 字段加锁访问 |
| 0x4AB2E0 | 临时文件日志写入：GetTempPathA/CreateDirectoryA/CreateFileA 建文件，输出 'id: '/'event: ' 键值 |
| 0x4AD820 | 等待并清理：SetEvent/WaitForSingleObject 停线程、CloseHandle 关句柄，析构 CToolTipCtrl |
| 0x5419B0 | 规则/会话项构造：0x44FD90 初始化 + 0x467D60 存表 |
| 0x54274C | 按 12 字节步长索引（lea ecx,[eax+eax*2]; shl 2） |
| 0x56CD20 | 主题色与光标设置：GetProfileIntA 取色、%02x%02x%02x 组 RGB（缺省 D0D0D0D0）、LoadCursorA 设光标 |
| 0x425E40 | 节点析构：0x425EF0 释资源后 free |
| 0x427760 | 节点释放并清零：0x425EF0 后把 +0x34 置 0 |
| 0x4286C0 | 类构造（vtable 0xAE74FC）：检查 +0x34 后释放子对象 |
| 0x4287D0 | 类构造（vtable 0xAE7518）：同上模式 |
| 0x4288E0 | 类构造（vtable 0xAE7534）：同上模式 |
| 0x428A20 | 类构造（vtable 0xAE7550）：同上模式（四种节点类型） |
| 0x425EF0 | 虚方法取属性名：经 vtable +0x18 分派后 0x425670 取值 |
| 0x427CE0 | 按空白裁剪：_isspace 跳过首尾空白后释放临时串 |
| 0x477830 | 规则表查找/分派：0x412930 比较后按 0x477340/0x477470/0x477590/0x4776D0 四路处理 |
| 0x436100 | 表项访问包装：转调 0x4369E0 |
| 0x436160 | 小容器清理（无调用，free 后复位） |
| 0x48FB70 | JSON 作用域清理：0x41DB90 出域、0x41D990 释放（嵌套节点） |
| 0x4919C0 | 启动检测/日志（0x2040 超大函数）：GetFileAttributesW 判存在、GetTickCount 计时，输出 'launch' / 'launch_failed' |

> 十八批合计 536 条人工语义；`documented` 255 → **917**，`derived` 降至 2,316。

### 16.18 批次 19：`0x53F6D0` 子树剩余成员（30 条）

| addr | 人工语义（批次 19） |
|---|---|
| 0x4F82D7 | 时间格式互转：SystemTimeToVariantTime 与 __localtime64_s 在 SYSTEMTIME/时间戳间转换 |
| 0x541C40 | 列表/树操作（0xB0C 长函数）：0x542EB0 建项、0x4B4FA0 分词、0x7CFC70 绘制 |
| 0x545530 | 主题色读取：GetProfileIntA 取值，缺省 '#1F2933'（深）/ '#E6EDF5'（浅） |
| 0x5485C0 | 主题色读取（变体）：同上，经 0x5485E0 处理颜色值 |
| 0x548860 | 主题色读取（+0x128 字段版）：同上模式 |
| 0x549BA0 | 遍历视图节点并读配置：0x4C16D0 迭代、GetProfileIntA 取每项配置 |
| 0x51D1BC | 快捷键文本生成：LoadAcceleratorsA 载表、CopyAcceleratorTableA + MapVirtualKeyA/GetKeyNameTextA 组 'Ctrl+'/'Shift+' 前缀 |
| 0x51DA10 | 快捷键表处理：0x820810/0x825080 建表后 0x51D4C0 生成文本 |
| 0x51DB20 | 运行时类型转换：AfxDynamicDownCast 取快捷键相关对象 |
| 0x51F160 | 按 12 上限判定（cmp eax,0xC）后分支 |
| 0x51F3C0 | 左侧分组分隔条绘制：'LeftPaneGroupDivider' 标识，CPaintDC 绘制、IsRectEmpty 判空 |
| 0x566650 | 双缓冲绘制准备：CreateCompatibleDC + CopyRect/InflateRect 计算目标区，0x567350 处理 |
| 0x566CA4 | 鼠标跟踪与悬停重绘：PtInRect 判定、_TrackMouseEvent 注册、InvalidateRect 触发 |
| 0x4E6280 | 取树节点并加载字符串：___RTDynamicCast 转换后 0x412DA0 载资源、0x413740 拼接 |
| 0x4E7064 | 字符串匹配：lstrcmpiA/StrCmpNIA/StrStrIA 多路比较 + 0x4600A0 位宽后缀判定 |
| 0x4E7348 | 字符串容器构造：0x4E9A10 初始化 + 0x430190 建缓冲 |
| 0x502E60 | HTTP 头解析：识别 'content-length:' 与 'content-encoding:' 并取值 |
| 0x4EA010 | 分配 0xC 字节对象（push 0xC + operator new） |
| 0x4EA0A0 | 对象构造包装：转调 0x4EA010 |
| 0x4E8450 | 列表绘制：0x7E5A30/0x7E6710/0x7E66C0 算行列，0x4C15F0 遍历 |
| 0x4E90E0 | 控件绘制/尺寸：0x7CE600 绘制、0x4E80A0 取尺寸、0x7E15C0 刷新 |
| 0x526FE0 | 主框架命令路由：CFrameWnd::OnCmdMsg 分派到 0x82D240/0x7F1240 |
| 0x52B020 | URL 视图与规则绑定（0xF04 长函数）：0x468530 取配置、'https://' 前缀判定 |
| 0x5376D0 | 复制请求内容到剪贴板：OpenClipboard/EmptyClipboard + GlobalAlloc/GlobalLock，名 'request_content.' |
| 0x549680 | 字符串资源加载+拼接：0x412DA0 载入、0x413740 拼接、0x8302E0 刷新 |
| 0x5290A0 | 命令 ID 映射：以 -1005（0xFFFFFC13）偏移换算 WM 命令，0x83B380 处理 |
| 0x4B9F00 | 生成控件名：'%s_%d' 格式，GetWindowLongA 取句柄值 |
| 0x452840 | 规则/会话批量加载（0xD20）：0x451B40 读入、0x467D60 存表、0x44FD90 初始化 |
| 0x47826E | 规则解析续段：0x47892D 处理字段、0x468530 查 profile |
| 0x478FC3 | 规则解析续段（2）：0x47937F 处理字段、0x468530 查 profile |

> 十九批合计 566 条人工语义；`documented` 255 → **965**，`derived` 降至 2,279。

### 16.19 批次 20：`0x53F6D0` 子树剩余成员（30 条）

| addr | 人工语义（批次 20） |
|---|---|
| 0x482100 | 会话对象初始化（临界区保护）：0x467D60 存表、0x466BB0 加锁、0x4154A0 建通道 |
| 0x4833C0 | 按状态码启动线程：ecx==2/3 分支后 0x466BB0 加锁、0x4154A0 建通道、0x416FE0 起线程 |
| 0x4837F0 | 状态判定后初始化：检查 [+0x2C]==2 再调 0x482100 |
| 0x52BF24 | 主视图定时器/消息处理：KillTimer/DeleteTimerQueueTimer 清定时，SendMessageA 通知（0x49C） |
| 0x530D60 | 消息 ID 过滤：与 0x3F7(1015) 比较后分支 |
| 0x530FF0 | 抓取状态与重绘（0xA20）：GetCapture 判定、RedrawWindow 刷新，0x503D40 解析 gRPC 头 |
| 0x531A10 | 命令 ID 换算：以 0x8271 为基址相减，输出 'pid:' 等状态文本 |
| 0x5410C0 | 图表项遍历/绘制：0x4C16D0 迭代、0x543BC0 取值、0x4868F0 绘制 |
| 0x5713F0 | 会话 JSON 输出准备：0x571740 建上下文档，0x574770 序列化、0x40D150 取 SSE 统计 |
| 0x52E190 | 子视图可见性同步（+0x84F0）：IsWindow 判活后 0x510DB0 更新 |
| 0x52E1C0 | 子视图可见性同步（+0xA1B8）：同上模式 |
| 0x545640 | 子窗口创建与样式：'xnT' 标识，0x56CD20 取主题、0x489770 注册类 |
| 0x530B84 | 高 DPI 处理（0x1DC）：0x83D8E0/0x83E300 缩放计算，0x41D570 格式化 |
| 0x5302C0 | 设置定时器：SetTimer + 0x530240 处理到期 |
| 0x541B70 | 分配 0x1C 字节对象（push 0x1C + new，首字段自指） |
| 0x4285C0 | this 返回 stub（mov eax,ecx; ret） |
| 0x4700A0 | 规则项构造（0xD60）：以 'HTTP/2'/'100' 为模板，0x472C20 建节点、0x471F00 填列表 |
| 0x471610 | XML 规则文件加载：0x427460 解析器复位、0x4277E0 装载、0x469640 建配置，GetFileAttributesA 判存在 |
| 0x483B70 | 窗口标题/版本串拼接：'HTTP Debugger ' 前缀 + 0x483A10 版本号 |
| 0x4B3040 | 状态栏文本：0x56CD20 取主题、0x412DA0 载资源、0x413740 拼接 |
| 0x4B3260 | 对象析构：0x4B32A0 释放后 free |
| 0x4CD7C0 | 恒真 stub（mov eax,1; ret） |
| 0x4F79E0 | 字符串处理（0x2B2）：0x4B0090 取值后分两路处理 |
| 0x522FD0 | 许可/注册对话框（0x15B0）：'fGT'/'|GT' 标识，0x522460 触发激活、0x8342C0 绘制 |
| 0x53614C | 布局与绘制（0x534）：0x7F49A0 布局、0x7E1580/0x7E1070 绘制 |
| 0x582370 | 调用提示（CallTip）窗口：GlobalLock/GlobalSize 取文本、ScreenToClient 定位，'S'/'CallTip' 标识 |
| 0x5C36F0 | Scintilla 全局初始化：检查 0xBA9128 后自递归设置（0x15B0） |
| 0x462FC0 | 小函数：读 [edi] 返回 |
| 0x462AD0 | 正则状态预留：检查 [+0xC] 后 0x412660 预留 + 分配 |
| 0x463E50 | 正则状态拷贝：0x462B40 建状态后 XmmCopyUnaligned 复制 |

> 二十批合计 596 条人工语义；`documented` 255 → **1004**（首次破千），`derived` 降至 2,245。

### 16.20 批次 21：`0x4E3C20` 子树剩余成员（30 条）

| addr | 人工语义（批次 21） |
|---|---|
| 0x439DE0 | 记录数组遍历：转调 0x43C1C0 按 0x210 步长遍历并释放 |
| 0x415D70 | 异常展开 stub：SEH epilogue（恢复 fs:[0]、返回 0） |
| 0x4AB240 | 小函数（无调用、无 IAT） |
| 0x4AD4C0 | SSO 释放子字段：对 +4 调 0x430570 |
| 0x503340 | uint32→double 转换：_ultod3_uint32（时间/计数换算） |
| 0x4A0BA0 | 等待多事件并关闭句柄：WaitForMultipleObjects + CloseHandle，临界区保护 |
| 0x4B0880 | IPC 对象注册：0x4A0880/0x4A0DD0 建对象，EnterCriticalSection 入表 |
| 0x541AD0 | 字段访问包装：转调 0x4AADD0（临界区读写） |
| 0x4B29C0 | 小函数：自递归处理（0x83 字节） |
| 0x4E9870 | 树节点查找包装：转调 0x4E9A70 |
| 0x543020 | 字符串容器构造（0x5F0）：0x451D10 建对象、0x40BC80 释放路径，失败抛异常 |
| 0x543610 | 子窗口布局：GetClientRect 取区、MoveWindow 定位、0x467D60 取配置 |
| 0x56D140 | 主题/样式读取 thunk：jmp 0x56D150，GetProfileIntA + GetStyle |
| 0x43D4A0 | 取属性名（虚调用）：经 vtable +8 分派后 0x425670 取值 |
| 0x430C20 | 字符串数组清理/赋值（0x470）：0x4322B0 释放、0x42EBF0 复位、0x413D50 赋值 |
| 0x441690 | 状态分派：add ecx,-2；cmp 5；jmp [ecx*4+0x4416CC] 六路跳表 |
| 0x444370 | 记录构造（0x140）：0x4450F0 建表、0x4446D0 逐条构造 |
| 0x44C320 | 容器操作包装：转调 0x44D980 |
| 0x44C340 | 按 0x2C 字节步长索引记录（imul ecx,[ebp+0xC],0x2C） |
| 0x44C380 | 字段释放包装：转调 0x44B350（+0x38 SSO 释放） |
| 0x44C5A0 | 小容器清理：free 后复位 |
| 0x477780 | 键名比较：0x412930 逐段比较 |
| 0x438B70 | 小函数（无调用） |
| 0x43D480 | 数值解析包装：转调 0x4292F0 |
| 0x487300 | 图表绘制包装：转调 0x4868F0 |
| 0x487330 | HTTP 版本解析包装：转调 0x44F040 |
| 0x487900 | 按 0x9C 字节步长索引（imul ecx,[ebp+0xC],0x9C）：0x437780 计算、0x488030 建串 |
| 0x49BBA0 | JSON 出域：对 +0x20 调 0x41DB90 |
| 0x49C070 | JSON-RPC 响应构造：以 '2.0' 版本与 '0' 状态，0x41F790 建值、0x41E730 置键 |
| 0x49E4D0 | JSON-RPC 分发入口：转调 0x49E510（方法调度） |

> 二十一批合计 626 条人工语义；`documented` 255 → **1,038**，`derived` 降至 2,211。

### 16.21 批次 22：`0x53F6D0` 子树剩余成员（30 条）

| addr | 人工语义（批次 22） |
|---|---|
| 0x4C6CB0 | 容器扩容包装：转调 0x42B260 |
| 0x4C6CE0 | 视图定位包装：转调 0x4C70E0 |
| 0x4C6FF0 | 字段计算：以 [ebp+8]/[ebp+0xC] 求偏移后返回 |
| 0x4C7030 | 按 8 字节步长索引（lea ecx,[eax*8]） |
| 0x4C7070 | 视图行定位：转调 0x4C70E0 后返回行指针 |
| 0x4C78C0 | 行文本+定位：0x4B0360 取文本、0x4C70E0 定位 |
| 0x4D4C80 | 双缓冲绘制：GetDeviceCaps 取设备能力、InflateRect/UnionRect 合并脏区，0x4D4930 载背景 PNG |
| 0x4C40B0 | 视图绘制主流程：0x4C6D60 取数据、0x4B0360 取文本、0x4C7960 输出 |
| 0x4C4430 | 视图刷新：IsWindow 判活、InvalidateRect 触发重绘，0x42B260 扩容、0x463E50 拷贝正则状态 |
| 0x4C4FA0 | 字体构建：以 ';' 分隔解析字体串，CreateFontIndirectA 建字体，GetObjectA 取度量 |
| 0x4C54FA | 取控件文本并切分：GetWindowTextA 取值，__ismbcspace 按空白切词 |
| 0x4B8370 | Scintilla 折叠设置：以 'fold' 属性与 '1' 值经 SendMessage 配置 |
| 0x565100 | 按状态发送消息：检查 [+0x80] 标志后 SendMessageA（无参） |
| 0x565140 | 按状态发送消息（带参）：同上，附带 [ebp+0xC] 参数 |
| 0x4B9130 | 滚动条与客户区布局：GetScrollBarCtrl 取控件、GetSystemMetrics 算边界、MoveWindow 重排 |
| 0x4BADE0 | 文本格式化拼接：以 ' '/'%s' 组合，0x412DA0 载资源后拼接 |
| 0x548E80 | 发送消息并重绘：'0t|' 格式串后 InvalidateRect |
| 0x4E6400 | 网格控件命名/查找：'Layout\GridControl' 前缀 + '%s%d' 生成名，GetWindowLongA 取句柄 |
| 0x4840C0 | 缓冲构造包装：转调 0x484240 |
| 0x4F8480 | 大栈分配与栈溢出保护：__alloca_probe_16 + __resetstkoflw + 安全 cookie |
| 0x477D30 | 规则文本解析（0x53E）：0x478280 处理、0x481100/0x481230 切分归一化 |
| 0x478C58 | 规则解析续段：0x478FD5 处理字段、0x468530 查 profile、0x481100 切分 |
| 0x4E9390 | 列表绘制/遍历：0x7E15B0/0x7E15C0 绘制、0x4C15F0 遍历 |
| 0x45D5D0 | IPC 客户端引导（0xEC4）：创建 'MFNSyncWnd' 并注册 'Global\HttpDebuggerIpcHttpNotification' 等通道，0x45EDB0/0x45F160 建排空、0x4154A0/0x415D90 建通道 |
| 0x51F230 | 对象构造 thunk：jmp 0x51F2F0 并分配 |
| 0x51F2F0 | 对象析构：free 后复位 |
| 0x5643FF | DIB 资源加载：FindResourceA/SizeofResource 定位后 CreateDIBSection 建位图 |
| 0x56650A | 多继承 thunk：this-0xA8 后转调 0x566110 |
| 0x4E5030 | locale 对象构造：std::locale::_Init + 0x461990 加锁 + 0x41D1F0 引用计数 |
| 0x4E9710 | 字符串容器构造：0x4E9A10 初始化、0x430190 建缓冲、0x4EA960 填充 |

> 二十二批合计 656 条人工语义；`documented` 255 → **1,070**，`derived` 降至 2,179。

### 16.22 批次 23：CRT/MFC 静态初始化 thunk（30 条）

低地址段 `0x401000`–`0x402900` 全部是 **静态初始化 glue**（`_atexit` 注册、全局对象构造、`RegisterWindowMessageA` 缓存）。本批逐个给出全局地址与消息名：

| addr | 人工语义（批次 23） |
|---|---|
| 0x401000 | 静态初始化：清除全局 0xBA8D30 的 bit9（and ...fffffeff），并 atexit 注册析构 0xA56BB0 |
| 0x401020 | 静态初始化：atexit 注册析构 0xA56BC0（无其他动作） |
| 0x401030 | 静态初始化：InitializeCriticalSection(0xBA8CB8) + 注册窗口消息 XTPNotificationSinkMTOnEvent / XTPCalendarSwitchView / XTPCalendarUserAction（0x48DEA0 保存计时基准） |
| 0x4010C0 | 静态初始化：调 0x48E270（MCP 测试环境变量扫描）后 0x41DB90 出域，atexit 注册 |
| 0x40267C | 静态初始化：atexit 注册（handler 0xA577FB） |
| 0x402688 | 静态初始化：atexit 注册（handler 0xA57806） |
| 0x402694 | 静态初始化：atexit 注册（handler 0xA57811） |
| 0x4026A0 | RegisterWindowMessageA 结果写入全局 0xBA3FD8（窗口消息 ID 缓存） |
| 0x4026B1 | 构造 CWnd 全局 0xBA4060（HWND=1 桌面窗口）并 atexit 注册 |
| 0x4026C9 | `wndNoTopMost` 静态构造：CWnd(0xBA4160, HWND=-2) + atexit |
| 0x4026E1 | Concurrency 静态初始化：构造 0xBA3FE0（_Task_cv_mutex，任务条件变量互斥） |
| 0x4026F9 | `wndTopMost` 静态构造：CWnd(0xBA40E0, HWND=-1) + atexit |
| 0x402711 | RegisterWindowMessageA 结果写入全局 0xBA3FDC |
| 0x402722 | RegisterWindowMessageA 结果写入全局 0xBA41E0 |
| 0x402733 | 静态初始化：atexit 注册（handler 0xA57844） |
| 0x40273F | `simpleResourceException` 静态构造：CException(0xBA4218, 0) + 清标志 0xBA4224 |
| 0x402779 | `simpleUserException` 静态构造：CException(0xBA42B0, 0) + 清标志 0xBA42BC |
| 0x4027B3 | 静态初始化：atexit 注册（handler 0xA57864） |
| 0x4027BF | 静态初始化：atexit 注册（handler 0xA5786E） |
| 0x4027CB | 静态初始化：atexit 注册（handler 0xA57878） |
| 0x4027D7 | 静态初始化：atexit 注册（handler 0xA57882） |
| 0x4027E3 | 静态初始化：atexit 注册（handler 0xA5788C） |
| 0x4027EF | 静态初始化：atexit 注册（handler 0xA57896） |
| 0x4027FB | 静态构造 AUX_DATA 全局 0xBA43B8（菜单/工具栏辅助数据） |
| 0x402811 | 静态初始化：atexit 注册（handler 0xA578AA） |
| 0x40281D | 调用 _AfxInitDBCS 并把结果存全局 0xBA46B4（DBCS 支持探测） |
| 0x402828 | AfxClassInit(0xB85300)：注册运行时类（CRuntimeClass） |
| 0x402833 | 静态构造 AFX_GLOBAL_DATA 全局 0xBA46C0（MFC 全局状态） |
| 0x402849 | 静态构造 CMFCToolBarImages(0xBA4AD8, 1) 并 atexit |
| 0x402861 | 静态初始化：atexit 注册（handler 0xA578C8） |

> 二十三批合计 686 条人工语义；`documented` 255 → **1,114**，`derived` 降至 2,149。

### 16.23 批次 24：静态初始化（工具栏消息组，30 条）

本批覆盖 `0x40286D`–`0x402A85`：`CMFCToolBarImages` 全局、`AfxClassInit` 运行时类注册，以及 **11 个 `TOOLBAR_*` 窗口消息**（名字已逐条解析）。

| addr | 人工语义（批次 24） |
|---|---|
| 0x40286D | 静态初始化：构造 CMFCToolBarImages 全局 0xBA4D08（净室工具栏图像）并 atexit 注册 |
| 0x402885 | 静态初始化：构造 CMFCToolBarImages 全局 0xBA4E20 + atexit |
| 0x40289D | 静态初始化：构造 CMFCToolBarDropSource 全局 0xBA4968 + atexit |
| 0x4028B3 | 静态初始化：构造 CMFCToolBarImages 全局 0xBA49C0 + atexit |
| 0x4028CB | 静态初始化：构造 CMFCToolBarImages 全局 0xBA5050 |
| 0x4028E3 | 静态初始化：构造 CMFCToolBarImages 全局 0xBA5168 |
| 0x4028FB | 静态初始化：构造 CMFCToolBarImages 全局 0xBA4F38 |
| 0x402913 | 静态初始化：构造 CMFCToolBarImages 全局 0xBA4BF0 |
| 0x40292B | 静态初始化：0x721CC9 初始化全局 0xBA4944 并 atexit 注册 |
| 0x402941 | 静态初始化：atexit 注册（handler 0xA5794C） |
| 0x40294D | 静态初始化：atexit 注册（handler 0xA57976） |
| 0x402959 | RegisterWindowMessageA('TOOLBAR_CREATE') → 全局 0xBA4904 |
| 0x40296A | RegisterWindowMessageA('TOOLBAR_CUSTOMIZEHELP') → 全局 0xBA490C |
| 0x40297B | RegisterWindowMessageA('TOOLBAR_CUSTOMIZE') → 全局 0xBA4900 |
| 0x40298C | RegisterWindowMessageA('TOOLBAR_DELETE') → 全局 0xBA4908 |
| 0x40299D | RegisterWindowMessageA('TOOLBAR_RESETCONTEXTMENU') → 全局 0xBA491C |
| 0x4029AE | RegisterWindowMessageA('TOOLBAR_RESETKEYBAORD') → 全局 0xBA4920 |
| 0x4029BF | RegisterWindowMessageA('TOOLBAR_RESETMENU') → 全局 0xBA4914 |
| 0x4029D0 | RegisterWindowMessageA('TOOLBAR_RESETRPROMPT') → 全局 0xBA4924 |
| 0x4029E1 | RegisterWindowMessageA('TOOLBAR_RESETTOOLBAR') → 全局 0xBA4910 |
| 0x4029F2 | RegisterWindowMessageA('TOOLBAR_SHOWREGULARMENU') → 全局 0xBA4918 |
| 0x402A03 | RegisterWindowMessageA('TOOLBAR_POPUPMENU') → 全局 0xBA48FC |
| 0x402A14 | AfxClassInit(0xB853C0)：注册运行时类 |
| 0x402A1F | 静态初始化：0x6F2924 初始化全局 0xBA4928（参数 0xA）并 atexit |
| 0x402A37 | 静态初始化：0x66FD20 取值后 0x4138C0 写入全局 0xBA5284（字符串）并 atexit |
| 0x402A53 | AfxClassInit(0xB853E4)：注册运行时类 |
| 0x402A5E | AfxClassInit(0xB85410)：注册运行时类 |
| 0x402A69 | RegisterWindowMessageA('commdlg_FindReplace') → 全局 0xBA52C4 |
| 0x402A7A | AfxClassInit(0xB85448)：注册运行时类 |
| 0x402A85 | AfxClassInit(0xB85464)：注册运行时类 |

> 二十四批合计 716 条人工语义；`documented` 255 → **1,148**，`derived` 降至 2,119。

### 16.24 批次 25：静态初始化（AFX_WM_* 消息组，30 条）

覆盖 `0x402A90`–`0x402C8D`：`CCriticalSection`/`CMFCToolBarImages` 全局、`AfxClassInit`，以及 **12 个 `AFX_WM_*` 窗口消息**（含 Tab 拖拽、属性变更、visual manager 切换）。

| addr | 人工语义（批次 25） |
|---|---|
| 0x402A90 | RegisterWindowMessageA('AFX_WM_PROPERTYCHANGED') → 全局 0xBA52E0 |
| 0x402AA1 | 静态初始化：0x66FD20 取值后 0x4138C0 写入全局 0xBA52E4 并 atexit |
| 0x402ABD | RegisterWindowMessageA('AFX_WM_CHANGE_CURRENT_FOLDER') → 全局 0xBA52EC |
| 0x402ACE | 静态构造 CCriticalSection 全局 0xBA52F8 + atexit |
| 0x402AE4 | 静态构造 CCriticalSection 全局 0xBA532C + atexit |
| 0x402AFA | 静态初始化：atexit 注册（handler 0xA579DA） |
| 0x402B06 | RegisterWindowMessageA('AFX_WM_CHANGEVISUALMANAGER') → 全局 0xBA5368 |
| 0x402B17 | RegisterWindowMessageA('AFX_WM_ONCHANGE_ACTIVE_TAB') → 全局 0xBA5374 |
| 0x402B28 | RegisterWindowMessageA('AFX_WM_ON_CHANGING_ACTIVE_TAB') → 全局 0xBA537C |
| 0x402B39 | RegisterWindowMessageA('AFX_WM_ON_GET_TAB_TOOLTIP') → 全局 0xBA5380 |
| 0x402B4A | RegisterWindowMessageA('AFX_WM_ON_MOVE_TAB') → 全局 0xBA5378 |
| 0x402B5B | RegisterWindowMessageA('AFX_WM_ON_RENAME_TAB') → 全局 0xBA5370 |
| 0x402B6C | 静态初始化：0x66FD20 取值后 0x4138C0 写入全局 0xBA5384 并 atexit |
| 0x402B88 | AfxClassInit(0xB8550C)：注册运行时类 |
| 0x402B93 | 静态构造 CMFCToolBarImages 全局 0xBA5400 + atexit |
| 0x402BAB | AfxClassInit(0xB85528)：注册运行时类 |
| 0x402BB6 | 静态初始化：atexit 注册（handler 0xA57A0D） |
| 0x402BC2 | RegisterWindowMessageA('AFX_WM_GETDRAGBOUNDS') → 全局 0xBA5528 |
| 0x402BD3 | RegisterWindowMessageA('AFX_WM_ON_CANCELTABMOVE') → 全局 0xBA5534 |
| 0x402BE4 | RegisterWindowMessageA('AFX_WM_ON_DRAGCOMPLETE') → 全局 0xBA552C |
| 0x402BF5 | RegisterWindowMessageA('AFX_WM_ON_HSCROLL') → 全局 0xBA5524 |
| 0x402C06 | RegisterWindowMessageA('AFX_WM_ON_MOVETABCOMPLETE') → 全局 0xBA5538 |
| 0x402C17 | RegisterWindowMessageA('AFX_WM_ON_TABGROUPMOUSEMOVE') → 全局 0xBA5530 |
| 0x402C28 | AfxClassInit(0xB85564)：注册运行时类 |
| 0x402C33 | 静态初始化：atexit 注册（handler 0xA57A37） |
| 0x402C3F | 静态构造 OLE_DATA 全局 0xBA555C（OLE 支持数据） |
| 0x402C49 | 静态初始化：0x6F6272 初始化全局 0xBA55AC 并 atexit |
| 0x402C5F | 静态构造 CCommandManager 全局 0xBA55D0 + atexit |
| 0x402C75 | 静态构造 CMFCToolBarImages 全局 0xBA5BE0 + atexit |
| 0x402C8D | 静态构造 CMFCToolBarImages 全局 0xBA5668 + atexit |

> 二十五批合计 746 条人工语义；`documented` 255 → **1,182**，`derived` 降至 2,089。

### 16.25 批次 26：静态初始化续（30 条）

覆盖 `0x402CA5`–`0x402E8E`：`CMFCToolBarImages`/`CCriticalSection`/`CSmartDockingInfo` 全局与 `AfxClassInit` 批量注册；消息含 `MSG_CHECKEMPTYMINIFRAME`、`AFX_WM_AFTER_TASKBAR_ACTIVATE`、`AFX_WM_POSTSETPREVIEWFRAME`、`AFX_WM_UPDATETOOLTIPS`。

| addr | 人工语义（批次 26） |
|---|---|
| 0x402CA5 | 静态构造 CMFCToolBarImages 全局 0xBA5780 + atexit |
| 0x402CBD | 静态构造 CMFCToolBarImages 全局 0xBA5898 + atexit |
| 0x402CD5 | 静态构造 CMFCToolBarImages 全局 0xBA59B0 + atexit |
| 0x402CED | 静态构造 CMFCToolBarImages 全局 0xBA5AC8 + atexit |
| 0x402D05 | 静态初始化：0x66FD20 取值后 0x4138C0 写入全局 0xBA5D04 并 atexit |
| 0x402D21 | 静态初始化：atexit 注册（handler 0xA57A9F） |
| 0x402D2D | 静态初始化：atexit 注册（handler 0xA57AC9） |
| 0x402D39 | RegisterWindowMessageA('MSG_CHECKEMPTYMINIFRAME') → 全局 0xBA5D10 |
| 0x402D4A | AfxClassInit(0xB855C8)：注册运行时类 |
| 0x402D55 | 静态初始化：0x66FD20 取值后 0x4138C0 写入全局 0xBA5D18 并 atexit |
| 0x402D71 | 静态构造 CSmartDockingInfo 全局 0xBA5D40 + atexit（智能停靠信息） |
| 0x402D87 | RegisterWindowMessageA('AFX_WM_AFTER_TASKBAR_ACTIVATE') → 全局 0xBA5D9C |
| 0x402D98 | AfxClassInit(0xB8560C)：注册运行时类 |
| 0x402DA3 | 静态初始化：atexit 注册（handler 0xA57B02） |
| 0x402DAF | 静态初始化：0x66FD20 取值后 0x4138C0 写入全局 0xBA5DBC 并 atexit |
| 0x402DCB | AfxClassInit(0xB8564C)：注册运行时类 |
| 0x402DD6 | 静态初始化：atexit 注册（handler 0xA57B3A） |
| 0x402DE2 | RegisterWindowMessageA('AFX_WM_POSTSETPREVIEWFRAME') → 全局 0xBA5DCC |
| 0x402DF3 | AfxClassInit(0xB8568C)：注册运行时类 |
| 0x402DFE | AfxClassInit(0xB856A8)：注册运行时类 |
| 0x402E09 | 静态构造 CCriticalSection 全局 0xBA5DE0 + atexit |
| 0x402E1F | RegisterWindowMessageA('AFX_WM_UPDATETOOLTIPS') → 全局 0xBA5E08 |
| 0x402E30 | AfxClassInit(0xB856F0)：注册运行时类 |
| 0x402E3B | AfxClassInit(0xB856D4)：注册运行时类 |
| 0x402E46 | AfxClassInit(0xB8570C)：注册运行时类 |
| 0x402E51 | 静态初始化：0x66FD20 取值后 0x4138C0 写入全局 0xBA5E1C 并 atexit |
| 0x402E6D | AfxClassInit(0xB85748)：注册运行时类 |
| 0x402E78 | AfxClassInit(0xB8572C)：注册运行时类 |
| 0x402E83 | AfxClassInit(0xB85764)：注册运行时类 |
| 0x402E8E | 静态初始化：atexit 注册（handler 0xA57B7C） |

> 二十六批合计 776 条人工语义；`documented` 255 → **1,217**，`derived` 降至 2,059。

### 16.26 批次 27：静态初始化续（30 条）

覆盖 `0x402E9A`–`0x403062`：`AfxClassInit` 批量注册、字符串全局写入，以及 **7 个新消息**（含 shell 命令、关闭按钮、Tab 分组移动、Ribbon 菜单/分类/高亮）与 `m_sizeDragSensitivity`（`SM_CXDRAG`/`SM_CYDRAG`）。

| addr | 人工语义（批次 27） |
|---|---|
| 0x402E9A | AfxClassInit(0xB857A4)：注册运行时类 |
| 0x402EA5 | 静态初始化：atexit 注册（handler 0xA57BA6） |
| 0x402EB1 | AfxClassInit(0xB85858)：注册运行时类 |
| 0x402EBC | AfxClassInit(0xB85890)：注册运行时类 |
| 0x402EC7 | RegisterWindowMessageA('AFX_WM_ON_AFTER_SHELL_COMMAND') → 全局 0xBA5E40 |
| 0x402ED8 | AfxClassInit(0xB858B4)：注册运行时类 |
| 0x402EE3 | 静态初始化：0x6F2924 初始化全局 0xBA5E54（参数 0xA）并 atexit |
| 0x402EFB | AfxClassInit(0xB858D0)：注册运行时类 |
| 0x402F06 | AfxClassInit(0xB858EC)：注册运行时类 |
| 0x402F11 | 静态初始化：0x66FD20 取值后 0x4138C0 写入全局 0xBA5E70 并 atexit |
| 0x402F2D | 静态初始化：atexit 注册（handler 0xA57BE8） |
| 0x402F39 | AfxClassInit(0xB85954)：注册运行时类 |
| 0x402F44 | AfxClassInit(0xB85970)：注册运行时类 |
| 0x402F4F | 静态初始化：atexit 注册（handler 0xA57BF3） |
| 0x402F5B | 静态初始化：atexit 注册（handler 0xA57BFD） |
| 0x402F67 | AfxClassInit(0xB859C4)：注册运行时类 |
| 0x402F72 | AfxClassInit(0xB859E4)：注册运行时类 |
| 0x402F7D | 静态初始化：0x66FD20 取值后 0x4138C0 写入全局 0xBA5E90 并 atexit |
| 0x402F99 | `m_sizeDragSensitivity` 静态构造：GetSystemMetrics(SM_CXDRAG=0x44 / SM_CYDRAG=0x45) 求拖拽灵敏度 |
| 0x402FB9 | RegisterWindowMessageA('AFX_WM_ON_PRESS_CLOSE_BUTTON') → 全局 0xBA5EB8 |
| 0x402FCA | AfxClassInit(0xB85A28)：注册运行时类 |
| 0x402FD5 | 静态初始化：0x66FD20 取值后 0x4138C0 写入全局 0xBA5EBC 并 atexit |
| 0x402FF1 | RegisterWindowMessageA('AFX_WM_ON_MOVETOTABGROUP') → 全局 0xBA5EC4 |
| 0x403002 | AfxClassInit(0xB85A44)：注册运行时类 |
| 0x40300D | 静态初始化：atexit 注册（handler 0xA57C43） |
| 0x403019 | AfxClassInit(0xB85A90)：注册运行时类 |
| 0x403024 | 静态初始化：0x66FD20 取值后 0x4138C0 写入全局 0xBA5ED4 并 atexit |
| 0x403040 | RegisterWindowMessageA('AFX_WM_ON_BEFORE_SHOW_RIBBON_ITEM_MENU') → 全局 0xBA5EE8 |
| 0x403051 | RegisterWindowMessageA('AFX_WM_ON_CHANGE_RIBBON_CATEGORY') → 全局 0xBA5EDC |
| 0x403062 | RegisterWindowMessageA('AFX_WM_ON_HIGHLIGHT_RIBBON_LIST_ITEM') → 全局 0xBA5EE4 |

> 二十七批合计 806 条人工语义；`documented` 255 → **1,252**，`derived` 降至 2,029。

### 16.27 批次 28：静态初始化续（TasksPane/XTP Report 类，34 条）

覆盖 `0x403073`–`0x403290`：新增消息 `AFX_WM_ON_RIBBON_CUSTOMIZE`、`AFX_WM_POSTRECALCLAYOUT`、`WINDOW_HELP`、`TOOLBAR__GETDOCUMENTCOLORS`；运行时类含 **CMFCTasksPane 全家**（ToolBar/Navigate/History/Menu）与 **XTP Report 记录项**（Item/Number/PercentNumber）。

| addr | 人工语义（批次 28） |
|---|---|
| 0x403073 | RegisterWindowMessageA('AFX_WM_ON_RIBBON_CUSTOMIZE') → 全局 0xBA5EE0 |
| 0x403084 | RegisterWindowMessageA('AFX_WM_POSTRECALCLAYOUT') → 全局 0xBA5ED8 |
| 0x403095 | 静态初始化：0x66FD20 取值后 0x4138C0 写入字符串全局 0xBA5EEC 并 atexit |
| 0x4030B1 | 静态初始化：0x66FD20 取值后 0x4138C0 写入字符串全局 0xBA5EF0 并 atexit |
| 0x4030CD | 静态初始化：0x6F2924 初始化全局 0xBA5F00（参数 0xA）并 atexit |
| 0x4030E5 | AfxClassInit('CDocItem')：注册运行时类 0xB85ACC |
| 0x4030F0 | RegisterWindowMessageA('WINDOW_HELP') → 全局 0xBA5F24 |
| 0x403101 | 静态初始化：atexit 注册（handler 0xA57CC0） |
| 0x40310D | AfxClassInit('CMouseManager')：注册运行时类 0xB85AEC |
| 0x403118 | AfxClassInit('CDockState')：注册运行时类 0xB85B08 |
| 0x403123 | 静态初始化：0x66FD20 取值后 0x4138C0 写入字符串全局 0xBA5F34 并 atexit |
| 0x40313F | AfxClassInit('CStringArray')：注册运行时类 0xB85B24 |
| 0x40314A | 静态初始化：atexit 注册（handler 0xA57CD8） |
| 0x403156 | 静态初始化：atexit 注册（handler 0xA57CE2） |
| 0x403162 | RegisterWindowMessageA('TOOLBAR__GETDOCUMENTCOLORS') → 全局 0xBA5F4C |
| 0x403173 | AfxClassInit('CMFCColorMenuButton')：注册运行时类 0xB85B40 |
| 0x40317E | 静态初始化：atexit 注册（handler 0xA57D0C） |
| 0x40318A | AfxClassInit('CMFCToolBarEditBoxButton')：注册运行时类 0xB85BB8 |
| 0x403195 | 静态构造 CCriticalSection 全局 0xBA5F5C + atexit |
| 0x4031AB | 静态初始化：atexit 注册（handler 0xA57D20） |
| 0x4031B7 | AfxClassInit('CMFCTasksPane')：注册运行时类 0xB85C0C |
| 0x4031C2 | AfxClassInit('CMFCTasksPaneToolBar')：注册运行时类 0xB85BF0 |
| 0x4031CD | AfxClassInit('CTasksPaneNavigateButton')：注册运行时类 0xB85C44 |
| 0x4031D8 | AfxClassInit('CTasksPaneMenuButton')：注册运行时类 0xB85C60 |
| 0x4031E3 | AfxClassInit('CTasksPaneHistoryButton')：注册运行时类 0xB85C28 |
| 0x4031EE | 静态初始化：0x66FD20 取值后 0x4138C0 写入字符串全局 0xBA5F88 并 atexit |
| 0x40320A | 静态构造全局对象 0xBA6318（0x7B8251 初始化，MFC/XTP 内部）并 atexit |
| 0x403220 | 静态初始化：atexit 注册（handler 0xA57D70） |
| 0x403230 | 静态初始化：atexit 注册（handler 0xA57D80） |
| 0x403240 | AfxClassInit('CXTPReportRecordItem')：注册运行时类 0xB85E80 |
| 0x403250 | AfxClassInit('CXTPReportRecordItemNumber')：注册运行时类 0xB85E9C |
| 0x403260 | AfxClassInit('CXTPReportRecordItemPercentNumber')：注册运行时类 0xB85EB8 |
| 0x403270 | 静态构造全局对象 0xBA6494（0x7D2200 初始化，XTP Report 相关）并 atexit |
| 0x403290 | 静态初始化：atexit 注册（handler 0xA57E10） |

> 二十八批合计 840 条人工语义；`documented` 255 → **1,296**，`derived` 降至 **1,995**（跌破 2,000）。

### 16.28 批次 29：静态初始化续（XTP CommandBar/Ribbon 类，30 条）

覆盖 `0x4032A0`–`0x4034C0`：**19 个 XTP 运行时类**（Report 记录项 / Control / Popup / Ribbon 全家）、剪贴板格式 `Alpha Bitmap Image` 与 `Xtreme ToolBar Image`、消息 `XTP_WM_UPDATE_MDI_CHILD_THEME`，以及两处以通知串名注册的消息 `XTPNotificationSinkMTOnEvent`（名称经全局指针间接传入，已核实指向同一字符串 0xA87610）。

| addr | 人工语义（批次 29） |
|---|---|
| 0x4032A0 | 静态初始化：atexit 注册（handler 0xA57E40） |
| 0x4032B0 | 静态初始化：atexit 注册（handler 0xA57E70） |
| 0x4032C0 | 静态初始化：atexit 注册（handler 0xA57EA0） |
| 0x4032D0 | 静态初始化：atexit 注册（handler 0xA57EE0） |
| 0x4032E0 | AfxClassInit('CXTPReportRecord')：注册运行时类 0xB85EF8 |
| 0x4032F0 | RegisterWindowMessageA('XTPNotificationSinkMTOnEvent')（名称经指针 0xB85F14 间接传入）→ 全局 0xBA6518 |
| 0x403310 | RegisterClipboardFormatA('Alpha Bitmap Image') → 全局字 0xBA6558 |
| 0x403330 | RegisterClipboardFormatA('Xtreme ToolBar Image') → 全局字 0xBA6554 |
| 0x403350 | AfxClassInit('CXTPReportRecordItemButton')：注册运行时类 |
| 0x403360 | AfxClassInit('CXTPReportRecordItemControl')：注册运行时类 |
| 0x403370 | AfxClassInit('CXTPReportRecordItemText')：注册运行时类 |
| 0x403380 | AfxClassInit('CXTPControl')：注册运行时类 |
| 0x403390 | AfxClassInit('CXTPControlPopup')：注册运行时类 |
| 0x4033A0 | AfxClassInit('CXTPPopupBar')：注册运行时类 |
| 0x4033B0 | AfxClassInit('CXTPPopupToolBar')：注册运行时类 |
| 0x4033C0 | AfxClassInit('CXTPRibbonGroup')：注册运行时类 |
| 0x4033D0 | AfxClassInit('CXTPRibbonGroupControlPopup')：注册运行时类 |
| 0x4033E0 | AfxClassInit('CXTPRibbonGroupOption')：注册运行时类 |
| 0x4033F0 | RegisterWindowMessageA('XTP_WM_UPDATE_MDI_CHILD_THEME') → 全局 0xBA6958 |
| 0x403410 | RegisterWindowMessageA('XTPNotificationSinkMTOnEvent')（经指针 0xB860EC）→ 全局 0xBA6964（第二个缓存槽） |
| 0x403430 | AfxClassInit('CXTPControlEdit')：注册运行时类 |
| 0x403440 | AfxClassInit('CControlButtonCustomize')：注册运行时类 |
| 0x403450 | AfxClassInit('CXTPToolBar')：注册运行时类 |
| 0x403460 | AfxClassInit('CXTPRibbonBar')：注册运行时类 |
| 0x403470 | AfxClassInit('CXTPRibbonBarControlQuickAccessPopup')：注册运行时类 |
| 0x403480 | AfxClassInit('CXTPCommandBar')：注册运行时类 |
| 0x403490 | AfxClassInit('CXTPRibbonTab')：注册运行时类 |
| 0x4034A0 | AfxClassInit('CXTPRibbonBackstageView')：注册运行时类 |
| 0x4034B0 | AfxClassInit('CXTPControlComboBox')：注册运行时类 |
| 0x4034C0 | AfxClassInit('CXTPRibbonControlTab')：注册运行时类 |

> 二十九批合计 870 条人工语义；`documented` 255 → **1,330**，`derived` 降至 1,965。

### 16.29 批次 30：`WM_HOOKMANAGER_SINKREMOVED` + HW 线程初始化副本 #1–27（30 条）

本批核心发现：`___std_parallel_algorithms_hw_threads@0_N` 是 MSVC STL **并行算法硬件线程数初始化**的 COMDAT 副本（每个翻译单元一份、指令完全相同）。完整反汇编证据（以 `0x4034F0` 为代表）：

```
push ebp; mov ebp,esp; push -1; push 0xA42AEA      ; SEH 帧
mov eax,[0xB85E44]; xor eax,ebp; push eax           ; 安全 cookie
push 0x84; call operator new                        ; 0x84 字节对象
push 0x411350; push 0x87C140; push 0x87B6F0; push 0xA9460C; push 0
mov ecx,eax; call 0x87A3A0                          ; 构造（PPL 线程池上下文）
mov [0xBA6B00],eax                                  ; 结果存全局；失败路径置 0
```

| 0x4034D0 | RegisterWindowMessageA('WM_HOOKMANAGER_SINKREMOVED') → 全局 0xBA6A78 |
| 0x004034F0 | MSVC STL 并行算法硬件线程初始化副本 #1/27（COMDAT 各 TU 一份，指令完全相同）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；分配失败置 0 |
| 0x00403580 | MSVC STL 并行算法硬件线程初始化副本 #2/27（COMDAT 各 TU 一份，指令完全相同）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；分配失败置 0 |
| 0x00403610 | MSVC STL 并行算法硬件线程初始化副本 #3/27（COMDAT 各 TU 一份，指令完全相同）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；分配失败置 0 |
| 0x004036A0 | MSVC STL 并行算法硬件线程初始化副本 #4/27（COMDAT 各 TU 一份，指令完全相同）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；分配失败置 0 |
| 0x00403730 | MSVC STL 并行算法硬件线程初始化副本 #5/27（COMDAT 各 TU 一份，指令完全相同）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；分配失败置 0 |
| 0x004037C0 | MSVC STL 并行算法硬件线程初始化副本 #6/27（COMDAT 各 TU 一份，指令完全相同）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；分配失败置 0 |
| 0x00403850 | MSVC STL 并行算法硬件线程初始化副本 #7/27（COMDAT 各 TU 一份，指令完全相同）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；分配失败置 0 |
| 0x004038E0 | MSVC STL 并行算法硬件线程初始化副本 #8/27（COMDAT 各 TU 一份，指令完全相同）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；分配失败置 0 |
| 0x00403970 | MSVC STL 并行算法硬件线程初始化副本 #9/27（COMDAT 各 TU 一份，指令完全相同）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；分配失败置 0 |
| 0x00403A00 | MSVC STL 并行算法硬件线程初始化副本 #10/27（COMDAT 各 TU 一份，指令完全相同）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；分配失败置 0 |
| 0x00403A90 | MSVC STL 并行算法硬件线程初始化副本 #11/27（COMDAT 各 TU 一份，指令完全相同）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；分配失败置 0 |
| 0x00403B20 | MSVC STL 并行算法硬件线程初始化副本 #12/27（COMDAT 各 TU 一份，指令完全相同）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；分配失败置 0 |
| 0x00403BB0 | MSVC STL 并行算法硬件线程初始化副本 #13/27（COMDAT 各 TU 一份，指令完全相同）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；分配失败置 0 |
| 0x00403C40 | MSVC STL 并行算法硬件线程初始化副本 #14/27（COMDAT 各 TU 一份，指令完全相同）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；分配失败置 0 |
| 0x00403CD0 | MSVC STL 并行算法硬件线程初始化副本 #15/27（COMDAT 各 TU 一份，指令完全相同）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；分配失败置 0 |
| 0x00403D60 | MSVC STL 并行算法硬件线程初始化副本 #16/27（COMDAT 各 TU 一份，指令完全相同）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；分配失败置 0 |
| 0x00403DF0 | MSVC STL 并行算法硬件线程初始化副本 #17/27（COMDAT 各 TU 一份，指令完全相同）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；分配失败置 0 |
| 0x00403E80 | MSVC STL 并行算法硬件线程初始化副本 #18/27（COMDAT 各 TU 一份，指令完全相同）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；分配失败置 0 |
| 0x00403F10 | MSVC STL 并行算法硬件线程初始化副本 #19/27（COMDAT 各 TU 一份，指令完全相同）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；分配失败置 0 |
| 0x00403FA0 | MSVC STL 并行算法硬件线程初始化副本 #20/27（COMDAT 各 TU 一份，指令完全相同）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；分配失败置 0 |
| 0x00404030 | MSVC STL 并行算法硬件线程初始化副本 #21/27（COMDAT 各 TU 一份，指令完全相同）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；分配失败置 0 |
| 0x004040C0 | MSVC STL 并行算法硬件线程初始化副本 #22/27（COMDAT 各 TU 一份，指令完全相同）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；分配失败置 0 |
| 0x00404460 | MSVC STL 并行算法硬件线程初始化副本 #23/27（COMDAT 各 TU 一份，指令完全相同）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；分配失败置 0 |
| 0x004044F0 | MSVC STL 并行算法硬件线程初始化副本 #24/27（COMDAT 各 TU 一份，指令完全相同）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；分配失败置 0 |
| 0x00404580 | MSVC STL 并行算法硬件线程初始化副本 #25/27（COMDAT 各 TU 一份，指令完全相同）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；分配失败置 0 |
| 0x00404610 | MSVC STL 并行算法硬件线程初始化副本 #26/27（COMDAT 各 TU 一份，指令完全相同）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；分配失败置 0 |
| 0x004046A0 | MSVC STL 并行算法硬件线程初始化副本 #27/27（COMDAT 各 TU 一份，指令完全相同）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；分配失败置 0 |
| 0x404150 | AfxClassInit('CXTPMenuBar')：注册运行时类 0xB8626C |
| 0x404160 | 静态初始化聚合块（0x404160–0x40445F，functions.txt 边界陈旧把多个 stub 并成一条）：含 atexit 注册 0xA58060、XTP 类注册（CXTPReportRecordItemVariant/Icon/Preview、CXTPControlButton 等）、_mbstowcs_s 转换、TlsAlloc、RegisterWindowMessageA、经 vtable+0xC 虚调用取值(+0x10)存 0xBA6D88、以及 0x8C1A70/0x920220 初始化结果存 0xBA6D90/0xBA6E5C |

### 16.30 批次 31：HW 线程初始化副本 #28–57（30 条）

与 §16.29 同族（`0x404730`–`0x405780`，`0x90` 字节等长副本），每个地址的语义已逐条写入 `findings.hand_semantics_batch31`：

| 0x00404730 | MSVC STL 并行算法硬件线程初始化副本 #28/57（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x004047C0 | MSVC STL 并行算法硬件线程初始化副本 #29/57（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00404850 | MSVC STL 并行算法硬件线程初始化副本 #30/57（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x004048E0 | MSVC STL 并行算法硬件线程初始化副本 #31/57（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00404970 | MSVC STL 并行算法硬件线程初始化副本 #32/57（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00404A00 | MSVC STL 并行算法硬件线程初始化副本 #33/57（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00404A90 | MSVC STL 并行算法硬件线程初始化副本 #34/57（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00404B20 | MSVC STL 并行算法硬件线程初始化副本 #35/57（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00404BB0 | MSVC STL 并行算法硬件线程初始化副本 #36/57（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00404C40 | MSVC STL 并行算法硬件线程初始化副本 #37/57（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00404CD0 | MSVC STL 并行算法硬件线程初始化副本 #38/57（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00404D60 | MSVC STL 并行算法硬件线程初始化副本 #39/57（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00404DF0 | MSVC STL 并行算法硬件线程初始化副本 #40/57（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00404E80 | MSVC STL 并行算法硬件线程初始化副本 #41/57（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00404F10 | MSVC STL 并行算法硬件线程初始化副本 #42/57（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00404FA0 | MSVC STL 并行算法硬件线程初始化副本 #43/57（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00405030 | MSVC STL 并行算法硬件线程初始化副本 #44/57（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x004050C0 | MSVC STL 并行算法硬件线程初始化副本 #45/57（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00405150 | MSVC STL 并行算法硬件线程初始化副本 #46/57（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x004051E0 | MSVC STL 并行算法硬件线程初始化副本 #47/57（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00405270 | MSVC STL 并行算法硬件线程初始化副本 #48/57（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00405300 | MSVC STL 并行算法硬件线程初始化副本 #49/57（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00405390 | MSVC STL 并行算法硬件线程初始化副本 #50/57（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00405420 | MSVC STL 并行算法硬件线程初始化副本 #51/57（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x004054B0 | MSVC STL 并行算法硬件线程初始化副本 #52/57（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00405540 | MSVC STL 并行算法硬件线程初始化副本 #53/57（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x004055D0 | MSVC STL 并行算法硬件线程初始化副本 #54/57（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00405660 | MSVC STL 并行算法硬件线程初始化副本 #55/57（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x004056F0 | MSVC STL 并行算法硬件线程初始化副本 #56/57（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00405780 | MSVC STL 并行算法硬件线程初始化副本 #57/57（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |

> 三十一批合计 930 条人工语义；`documented` 255 → **1,396**，`derived` 降至 **1,905**。

### 16.31 批次 32：HW 线程初始化副本 #58–#86 + XTP 类聚合块（30 条）

`0x406590`（0xEA0 字节）为边界陈旧聚合块，内部依次注册 3 个运行时类（`CXTPControlComboBoxGalleryPopupBar` / `CXTPControlProgress` / `CXTPDialogBar`），并以 push 立即数逐一核对；其 "@m{"/"0/|" 等字面量是代码字节误读，非真实字符串。

| 0x00405810 | MSVC STL 并行算法硬件线程初始化副本 #58（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x004058A0 | MSVC STL 并行算法硬件线程初始化副本 #59（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00405930 | MSVC STL 并行算法硬件线程初始化副本 #60（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x004059C0 | MSVC STL 并行算法硬件线程初始化副本 #61（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00405A50 | MSVC STL 并行算法硬件线程初始化副本 #62（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00405AE0 | MSVC STL 并行算法硬件线程初始化副本 #63（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00405B70 | MSVC STL 并行算法硬件线程初始化副本 #64（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00405C00 | MSVC STL 并行算法硬件线程初始化副本 #65（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00405C90 | MSVC STL 并行算法硬件线程初始化副本 #66（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00405D20 | MSVC STL 并行算法硬件线程初始化副本 #67（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00405DB0 | MSVC STL 并行算法硬件线程初始化副本 #68（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00405E40 | MSVC STL 并行算法硬件线程初始化副本 #69（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00405ED0 | MSVC STL 并行算法硬件线程初始化副本 #70（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00405F60 | MSVC STL 并行算法硬件线程初始化副本 #71（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00405FF0 | MSVC STL 并行算法硬件线程初始化副本 #72（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00406080 | MSVC STL 并行算法硬件线程初始化副本 #73（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00406110 | MSVC STL 并行算法硬件线程初始化副本 #74（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x004061A0 | MSVC STL 并行算法硬件线程初始化副本 #75（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00406230 | MSVC STL 并行算法硬件线程初始化副本 #76（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x004062C0 | MSVC STL 并行算法硬件线程初始化副本 #77（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00406350 | MSVC STL 并行算法硬件线程初始化副本 #78（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x004063E0 | MSVC STL 并行算法硬件线程初始化副本 #79（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00406470 | MSVC STL 并行算法硬件线程初始化副本 #80（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00406500 | MSVC STL 并行算法硬件线程初始化副本 #81（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x406590 | 静态初始化聚合块（0x406590–0x40742F，functions.txt 边界陈旧合并多条 stub）：内部依次 AfxClassInit('CXTPControlComboBoxGalleryPopupBar' 0xB8BB14)、AfxClassInit('CXTPControlProgress' 0xB8BB58)、AfxClassInit('CXTPDialogBar' 0xB8BB74)以及若干 atexit 注册；字面量 "@m{"/"0/|" 等系代码字节被误读，非真实字符串 |
| 0x00407430 | MSVC STL 并行算法硬件线程初始化副本 #82（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x004074C0 | MSVC STL 并行算法硬件线程初始化副本 #83（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00407550 | MSVC STL 并行算法硬件线程初始化副本 #84（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x004075E0 | MSVC STL 并行算法硬件线程初始化副本 #85（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00407670 | MSVC STL 并行算法硬件线程初始化副本 #86（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |

### 16.32 批次 33：HW 副本 #87–#96（末批）+ CRT/AFX 初始化 + 字符串对象族（30 条）

**HW 线程初始化族至此全部文档化**：台账中 `parallel` 相关 208 个函数、剩余 `derived` = 0（见验证输出）。本批同时完成 `0x407CA0`–`0x407D90`（CRT 流/SList/AFX 应用状态初始化）与 `0x40C220`–`0x412B00` （SSO 字符串对象构造/析构/追加族）的逐函数语义。

| 0x00407700 | MSVC STL 并行算法硬件线程初始化副本 #87（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00407790 | MSVC STL 并行算法硬件线程初始化副本 #88（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00407820 | MSVC STL 并行算法硬件线程初始化副本 #89（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x004078B0 | MSVC STL 并行算法硬件线程初始化副本 #90（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00407940 | MSVC STL 并行算法硬件线程初始化副本 #91（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x004079D0 | MSVC STL 并行算法硬件线程初始化副本 #92（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00407A60 | MSVC STL 并行算法硬件线程初始化副本 #93（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00407AF0 | MSVC STL 并行算法硬件线程初始化副本 #94（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00407B80 | MSVC STL 并行算法硬件线程初始化副本 #95（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x00407C10 | MSVC STL 并行算法硬件线程初始化副本 #96（COMDAT）：SEH+安全 cookie 下 operator new(0x84) → 0x87A3A0 构造（参数 0、0xA9460C、0x87B6F0、0x87C140、0x411350）→ 结果存全局 0xBA6B00；失败置 0 |
| 0x407CA0 | 初始化全局 0xBA807C：压入 7 参数（含 0x3F800000=1.0f 两次，即单位 2x2 变换）调用 0x9A4880（图形/变换上下文初始化） |
| 0x407CE0 | 静态初始化：atexit 注册（handler 0xA581E0） |
| 0x407CEC | 静态初始化：atexit 注册（handler 0xA58236） |
| 0x407CF8 | 静态初始化：atexit 注册（handler 0xA58240） |
| 0x407D04 | 全局对象 tidy：_tidy_global(0xBA80F8) 后 atexit 注册 |
| 0x407D1A | 静态初始化：atexit 注册（handler 0xA58254） |
| 0x407D26 | 全局对象 tidy：_tidy_global(0xBA8220) 后 atexit 注册 |
| 0x407D3C | 静态初始化：atexit 注册（handler 0xA58268） |
| 0x407D48 | CRT 流初始化：___acrt_iob_func(2) 取 stderr |
| 0x407D56 | CRT 初始化：调 0xA151BF 取值存全局 0xBA8B68 |
| 0x407D61 | InitializeSListHead(0xBA8B70)：初始化无锁单向链表头 |
| 0x407D6D | `afxInitAppState`：AfxGetModuleState 后 [+0x14]=0（禁用模块状态标志），__setmbcp(-3) 设 ANSI 代码页，atexit 注册 |
| 0x407D90 | 结构清零构造：把 this+0..+0x3C 的 16 个字段连续置 0 |
| 0x40C220 | 对象构造（SEH+cookie）：内嵌两个 SSO 字符串槽（+0 与 +0x2C，cap=0xF），计数/指针字段 +0x18..+0x54 清零，0x4134E0 以空串初始化 |
| 0x40C300 | 析构/清理：0x40C980 子清理后 free [+0x24]，释放 +0x40 缓冲（按 32 字节对齐 & 0xFFFFFFE0 与 0x1000 阈值走 CRT 特判），复位 SSO |
| 0x40C800 | 缓存槽释放：free [+0x24] 并把 +0x24..+0x3C 复位（长度回 0x10）；其后 0x40C850 起为独立函数（追加/重分配，调 0x40C6A0 与 strstr），functions.txt 边界陈旧并入本条 |
| 0x40C9D0 | 对象构造（SEH+cookie）：内嵌 SSO 槽 +0x14 与 +0x2C（cap=0xF），+0..+0x10 清零，0x4134E0 初始化，收尾对 cap>=0x10 的槽写终止符 |
| 0x40CAA0 | 字符串处理：0x4132E0 字符集转换 + strstr_no_sse 定位子串，含 0x407E10（64 位除法）换算，失败经 0x4134E0 处理 |
| 0x40CD80 | 组合构造/拷贝：0x407D90 清零 + 0x40C220 建壳后 XmmCopyUnaligned_0 复制字段，0x4134E0 赋串（SEH+cookie） |
| 0x412B00 | 释放包装：j___free_base 后经 0x7B6DF6（CRT free 助手） |

> 三十三批合计 990 条人工语义；`documented` 255 → **1,464**，`derived` 降至 **1,845**。

### 16.33 批次 34：JSON 解析主循环 + MSVC STL ctype/locale（30 条）

本批进入 `0x412B60`–`0x41D8A0` 的库工具区，三条重量级函数：

- `0x4199F0`（**0x1400 字节**）：nlohmann JSON 解析主循环——对象/数组声明的逗号/冒号/括号全部错误分支（`Missing '}' or object member name` 等 5 条错误串）逐一定位；
- `0x41ADF0` / `0x41AF70`：`\u` 代理对与转义序列解码（surrogate pair / four hexadecimal digits 错误）；
- `0x41CFC0`：`std::locale` 构造（`_Locinfo_ctor` + 锁，失败抛 `bad locale name`）。

| addr | 人工语义（批次 34） |
|---|---|
| 0x412B60 | 恒真判定：mov al,1; ret 4（丢弃 1 个参数，固定返回真） |
| 0x412B70 | 成员字节 getter：返回 [ecx+0x4D]（ret 4 丢弃 1 参数） |
| 0x412B80 | 删除器：test byte [ebp+8],1 判低位标志后经 0x7B6DF6 释放 |
| 0x412BB0 | 删除器：固定返回 al=1，ret 8（2 参数，含 free 助手） |
| 0x413D10 | 缓冲释放：参数越界走 __invalid_parameter_noinfo_noreturn，否则经 0x7B6DF6 释放 |
| 0x415AC0 | IPC 对象析构：0x415B00 子清理后经 0x7B6DF6 释放自身 |
| 0x416640 | IPC 通道对象删除器：0x416670 析构后 free |
| 0x416670 | IPC 通道对象析构（SEH）：CloseHandle 关句柄 + DeleteCriticalSection 删临界区 + 0x415B00 释放、0x4167A0 收尾；信号名缓冲以 "@fA" 标识 |
| 0x417740 | 字符串赋值+字符集转换：0x4132E0 转换后 0x4134E0 写入（SEH+cookie） |
| 0x4199F0 | nlohmann JSON 解析主循环（0x1400 字节）：0x418F50 换行推进，抛错串为 "Missing '}' or object member name"、"Missing ',' or '}' in object declaration"、"Missing ':' after object member name"、"Missing ',' or ']' in array declaration"、"' is not a number." |
| 0x41ADF0 | JSON \u 代理对解析：错误串 "additional six characters expected to parse unicode surrogate pair." / "expecting another \u token to begin the second half of a unicode surrogate pair" |
| 0x41AF70 | JSON \u 转义解码：错误串 "Bad unicode escape sequence in string: four hexadecimal digits expected." / "... hexadecimal digit expected." |
| 0x41C5C0 | 取缓冲指针并判空：eax=[ecx+0x1C]，cmp [eax],0 分支 |
| 0x41CAB0 | 删除器：test byte [ebp+8],1 后经 0x7B6DF6 释放 |
| 0x41CAD0 | std::iostream_category::message：vtable 0xAE6E24，经 _Syserror_map 取系统错误串（默认 "iostream stream error"，类别名 "iostream"） |
| 0x41CB60 | 错误类别 getter：读 [ecx+4] |
| 0x41CB90 | `?default_error_condition@error_category@std@@`：默认错误条件构造（返回入参 int 直接包装） |
| 0x41CBB0 | 虚表分派 getter：读 [ecx] 后转调虚方法 |
| 0x41CC50 | std::exception 析构：vtable 0xAC08E4 + ___std_exception_destroy 释放消息 |
| 0x41CE20 | std::ctype<char> 表初始化/清理：__Tolower 填小写表后释放临时缓冲 |
| 0x41CED0 | std::ctype 表填充：__Tolower + __Toupper 同时建小写/大写映射 |
| 0x41CF40 | std::ctype 大写表：__Toupper 填充 +8 偏移表 |
| 0x41CF60 | std::ctype<char>::is 判定：strstr_no_sse 在字符类别表中查找 |
| 0x41CF80 | `?do_widen@?$ctype@D@std@@`：char→char widen 直接返回入参字节 |
| 0x41CF90 | std::ctype<char>::is 变体：strstr_no_sse 查类别表 |
| 0x41CFB0 | `?do_narrow@?$ctype@D@std@@`：char→char narrow 直接返回入参字节 |
| 0x41CFC0 | std::locale 构造：_Lockit 加锁 + _Locinfo_ctor 建面，失败抛 "bad locale name" |
| 0x41D170 | std::runtime_error 拷贝构造：___std_exception_copy + ___std_exception_destroy 管理消息 |
| 0x41D3B0 | 删除器：test byte [ebp+8],1 后经 0x7B6DF6 释放 |
| 0x41D8A0 | JSON 字符串值缓冲分配：_malloc 分配 + strstr_no_sse 定位，失败抛 "Failed to allocate string value buffer" |

> 三十四批合计 1,020 条人工语义；`documented` 255 → **1,494**，`derived` 降至 **1,815**。

### 16.34 批次 35：nlohmann JSON 类型转换/dump + 浮点格式化族（30 条）

本批为 `0x41DD20`–`0x4233F0` 的 JSON 类型系统与数值格式化：

- **类型转换错误串逐条定位**：`0x41DFB0`（`Value is not convertible to Int.` / `LargestInt out of Int range` / `LargestUInt out of Int range` / `double out of Int range`）、`0x41E0B0`（UInt 同族四条，含 `__crt_strtox::minimum_signed_value` 边界）、`0x41E2B0`（UInt64 三条）、`0x41E430`（bool：`movsx eax,[ecx+8]` 读判定字节）、`0x41DEA0`（string：`false`/`true` 识别）；
- **dump 路径**：`0x4204A0` 数值以 `%#.16g` 经 `0x413C70`(vsprintf) 输出、布尔字面量 `false`/`true`；`0x4210C0`（**0x9E0 字节**）dump 主循环，null 字面量与 `" : "` 键值分隔，递归 `0x421C50`/`0x421DA0`；
- **浮点转字符串**：`0x422F00` 用 `_frexp` 拆分指数/尾数，`0x423910`/`0x423820` 生成数字串后 `0x413C70` 格式化；`0x4232F0`/`0x423370`/`0x4233F0` 为同族变体（`0x423D30` 取指数 + `0x413C70`）；
- **stub 族**：`0x422A70`(ret 4)、`0x422A80`(`UserMathErrorFunction` 返回 0)、`0x422A90`(返回 this)、`0x422CF0`/`0x422D10`(恒 -1)、`0x422D00`(恒 0)。

| addr | 人工语义（批次 35） |
|---|---|
| 0x41DD20 | JSON 容器迭代推进：按索引/键自递归 0x41DD20 前进，元素存取经 0x41F140 |
| 0x41DEA0 | JSON 布尔/字符串互转：识别 "false"/"true"，类型不符抛 "Type is not convertible to string" |
| 0x41DFB0 | `get<int>`：类型不符抛 "Value is not convertible to Int."；越界抛 "LargestInt out of Int range" / "LargestUInt out of Int range" / "double out of Int range" |
| 0x41E0B0 | `get<unsigned>`：抛 "Value is not convertible to UInt." / "LargestInt out of UInt range" / "LargestUInt out of UInt range" / "double out of UInt range"（含 __crt_strtox 边界） |
| 0x41E2B0 | `get<uint64>`：抛 "Value is not convertible to UInt64." / "LargestInt out of UInt64 range" / "double out of UInt64 range" |
| 0x41E430 | `get<bool>`：movsx eax,[ecx+8] 读判定字节；类型不符抛 "Value is not convertible to bool." |
| 0x41E6E0 | JSON 值拷贝构造包装：转调 0x41F0C0 |
| 0x41E940 | JSON 值类型转换分派：0x41E430 判型 → 0x41E550 建目标值 → 0x41DC50 入域 |
| 0x41E970 | JSON 取/插 "body" 键：0x41D990 释放旧值、0x41F0C0 取值、0x41F480 插入、0x41DB90 出域 |
| 0x41FFC0 | std::map 插入/扩容：键值存取 0x41F730/0x41F6D0、节点释放 0x41FF80；超长出 "map/set<T> too long" |
| 0x4202E0 | JSON 节点包装：0x420310 构造后 free 自身 |
| 0x4204A0 | JSON 数值 dump：以 "%#.16g" 经 0x413C70（vsprintf）输出，布尔字面量 "false"/"true"（SEH+cookie） |
| 0x420B80 | 删除器：test byte [ebp+8],1 后经 0x7B6DF6 释放 |
| 0x420BB0 | JSON 值字符串化：null 分支 + 0x413070 追加 + 0x4134E0 赋值（长 0x4B0） |
| 0x4210C0 | JSON dump 主循环：null 字面量与 " : " 键值分隔，0x421C50/0x421DA0 递归子节点（长 0x9E0） |
| 0x422A70 | 空实现 stub（ret 4，丢弃 1 参数） |
| 0x422A80 | `UserMathErrorFunction`：CRT 数学错误钩子，xor eax,eax 直接返回 0 |
| 0x422A90 | 返回 this 的 stub（mov eax,ecx; ret 0xC 丢弃 3 参数） |
| 0x422B00 | 数值转换辅助：0x4236F0 取值 + strstr_no_sse 校验 |
| 0x422BE0 | 缓冲取值转换：0x41C5C0 取指针 + strstr_no_sse 校验 |
| 0x422CC0 | 虚表读取：读 [esi] 后转虚方法 |
| 0x422CF0 | 恒返回 -1 的 stub（or eax,0xFFFFFFFF; ret） |
| 0x422D00 | 恒返回 0 的 stub（xor eax,eax; xor edx,edx; ret） |
| 0x422D10 | 恒返回 -1 的 stub（ret 4） |
| 0x422DC0 | 解析上下文析构：0x4227A0 子清理后 free |
| 0x422E70 | 对象析构（SEH，"p.B" 标识）：经 0x7B6DF6 释放 |
| 0x422F00 | 浮点转字符串主路径：_frexp 拆分指数/尾数，0x423910/0x423820 生成数字串，0x413C70 格式化（SEH+cookie） |
| 0x4232F0 | 浮点格式化变体：0x423D30 取指数 + 0x413C70 输出 |
| 0x423370 | 浮点格式化变体（同族）：0x423D30 + 0x413C70 |
| 0x4233F0 | 浮点格式化变体（同族）：0x423D30 + 0x413C70 |

> 三十五批合计 1,050 条人工语义；`documented` 255 → **1,527**，`derived` 降至 **1,782**。

### 16.35 批次 36：`std::numpunct`/locale facet + XML 节点树族（31 条）

本批 `0x423470`–`0x427410`，两条主线：

- **本地化 facet**：`0x424EB0` 为 `std::numpunct<char>::_Init`（`localeconv`/`_Getcvt` 取本地化值，`_calloc` 复制 grouping（+8）、小数点/千位分隔（+0xC/+0xD）、字面量 `false`（0xAE70F4）/`true`（0xAE70FC）写入 falsename/truename）；`0x424BA0` 为 `std::locale::_Getcat`（`_Lockit` 全局锁 + 全局 facet 表 0xBA96EC/0xBA8CA8，未命中则 `new(0x18)` + `0x41CFC0` 构造）；`0x423740`/`0x423780`/`0x4237C0` 为grouping/falsename/decimal_point 的 std::string getter，`0x423800`/`0x423810` 为 byte getter；
- **XML 节点树**：字面量 `"<"`（0xAE7248）、`"-->"`（0xAE7250）、`"]]>"`（0xAE724C）逐一核实；`0x426DE0`（vtable 0xAE75D8）沿 `[+0x34]` 链逐节点虚析构的文档树删除器；`0x427410` 为深度优先遍历驱动器（`[vtable+4]` 进入 → 兄弟链 `[+0x24]` 回调 `[vtable+0x38]` → `[vtable+0xC]` 退出）；`0x426750`/`0x426C30` 为节点构造/追加（父 `[+0x13C]` 分配上下文 + vtable 0xAE76B0 + `0x425600` 拷值）。

| addr | 人工语义（批次 36） |
|---|---|
| 0x423470 | std::num_put<double> do_put（0x280 字节聚合，含 0x4234F0/0x4238xx 子路径）：0x423D30 取指数、0x413C70 拷贝、0x423910 输出并返回输出迭代器；0x4234F0 分支处理千位分组（0x424BA0 取 numpunct facet） |
| 0x423710 | 删除析构：vtable 0xAC0908，test byte [ebp+8],1 后经 0x7B6DF6 释放（8 字节对象） |
| 0x423740 | numpunct::grouping getter：复制 [ecx+0x14]（strlen+0x4134E0 赋值）返回 std::string |
| 0x423780 | numpunct::falsename getter：复制 [ecx+0x10] 返回 std::string |
| 0x4237C0 | numpunct::decimal_point getter：复制 [ecx+8] 返回 std::string |
| 0x423800 | numpunct::thousands_sep getter：返回字节 [ecx+0xD] |
| 0x423810 | numpunct::decimal_point getter（char 版）：返回字节 [ecx+0xC] |
| 0x4244B0 | numpunct facet 删除析构：vtable 0xAC863C，free [+8]/[+0x10]/[+0x14]（grouping/falsename/truename），再设 vtable 0xAC0908 后按标志释放 |
| 0x424BA0 | std::locale::_Getcat（0x2F0 字节，SEH）：_Lockit 全局锁下查全局 facet 表 0xBA96EC/0xBA8CA8，未命中则 operator new(0x18) + 0x41CFC0 构造 numpunct facet 存入全局；vtable 0xAC863C |
| 0x424E90 | numpunct 虚分派包装：取 [ecx] 后直接转调 vtable+0x24 槽（put 入口） |
| 0x424EB0 | numpunct facet 初始化 _Init（0x422 字节）：localeconv/_Getcvt 取本地化值，_calloc 复制 grouping（+8）、小数点/千位分隔（+0xC/+0xD）、falsename（+0x10，字面量 \"false\"）、truename（+0x14，字面量 \"true\"） |
| 0x425410 | 删除析构包装：0x425440 子析构后经 0x7B6DF6 释放 |
| 0x4254A0 | std::ios_base 删除析构：_Ios_base_dtor 清理后按标志释放自身 |
| 0x425500 | std::ios_base 删除析构（同族变体）：_Ios_base_dtor 清理后按标志释放 |
| 0x425E10 | 删除析构包装：0x425E40 子析构后经 0x7B6DF6 释放 |
| 0x426490 | XML 节点取值/名称分派：带缓冲模式走 0x425670(值)——若名字空再取名称并跳过 '<' 前缀（错误码 0xA/0xB 经 0x427C50） |
| 0x426520 | XML 节点构造辅助：父节点 [+0xF0] 虚方法取分配上下文后 0x428EC0 分配节点（vtable 0xAE76B0），拷贝值（0x425600）与父标志位 [+0x30] |
| 0x426590 | XML 节点名/值比较：双方虚调用取值后 _strncmp（0x7FFFFFFF 上限）比对，相同返回 1 |
| 0x426680 | XML 节点删除析构：vtable 0xAE76B0，0x425E40 基类析构后按标志释放（0x30 字节对象） |
| 0x4266B0 | XML 注释节点设置值：定位 \"-->\" 字面量（0xAE7250），更新解析状态 0xC、释放旧缓冲（标志 0x200 经 free 助手），0x425600 赋新值 |
| 0x426750 | XML 节点构造/追加：父节点 [+0x13C] 虚方法取分配上下文，建新节点（vtable 0xAE76B0，字段 +4/+8/+0xC..+0x28 清零）后 0x425600 拷值 |
| 0x426800 | XML 节点名比较变体：双方虚调用取值后 _strncmp 比对 |
| 0x4268F0 | 删除析构包装：0x425E40 子析构后经 0x7B6DF6 释放 |
| 0x426A70 | XML 节点取值比较变体：双方虚调用取值后 _strncmp 比对 |
| 0x426B60 | 删除析构包装：0x425E40 子析构后经 0x7B6DF6 释放 |
| 0x426B90 | XML PCDATA/注释节点设置值（0xA0）：定位字面量（同族 0x4266B0），更新状态与缓冲后 0x425600 赋值 |
| 0x426C30 | XML 节点构造/追加变体（同族 0x426750）：父 [+0x13C] 分配上下文建节点、清零字段、0x425600 拷值 |
| 0x426CE0 | XML 节点名比较变体：双方虚调用取值后 _strncmp 比对 |
| 0x426D50 | thunk：交换 ecx 与参数后跳转 [vtable+0x14] 虚方法 |
| 0x426DE0 | XML 文档树删除析构（SEH，vtable 0xAE75D8）：沿 [+0x34] 链逐节点释放（每节点虚析构 + 父链回调 [vtable+0xC]），0x425E40 基类析构后按标志释放（0x38 字节） |
| 0x427410 | XML 节点树遍历：先虚调用 [vtable+4] 进入节点，沿 [ebx+0x18] 起的兄弟链 [+0x24] 逐个回调 [vtable+0x38]，最后虚调用 [vtable+0xC] 退出节点（深度优先遍历驱动器） |

> 三十六批合计 1,081 条人工语义；`documented` 255 → **1,557**，`derived` 降至 **1,752**。

### 16.36 批次 37：XML 输出器（转义/缩进/各节点格式串）+ 内存池块族（30 条）

本批 `0x427660`–`0x42C0D8` 完成 pugixml 风格 XML 序列化输出器的逐函数语义，关键证据：

- **实体转义表（0xAD9708，步长 12）逐项核实**：`"`→`quot`、`&`→`amp`、`'`→`apos`、`<`→`lt`、`>`→`gt`，输出格式串 `&%s;`（0xAE74A8）与连续段 `%.*s`（0xAE74A0）；
- **节点格式串**：`</%s>`（0x428120）、`<?%s?>`（0x4281C0）、`<![CDATA[%s]]>`（0x428400）、`<!--%s-->`（0x428480）、`<!%s>`（0x428540）、缩进 4 空格（0xAE7498）、`>`（0xAE7258）；
- **UTF-8 BOM**：`0x428230` 写 0xAE74F4 处的 `EF BB BF` 三字节；
- **文件加载**：`0x4278B0` fseek/ftell 探测大小（空文件状态 0xF、I/O 错误 5），malloc+**fread 一次读入**；
- **更正说明**：dossier 报出的 `"inflate 1.01 ... Gilles Vollant"` 与 `"class:quot"` 字面量为数据表字节误读，逐指令核对 `0x428000` 区域无任何指向该串的引用，已排除；
- **内存池块族**：`0x428630` 自由链 push（`[p]=[+0x38]`）、`0x4289C0`/`0x428660`/`0x428770` 为 0xFF8/0xFF0/0xFD8 字节块池排空函数（`0x428650`/`0x428760` 等为其前部 5 字节 thunk，边界陈旧合并入账）。

| addr | 人工语义（批次 37） |
|---|---|
| 0x427660 | 删除析构：0x427690 子析构后按标志释放（0x188 字节对象） |
| 0x4278B0 | XML 文件加载：fseek(END)/ftell 取大小（_fgetc 探测）；空文件→状态 0xF、I/O 错误→5；malloc(size+1)+fread 一次读入并 NUL 终止，0x427CE0 解析 |
| 0x427A20 | XML 从内存加载（SEH）：状态复位并释放旧缓冲（标志 0x200），0x427DA0 构造临时 buffer，虚调用 [vtable+0x38] load_buffer，返回状态码 |
| 0x428000 | 缩进输出：循环写 4 空格（0xAE7498）×depth；内嵌 0x428030 文本转义子程序：实体表 0xAD9708（\"→quot、&→amp、'→apos、<→lt、>→gt），`%.*s` 输出连续段、`&%s;` 输出实体；dossier 报的 \"inflate 1.01 ... Gilles Vollant\" 为数据表误读，指令流中无该引用 |
| 0x428120 | XML 结束标签输出：`</%s>`（0x427F10 写出） |
| 0x4281C0 | XML 处理指令输出：`<?%s?>` |
| 0x428230 | 写 UTF-8 BOM（0xAE74F4 = EF BB BF）并设 writer 标志 [+0x4C]，返回 1 |
| 0x428260 | XML 元素开标签输出（含自递归 0x428260）：`>` 字面量（0xAE7258）、缩进、attr 指针数组扩容（2× 增长 + memcpy + free 旧数组） |
| 0x4283D0 | writer 虚分派包装：[vtable+0x28] 取节点值后 [vtable+0x24] 写出，返回 1 |
| 0x428400 | XML CDATA 输出：`<![CDATA[%s]]>` |
| 0x428480 | XML 注释输出：`<!--%s-->` |
| 0x428500 | XML PI 输出包装：0x4281C0(`<?%s?>`) + 节点值 |
| 0x428540 | XML 文档类型输出：`<!%s>` |
| 0x4285D0 | 恒假 stub：xor al,al; ret 4 |
| 0x4285E0 | 恒空 stub：xor eax,eax; ret 4 |
| 0x4285F0 | 删除析构包装：0x4286C0 子析构后经 0x7B6DF6 释放 |
| 0x428620 | 常量 getter：mov eax,0x30; ret（对象大小 0x30） |
| 0x428630 | 内存池归还：[p]=[+0x38]、[+0x38]=p、[+0x3C]--（0x30 字节块自由链 push） |
| 0x428650 | 5 字节 thunk：dec dword [ecx+0x48]; ret（0x428660 起为独立函数：排空 [esi+4] 数组中 0xFF0 字节块池并清零 +0x38..+0x48，边界陈旧合并） |
| 0x428730 | 删除析构包装：0x4287D0 子析构后经 0x7B6DF6 释放（0x4C 字节对象） |
| 0x428760 | 常量 getter：mov eax,0x34; ret；0x428770 起为独立函数（排空 0xFD8 字节块池，边界陈旧合并） |
| 0x428840 | 删除析构包装：0x4288E0 子析构后经 0x7B6DF6 释放 |
| 0x428870 | 常量 getter：mov eax,0x24; ret；其后为排空块池的同族释放代码 |
| 0x428950 | 删除析构包装：0x428A20 子析构后经 0x7B6DF6 释放 |
| 0x428980 | 常量 getter：mov eax,0x38; ret（对象大小 0x38） |
| 0x428990 | 删除析构：vtable 0xAE756C（4 字节对象）；0x4289C0 起排空 0xFF8 字节块池（边界陈旧合并） |
| 0x428A90 | 双缓冲对象删除析构：vtable 0xAE75D0，释放 +4 与 +0x10 处缓冲（标志 0x200）并清零后按标志释放（0x24 字节） |
| 0x428E90 | 删除析构包装：0x425E40 基类析构后经 0x7B6DF6 释放 |
| 0x42A1B0 | 默认参数表初始化（0x1A0 字节连续 mov dword）：向 +0..+0xC0 写入阈值/上限（0x20、0x4000000、0x20000000、0xC350=50000、0x200、0x10000、0x1000000、0x10000000、0xC8=200、0x2710=10000、0x100000、0x7D0=2000、0x80、0x4000、0x4E20=20000、0xF4240=1000000） |
| 0x42C0D8 | thunk：mov eax,0x42C0BC; ret（后接 __invalid_parameter_noinfo_noreturn 为永不执行的填充） |

> 三十七批合计 1,111 条人工语义；`documented` 255 → **1,587**，`derived` 降至 **1,722**。

### 16.37 批次 38：HTTP 响应解析 + std 容器 + planner 构建族（30 条）

本批 `0x42C560`–`0x44B880`，进入**HTTP 客户端响应解析**与**源/planner 配置构建**两大区域：

- **HTTP（地址级证据）**：`0x431270` 以带长比较先后匹配 `HTTP/1.0`（0xAE7E60）与 `HTTP/1.1`（0xAE7E6C）；`0x431650`（**0xBF0 字节**）为响应解析主函数——memchr 定位空格切分状态行三段（版本/状态码/原因短语），后续头部解析含 `Transfer-Encoding`/`Content-Length`，并对 `HEAD`/`204`/`304` 无 body 响应特判；
- **异常路径**：`0x431090` 引用计数为 0 时构造异常（vtable 0xAC7504，消息 `bad allocation` 0xAE7E50）抛出；`0x4305D0` 为其构造族 thunk；
- **planner 构建**：`0x449C70`（4 字节删除析构，vtable 0xAE8694）后随 0x449CA0（0x1350 字节聚合）为 planner 构建主函数——按 0x24 步长统计源条目、超限以字符串 `sources`（0xAE8680）+ 代码 0x36 报错；`0x4496A0` 为其对象默认构造（两 SSO 槽 + 容器成员）；`0x44AFC0` 为子模块装配；`0x449810` 为四对迭代器的变更检测谓词；
- **std 容器**：`0x4377C0` 红黑树插入/旋转（超深抛 `map/set<T> too long`）、`0x42EC40` vector<char> 填充构造、`0x42E6F0` 64 位乘法溢出检测（__aulldiv/__allmul）。

| addr | 人工语义（批次 38） |
|---|---|
| 0x42C560 | 托管对象释放（SEH）：[ecx] 为空跳过；否则若 [+0xE0] 非空调 0x4579E0（nullsub_20），再以 ([+0x30],[+0x1C]) 调 [+0x14] 指向的删除器，最后 free 对象 |
| 0x42C5C0 | 指针 getter：mov eax,[ecx]; ret（单字段间接访问器） |
| 0x42DC60 | 容器重置（SEH）：0x42F350 处理 [esi+4] 后继链，哨兵三指针（[eax]/[+4]/[+8]）复位为自身，free 0x28 字节宿主对象 |
| 0x42E6F0 | 64 位无符号乘法溢出检测：__aulldiv(-1/-1÷b) 求 MAX/b 上限、__allmul 复核，越界返回 0，否则返回 1（dossier 字面量 'QVj' 为数据误读） |
| 0x42EC40 | vector<char> 填充构造：清零三指针后 0x42EFE0 分配 n 字节、memset 填充单字节值（0x9E7030），设置 [begin,end)；内嵌 0x42EC90（/89 取元素数）与 0x42ECB0（按 0x88 步长增长的容器 push，边界陈旧合并） |
| 0x42ECE0 | vector 元素销毁/析构：0x42F3A0 系清理后 free，越界走 __invalid_parameter_noinfo_noreturn |
| 0x42F350 | 链表/树节点拆链：自递归（0x430570 收尾）后经 0x7B6DF6 释放 |
| 0x4305D0 | thunk：jmp 0x430570（字面量 'bad allocation' 所属异常构造族入口） |
| 0x431090 | 引用计数异常路径：[ecx+0xC8] 计数为 0 时构造异常（vtable 0xAC7504，消息 'bad allocation' 0xAE7E50）并 __CxxThrowException；负值直接返回，正值减 1 |
| 0x4311C0 | 字符区间判定（0xB0）：cmp 0x30/0x39 等阶梯比较，判断是否数字/十六进制字符 |
| 0x431270 | HTTP 版本前缀检测：以 0x412930（带长比较）先后比对 'HTTP/1.0'（0xAE7E60）与 'HTTP/1.1'（0xAE7E6C），命中返回 1；其后 0x4312C0 起为状态行切分主循环（边界陈旧合并） |
| 0x431650 | HTTP 状态行/响应解析主函数（0xBF0）：memchr 定位空格切分三段（版本/状态码/原因短语）经 0x42EF30 substr 分别赋 +0x40/+0x58/+0x70；后续头部解析含 'Transfer-Encoding'/'Content-Length'，并对 'HEAD'/'204'/'304' 无 body 响应特判 |
| 0x432250 | 0x60 字节块拷贝构造：XmmCopyUnaligned（0x9E6AB0）复制值字段 |
| 0x4377A0 | 删除析构包装：0x415240 子析构后经 0x7B6DF6 释放 |
| 0x4377C0 | std::map/set 红黑树插入与旋转（0x398）：多路自递归，超深抛 'map/set<T> too long' |
| 0x437CE0 | 红黑树节点定位/构造（0x4D0）：字符串键 0x4134E0 拷贝、XmmCopyUnaligned 复制节点、自递归插入 |
| 0x4381B0 | SEH 清理/析构块（0x90）：调 0x413420(nullsub_8) 空清理（模板实例化的空 delete 路径） |
| 0x4382A0 | 值拷贝 + 树查找插入（0xF0）：0x432250 拷贝、0x438390 插入，SEH 包裹 |
| 0x438390 | map 插入路径（0xB0）：0x437CE0 定位后 0x4322B0 建节点，失败 __CxxThrowException |
| 0x43D640 | XML 子节点遍历：0x425670 取值后自递归（0x43D640）处理子节点链 |
| 0x43FA90 | 轻量初始化：push 0 + lea eax,[ecx+0xD0] 后调 0x42B610(nullsub_11)（日志空实现） |
| 0x440A40 | 参数转发 stub：lea eax,[ebp+0x10] 后转 0x413C20 |
| 0x448900 | 字符串成员处理（0x130）：从 [esi+0x3C] 取源经 0x413D50 复制并释放临时缓冲，越界走 __invalid_parameter_noinfo_noreturn |
| 0x4496A0 | planner/源配置对象默认构造（0x170）：字段 +0..+0x98 清零、两个 SSO 串槽（+0x18 与 +0x30，cap=0xF）、末尾经 0x4476C0 初始化容器成员 |
| 0x449810 | 变更检测谓词：比较四对迭代器（+0x60/+0x64、+0x6C/+0x70、+0x78/+0x7C、+0x84/+0x88），全部相等返回 0，任一不等返回 1；其后 0x449840/0x449870 起为独立函数（边界陈旧合并） |
| 0x449C70 | 删除析构：vtable 0xAE8694（4 字节对象）；紧随的 0x449CA0（0x1350 字节聚合）为planner 构建主函数：0x4496A0 建对象、0x44B0A0/0x44AFC0 填充、0x455E00 校验，按 0x24 步长统计 [+8]==1 的源条目数，超出上限即以字符串 'sources'（0xAE8680）+ 代码 0x36 经 0x42B610 报错 |
| 0x44AFC0 | planner 子模块构建（0x390）：依次调 0x448900（字符串）、0x43C0B0、0x4444B0、0x4408C0、0x440950 装配 |
| 0x44B5B0 | 轻量析构：调 0x44D9F0/0x44D420（nullsub_17 空清理对） |
| 0x44B5F0 | 清理辅助：0x44BE90 后 0x412660 释放 |
| 0x44B880 | 析构（0x80）：0x44D980(nullsub_17) 清理后经 0x7B6DF6 释放，越界走 __invalid_parameter_noinfo_noreturn |

> 三十八批合计 1,141 条人工语义；`documented` 255 → **1,617**，`derived` 降至 **1,692**。

### 16.38 批次 39：记录结构（哈希/校验/清空）+ vector 步长清理族（30 条）

本批 `0x44B900`–`0x4543A0`，核心是一条**记录（record）结构的完整生命周期**：

- **初始化/清空**：`0x44FD40`（SSO cap 0xF + 计数清零）、`0x450410`（三 SSO 串槽 +0x8/+0x34/+0x4C、释放 +0x64 子对象）、`0x4501B0`（释放 +0x18 指针数组，每元素 0x320 字节）、`0x453560`（子串 + 0x150 子对象析构）；
- **哈希与校验**：`0x4502F0`/`0x450340`/`0x4504C0` 统一使用 **FNV-1a 64 位乘子 `0x100000001B3`**（压栈形态 `0x1B3` + `0x100`，可用 `push 0x100; push 0x1b3` 直接指认）；`0x450930` 为重算摘要与已存 `[+0x68]/[+0x6C]` 的比对；`0x450AF0`（0x4E0 字节）为区间/标志一致性校验；
- **缓冲区接管**：`0x450140` 为典型 “steal buffer”——要求 `[+0x30]` 标志置位、来源 vector 为空且元素数一致，交换三指针后清标志；
- **vector 步长清理族**：`0x44B900`（0x84）、`0x44BAF0`（0x24）、`0x44C4C0`（区间析构）、`0x44C4F0`（operator delete 对齐块）、`0x44F190`/`0x44F210`（0x48），魔数 `0x3E0F83E1`/`0x38E38E39` 直接给出步长；
- **引用计数**：`0x453CC0` 建控制块（vtable 0xAE86AC，refs=1，载荷 +0xC）、`0x453DF0` 走 `[vtable+8](1)` Release、`0x453DD0`/`0x453E00` 释放 0x130 字节 planner 载荷；
- **路径分类**：`0x453F30` 以宽字符比较判 `X:\` / `X:/` 盘符路径（`<字母>:` + `\\`/`/`），长度 ≥5 续判其他 scheme；`0x4543A0` 为文件属性谓词（属性 `& 0x410` 即 DEVICE|REPARSE_POINT 时判否）。

| addr | 人工语义（批次 39） |
|---|---|
| 0x44B900 | vector（0x84 步长）清理：逐元素调 0x44B350 析构后释放缓冲（0x3E0F83E1 魔数 /0x84），三指针归零；块头对齐校验失败走 __invalid_parameter_noinfo_noreturn |
| 0x44BAF0 | vector（0x24 步长）清理：逐元素调 0x430570 析构后释放缓冲（0x38E38E39 魔数 = /9×4），三指针归零 |
| 0x44C4C0 | 区间批量析构：[begin,end) 每 0x24 步长调 0x430570（range destroy） |
| 0x44C4F0 | operator delete：按 n*0x24（lea ecx,[eax*8+eax]; shl 2）计算块大小，0x1000 以上按对齐块头释放 |
| 0x44F210 | thunk：jmp 0x44F190（vector 0x48 步长清理：逐元素 0x44F040 析构 + 释缓冲）；dossier 报出的 HTTP/1.0/1.1/2/3 与 __finite 字面量来自紧随的 0x44F220 函数（边界陈旧合并） |
| 0x44FD40 | 记录结构初始化：SSO 串槽 [+0x10]=0、[+0x14]=0xF、首字节 0；[+0x18..+0x30] 清零 |
| 0x450052 | 0x44FD90 主流程内的 try/收尾块（functions.txt 边界拆分）：0x411BB0 字符串赋值、0x455E00 状态校验、0x4501B0 清理、0x450230 交换、0x44FD90 释放 |
| 0x4500CA | EH handler thunk：返回处理入口 0x4500D0（该处 catch 块 mov eax,1 后跳 0x450019 返回成功） |
| 0x4500DA | EH handler thunk：返回入口 0x450014；其后为多个 catch 块，统一以 0xB7F6EC 类型调 __CxxThrowException 重抛 |
| 0x450140 | 缓冲区接管（swap）：要求 [+0x30] 标志置位且来源 vector 为空且元素数一致，则交换 [+0x18] 三指针与 +0x24/0x28/0x2C，清标志，返回 1（“steal buffer”惯用法） |
| 0x4501B0 | 记录清空：逐个释放 [+0x18] 指针数组元素（每个 0x320 字节，先 0x40D150 析构），复位 [+0x1C]、串 [+0/+0x10]、计数 [+0x24..+0x30] |
| 0x450340 | 64 位哈希（含字符串成员）：对 32 位值逐字节（shrd 8/16/24）套 FNV 乘子 0x100000001B3，再乘 0x7D4F6A63CAEE32A 收尾；[+0x10] 非空时经 0x4502F0 对字符串再哈希并释放临时 |
| 0x450410 | 记录对象初始化：三个 SSO 串槽 [+8]/[+0x34]/[+0x4C] 复位（cap 由 +0x14/+0x40/+0x58 判定），清零 [+0x20..+0x30]，释放 [+0x64] 处 0x150 字节子对象（0x467D60） |
| 0x4504C0 | 记录 64 位摘要（0x470，SEH+cookie）：[+0x64] 为 0 时直接返回 (0,0)，否则以 FNV-1a 乘子 0x100000001B3 逐字节混合 [+0]/[+4] 的 64 位值（起始混合常量 0x739D0383 / 0x14650FB0，即 0x14650FB0739D0383），并续算字符串成员 |
| 0x450930 | 完整性校验：仅当 [+0x68]|/[+0x6C] 任一非零且 [+0x64] 非空时，调用 0x4504C0 重算并与已存 [+0x68]/[+0x6C] 比对，一致返回 1 |
| 0x4509B0 | 记录相等性比较（0x140）：0x412930 依次比较三组 SSO 串（+0/+0x1C/+0x34）与 [+0x18] 计数，全等返回 1 |
| 0x450AF0 | 记录一致性校验（0x4E0）：要求 [+0x6C..+0x70]、[+0x78..+0x7C] 区间为空且 [+0xA0]/[+0xE1] 为 0，[+0xA8]/[+0xAC] 与 [+8]/[+0xC] 相等，并以 0x8C 步长遍历确认 [+0x20] 标志为 0 |
| 0x450FD0 | 轻量初始化：把 [+0..+0x38] 共 15 个 dword 清零，返回 this |
| 0x451040 | 析构级联：依次 0x44BFF0(+0x30)、0x44C070(+0x24)、0x44C0F0(+0x18)、0x44C200(+0x0C)，末 jmp 0x44C290（自身清理）；0x451070 起为独立函数（边界陈旧合并） |
| 0x451B70 | 释放单个 0x150 字节子对象（0x467D60 析构 + free）；0x451B90 起为独立函数（0x84 步长 vector 扩容：operator new + 33 字节对齐块头） |
| 0x452420 | 记录集合并/差异计算（0x420）：先按三区间判空，再经 0x450930 校验哈希，逐项比较 [+0x30] 处的键并经 0x436410 比对子结构 |
| 0x453560 | 记录子串析构：释放 [+0x64] 处 0x150 字节对象，并对 [+0x4C]（cap [+0x60]）与 [+0x34]（cap [+0x48]）两个 SSO 堆串按 0x1000 阈值释放，复位为 SSO 空态 |
| 0x453CC0 | 引用计数包装构造（SEH）：operator new(0x10)，写 vtable 0xAE86AC、引用计数 1、强/弱标记 1，载荷指针存 [+0xC]；失败路径仍以 new 抛异常 |
| 0x453DD0 | 载荷释放：0x44AFC0 清理后 free 0x130 字节（planner 载荷删除器） |
| 0x453DF0 | 侵入式引用释放：[ecx] 非空时取 vtable 并 push 1 调 [+8]（Release 语义） |
| 0x453E00 | 包装对象析构：释放 [+0xC] 载荷（0x130 字节，先 0x44AFC0 清理） |
| 0x453E20 | 删除析构：test byte [ebp+8],1 后 free 0x10 字节（引用计数控制块） |
| 0x453F00 | 删除析构：vtable 0xAE8840，按标志释放 4 字节对象 |
| 0x453F30 | 路径/URI 前缀分类（0x470，宽字符比较）：长度≥3 时判 `<字母>:` + `\`/`/`（盘符路径），长度≥5 时继续匹配其他 scheme 前缀 |
| 0x4543A0 | 文件属性谓词：以输出标志调 vtable+0x10 取属性，若成功且属性不含 0x410 位（0x10 DEVICE / 0x400 REPARSE_POINT）返回 1，否则 0 |

> 三十九批合计 1,171 条人工语义；`documented` 255 → **1,647**，`derived` 降至 **1,662**。

### 16.39 批次 40：注册表/环境变量读（Fiddler2\UserPath、MachineGuid）+ 宽串/池/锁族（30 条）

本批 `0x4543E0`–`0x463EF0`，首次出现**配置来源直读**，字面量按 VA 逐条核实：

| 字面量 VA | 内容 | 用途 |
|---|---|---|
| 0xAE86E4 | `Software\Microsoft\Fiddler2`（UTF-16） | `0x4544D0` RegOpenKeyExW 子键 |
| 0xAE871C | `UserPath`（UTF-16） | 同上 RegQueryValueExW 值名 |
| 0xAE8730 | `USERPROFILE`（UTF-16） | `0x454790` GetEnvironmentVariableW |
| 0xAE8D7C | `SOFTWARE\Microsoft\Cryptography` | `0x45FD80` RegOpenKeyExA 子键 |
| 0xAE8D9C | `MachineGuid` | 同上值名（机器标识，仅结构记录） |
| 0xAE8DC4 | `vector<bool> too long` | `0x462AC0` length_error 抛出 |

其他要点：

- `0x4544D0` 是**两遍注册表查询**（先取长度经 `0x43CC20` 分配，再取值），失败置 `found=0`；`0x4546B0`/`0x454790` 同为两遍 `ExpandEnvironmentStringsW`/`GetEnvironmentVariableW` 包装，上限 `0x8000` 字符；
- `0x455E50`/`0x455EB0` 为 IO 对象的 **2/4 字节大端读取器**（虚调用 `[esi+4]` 句柄 `[+0x1C]`，失败回退 `[esi+0x18]`）；
- `0x45D4E0` 构造**读写锁**：两个事件（手动复位已授信 + 自动复位）+ `InitializeCriticalSection`；`0x45ED80` 为容量上限谓词（`0x1000` / `0x2000000`）；`0x45FEC0` 按 `0x88` 步长找池空槽；
- `0x461410`/`0x461510` 为 `std::collate<char>` 的 `do_transform`（`__Strxfrm`）/`do_compare`（`__Strcoll`）；
- **诚实标注两处边界陈旧**：`0x454940`（init stub + 0x454970 路径解析主函数）、`0x45E494`（起始地址落在指令中间，`rol bh` 即证据，属 `0x45D5D0` 流程碎片）。

| addr | 人工语义（批次 40） |
|---|---|
| 0x4543E0 | 候选收集（0x24 步长 vector 追加）：构造 {SSO 串 + 状态} 条目（0x4301D0 赋串），容量不足时 0x455360 重分配（0x38E38E39 魔数 = /9），收尾 0x430570 清理临时 |
| 0x4544D0 | 读注册表 HKCU\Software\Microsoft\Fiddler2\UserPath（RegOpenKeyExW 子键 0xAE86E4、RegQueryValueExW 值名 0xAE871C 'UserPath'）：两遍查询（先取长度 0x43CC20 分配），成功置 found=1；输出 {flag,status,buffer} 三元组（0x4548E0 移动语义承接） |
| 0x4546B0 | ExpandEnvironmentStringsW 两遍包装：首遍 NULL 取长度，限 0x8000 字符，0x455080 分配宽缓冲后第二遍填充，0x455100 赋值，返回 bool |
| 0x454790 | GetEnvironmentVariableW 两遍包装：变量名 0xAE8730 'USERPROFILE'，限 0x8000，0x4301D0 赋值目标串，返回 bool |
| 0x454860 | GetFileAttributesW 包装：属性值写 *out，返回 属性 != INVALID_FILE_ATTRIBUTES(-1) |
| 0x4548E0 | 移动赋值 {flag byte,status,三 dword 缓冲}：整体搬移 +0xC..+0x14 并将源清零（steal 惯用法） |
| 0x454940 | 初始化 stub（SSO cap 7 复位 [+0x10]/[+0x14]）+ 0x454970 起的路径解析主函数（边界陈旧合并）：虚调用 [vtable+4] 取串，经 0x453F30（0x454200/0x454040 分支）分类 scheme，候选经 0x4543E0 收集 |
| 0x454F77 | 0x454940 主函数的 catch/finally 块（边界拆分）：0x44BAF0 与 0x430570 依次销毁两个容器后返回 0 |
| 0x455080 | 宽字符缓冲分配：0x4551D0 容量检查后按 n*2 字节分配（0x9E7030），设置 [begin,end) |
| 0x4550D0 | 空操作包装：仅透传参数调 0x455590（nullsub_19），无实际逻辑 |
| 0x455100 | LPCWSTR 赋值：宽字符 strlen 循环后 0x4301D0 写入目标 wstring |
| 0x455240 | 空回调（ret 4）+ 紧随其后的独立函数（边界陈旧合并）：operator new(n) 分配并设 begin/end/cap，n=0 时返回空缓冲 + 成功标志 |
| 0x455E50 | IO 对象读 2 字节：虚调用 [esi+4]（句柄 [+0x1C]）读取，成功后按大端序拼 u16 写 *out |
| 0x455EB0 | IO 对象读 4 字节：同 0x455E50，大端序拼 u32 写 *out；失败走 [esi+0x18] 复位 |
| 0x45B2E0 | 对象构造（SEH）：0x407D90 清零 +8 处 16 字段、0x40 字节缓冲 memset、+0x54 SSO 槽复位、+0x7C 起字段初始化（XmmCopyUnaligned 复制构造串） |
| 0x45B410 | 大对象清理（0x1C80，SEH）：[+0xA0] 子对象与多处容器递归释放（自递归 0x45B56B/0x45B594/0x45B5BE），越界走 __invalid_parameter_noinfo_noreturn；dossier 字面量 'class:*B' 为数据误读 |
| 0x45D090 | 定长字段读取（0x340）：对 {buffer,end,pos} 游标做边界检查（余量≥4）后取 dword，依次填入目标 +0x50/+0x54/+0x58 并推进游标 |
| 0x45D4E0 | 读写锁构造：三个 vtable（0xAE8D54/0xAE8D4C/0xAE8D44）、operator new(8)、两个事件（0xA59658：(0,1,1,0) 手动复位已授信 + (0,0,1,0) 自动复位）、InitializeCriticalSection（0xA59668 于 +0x28），+0x48 起状态清零 |
| 0x45E494 | 0x45D5D0 主流程的边界碎片（起始地址落在指令中间，'rol bh' 即证据）：0x45B410 清理、0x45D5D0 重入、0x407D90 构造、0x4134E0 赋串 |
| 0x45E6F0 | 析构（0x2C0）：以 [+0x184] 上下文调 0x45B410 大清理后经 0x7B6DF6 释放 |
| 0x45E9B0 | 析构（0x3D0）：以 [+0xEC] 上下文逐成员清理后经 0x7B6DF6 释放 |
| 0x45ED80 | 容量谓词：[+0x58] ≥ 0x1000 或 [+0x5C]+增量 > 0x2000000 时返回 1（超限），否则 0 |
| 0x45FD80 | 读注册表 HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid（RegOpenKeyExA 0xAE8D7C、KEY_QUERY_VALUE|KEY_WOW64 0x101、RegQueryValueExA 值名 0xAE8D9C 'MachineGuid'）：0x400 缓冲读出后 0x413550 拷入自身 std::string（机器标识来源，仅结构记录） |
| 0x45FEC0 | 池槽查找：按 0x88 步长（魔数 0x78787879）遍历条目，命中 [+0x18] 与 [+0x84] 非零且[+0x4C] 容量足够的槽则返回该条目，否则 0 |
| 0x45FF20 | 池分配入口：0x45FEC0 找空槽，0x460CE0 构造元素（0x180 字节），SEH 包裹 |
| 0x461330 | 字符串复制构造（前半）：SSO 槽复位 + 从 [edx] 源串复制（cap 判定 0x10 阈值） |
| 0x461410 | std::collate<char>::do_transform（strxfrm）：扩容后 0x9E4901(__Strxfrm) 变换区间，按返回值截断长度并补终止符 |
| 0x461510 | std::collate<char>::do_compare（strcoll）：0x9E49CC 以 [ecx+8] 排序上下文比较，结果归一化为 -1/0/1 |
| 0x462AC0 | 长度错误抛出：push 'vector<bool> too long'(0xAE8DC4) 后调 0x9E3FB5（throw length_error 助手） |
| 0x463EF0 | 字符串集合变换（0x38B）：自递归遍历 + 0x462C10/0x4642E0 辅助（transform/输出族） |

> 四十批合计 1,201 条人工语义；`documented` 255 → **1,680**，`derived` 降至 **1,632**。

### 16.40 批次 41：std::regex 解析器全链 + HttpFilter 模块名表（30 条）

本批 `0x464350`–`0x4761E0`，主体是 **MSVC `<regex>` 正则解析器内核**：

- **转义序列**（`0x4653C0` 分派）：`\f\n\r\t\v`（0x465C80 映射到 0xC/0xA/0xD/9/0xB）、`\x`（0x465A20 base 16）、`\uXXXX`（0x465B00）、`\c`（分类表 `word[table+ch*2] & 0x103`）、`\a\b`（0x465CF0→7/8）、八进制（base 8）；
- **量词/后缀**（`0x464BC0`/`0x464D50`）：`{n,m}`、`*`(0x29)/`+`(0x21)/`?`(0x3F 惰性位 0x20)/`=`(前瞻)/`:`(非捕获)；
- **AST 节点族**（vtable 0xAE8FEC/0xAE8FF4/0xAE915C）：0x465F60 分配 + 双向链挂接，0x466070 为字面量缓冲追加（_realloc +0x10 步长），0x466780 沿链虚调用 release；
- **误读更正（诚实记录）**：dossier 报出的 `'class:alnum'`（×4）、`'DUF'`、`'.UF'`、`'0hF'` 经原始镜像搜索均不存在（`class:alnum` 搜索结果 -1；DUF/.UF 落在 0x464D6C 指令字节内），全部为代码字节误读，未采信；
- **HttpFilter 模块名表**：`0x46FDD0` 以 `'Default'`(0xAE85F4) 登记默认项；对 0xAE9298/0xAE92B0 两表做 dword 串直读，得到 8 个模块名 **HttpFilter、AutoResponder、HostRedirector、HttpModifier、TcpRedirector、Highlighting、HttpEngine、HttpSubmitter**——该 8 模块即规则引擎的分类集合；
- **XML→数值**：`0x466D90`/`0x466E20` 把 XML 节点文本转 uint64/long（拒前导 `-`、_strtoui64/_strtol base 10、errno != ERANGE(0x22) 校验）。

| addr | 人工语义（批次 41） |
|---|---|
| 0x464350 | 正则状态集转移调度：state[+0x24]==1 时走 0x464F60（字符类区间合并），否则经 0x463E50/0x464AA0 拷贝状态集 |
| 0x464500 | 正则状态比较：遍历 [+0x68] 计数，先验两处位图 [+0x24]/[+4] 的位，再比较 [+0x14]/[+0x34] 区间数组（减去 [+0x4C] 基准后 setl）——状态排序比较器 |
| 0x464A70 | 字符等价比较：0x462510 两次取 int_type（char_traits）后 sete 返回 |
| 0x464AA0 | vector<state> 拷贝构造：0x464B00 分配 n*8 空间后 XmmCopyUnaligned 复制；0x464B00 为 reserve 实现（operator new + 越界 __invalid_parameter_noinfo_noreturn） |
| 0x464BC0 | 正则 `{n,m}` 量词解析：0x465A20(base 10) 取数字，按 [+0x50] 位（0x100/0x200/0x100000）检查字符类位图 [+0x14]，new(0x18) 节点（0x465A20 返回 0x7FFFFFFF 表示无数字） |
| 0x464D50 | 正则后缀/分组解析：从 [+0x50] 标志与 [+0x4C] 当前字符分派 `*`(0x29)/`+`(0x21)/`=`(0x3D 前瞻)/`:`(0x3A 非捕获)/`?`(0x3F 惰性位 0x20)，统一调 0x465620 建节点 |
| 0x464E50 | 正则 AST 节点分配：operator new(0x20)，vtable 0xAE8FF4、type=6，挂入 [+0xC]/[+0x10]/[esi+4] 双向链；0x464F60 起为字符类区间合并（_realloc 扩容，边界陈旧合并） |
| 0x465120 | 字符类原子解析：0x466110 取下一字符，0x465650 归并、0x465EA0 构造类别节点后 0x463EF0 推进游标 |
| 0x4653C0 | 正则转义序列解析（0x260）：`\f\n\r\t\v`→0x465C80，`\x`→0x465A20(16,2)，`\c`→分类表 `word[table+ch*2] & 0x103`，`\u`→0x465B00(4 位)，`\a\b`→0x465CF0，八进制→0x465A20(8,3) |
| 0x465620 | 正则节点构造：0x465F60 分配并挂链，再经 0x462DB0/0x462FF0 修补，返回节点指针 |
| 0x4659F0 | 正则节点析构：free [+0x1C]（附加数据），设 vtable 0xAE915C 后按标志 free 0x20 字节 |
| 0x465A20 | 基数累加器：按 base(8/16) 逐位累加 [+0x44]（a-f→-0x57、A-F→-0x37，8 进制 0-7），并跳过 `\(`/`\)`/`\{`/`\}` 转义（按 [+0x50] 的 8/0x10 位），每步 0x462C10 推进 |
| 0x465B00 | `\uXXXX` 解析：push 0x10 与 4 位长度调 0x465A20，失败走 0x462C00(2) 报错 |
| 0x465B20 | 字符类成员追加（0x160）：0x463EF0 取字符后按需分派 0x465120（字面）/0x465A20（数值）/0x4653C0（转义），并同步 0x4653C0 状态 |
| 0x465C80 | 单字符转义映射：f→0xC、n→0xA、r→0xD、t→9、v→0xB（写 [+0x44]，命中返回 1） |
| 0x465CF0 | `\a`→7、`\b`→8；后续 0x465D20 为范围置位：必要时经 [esi+4]+0x18 位图（new(0x20) 按需）逐位 bts，flag 0x100 时先走 collate 虚方法 [+0x10] 转换两端 |
| 0x465DE0 | `{n}` 重复展开：循环 n 次调 0x466070 追加字节；[edi+0x20] 缓冲满时 _realloc（+0x10 步长） |
| 0x465F60 | 正则节点创建：new(0x18)（vtable 0xAE8FEC，type=参数+0xA）与子包装 new(0x14)（vtable 0xAE915C，ref=1），插入 [+0xC]/[+0x10]/[edi+4] 双向链 |
| 0x466070 | 正则字面量缓冲追加：在 [+0x1C] 的 {begin,end,cap} 结构上写入单字节，满则 _realloc(+0x10)；dossier 报的 'class:alnum' 在原始镜像中不存在（原始数据搜索 -1），属代码字节误读 |
| 0x466780 | 节点析构：沿 [+0x14] 链逐个虚调用 release(1)，设 vtable 0xAE915C 后按标志 free 0x18 字节 |
| 0x4667D0 | 删除析构：test byte [ebp+8],1 后 free（0x30 字节对象） |
| 0x466800 | 删除析构：vtable 0xAE915C，按标志 free 0x18 字节；dossier 的 '0hF' 为代码字节误读 |
| 0x4668B0 | 删除析构：vtable 0xAE915C，按标志 free 0x14 字节 |
| 0x466D90 | XML 节点文本转 uint64：0x426E70 找节点 + 0x425670 取值，拒前导 '-'，_strtoui64(base 10)，要求全串消费且 errno != ERANGE(0x22)，写出 {lo,hi} |
| 0x466E20 | XML 节点文本转 long：0x426E70 + 0x425670 取值后 _strtol(base 10)，校验尾部为空且 errno != 0x22，成功返回 1 |
| 0x46FDD0 | HttpFilter 默认项登记（0x2D0）：以字面量 'Default'(0xAE85F4) 命名，64 位计数对 [+0x108/+0x10C] 与 [+0x110/+0x114] 各 +1（超过 -1/-2 上界即返回），置 [+0xE0]=1 并构造 0x467D60/0x4700A0 子对象；0xAE9298 与 0xAE92B0 处 dword 串直读得到 8 个模块名：HttpFilter、AutoResponder、HostRedirector、HttpModifier、TcpRedirector、Highlighting、HttpEngine、HttpSubmitter |
| 0x471E30 | vector（0x78 步长）清空：逐元素 0x448A30 析构后 [+4] 回退到 begin |
| 0x471EC0 | vector（0x94 步长）清空：逐元素 0x4425B0 析构后 [+4] 回退到 begin |
| 0x475C91 | 裸 throw 片段（push 0; push 0; __CxxThrowException）：边界碎片，无独立逻辑 |
| 0x4761E0 | std::map 红黑树插入（0x230）：节点数 [+4] ≥ 0xCCCCCCB 抛 'map/set<T> too long'，0x476A00 建节点后按父/叔父/兄弟关系旋转重平衡（bts 位域颜色标记） |

> 四十一批合计 1,231 条人工语义；`documented` 255 → **1,710**，`derived` 降至 **1,602**。

### 16.41 批次 42：规则引擎匹配器工厂 + FNV-1a 32 位哈希表 + 子进程/Job 管理（30 条）

本批 `0x476FE0`–`0x48F850`，三条主线：

- **匹配结果工厂族**：`0x479638`/`0x479A32`/`0x47A002` 构造 {type=2/0xB/0xC} 匹配节点，统一携带引擎 4-dword 键 `[+0x108..0x114]`；`0x482F00` 为该键的相等谓词；`0x4829F0` 为取键转发 0x482A30 的包装；
- **引擎规则枚举**（除法魔数直接给出元素步长）：`0x47A080`（`0x78787879`/64→**/0x88**）、`0x47A240`（`0x4BDA12F7`/32→**/0x6C**）、`0x47A680`（`0x6BCA1AF3`/64→**/0x98**）、`0x477230`（`0x38E38E39`/16→**/0x48**）；
- **字符串键哈希表**（`0x480B20`/`0x480D90`/`0x480E40`）：**FNV-1a 32 位**——基准 `0x811C9DC5`、素数 `0x1000193`，两条指令即可指认（`mov edx,0x811C9DC5` + `imul edx,eax,0x1000193`）；插/删/查三件套；
- **子进程与 Job**：`0x48E910` 边界内 0x48E9E0 起为进程启动族（CreatePipe/SetHandleInformation/InitializeProcThreadAttributeList/GetProcessHeap）；`0x48F850` 轮询 **QueryInformationJobObject(JobObjectBasicAccountingInformation)** 的 **ActiveProcesses（缓冲+0x28）** 直到归零或超时（Sleep(1) 循环）；
- **点分四段比较** `0x483C80`：`sscanf('%d.%d.%d.%d')` 双侧解析 + 字典序 → {-1,0,1}；**代码页转换** `0x48D6F0`：UTF-16LE(0x4B0)/BE(0x4B1) 特判 + MultiByteToWideChar/WideCharToMultiByte 两遍。

| addr | 人工语义（批次 42） |
|---|---|
| 0x476FE0 | 规则对象默认构造（SEH）：SSO 槽复位（cap 0xF）、0x4134E0 赋空串、[+0x18]=1、[+0x30] 清零、第二个 SSO 槽在 +0x24 处初始化 |
| 0x477080 | 规则对象默认构造变体（SEH）：同 0x476FE0 模式（SSO + 0x4134E0 空串 + [+0x18]=1），字段布局偏移不同（+0x24 SSO 先行） |
| 0x477230 | 规则集合相等比较：两个 0x48 步长（魔数 0x38E38E39 sar 4 = /0x48）集合元素数一致时逐项比较（SSO 串经 0x412930，元素内偏移 +0x2C/+0x14），任一不等返回 false |
| 0x479638 | 匹配结果构造（0x3B8，边界拆分块）：[esi]=2 型节点，[+8..+0x14] 拷贝引擎 4-dword 键 （源 [+0x108/+0x10C/+0x110/+0x114]）——regex 规则命中结果工厂 |
| 0x479A32 | 匹配结果构造变体（0x5D0）：[esi]=0xB 型节点，同样携带引擎 4-dword 键（0x108..0x114），经 0x481100/0x4134E0 完善字符串成员 |
| 0x47A002 | 匹配结果构造变体（0x7E）：[ebp-0x38] 处 2/0xC 型 + 4-dword 键 xmm0/movq 拷入 [esi+0..0x18]，边界碎片（属 0x479xxx 家族） |
| 0x47A080 | 引擎规则枚举（0x1C0，SEH）：以 0x88 步长（魔数 0x78787879 sar 6 = /0x88）遍历 [esi+0x30..0x38] 两段集合，0x451B70/0x452310/0x451DD0 系拷贝构造条目 |
| 0x47A240 | 引擎规则枚举变体（0x440，SEH）：0x6C 步长（魔数 0x4BDA12F7 sar 5 = /0x6C）遍历 [esi+0x6C..0x74]，经 0x47E743/0x472C20 转换条目 |
| 0x47A680 | 引擎规则枚举变体（0x390，SEH）：0x98 步长（魔数 0x6BCA1AF3 sar 6 = /0x98）遍历 [esi+0x48..0x50]，经 0x4752E0/0x474C80 转换条目 |
| 0x47EF70 | 轻量初始化：[+0..+0x20] 共 9 个 dword 清零，返回 this |
| 0x4800A0 | 哈希表销毁：释放桶数组 [+0xC..0x14]（4 字节对齐块头校验），哨兵自指复位，[+8] 清零 |
| 0x480140 | 字符串键哈希表 + 侵入链表整体析构（0x9E0，边界陈旧含后续函数）：释放桶数组、沿链逐个 free 0x10 节点、哨兵复位；后半段含 ' (%u)' 文本构建（dossier 'class:y codes' 为误读） |
| 0x480B20 | 哈希表插入/查找（0x210，SEH）：**FNV-1a 32 位**（基准 0x811C9DC5、素数 0x1000193）对键串哈希，掩码 [+0x18] 定桶（[+0xC] 数组，步长 8）后插入节点 |
| 0x480D30 | 按桶索引摘除节点：比较 [edx]/[edx+4] 邻接指针后做双向链解链（erase 辅助） |
| 0x480D90 | 哈希表按键删除（0xB0）：同样 FNV-1a 32 位（0x811C9DC5/0x1000193）定位后调 0x480D30 摘除 |
| 0x480E40 | 哈希表按键查找（0x260，SEH）：FNV-1a 32 位定位桶后沿链比较 SSO 串（+0x1C cap 判定），边界内含 'list<T> too long' 抛出路径 |
| 0x4829F0 | 匹配工厂包装：取出 [ecx]->[0x108..0x114] 4-dword 引擎键与三参数一并传给 0x482A30（SEH 主实现） |
| 0x482DC9 | 0x482xxx 主流程 catch 块（边界拆分）：释放 SSO 堆串、0x451B70 析构两个对象，0x483270(0) 取消后写错误码 4/0xD |
| 0x482F00 | 引擎键相等谓词：[edx+0x18..0x24] 四个 dword 与引擎 [+0x108..0x114] 逐一比对，全等返回 1 |
| 0x482F50 | 临界区保护枚举（0x31A）：EnterCriticalSection/LeaveCriticalSection（IAT 0xA5xxxx）包裹，沿 [+8] 上下文遍历并调 0x466BA0 系回调 |
| 0x48326A | getter thunk：mov eax,0x483258; ret（返回处理入口地址） |
| 0x483270 | 取消/复位（0x150）：清 [esi+0x7C] 与 [引擎+0x128]，0x412930 比较串 [ebx+0xF0]（SSO cap +0x104），0x468EA0 复核后清空 +0x60 串、0x467D60 释放 0x150 子对象 |
| 0x483C80 | 点分四段版本/IP 比较：sscanf('%d.%d.%d.%d' 0xAE9D78，经 0x41D5D0) 两侧均须解析 4 段，字典序比较后写 *out ∈ {-1,0,1}，任一侧解析失败返回 0 |
| 0x484E30 | std::list/map 插入（0x430）：节点数 [+4] ≥ 0x6666665 抛 'map/set<T> too long'，按首位/末位标志（[ebp+0xC]）链接后沿父指针链重平衡 |
| 0x486AA0 | 规则按名查找（0x160，SEH）：0x486310 构造键、0x4861A0/0x4878A0 在树中定位，命中后 0x412930 逐串比较（SSO cap 0x10 阈值） |
| 0x487FD0 | 析构：释放 SSO 串（cap [+0x24]）后 free 0x2C 字节对象 |
| 0x48D6F0 | 代码页转换（0x780，SEH）：CP 0x4B0(UTF-16LE)/0x4B1(UTF-16BE) 特判直接 _wmemset；否则 MultiByteToWideChar/WideCharToMultiByte（IAT 0xA5960C）两遍转换，GetLastError 0x3EC/0x459 分支处理（IsValidCodePage 校验） |
| 0x48E250 | 句柄关闭包装：[esi] 非 0 且非 -1 时 CloseHandle（IAT 0xA5964C），随后置 0 |
| 0x48E910 | 头部为对象析构（释放 +0x34/+0x1C 双 SSO 串，0xFA 字节临时经 0x48F5C0）；边界内 0x48E9E0 起为**子进程启动族**（CreatePipe/SetHandleInformation/InitializeProcThreadAttributeList/GetProcessHeap IAT 引用，重定向 stdio 并挂 Job） |
| 0x48F850 | 等待 Job 内进程退出（0x320）：GetTickCount 取基准，循环 memset(0x30) + QueryInformationJobObject(hJob=[+0x14], JobObjectBasicAccountingInformation) 检查 **ActiveProcesses（缓冲 +0x28）**，非零则 Sleep(1) 重试，归零成功返回 1；超时（elapsed ≥ [ebp+8]）写 0；失败经 GetLastError 写出（'canceled' 文本在此边界内） |

> 四十二批合计 1,261 条人工语义；`documented` 255 → **1,740**，`derived` 降至 **1,572**。

### 16.42 批次 43：MCP 协议版本与 JSON-RPC 消息构造 + JSON Schema 族 + HTTP 头校验（30 条）

本批 `0x48FDE0`–`0x4A3690`，首次把**对外协议面**逐函数落到地址：

| 字面量 VA | 内容 | 用途 |
|---|---|---|
| 0xADAD94 | `2025-11-25` | `0x49BC00` MCP 协议版本比较 |
| 0xADADA0 | `2025-06-18` | 同上（第二个受支持版本） |
| 0xAEA124 / 0xAEA214 | `_meta` / `io.modelcontextprotocol/serverInfo` | `0x490BE0` 响应字段路径 |
| 0xAE6758 | `\n` | JSON 行序列化追加（`0x49BC50`） |

三条主线：

- **JSON-RPC / MCP 消息**：`0x490150`（`jsonrpc`/`method`/`params` + `2.0`）、`0x490F70`（`resultType`/`_meta`/`ttlMs`/`cacheScope` + 错误值 `protocol_failure`）、`0x490BE0`（`_meta` → serverInfo → `name` 三级回退到空节点 0xBA8D28）；
- **JSON Schema 族**（工具/参数声明）：`0x4941E0`(integer)/`0x494400`(object+additionalProperties)/`0x494520`+`0x4945F0`(string+enum)/`0x495290`(capturing+transactionCount)/`0x4954C0`(total/returned/skip)/`0x495720`(name/value)；
- **业务校验/响应**：`0x4A1CE0`（**0x19B0 字节**）产出 HTTP 头校验警告 `{lineNumber, reason, headerWarnings}`，reason 枚举 `empty_name`/`missing_colon`；`0x4A3690`（**0xFA0 字节**）产出 `{total, returned, skip, transactions, side}`；
- 另有 `0x49FA00` 以 `',0x'`/`'@0x'`/`'V0x'` 前缀 + SDDL `D:(A;;GA;;;` 拼接安全描述符文本（OpenProcessToken 路径）；`0x493BA0` 为 RtlSizeTAdd 同构的溢出安全加法（失败返回 0x80070216）。

| addr | 人工语义（批次 43） |
|---|---|
| 0x48FDE0 | JSON 对象构造（1.0/name/version 键族，SEH）：new(8) 值节点 + 0x41F790 初始化为对象，malloc(0x20) 分配串，含 'Failed to allocate string value buffer' 失败路径 |
| 0x48FF70 | JSON 空对象构造精简版：new(8) + 0x41F790 初始化后置 [+8]=7、[+0xC]=0，返回 this |
| 0x490150 | JSON-RPC 2.0 消息构造（0x780，SEH）：键 'jsonrpc'/'method'/'params'、值 '2.0'，malloc 分配 + 0x41E730 类型转换，含串分配失败抛错 |
| 0x490BE0 | MCP 响应字段提取（0x390）：先取 '_meta'(0xAEA124)，再取 'io.modelcontextprotocol/serverInfo'(0xAEA214)，最后 'name'；任一层缺失回退到全局空节点 0xBA8D28，另含 'resultType'/'complete' |
| 0x490F70 | MCP 结果对象构造（0xA50）：写 'resultType'/'_meta'/'ttlMs'/'cacheScope'，错误值 'protocol_failure'；GetTickCount 取时间戳，0x48E270/0x411370/0x413070 组装 |
| 0x493A00 | 结构逐字段拷贝（0x170）：先拷 2 字节标志，再经 0x413420 赋值 4 个 SSO 串（+4/+0x1C/+0x34/+0x4C），随后拷贝 +0x70 处数组；0x41D990/0x494060 参与生命周期 |
| 0x493B70 | 区间析构：以 0x98 步长遍历 [begin,end) 逐元素调 0x494060 |
| 0x493BA0 | 溢出安全加法（RtlSizeTAdd 同构）：参数 ~eax+1 > 上限时返回 0x80070216(STATUS_INTEGER_OVERFLOW)，否则写 *out=a+b 返回 0 |
| 0x494060 | 结构析构（0x180）：0x41DB90 释放 +0x88/+0x78 两个 JSON 值，再按 0x1000 阈值逐个释放 SSO 堆串（+0x60 cap +0x74、+0x48 cap +0x5C 等），越界走 __invalid_parameter_noinfo_noreturn |
| 0x4941E0 | JSON Schema 构造（integer，SEH）：'type'='integer'、'minimum' 等键，0x41D900 建值/0x41E730 转换；同界内含 'number' 分支 |
| 0x494400 | JSON Schema 构造（object）：'type'='object'、'properties'、'additionalProperties'，复用 0x4941E0 的类型构造函数 |
| 0x494520 | JSON Schema 构造（string + enum 变体 A）：'type'='string'、'enum'，经 0x41D900/0x41E940/0x41DB90 |
| 0x4945F0 | JSON Schema 构造（string + enum 变体 B）：与 0x494520 同构，枚举值集合不同 |
| 0x495290 | JSON Schema 构造（工具参数，0x230）：'capturing'(boolean)、'transactionCount' 等属性 + 'required' 列表，对象类型复用 0x494400 |
| 0x4954C0 | JSON Schema 构造（分页参数，0x260）：'total'/'returned'/'skip' 三个整数字段 + 'required' + 'properties' |
| 0x495720 | JSON Schema 构造（键值对，0x4C0）：'name'/'value' 两个字符串必填字段 + 'properties'/'required' |
| 0x49B900 | 结构构造（0x2A0）：0x41D990 初始化内嵌 JSON 值，与 0x494060 析构配对；含 nullsub_8 空删除路径 |
| 0x49BC00 | **MCP 协议版本校验**：0x412930 以长度 10 比较两种协议版本字面量 '2025-11-25'(0xADAD94) 与 '2025-06-18'(0xADADA0)，命中任一返回 1；同一陈旧边界内 0x49BC50 为 JSON 行序列化（0x420C00 dump 后追加 '\n' 0xAE6758） |
| 0x49E470 | 析构：先释放 SSO 堆串（cap [+0x24]）复位为 SSO 空态，再 jmp 0x41DB90 释放内嵌 JSON 值 |
| 0x49F8DC | 边界碎片（起始落在指令中段）：XmmCopyUnaligned 搬移 + XmmCopyUnaligned_0 清零 + 0x4174A0 + free |
| 0x49F970 | 析构：0x4A0BA0 清理后 DeleteCriticalSection（IAT）并 free，越界走 __invalid_parameter_noinfo_noreturn |
| 0x49FA00 | 安全令牌/句柄文本化（0xE80）：GetCurrentProcess/OpenProcessToken + Enter/LeaveCriticalSection，把指针与句柄经 ',0x'/'@0x'/'V0x' 前缀格式化，并拼接 SDDL 串 'D:(A;;GA;;;' |
| 0x4A0C80 | 引用计数包装构造（SEH）：operator new(0x10) 后 0x4A0CE0 初始化、失败 __CxxThrowException（与 0x453CC0 同族） |
| 0x4A0D10 | 析构：先释放 [+0x4C] 处子对象，再 0x49BBA0 清理后 free（越界走 invalid_parameter） |
| 0x4A0D80 | 引用释放链：取 [+0xC] 后经 0x4A0D10/0x4A0DD0 递归释放在用对象，最后 DeleteCriticalSection |
| 0x4A1991 | 裸 throw 片段（push 0; push 0; __CxxThrowException）：边界碎片，无独立逻辑 |
| 0x4A19A0 | JSON 对象取键（0xB0）：0x41F0C0 按键查找，0x41EE70 判类型，缺失回退全局空节点 0xBA8D28；空节点分支走 0x41DFB0（get<int>） |
| 0x4A1A50 | JSON 取键并判类型 4（数组，0x178）：两次 0x41F0C0，要求目标类型字节 ==4 才提取，否则走 0x41DEA0（转 string） |
| 0x4A1CE0 | **HTTP 头部校验警告生成（0x19B0）**：产出 {lineNumber, reason, headerWarnings}，reason 枚举含 'empty_name'、'missing_colon'，JSON 值经 0x41F790/0x41E730/0x41DC50 组装 |
| 0x4A3690 | **transactions 查询响应构造（0xFA0）**：顶层 {total, returned, skip, transactions, side}，逐条目复用 0x4A1CE0 的警告结构与 0x41F790 值工厂 |

> 四十三批合计 1,291 条人工语义；`documented` 255 → **1,770**，`derived` 降至 **1,542**。

### 16.43 批次 44：curl 命令生成器 + HTTP 状态分类 + 设置对话框 DDX + 绘制上下文（30 条）

本批 `0x4A4630`–`0x4B2C60`，进入**用户界面区**（MFC/ATL），四个高价值点：

- **curl 命令生成器 `0x4A4630`（0x10D0 字节）**：把事务导出为 curl 命令行——以 `'"'`(0xAE7114) 包裹参数、对 `'"'` 与 `'\'` 补反斜杠转义（0x4117A0 逐字符追加），随后拼 `'curl'`/`' -X '`/`'GET'` 与 `'content-length'`/`'host'` 头部；
- **HTTP 状态码分类 `0x4A9CA0`**：空串→`'none'`、首字符 `1`-`5`→`'1xx'`-`'5xx'`、其他→`'other'`（全部 7 个字符串 VA 逐一核实：0xADB178/17C/184/188/18C/190/194）；
- **设置对话框 DDX 映射 `0x4AD9E0`**：DDX_Control 绑定控件 ID **0x4C5/0x4D4/0x4D5/0x4D6/0x4CC/0x4D7/0x4C6**、DDX_Check(0x4C5)，配合 GetProfileIntA 读 INI 持久化；
- **CRuntimeClass getter `0x4B2A50`**：返回 0xAED958，首 dword 解引用到 `'CActionButton'`（0xAED858）——本批新增一个运行时类证据；
- 另有 **MCP 工具注册表/会话析构 `0x4B0680`**：按 0x98 步长（魔数 0x6BCA1AF3）逐元素 0x494060 析构 schema 向量（与批次 43 的 JSON Schema 结构闭环）；`0x4B2C60` 为双缓冲绘制上下文构造（CDC + CreateCompatibleDC）。

| addr | 人工语义（批次 44） |
|---|---|
| 0x4A4630 | **curl 命令生成器（0x10D0）**：先对参数做 shell 引号包裹与转义——字面量 '"'（0xAE7114）包裹，遇 '"' 与 '\\' 各补一个反斜杠（0x4117A0 逐字符追加）；随后按 'curl'/' -X '/'GET' 与 'content-length'/'host' 等头部构造命令行 |
| 0x4A8490 | vector（0x68 步长，魔数 0x4EC4EC4F sar 5）清理：逐元素 0x44F040 析构后释放缓冲（0x1000 对齐块头校验），三指针归零；0x487270 参与条目释放 |
| 0x4A8D00 | 节点构造（0x970，SEH）：0x437780 取分配上下文，[+0xC] 写 0 字、+0x10 经 0x413420 赋串、[+0x28]=0；异常路径经 0x4A9670 释放后 __CxxThrowException 重抛 |
| 0x4A9670 | 标量删除析构：test byte [ebp+8],1 后 free 0x2C 字节对象 |
| 0x4A9690 | 标量删除析构：test byte [ebp+8],1 后 free 0x78 字节对象 |
| 0x4A96B0 | 分配器：operator new(0x78) 返回指针（无构造） |
| 0x4A96D0 | vector（0x48 步长）清理：逐元素 0x44F040 析构后经 0x7B6DF6 释放 |
| 0x4A96F0 | map/set 插入（0x5B0）：节点数 [+4] ≥ 0x2222221 抛 'map/set<T> too long'，按 [ebp+0xC] 标志挂首位/末位并沿父链重平衡（旋转 + 颜色翻转） |
| 0x4A9CA0 | **HTTP 状态码分类（0x300）**：空串→'none'(0xADB194)；首字符 '1'..'5' 经跳表映射为 '1xx'(0xADB18C)/'2xx'(0xADB190)/'3xx'(0xADB184)/'4xx'(0xADB188)/'5xx'(0xADB178)；其他→'other'(0xADB17C)；结果经 0x413550 写入 SSO 串 |
| 0x4AD810 | getter：mov eax,0xAED52C; ret（返回静态数据地址，调用方按结构解读） |
| 0x4AD9E0 | **设置对话框 DDX 字段映射**：DDX_Control 绑定控件 ID 0x4C5/0x4D4/0x4D5/0x4D6/0x4CC/0x4D7/0x4C6 到对象 +0x1A0/+0x278/+0x350/+0x428/+0x500/+0x5D8/+0x6A8，末尾 DDX_Check(0x4C5→+0x7E0)；配合 GetProfileIntA 读 INI 持久化 |
| 0x4AF8E0 | 结束对话框（退出码 1）：若 [+0x7DC] 置位则写 [+0x7FD]=1、[+0x800]=1，SetEvent([+0x7D4]→[+4] 事件) 后转 0x4AEB60；否则直接 CDialog::EndDialog(1) |
| 0x4AF930 | 结束对话框（退出码 2）：同 0x4AF8E0 结构，[+0x800]=2 后转 0x7BCBE0（PreModal/定时器清理路径），否则 EndDialog(2) |
| 0x4AF9C0 | thunk：jmp 0x4AE5E0（调用跳板，无自身逻辑） |
| 0x4AF9D0 | wstring 定长调整（0x227）：目标长度 ≤ 当前时截断并补 L'\0'；否则以宽字符值 rep stosd/rep stosw 填充，按 cap≥8 判 SSO（+0x14 为 cap），超长转 0x4AFA70 重分配 |
| 0x4AFBF7 | thunk：sub ecx,0xA8 后 jmp 0x4AD820（多继承 this 指针调整跳板） |
| 0x4AFC10 | CDialog::Create 包装：取字参数后转调 0x672A92（按模板名创建对话框） |
| 0x4AFC20 | CWnd::EndModalState：以 EnableWindow([ecx+0x20], 1) 重新启用父窗口（模态结束） |
| 0x4AFC30 | CWnd::BeginModalState：以 EnableWindow([ecx+0x20], 0) 禁用父窗口（进入模态） |
| 0x4AFDC0 | 字符串相等判定：两侧指针非空时 0x9F8FDA(__mbscmp) 比较，结果 setne 取反；空指针走 0x413C90 以 E_FAIL(0x80004005) 抛错 |
| 0x4AFF20 | ATL CStringT 字符索引：索引 <0 或 > 长度（[ecx]-0xC 处的容量字段）时 以 E_INVALIDARG(0x80070057) 抛错，否则返回 [data+index] 字节 |
| 0x4B0052 | 边界碎片（起始落在 CString 拼接指令中段）：为 [esi+1] 处串做 0x413C20/0x413C90 处理 |
| 0x4B0540 | 标量删除析构：test byte [ebp+8],1 后 free（按对象大小参数） |
| 0x4B0580 | 标量删除析构变体：同上，按标志位释放 |
| 0x4B0680 | **MCP 工具注册表/会话析构（0x140，SEH）**：vtable 0xAED838/0xAED82C，0x4A0DD0/0x4A0BA0 释放两处子对象、0x4B0880 清理、0x49F970 删临界区；释放 +0x18 链表 0x14 字节节点，并按 0x98 步长（魔数 0x6BCA1AF3）逐元素 0x494060 析构 schema 向量；dossier 字面量 'C*K' 为代码字节误读 |
| 0x4B2A43 | thunk：sub ecx,4 后 jmp 0x4B0680（this 指针调整跳板） |
| 0x4B2A50 | **CRuntimeClass getter**：mov eax,0xAED958; ret；该结构首 dword 指向 0xAED858，串直读为 'CActionButton'（MFC 运行时类，dword 解引用证实） |
| 0x4B2A60 | getter：mov eax,0xAED8EC; ret（返回静态数据地址） |
| 0x4B2A70 | ATL 对象删除：0x7C4EB0 后按标志位分派——flag&1 且非 flag&4 走 0x66EE0B 释放，flag&4 走 0x411350 释放 0x164 字节（对齐块），否则直接返回 this |
| 0x4B2C60 | **控件绘制上下文构造（0x160，SEH）**：CDC 构造(0x67A9A1) + vtable 0xAEE0A0/0xA5C4D8，取父窗口虚方法 [+0x50] 得客户区，含 CreateCompatibleDC/CreateCompatibleBitmap/SelectGdiObject/SetWindowOrg/LPtoDP/GetMapMode 的 IAT 引用（双缓冲绘制准备） |

> 四十四批合计 1,321 条人工语义；`documented` 255 → **1,806**，`derived` 降至 **1,512**。

### 16.44 批次 45：双缓冲绘制链 + GDI 包装析构族 + CDC IAT 直通层（30 条）

本批 `0x4B2DC0`–`0x4B6AF0`，是**预览视图的完整绘制生命周期**：

- **双缓冲链**：`0x4B4C40`（OnPaint：CPaintDC → 0x4B2C60 内存 DC → 0x4B3970 绘制 → 0x4B2DC0 呈现）+ `0x4B4CD0`（OnEraseBkgnd 返回 TRUE，不擦背景防闪烁）+ `0x4B2DC0`（析构时 **BitBlt(SRCCOPY=0xCC0020)** 拷回）；
- **GDI 包装析构族**（7 入口 + 1 核心）：`0x4B55B0`/`0x4B5600`/`0x4B56A0`/`0x4B56F0`/`0x4B58E0`/`0x4B5A40` 全部置各自 vtable（0xA5C464/0xA5C490/0xA5C97C/0xA5C4D8 等）后调核心 `0x4B5920`——该核心调 CGdiObject::DeleteObject(0x67B3FA)，catch 路径以 `'%Ts (%Ts:%d)'` 报 **`'Exception thrown in destructor'`**；
- **CDC IAT 直通层**（9 个）：`0x4B52F0` Escape、`0x4B5310` GrayStringA、`0x4B5340` DrawTextExA、`0x4B5360` TabbedTextOutA、`0x4B53A0` ExtTextOutA、`0x4B53D0` TextOutA、`0x4B53F0` RectVisible、`0x4B5410` PtVisible、`0x4B5650` DrawTextA——MFC 静态链接的标准转发；
- **DDX 绑定**：`0x4B3400`（ID 0x409/0x40A/0x487/0x4BB）、`0x4B6AB0`（ID 0x48E/0x48F）；**对话框生命周期**：`0x4B41C0`（DoModal）、`0x4B6A00`+`0x4B69C0`（析构 0x350 字节，GDI + ~CDialog）；
- 圆角窗口绘制（'Segoe UI' 字体、CreateRoundRectRgn/SetWindowRgn/SetTimer）位于 `0x4B3460` 的陈旧边界内 0x4B3470 处；`0x4B4CE0` 边界内 0x4B4D00 为 WM_NCCALCSIZE 处理（高度阈值 0x46）。

| addr | 人工语义（批次 45） |
|---|---|
| 0x4B2DC0 | 双缓冲析构（0xC0，SEH）：vtable 置 0xAEE0A0，[+0x30] 非零时以 **BitBlt(SRCCOPY=0xCC0020)** 把内存 DC （+0x20/+0x24 尺寸）拷回目标，随后 0x4B5920 释放 GDI 包装、~CDC（0x67AAF8） |
| 0x4B3400 | DDX_Control 批量绑定：ID 0x40A→[+0x238]、0x409→[+0x1B8]、0x4BB→[+0x2B8]、0x487→[+0x338]（4 个控件） |
| 0x4B3460 | getter：mov eax,0xAEDD20; ret（返回静态表，首 dword 0x56CD20）；边界陈旧：0x4B3470 起为圆角窗口绘制函数——'Segoe UI' 字体、GetWindowRect/CreateRoundRectRgn/SetWindowRgn/SetTimer/SetWindowPos/SetWindowTextA |
| 0x4B3800 | 重绘请求：先 0x56D1E0 处理，再 InvalidateRect([esi+0x20], NULL, FALSE)（IAT 0xA59944） |
| 0x4B41B0 | thunk：jmp CDialog::OnCancel(0x673182)，无自身逻辑 |
| 0x4B41C0 | DoModal 包装（SEH）：虚方法 [+0x184] 预处理后 0x4BFFB0 构造、0x672E28 CDialog::DoModal、0x4B4240 清理 |
| 0x4B4C40 | **OnPaint 双缓冲**：CPaintDC(0x67A9B5) → 0x4B2C60 构造内存 DC → 0x4B3970 绘制 → 0x4B2DC0 BitBlt 呈现 → ~CPaintDC（0x67AB3F） |
| 0x4B4CD0 | **OnEraseBkgnd 返回 TRUE**：mov eax,1; ret 4——不擦背景（双缓冲防闪烁配套） |
| 0x4B4CE0 | OnSize(WM_SIZE)：0x7BCC60 记录后调 0x4B38B0 布局；边界陈旧：0x4B4D00 起为 WM_NCCALCSIZE 处理（GetWindowRect IAT 0xA59948、高度阈值 0x46、小于则返回 2 挤压非客户区） |
| 0x4B52D9 | thunk：sub ecx,0xA8 后 jmp 0x4B3260（多继承 this 调整跳板） |
| 0x4B52F0 | CDC::Escape IAT 直通：压 5 参后 call [0xA59238]（Escape） |
| 0x4B5310 | CDC::GrayStringA IAT 直通（5 参数转发） |
| 0x4B5340 | CDC::DrawTextExA IAT 直通（6 参数转发） |
| 0x4B5360 | CDC::TabbedTextOutA IAT 直通（9 参数转发） |
| 0x4B53A0 | CDC::ExtTextOutA IAT 直通（7 参数转发） |
| 0x4B53D0 | CDC::TextOutA IAT 直通（5 参数转发） |
| 0x4B53F0 | CDC::RectVisible IAT 直通（2 参数转发） |
| 0x4B5410 | CDC::PtVisible IAT 直通（VC 内部名 unknown_libname_92，2 参数转发） |
| 0x4B55B0 | GDI 包装标量删除析构 A：置 vtable 0xA5C464 后调 0x4B5920 核心；flag&1 非 &4 时 free(8)，flag&4 时 0x411350 释放 8 字节对齐块 |
| 0x4B5600 | GDI 包装标量删除析构 B：置 vtable 0xA5C490 后同 0x4B55B0 的释放逻辑；边界内 0x4B5640 为置 vtable + jmp 0x4B5920 的析构 thunk |
| 0x4B5650 | CDC::DrawTextA IAT 直通（5 参数转发） |
| 0x4B56A0 | GDI 包装标量删除析构 C：置 vtable 0xA5C97C 后同族释放；边界内 0x4B56E0 为 vtable 0xA5CCFC 的析构 thunk |
| 0x4B56F0 | GDI 包装标量删除析构 D：不重置 vtable，直接调 0x4B5920 后按 flag 释放 |
| 0x4B58E0 | GDI 包装标量删除析构 E：同 0x4B56F0 模式 |
| 0x4B5920 | **GDI 包装析构核心（0x120，SEH）**：置 vtable 0xA5C438 后调 CGdiObject::DeleteObject(0x67B3FA)；catch 路径经 0x4B0460 日志格式 '%Ts (%Ts:%d)' 报 **'Exception thrown in destructor'**（0xAEDFF8/0xAEE06C，宽字符格式化 0x4AFFDE） |
| 0x4B5A40 | GDI 包装标量删除析构 F：置 vtable 0xA5C4D8（双缓冲 DC）后调 0x4B5920 与同族释放 |
| 0x4B69C0 | 对话框标量删除析构：调 0x4B6A00 析构后按 flag free **0x350** 字节对象 |
| 0x4B6A00 | 对话框析构（0xB0，SEH）：双 vtable（0xB08D7C/0xB08D64，构造期 0xAEE2E4/0xAEE2CC），0x188 处 CGdiObject DeleteObject、0x4B5920 释放 GDI、0x7C2F10 清理 +0xA8 基类，末尾 ~CDialog(0x67288D) |
| 0x4B6AB0 | DDX_Control 批量绑定：ID 0x48F→[+0x1A0]、0x48E→[+0x278]（2 个控件） |
| 0x4B6AF0 | getter：mov eax,0xAEE248; ret（返回静态表，首 dword 同为 0x56CD20——与 0x4B3460 同一函数表） |

> 四十五批合计 1,351 条人工语义；`documented` 255 → **1,845**，`derived` 降至 **1,481**。

### 16.45 批次 46：语法编辑器视图 + 私有消息分发 + 三个新 CRuntimeClass（30 条）

本批 `0x4B6B00`–`0x4BAAF0`，三个**新运行时类**（全部 dword 解引用证实）：

| getter | CRuntimeClass | name VA | 类名 |
|---|---|---|---|
| 0x4B6D60 | 0xAEEB68 | 0xAEE47C | `CSyntaxEditControl` |
| 0x4BAA90 | 0xAEEDA0 | 0xAEED98 | `CvbWB` |
| 0x4BAAA0 | 0xAEF10C | 0xAEEF34 | `CMissedFeatures` |

- **语法编辑器视图**：`0x4B6B90`（工厂：new(0xB50) + CView + 嵌套 CWnd@+0x88，双 vtable 0xAEE9B4/0xB050E8）与 `0x4B6D70`（配对标量删除析构）；`0x4B9620` 为无模式对话框激活（全局当前对话框指针 0xBA8CD4，旧窗 ShowWindow(0)、新窗 ShowWindow(5)）；
- **私有消息双通道分发**（[+0x108] 非零走回调 [+0x10C]，否则 SendMessageA([+0xA8])）：`0x4B82C0`（消息 0x7F8/0x7F9/0x7FA）、`0x4B8B50`（0x85C/0x87B，且清 [+0xB40]）、0x4B97A0/0x4B97E0（0x882/0x883，位于 0x4B978C 陈旧边界内）——编辑器控件的指令集入口；
- **设置持久化**（0x4B978C 陈旧边界内）：WriteProfileInt 写 INI 节 `'Settings'` 的 **`LineNumbers`/`FoldMargin`/`HexView`/`WrapMode`**——语法编辑器四项配置项落地址；
- **框架基础设施**：`0x4B9280`（LoadAcceleratorsA 资源 0x80 惰性初始化存 0xBA9748，边界含 TranslateAcceleratorA/LoadMenuW）；`0x4BA1E0`（AfxGetMainWnd）；`0x4BAAF0`（~CDialogEx：+0xB4 GDI 释放 + ~CDialog）；`0x4BA4C4` 边界内为文本区宽度计算（GetSystemMetrics 0x2E/6 × 字号累加）。

| addr | 人工语义（批次 46） |
|---|---|
| 0x4B6B00 | 消息确认处理：0x7BCC20 后调虚方法 [+0x194]，返回 1（已处理） |
| 0x4B6B20 | 关闭清理：IsWindow([this+0x1a0+0x20])（IAT 0xA59938）有效时 0x56D1E0 处理，再 0x548960 析构 +0x1a0 与 +0x278 两个子控件；边界内 0x4B6B60/0x4B6B70 为 EndDialog(0x48F/0x48E)、0x4B6B7B 为 sub ecx,0xA8 跳板 |
| 0x4B6B90 | **视图工厂（0x1D0，SEH）**：operator new(0xB50) + CView 构造(0x68270F)，主 vtable 0xAEE9B4，+0x88 处再嵌一个 CWnd（0x673B2C）且 vtable 0xB050E8、[+0x80]=1——即语法编辑器视图组装 |
| 0x4B6D60 | **CRuntimeClass getter：返回 0xAEEB68，首 dword→0xAEE47C = 'CSyntaxEditControl'**（deref 证实） |
| 0x4B6D70 | 上述视图标量删除析构（0x70）：置 vtable 0xAEE9B4 后 0x4E4870 析构 +0x318、0x7C7640 析构 +0x218/+0x118、~CWnd(0x673BE9) +0x88、~CView(0x68274D)，flag 释放 0xB50 |
| 0x4B6DF0 | getter：mov eax,0xAEE794; ret（静态结构，首 dword 0x682A03 为代码指针） |
| 0x4B82C0 | **编辑器私有消息转发（0xB0）**：[+0x108] 非零时经回调 [+0x10C] 依次发消息 **0x7F8/0x7F9/0x7FA**，否则回落 SendMessageA([+0xA8])（IAT 0xA5992C）——控件包装的双通道指令分发 |
| 0x4B8B50 | 同族消息转发（0x180）：消息 **0x85C/0x87B**，末段 [+0xB40]=0 后继续 0x1 发送；失败路径经 j_Default(CWnd) |
| 0x4B9280 | **框架消息路由（0x3A0，SEH）**：__Init_thread_header/footer 惰性初始化，AfxGetModuleState 取模块句柄后 **LoadAcceleratorsA（IAT 0xA599DC，资源 ID 0x80）** 存全局 0xBA9748；边界内含 LoadMenuW/GetSubMenu/TranslateAcceleratorA 与 CWnd::PreTranslateMessage/OnDestroy |
| 0x4B9620 | **无模式对话框激活（0x16C）**：子窗 IsWindow 无效时虚方法 [+0x164](0x97) 创建；全局当前对话框 0xBA8CD4：旧的 ShowWindow(0)，新的 ShowWindow(5) 并记录；末尾 GetDlgItem(0x3FA) 取焦点控件 |
| 0x4B978C | 入口为 nullsub（ret）；陈旧边界内：0x4B978D 抛 E_FAIL(0x80004005)、0x4B97A0/0x4B97E0 为消息 **0x882/0x883** 转发器（同 0x4B82C0 双通道模式）、以及 WriteProfileInt 持久化——INI 节 'Settings' 写 **'LineNumbers'/'FoldMargin'/'HexView'/'WrapMode'**（语法编辑器设置项） |
| 0x4B9FA0 | OnNotify 链（0x210，SEH）：CWnd::OnNotify(0x676F99) 缺省处理后 SendMessageA/IsWindowVisible 转发 |
| 0x4BA1B0 | COleControlSite::Scroll 桩：mov eax,1; ret 0xC（未实现，返回 S_FALSE 族） |
| 0x4BA1E0 | AfxGetMainWnd：AfxGetThread(0x6839DF) 后 jmp 虚表 [+0x74]（CWinThread::GetMainWnd） |
| 0x4BA200 | 菜单加载：AfxGetModuleState 后 LoadMenuW（IAT）+ CMenu::Attach(0x6830B5) |
| 0x4BA270 | ~CMenu：DestroyMenu(0x68311D) 后按 flag free（含 0x411350 对齐释放路径） |
| 0x4BA2F0 | CWnd::MoveWindow(RECT*) 重载：解 RECT 四字段后转 MoveWindow(x,y,cx,cy,repaint)(0x672421) |
| 0x4BA320 | getter：mov eax,0xAEED18; ret（静态结构，首 dword 0x7C86E0） |
| 0x4BA330 | GDI 包装析构 A（0xA0，SEH）：置 vtable 0xAEEB90，+0xA8 处 CGdiObject::DeleteObject + 0x4B5920 核心，0x7C8490 清理子对象 |
| 0x4BA3D0 | GDI 包装析构 B（0xF4）：同 0x4BA330；边界内含 CDC::SetBkMode(0x67BB76) 相关代码 |
| 0x4BA4C4 | 入口 nullsub；边界内 0x4BA4F0 段为**文本区宽度计算**：GetSystemMetrics(IAT 0xA599D8, 参数 0x2E 与 6)取滚动条度量，乘以字号并按行数累加（编辑器内容宽度估算） |
| 0x4BA6C0 | 标志置位：[ecx+0xBC]=1，返回 0（如修改标记/激活标记） |
| 0x4BA980 | CWnd::GetFont：SendMessage(WM_GETFONT=0x31) 后 CGdiObject::FromHandle(0x67B53E) 包装返回 |
| 0x4BA9A0 | 7 参数转发包装：压静态 0xAEEF24 后调 0x68465C（MFC 内部 ActivateFrame 族） |
| 0x4BA9D0 | 小对象工厂：operator new(0x80) + CWnd 构造(0x673B2C)，vtable 0xAEEDC0 |
| 0x4BAA50 | 对应标量删除析构：~CWnd(0x673BE9) 后按 flag free 0x80 |
| 0x4BAA90 | **CRuntimeClass getter：返回 0xAEEDA0，首 dword→0xAEED98 = 'CvbWB'**（deref 证实） |
| 0x4BAAA0 | **CRuntimeClass getter：返回 0xAEF10C，首 dword→0xAEEF34 = 'CMissedFeatures'**（deref 证实） |
| 0x4BAAB0 | 标量删除析构：调 ~CDialogEx(0x4BAB20) 后按 flag free 0xD8 |
| 0x4BAAF0 | ~CDialogEx（0xD0）：0x685C25 清理 +0xC0、+0xB4 处 GDI（vtable 0xA5C490）经 0x4B5920 释放，末尾 jmp ~CDialog(0x67288D) |

> 四十六批合计 1,381 条人工语义；`documented` 255 → **1,893**，`derived` 降至 **1,451**。

### 16.46 批次 47：属性网格控件 CPropertyGridControl + 视觉管理器字段访问器群（30 条）

本批 `0x4BABC0`–`0x4BD350`：

- **新运行时类 `CPropertyGridControl`**：`0x4BB500` getter 返回 0xAEF408，首 dword→0xAEF128 直读 `'CPropertyGridControl'`（deref 证实）；工厂 `0x4BB380`（new(0xF58)，主 vtable 0xAEF1B0、+0x628 子对象 0xAEF1A0/0xAEF1A8）；
- **列表项操作模式字面量**：`0x4BB790` 内 `'APPEND'` / `'REPLACE'` / `'REMOVE'`——属性网格下拉项的三种更新语义，配合 EnableScrollBar 与 0x7CDD60/0x7D3B50 两个编辑/列表构造器；
- **视觉管理器字段访问器群**（`0x4BD170`–`0x4BD350`，13 个 3–8 字节函件）：`+0x44/+0x48/+0x60/+0xB0` 为 CString（setter 内联 strlen + 0x413740，getter 经 0x4B0360 取 +0x10 数据指针），`+0x54/+0x58/+0x5C/+0x68/+0x6C/+0x70/+0x78/+0x7C` 为标量；`0x4BD280` 为带虚方法 [+0xE8] 通知的 setter；`0x4BD1D0`/`0x4BD1E0` 为同一布尔字段的 get/set 对（setne/sete 规整）；
- **DDX 文本绑定**：`0x4BABC0`（ID 0x4A9→+0xD0、0x438→+0xD4）；
- `0x4BB330` 为 boost::exception 的标量删除析构（0xB8 字节）——boost 异常体系在本程序内被使用。

| addr | 人工语义（批次 47） |
|---|---|
| 0x4BABC0 | DDX_Text 批量绑定：ID 0x4A9→[+0xD0]、ID 0x438→[+0xD4]（CString，0x67161D） |
| 0x4BAD38 | 边界碎片（入口为填充字节，函数体中段拆分）：SEH 尾部对 [esi+0xB0] 调 0x413740 串赋值后恢复；0x4BAD5C 起另有 push 0x80004005 抛 E_FAIL 的错误路径 |
| 0x4BAD70 | 字符串 setter：strlen 内联计算（0x4BAD91–0x4BAD9E 逐字符递增）后 0x413740 赋入 [ecx+0xB0]，空串走 len=0 分支 |
| 0x4BADB0 | 字符串 getter：[ecx+0xB0]-0x10 → 0x4B0360（字符串头）→ +0x10 得数据指针写 *out |
| 0x4BB330 | boost::exception 标量删除析构：~exception(0x7C9760) 后按 flag free 0xB8（flag&4 走 0x411350 对齐释放） |
| 0x4BB380 | **CPropertyGridControl 工厂（0x180，SEH）**：operator new(0xF58) + 0x7CF990 构造，主 vtable 0xAEF1B0、+0x628 子对象 vtable 0xAEF1A0/0xAEF1A8，0x4D3A30 初始化 +0x648 |
| 0x4BB500 | **CRuntimeClass getter：返回 0xAEF408，首 dword→0xAEF128 = 'CPropertyGridControl'**（deref 证实） |
| 0x4BB510 | getter：mov eax,0xAEF384; ret（静态结构，首 dword 0x7CFCE0 为代码指针）；边界内 0x4BB520 起为属性网格消息处理函数（0xA16F20 SEH 帧） |
| 0x4BB790 | 属性网格条目/编辑器构造（0x290，SEH）：new(0x108) 与 new(0xB4) 两组节点，[+0x63C]==0 时 0x7CDD60 以 7 参（含 0xF/0xAD965E 空串）构造，0x7D3B50 处理 [+0x62C] 后写 [+0x630]；字面量 **'APPEND'/'REPLACE'/'REMOVE'**（列表项操作模式）与 EnableScrollBar IAT 在此边界 |
| 0x4BBA20 | thunk：add ecx,-0x628 后 jmp 0x4BCE40/0x4BC640 区（属性网格子对象 this 调整跳板） |
| 0x4BBA30 | OnSize(WM_SIZE) 转发：0x7D09E0 记录尺寸后调 0x4BC640 布局（CPreviewViewEx 名义，实为属性网格链） |
| 0x4BBA50 | 属性网格条目对构造（0x1B0，SEH）：0x4BCF60(0x78)+0x7E55C0、0x4BCF60(0xB4)+0x7C9350（vtable 0xAEF5A0），经 0x66FD20 关联 0x7C9350/0x7E55C0 两个条目对象 |
| 0x4BD170 | setter：[ecx+0x68]=参数（视觉管理器字段） |
| 0x4BD180 | setter：[ecx+0x7C]=参数 |
| 0x4BD190 | getter：返回 [ecx+0x7C] |
| 0x4BD1A0 | getter：返回 [ecx+0x70] |
| 0x4BD1B0 | 双子段 setter：[ecx+0x70]=参数1、[ecx+0x78]=参数2（ret 8） |
| 0x4BD1D0 | 布尔 getter：[ecx+0x6C]==1 时返回 1（sete） |
| 0x4BD1E0 | 布尔 setter：参数非零则 [ecx+0x6C]=1（setne 规整） |
| 0x4BD200 | 字符串 setter：strlen 内联后 0x413740 赋入 [ecx+0x60]（同 0x4BAD70 模式） |
| 0x4BD240 | CMFCVisualManager::SetFadeInactiveImage：[ecx+0x5C]=参数 |
| 0x4BD250 | getter：返回 [ecx+0x5C]（FadeInactiveImage 当前值） |
| 0x4BD260 | setter：[ecx+0x58]=参数 |
| 0x4BD270 | getter：返回 [ecx+0x58] |
| 0x4BD280 | 带通知 setter：先调虚方法 [+0xE8]，再 [ecx+0x54]=参数（值变更即触发刷新） |
| 0x4BD2A0 | getter：返回 [ecx+0x54] |
| 0x4BD2B0 | 字符串 setter：0x413740 赋入 [ecx+0x44]（strlen 内联同族） |
| 0x4BD2F0 | 字符串 getter：[ecx+0x44]-0x10 → 0x4B0360 → +0x10 写 *out |
| 0x4BD310 | 字符串 setter：0x413740 赋入 [ecx+0x48] |
| 0x4BD350 | 字符串 getter：[ecx+0x48]-0x10 → 0x4B0360 → +0x10 写 *out |

> 四十七批合计 1,411 条人工语义；`documented` 255 → **1,929**，`derived` 降至 **1,420**。

### 16.47 批次 48：首次运行向导（中文 GBK 文案）+ CxImage 资源 + SVG 图标预加载（30 条）

本批 `0x4BD370`–`0x4C0100`，是**首次运行向导对话框**的完整实现。本批首次确认：**程序内置简体中文（GBK）界面文案**，非 Unicode 直存；证据为原始字节而非解码猜测：

| VA | 原始字节（前 6B） | GBK 解码 | 长度 |
|---|---|---|---|
| 0xAEF788 | `B2BD D6E8 2031` | `步骤 1/2` | 0xB（0x4BE19A push 0xb） |
| 0xAEF794 | `C0B9 BDD8 B2A2` | `拦截并修改任何应用的 HTTP 流量` | 0x2E |
| 0xAEF7C4 | `CEDE D0E8 C5E4` | `无需配置代理或安装浏览器扩展` | 0x25 |
| 0xAEFBB8 | — | `证书安装已取消或失败，请重试` | 0x3E（0x4BF89E push 0x3e） |

其余中文文案集中在 0xAF0088–0xAF02E0（远程诊断/精简版/会话文件对话框过滤器 `会话文件 (*.xml)|*.xml|...`、`%d 个请求`、`发送 %.1f Kb` / `接收 %.1f Kb`）。

- **向导骨架**：`0x4BD520`（构造，new 0x6E8，CDialog 模板 0xEF，双 vtable 0xAEFD0C/0xAEFCF4，+0x1A0..+0x1AC 四状态位）；`0x4BF840`（下一步：0x4F6060 判定证书安装成败，失败写 0xAEFBB8 文案并重绘）；`0x4BF910`（置 [+0x1AC] 后跳 OnOK）；`0x4BDF80`（PreTranslateMessage：ESC→取消；**回车仅在 Ctrl/Alt/Shift 全未按下时**才前进——避免误触发）；
- **SVG 资源**：`0x4BE540` 经 0x564540 加载 `FIRST_RUN_SVG_GLOBE`(0xAEF728)/`FIRST_RUN_SVG_SQUARE_PEN`(0xAEF73C)（float 0.7/1.0、尺寸 0x26），句柄存 +0x448/+0x44C——首次运行页图形资产清单；
- **CxImage 首次出现**：`0x4BFAD0` 析构中调用 `CxImage::DestroyFrames` / `CxImage::Destroy`（IAT 0xA59CF0/0xA59CEC），对象 0x398 字节——图像处理库进入档案；
- **绘制**：`0x4BF920`（OnPaint，复用 0x4B2C60 内存 DC + 0x4B2DC0 BitBlt 模板）、`0x4BEBF0`（0xC41 字节：SetBkMode、SetTextColor(0xF8F4EF)、**TextOutW**、GetTextExtentPoint32A、`'[h]'` 与 `'----'` 分隔图案）；
- **杂项**：`0x4BFE10`/`0x4BFE20` 为 `GetSysColor(8)`/`GetSysColor(4)` 直通；`0x4BFE60`/`0x4BFE90` 为虚槽 [+0x2C]/[+0x38] 的 6 参转发器（后者边界内含 `'pid:'/' x86'/' x64'` 进程描述串构造）。

| addr | 人工语义（批次 48） |
|---|---|
| 0x4BD370 | getter：返回 [ecx+0x40] |
| 0x4BD380 | 字符串 getter（带上下文回退）：0x7CB430 取上下文，非空则 0x7CB200 取 [+0x80]，否则取 this[+0x80]；减去 0x10 经 0x4B0360 取串头后 +0x10 写 *out |
| 0x4BD420 | **交换式 setter**：eax=旧 [ecx+0x4C]，再写 [ecx+0x4C]=参数，返回旧值 |
| 0x4BD430 | 字符串 setter：strlen 内联后 0x413740 赋入 [ecx+0x80] |
| 0x4BD470 | 属性数值变更通知（0xB0，SEH）：经控件回调链（virtual +0x10 两跳）取属性对象后转发（0x4B0090） |
| 0x4BD520 | **首次运行向导对话框构造（0x380，SEH）**：CDialog 基类(0x56CD30, 模板 0xEF) + 双 vtable 0xAEFD0C/0xAEFCF4，+0x1A0..+0x1AC 四标志清零，+0x1B0 取应用上下文（0x66FD20 + 虚方法 +0xC 后 +0x10） |
| 0x4BDB60 | DDX_Control 批量绑定：ID 0x4B3→[+0x210]、0x4B5→[+0x290]、0x4B6→[+0x310]、0x4B7→[+0x390] |
| 0x4BDF60 | 重绘/初始化：0x56D1E0 后调 0x4BE540 建 SVG 图形对象，再 **InvalidateRect(hwnd, NULL, FALSE)**（IAT 0xA59944） |
| 0x4BDF80 | **PreTranslateMessage（0x1C0）**：WM_KEYDOWN(0x100) 时——VK_ESCAPE(0x1B) 直接 CDialog::OnCancel(0x673182) 返回 1；VK_RETURN(0xD) 且 **GetKeyState(0x11/0x12/0x10)=Ctrl/Alt/Shift 均未按下**（IAT 0xA5993C，掩码 0x8000）时调 0x4BF840（确认流程）；其余回落 CDialog::PreTranslateMessage(0x6734AC) |
| 0x4BE140 | **向导文案/状态装配（0x2A0）**：清 [+0x1F0] 与五个宽串成员（+0x1B8/+0x1FC/+0x200/+0x204/+0x208，均 0x4136E0）；按 [ebp+8] 分支写宽串：0xAEF788 为 **'步骤 1/2'**（GBK，长 0xB）、0xAEF794 为 **'拦截并修改任何应用的 HTTP 流量'**、0xAEF7C4 为 **'无需配置代理或安装浏览器扩展'** |
| 0x4BE3E0 | 子控件聚焦/定位：IsWindow([+0x210+0x20]) 时 **SendMessage(hwnd, 0x401, 0x4B3, 0)**（WM_USER+1 带控件 ID）后 SetFocus；主体后段（0x4BE430 起）为 **GetClientRect + MoveWindow** 布局（isize 变动时重排） |
| 0x4BE540 | **首次运行 SVG 图标预加载**：0x4BE5C0 初始化资源上下文，随后以 0x564540 分三次加载 **'FIRST_RUN_SVG_GLOBE'(0xAEF728)**、**'FIRST_RUN_SVG_SQUARE_PEN'(0xAEF73C)** 等资源（float 参数 0x3FE66666=0.7f、0x3F800000=1.0f、0x26=38），句柄存 [+0x448]/[+0x44C] |
| 0x4BEBF0 | **向导内容绘制（0xC41，大函数）**：SetBkMode(1)、取 [+0x1B4] 文本，SetTextColor(0xF8F4EF) 与自绘纵向渐变/分隔线；**TextOutW**（宽字符输出）+ GetClientRect/GetTextExtentPoint32A/GetWindowRect；字面量 '[h]'、'class:y codes'(误读)、'----'（分隔线图案）；边界内 0x4BF300 为绘制主体另一段、0x4BEA50/0x4BEE70 为子过程 |
| 0x4BF840 | **确定/下一步处理（0xD0）**：清 [+0x1F8] 串；[+0x1A0]==0 时以参数 1 调 0x4BE010（页面切换）返回；否则置 [+0x1A4]=1、全局 0xBA8ED0=0，调 0x4F6060 判定——为真则同时置 [+0x1A8]=[+0x1AC]=1 并 CDialog::OnOK；为假则 [+0x1A8]=0、写 0xAEFBB8 宽串（**'证书安装已取消或失败，请重试'**，长 0x3E）、0x4BE3E0 重定位并 InvalidateRect |
| 0x4BF910 | OnOK 前钩子：[ecx+0x1AC]=1 后直接 jmp CDialog::OnOK(0x673365) |
| 0x4BF920 | 向导 OnPaint（0x90）：CPaintDC → 0x4B2C60 内存 DC → 0x4BF300 绘制 → 0x4B2DC0 BitBlt 呈现 → ~CPaintDC（与批次 45 的 0x4B4C40 同模板） |
| 0x4BF9B0 | OnSize(WM_SIZE)：0x7BCC60 记录后调 0x4BE430 重排子控件（ret 0xC） |
| 0x4BFAD0 | **CxImage 包装析构（0x70，SEH）**：置 vtable 0xAEFEA8，调 **CxImage::DestroyFrames / CxImage::Destroy**（IAT 0xA59CF0/0xA59CEC）后按 flag 经 0x7B6DF6 释放 0x398 字节对象 |
| 0x4BFB90 | gfx 包装析构 A（0xC0，SEH）：0x56CD30 基类后 0x7BAC60/0x7B8F40 两步清理，含 E_FAIL 抛错路径 |
| 0x4BFC50 | gfx 包装析构 B（0x120）：基类 0x7B8F40/0x7BAE90 清理后按 flag 释放（0x411350 对齐）；边界内 0x4BFC90 为析构主体拆分块 |
| 0x4BFD70 | DDX 混合绑定：DDX_Text(ID 0x4A5→[+0x1A0]) + DDX_Control(ID 0x4A5→[+0x1A8]、1→[+0x278]、2→[+0x350]) |
| 0x4BFDD0 | getter：mov eax,0xAEFEAC; ret（静态结构，首 dword 0x56CD20——同 0x4B3460/0x4B6AF0 的 MFC 函数表） |
| 0x4BFDE0 | 有效性检查：IsWindow([+0x1A8+0x20]) 有效则转 0x56D1E0 处理，否则直接返回 |
| 0x4BFE10 | 系统色 getter：**GetSysColor(8=COLOR_WINDOW)**（IAT 0xA59A28） |
| 0x4BFE20 | 系统色 getter：**GetSysColor(4=COLOR_MENUBAR?（4=COLOR_MENU 的前一项）)**，实为 4=COLOR_MENU；边界内 0x4BFE29 为 sub ecx,0xA8 跳板转 0x4BFC50 |
| 0x4BFE40 | 空实现：ret 0x10（4 参数无操作虚方法桩） |
| 0x4BFE50 | 空实现：ret 8（2 参数无操作虚方法桩） |
| 0x4BFE60 | **虚表转发器（6 参）**：压 6 参后 call 虚方法 [+0x2C]，随后 free 第 3 参（0x66EE0B freeing 临时缓冲） |
| 0x4BFE90 | **虚表转发器（6 参，另一槽）**：同 0x4BFE60 但虚槽 [+0x38]；边界内 0x4BFEC0 起为含 'pid:'/' x86'/' x64' 的进程信息串构造（0x4602E0 关联）——进程/架构描述文本 |
| 0x4C0100 | 对话框标量删除析构：0x4B4240 析构后按 flag free 0x6E8 字节对象 |

> 四十八批合计 1,441 条人工语义；`documented` 255 → **1,965**，`derived` 降至 **1,390**。

### 16.48 批次 49：报表/列表控件渲染 + 主题配色系统（INI 自定义）+ std::map 内核（30 条）

本批 `0x4C0140`–`0x4C6C40`，三条主线：

- **主题配色系统**（用户可用 INI 覆盖）：`0x4C1F30` 边界内以全局 0xBA8EBC 为模式位（默认 9，GetProfileIntA 读配置，9 归一 0），模式 0→`0x00C0C0C`、模式 2→`0x00E1E1E1`，再以 **`GetProfileInt`（节 `'ReportControl'`(0xAF06C0)、键 `'WindowText'`(0xAF06B4)）** 取自定义色，经 `0x4C1E80`（RGB 通道 `(a*pct+b*(100-pct))/100`，magic 0x51EB851F→/100）与基色混合；配色键清单还包括 **`GroupBoxBack` / `SelectedRow` / `SelectedRowText` / `Highlight`**（`0x4C24A0` 边界内）；
- **列表/报表控件**：索引→红黑树节点查找（`0x4C12E0`/`0x4C6C40`，哨兵字节 +0xD 判叶）、行绘制 A/B（`0x4C0D30`/`0x4C0EF0`，上下文 +0x270/+0x2C8、累加 [+0x540]/[+0x544]）、条目构造（`0x4C0F50`）、设置 A/B（`0x4C10E0`/`0x4C11A0`）、尺寸累加（`0x4C1270` 维护三组最大值）；`0x4C64E0` 键盘跳表分派（键码 0xD–0x28）；`0x4C4340` 用 **LB 消息 0x180/0x19A** 写列表项；
- **std::map 内核**：`0x4C19C0` 节点插入（上限 0xAAAAAA9，**'map/set<T> too long'**）与 `0x4C16B0` 空 map 头分配（0x18 字节三指针自指 + word 0x0101）。

| addr | 人工语义（批次 49） |
|---|---|
| 0x4C0140 | DDX_Control 批量绑定：ID 0x438→[+0x390]、0x3EF→[+0x460]、0x3EB→[+0x538] |
| 0x4C0190 | getter：mov eax,0xAF0354; ret（静态结构，首 dword 0x56CD20 为 MFC 函数表）；边界内 0x4C01A0 起为**系统菜单/标题栏构建**：GetSystemMenu(IAT 0xA59A30) → CMenu::FromHandle(0x68369C) 后SetWindowTextA，并含 Enter/LeaveCriticalSection 与 **GetUserNameA**（用户名单元格）、字面量 ':/x' |
| 0x4C0930 | 空实现：ret 0x14（5 参数虚方法桩） |
| 0x4C0940 | 空实现：ret 0x2C（0xB 参数虚方法桩）；边界内 0x4C0950 起为**大栈帧变参函数**（sub esp,8 + 0x58，用 ebx/ebp 双重取参，operator new 0x… + 0x5711E0 + 0x411B10 组装） |
| 0x4C0D30 | **列表/报表行绘制 A（0x1C0）**：先 0x4C12E0 按索引查节点，节点 [+0x268]!=0 则跳过，否则以 节点 +0x270 为上下文调 0x40C490（5 参绘制）；最后累加 [esi+0x540] 高度并 0x4C1330 提交 |
| 0x4C0EF0 | **列表/报表行绘制 B（0x60）**：同 0x4C0D30，但上下文为节点 +0x2C8、累加 [esi+0x544] |
| 0x4C0F50 | **条目拷贝/构造（0x190）**：0x4C12E0 查节点 → 0x40D700 分配 → 拷 6 个 dword（+0x50/+0x54/+0x58/+0x5C/+0x60 字段）→ +0x64 处 SSO 串（cap>=0x10 则取堆指针）经 0x413550 复制 |
| 0x4C10E0 | **条目设置 A（0xC0）**：0x4C12E0 查节点；0x4C1270(节点, 参数[+0x58], [+0x5C]) 累加字节数到 [+0x544]，置节点 [+0x1C8]=1，0x571890 提交；+0xA8 非零时复制 +0x60 处串到节点 +0x1E8 |
| 0x4C11A0 | **条目设置 B（0xD0）**：0x4C12E0 查节点；0x4C1270(节点, [+0x60], [+0x64]) 累加，0x5720A0 提交，置节点 [+0x1D0]=1，最后 0x4C1330 收尾 |
| 0x4C1270 | **尺寸/计数累加器（0x70）**：宽高均为 0 时返回 0；否则 0x5722D0 计算后——宽高字典序大于 [+0x1E0]/[+0x1E4] 时更新最大值，返回值 > [+0x2E0] 时更新该最大值；返回本次计算值 |
| 0x4C12E0 | **索引 → 节点查找（0x202）**：以 [+0x384] 为 map 根，按节点 [+0x10] 键做红黑树下行（哨兵字节 +0xD 判叶），命中取 [+0x14] 返回值，未命中返回 0；失败路径抛 E_FAIL |
| 0x4C14E2 | 边界碎片（起始落在错误路径中段）：push 0x80004005 抛 E_FAIL；其前为函数尾部异常处理；0x4C14F0 起为按 4 字节步长遍历 [+0x378..0x37C] 数组并 0x5713F0 释放（+0x4B4FA0/0x4C1330 收尾） |
| 0x4C15C0 | 有效性检查：[+0x460] 子窗 IsWindow 有效则转 0x56D1E0，否则直接返回 |
| 0x4C16B0 | **空 map 节点分配（0x20）**：operator new(0x18) 后三指针自指（map 头）+ word[+0xC]=0x0101（颜色/哨兵标志），返回该头节点 |
| 0x4C19C0 | **std::map 节点插入（0x391）**：节点数 [+4] ≥ 0xAAAAAA9 抛 **'map/set<T> too long'**；按 [ebp+0xC] 标志插首/插尾（三指针改链），否则沿父指针上行比较键后插入并重平衡 |
| 0x4C1D51 | thunk：sub ecx,0xA8 后 jmp 0x4C0100（多继承 this 调整跳板） |
| 0x4C1D60 | 析构尾部（0x120，SEH）：AfxGetModuleState 取线程态后 **EndWaitCursor**（0x67C100）；catch 路径以 '%Ts (%Ts:%d)' 报 **'Exception thrown in destructor'**（0x4B0460/0x4AFFDE） |
| 0x4C1E80 | **RGB 通道线性混合（0xB0）**：magic 0x51EB851F >> 5 = /100，逐通道 `(a*pct + b*(100-pct))/100`（取 16 位高位字节），返回混合色——主题色渐变基础 |
| 0x4C1F30 | getter：mov eax,0xAF06F8; ret（静态结构）；边界内 0x4C1F40 起为**主题模式与报表配色解析**：全局 0xBA8EBC 默认 9，==9 时 GetProfileIntA(section='', 键 0xAF5444, 默认 9)，为 9 归一为 0；模式 0 → 0xC0C0C、模式 2 → 0xE1E1E1，再 0x7EBC70(**节 'ReportControl'(0xAF06C0), 键 'WindowText'(0xAF06B4)**, 默认色) 查自定义色，0x4C1E80 以 0x60/100 混合，虚方法 [+0x174] 取当前模式 |
| 0x4C2490 | getter：mov eax,0xAF08F0; ret（静态结构，首 dword 0x675D05 为代码指针） |
| 0x4C24A0 | **报表控件基类析构（0x62D，含 +0x88 GDI 释放）**：置 [+0x88] vtable 0xA5CCFC → 0x4B5920 GDI 核心 → 0x670C67 基类；随后按 flag 释放 0x98 字节。边界内含 **GetObjectA/CreateFontIndirectA/CopyRect** 与 节名 **'GroupBoxBack'/'ReportControl'/'WindowText'/'SelectedRow'/'SelectedRowText'** 的配色读取 |
| 0x4C2F00 | 标量删除析构：0x670C67 基类后按 flag free 0x80 |
| 0x4C2F50 | **对话框构造（0x230，SEH）**：CDialog(0x56CD30) + 双 vtable 0xAF0C9C/0xAF0C84，[+0x1A0]=-1（无效索引哨兵），0x4D3A30 初始化 |
| 0x4C3180 | 标量删除析构：0x4C31D0 析构后按 flag free **0xC98** 字节对象 |
| 0x4C3430 | DDX_Control 批量绑定：ID 0x497→[+0x1C8]、0x4B0→[+0x260] |
| 0x4C3470 | getter：mov eax,0xAF0B54; ret（静态结构，首 dword 0x56CD20） |
| 0x4C4340 | **列表项文本写入（0xF0）**：SendMessage(hwnd=[+0x1E8], **LB_GETCOUNT(0x180)**, 0, [item])，返回 -1 时跳过；否则 SendMessage(**LB_INSERTSTRING? 0x19A**, idx, 文本)——列表插入条目 |
| 0x4C4AF0 | 列表条目析构（0x4B0，SEH）：0x7B8F40 基类清理后按 flag free 0xD8；边界内含 0x9F8C1E **__mbsicmp** （大小写无关串比较）与 GetTextMetricsA/IsWindow/SendMessageA——列表绘制中的文本度量 |
| 0x4C64E0 | **键盘消息分派（0x620）**：WM_KEYDOWN(0x100) 时按键码减 0xD 落在 [0..0x1B] 区间 → 跳表 0x4C6580/0x4C6594 分派；回车→0x4C5B30，其它分支比较 [+0x1B0]==2 后调 0x4C5B90/0x4C6250/0x4C2510；含 'GroupBoxBack'/'ReportControl' 配色与 IsWindow/SendMessageA |
| 0x4C6C40 | **map 按键查找（0x70）**：以节点 [+0x10] 键做红黑树下行，命中返回节点 +0x14（值地址），未命中经 0x4C88B0/0x4C88E0 插入默认节点 |

> 四十九批合计 1,471 条人工语义；`documented` 255 → **2,003**（突破两千），`derived` 降至 **1,358**。

### 16.49 批次 50：PNG 资源 → CxImage 图标管线 + 主题色 INI 补全 + AutoResponder 面板（30 条）

本批 `0x4C8B60`–`0x4CFEA0`，四个高价值点：

- **图标加载管线（0x4C9930）**：`FindResourceA(hInst, MAKEINTRESOURCE(id), `'PNG'`(0xAE6724))` → `CxImage::LoadResource(hInst, hRes, 4)`，配 CxImage::IsValid/Destroy（IAT 0xA59CFC/0xA59CEC）——**界面图标全部来自 PNG 资源段**，且按资源 ID 缓存去重；
- **主题色 INI 键补全**：`0x4CC6F0`（默认 GetSysColor(8)，键 **`'NoGroupByText'`**(0xAF10F0)）、`0x4CC710`（默认 GetSysColor(5)，键 **`'GroupBoxBack'`**(0xAF06D0)）；加上批次 49 的 5 键，报表控件主题键共 **7 个**：ReportControl 节下 WindowText/SelectedRow/SelectedRowText/Highlight/GroupBoxBack/NoGroupByText + 模式位（全局 0xBA8EBC）；
- **中文串再落 2 个**：`0xAF15F8` = **`自动响应规则`**（AutoResponder 面板标题，`0x4CD7D0` getter 返回）、`0xAF1624` = **`无法发送设置更改，请重试`**（`0x4CDBE0` 失败提示）；
- **CString::MakeUpper()（0x4C9260）**：__mbsupr_s 就地转大写 + 0x4139F0 重分配 + 回写长度；**std::map 另一实例（0x4C8E30）**：节点 0x2C 字节，上限 **0x5D1745C**（=0xFFFFFFFF/0x2C），与批次 49 的 0x18 字节节点（上限 0xAAAAAA9）形成对照——上限值可反推节点大小；另有 WM_NCHITTEST 穿透（0x4CA0F0）、主窗命令 **0x5B4A/0x8315**、跨窗消息 **0x85C**（0x4CD7E0）、记录表步长 **/0x84**（magic 0x3E0F83E1）。

| addr | 人工语义（批次 50） |
|---|---|
| 0x4C8B60 | **字符串对象析构（0x2C3 头部，含 SSO/堆双路径）**：cap [+0x28] ≥ 0x10 时释放堆缓冲——cap ≥ 0x1000（页分配）时校验 0x20 字节块头（`mov edx,[eax-4]` + 0x23 对齐），否则走 0x7B6DF6；随后复位 SSO（[+0x24]=0、[+0x28]=0xF、byte[+0x14]=0）并 free(0x2C)；越界经 __invalid_parameter_noinfo_noreturn；边界内 0x4C8BC0 起为同类的完整构造/赋值族 |
| 0x4C8E30 | **std::map 节点插入（0x3A0）**：节点数 [+4] ≥ **0x5D1745C**（=0xFFFFFFFF/0x2C，节点 0x2C 字节）抛 **'map/set<T> too long'**；插首/插尾三指针改链后沿父指针重平衡（旋转 + 颜色翻转） |
| 0x4C91D0 | getter：返回 [ecx+0x9C] |
| 0x4C91E0 | **鼠标捕获判定**：[+0x88] 非零直接返回 1；否则 **GetCapture()（IAT 0xA59AF0）== [self+0x20]（本窗 hwnd）** 时返回 1，否则 0——拖拽状态判断 |
| 0x4C9210 | getter：返回 [ecx+0x84] |
| 0x4C9220 | 标量删除析构：0x670CF1 基类后按 flag free 0x80 |
| 0x4C9260 | **CString::MakeUpper()（0x60）**：取 [this] 串头，长度 = [data-0xC]；长度 <0 或不足时 0x4139F0 重分配，调 **__mbsupr_s(data, len+1)**（IAT）就地转大写，0x413AF0 回收，回写长度并补 0 终止；仍非法则抛 E_INVALIDARG(0x80070057) |
| 0x4C9740 | **图标/图像持有视图构造（0x100，SEH）**：0x7B8F40 基类 + vtable 0xAF13B0，[+0xD8]=0、[+0xDC]=1、初始化 +0x100；对象 0xBD0 字节（见 0x4C9840） |
| 0x4C9840 | 对应标量删除析构：0x4C9880 析构后按 flag free **0xBD0** 字节对象 |
| 0x4C9930 | **PNG 资源 → CxImage 加载（0x210）**：CxImage::IsValid（IAT 0xA59CFC），已有效且 [*out]==新资源 ID 则跳过；否则 **CxImage::Destroy**（0xA59CEC）置 *out=0 → AfxGetModuleState 取 hInstance → **FindResourceA(hInst, MAKEINTRESOURCE(id), `'PNG'`(0xAE6724))**（IAT 0xA594F8）→ **CxImage::LoadResource(hInst, hRes, 4)**（0xA59CF4）成功后写 *out=id——界面图标全部来自 PNG 资源段 |
| 0x4C9B40 | **报表控件配色刷新（setter）**：[+0xE8] 与新值不同才写并 InvalidateRect（IAT 0xA59944）；边界内 0x4C9B80 起为**完整主题配色表解析**（0x5B0）：全局 0xBA8EBC 模式位（默认 9）→ GetProfileIntA 读配置，色键 **'GroupBoxBack'/'ReportControl'/'WindowText'/'SelectedRow'/'SelectedRowText'**，配合 GetClientRect/CxImage::IsValid |
| 0x4CA0F0 | **自定义窗口消息处理（0x2F0）**：[+0xE0] 非零且消息 == **WM_NCHITTEST(0x84)** 时写 *out=-1 返回 1（透明穿透）；否则按消息分派 **WM_MOUSEMOVE/0x1F/0x20/0x201(WM_LBUTTONDOWN)/0x100(WM_KEYDOWN)/0x201** 等，配 **GetCursorPos/ScreenToClient/LoadCursorA/SetCursor** 实现自绘光标；0x4CA30E/0x4CA39F 为分支出口 |
| 0x4CA3E0 | 标量删除析构：0x4CA420 析构后按 flag free **0x6A00** 字节对象（大型视图） |
| 0x4CA840 | **主窗口 DDX 批量绑定（6 控件）**：ID 0x490→[+0x1A0]、0x491→[+0xD70]、0x492→[+0x1940]、0x497→[+0x2510]、0x3FB→[+0x30E0]、0x437→[+0x5450]——原对象极大（>0x5500 字节），是多面板主窗 |
| 0x4CA8C0 | getter：mov eax,0xAF1100; ret（静态结构）；边界内 0x4CA8D0 起为 0x720 字节的**缩略图/截图列表遍历**：0x4CA520 取列表计数与首项，逐项 [+0x18] 取句柄调 0x4CB1B0（CxImage::Destroy 与 GetWindowRect 同界） |
| 0x4CC5D0 | **主菜单构建（0x120，SEH）**：AfxGetModuleState 取 hInstance → **LoadMenuW(0xC0)**（IAT 0xA599E4）→ CMenu::Attach(0x6830B5)，随后 GetSubMenu 取子菜单、SendMessageA 设置；局部对象 vtable 0xA5CD0C；dossier 字面量 '*7h' 为代码字节误读 |
| 0x4CC6F0 | 主题色 getter：默认 **GetSysColor(COLOR_WINDOW=8)**（IAT 0xA59A28），再经 0x7EBC70 查 **节 'ReportControl'(0xAF06C0)、键 'NoGroupByText'(0xAF10F0)** |
| 0x4CC710 | 主题色 getter：默认 **GetSysColor(COLOR_3DFACE=5)**，再查 **节 'ReportControl'、键 'GroupBoxBack'(0xAF06D0)** |
| 0x4CC730 | OnSize(WM_SIZE)：0x7BCC60 记录后调 0x4CB240 重排；边界内 0x4CC750 为**主窗命令投递**：AfxGetThread→MainWnd→**PostMessage(hwnd, WM_COMMAND=0x111, 0x5B4A, 0)**（IAT 0xA59924） |
| 0x4CD578 | thunk：sub ecx,0xA8 后 jmp 0x4CA3E0（多继承 this 调整跳板） |
| 0x4CD770 | 标量删除析构：置双 vtable 0xAF167C/0xAF1664，0x50F210 基类后按 flag free **0x1108** 字节对象 |
| 0x4CD7D0 | getter：mov eax,0xAF15F8; ret；**该地址为 GBK 串 `自动响应规则`**（0xD7D4 D6AF CFEC D3A6 B9E6 D4F2）——即 AutoResponder 面板标题，dossier 因此无可打印 ASCII |
| 0x4CD7E0 | **跨窗消息转发**：AfxGetThread→MainWnd→**SendMessage(hwnd, 0x85C, 0, 0)**（IAT 0xA5992C）——与批次 46 的 0x4B8B50 消息 0x85C 对应（通知编辑器刷新） |
| 0x4CD810 | **记录表遍历（0x200）**：0x468EA0 以全局 0xBA8F30 + 键 [+0x620] 查上下文（未命中走 0x4CD9E8 出口）；随后遍历 [+0x3C..+0x40] 数组，元素步长由 magic **0x3E0F83E1 sar 5 = /0x84** 给出（0x84 字节记录） |
| 0x4CDAB0 | **主窗命令投递**：AfxGetThread→MainWnd→SendMessage(hwnd, **WM_COMMAND=0x111, 0x8315**, 0)——命令 ID 0x8315（自动化规则相关的菜单/工具栏命令） |
| 0x4CDAE0 | **按序号取记录（0x100）**：虚方法 [+0x1D8](序号) 取条目（≤0 直接返回），再复制 [+0x620] 键串到栈，配合 [+0x638]/[+0x63C] 两个字段组装（0x413420 串构造） |
| 0x4CDBE0 | **按序号取记录并格式化（0x2A7）**：虚方法 [+0x1D8] 取序号，0x4CDEA0 构造记录结构；失败时以 **`'无法发送设置更改，请重试'`(0xAF1624, GBK)** 提示（0x4CDE87 出口） |
| 0x4CE4EF | thunk：sub ecx,0xA8 后 jmp 0x4CD770（多继承 this 调整跳板） |
| 0x4CFE30 | 标量删除析构：0x4CFEA0 析构后按 flag free **0xAA0** 字节对象 |
| 0x4CFEA0 | **多面板视图析构（0x150，SEH）**：主 vtable 0xAF1CC0/0xAF1CA8，依次析构 5 个子对象——+0x9C8（0x7B90D0）、+0x868（0x7F5EC0）、+0x790（0x7B90D0）、+0x6C0 与 +0x5F0（0x7BAE90），含 CGdiObject::DeleteObject + 0x4B5920 GDI 核心（GDI 与子控件集中释放） |

> 五十批合计 1,501 条人工语义；`documented` 255 → **2,034**，`derived` 降至 **1,328**。

### 16.50 批次 51：流量图表统计面板（ChartDomains/ChartDurations）+ 自绘文本视图（30 条）

本批 `0x4CFFF0`–`0x4D6A30`，业务发现集中在**统计图表**与**自绘文本编辑**：

- **图表面板（0x4D2620 / 0x4D2BE0）**：域名维度读 INI 节 **`Settings\ChartDomains`**（空域名显示 `[empty]`，数值 `%.1f kb (%d)`）；耗时维度读 **`Settings\ChartDurations`**，单位 `%I64d ms`，无数据显示 `无等待时间`，tooltip 模板 **`连接中：%I64d 毫秒\n发送：%I64d 毫秒\n等待中：%s\n接收中：%I64d 毫秒`**——四段请求耗时的瀑布描述；列名 `耗时`/`Url`，交互提示 `双击可在主列表中选中`；
- **排序比较器（0x4D3820）**：___RTDynamicCast 动态转换后按 [+0xB0] 字段做整型差——列表数值排序；
- **自绘文本视图族**（0x4D62A0–0x4D6A30）：布局换行计算（0x4D62A0）、整块提交（0x4D64C0）、**全选**（0x4D6580，边界内 0x4D65E0 为 **OpenClipboard/EmptyClipboard/GlobalAlloc** 剪贴板写入）、粘贴合并（0x4D6720）、插入/替换（0x4D68C0）、**字符输入过滤（0x4D6A30，__ismbcprint/__ismbcalpha）**；命中测试用 **PtInRect**（0x4D5280），鼠标跟踪用 **SetCapture/ReleaseCapture/TrackMouseEvent**（0x4D5330）；
- **WindowProc 钩子（0x4D3FF0）**：对 WM_NCCREATE/WM_SYSKEYDOWN/WM_SYSCOMMAND/WM_MOUSEMOVE 等 6 类消息后处理；键盘处理含 **GetKeyState(0x6D='m')** 组合键（0x4D3E60）；**MessageBeep((UINT)-1)** 两处包装（0x4D6100/0x4D6110）。

| addr | 人工语义（批次 51） |
|---|---|
| 0x4CFFF0 | DDX_Control 批量绑定（5 控件）：ID 0x438→[+0x390]、0x471→[+0x460]、0x487→[+0x520]、0x4BF→[+0x5F0]、0x45C→[+0x6C0]（图表面板） |
| 0x4D2588 | thunk：sub ecx,0xA8 后 jmp 0x4CFE30（多继承 this 调整跳板） |
| 0x4D25A0 | 常量 getter：mov eax,2; ret（返回模式/类型枚举 2） |
| 0x4D25B0 | 面板标量删除析构：置双 vtable 0xB0869C/0xB08868，0x42B260 析构 +0x288、0x7B90D0 析构 +0x1B0、0x50D0E0 基类后按 flag free **0x2C0** 字节对象 |
| 0x4D2620 | **域名统计汇总（0x4FF，SEH）**：以 App 对象 profile 读 **`Settings\ChartDomains`**（0xAF1E7C，长 0x15）串；空域名显示 **`[empty]`**(0xAF1E94)，标题为 **`域名`**(0xAF0F7C, GBK, 4 字节)；数值格式 **`%.1f kb (%d)`**(0xAF1E9C)——流量 KB + 请求数；空值走 0xAD965E（空串） |
| 0x4D2BB0 | 转发包装：0x444F80(this=[ebp+8], 参数=[ebp+0xC])（ret 8），无自身逻辑 |
| 0x4D2BC6 | thunk：sub ecx,0xA8 后 jmp 0x4D25B0（多继承 this 调整跳板） |
| 0x4D2BE0 | **耗时统计汇总（0x507，SEH）**：读 **`Settings\ChartDurations`**（0xAF2090，长 0x17）；无数据时文本 **`无等待时间`**(0xAF20A8)，单位格式 **`%I64d ms`**(0xAF20B4)；**tooltip 模板 `连接中：%I64d 毫秒\n发送：%I64d 毫秒\n等待中：%s\n接收中：%I64d 毫秒`**(0xAF20C0, GBK 65B)；列名 **`耗时`**(0xAE9C3C)、**`Url`**(0xAD93F4)，末段提示 **`双击可在主列表中选中`**(0xAF2108) |
| 0x4D30E7 | 边界碎片（起始落在错误路径中段）：push 0x80004005 抛 E_FAIL；主体为 0x4DB 字节的条目渲染/命中测试，经 0x7C9350、0x4B0360 取串后逐行输出 |
| 0x4D3820 | **排序比较器（0xC0）**：___RTDynamicCast 把两参数转成同一类型（RTTI 描述符 0xB9F530/0xB9F1AC），非空则返回 **[this+0xB0] - [other+0xB0]** 的整型差值——按数值字段升/降序排列表项；边界内 0x4D3860 起为主题模式解析（全局 0xBA8EBC，键 0xAF5444） |
| 0x4D39E0 | 标量删除析构：0x7F7EA0 基类后按 flag free **0xC4** 字节对象 |
| 0x4D3A20 | getter：mov eax,0xAF2628; ret（静态结构；实测为非 ASCII 数据） |
| 0x4D3CE0 | **列/视图对象工厂（0xF0，SEH）**：旧 [+0xB8] 经 InternalQueryInterface 释放后置 0；operator new(0xC4)，类型号 = 0xE + ([ebp+8]!=0xC)（即 **0xE/0xF 两种列类型**），vtable 0xAF279C；InvalidateRect 刷新 |
| 0x4D3DD0 | **视图初始化/主题应用（0x90）**：0x7BC570 基类 → 0x4D4880/0x4D4420 两步 → IsWindow 后 **SendMessage(hwnd, 0x1501, 0, 0xAF2490)**（自定义消息 0x1501）；末段取 WM_GETFONT(0x31) 经 CGdiObject::FromHandle 存 [+0x800] 供绘制使用 |
| 0x4D3E60 | **键盘/焦点处理（0x190）**：若 [+0x8D8] 串非空且参数非空则 0x7FC4D0 处理；窗口有效且未禁用（GetStyle & 0x800==0）时对 WM_KEYDOWN(0x100)：**GetKeyState(0x6D='m')** 为负（按下）→ 触发对应命令；含 0x4D62A0/0x4D6580/0x4D65E0 分发 |
| 0x4D3FF0 | **WindowProc 消息钩子（0x90）**：先 CWnd::WindowProc(0x678CAB) 取默认结果；再按消息过滤——**0xB1(WM_NCCREATE)/0xB7/0x104(WM_SYSKEYDOWN)/0x114(WM_SYSCOMMAND, wParam&1)/0x200(WM_MOUSEMOVE)/0x10A**命中则调 0x4D4C80 后处理，其余原样返回 |
| 0x4D5280 | **命中测试/热区判定（0xB0）**：窗口有效、已启用、GetStyle & 0x800==0、标题长度>0 时，0x4D4A80 取热区矩形后调 **PtInRect（IAT 0xA59AF4）**——鼠标是否落在可点击文本内 |
| 0x4D5330 | **鼠标跟踪与捕获（0x3F0）**：SetCapture/ReleaseCapture/**TrackMouseEvent**（IAT）+ IsWindow + SetFocus + CWnd::FromHandle——实现悬停高亮与拖选；0x4D5280 为其中命中判定 |
| 0x4D5960 | 绘制分发（0x140）：按状态调 0x4D6580（复制/全选）、0x4D65E0、0x4D7320、0x4D64C0、0x4D7900——文本视图的多路渲染入口 |
| 0x4D5B50 | **剪贴板/编码转换准备（0x100，SEH）**：**WideCharToMultiByte**（IAT）把宽串转多字节后，0x4139F0/0x4136E0 管理本地串缓冲；配 App 上下文取值 |
| 0x4D5E80 | ATL `CSimpleStringT<wchar_t>::CopyChars`（0x90）：宽字符拷贝，含 __invalid_parameter_noinfo 校验与 XmmCopyUnaligned_0 快速路径 |
| 0x4D6100 | **MessageBeep 包装（2 参版）**：MessageBeep((UINT)-1)（IAT 0xA59B28），ret 8 |
| 0x4D6110 | **MessageBeep 包装（无参版）**：MessageBeep((UINT)-1) |
| 0x4D62A0 | 文本布局（0x220）：GetStyle 判样式后经 0x4D6720/0x4D72F0/0x4D7320/0x4D7550 计算换行与滚动范围，0x4AFF20（CString 索引）参与取字符 |
| 0x4D64C0 | 整块拷贝（0xC0）：[+0x88] 非空时 GetWindowTextA 取全文，复制到内部缓冲并 0x4D7320 刷新视图；SendMessageA 同步滚动条 |
| 0x4D6580 | **全选处理（0x1A0）**：窗口有效、未禁用、有文本时调 0x4D65E0（写入内部选择）+ 0x4D64C0（提交），返回 1；否则虚方法 [+0x11C](0x300) 走默认；边界内 0x4D65E0 为 **OpenClipboard/EmptyClipboard/GlobalAlloc 的剪贴板写入**实现 |
| 0x4D6720 | 粘贴/**剪贴板读取**（0x110）：GetWindowTextA 取现有文本，0x4D7430/0x4D7320 更新，经 0x4D68C0/0x4D6CA0 合并插入（SendMessageA 同步） |
| 0x4D6830 | 样式查询包装（0x90）：GetStyle 后按位判定（0x800 禁用位等）决定是否可编辑 |
| 0x4D68C0 | **插入/替换文本（0x170）**：0x4139F0 预留缓冲 → 逐字符写入，越界抛 E_INVALIDARG；含 0x4D694C 分支（光标位置调整） |
| 0x4D6A30 | **字符输入过滤（0x120）**：**__ismbcprint / __ismbcalpha**（IAT 0x9F99EA/0x9F996C）判可打印/字母，否则虚方法 [+0x174] 判特殊键；命中返回 1（接受输入）——编辑框字符级校验；含 0x4C9260（MakeUpper）调用 |

> 五十一批合计 1,531 条人工语义；`documented` 255 → **2,074**，`derived` 降至 **1,294**。

### 16.51 批次 52：会话文件落盘 + 11 列网格定义 + WebSocket 帧渲染（30 条）

本批 `0x4D6B50`–`0x4DDB30`，三个业务核心：

- **会话文件落盘链**：`0x4D7F80` 以格式串 **`%s\[%d_%s]%s`**(0xAF28B0) / **`%s\[%s]%s`**(0xAF28C4) 拼出「会话号_条目名」路径，段名 `log`(0xAE7FE8)、后缀 `request`(0xAE8058)/`response`(0xAE8060)；`0x4D8A4F` 随后 **CreateDirectoryA** 建目录并把 request/response 正文分别写盘；`0x4D9E00` 以 `HTTPData`(0xAF2A04)/`Http`(0xAD90CC) + `'wb'` 二进制写导出文件（`\t`/`\n` 分列分行）；
- **主列表网格 11 列（0x4DC400）**——列名直接给出字段布局：`#` / `Method` / `Version` / `Url` / **`类型`** / **`状态`** / `Size` / `User` / **`应用程序`** / **`IP 地址`** / **`类型类别（内部）`**（中英混排 GBK）；新增 CRuntimeClass **`CGridServer`**(0xAF2D98/0xAF2FCC)，对象 **0x7A58 字节（约 31KB）**（0x4DC220 工厂）；表头提示 **`按住 Ctrl 可冻结列`**(0xAF2A1C)；
- **WebSocket 帧渲染（0x4DCC70，0xE70）**：`class:websocket` 类名标记 + 数值 `%.0f`/`%.3f`，经 0x503ED0/0x504C40 取帧字段逐帧输出；
- **排序内核**：列表排序谓词 `0x4D7B70` 比较 **[+0x234]/[+0x230]** 双键；std::sort 实例由 `0x4DA530`（introsort）+ `0x4DA9B0`（median-of-3 划分）实现；`0x4DAC30` 为 0xC 字节引用计数节点（计数初值 1），析构内含 **SysFreeString/VariantClear**。

| addr | 人工语义（批次 52） |
|---|---|
| 0x4D6B50 | **字符串填充（0x150）**：取 App 上下文后按 [ebp+0xC] 长度 0x4139F0 预留缓冲，以 [ebp+8] 字节（movsx 有符号）经 memset 型内联填充，XmmCopyUnaligned_0 加速；越界抛错 |
| 0x4D79F0 | **键盘处理续（0x180）**：窗口有效/未禁用/有文本时，对 **WM_KEYDOWN(0x100)** 检 **GetKeyState(0x6D='m')** 负值（按下）→ 调 0x4D62A0(1,1,0x2D)（'-' 缩小字号）；另含 0x4D6580/0x4D65E0 全选与 0x4D7320 刷新分支 |
| 0x4D7B70 | **列表排序谓词（0x410 头部）**：比较两条目 **[+0x234]（主序，如时间/序号）** 与 **[+0x230]（次序，如 ID）**，主序相等时用次序，返回 al=1 表示前者优先；0x4D7BB0 起为同界内的条目取串实现（0x4B0360 取 [+0x28]-0x10 串头，__ismbcspace/__mbsinc 处理多字节空白） |
| 0x4D7F80 | **会话/日志文件命名（0xACF，SEH）**：格式串 **`%s\[%d_%s]%s`**(0xAF28B0) 与 **`%s\[%s]%s`**(0xAF28C4)，段名为 **`log`**(0xAE7FE8) 与后缀 **`request`**(0xAE8058)/**`response`**(0xAE8060)，分隔符 `'.'`(0xAE7184) 与 `'/'`(0xAF28C0)——**按「会话号_条目名」在磁盘上组织 log/request/response 文件**；越界经 AfxThrowInvalidArgException |
| 0x4D8A4F | **文件落盘（0x6A3，SEH）**：**CreateDirectoryA**（IAT）建目录后把 **`request`**/**`response`** 正文分别写盘，路径分隔 `'\'`(0xAED374)/`'/'`(0xAF28C0)；失败抛 E_FAIL / __invalid_parameter；配 0x4B0090/0x4B0110 的串处理 |
| 0x4D911A | 边界碎片（入口落在错误路径中段）：push 0x80004005 抛 E_FAIL；主体经 **CLSIDFromString**（IAT）解析 GUID 串，0x4AFFDE/0x4AFF20 处理串，AfxGetThread 取上下文；dossier 字面量 '.4x' 为代码字节误读 |
| 0x4D9E00 | **HTTPData 导出（0x730）**：以 **`HTTPData`**(0xAF2A04) 为节名、**`Http`**(0xAD90CC) 为前缀，**`'wb'`**(0xAD955C) 二进制写文件，正文以 `'\t'`(0xAE7164) 与 `'\n'`(0xAE6758) 制表/换行；调用 0x427460/0x426D70/0x425600/0x425F90 取会话数据 |
| 0x4DA530 | **introsort（0x480）**：入口取 [ecx] 判空，经 unknown_libname_86/0x4B5500 递归快排+插入排序混合（std::sort 内联实例），比较器由调用方提供 |
| 0x4DA9B0 | **sort 划分/中位数选取（0x260）**：元素跨度 /4 后与 0x28 比较决定小数组路径；以 (n+1)/8*8 取中位、交换（0x4DA9E9/0x4DAA02 两次比较回调）——std::sort 的 median-of-3 划分 |
| 0x4DAC30 | **引用计数节点构造（0x390，SEH）**：operator new(0xC) 后写 [0]=值、[+4]=0、[+8]=1（计数初值 1），存 *this；失败走 throw 路径；析构含 **SysFreeString/VariantClear**（IAT）——COM 串/变体释放 |
| 0x4DAFC0 | getter：mov eax,0xAF2D14; ret（静态结构，首 dword 0x7D84C0 为代码指针） |
| 0x4DB110 | 标量删除析构：0x4DB180 析构后按 flag free（0x411350 对齐释放） |
| 0x4DB180 | **网格/服务器对象析构（0x80）**：主 vtable 0xAF2AA0、+0x80 子对象 0xAF2A40；0x473690 析构 +0x354、free(0x14) [+0x354]、+0x34C GDI（0x4B5920）、0x4C6E60 清 +0x340 容器后 free(0x2C)，末尾 0x7D2EC0 基类 |
| 0x4DB200 | thunk：jmp 0x7E1730（纯跳转，无自身逻辑） |
| 0x4DB210 | **委托转发**：0x7D3C90 处理后取 [+0x35C] 子对象，**jmp [虚表[0]]**（直接尾调第一虚槽） |
| 0x4DBBF0 | **列格式化/提示文本（0x470）**：先 0x7DB740 计算；若 [+0x370] 非空且目标串为空，调 0x4DBC50 判定后写入 **`按住 Ctrl 可冻结列`**(0xAF2A1C, GBK 20B)——列表头交互提示 |
| 0x4DC060 | setter：[ecx+0x250]=参数（CMFCTabCtrl 激活组语义） |
| 0x4DC070 | setter：[ecx+0x210]=参数 |
| 0x4DC080 | getter：返回 [ecx+0x210] |
| 0x4DC090 | 字符串 setter：strlen 内联后 0x413740 赋入 [ecx+0x20C] |
| 0x4DC0D0 | 字符串 getter：[ecx+0x20C]-0x10 → 0x4B0360 → +0x10 写 *out |
| 0x4DC220 | **网格服务器工厂（0xF0，SEH）**：operator new(**0x7A58**) + 0x4E5240 构造，主 vtable 0xAF2DB0、+0x628 子对象 0xAF2DA8——超大对象（约 31KB），主列表网格 |
| 0x4DC310 | **CRuntimeClass getter：返回 0xAF2FCC，首 dword→0xAF2D98 = 'CGridServer'**（deref 证实） |
| 0x4DC320 | 上述网格对象标量删除析构：置双 vtable 0xAF2DB0/0xAF2DA8，0x4E5660 基类后按 flag free **0x7A58**；dossier 字面量 'hXz' 为代码字节误读 |
| 0x4DC370 | **折叠/清理（0x30）**：虚方法 [+0x1E8] 后取 [+0x7A30] 子控件，0x7CEA10 判定有效则 0x7CED90(0) 复位 |
| 0x4DC3A0 | **多子对象复位（0x60）**：依次处理 +0x62C、+0x634、+0x648、+0x650 四处子对象（0x4B5210/0x4E9680/0x4E95F0），再 0x7DE0D0(1) 与 [+0x7A30] 子控件复位——网格重建前的状态清空 |
| 0x4DC400 | **网格列定义（0x410，SEH）**：逐列 operator new(0x108) + 0x7CDD60(7 参，宽度 0x32) 创建，列标题依次为 **`#`**(0xAF4D74)、**`Method`**(0xAE92E0)、**`Version`**(0xAD90D4)、**`Url`**(0xAD93F4)、**`类型`**(0xAF0FD4)、**`状态`**(0xAF4DB0)、**`Size`**(0xAD911C)、**`User`**(0xAD92D0)、**`应用程序`**(0xAF0F0C)、**`IP 地址`**(0xAF4D88)、**`类型类别（内部）`**(0xAF4D94)——11 列，中英混排（GBK）列名直接给出主列表字段布局 |
| 0x4DC810 | 网格初始化（0x460）：0x7CEDD0(1)/0x7CEE70(0xF) 设置子控件样式，[+0x68]=0 后 0x802240/0x8014A0 挂接，[+0x7A28] 同样初始化——列控件与滚动条装配 |
| 0x4DCC70 | **WebSocket 帧渲染/格式化（0xE70）**：字面量 **`class:websocket`**（0x2 处，CSS/类名标记）与 数值格式 **`%.0f`**(0xAEF158)/**`%.3f`**(0xAEF160)；dossier 中 'class:ringW' 为代码字节误读；经 0x503ED0/0x504C40 取 WS 帧字段后逐帧输出 |
| 0x4DDB30 | getter：mov eax,0xAF2FE8; ret（静态数据，实测首 dword 0xC1C1DFB8 非指针）；边界内 0x4DDC30 起为 0x1B0 字节的记录组装（0x468EA0 哈希查表 + 0x472C20 转换） |

> 五十二批合计 1,561 条人工语义；`documented` 255 → **2,112**，`derived` 降至 **1,263**。

### 16.52 批次 53：规则列表对话框 + 主题键谜底 + 显示模式选项（30 条）

本批 `0x4DDCE0`–`0x4E51A0`，中文 UI 密集区：

| VA | GBK 内容 | 用途 |
|---|---|---|
| 0xAF2FFC | `Settings\Highlighting` | 高亮规则 INI 节（0x4DDCE0） |
| 0xAF3018 | `列表打开期间规则发生了变化。将重新加载列表。` | 规则变更 MessageBox（0x4DDD80，标题 `HTTP Debugger`） |
| 0xAF5444 | `主题` | **主题模式 INI 键**——此前数批未解的 0xAF5444 谜底：全局 0xBA8EBC = GetProfileInt('', '主题', 9) |
| 0xAF3828 | `筛选规则` | 过滤规则面板标题（0x4E0C70 getter） |
| 0xAF381C | `已捕获` | 捕获状态标记（0x4E0E90 渲染） |
| 0xAF3E20/34/44 | `头部和内容` / `仅头部` / `仅内容` | **显示范围三选项**（0x4E40B0 经 LB_ADDSTRING=0x143 填入） |

- **规则活跃性判定（0x4E1350）**：全局 0xBA8F30 记录集按 **/0x88** 步长（magic 0x78787879）遍历，全部 [+0x6C]==0 且 [0]==0 时返回 1（无一命中）；
- **主窗命令**：0x4DDD80 发 **WM_COMMAND 0x8279**（规则重载）；0x4E0C40 发消息 **0x85B**（编辑器族 0x85C 前一号）；0x4E0D90 以 **RedrawWindow(hwnd,NULL,NULL,0x105)** 全区强制刷新；
- **宽字符分词器（0x4E4618 边界内 0x4E4630）**：_iswpunct/_iswspace 分类切词；**空态判定（0x4E5130）**：6 个偏移字段全零 + [0x1A8]/[0x1AC]≤0 + [0x1B0]==[0x1B4] 的门条件；4 组 DDX 绑定（0x4DEE30/0x4E26B0/0x4E4020/0x4E4970）。

| addr | 人工语义（批次 53） |
|---|---|
| 0x4DDCE0 | **高亮规则读取（0xA0，SEH）**：取 App 上下文后写值串，模板 **`Settings\Highlighting`**(0xAF2FFC，长 0x15)——高亮规则列表的 INI 持久化节 |
| 0x4DDD80 | **规则变更通知**：AfxGetThread→MainWnd 后 **SendMessage(hwnd, WM_COMMAND=0x111, 0x8279, 0)**；边界内 0x4DDDB0 起为处理体：规则序号比较后以 **`列表打开期间规则发生了变化。将重新加载列表。`**(0xAF3018, GBK) 弹 **MessageBoxA**（标题 `HTTP Debugger`）并调 0x4DCC70 重建 |
| 0x4DE9F0 | **规则对话框构造（0x260，SEH）**：CDialog(0x56CD30, 模板 0xB2)，双 vtable 0xAF35B4/0xAF359C，[+0x1A0]=1、+0x1B8 SSO 初始化（cap 0xF） |
| 0x4DEE30 | DDX_Control 批量绑定：ID 0x47C→[+0x1F8]、0x452→[+0x2C8]、0x481→[+0x388]、0x476→[+0x460]、0x475→[+0x598]（规则编辑对话框控件） |
| 0x4E0620 | **子对话框编辑流程（0x220，SEH）**：**SendMessage(hwnd, 0x147=WM_SETREDRAW)** 关重绘 → GetDlgItemTextA(0x437) 取文本 → **DoModal**(0x672E28) 弹嵌套对话框 → SetDlgItemTextA 回写 → 0x562D90/0x562F40 构建查询；主题键 **`主题`**(0xAF5444) 在边界内被 GetProfileIntA 读取 |
| 0x4E0B30 | getter：mov eax,0xAF3A8C; ret（静态结构，首 dword 0x50FAF0 为代码指针） |
| 0x4E0B40 | 标量删除析构：0x4E0B80 析构后按 flag free **0x1250** 字节对象 |
| 0x4E0B80 | **大视图析构（0xC0，SEH）**：主 vtable 0xAF3868/0xAF3850，0x4B50D0 释放 +0x1248 子对象（0x18 字节），??_M 数组析构 + 0x7F3300/0x50F210 基类链 |
| 0x4E0C40 | 跨窗消息转发：AfxGetThread→MainWnd→**SendMessage(hwnd, 0x85B, 0, 0)**（编辑器消息族 0x85C 的前一号） |
| 0x4E0C70 | getter：mov eax,0xAF3828; ret；**该处为 GBK 串 `筛选规则`**（`C9B8 D1A1 B9E6 D4F2`）——筛选/过滤规则面板标题 |
| 0x4E0D90 | **视图刷新（0x100）**：IsWindow([+0x1110]) 后虚方法 [+0x30] 取内容 → 0x4F74C0 → **RedrawWindow(hwnd, NULL, NULL, 0x105)**（IAT 0xA599B0；0x105=RDW_INVALIDATE|RDW_FRAME|RDW_UPDATENOW|RDW_ALLCHILDREN）；配 MoveWindow |
| 0x4E0E90 | **渲染调度（0x4A0）**：7F5910 取绘制参数，0x56D1E0 处理，GetProfileIntA 读 **`主题`**(0xAF5444)（section 空 0xAD965E），7DF710/0x4E1100 绘制；**RedrawWindow + IsWindow/SendMessageA** 刷新链；边界内含 **`已捕获`**(0xAF381C, GBK) 标记文本——**主题模式 INI 键谜底：全局 0xBA8EBC = GetProfileInt('', '主题', 9)** |
| 0x4E1330 | 状态查询包装：0x4E1350 判定后以结果调 0x4E1100（渲染调度） |
| 0x4E1350 | **规则活跃性判定（0x90）**：0x468EA0 以全局 0xBA8F30 + 键 [+0x620] 取记录集，元素数 = ([+0x34]-[+0x30]) × **0x78787879 sar 6 = /0x88**；逐条（0x88 步长）检查 [+0x6C]==0 且 [0]==0——**全部规则未命中返回 1，任一活跃返回 0** |
| 0x4E13E0 | **记录渲染（0x200）**：0x468EA0 查表后 0x4E0840/0x4E1100 输出，0x4E14EF 为内部块；空串分支 0xAD965E |
| 0x4E2380 | **键拷贝工厂（0x20）**：0x4C1980 分配后 word[+0xC]=0、把参数两个 dword 拷到 [+0x10]/[+0x14]（键对复制） |
| 0x4E23A0 | thunk：sub ecx,0xA8 后 jmp 0x4E0B40（多继承 this 调整跳板） |
| 0x4E26B0 | DDX_Control 批量绑定：ID 0x46F→[+0x1D0]、0x471→[+0x2A0]、0x487→[+0x360]、0x470→[+0x430]、0x4C4→[+0x4F0] |
| 0x4E3EC0 | 标量删除析构：0x4E3F00 析构（含全局当前对话框 0xBA8CD4 比较、CGdiObject::DeleteObject）后按 flag free **0x6A0** |
| 0x4E4020 | DDX_Control 批量绑定：ID 0x3FA→[+0x1B0]、0x3FE→[+0x280]、0x3FC→[+0x340]、0x3FD→[+0x418]、0x3FB→[+0x4F0]、2→[+0x5C8]（6 控件） |
| 0x4E40A0 | getter：mov eax,0xAF3E54; ret（静态结构，首 dword 0x56CD20 为 MFC 函数表）；该地址本身为 GBK 串 **`头部和内容`** 的附近数据 |
| 0x4E40B0 | **显示模式列表填充（0x80）**：依次 **SendMessage( hwnd, 0x143=LB_ADDSTRING, 0, 串)** 填入三项——**`头部和内容`**(0xAF3E20, GBK)、**`仅头部`**(0xAF3E34)、**`仅内容`**(0xAF3E44)——即报文查看的显示范围选项 |
| 0x4E4130 | **对话框数据收集（0x4E8）**：入口 jmp 0x4E4140（实函数起始）；IsDlgButtonChecked 取复选态 + GetDlgItemTextA 取文本，0x4B5840 汇总——确定按钮时的数据回读 |
| 0x4E4618 | 入口 nullsub（ret 0x10）；边界内 0x4E461B 抛 E_INVALIDARG(0x80070057)、0x4E4630 起为**宽字符分词器**：遍历 [+0x40..0x44] 数组，取 [esi+0x18]/[esi+0x1C] 子串，**_iswpunct/_iswspace**（IAT 0x9F9C0A/0x9F9C1D）分类切分词元；0x567BA0 为单字符处理 |
| 0x4E4830 | 标量删除析构：0x4E4870 析构（7B90D0/7BAE90 双基类）后按 flag free **0x808** 字节对象 |
| 0x4E4970 | DDX_Control 批量绑定：ID 0x3F6→[+0x1A8]、0x3FA→[+0x228]、0x3FC→[+0x2F8]、0x3FD→[+0x3D0]、0x3F8→[+0x4A8] |
| 0x4E4A10 | getter：mov eax,0xAF4074; ret（静态结构，首 dword 0x56CD20） |
| 0x4E4A20 | **对话框确认（0x610）**：0x7BCC20 后 IsWindow 校验 → **CheckDlgButton**/SetFocus → CDialog::OnOK(0x673365)；0x4E4AA0 为内部处理块——设置对话框的保存路径 |
| 0x4E5130 | **空态判定（0x70）**：[ecx+0xCC/0xE0/0xF8/0x110/0x128] 全为 0 且 [+0x1A8]/[+0x1AC] ≤0 且 [+0x1B0]==[+0x1B4] 时返回 1——视图/缓存是否为空的门条件 |
| 0x4E51A0 | **轻量构造（0x90）**：App 上下文虚方法 [+0xC]+0x10 写 [esi]（回调指针），0x4AFFDE 宽串处理，E_FAIL 抛错路径 |

> 五十三批合计 1,591 条人工语义；`documented` 255 → **2,148**，`derived` 降至 **1,230**。

### 16.53 批次 54：条目行标签 + 聚合统计节点族 + map 内核三例（30 条）

本批 `0x4E5230`–`0x4EB2D0`：

- **条目行标签（0x4E7B30）**：三档判定——`[+0x26C]` 非零用 `[+0x9C]` 自带文本；`[+0x264]` 非零标 **`由 HTTP Debugger 修改`**(0xAF42D4)（U+7531 '由'，21B）；否则标 **`出站连接`**(0xAF42F0)；空态提示 **`点击打开消息窗格。`**(0xAF4304)；INI 节 **`Layout\GridControl`**(0xAF42C0) 在同区；
- **聚合统计主流程（0x4E8540）**：0x4E97A0 按键查找/插入 + 0x4EA690 建 0x38 节点（六字段清零）+ 0x4EA690/0x4EA6E0 更新记录——按 URL 键聚合；**map 内核三例**：0x20 节点（0x4EA080）/0x38 节点（0x4EA040）空树分配 + 0x4EA460 插入（'map/set<T> too long'）+ 0x4E9810 三指针 move 语义；
- **消息路由（0x4E63A0）**：___RTDynamicCast 动态转换后虚槽分派（MFC 消息映射机制实证）；**定时器（0x4E9060）**：SetTimer(id=5)/KillTimer/IsWindowVisible——列表延迟刷新；**滚动条切换（0x4E61A0）**：EnableScrollBar；**接口构造（0x4EA0F0）**：vtable 0xAF4344 + **std::locale::_Init**。

| addr | 人工语义（批次 54） |
|---|---|
| 0x4E5230 | getter：mov eax,0xAF4584; ret（静态结构，首 dword 0x7CFCE0 为代码指针） |
| 0x4E5530 | 标量删除析构：0x4E5660 基类后按 flag free **0x7A28** 字节对象（网格服务器族）；dossier 字面量 'h(z' 为代码字节误读 |
| 0x4E5C50 | 虚表转发：mov eax,[ecx]; jmp [eax+0x1E8]（直接尾调虚槽 0x1E8） |
| 0x4E6100 | **网格列控件初始化（0xA0）**：0x7D4600 初始化 [+0x658] 网格，再对 [+0x7A1C] 子控件 0x7CEDD0(1)/0x7CEE70(0xF) 设样式，0x802240/0x8014A0 挂接，末段 0x801510 释放 [+0x24]/[+0x28] 两处对象 |
| 0x4E61A0 | **滚动条/布局切换（0x50）**：按 [ebp+8] 分支对 [+0x658]→[+0x124] 调 0x7E4EC0(1/0) 切换，再 **EnableScrollBar(hwnd, arg, 0/1)**（IAT 0xA59A04），最后虚方法 [+0x190] 通知 |
| 0x4E61F0 | **三层解引用 getter**：[[[ecx+0x658]+0x124]+0xB8]——取当前编辑/查看上下文对象 |
| 0x4E63A0 | **消息路由（0x60）**：虚方法 [+0x208](wParam) 取目标，**___RTDynamicCast**(RTTI 0xB9F1AC/0xB9F21C) 转成指定类型后 jmp 虚方法——MFC 消息映射的动态类型分派 |
| 0x4E6560 | OnSize(WM_SIZE) 处理（0x380）：0x7D09E0 记录尺寸 → 0x4E6400 子窗布局 → 0x4E6A90/0x7E15B0/0x7E5B10 重排 |
| 0x4E68E0 | **视图切换（0x1B0）**：0x4E6910 处理输入后取 [+0x658] 虚方法 [+0x178](1, [ebp+0x10]) 切换视图模式；0x4E6910 内为 0x7E5A30/0x7E6710/0x7E66C0 的上下文解析 |
| 0x4E7B30 | **条目渲染分派（0x70）**：参数对象 [+0x26C] 非零时取 [+0x9C]（cap>=0x10 取堆指针）作为文本调 0x4E7BA0(0,1)；否则 [+0x264] 非零 → 0x4E7BA0(3,1,**`由 HTTP Debugger 修改`**(0xAF42D4))；再否则 0x4E7BA0(-1,1,**`出站连接`**(0xAF42F0))——条目行标签判定 |
| 0x4E7BA0 | **行绘制（0x210）**：按 [ebp+8] 选择颜色/图标，0x4E6A90/0x7E5AB0 取上下文，0x4E7F30/0x7E15C0 绘制，0x463E50 收尾；配 **`点击打开消息窗格。`**(0xAF4304, GBK 18B) 的提示文本——空态引导 |
| 0x4E7DB0 | **选择/范围处理（0x140）**：0x4E6AE0 取范围，0x4EA960/0x4E97A0 查找并更新选中集合 |
| 0x4E8190 | **上下文重建（0x1C0，SEH）**：0x7E15B0 取上下文 → 0x4E80A0 处理 → 0x8083F0 装配 → 0x4C15F0 有效性检查，失败路径 0x4E8301 |
| 0x4E8540 | **表格批量更新（0x780）**：0x4E97A0 查找键后 0x4EA690/0x4EA6E0 创建/更新记录，0x4E8760 为内部循环体——按 URL/路径键聚合统计的主流程 |
| 0x4E8CC0 | **文本取值（0x38D，SEH）**：参数为空时取 App 上下文；否则按对象 [+0x268] 分支取值，含 0x4E5030/0x4E5130（空态判定）；**IsRectEmpty/InvalidateRect** 刷新 |
| 0x4E9060 | **定时器（0x80）**：若 [+0x7A0C] 为 0 则 **SetTimer(hwnd, 5, [ebp+8], NULL)**（IAT 0xA59928）并记录；WM_TIMER(id=5) 时 **KillTimer**（0xA59918）+ IsWindowVisible（0xA59A00）判定后重绘——列表延迟刷新 |
| 0x4E97A0 | **map 按键查找/插入（0x70）**：以键 [+0x10] 红黑树下行（哨兵 +0xD），命中返回 [+0x14]；未命中 0x4C16D0 建节点、0x4EB010 插入后返回新值地址 |
| 0x4E9810 | **三指针移动语义（0x60）**：把源三 dword 拷入目标并把源清零，返回目标——vector/map 的 move 构造 |
| 0x4EA040 | **空 map 头分配 A（0x20）**：operator new(**0x38**) 三指针自指 + word[+0xC]=0x0101（0x38 字节节点树） |
| 0x4EA080 | **空 map 头分配 B（0x20）**：operator new(**0x20**) 三指针自指 + word[+0xC]=0x0101（0x20 字节节点树） |
| 0x4EA0C0 | 标量删除：test byte [ebp+8] 后 free(8)（8 字节对象） |
| 0x4EA0E0 | getter：mov eax,0xB9F8C8; ret（静态数据地址） |
| 0x4EA0F0 | **接口对象构造（0x2F0）**：目标 [eax]=vtable 0xAF4344、[eax+4]=this[+4]；主体 0x4EA110 起为 0x4EA420 取 locale/上下文后经 0x461990/0x41D1F0/0x4668E0 组装——含 **std::locale::_Init**（IAT 0x9E41E3）的本地化初始化 |
| 0x4EA3E0 | 虚表转发：[ecx+4]→[+0x658] 后 jmp 虚槽 [+0x180]（三跳取上下文再尾调） |
| 0x4EA440 | 节点析构：0x4E77C0 析构 +0x10 子对象后 free **0x40** 字节节点 |
| 0x4EA460 | **map 节点插入（0x230）**：节点数上限检查，越限抛 **'map/set<T> too long'**；插首/插尾三指针改链 + 重平衡 |
| 0x4EA690 | **记录节点构造（0x2D0）**：0x4EB290 分配 0x38 节点，word[+0xC]=0、键 [+0x10] 取自 [[ebp+0xC]]，[+0x18..+0x30] 六个字段清零——聚合统计记录初始化（ret 0xC） |
| 0x4EB290 | **0x38 节点分配（0x20）**：operator new(0x38) 后三指针全部指向 [esi]（自指哨兵），返回新节点 |
| 0x4EB2B0 | 0x38 节点释放：free([ebp+8], 0x38) |
| 0x4EB2D0 | **0x20 节点分配（0x20）**：operator new(0x20) 后三指针自指（0x20 字节 map 节点树） |

> 五十四批合计 1,621 条人工语义；`documented` 255 → **2,184**，`derived` 降至 **1,200**。

### 16.54 批次 55：三个网格视图（QuickFilter/Stream/Structure）+ 字体缓存 + 结构树内核（30 条）

本批 `0x4EB2F0`–`0x4F0D20`，**三个新 CRuntimeClass**（均 deref 证实）：

| getter | CRuntimeClass | name VA | 类名 | 对象大小 |
|---|---|---|---|---|
| 0x4EBC00 | 0xAF47F0 | 0xAF45F0 | `CGridQuickFilter` | 0x73A0 |
| 0x4EC2C0 | 0xAF4A7C | 0xAF480C | `CGridStream` | 0x7A68 |
| 0x4EE0F0 | 0xAF4D58 | 0xAF4A98 | `CGridStructure` | 0x7A48 |

- **流视图（WebSocket 帧时间轴）**：列 **`#` / `偏移` / `偏移（秒）` / `耗时（秒）`**（0x4EC3B0）；渲染主函数 **0x4ECF60（0x10B0 字节，全档案最大函数之一）**：**_ultod3_uint32** 无符号 64 位除法取时间刻度，`%.0f`/`%.3f` 数值格式，逐帧绘制；
- **结构视图**：列 **`域名`/`数量`**（宽 0x168）；0x1410 字节结构树渲染（0x4EE4C0）+ 键值行渲染（0x4EFD40）；**结构树内核**：字符串键 map 查找（__mbscmp，0x4F00E0）、节点工厂（0x4F0290）、**递归销毁**（0x4F0047/0x4F0080）与容器清空（0x4EF8D0）；
- **JSON 对象成员插入**（0x4EB6B0/0x4EB940）：配 0x41F730/0x41F6D0 值构造，上限 'map/set<T> too long'；**字体缓存 map**（0x4F06B0，GetObjectA/CreateFontIndirectA 以 LOGFONT 为键）与字体取值链（0x4F0D20）；0x4F0D70 边界再次出现主题键 `主题`(0xAF5444) 解析。

| addr | 人工语义（批次 55） |
|---|---|
| 0x4EB2F0 | 0x20 节点释放：free([ebp+8], 0x20) |
| 0x4EB310 | **map 节点插入（0x3A0）**：节点数上限检查，越限抛 **'map/set<T> too long'**；插首/插尾三指针改链 + 沿父链重平衡 |
| 0x4EB6B0 | **JSON 对象成员插入 A（0x290）**：读 [ecx+4] 成员数，0x41F730/0x41F6D0 构造 JSON 值节点后插入，上限检查抛 **'map/set<T> too long'**，0x4EB2F0 释放 0x20 节点 |
| 0x4EB940 | **JSON 对象成员插入 B（0x290）**：同 0x4EB6B0 结构，改用 0x4C19A0 的节点构造——两组 JSON 对象构建器（键短/键长路径） |
| 0x4EBC00 | **CRuntimeClass getter：返回 0xAF47F0，首 dword→0xAF45F0 = 'CGridQuickFilter'**（deref 证实） |
| 0x4EBC10 | getter：mov eax,0xAF476C; ret（静态结构，首 dword 0x675D05 为代码指针，非 CRuntimeClass） |
| 0x4EBC20 | 快速过滤器标量删除析构：0x4EBC60 析构后按 flag free **0x73A0** 字节对象 |
| 0x4EC190 | getter：返回 [ecx+0x7A30]（当前子视图指针） |
| 0x4EC1A0 | **网格流视图工厂（0x120，SEH）**：operator new(**0x7A68**) + 0x4E5240 构造，主 vtable 0xAF4860、+0x628 子对象 0xAF4858 |
| 0x4EC2C0 | **CRuntimeClass getter：返回 0xAF4A7C，首 dword→0xAF480C = 'CGridStream'**（deref 证实） |
| 0x4EC2D0 | 网格流视图标量删除析构：置双 vtable 0xAF4860/0xAF4858，0x4E5660 基类后按 flag free **0x7A68**；dossier 字面量 'hhz' 为代码字节误读 |
| 0x4EC320 | 折叠/清理：虚方法 [+0x1E8] 后取 [+0x7A44] 子控件，0x7CEA10 判定有效则 0x7CED90(0) 复位 |
| 0x4EC350 | 多子对象复位：+0x62C/+0x634/+0x648/+0x650（0x4B5210/0x4E9680/0x4E95F0 链），0x7DE0D0(1) 后复位 [+0x7A44]——WebSocket 流视图重建前的清空 |
| 0x4EC3B0 | **流视图列定义（0xBB0，SEH）**：逐列 new(0x108)+0x7CDD60 创建，列标题含 **`#`**(0xAF4D74)、**`偏移`**(0xAF4D78)、**`偏移（秒）`**(0xAF4818)、**`耗时（秒）`**(0xAF4828)——**WebSocket/流帧时间轴列**（相对偏移与耗时，秒制） |
| 0x4ECF60 | **流帧渲染（0x10B0，最大函数之一）**：**`_ultod3_uint32`** 无符号 64 位除法取时间刻度，0x503340/0x503E30/0x504C40 取帧字段，数值格式 **`%.0f`**/**`%.3f`**，类名 **`class:websocket`**/**`class:ringW`**（CSS 标记；'class:ringW' 系代码字节误读）；逐帧绘制时间轴 |
| 0x4EE010 | **结构视图工厂（0xE0，SEH）**：operator new(**0x7A48**) + 0x4E5240 构造，主 vtable 0xAF4B30、+0x628 子对象 0xAF4B28；含 0x4C16B0 空树节点分配 |
| 0x4EE0F0 | **CRuntimeClass getter：返回 0xAF4D58，首 dword→0xAF4A98 = 'CGridStructure'**（deref 证实） |
| 0x4EE100 | **动态创建表 getter：返回 0xAF4D50，首 dword = 0x4E5230**（指向本类 getter 代码地址）——MFC IMPLEMENT_DYNCREATE 风格的类描述结构 |
| 0x4EE110 | 结构视图标量删除析构（0x80）：vtable 0xAF4B30/0xAF4B28，0x4F0130 清理 [+0x7A28]（0x18 字节）后 free，0x4E5660 基类，末按 flag free **0x7A48**；dossier 字面量 'hHz' 为代码字节误读 |
| 0x4EE190 | **结构视图列定义（0x170）**：new(0x108)+0x7CDD60 建列，标题 **`域名`**(0xAF0F7C, GBK)、**`数量`**(0xAF4D80)，宽度 0x168——结构统计列 |
| 0x4EE300 | **结构视图初始化（0x1C0）**：对 [+0x7A1C]/[+0x7A34] 两子控件 0x7CEDD0/0x7CEE70 设样式、0x802240/0x8014A0 挂接，[+0x68]=0 清零 |
| 0x4EE4C0 | **结构树渲染（0x1410）**：0x7E5A30/0x7E6710/0x7E66C0 取上下文与节点，**`%.0f`/`%.3f`** 数值格式，0x4C15F0 有效性检查；逐层输出 JSON 结构节点（含 'class:ringW' 误读字节） |
| 0x4EF8D0 | **结构容器清空（0x80）**：虚方法 [+0x1E8] 后取 [+0x7A28] 容器，0x4F0080 递归销毁全部节点，哨兵三指针复位、计数清零 |
| 0x4EF950 | 结构视图重置（0x3F0）：+0x62C/+0x634/+0x648/+0x650 四处子对象析构，0x7DE0D0(1)，0x4F0047 清空映射表——重新解析前的准备 |
| 0x4EFD40 | **键值行渲染（0x307）**：0x7E15C0 取上下文、0x7DF710 取值、0x4BCF60/0x7E55C0 构造条目，数值 **`%.0f`/`%.3f`**——结构树中键值对行输出 |
| 0x4F0047 | **结构树递归销毁（0x99）**：入口判断哨兵字节 [+0xD]，沿子树递归调 0x4F0080 后经 0x4F0130 释放；尾部 0x4F006A 为 E_FAIL 抛错路径 |
| 0x4F00E0 | **字符串键 map 查找（0x1B0）**：以 **[+0x10] 处的 CString** 与目标键经 **__mbscmp** 比较做红黑树下行，命中返回节点区间指针（[ebp+8] 写 out）；键为空抛 E_FAIL |
| 0x4F0290 | **字符串键节点工厂（0x420，SEH）**：0x4C1980 建节点、word[+0xC]=0，键取自 [[ebp+0xC]] 的串头（0x4B0360 取 +0x10 数据指针），失败 __CxxThrowException |
| 0x4F06B0 | **字体缓存 map 插入（0x670）**：节点数上限抛 **'map/set<T> too long'**；IAT 引用 **GetObjectA/CreateFontIndirectA**——以 LOGFONT 为键的字体缓存表 |
| 0x4F0D20 | **字体取值链（0x310）**：[esi+4] 非空时以 ([+4], 6=OEM_FIXED_FONT/字节数) 调 IAT 0xA59260，非空经 **CGdiObject::FromHandle** 包装 → 0x4F0C80 判等 → 虚方法 [+0x28] 提交；边界内 0x4F0D70 为**主题模式解析**（全局 0xBA8EBC + 键 **`主题`**(0xAF5444)），并含 GetCurrentObject/GetTextExtentPoint32W 的文本度量 |

> 五十五批合计 1,651 条人工语义；`documented` 255 → **2,215**，`derived` 降至 **1,170**。

### 16.55 批次 56：内置调试 CA 证书链 + RestartManager 位域 + HttpModifier 面板（30 条）

本批 `0x4F16E0`–`0x4F85A0`，**本期最重要的业务发现**：

- **内置调试 CA（0x4F6054 边界内 0x4F6060）**：证书名 **`HTTP DEBUGGER CA for DEBUG ONLY`**(0xAF57C4, 31B)；安装流程经 **CreateThread** 后台执行（Enter/LeaveCriticalSection 保护），成功后提示 **`证书安装成功。\n现在可以检查 HTTPS 流量。\n\n证书名称：\n%s\n\n证书文件保存位置：\n%s`**(0xAF57E8, GBK 78B)——HTTPS 解密所用 CA 的生成/安装入口；
- **CWinApp RestartManager 位域**（`0x4F7CA0`–`0x4F7D00`，7 个函数）：[+0xAC] 标志字位含义全部落定——**RestartManager=1 / AppRecovery=2 / AutosaveAtRestart=4 / AutosaveAtInterval=8 / ReopenPrevious=0x10 / RestoreAutosaved=0x20**；恢复 ping 间隔 **5000ms**（0x1388）；
- **HttpModifier 面板**：标题 **`修改规则`**(0xAF5D14, GBK)、INI 节 **`Settings\HttpModifier`**(0xAF5D20)；对话框初始化（0x4F2C30 边界内）调 0x459C80（IPC 客户端族）；
- **编辑器消息族补全**：0x4F85A0 发 **0x85D**（与 0x85B/0x85C 成三连号，均投递到主窗）；**OnCtlColor**（0x4F2DB0 边界内）：GetClassNameA 对 `Static`/`Button` 分类着色 + GetStockObject 画刷；**CString 截断**（0x4F7D80，__mbscmp_l 定位，E_INVALIDARG 保护，边界内 `Invalid DateTime` + VarUdateFromDate）。

| addr | 人工语义（批次 56） |
|---|---|
| 0x4F16E0 | 绘制链（0x360）：取 [+0xB4] 串头经 0x4B0360，0x4BA940 绘制，0x4B5920 GDI 释放，0x7CBCC0 收尾——面板内容绘制 |
| 0x4F1A40 | **圆角卡片绘制（0x7E0）**：**RoundRect** / **DrawTextW** / **IsRectEmpty** / **PtInRect**（IAT）组合，`class:Path` 为绘图路径标记；含 boost::exception 析构链（0x7C9760/0x4BCCC0） |
| 0x4F2220 | **路径/矩形记录构造（0x390，SEH）**：0x4BACC0（DDX_Text 族）取值后 0x413740 写串，`class:Path` 标记载荷，失败抛 E_FAIL |
| 0x4F25B0 | 字符串 getter：[ecx+0xB8]-0x10 → 0x4B0360 → +0x10 写 *out |
| 0x4F25E0 | 标量删除析构：0x7C98B0 基类后按 flag free **0x2C** 字节对象 |
| 0x4F2620 | 标量删除析构：0x80BA00 基类后按 flag free **0x554** 字节对象 |
| 0x4F2790 | 空实现：xor eax,eax; ret 0x1C（7 参数返回 0 的虚方法桩） |
| 0x4F27A0 | getter：返回 [ecx+0x380] |
| 0x4F27B0 | **任务/线程对象（0x380）**：0x41BA70 取任务上下文，operator new 节点，0x417860 两处队列操作，**CloseHandle**（IAT）释放句柄——后台任务封装 |
| 0x4F2B30 | 标量删除析构：0x4F2B70 析构后按 flag free **0x2A8** 字节对象 |
| 0x4F2B70 | 对话框/面板析构（0xA0）：0x7B8F40 → 0x565740 → **CGdiObject::DeleteObject** → 0x4B5920 GDI 核心 → 0x7C2EF0 基类 |
| 0x4F2C10 | DDX_Control：ID 1→[+0x1D0] |
| 0x4F2C30 | getter：mov eax,0xAF5A90; ret（静态结构，首 dword 0x56CD20 为 MFC 函数表）；边界内 0x4F2C40 起为 HttpModifier 对话框初始化（AfxGetModuleState + 0x565180 + **0x459C80**（IPC 客户端族）+ GetDlgItem） |
| 0x4F2DA0 | ??_9CNewTypeDlg 向量删除析构 thunk：jmp [eax+0x180] |
| 0x4F2DB0 | CPropertyPage::OnReset thunk：jmp [eax+0x184]；边界内 0x4F2DC0 为 **OnCtlColor 实现**：CWnd::OnCtlColor 后按 **GetClassNameA** 结果与 **`Static`**(0x…)/**`Button`** 比对，**GetStockObject**（画刷）返回，含 GetCursorPos/GetCapture/SetBkMode——控件着色 |
| 0x4F31A0 | 标量删除析构：0x4F2A50 析构后按 flag free **0x13C**；边界内 0x4F31E0 为含 **EnterCriticalSection/SetEvent/PostMessageA** 的跨线程通知体 |
| 0x4F4F12 | 边界碎片（起始落在错误路径中段）：push 0x80004005 抛 E_FAIL + __invalid_parameter；实函数 0x4F4F30 起含 **CreateThread**（IAT）的工作线程创建 |
| 0x4F6054 | 入口为 nullsub（ret）；0x4F6055 为 E_FAIL 抛错；**实函数 0x4F6060 起为证书安装对话框（0x4AC）**：取全局 0xBA8ECC 后经 **CreateThread** 后台安装，Enter/LeaveCriticalSection 保护，**证书名 `HTTP DEBUGGER CA for DEBUG ONLY`**(0xAF57C4, 31B)**，并提示 **`证书安装成功。\n现在可以检查 HTTPS 流量。\n\n证书名称：\n%s\n\n证书文件保存位置：\n%s`**(0xAF57E8, GBK 78B) |
| 0x4F7C92 | thunk：sub ecx,0xA8 后 jmp 0x4F2B30（多继承 this 调整跳板） |
| 0x4F7CA0 | CWinApp::GetApplicationRecoveryPingInterval：返回 **0x1388 = 5000 ms**（恢复轮询间隔） |
| 0x4F7CB0 | CWinApp::RestoreAutosavedFilesAtRestart：返回 [+0xAC] & **0x20** |
| 0x4F7CC0 | CWinApp::ReopenPreviousFilesAtRestart：返回 [+0xAC] & **0x10** |
| 0x4F7CD0 | CWinApp::SupportsAutosaveAtInterval：返回 [+0xAC] & **8** |
| 0x4F7CE0 | CWinApp::SupportsAutosaveAtRestart：返回 [+0xAC] & **4** |
| 0x4F7CF0 | CWinApp::SupportsApplicationRecovery：返回 [+0xAC] & **2** |
| 0x4F7D00 | CWinApp::SupportsRestartManager：返回 [+0xAC] & **1**——上六者共用 [+0xAC] 标志字的位域：**RestartManager=1 / AppRecovery=2 / AutosaveAtRestart=4 / AutosaveAtInterval=8 / ReopenPrevious=0x10 / RestoreAutosaved=0x20** |
| 0x4F7D80 | **CString 按索引截断（0x315）**：参数 -1 时以 **__mbscmp_l**（IAT 0x9F90E9）配合 [-8] 长度定位；越界或负值抛 **E_INVALIDARG**；合法时写 [-0xC]=新长度并把 [idx] 置 0（尾部截断）；边界内含 `Invalid DateTime` 与 **VarUdateFromDate**（COM 日期规范化） |
| 0x4F8540 | 标量删除析构：置双 vtable 0xAF5D58/0xAF5D40，0x50F210 基类后按 flag free **0x1108** |
| 0x4F8590 | getter：mov eax,0xAF5D14; ret；**该处为 GBK 串 `修改规则`**（`D0DE B8C4 B9E6 D4F2`）——HttpModifier 面板标题；紧随其后的 0xAF5D20 为 **`Settings\HttpModifier`**（INI 节） |
| 0x4F85A0 | 跨窗消息转发：AfxGetThread→MainWnd→**SendMessage(hwnd, 0x85D, 0, 0)**（编辑器消息族 0x85B/0x85C/0x85D 连续三号） |

> 五十六批合计 1,681 条人工语义；`documented` 255 → **2,250**，`derived` 降至 **1,138**。

### 16.56 批次 57：HTTPSubmitter 提交器（GET 构建 + WinHTTP 收流）+ HttpModifier 面板（30 条）

本批 `0x4F87A0`–`0x5009C0`，两大功能区全部落定：

- **HTTPSubmitter（HTTP 重放/提交器）**：INI 节 **`Settings\HTTPSubmitter`**；**GET 请求构建器**（0x4FD920 边界内 0x4FDA60）——`User-Agent: ` + `\r\nAccept: */*` + `GET` + `http://` 拼接；**InternetCrackUrlA** 拆 URL 后按端口 **80/443** 决定 Host 头（`%s:%d`）；代理三键 **`ProxyMode`/`ProxyServer`/`ProxyPort`**（**WinHttpOpen**）；接收主循环用 **WinHttpQueryHeaders/WinHttpReadData**，阶段提示全中文 GBK：**`正在接收响应头部…`/`正在接收响应内容…`/`响应接收完成。发送方式：`/`正在连接 `+` ...`/`正在发送请求头部…`**，HTTP 版本判定 `HTTP/2`/`HTTP/1.1`，超限提示 **`请求正文过大，无法保存（上限 4 KB）`**；12 控件 DDX 接线（0x4FB010）；
- **HttpModifier 面板**：提交失败提示 **`无法发送设置更改，请重试。`**(0xAF1624)；命令触发 **WM_COMMAND(0x111) id=0x82AB**（0x4F8840）；变更计数通知 **SendMessage(0x856, 0xAB, &struct)**（0x4F8870）；
- **消息映射实证**：两个 **GetThisMessageMap**——0xAF6A00（WM_COMMAND ID 0x406 → 0x4FC020）与 0xAF6E74（父表 0x56CD20）；**WM_CTLCOLORLISTBOX(0x134) 反射**返回父窗背景画刷（GetBkColor）；消息族补全 **0x852/0x856/0x854/0x8E8/0x186/0x188**；主题键 `主题` 再次出现于 0x500846 取值链。

| addr | 人工语义（批次 57） |
|---|---|
| 0x4F87A0 | 配置节 getter（0xA0）：AfxGetApp 族（0x66FD20 + 虚 [+0xC]）取档案对象，返回串 **`Settings\HttpModifier`**(0xAF5D24)；失败路径 push 0x80004005 → 0x413C90 抛 E_FAIL |
| 0x4F8840 | **命令触发（0x30）**：AfxGetThread → GetMainWnd（虚 [+0x74]）→ **SendMessageA(mainWnd, WM_COMMAND(0x111), 0x82AB, 0)**——向主窗投递命令 0x82AB |
| 0x4F8870 | **变更计数通知（0x100，SEH）**：虚方法 [+0x1D8] 取计数，>0 时把 [this+0x638]/[this+0x63C] 与计数装进栈结构后 **SendMessageA(MainWnd, 0x856, 0xAB, &struct)**；随后按 cap 0x10/0x1000 判定释放临时 CString（0x7B6DF6） |
| 0x4F8970 | **设置提交处理器（0x2A7，SEH）**：虚 [+0x1D8] 取待提交计数 >0 → 0x4F8C30 组装文本；失败分支取 `Settings\HttpModifier` 后弹 **`无法发送设置更改，请重试。`**(0xAF1624, GBK 26B)，经 0x567C70/0x510530/虚 [+0x1E4]/0x511230（消息框族）；成功分支 0x4CD5F0/0x5106A0/虚 [+0x21C] |
| 0x4F8C17 | 边界陈旧：起始为 E_FAIL 抛错桩（push 0x80004005 → 0x413C90）；实函数 0x4F8C30 起为字符串格式化 helper（0x467800/0x47D180/0x467D60/0x4CE350），后半为第二变体（0x47DF20） |
| 0x4F90DB | thunk：sub ecx,0xA8; jmp 0x4F8540（多继承 this 调整跳板） |
| 0x4F9260 | **DDX_Control ×6**：ID 0x438→[+0x228]、0x471→[+0x2F8]、0x487→[+0x3B8]、0x45E→[+0x5B8]、1→[+0x718]、0x403→[+0x488]（0x67112F = DDX_Control） |
| 0x4F9820 | **视图条目装配（0x80）**：[ebp+0xC] 指向条目对象（cap≥0x10 取堆指针），把串拷入 [+0x1A8]，再拷 [+0x18]/[+0x20]/[+0x24] 三字段，清 [+0x1C0]/[+0x1EC]，0x476520 处理 [+0x1D0] 后 0x4F98A0 收尾 |
| 0x4FAB50 | 边界陈旧：头部为**数组索引 getter**（校验 idx 在 [0,[+0x2C]) 后返回 [[+0x28]+idx*4]，越界返 0）；0x4FAB70 起为对话框构造（栈帧 0x84 + vtable 0xAF7CA0/0xAF7C88，0x7F3160 建 [+0x1A8]，vtable 切 0xAF6B8C/0xAF6B74，0x673B2C 建 [+0x2E8]，0x7C8380 建 [+0x368]/[+0x428]，0x81AE30 建 [+0x4A8]） |
| 0x4FAE70 | 标量删除析构：0x4FAEB0 析构后 free（j___free_base 0x66EE0B） |
| 0x4FAEB0 | **视图析构（0x160）**：置双 vtable 0xAF6B8C/0xAF6B74，调 0x5005F0/0x500910 销毁两个子视图，0x7B90D0 ×8 销毁八个子控件，0x67B3FA/0x4B5920/0x7C8490 释放 [+0x428]/[+0x368] 两处 GDI 串，0x670CF1/0x7F3300/0x50D0E0 收尾 |
| 0x4FB010 | **HTTPSubmitter 对话框控件接线（0xF0，DDX_Control ×12）**：0x49E→[+0x4F0]、0x49B→[+0x5C8]、0x49D→[+0x6A0]、0x49F→[+0x2E8]、0x7D2→[+0x368]、0x7D1→[+0x428]、0x406→[+0x778]、0x4A0→[+0x850]、0x4A1→[+0x928]、0x4A2→[+0xA00]、0x4A5→[+0xAD8]、0x4A6→[+0x1A8] |
| 0x4FB100 | 边界陈旧：头部 = **GetThisMessageMap**（返回 0xAF6A00：父表 0x50D090、条目 0xAF6A08，WM_COMMAND(0x111) ID 0x406 → 0x4FC020）；0x4FB110 起为对话框初始化（0x7BCC20、0x4B6F00(0,0x7D3)、SendMessage **0x852**/**0x8E8**（或走 [+0x108]/[+0x10C] 函数指针通道）、0x6727B7×2、0x4B9160、0x67268F），其后 0x7F6EE0/0x7F6DF0/0x7C37B0 做浮点布局（0x3F800000=1.0f） |
| 0x4FBD00 | 边界陈旧：头部 = 配置节 getter（AfxGetApp 族 + **`Settings\HTTPSubmitter`**(0xAF62BC)，失败抛 E_FAIL）；0x4FBDA0 起为构造（0x2058 字节）：0x4B8E90 取串、**InternetCrackUrlA**(IAT 0xA59C40) 拆 URL（0x3C 结构 / 0x1002 缓冲），按端口 **0x50(80) / 0x1BB(443)** 决定 Host 头写法（**`%s:%d`**(0xAF5920)、**`Host`**(0xAE7EF4) ×3） |
| 0x4FD5B0 | 边界陈旧：头部 = jmp thunk（→0x4FDA60）；0x4FD5C0 起为 URL 拆分处理（0x1068 栈帧）：0x4B8E90 取串、memcpy 0x1002、**InternetCrackUrlA**、虚 [+0x60]/[+0x164]、0x672765/0x7BD710×2、**OffsetRect**(IAT 0xA59B08)、**SendMessageA**(0xA5992C) |
| 0x4FD920 | 边界陈旧：起始为对话框构造（0x8A 控件、vtable 0xB0346C/0xB033C4、0x7B8F40×5/0x7BAC60×2/0x673B2C×2 子对象、0x672E28/0x55F5D0）；0x4FDA60 起为 **GET 请求构建器**：0x4F6330、**`User-Agent: `**(0xAF56C8)、**`\r\nAccept: */*`**(0xAF69C0)、**`GET`**(0xAE676C)、**`http://`**(0xAE6750)、0x4B8CD0×4 拼接、0x4FED80/0x67268F，转调 0x4FF090 发送；0x4FDBD0 起为响应后处理（0x4FF090/0x4B0360/0x413740） |
| 0x4FE5A0 | 边界陈旧：0x4FE5A0 起为提交前缓冲（0x672652/0x4B8CD0×2/0x4FED80/0x4CFC40）；0x4FE670 起为主流程，**EnterCriticalSection/LeaveCriticalSection**(IAT 0xA59660/0xA5965C) 保护共享态，0x67600C/0x4B5040/0x4B5500/0x4FE2E0/0x47F090 处理；含 **`请求正文过大，无法保存（上限 4 KB）`**(0xAF69D0, GBK 37B)、INI 键 **`ProxyServer`**(0xAF6D54)/**`ProxyPort`**(0xAF6D60)（`%s:%d`） |
| 0x4FF090 | 边界陈旧：0x4FF090 起为四对象复位（0x66FD20 + 虚 [+0xC] ×4）；0x4FF0FA 起为提交配置（0x4F6330/0x4D5720/0x4FEF90 + INI 键 **`ProxyMode`**(0xAF6D48) 读写、**WinHttpOpen** IAT 0xA59C1C）；0x4FF260 起为接收主循环：**`正在接收响应头部…`**(0xAF6D98, GBK 20B)、**`正在接收响应内容…`**(0xAF6DB8, GBK 20B)、**`响应接收完成。发送方式：`**(0xAF6DD8, GBK 24B)、**`HTTP/2`**(0xAE8014)/**`HTTP/1.1`**(0xAE7E6C)、**`http://`/`https://`**、**`正在连接 `**(0xAF6E08)+**` ...`**(0xAF6E00)、**`正在发送请求头部…`**(0xAF6E14)；经 **WinHttpQueryHeaders**(0xA59C00)/**WinHttpReadData**(0xA59C28) 收响应 |
| 0x500040 | 边界陈旧：头部 = **WM_CTLCOLORLISTBOX(0x134) 反射处理**——GetParent(IAT 0xA599FC) → 0x675AB5 包装 → **SendMessageA(parent, 0x134, …)** → **GetBkColor**(IAT 0xA59214)，返回父窗背景画刷；0x5000B0 起为布局/拖拽体（0x9E6530/0x9E7030/0x9ED0FD/0x9EA01F、SendMessageA、0x81B5C0/0x81B3F0/0x815F40、**CopyRect**(0xA599B4)、虚 [+0x18C]、0x8159F0/0x81C290/虚 [+0x2C]） |
| 0x500560 | 标量删除析构：0x5005F0 析构后 free（0x66EE0B） |
| 0x5005B0 | 标量删除析构：0x81AF30 析构后 free（0x66EE0B） |
| 0x5005F0 | **子视图 A 析构（0xC0）**：置双 vtable 0xAF70E8/0xAF70D0（尾段切 0xB08D7C/0xB08D64），0x7B90D0 销毁 [+0x338]/[+0x260]、0x81AF30 销毁 [+0x1A0]、释放 [+0x188]（0x67B3FA/0x4B5920）、0x7C2F10 基类、0x67288D 收尾 |
| 0x5006B0 | DDX_Control ×3（0x67112F）——面板内三个子控件接线 |
| 0x500700 | **GetThisMessageMap（0x10）**：返回 0xAF6E74（父表 0x56CD20、条目 0xAF6E80，WM_COMMAND(0x111) 条目族） |
| 0x500710 | 边界陈旧：0x500710 起 = OnOK 族（0x7BCC20、虚 [+0x180](1)、SendMessageA(hwnd, **0x186**,0,0)、清 [+0x2E8]/[+0x3C0]、虚 [+0x194]，返回 1）；0x500770 起 = SendMessageA(hwnd, **0x188**) 后 **PostMessageA**(parent, **0x854**, 结果, 1)（0xA59924/0xA599FC）；0x500816 起 = 虚 [+0x60] 取值（ret 0xC）；0x500846 起 = **IsWindow**(0xA59938) → 0x56D1E0 → 键 **`主题`**(0xAF5444) → 0x67C9A5/0x81AB00/0x548960 |
| 0x5008A7 | thunk：sub ecx,0xA8; jmp 0x500560（多继承跳板） |
| 0x5008C0 | 转发 thunk：jmp 0x67534F（CWnd 方法直跳） |
| 0x5008D0 | 标量删除析构：0x500910 析构后 free（0x66EE0B） |
| 0x500910 | **子视图 B 析构（0xB0）**：置双 vtable 0xAF7304/0xAF72EC（尾段切 0xB08D7C/0xB08D64），0x7B90D0 销毁 [+0x270]、0x7BAE90 销毁 [+0x1A0]、释放 [+0x188]、0x7C2F10/0x67288D |
| 0x5009C0 | **DDX_Control ×2**：0x438→[+0x1A0]、ID 1→[+0x270] |

> 五十七批合计 1,711 条人工语义；`documented` 255 → **2,304**，`derived` 降至 **1,105**。

### 16.57 批次 58：内容查看器（文本/十六进制超限提示）+ 规则面板族 + filebuf 析构（30 条）

本批 `0x5009F0`–`0x5111A0`：

- **内容查看器（0x500A00，0x861 字节）**：两条 GBK 超限提示首次落定——**`数据过大，无法在十六进制查看器中显示。你可以将 HTTP 内容保存到文件，再用外部工具查看。`**(0xAD91A8) 与文本版(0xADD838)；写流以 `\r\n` 追加；**InternetCrackUrlA** 拆 URL 后拼 **`%s://%s`**(0xAF749C)；GetThisMessageMap 0xAF7280；
- **规则面板族**：标题 GBK **`规则`**(0xAF84C0, `B9E6 D4F2`)；GetThisMessageMap 0xAF823C（WM_COMMAND ID 1/0x4FA/0x4F8 → 0x50E1B0/0x50E0A0/0x50DD30）；规则列表处理用 **InflateRect**/CreateSolidBrush 高亮命中区，直接调用 **0x4F3410/0x4F3450/0x4F34F0 规则引擎**——UI 与规则引擎的接线点实证；
- **std::filebuf 析构对**（0x506270/0x506670）：双 vtable 0xAC0988/0xAC0998 写回 + free 0x60，0x506670 为多重继承调整 thunk；**map 节点复用插入**（0x50CC60 边界内，'map/set<T> too long'）；**向量索引 getter**（0x5106F0，[+0x640]/[+0x644] 区间）；URL/百分号编码族（0x507483，E_INVALIDARG 保护）。

| addr | 人工语义（批次 58） |
|---|---|
| 0x5009F0 | **GetThisMessageMap（0x10）**：返回 0xAF7280（父表 0x56CD20、条目 0xAF7288，WM_COMMAND 条目族）——内容查看器面板消息映射 |
| 0x500A00 | 边界陈旧（0x861）：内容查看器主体。0x500A00 起 0x7BCC20 + 虚 [+0x194]；0x500A30 起 GetParent + **PostMessageA**(0xA59924)；0x500A70 起 **IsWindow**(0xA59938) → 0x56D1E0 → 键 **`主题`**(0xAF5444) → 虚 [+0x188]；0x500AE0 为写流 helper（虚 [+0x3C]），0x500B70 追加 **`\r\n`**(0xAE8B50)；0x500E1A 处 **`\r\n\r\n数据过大，无法在十六进制查看器中显示。你可以将 HTTP 内容保存到文件，再用外部工具查看。\r\n`**(0xAD91A8, GBK)；0x500F45 处 **`\r\n\r\n数据过大，无法在文本查看器中显示。你可以将 HTTP 内容保存到文件，再用外部工具查看。\r\n`**(0xADD838, GBK)；0x5010A0 起 **InternetCrackUrlA**(IAT 0xA59C40) 后拼 **`%s://%s`**(0xAF749C) |
| 0x501261 | 边界陈旧（0x40F）：起始 E_INVALIDARG 抛错桩（push 0x80004005 → 0x413C90）；0x5010A0 变体重写 URL（InternetCrackUrlA + 0x4B02F0/0x4B0360/0x4BFA00/0x4BD470，配 CRT 辅助 0x9F93C7/0x9F98B3） |
| 0x5034C4 | 边界陈旧（0x3AD）：两个 ret 桩后为报文头序列化——以 **`\r\n`**(0xAE8B50) 分隔逐行追加（0x9F9589×2、0x4B0360、0x4B5040、0x9F96F9/0x9F9763、0x4139F0、0x4B5500、0x4136E0），第二变体用 0x4B02F0/0x4DA540/0x413910 |
| 0x503871 | 报文头序列化第二变体（0x307）：0x9F98B3/0x4B02F0/0x4BFA00 起，两轮 0x9F96F9/0x9F9763 追加与 0x4139F0/0x4B5500 收尾，末尾虚 [+0x4] 提交 |
| 0x506240 | 标量删除析构：0x5056F0 析构后 free（0x7B6DF6） |
| 0x506270 | **std::filebuf/流缓冲析构（0x80）**：把 [ecx]/[eax+4] 两处 vtable 改写为 0xAC0988/0xAC0998（MSVC 标准流双表特征），0x9E47AA 释放底层缓冲，按 flag free **0x60** 字节对象 |
| 0x506670 | 调整 thunk：sub ecx,[ecx-4]; jmp 0x506270（多重继承 this 修正） |
| 0x507483 | 边界陈旧（0x54D）：起始 E_INVALIDARG 抛错（push **0x80070057** → 0x413C90）；0x50748E 起为字符串转换三连（0x413550 CString ctor / 0x4878A0 / 0x430310，异常清理 0x9EA02F/0x9EF62D/0x9F8B42）——URL/百分号编码族 |
| 0x50A9D0 | 边界陈旧（0x5F0）：头部 = 0x50B100 后连续 **12 次 free**(0x7B6DF6)，释放 12 个串成员；0x50ADEC 起为异常清理；0x50AE40 起为虚 [+0x2C]/[+0x38] 双调用（ret 0xC）；0x50AEB0 起为 MFC 内部族（0x6883E1/0x688A25/0x688936/0x413280/0x688C07/0x688734/0x68845F） |
| 0x50AFC0 | 边界陈旧（0xE0）：复用 0x4878A0/0x430310 的转换体，配 0x50C500/0x50C560（成对处理）、0x50B370，尾部 free |
| 0x50CC60 | 边界陈旧（0x420）：**map 节点复用插入**——0x50C8D0 复用节点、上限检查抛 **'map/set<T> too long'**(0xAE70D4, 0x9E3FB5)，0x430310/0x4315C0 分配，0x9E718A 参数校验（ret 0x10/0x14） |
| 0x50D170 | setter：`[ecx+0x1A0] = arg2; ret 8`（两参数写单字段） |
| 0x50D180 | setter：`[ecx+0x1A0] = arg2; return 1; ret 8` |
| 0x50D980 | 标量删除析构：0x50D9C0 析构后 free（0x66EE0B） |
| 0x50D9C0 | **面板析构（0x100）**：0x7B90D0 ×2 销毁子控件，vtable 0xAEEB90 写入 [+0x2A0]，0x67B3FA/0x4B5920/0x7C8490 释放 GDI 串，0x7BAE90 基类，0x50D0E0 收尾 |
| 0x50DAC0 | DDX_Control ×4（0x67112F） |
| 0x50DB20 | 边界陈旧（0x220）：头部 = **GetThisMessageMap**（返回 0xAF823C：父 0x50D090、条目 0xAF8260——WM_COMMAND ID 1 → 0x50E1B0、ID 0x4FA → 0x50E0A0、ID 0x4F8 通知码 7 → 0x50DD30）；0x50DB30 起为初始化：0x7BCC20、0x7F6EE0/0x7F6DF0/0x7C37B0 浮点布局、0x67B92D×2、0x672421、键 **`主题`**(0xAF5444)、0x50D1A0、0x6789D7、虚 [+0x194] |
| 0x50E9D9 | thunk：sub ecx,0xA8; jmp 0x50D980 |
| 0x50E9F0 | 边界陈旧（0x78）：头部 = **标题 getter，返回 GBK `规则`**(0xAF84C0, 字节 `B9E6 D4F2`)；0x50EA00 起为规则列表视图（0x564A60/0x564A90 取控件、**0x4F3410 规则引擎**）；0x50EB10 起为虚 [+0x114] 转发 |
| 0x50EB10 | 虚表转发：jmp [eax+0x114]（0x30 字节含两处返回桩） |
| 0x50EB40 | **规则列表处理（0x390）**：0x564A60/0x564A90 取控件文本、0x50EA00、**InflateRect**(IAT 0xA59A48)、0x67D359、0x8095D0×2、0x7EFB70、0x7CE600、0x6A1710、0x7EF960、0x7EED10（ret 0xC）——规则命中区域高亮 |
| 0x50EED0 | 边界陈旧（0x64）：**ScreenToClient**(IAT 0xA59B00) + 0x7CC510/0x7CC2F0/0x7CC410（CRect 工具）+ 0xA163A9 + 0x50EBE0；0x50EF40 起为虚 [+0x50]/[+0x58]/[+0x108] 调用（ret 8） |
| 0x50EFD0 | 边界陈旧（0x100）：对话框构造——0x56CD30 基类、vtable 0xAF8984/0xAF896C、0x689BBD（CDialog 族）、0x7D22A0/0x7C74B0、0x4C16B0、0x4D3A30、0x7B8F40×2、AfxGetApp 取模块态 |
| 0x50F830 | 边界陈旧（0x2C0）：虚 [+0x1CC] 转发；0x7C23F0/0x7C17C0/0x7C16E0（std::string 族）拼装；0x672421；虚 [+0x1DC]；**IsWindow**；0x50F9D0 = AfxGetThread→MainWnd→**SendMessageA**；0x50FA19 = 0x67600C；0x50FA47 = 0x676748 + 0x671BB1 + **0x4F3450/0x4F34F0（规则引擎取值）** + **CreateSolidBrush**(IAT 0xA59240) + 0x67B28A（ret 0xC） |
| 0x50FB00 | 边界陈旧（0x210）：0x50FB00 = DDX_Control（0x67112F）；0x50FB20 起为面板初始化：0x7BCC20、0x7F6EE0 浮点、0x569CA0、**IsWindow**、0x6722A3、0x50F390、0x7DE0D0、0x801520、0x7DE880×2、0x7E1500、0x7D87F0、0x7E1760、0x7E15F0、虚 [+0x208]、0x50FEF0、0x510530、虚 [+0x20C]、0x50F480、虚 [+0x1C4]、**GetWindowRect**(0xA59948)、0x67B92D、虚 [+0x194]、0x5102A0 |
| 0x5106F0 | **向量索引 getter（0x30）**：[+0x640]/[+0x644] 为 begin/end（步长 4），索引越界或负值返回 0，否则返回 [begin+idx*4] |
| 0x5110B0 | **命令处理（0xB0）**：0x7E1580/0x7E66C0/0x7DE7B0/0x7DDBF0 解析上下文，虚 [+0x174]/[+0x180]/[+0x190] 三级分派，0x5102A0，再经 AfxGetThread→GetMainWnd（虚 [+0x74]）→ **SendMessageA** 通知主窗（ret 8） |
| 0x511160 | 命令转发（0x40）：AfxGetThread → GetMainWnd（虚 [+0x74]）→ **SendMessageA**（ret 0xC） |
| 0x5111A0 | **视图切换/刷新（0x90）**：虚 [+0x1A0] → 0x7E1580/0x7E6710/0x7E66C0/0x7E15B0/0x8083F0 装配上下文，虚 [+0x58] ×2 提交，0x564B90 收尾（ret 4） |

> 五十八批合计 1,741 条人工语义；`documented` 255 → **2,373**，`derived` 降至 **1,073**。

### 16.58 批次 59：消息窗格渲染主体 + Cookie/查询串处理 + 扩展头前缀（30 条）

本批 `0x511490`–`0x519C60`：

- **消息窗格渲染主体（0x512DC0，0x1E4D 字节，全档案第二大函数）**：GBK 分段标签与字段名全部落定——`[请求]`/`[响应]`/`[Trailers]`、段 `Main`、`头部大小`/`内容大小`/`总大小`/`内容类型`/`状态码`、`Method`/`Host`，数值格式 **`%.3f kb (%d)`**；内部用 **0x4EA040 ×5** 建五个空统计头生成请求/响应摘要；
- **Cookie 处理族（0x514C0D 边界内）**：按 **`Cookie`/`Cookie2`/`Set-Cookie`/`Set-Cookie2`** 四类头过滤归并；格式化超限提示 **`数据过大，无法格式化。你可以将 HTTP 内容保存到文件，再用外部工具查看。`**(0xADD7C8)；
- **查询串解析（0x515EC0 边界内）**：分隔符集 **`&;`**(0xAF8E7C)；**扩展头前缀 `x-exhdr-`**(0xAF8D90)（0x5118F0 边界内）；**`[empty]`**(0xAF1E94) 占位；**红黑树递归销毁**两例（0x518050 0x30 字节节点 / 0x518240 带 CString 键）与 **CString 析构**（0x519BE0，SSO cap 0xF 复位）；容器访问族（0x519530）直接复用批次 54 的 **0x4EB290/0x4EB2B0** 节点分配器；
- 规则提交失败提示 **`无法将规则发送到服务，请重试。`**(0xAF84EC)。

| addr | 人工语义（批次 59） |
|---|---|
| 0x511490 | 边界陈旧（0x190）：规则提交处理器——0x4CE350 打包后失败向主窗弹 **`无法将规则发送到服务，请重试。`**(0xAF84EC, GBK)（0x567C70 消息框族）；0x511560 区块：0x7BCC60 + **IsWindow** + **GetWindowRect**(0xA59948) + 0x67B92D + 虚 [+0x190] + 0x5102A0（ret 0xC）；0x5115F0 走 **SendMessageA** |
| 0x511620 | 转发：0x7CB1A0（字符串/区间工具）后调 0x50EB40（规则列表高亮），ret 8 |
| 0x51163D | thunk：sub ecx,0xA8; jmp 0x50F1D0 |
| 0x511890 | 常量桩：`mov eax,1; ret 8` |
| 0x5118A0 | 标量删除析构：置 vtable 0xAF9330 后按 flag free **0xC** 字节对象 |
| 0x5118D0 | 拷贝构造转发：0x7F37C0 后把 [arg+0x44] 拷入 [+0xA8] |
| 0x5118F0 | 边界陈旧（0x320）：**报文头序列化 + 扩展头前缀** —— **`x-exhdr-`**(0xAF8D90) 首次落定；0x511930 逐行追加（0x4B0360/0x4B5040/0x9F96F9/0x9F9763/0x4139F0/0x4B5500/0x4B5840）；0x511A90 区块（0x5034D0/0x4AFC60 以 **`\r\n`**(0xAE8B50) 连接）；0x511AC8 变体 |
| 0x511C10 | **对象构造（0x1F0）**：0x673B2C 建子对象，vtable 0xAF8FA4/0xAF9110（子对象 0xAF9130/0xAF9298），0x5182D0、0x7F3160、0x56CD30 基类，末段 vtable 0xAEEDC0 |
| 0x511E00 | 标量删除析构：0x511EF0 析构后 free（0x66EE0B） |
| 0x511E40 | 析构体（0xB0）：0x7B6DF6 释放两串；0x511ED3 区块 = 0x517FC0 + free（对象清理） |
| 0x511EF0 | **析构（0x70）**：置双 vtable 0xAF8FA4/0xAF9110，0x574E70/0x7F3300/0x517FC0/0x511E40 逐层销毁，末置 0xAF9330（父类表） |
| 0x512C86 | 边界碎片：E_FAIL 抛错桩（0x413C90）+ 0x9EA02F ×2 异常清理，ret 4 |
| 0x512D00 | **消息窗格析构/清空（0xC0）**：销毁 [+0x20C]/[+0x210]/[+0x214]/[+0x218]/[+0x21C] 五个对象（0x4BC080）、[+0x478]/[+0x47C]（0x576150）、[+0x220]/[+0x224]（0x4B8100），虚 [+0x194] 与虚 [+0x30] 后 jmp 0x4F74C0 |
| 0x512DC0 | 边界陈旧（**0x1E4D 字节，全档案第二大函数**）：**消息窗格渲染主体**。分段标签全为 GBK：**`[请求]`**(0xAF8DC8)/**`[响应]`**(0xAF8DF0)/**`[Trailers]`**(0xAF8E50)、段 **`Main`**(0xAE94CC)、字段名 **`头部大小`**(0xAF8DFC)/**`内容大小`**(0xAF8E20)/**`总大小`**(0xAF8E14)/**`内容类型`**(0xAF8E30)/**`状态码`**(0xAF8E5C)、**`Method`**(0xAE92E0)/**`Host`**(0xAE7EF4)、数值格式 **`%.3f kb (%d)`**(0xAF8E40)；子渲染 0x516E60/0x515280/0x515960/0x515C40；0x5142E0 区块用 **0x4EA040 ×5** 建五个空统计头并生成请求/响应摘要（`请求`/`响应` 0xAF8DE4/0xAF8E08）；0x514B00 区块 0x5180B0 + free ×5 |
| 0x514C0D | 边界陈旧（0x12B3）：**Cookie 处理族**——按 **`Cookie`**(0xAF8DA8)/**`Cookie2`**(0xAF8E74)/**`Set-Cookie`**(0xAF8E68)/**`Set-Cookie2`**(0xAF8E80) 四类头过滤归并（0x9F8C1E）；0x514C80 区块（0x4F77B0/0x500F50/0x4115B0）为格式化出口；0x514F70 区块（0x5182F0）；0x5153B0 区块输出 **`数据过大，无法格式化。你可以将 HTTP 内容保存到文件，再用外部工具查看。`**(0xADD7C8, GBK)，配 0x5751A0/0x575300；0x515930 区块（0x4B0460 + 四类 Cookie 串）、0x515C10（0x515F30） |
| 0x515EC0 | 边界陈旧（0x8F9）：**查询串解析**——以 **`&;`**(0xAF8E7C) 为分隔符集经 0x9FA5A9 切分，0x516870/0x5163A0 处理键值对，0x507130 做 URL 编码，0x4DA540 追加；0x5160A0/0x5161B0 两个变体；0x516300 区块为头部对序列化（0x9F98B3/0x4B02F0） |
| 0x5167C3 | 边界碎片：E_FAIL 抛错桩 + 0x4DA540 + 虚 [+0x4] 提交 |
| 0x516858 | 边界陈旧（0x5E4）：查询串/表单渲染——0x5167D0 + 0x9FA5A9（`&;` 分隔）→ 0x5169F0 键值行，AfxGetApp 族取配置，0x507130 URL 编码，0x4B02F0/0x4B5040/0x9F96F9/0x9F9763 序列化 |
| 0x516E46 | 边界陈旧（0x8F6）：报文头渲染主体——0x4B5040/0x9F96F9/0x9F9763/0x4139F0/0x4B5500 序列化，0x4BBA50 取表头，AfxGetApp 族 ×5，0x517450/0x518350/0x5187D0 + free；0x517460 起为第二体（0x4BFA00/0x4B02F0） |
| 0x51778C | 边界陈旧（0x1D4）：起始 E_INVALIDARG 桩（push 0x80070057 → 0x413C90）；0x5177A0 起为字符串处理体（0x7B7B60 分配 0x100C 栈、0x9E7030 拷贝、0x4086C0、AfxGetApp、0x4B0360）；0x517900 区块为定时器收尾（**KillTimer** 0xA59918 + **InvalidateRect** 0xA59A00 + 虚 [+0x10] + 0x675695） |
| 0x517960 | 边界陈旧（0x6F0）：**KillTimer/SetTimer** 成对；**`[empty]`**(0xAF1E94) 占位串；0x4E9A10/0x5197F0/0x519870 参数化取值四轮；字符串归一化族（0x427460/0x427B30/0x426000/0x427DA0/0x425DC0/0x427690/0x421060/0x4210C0/0x420310/0x41B920/0x41DB90）；0x517EE0 区块 AfxGetThread→MainWnd→SendMessageA；0x517F6D 区块 0x5187D0 + free |
| 0x518050 | **红黑树递归销毁（0x40）**：节点 +0xD 为哨兵字节；递归销毁右子树（+8）后 free **0x30** 字节节点，沿 +0 左链迭代 |
| 0x518090 | 边界陈旧（0x1B0）：头部为键值写入转发（0x5187D0）；0x5180B0 起为 0x518240 递归销毁调用方 + 0x4A1420 + free ×2 |
| 0x518240 | **带 CString 键的红黑树递归销毁（0x90）**：递归右子树后按 cap 0x10/0x1000 判定释放键串并 free 节点 |
| 0x5182D0 | 边界陈旧（0x550）：0x66EDD3（内存/串初始化）+ 0x41BE60；0x518440 区块以 0x4B0360 取四串、0x5187D0/0x518820 写入；0x518600 区块（0x48A120 / 0x4315C0）为容器释放 |
| 0x518820 | 边界陈旧（0xD10）：多组 0x51A6A0 ×5 与 **0x9F7D6A**（字符串/数值转换，出现 12 次）批量赋值，0x48A120/0x43CD30/0x4315C0 成对构造-释放——大块属性表写入 |
| 0x519530 | **容器/属性访问族（0x6B0）**：0x519F30 取值 ×8、0x51A160/0x51A500 专项取值、0x519C60 + **0x4EB290**（0x38 节点分配）与 **0x4EB2B0**（0x38 节点释放）、0x51A2D0 写入 ×10——与批次 54/55 的 map 内核直接衔接 |
| 0x519BE0 | **CString 析构（0x60）**：cap≥0x10 时按 0x1000 阈值与 -4 头判据 free 堆缓冲，随后把 [+0x20]=0、[+0x24]=0xF（SSO 容量）、[+0x10]=0 复位，再 free 外层 0x38 字节对象 |
| 0x519C40 | 转发：0x66EDD3 初始化后返回（0x20） |
| 0x519C60 | 边界陈旧（0x2D0）：头部 0x7B6DF6 释放后返回；其后 0x9F7D6A/0x413D50/0x43CD30 的属性写入链 |

> 五十九批合计 1,771 条人工语义；`documented` 255 → **2,413**，`derived` 降至 **1,039**（首次低于 1,100）。

### 16.59 批次 60：图像查看器（CxImage 全链）+ Fiddler 数据导入面板（30 条）

本批 `0x51A899`–`0x521530`，**图像查看器全链落定**：

- **解码/编码管线**：内存缓冲解码（0x51AF80，CxMemFile 六件套 + **CxImage::Decode/CreateFromArray/SetRetreiveAllFrames**）；重采样管道（0x51B240）；编码写回（0x51B540）；**格式类型表**（0x51B9F0）：`jpg`/`png`/`gif`/`bmp`/`ico`/`webp` → `JPEG`/`PNG`/`GIF`/`BMP`/`ICO`/`WEBP` 成对构造；
- **右键菜单（0x51CA10）**：`复制图像`/`向左旋转`/`向右旋转`/`保存图像`（GBK 各 8B）+ CreatePopupMenu/GetCursorPos；**剪贴板（0x51CB40）**：OpenClipboard/EmptyClipboard/**CxImage::CopyToHandle**/SetClipboardData，失败提示 **`无法写入剪贴板数据`**；**旋转/镜像/翻转**（RotateLeft/RotateRight/Mirror/Flip + InvalidateRect）；**另存为（0x51CE80）**：过滤器 **`%s 文件 (*.%s)|*.%s||`**、标题 **`HTTP Debugger 捕获`**、**CxImage::Save**；**GIF 动画帧定时器**（0x51C1D0：GetWidth/GetHeight/GetNumFrames + SetTimer/RedrawWindow）；
- **Fiddler 数据导入**：格式名 **`Fiddler Classic 数据`**(0xAF9FE0, GBK 20B)；进度提示 **`正在导入……`**(0xAFA20C)；三个 GetThisMessageMap（0xAF9A5C/0xAF9D80/0xAFA578）；导入面板析构调用 **0x44BAF0/0x44BE90/0x44BB70**（会话解析族）；编码转换对：**MultiByteToWideChar**（0x51F6F0）/**WideCharToMultiByte**（0x51F7A0）。

| addr | 人工语义（批次 60） |
|---|---|
| 0x51A899 | 调整 thunk：sub ecx,0x80; jmp 0x5118F0（头序列化体的多重继承跳板） |
| 0x51A8A4 | 调整 thunk：sub ecx,0x80; jmp 0x511E00 |
| 0x51A8B0 | 空实现桩：`ret 0xC`（三参数无操作虚方法） |
| 0x51A8C0 | getter：返回 [ecx+0x88] |
| 0x51A8D0 | setter：`[ecx+0x18] = arg; ret 4` |
| 0x51A8E0 | getter：返回 [ecx+0x18] |
| 0x51A8F0 | 虚表尾调：`mov eax,[ecx]; jmp [eax+4]` |
| 0x51A900 | 边界陈旧（0x150）：头部 getter 返回 [+0x90]；0x51A910 起为**图像包装析构**（SEH）：**CxImage::DeleteImage**(IAT 0xA59D08) + 虚 [+0x4] 提交；0x51A980 区块：DeleteImage + 0x4B0360/0x413740/0x4136E0 释放；0x51AA20 区块：0x51ACD0（图像释放核心）+ ret |
| 0x51AA50 | 标量删除析构：0x51ACD0（CxImage 释放核心）后 free（0x7B6DF6） |
| 0x51AAB0 | 边界陈旧（0x2B0）：0x51AAB0 = 标量删除析构（0x51ACD0 + ret 8）；0x51AB70 区块：0x66EDD3 ×2 初始化、0x4B0360、0x4136E0、0x51AD60 ×2（子图像析构）、0x51ACD0、free；0x51AC9E 异常清理（0x4C7030/0x9E718A/0x412660）；0x51AD00 区块间接 call ebx + 虚 [+0x4] |
| 0x51AD60 | 边界陈旧（0x201）：0x51AD60 = 图像释放（0x4B0360 + 0x4136E0 + 0x51ACD0）；0x51AE10 = 析构尾（0x51ACD0）；0x51AE40 区块：AfxGetApp + 0x502670 + 0x9F8FDA + **CxImage::GetTypeIdFromName**(IAT 0xA59D0C) + 虚 [+0x4] + free——按扩展名判定图像类型 |
| 0x51AF61 | 边界陈旧（0x297）：E_FAIL 桩 + 异常；0x51AF80 起为**内存缓冲解码图像**：AfxGetApp 族 + 0x502670 + 0x9F8FDA + **GetTypeIdFromName** + 0x51B210 + **CxMemFile** 全套（ctor 0xA59D10 / **Open** 0xA59D18 / **Write** 0xA59D1C / **Seek** 0xA59D20 / **Close** 0xA59D30 / dtor 0xA59D14）+ **CxImage::CreateImage**(0xA59D24) + **SetRetreiveAllFrames**(0xA59D28) + **Decode**(0xA59D2C) + **CreateFromArray**(0xA59D3C) + **DeleteImage** |
| 0x51B202 | 边界陈旧（0x27E）：E_FAIL 桩；0x51B240 起为**图像重采样/转换管道**：CxMemFile（Open/Write/Seek/GetBuffer/Size）+ 0x9BCEA0 + SetRetreiveAllFrames + **CreateFromArray** + **DeleteImage** + CxImage 内部 0x9BD110/0x9BC550/0x9BC360/0x9BBF50/0x9BC340/0x9BBF90/0x9BBF10 + 0x51B480 + AfxGetApp 族 |
| 0x51B480 | 边界陈旧（0x537）：头部 CxImage CreateImage/CreateFromArray/DeleteImage 三连；0x51B540 起为**图像编码写回**：0x51B9F0（格式类型表）+ 0x42B260 + 0x51AA50 + AfxGetApp 族 + 0x502670 + 0x9F8FDA + CxMemFile Write/Seek/GetBuffer/Size + 0x51AAD0/0x51AA20 + 虚 [+0x4] 链 |
| 0x51B9F0 | 边界陈旧（0x400）：**图像格式类型表**——扩展名→类型名成对构造（0x412E80）：**`jpg`→`JPEG`**(0xAE671C)、**`png`→`PNG`**(0xAE6724)、**`gif`→`GIF`**(0xAE6728)、**`bmp`→`BMP`**(0xAE672C)、**`ico`→`ICO`**(0xAE6730)、**`webp`→`WEBP`**(0xAE6734)；0x51BC90 起为释放体（AfxGetApp + GetTypeIdFromName + CxMemFile + CreateFromArray + Close + DeleteImage） |
| 0x51BE10 | 图像视图构造/初始化（0x110）：0x66EDD3 + 0x68F135（MFC 基类）+ vtable 0xAF93F4 + AfxGetApp 取模块态；0x51BF10 返回桩；0x51BF18 为 E_FAIL 抛错 |
| 0x51BF20 | 静态描述符 getter：返回 0xAF96C0（首 dword 0xAF934C、含 **0xE8** 与 **0xFFFF** 字段，末项指向 0x51BE10 构造） |
| 0x51BF30 | 边界陈旧（0x7FA）：头部 getter 返回 0xAF95AC（首 dword 0x68F861 代码指针）；0x51BF60 起为**图像视图析构**（vtable 0xAF93F4、0x42B260/0x51AA50、DeleteImage + 虚 [+0x4]、0x68F20D、free）；0x51C090 区块：**KillTimer**(0xA59918) + 0x51A980 + DeleteImage + 0x51ACD0 + 0x6905E5 + **InvalidateRect**(0xA59944)；0x51C1D0 区块：0x51C070/0x51C400 + 0x675E7A×2 + **GetWidth/GetHeight**(0xA59D00/0xA59D04) + **RedrawWindow**(0xA599BC) + 0x6787B1×2 + InvalidateRect + **GetNumFrames**(0xA59D40) + 虚 edi ×2 + **SetTimer**(0xA59928)——**GIF 动画帧定时器**；0x51C440 区块：0x51B4D0 + 0x42B260×2 + 0x51AF80 + 0x51A980 + DeleteImage（图像装载） |
| 0x51CA10 | **图像右键菜单（0x130）**：**CreatePopupMenu**(IAT 0xA59A08) + 0x6830B5，菜单项 **`复制图像`**(0xAF9368)/**`向左旋转`**(0xAF935C)/**`向右旋转`**(0xAF937C)/**`保存图像`**(0xAF938C)（均 GBK 8B），**GetCursorPos**(0xA599F8) + 0x7C8120 弹出 + 0x68311D |
| 0x51CB40 | 边界陈旧（0x672）：0x51CB40 = **复制图像到剪贴板**——**OpenClipboard**(0xA59B1C) + **EmptyClipboard**(0xA59B24) + **CxImage::CopyToHandle**(0xA59CB0) + **SetClipboardData**(0xA59B20)，失败弹 **`无法写入剪贴板数据`**(0xAF93B8, GBK 18B)，随后 **CloseClipboard**(0xA59B0C)；0x51CCA0 = **RotateLeft**(0xA59CBC) + InvalidateRect；0x51CD00 = **RotateRight**(0xA59CE4) + InvalidateRect；0x51CD60 = **Mirror**(0xA59C8C) + InvalidateRect；0x51CDC0 = **Flip**(0xA59CA0) + InvalidateRect；0x51CE80 = **保存图像**：0x51BA80（格式表）+ 过滤器 **`%s 文件 (*.%s)|*.%s||`**(0xAF93A0, 21B) + 标题 **`HTTP Debugger 捕获`**(0xAF93D8, GBK 18B) + CFileDialog 族（0x6862DB/0x686D3B/0x687477/0x68839F/0x688DA5/0x68845F/0x66F88A）+ **CxImage::Save**(0xA59C84) + **GetType**(0xA59C90) |
| 0x51DB90 | **GetThisMessageMap**：返回 0xAF9A5C（父 0x675D05、条目 0xAF9BD0）——导入面板消息映射 |
| 0x51DBA0 | 标量删除析构：0x51DBE0 析构后 free（0x66EE0B） |
| 0x51F360 | **GetThisMessageMap**：返回 0xAF9D80（父 0x675D05、条目 0xAF9EF0） |
| 0x51F370 | 标量删除析构：置 vtable 0xAF9D8C，0x673BE9 基类后 free（**0x50** 字节） |
| 0x51F6F0 | **ANSI→UTF-16 转换 helper（0xB0）**：**MultiByteToWideChar**(IAT 0xA5960C) ×2（先取长度再转换）+ 0x66EE10（malloc）+ 0x4301D0（串容器）+ free |
| 0x51F7A0 | 边界陈旧（0x278）：**UTF-16→ANSI 转换 helper**——**WideCharToMultiByte**(IAT 0xA5967C) ×2 + 0x66EE10 + 0x413550（CString ctor）+ free；0x51F880 区块：**`Fiddler Classic 数据`**(0xAF9FE0, GBK 20B) + 0x4B0360×2 + 虚 [+0x4]×2——**Fiddler 数据导入**的格式名/标题 |
| 0x51FA30 | **GetThisMessageMap**：返回 0xAFA578（父 0x56CD20、条目 0xAFA4E8）——Fiddler 导入面板 |
| 0x51FA40 | 边界陈旧（0x1E0）：0x51FA40 起为对话框构造——0x56CD30 基类、vtable 0xAFA338/0xAFA4D4、0x521BE0/0x521C90、AfxGetApp + 0x7D22A0 + 0x673B2C + 0x7B8F40×3（子控件挂接），ret 0x14 |
| 0x51FC20 | 边界陈旧（0x1C0）：0x51FC20 = 标量删除析构（0x51FC60 + free）；0x51FC80 起为**Fiddler 导入面板析构**：vtable 0xAFA338/0xAFA4D4、0x7B90D0×3、0x670CF1、0x7D2EC0、虚 [+0x4]、0x453560、虚 [eax]×2、**0x44BAF0/0x44BE90/0x44BB70**（会话/HAR 解析族）、0x67B3FA/0x4B5920/0x7C2F10/0x67288D 释放 |
| 0x521530 | 边界陈旧（0x1D0）：0x521530 = 四对 DDX 族调用（0x671BDC/0x671A9B ×4）；0x521670 起为**导入进度**：**`正在导入……`**(0xAFA20C, GBK 12B) + 0x672765 + **RedrawWindow**(0xA599B0) + 0x53B8A0 + **PostMessageA**(0xA59924) + 0x521700 |

> 六十批合计 1,801 条人工语义；`documented` 255 → **2,466**，`derived` 降至 **1,007**（首次低于 1,050）。

### 16.60 批次 61：Docking 面板布局 + 规则描述生成器 + 导出族 + 主题色板（30 条）

本批 `0x521BD0`–`0x534DA0`，**主界面骨架全貌落定**：

- **Docking 面板创建（0x528770）**：十八个 GBK 面板标题全部落定——`请求详情`/`响应详情`/`高亮`/`高亮规则`/`筛选`/`过滤规则`/`仅捕获规则`/`自动响应`/`自动响应规则`/`修改标头`/`修改头部规则`/`重定向`/`重定向规则`/`最大请求`/`最长请求`/`热门内容类型`/`热门请求域名`/`消息／事件` + 布局名 `NormalLayout`；布局批处理（0x529648：0x83AFA0 ×40+）；AdjustWindowRectEx 收尾；
- **规则描述生成器（0x531C99，0x14C6 字节）**：规则到人可读文本的字段格式全落定——`应用程序=%s`/`方法=%s`/`IP 地址=%s`/`URL 开头为=%s`/`域名=%s`/`类型=%s`/`状态=%s`/`用户=%s`/`耗时>=%.3f 秒`/`大小>=%.3f KB`/`速度<=%.3f KB/秒`/`仅捕获来自 %s 的流量`/`新建过滤规则`/`高亮规则`；
- **导出族（0x534DA0）**：`.xml`/`.json`/`.tsv` 三格式（CFileDialog 过滤器 + 0x4D9E00/0x4D9F70/0x4DA200 三导出器）；**主题色板（0x522140）**：十六进制色 **`#1F2933`/`#E6EDF5`**；**PNG 图标 Alpha 管线（0x522CB4）**：FindResourceA('PNG') + MakeBitmap + AlphaCreate/AlphaSet/AlphaGet/GrayScale；**HTTPS 流查看器（0x52E3B0）**：`TmHttps` 标记 + `content-type:` 头驱动查看器选择；定时器族 SetTimer/KillTimer + GetTickCount。

| addr | 人工语义（批次 61） |
|---|---|
| 0x521BD0 | 空实现桩：`ret`（无操作虚方法） |
| 0x521E00 | 边界陈旧（0x299）：树节点释放族——0x413420×2（CString 赋值）后 ret 0xC；0x521F20 区块：0x4315C0 + free + 0x521D40 + **0x521E00 递归**（子树销毁）；0x521FA0：0x522020 + 0x521E00；0x521FD0：0x522020 + 0x4315C0；0x522000：异常清理（0x412660/0x9EA02F）+ 0x413550×2 |
| 0x522099 | 调整 thunk：sub ecx,0xA8; jmp 0x51FC20（Fiddler 导入面板析构的多重继承跳板） |
| 0x5220B0 | 边界陈旧（0x90）：0x4B5210 + free（释放）；0x82FA40 后 ret 4；0x522110 区块：0x4B5210 + free 再来一遍 |
| 0x522140 | 边界陈旧（0x320）：**主题色板处理**——键 **`主题`**(0xAF5444) ×6 次读取，十六进制颜色字面量 **`#1F2933`**(0xAFA5A8)/**`#E6EDF5`**(0xAFA5B0)（暗色主题前景/背景），0x4AFFF0（格式化）、0x67D013/0x67D359/0x7C23F0/0x7C1580（std::string 拼装）、0x831490——主题色解析为具体 RGB 值 |
| 0x522CB4 | 边界陈旧（0x2FC）：**PNG 资源加载与绘制**——**CxImage ctor**(0xA59CE8) + **Destroy**(0xA59CEC) + **FindResourceA('PNG')**(0xAE6724, IAT 0xA594F8) + **LoadResource**(0xA59CF4) + **MakeBitmap**(0xA59CDC) + **DeleteObject**(0xA59244) + 拷贝构造(0xA59CD8) + **GrayScale**(0xA59C94)/**AlphaIsValid**(0xA59C98)/**AlphaCreate**(0xA59C9C)/**AlphaSet**×2(0xA59CB8/0xA59CE0)/**AlphaGet**(0xA59D44) + **GetWidth/GetHeight** + **MulDiv**(0xA594E8)，vtable 0xAEFEA8——带 Alpha 的图标位图生成 |
| 0x522FB0 | 静态描述符 getter：返回 0xAFBF80（{0xAFC2B0, **0xE658**, 0xFFFF}——含资源 ID 0xE658 的模板描述） |
| 0x522FC0 | 静态描述符 getter：返回 0xAFBF78（{0x67F76E 代码指针, 0xAFAAF0, 0xAFC2B0}） |
| 0x524580 | 标量删除析构：0x524970 析构后 free（0x66EE0B） |
| 0x526F60 | 数据访问（0x80）：虚 [+0x58] 取上下文 + 0x7F49A0 解引用 + 0x4C15F0 有效性检查（ret 4 ×2） |
| 0x528640 | 边界陈旧（0x130）：0x681759 + 0x528660（ret 0xC）；0x528690 区块：**RedrawWindow**(0xA599BC) + 0x67823F×2 + 0x672421——重绘通知；0x528710 区块：0x675695 + **Enter/LeaveCriticalSection**(0xA59660/0xA5965C) 临界区保护 |
| 0x528770 | 边界陈旧（0x730）：**主界面 Docking 面板创建主体**——0x83B0D0（建面板）+ 0x854060（命名）成对出现，全部 GBK 标题：**`请求详情`/`响应详情`/`高亮`/`高亮规则`/`筛选`/`过滤规则`/`仅捕获规则`/`自动响应`/`自动响应规则`/`修改标头`/`修改头部规则`/`重定向`/`重定向规则`/`最大请求`/`最长请求`/`热门内容类型`/`热门请求域名`/`消息／事件`**（多数为 `标题\n名称` 对）+ 布局名 **`NormalLayout`**(0xAFC64C) + 0x864340/0x83B5E0/0x865700/0x83C210/0x83B380/0x83AFC0 + 0x528EA0/0x5294A0/0x8644D0/0x51DF70×2；0x528E40 区块：0x671C92 + 虚 [+0x6C] + 0x672071 + **AdjustWindowRectEx**(0xA59B50) |
| 0x5293A0 | 边界陈旧（0x2A8）：0x4E7F30/0x473720/0x4A1850/0x4174B0/0x4E9BA0/0x42B260 取记录（ret 8）；0x5294B0 区块：**0x83B380 ×22**（面板枚举）+ 0x83AFA0——按当前布局批量设置面板可见性 |
| 0x529648 | 边界陈旧（0x938）：**Docking 布局批处理**——0x83AFA0 ×40+、0x83AFC0 ×40+、0x83B2F0 ×23、0x83B170×2、0x528EA0 ×3——布局保存/恢复的完整序列 |
| 0x52AF50 | 记录取值（0x70）：0x7F49A0 + 0x4E7F30 + 0x42B260——从条目取显示字段 |
| 0x52E040 | 时间戳定时器（0xE0）：0x489F30 + **GetTickCount**(IAT 0xA5963C) + 0x4864E0/0x486EB0 + **SetTimer**(0xA59928) + 0x4315C0——请求耗时的滴答基准 |
| 0x52E1F0 | 边界陈旧（0xE0）：0x52AA90 + 0x536D90/0x530240 + **SetTimer**（ret 4）——视图刷新定时器 |
| 0x52E2D0 | 边界陈旧（0xE0）：0x52AA90 + 0x53DCB0（ret 8）；0x536D90/0x530240 + **SetTimer**（ret 8） |
| 0x52E3B0 | 边界陈旧（0x880）：**HTTPS 流内容查看器**——**`https://`**(0xAE6744) ×2 + **StrCmpNIA**(IAT 0xA5976C)、引擎标记 **`TmHttps`**(0xAEE154) ×2（虚 [+0x80] 通道）、**`https`**(0xAE822C)、头查找 **`content-type:`**(0xAF74A4) 经 0x502B20/0x502730/0x5028D0，0x4864E0/0x486AA0/0x4B5B00/0x4B5D30/0x53DA90/0x530000/0x52A5D0/0x4600D0/0x4BFEC0/0x52A780/0x4602E0/0x53DB60 + **SetTimer**——按 content-type 为 HTTPS 流选择查看器 |
| 0x52EC30 | 转发：0x52ECA0（ret 0x18） |
| 0x52EC60 | 边界陈旧（0x700）：0x52EC60 = 标量删除析构（0x52ECA0 + free，ret 0x18）；0x52ECD0 区块：0x53DA90/0x52AA90/0x40C590（ret 0x1C）；0x52ED40 区块：0x40C490/0x530000/0x571860×2/0x53DCB0/0x53DC30；0x52EEC0 区块：**SetTimer**；0x52EFF0 区块：0x53DA90/0x52AA90/0x530000 + **`content-type:`** 头解析（ret 0x38） |
| 0x52F360 | 转发：0x52F3D0（ret 0x18） |
| 0x52F390 | 标量删除析构：0x52F3D0 析构后 free（0x66EE0B） |
| 0x52F3D0 | 边界陈旧（0x260）：0x53DA90/0x52AA90/0x40C590（ret 0x1C）；0x40C490/0x4A1850/**SetTimer**/0x53DC30——视图处理与定时刷新 |
| 0x52F630 | 边界陈旧（0x400）：0x53DA90/0x52AA90/0x40D700/0x413550/0x40CAA0/0x53DCB0 + **SetTimer** ×2（ret 4）——参数化视图处理 |
| 0x52FA30 | 边界陈旧（0x1F0）：0x53DA90/0x52AA90/0x5300D0/0x571890/0x414A90/0x53DCB0 + **SetTimer**（ret 4） |
| 0x52FC20 | 边界陈旧（0x620）：0x52FC20 = 0x5300D0/0x5720A0/0x53DCB0；0x52FD0 区块：0x530000/0x572210；三个 `ret 0x10` 桩；0x5300F 区块：0x5722D0/0x572350（ret 0x18）——视图刷新族 |
| 0x530300 | 定时器清理（0x30）：0x530240 + **KillTimer**(IAT 0xA59918)（ret 4） |
| 0x531C99 | 边界陈旧（**0x14C6 字节**）：**规则→人可读描述生成器**——GBK 格式串全部落定：**`规则名称`**(0xAFC230)、**`仅捕获来自应用程序的流量`**(0xAFC23C)、**`仅捕获来自 %s 的流量`**(0xAFC200)、**`应用程序=%s`**/**`方法=%s`**/**`IP 地址=%s`**/**`URL 开头为=%s`**/**`域名=%s`**/**`类型=%s`**/**`状态=%s`**/**`用户=%s`**/**`耗时>=%.3f 秒`**/**`大小>=%.3f KB`**/**`速度<=%.3f KB/秒`**、**`新建过滤规则`**(0xAFC190)、**`高亮规则`**(0xAFC3C8)、**`过滤规则`**(0xAFC264)、`pid:`(0xAF0080)、`%.3f`(0xAEF160)；0x52950 区块：0x476EF0/0x531A10 + 0x530F10/0x540DF0/0x4DF4A0/0x44E7E0——高亮规则同族描述 |
| 0x534DA0 | 边界陈旧（0x864）：**导出族四路径**——**`.xml`** + 过滤器 **`XML 文件 (*.xml)|*.xml|所有文件 (*.*)|*.*||`** + 0x4D9E00（XML 导出）；**`.json`** + **`JSON 文件 (*.json)|…`** + 0x4D9F70（JSON 导出）；**`.tsv`** + **`TSV 文件 (*.tsv)|…`** + 0x4DA200（TSV 导出）；0x567AF0/0x535EE0/0x4DA470/0x4DA5F0/0x4D8290 第四路径；CFileDialog 族（0x6862DB/0x686D3B/0x687477/0x6865C4）+ 虚 [+0x10] 取当前项 |

> 六十一批合计 1,831 条人工语义；`documented` 255 → **2,517**，`derived` 降至 **973**（首次低于 1,000）。

### 16.61 批次 62：帮助菜单 URL 族 + 日志分享 + 空态/内存保护 + 临时文件导出（30 条）

本批 `0x535640`–`0x540A60`：

- **帮助菜单（0x539050–0x539B60）**：五个本地 PDF（**`overview.pdf`/`gettingstarted.pdf`/`faq.pdf`/`manual.pdf`/`api.pdf`**）与六个官网 URL（download/faq/support/feedback/contact/upgrade，均带 utm_source=app&utm_campaign=desktop 追踪参数）；预约链接 **`https://calendly.com/debugger/http-debugger-presentation/`**；续期提醒标记键 **`RenewDismiss`**；
- **日志分享（0x535640/0x535B1D）**：导出对话框（CDialogEx）+ 下载/导入两条失败提示（GBK 42B/71B）；**主列表空态（0x536800）**：`没有可显示的项目。请运行浏览器并打开一个网站` 与 localhost 版提示（75B）；**内存保护**：`为防止 HTTP Debugger 耗尽内存，捕获已暂停。……`（81B，MessageBoxA，标题 `HTTP Debugger`）；
- **外部打开（0x53E920/0x53EAF0）**：**GetTempPathA + GetTempFileNameA（前缀 `http`）** 生成临时文件后经 **ShellExecuteExA**（参数 ` "%s" "%s"`，动作 `open`）打开；**快捷键/焦点（0x53E450）**：GetAsyncKeyState + GetFocus；**主框架级联析构（0x5408F0/0x540A60）**：八组 vtable 依次切回 0xAF9330 基表。

| addr | 人工语义（批次 62） |
|---|---|
| 0x535640 | 边界陈旧（0x4DD）：**日志分享导出对话框**——0x7B7B60（alloca_probe 大栈帧）+ 0x9E7030 + 0x567AF0 + 0x535EE0 + 0x412E80 + 0x4D8A60；0x5357B0 起挂 **CDialogEx**(0x685719) + 0x672E28；错误提示两条：**`日志文件太大，请删除部分项目后重试。`**(0xAFCf28, GBK 36B)、**`无法分享日志，请重试。`**(0xAFCf00, GBK 22B)（0x67D561 弹窗族）+ 0x4F58E0 |
| 0x535B1D | 边界陈旧（0x493）：E_FAIL 抛错桩 + 异常；**分享日志下载/导入**：失败提示 **`无法下载分享的日志。请检查日志 ID 后重试。`**(0xAFCfe0, GBK 42B) 与 **`无法导入分享的日志。文件可能已损坏，或由其他版本的 HTTP Debugger 创建。`**(0xAFCf70, GBK 71B)；CDialogEx + 0x672E28/0x67E935/0x67BFBB + 0x4F5C90/0x53C020/0x566070/0x4C1D60 |
| 0x535FB0 | 对话框居中显示（0x19C）：**IsWindow** → 虚 [+0x164] 取尺寸 → **CenterWindow**(0x67511B) → 0x7F49A0；再 **ShowWindow**(0x6727B7) ×2 + 0x671BDC + 0x675BC7 + 0x4E4140 |
| 0x536800 | 边界陈旧（0x520）：**主列表空态与内存保护**——0x530DA0 + **___RTDynamicCast**(0xA163A9) + IsWindow/IsWindowVisible + 0x52AAE0/0x530D60/0x52AF20 + **0x4E9810（三指针 move 语义）** + 0x7F49A0；空态文案两条：**`没有可显示的项目。请运行浏览器并打开一个网站`**(0xAFC708, GBK 44B)、**`没有可显示的项目。请启动本地 Web 服务器，并通过 localhost 或 127.0.0.1 访问`**(0xAFC7B8, GBK 75B)，经 0x7CFC70 写入；**`为防止 HTTP Debugger 耗尽内存，捕获已暂停。请清空已捕获的流量，然后重新开始捕获。`**(0xAFD070, GBK 81B) 由 **MessageBoxA**(0xA599C4) 弹出，标题 **`HTTP Debugger`**(0xAEA250)；0x536B20 起为会话整理（0x4F32E0/0x483580/0x4836B0/0x452840）+ 0x52C010/0x52C400 |
| 0x539050 | 帮助菜单→官网下载页（0xA0）：URL **`https://www.httpdebugger.com/download?utm_source=app&utm_medium=help&utm_term=website&utm_campaign=desktop`**(0xAFD1E0) + 0x5673B0（ShellExecute 族） |
| 0x5390F0 | 帮助菜单→**`overview.pdf`**(0xAFD2DC) 使用手册（0x100）：先取官网 URL 再 0x567470 打开本地 PDF |
| 0x5391F0 | 帮助菜单→**`gettingstarted.pdf`**(0xAFD35C) 入门指南（0x100） |
| 0x5392F0 | 帮助菜单→**`faq.pdf`**(0xAFD3E4) 常见问题（0x100），同函数含官网 URL `https://www.httpdebugger.com/faq/faq.html?utm_source=app&utm_medium=help&utm_term=faq&utm_campaign=desktop` |
| 0x5393F0 | 帮助菜单→**`manual.pdf`**(0xAFD46C) 手册（0x100），同函数含官网 URL `https://www.httpdebugger.com/manual/manual.html?utm_source=app&utm_medium=help&utm_term=manual&utm_campaign=desktop` |
| 0x5394F0 | 帮助菜单→**`api.pdf`**(0xAFD4E8) API 文档（0x100） |
| 0x5395F0 | 帮助菜单→官网支持页（0xA0）：**`https://www.httpdebugger.com/support.html?utm_source=app&utm_medium=help&utm_term=support&utm_campaign=desktop`**(0xAFD478) + 0x5673B0 |
| 0x539690 | 边界陈旧（0x3F0）：**反馈/演示预约**——官网反馈 URL **`https://www.httpdebugger.com/feedback.html?utm_source=app&utm_medium=help&utm_term=feedback&utm_campaign=desktop`**(0xAFD530)；0x539750 起构造对话框（0x56CD30 + vtable 0xAEE2E4/0xAEE2CC + 0x7B8F40×2 + 0x672E28）；预约链接 **`https://calendly.com/debugger/http-debugger-presentation/`**(0xAFD4F0)；**Enter/LeaveCriticalSection**(0xA59660/0xA5965C) 保护 + IsWindow + 虚 [+0x54] + 0x466BB0/0x4B6A00 |
| 0x539A80 | 边界陈旧（0xE0）：官网联系页 **`https://www.httpdebugger.com/contact.html?utm_source=app&utm_medium=contact&utm_campaign=desktop`**(0xAFD5B8)；0x539B20 起为 **`RenewDismiss`**(0xAFD5A4) 设置项写入（0x4F4430/0x826D20/0x67CDDF）——续费提醒的“不再显示”标记 |
| 0x539B60 | 边界陈旧（0x160）：续费/升级页 **`https://www.httpdebugger.com/upgrade.html?utm_source=app&utm_medium=renew&utm_campaign=desktop`**(0xAFD648)；0x539C00 起 0x539E80 ×3（对话框构造变体）+ 0x482510/0x52C010 |
| 0x539CC0 | 对话框构造（0xF0）：0x56CD30 基类 + 0x81A4C0 + 0x7B8F40×4（四子控件）+ 0x672E28 + 0x539DB0——续费/关于对话框 |
| 0x53B892 | 边界陈旧（0x28E）：E_FAIL 抛错桩；0x53B8F0 起为**分享日志导入实现**：0x449810/0x452420（会话解析）+ 0x66EDD3 + 0x5419B0 + 0x44FD90（HAR）+ 0x452550/0x52C010/0x53BB20/0x453560（ret 0x14） |
| 0x53E450 | 边界陈旧（0x240）：**快捷键/焦点处理**——**GetAsyncKeyState**(IAT 0xA59B58) + **GetFocus**(IAT 0xA59940) + **CWnd::FromHandle**(0x675AB5)，0x53E360×2/0x53E270/0x4E9450×2/0x53E180，虚 [+0x214]——按键状态与焦点控件匹配 |
| 0x53E920 | 边界陈旧（0x1D0）：**临时文件导出并打开**——**GetTempPathA**(IAT 0xA5951C) + **GetTempFileNameA**(IAT 0xA595B4，前缀 **`http`**(0xAE8224)) + 0x689403 + 0x500B40 写内容（虚 [+0x3C]，含 `\r\n`）+ 0x689614/0x68945E + 虚 [+0x14] |
| 0x53EAF0 | 边界陈旧（0x280）：**ShellExecuteEx 打开导出文件**——0x7F49A0 + 0x4E7F30 + 0x52AA90×2 + 0x53E920（取路径）+ 参数模板 **` "%s" "%s"`**(0xAFDAE4) + **ShellExecuteExA**(IAT 0xA59724) + 动作 **`open`**；0x53EB80 为无参变体 |
| 0x53ED70 | 转发（0x30）：调 0x53EAF0 后经虚 [edi] 提交（ret 4）；0x53EB80 变体 |
| 0x540830 | 调整 thunk：sub ecx,0x80; jmp [[ecx+0x90]+0x60]（把 this 调整到 +0x90 子对象再转发虚槽 0x60） |
| 0x540840 | 虚槽转发：this+=0x90 后 jmp [[ecx]+0x1B4] |
| 0x540860 | 虚槽转发：this+=0x90 后 jmp [[ecx]+0x1AC] |
| 0x540880 | 虚槽转发：this+=0x90 后 jmp [[ecx]+0x1B0] |
| 0x5408A0 | 虚槽转发：this+=0x10 后 jmp [[ecx]+0x1A8]（编辑器子对象） |
| 0x5408B0 | 虚槽转发：this+=0x10 后 jmp [[ecx]+0x1A4] |
| 0x5408C0 | 虚槽转发：this+=0x10 后 jmp [[ecx]+0x198] |
| 0x5408D0 | 虚槽转发：this+=0x90 后 jmp [[ecx]+0x1A0] |
| 0x5408F0 | 边界陈旧（0x170）：**主框架子对象级联析构**——八组 vtable 依次切回 0xAF9330 基表（0xAFFD84/0xAFFD64、0xAFFBC8/0xAFFD44、0xAFFA4C/0xAFF8B0、0xAFF8D0/0xAFF714、0xAF5D58/0xAF5D40、0xAFF734/0xAFF578、0xAFF598/0xAFF3DC、0xAF167C/0xAF1664），配 0x568960/0x50F210×3/0x4F9130/0x4CFEA0/0x673BE9 |
| 0x540A60 | 边界陈旧（0xF0）：**子视图析构（四种）**——vtable 0xAFF3FC/0xAFF3BC、0xAFF220/0xAFF39C、0xAFF084/0xAFF200、0xAFEEE8/0xAFF064 依次置入并切回 0xAF9330，配 0x7B90D0×2/0x50D0E0/0x4FAEB0/0x50D9C0/0x4E2500 |

> 六十二批合计 1,861 条人工语义；`documented` 255 → **2,560**，`derived` 降至 **942**。

### 16.62 批次 63：请求详情视图构造 + 标量删除析构族（0x758–0x1398）+ 消息映射五例（30 条）

本批 `0x540B50`–`0x541BD0`，**详情视图骨架**：

- **构造（0x540B50）**：0x673B2C 基类 → vtable 0xAFEEE8/0xAFF064 → 建 [+0x90] 子对象（vtable 0xAF3C64/0xAF3C4C，[+0x1A0]=1）→ 依次建 [+0x90+0x1D0]/[+0x2A0]/[+0x360]/[+0x430]/[+0x4F0]/[+0x5B0]/[+0x680]/[+0x7E0]（0x7BAC60/0x7C8380/0x7F5D90/0x7B8F40）→ [+0x8B8]=0xA5CCFC；三处内嵌 CString（SSO cap 0xF）；
- **析构族（0x5411F0–0x5418F0，13 个）**：统一模式 = vtable 切换 → 子对象销毁（0x568960/0x50F210/0x4F9130/0x4CFEA0/0x4FAEB0/0x50D9C0/0x4E2500/0x4E0B80/0x4DEC90/0x50D0E0/0x540A60/0x540E90 等）→ 0xAF9330 + 0x673BE9（CWnd 基类）→ flag 位 1 判定 free、位 4 判定 normal delete（MFC `operator delete` 0x411350）；对象大小 0x240–0x1398；
- **GetThisMessageMap 五例**（0x541B90–0x541BD0）：0xAFE000/0xAFDF98/0xAFDBF8/0xAFDF30/0xAFDE68，父表统一 0x675D05。

| addr | 人工语义（批次 63） |
|---|---|
| 0x540B50 | 边界陈旧（0x2A0）：**请求详情视图构造**——0x673B2C 基类后 vtable 0xAFEEE8/0xAFF064，[+0x84]/[+0x88] 置 1，0x56CD30 建 [+0x90] 子对象（vtable 0xAF3C64/0xAF3C4C，[+0x1A0]=1），再建 [+0x90+0x1D0]（0x7BAC60）、[+0x2A0]（0x7C8380，vtable 0xAEEB90）、[+0x360]（0x7BAC60）、[+0x430]/[+0x4F0]（0x7C8380）、[+0x5B0]（0x7BAC60）、[+0x680]（0x7F5D90）、[+0x7E0]（0x7B8F40，vtable 0xAF1AD4）、[+0x8B8]=0xA5CCFC；三处 CString（[+0x1B8]=0/[+0x1BC]=0xF SSO）——详情面板骨架 |
| 0x540E90 | **视图析构（0x60）**：vtable 0xAFE878/0xAFE9F4（子对象 0xB0869C/0xB08868），0x42B260 释放 [+0x318]，0x7B90D0 释放 [+0x240]，0x50D0E0 释放 [+0x90]，末切 0xAF9330 并 jmp 0x673BE9（CWnd 基类） |
| 0x540EF0 | 视图析构变体（0x60）：vtable 0xAFE6DC/0xAFE858，其余结构同 0x540E90（0x42B260/0x7B90D0/0x50D0E0 + 基类） |
| 0x540F50 | 视图析构变体（0x60）：vtable 0xAFE560/0xAFE3C4，其余结构同 0x540E90 |
| 0x540FB0 | 视图析构变体（0x60）：vtable 0xAFE3E4/0xAFE3A4，其余结构同 0x540E90 |
| 0x541010 | 边界陈旧（0xB0）：0x541010 = 视图析构变体（vtable 0xAFE208/0xAFE384，0x42B260/0x7B90D0/0x50D0E0）；0x541070 起为第二析构（vtable 0xAFE06C/0xAFE1E8，子对象 0xB05ABC/0xB05A44，仅 0x50D0E0）；0x5410B0 = 条件释放（[ecx] 非空则调 0x5419B0） |
| 0x5411F0 | **标量删除析构（0x70）**：vtable 0xAFFD84/0xAFFD64，0x568960 销毁 [+0x90] 子对象，切 0xAF9330 + 基类，按 flag 位 1 判定 free、位 4 判定 `operator delete`（size **0x758**）——请求详情视图 |
| 0x541260 | 标量删除析构（0x80）：vtable 0xAFFBC8/0xAFFD44（子对象 0xB08078/0xB082A0），0x50F210，free/normal delete（size **0x1198**） |
| 0x5412E0 | 标量删除析构（0x70）：vtable 0xAFFA4C/0xAFF8B0，0x4F9130，free/delete（size **0x880**） |
| 0x541350 | 标量删除析构（0x80）：vtable 0xAFF8D0/0xAFF714（子对象 0xAF5D58/0xAF5D40），0x50F210，free/delete（size **0x1198**） |
| 0x5413D0 | 标量删除析构（0x70）：vtable 0xAFF734/0xAFF578，0x4CFEA0，free/delete（size **0xB30**） |
| 0x541440 | 标量删除析构（0x80）：vtable 0xAFF598/0xAFF3DC（子对象 0xAF167C/0xAF1664），0x50F210，free/delete（size **0x1198**） |
| 0x5414C0 | 标量删除析构（0x40）：直接调 0x540A60 析构后 free/delete（size **0x3F0**） |
| 0x541500 | 标量删除析构（0x70）：vtable 0xAFF220/0xAFF39C，0x4FAEB0（批次 57 的视图析构），free/delete（size **0x1398**） |
| 0x541570 | 标量删除析构（0x70）：vtable 0xAFF084/0xAFF200，0x50D9C0（批次 58 的面板析构），free/delete（size **0x5A0**） |
| 0x5415E0 | 标量删除析构（0x70）：vtable 0xAFEEE8/0xAFF064，0x4E2500，free/delete（size **0x950**） |
| 0x541650 | 标量删除析构（0x70）：vtable 0xAFED4C/0xAFEEC8，0x4E0B80，free/delete（size **0x12E0**） |
| 0x5416C0 | 标量删除析构（0x70）：vtable 0xAFEBB0/0xAFED2C，0x4DEC90，free/delete（size **0xE80**） |
| 0x541730 | 标量删除析构（0x80）：vtable 0xAFEA14/0xAFEB90（子对象 0xAF3144/0xAF312C），0x50F210，free/delete（size **0x1198**） |
| 0x5417B0 | 标量删除析构（0x40）：调 0x540E90 后 free/delete（size **0x350**） |
| 0x5417F0 | 标量删除析构（0x40）：调 0x540EF0 后 free/delete（size **0x350**） |
| 0x541830 | 标量删除析构（0x40）：调 0x540F50 后 free/delete（size **0x350**） |
| 0x541870 | 标量删除析构（0x40）：调 0x540FB0 后 free/delete（size **0x350**） |
| 0x5418B0 | 标量删除析构（0x40）：调 0x541010 后 free/delete（size **0x350**） |
| 0x5418F0 | 标量删除析构（0x80）：vtable 0xAFE06C/0xAFE1E8（子对象 0xB05ABC/0xB05A44），0x50D0E0，free/delete（size **0x240**） |
| 0x541B90 | **GetThisMessageMap**：返回 0xAFE000（父 0x675D05、条目 0xAFE008） |
| 0x541BA0 | **GetThisMessageMap**：返回 0xAFDF98（父 0x675D05、条目 0xAFDFA0） |
| 0x541BB0 | **GetThisMessageMap**：返回 0xAFDBF8（父 0x675D05、条目 0xAFDC68） |
| 0x541BC0 | **GetThisMessageMap**：返回 0xAFDF30（父 0x675D05、条目 0xAFDF38） |
| 0x541BD0 | **GetThisMessageMap**：返回 0xAFDE68（父 0x675D05、条目 0xAFDED0） |

> 六十三批合计 1,891 条人工语义；`documented` 255 → **2,591**，`derived` 降至 **912**。

### 16.63 批次 64：会话树红黑树容器内核 + GetThisMessageMap 六例 + 调整 thunk 链（30 条）

本批 `0x541BE0`–`0x54475B`：

- **会话树容器内核**（批次 55 结构树内核的姊妹族）：节点 **0x44 字节步长**批量构造/赋值（两处内嵌 CString 深拷贝，cap≥0x10 取堆指针）；节点 **0x1C 字节**红黑树节（三指针+颜色位）浅拷贝分配/释放对（0x544180/0x5441A0）；**0x501 字节重平衡插入**（上限 0x9249248，越限抛 'map/set<T> too long'；三-case 旋转与 +0xC 颜色翻转、+0xD 哨兵位）；**树节点 operator=**（0x5440F0，三串深拷贝 + 尾字段）
- **HasChildren 谓词（0x543BA0）**：[+0x364]==0 且 [+0x368]>0——树节点“未展开且有子节点”；**迭代器适配器（0x543B80）**：{vtable 0xAFDBC4, ptr} COM 式包装；全局 getter 0xBA0850；
- **GetThisMessageMap 六例**（0x541BE0–0x541C30）：0xAFDE00/0xAFDD98/0xAFDD90/0xAFDD28/0xAFDC60/0xAFDBDC，父表统一 0x675D05；**调整 thunk 十五连**（0x5446C1–0x54475B）：全部 `sub ecx,0x80; jmp 析构体`——详情视图多重继承跳板群。

| addr | 人工语义（批次 64） |
|---|---|
| 0x541BE0 | **GetThisMessageMap**：返回 0xAFDE00（父 0x675D05、条目 0xAFDE70） |
| 0x541BF0 | **GetThisMessageMap**：返回 0xAFDD98（父 0x675D05、条目 0xAFDE08） |
| 0x541C00 | **GetThisMessageMap**：返回 0xAFDD90（父 0x675D05、条目 0xAFDDA0；后接 0x675D05/0xAFDE08 双表交叉引用） |
| 0x541C10 | **GetThisMessageMap**：返回 0xAFDD28（父 0x675D05、条目 0xAFDD30） |
| 0x541C20 | **GetThisMessageMap**：返回 0xAFDC60（父 0x675D05、条目 0xAFDCC8） |
| 0x541C30 | **GetThisMessageMap**：返回 0xAFDBDC（父 0x675D05、条目 0xAFDC00；后接 0xB37498 数据/0x543610 代码） |
| 0x543A40 | **会话树节点批量构造（0xB0）**：按 0x44 字节步长逐项拷贝——五个 dword 原样拷贝后，经 0x413420（operator=）拷贝两处内嵌字符串（偏移 +0xC/+0x24），循环至 begin==end（ret 0xC）——std::map 重建/复制主体 |
| 0x543AF0 | **会话树节点批量赋值（0x80）**：同 0x44 字节步长，对每节点两处字符串按 cap≥0x10 判定取堆指针后经 0x413550（CString ctor）深拷贝——自赋值保护（begin 指针与目的区重叠检查） |
| 0x543B70 | getter：返回全局 **0xBA0850**（全局数据结构地址） |
| 0x543B80 | **迭代器适配器（0x20）**：把 `*out` 写为 {vtable 0xAFDBC4, [ecx+4]}——给裸指针包装虚接口（COM 式包装器） |
| 0x543BA0 | **谓词判断（0x20）**：[ecx+4]→[+0x364]==0 且 [+0x368]>0 时返回 true——“有子节点且未展开”类判定（树节点 HasChildren） |
| 0x5440F0 | **节点拷贝赋值（0x90）**：三个 dword 拷贝 + 三处内嵌 CString 深拷贝（cap≥0x10 取堆指针，0x413550）+ 两个尾字段拷贝（+0x58/+0x5C），ret 4——会话树节点 operator= |
| 0x544180 | **节点内存分配（0x20）**：operator new(0x1C) 后把 [esi] 三 dword 原样拷入新块——0x1C 字节红黑树节点（含父/左右/颜色）的浅拷贝分配 |
| 0x5441A0 | 节点释放：free(ptr, **0x1C**)（ret 4） |
| 0x5441C0 | 边界陈旧（**0x501 字节**）：**红黑树重平衡插入（_Insert 节点版）**——上限 0x9249248 检查越限抛 **'map/set<T> too long'**(0xAE70D4) 并调 0x5441A0 回收；经典三-case 旋转（左旋/右旋改链、节点 +0xC 颜色位翻转、+0xD 哨兵位判定），插首/插尾三指针改链（ret 0x14） |
| 0x5446C1 | 调整 thunk：sub ecx,0x80; jmp 0x541350（多重继承析构跳板） |
| 0x5446CC | 调整 thunk：sub ecx,0x80; jmp 0x541730 |
| 0x5446D7 | 调整 thunk：sub ecx,0x80; jmp 0x541870 |
| 0x5446E2 | 调整 thunk：sub ecx,0x80; jmp 0x5418F0 |
| 0x5446ED | 调整 thunk：sub ecx,0x80; jmp 0x541570 |
| 0x5446F8 | 调整 thunk：sub ecx,0x80; jmp 0x5416C0 |
| 0x544703 | 调整 thunk：sub ecx,0x80; jmp 0x541440 |
| 0x54470E | 调整 thunk：sub ecx,0x80; jmp 0x541500 |
| 0x544719 | 调整 thunk：sub ecx,0x80; jmp 0x5413D0 |
| 0x544724 | 调整 thunk：sub ecx,0x80; jmp 0x541830 |
| 0x54472F | 调整 thunk：sub ecx,0x80; jmp 0x5417F0 |
| 0x54473A | 调整 thunk：sub ecx,0x80; jmp 0x5417B0 |
| 0x544745 | 调整 thunk：sub ecx,0x80; jmp 0x5412E0 |
| 0x544750 | 调整 thunk：sub ecx,0x80; jmp 0x5414C0 |
| 0x54475B | 调整 thunk：sub ecx,0x80; jmp 0x5415E0 |

> 六十四批合计 1,921 条人工语义；`documented` 255 → **2,621**，`derived` 降至 **882**。

### 16.64 批次 65：视图初始化主体（进程分类 java/curl/openssl + 主题重排 + 工具条布局）+ 消息预处理族（30 条）

本批 `0x544766`–`0x546E40`，核心是**详情视图的初始化与布局**：

- **初始化主体（0x546AB0 及内嵌 0x546AF0）**：IsWindow 判活 → 0x56D1E0 + 0x548960 → 主题重排；四窗口 `SendMessageA(0x445, 0, 0x40000)` → **双回调对象安装**（operator new 0x70、vtable 0xB0047C、[+0x64]=owner/[+0x68]=handler/[+0x6C]=调整值，经 0x8798D0 以单字符键 `C` 挂入 [+0x39C]/[+0x524]）；切换通知回调 0x546CF0/0x546D50（`PostMessageA(0x8001)`，[+0x688]/[+0x68C] 互为反转）、定时器族（SetTimer 1/2000ms、KillTimer）；**0x546E20 = 委托跳转 thunk**（ecx=[+0x6C]+[+0x64] 后 jmp [+0x68]）；
- **进程分类（0x5459C0）**：读 `[this+0x1A0]` 进程名，大小写不敏感比对 `java.exe`/`javaw.exe`、`0x488A90` 后缀判定、`curl.exe`、`openssl.exe` → 类别 0–4，随后构建 0x84 字节条目（多组内嵌 CString）移入 `[this+0x1AC]`——按进程名分派请求图标/分组；
- **主题重排（0x546120）**：GBK 字面量 **`主题`**(0xAF5444) + 空串兜底(0xAD965E)，[+0x5A8]/[+0x5AC] 双指针表（0xB00BC0/0xB00BD4），除数 6（魔数 0x2AAAAAAB）迭代分栏 0x547140（+0x18 步长）；
- **布局计算（0x546780/0x546860）**：双段高度 MoveWindow（先 0x64 再 [+0x690]）+ `SendMessageA(0x441)`；工具条按两组按钮 ID（0xC/1/0xA/6/1 与 0x2C/0xC/1/0xA/0xA/1）求宽度和后自适应；
- **消息族**：PreTranslateMessage（0x5450C0，键范围 0x100–0x109 排除 VK_RETURN/TAB/ESCAPE，GetFocus→IsDialogMessage 类判定）、命令路由（0x545140）、CWnd::IsChild 包装（0x5447C0）、**PathFileExistsA 助手**（0x545910，cap≥0x10 取堆指针）；
- **标量删除析构六例**（0x544850/0x545020/0x5454B0/0x545850/0x545890/0x5458D0/0x546E40，size 0x1C/0x128/0x130/0x698/0x80/0x88/0x70）+ 向量分块追加（0x544890，0x1FFFFFFF 元素块）与向量析构（0x544F10，vtable 0xA8E260）。

| addr | 人工语义（批次 65） |
|---|---|
| 0x544766 | 调整 thunk：sub ecx,0x128; jmp 0x524580（多重继承跳板） |
| 0x544771 | 调整 thunk：sub ecx,0x80; jmp 0x5411F0 |
| 0x54477C | 调整 thunk：sub ecx,0x80; jmp 0x5418B0 |
| 0x544787 | 调整 thunk：sub ecx,0x80; jmp 0x541260 |
| 0x544792 | 调整 thunk：sub ecx,0x80; jmp 0x541650 |
| 0x5447C0 | **CWnd::IsChild 包装（0x70）**：实参为空则 IsChild([this+0x20],NULL) 必假，否则 IsChild([this+0x20], [p+0x20])（IAT 0xA59B54）；尾部 0x5447F0 = 成对字段交换（out[0]/out[4] 取回 [this+0x98]/[this+0x9C] 旧值后写入新值，ret 0xC） |
| 0x544850 | **标量删除析构（0xF0）**：0x544F10 析构内核后 flag 位 1 走 0x66EE0B、位 4 走 operator delete（size **0x1C**）；内嵌 0x544890 = **向量分块追加**：按 0x1FFFFFFF 元素×4 字节为块上限，0x68B84D（分配路径）/0x68B631（拷贝路径，失败则 0x6924AC+0x66F7EB 抛错）逐块搬运 |
| 0x544EF7 | 向量越界抛错 thunk：push 0/push 3 → 0x6924AC + 0x66F7EB（invalid-parameter/throw）；紧随 0x544F10 = **向量析构**：vtable 0xA8E260，释放数据指针 [+4]（0x66EE0B）+ 清 size/capacity ([+0xC]/[+0x10]) + 释放次级缓冲 [+0x14]（0x68F0DD） |
| 0x544FA0 | **命令/通知处理（0x50，ret 0x10）**：0x67F844 判定通过后，若 [this+0x120] 的文档对象 [+0x40] 非空则清标志位 [this+0x8C]，返回 1；判定失败直接返回 0 |
| 0x544FF0 | 双路消息转发（0x30，ret 8）：内嵌视图 [this+0x120] 存在则先 0x82DF00(arg0)，再统一 0x681472(this, arg0, arg1) |
| 0x545020 | **标量删除析构（0xA0）**：先 0x689278 销毁 [this+0x120]、0x67ED20 核心析构，flag 位 1 走 0x66EE0B、位 4 走 operator delete（size **0x128**） |
| 0x5450C0 | **PreTranslateMessage（0x80）**：键消息 0x100–0x109 且 wParam 非 VK_RETURN(0xD)/VK_TAB(9)/VK_ESCAPE(0x1B) 时，GetFocus→0x675AB5→IsDialogMessage 类判定（0x682FCD，参数 0xA8FE10）；否则 0x681BBD（PreTranslateInput）兜底，[this+0x120] 存在再 0x82E050；ret 4 返回是否已处理 |
| 0x545140 | **命令路由（0x90，ret 0x10）**：ID 0x15 先行 0x6773D0；[this+0x120] 存在则 0x82DC80 四参转发；两处均未处理时再 0x6773D0 兜底，任一命中返回 1 |
| 0x5451D0 | getter：返回 [this+0xD4] |
| 0x5451E0 | **重建内嵌视图（0x60）**：销毁旧 [this+0x120]（0x689278）→ 0x682F54(hwnd) 创建新对象存回 → 0x82E860(this) + 0x82C9C0 接线，成功返回 1 |
| 0x545240 | 三步联动（0x50）：[this+0x120] 存在则 0x82E6A0(arg) + 0x8461E0(1,arg) + 0x695480 取文档后 0x842A90(arg)——选中项/文档状态同步 |
| 0x545290 | 三步联动变体（0x50，ret 8）：0x82DA70(arg0) + 0x8453C0(arg1,arg0) + 0x695480 → 0x8422E0(arg0) |
| 0x5452E0 | **面板构造（0x1D0）**：0x5494B0 基类 → vtable 0xB00294 → SubclassDlgItem(0x829A,1) → 内嵌 [ +0x128]（vtable 0xB01560，+0xC 虚调用存 [+0x128]，Subclass 0x8340/0x8265）→ [+0x258]（0xB00F48，Subclass 0x8258）→ [+0x380]（0xAFFF18）→ [+0x4B0]（0xB012B0，Subclass 0xA6）→ [+0x5D8]（0xAFA6CC，Subclass 0x834C）→ [+0x700]=0；0xAFFF18/0xAFA6CC 为 vtable 指针字节误读成 '棍g'，非字符串；失败路径统一抛 0x80004005（0x413C90） |
| 0x5454B0 | 标量删除析构（0x5248D0 核心，operator delete size **0x130**） |
| 0x5454F0 | **托管对象关闭（0x40）**：[this+0x700] 持 CWnd*，IsWindow（0xA59938）判活则调其虚函数槽 +0x60 （销毁），否则仅清空 [+0x700]——弹出窗口/提示的延迟关闭 |
| 0x545850 | 标量删除析构（0x52DE80 核心，operator delete size **0x698**） |
| 0x545890 | 标量删除析构（0x689D6B 核心，operator delete size **0x80**） |
| 0x5458D0 | 标量删除析构（0x866990 核心，operator delete size **0x88**） |
| 0x545910 | **PathFileExistsA 助手（0x20）**：CString cap≥0x10 取堆指针否则 SSO 内联缓冲，setne 返回存在性（IAT 0xA59770） |
| 0x545930 | 边界陈旧（**0xE50 字节**）：0x545930（0x88）= **DDX_Control ×7**（0x67112F，ID 0x4DB/0x500/0x502/0x504/0x505/0x506/1 → [+0x298]/[+0x318]/[+0x3A0]/[+0x420]/[+0x4A0]/[+0x528]/[+0x5B0]）；0x5459C0 = **进程分类/条目构建主体**：读 [this+0x1A0] 进程名，大小写不敏感比对 'java.exe'/'javaw.exe'（0x412930，前者映射类别 1）、0x488A90（后缀判定）→ 'curl.exe'（类别 3）→ 'openssl.exe'（类别 4）→ 否则 0；随后构建 0x84 字节步长的条目（多组内嵌 CString +0x28/+0x30/+0x54/+0x6C 与 +0x48 三 dword 结构）移入 [this+0x1AC]——**按进程名（Java/cURL/OpenSSL）分派请求图标/分组**；0x546120 = **主题重排主体**：[this+0x220] 状态 + 全局 0xBA8EBC，读取 GBK 字面量 **'主题'**(0xAF5444)（空串 0xAD965E 兜底，0x67C9A5），[+0x5A8]/[+0x5AC] 双指针表（0xB00BC0/0xB00BD4），SendMessageA 0xB 消息 + 0x672765 载入，0x547080×2 布局，除数 6（魔数 0x2AAAAAAB）迭代 0x547140（+0x18 步长分栏），ShowWindow(0xA59944 InvalidateRect)，0x546EA0 收尾 |
| 0x546780 | **双段高度布局（0xE0，ret 0x10）**：MoveWindow(0x672421)(x,y,w,高度=0x64,repaint=1) → SendMessageA(自定义 0x441,0,0)（[this+0x690] 清零）→ MoveWindow(x,y,w,高度=[this+0x690],1)，返回最终高度；孪生 0x5467F0 同构但返回高度+2 |
| 0x546860 | **工具条排布计算（0x250）**：对 [p+0x84] 对象按两组按钮 ID（0xC/1/0xA/6/1 与 0x2C/0xC/1/0xA/0xA/1）经 0x8796A0/0x879750 求宽度和；[p+0x80] 对象经 0x67A94C/0x87D740/0x87F7F0（上限 0x7FFFFFFF）/[+0xC0]/0x87DC20 测量宽度，坐标差值计算后 MoveWindow + SendMessageA(0x441)——工具条自适应布局 |
| 0x546AB0 | **视图初始化入口（0x370）**：IsWindow([this+0x298+0x20]) 判活 → 0x56D1E0(this) + 0x548960([+0x5B0]) + jmp 0x546120（主题重排）；内嵌 0x546AF0 = **初始化主体**：0x7BCC20 基础 → 四窗口 SendMessageA(0x445,0,0x40000)（[+0x2B8]/[+0x3C0]/[+0x440]/[+0x548]）→ 双回调对象安装（operator new 0x70，vtable 0xB0047C，[+0x64]=owner、[+0x68]=0x546CF0/0x546D50、[+0x6C]=0，经 0x8798D0 以单字符键 **'C'**(0xADDC4C) 挂入 [+0x39C]/[+0x524]）→ 0x4AFFF0/0x672765 载入 （vtable 0xB00460）→ **call 0x5459C0（进程分类）** → 虚槽 +0x194 + 0x67268F 布局 + 对象引用计数释放（lock xadd [esi+0xC]）；回调 0x546CF0/0x546D50 = 切换通知：0x567700 比对 [+0x24C]/[+0x27C] 键，PostMessageA（IAT 0xA59924）0x8001 更新 [this+0x688]/[+0x68C]（互为反转）；0x546DB0 = 定时器：0x546370 + **SetTimer(1,0x7D0=2000ms)**（IAT 0xA59928）；0x546DD0 = 定时器响应：KillTimer(1) + 清 [+0x688]/[+0x68C] + 0x546370；0x546CD0 = 尺寸回调：[p+0x18]-[p+0x10] 写入 [this+0x690] |
| 0x546E20 | **委托跳转 thunk（0x20）**：ecx=[this+0x6C]+[this+0x64]（新 this），jmp [this+0x68]——回调对象（+0x64 owner/+0x68 handler/+0x6C 调整值）的虚调用适配器 |
| 0x546E40 | 标量删除析构（0x87A700 核心，operator delete size **0x70**——即 0x546AB0 中安装的回调对象） |

> 六十五批合计 1,951 条人工语义；`documented` 2,621 → **2,682**（含本批描述的子函数地址），`derived` 降至 **851**。

### 16.65 批次 66：HTTP/2 连接详情渲染（ALPN/流 ID）+ 富文本渲染栈（Consolas/Segoe UI/超链接）+ 主题重建（30 条）

本批 `0x546E78`–`0x552010`，两大渲染主体：

- **HTTP/2 连接详情（0x550AB0，0xFEB 字节）**：`Connection`/`HTTP/2`/`ALPN`/GBK **`流 ID`**(0xADDEA4，0xC1F7='流')节点 + `content-type:`/`content-encoding:` 头部取值（0x502B20）+ 百分比/时间缩放计算（浮点因子 0xB15868/0xB15920）+ `Main` 组与 GBK **`请求`** 摘要；子函数 0x551670 = **聚合统计渲染**（尺寸极值/计数/四组累加求和）；0x551AE0 起 = **图像属性渲染**：CxImage GetWidth/GetHeight/GetNumColors/GetXDPI/GetYDPI/GetNumFrames/GetFrameDelay 全指标链（IAT 0xA59D00–0xA59D40）；
- **富文本渲染栈（0x546EA0 起）**：按主题选样式表（0xB00BC0/0xB00BD4）→ `SendMessageA(0xB)` 关重绘 → 逐段构 LOGFONT（字体名 **`Consolas`**(0xADDC34)/`Segoe UI`(0xADDC40)）→ 0x5477A0 绘制；支持 `**` 加粗、`\r\n` 换行、**`<Hyperlink Foreground='%s' Click='%s'>%s</Hyperlink>`**(0xADDDC4) 可点击链接、`Copy`/`Copied.`/`Failed` 复制状态；
- **主题重建（0x54A7B0 起）**：三次 `主题` 配置读取 + 0x7DF710/0x7DE880 面板刷新 + GetStockObject + RedrawWindow；**主题背景绘制**（0x548C60）与 **窗格/分隔条绘制**（0x547EC0，FillRect + 度量族 0x87D740–0x87DC20）；
- **辅助族**：全局表 getter（0xB00C68/0xB00CA0/0xB01A6C/0xB020C8/0xB02A58/0xB02A60）、恒 -1 虚默认（0x548030）、0xFFFF 常量（0x549470）、`'%d'` 格式化（0x549ED0）、SetTimer/KillTimer 定时器对（0x54A600/0x54A710）、adjustor thunk（0x5505B4/0x551FF0/0x551FF8）、标量删除析构（0x548F40 size 0xAC、0x5509F0 size 0x2F8）。

| addr | 人工语义（批次 66） |
|---|---|
| 0x546E78 | 调整 thunk：sub ecx,0xA8; jmp 0x545850（多重继承析构跳板） |
| 0x546E90 | 边界陈旧（**0xF40 字节**）：0x546E90 本体仅 0xF 字节——`cmp arg,ecx; sete al` 的**对象等价判定**；0x546EA0 起为**消息正文渲染主体**：按主题选择样式表指针（0xB00BC0/0xB00BD4），`SendMessageA(0xB,0,0)` 关重绘 → `SendMessageA(0x443)` 交接 → 清文本(0x672765, 空串 0xAD965E) → 0x5479B0 取片段向量（0x18 字节步长）→ 逐段构 LOGFONT（0x9E7030 清零、lfHeight=0x54、0x195/0xE0000000/0xB4 字重旗标、0x9ED4CF 拷入字体名 **'Consolas'**(0xADDC34) 或 **'Segoe UI'**(0xADDC40)）→ 0x5477A0 绘制 → 收尾 INVALIDATE；同区含 **'**'**(0xADDC20) 加粗标记、**'\r\n'**(0xADDC30) 换行、**'Copy'**(0xADDE0C)、**'<Hyperlink Foreground=\'%s\' Click=\'%s\'>%s</Hyperlink>'**(0xADDDC4)、**' Foreground=\'%s\''**(0xADDDB0)、**'Copied.'**(0xADDE04)/**'Failed'**(0xADDDFC) ——可点击超链接/复制状态提示的富文本渲染栈 |
| 0x547DD0 | **全局服务指针取用 + 字符串格式化（0xA0）**：0x66FD20 取全局模块状态 → 虚槽 +0xC 返回值 +0x10 写入 out 参数 → 0x4AFFF0 格式化；异常路径抛 0x80004005（0x413C90） |
| 0x547E70 | 边界陈旧（0x1B0）：0x547E75 = 空实现 `ret`（未处理消息占位）；0x547E80 = **WM_SETCURSOR 处理**（0x67E935 + LoadCursorA(0xA599D4) + SetCursor(0xA59B04)，ret 0xC）；0x547EC0 = **窗格/分隔条绘制**：0x67A9B5 + 0x7BCD90/0x7BCFE0 + GetParent(0xA599FC) + 0x675AB5 取 CWnd + SendMessageA + FillRect(0xA59A3C) + 0x7FA190/0x7F8640/0x67D359 + 0x87D740/0x87EFD0/0x87F7F0/0x87F370/0x8811C0/0x87DC20 度量 + 0x7BD830/0x67AB3F 收尾 |
| 0x548020 | getter：返回全局 **0xB00C68**（主题/样式数据表） |
| 0x548030 | 虚函数默认实现：`or eax,-1; ret 8`——恒返回 **-1**（“未处理/无效索引”占位） |
| 0x548040 | getter：返回全局 **0xB00CA0** |
| 0x548C40 | 边界陈旧（0x21A）：0x548C45 = 空实现 `ret`；0x548C60 = **主题背景绘制**：0x67A9B5 + GetParent + 0x675AB5 取 CWnd + SendMessageA + GetClientRect(0xA599BC) + FillRect(0xA59A3C) + GetBkColor(0xA59214) + GBK 字面量 **'主题'**(0xAF5444, 0x67C9A5 读配置) + 0x67BCE7/0x67B53E/0x67BA73/0x67BB76/0x672071 画笔与裁剪设置 + 0x66FD20→虚槽+0xC + 0x67600C + 虚槽 [+0x68] |
| 0x548F40 | 边界陈旧（0x130）：**标量删除析构**（0x7C4EB0 核心 + 0x66EE0B，operator delete size **0xAC**）；尾随 0x548F90 = **规则/面板联动**：虚槽 +0x16C/+0x174/+0x170 三连 + **0x4F3410（规则引擎）** + 虚槽 +0x198 + 0x67D359/0x67D013（ret 8） |
| 0x549070 | 边界陈旧（0x3D0）：0x549070 = **边距初始化**：0x807250 基类 + `SetRect(&[+4], 2,2,4,2)`（0xA59A18）+ [+0x14]=0；0x5490A0 = **窗格度量子函数**：0x806FF0/0x881C40/0x881C20 取值分支 + 0x67D359 + std::string 族（0x7C23F0/0x7C16E0/0x7C17C0）拼装 + 虚槽 [edx+8]/[edx+0x70]/[eax+0x4C] 尺寸协商（ret 0x1C） |
| 0x549440 | 释放辅助（0x30）：0x806510 拆解后 0x7B6DF6 free，ret 4 |
| 0x549470 | 常量 getter：`mov eax,0xFFFF; ret`（0xFFFF = 最大计数/无效项标记） |
| 0x549550 | getter：返回全局 **0xB01A6C** |
| 0x549980 | 边界陈旧（0x220）：0x549980 = 包装（0x830A50 + 0x5499A0，ret 4）；0x5499B0 = **可见区有效性判定**：0x8301B0 + IsWindow(0xA59938) + GetClientRect(0xA599BC) + IsRectEmpty(0xA59A10) + RedrawWindow(0xA599BC) 组合；另含 0x830300、0x830560 两个 0xC 参转发（各 ret 0xC） |
| 0x549ED0 | **ID 文本格式化（0x90，ret 8）**：0x66FD20 取全局模块状态 → 虚槽 +0xC 返回 +0x10 存 out → **'%d'**(0xAE7784) 0x4AFFF0 格式化；失败抛 0x80004005 |
| 0x549F60 | 窗口状态转发（0x70）：IsWindow(0xA59938) 判活后 SendMessageA(0xA5992C) 两次（读/写状态对） |
| 0x549FD0 | getter：返回全局 **0xB020C8** |
| 0x54A600 | 边界陈旧（0x110）：0x54A600 = **定时器启动**：0x503D40 + IsWindow → **SetTimer(0xA59928)**（ret 8）；0x54A6A0 = 0x54B060 + 0x54ACF0 双路（ret 8）；0x54A6C0 = **定时器停止**：IsWindow + **KillTimer(0xA59918)** + 0x54C3A0 清理（ret 8） |
| 0x54A710 | **定时器停止（0x60，ret 8）**：IsWindow 判活 → KillTimer(0xA59918) → 0x54C3A0 善后 |
| 0x54A770 | 边界陈旧（**0x580**）：0x54A770 = **托管窗口关闭**（IsWindow → `jmp [eax+0x60]` 虚销毁）；0x54A7B0 起 = **主题重建主体**：三次读取 GBK **'主题'**(0xAF5444)/0x67C9A5，0x7DF710 + 0x7DE880×2 + 0x4F7430 + 0x569D30 取面板，虚槽 +0x190，0x552780 渲染，0x4B8100 规则面板，虚槽 +0x30，0x4F74C0，0xA163A9，operator new(0x66EDD3) + 0x8064C0，虚槽 +0x5C，0x4BA740×2（工具栏/状态栏重建），0x4D4220，SendMessageA，0x67B53E×2，0x7E8350，**GetStockObject(0xA59268)**，0x54C0F0，**RedrawWindow(0xA599B0)**；尾部 0x54AB25 起为 0x54B0B0/0x7F4630/0x7F3650×2 子流程 |
| 0x54BE40 | 边界陈旧（**0x2B0**）：0x54BE40 = **大对象（[this+0x1044]）属性下发**：0x9F8FDA×3（属性设置）+ 0x4AFDC0×2（格式化）+ ret 4，失败抛 0x413C90；0x54BFD0 = 补充流程：0x4B0360 + 虚槽 [edx+4] + 0x413740 + 0x54EFB0/0x54F0F0 构造 + 0x413D50（ret 4） |
| 0x5505B4 | 调整 thunk：sub ecx,0x80; jmp 0x54A2B0 |
| 0x5505C0 | 默认关闭处理（0x10，ret 4）：0x675695（CWnd 默认实现） |
| 0x5509F0 | **标量删除析构（0xC0）**：vtable 0xB023E4 → 0x83A1C0 + 0x552B30（UI 树拆除）→ IsWindow + SendMessageA → 0x7C7640 + 0x838540 → flag 位 1 走 0x66EE0B、位 4 走 operator delete（size **0x2F8**） |
| 0x550AB0 | 边界陈旧（**0xFEB 字节**）：**HTTP/2 连接详情渲染主体**——vtable 0xB023C0、[+0x10]=0xB02230，析构段切回 0xAF9330；重建段 0x4B0360 + 虚槽 +0x164 + 0x552780 + 0x83A770 + 0x8384B0/0x8388B0 + 0x83A1C0/0x552B30 + 0x8387E0（绑定 0x5BB4 组）+ **'%d'**(0xAE7784) → **'Connection'**(0xADDECC) 节点内嵌 **'HTTP/2'**(0xADDE9C) 与 **'ALPN'**(0xADDE94)（[+0xB4] 非空时）；0x5506F0 行输出 **'流 ID'**(0xADDEA4, GBK 0xC1F7='流') + [+0xC]/[+0x10]；另一组 0x5BB5 节点写 [+0x84]/[+0x6C] 与 [+0x270] 头字段——百分比 = ([+0x28C]-[+0x288])/[+0x28C]（浮点因子 0xB15920=100.0、时间缩放 0xB15868）→ **'content-type:'**(0xAF74A4)/**'content-encoding:'**(0xAE67A8) 命中则 0x502B20 取值输出；0x51AF80/0x51BC60 解析时间跨度；随后同样处理 [+0x2C8] 段；尾部 **'Main'**(0xAE94CC) 组 + GBK **'请求'**(0xAF8DE4) 计数摘要 + 0xA15AE0 除法求均值；子函数 0x551670 = **聚合统计渲染**（遍历请求数组取 [edx+0x230]/[+0x234] 尺寸极值、[+0x248]/[+0x24C] 计数、[+0x280]+[+0x288] 与 [+0x2D8]/[+0x2E0] 累加，xmm 求和后按 100.0 缩放） |
| 0x551AB0 | 边界陈旧（**0x524**）：0x551AB0 = 托管窗口关闭（IsWindow → `jmp [eax+0x60]`）；0x551AE0 起 = **图像属性渲染**：**CxImage 全指标链**——GetWidth(0xA59D00)/GetHeight(0xA59D04)/GetNumColors(0xA59CD0)/GetXDPI(0xA59CCC)/GetYDPI(0xA59CC8)/GetNumFrames(0xA59D40)/GetFrameDelay(0xA59CB4)，逐项经 0x5506F0 以 0x5Bxx 资源行输出，0x81CC80/0x81CE90/0x81D5A0/0x81DCF0 构造 UI 树节点（尺寸/颜色数/DPI/帧数/帧延时） |
| 0x551FF0 | adjustor thunk：add ecx,0x10; jmp 0x552780（正向 this 调整） |
| 0x551FF8 | adjustor thunk：sub ecx,0x10; jmp 0x550AB0（反向 this 调整） |
| 0x552000 | getter：返回全局 **0xB02A60** |
| 0x552010 | getter：返回全局 **0xB02A58** |

> 六十六批合计 1,981 条人工语义；`documented` 2,682 → **2,739**，`derived` 降至 **820**。

### 16.66 批次 67：平滑滚轮（隐藏系统滚动条 + LB_SETTOPINDEX）+ HTTPSubmitter 代理设置持久化（31 条）

本批 `0x552020`–`0x55FF10`，两块业务：

- **平滑滚动族（0x552060，0x630 字节）**：清 `WS_VSCROLL`(0x200000) 后转发基类；四个滚轮变体统一走 `ShowScrollBar(hwnd, SB_VERT, FALSE)` 隐藏系统滚动条 → `SendMessageA(0x85A)` 通知父窗；**滚轮核心 0x5524A0**：zDelta 累加 → **除以 120**（魔数 0x88888889）→ `SystemParametersInfoA(SPI_GETWHEELSCROLLLINES=0x68)` → `LB_GETITEMHEIGHT(0x1A1)`/`LB_GETCOUNT(0x18B)`/`LB_GETTOPINDEX(0x18E)`/`LB_SETTOPINDEX(0x197)` 逐行滚动 → `RedrawWindow(0x181)`；滚动位置请求另走 0–7 号跳转表（置顶/置底/上下行/上下页）；**位置监控（0x553060）**：IsWindowVisible + 0x675DCC 取矩形，与 `[+0x384..+0x390]` 比较后 `PostMessageA(0x859)`；
- **HTTPSubmitter 代理设置（0x55F7B0 区段）**：注册表节点 **`Settings\HTTPSubmitter`** 下六键 **`ProxyMode`/`ProxyServer`/`ProxyPort`/`Redirect`/`Cookies`/`Auth`**（各读+回写，共 12 处引用）；`ProxyMode==2` 时用 `EnableWindow` 启停控件 **0x43D**/**0x437**；三单选钮 0x434/0x435/0x436 经 `IsDlgButtonChecked` + `WM_NEXTDLGCTL(0x28)` 聚焦；DDX_Control 绑定 [+0x1A0]/[+0x278]/[+0x350]；虚拟“应用”回调经**虚槽 +0xA0** 转发（0x55FDD0）；
- **文本截断渲染（0x553770）**：字符串族 0x413070/0x4113E0/0x4117A0 拼装 + 渲染族 0x4B4D70–0x4B5500 + `\r\n`(0xAE8B50) 换行 + `  `(0xAE6DBC) 缩进 + `...`(0xAF79F8) 省略号；
- **辅助**：getter 群（0xB027A8/0xB033B8/0xB038BC/0xB038D8 + 八个 [this+X] 字段访问器）、常量 0xC、标量删除析构（0x198/0x2F8/0x80/0x398/0xA28/0x38C/0xB3C）、三个 `sub ecx,0x80/0xA8` 调整 thunk。

| addr | 人工语义（批次 67） |
|---|---|
| 0x552020 | 标量删除析构（0x882210 核心，operator delete size **0x198**） |
| 0x552060 | 边界陈旧（**0x630 字节**）：0x552060 = **滚动入口**：`[p+0x20] &= ~0x200000`（清 WS_VSCROLL）后 jmp 0x677D98（基类转发）；0x552080/0x552100/0x552180/0x552200 = **滚轮/滚动消息族四变体**：0x5505C0 判定 → IsWindow → GetStyle(0x672071) 含 **0x200000**(WS_VSCROLL) → 0x6722A3 调整 → **ShowScrollBar(hwnd,SB_VERT=1,FALSE)**(0xA59A40) 隐藏系统滚动条 → GetParent(0xA599FC) + 0x675AB5 取父 CWnd → SendMessageA(0x85A) 通知；0x5522D0 = 特殊键值（-0x10）处理 + 0x675695 默认；0x5522F0 = 三参转发 0x882DE0；0x5523C0 = 三参转发 0x8830B0；0x552450 = 隐藏滚动条小函数；0x5524A0 = **滚轮滚动核心**：zDelta 累加进 [this+0x190]，除以 **120**（魔数 0x88888889 + sar 6）得行数 → **SystemParametersInfoA(SPI_GETWHEELSCROLLLINES=0x68)**(0xA59A20) → **LB_GETITEMHEIGHT(0x1A1)** + GetClientRect 求可见行 → **LB_GETCOUNT(0x18B)/LB_GETTOPINDEX(0x18E)/LB_SETTOPINDEX(0x197)** 逐行滚动 → 0x552450 收尾 + RedrawWindow(0x181=RDW_INVALIDATE|ALLCHILDREN|UPDATENOW)——**平滑滚轮（自绘滚动）** |
| 0x552690 | getter：返回全局 **0xB027A8** |
| 0x5526A0 | 标量删除析构（0x7C7640 拆 [+0x1F8] + 0x838540 核心，operator delete size **0x2F8**） |
| 0x5526F0 | 边界陈旧（**0x440 字节**）：0x5526F0 = **工厂**：operator new(0x198) → 0x882010 构造 → vtable 0xB02814、[+0x80]=0xB027B4、[+0x190]=0（滚动累计量）；0x552780 = **主题切换处理**：全局 0xBA8EBC==9 时读 GBK **'主题'**(0xAF5444)（空串 0xAD965E 兜底，0x67C9A5）→ 回写全局；0x83A460(0xC) + 0x552B30 + IsWindow → jmp 0x569D30；0x5527F0 = **数据到达处理**：0x839B80(3 参) → 0x552B30 → 0x569CA0(1,this)/0x569D30 → 0x552C50 + 0x552E60（ret 0xC）；0x552870 = **滚动位置请求（0–7 号跳转表 @0x552A20）**：校验消息源 [p+0x20]==[this+0x1F8+0x20] → 0x838C70 + 0x682F33(0xB02A60) 定位目标 → 取行矩形（虚槽 [+0x14]）→ 分支 = 置顶/置底/上一行/下一行/上页/下页 → LB_GETCOUNT/LB_GETTOPINDEX/LB_SETTOPINDEX(0x197) 更新 + 0x552E60 |
| 0x552F66 | 调整 thunk：sub ecx,0x80; jmp 0x552020 |
| 0x552F80 | 标量删除析构（0x7E5660 核心 + 0x4BCED0 释放，operator delete size **0x80**） |
| 0x552FF0 | 标量删除析构（0x4DB180 核心，operator delete size **0x398**） |
| 0x553030 | 边界陈旧（**0x13D**）：0x553030 = **消息过滤**：arg==1 且 [this+0x380] 非空则直接返回（吞掉），否则 jmp 0x7D8430（基类）；0x553060 = **位置/可见性监控**：0x7D4390 基类 → IsWindow + **IsWindowVisible(0xA59A00)** → 0x675DCC 取窗口矩形（0x1C/2/3 参）→ 与 [this+0x384]/[+0x388]/[+0x38C]/[+0x390] 四字段比较 → 有变化则更新四字段 → GetParent + 0x675AB5 → **PostMessageA(0x859)** 通知父窗（0xA59924） |
| 0x55316D | 调整 thunk：sub ecx,0x80; jmp 0x552FF0 |
| 0x553738 | 边界陈旧（**0x53C**，起始落在上一函数尾部）：0x553738 = 尾片段（`mov eax,0x55373E; ret`）；0x55373E = SEH 清理返回 -1 的尾块；0x553753 = 静态初始化注册（0x9E3F95(0xB02F94) + 0x9E3FD5(0xB02FAC)）；0x553770 = **文本截断/多行绘制主体**：0x66FD20 取全局 → 虚槽 +0xC → 字符串族（0x413070 operator+=、0x4113E0/0x4117A0 分配、0x412DA0/0x413740 清空、0x412E80）→ 0x557100 分段 → **'\r\n'**(0xAE8B50) 换行 → 渲染族 0x4B4D70×3/0x4B5040/0x4B5500/0x4B0250/0x4B0090/0x4B0360 + 9F96F9/9F9763（GDI 度量）→ 缩进 **'  '**(0xAE6DBC)×2 → 省略号 **'...'**(0xAF79F8) —— 多行文本省略号截断渲染 |
| 0x55F590 | 标量删除析构（0x55F5D0 核心，operator delete size **0xA28**） |
| 0x55F6E0 | **DDX_Control 组（0x434/0x435/0x436 → [+0x1A0]/[+0x278]/[+0x350]）**：0x67112F 绑定代理设置单选组三控件 |
| 0x55F7B0 | 边界陈旧（**0x460 字节**）：0x55F7B0 = getter 返回 **0xB033B8**；0x55F7C0 = **HTTPSubmitter 代理设置对话框初始化**：0x7BCC20 基类 → 0x55F860（配置加载）→ 0x55FC10（ProxyMode 应用）→ 虚槽 +0x194 → **IsDlgButtonChecked(0x672241)** 判 0x434/0x435/0x436 三单选钮 → GetDlgItem(0x671BDC) + **SendMessageA(0x28=WM_NEXTDLGCTL,1,hwnd)** 聚焦选中项；0x55F830 = 0x55FA10 + jmp 虚槽 +0x180 |
| 0x55FC10 | **ProxyMode 应用（0x14C）**：0x67E935 取全局 → 经虚槽 [eax+0x7C] 读注册表键 **'Settings\HTTPSubmitter'**(0xAF62BC) / **'ProxyMode'**(0xAF6D48) → 值 **==2** 判定（sete）→ GetDlgItem + **EnableWindow(0x671A9B/0xA5994C)** 启停控件 **0x43D** 与 **0x437**；尾部再读 GBK **'主题'**(0xAF5444) 刷主题 |
| 0x55F860 | 边界陈旧（所属 0x55F7B0 区段）：**代理配置读写主体**：对注册表节点 **'Settings\HTTPSubmitter'**(0xAF62BC) 逐键 Get/Set——**'ProxyMode'**(0xAF6D48)、**'ProxyServer'**(0xAF6D54)、**'ProxyPort'**(0xAF6D60)、**'Redirect'**(0xAF6D6C)、**'Cookies'**(0xAF6D78)、**'Auth'**(0xAF6D80)（各读一次 + 回写一次，共 12 处引用） |
| 0x55FD5D | 调整 thunk：sub ecx,0xA8; jmp 0x55F590 |
| 0x55FD70 | getter：返回全局 **0xB038D8** |
| 0x55FD80 | getter：返回全局 **0xB038BC** |
| 0x55FD90 | 标量删除析构（0x885540 核心，operator delete size **0x38C**） |
| 0x55FDD0 | **虚槽转发器（0x20，ret 0xC）**：取第三参对象，经其 **虚槽 +0xA0** 转发第一参——代理设置项的“应用”回调适配 |
| 0x55FDF0 | 标量删除析构（0x887B40 核心，operator delete size **0xB3C**） |
| 0x55FE90 | getter：[this+**0x500**] |
| 0x55FEA0 | getter：[this+**0x1D0**] |
| 0x55FEB0 | getter：[this+**0x160**] |
| 0x55FEC0 | getter：[this+**0x1CC**] |
| 0x55FED0 | getter：[this+**0x134**] |
| 0x55FEE0 | getter：[this+**0x74**] |
| 0x55FEF0 | getter：[this+**0x8C**] |
| 0x55FF00 | getter：[this+**0x80**] |
| 0x55FF10 | 常量 getter：`mov eax,0xC; ret`（面板标识/索引 12）；尾随 0x55FF20 = 另一函数（0x8250A0 + 0x825CC0） |

> 六十七批合计 2,012 条人工语义；`documented` 2,739 → **2,784**，`derived` 降至 **790**。

### 16.67 批次 68：状态文本合成族 + 错误提示框（十二路消息 ID）+ 工具面板初始化（30 条）

本批 `0x55FFF0`–`0x5618A0`：

- **错误报告器（0x5616E0）**：错误码 2–13 经跳转表 @0x561830 映射到消息 ID **0x34–0x5E**，加载文本后 `MessageBoxA`（样式 0x10=MB_ICONERROR，标题 **`HTTP Debugger`**(0xAEA250)）——全局错误弹窗的唯一出口；
- **状态文本合成族（0x560290，0xA03 字节）**：分隔符 **`&&`**(0xAFC85C)/**`&`**(0xAF8E8C) + 省略号 **`...`**(0xAF79F8)；主合成器经虚槽 +0xC0/+0x9C/+0x10/+0x4 与 0x8268E0/0x826D20 多段读取，0x560710 由 std::string 族逐段拼装（0x7C23F0/0x7C16E0 ×7）+ 0x4842F0；成对版 0x560DE0/0x560FD0；
- **工具面板（0x561440）**：`SendMessageA(0xC5/0xB1/0x40)` 状态设置 + 虚槽 +0x194/+0x188 + GBK **`主题`**(0xAF5444) 主题读取 + GDI 度量（9F96F9/9F9763）+ 0x67511B/0x67268F 父窗对接；DDX_Control 组 0x4ED/1（0x561400）与 0x4DE/0x4E0/0x4EF/0x4E1/0x4E2（0x5618A0）；
- **控件容器工厂（0x55FFF0）**：operator new(0x2C8) + 五级 vtable 接线（0xB03B6C/0xB03DFC/0xB03B04/0xB03B64/0xB03AF4）+ [+0x2B0..+0x2C0] 清零 + 全局服务存 [+0x2C4]；
- **带脏检查的 setter 族**：0x560CF0([+0x130])/0x560D70([+0x64])/0x560D90([+0x60],虚槽+0x64)/0x561230([+0x12C])/0x560DC0([+0x5C])——值变化即 0x825080/0x8267A0 变更通知；0x561210 = `movups` 16 字节整体写入 [+0x88]；0x560D20 空文档短路保护；getter 群 0x148/0x124/0x1A8/0x68/0x144/0x6C + 全局 0xB038F4；
- **常量虚默认**：0x560CC0 恒 -1（ret 0xC）、0x560CE0 恒 0（ret 0x10）；标量删除析构 0x560220(0x154)/0x561280(0x440)/0x561860(0x5A8) + 三个调整 thunk（sub ecx,0x24/0x80/0x88/0xA8）。

| addr | 人工语义（批次 68） |
|---|---|
| 0x55FFF0 | 边界陈旧（**0x220**）：0x55FFF0 = **工厂：创建 0x2C8 字节控件容器**——operator new(0x2C8) → 0x8574E0 构造 → 五级 vtable 接线（0xB03B6C/[+0x80]=0xB03DFC/[+0x88]=0xB03B04/[+0xA4]=0xB03B64/[+0x1D0]=0xB03AF4）→ [+0x2B0..+0x2C0] 清零 → 0x66FD20→虚槽+0xC 取全局服务存 [+0x2C4]；尾部 0x5600F0 = 标量删除析构（0x857980 核心 + 0x484240/0x7B6DF6 释放，operator delete size **0x154**） |
| 0x560210 | getter：返回全局 **0xB038F4** |
| 0x560220 | 标量删除析构（0x826E80 核心，operator delete size **0x154**） |
| 0x560260 | 状态过滤（0x30）：0x857E90(4 参) 处理后按 flag 位 0x40 判定——视图状态位测试 |
| 0x560290 | 边界陈旧（**0xA03**）：**状态文本合成族**。0x560290 = 简单版：取 [-0x10] 字符串 + 分隔符 **'&'**(0xAF8E8C) 或 **'&&'**(0xAFC85C) 拼接（0x4B4D70，ret 8）；0x560310 = **主合成器**：0x66FD20→虚槽 [+0xC0]/[+0x9C]/[+0x10]/[+0x4] 与 0x8268E0/0x826D20 多段读取，**'...'**(0xAF79F8) 省略号 + '&&' 分隔（×3 处），虚槽 [edx+4]/[eax+0x9C] 输出，826xx 族为渲染接口；0x560710 = **字符串模板填充**（'...' 省略 + 0x4B0250/0x4B0090/0x4B0360 拼装 + std::string 族 0x7C23F0/0x7C16E0 ×7 组合 + 0x4842F0）；0x5609E0/0x560B00 = 后处理（0x826B80/0x8267A0/0x8268E0 + 0x67A94C + 虚槽 [edx+0x7C]）——**多视图状态列（如工具栏过滤标签）拼接** |
| 0x560C93 | 调整 thunk：sub ecx,0x80; jmp 0x5600F0 |
| 0x560C9E | 调整 thunk：sub ecx,0x24; jmp 0x560220 |
| 0x560CA6 | 调整 thunk：sub ecx,0x88; jmp 0x5600F0 |
| 0x560CC0 | 常量虚默认：`or eax,-1; ret 0xC`——恒返回 **-1**（三参接口未实现） |
| 0x560CE0 | 常量虚默认：`xor eax,eax; ret 0x10`——恒返回 **0**（四参接口未实现） |
| 0x560CF0 | setter：arg ≠ [this+0x130] 时更新并调 0x825080（变更通知）——带脏检查的宽度/位置设置 |
| 0x560D10 | getter：[this+**0x148**] |
| 0x560D20 | 带条件的转发（0x40）：[this+0x128] 非空且 [+0x40] 为 0 时短路返回 0，否则转发（ret 4）——空文档/未就绪保护 |
| 0x560D60 | getter：[this+**0x6C**] |
| 0x560D70 | setter：arg ≠ [this+0x64] 时更新并以 flag=1 转发 0x8267A0（变更通知） |
| 0x560D90 | setter：arg ≠ [this+0x60] 时更新 → 虚槽 **+0x64** + flag=1 转发——双通道变更通知 |
| 0x560DC0 | 边界陈旧（**0x420**）：0x560DC0 = setter（[+0x5C] 脏检查 + 0x825080 通知）；0x560DE0/0x560FD0 = **成对的字符串模板填充**（0x4B0360×2 + 0x66FD20→虚槽+0xC + 0x412DA0/0x413740 清空 + 虚槽 [eax+4]×3 输出，失败抛 0x413C90）——状态文本双段版；0x5611C0 = 短变体（ret 4） |
| 0x5611E0 | getter：[this+**0x124**] |
| 0x5611F0 | getter：[this+**0x1A8**] |
| 0x561200 | 复合（0x30）：`[this+0xD4] |= 2`（置状态位 2）；尾随 0x561210 = **16 字节值拷贝 setter**（movups xmm0 → [this+0x88]，ret 0x10——RECT/四字段整体写入） |
| 0x561230 | setter：arg ≠ [this+0x12C] 时更新并调 0x825080（脏检查 + 变更通知） |
| 0x561250 | 直接 setter：[this+**0x98**] = arg（无通知） |
| 0x561260 | getter：[this+**0x68**] |
| 0x561270 | getter：[this+**0x144**] |
| 0x561280 | 边界陈旧（0x180）：**标量删除析构**（0x5612C0 核心：0x7B90D0×2 释放内嵌容器 + 0x7BAE90 + 0x7B6DF6 + 虚槽 [eax+4]×2 + 0x67B3FA/0x4B5920/0x7C2F10/0x67288D，operator delete size **0x440**） |
| 0x561400 | **DDX_Control 组**：ID **0x4ED** → [+0x1C0]、ID **1** → [+0x290]（0x67112F 绑定） |
| 0x561440 | **工具面板初始化主体（0x288）**：0x7BCC20 基类 → 0x672765 载入 [+0x1A0]/[+0x1A4] 文本 → SendMessageA(0xC5)/(0xB1)/(0x40) 状态设置 → 虚槽 +0x194 → GetParent/0x675AB5/0x67511B/0x67268F 对接父窗 → **GBK '主题'**(0xAF5444)/0x67C9A5 主题读取 + 9F96F9/9F9763 GDI 度量 + 0x4B5040/0x4B5500 字符串渲染 → 0x673365 → 虚槽 +0x188 → 0x56D1E0/0x548960 收尾（+IsWindow） |
| 0x5616C8 | 边界陈旧（**0x198**）：0x5616C8 = 调整 thunk（sub ecx,0xA8 → 0x561280）；0x5616E0 = **错误提示框（十二路跳转表 @0x561830）**：错误码 [esi]∈2..13 → 消息 ID **0x34–0x5E**（0xB03FC4/0xB04000/0xB04060/0xB040B8/0xB04118/0xB04160/0xB041A0/0xB041EC/0xB04210/0xB04258/0xB042BC + [esi+0x20]/[esi+0x1C] 特例）→ 加载文本后 **MessageBoxA**（IAT 0xA599C4，样式 0x10=MB_ICONERROR，标题 **'HTTP Debugger'**(0xAEA250)）——全局错误报告器 |
| 0x561860 | 标量删除析构（0x539DB0 核心，operator delete size **0x5A8**） |
| 0x5618A0 | **DDX_Control 组（0x70）**：ID **0x4DE**→[+0x1A0]、**0x4E0**→[+0x238]、**0x4EF**、**0x4E1**、**0x4E2**（0x67112F 绑定五控件） |

> 六十八批合计 2,042 条人工语义；`documented` 2,784 → **2,816**，`derived` 降至 **760**。

### 16.68 批次 69：四页头部查看器 + KB 统计概览（0.000 格式）+ 选中项命中/按钮联动（30 条）

本批 `0x561910`–`0x565F00`：

- **四页头部查看器（0x563130，0xDA7 字节）**：`SendMessageA(CB_ADDSTRING=0x143)` 下拉四项——GBK **`请求头部`**(0xAF3480)/**`响应头部`**(0xAF3490) + 两个 .bss 运行时项（0xB0458C/0xB045A8）；编辑器族 0x461270/0x461760/0x461330/0x4611A0 + GetDlgItem 文本回填 + 列表构建（0x4B8B50/0x4B8CD0）；尾部 GBK **`主题`** 主题化；
- **KB 统计概览（0x565880）**：GBK 格式串 **`请求头部：%.3f KB\n请求内容：%.3f KB\n响应头部：%.3f KB\n响应内容：%.3f KB\n总计：%.3f KB`**(0xAF4AA8，五参格式化) + GBK 提示 **`双击可在主列表中选中`**(0xAF2108)；
- **选中项联动（0x561A70 族）**：`LB_GETSELCOUNT(0x188)` 命中测试（**24 字节步长**条目数组，项数除以 6 校验）；递归子节点展开 + **静态描述符 0xAFBF80**（首成员指向 ASCII **`CMainFrame`**(0xAFC2B0)）经 0x682F33 查主框架 → `EnableWindow` ×4 + `IsChild` —— 按选中状态启用/禁用工具栏按钮；
- **资源装载（0x5641A0/0x564800）**：`FindResourceA`（类型 0xA）+ `SizeofResource` + 0x9E7030 拷贝展开；
- **辅助**：DDX 组（0x452/0x453/0x455 与 0x4A9 双绑定）、命令过滤（0x564AC0 两组状态位拦截）、命令处理（0x564F80，函数指针调用 ID 0x871）、getter 群（0xB04324/0xB046E8/0xB04D94/0xB0524C/0xB050AC/0xB054BC/0xB054C4/0xB05680/0xB056B8）、标量删除析构（0x340/0x90/0x158 ×3）、三个调整 thunk。

| addr | 人工语义（批次 69） |
|---|---|
| 0x561910 | getter：返回全局 **0xB04324** |
| 0x561920 | 边界陈旧（0xD0）：**面板初始化**：0x7BCC20 基类 → 0x561B00(**0xBA9020**)（全局配置注入）→ 虚槽 +0x194 → GetParent + 0x675AB5 + **0x67511B**（父窗接线，返回 1）；0x561960 = 托管窗口关闭（0x56D1E0 → [+0x1A0]→IsWindow→虚销毁） |
| 0x5619F0 | **列表选中项命中测试（0x80）**：SendMessageA(**LB_GETSELCOUNT=0x188**) 于 [+0x1C0] 列表 → 索引与项数（[+0x598]/[+0x59C] 差 **除以 6**，魔数 0x2AAAAAAB）校验 → 返回 项基址 + 索引×24（`[esi+esi*2]*8`）——**24 字节步长的条目数组** |
| 0x561A70 | 边界陈旧（**0x7C0**）：**记录项匹配/重建主体**：0x412930 字符串比对 ×2 + 0x413420/0x413D50 移动 + 0x5619F0 选中项 → 0x562C20 → **递归自调 ×2**（子节点展开）→ InvalidateRect → 0x562040 → 0x56CD30 建 [+0x1F8] 子树（0x7BAC60/0x7B8F40 子对象 ×2）→ 0x672E28/0x413550 → 0x5612C0 析构；后段 0x562040 = 尾处理：0x6839DF + 虚槽 [+0x74] + **静态描述符 0xAFBF80**（首成员指向 ASCII **'CMainFrame'**(0xAFC2B0)，次 0xE658/0xFFFF）经 0x682F33 查主框架 → **EnableWindow(0x671A9B)** ×4 → GetFocus/0x675AB5/0x672278/**IsChild(0xA59B54)** → 0x67268F——按选中状态启用/禁用工具栏按钮 |
| 0x562230 | 边界陈旧（**0xB49**）：0x562230 = 跳板 `jmp 0x562040`；0x562240 起 = 同族第二主体（与 0x561A70/0x562040 同构，0xAFBF80 'CMainFrame' 描述符引用 ×4——多处按主框架句柄联动 Enable/IsChild） |
| 0x562D79 | 调整 thunk：sub ecx,0xA8; jmp 0x561860 |
| 0x563080 | **数据交换组（0xA0）**：DDX_Text(0x67161D) ID 0x453→[+0x1A4]、0x455→[+0x1A8]；DDX_Check(0x671457) 0x452→[+0x1A0]；DDX_Control(0x67112F) 0x452→[+0x1B0]、0x453→[+0x270] 等 |
| 0x563120 | getter：返回全局 **0xB046E8** |
| 0x563130 | 边界陈旧（**0xDA7**）：**头部/内容页面主体**：0x7BCC20 基类 → 0x4B6F00(0x437/0x438) 建两组子对象 [+0x410]/[+0x414] → **SendMessageA(CB_ADDSTRING=0x143)** 四项：GBK **'请求头部'**(0xAF3480)、**'响应头部'**(0xAF3490) + 两个 .bss 运行时填充项（0xB0458C/0xB045A8）→ 0x563210/0x563300/0x563530/0x563880 子流程（编辑器 0x461270/0x461760/0x461330/0x4611A0 + GetDlgItem/0x672765 文本回填 + 0x56ED60/0x413550 字符串族 + 0x4B8B50/0x4B8CD0 列表构建）→ GBK **'主题'**(0xAF5444)/0x67C9A5 + 0x4BA740/0x4B8100/0x548960 主题化 → 0x6789D7/0x676748 + 虚槽 +0x30/+0x2C 收尾——**按“请求头部/请求内容/响应头部/响应内容”四页切换的头部查看器** |
| 0x563ED7 | 边界陈旧（0x2C9）：0x563ED7 = 调整 thunk（sub ecx,0xA8 → 0x562F40）；0x563EF0 起 = 新函数——静态结构 0xAEFEA8（dword 0x4BFAD0/0x56CD20——代码指针对，回调对象）写入栈变量 [ebp-0x3AC]/[ebp-0x744]，即**内联回调对象的安装** |
| 0x5641A0 | **资源加载（0x25F）**：0x67E935 取全局 → **FindResourceA(0xA594F8)**（类型 0xA）→ **SizeofResource(0xA59678)** → 装载资源数据到缓冲（edx 透传为 this）——按资源 ID 取内嵌数据 |
| 0x564800 | **资源块解包（0x140）**：三字段清零 → 0x42EFE0 判定 → **0x9E7030**（memcpy 类）拷贝 [src,len] → [edi+4] = 基址+len ——资源数据展开到自管缓冲 |
| 0x564940 | 边界陈旧（0x80，起始落在上一函数中部）：字符串清理尾块（0x412E80 析构 + 0x7B6DF6 free ×2 + SEH 收尾）——上一函数的字符串异常出口 |
| 0x5649C0 | getter：返回全局 **0xB04D94** |
| 0x5649D0 | 标量删除析构（**0x90**）：vtable **0xB04DA0**/[+0x80]=0xB04D38 → [+0x340] 置 vtable 0xA5C490 + 0x4B5920 → 0x7D2EC0 核心，operator delete size **0x340**（从 0x564A1F push 读取） |
| 0x564AC0 | **命令过滤（0x30）**：cmd==1 且 [+0x350] 非空、或 cmd==0 且 [+0x354] 非空时直接返回（吞掉），否则 jmp 0x7D8430（基类）——按两组状态位放行/拦截命令 |
| 0x564AF0 | 父窗链通知（0x40）：0x7D4390 基类 → GetParent/0x675AB5 → IsWindow 判活后向上传递——消息冒泡助手 |
| 0x564F1D | 调整 thunk：sub ecx,0x80; jmp 0x5649D0 |
| 0x564F30 | getter：返回全局 **0xB0524C** |
| 0x564F40 | 标量删除析构（0x673BE9 核心，operator delete size **0x90**） |
| 0x564F80 | **命令消息处理（0x140）**：[+0x80] 非空 → 经 [+0x84] 函数指针调用（参数 0x871/0/0/0——命令 ID 0x871）；否则 SendMessageA(0xA5992C) 走窗口消息；0x66FD20→虚槽+0xC 服务接入 + 0x4139F0/0x9F90E9 渲染 |
| 0x5650C0 | getter：返回全局 **0xB050AC**；尾随 0x5650D0 = **父窗通知（0x2C）**：GetParent/0x675AB5 → SendMessageA(**0x7B**,0,0) 于父窗——向父窗口发送自定义刷新消息 |
| 0x565880 | 边界陈旧（**0x4B0**）：**统计视图主体**：字符串准备（0x412DA0/0x413740）→ **GBK 格式串 '请求头部：%.3f KB\n请求内容：%.3f KB\n响应头部：%.3f KB\n响应内容：%.3f KB\n总计：%.3f KB'**(0xAF4AA8，原始字节 \xC7\xEB.. 直读确认) 0x4AFFF0 五参格式化 → 0x7CDD60/0x7D3B50 构建文本块 ×2 → 0x4BCF60 ×3 + 虚槽 [eax+0x1B4]/[edx+0x16C] → **GBK 提示 '双击可在主列表中选中'**(0xAF2108)（虚槽 [edx+0x9C]/[edx+0x11C] 输出）→ 0x4BACC0/0x7E5700/0x565920/0x4D3100 构建——**按大小统计的概览面板（请求/响应 头部/内容 KB 分解 + 总计）** |
| 0x565D30 | getter：返回全局 **0xB054C4** |
| 0x565D40 | 标量删除析构（0x90）：vtable **0xB054E4** → [+0xC0] 0x685C25 + [+0xB4] 置 vtable 0xA5C490 + 0x4B5920 → 0x67288D 核心，operator delete size 0x158 |
| 0x565DD0 | getter：返回全局 **0xB054BC** |
| 0x565DE0 | getter：返回全局 **0xB056B8** |
| 0x565DF0 | 标量删除析构（0x565E30 核心，operator delete size **0x158**） |
| 0x565EC0 | **数据交换（0x30）**：DDX_Text(0x67161D) ID **0x4A9**→[+0xD0]；DDX_Control(0x67112F) 0x4A9→[+0xD8]——同一 ID 的文本与控件双绑定 |
| 0x565F00 | getter：返回全局 **0xB05680**；尾随 0x565F10 = **状态设置**：SendMessageA(0xB1)/(0xB7)/(0x301) 于 [+0xF8] 控件（三连窗口状态刷新） |

> 六十九批合计 2,072 条人工语义；`documented` 2,816 → **2,849**，`derived` 降至 **730**。

### 16.69 批次 70：设置更改发送（含“无法发送设置更改”错误）+ 首绘/重绘两段式 + 记录转换（30 条）

本批 `0x565F60`–`0x56AA60`：

- **设置更改发送（0x5681A0，0x2A8 字节）**：0x568460/0x5686B0 双路尝试，失败路径构造 GBK 错误提示 **`无法发送设置更改，请重试。`**(0xAF1624，33 字节直读确认)，经 0x567C70/0x510530/虚槽 +0x1E4/0x511230/0x4CD5F0 显示——设置对话框的“应用失败”出口；记录转换主体（0x568460 起 0x4C3 字节）按全局 0xBA9058 开关二选一（0x467800/0x47D430 族 vs 0x47E1E0 变体）；
- **两段式绘制（0x566990）**：首绘（0x7329F0/0x7FC4D0/0x677E00）+ 重绘（GetClientRect + GDI 度量 0x4CD5B0/0x9F98B3 + 0x4B0360/0x4B02F0/0x4BFA00 文本拼装 + 0x7FC370 裁剪）；配套首绘/重绘通知（0x568070/0x5680A0，虚槽 +0x1D8）；
- **重绘主体（0x56A030）**：GetWindowTextA(0xA59948)/GetDlgItemTextA(0xA59910) 读回控件文本 + 布局刷新族 0x7DE880×2/0x7E1500/0x7E1520/0x7E17A0 + GBK **`主题`** 主题化（析构 size 0x638）；0x56A9E0 = 定时器触发刷新（SetTimer + InvalidateRect 延时重绘）；0x56A800 = 内容自适应尺寸（MoveWindow ×2）；
- **记录条目构建（0x56AA60）**：虚槽 +0x1A4 → 0x462B40 → 0x9E6AB0 ×4 数组清零 → 0x56AC70 → 0x412660；工厂 0x569F70 挂接静态配置表 0xAEF1A0（指针数组）至 [+0x628]；
- **辅助**：DDX_Control 五连（0x485/0x455/0x456 → +0x220/+0x2F0/+0x3C0）、DDX_Text 0x4A9、嵌套视图虚槽转发（+0x1DC/+0x1E0）、getter 群（0xB05878/0xB05A38/0xB07F78/0xB08690/0xB08AA8/0xB08AB0）、标量删除析构（0x80/0x1108/0x638）、两个调整 thunk。

| addr | 人工语义（批次 70） |
|---|---|
| 0x565F60 | 标量删除析构（0x670C22 核心，operator delete size **0x80**） |
| 0x565FA0 | 边界陈旧（0x150）：0x565FA0 = getter 返回 **0xB05878**；0x565FB0 = 标量删除析构（0x685C25 + 0x4B5920 + 0x67288D 核心 + 0x66EE0B，operator delete size 双段） |
| 0x5660F0 | **DDX_Text 单绑定（0x20）**：ID **0x4A9** → [+0xD0]（0x67161D）——与 0x565EC0 的 Control 绑定成对 |
| 0x566160 | 边界陈旧（0xE0）：0x566160 = getter 返回 **0xB05A38**；0x566170 = 统计面板子流程——静态结构 **0xAF4D58**（首成员 0xAF4B4E 类指针、0x7A48、0xFFFF——描述符对，非字符串，'楯' 为指针字节误读）经 0x66180 段使用 |
| 0x566240 | **格式化文本生成（0x110）**：0x66FD20→虚槽 +0xC 取全局服务 → 字符串构建（ret 8）——状态文本类助手 |
| 0x566350 | 委托：[this+0x1A8] 非空则 jmp **0x4E5CA0**（内嵌视图的虚方法转发），否则返回——嵌套对象保护器 |
| 0x5664D0 | 虚槽转发（0x20，ret 8）：[this+0x1A8] 非空则 `jmp [eax+0x1DC]`——嵌套视图槽位转发 |
| 0x5664F0 | 虚槽转发（0x1A，ret 8）：[this+0x1A8] 非空则 `jmp [eax+0x1E0]`——同上，相邻槽位 |
| 0x5665A0 | getter：返回全局 **0xB07F78** |
| 0x5665B0 | **构造/初始化（0xA0）**：0x673B2C 基类 → vtable **0xB07D34** → 0x66FD20→虚槽+0xC ×2 取全局服务存 [+0x80] 等——视图骨架装配 |
| 0x566990 | 边界陈旧（**0x314**）：**绘制主体**：0x6839DF + 虚槽 [+0x74] + 0x682F33（'CMainFrame' 描述符链）→ 0x7329F0/0x7FC4D0/0x677E00（首次绘制，ret 4）；0x566A30 = **重绘主体**：GetClientRect → 0x4CD5B0/0x9F98B3（GDI 度量）→ 0x4B0360 取文本 + 0x4B02F0/0x4BFA00 拼装 → 虚槽 [eax+4] 输出 → 0x671BB1/0x7FC370 ×2 裁剪——自绘控件两段式（首绘 + 重绘） |
| 0x567DB0 | 标量删除析构（0x50F210 核心，operator delete size **0x1108**——大型对话框对象） |
| 0x567E00 | 边界陈旧（**0x1D0**）：0x567E00 = 空 `ret`（未处理占位）；0x567E10 = **对话框数据填充**：0x468EA0 → 0x411BB0/0x413420×3（字符串/对象移动）→ 0x66FD20→虚槽[edx+0xC] → 0x412DA0/0x413740 → 虚槽 [eax+**0x210**] → 0x44E8C0——按记录数据填充表单 |
| 0x567FD0 | **字符串取用（0xA0）**：0x66FD20→虚槽+0xC → 0x412DA0/0x413740 构造字符串（ret 4）；失败抛 0x80004005 |
| 0x568070 | 首绘通知（0x20）：0x6839DF + 虚槽 [+0x74] + SendMessageA(0xA5992C)——窗口首次显示时联动刷新 |
| 0x5680A0 | 重绘通知（0x100）：虚槽 [eax+**0x1D8**] → 0x413420 移动 → 0x6839DF + 虚槽 [+0x74] + SendMessageA → 0x7B6DF6 释放（ret 8） |
| 0x5681A0 | 边界陈旧（**0x2A8**）：**设置更改发送主体 ×2**：0x568460/0x5686B0 尝试发送 → 失败路径 0x66FD20→虚槽+0xC → 字符串构造，GBK 错误提示 **'无法发送设置更改，请重试。'**(0xAF1624，33 字节直读确认) → 0x567C70/0x510530/虚槽[+0x1E4]/0x511230/0x4CD5F0/0x5106A0/虚槽[+0x21C] 显示错误——设置对话框的“应用失败”路径 |
| 0x568448 | 边界陈旧（**0x4C3**，起始为上一函数抛错尾块）：0x568460 = **记录转换主体 ×2**：全局 0xBA9058 分支（置 2/1 标志）→ 0x467800/0x47D430/0x467D60/0x4CE350/0x467A30 与 0x47E1E0 变体——按全局开关执行两种记录格式转换 |
| 0x56890B | 调整 thunk：sub ecx,0xA8; jmp 0x567DB0 |
| 0x568A20 | **DDX_Control 组（0x70）**：ID **0x485**→[+0x220]、**0x455**→[+0x2F0]、**0x456**→[+0x3C0]、0x490 段、0x4C0 段（0x67112F 五连绑定） |
| 0x569F70 | **工厂（0xA0）**：operator new → 0x7CF990 构造 → [esi+**0x628**] = 静态描述符 **0xAEF1A0**（成员序列 0x9E5FC7/0xB344EC/0x4BBA20/0xB34500/0x4BB5B5 等——指针数组，'莀' 为误读）→ 0x689BBD 注册——对象创建 + 静态配置挂接 |
| 0x56A010 | getter：返回全局 **0xB08AB0** |
| 0x56A020 | getter：返回全局 **0xB08AA8** |
| 0x56A030 | 边界陈旧（**0x350**）：**重绘主体**：0x689C0F/0x7CFAF0 析构旧资源 → 0x671BDC GetDlgItem + **GetWindowTextA**(0xA59948) → 虚槽 [edx+0x60] → 0x67B92D → 虚槽 [eax+0x54] → **SendMessageA/GetDlgItemTextA(0xA59910)** → 0x4DAFD0/0x7D4990/0x7D1820/0x56A280 → 0x7DE880×2/0x7E1500/0x7D87F0/0x7E1520/0x7E17A0（布局刷新族）→ GBK **'主题'**(0xAF5444)/0x67C9A5 → 0x67E935 + IAT 0xA59B30 + 0x67B28A/0x68A0B4/0x689FBB + IAT 0xA59064 → 0x7DEEE0/0x4B5920 收尾；标量删除析构（operator delete size **0x638**）——**含读窗口文本 + 主题化 + 全量重排的刷新** |
| 0x56A380 | **状态联动（0x130）**：虚槽 [+0x58]/[+0x118] → 0x6839DF + 虚槽 [+0x74] → SendMessageA → GetParent/0x675AB5 → 虚槽 [edx+**0x1C4**] → **SetFocus(0xA599F8)** → 0x56B910——状态变化后聚焦联动 |
| 0x56A4B0 | 子树构建（0x110）：0x56CD30 建 [+0x1F8] 子对象 + 0x7B8F40 ×2——视图内嵌树重建 |
| 0x56A5C0 | 边界陈旧（**0x240**）：0x56A5C0 = getter 返回 **0xB08690**；0x56A5D0 = **初始化主体**：0x7BCC20 基类 → 0x682F54（hwnd 包装）→ 0x56A090 → 虚槽 +0x164 → 0x548E80 → 虚槽 +0x194 → 0x56A820；0x56A680 = **重绘**：IsWindow → 0x56D1E0 → GBK **'主题'**/0x67C9A5 ×2 → 0x7D1880/0x56A280 → 虚槽 [+0x1AC]/[+0x1B4] ×6 → 0x7DE880×3 → 0x4F7430——主题化六段刷新 |
| 0x56A800 | **尺寸自适应（0x1E0）**：0x7BCC60 基类 → 0x56A820 → GetClientRect → std::string 族 ×6 （0x7C23F0/0x7C16E0/0x7C17C0 交替）→ **MoveWindow(0x672421)** ×2 → KillTimer(0xA59918) → IsWindow → 0x7BA380 → InvalidateRect(0xA59944) → 0x675695 默认——按内容重算尺寸 |
| 0x56A9E0 | **定时器触发刷新（0x80）**：GetParent/0x675AB5 → 0x6839DF + 虚槽 [+0x74] → 0x7BA380 → InvalidateRect → **SetTimer(0xA59928)** → 0x671BB1 + SendMessageA——延时重绘调度 |
| 0x56AA60 | **记录条目构建（0x1D0）**：参数存 [esi+0x1A0] → 0x4174B0 → 虚槽 [eax+**0x1A4**] → 0x42B260 释放 → 0x462B40 → 0x9E6AB0 ×4（数组清零）→ 0x56AC70 → 0x412660——从会话记录构建视图条目 |

> 七十批合计 2,102 条人工语义；`documented` 2,849 → **2,891**，`derived` 降至 **700**。

### 16.70 批次 71：数值/计数/类型渲染（%.0f/%.3f/%.1f kb）+ std::map 节点族 + 列表控件构建（30 条）

本批 `0x56AC30`–`0x575190`：

- **数值渲染（0x56AC30，0x679 字节）**：虚槽 +0x1B4 取值 + 主题色刷 + **`%.0f`**(0xAEF158) ×1 / **`%.3f`**(0xAEF160) ×3 三段格式化（0xA15AE0 求均值）——耗时/速度指标排版；**计数渲染（0x56D287，0xD05）** 用 **`%d`** 双处输出；**类型页（0x56E850，0x4FF）** 用 GBK **`类型`**(0xAF0FD4) + **`%.1f kb (%d)`**(0xAF1E9C)；空字段统一 **`[empty]`**(0xAF1E94) 占位 + **`Highlight`**(0xAF06EC) 高亮；
- **等待时间视图（0x56C2A0，0xA80）**：GBK 空态 **`无等待时间`**(0xAF20A8) + **`%I64d ms`**(0xAF20B4) **64 位毫秒**格式化；控制字符转义（0x56ED60）`\r`/`\n`/`\t`(0xAD9010/0xAE7124/0xAE7128)；
- **列表控件构建（0x56F050，0xE70 字节）**：0x4B6F00 ×2 + 浮点/颜色初始化（0x7F6EE0 ×7/0x7F6DF0 ×4/0x7C37B0 ×4）+ **三组列定义**（0x408320/0x407E10/0x407EB0/0x4086C0/0x4080B0 + 列构造族 0x6862DB–0x688C07）+ 插入助手 0x56EE10/0x56EE50/0x56EED0；
- **std::map 节点族（0x574CA1/0x574DE0/0x574E10/0x574840）**：节点构造（色位 [+0xC]=0、键 [src]→[+0x10]、值 [+0x18]）+ 0x90 字节节点克隆 + 旋转对 0x41F730/0x41F6D0 + 越限抛 **`map/set<T> too long`**(0xAE70D4)——批次 64 同族的另一实例；记录归一化 0x571F40（0x410，字符串族逐段整理）；
- **辅助**：范围谓词（0x56EE10，`ecx*2+1` 对 0x7FFFFFFF/0x80000000）、DDX_Control 组（0x3F0/0x3F1 与 0x4A8）、对话框七字段读回（0x5750B0，0x67218B ×7）、getter 群（常量 3/0xB09A10）、标量删除析构（0x1A0/0x360）、文本生成三变体（0x56FF20/0x56FFD0/0x5700F0）。

| addr | 人工语义（批次 71） |
|---|---|
| 0x56AC30 | 边界陈旧（**0x679**）：**数值渲染主体**：虚槽 [+0x1B4] 多段取值 + 0x7E1830/0x7E16B0/0x7DE0D0/0x801520 主题色刷 + 0x503400/0xA1598F → 三段格式化：**'%.0f'**(0xAEF158) ×1 与 **'%.3f'**(0xAEF160) ×3（0x56B2F0 取值、0xA15AE0 求均值）→ 虚槽 +0x1BC/+0x180 + 0x802340/0x1C0/0x1D4 收尾——耗时/速度等数值指标排版 |
| 0x56B2D1 | 边界陈旧（**0xBAF**，起始为上一函数抛错尾块 0x80004005/0x66F7EB）：**空值占位与高亮渲染族**：GBK 占位 **'[empty]'**(0xAF1E94) ×7 + **'Highlight'**(0xAF06EC) 高亮节点——空字段统一显示占位符，命中项加高亮 |
| 0x56BF20 | **层级文本构建（0x380，递归）**：0x522460 + 虚槽 [+0x118] + 0x5010A0 + 0x4B0360 取值，**自递归 ×4** 展开子层，尾部 0x4F14D0/0x4F1440（规则引擎）——按树深度递归拼装文本 |
| 0x56C2A0 | 边界陈旧（**0xA80**）：**等待时间统计视图**：0x66FD20 全局 → GBK **'无等待时间'**(0xAF20A8，9 字节 \xCE\xDE\xB5\xC8\xB4\xFD\xCA\xB1\xBC\xE4 直读确认) 空态 + **'%I64d ms'**(0xAF20B4) **64 位毫秒**格式化 + GBK 提示 **'双击可在主列表中选中'**(0xAF2108) |
| 0x56CEC0 | 标量删除析构（0x67B3FA + 0x4B5920 + 0x7C2F10/0x67288D 核心，operator delete size **0x1A0**） |
| 0x56D287 | 边界陈旧（**0xD05**）：**计数统计渲染主体**：多段 0x4B0360 取值 + 虚槽 [eax+4]/[edx+4] 输出 + 0x4139F0/0x41D5D0 格式化，**'%d'**(0xAE7784) ×2 计数输出——请求数/项数统计排版 |
| 0x56E840 | 常量 getter：`mov eax,3; ret`（固定值 3——列数/项类型标识） |
| 0x56E850 | 边界陈旧（**0x4FF**）：**类型与大小展示**：0x413550/0x413420 字符串准备 + **'类型'**(0xAF0FD4) 标签节点（0x7CDD60/0x7D3B50 构建 + 虚槽 +0x1B4）→ 空态 **'[empty]'**(0xAF1E94) → **'%.1f kb (%d)'**(0xAF1E9C) 大小+计数格式化 → 0x4BCF60/0x7E55C0/0x4BACC0/0x7E5700/0x4D3100/0x444F80 渲染收尾——类型页（KB 大小与条目数） |
| 0x56ED4F | 边界陈旧（0xC1，起始为抛错尾块）：0x56ED60 = **转义/分隔符合成**：三分隔符 **'\\r'**(0xAD9010)/**'\\n'**(0xAE7124)/**'\\t'**(0xAE7128)——控制字符转义序列生成 |
| 0x56EE10 | **范围谓词（0x10）**：`ecx*2+1` 与 **0x7FFFFFFF**/**0x80000000** 双边界比较——容器最大元素数（max_size/溢出）检查 |
| 0x56EE50 | 批量插入（0x80）：this/源/计数三重非空校验后拷贝追加——列表批量填充 |
| 0x56EED0 | 批量插入变体（0xD0）：同族校验 + 逐元素拷贝，尾部带回写——带容量扩展的追加 |
| 0x56EFA0 | 标量删除析构（0x70）：vtable **0xB09384**/[+0xA8]=0xB092D8 → 0x7B90D0 释放 [+0x288]/[+0x1B0] → 0x50D0E0 核心，operator delete size **0x360** |
| 0x56F010 | **DDX_Control 组（0x40）**：ID **0x3F0**→[+0x1B0]、**0x3F1**→[+0x288] |
| 0x56F050 | 边界陈旧（**0xE70**）：**列表控件构建大主体**：0x7BCC20 基类 + IAT 0xA59A2C + 0x4B6F00 ×2 → 浮点/颜色初始化 0x7F6EE0 ×7、0x7F6DF0 ×4、0x7C37B0 ×4 → 虚槽 +0x194 → 0x7B7B60 → 0x4B8E90/0x4B8B50 列表 → **三组列定义** 0x408320/0x407E10/0x407EB0/0x4086C0/0x4080B0 + 列构造族 0x6862DB/0x686D3B/0x6883E1/0x687477/0x688A25/0x688936/0x688C07/0x68845F/0x6865C4 → 0x56EE10/0x56EE50/0x56EED0（插入助手）+ 0x4C1D60/0x4B8CD0 收尾 |
| 0x56FEC0 | 托管窗口关闭（0x60）：[+0x1A8] IsWindow 判活 → 0x56D1E0 + 0x548960([+0x1B0])——子视图延迟销毁 |
| 0x56FF20 | 文本生成（0xB0）：0x66FD20 取全局 → 字符串构建（ret 4 族）+ SEH 保护 |
| 0x56FFD0 | 文本生成变体（0x120）：同族字符串组装（栈缓冲 0x1C） |
| 0x5700F0 | 文本生成变体（0x114）：与 0x56FFD0 同构，另一字段组合 |
| 0x571E20 | **字符串拼接（0x120）**：`[+0x68]-[+0x60]` 区间长度计算 + **0x1000/0x23** 堆块边界调整后 0x7B6DF6 释放——CString 重建/再分配 |
| 0x571F40 | **记录归一化（0x410）**：0x5440F0（节点赋值）+ 0x4125C0×2/0x412A40（字符串拷贝/追加）+ 0x574A90 ×2 + 0x40BC80/0x411CE0 + 0x413550 ×4 深拷贝 + 0x574770 + 0x45AF00——把原始记录整理为规范条目 |
| 0x574840 | 边界陈旧（**0x461**）：**对象组装**：operator new ×3 + 0x9E7030/0x9E6AB0 清零 + 0x42B350 → 0x412660 异常清理 + 0x413D50 ×3 移动 + 0x574CB0 插入——新节点挂入容器 |
| 0x574CA1 | 边界陈旧（**0x13F**，起始落在上一函数中段）：**std::map 节点插入/重平衡**：0x9E718A → **0x574DE0 节点构造** → 0x41F730/0x41F6D0（左/右旋对）→ 越限抛 **'map/set<T> too long'**(0xAE70D4)（0x9E3FB5）——与批次 64 的 0x5441C0 同族的另一实例 |
| 0x574DE0 | **map 节点构造（0x30）**：0x574E10 取节点 → 色位 [+0xC]=0 → 键 [src]→[+0x10] → 0x574980 构造值 [+0x18]——红黑树节点（键+值）初始化 |
| 0x574E10 | **节点克隆分配（0x20）**：operator new(**0x90**) → 三处 [esi] 拷贝到 [+0]/[+4]/[+8] |
| 0x574F70 | **DDX_Control（0x20）**：ID **0x4A8** → [+0x1A8] |
| 0x574F90 | getter：返回全局 **0xB09A10** |
| 0x574FA0 | 容器清空（0x110）：0x5752B0 拆解 + 0x7B6DF6 free 循环——列表/映射整体释放 |
| 0x5750B0 | 边界陈旧（0xE0）：0x7BCC20 基类 + **0x67218B ×7**（对话框项取值包装，经 [p+0x74] 控件表）——七个字段一次性读回（设置/过滤条件组） |
| 0x575190 | 边界陈旧（0x170）：0x67218B ×3 + 0x413550 拷贝 + 0x7B6DF6 释放——同族读取 + 字符串落地 |

> 七十一批合计 2,132 条人工语义；`documented` 2,891 → **2,925**，`derived` 降至 **670**。

### 16.71 批次 72：内容格式化保护 + 单元格/表格视图 + IME/编辑控件 + 编码转换桥（30 条）

本批 `0x575780`–`0x57EF50`：

- **内容格式化保护（0x576430，0x780）**：超过阈值时显示 GBK 提示 **`数据过大，无法格式化。你可以将 HTTP 内容保存到文件，再用外部工具查看。`**(0xADD7C8，直读确认) ×2，并提供 **`json`**(0xAF5938) 格式化选项——内容查看器的体积保护；
- **上下文菜单（0x576DC0，0x170）**：CreatePopupMenu(0xA59A08) → 菜单项 GBK **`复制单元格文本`**(0xAEF168) + **`保存`**(0xAF629C) → EnableMenuItem(0xA599EC) + GetCursorPos(0xA599F8) → 弹出——表格单元格右键菜单；
- **表格视图主体（0x575C70，0x620）**：GetWindowTextA 读回 + 布局刷新 + 单元格构建（0x7CDD60/0x7D3B50/0x7CED90），GBK **`类型`**(0xAF0FD4) 列头 + **`主题`**(0xAF5444) 主题化；配套单元格批量填充族（0x5758C0/0x575AA0 三段 ×2 + 0x576BB0 双套填充器）、耗时列渲染 **`%I64d ms`**(0xAF20B4) ×2（0x5773F0/0x5779EB）、命中测试 0x576F30/0x577240（规则引擎 0x4F34F0/0x4F3450 + CreateSolidBrush）；工厂 0x575780（operator new **0xF48**，[+0x628]=0xAEF1A0）；
- **IME 输入处理（0x57AFE0，0x410）**：**ImmGetCompositionStringW**(0xA592E4) ×2 取组合串 + GetCaretBlinkTime(0xA5996C)——中文输入法组合串渲染；**编辑控件核心（0x57B3F0，0x3E0）**：OleInitialize(0xA59E5C) + GetModuleHandleA/GetProcAddress + DestroyMenu + RevokeDragDrop(0xA59E3C)——全量清理/初始化；拖放与区域（0x57B8A0）：DoDragDrop(0xA59E4C) + GetKeyState(0xA5993C) + CreateRectRgn/CreateRectRgnIndirect/CombineRgn；
- **编码转换桥（0x57BAA0/0x57BB50）**：MultiByteToWideChar(0xA5960C) ↔ WideCharToMultiByte(0xA5967C) 往返——请求/响应体编码识别与重编码；**代码页白名单谓词（0x57EF50）**：arg ∈ {0, **0xFDE9**(UTF-8), **0x3A4**(932), **0x3A8**(936), **0x3B5**(949), **0x3B6**(950), **0x551**(1361)} 才返回 1——**受支持代码页（跨语言 DBCS：日/简中/韩/繁中/朝鲜 Johab）判定**；
- **内容序列化（0x57C7F0，0x880）**：ImmGetContext(0xA592F0)/ImmNotifyIME(0xA592D4)/ImmReleaseContext(0xA592CC) 把格式化内容写入编辑控件；**记录视图总装配（0x57D070，0x1EE0——本批最大）**：跳板（[+0x298]→[+0x1F4]、[+0x2D0]→[+0x990] 后 jmp 0x57CE70）+ 0x57D090 起子视图/IME/区域/菜单族大汇编；
- **辅助**：getter 群（0xB0A2A8/0xB0A12C）、字符索引随机访问（0x57AB00）、序列视图构造/迭代/析构族（0x57AB50/0x57AC10/0x57AD80/0x57AE70，差除 12 求元素数）、宽转多字节双变体（0x57BA50/0x57BA70）。

| addr | 人工语义（批次 72） |
|---|---|
| 0x575780 | 边界陈旧（0x120）：**工厂**：operator new(**0xF48**) → 0x7CF990 构造 → [+0x628]=静态配置表 **0xAEF1A0** → 0x66FD20→虚槽+0xC → 0x4D3A30（与批次 71 的 0x569F70 同构，另一实例） |
| 0x5758A0 | getter：返回全局 **0xB0A2A8** |
| 0x5758B0 | getter：返回全局 **0xB0A12C** |
| 0x5758C0 | **单元格批量填充（0x1E0）**：0x7E55C0/0x4BCF60 取单元格 → 0x5755E0 取值 → 0x81C9D0 设值 → 0x7E5700 提交，三段重复（三行/三列） |
| 0x575AA0 | 单元格批量填充变体（0x1D0）：同族三段（0x7E55C0/0x4BCF60/0x5755E0/0x81C9D0/0x7E5700） |
| 0x575C70 | 边界陈旧（**0x620**）：**表格视图主体**：0x7E5660/0x4BCED0 基类析构 + 0x4B0360/0x7D4490 取表 + 0x575340 拆解 → GetWindowTextA(0xA59910) 读回 + 0x4DAFD0/0x7D4990/0x7D1820 布局 → 0x7CDD60/0x7D3B50/0x7CED90 单元格构建，**GBK '类型'**(0xAF0FD4) 列头 ×1 → 0x4D3C50/虚槽+0x184/0x4D4580/0x7FB120/0x4D4770/0x7E8350/SendMessageA/0x4D4220/0x577380 渲染 → GBK **'主题'**(0xAF5444)/0x67C9A5 → 0x7D1880 → new(0x66EDD3) + 0x809BA0 → vtable **0xAF52D4**（'\xB0?\x81' 为 vtable 指针字节误读）→ 0x7DEFD0/虚槽[+0x58]/0x7DE880×2/0x4F7430/0x577380 → IsWindow/SendMessageA/0x4D4220；两处标量删除（size **0x78** 与 **0xF48**） |
| 0x576430 | 边界陈旧（**0x780**）：**内容格式化视图**：0x4B0360/0x66FD20 取内容，超过阈值时显示 GBK 提示 **'数据过大，无法格式化。你可以将 HTTP 内容保存到文件，再用外部工具查看。'**(0xADD7C8，直读确认) ×2，并给出 **'json'**(0xAF5938) 格式化选项——内容查看器的体积保护 |
| 0x576BB0 | **双段单元格填充（0x210）**：operator new + 0x457EC0 + 0x4174B0 + 0x413550 ×3（字符串拷贝）→ 0x4BCF60 + **0x5758C0 ×2 / 0x575AA0**（两套填充器）+ 虚槽 [+0x16C] + 0x7E5A30/0x7E5EC0 提交 + 0x576C50 收尾 |
| 0x576DC0 | **上下文菜单（0x170）**：0x4136E0/0x4F0A90 构建 → **CreatePopupMenu(0xA59A08)** → 0x6830B5 → 菜单项 **'复制单元格文本'**(0xAEF168，直读确认) + **'保存'**(0xAF629C) → 0x6865xx 追加 → **EnableMenuItem(0xA599EC)** + **GetCursorPos(0xA599F8)** → 0x7C8120/0x68311D → 0x7D7460 弹出 |
| 0x576F30 | **点击命中与定位（0x310）**：GetParent/0x675AB5 ×2 + SendMessageA → 0x66FD20→虚槽+0xC + 0x67600C + 虚槽 [+0x19C]/[+0x180] → 0x7D09E0 + IsWindow → 0x577240 命中测试 → **MoveWindow(0x672421)** → 0x5770D0 → GetClientRect + std::string 族 ×5（0x7C23F0/0x7C17C0/0x7C16E0）→ 虚槽 [edx+0x78] → 0x672071 + **GetSystemMetrics(0xA599D8)** + **GetWindowTextA(0xA59948)** + 0x67B92D + IAT 0xA59B3C + MoveWindow |
| 0x577240 | **单元格命中测试（0x1B0）**：std::string 族 ×3（0x7C23F0/0x7C17C0）→ IsWindow/GetClientRect → 0x577240 自递归 → **0x4F34F0 ×2**（规则引擎）+ 0x67D359 → 0x676748/0x671BB1/0x577380 → **0x4F3450**（规则引擎）+ 虚槽 [+0x30]/[+0x2C] → 0x67B3FA + GBK **'主题'**(0xAF5444)/0x67C9A5 → **CreateSolidBrush(0xA59240)** + 0x67B28A 绘图 |
| 0x5773F0 | 边界陈旧（**0x5FB**）：**耗时/时间列渲染**：vtable **0xAF2318**（'0\xB0' 为 vtable 指针字节误读）+ **'%I64d ms'**(0xAF20B4) ×2——64 位毫秒耗时列（与批次 71 的 0x56C2A0 同族） |
| 0x5779EB | 边界陈旧（0x1E5）：**同族耗时渲染变体**：**'%I64d ms'**(0xAF20B4) ×2（0x577ADC 段） |
| 0x5782C0 | 边界陈旧（**0x450**）：**视图主体**（0x5782C0 段，结构含多次窗口/字符串/规则引擎调用——表格视图的旁支流程） |
| 0x57AB00 | **字符索引访问（0x50）**：`[ecx+0x10]` 就绪判定 → 索引 vs [+0x48] 边界 → 负索引返回 [ecx+0x40] 单字符、非负走 [+0x34]+index——**UTF-8/宽字符序列的随机访问** |
| 0x57AB50 | **序列视图构造（0xC0）**：写入 {指针 [edi], 标志 [edi+4]} → 标志非 0 时按 [+0x64]-[+0x60] 差 **除以 12**（魔数 0x66666667）求元素数——序列容器迭代器初始化 |
| 0x57AC10 | **序列迭代推进（0x170）**：标志 [+4] 判定 → 经 [ecx] 指针遍历 + 0x9E7030/0x412660 拷贝/清理 ——迭代器 ++/解引用 |
| 0x57AD80 | **序列析构/清理（0xF0，与 0x57AE70 同构）**：标志 [+4] 判定 + [ecx] 指针释放 |
| 0x57AE70 | 序列析构变体（0x100）：与 0x57AD80 结构相同（同 SEH 帧 0xA2F568） |
| 0x57AFE0 | **IME 输入处理（0x410）**：**ImmGetCompositionStringW(0xA592E4)** ×2 取组合串 → 0x4303D0 + 0x5AB170/0x5A8E20 → 虚槽调用 ×5 → **GetCaretBlinkTime(0xA5996C)** → 0x57B450——中文/日文输入法组合串渲染 |
| 0x57B3F0 | **编辑控件核心（0x3E0）**：0x5A5440/0x5A9040/0x5AB6E0 拆解 → **OleInitialize(0xA59E5C)** + GetModuleHandleA**/GetProcAddress(0xA594FC/0xA59500)** → **DestroyMenu(0xA598A4)** → 虚槽 [+0xD0]/[+0x98]/[+0xCC]/[+0x8]/[+0x40]/[+0x38]/[+0xE4] → **RevokeDragDrop(0xA59E3C)** → GetClientRect ×2 + 0x5ABDA0——编辑控件全量清理/初始化 |
| 0x57B7D0 | **滚动条尺寸（0xD0）**：虚槽 [+8] + 0xA0321D ×2 + **GetSystemMetrics(0xA599D8)** ×2——滚动条宽度/高度取用 |
| 0x57B8A0 | **拖放与区域（0x1B0）**：**DoDragDrop(0xA59E4C)** + 0x5B1D10/0x5B8B00 + **GetKeyState(0xA5993C)** → **CreateRectRgnIndirect(0xA59140)**/**CreateRectRgn(0xA590B0)**/**CombineRgn(0xA592C0)** + **DeleteObject(0xA59244)** ×2——拖放 + 区域合并的单一流程 |
| 0x57BA50 | **宽转多字节（0x20）**：**WideCharToMultiByte(0xA5967C)** 单次——宽字符→本地编码转换 |
| 0x57BA70 | 宽转多字节变体（0x30）：**WideCharToMultiByte(0xA5967C)** + 参数调整 |
| 0x57BAA0 | **多字节↔宽字符双向（0xB0）**：**MultiByteToWideChar(0xA5960C)** + **WideCharToMultiByte(0xA5967C)** ×2 + 0x4252D0——编码转换桥 |
| 0x57BB50 | 边界陈旧（**0xCA0**）：**编码判定与转换主体**：参数非空则 **MultiByteToWideChar(0xA5960C)**，随后 WideCharToMultiByte/0x4252D0 往返——**请求/响应体编码识别与重编码** |
| 0x57C7F0 | **内容序列化（0x880）**：0x462A70 + 0x582F50/0x582F60 + 0x57CE70 + 0x57BAC0（编码桥）+ 0x5ADF10/0x593260/0x57AFE0（IME/编辑）+ 0x5AF8D0/0x430570/0x5B1590 + **ImmGetContext(0xA592F0)** + **ImmNotifyIME(0xA592D4)**/**ImmReleaseContext(0xA592CC)** + 0x57D070/0x57C020/0x57C090/0x594E90 ——**把格式化内容写入编辑控件（含 IME 上下文清理）** |
| 0x57D070 | 边界陈旧（**0x1EE0**，本批最大函数）：0x57D070 = **跳板**（`[ecx+0x298]→[+0x1F4]`、`[ecx+0x2D0]→[+0x990]` 后 jmp 0x57CE70）；0x57D090 起 = **记录视图总装配**——0x57CE40 段 + 子视图/IME/区域/菜单族大汇编 |
| 0x57EF50 | **代码页白名单谓词（0x40）**：arg ∈ {0, **0xFDE9**(UTF-8), **0x3A4**(932), **0x3A8**(936), **0x3B5**(949), **0x3B6**(950), **0x551**(1361)} → 返回 1，否则 0——**受支持代码页（跨语言 DBCS）判定** |

> 七十二批合计 2,162 条人工语义；`documented` 2,925 → **2,971**，`derived` 降至 **631**。

### 16.72 批次 73：计时器槽位管理 + 剪贴板读写 + IME 组合窗 + 插入符重建（30 条）

本批 `0x57EF90`–`0x5832D0`（编辑控件内核的支撑层）：

- **计时器槽位族（0x57EFB0/0x57EFD0/0x57F040/0x57F070）**：`[+index*4+0x7E0]` 槽位数组统一管理——创建（回调 [+0x7A0] 非空则直调，否则 **SetTimer(hwnd, index+3, 间隔)**，**ID 偏移 +3** 是约定）、销毁（**KillTimer** + 清槽）、占用谓词；闪烁开关专用 **SetTimer(ID=2, 周期 10 ms)**；
- **异步刷新（0x57F140/0x57F0D0）**：位掩码挂起 `[+0x5E0] |= mask` + **PostMessageA(0x138A)** 去重（[+0x7FC] 门闩）；落盘点 0x57F0D0 经 [+0x298] 段对象 vtable [+0x14]/[+0x18] 取值 + 0x5BB600/0x5B2F00 提交后清零；自动滚动节流（0x57F330 族）**0x989680**（10M tick ≈ 1 秒）门限 + 滚动消息 0x464/0x465 往返；
- **剪贴板读写**：可粘贴判定（0x580330）——**CF_TEXT(1)** 或码页 **0xFDE9(UTF-8)** 时的 **CF_UNICODETEXT(0xD)**；粘贴（0x5803C0）——**GetClipboardData** + **GlobalLock/GlobalSize/GlobalUnlock** + 解码插入 + **CreateWindowExA 类 `CallTip`(0xAE14C8)** 建提示窗 + **CloseClipboard**；复制（0x581B50）——**EmptyClipboard** + UTF-8 时 **GlobalAlloc(0x42)** 转 UTF-16 后 SetClipboardData(0xD)，否则 ANSI 块——「复制」菜单的落点；
- **IME 组合窗设置（0x5812C0，0x890）**：**ImmGetContext/ImmSetCompositionWindow/ImmSetCompositionFontW/ImmSetCompositionStringW/ImmReleaseContext** 全链——中文输入法候选窗定位与字体同步；文本规范化（0x57FBF0，0x580）用 **LCMapStringW ×2** + 编码族往返；
- **插入符重建（0x5828E0，0x4F0）**：`(n+0xF)>>3 & ~1` 折算位宽 → **CreateBitmap** → **CreateCaret** → **HideCaret**——自绘块状插入符；鼠标捕获开关（0x57F1A0）**SetCapture/ReleaseCapture** 状态 [+0x79C]；无障碍广播（0x57F260）**NotifyWinEvent(0x800B)**；控件 ID 读写（0x57F7B0/0x57F7D0）**SetWindowLongA(GWL_ID=-0xC)/GetDlgCtrlID**；
- **辅助**：菜单项三态追加（0x580890）——**MF_SEPARATOR(0x800)/正常/MF_DISABLED|MF_GRAYED(3)**；E_NOTIMPL 桩（0x580E70）；DWORD 拷贝内核（0x582F20）；区间置值（0x5832D0）；虚方法双转发（0x57F240）；子对象释放双变体（0x580170/0x580260）；滚动节流封装（0x57F430/0x57F440）。

| addr | 人工语义（批次 73） |
|---|---|
| 0x57EF90 | **默认窗口过程转发（0x1A）**：`DefWindowProcA`(0xA59920)([+0x2A4], msg, wParam, lParam)，ret 0xC——未处理消息的兜底 |
| 0x57EFB0 | **定时器槽位占用谓词（0x16）**：`[ecx+eax*4+0x7E0] != 0` 返回 1/0——**按索引查计时器是否已存在**，与 0x57EFD0/0x57F040 共用 0x7E0 槽位数组 |
| 0x57EFD0 | **按索引计时器创建（0x70）**：虚槽 [+0xCC] 置脏 → 若回调 [+0x7A0] 非空且 lpTimerFunc 非空则直接调用它，否则 **SetTimer(0xA59928)(hwnd, index+3, 间隔, 0)** → 句柄写入 **[+index*4+0x7E0]**——**ID 偏移 +3** 是自定义计时器编号约定 |
| 0x57F040 | **按索引计时器销毁（0x30）**：槽位 [+index*4+0x7E0] 非空则 **KillTimer(0xA59918)** 并清零槽位 |
| 0x57F070 | **闪烁计时器开关（0x60）**：状态字节 [+0x548] 与入参比较，变化时——开启走 **SetTimer(0xA59928)(hwnd, 2, 10, 0)**（ID=2，周期 **10 ms**），关闭走 KillTimer([+0x54C])；结果非零回写 [+0x54C] 与 [+0x548] |
| 0x57F0D0 | **待处理更新冲刷（0x70）**：若 [+0x5E0] 位 1 置位（挂起更新标记）→ 取 [+0x298] 段对象 `+4` 处的 vtable **[+0x14]/[+0x18]** 两次取值 + 2 → 0x5BB600（写回缓冲）→ **0x5B2F00**（提交）→ 清零 [+0x5E0]/[+0x5E4]/[+0x7FC]——**延迟重绘的落盘点** |
| 0x57F140 | **异步刷新请求（0x60）**：`[+0x5E0] |= 位掩码`；位 1 置位时以入参 2 提升 [+0x5E4] 上界；[+0x7FC] 为 0（未挂起）时 **PostMessageA(0xA59924)(hwnd, 0x138A, 0, 0)** 成功则置 [+0x7FC]=1——**自定义消息 0x138A 的合并去重刷新** |
| 0x57F1A0 | **鼠标捕获开关（0x50）**：仅当 [+0x501] 允许时——入参非 0 → **SetCapture(0xA59AF8)**，为 0 → **ReleaseCapture(0xA59AFC)**；结果标志写入 **[+0x79C]** |
| 0x57F1F0 | getter：`mov al, [ecx+0x79C]`——读捕获状态（与 0x57F1A0 成对） |
| 0x57F240 | **虚方法双转发（0x14）**：依次调用 vtable **[+0x30]** 与 **[+0x3C]**（thiscall），ret 4——相邻两个生命周期钩子的级联 |
| 0x57F260 | **无障碍事件通知（0x18）**：**NotifyWinEvent(0xA59804)(0x800B, hwnd, -8, 0)**——对象位置/焦点变更的辅助功能广播 |
| 0x57F330 | **自动滚动节流（0x100）**：GetParent + **SendMessageA(0xA5992C)(0x465/0x464)** 往返取滚动信息，与上次值比对后决定是否更新；[+0x56C] 允许且 [+0x564] < **0x989680**（10,000,000 tick ≈ 1 秒）时 经 0x5B3270 复位并虚槽 [+0xCC] 触发重绘——**滚动过程中的秒级节流** |
| 0x57F430 | 滚动节流封装（0x10）：以 [+0x5B4] 与 1 调 0x57F330 |
| 0x57F440 | 滚动节流封装（0x10）：以 [+0x8] 与 0 调 0x57F330——另一触发源 |
| 0x57F7B0 | **控件 ID 设置（0x20）**：**SetWindowLongA(0xA59910)([+0x2A4], GWL_ID=-0xC, 入参)** |
| 0x57F7D0 | **控件 ID 读取（0x10）**：**GetDlgCtrlID(0xA59B74)([+0x2A4])** |
| 0x57F7E0 | 边界陈旧（**0x3D0**，实为**多函数拼接**：含 `ret 0x60`/`ret 0xC`/`ret 0x10` 三种出口）：0x57F7E0 = 消息分发（虚槽 [+0x84] ×2 + GetParent + SendMessageA）；后段为 0x57F840（0x9E7030 栈清零 + 0x5AC5C0 + 0xA15790 ×2 + 虚槽 [+0x88]）；0x57F950 起 = **文本转换三段**（0x582F70 ×2 + **MultiByteToWideChar(0xA5960C)** 与 **WideCharToMultiByte(0xA5967C) ×2** + 0x590E00/0x5907E0/0x58B880 编码族） |
| 0x57FBB0 | **缓冲区释放（0x40）**：0x455170 ×2 拆解 + 0x7B6DF6 free，ret 4 |
| 0x57FBF0 | **文本规范化与编码转换（0x580）**：0x57CE70/0x66EDD3/0x9E7030 建缓冲 → 0x590E00/0x5907E0/0x58B880 编码判定 → **MultiByteToWideChar(0xA5960C)**/**WideCharToMultiByte(0xA5967C)** → 0x4252D0 → 0x57BB50（批次 72 的编码判定主体）→ **LCMapStringW(0xA59600) ×2** + 0x4303D0/0x57BAC0/0x430570——**大小写/宽度规范化（LCMapStringW）后再转回多字节** |
| 0x580170 | **子对象释放（0xF0）**：0x5B84C0 拆解 + 虚槽 [+0xA8] → 0x7B6DF6 free + SEH 收尾 |
| 0x580260 | 子对象释放变体（0xD0）：与 0x580170 同构（同 SEH 帧 0xA2F848），另一成员路径 |
| 0x580330 | **可粘贴判定（0x60）**：编辑态标志 [+0x298+0x54] 非 0 → 假；0x5ADF10 为假后——**IsClipboardFormatAvailable(0xA59A54)(1=CF_TEXT)** → 真；否则码页 [+0x1F4] == **0xFDE9(UTF-8)** 时 再查 **(0xD=CF_UNICODETEXT)**——**「文本/UTF-8 时按 Unicode 文本」的粘贴能力检查** |
| 0x5803C0 | 边界陈旧（**0x4D0**）：**剪贴板粘贴 + 提示窗**：0x5803E0 前置 → **GetClipboardData(0xA59B18)** + **GlobalLock/GlobalSize/GlobalUnlock(0xA594F0/0xA594C4/0xA594F4)** 取数据 → 0x58B610/0x58B6A0（解码）+ 0x57BA70/MultiByteToWideChar → 0x43CC20/0x5B1AC0 插入 → **Sleep(0xA59628)** 节流 → **GetWindowLongA(0xA5991C)** + **CreateWindowExA(0xA59908)** 以类名 **`CallTip`**(0xAE14C8) 建提示窗 → **CloseClipboard(0xA59B0C)** 收尾 |
| 0x580890 | **菜单项追加助手（0x50，三态）**：文本首字节为 0 → **AppendMenuA(0xA59A0C)(hMenu, 0x800=MF_SEPARATOR, 0, \"\")**（0xAD965E 为 .rdata 空串）；第三参非 0 → `AppendMenuA(hMenu, 0, id, text)`（正常可用）；否则 `AppendMenuA(hMenu, 3, id, text)`（**MF_DISABLED|MF_GRAYED** 置灰）——**动态菜单项的统一入口** |
| 0x580E70 | **未实现桩（0x10）**：`mov eax, 0x80004001; ret 0xC`——**E_NOTIMPL** 占位（接口未实现方法） |
| 0x5812C0 | 边界陈旧（**0x890**）：**IME 组合窗口设置主体**：0x5823F0 前置 + **ImmGetContext(0xA592F0)** → **ImmSetCompositionWindow(0xA592E8)** + **ImmSetCompositionFontW(0xA592EC)** 按当前字体/位置更新候选窗 → 0x5AE670 + 0x57AB00/0x57AD80 序列视图 + 0x58B880 编码 + 0x5AF9B0 → **ImmReleaseContext(0xA592CC)** → 0x5B83E0/0x57BB50/0x57BAC0 ×3 文本落地 → **ImmSetCompositionStringW(0xA592DC)** → 0x57AD20/0x595240 收尾——**中文输入法候选窗定位与字体同步** |
| 0x581B50 | **复制到剪贴板（0x820）**：0x5803E0 可复制判定 → **EmptyClipboard(0xA59B24)** → 码页 == **0xFDE9(UTF-8)** 时：0x58B830 求宽字符数 → **GlobalAlloc(0xA594EC)(0x42=GMEM_MOVEABLE|GMEM_ZEROINIT)** → GlobalLock + 0x58B880 转 UTF-16 → GlobalUnlock → **SetClipboardData(CF_UNICODETEXT=0xD)**；否则走 0x57BA70/0x57BAC0/MultiByteToWideChar 转 ANSI 文本块 → **CloseClipboard(0xA59B0C)** → 虚槽 [+0x44] 通知 + ScreenToClient(0xA59B00)——**「复制」菜单的落点** |
| 0x5828E0 | **插入符重建（0x4F0）**：尺寸取 [+0x3E8]（为 0 则按 1）与 [+0x304]，按 **`(n+0xF)>>3 & ~1`** 折算字节宽 → 0x564800 建缓冲 → **CreateBitmap(0xA590A0)** → **CreateCaret(0xA59964)(hwnd, bmp, w, h)** → **HideCaret(0xA59B14)** → 0x58297C 起按 [+0x450] 分支 → 0x582F20/DestroyCaret 收尾——**自绘块状插入符**（0x5828E0 亦被 0x57F2EC 的调整回调调用） |
| 0x582F20 | **DWORD 批量拷贝（0x30）**：`do { *dst++ = *src; } while (--n)`，n==0 直接返回——4 字节步长的 memcpy 内核 |
| 0x5832D0 | **区间置值（0x30）**：0x583300 初始化守卫 → **memset(0x9E6AB0)(dst=arg3, val=arg1, len=arg2-arg1)** → 返回 dst+len——按区间端点填充缓冲 |

> 七十三批合计 2,192 条人工语义；`documented` 2,971 → **3,005**（突破 3,000），`derived` 降至 **597**。

### 16.73 批次 74：Scintilla 风格样式/设备对象管理族（30 条）

本批 `0x583306`–`0x585660`（编辑控件上层的样式对象、GDI 设备上下文与文本输出支撑）：

- **标量删除析构群**：`0x5833B0`（基 vtable **0xB0AAE0**，delete 4 字节）、`0x5833E0`（vtable **0xB0AC74**，0xC）、`0x583A10`（vtable **0xB0AA14**，8）、`0x583BD0`（vtable 0xB0AA48 先调 **0x583C00** 释放 GDI 资源 → 基 0xB0AAE0，0x3C）、`0x5855B0`（vtable 0xB0AB88 先调 **0x5855E0** → 基 0xB0AAE0，0x44）——统一模式：切基 vtable 后 `operator delete`；
- **GDI+ 惰性初始化（0x583410）**：**GetModuleHandleA(0xA594FC)/GetProcAddress(0xA59500)** 解析 `0xB0A8DC`/`0xB0A8F8`/`0xB0A8EC`/`0xB0A920` 等处 Gdiplus 函数指针，GUID `{0x439FC60, 0x4994CA44, 0x9A3AEE8D, 0xEC32B7F7}` 启动；成功置全局 `[0xBA8D18]=4`，句柄缓存 `[0xBA90C4]`/`[0xBA90C8]`——**首次绘制才加载 GDI+**；
- **GDI 资源释放（0x583C00，0x6C）**：三对字段 (+0x14/+0x10)、(0x1C/0x18)、(0x24/0x20) 各执行 `SelectObject([+8], 旧柄)` + **DeleteObject(0xA59244)** 新柄——画笔/画刷/字体换装后的回收（**SelectObject=0xA5924C**）；`0x583CB0`/`0x585660` 为其 thunk 别名；
- **DC 创建三态**：`0x583CD0` = **CreateCompatibleDC(0xA59200)** + **SetTextAlign(0xA5910C)(hdc, 0x18)**；`0x583D00` = 外部 DC 挂接（不新建，尾跳 SetTextAlign）；`0x583D30` = 记忆 DC + **CreateCompatibleBitmap(0xA59208)** + SelectObject + SetTextAlign + 虚槽 [+0x88]（**双缓冲准备**）；`0x583CC0` 为 `[+8] != 0` 的就绪谓词；
- **画笔换装（0x583DA0）**：旧位图 DeleteObject → **CreatePen(0xA590A8)(0, 1, 颜色)** → SelectObject 存 `[+0x14]`；
- **GDI 转发群**：`0x583E60` **GetDeviceCaps(0xA5925C)(hdc, 0x5A=90)**（桌面垂直分辨率）；`0x583E70` 虚槽 [+0x1C](0x48) 取基值后 **MulDiv(0xA594E8)(值, 入参, 72)**（点/像素互转）；`0x583E90` **MoveToEx(0xA59114)**；`0x583EB0` **LineTo(0xA590D8)**；
- **文本绘制双路（0x584AD0，ret 0x20）**：先经 **0x583B00** 备缓冲（长度 > **0x3E8(1000)** 时 `×2+溢出检查` 后 operator new 建 `[+0x7D0]` 缓冲，多字节路径 **MultiByteToWideChar(0xA5960C)** 转换），再按 `[+4]` 字节开关选 **ExtTextOutW(0xA592A4)** 或 **ExtTextOutA(0xA59234)**——**ANSI/Unicode 双路文本输出**；
- **字体选择 + 度量五胞胎**：`0x5852C0`/`0x585340`/`0x5853C0`/`0x585440`/`0x5854C0` 结构一致——SelectObject 换字体（旧柄缓存 `[+0x20]`/`[+0x24]`）→ **GetTextMetricsA(0xA59254)** → `fild` 分别取 TEXTMETRIC 的 **+0x10 / +0x14 / +0x18 / +0xC / +0x20** 转 float 返回；其后 `0x585540` = **IntersectClipRect(0xA590D4)**（四 float 截断转 int 后裁剪），`0x585570` 清零 `[+0x10]/[+0x18]/[+0x20]`；
- **基析构（0x5855E0，0x4C）**：释放 `[+0x34]`（虚槽 [+0x8]）→ 按 `[+0x20]` 计数循环对 `[+0x18]` 列表逐项虚槽 **[+0xB8]** 释放 → `[+0x1C]` 为真时归还列表——**引用计数子项列表的批量拆除**；
- **辅助**：`0x583306` 调整 thunk（`sub ecx, 0x29C; jmp 0x57B3F0`）；`0x583A40` get-or-create（虚槽 [+0x8] 无对象时调 0x583640 构造存 `[+4]`）；`0x583A60` GDI 包装析构（DeleteObject 位图 + 虚槽释放子对象）；`0x585590`/`0x5855A0` 字节/dword setter。

| addr | 人工语义（批 74） |
|---|---|
| 0x583306 | 调整 thunk（0xC）：`sub ecx, 0x29C; jmp 0x57B3F0`——批次 72 编辑控件核心的基址偏移适配 |
| 0x5833B0 | 标量删除析构（0x1C）：基 vtable **0xB0AAE0**，operator delete size **4**——最小包装对象 |
| 0x5833E0 | 边界陈旧（chunk 含多函数）：0x5833E0 = 标量删除析构（vtable **0xB0AC74**，size 0xC）；**0x583410 = GDI+ 惰性初始化**：GetModuleHandleA/GetProcAddress(0xA594FC/0xA59500) 解析 0xB0A8DC/0xB0A8F8/0xB0A8EC/0xB0A920/0xB0A914/0xB0A938 处的 Gdiplus 函数指针，GUID {0x439FC60, 0x4994CA44, 0x9A3AEE8D, 0xEC32B7F7} 启动，成功置全局 [0xBA8D18]=4，句柄缓存 [0xBA90C4]/[0xBA90C8]；0x5836xx 起为 GDI+ 封装函数族（含被 0x583A40 调用的 0x583640） |
| 0x583A10 | 标量删除析构（0x30）：vtable **0xB0AA14**，operator delete size **8** |
| 0x583A40 | **get-or-create（0x1E）**：虚槽 [+0x8] 后若 [esi+4] 无对象则调 0x583640 构造并存入 [esi+4]——GDI+ 包装器的惰性单例 |
| 0x583A60 | **GDI 包装析构（0x68）**：**DeleteObject(0xA59244)** 释放 [esi+4]+4 位图 + 虚槽 [+0x8] 释放 [esi+4]+8 对象 + [esi+0x10]/[esi+0x18] 成员虚释放（SEH 帧 0xA2FBE0） |
| 0x583B00 | **宽串缓冲构建（0xBE）**：字节数 > **0x3E8(1000)** 时 `×2+溢出检查` 后 operator new 建 [esi+0x7D0] 缓冲（否则复用 this）；多字节路径 **MultiByteToWideChar(0xA5960C)** 转换，结果长度存 [esi+0x7D4]——**为 ExtTextOutW 准备缓冲（被 0x584AD0 调用）** |
| 0x583BD0 | 标量删除析构（0x30）：先 vtable **0xB0AA48** 调 **0x583C00** 释放 GDI 资源 → 基 vtable 0xB0AAE0，size **0x3C** |
| 0x583C00 | **GDI 资源释放 ×3 对（0x6C）**：每对 `SelectObject([esi+8], 旧柄)` 回选 + `DeleteObject(0xA59244)` 新柄——字段对 (+0x14/+0x10)、(+0x1C/+0x18)、(+0x24/+0x20)（画笔/画刷/字体），SelectObject=**0xA5924C** |
| 0x583CB0 | thunk（0xC）：`jmp 0x583C00`——GDI 资源释放的别名入口 |
| 0x583CC0 | 谓词（0xB）：`[ecx+8] != 0`——设备上下文就绪判定 |
| 0x583CD0 | **DC 创建（0x24）**：虚槽 [+0x10] → **CreateCompatibleDC(0xA59200)(NULL)** 存 [esi+8] + 置 [esi+0xC]=1 → **SetTextAlign(0xA5910C)(hdc, 0x18)** |
| 0x583D00 | **外部 DC 挂接（0x26）**：虚槽 [+0x10] → [esi+8]=arg → 尾跳 **SetTextAlign(0xA5910C)(arg, 0x18)**——借用现成 DC |
| 0x583D30 | **记忆 DC + 兼容位图（0x30）**：虚槽 [+0x10] + CreateCompatibleDC + **CreateCompatibleBitmap(0xA59208)** + SelectObject + SetTextAlign + 虚槽 [+0x88]——双缓冲准备 |
| 0x583DA0 | **画笔换装（0x40）**：旧位图 DeleteObject（[esi+0x10]）→ **CreatePen(0xA590A8)(0, 1, 颜色)** → SelectObject 存 [esi+0x14] |
| 0x583E60 | **设备能力查询（0xC）**：**GetDeviceCaps(0xA5925C)([ecx+8], 0x5A)**——索引 90（桌面垂直分辨率族） |
| 0x583E70 | **DPI 换算（0x12）**：虚槽 [+0x1C](0x48) 取基值 → **MulDiv(0xA594E8)(值, 入参, 0x48=72)**——点/像素互转 |
| 0x583E90 | **移动当前点（0x11）**：**MoveToEx(0xA59114)([ecx+8], x, y, 0)**——线段起点 |
| 0x583EB0 | 边界陈旧（chunk 含三函数）：0x583EB0 = **LineTo(0xA590D8)([ecx+8], x, y)**（线段终点）；0x583ED0 起 = 后续绘制函数（0x9E7030/0xA0291E/0x58B880 编码 + **CreateFontIndirectW(0xA592A8)** + operator new + 虚槽 [+0xEC]/[+0xC8]——字体创建与文本布局） |
| 0x584AC0 | 边界陈旧（0x1D）：0x584AC0 = 平凡写零 `*(dword*)arg = 0; ret 8`；**0x584AD0 = 文本输出主体（ret 0x20）**：0x583B00 备宽串 → [esi+4] 字节开关决定 **ExtTextOutW(0xA592A4)** 或 **ExtTextOutA(0xA59234)**——**ANSI/Unicode 双路文本绘制** |
| 0x5852C0 | **字体选择 + 度量（0x60，五胞胎之一）**：SelectObject 换字体（旧柄缓存 [esi+0x20]/[esi+0x24]）→ **GetTextMetricsA(0xA59254)** → `fild buf+0x10` 转 float 返回——按新字体即时度量 |
| 0x585340 | 同族变体（0x60）：`fild buf+0x14`——返回另一 TEXTMETRIC 字段 |
| 0x5853C0 | 同族变体（0x60）：`fild buf+0x18`——返回另一 TEXTMETRIC 字段 |
| 0x585440 | 同族变体（0x60）：`fild buf+0xC`——返回另一 TEXTMETRIC 字段 |
| 0x5854C0 | 边界陈旧（0x60+）：0x5854C0 = 同族变体（`fild buf+0x20`）；chunk 后段为 **0x585540 = IntersectClipRect(0xA590D4)** （四 float 截断转 int 后裁剪）与 0x585570（[+0x10]/[+0x18]/[+0x20] 三字段清零） |
| 0x585590 | setter（0xB）：`[ecx+4] = (byte)arg`——布尔标志写入 |
| 0x5855A0 | setter（0xB）：`[ecx+0x38] = arg`——dword 字段写入 |
| 0x5855B0 | 标量删除析构（0x30）：vtable **0xB0AB88** 先调 **0x5855E0** 基析构 → 基 0xB0AAE0，operator delete size **0x44** |
| 0x5855E0 | **基析构（0x4C）**：释放 [esi+0x34]（虚槽 [+0x8]）→ 按 [esi+0x20] 计数循环对 [esi+0x18] 列表逐个虚槽 [+0xB8] 释放 → [esi+0x1C] 为真时虚槽 [+0x8] 归还 [esi+0x18]——**引用计数子项列表的批量拆除** |
| 0x585660 | thunk（0xC）：`jmp 0x5855E0`——基析构别名入口 |

> 七十四批合计 2,222 条人工语义；`documented` 3,005 → **3,036**，`derived` 降至 **567**。

### 16.74 批次 75：列表控件样式对象 + 自动尺寸 + 单元格离屏绘制（30 条）

本批 `0x585670`–`0x58AB10`（样式/渲染包装、子列表框装配、自动尺寸与 WM_PAINT 双缓冲路径）：

- **渲染设备度量（0x585680/0x5856E0/0x585750）**：**CreateCompatibleDC** → **GetDeviceCaps(0x5A=LOGPIXELSY)** 存 `[+0x38]`、**GetDeviceCaps(0x58=LOGPIXELSX)** `/255.0f` 存 `[+0x3C]` / `[+0x40]` → **DeleteDC**；变体再写 `[+0x18]` 并把 (x, y, 样式对象) 交虚槽 `[+0xC8]`/`[+0x30]`——**DPI 感知的设备建立**；
- **颜色直通（0x585870）**：COLORREF 三分量 `/255.0f` + alpha `/255.0f` 组 float4 → 优先交 `[+0x34]` 绘制对象虚槽 `[+0x20]`，失败降级到 `[+0x18]` 主渲染对象，仍失败则虚槽 `[+0x8]` 销毁 `[+0x34]` 并清零；`0x585850` 传 alpha=0xFF 为不透明包装；
- **渲染状态同步（0x585950）**：样式对象字段拷贝（`[+0x24]/[+0x28]/[+0x2C]/[+0x30]`），`[+0xC] & 0xF` 分 0/1/2/3 四型（型 1 且全局 `[0xBA8CF0]` 为 0 时降级为 2），全局 `[0xBA8D1C]` 存在则虚槽 `[+0x90]` 传参，最后虚槽 `[+0x88](目标, 类型)`；
- **样式对象工厂（0x588360）**：`ecx==0` 建 `0x3C` 字节 vtable **0xB0AA48**（`[+0x30]=0x7FFFFFFF`、`[+0x34]=0xFFFF`）；否则建 `0x44` 字节 vtable **0xB0AB88**（`[+0x28]=2.0f`、`[+0x2C]=1.0f`、`[+0x38]=72`、`[+0x3C]/[+0x40]=1.0f`）——**双型样式对象**；配套 `0x587850` = `operator new(0x44)` + **0x587040** 构造的工厂壳；`0x586AF0`/`0x5872D0`/`0x5888F0`/`0x588950` 为各层析构（vtable 0xB0AA24 / 0xB0AA00 / 0xB0AC20+0x90 / 原始缓冲双块释放 `(end-begin)&~7` + 0x1000 头部判定）；
- **子列表框装配（0x5889F0）**：`GetWindowLongA(GWL_HINSTANCE=-6)` + **CreateWindowExA(0xA59908)(0x100, class=`ListBox`(0xADE26C), `""`(0xAD965E), style=0x80040000, 100, 100, 150, 80, parent, GWL_ID, hInst, this)`；随后 **MapWindowPoints** 把坐标折算到父窗口，`[+0x84]/[+0x88]` 存 float 原点，`[+4]` 存 HWND；`0x588A60` 由 `GetObjectW`/`CreateFontIndirectW` 派生 `LOGFONT` 后 `WM_SETFONT(0x30)` 设置，字体存 `[+0x10]`；
- **自动尺寸（0x588BC0）**：GetWindowRect → 行数上限 `[+0x48]` → 行高 **0x589AB0** → 文本 `GetTextExtentPoint32W/A` 双路 → **GetTextMetricsA** 取字符高存 `[+0x64]` → 宽度取 max(文本, 行数×字符宽) → 溢出时 `GetSystemMetrics(SM_CXVSCROLL=2)` → **AdjustWindowRectEx(0x40000)** 折算窗口矩形；`0x588EA0` 起为核心同构变体；
- **列表数据路径**：`0x5892F0` 清空并复位哨兵（`[+4]=0, [+8]=-1, [+0xC]=-1`）；`0x588F90` 元素数 `([+0x38]-[+0x34])>>3`；`0x589030` 取第 i 项文本（越界用 **0xAD965E 空串**，`0x9FAA00` 拷贝后强制 NUL）——**LB_GETTEXT 等价**；`0x58A060` 索引可见性（**LB_GETTOPINDEX=0x18E** / **LB_SETTOPINDEX=0x197**，半页滚动）；`0x588FA0` 定位选中（**WM_SETREDRAW=0xB** 暂停 → LB_GETTOPINDEX 族 → **LB_SETCURSEL=0x186** → **InvalidateRect** 重画）；`0x589010` = **LB_GETCURSEL=0x188**；`0x588710` = **WM_SETFONT=0x30** 直通；
- **离屏画布（0x589080）**：**0x5C4E20** 解析宽/高 → `operator new(0x1C)`（vtable **0xB0C42C**，缩放 `[+0xC]=1.0f`）→ **0x43CC20** 分配 `w*h*4` 像素 → 按源区间双重循环裁剪填充——**单元格背景/图标位图**；`0x588730` = **StretchBlt(0xCC0020=SRCCOPY)** 的 y 反置垂直镜像；`0x5881C0` = 双虚槽 `[+0x70]`/`[+0x6C]` 宽度 `fadd`；`0x588440` = **GetMonitorInfoA** 取 `rcWork` 工作区；
- **动态库包装（0x58AB10）**：**GetProcAddress(0xA59500)** 符号解析 + `[+4]!=0` 谓词 + 析构 **FreeLibrary(0xA594AC)**（vtable 0xB0AB78，delete 8）+ `jmp 0x58AD20` thunk；
- **辅助**：`0x585670` 谓词 `[+0x18]!=0`；`0x585A00`/`0x585A10`/`0x588350`/`0x588B90`/`0x588BA0`/`0x588BB0` setter/getter 族；`0x586C00` float4 默认样式 (p,2.0,1.0,0)；`0x586C30`/`0x586C60` 空转换桩 + **0x586C80** 字符串表重建（`\t` 计数扩容 0x1FFFFFFF 上限）；`0x588430` vtable-only 构造（0xB0AC74）。

| addr | 人工语义（批 75） |
|---|---|
| 0x585670 | 边界陈旧（chunk 含 4 函数）：0x585670 = 谓词（`[ecx+0x18] != 0`，setne）；**0x585680 = 渲染设备度量（0x56）**：虚槽 [+0x10] 建对象 → **CreateCompatibleDC(0xA59200)(0)** → **GetDeviceCaps(0xA5925C)(dc, 0x5A=LOGPIXELSY)** 存 [+0x38] → **GetDeviceCaps(dc, 0x58=LOGPIXELSX)** /255.0f([0xB15970]) 存 [+0x3C]、[+0x38]/255.0f 存 [+0x40] → **DeleteDC(0xA5913C)**；其后 0x5856E0 同体但额外写 [+0x18]=arg（ret 8）；0x585750 在度量后把 (float x, float y, 样式对象 [+0x18]) 交给虚槽 [+0xC8] 与 [+0x30]，并按字节 [esi+4] 走 [+0x88]/[+0x8C]——设备/坐标/样式装配 |
| 0x585850 | 边界陈旧（chunk 含 2 函数）：0x585850 = 单参包装（`push 0xFF; call 0x585870`，ret 4）；**0x585870 = 颜色设置（0x114）**：COLORREF 三分量按字节拆出各 `/255.0f`([0xB15978]) 与 alpha `arg/255.0f` 组成 float4；若 [+0x34] 绘制对象非空则虚槽 [+0x20](obj, &color4)；否则虚槽 [+0x20]([+0x18] 主渲染对象, &color4, 0, &slot)；返回负数且 [+0x34] 非空时虚槽 [+0x8] 销毁该对象并清零——**颜色直通（失败降级 + 资源回收）** |
| 0x585950 | **渲染状态同步（0xE0）**：从样式对象 [arg+4] 拷入 [+0x24]=[+8]、[+0x28]=[+0x14]、[+0x2C]=[+0x18]、[+0x30]=[+0x1C]；[+0x14] 先取 [+0x10]；[+4]==0 且 [+0x10] 非空时调 **0x57CE70** 归一化后写 [+0x14]；[+0x18] 渲染目标存在时按 `[+0xC] & 0xF` 分 0/1/2/3 四型（型 1 且全局 [0xBA8CF0] 为 0 时降级 1→2），全局 [0xBA8D1C] 存在则虚槽 [+0x90] 传参，最后虚槽 [+0x88](目标, 类型)——**选类型 + 提交绘制源** |
| 0x585A00 | getter（0x4）：返回 [+0x38]（绘制模式/标志） |
| 0x585A10 | setter（0x12）：`[+8] = arg1; [+0xC] = arg2`——尺寸/坐标对写入（ret 8） |
| 0x586AF0 | 标量删除析构（0x24）：vtable **0xB0AA24**，`arg & 1` 时 `operator delete(this, 8)`；其后 **0x586B20 = 12 字节标识比较/分派**：先与常量 **0xA83174** 比 3 dword（逐字节回退），相等则 `*(arg3) = arg1`、ebx=arg1；否则与 **0xB0A9CC** 再比一轮走另一分支；两路不等返回 0——**键值/标签映射** |
| 0x586C00 | 容器解引用转换（0x28）：从 `[arg1+4]` 取对象指针写 [out]，并置 `[out+4]=0x40000000(2.0f)`、`[out+8]=0x3F800000(1.0f)`、`[out+0xC]=0`，返回 0——**float4 默认样式 (p, 2.0, 1.0, 0)** |
| 0x586C30 | 边界陈旧（chunk 含 3 函数）：0x586C30 = 空转换（out 四个 dword 清零，ret 8）；0x586C60 = 另一空转换（两指针各写 0，ret 0xC）；**0x586C80 = 字符串表重建（0x88）**：虚槽 [+8] 取元素数、虚槽 [0] 取区间，逐字节统计 `\t`(9) 出现次数后按 `0x1FFFFFFF` 上限预留（0x58AD90），随后虚槽 [+4] 判空循环、虚槽 [0] 逐项重新构造——**列表文本的重建/重排** |
| 0x586C60 | 边界陈旧（chunk 含空转换 + 主体）：0x586C60 = `*(arg2)=0; *(arg3)=0; ret 0xC`；主体 **0x586C80** 见 0x586C30 条（`\t` 计数扩容 + 三虚槽重建）——本批仅新增 0x586C60 本身作为空转换桩 |
| 0x5872D0 | **渲染包装析构（0xC0）**：vtable 切 **0xB0AA00**；[+4] 虚槽 [+8] 释放后清零；[+0x38..+0x40] 区间逐元素（步长 8）虚槽 [+0x1C](elem, 0) 销毁，再按 `(end-begin)&~7` 长度 + 0x1000/0x20 头部判定 `operator delete` 整块（越界走 0x9EA02F）；[+0x20] 交 **0x430570** 析构；[+0x1C] ≥ 0x10 时释放堆缓冲 [+8]（**SSO 阈值 0xF**）；末置 [+0x18]=0、[+0x1C]=0xF |
| 0x587850 | **对象工厂（0x44）**：`operator new(0x44)`(0x66EDD3) → **0x587040** 构造（传 arg2）→ `*(arg1) = obj` 并返回 arg1；分配失败写 0（SEH 保护）——**样式/绘制对象的标准分配壳** |
| 0x5881C0 | **双段宽度求和（0x2A）**：虚槽 [+0x70](arg) 得 float 存栈，再虚槽 [+0x6C](arg) 得 float 后 `fadd`——（如 图标宽 + 文字宽）合成总宽 |
| 0x588350 | setter（0xA）：`[+0x10] = arg`（ret 4） |
| 0x588360 | **样式对象工厂（0xD0）**：入参 ecx==0 建 `0x3C` 字节、vtable **0xB0AA48**（[+0x30]=0x7FFFFFFF、[+0x34]=0xFFFF 等默认）；否则建 `0x44` 字节、vtable **0xB0AB88**（[+0x28]=2.0f、[+0x2C]=1.0f、[+0x38]=0x48=72、[+0x3C]/[+0x40]=1.0f）；公共段清零 [+4]/[+8]/[+0x10]..[+0x24]；分配失败返回 0——**两型样式对象（有无 texel 系数）** |
| 0x588430 | vtable-only 构造（0x8）：`[ecx] = 0xB0AC74; ret`；chunk 内 **0x588440 = 监视器工作区（0x2C）**：`MONITORINFO.cbSize = 0x28` → **GetMonitorInfoA(0xA59874)** → 成功则把 `rcWork`（[ebp-0x2C] 起）拷到 out——**多屏工作区查询** |
| 0x588710 | **WM_SETFONT 直通（0x18）**：`SendMessageA(0xA5992C)([ecx+4], 0x30=WM_SETFONT, 0, arg->[+4])`——子控件字体设置 |
| 0x588730 | **位图垂直翻转（0x5B）**：**CreateCompatibleDC(0xA59200)(0)** → SelectObject 选入源位图 → **StretchBlt(0xA59184)**（光栅 0xCC0020=SRCCOPY，y 源坐标 `dec/neg` 反置）→ 还原 SelectObject → **DeleteDC**——**上下镜像合成** |
| 0x5888F0 | **光标/图标包装析构（0x50）**：vtable 切 **0xB0AC20**；[+0x10] **DeleteObject(0xA59244)** 后清零；[+0x28] 交 **0x588950** 释放、[+0x18] 交 **0x5C5600**；切回 **0xB0AC74** 后 `operator delete(this, 0x90)` |
| 0x588950 | **原始缓冲释放（0x3C）**：两块 `[(+0xC)..(+0x14)]` 与 `[(0)..(+8)]` 各按 `(end-begin)&~7` 长度、0x1000 阈值与 0x20 头部判定后 `operator delete`(0x7B6DF6)，三字段清零；异常走 0x9EA02F——**对齐缓冲池的双缓冲释放** |
| 0x588B90 | setter（0xA）：`[+0x50] = arg`（ret 4）——折算系数/行高因子 |
| 0x588BA0 | setter/getter 对（0x10/0x8）：0x588BA0 `[+0x48] = arg`；**0x588BB0 = getter 返回 [+0x48]**（最大可视行数）；紧随 **0x588BC0 = 自动尺寸（0x2CF）**：**GetWindowRect** 取浮点矩形 → 行数上限 clamps 到 [+0x48] → 行高 **0x589AB0** 相乘得高；GetDC + SelectObject([+0x10] 字体) → 文本 **GetTextExtentPoint32W(0xA59264)** / **GetTextExtentPoint32A(0xA5923C)** 双路（按 [+0x44] 字节选）→ **GetTextMetricsA(0xA59254)** 取字符高存 [+0x64] → ReleaseDC；宽度取 max(文本, 行数×字符宽) → 典型字符宽 **0x5C57D0** 与常量 [0xBA90CC]/[0xAE66A0]/[0xAE6698] 合成；内容超行数时加 **GetSystemMetrics(0xA599D8)(2=SM_CXVSCROLL)** → `AdjustWindowRectEx(0xA59B50)(0x40000)` → 转回 float4 写回 out |
| 0x588BB0 | getter（0x8）：返回 [+0x48]；同 chunk 后段 **0x588BC0**（0x2CF）为列表控件自动尺寸计算（详见 0x588BA0 条）：GetWindowRect → 行高 × 行数 → 文本度量（GetTextExtentPoint32W/A）→ GetTextMetricsA → 滚动条宽 → AdjustWindowRectEx |
| 0x588F90 | 计数 getter（0x8）：`([+0x38] - [+0x34]) >> 3`——**列表元素数**（元素 8 字节）；同 chunk 后段 **0x588FA0**（0x40）= 定位选中（见下） |
| 0x588FA0 | **定位选中并滚动（0x40）**：`SendMessageA([+0x40] 子窗口, 0xB=WM_SETREDRAW, 0, 0)` 暂停重绘 → **0x58A060** 确保索引可见 → `SendMessage([+0x40], 0x186=LB_SETCURSEL, arg, 0)` 设定选中 → 通知对象 [+0x5C] 虚槽 [0] → `WM_SETREDRAW(1)` 恢复 → **InvalidateRect(0xA59944)([+0x40], 0, 1)** 强制重画——**[+0x40] 即 0x5889F0 以类 `ListBox`(0xADE26C)、样式 0x80040000 创建的子列表框** |
| 0x589010 | **读当前选中（0xB）**：`SendMessageA([+0x40], 0x188=LB_GETCURSEL, 0, 0)` 并返回——列表选择读取 |
| 0x589030 | **列表文本读取（0x44）**：索引 < 元素数则取 `[+0x34] + index*8` 首字段，否则用 **0xAD965E 空串**；**0x9FAA00** 拷贝到 out（`strncpy` 语义）并强制 `out[len-1] = 0`——**LB_GETTEXT 等价实现** |
| 0x589080 | **像素缓冲构建（0x220）**：**0x5C4E20** 解析入参得到宽/高（写 [+4]/[+8]）→ `operator new(0x1C)`（vtable **0xB0C42C**，缩放 [+0xC]=1.0f）→ **0x43CC20** 分配 `w*h*4` 像素 → 按 [ebp-0x420]/[ebp-0x41C] 源区间双重循环裁剪逐像素填充（越界跳过）——**离屏位图/画布** |
| 0x5892F0 | **列表归还清空（0x60）**：`[+0x18]` 容器取首节点，**0x5C5830** 释放全部后头尾归位（head->next=head、head->prev=head），计数写 [+4]=0、[+8]=-1、[+0xC]=-1——**清空并复位哨兵索引** |
| 0x58A060 | **索引可见性滚动（0x60）**：GetWindowRect → 行高 **0x589AB0** → `可视行数 = 高/行高` → 虚槽 [+0x28] 取总数比较 → `SendMessage([+0x40], 0x18E=LB_GETTOPINDEX)` 取顶行 → `半页 = (page-1)/2` → 若目标索引超出视口底部则 `SendMessage([+0x40], 0x197=LB_SETTOPINDEX, 索引-半页, 0)`——**滚到中间行** |
| 0x58AB10 | 边界陈旧（chunk 含 4 函数）：0x58AB10 = **模块符号解析**（`GetProcAddress(0xA59500)([+4], name)`，模块空则返回 0）；0x58AB30 = 谓词 `[+4] != 0`（`setne al`）；0x58AB40 = **模块包装析构**（vtable **0xB0AB78** + **FreeLibrary(0xA594AC)([+4])**，delete 8）；0x58AB80 = `jmp 0x58AD20` thunk——**动态库延迟加载包装器** |

> 七十五批合计 2,252 条人工语义；`documented` 3,036 → **3,073**，`derived` 降至 **531**。

### 16.75 批次 76：CellBuffer 文档缓冲 + SplitVector + UTF-8 编解码（30 条）

本批 `0x58AB90`–`0x58D930`，主题为编辑器内核的文档缓冲层（字面量证据：`SplitVector::ReAll` @0xB0AD6C、`UTF16FromUTF8` 断言串 @0xB0AC7C、UTF-8 首字节长度表 @0xAE14D0）：

- **UTF-8 编解码族**：`0x58B790` = 单码点 → UTF-8 字节（1/2/3/4 字节按 0x80/0x800/0x10000 分档，补 NUL 返回长度）；`0x58BAF0` = 首字节查表 0xAE14D0 得序列长并校验 continuation（0x80..0xBF）——**解码步进**；`0x58BC10` = 循环调用直至耗尽或非法（test 8）——**整串 UTF-8 验证器**；`0x58BA00`（+前置 0x58B830）= 由 UTF-8 源构造 UTF-16 字符串（std::string 型增长语义 0x4303D0）；
- **SplitVector 间隙访问**：`0x58C440` CharAt（pos < gapStart → `[+4]+pos`；否则 `[+4]+[+0x1C]+pos`，越界回退 SSO 区 `[+0x10]`）；`0x58C5D0` = pos-2/pos-1/pos 三次预读——UTF-8 断点上下文；`0x58D530`/`0x58D720` = 4 字节元素版读取（行偏移/行属性，含 `[+0x30]/[+0x34]` 基偏移补偿）——**行号 → 行起始偏移换算**；
- **容器生命周期**：`0x58AB90` 构造（new(0x48) + memset 三指针 {base,end,cap}）；`0x58AC50` 释放（20 字节元素归整 + 0x1000/0x20 头部判定）；`0x58AE40` = 逐元素虚槽 `[+0x1C]` 销毁 + `(end-base)&~7` 整块 delete 后 **reassign**（ret 0xC）；`0x58C180` = 文档对象（CellBuffer 型）完整构造：[+4..+0x40] 清零、[+0x50] 内嵌子容器 **0x58E800**、[+0x70]=0、byte [+0x4C]=1；`0x58C310` = 对称析构（[+0x70] 虚槽 `+0x40`(1) + 20 字节元素数组拆除 + 其余成员）；`0x58BC50/0x58BC60` = vtable 0xB0AD28 的构造/标量删除析构对；`0x58BC90` = 字节缓冲 assign/replace；
- **文档操作**：`0x58CBC0` = **文本插入主路径**（UTF-8 前导检查 + 0x58C5D0 上下文 + vtable `+0x1C`/`+0x2C` 状态 + `0x58C6D0`/0x58BC10 校验 + 0x58E130/0x58E190 扩容 + 0x9E6AB0 memcpy + `[+0x10]/[+0x14] += len`）；`0x58C4B0` = 末字符删除的撤销登记（0x58CA10）；`0x58C540` = 位置读取（边界夹取）；`0x58D500` = 双缓冲分派（arg2==1 → this+0x30 else this+0x1C → 0x58DE30）；`0x58D5B0`/`0x58D630` = 删除倒计数/两段待处理标志（0x58E220 通知 + 0x58DDB0 查询）；`0x58D6A0`/`0x58D6E0` = 宽/窄两路子缓冲统一迭代（0x58DD20 / 0x58DFA0 族，argC+arg10 与 argC+2*arg10 错位）；`0x58D790` = **三段观察者通知 + 监听器虚槽 `[+0xC]`**；`0x58D7E0` = 行缓冲按索引写入（0x58E570 扩容 + 夹取）；`0x58D860` = **行偏移链插入**（前驱行末+1）；`0x58D930` = 三段等待句柄重置（析构前清理）；`0x58D770`/`0x58D920` = `ecx+=4` 后转发 0x58DE30/0x58DFA0 的 thunk；`0x58D780` = 行数-1。

| addr | 人工语义（批 76） |
|---|---|
| 0x58AB90 | 缓冲容器构造（0x46）：三指针 {[+0]=base, [+4]=end, [+8]=cap} 清零后 `operator new(0x48)`(0x66EDD3) 分配 0x48 字节并 `memset`(0x9E7030) 清零，end=base+0x48——初始容量 72 字节的动态缓冲（ret 8）；chunk 后段 0x58ABE0 = 同容器释放前半（遍历清理） |
| 0x58AC50 | 缓冲释放（0x62）：`(end-base)` 经 0x66666667/sar3 除以 **20 字节元素**归整（lea [n+n*4]<<2 = n*20），≥0x1000 时按 [-4] 头部（0x20/0x1F 判定）`operator delete`(0x7B6DF6)，三指针清零，越界走 0x9EA02F——**20 字节元素数组的对齐释放** |
| 0x58AE40 | **销毁并重挂缓冲（0xAD）**：先对 [base..end) 每 8 字节元素调虚槽 `[vtable+0x1C](elem, 0)` 逐项销毁，再按 `(end-base)&~7` + 0x1000/0x20 头部判定整块 `operator delete`(0x7B6DF6)；随后 `[+0]=arg1; [+4]=arg1+arg2*8; [+8]=arg1+arg3*8`（ret 0xC）——**8 字节元素向量的 destroy+reassign** |
| 0x58B790 | **UTF-8 编码器（0x9E）**：codepoint <0x80 写 1 字节；<0x800 写 `0xC0|c>>6, 0x80|c&0x3F` 两字节；<0x10000 写三字节；否则四字节（`0xF0|c>>12` 组），均补 NUL 并返回字节数——**单码点 → UTF-8** |
| 0x58BA00 | **UTF-16 字符串构造（0x1D0+）**：SEH 保护下调 **0x58B830**（UTF16FromUTF8，断言串 0xB0AC7C）计算长度，[+0x10]=0、[+0x14]=7、首字清零后 **0x4303D0** 从缓冲拷入（std::string 型增长语义）——**由 UTF-8 源构造 UTF-16 字符串**；chunk 前段 0x58B830 = UTF16FromUTF8 计算实现 |
| 0x58BAF0 | **UTF-8 解码步进（0x1C0+）**：首字节 <0x80 返回 1；否则查长度表 **0xAE14D0** 得序列长，逐字节校验 continuation（+0x80..0xBF 区间）与非法前导（0xF5+、代理区），非法/截断走失败分支——**UTF-8 序列长度与合法性判定** |
| 0x58BC10 | **UTF-8 整串校验（0x35）**：循环调 **0x58BAF0**，若结果带无效位（test 8）立即返回假，否则前进 `len&7` 直至耗尽；完全耗尽返回真——**UTF-8 文本验证器** |
| 0x58BC60 | 边界陈旧（chunk 含 3 函数）：0x58BC50 = vtable-only 构造（`[ecx]=0xB0AD28; ret`）；0x58BC60 = 标量删除析构（`[esi]=0xB0AD28`，`arg&1` 时 delete(this,4)，0x7B6DF6）；0x58BC80 起 = **0x58BC90 字符串持有者赋值**：先释放旧 [+8]（0x66EE0B），[+0]=arg8、[+4]=argC，按 arg10 长度 malloc(0x66EE10)+memset(0x9E7030) 新缓冲并逐字节交换（源与目标不同时 delete 换出的），末 memcpy 0x9E6530、[+0xC]=长度、[+0x10]=arg18（ret 0x14）——**字节缓冲的 assign/replace** |
| 0x58BC90 | **字符串持有者赋值（0x90）**：释放旧 [+8] → [esi+0]/[esi+4] 接收前两参 → 按 arg10 长度新分配（0x66EE10）并清零，与源指针不同则逐个 delete 旧串（0x66EE0B）→ 0x9E6530 拷贝、[+0xC]=长度、[+0x10]=标志字节——**文本块替换** |
| 0x58C180 | **文档缓冲对象构造（0x1E0）**：SEH；首两字节接两参，[+4..+0x2C] 清零、[+0x20]=8、[+0x24..+0x40] 复位；[+0x50] 处内嵌调 **0x58E800**(esi,3) 建子容器（三字段清零 + [+0x1C]=-1）；释放临时 0x48 缓冲后 子对象置 `[+4]=2, [+0xC]=0, [+0x10]=1`；[+0x70]=0、word [+0x44]=0、[+0x48]=0、byte [+0x4C]=1——**CellBuffer 类文档对象初始化** |
| 0x58C310 | **文档缓冲析构（0x121）**：[+0x70] 对象虚槽 `[+0x40](1)` 销毁；[+0x50..+0x58] 数组逐元素（步长 0x14=**20 字节**）释放 [+8] 指针（0x66EE0B）后按 n*20 / 0x1000 / 0x20 头部判定整块 `operator delete`(0x7B6DF6) 并三指针清零；其后继续释放 [+0x24] 等其余成员——**行/样式记录数组的完整拆除** |
| 0x58C440 | **SplitVector 字节读取（0x31）**：`pos < [+0x18]`（gap 前）→ `[+4]+pos`；`pos < [+0x14]`（gap 后）→ `[+4]+[+0x1C]+pos`；否则回退 SSO 区 `[ecx+0x10]`——**带间隙的 CharAt** |
| 0x58C4B0 | **末字符删除通知（0x89）**：SEH；byte [+0x45]（撤销采集中）非零时经 [+0x70] vtable `+0x18` 取长度、slot `+0x30(pos)` 检验，成功则取长度-1 调 **0x58CA10**(len-1, 0)——**文档收尾删除的撤销登记** |
| 0x58C540 | **位置安全读取（0x92）**：arg<0 → 0；arg ≥ 经 [+0x70] vtable `+0x18` 得到的长度 → 返回 [+0x14]；否则 vtable `+0x20(arg)`——**行号/列位置换算（带边界夹取）** |
| 0x58C5D0 | **三字节连续预读（0xE6）**：分别以 pos-2/pos-1/pos 三次走 SplitVector 间隙访问取字节（每字节独立按 `[+0x18]`/`[+0x14]` 分段）——**UTF-8 断点前的字符上下文** |
| 0x58CBC0 | **文档文本插入（0x32C）**：SEH；读 SplitVector 位置 arg 的字节判 UTF-8 前导（`+0x80` 续位检查），调 **0x58C5D0** 取三字节上下文；[+0x70] vtable `+0x1C` 得插入点、`+0x2C` 得状态；byte [+0x45] 且状态非零时经 **0x58C6D0** + **0x58BC10**（UTF-8 验证器）校验替换文本；随后 **0x58E130**/0x58E190 扩容、**0x9E6AB0** memcpy 拷入，`[+0x10]/[+0x14] += len`、`[+0x18] -= len`——**带 UTF-8 完整性校验的插入主路径** |
| 0x58D500 | **目标段选择（0x24）**：`arg2==1` → `this+0x30` 否则 `this+0x1C`，转发 **0x58DE30**(arg)——**双缓冲（W/A 两路）的分派开关** |
| 0x58D530 | **行偏移读取（0x8D）**：arg2==1 选 `[+0x38]` 行数组否则 `[+0x24]`；arg 越界返回 0；SplitVector 4 字节元素三段访问取值后，若 `arg > [+0x30]/[+0x1C]` 加 `[+0x34]/[+0x20]` 基偏移——**行起始偏移（含 gap 与基线补偿）** |
| 0x58D5B0 | **删除倒计数（0x79）**：位 1 → `[+0x2C]--`（至 1 时对 `[+0x38]` 段调 0x58E220 通知）；位 2 → `[+0x18]--`（同构 [+0x24] 段）；两路归零才返回真——**挂起删除的双计数器** |
| 0x58D630 | **两段状态查询（0x4E）**：位 1 → **0x58DDB0**(this+0x28, argC)；位 2 → 0x58DDB0(this+0x14, argC)；任一为真返回真——**双段待处理标志** |
| 0x58D6A0 | **两段批量遍历（0xDC）**：`[+0x2C]>0` 时 **0x58DD20**(this+0x28, arg8, argC+arg10)；`[+0x18]>0` 时 0x58DD20(this+0x14, arg8, argC+2*arg10)——**宽/窄两路子缓冲的统一迭代** |
| 0x58D6E0 | **两段批量遍历 B（0x3E）**：同构调 **0x58DFA0**(this+0x30, arg8, argC+arg10) 与 0x58DFA0(this+0x1C, arg8, argC+2*arg10)——与 0x58D6A0 对偶的第二族迭代器 |
| 0x58D720 | **数组元素读取（0x40）**：arg 越界返回 0；`[+0xC]` 行数组 SplitVector 4 字节元素三段访问取值，`arg > [+4]` 时加 `[+8]` 基偏移——**行属性值（gap + 基线补偿）** |
| 0x58D770 | thunk（0x8）：`ecx += 4; jmp 0x58DE30`——第一段缓冲转发 |
| 0x58D780 | 计数（0x8）：`[[+0xC]+0x10] - 1`——行数组元素数减一（末行索引） |
| 0x58D790 | **观察者通知（0x41）**：对 `this+4`、`this+0x30`、`this+0x1C` 三段各调 **0x58DF40**(arg)（段存在才调），再对 `[+0x10]` 对象虚槽 `[+0xC](arg)`——**文档变更的三段广播 + 监听器回调** |
| 0x58D7E0 | **带索引写入（0x82）**：[+8] 计数非零时 **0x58E570** 扩容([+4]+1, arg+2, [+8])；`[+4]=arg+1` 夹取到行数-1 并清 [+8]；arg 合法时把 arg2 写入 `[+0xC]` SplitVector 索引 arg（三段访问）——**行缓冲的按位赋值** |
| 0x58D860 | **行级插入（0xAF）**：先 0x58E070(this+4, arg8, argC)；若 `[+0x2C]>0` 取 `[+0x38]` SplitVector 值 （arg-1 三段访问 + 基偏移）+1 再 0x58E070(this+0x30, arg, 值+1)；`[+0x18]>0` 段同构——**行偏移链（前驱行末+1）的维护** |
| 0x58D920 | thunk（0x8）：`ecx += 4; jmp 0x58DFA0`——第一段迭代转发 |
| 0x58D930 | **三段等待句柄重置（0x3B）**：对 `this+4` 段 push `[[+0xC]+0x1C]` 调 **0x58E220**；`[+0x10]` 对象虚槽 `[+4]`；`this+0x30` 段 push `[[+0x38]+0x1C]`、`this+0x1C` 段 push `[[+0x24]+0x1C]` 同调——**文档对象析构前的三段清理** |

> 七十六批合计 2,282 条人工语义；`documented` 3,073 → **3,111**，`derived` 降至 **494**。

### 16.76 批次 77：SplitVector 模板操作 + Undo 动作对象 + CaseFolder 折叠 + 样式区间存取（30 条）

本批 `0x58D9F0`–`0x58FAE0`，是批 76 文档缓冲层的直接延伸（断言字面量 `SplitVector::ReAll` @0xB0AD6C 第二次出现）：

- **SplitVector\<char\>（文本缓冲）**：`0x58DA70` 插入（0x58E130 容量 + 0x58E190 gap 移位 + memset 填充字节，`[+0x10]+=[+0x14]+=`、`[+0x18]-=`）；`0x58D9F0` 删除（全删收拢 gap 0x42EBF0/0x42B1A0，部分删移位搬移）；`0x58DB00` RoomFor（负参触发断言，0x42B1A0 重分配 + 0x43CC20 重建）；`0x58E7C0` 字节写入（gap 前后两段）；
- **SplitVector\<int\>（行偏移/行属性）**：`0x58E3F0` 删除、`0x58E5D0` RoomFor（0x42B2C0 重分配 + 0x58EA30 重建）、`0x58E4F0` GapTo（0x9E6AB0 搬移 ×4 字节元素）、`0x58E9F0` 元素写入——与 char 版完全同构的 4 字节元素族；
- **Undo Action 对象族**：`0x58DBC0` 单段析构（vtable **0xB0AD20**，20 字节，子 SplitVector 0x58E220 收尾 + 0x20 块释放）；`0x58DC40` 复合析构（主 vtable **0xB0ACD8**，`+8/+0x1C/+0x30` 三段各拆）；`0x58E660` 工厂构造（new(0x3C) + 三段 0xB0AD20 子动作）；`0x58EE60`/`0x58EF00` = **0x29C 字节视图对象**（vtable **0xB0ADE8**）的删除析构壳与主体拆除（[+0x298]/[+0x284] 虚槽、[+0x280] delete、[+0x244]/[+0x238] 字符串析构 0x42B100、[+0x10] 归还 0x4C70E0）；`0x58F0D0` = 指针替换并销毁旧对象（SetPointer）；
- **CaseFolder 大小写折叠**：`0x58F220` 构造（vtable **0xB0AE0C**，256 字节表 memset 后恒等填充）；`0x58F290` 逐字节折叠循环（`out[i]=table[in[i]]`）；`0x58F340` 单字节折叠 + `[+0x104]` 子折叠器虚表转发；`0x58F1F0`/`0x58F250`/`0x58F310` 删除析构（vtable **0xB0AE18**，delete 4 / 0x104 / 0x108），0x58F2D0 起为 DBCS 折叠器构造；
- **样式区间表**：`0x58F3B0` 区间对排序归一（(a1,b1)<(a2,b2) setl 定字段序）；`0x58F7F0` 谓词 `[+0x30]∈{2,4}`；`0x58F810/0x58F820/0x58F830` 区间值访问器（`[base+[+0x28]*8]` 左值 / `+8` 右值 / `+0x18` 基址）；`0x58FA50` 当前区间值双态读取；`0x58FA30/0x58FA40` 索引 get/set；`0x58FAD0/0x58FAE0` 标志位 get/set，`0x58FAF0` 有序性检查、`0x58FB20` 区间查找；`0x58E380` 索引复位（0x58E570 扩容 + 边界夹取）；`0x58E3C0` 20 字节元素遍历释放；`0x58EB70` getter `byte [+0x11]`。

| addr | 人工语义（批 77） |
|---|---|
| 0x58D9F0 | **SplitVector<char> 删除（0x7C）**：`(pos,len)` 越界即忽略；pos=len=0 时 `[+4]=[+0]` 收拢 gap（间隙相等调 0x42EBF0，否则 0x42B1A0 传差值）；部分删除先 **0x58E190**（gap 移位）再 0x9E7030 搬移，`[+0x10]` 不变、`[+0x14] -= len`、`[+0x18] += len`——**带间隙的元素区间删除** |
| 0x58DA70 | **SplitVector<char> 插入（0x57）**：先 **0x58E130**（容量确保）与 **0x58E190**（gap 移到 pos），随后 `memset` 0x9E7030 以字节 arg3 填充 `[+0]+[+0x14]` 起的 len 字节，`[+0x10] += len; [+0x14] += len; [+0x18] -= len`——**插入（arg3 为填充字节）** |
| 0x58DB00 | **SplitVector<char> 容量扩张（0x71）**：arg<0 触发断言（字面量 `SplitVector::ReAll` 0xB0AD6C，0x41D4F0/0x9E718A 抛出）；先 **0x58E190** 收拢 gap，`[+0x18] += gapLen`，`arg > cap` 时 0x42B1A0 重分配，再 **0x43CC20** 重建——**RoomFor（char 版）** |
| 0x58DBC0 | **撤销动作析构（0x7E）**：vtable 切 **0xB0AD20**；对 `[+8]` 子 SplitVector 调 **0x58E220**(其 `[+8]+0x1C` 长度) 收尾；`[+0x10]` 非空时 0x42B260 析构后 `operator delete(0x20)`(0x7B6DF6)；`arg & 1` → `delete(this, 0x14)`——**单段 Undo Action（20 字节）** |
| 0x58DC40 | **三段撤销动作析构（0xD1）**：主 vtable **0xB0ACD8**；对 `+8`、`+0x1C`、`+0x30` 三段各自切 vtable **0xB0AD20**、调 0x58E220 收尾、释放 `[+0x38]/[+0x24]` 的 0x20 块（0x42B260 + delete）；末段按 arg 标志 `delete(this,0x3C)`——**复合 Action（0x3C 字节三段缓冲）** |
| 0x58E380 | **索引复位（0x3C）**：`[+4]` 计数非零先 **0x58E570**(`[+8]`, arg+1, `[+4]`+1) 扩容，`[+0]=arg` 后夹取到行数-1 并清 `[+4]=0`——**当前行指针复位（带边界夹取）** |
| 0x58E3C0 | **元素遍历释放（0x2B）**：`[arg1..arg2)` 每步 0x14（20 字节）逐项把 `[+8]` 指针交 `delete`(0x66EE0B)——**20 字节记录数组的逐项清理** |
| 0x58E3F0 | **SplitVector<int> 删除（0x7F）**：与 0x58D9F0 同构（pos=len=0 → gap 收拢 0x42EBF0/0x42B1A0；部分删除 → 0x58E190 移位后字段调整 `[+0x14]-=len/[+0x18]+=len`）——**int 元素版区间删除（ret 8）** |
| 0x58E4F0 | **SplitVector<int> gap 移动（0x72）**：`[+0x14]` 改为 arg 前用 0x9E6AB0 搬移元素（×4 字节，缩小侧/扩大侧两分支：源 `[base+gap+i]` → 目标 `[base+newgap+i]`）——**GapTo（间隙重定位）** |
| 0x58E5D0 | **SplitVector<int> 容量扩张（0x7C）**：arg<0 触发 `SplitVector::ReAll` 断言；越界先 **0x58E4F0**（gap 移位），`[+0x18] += gapLen`，超容时 0x42B2C0 重分配，再 **0x58EA30** 重建——**RoomFor（int 版，4 字节元素）** |
| 0x58E660 | **复合 Action 工厂构造（0x142+）**：`operator new(0x3C)`(0x66EDD3) → vtable **0xB0ACD8** → 内部按 `+8/+0x10(0x14 步)/+0x1C/+0x28` 逐段建 **0xB0AD20** 子动作（各 0x58E220(0x100)/(4) 容量初始化）——**三段撤销缓冲的分配与初始化** |
| 0x58E7C0 | **SplitVector<char> 字节写入（0x32）**：`pos < [+0x14]`（gap 前）→ `[base+pos] = *arg2`；`pos < [+0x10]`（gap 后）→ `[[+0x18]+base+pos] = *arg2`——**SetValueAt（char，两段访问）** |
| 0x58E9F0 | **SplitVector<int> 元素写入（0x35）**：`pos < [+0x14]` → `[base+pos*4] = *arg2`；`pos < [+0x10]` → `[[+0x18]+pos]`（×4）——**SetValueAt（int，两段访问）** |
| 0x58EB70 | getter（0x4）：返回 `byte [+0x11]`（只读/干净标志）；chunk 后段 0x58EB80 起 = **0x29C 字节视图对象构造**（vtable **0xB0ADE8**，`[+0x10]` 交 **0x436260** 分配，`[+0x14..+0x218]` 区间表初始化）——**边界陈旧** |
| 0x58EE60 | **删除析构壳（0x27）**：先调 **0x58EF00** 主体拆除，`arg & 1` 时 `delete(this, 0x29C)`(0x7B6DF6)——**编辑视图/文档对象（0x29C 字节）的标量删除析构** |
| 0x58EF00 | **主体析构（0xE7）**：vtable **0xB0ADE8**；`[+0x298]` 虚槽 `[0]` 销毁；`[+0x284]` 虚槽 `[+0](1)` 销毁；`[+0x280]` 交 delete(0x66EE0B)；`[+0x244]`/`[+0x238]` 各调 **0x42B100**（字符串析构）；`[+0x10]` 交 **0x4C70E0** 归还——**0x29C 对象的完整成员拆除** |
| 0x58F0D0 | **指针替换并释放（0x5B）**：SEH；`this != arg` 时交换两者 `[+0]` 槽位（旧值非空则虚槽 `[+0](1)` 销毁）——**SetPointer 语义（替换 + 旧对象释放）** |
| 0x58F1F0 | 删除析构（0x22）：vtable **0xB0AE18**，`arg & 1` 时 `delete(this, 4)`——单字段小对象 |
| 0x58F220 | **CaseFolder 构造（0x2F）**：vtable **0xB0AE0C**；`[+4..+0x104]` 256 字节映射表 memset 0 后`for i in 0..0x100: table[i] = i` 恒等填充——**ASCII 大小写折叠表初始化** |
| 0x58F250 | 删除析构（0x25）：vtable **0xB0AE18**，`arg & 1` 时 `delete(this, 0x104)`；chunk 内 0x58F280 = vtable-only 构造（`[ecx]=0xB0AE18; ret`）——**CaseFolder 对的构造/析构** |
| 0x58F290 | **逐字节折叠（0x3D）**：`len1==0 或 len2>len1` → 0；否则循环 `out[i] = table[+4][in[i]]`——**CaseFolder::Fold 主循环（恒等/映射表）** |
| 0x58F310 | 删除析构（0x25）：vtable **0xB0AE18**，`delete(this, 0x108)`；chunk 内 0x58F2D0 起 = **DBCS 折叠器构造**（`ebx=0xFFFFFFBB-ecx` 平台差表 + 循环填表）——边界陈旧 |
| 0x58F340 | **单字节折叠 + 转发（0x35）**：`len==1 且 in 非空` → `*out = table[+4][*in]` 返回 1；否则 `[+0x104]` 子折叠器虚表 `[vtable+0]` 转发——**CaseFolder 单/多字节分派** |
| 0x58F380 | getter（0x4）：返回 `[+4]`（代码页/字符集值）；chunk 内 0x58F390 = setter（非负写入 [+4]）、**0x58F3B0 = 区间对排序归一**：比较 `(a1,b1) < (a2,b2)`（setl）决定四字段正序/交换写入——**选区区间规范化** |
| 0x58F7F0 | 谓词（0x13）：`[+0x30] ∈ {2,4}`——双向/双向环绕模式判定；chunk 内 0x58F810 = `[base+[+0x28]*8]` 取左值、0x58F820 = `+8` 右值、0x58F830 = `lea [ecx+0x18]`——**样式区间值访问器族** |
| 0x58F830 | 基址（0x4）：`lea eax, [ecx+0x18]`——区间数组首地址；chunk 后段 0x58F840 起 = **查找覆盖位置**：空表写 -1/0/-1/0 默认后线性扫描——**边界陈旧** |
| 0x58FA30 | getter（0x4）：返回 `[+0x28]`（当前区间索引）；0x58FA40 = setter `[+0x28]=arg` |
| 0x58FA50 | **当前区间值读取（0x6D）**：`[+0x30] ∈ {2,4}` 时从 `[+0x18]/[+0x20]` 对按大小取；否则 `[[+0]+[+0x28]*0x10+8]` 与 `[+0xC]` 比较 setl 取字段——**当前样式/字体值（双态读取）** |
| 0x58FAD0 | getter（0x4）：返回 `byte [+0x2C]`（区间表有效/脏标志）；同 chunk 后段 0x58FAF0 起为区间表有序性检查（每 0x10 字节项 `[8]<[0]` 或 `[0xC]<[4]` → 假）与 0x58FB20 区间查找（默认写 -1/0 后线性/二分） |
| 0x58FAE0 | setter（0xA）：`byte [+0x2C] = arg`（区间表有效/脏标志写入）；chunk 内 0x58FAF0 = **有序性谓词**（遍历 `[+0]..[+4]` 每 0x10 字节项，`[+8]<[+0]` 或 `[+0xC]<[+4]` 即返回假），0x58FB20 起 = **区间查找**（先写默认 `-1/0`，再逐项比较起点）——**样式区间表的标志、校验与定位** |

> 七十七批合计 2,312 条人工语义；`documented` 3,111 → **3,146**，`derived` 降至 **463**。

### 16.77 批次 78：DBCS/UTF-8 转换表 + 容器 Reserve 族 + 宽字符正则 traits + 编辑缓冲访问器（30 条）

本批 `0x590050`–`0x5926F0`，跨 UTF-8 映射表装载、**宽字符正则 traits 对象**（vtable 0xAC897C 实测）与 Scintilla 编辑缓冲访问器，首次出现 `regex failure` 断言字面量（0xB0BE38 已直读）。

- **节点/区段合并族**：`0x590050` 16 字节节点区段合并（末哨兵 -1/0/-1/0，四字段全等 memmove 吞并、`[+0x28]` 递减）；`0x5900E0` 数组版入口（/16 求元素数）；`0x590230` 析构 thunk（`jmp 0x42B100`）；`0x5905B8` Reserve 收尾（后接 0x412660 抛 bad_alloc / 0x9EA02F invalid_parameter 失败分支）；
- **UTF-8 映射表**：`0x590770` UTF-8 序列→码点（长度表 0xAE14D0，前 128 项恒 0x01，1/2/3/4 字节分档 &0x1F/&0xF/&0x7 + 6 位移位）；`0x590BB0/0x590BE0` 12 字节记录容器删除析构（×0x92492493 /12 魔数）；`0x590CC0` 全局槽批量登记（0xB8F294/0xB8F2E4 两组、0xC 步长登记构造器 0x5912F0）；`0x591220` 指针接管（7×/6 魔数、cookie 对齐 new/delete）、`0x5912B0` 7 字节元素后向搬移、`0x5912F0` 7 字节记录构造；
- **宽字符正则 traits（vtable 0xAC897C，基类 0xAC0908）**：`0x591F70` 字符类型掩码测试（0x9E4C9E = GetStringTypeW 单字符版，IAT 0xA59384 已核实）；`0x591F90` 区间类型填充（GetStringTypeW 批量版）；`0x591FB0/0x591FF0` 宽字符 find_if / find_if_not（逐字符虚调 `[vptr+0x10]`）；`0x592030/0x5920A0` 带 locale 的 tolower/toupper thunk（0x9E4CDD 'A'-'Z'+0x20 / 0x9E4E01 'a'-'z'-0x20，ctype facet 0x9E5869）；`0x5922E0` 两段析构（0x44 字节，释放 `[+0xC]/[+0x14]`）；`0x592330` QPC 纳秒计时（QueryPerformanceCounter/QueryPerformanceFrequency IAT 0xA59648/0xA59654 + __alldiv/__allmul ×1e9）；
- **正则节点析构族（基类 vtable 0xB0BEA4）**：`0x5923F0` 基类 deleting 析构（4 字节）；`0x592420`（vtable 0xB0BE68，0x28 字节）；`0x5924B0`（0xB0BE7C）/`0x5924F0`（0xB0BE90，0x24 字节，字符串析构 0x42B260）；`0x592530`（0xB0BFC8）；`0x5925D0`（0xB0BF1C）；`0x592640` 恒返回 2 的虚方法（基类槽 [0x10]）；chunk 内 `0x592600` = **"regex failure" 异常构造**（局部 {ptr=0xB0BE38, flag=1}，std::exception 系 vtable 0xAC08E4→0xB0BF58）；`0x5923C0` isspace（附 0x5923A0 isdigit / 0x5923B0 isascii / 0x5923E0 基类构造）；
- **编辑缓冲访问器**：`0x592650` C 字符串快照（0x58E130 容量 + 0x58E190 移位后写 NUL，返回 `[+0x10]`）；chunk 内 `0x592680` 间隙向量字节读取（body `[+0x14]`、gap `[+0x2C]`、越界返回 `[+0x20]`）；`0x5926C0` 带边界检查的文本插入壳（len>0、pos>=0、pos+len<=`[+0x20]` 才调 0x58D980）；`0x5926F0` 条件启用（`[+0xC]`）的间隙缓冲字节读取（越界返回 `[+0x3C]` 填充字节）。

| addr | 人工语义（批 78） |
|---|---|
| 0x590050 | **16 字节节点区段合并**：末节点哨兵初始化 -1/0/-1/0（0x5900C9 `[+0x18]=0`、`[+0x1C]=0`），逐项四字段全等则 memmove 吞并相邻项、`[+0x28]` 项数递减；子调用 0x583300 伪造节点比较。chunk 内 0x590210 = `[+0x28] % 项数` 回绕取模 |
| 0x5900E0 | **16 字节元素数组归并入口**：`[edi+4]-[edi]` 差值 sar 4 即 /16 求元素数后进入循环—0x10 字节节点表合并的数组版 |
| 0x590230 | 单指令 thunk：`jmp 0x42B100`（字符串析构转发壳） |
| 0x5905B8 | 前一 Reserve（0x590470 同构，容量倍增 xmm0 搬移）的收尾 `ret 8`；后接失败分支 0x5905BB=0x412660（抛 bad_alloc）、0x5905C0=0x9EA02F（invalid_parameter） |
| 0x590770 | **UTF-8 序列→码点**：首字节查长度表 0xAE14D0（实测前 128 项恒 0x01），1/2/3/4 字节分档掩码 `&0x1F/&0xF/&0x7` + 6 位移位累加后续字节（实测 4 字节路径 `&0x3F`×3 级） |
| 0x590BB0 | 删除析构壳：调 0x590BE0 主体后 `delete(this,0x28)`（0x7B6DF6） |
| 0x590BE0 | **主体析构**：`[+0]/[+4]` 指针差 ×0x92492493 魔数（/12）即 12 字节元素计数，逐项释放 |
| 0x590CC0 | **批量登记**：SEH（cookie 0xB85E44）；先 0x58B790 两处序列构造（edx/edi 两参数），再按 esi 分支向全局槽 0xB8F294/0xB8F2E4 以 0xC 步长登记构造器 0x5912F0，计数 [0xB8F298]/[0xB8F2E8] += 0xC |
| 0x591220 | **指针接管与释放**：7 组 ×0x2AAAAAAB（/6，12 字节元素）算术，≥0x1000 走 cookie 对齐new(0x66EDD3)/delete(0x7B6DF6)，`[+0]/[+4]/[+8]` 三指针改写 |
| 0x5912B0 | 7 字节元素后向搬移循环（覆盖式移动） |
| 0x5912F0 | **7 字节记录构造**：SEH，0x9E6530（memcpy 系）复制字符串 + dword/word/byte 分字段写目标 |
| 0x591F70 | **字符类型掩码测试**：0x9E4C9E = GetStringTypeW(1,&ch,1,&flags) 单字符版（IAT 0xA59384 已核实），返回 `(arg_mask & flags)!=0`；locale 对象位于 this+8 |
| 0x591F90 | **区间类型填充**：0x9E4CBE = GetStringTypeW(1,beg,(end-beg)/2,outFlags)，为宽字符区间写 flags 数组 |
| 0x591FB0 | **宽字符 find_if**：遍历 [beg,end) word 步进，每字符虚调 `[vptr+0x10]`（=0x591F70 掩码测试），真即停（0x591FD4 `jne`），返回停止位置，ret 0xC |
| 0x591FF0 | **宽字符 find_if_not**：与 0x591FB0 同构但假即停（0x592014 `je`），返回首个不匹配位置 |
| 0x592030 | thunk：0x9E4CDD(ch, this+8) = **带 locale 的单字符转小写**（ASCII 快路径 'A'-'Z' +0x20，否则经 0x9E5869 ctype facet） |
| 0x5920A0 | thunk：0x9E4E01(ch, this+8) = **带 locale 的单字符转大写**（'a'-'z' -0x20，否则 ctype facet）。chunk 内 0x5920C0 = 宽字符区间折叠循环（每字符经 0x9E4E01 映射写回 `mov [esi],ax`，返回区间末端） |
| 0x5922E0 | **两段析构（0x44 字节）**：vtable **0xAC897C** → 释放 `[+0xC]/[+0x14]`（0x9F6CD7）→ 基类 vtable**0xAC0908**；`arg&1` 时 `delete(this,0x44)`。vtable 0xAC897C 槽位实测：[0]=本函数、[0xC]=0x591F90、[0x10]=0x591F70、[0x14]=0x591FB0、[0x18]=0x591FF0—**带 locale 的宽字符正则 traits 对象** |
| 0x592330 | **高精度计时（纳秒）**：QueryPerformanceCounter（0x9E4C70→IAT 0xA59648）与 QueryPerformanceFrequency（0x9E4C87→IAT 0xA59654）两 64 位读数，经 __alldiv(0xA15D70) 相除、__allmul(0x7B7D00) ×0x3B9ACA00(1e9)，输出 64 位时间戳到 `[eax]/[eax+4]`（0x7B7B90 亦为 allmul，均已反汇编核实） |
| 0x5923C0 | **isspace**：ch==0x20 或 0x09<=ch<=0x0D。chunk 内 0x5923A0 = isdigit（`lea eax,[ecx-0x30]; cmp eax,9; setbe`）、0x5923B0 = isascii（<=0x7F）、0x5923E0 = 基类构造 `[ecx]=0xB0BEA4` |
| 0x5923F0 | **基类 deleting 析构（4 字节对象）**：vtable→0xB0BEA4，`arg&1` 时 `delete(this,4)` |
| 0x592420 | **deleting 析构（0x28 字节，vtable 0xB0BE68→0xB0BEA4）**：SEH；0x5CC4E0(this+4,0,`[+0x14]`)、`[+0x10]` 经 0x599FA0 释放、0x599F30(this+4) |
| 0x5924B0 | **deleting 析构（0x24 字节，vtable 0xB0BE7C→0xB0BEA4）**：0x42B260(this+4)（字符串析构）。vtable 0xB0BE7C 槽位实测 [0]=本函数、[0x10]=0xB39E48(RTTI) |
| 0x5924F0 | **同构 deleting 析构（vtable 0xB0BE90→0xB0BEA4）**：0x42B260(this+4)，0x24 字节。vtable 0xB0BE90 槽位实测 [0]=本函数、[0x18]=0xB3A00C(RTTI) |
| 0x592530 | **deleting 析构（0x24 字节，vtable 0xB0BFC8→0xB0BEA4）**：SEH；0x5CC430(this+4,0,`[+0x14]`)、`[+0x10]` 经 0x66EE0B delete、0x599EB0(this+4)。chunk 内 0x5925C0/0x5925D0 前的 0x5925C0 = 构造`[ecx]=0xB0BF1C`；0x592600 = **"regex failure" 异常构造**：局部 std::exception 头 {ptr=0xB0BE38, flag=1}（字面量已直读 `regex failure`），`[esi+4]` 清 8 字节，vtable 0xAC08E4（std::exception 系，槽位实测0x41D170/0x41D4E0 交替），0x9E5F30 拷贝消息后换 0xB0BF58 |
| 0x5925D0 | **vtable 0xB0BF1C 的 deleting 析构（4 字节）**：`arg&1` 时 `delete(this,4)` |
| 0x592640 | **恒返回 2 的虚方法**：`mov eax,2; ret 4`（基类 vtable 0xB0BEA4 槽 [0x10] 实测）—类别/优先级码 |
| 0x592650 | **C 字符串快照**：0x58E130(1)（容量确保）+ 0x58E190(`[+0x20]`)（gap 移位）后`[[+0x10]+[+0x20]]=0` 写终止符，返回 `[+0x10]`。chunk 内 0x592680 = **间隙向量字节读取**：`idx<[+0x28]` → `[[+0x14]+idx]`；`idx<[+0x24]` → `[[+0x2C]+idx+[+0x14]]`；越界返回 `[+0x20]` |
| 0x5926C0 | **带边界检查的文本插入壳**：len=`[ebp+0x14]`>0、pos=`[ebp+0x10]`>=0 且 pos+len<=[+0x20] 才调0x58D980(this+0x10,…)（CellBuffer::InsertString 语义），ret 0x10 |
| 0x5926F0 | **条件启用的间隙缓冲字节读取**：`[+0xC]`==0 直接返回 0；idx<`[+0x44]` → `[[+0x30]+idx]`；idx<`[+0x40]` → `[[+0x48]+idx+[+0x30]]`（gap `[+0x48]`）；越界返回 `[+0x3C]` 填充字节，ret 8 |

> 七十八批合计 2,342 条人工语义；`documented` 3,146 → **3,194**，`derived` 降至 **429**。

### 16.78 批次 79：Document 语义核心——字符定位/码页/样式定位（30 条）

本批 `0x592740`–`0x5963F0`，进入 **Scintilla Document 对象**语义区：字符级定位（GetCharAt/MovePositionOutsideChar/CharacterLengthAt）、码页切换（SetCodePage）、12 位样式/标志定位，以及缩进串生成与行尾转换。关键结构体偏移（Document）：码页 `[+0x1F4]`（初值 0xFDE9=65001 UTF-8）、行尾模式 `[+0x1F8]`、tab 宽度 `[+0x1FC]`、样式表 `[+0x1D0]`（12 位值 + 0x1000/0x2000 标志位）、通知列表 `[+0x1C4..+0x1C8]`、编辑器缓存 `[+0x80]`。

- **访问器与转发**：`0x592740` 取 `[arg+0x20]`；`0x5928C0` 转发子对象虚槽 [0x2C]；`0x593B00` CharAt 包装（0x58C540）；`0x593D00/0x593D50` 分别转发 `[+0x7C]`/`[+0x80]` 虚槽 [0x1C]；`0x593DA0/0x593DC0` 双虚调 >= / == 比较（槽 [0x14]+[0x54]）；`0x5957C0` 编辑转发壳（`arg-4` 虚槽 [8] 取长度、`arg-8` 调 0x595480 插入系）；`0x595860` this-8 偏移修正 thunk；
- **构造/析构**：`0x592760` 24 字节定位记录构造（6 参数 + 4 清零字段，0x28 字节整体拷贝给通知系）；`0x592DA0` 0x230 字节对象 deleting 析构（析构体 0x592DD0：遍历通知列表虚槽 [0x10]、释放 `[+0x228]/[+0x1EC]/[+0x1E8]/[+0x190]`、vector 析构 0x7B6E04、释放 `[+0x1C4]` 数组与 `[+0x1AC]` 字符串、CellBuffer 析构 0x58C310、末态 vtable 0xB0BEA4）；`0x592FE0` 引用计数递减（归零虚调 deleting 析构）；`0x593010` 遍历 `[+0x1D0..+0x1E4]` 槽 [4] 释放；
- **码页 SetCodePage `0x5930C0`**：0xFDE9（UTF-8）时经 `[+0x1EC]` 虚槽 [4] 接口指针与 `[+0x1F8]` 相与，值变则重建行缓存（0x58C8C0/0x58C4B0）并同步 `[+0x55]/[+0x194]`；
- **字符定位族**：`0x594530` IsCrLfAt；`0x594590` CharacterLengthAt（CRLF=2，UTF-8 查 0xAE14D0 长度表，DBCS 经 0x5950A0 首字节判定）；`0x5948F0` 按字符偏移定位（正/反向，无效 UTF-8 序列经 0x58BAF0 校验 `&7` 修复，反向续字节回退 0x594630）；`0x594E10` 多步移动外壳（方向 sign）；`0x594F30` CharacterAt 解码（无效序列 +0xDC80 映射 U+FFFD 区，0x590770 解码有效序列，DBCS `(lead<<8)|next`）；
- **首字节/样式**：`0x5950A0` DBCS 首字节判定（949/950: [0x81,0xFC]；932: [0x81,0x9F]∪[0xE0,0xFC]；1361 GBK: [0x84,0xD3]∪[0xD8,0xDE]∪[0xE0,0xF9]）；`0x595070` 取码页、`0x595080` 判定包装（this-4 偏移）；`0x594100` 样式表 12 位值（越界返回 0x400）；`0x5942A0` 同值块起点回溯（0x2000 延续标志 + `&0xFFF` 比较）；
- **编辑器状态与缩进**：`0x5951E0` 编辑器状态同步（`[+0x54]` 门控，遍历通知列表槽 [4]）；`0x595F30` 缩进串生成（tab 0x09 循环 + 空格 0x20 补齐，0x4117A0 追加）；`0x5961D0` SkipWhitespace（0x20/0x09）；`0x596240` 显示列数计算（0x5961D0 后逐字符 0x5948F0 前进，tab 用 `[+0x1FC]` 宽度 idiv 对齐）；
- **行尾转换（更正）**：ConvertLineEnds 主体实为 `0x5965C0`（详见 §16.79）；`0x5963F0` 实为**按显示列推进定位**：0x09 经 `[+0x1FC]` tab 宽度 idiv 对齐、0x0D/0x0A 终止、其余 0x5948F0 前进 1 列，列数达到目标即返回位置

| addr | 人工语义（批 79） |
|---|---|
| 0x592740 | **字段访问器**：`eax = [[ebp+8]+0x20]; ret 4`（取首参对象 `[+0x20]`，文档长度/终点缓存） |
| 0x592760 | **24 字节定位记录构造**：6 个参数依次写入 `[0]..[0x14]`，`[+0x18]/[+0x1C]/[+0x20]/[+0x24]` 清零，返回 this，`ret 0x18`；被 0x5951E0/0x595240 用于构造编辑通知/定位记录（0x28 字节整体拷贝） |
| 0x5927B0 | vtable 0xB0BF2C 的 deleting 析构（4 字节）：`arg&1` 时 `delete(this,4)`（0x7B6DF6） |
| 0x5928C0 | **子对象转发**：`ecx=[ecx+8]`，为空返回 0，否则 `[[ecx]+0x2C](ecx)`（转发到子对象虚槽 [0x2C]） |
| 0x592DA0 | **0x230 字节对象 deleting 析构**：先调 0x592DD0（完整析构体），`arg&1` 时 `delete(this,0x230)` |
| 0x592FE0 | **引用计数递减**：`add dword [arg+4],-1`；归零则 `[arg-8]` 虚槽 [0] 带 1 调 deleting 析构；返回新计数（`[arg-8]` 为对象基址偏移修正） |
| 0x593010 | **注册项释放**：遍历 `[+0x1D0]..[+0x1E4]`（5 个 4 字节指针槽，vector 实测 0x41D670/0x41D1E0），非空项虚槽 [4] 调用 |
| 0x5930C0 | **SetCodePage(cp)**：与 `[+0x1F4]` 相同返回 0；写入新码页、释放 `[+0x190]` 对象；cp==0xFDE9（65001 UTF-8）时取 `[+0x1EC]` 虚槽 [4] 接口指针并与 `[+0x1F8]` 相与，有效值与 `[+0x58]` 不同则经 `[[+0x80]+0x2C]` 取长度写 `[+0x58]`，再 0x58C8C0（重建行缓存）/0x58C4B0；同步 `[+0x55]=(cp==0xFDE9)`、`[+0x194]` 清零，返回 1 |
| 0x593B00 | **CharAt 包装**：`[arg+0xC]` 上 0x58C540（CellBuffer 取字节），`ret 8` |
| 0x593D00 | **转发到 `[+0x7C]`** 的虚槽 [0x1C]（SEH 包裹，unwind 标记 -1），`ret 8` |
| 0x593D50 | **转发到 `[+0x80]`** 的虚槽 [0x1C]（SEH 包裹，unwind 标记 -1），`ret 4` |
| 0x593DA0 | **双虚调 >= 比较**：`[ecx+4]` 虚表先 `[0x14](ptr)` 取当前值，再 `[0x54](ptr,arg)` 与 arg 比较（≥ 语义） |
| 0x593DC0 | **双虚调相等比较**：同上两次虚调后 `cmp eax,[arg]; sete al`（== 语义，与 0x593DA0 成对） |
| 0x594100 | **样式/标志位取 12 位值**：`[+0x1D0]` 表；边界 `[+0x14]`（容量）与 `[+0x18]`（首段）判定，`[+0x4]+idx*4` 取值（gap 段加 `[+0x1C]` 偏移）；无效或越界返回 0x400 |
| 0x5942A0 | **同值块起点回溯**：以 `[ecx+4]` 虚槽 [0x1C] 取 12 位值（`&0xFFF`）为基准，向前扫描：`0x2000`（延续标志）且 `&0xFFF` 小于基准才继续（0x5942DD `jb`）；终止后若仍为 `0x2000` 且值更小返回该索引，否则 -1 |
| 0x594530 | **CRLF 判定 IsCrLfAt(pos)**：pos≥0 且 pos<`len-1`（`[[+4]+8]-1`）且 `byte[pos]==0x0D`，再 0x58C440 取 `pos+1` 得 0x0A → 真 |
| 0x594590 | **CharacterLengthAt(pos)**：`0x594530` 命中返回 2；码页 0xFDE9 时长度表 0xAE14D0[b] 为 n，若 `pos+n` 超长度则返回 `len-pos`；码页非 0 时 `0x5950A0`（首字节判定）为真返回 2（1+1）；其余返回 1 |
| 0x5948F0 | **按字符偏移定位（含无效序列修复）**：入参 `(start, offset)`；`offset>0` 走正向（`&0x80000000` 符号判定）、否则反向。正向：取字节→0x58C440；`>=0x80` 时按 0xAE14D0 长度表逐字节拼出序列，0x58BAF0 校验（无效标志位 8 → 前进 1；否则 `&7` 前进）。反向：`byte+0x80<=0x3F` 为续字节，经 0x594630 回退到序列起点。偏移量按方向递减至 0 后返回位置（`[+0x24]` 为 gap 位置、`[+0x10]` 为 body 基址） |
| 0x594E10 | **多次定位外壳 MovePositionRelative**：`[+0x1F0]`（编码）非 0 时循环调 0x5948F0（方向 = sign(arg3)），每次推进后比较返回位置；编码为 0 时直接 `pos+delta`，越界（负或 > 长度）返回 -1；`ret 0xC`（this, pos, delta） |
| 0x594F30 | **CharacterAt(pos,&len) 解码**：取字节 `[+0x10]`（body）/`[+0x1C]`（gap）/`[+0x28]`（gap 长度）三路寻址；编码 0xFDE9 且 `>=0x80`：长度表 0xAE14D0 拼序列，0x58BAF0 校验，无效（标志 8）则`esi+=0xDC80`（U+FFFD 区偏移）且宽度 1，有效则 `&7` 定宽并 0x590770 解码；码页非 0 时0x5950A0 判定双字节，`esi<<8 | next`；`*pWidth=ebx`，`ret 0xC` |
| 0x595070 | **取码页**：`eax=[[ebp+8]+0x1F0]; ret 4` |
| 0x595080 | **首字节判定包装**：`ecx=arg-4`（基址修正）后调 0x5950A0，`ret 8` |
| 0x5950A0 | **DBCS 首字节判定**：码页 949(0x3B5)/950(0x3B6)：`b+0x7F<=0x7D` 即 [0x81,0xFC]；932(0x3A4)：[0x81,0x9F] 或 [0xE0,0xFC]；1361(0x551,GBK)：[0x84,0xD3] ∪ [0xD8,0xDE] ∪ [0xE0,0xF9]；其余返回 0 |
| 0x5951E0 | **编辑器状态同步（前置检查）**：`[+0x54]`（lexer/行号生效标志）为真且 `[+0x1A4]==0` 时置 1，遍历 `[+0x1C4]..[+0x1C8]`（8 字节元素）虚槽 [4]（this,[esi+4]），最后 `[+0x1A4]--` 复原 |
| 0x5957C0 | **编辑操作转发壳**：`this=[arg-4]`，取其虚槽 [8] 得文档长度，再以 `this=[arg-8]` 调 0x595480（InsertString 系），SEH unwind 状态 0/1/2 三分支，`ret 0xC` |
| 0x595860 | **this 调整 thunk**：`eax=arg-8; ret 4`（多重继承基类偏移修正，0x5957C0/0x5958xx 族共用） |
| 0x595F30 | **缩进字符串生成 MakeIndentString(tabWidth, count, allTabs)**：初始化空 std::string（`[+0x10]=0`/`[+0x14]=0xF`/首字节 0）；`arg3==0 && count>=tabWidth` 时循环 0x4117A0 追加 0x09（tab）；余数循环追加 0x20（空格） |
| 0x5961D0 | **SkipWhitespace(pos)**：pos<0 返回 0；从 pos 到 `[[+4]+8]` 长度，字节为 0x20 或 0x09 则 `edi++`，返回首个非空白位置 |
| 0x596240 | **显示列数计算（tab 展开）**：`[+0x80]` 虚槽 [0x1C] 取行首，虚槽 [0x18] 取行尾；遇 0x09：`ecx=[+0x1FC]`（tab 宽度），`idiv` 取余，`ebx += tabWidth - 余数`；遇 0x0D/0x0A 停止；其余经 0x5948F0 前进 1 并 `ebx++` |
| 0x5963F0 | **按显示列推进定位（批 80 更正，原误判为行尾转换）**：`(pos, column)`；0x09 经 `[+0x1FC]` tab 宽度 idiv 对齐到下一 tab 位、0x0D/0x0A 终止、其余 0x5948F0 前进 1 且列数 +1，列数达到目标停止；返回最终位置，`ret 8` |

> 七十九批合计 2,372 条人工语义；`documented` 3,194 → **3,225**，`derived` 降至 **399**。

### 16.79 批次 80：Document 搜索/通知/行级向量 + 区间迭代器（30 条）

本批 `0x5965C0`–`0x59A040`，覆盖 **Document 文本搜索（FindText）**、字符类别查询（CharClassify 分派）、监视器（Watcher）登记与通知派发、行级 4 字节向量（`[+0x1D4]`/`[+0x1E0]`）与 0x18 字节区间迭代器族。

- **搜索核心 `0x596D60`（FindText，约 0xA70 字节）**：5 参（start, end, 搜索串, 附加指针, flags）；`*arg5>0` 才继续；标志位 0x200000（大小写不敏感）→ 懒创建 **0x11B4 字节折叠加器对象**存 `[+0x1E8]`（vtable 0xB0BF48，内含 0x1000 大小写映射表 0x5C9EC0/0x5CCCD0）；比较经 `[+0x190]` 折叠器虚槽 [4]，UTF-8 按长度表 0xAE14D0 + 0x58BAF0 校验整字符推进、DBCS 经 0x5950A0 首字节判定；命中后按 0x596CA0/0x596C20（词块起点/终点判定）做整词边界校验；返回匹配位置或 -1；其析构为 `0x599280`。
- **行尾转换（更正）**：`0x5965C0` = ConvertLineEnds(eolMode) 主体（批 79 误记于 0x5963F0）：CRLF 对按 mode 1/2 删单字节；孤立 CR：mode 0 插 0xAE6758（"\n"）；孤立 LF：mode 0/1 插 0xAF28AC（"\r"）；SC_EOL_CRLF=0/CR=1/LF=2（`0x5966FD cmp ebx,1` 已核实）。
- **字符类别**：`0x5967F0` GetCharClass（<0x80 或码页 0 查 `[+0x84+ch]` 表；UTF-8 高位查 `[+0x184]` 表+ 0x596890 压缩表 + 跳表 0x596880 直读核实；DBCS 高字节返回 2）；`0x598870` 0x21..0x7E 词字符查表（0x598894 字节表 + 跳表 0x59888C 直读核实）；`0x596C20/0x596CA0` 词块起点/终点判定；`0x5968B0` 同类块边界扩展（ExtendWordSelect）；`0x598F00` 同字节块扫描（CR/LF 截断）。
- **监视器/通知**：`0x5986C0` AddWatcher（8 字节项 {ptr,flags}，重复且 flags==0 返回假，0x598740 为移除版）；`0x5987B0` NotifyAll（逐项虚槽 [8]）；`0x5987F0` 通知派发（bit0/bit1 分别经 `[+0x228]` 虚槽 [0x1C]/[0x20]，再向全部 watcher 投递 0x28 字节通知结构）；`0x597F30`/`0x598620` 为标志 0x80000/0x4010 的通知包装（构造 0x28 字节结构后调 0x5987F0）。
- **行级向量访问器**：`0x597ED0` `[+0x1D4]` 读（0x5CC150 自动扩容）；`0x597F20` 取 `[[+0x1D8]+0x14]`；`0x597FA0` 经 `[+0x1DC]` 调 0x5CB890/0x5CB7D0/0x5CB760/0x5CB830/0x5CBD20 五步取值；`0x598510` `[+0x1E0]` 项取有符号 16 位字段；`0x598570` 清空（行数循环 0x598300 + 0x5CC430）。
- **转发/字段**：`0x596D30` SetCaseFolder（`[+0x190]`，旧对象尾调析构）；`0x597970` 静态字段写版本；`0x598600` 转发 `[+0x224]` 虚槽 [8]。
- **0x18 字节区间迭代器族（vtable 0xB0BF2C）**：`0x5994E0` 构造（首字符解码 0x599600）；`0x599520` 拷贝构造；`0x599560` 赋值；`0x5995A0` Next 步进（`[+8]++` 越界则 `[+4]+=[+0xC]` 重定位）；`0x599600` 首字符解码（UTF-8 0x58BAF0/0x590770，无效 → U+FFFD 宽 1，`[+0xC]=宽`/`[+0x10]=BMP 标志`/`[+0x14]=低 16 位`）；`0x5994C0`/`0x5995D0` 比较；`0x599450` deleting 析构（0xC 字节）；`0x599400`/`0x599490` 字节读取。
- **收尾工具**：`0x599978/0x59997E` 正则引擎 catch 桩与失败返回（0x59999D 构造 "regex failure" 异常 0x592600/0x9E718A 抛出；0x5999C0 起为 std::exception 族构造 vtable 0xAC08E4/0x9E5F30）；`0x59A010` 指针数组区间释放（0x66EE0B）；`0x59A040` 区间析构（0x599FA0）；0x59A070 FNV-1a 哈希（种子 0x811C9DC5、乘数 0x1000193）。

| addr | 人工语义（批 80） |
|---|---|
| 0x5965C0 | **行尾转换 ConvertLineEnds(eolMode)**（批79 误记于 0x5963F0，特此更正）：0x57AB50 构造记录串，取文档长度（`[this+4]` 虚槽 [8]），逐位置读字节（body `[+0x14]`/gap `[+0x2C]`）；CRLF 对：mode 1 删 `pos+1`、mode 2 删 pos（均 0x595240 删 1 字节）、mode 0 跳过；孤立 CR：mode 0 → 0x595480 在 pos 插 0xAE6758（"\n"）合成 CRLF、mode 2 → 插 "\n" 后删原 CR；孤立 LF：mode 0 → 插 0xAF28AC（"\r"）合成 CRLF、mode 1 → 插 "\r" 后删原 LF；对应 SC_EOL_CRLF=0 / CR=1 / LF=2（0x5966FD `cmp ebx,1` 已核实） |
| 0x5967F0 | **字符类别查询 GetCharClass(ch)**：码页 `[+0x1F4]` 为 0 或 ch<0x80 → 返回 `[this+0x84+ch]`（CharClassify 0x100 字节表）；cp==0xFDE9 且 ch>=0x80 → 查 `[+0x184]..[+0x188]` 高位分类表（越界回退 0x5CDE20），值<=0x1D 经 0x596890 字节表（直读：0-0x0A→0、0x0B-0x15→1、0x16-0x1C→2/3/2/2/2 等）+ 跳表 0x596880（返回 1/0/3/2）得 0..3；其余 DBCS 高字节直接返回 2（word） |
| 0x5968B0 | **同类字符块边界扩展**：`(pos, delta, stopAtLineEnd)`；delta<0 时先用 0x594C90 取前字符类别，循环 0x594B00 取字符 + 0x5967F0 取类别，类别相同则经 0x5948F0/0x594770 继续推进；返回最终位置，`ret 0xC`（词选择 ExtendWordSelect 语义） |
| 0x596C20 | **词块起点判定 IsWordStartAt(pos)**：pos 越界返回假；类(pos)∈{2(word),3(punct)} 且与类(pos-1)不同（0x594B00/0x594C90 取字符、0x5967F0 取类）返回真；chunk 内 0x596CA0 为终点判定版本（`ret 8`，正向再查一位） |
| 0x596D30 | **设置大小写折叠加器 SetCaseFolder(p)**：`[this+0x190]=p`；旧值非空则置标志 1 后尾调旧对象虚槽 [0]（deleting 析构），`ret 4` |
| 0x597970 | **静态字段写**：`[arg1+0x190]=arg2; ret 8`（非 thiscall 版本，0x596D30 的接口对应物） |
| 0x597ED0 | **行级 4 字节向量读取（自动扩容）**：`edi=[arg1+0x1D4]`；arg2<0 返回 0；0x5CC150 保证容量 arg2+1；返回 `elem[arg2]`（gap 寻址 `[edi+4]`/`[edi+0x18]`/`[edi+0x1C]`），`ret 8` |
| 0x597F20 | **取容器长度**：`eax=[[this+0x1D8]+0x14]; ret`（0x1D8 容器的元素计数访问器） |
| 0x598510 | **行级 4 字节项取有符号 16 位字段**：`esi=[this+0x1E0]` 向量；idx<0 或 >=`[esi+0x14]` 或元素为 0 → 返回 0；否则 `movsx word [elem+2]`，`ret 4` |
| 0x598600 | **转发 `[+0x224]` 虚槽 [8]**：`ecx=[arg1+0x224]; [[ecx]+8](ecx, arg2)`，`ret 8` |
| 0x5986C0 | **监视器登记 AddWatcher(w)**：遍历 `[+0x1C4]..[+0x1C8]` 的 8 字节项 {ptr, flags}；已有 ptr 且 flags==0 → 返回假；未找到 → 追加 {w,0}（容量满经 0x59AE80 扩容），返回真；chunk 内 0x598740 为移除版（找到 flags!=0 项后 memmove 0x9E6AB0 收缩） |
| 0x5987B0 | **通知全部监视器**：遍历 8 字节项，`[item]->虚槽[8](this, item[1], arg)`（Notify），`ret 4` |
| 0x598870 | **0x21..0x7E 查表字符判定**：`ch-0x21<=0x5D` 时经 0x598894 字节表（直读：0-14→0、15-24→1、25-31→1、32-47→0、48-57→1、58-61→1、62-63→1、64-89→1、90-93→0/1）+ 跳表 0x59888C 返回真/假；范围外返回假（词字符判定表） |
| 0x598F00 | **同字节连续块扫描**：`(this, count, delta, flag)`；`[+0x10]` 启用时按 `[+0x34]`/`[+0x4C]` gap 寻址逐字节比较（与首字符相等且非 0x0A/0x0D 继续），返回剩余计数（`esi+1`）；正向分支 0x598FC0 同构 |
| 0x599280 | **0x11B4 字节折叠加器对象析构**：释放 `[+0x11B0]>=0x10` 的串缓冲（0x7B6DF6）、置 vtable 0xB0BF1C、0x5CCCD0、析构 `[+0x50]` 处 0x18 字节×N 数组（0x7B6E04）；`arg&1` → delete(0x11B4) |
| 0x599350 | **区间对象构造（含行号转换）**：`[0]=doc`、`[4]=方向(sign(arg2<=arg3))`、`[8]/[0xC]=0x594770(doc,arg2/arg3,1,1)`（字符边界对齐）、`[0x10]/[0x14]=[[doc+0x80] 虚槽[0x1C]](start/end)`（转行号），`[0x18]=dir+val`，`ret 0xC` |
| 0x599400 | **越界返 0 的字节读取**：pos<0 或 >=`[this+8]` 返回 0；否则 `[this+4]` 子对象 gap 寻址（`[+0x28]/[+0x14]/[+0x24]/[+0x2C]`），`ret 4` |
| 0x599450 | **vtable 0xB0BF2C deleting 析构（0xC 字节）**：`arg&1` 时 delete(this,0xC)（0x7B6DF6）；0x599480 为构造尾（仅写 vtable） |
| 0x599490 | **取 `[[this]+4]` 处字节**（无边界检查，body `[+0x14]`/gap `[+0x20]/[+0x2C]` 三路寻址） |
| 0x5994C0 | **区间不等比较**：`[0]!=[arg][0] || [4]!=[arg][4]` 返回真，全等返回假，`ret 4` |
| 0x5994E0 | **0x18 字节区间构造**：`[0]=arg1`、`[4]=arg2`、`[8..0x14]` 清零；`[0]` 非空则调 0x599600 解码首字符，`ret 8` |
| 0x599520 | **区间拷贝构造**：拷贝 5 个 dword + 2 个 word（[+0x14]/[+0x16] 用 movzx word），`[+0x14]` 先清零，`ret 4` |
| 0x599560 | **区间赋值 operator=**：自赋值检查（`ecx==arg` 跳过）后同字段逐个拷贝，`ret 4` |
| 0x5995A0 | **区间步进 Next()**：`[+8]++ < [+0x10]` 则返回 this；否则 `[+4]+=[+0xC]`、调 0x599600 重定位、`[+8]=0` |
| 0x5995D0 | **三字段不等比较**：`[0]/[4]/[8]` 任一不等返回真（无 ret 清栈参数，观察者比较语义） |
| 0x599600 | **区间首字符解码**：读文档字节（gap 寻址）、<0x80 取 1 字节；UTF-8 按 0xAE14D0 长度表拼序列后 0x58BAF0 校验（无效 → U+FFFD、宽 1）、0x590770 解码（`&7` 取宽度）；`[+0xC]=序列宽`、`[+0x10]=码点是否 BMP(1)`、`[+0x14]=低 16 位码点` |
| 0x599978 | **正则引擎异常收尾 catch 桩**：`mov eax,0x59997E; ret`（异常续体入口，函数级 funclet） |
| 0x59997E | **SEH 清理与失败返回**：恢复 `fs:[0]`、cookie 校验 0x7B6DE5 后返回 -1；0x59999D 路径用 0x592600 构造 "regex failure" 异常对象（参数 0xB7F798）并 0x9E718A 抛出 |
| 0x59A010 | **指针数组区间释放**：`[start,end)` 每项非空调 0x66EE0B（operator delete），`ret 8` |
| 0x59A040 | **指针数组区间析构**：每项非空调 0x599FA0（元素析构）；chunk 内 0x59A070 为 **FNV-1a 哈希**（种子 0x811C9DC5、乘数 0x1000193、字节数 `(end-start)&~1`），`ret 8` |

> 八十批合计 2,403 条人工语义（含 1 条批 79 更正）；`documented` 3,225 → **3,260**，`derived` 降至 **367**。

### 16.80 批次 81：locale collate/ctype facet 惰性单例、0x34 节点族与模式词法/解析器（30 条）

本批 `0x59A0B0`–`0x5A0730`，覆盖 **std::locale collate/ctype facet 惰性构造**（`_Lockit`/`_Facet_Register`/`__Getcoll`/`__Getctype`/`__Getcvt` IAT 名已核实）、**std::regex 风格模式编译器**（词法 Peek/递归下降/节点发射）与 0x34/0x30/0x28 字节节点结构族（迭代器对 + 标志）。

- **collate facet**：`0x59A0B0` 排序键生成（0x9E4D3D = `__Wcsxfrm` 写排序键，容量不足扩容重试）；`0x59A170` 比较（0x9E4BE8 = `__Wcscoll`，locale 句柄 `this+8`，返回值归一化 -1/0/1）；`0x59A1B0` 16 字节 facet deleting 析构；`0x59B020` **facet 惰性获取**：facet 向量按索引查缓存 [0xBA9124]，未命中时 `std::_Lockit`（0x9E442C/0x9E4484）加锁、new 0x10 字节 facet（vtable 0xAC89BC，`__Getcoll` 的 `_Collvec`{wcscoll,wcsxfrm} LCID 写 `[+8]/[+0xC]`）、`std::_Facet_Register`（0x9E41B1）注册；chunk 内 0x59B1F0 同构 0x44 字节 ctype facet（vtable 0xAC897C，`__Getctype` 0x30 字节表 + `__Getcvt`，缓存 [0xBA9120]）。
- **模式词法（0x59C890 Peek）**：当前 word 写 `[+0x48]`；特殊字符集 0xAE9138（直读：`"()$^.*+?[]|\-{},:=!`）经 0x9E5FF0 判定写 `[+0x4C]`；`ch-0x0A` 经字节表 0x59C9C0 + 跳表 0x59C998（均直读）分派——LF（options&4 且 `[+0x10]==0` 视作 `|`）、`$`/`]`（options&0x2000000 且 0x4642A0 行首判定）、`(`/`)`（options&8）、`*`（options&0x4000000 降级判定）、`+`/`?`（options&1）、`{`/`}`（options&0x10）、`|`（options&2）；`0x59E160` 前看括号类字符、`0x59E1A0` 转义推进（`\`+`(`/`)`/`{`/`}` 跳 2 字符后尾调 Peek）。
- **编译/解析**：`0x59B630` 编译包装（构造 0x24 字节 `_Parser` 状态，vtable 0xAE9134，结果节点以 `lock inc [node+0x20]` 引用计数交换，旧值 `lock xadd -1` 归零后释放）；`0x59B930` 编译主体（0x59CA40 递归下降启动，游标未走完则继续拼接，`push 0xE; call 0x462C00` 抛错）；`0x59E1F0` 递归下降（`[+0x4C]` 词 -1/`|`/`)` 终止，`.` 通配、`(`/`[`/`{` 分支、`\` 转义）；`0x59C5D0` 解析器状态构造（`ret 0x44`，17 参，模式区间 `[+0xA4..+0xB8]`、步数上限 `[+0xDC]=0x989680`=1e7）；`0x59D400`/`0x59DBC0` 两个解析入口（按区间迭代器 / 字符串模板，均 0x59E430/0x59EA50 启动首遍、按 `[+0x2C]` 位集逐位扫描生成节点）；`0x59D830` 按节点种类分派遍历（字节表 0x59DB9C + 跳表 0x59DB7C 直读）；`0x59B8D0` 参数块打包转发 0x59BDD0；`0x59C000` 为 0x59B9F0 函数体中段（非函数入口，批 81 已核实）。
- **匹配/发射**：`0x59FA90` 缓冲内字节查找（CellBuffer gap 寻址 `[+0x28]/[+0x24]/[+0x2C]+[+0x14]`，0x59D830 的核心扫描）；`0x5A0730` 词单元发射（捕获组号 `[+0x44]` 校验 `<[+0xC]` 且位图 `[+0x14]` 置位 → 合法反向引用；`options&0x200` 且组号 >9 抛错；`options&0x20000` 解转义后发射；新节点挂入 `[+0x28]` 双向链表）。
- **节点结构族**：0x34 字节（两段 0x18 字节迭代器 + `[+0x30]` 标志）——构造 0x59B5B0/赋值 0x59B3C0/数组 delete 0x59B540（`0x4EC4EC4F`/52，>=0x1000 块头 `[ptr-4]`+0x23 对齐）/区间搬移 0x59DE80；0x30 字节——数组 delete 0x59C820（`0x2AAAAAAB`/48）/批量构造 0x59DF70；0x28 字节——拷贝构造 0x5A04E0/赋值 0x5A0540；0x18 字节——拷贝构造 0x5A05B0/显式构造 0x59EFA0；0x59B4D0 组合 0xC4 字节复合结构（+0x28/+0x5C/+0x90 三处 0x34 子对象）；`0x59A1F0` 0x24 字节多态句柄工厂（vtable 0xB0BFC8）。

| addr | 人工语义（批 81） |
|---|---|
| 0x59A0B0 | **宽字符串排序键生成（collate _Transform）**：`(dst, begin, end, 额外)`；初始化目标串 SSO 形态（`[+0x10]=0` 长度、`[+0x14]=7` 容量、首字符 0）；循环 0x4AF9D0（扩容/重设）后调 **0x9E4D3D = __Wcsxfrm(src=begin, count=(end-begin)>>1, ...)** 写排序键，返回值 > 当前容量时扩容重试；`ret 0xC` |
| 0x59A170 | **排序比较 collate::compare**：`(str1, str2, len1, len2)` 调 **0x9E4BE8 = __Wcscoll**（第 5 参为 `this+8` 的 locale 句柄地址，`lea eax,[ecx+8]` 已核实）；返回值归一化：<0 → -1，>0 → 1，相等 → 0；`ret 0x10` |
| 0x59A1B0 | **16 字节 facet 对象 deleting 析构**：先把 vtable 改为 0xAC89BC，`[+0xC]` 交 0x9F6CD7（`_free_base`）释放，vtable 改写为基类 0xAC0908；`arg&1` → 0x7B6DF6 delete(this,0x10)；`ret 4` |
| 0x59A1F0 | **0x24 字节多态句柄构造**：0x66EDD3 分配 0x24，写 vtable **0xB0BFC8**、9 个字段清零、`[+0x20]=8`；分配失败则 `*out=0`，返回 out（不抛异常） |
| 0x59B020 | **locale facet 惰性获取（collate<wchar_t>）**：以 `[this+4]` 的 facet 向量（bucket `[+8]`、计数 `[+0xC]`、多字节标志 `[+0x14]`）按 facet 索引查找缓存指针 [0xBA9124]；未命中时 0x9E442C/0x9E4484（`std::_Lockit` 构造/析构）加锁，二次检查，0x66EDD3 分配 **0x10 字节 facet 对象**（vtable 0xAC89BC，`[+4]=0`，`[+8]/[+0xC]` 存 **0x9E49AB = __Getcoll** 返回的 64 位 `_Collvec`{wcscoll,wcsxfrm} LCID）+ 0x9E41B1（`std::_Facet_Register`）注册；chunk 内 **0x59B1F0** 为同构的 **0x44 字节 facet**（vtable 0xAC897C：0x30 字节 `__Getctype` 表 + `__Getcvt` 结果 xmm 复制，缓存 [0xBA9120]），0x9E41DD 为全局 locale 回退读取 |
| 0x59B3C0 | **0x34 字节节点赋值 operator=**：自赋值跳过；复制 5 dword（+0..+0x10）+ 2 word（+0x14/+0x16）= 前 0x18 字节字符迭代器，再同布局复制 +0x18 起的第二个 0x18 字节，最后 `[+0x30]` 单字节标志；返回 this，`ret 4` |
| 0x59B440 | **0x54 字节结构整体清零构造**（18 个字段：dword 与 byte 混排，`[+8]/[+0x28]/[+0x3C]/[+0x50]` 为字节域）；返回 ecx，无参数 |
| 0x59B4D0 | **0xC4 字节复合结构构造**：+0 处 0x18 字节字符迭代器（`[0]` 为文档指针，非空时 0x599600 解码首字符），+0x18..+0x24 清零，再在 **+0x28 / +0x5C / +0x90** 三处各构造一个 0x34 字节子对象（0x59B5B0，每个含两段 0x18 字节迭代器 + `[+0x30]` 标志）；返回 this |
| 0x59B540 | **0x34 元素数组 delete**：元素数 = `(end-begin)*0x4EC4EC4F >> 36`（即 /52，`sar edx,4` 已核实）；字节数 >=0x1000 时先取块头 `[esi-4]` 并 +0x23 对齐，`esi-4` 越界（>0x1F）则 0x9EA02F 终止；0x7B6DF6 释放，首尾指针清零 |
| 0x59B5B0 | **0x34 字节节点构造**：两段 0x18 字节字符迭代器（各自 `[0]!=0` 时调 0x599600 解码，`[+0x14]` 先清零）+ `[+0x30]` 标志字节（第二段为空时置 0）；返回 this。chunk 内 **0x59B630** 为编译包装：构造 0x24 字节 `_Parser` 状态（vtable **0xAE9134**、`[+4]=0x14`），选项位 0x40000000 时 `[+8]|=8`，先 0x59C890 取首词、再 0x59B930 编译，结果节点以 **`lock inc [node+0x20]` 引用计数**交换入 `*out`（旧值 `lock xadd -1` 归零后 0x466B70 释放控制块），`ret 0x10` |
| 0x59B8D0 | **参数块打包转发**：在栈上按 `and esp,~7` 对齐构造 3 组 8 字节参数（{arg1,arg2}/{arg3,arg4}/{arg1,arg2}）后调 **0x59BDD0**（编译/匹配外部实现），`ret`（由被调方清理） |
| 0x59B930 | **编译主体（_Parse）**：0x463090 重置结果串 `[+0x24]`，0x59CA40 启动递归下降；随后比较游标 `[this]` 与 `[+8]`，游标未走完时 0x462FF0/0x4642E0(0x15) 继续拼接并写 `[+0x14]`/`[+0x1C]=[+0xC]+1`，0x466910 收尾；返回生成的节点指针（esi=edi），异常路径 0x59B9DA `push 0xE; call 0x462C00`（抛错） |
| 0x59C000 | **非函数入口（0x59B9F0 函数体中段）**：从 0x59C000 反汇编首条即非法（`add ecx,[edx+0x558bef5d]`），可证其为中段；此处为 0x30 元素向量数组释放（块头 `[ptr-4]`、`and ecx,0xfffffff8` 对齐）后 0x42B100/0x42B260 四次构造局部对象、`mov al,bl` + SEH 恢复并 return bool 的收尾段 |
| 0x59C5D0 | **解析器状态构造（`ret 0x44`，17 个参数）**：+0 与 +0x34 各一个 0x18 字节字符迭代器（`[0]!=0` 时 0x599600）；+0x18/+0x1C 清零；选项字段来自参数：`[+0x8C]=arg8`、`[+0x90]=arg9`、`[+0x94]=arg10`、`[+0x98]=arg11`、`[+0x9C]=arg12`、`[+0xA0/+0xA2]=arg13/14(word)`；模式区间 `[+0xA4..+0xB8]` = arg2..arg7，`[+0xBC]=ebx`、`[+0xC0]=arg17`、`[+0xC4]=arg18`、`[+0xC8]=0`、`[+0xCC]=arg16`；`[+0xD0] = (options&8) && !(arg19&0x10)`（`test [ebx+8],8` + `test cl,0x10` 已核实），`[+0xD4]=arg15`；0x462280 收尾，返回 this |
| 0x59C820 | **0x30 元素数组 delete**：元素数 `(end-begin)*0x2AAAAAAB >> 35`（= /48，再 `lea eax,[eax+eax*2]; shl 4`）；>=0x1000 时块头 +0x23 对齐、越界 0x9EA02F 终止；0x7B6DF6 释放并清零首尾指针 |
| 0x59C890 | **取当前词/前看（Peek）**：`[this]`=游标、`[+8]`=结束；游标==结束 → `[+0x48]=0xFFFF`、`[+0x4C]=-1`；否则读 word 到 `[+0x48]`，用 0x9E5FF0（strchr 类）在特殊字符集 **0xAE9138 = `"()$^.*+?[]|\\-{},:=!"`**（直读核实，含 \n/\r/\b）中查，命中则 `[+0x4C]=字符` 否则 0；再按 `ch-0x0A` 经字节表 **0x59C9C0**（直读）索引跳转表 **0x59C998**（直读）分派：LF→0x59C908（options&4 且分组深度 `[+0x10]==0` 时把 \n 当 `|`）、`$`→0x59C960（options&0x2000000 且下一个字符非 LF）、`(`/`)`→0x59C921（options&8）、`*`→0x59C92D（options&0x4000000 且行首判定 0x4642A0 为真时降级为普通字符）、`+`/`?`→0x59C982（options&1）、`[`→0x59C8EA（0x59E160 前看 `(`/`)`/`{`/`}`，命中则越过 2 字符取字）、`]`→0x59C94B（options&0x2000000 且 0x4642A0 行首判定）、`{`/`}`→0x59C927（options&0x10）、`|`→0x59C988（options&2）、其余→0x59C995 直接返回 |
| 0x59D400 | **解析入口 A（按区间迭代器）**：arg1 非空时置 `[arg1+0x18]=1` 并对 `arg1+0x1C` 做引用登记（0x5A0310），把 +0xA4 处 0x18 字节迭代器复制到 +0x74 与 +0（8 字节/次），字符串 `[+8]`←`[+0x7C]` 于 0x462460、`[+0x18]`←`[+0x7C]` 于 0x59FFA0；`[+0xD8]=0`、`[+0xDC]=0x989680`（10,000,000 步上限）、`[+0xE0]=0x3E8`（1000）、`[+0xC9]=(arg1!=0)`、`[+0xC8]=0`；0x59E430 启动首遍；成功且 arg1!=0 时按 `[+0xCC]` 逐位扫描 `[+0x2C]` 位集（元素基址 `[esi]+0x30`，`1<<(i&0x1F)`）生成节点；`ret 8` |
| 0x59D830 | **按节点种类分派遍历（`ret 0x18`，6 参）**：arg2 为空时取 `[this+0x6C]`；两区间相等即返回；种类 = `[argnode+4]-1`，`>0x14` 返回；经字节表 **0x59DB9C**（直读：0,1,2,7,7,3,4,0,0,7,7,5,0,0,7,6,7,7,7,0,5）索引跳转表 **0x59DB7C**（直读）到 1→0x59D88C（取 `[+0xC]` 子节点）、2/3/4/5→0x59D894/0x59D8FF/0x59D940/0x59D9B0（0x599490 读前字节、与 0x0A 比较、0x59FA90 在缓冲中查目标字节）、6→0x59D885（置空）、7→0x59DB13、8→0x59D8EE（返回）；结果写回 `*out={edi,esi}`（editPos 与 esi 相等时不再 +1） |
| 0x59DBC0 | **解析入口 B（字符串模板）**：arg1 非空时置 `[arg1+8]=1` 并登记 `arg1+0xC`（0x5A0150），否则用常量 0xC；复制 8 字节 `[+0x64]` → `[+0x54]` 与 `[+0]`，`[+8]`←`[+0x7C]`（0x462460）、`[+0x18]`←`[+0x7C]`（0x59FE30）；`[+0x88]=0`、`[+0x8C]=0x989680`、`[+0x90]=0x3E8`、`[+0x79]=(arg1!=0)`、`[+0x78]=0`；0x59EA50 启动；成功且 arg1!=0 时按 `[+0x7C]` 逐位扫描 `[+0x2C]` 位集（基址 `[esi]+0x10`）`[+0x30]` 处写 1 并复制字段；`ret 8` |
| 0x59DE80 | **0x34 元素数组区间搬移**：`(srcBegin, srcEnd, dst)`，逐元素复制 0x34 字节（两段 0x18 + 字节 0x30）并把目标 `[+0x10]` 先清零；返回 dst 末尾指针 |
| 0x59DF70 | **0x30 元素数组批量构造**：`(begin, count)`，每元素 0x9E7030（memset）清 0x30 字节并置 `[+0x10]=0`、`[0]!=0` 时 0x599600 解码、第二段同处理；返回末尾，`ret 8` |
| 0x59E160 | **前看括号类字符（bool）**：`[this]+2 == [+8]` → 假；`options&8` 为 0 时下一个 word ∈ {`(`,`)`} → 真；否则 `options&0x10` 为 0 时下一个 word ∈ {`{`,`}`} → 真；其余假（0x59C8EA/0x59E1A0 共用） |
| 0x59E1A0 | **转义推进 Next()**：当前 word 为 0x5C（`\`）且下一字符存在、且（按 options&8 的 `(`/`)` 或 options&0x10 的 `{`/`}`）为可转义字符时，游标 += 2（跳过转义对），否则 += 2 的普通前进（`[+0x30]` 处 `+2`）；尾部 `jmp 0x59C890` 重新取词 |
| 0x59E1F0 | **递归下降解析（原子/选择/量词）**：`eax=[+0x4C]` 为当前词；-1 或 `|` → 返回（`[+0x10]==0` 时 `)` 亦结束）；`.` → 0x4642E0(5) 追加通配；`*` → 0x4642E0 与 0x4642A0 组合判空；`(` → 分组（`options&0x10000000` 分支 0x59E3C4）；`[` → 0x59E160 前看；`{` → 区间量词；其余按字面字符（`\` 转义经 0x59E1A0）；`ret al` 成功标志 |
| 0x59EFA0 | **0x18 字节字符迭代器显式构造（8 参，无清栈）**：arg4 非 0 时用 `arg4-1` 作宽度，否则 0x5948F0(arg2,-1) 求前一位置并 0x599600 解码首字符；写 `[0]=arg2`、`[+4]=arg3`、`[+8]=arg4-1`、`[+0xC]=arg5`、`[+0x10]=arg6-1`、`[+0x14/+0x16]=arg7/arg8(word)`，返回 this |
| 0x59FA90 | **缓冲内字节查找（gap 寻址）**：`(buf, begin, end, targetVec, out)`；逐位置按 `[+0x28]` 上界 / `[+0x24]` gap 起点 / `[+0x2C]`+`[+0x14]` gap 数据 求字节地址，`movsx` 与 `[targetVec]` 比较，不等则 `pos++`；命中或越界后写 `*out={buf,pos}`，返回 out（0x59D830 的核心扫描） |
| 0x5A04E0 | **0x28 字节节点拷贝构造**：复制前 0x18 字节（5 dword + 2 word），0x463E50 复制 `+0x18` 处的字符串成员，`[+0x24]=arg[+0x24]`；返回 this，`ret 4` |
| 0x5A0540 | **0x28 字节节点赋值**：自赋值跳过；复制前 0x18 字节，0x463D30 赋值 `+0x18` 字符串，`[+0x28]` 与源 `+0x28` 不同时经 0x5A4430 交换/搬移（`push [ebp+8]`/`[edi+4]`/`[edi]`）；`ret 4` |
| 0x5A05B0 | **0x18 字节小节点拷贝构造**：`[0]/[+4]` 复制，0x463E50 复制 `+8` 字符串，`[+0x14]=arg[+0x14]`；返回 this，`ret 4` |
| 0x5A0730 | **词单元发射（字面/字符类/反向引用）**：`options&0x100` 时先 `0x5A4660(0xA, 0x7FFFFFFF)` 比较；`ebx=[+0x44]`（捕获组号）：为 0 且 `options&0x100000` → 0x5A0B20；`options&0x200` 且 ebx>9 → 0x5A08B6 抛错；校验 `ebx < [+0xC]` 且 `ebx < [+0x20]` 且位集 `[[+0x14] + (ebx>>5)*4] & (1<<(ebx&0x1F))` 置位 → 合法反向引用；`options&0x20000` 且游标未结束 → 0x5A4C50 解转义（`[+0x40]>>8 & 1` 作参数）后 `[+0x24]`/0x5A3560 发射；新节点挂入 `[+0x28]` 双向链表（`[+0xC]`/`[+0x10]` 前后指针，`[+0x28]=新头`），0x5A32E0 为前置校验 |

> 八十一批合计 2,433 条人工语义；`documented` 3,260 → **3,300**，`derived` 降至 **333**。

### 16.81 批次 82：regex 量词节点链发射、转义词法分派、字符类匹配与窗口包装类析构（30 条）

本批 `0x5A08C0`–`0x5A6070`，覆盖 **std::regex 风格编译器的量词/转义发射**（`*`/`+`/`?`/`{m,n}` 节点链、`\` 后分派）与 **匹配器族**（串联快照回滚、重复量词上下界回溯、字符类区间+位图、词边界谓词），以及 `0x5A53C0`–`0x5A6070` 的 **容器/窗口包装类析构**（`DestroyWindow`/`DestroyMenu` IAT 名已核实）。

- **量词节点链发射（`0x5A3670`，0x777 字节）**：按 `{min,max}` 分配并初始化四种节点——0x14 字节（vtable **0xAE911C**，kind 0x11）、0x1C 字节 x2（vtable **0xAE9114**，kind 0x10）、0x14 字节（vtable **0xAE915C**，kind 8）、0x18 字节（vtable **0xAE912C**，kind 9）；节点以 `[+0xC]`/`[+0x10]` 双向链接成环并把当前节点 `[ecx+4]` 接入；`[+4]==6` 且 `[+0x18]!=1` 时收缩重复（0x5A3686–0x5A369B）。
- **解析侧**：`0x5A08C0` 闭组/可选分支（`inc [+0x10]` 深度、`(?:` `(?<!` `(?<=` 前看分支、`[+0xC]` 组号递增 + `bts` 位图登记）；`0x5A09C0` 量词解析（`*`/`+`/`?`/`{m,n}`，`0x5A4660(0xA,0x7FFFFFFF)` 解数字，`edi<ebx` 校验抛错 7）；`0x5A3530` 分组节点落挂；`0x5A30A0` 字符类发射（0x5A4C50 解转义 + 0x5A4B00 追加）。
- **匹配器族**：`0x5A0C80` 串联/分组匹配（0x5A2D20 状态备份、子链 `0x59E430` 顺序匹配、0x5A3F60 距离比较、失败回写备份）；`0x5A1030`/`0x5A1CB0` 重复量词匹配器（`[+0x14]`/`[+0x18]` 上下界、0x5A0540/0x5A05F0 保存点回溯、`ret 0xC`）；`0x5A1E70` 字符类单字符匹配（成对 lo/hi 区间 `[edx+4]/[edx+8]` + 位图 `[+0x18]`，返回 `ch` 与 `[+8]&1` 极性比较）；`0x5A1940`/`0x5A2120` 词边界/位置断言谓词（起点/终点三字段比较 + **0xAE9010** word-char 表，两处为同构模板实例）；`0x5A1640` 捕获组区间归一（`[+0xCC]` 个 0x30 条目、`[+0x4C]`/`[+0x18]` 双位图过滤、两次 0x5A3F60 求长比较）。
- **转义词法**：`0x5A4760` 主入口（`\` 后：`&0x200000`+`&0x4000` → `\` 自身、`&0x20000` → 0x5A30A0 字符类、0x5A4660 十进制 → 反向引用/0x5A32E0 命名引用、`&0x10000` → 0x5A48C0、`&0x8000` → 0x5A4930、`[` 后 `:`/`=`/`.` → POSIX 类）；`0x5A48C0` `\f\n\r\t\v`→0xC/0xA/0xD/9/0xB；`0x5A4930` `\a`/`\b`→7/8；`0x5A4740` 零转义校验（非零 `push 2` 抛 0x462C00）。
- **结构/容器**：`0x5A2D20` 节点拷贝构造（5 dword+2 word+字符串+0x28 子向量）；`0x5A2E70`/`0x5A2EC0` 0x10/0x30 步长 vector 构造；`0x5A45B0`/`0x5A4D80` 0x30 步长元素深拷贝/区间搬移；`0x5A4BB0` 字符类追加（惰性 0xC 字节 wchar 缓冲、0x9F8B37 realloc 2× 容量、失败 0x9E3F5B throw）；`0x5A53C0` 宽字符缓冲区间追加（0x4551D0 预检 + 0x583300 取缓冲 + 0x9E6AB0 memmove）；`0x5A3F60`/`0x5A3FF0` 区间迭代计数。
- **窗口包装类族（`0x5A5F90`–`0x5A6070`）**：`0x5A5F90` 成员析构（IAT **0xA59914 = DestroyWindow**）；`0x5A5FC0` 0x10 字节对象 deleting 析构（vtable 0xB0C038）；`0x5A6000` getter `[+0x664]`；`0x5A6010` 0x798 字节对象析构（三处 vtable 0xB0C07C/0xB0C058/0xB0C044 + 子对象 0x5A5440/0x5A9040/0x5AB6E0）；`0x5A6070` 菜单清理（vcall `+0xD0`/`+0x98` + IAT **0xA598A4 = DestroyMenu**）。

| addr | 人工语义（批 82） |
|---|---|
| 0x5A08C0 | **解析器闭组/可选分支**：`inc [this+0x10]`（分组深度）；`options&0x8000000` 且 `[+0x4C]==')'` → `push 5; call 0x462C00` 抛错；`options&0x20` 且 `[+0x4C]=='?'` → 0x59E1A0 前进两次取 `[+0x4C]`：`:` → `[ebp+0x24]` 分支、`!` → 0x5A3530(1)、`=` → 0x5A3530(0)（均返回 false 并 `dec [+0x10]`）；`[+0x40]&0x200` → 0x4642E0(8) 新建节点 + 0x59CA40 递归 + 0x462FF0 尾挂返回 true；否则 `inc [+0xC]`、0x463090(新组号) + 0x59CA40 + 0x462FF0 + 0x462460 记组号区间 + `bts 位图[[+0x14]+(组号>>5)*4], 组号&0x1F` 返回 true；失败路径 `push 0xE` 抛错 |
| 0x5A09C0 | **量词解析（*/+/?/{m,n}）**：`[+0x28]` 节点 `[+8]|=4`；`[0]` 当前指针 `\x5C` + 后随 `(`/`)`（options&8）或 `{`/`}`（options&0x10）视为转义对跳 2；调 0x59C890 Peek；`options&0x400` 且 `?` → 0x59E1A0 + 0x5A3670(min=ebx,max=edi,贪心=0)；`*`→ebx=0、`+`→ebx=1、`?`→edi=1（`lea edi,[eax-0x3e]`）；`{` → 0x59E1A0 + 0x5A4660(0xA,0x7FFFFFFF) 解析数字写 `[+0x44]`，逗号后再解析上界；校验 `edi==-1` 或 `edi>=ebx` 否则 `push 7; call 0x462C00`；未命中则 `[ebp-4]=1`（非贪心）调 0x5A3670 |
| 0x5A0C80 | **串联/分组匹配器（模板实例，0x938 字节）**：0x5A2D20 把匹配器状态拷贝到 `[ebp-0x44]` 备份；对子节点链 （`[edi+0xC]` 起、`[edi+0x18]` 下一兄弟）逐个 `0x59E430` 顺序匹配（0x5A0D24–0x5A0D3A）；子匹配成功后构造两份 0x18 字节迭代器（0x5A0D88–0x5A0DF9）调 0x5A3F60 求距离计数比较接受结果（0x5A0D6E：`[esi+0xD0]` 标志控制提前接受）；任一子失败则把备份状态回写 `esi`（0x5A0E15–0x5A0E49）并 0x5A4430 搬移 0x18 字节迭代器、0x463D30 赋值 0x5A4740 追加，回溯返回 bl=false（0x5A0D3C–0x5A0D4E） |
| 0x5A1030 | **重复量词匹配器（三字段位置实例，0x461 字节）**：`[edi+0x24]==1` → 0x5A3980 快速路径；否则 0x5A2D20 拷贝节点，读子表 `[esi+0x68] + [edi+0x20]*8`（0x5A1086–0x5A1095）保存 `[esi]` 起三个 dword 位置字段（0x5A1098–0x5A10C8）；比较三元组与 `[edx]` 判断是否推进过（bh 标志，0x5A10D9–0x5A10FC）；以 `[edi+0x18]`/`[edi+0x14]` 为重复上下界 （0x5A10FE–0x5A1110：`[+0x18]<0` 或 `>[eax]` 跳过、`eax>=[+0x14]` 收尾）、未到界且已推进则 `[ecx]=eax+1` 计数+1、`[ecx+4]=&位置` 存保存点并 `push [edi+0xC]` 继续（0x5A111A–0x5A1126）；0x5A0540 恢复保存点（0x5A1145–0x5A114B）、0x59E430 子匹配失败回退 |
| 0x5A1640 | **捕获组区间归一/长度计算（0x755 字节）**：遍历 `[ebx+0xCC]` 个 0x30 步长条目（0x5A164E–0x5A16DC），仅处理在位图 `[ebx+0x4C]` 与 `[ebx+0x18]` 双表中均置位的捕获组索引（`1<<(idx&0x1F)`、`[idx>>5]*4`，0x5A1660–0x5A167A）；命中组比较 `[ebx+0x5C]+i*0x30` 与 `[ebx+0x28]+i*0x30` 的前 3 dword（0x5A1684–0x5A16A3）与 +0x18 处 3 dword （0x5A16B3–0x5A16C8），不同则跳 0x5A16E7；随后构造 0x18 字节位置结构（栈上 0x5A1730–0x5A17F8 两份）两次调 0x5A3F60 求区间迭代计数并 `cmp eax,esi` 比较（0x5A1772/0x5A17FC/0x5A1804），据差值走 +0x1808 后续分支 |
| 0x5A1940 | **词边界/位置断言谓词（A 实例）**：`[esi+0xC4]&0x100`（icase/标志）非零跳 0x5A19E0；否则比较当前位置三字段 `[esi]`/`[esi+4]`/`[esi+8]` 与起点 `[+0x74]`/`[+0x78]`/`[+0x7C]`（0x5A1962–0x5A1977）及终点 `[+0x8C]`/`[+0x90]`/`[+0x94]`（0x5A1979–0x5A198F）；两处皆相等且 `cl&0xC==0` → `sete al` 返回（0x5A1991–0x5A1996）；否则 `cl&4` 置位 直接假；取字符 `word [esi+eax*2+0x14]`，`<=0x7A` 且 **0xAE9010 表[字符]!=0**（word-char 判定，0x5A19B0–0x5A19C8）则返回 1；cookie 检查 0x7B6DE5 |
| 0x5A1CB0 | **重复量词匹配器（双字段位置实例，ret 0xC）**：`[ebx+0x24]==1` → 0x5A3D60 快速路径（0x5A1CDD–0x5A1CFD）；否则拷贝 `[edi]`/`[edi+4]` 位置对、0x463E50 深拷 `+8` 字符串、0x5A2E70 构造 `+0x18` 子向量（0x5A1D00–0x5A1D34）；读子节点 `[edi+0x48]+[ebx+0x20]*8`（0x5A1D3B–0x5A1D48）保存 `{[+0x14],[+0x18]}` 位置对；与 `[ebx+0x18]`（上界）/`[ebx+0x14]`（下界）比较（0x5A1D73–0x5A1D7F：`js` 跳过、`>eax` 走 0x5A1E1D）；未到界且已推进（cl 标志，0x5A1D5D–0x5A1D73）则 `[esi]=eax+1` 计数+1、`[esi+4]=&保存点`（0x5A1D94–0x5A1D9D）；到界后 0x59EA50 继续子匹配、失败时 0x5A05F0 恢复（0x5A1DCA/0x5A1E18/0x5A1E37） |
| 0x5A1E70 | **字符类单字符匹配**：以 `[edi+0x24]`（分组深度）为索引取当前字符：`[ecx+0x28]` 上界/`[ecx+0x24]`/`[ecx+0x2C]+[ecx+0x14]` 三路求字节地址（0x5A1E80–0x5A1EA8）；`[esi+0x70]&0x100`（icase）时经 `[esi+0x84]` facet `vcall +0x10` 折叠大小写（0x5A1EAF–0x5A1EC9）；`[arg+0x14]` 非零时 0x59FD60 求下一位置并比较（0x5A1EE5–0x5A1F27）；在字符类对象中查区间表：`[edx+4]` 区间数、`[edx+8]` 成对 lo/hi 字节，`cl∈[lo,hi]` 命中（0x5A1F59–0x5A1F6E）；再查位图 `[arg+0x18]`：`bit=ch>>3`、`mask=1<<(ch&7)`（0x5A1F7F–0x5A1F98）；返回 `ecx==([arg+8]&1)` 极性比较 （0x5A1FA7–0x5A1FB0） |
| 0x5A2120 | **词边界/位置断言谓词（B 实例，与 0x5A1940 同构模板）**：`[eax+0x74]&0x100` 非零跳 0x5A217A；比较 `[eax]`/`[eax+4]` 与 `[+0x54]`/`[+0x58]`（起点）及 `[+0x5C]`/`[+0x60]`（终点）（0x5A2135–0x5A214C）；`dl&0xC==0` → `sete al` 返回（0x5A214E–0x5A2151）；`dl&4` 置位走 0x5A21CA；0x599490 取当前字符后查 **0xAE9010** word-char 表（0x5A215F–0x5A2170）；尾段（0x5A21F0–0x5A224C）以 `[ecx+0x14]` 串指针 + `[ecx+0x2C]` 偏移取字符查表比较类别 `setne` |
| 0x5A2D20 | **节点拷贝构造（ret 4）**：`[+0x14]=0`，复制 5 dword + 2 word，0x463E50 拷贝 +0x18 字符串，`[+0x24]=src[+0x24]`，0x5A2EC0 构造 +0x28 子向量；后续 0x5A2DC0 = 取 `[ecx]` 虚槽 +0x10 转换两字符并比较相等（ret 8，宽字符比较） |
| 0x5A2E70 | **0x10 步长元素 vector 构造**：零点三指针 → 0x5A2F20(size) 检查 → 0x5A4560 复制（`(end-begin)>>4` 个元素） |
| 0x5A2EC0 | **0x30 步长元素 vector 构造**：`0x2AAAAAAB /6` 计数（0x5A2EC0 族），0x5A2FE0 检查 + 0x5A45B0 深拷复制 |
| 0x5A30A0 | **字符类发射/匹配推进**：`[0]!=[8]` 时以 `[+0x40]>>8 &1` 为第 3 参调 0x5A4C50(当前, 当前+2, ...) 解字符；非 0 时 （arg!=0）0x5A3560 前置处理，虚槽 +0x10 取字节写 `[ebp+8]`，0x5A4B00(字, 标志) 追加，0x59E1A0 前进，返回 true |
| 0x5A3530 | **分组节点落挂（ret 4）**：0x465F60(arg) 建对象 → 0x59CA40 递归解析 → 0x462FF0 收尾 → `[+0x28]=结果` |
| 0x5A3670 | **量词节点链发射（{min,max} 循环，0x777 字节）**：`[ebx+4]` 当前节点 `[+4]==6` 且 `[+0x18]!=1` 时 `dec [+0x18]` 收缩重复（0x5A3686–0x5A369B）；随后分配并初始化节点链：0x14 字节节点（vtable **0xAE911C**，kind 0x11，0x5A36D7–0x5A3706）、两个 0x1C 字节节点（vtable **0xAE9114**，kind 0x10，`[+0x14]` 指向首节点，0x5A3710–0x5A3792）、0x14 字节节点（vtable **0xAE915C**，kind 8，0x5A3796–0x5A37CB）、0x18 字节节点（vtable **0xAE912C**，kind 9，0x5A37D2–0x5A380F）；互相以 `[+0xC]`/`[+0x10]` 双向链接成环（0x5A3811–0x5A381D），把 `[ecx+4]` 当前节点接入（0x5A3823 起），min/max/贪心参数写入节点字段 |
| 0x5A3F60 | **三区间迭代器计数（ret）**：以 `(pos, line, len)` 与 `(end, endLine, endLen)` 比较逐 1 累加，越界后 `edx+=eax` （步长）并 0x599600 重解码，返回计数 |
| 0x5A3FF0 | **双区间差值计数（两字段对）**：`while (a!=c || b!=d) { n++; b++; }` 返回 n（无清栈）；后续 0x5A4020 为大区间比较函数（栈 0x60，SEH） |
| 0x5A45B0 | **0x30 步长元素区间深拷贝**：`(begin, end, dest)`，每元素复制头 0x18 字节（5 dword + 2 word，0x5A45DA–0x5A4609）并置 `[dest+0x14]=0` 后深拷成员（字符串），步进 0x30（`add edi,0x30` 0x5A45E2）；返回末尾指针；供 0x5A2EC0 扩容搬移 |
| 0x5A4740 | **零转义校验（ret 4）**：以 `([ebp+8], 0x10)` 调 0x5A4660 解析数字（十六进制），`test eax,eax` 非零 → `push 2; call 0x462C00` 抛 regex_error(2)（0x5A4755–0x5A4757），为零则正常返回——即该转义仅允许零值 |
| 0x5A4760 | **转义词法主入口（`\` 后分派，0x16B 字节）**：`[+0x4C]==0x5C`（反斜杠）→ 0x59E1A0 前进（0x5A4765–0x5A4771）：`options&0x200000` 且 `&0x4000` 且当前又是 `\` → `[+0x44]=0x5C` 返回 1（0x5A477E–0x5A47A6）；`&0x20000` → 0x5A30A0(0) 字符类路径返回 2（0x5A47AE–0x5A47C5）；否则 0x5A4660(0xA,0x7FFFFFFF) 十进制解析，`==0x7FFFFFFF` （无数位）→ 0x5A32E0 命名反引用（0x5A47C6–0x5A47F2）；`&0x10000` → 0x5A48C0(当前词)（0x5A47FB–0x5A4810）；`&0x8000` → 0x5A4930(当前词)（0x5A4812–0x5A4829）；均失败则 `[+0x44]=0x5C` 返回 1（0x5A483B）；`[+0x4C]==0x5B` （`[`）→ 前进后为 `:`/`=`/`.`（POSIX 类）走 0x5A4877，否则 `[+0x44]=0x5B` 返回 1（0x5A484B–0x5A486E） |
| 0x5A48C0 | **转义控制字符映射 \f\n\r\t\v（ret 4）**：`'f'(0x66)→[+0x44]=0xC`、`'n'(0x6E)→0xA`、`'r'(0x72)→0xD`、`'t'(0x74)→9`、`'v'(0x76)→0xB`（0x5A48C7–0x5A4923 逐字符 cmp），返回 1；其余返回 0 |
| 0x5A4930 | **转义控制字符映射 \a\b（ret 4）**：`'a'(0x61)→[+0x44]=7`、`'b'(0x62)→8`（0x5A4937–0x5A495F），返回 1；其余 0 |
| 0x5A4BB0 | **字符类追加字符（ret 4）**：`[this+8]&0x100`（icase）时经 `[this+0xC]+4` 对象 `vcall +0x20` 折叠大小写取 word （0x5A4BB8–0x5A4BCF），否则原样；目标 `[node+0x1C]` 为惰性分配的 0xC 字节 wchar 缓冲（0x66EDD3 new 12，`[0]=容量/[4]=计数/[8]=数据`，0x5A4BE1–0x5A4C0C）；计数超容量时 **0x9F8B37 realloc** 扩为 2× 容量（`lea eax,[edi+edi]` 0x5A4C16–0x5A4C2A），realloc 失败 **0x9E3F5B throw**（0x5A4C45）；尾部 `mov word [eax+ecx*2],bx` 追加、计数+1（0x5A4C34–0x5A4C3C） |
| 0x5A4D80 | **0x30 步长元素区间搬移（返回 dest 末尾）**：`(ecx=begin, edx=end, arg=[ebp+8]=dest)`；自 dest 起逐元素复制两段：头 0x18 字节（5 dword+2 word，0x5A4DA8–0x5A4DD1）与 +0x18 起第二段（0x5A4DDC–0x5A4E04），步进 0x30（0x5A4E08–0x5A4E14）；`begin==end` 直接返回 dest |
| 0x5A53C0 | **宽字符缓冲区间追加（ret 0xC）**：`(this, begin=[ebp+8], end=[ebp+0xC])`；长度 `(end-begin)>>1` 字符调 0x4551D0 容量预检（0x5A53CA–0x5A53D7），0x583300 取/扩缓冲（0x5A53DE–0x5A53E2），**0x9E6AB0 memmove(dst=[this], src=begin, n=bytes)**（0x5A53E7–0x5A53EC，`add esp,0x10`），更新 `[this+4]=[this]+len` 尾指针（0x5A53F4–0x5A53F7） |
| 0x5A5F90 | **窗口成员析构（无参）**：`[this+0x70]=0`；`[this+0x5C]` 非零 → **IAT 0xA59914 = DestroyWindow(hwnd)**（0x5A5F93–0x5A5FA5）并清零；后续 0x5A5FB0 为 `[ecx]=0xB0C038` vptr 写入小函数 |
| 0x5A5FC0 | **0x10 字节对象 deleting 析构（ret 4）**：`[this]=0xB0C038` 恢复 vptr（0x5A5FCA）；`arg&1` → 0x7B6DF6 delete(this, 0x10)（0x5A5FD2–0x5A5FDA）；返回 this |
| 0x5A6000 | **getter**：`return [ecx+0x664]`（单字段读取，`ret`） |
| 0x5A6010 | **0x798 字节对象 deleting 析构（ret 4）**：`[this]=0xB0C07C`、`[this+0x29C]=0xB0C058`、`[this+0x670]=0xB0C044` 三处恢复 vptr（0x5A601C–0x5A6036）；析构子对象 0x5A5440(+0x6E4)、0x5A9040(+0x67C)、0x5AB6E0(this)（0x5A6036–0x5A6048）；`arg&1` → 0x7B6DF6 delete(this, 0x798)（0x5A604D–0x5A605E） |
| 0x5A6070 | **菜单/窗口虚调用清理（无参）**：`vcall [vptr+0xD0](0)`、`vcall [vptr+0x98](this)`（0x5A6073–0x5A6081）；`[this+0x678]` 菜单句柄非零 → **IAT 0xA598A4 = DestroyMenu(hmenu)** 并清零（0x5A6087–0x5A6098） |

> 八十二批累计 2,463 条人工语义；`documented` 3,300 → **3,333**，`derived` 降至 **303**。

### 16.82 批次 83：UI 窗口/文档类——命令分派器、复合对象构造与析构、惰性工厂、状态机谓词（30 条）

本批 `0x5A60B0`–`0x5AC980`，覆盖 **窗口命令路由**（命令字符串前缀查找 + WM_COMMAND 命令号跳表分派）、**复合对象生命周期**（0x24/0x28/0x40/0x670 字节对象构造与 deleting 析构、29 项 vtable 子对象数组、六槽位惰性成员重建）、**惰性创建/取值包装**（0x5AC140/0x5AC820/0x5AC900）与 **状态机谓词**（0x5AC980）。

- **命令路由**：`0x5A60B0` 命令字符分派——在 `[this+0x698]`/`[this+0x680]` SSO 串中以 **0x9E8600**（strstr 族）查找命令首字符，命中走 0x5A71C0(1,ch)/0x5A6F20()，否则 0x5A7040()，最终 0x5B0EF0 透传；`0x5A61F0` 命令号分派器——命令号 0x8FC–0x928 经字节表 **0x5A63DC**（45 字节）+ 跳表 **0x5A63B0**（11 表项，均已直读）映射到 0x5A6FF0(1/-1/0x1388/-5000)/0x5B2880/0x5A71C0/0x5AF850，`[this+0x754]` 分支对 0x900–0x928 关闭对话框（`IAT 0xA59914 = DestroyWindow([this+0x740])`），尾部 0x5B6F40 默认处理。
- **窗口清理**：`0x5A7990`/`0x5A9720` 两处 `DestroyWindow`（`[+0x740]`/`[+4]`），`0x5AB850`/`0x5A79D0` 为 `vcall +0xD0(0)`/`+0x98` 转发（后者 4 参转 0x5B98C0 重排布局），`0x5A8E08` 为 `sub ecx,0x29C` 的 this 调整 thunk（→0x5A6010）。
- **对象生命周期**：`0x5A7B30`（0x24 字节，vtable 0xB0C04C→0xB0C038，0x5CEF40）、`0x5AA5C0`（0x40 字节，SSO 容量 0xF、0xB0C784）、`0x5AA900`（0x28 字节复合：SSO 串 + 指针数组逐项 `vcall(1)`）、`0x5AB010`（4 字节，0xB0C2DC）、`0x5AB630`（0x670 字节，0x5AB6E0）五个 deleting 析构；`0x5A7BB0` 为 0x24 字节槽位单例工厂（`[owner+0x1EC]` 换入 + 旧值 `vcall(1)`）；`0x5AB870` 构造 29 项 vtable 子对象数组（首项 **0xAE7E34**，其余 0xB0C1C0–0xB0C23C 成对 ±4，自环链表）；`0x5ABF30` 六槽位（+0x460/464/468/4B0/4B4/4B8）惰性重建，0x588360 工厂。
- **容器/指针助手**：`0x5A7F50` vector<0x4C 元素> reserve(0x100)（**0x6BCA1AF3 `sar edx,5` = /76** 已核实）；`0x5AB090` 引用计数复位（`[+0x10]==0` 时 `vcall [eax](1)`，否则 `dec [+0x1C]`）；`0x5AA630` 惰性调用缓存（`[+0x24]=fn`、`[+0x10]=fn(arg)`）；`0x5A96A0` 文本获取到 SSO 串（`vcall +0x38` 写 0x3E8 缓冲 + 0x413550 复制）；`0x5A9AB0` 单字段 setter；`0x5AAC18` 空 stub；`0x5AC1E0` 双字段清零。
- **状态/取值**：`0x5AC0B0` 状态重置 + `[+0x4C4..+0x4C8)` 引用计数清零 + 0x5C91A0；`0x5AC120` 0x5AFAA0(0,0x7FFFFFF) + 重置 + `vcall +0x30`；`0x5AC140` 惰性创建包装（0x57AD80/0x5D0770/0x5B0BA0/0x5ACF80）；`0x5AC820` 条件取值（`vcall +0x18` 比较 argC，`>=` 走 `vcall +8` 写 `{eax,0}`，`<` 走 6 参 0x5D74D0）；`0x5AC900` 取其 `[0]`；`0x5AC920` 设 `[+0x5B4]` + `[+0x5C0]|=4` + 缓存 `[+0x5B8]`；`0x5AC980` 一次性状态跃迁谓词（1→2，返回 `state==2`）；`0x5AC340` `vcall +0x1C` 转发。

| addr | 人工语义（批 83） |
|---|---|
| 0x5A60B0 | **命令字符分派（命令字符串前缀路由，ret 0xC）**：`[esi+0x67C]` 标志为真且首字符 `[edi]!=0` 时，在 `[esi+0x698]` SSO 串（容量 `[+0x6AC]`<0x10 内联否则堆指针）中以 **0x9E8600**（strstr 族：`push str, ch, end`）查找命令首字符，命中置 bh=1，未命中/未启用则 0x5B0EF0(edi, argC, arg10) 默认处理（0x5A60C9–0x5A6120）；第二段在 `[esi+0x698]` 或 `[esi+0x680]` 串中查 `[edi]`，命中 → 0x5A71C0(1, ch) 或 0x5A6F20()，否则 0x5A7040()（0x5A612E–0x5A61C6）；bh 为真时再 0x5B0EF0 透传（0x5A61CB–0x5A61DA） |
| 0x5A61F0 | **命令号分派器（WM_COMMAND 路由，ret 4）**：`[esi+0x67C]` 为真且命令号在 0x8FC–0x928 时经字节表 **0x5A63DC** （45 字节，值 0-9 为有效 case、10 为默认）+ 跳表 **0x5A63B0**（11 表项，均已直读）分派：0x8FC→0x5A6FF0(1)、0x8FE→0x5A6FF0(-1)、0x900→0x5A6FF0(0x1388)、0x902→0x5A6FF0(0xFFFFEC78=-5000)、0x903→vcall[+0x14]取负后 0x5A6FF0、0x905→vcall[+0x14]后 0x5A6FF0、0x911→0x5B2880(1)+0x5A7110+0x5AF850(1,1,ecx)、0x913→0x5A71C0(3,0)、0x919→0x5A71C0(4,0)、0x920→0x5B2880(0)+0x5A7110+0x5AF850，默认 0x5A6F20()（0x5A620A–0x5A62FB）；`[esi+0x754]` 为真时 0x900–0x928 关闭对话框族：0x5A5F90([esi+0x6E4]) 或比较 `[[esi+0x238]+[esi+0x260]*16]` 与 `[esi+0x758]` 后 **IAT 0xA59914 = DestroyWindow([esi+0x740])**（0x5A630D–0x5A6395）；尾部 0x5B6F40(cmd) 默认处理 |
| 0x5A7990 | **窗口成员析构清理**：0x5A6F20() 前置；`[esi+0x740]` 非零 → **IAT 0xA59914 = DestroyWindow** 并清零、`[esi+0x754]=0`、`[esi+0x264]=0`（0x5A7998–0x5A79C5） |
| 0x5A79D0 | **布局/尺寸重设包装（ret 0x10）**：`vcall [vptr+0x98](this)` 前置后以 4 个原始参数 `(arg8, argC, arg10, arg14)` 调 0x5B98C0（0x5A79DC–0x5A79F0） |
| 0x5A7B30 | **0x24 字节对象 deleting 析构（ret 4，SEH）**：`[this]=0xB0C04C` 过渡后对 `[this+8]` 成员对象 `vcall [+4]` 释放、0x5CEF40 析构 `+0x14` 成员（0x5A7B5C–0x5A7B79），恢复 vptr **0xB0C038**；`arg&1` → 0x7B6DF6 delete(this, 0x24) |
| 0x5A7BB0 | **0x24 字节对象工厂/槽位单例替换（ret 无参）**：owner=[edi+0x298]，若 `[owner+0x1EC]` 已有对象则跳过（0x5A7BD8–0x5A7BE5）；否则 0x66EDD3 new 0x24：`[+4]=owner`、`[+8]=0`、vptr **0xB0C04C**、`[+0x1C]=2`、`[+0x20]=0`、0x5CEE80 构造 `+0x14` 成员（0x5A7BEB–0x5A7C44）；换入 `[owner+0x1EC]` 并对旧值 `vcall [eax](1)` 释放（0x5A7C4F–0x5A7C6A） |
| 0x5A7F50 | **vector<0x4C 字节元素> 扩容（ret 8）**：以 `[this+0x34]/[this+0x38]`（即 `[esi+0x14]/[esi+0x18]`）区间长度经 **0x6BCA1AF3 `sar edx,5` = /76(0x4C)** 求元素数（0x5A7F59–0x5A7F69），`>0xFF` 超界则返回，否则 0x5D1210 reserve(0x100)（0x5A7F6B–0x5A7F79） |
| 0x5A8E08 | **this 调整 thunk（11 字节）**：`sub ecx, 0x29C` 后尾转 0x5A6010（0x798 字节对象 deleting 析构）——多继承次基类析构适配 |
| 0x5A96A0 | **文本获取到 SSO 字符串（ret 8，栈 0x3F0）**：经 `[this+0x48]` 对象 `vcall [+0x38]` 向 0x3E8 字节栈缓冲写文本（`push buf; push [ebp+0xC]; push 0x3E8`，0x5A96BD–0x5A96D1）；随后构造输出串：`[out]=0`、`[out+0x14]=0xF` （SSO 容量），strlen 后 0x413550 复制（0x5A96DA–0x5A9703） |
| 0x5A9720 | **关闭成员窗口（无参）**：`[esi+0x48]` 对象 `vcall [+0x20]` 前置，随后 `[edi+4]` 窗口句柄非零 → **IAT 0xA59914 = DestroyWindow** 并清零、`[esi]=0`（0x5A9723–0x5A974A） |
| 0x5A9AB0 | **微 setter（5 字节）**：`[ecx]=edx; eax=ecx; ret`——写单字段并返回 this |
| 0x5AA5C0 | **0x40 字节对象 deleting 析构（ret 4）**：释放内嵌 SSO/堆字符串——长度 `[+0x3C]`，容量 `[+0x38]`，`[+0x3C]>=0x10` 时 delete `[+0x28]`（`>=0x1000` 时块校验 `[ptr-4]`+0x23 对齐，越界 0x9EA02F，0x5AA5C9–0x5AA5F3）；复位 `[+0x38]=0/[+0x3C]=0xF/[+0x28]=0`、vptr **0xB0C784**；`arg&1` → 0x7B6DF6 delete(this, 0x40) |
| 0x5AA630 | **惰性调用缓存（ret 8）**：`[esi+0x24]=arg1(函数指针)`、`[esi+0x10]=arg1(arg2)`——立即调用并把返回值与函数指针缓存到对象（0x5AA633–0x5AA641） |
| 0x5AA900 | **0x28 字节复合对象释放（无参）**：`[ecx]` 为空直接返回；否则先释放 `[edi+0x10]` SSO/堆串（`>=0x1000` 块校验，0x5AA90B–0x5AA93C）并复位；再遍历 `[edi+4]`..`[edi+8]` 指针数组逐项 `vcall [eax](1)` 引用计数释放（0x5AA952–0x5AA972），数组块 delete（4 字节对齐块校验，0x5AA977–0x5AA9A1）；最后 `vcall [ecx](1)` 释放 `[edi]` 并 0x7B6DF6 delete(this, 0x28)；失败路径 0x9EA02F |
| 0x5AAC18 | **空 stub（1 字节）**：`ret`——vtable 占位/纯虚默认 |
| 0x5AB010 | **4 字节对象 deleting 析构（ret 4）**：`[this]=0xB0C2DC`；`arg&1` → 0x7B6DF6 delete(this, 4) |
| 0x5AB090 | **智能指针/引用计数复位（无参）**：`[[esi+4]+0x14]=0`；`[esi+4]` 对象若 `[+0x10]==0` → `vcall [eax](1)` 销毁，否则 `dec [eax+0x1C]` 计数（0x5AB090–0x5AB0B5）；清 `[esi+4]=0` |
| 0x5AB630 | **0x670 字节对象 deleting 析构（ret 4）**：0x5AB6E0() 主体析构；`arg&1` → 0x7B6DF6 delete(this, 0x670) |
| 0x5AB850 | **虚调用清理转发（无参）**：`vcall [vptr+0xD0](0)` 后尾转 `vcall [vptr+0x98](this)`（与 0x5A6070 同族） |
| 0x5AB870 | **复合对象构造（0x529 字节，SEH）**：以 `this+0x10` 为基址：0x4C70E0 初始化、`[eax]/[eax+4]/[eax+8]=esi` 自环链表、`[edi+4]=0`、0x5C9B40 构造容器（0x5AB8A1–0x5AB8F2）；随后在栈上构建 **29 项 vtable 数组**（首项 **0xAE7E34**，其余 0xB0C1C0–0xB0C23C 成对 ±4 布局，0x5AB8F5–0x5AB9E8，全部直读核实），循环 `ebx=0..28` 逐项 以 `push [ebp+ebx*4-0xA0]` 构造子对象（0x5AB9F0 起） |
| 0x5ABF30 | **六段惰性成员重建（无参，SEH）**：对 `[esi+0x460]/[+0x464]/[+0x468]/[+0x4B0]/[+0x4B4]/[+0x4B8]` 六个槽位：为零时以 `[esi+0x300]` 调 0x588360 工厂新建并换入，旧值非零则 `vcall [eax](1)` 释放（SEH 状态分别 0–5，0x5ABF55–0x5AC09C，六段同构） |
| 0x5AC0B0 | **状态重置与引用计数清零（无参）**：`[esi+0x2B8]=0`、`[esi+0x300]=[esi+0x450]`、0x5ABDA0(0)、0x5ABF30 （0x5AC0B3–0x5AC0CF）；遍历 `[esi+0x4C4]`..`[esi+0x4C8]` 指针数组，`[ecx+0x20]>0` 时置 0（0x5AC0D4–0x5AC109），`[esi+0x4D0]=1`；尾转 0x5C91A0(`[esi+0x4DC]`) |
| 0x5AC120 | **重置并通知（无参）**：0x5AFAA0(0, 0x7FFFFFF) → 0x5AC0B0() → 尾转 `vcall [vptr+0x30](this)`（0x5AC120–0x5AC13B） |
| 0x5AC140 | **惰性创建包装（无参，SEH）**：`[esi+0x2B8]` 已置位则返回；否则置 1、0x57AD80(&局部) 创建临时对象，非空时 0x5D0770(`[esi+0x2BC]`, `[esi+0x298]+0x1FC`, 对象)（0x5AC166–0x5AC1A1），随后 0x5B0BA0、0x5ACF80，最后 `vcall [eax](1)` 释放临时对象（0x5AC1BB–0x5AC1CD） |
| 0x5AC1E0 | **双字段清零（ret 4）**：`arg[0]=0; arg[4]=0`——输出结构初始化 |
| 0x5AC340 | **虚调用转发（ret 4）**：`vcall [vptr+0x1C](arg)` 后返回 arg（忽略调用结果） |
| 0x5AC820 | **条件取值/文档查询（ret 0xC，SEH）**：先 0x5AC140 确保创建；经 `[esi+0x298]+0x80` 对象 `vcall [+0x18]` 取值 与 `argC` 比较：`>=` 时经 `[esi+0x298]+4` 对象 `vcall [+8]` 取值写 `*out={eax, 0}` 返回（0x5AC848–0x5AC887）；`<` 时 0x57AD80 创建临时对象并以 6 参 0x5D74D0(out, 临时, this, `esi+0x488`, argC, arg10, `esi+0x2BC`) 计算（0x5AC8A0–0x5AC8CC），临时对象 `vcall(1)` 释放 |
| 0x5AC900 | **取值包装（ret 8）**：以栈上 8 字节输出缓冲调 0x5AC820(arg8, argC, &buf) 后 `return buf[0]`（0x5AC909–0x5AC918） |
| 0x5AC920 | **设置值并通知（ret 4）**：`arg8<0` 跳过；`[ebx+0x5B4]=arg8`、`[ebx+0x5C0]|=4`（0x5AC935–0x5AC942）；经 `[ebx+0x298]+4` 对象 `vcall [+0x18]`（以 `[ebx+0x284]` 的 `vcall [+0x18]` 结果为参）计算并缓存 `[ebx+0x5B8]`（0x5AC948–0x5AC968） |
| 0x5AC980 | **状态机谓词（9 字节）**：`[ecx+0x5C4]==1` 且 `[ecx+0x5DC]==0` 时置 `[+0x5C4]=2`；返回 `state==2`——一次性状态跃迁判定 |

> 八十三批累计 2,493 条人工语义；`documented` 3,333 → **3,370**，`derived` 降至 **267**。

### 16.83 批次 84：视图选区坐标转换、软换行空格处理、查找引擎与树控件展开遍历（30 条）

本批 `0x5AD3F0`–`0x5C1F70`，覆盖 **编辑器视图层**（选区区间→双坐标转换、可见性扫描、软折行空格插入、延迟滚动消费）、**查找/游标引擎**（0x596D60 查找、0x5D5C80/0x5D5D70 游标推进）与 **树控件**（0x5BC0A0/0x5BC160 递归展开收拢、`0x2000` 可展开位）。

- **选区/坐标**：`0x5AD3F0` 以 `setg` 判向，经 `[this+0x298]+4` 文档接口 vcall `+0x14`/`+0x18`/`+0x54` 求两端，输出 `{x1,y1,x2,y2}`；`0x5ADFE0` 为端点可见性扫描（0x594770 规范化后正/反向双循环，经 0x57AB00 取行索引查 `[this+0x2D0]+idx*0x4C+0x40/0x41` 过滤位，行长走 vcall `+8`）；`0x5AD680`/`0x5AD9F0`/`0x5ADFB0` 为三组补零包装。
- **视图刷新/滚动**：`0x5B2180` 条件刷新（`[doc+0x54]==0` 且非 0x5ADF10 时 vcall `+0x58` + 0x5B1D10）；`0x5B27B0` 全选（0x590050 + vcall `+8` 总长 + 0x5AD4B0）；`0x5B27F0`/`0x5B2840` 跳末尾/起始（0x595870 / 0x595C10 + 0x5AD880 + 0x5AF850(1,1)）；`0x5BB8F0` 登记延迟滚动（OR 标志 + 取最大目标）、`0x5BB890` 消费之（目标 `+2` 后 0x5BB600 滚动 + 0x5B2F00 跟随）。
- **软折行空格**：`0x5B0110` 遍历 `[+0x5A8,+0x5AC)`，越界时 0x594590 取行宽并回退 `[+0x5AC]`，行首字符非**" "（0xAE675C 直读）** 时 0x595480 追加空格——保证折行处视觉分隔。
- **查找/游标引擎**：`0x5B8230` 查找下一匹配（`[doc+0x190]` 引擎懒创建，vcall `+0xA4` 新建换入；0x596D60 定位，命中推进 `[+0x5A8]/[+0x5AC]`，异常置 `[+0x668]=0x3E9`）；`0x5AFB40`/`0x5BCC20` 为 0x5D5C80/0x5D5D70 游标遍历入口（取 `[esi+0x50]`，按 `[esi+0x10]` 释放或 `dec [this+0x4D8]`）；`0x5B0A00` 双元素配对查询（两次 0x57AE70 + 0x5DDEA0）；`0x5B8BD0` 以 `[+0x4FC]` 覆写入参后尾转 0x588790。
- **树控件**：`0x5BC0A0` 递归遍历（0x594150 取父边界，doc+4 vcall `+0x1C` 的 **0x2000** 为可展开位，vcall `+0x38` 判展开态后**自递归**）；`0x5BC160` 展开/收拢主流程（vcall `+0x3C` 状态推送、vcall `+0x28` 重绘、`[this+0x238]+[this+0x260]*8` 命中选中项则 0x5AF850 滚动）；`0x5B2CD0`/`0x5B2D90`/`0x5B41D0` 三个 setter，`0x5B2D70` 为 `-0x29C` this 调整 thunk（vcall `+0x8C`）。
- **数据助手**：`0x5BA470` 按字符位置查 `[this+0x2D0]+idx*0x4C+0x42` 映射字节；`0x5BA7C0` 输出 `{+0x288,+0x28C}` 坐标对；`0x5C1F70` vector<pair> push_back（8 字节元素，满则 0x5C2280）；`0x5BCC00` 魔数谓词（`[+0x1F4]==0xFDE9`）；`0x5B5DF0` `mov ax,cx; ret` 16 位直通；`0x5AEFB8`/`0x5B92A8` 空 stub（`ret` / `ret 8`）。

| addr | 人工语义（批 84） |
|---|---|
| 0x5AD3F0 | **区间→双坐标转换（ret 0x14，4 dword 输出）**：比较 argC 与 arg14 取 `setg`；经 `[this+0x298]+4` 文档接口 vcall[+0x14]（行内定位）→ vcall[+0x18]（行→字符）→ vcall[+0x54] 双向求端点（0x5AD41E–0x5AD44C / 0x5AD458–0x5AD48E），把 `{x1, y1, x2, y2}` 写入 `*arg8`（0x5AD490–0x5AD4A0） |
| 0x5AD680 | **选区设置包装（ret 8）**：0x5AD4B0(this, arg8, 0, argC)——中位参补零转发 |
| 0x5AD9F0 | **选区设置包装（ret 4）**：0x5AD880(this, arg8, 0)——第二参补零转发 |
| 0x5ADFB0 | **单值查询包装（ret 0xC）**：栈上 8 字节输出，调 0x5ADFE0(&out, arg8, 0, argC, ecx) 后返回 `[out]`（首 dword） |
| 0x5ADFE0 | **区间端点可见性扫描（ret 0x14）**：先 0x594770(doc, argC, arg14, 1) 规范化位置（0x5ADFEB–0x5ADFFC）；`[this+0x3EC]` 开启时双向扫描：正向循环（0x5AE061–0x5AE0CE）逐字符经 0x57AB00 取行索引、查 `[this+0x2D0]+idx*0x4C+0x40/0x41` 过滤位，vcall[+8] 取行长；反向循环（0x5AE0E5–0x5AE16B）同构；行缓冲按 `[doc+0x10]` 开关走 `[+0x48]/[+0x34]/[+0x44]/[+0x4C]/[+0x40]` 三段寻址（0x5AE070–0x5AE09F、0x5AE11D–0x5AE14C）；输出 `{终点, 附加}` 两 dword |
| 0x5AEFB8 | **空 stub（1 字节）**：`ret`——vtable 占位 |
| 0x5AFB40 | **回调式游标遍历入口（ret 8，SEH）**：0x57AD80 建临时对象；0x5D5C80(this+0x488, argC, this) 取游标 esi；0x5D5D70(this+0x488, this, arg8, argC, this+0x2BC, this+0x294) 前进并取 `[esi+0x50]`（0x5AFB75–0x5AFBBB）；`[this+0x400]` 非零时 0x598510(doc, ebx) 修正偏移，经 `[this+0x284]` vtable `+0x48` 回调函数指针调用 `fn(argC + n, ebx)`（0x5AFBC5–0x5AFBF3）；`[this+0x4D0]=0`；游标按 `[esi+0x10]` 释放或 `dec [this+0x4D8]` |
| 0x5B0110 | **软换行行尾空格处理（SEH）**：先 0x5ADE70([this+0x5A8], [this+0x5AC]) 预检；0x57AB50(doc, 1) 建遍历器后 循环 esi∈[0x5A8,0x5AC)：vcall[+0x14]/vcall[+0x54] 求文档边界，esi 越界时 0x594590 取行宽并 `[this+0x5AC] -= 行宽`、0x595240 调整（0x5B01A6–0x5B01C9）；行首字符非 **" "（0xAE675C 直读）** 时 0x595480(doc, esi, " ", 1) 追加空格并 `[this+0x5AC] += 返回长度`（0x5B01C1–0x5B01E8）——保证软折行处视觉空格分隔 |
| 0x5B0A00 | **双元素配对查询（ret 8，SEH）**：argC 为空返回 0；两次 0x57AE70 工厂（元素 `[esi]` 与 `[esi+4]`，0x5B0A45–0x5B0A6D）；首个非空时 0x5DDEA0(this+0x488, arg8, esi, 首对象, this+0x2BC, this) 查询（0x5B0A81–0x5B0A97）；临时对象逐一 `vcall [eax](1)` 释放（0x5B0AC4–0x5B0AC8） |
| 0x5B2180 | **条件刷新（无参）**：0x5951E0(doc) 前置；`[doc+0x54]==0` 且 0x5ADF10(this) 为假时 vcall[+0x58](this) + 0x5B1D10(this, 0) 收尾布局（0x5B219B–0x5B21B7） |
| 0x5B27B0 | **全选（无参）**：0x590050(this+0x238) 失效标记；doc+4 vcall[+8] 取总长后 0x5AD4B0(this, 0, total, 0) 选中全部；vcall[+0x30](this) 刷新（0x5B27C0–0x5B27E6） |
| 0x5B27F0 | **跳至末尾（无参）**：`[doc+0x70]>0` 且 `[doc+0x6C]>0` 时 0x5AF9B0() + 0x595870(doc) 取末位置，非负则 0x5AD880(this, 0, pos)；0x5AF850(this, 1, 1) 滚动显示（0x5B2800–0x5B2831） |
| 0x5B2840 | **跳至起始（无参）**：`[doc+0x6C] <= [doc+0x70]` 时 0x595C10(doc) 取位置，非负则 0x5AD880(this, 0, pos)；0x5AF850(this, 1, 1)（0x5B2850–0x5B2872）——与 0x5B27F0 对称 |
| 0x5B2CD0 | **单字段 setter（16 字节，ret 4）**：`[ecx+0x664] = arg8`（与 0x5A6000 getter 配对） |
| 0x5B2D70 | **this 调整 thunk（ret 0xC）**：`eax=[ecx-0x29C]; ecx -= 0x29C; vcall[eax+0x8C](arg10)`——多继承次基类转发 |
| 0x5B2D90 | **单字段 setter（ret 0xC）**：`[ecx+0x3CC] = arg10` |
| 0x5B41D0 | **标志 OR setter（ret 4）**：`[ecx+0x5C0] |= arg8` |
| 0x5B5DF0 | **16 位直通（4 字节）**：`mov ax, cx; ret`（字节 66 8b c1 c3 直读）——返回 cx 低 16 位 |
| 0x5B8230 | **查找下一匹配（ret 8，SEH）**：`[doc+0x190]` 查找引擎懒创建——vcall[+0xA4](this) 新建换入、旧值 `vcall[0](1)` 释放（0x5B8275–0x5B8291）；0x596D60(doc, [this+0x5A8], [this+0x5AC], arg8, [this+0x5B0], &out) 定位（0x5B82B3–0x5B82BE）；非 -1 命中时推进选区 `[0x5A8]=eax`、`[0x5AC]=eax+argC`；异常路径 `[this+0x668]=0x3E9`（0x5B82E8–0x5B82FA） |
| 0x5B8BD0 | **参数覆写转发（29 字节）**：`eax=[ecx+0x4FC]`；为 -1 直接尾转 0x588790，否则以 eax 覆写 arg8 后尾转 0x588790——以缓存 id 替换入参调用基类 |
| 0x5B92A8 | **空 stdcall stub（3 字节）**：`ret 8`——两参数占位 |
| 0x5BA470 | **按字符位置查映射表字节（ret 4）**：doc=`[this+0x298]+0x10`；`[doc]==0` 返回 0 路径；行缓冲三段寻址 （`[doc+0x38]/[doc+0x34]` 比较、`[doc+0x24]/[doc+0x2C]/[doc+0x30]` 选基址，0x5BA487–0x5BA4B0）取行号 byte，再读 `[this+0x2D0] + idx*0x4C + 0x42` 字节返回——0x4C 步长元素表第 0x42 字段 |
| 0x5BA7C0 | **双字段 getter（ret 4）**：`*arg8 = {[ecx+0x288], [ecx+0x28C]}`——坐标对输出 |
| 0x5BB890 | **延迟滚动消费（无参）**：`[this+0x5E0] & 1` 时：doc+4 vcall[+0x14]([this+0x5E4]) 取位置、`+2` 后 vcall[+0x18] 转换，0x5BB600(this, pos) 执行滚动、0x5B2F00(this) 跟随；清 `[0x5E0]=0`/`[0x5E4]=0`（0x5BB8A5–0x5BB8DD） |
| 0x5BB8F0 | **延迟滚动登记（ret 8）**：`[this+0x5E0] |= arg8`；`arg8&1` 且 `[this+0x5E4] < argC` 时更新 `[0x5E4]=argC`（取最大）（0x5BB8F6–0x5BB90B） |
| 0x5BC0A0 | **树展开递归遍历（ret 4）**：0x594150(doc, arg8, -1, -1) 取父边界 ebx；循环 esi∈(arg8, ebx]：vcall[+0x28]([this+0x284], 1, esi, esi)；doc+4 vcall[+0x1C](esi) 取状态，`&0x2000`（可展开）时 vcall[+0x38] 判展开态——已展开则递归自身 0x5BC0A0(this, esi)（0x5BC0FD 自调用），未展开则 0x594150 跳过（0x5BC0C2–0x5BC119）；返回 ebx |
| 0x5BC160 | **树节点展开/收拢主流程（ret 8，SEH）**：ebx=arg8 <0 直接返回；argC==2 时 doc+4 vcall[+0x1C](ebx) 无 `0x2000` 位则 0x5942A0(doc, ebx) 换父节点（0x5BC19A–0x5BC1C1）；vcall[+0x38] 判展开：已展开 → vcall[+0x24] 收拢检查，未展开 → 0x5BC4C0(this, 0, ebx) + 0x5B8320(this, ebx)（0x5BC1C7–0x5BC28A）；vcall[+0x3C](obj, 1, ebx) 状态推送 + 0x5BC0A0 递归；子范围 esi>ebx 时 vcall[+0x28](obj, esi, ebx+1) 重绘（0x5BC1EF–0x5BC221）；选中项 `[this+0x238]+[this+0x260]*8` 与 doc+0x80 vcall[+0x1C] 比较命中时 0x5AF850(this,1,1) 滚动（0x5BC223–0x5BC264）；末尾 0x5B0BA0(this) + vcall[+0x30](this) 刷新 |
| 0x5BCC00 | **魔数谓词（28 字节）**：`[this+0x298]` 非零且 `[eax+0x1F4] == 0xFDE9` 时返回真——特定状态检查 |
| 0x5BCC20 | **单元素游标查询（SEH）**：0x57AD80(this, this) 建临时；0x5D5C80(this+0x488, arg8, this) 取游标 esi、0x5D5D70(this+0x488, this, arg8, 临时, this+0x2BC, this+0x294) 前进（0x5BCC4F–0x5BCCA0）；正常 `ebx=[esi+0x50]`，异常路径 ebx=1；`[this+0x4BC+0x14]=0`；游标 `[esi+0x10]==0` 时 vcall[0](1) 释放、否则 `dec [this+0x4D8]`（0x5BCCA5–0x5BCCCA） |
| 0x5C1F70 | **vector<pair> push_back（ret 4）**：`esi=[this+4]`（end）；`[this+8] != esi` 时 `*esi = *arg8`（双 dword）并 `[this+4] += 8`（0x5C1F74–0x5C1F8D）；满则 0x5C2280(this, arg8) 扩容路径（0x5C1F92） |

> 八十四批累计 2,523 条人工语义；`documented` 3,370 → **3,401**，`derived` 降至 **236**。

### 16.84 批次 85：std::map 红黑树、全局注册表、十六进制颜色解析与富文本区间样式引擎（30 条）

本批 `0x5C2030`–`0x5C67D0`，覆盖 **std::map 实现**（0x5C56A0 查找定位 + 0x5C5B10 插入再平衡——红黑树颜色位 `[+0xC]`、左右子 `[+4]/[+8]`、单旋/双旋/变色三段齐全）、**全局对象注册表**（0xBA90B8 向量 + 0xB8F308 id 计数器）、**#RRGGBB 十六进制颜色解析**（0x5C4CA0）与 **富文本区间样式引擎**（按位置查样式值的区间表 + 0x58DE30 索引换算 + SSO 三段寻址）。

- **std::map**：`0x5C5B10`（549 字节）为 `_Tree::insert` 完整实现——`size>0xAAAAAA9` 溢出检查、空树/首尾特判、LL/RR 单旋（0x5C5BA1 起）与 LR/RL 双旋（0x5C5C47 起）、`[+0xC]` 颜色成对翻转、根重染色；`0x5C56A0` 为下行查找（键 `[+0x10]`、颜色 `[+0xD]`）+ 0x4C16D0 节点分配；`0x5C3370` 指针序列插入排序（4 dword 字典序）。
- **注册表**：`0x5C36A0` 登记（`[+4]==0x3E8` 时从 **0xB8F308** 取号后自增，追加进 `[0xBA90B8..0xBA90C0]` 向量，满则 0x5C4B20 扩容）；`0x5C3670` 查找（线性扫描，`[elem+4]==this` 匹配）；`0x5C36F0` 前置锁检查 `[0xBA9128]`。
- **颜色/数组**：`0x5C4CA0` 逐字符 nibble（`'0'-'9'`→-0x30、`'A'-'F'`→-0x37、`'a'-'f'`→-0x57，首位 `shl 4`）；`0x5C20E0` 36(0x24) 步长元素寻址；`0x5C2030` 尾转 0x43C0B0 thunk；`0x5C3661` `-0x29C` this 调整 thunk（→0x5AB630）。
- **析构族**：`0x5C55A0`（vtable **0xB0C42C**，`[+0x10]` 缓冲释放 + 块头校验）、`0x5C5570`（0x1C deleting）；`0x5C5EC0`（4 字节，**0xB0C4B4**）；`0x5C5F40`/`0x5C5FD0`/`0x5C6070` 复合对象（**0xB0C460**）三级析构——`[+4]/[+8]`→0x5C6A80、`[+0xC]`→0x5C6A10、`[+0x10]`→0x5C6AE0、`[+0x14]`（0xC 字节含 0x20 子块：0x42B260）逐成员释放；`0x5C5AE0` 0x18 包装释放（`[+0x14]` vcall(1)）。
- **区间样式引擎**：`0x5C6110`/`0x5C6130` 按位置查区间表值（`[this+0x14]` 表、双基址 `[eax]`/`[eax+0x18]`、`[esi]/[esi+4]` 偏移）；`0x5C6210` 位置→区间索引（0x58DE30 换算）；`0x5C62D0` 链表+区间表双层定位；`0x5C6440`/`0x5C6660`/`0x5C6750` 区间布尔标志查/谓词/扫描；`0x5C66C0` 属性设置；`0x5C61E0` 累计位置；`0x5C6500` 取元素；`0x5C6520` 按名查找（内联 strcmp 双字节步进）；`0x5C6270`/`0x5C62A0` 逐字符/重复循环（0x5C6F10/0x5C7060）。

| addr | 人工语义（批 85） |
|---|---|
| 0x5C2030 | **尾转 thunk（5 字节）**：`jmp 0x43C0B0`——转发入口 |
| 0x5C20E0 | **定步长元素寻址（ret 4，18 字节）**：`eax = [ecx] + arg8*36`（`lea edx,[eax+eax*8]; lea eax,[eax+edx*4]`）——0x24 步长数组的下标访问 |
| 0x5C3370 | **指针序列排序（4 dword 字典序比较）**：以 `[elem]/[+4]/[+8]/[+0xC]` 四字段逐级 `setl` 比较，较小者换入前驱槽（`[ebx]=ecx; [eax]=esi` 指针交换，0x5C33B8–0x5C33C1 / 0x5C33FC–0x5C3404），循环推进直至有序——插入排序内核 |
| 0x5C3661 | **this 调整 thunk（11 字节）**：`sub ecx, 0x29C; jmp 0x5AB630`——多继承次基类转发到 0x670 字节deleting 析构 |
| 0x5C3670 | **全局注册表查找（45 字节）**：0x5C36F0() 前置（锁检查 `[0xBA9128]`）；线性扫描全局指针向量 `[0xBA90B8, 0xBA90BC)`，命中 `[elem+4]==this` 返回该元素，否则 0（0x5C3687–0x5C369C） |
| 0x5C36A0 | **全局注册表登记（70 字节）**：`[this+4]==0x3E8`（未分配 id）时从全局计数器 **0xB8F308** 取号（`mov eax,[0xB8F308]; [this+4]=eax; inc eax` 后写回）；追加 this 到向量 `[0xBA90B8..0xBA90C0]`，容量满（`[0xBA90C0]==end`）时 0x5C4B20 扩容（0x5C36BE–0x5C36DD） |
| 0x5C4CA0 | **十六进制颜色串解析（380 字节）**：逐字符 nibble 解码——`'0'-'9'`（`-0x30`）、`'A'-'F'`（`-0x37`）、`'a'-'f'`（`-0x57`）三段映射；首位 `shl 4 - 0x300` 即 `(ch-'0')*16`（0x5C4CAC–0x5C4CEB），后续位直接减算并累加（0x5C4CEF–0x5C5D21）——#RRGGBB 串→数值 |
| 0x5C5570 | **0x1C 字节对象 deleting 析构（ret 4）**：0x5C55A0() 主体析构后 `arg&1` → 0x7B6DF6 delete(this, 0x1C) |
| 0x5C55A0 | **缓冲对象析构（85 字节）**：`[this]=0xB0C42C`；`[this+0x10]` 缓冲非零且 `[+0x18]-[+0x10]>=0x1000` 时块头校验（`[ptr-4]` 对齐检查，越界 0x9EA02F）后 0x7B6DF6 释放；复位 `[+0x10]=0`、`[+0x14]=0`、`[+0x18]=0`（0x5C55B0–0x5C55E7） |
| 0x5C56A0 | **map 树查找+插入定位（300 字节，SEH）**：沿红黑树下行——节点颜色 `[node+0xD]`、键 `[node+0x10]`，比较 arg8 与键走左（`[edx+8]`）/右（`[edx]`）子树（0x5C56E3–0x5C56FE）；命中返回；未命中调 0x4C16D0 分配节点（`add eax,0x10` 取节点头）挂链（0x5C5742–0x5C575F）——std::map lower_bound/insert 前半 |
| 0x5C5AE0 | **0x18 字节包装对象释放（ret 4）**：`[obj+0x14]` 非零时 `vcall [eax](1)` 引用释放；0x7B6DF6 delete(obj, 0x18) |
| 0x5C5B10 | **std::map 红黑树插入+再平衡（549 字节）**：`size [ecx+4]` 上限 `0xAAAAAA9` 溢出检查；新节点 `[ebx+4]=parent` 接入，空树/首尾情形特判（0x5C5B14–0x5C5B66）；父节点颜色 `[+0xC]!=0` 时再平衡——LL/RR 单旋（0x5C5BA1–0x5C5BE6）与变色（`[+0xC]=1/0` 成对，0x5C5BEA–0x5C5C0F），LR/RL 双旋段（0x5C5C47–0x5C5CF6），根节点重设 `[edx+0xC]=1`——典型 _Tree::insert 实现 |
| 0x5C5EC0 | **4 字节对象 deleting 析构（ret 4）**：`[this]=0xB0C4B4`；`arg&1` → 0x7B6DF6 delete(this, 4) |
| 0x5C5F40 | **复合包装对象 deleting 析构（142 字节）**：对 `[[ecx]]` 内层对象（vtable **0xB0C460**）：0x5C6070() 主体释放；`[+0x14]` 成员（0xC 字节，内含 `[edi+8]` 0x20 字节子块）先 0x42B260 析构再 delete；`[+0x10]`→0x5C6AE0、`[+0xC]`→0x5C6A10、`[+0x8]`/`[+0x4]`→0x5C6A80 逐成员释放（0x5C5F4E–0x5C5FC3） |
| 0x5C5FD0 | **复合包装对象析构（非 deleting，146 字节）**：`[this]=0xB0C460` 后同 0x5C5F40 流程，末尾置 `[this]=0xB0C4B4`；`arg&1` 时 delete(this, 0x1C) |
| 0x5C6070 | **0x1C 对象成员释放（146 字节）**：逐槽位清零并释放——`[+4]/[+8]`→0x5C6A80、`[+0xC]`→0x5C6A10、`[+0x10]`→0x5C6AE0、`[+0x14]`（0xC 字节含 `[edi+8]` 0x20 子块：0x42B260 + delete）——末尾 `[+0x18]=1`（0x5C6074–0x5C60F9） |
| 0x5C6110 | **区间表取值（23 字节）**：`[this+4]==0` 返回 `[this+0x18]` 默认值；否则经 `[this+0x14]` 区间表：大小 `[eax+0x10]`，索引 `size-2`，双基址寻址 `[eax]`/`[eax]+[eax+0x18]`，索引超 `[esi]` 时加 `[esi+4]` 偏移——按位置查样式值 |
| 0x5C6130 | **区间表取值（前驱索引）**：同 0x5C6110 族但索引 `size-1`，越界返回 0（0x5C613B–0x5C6170） |
| 0x5C61E0 | **累计位置计算（ret 4）**：`0x5C6180(this, arg8)` 取区间数，`0x5C67D0(this, arg8)` 取基值，求和后 `-1`（0x5C61E5–0x5C61FC） |
| 0x5C6210 | **位置→区间索引（ret 4）**：`[this+4]==0` 直接返回 arg8；arg8>0 时 0x5C6130 查上界：超界则再查后 0x58DE30(`[this+0x14]`, 查得值)，否则 0x58DE30(`[this+0x14]`, arg8)——双层换算 |
| 0x5C6270 | **逐字符处理循环（ret 8）**：`i<argC` 时循环 0x5C6F10(this, arg8+i)（0x5C6286–0x5C6295） |
| 0x5C62A0 | **重复处理循环（ret 8）**：argC 次循环 0x5C7060(this, arg8)（0x5C62B2–0x5C62BD） |
| 0x5C62D0 | **链表+区间表双层定位（163 字节）**：沿 `[this+4]` 节点链——每节点经 `[node+8]` 区间表算累计位置（`[eax+0x10]` 大小、双基址 `[eax]`/`[eax+0x18]`），找到覆盖 arg8 的节点后 0x58DE30 转内层索引，再按 SSO 三段寻址（`[esi]`/`[esi+0xC]`/`[esi+0x18]`，负值内联 `+0xC`）取条目（0x5C62E0–0x5C6353） |
| 0x5C6440 | **区间标志查询（187 字节）**：`[this+4]==0` 返回 0；遍历区间表（计数 `[eax+0x10]-1` 起步），SSO 三段寻址取字节判定——按索引查布尔标志 |
| 0x5C6500 | **取元素（ret 4，20 字节）**：`0x5C6950([this+0x10], arg8)` 后返回 `[eax]`——容器下标访问包装 |
| 0x5C6520 | **字符串查找/比较（306 字节，SEH）**：0x5C6C60(this) + 0x5C6950(`[this+0x10]`, arg8) 取目标串；argC 非空时内联 strcmp（双字节步进比较，`sbb/or` 归一 -1/0/1，0x5C6570–0x5C6595）——按名定位元素 |
| 0x5C6660 | **位置属性谓词（ret 4）**：`[this+4]==0` 返回 1；否则 `[this+8]` 节点 0x58DE30 转索引后按 SSO 三段寻址取字节 `==1` 判定（0x5C6679–0x5C66A6） |
| 0x5C66C0 | **位置属性设置（135 字节）**：`[this+4]==0 && !argC` 走默认；0x5C6C60 前置后同族 0x58DE30 + SSO 寻址写目标（0x5C66D8–0x5C6712） |
| 0x5C6750 | **按属性扫描（116 字节）**：`[this+4]==0` 跳过；0x58DE30 转索引 + SSO 取字节：属性为 0 时返回 arg8，非 0 继续后续区间（0x5C675D–0x5C67A2）——查找下一满足条件的位置 |
| 0x5C67D0 | **按位置取 dword（ret 4）**：`[this+4]==0` 返回 1；否则 `[this+0xC]` 节点 0x58DE30 转索引后 `[eax]+edx*4` 取 dword（0x5C67E2–0x5C6811） |

> 八十五批累计 2,553 条人工语义；`documented` 3,401 → **3,437**，`derived` 降至 **200**。

### 16.85 批次 86：Scintilla SplitVector / SparseVector、ContractionState<int> 槽 18-19、LineLayout 与 ScreenLine 访问器族（30 条）

本批 `0x5C6830`–`0x5C83C0`，RTTI 直读确定类身份：**0xB0C460 = `.?AV?$ContractionState@H@?A0x6ad30635@@`**（匿名命名空间模板实例，28 槽 vtable）、**0xB0C4B4 = `IContractionState@Scintilla`**、**0xB0C540 = `LineLayout@Scintilla`**（6 槽）、**0xB0C508 = `ScreenLine@Scintilla`**（11 槽）、**0xB0C538 = `LineLayoutCache@Scintilla`**；覆盖 SplitVector 容器原语（插入/删除/拆分点搬移/扩容）、SparseVector 删除与懒建、LineLayout 构造/析构/Resize/字符表访问、ScreenLine 虚函数访问器与缓存析构。

- **SplitVector 原语**：`0x5C7390` 移出并置空单元素（双基址 `[this]+idx*4` / `[this+0x18]+idx`）；`0x5C7400` 插入一元素（越界只回传 `*out`；成功 `[+0x10]+1`、`[+0x14]+1`、`[+0x18]-1`）；`0x5C7640` 拆分点搬移（右移/左移逐元素，被覆盖元素 0x66EE0B 释放，末尾 `[+0x14]=arg`）；`0x5C7570` 容量倍增（**0xAAAAAAAB shr 2 = ÷6** 估元素数、`[+0x1C]` 倍增、`0x3FFFFFFF` 上限，负长度抛字面量 **0xB0AD6C `"SplitVector::ReAllocate: negative size."`**，0x5C7616）；`0x5C77D0` 释放缓冲并重置三指针（≥0x1000 按块头回退）。
- **SparseVector**：`0x5C6C30` 删除 helper（0x5C7390 + 0x66EE0B）；`0x5C7A90` DeleteAt/DeleteRange（0x58DE30 索引换算 + 0x58DF40 收缩；仅剩 1 条时整体清空并 `[+0x1C]=8` 重分配）；`0x5C78A0` 8 字节共享句柄构造（0x5C79F0 建 0xC 内层 + 0x5C74A0 挂接 + 0x58E130/0x58E190 插 2 元素）；`0x5C74A0` 0xC 字节块移动赋值（旧 `[edi+8]` 0x20 子块经 0x42B260 析构）。
- **ContractionState<int>**：`0x5C6830`（槽 18，`ret 8`，(line,value) 设置——未建 runs 时 value==1 直接 false，上限 `[+0x18]` 或区间表末索引，同值短路，`0x58DFA0` 拆区间后 `0x66C940` 写入）；`0x5C68C0`（槽 19，清空但**保留行数**的 Clear）；`0x5C68F0` 工厂（`new(0x1C)` + vtable 0xB0C460 + `[+0x18]=1`）。
- **LineLayout**：`0x5C7D00` 构造（`[+0xC]=[+0x14]=-1`、`[+0x4C]=0x7FFFFFF`、`[+0x50]=1`，末尾 Resize）；`0x5C7E70` Resize（`new[] arg+1` 三块 chars/styles/positions，`(arg+2)*4` 带 `seto` 溢出检测，`[+0x40]` 经 0x5CA290/0x5CA110 扩容）；`0x5C7FA0` Free；`0x5C7E10` 析构（`[+0x40]` 交 0x5C99B0）；`0x5C8020` CharAt/CellAt（`pos<[+0x50]` 取 `[+4][pos]` 否则 `[+0x18]`）；`0x5C8050` CellRangeAt（(start,next) 二元组，调用点 0x5D7277）。
- **ScreenLine / 缓存**：`0x5C8250` 槽 0 取 (窗口位置, 长度)、`0x5C8270` 槽 1 取长度、`0x5C82E0`/`0x5C82F0`/`0x5C8300` 槽 3/4/5 x87 取宽度/高度/基线、`0x5C8310` 槽 6 int→float、`0x5C8330`/`0x5C8350` 槽 7/8 视觉序条目（8 字节步长）/条目宽度（4 字节 float）；`0x5C8210` ScreenLine deleting 析构（delete 0x24）；`0x5C83C0` LineLayoutCache deleting 析构（0x5C83F0 主体：`[+8]..[+0xC]` 逐元素 vcall 槽 1 释放）。

| addr | 人工语义（批 86） |
|---|---|
| 0x5C6830 | **IContractionState/<->ContractionState<int> vtable 0xB0C460 槽 18**（`ret 8`，(line, value) 二元设置）：`[this+4]==0`（可见性 runs 未建）时 `value==1` 直接返回 false（0x5C6844），上限取 `[this+0x18]`（行数）；否则上限取 `[this+0x14]`→`[+8]`→`[+0x10]-2`（区间表末索引）；`line>=上限` 返回 false（0x5C685D）。随后 `0x5C6C60(this)` 懒建 runs → `0x5C67D0(this,line)` 取当前值，等于 value 则返回 false（无变化短路，0x5C686E）；`0x5C62D0(this,line)` 查区间标志为真时 `0x58DFA0` 拆区间（0x5C687A–0x5C688F），最后 `0x66C940(&tmp, line, value, 1)` 写入 run 表并返回 true |
| 0x5C68C0 | **ContractionState<int> vtable 槽 19 —— 清空但保留行数（47 字节）**：先缓存行数（`[this+4]==0` 取 `[this+0x18]`，否则由 `[this+0x14]`→`[+8]`→`[+0x10]-2` 算出，0x5C68C4–0x5C68E1）；调 `0x5C6070` 清空全部 5 个成员（该函数末尾把行数复位为 1，0x5C60F9）；再把缓存行数写回 `[this+0x18]`（0x5C68E9）——**保留行计数的 Clear**，供复制/重建前使用 |
| 0x5C68F0 | **ContractionState<int> 工厂（94 字节）**：`new(0x1C)`（0x66EDD3）后写 vtable **0xB0C460**（0x5C6908，RTTI 直读证实为 `?$ContractionState@H@?A0x6ad30635@@`），`[+4..+0x14]=0`、`[+0x18]=1`（初始 1 行）、`*out=obj`；分配失败写 `*out=0`（0x5C6941）——对应 Scintilla `CreateContractionState()`，调用点 0x58EDF8/0x58EE05/0x5BBD9A/0x5BBDA7/0x5C5F03/0x5C5F21 |
| 0x5C6C30 | **SparseVector 元素删除 helper（48 字节，`ret 4`）**：`ecx=[this+4]`（runs 容器），`0x5C7390(container, idx, &local)` 把元素移出并置空，`local` 非零时 `0x66EE0B` 释放（0x5C6C4D–0x5C6C57）——从 SparseVector 删除并销毁单元素；调用点 0x5C71AA |
| 0x5C7390 | **SplitVector::DeleteOne（移出并置空，109 字节，`ret 8`）**：`idx<[this+0x14]`（拆分前长度）走双基址寻址 `[this]+idx*4`（0x5C73A1），否则走 `[this+0x18]+idx` 段（0x5C73CF–0x5C73D6）；把 `*out` 旧值搬入槽位、`*out=0`，槽位原值非零则 `0x66EE0B` 释放——元素所有权交换式删除；调用点 0x5C6B3E/0x5C6C45/0x5C711A/0x5C715C/0x5C7231/0x5C7268/0x5C7335/0x5C7351/0x5C7AE7/0x5C7B1E（SparseVector 与 RunStyles 两族共用） |
| 0x5C7400 | **SplitVector::InsertOne（158 字节，SEH）**：`idx<0 || idx>[this+0x10]`（总长）越界仅回传 `*out` 不动容器（0x5C7430–0x5C7437）；否则 `0x5C7570(1)` 预留一元素 → `0x5C7640(idx)` 把拆分点移到 idx → 以 `[this]+[+0x14]*4` 为目标做 `*out` 与槽位交换（0x5C7448–0x5C746F）→ `[+0x10]+1`、`[+0x14]+1`、`[+0x18]-1`（0x5C7472–0x5C7478）；调用点 0x5C737B |
| 0x5C74A0 | **0xC 字节共享块移动赋值（91 字节，`ret 4`）**：自赋值直接返回（0x5C74A9）；取 `arg` 的内容并置 0，旧值 `edi` 非零时先释放其 `[edi+8]` 指向的 **0x20 字节子块**（`0x42B260` 析构 + `0x7B6DF6` delete(0x20)），再 `delete(edi, 0xC)`（0x5C74BE–0x5C74E0） |
| 0x5C7570 | **SplitVector::EnsureLength（198 字节，`ret 4`）**：`[+0x18]`（尾部长度）已大于 arg 直接返回；否则按「`([+4]-[0])/4` 元素数 × 2/3 ÷ 4」（魔数 **0xAAAAAAAB** + `shr edx,2`，即 ÷6）反复倍增 `[+0x1C]` 直到足够（0x5C759E–0x5C75BD）；新长度 = 元素数 + `[+0x1C]` + arg，为负则抛 **"SplitVector::ReAllocate: negative size."**（字面量 **0xB0AD6C** 直读，0x5C7616；0x41D4F0 构造异常对象、0xB7F64C 为类型描述、0x9E718A 抛出）；超 `0x3FFFFFFF` 走 0x412660；扩容经 0x5C7640 腾位 + 0x5C7BE0 重分配（0x5C75C6–0x5C7608） |
| 0x5C7640 | **SplitVector 拆分点搬移（191 字节，`ret 4`）**：把拆分点 `[+0x14]` 调整到 arg；arg 更大时把 `[+0x14]..[+0x14]+[+0x18]` 的尾部逐元素右移（0x5C76B7–0x5C76EB），更小时逐元素左移（0x5C766B–0x5C76A3）；每次搬移先 `*src=0` 再写目标、被覆盖元素非零则 `0x66EE0B` 释放；结束时 `[+0x14]=arg`（0x5C76AD / 0x5C76F5） |
| 0x5C77D0 | **向量释放并重置三指针（123 字节，`ret 0xC`）**：`[0]` 非零时遍历 `[0]..[+4]` 逐元素 `0x66EE0B` 释放（0x5C77E5–0x5C77F9）；总字节数总量 `([+8]-[0]) & ~3` 且 ≥ **0x1000** 时按块头（`[esi-4]` 记录的偏移）回退指针再 delete（0x5C7806–0x5C7821），否则直接 delete；随后写 `[0]=arg8`、`[+4]=arg8+argC*4`、`[+8]=arg8+arg10*4`（0x5C7829–0x5C783D）；调用点 0x5C77B0/0x5C7CAF/0x5CAE79 |
| 0x5C78A0 | **8 字节共享句柄构造 + 双槽预置（333 字节，SEH）**：`new(8)`，`[0]=0`、`[+4]=0`（0x5C78EB–0x5C78F4）；`0x5C79F0(&tmp, 8)` 造 0xC 字节内层（0x58E220 以 8 初始化），`0x5C74A0` 装入 `[0]` 并释放临时值（0x5C7910–0x5C796F）；`0x66D4A0` 取共享实现交换进 `[+4]`（旧值 0x66D3C0 释放）；若共享实现 `[+0x10]>=0`：`0x58E130(2)`、`0x58E190(0)` 后对 `[0]` 的 `body+[+0x14]` 处 **memset 2 字节**（`0x9E7030`，0x5C7996–0x5C79A9），并 `[+0x10]+=2`、`[+0x14]+=2`、`[+0x18]-=2`——插入两元素占位；调用点 0x5C6C9A/0x5C6CC9（runs 懒建时造前两个成员） |
| 0x5C79F0 | **0xC 字节向量对象工厂（153 字节，SEH）**：`new(0xC)`（0x66EDD3），`[0]=[+4]=[+8]=0`，`0x58E220(obj, *arg)` 以参数（初始容量）初始化，`*out=obj`（0x5C7A4D–0x5C7A59）；失败写 `*out=0`；调用点 0x5C6D84/0x5C6EAF（runs 懒建 `[+0xC]/[+0x10]/[+0x14]`）与 0x5C790B（0x5C78A0 内部）、0x66C804 |
| 0x5C7A90 | **SparseVector::DeleteAt/DeleteRange（322 字节，`ret 8`）**：`0x58DE30([this], pos)` 换算条目索引 esi（0x5C7A9F–0x5C7AD3，越界返回 0）；命中则 `0x5C7390([this+4], esi, &tmp)` 移出元素并释放 tmp（0x5C7AD5–0x5C7B36）；随后 `0x58DF40([this], esi)` 收缩分区；若 `esi==0 && [this+0x10]==1`（仅剩 1 条）则整体清空：逐元素 `0x66EE0B`、重置 `[+0x10]=0`、`[+0x14]=0`、`[+0x18]=0`、`[+0x1C]=8` 并 0x5C7700 重分配（0x5C7B56–0x5C7BB9）；否则 `0x5C7640(esi)` 腾位、`[+0x10]-1`、`[+0x18]+1`（0x5C7BBD–0x5C7BC8）；调用点 0x5C702F |
| 0x5C7D00 | **LineLayout 构造函数（212 字节，`ret 4`；vtable 0xB0C540 = `?AVLineLayout@Scintilla@@`）**：写 vtable，`[+4]=0`、`[+8]=0`、`[+0xC]=0xFFFFFFFF`（无效位置）、`[+0x10]=0`(byte)、`[+0x14]=0xFFFFFFFF`、`[+0x18..+0x48]=0`、`[+0x4C]=0x7FFFFFF`（无限宽度）、`[+0x50]=1`（最少 1 字符），末尾 `0x5C7E70(arg8)` 按初始字符数分配（0x5C7D29–0x5C7DBB）；调用点 0x5C86A8/0x5C8730（LineLayoutCache 0xB0C538）与 0x5DE357 |
| 0x5C7DE0 | **LineLayout deleting 析构（35 字节，`ret 4`；vtable 0xB0C540 槽 0）**：`0x5C7E10` 主体后 `arg&1` 时 `delete(this, 0x58)`（0x7B6DF6，0x5C7DF1–0x5C7DF9） |
| 0x5C7E10 | **LineLayout 析构主体（91 字节）**：先写 vtable 0xB0C540，`0x5C7FA0` 释放 `[+0x30]/[+0x34]/[+0x38]/[+4]`；`[+0x40]` 交由 **0x5C99B0**（BidiData 析构：释放 `[+0xC]` 引用的 8 字节元素向量）；再依次 `0x66EE0B` 释放 `[+0x38]/[+0x34]/[+0x30]`、最后 `[+4]`（0x5C7E2B–0x5C7E6A） |
| 0x5C7E70 | **LineLayout::Resize(lenChars)（289 字节，`ret 4`）**：`arg<=[this+0x14]` 直接返回；否则 `0x5C7FA0` 释放旧数组，`new[](arg+1)`（0x66EE10）三块并 `0x9E7030` 清零：`[+0x30]`（arg+1 字节）、`[+0x34]`（arg+1 字节）、`[+0x38]`（(arg+2)*4 字节，`mul 4` + `seto` 溢出检测，0x5C7F10–0x5C7F23）；`[+0x40]` 经 **0x5CA290**（8 字节元素向量，`[+4]-[0]>>3`）与 **0x5CA110**（4 字节元素向量）按 arg+1 扩容，末尾 `[+0x14]=arg`（0x5C7F85）——分配 chars/styles/positions 等数组；调用点 0x5C7DBB |
| 0x5C7FA0 | **LineLayout::Free（117 字节）**：逐槽取出 `[+0x30]`、`[+0x34]`、`[+0x38]`、`[+4]`，先置 0 再 `0x66EE0B` 释放；`[+0x40]` 取出置 0 后 `0x5C99B0` 释放（0x5C7FA3–0x5C8014）；调用点 0x5C7E19（析构）/0x5C7E85（Resize）/0x5DE996 |
| 0x5C8020 | **LineLayout::CharAt/CellAt(pos)（42 字节，`ret 4`）**：`pos<=0` 返回 0；`pos<[+0x50]`（字符数）且 `[+4]`（dword 数组）非零时返回 `[+4][pos]`，否则返回 `[+0x18]`（越界默认槽）——按列取字符/单元；调用点 0x5D6F95、0x5D700A、0x5D77BA、0x5D77D8、0x5DA4A5、0x5DA50A、0x5DA588（EditView 绘制/命中） |
| 0x5C8050 | **LineLayout::CellRangeAt（113 字节，`ret 0xC`，返回 (start,next) 二元组到 `*out`）**：`i<0` → next=0；`i<[+0x50]-1` 且 `[+4]` 非零 → next=`[+4][i+1]`；否则按 arg10(=0/1) 取 `[+0x1C]` 或 `[+0x18]` 兜底（0x5C8057–0x5C807F）；start：`i<=0` → 0，否则 `i<[+0x50]` 时 `[+4][i]`，再否则 `[+0x18]`（0x5C8082–0x5C80B7）——按列取相邻单元边界；调用点 0x5D7277（EditView 坐标换算） |
| 0x5C8210 | **ScreenLine deleting 析构（36 字节，`ret 4`；vtable 0xB0C508 = `?AUScreenLine@Scintilla@@` 槽 10）**：写 vtable 0xB0C508，`arg&1` 时 `delete(this, 0x24)`（0x5C8222–0x5C822A） |
| 0x5C8250 | **ScreenLine 槽 0 —— 取行首坐标对（27 字节，`ret 4`）**：`[ecx+4]` 为 LineLayout，`[ll+0x30]`（position 数组首址）+`[ecx+8]`（窗口起点偏移）写入 `*out`，`*out+4=[ecx+0xC]`（长度）（0x5C8253–0x5C8264）——返回 (窗口内位置, 长度) |
| 0x5C8270 | **ScreenLine 槽 1 —— 取长度（4 字节）**：`mov eax,[ecx+0xC]; ret`（0x5C8270–0x5C8273） |
| 0x5C82E0 | **ScreenLine 槽 3 —— 取宽度（4 字节）**：`fld dword [ecx+0x10]`（0x5C82E0–0x5C82E3），x87 单精度返回 `XYPOSITION` |
| 0x5C82F0 | **ScreenLine 槽 4 —— 取高度/行距（4 字节）**：`fld dword [ecx+0x14]`（0x5C82F0–0x5C82F3） |
| 0x5C8300 | **ScreenLine 槽 5 —— 取基线（4 字节）**：`fld dword [ecx+0x1C]`（0x5C8300–0x5C8303） |
| 0x5C8310 | **ScreenLine 槽 6 —— 取整数字段转浮点（17 字节）**：`fild dword [ecx+0x20]` → `fstp [ebp-4]` → `fld [ebp-4]`，即 int→float 后返回（0x5C8314–0x5C8320） |
| 0x5C8330 | **ScreenLine 槽 7 —— 双向文本视觉序条目（24 字节，`ret 4`）**：`[ecx+4]`=LineLayout，`[ll+0x40]`=BidiData，`[bidiData+0]`=VisualData 向量首址，指针 = `首址 + ([ecx+8]+arg)*8`（8 字节步长）（0x5C8333–0x5C8341）——按显示序号取视觉条目 |
| 0x5C8350 | **ScreenLine 槽 8 —— 取视觉条目宽度（25 字节，`ret 4`）**：`[ll+0x40]`→`[+0xC]`（float 数组），`fld [base + ([ecx+8]+arg)*4]`（0x5C8353–0x5C8362） |
| 0x5C83C0 | **LineLayoutCache deleting 析构（35 字节，`ret 4`；vtable 0xB0C538 = `?AVLineLayoutCache@Scintilla@@`）**：`0x5C83F0` 主体（把 `[+8]/[+0xC]` 间元素逐个 vcall 槽 1 释放后 `[+0xC]=[+8]`，再释放缓存数组）后 `arg&1` 时 `delete(this, 0x20)`（0x5C83D1–0x5C83D9） |

> 八十六批累计 2,583 条人工语义；`documented` 3,437 → **3,470**，`derived` 降至 **169**。

### 16.86 批次 87：LineLayoutCache 失效/哈希/释放、DBCS 码点宽表、std::map 红黑树与 LineTabstops 全族（30 条）

本批 `0x5C8490`–`0x5CB7D0`。**RTTI 直读更正批 86 叙述**：`0xB0C540` 的 LineLayout vtable **仅 1 槽**（slot0=0x5C7DE0），其后 `0xB0C548` 是独立虚表 **`.?AVLineTabstops@Scintilla@@`**（4 槽：slot0=0x5CAEC0、slot2=0x5CBD80、slot3=0x5CBD90、slot4=0x5CBE40）——批 86 中记为 "LineLayout 6 槽" 有误，槽 2/3/4/5 实属 LineTabstops（LineLayoutCache 多重继承第二基类即 LineTabstops，两虚表同址）。台账 size 低估复核：`0x5C8DD0` 台账 0x677，段真实范围 **0x5C8DD0–0x5C9646**（629 指令，内联 0x5C9080 比较器与 0x5950A0/0x595120 DBCS 判定/文本测量）。字面量 ASCII 直读：**0xAE70D4 = "map/set<T> too long"**（0x5CA955 引用）。

- **LineLayoutCache 缓存管理**：`0x5C8490` 按级别强制失效（`arg==-1` 或 `[this+4]==arg` 短路；变化时`[+8]..[+0xC]` 逐元素 vcall 槽 0 释放后 `[+0xC]=[+8]`）；`0x5C8DD0` 布局重算主体（**双探针哈希：乘数 0xF4243=1000003** 主探针 `hash*0xF4243^n div`、第二探针 `hash*0x25 div`，`cmowa` 按 `word [bucket+2]` 最近使用数取较旧者；比较器 0x5C9080 `ret 0x10`——doc 高/低 16 位 + 指针 memcmp；代码页分支 0x3A4(932)/0x3B5(949)/0x3B6(950)/0x551(1361) 按 trail 字节 0x3F/0x7F/0xFD/0xFF 判定 DBCS 字符数；≥0x12C(300) 长行走 0x595120 测量 + 0x5C93F5–0x5C94A9 SSE movups/addps 批量填充位移）；`0x5C9130`/`0x5C9200`/`0x5C9660` 释放/收缩/清空（0x5C91A0 清桶、0x5C9BD0 桶数收缩、≥0x1000 块头校验）；`0x5C9980` 槽区间逐个虚析构；`0x5C99B0` BidiData/缓存复合析构（4 字节元素区 + 8 字节元素向量 vcall(0) + `delete(edi, 0x18)`）；`0x5C9AC0` 释放 thunk（内联 0x5C9AE0 `new[](edx*4)` 带溢出检查、0x5C9B40 rep stosd word 填充）；`0x5C8970` 按码点查表（`shl edx,8` 大端式组包 1–4 字节，0x4C15F0 map 查找命中返回 `found+0x14`）。
- **std::map 红黑树（StyleMetric 键表）**：`0x5CA510` 节点构造（new 0x18、SSO 短串初始化，失败 bad_alloc）；`0x5CA840` 插入+再平衡（**size ≥ 0x5D1745C 抛 "map/set<T> too long"**；0x41F6D0 左旋/0x41F730 右旋，父/叔节点判色）；`0x5CAAC0` operator[] 取值或默认构造；`0x5CABB0` 整树深拷贝；`0x5CACF0` 栈对齐 thunk 转发 0x412930；`0x5CA500` 节点标志复位。
- **LineTabstops（vtable 0xB0C548）**：`0x5CAEC0` 析构（0x5CC1B0 清区间、`[+0x10]` 桶表逐桶释放+delete(0xC)、0x5CC720 清内层 map、`arg&1` 时 delete(0x24)）；`0x5CAF50`/`0x5CB650` Clear（清至末元素）；`0x5CAF60` InsertLines（0x5CC0B0 平移 + 0x5C7570 预留 + 末槽 0x599FA0 释放落位）；`0x5CB000` InsertCharacter（先拆行再插 1）；`0x5CB0B0` 行拆分/映射搬移（gap buffer 双基址、new(4) 交换入槽、链表插接）；`0x5CB660` DeleteLines/SplitVector::DeleteRange（平移+尾部搬移+槽位置 0 释放）；`0x5CB700` ClearBefore 槽释放；`0x5CB430` 区间重建重置（容量复位 8）；`0x5CB480` GetValueAt（缺省 **0x400** tab 宽）；`0x5CB500` SetValueAt（0x2000 标志位跨槽维护）；`0x5CB5B0` 区间截断搬移；`0x5CB630` Resize（0x58E3F0 扩容）；`0x5CB760` `word [ptr]==0x100` header 判定；`0x5CB7D0` `movsx word` 取 tab 宽。

| addr | 人工语义（批 87） |
|---|---|
| 0x5C8490 | **LineLayoutCache 槽失效 Invalidate（57 指令，`ret 4`）**：`arg==-1` 或 `[this+4]==arg` 短路直接返回（0x5C8493–0x5C84A8）；变化时 `[this+4]=arg`（0x5C84B6），把 `[this+8]..[+0xC]` 间元素逐个 `vcall [elem][0](1)`（槽 0 释放，0x5C84BD–0x5C84E5）后 `[+0xC]=[+8]`（0x5C84EE）——按级别强制失效/清空对应缓存槽；`[+0x10]` 桶数组与 `[+0x14]` 计数不动 |
| 0x5C8970 | **按码点查宽度/样式表（68 指令，`ret 8`）**：内联 UTF 风格组包——`word [ebx+first*2+8]` 判字符已处理（0x5C8985），`shl edx,8` 大端式把 1–4 字节合成码点（0x5C899C–0x5C89D8）；`0x4C15F0` map 查找，命中返回 `found+0x14` 否则 0（0x5C8A2C–0x5C8A43）——DPI/样式 per-码点查表 |
| 0x5C8DD0 | **LineLayoutCache::GetLev? 实为布局重算主体（段真实范围 0x5C8DD0–0x5C9646，629 指令；台账 size 0x677 低估，内联 0x5C9080 比较器）**：双探针哈希——乘数 **0xF4243=1000003**（0x5C93 前后主探针 `hash*0xF4243^n` div 桶数），第二探针 `hash*0x25` div（0x5C8F00–0x5C8F19）；`cmowa` 按 `word [bucket+2]`（最近使用数）取较旧者。比较器内联于 **0x5C9080**（`ret 0x10`）：`[bucket+0]`=doc 高 16 位=arg8、`[bucket+1]` 低 16 位=arg10、`[bucket+4]` 指针与 argC memcmp（长度 `[ebx+1]`），命中后逐元素 `[dest+i]=[elem-ecx+...]` 回填。扫描循环内联 `0x5950A0`（DBCS lead 判定）与代码页分支：`[pView+0x1f4]` 比较 0x3A4(932)/0x3B5(949)/0x3B6(950)/0x551(1361)，按 next byte 的 0x3F/0x7F/0xFD/0xFF 等 DBCS trail 范围判定字符数；`0x5C9348` 起 ≥0x12C(300) 长行分支调 `0x595120` 文本测量，0x5C93F5–0x5C94A9 SSE（movups/addps）批量加位移双字节填充；调用 0x5C8970 查表、0x58BAF0、0x5C91A0x2/0x5C9BD0（缓存整理）、0x5CA4A0 释放旧布局、9EA02F 越界、0x66EE0B delete |
| 0x5C9130 | **LineLayoutCache 释放/析构族（63 指令，`ret 0`）**：`0x5C91A0` 前置（清桶置 `[+0xC]=1`、`[+0x10]=1`，遍历 `[0]..[+4]` 逐元素 `[esi+4]` 释放）+ `0x5CA4A0` + `[esi+8]-[esi]` ≥0x1000 块头校验后 0x7B6DF6 delete，三指针清零（0x5C9156–0x5C9188） |
| 0x5C9200 | **LineLayoutCache 桶数组按量收缩包装（21 指令，`ret 4`）**：`0x5C91A0` 前置 + `0x5C9BD0(arg8)` 主体——FreeDeleter/减少桶数（SEH，`([edi+4]-[edi])>>3` 桶计数） |
| 0x5C9660 | **批量清空桶数组（41 指令，`ret 8`）**：`argC` 次 8 字节清零 `*(void**)p=0` 后 `0x5CA4A0`——置空整段桶指针再释放数组本体 |
| 0x5C9980 | **槽区间逐个虚析构（35 指令，`ret 8`）**：`[esi]..[edi]` 逐元素 `vcall [eax](1)`（槽 0/1 释放）——释放两指针之间的对象序列（destructor pass） |
| 0x5C99B0 | **BidiData/缓存复合析构（259 指令，`ret 4`，SEH）**：`[edi+0xC]`（4 字节元素，`[edi+0x14]-[edi+0xC]` >>2 字节）先释放；`[edi]..[edi+8]`（8 字节元素向量）逐元素 `vcall [eax](0)` 后释放（≥0x1000 块头校验）；末尾 `delete(edi, 0x18)`——含两段数组与内嵌向量（vcall@0xA17770 池校验） |
| 0x5C9AC0 | **释放包装 thunk（16 指令，`ret 8`）**：`0x5CA4A0(arg8, argC)`——把两参数转交给桶/元素释放原语（0x5C9AC6–0x5C9ACA），紧邻的段内内联子函数 **0x5C9AE0**（`new[](edx*4)`，`mul/seto/neg` 溢出检查 + `0x9E7030` 清零，失败置 `[esi]=0`）与 **0x5C9B40**（`(hi-lo)/2+1` 个 word 的 rep stosd/stosw 填充）为该族的数组分配/填充实现 |
| 0x5CA500 | **map 节点标志复位（11 指令）**：`byte [arg8]=0`——树节点 _Nil/颜色类小操作（`ret`，ecx 即地址） |
| 0x5CA510 | **std::map 节点构造（113 指令，`ret 0x10`，SEH@0xA31D70）**：`0x437780`（new 0x18 节点）→ 从 `argC`/`arg10` 拷贝键与值（`[+0x10]=0`、`[+0x14]=0xF`、`[+0]=0` 短字符串 SSO 初始化，0x5CA566–0x5CA574）→ `0x413550` / `0x5CA840` 树插入；失败路径 0x4A9670 + 0x9E718A（bad_alloc）——map<_Kty,_Ty> _Buynode |
| 0x5CA840 | **std::map 红黑树插入+再平衡（231 指令，`ret 0x14`）**：`[ecx+4]` ≥ **0x5D1745C**（97537756）抛 "map/set<T> too long"（0x5CA955 引 0xAE70D4 ASCII 直读）；`[ecx+4]+1` 计数、`[ebx+4]=arg10` 接链；argC 头/尾插入分支（0x5CA874–0x5CA893）后 `byte [eax+0xC]` 颜色旋转再平衡（0x5CA893–0x5CA939：0x41F6D0/_Rotate_left、0x41F730 右旋、0x5CA8A3–0x5CA8B8 父/叔节点判色，末 `_Nil` 头节点置根）；0x5CA94D 分支为 insert_unique 已存在时仅回传位置——_Tree::_Insert |
| 0x5CAAC0 | **map operator[] 取值或默认构造（139 指令，`ret`，SEH@0xA31DD8）**：键空/根空 → `[edi]=edx` 头部哨兵；否则 strcmp 风格下行定位（0x5CAB11 strlen），命中回传值地址，未命中抛/构造路径——map<string,V> 的 _Tryfl 折叠查找 |
| 0x5CABB0 | **map<string,_Ty> 拷贝赋值/节点复制（312 指令，SEH@0xA31E10，8 字节栈对齐）**：自 `ebx+8` 源串strlen（0x5CABF9–0x5CAC05），逐节点 `new(0x66EDD3 类)` 复制键值并重链（0x5CAC07–0x5CACCE）——深拷贝整树（_Copy_imp） |
| 0x5CACF0 | **thunk 转发（21 指令，`ret`）**：8 字节栈对齐后 `push` 原 4 参转发 `0x412930`——栈校准 thunk |
| 0x5CAEC0 | **LineTabstops 析构（109 指令，`ret 4`，SEH；vtable 0xB0C548 = .?AVLineTabstops@Scintilla@@，slot0）**：`[this]=0xB0C548` 后 `0x5CC1B0(this+4, 0, [+0x14])` 清 SplitVector 区间（0x5CAEEE–0x5CAEFC）；`[this+0x10]`（XHashMap 桶表）非空时 `0x42B260` 逐桶释放 + `0x7B6DF6 delete(0xC)` （0x5CAF01–0x5CAF17）；`0x5CC720(this+4)` 清内层 map；`arg&1` 时 `delete(this,0x24)`、否则复位 `[this]=0xB0BEA4`（基类 0xB0BEA4）——**更正批 86：该地址曾记 LineLayout 槽 2，实为 LineTabstops 虚析构，LineLayout vtable 仅 1 槽（0x5C7DE0）** |
| 0x5CAF50 | **LineTabstops Clear（14 指令）**：`push [ecx+0x14]; add ecx,4; push 0; call 0x5CC4E0`——清至末元素（Clear 至 lineCount） |
| 0x5CAF60 | **LineTabstops InsertLines（150 指令，`ret 4`，SEH@0xA31E68）**：`[this+0x14]`（行数）非零才动作；`0x5CC0B0(this+4, arg8)`（StepInserted/平移）后 arg8 ∈ [0, `[+0x10]`] 校验、`0x5C7570(1)` 预留、末槽非空则 `0x599FA0` 释放旧元素再落位（`[+0x10]+1`、`[+0x14]+1`、`[+0x18]-1`，0x5CAFDA–0x5CAFE0）——SplitVector 行插入平移 |
| 0x5CB000 | **LineTabstops InsertCharacter（33 指令，`ret 4`）**：`[this+0x14]` 非零时先 `0x5CB0B0(arg8-1)` 拆行（0x5CB014–0x5CB018），再 `0x5CC4E0(this+4, arg8, 1)` 插入 1——SplitText 插入字符分行 |
| 0x5CB0B0 | **LineTabstops 行拆分/映射搬移（251 指令，`ret 4`）**：`ebx=arg8+1` 越过 `[+0x18]` 用 `[+0x1C]` 偏移寻址（gap buffer 双基址，0x5CB0C5–0x5CB0D6）；`[slot]==0` 时 `new(4)`（0x66EDD3，失败置 0，0x5CB0FB–0x5CB118）交换入槽并 `0x599FA0` 释放旧值；`0x5CB168–0x5CB196` 链表搬移（node->next 插接后 `旧头=0`）；`0x5CB1B1–0x5CB1BE` 源槽清零释放——行分裂时 tabstop 映射二分搬移 |
| 0x5CB430 | **SplitVector 区间重建/重置（73 指令，`ret`）**：`ecx+4` 为基准，`[esi+8]!=[esi+4]` 时 `0x42B260`/`0x42B2C0` 释放并收缩，末尾 `[+0x10]=[+0x14]=[+0x18]=0`、`[+0x1C]=8`（容量 8）——vector 释放重置（RoomFor 重置） |
| 0x5CB480 | **LineTabstops GetValueAt（123 指令，`ret 4`）**：`[this+0x14]` 非零且 arg8<行数时双基址取槽值（`[edx+4]+esi*4` 或 `[edx+0x1C]` 偏移，0x5CB494–0x5CB4AF），否则 0x400（**缺省 tab 宽 1024**）；取值非默认时 `0x58E480/0x58E4F0` 校验区间、`0x5C9EC0` 复制值并 `[+0x10]+1`、`[+0x14]+1`、`[+0x18]-1` 落位——按行取 tab 宽（CopyFrom 包装） |
| 0x5CB500 | **LineTabstops SetValueAt（167 指令，`ret 4`）**：取槽值 `and 0x2000` 位（标志位，0x5CB531），`0x58E3F0(this+4, line, 1)` 设置；行尾（`edi==[+0x14]-1`）清前槽 0x2000（`and ~0x2000`，0x5CB547–0x5CB566），非行尾把标志 OR 回前槽（0x5CB577–0x5CB59E）——跨槽标志位维护 |
| 0x5CB5B0 | **LineTabstops ClearBefore/区间截断（113 指令，`ret 4`）**：`(hi-lo)/2+1` 个元素重排（`0x5CB5D3` 起），gap buffer 双基址逐槽搬移——删除前缀行映射 |
| 0x5CB630 | **LineTabstops Resize（13 指令，`ret 4`）**：`arg8 < [ecx+0x14]` 时 `0x58E3F0(ecx+4, arg8, 1)`——增长则 SplitVector 扩容到新行数 |
| 0x5CB650 | **LineTabstops Clear（7 指令）**：`push [ecx+0x14]; add ecx,4; push 0; call 0x5CC430`——全区间清空（DeleteRange 起点参数版） |
| 0x5CB660 | **LineTabstops DeleteLines / SplitVector::DeleteRange（134 指令，`ret 4`，SEH@0xA31E68）**：`0x5CC0B0(this+4, arg8)` 平移，`0x5C7570(1)` 预留校验，`0x5CB6C0` 起 gap buffer 尾部搬移、槽位 `[slot]=0` 后 `0x66EE0B` 释放元素（0x5CB6C0–0x5CB6E4），末尾 `[+0x10]+1`、`[+0x14]+1`、`[+0x18]-1`（0x5CB6E4–0x5CB6ED）——删行平移映射 |
| 0x5CB700 | **LineTabstops ClearBefore 槽释放（53 指令，`ret 4`）**：行数非零、arg8∈(0, 行数] 校验；`edi=arg8-1` 双基址定位槽，`[slot]` 非零则置 0 并 `0x66EE0B` 释放（0x5CB731–0x5CB746），再 `0x5CC430(edi, 1)` 删区间——按行删 tab 配置 |
| 0x5CB760 | **LineTabstops IsHeaderFlag/槽位判断（59 指令，`ret 4`）**：行数非零、arg8 ∈ [0, 行数) 校验；双基址取 `[slot]` 指针，非空则 `cmp word [ptr], 0x100` → `sete al`（0x5CB7A7–0x5CB7B7）——首字段==0x100 即 header 判定（getbool） |
| 0x5CB7D0 | **LineTabstops 取槽值（60 指令，`ret 4`）**：同 0x5CB760 前置校验，`movsx eax, word [ptr]`（0x5CB81C）——signed 16 位首字段返回（GetTabWidth 类） |

> 八十七批累计 2,613 条人工语义；`documented` 3,470 → **3,502**，`derived` 降至 **137**。

### 16.87 批次 88：LineTabstops 行槽访问器、SplitVector 扩容/释放家族、DecorationList/Decoration 与 BuiltinRegex 匹配 VM（31 条）

本批 `0x5CB830`–`0x5CE2B0`。**RTTI 直读（vtable-4→COL→+0xC TypeDescriptor→+8 名字）**：`0xB0C704/0xB0C708` = **`.?AV?$DecorationList@H@?A0xcdd61e17@@`**（匿名 ns，对象 0x30 字节，16 槽）；`0xB0C74C` = **`.?AV?$Decoration@H@?A0xcdd61e17@@`**（8 槽，对象 0x10 字节，析构时回写基类 vt `0xB0C698` = `.?AVIDecoration@Scintilla@@`）；`0xB0C6C4` = `.?AVIDecorationList@Scintilla@@`（接口桩）。**批 87 槽位编号微更正**：`0xB0C548`（LineTabstops）4 槽按 0 起算为 0=0x5CAEC0（析构）、1=0x5CBD80（Clear）、2=0x5CBD90（InsertLines）、3=0x5CBE40（删行槽）——批 87 所记 slot2/3/4 编号应整体减一。字面量 ASCII 直读：**0xB0AD6C = "SplitVector::ReAllocate: negative size."**（0x5CC636 引用）。调用者定位：0x5CB830/0x5CB890/0x5CBD20 ← 0x597FB8/0x5982A8（Editor 行 tab 描述符构造），0x5CBEA0 ← 0x5D5A1F，0x5CD9A0 ← 0x599B80/0x599BFB（BuiltinRegex 搜索循环）。

- **LineTabstops 行槽访问器**：`0x5CB830` 数据起点（gap 双段寻址返回 `body[line]+8`）、`0x5CB890` 数据尾（含 `word==0x100` header 判定，返回 `elem+8+*(elem+4)`）、`0x5CBD20` 数据字节长度（`*(elem+4)`）；`0x5CBD80` Clear（0x5CC1B0 整段删除）、`0x5CBD90` InsertLines（0x5CC000 平移+0x5CC270 扩容+0x5CC340 定位，槽内 0x42B260+delete(0xC)）、`0x5CBE40` 删行槽（元素析构+0x5CC1B0 删一）、`0x5CBEA0` 追加 tab 位置（槽空时 new(0xC)，`0x591540` lower_bound 定位、满则 0x411BB0 插入、否则 0x9E6AB0 右移腾位，有序去重）。**注意**：0x5CB830 族与 0x5CBEA0 族对同一 gap-buffer 槽使用两种元素视图（`{word 标志, dword 字节长, 数据@+8}` vs `vector<int>` begin/end/cap@+0/+4/+8），元素精确类型留待后续批次从构造点交叉确认（本批不臆断合并）。
- **SplitVector 扩容/释放家族**：`0x5CC120` operator[] gap 寻址（基址@+0、gap 起点@+0x14、gap 长@+0x18）；`0x5CC270`/`0x5CC590` ReAllocate（**0xAAAAAAAB shr2=÷6 估 gap**、翻倍、上限 0x3FFFFFFF、负值抛 "SplitVector::ReAllocate: negative size."，后者逐元素 0x599FA0 释放）；`0x5CC660` 区间删除压缩（逐元素 0x599FA0）；`0x5CC780` [begin,end) 12 字节元素销毁器（0x42B260+delete(0xC)）；`0x5CC960`/`0x5CC9D0` 缓冲区三元组接管（≥0x1000 块头校验，前者元素 0x5CC780 释放、后者 0x599FA0 释放）。
- **DecorationList/Decoration（指标装饰）**：`0x5CDF80`/`0x5CDFB0` IVIDecoration/IVIDecorationList scalar deleting 析构（4 字节接口桩）；`0x5CDFE0` 脏标志取值（`[this+8]`，vt 0xB0C708 槽 5）、`0x5CDFF0` 第二容器地址（`this+0x20`，槽 1）；`0x5CE000` 元素计数-1；`0x5CE010` 取值 thunk（`this+8` 转交 0x66CB20）；`0x5CE020` 区间写值包装（0x66C940，槽 7）；`0x5CE040`/`0x5CE090` line+1/line 处 run 值（0x58DE30 换算+gap 寻址，`*(elem)+[+4]`）；`0x5CE0E0` run 起始值（`[+0xC]` 兜底）；`0x5CE130` 末 run 值；`0x5CE170` "仅两段且第二段空"判定（元素数==2）；`0x5CE1B0` 析构（delete(0x20)+内层 delete(0xC)+delete(this,0x10)，回写基类 vt）；`0x5CE230` 切换当前 indicator（vcall 槽 [eax+8] 匹配，置 `[+0xC]` 缓存与脏标志）；`0x5CE2B0` 区间着色主体（惰性 0x5CEA40 创建 Decoration、0x66C940 写 run、0x5CE9C0/0x5CEC10 收敛为每 indicator 单对象）。
- **BuiltinRegex（vtable 0xB0BF48，0x11B4 字节）**：`0x5CD9A0` 匹配调度入口（`[+0x140]=arg2`、`[+0x1190]=0` 复位、0x5CCCD0 预处理、模式首字节 0–5 六路跳转表 **0x5CDA78**）；`0x5CDA90` 字节码 VM（13 路跳转表 **0x5CDDE0**：op1=虚槽 0 取字符逐字节比较、op2/3=越界校验、op4=比较 `[+0x140]`、op5=起始比较、op6/7=当前 pos 写入 `[this+idx*4]` / `[+idx*4+0x28]` 字符→位置表、`0xAE15D4` 32 字节字符类位图、`[+0x1194]` 样式表字节==2 边界判定）。

| addr | 人工语义（批 88） |
|---|---|
| 0x5CB830 | **行槽数据起点访问器（69 指令，`ret 4`）**：`[+0x14]` 元素数为 0 或 `arg<0` 或 `arg>=计数` 直接返 0（0x5CB83A–0x5CB847）；`edi=[+4]` 元素基址，`arg < [+0x18]` 时 `&body[arg]`，否则 `&body[arg+[+0x1c]]`（gap buffer 双段寻址，0x5CB853–0x5CB862）；槽位指针为 0 返 0，否则返回 `body[arg]+8`（数据区起点） |
| 0x5CB890 | **行槽数据尾访问器（115 指令，`ret 4`）**：前置同 0x5CB830 的三重校验 + `0x5CB760`（首 word==0x100 header 判定）通过后才继续（0x5CB8C4–0x5CB8CE）；`0x5CC120(&body, line)` 取槽地址、解引用得元素 `esi`，`0x5CBD20` 取元素 `[+4]`（数据字节长），返回 `esi + 8 + 长度`（数据区末尾，0x5CB8D9–0x5CB8E7）；调用者 0x597FB8 用它和 0x5CB830 组成 {begin,end} 区间并配 {header 标志, 首 word, 槽地址} 打包 0x14 字节描述符 |
| 0x5CBD20 | **行槽数据字节长度取值（91 指令，`ret 4`）**：与 0x5CB830 同款越界/gap 寻址，返回元素 `[+4]`（0x5CBD67–0x5CBD6C: `mov eax,[edi+ecx]; mov eax,[eax+4]`）；调用者 0x597FE5/0x5D9D53 把它作为区间长度与 0x5CB830 的起点配对 |
| 0x5CBD80 | **LineTabstops Clear（10 指令，vtable 0xB0C548 槽 1）**：`push [ecx+0x14]; add ecx,4; push 0; call 0x5CC1B0`——把 `this+4` 的 gap-buffer 从 0 到元素数整段删除（0x5CBD80–0x5CBD8D） |
| 0x5CBD90 | **LineTabstops InsertLines（147 指令，`ret 4`，SEH@0xA31E98，vtable 0xB0C548 槽 2）**：`[+0x14]!=0` 才动作（0x5CBDB4）；`0x5CC000(&body, arg+1)` 预留并平移、`arg ∈ [0,[+0x10]]` 校验；`0x5CC270(&body, 1)` 扩容、`0x5CC340(&body, arg)` 定位；槽内容 `[slot]` 非空则 `0x42B260` 释放子对象 + `0x7B6DF6 delete(0xC)`（0x5CBE0B–0x5CBE15）后清零；末尾 `[+0x10]+1`、`[+0x14]+1`、`[+0x18]-1`（0x5CBE1D–0x5CBE23）——插行时行表平移并让出空槽 |
| 0x5CBE40 | **LineTabstops 删除行槽（62 指令，`ret 4`，vtable 0xB0C548 槽 3）**：`arg >= [+0x14]` 直接返回（0x5CBE47）；gap buffer 定位槽地址（`arg<[+0x18]` 或 `+[+0x1c]` 偏移）；取出元素指针、槽置 0，元素非空则 `0x42B260` + `0x7B6DF6 delete(0xC)`（0x5CBE66–0x5CBE81）；尾部 `0x5CC1B0(&body, arg, 1)` 删除一个槽位——按行释放 tab 数据 |
| 0x5CBEA0 | **LineTabstops 追加 tab 位置（375 指令，`ret 8`，返回 bool）**：`0x5CC000(&body, line+1)` 扩到 line+1；槽空则 `0x66EDD3` `new(0xC)` 并清零三字段（0x5CBED6–0x5CBEFA），再原子换入槽并释放旧值（0x5CBF18–0x5CBF50）；以 `0x591540`（std::lower_bound，直读：二分比较 `[esi+edx*4]` 与目标）在 `[elem+0]..[elem+4]` 有序数组内定位（0x5CBF77）；已存在返回假（0x5CBF8C–0x5CBF8E）；容量满（`[elem+8]==end`）走 `0x411BB0` vector 插入，否则 `0x9E6AB0` 右移 4 字节腾位后写值、`[elem+4]+=4`（0x5CBFA8–0x5CBFC A）——有序去重插入（AddTabstop） |
| 0x5CC120 | **SplitVector::operator[] 地址计算（33 指令，`ret 4`）**：`arg < [+0x14]` 返回 `[+0] + arg*4`；否则返回 `[+0] + (arg+[+0x18])*4`（0x5CC128–0x5CC140）——gap buffer 双段索引，body 基址在 `+0`，gap 起点 `+0x14`、gap 长度 `+0x18` |
| 0x5CC270 | **SplitVector::ReAllocate（162 指令，`ret 4`）**：`[+0x18] >= 需求` 直接返回（0x5CC27C）；`count=([+4]-[+0])>>2`，乘 **0xAAAAAAAB shr 2 = ÷6** 估 gap 起点（0x5CC289–0x5CC29B），当 `[+0x1c] < count/6` 时反复翻倍（0x5CC2A2–0x5CC2BD）；`newSize=gap+count+arg`，负值 → 抛 **0xB0AD6C "SplitVector::ReAllocate: negative size."**（0x5CC636，ASCII 直读）+ `0x9E718A` bad_alloc；上限 **0x3FFFFFFF**（0x5CC2CB 起）与 `0x1000` 块头路径，旧块 `0x7B6DF6` 释放 |
| 0x5CC590 | **SplitVector::ReAllocate 含析构元素版（174 指令，`ret 4`）**：与 0x5CC270 同一 ÷6 估容/gap 翻倍/0x3FFFFFFF 上限模板（0x5CC59C–0x5CC5FD），但搬移时对元素先 `0x599FA0` 释放引用计数/链表节点（0x5CC5xx 起）；容量不足走 `0x5CC890` 分配 + `0x5CCB70` 搬移；负值同样引 **0xB0AD6C** 与 `0x9E718A` bad_alloc、`0x412660` throw |
| 0x5CC660 | **占位元素区间删除（172 指令，`ret 4`）**：`arg==[+0x14]` 直接返回（0x5CC670）；按 gap 双段求出 `[+0]` 基址上的 `edi`/`esi` 两指针，删除方向分两支：`arg<[+0x14]` 时向后整体压缩、否则向前压缩，每次覆盖前对将被丢弃的元素调用 `0x599FA0`（0x5CC6AF/0x5CC6F7）；末尾 `[+0x14]=arg`——把`arg` 之后元素前移 n 个（erase range），元素为 4 字节指针且带 12 字节链式节点释放 |
| 0x5CC780 | **区间元素逐个析构（47 指令，`ret 8`）**：`begin(<)`、`end`；循环取 `*p`，非空则 `0x42B260`（子对象析构）后 `0x7B6DF6 delete(0xC)`（0x5CC790–0x5CC7AD）；无返回值——`[begin,end)` 的 12 字节元素销毁器 |
| 0x5CC960 | **缓冲区三元组接管（120 指令，`ret 0xC`）**：旧 `[+0]` 非空时先 `0x5CC780([+0],[+4])` 析构元素，再按 `[+8]-[+0] >= 0x1000` 走块头校验（`[p-4]` 记录的对齐体，0x5CC987–0x5CC997）后 `0x7B6DF6` 释放；然后 `[+0]=arg0`、`[+4]=arg0+arg1*4`、`[+8]=arg0+arg2*4`（0x5CC9A3–0x5CC9B7）——接管外部缓冲，元素按 12 字节对象释放 |
| 0x5CC9D0 | **缓冲区三元组接管（链式元素版，117 指令，`ret 0xC`）**：与 0x5CC960 同形，但逐元素释放改用 `0x599FA0`（12 字节节点链，0x5CC9E5–0x5CC9F6），随后同样的 `0x1000` 块头校验 + `0x7B6DF6`，再把 arg0/arg1/arg2 写成 begin/end/cap 三指针（0x5CCA26–0x5CCA3A）——调用者 0x5CC940/0x5CCC3F 为 DecorationList 的元素数组换底 |
| 0x5CD9A0 | **BuiltinRegex 匹配调度入口（189 指令，`ret 0xC`）**：`[this+0x140]=arg2`、`[this+0x1190]=0` 复位（0x5CD9B1–0x5CD9B7），`0x5CCCD0([this+0x16C])` 预处理模式串；`movsx` 读模式首字节做 0–5 六路跳转（表 **0x5CDA78**，0x5CD9C9–0x5CD9D2）：0=立即失败、1=走 0x5CDA01 逐字节比较分支、2/3=直接失败、4=`0x5CDA90(start,end,pos,mode)` 子匹配（0x5CD9D9–0x5CD9E6）、5=检查 `[+1]==0` 单字节（0x5CD9E8）；结果 `-1` 归一为 0（0x5CD9F3–0x5CD9FD）——对象为 vtable 0xB0BF48 的 0x11B4 字节 BuiltinRegex（0x599280 析构），调用者 0x599B80/0x599BFB 在正则搜索循环内 |
| 0x5CDA90 | **BuiltinRegex 字节码 VM（递归子匹配，`ret 0x10`）**：读 `*pc` 为操作码，`op-1 > 0xC` 即失败（0x5CDAC0–0x5CDAC6），13 路跳转表 **0x5CDDE0**（0x5CDACC）；已证分支语义：1=调用 `[patternObj]` 虚槽 0 取当前字符并与模式字节比较（0x5CDAD3–0x5CDAE4）；2=前进并校验未越界（0x5CDAEF）；3=比较 `pos<end`（0x5CDAFF）；4=比较 `pos` 与 `[this+0x140]`（0x5CDB33）；5=比较 `pos` 与起始（0x5CDB47）；6/7=`movsx` 读索引字节后把当前 `pos` 写入 `[this+idx*4]` / `[this+idx*4+0x28]` （字符→位置表，0x5CDB54/0x5CDB63）；0x5CDB1F `test byte [ecx+0xAE15D4], al` 为 32 字节字符类位图；0x5CDB8D 读 `[this+0x1194]` 样式表字节 `==2` 作边界判定 |
| 0x5CDF80 | **IVIDecoration scalar deleting 析构（32 指令，`ret 4`，vtable 0xB0C698 槽 0）**：`[this]=0xB0C698`（0x5CDF8A），`arg&1` 时 `0x7B6DF6 delete(this, 4)`（0x5CDF92–0x5CDF9A）——4 字节接口桩，RTTI 直读类名 `.?AVIDecoration@Scintilla@@` |
| 0x5CDFB0 | **IVIDecorationList scalar deleting 析构（31 指令，`ret 4`，vtable 0xB0C6C4 槽 0）**：`[this]=0xB0C6C4`（0x5CDFBA），`arg&1` 时 `delete(this,4)`；RTTI 直读 `.?AVIDecorationList@Scintilla@@` |
| 0x5CDFE0 | **DecorationList 脏标志取值（2 指令，vtable 0xB0C708 槽 5）**：`mov eax,[ecx+8]; ret`——返回`[this+8]`（0x5CE230/0x5CE2B0 置 1 的“需重算”标志） |
| 0x5CDFF0 | **DecorationList 第二容器地址（2 指令，vtable 0xB0C708 槽 1）**：`lea eax,[ecx+0x20]; ret`——返回`this+0x20` 处 vector（`[+0x20]/[+0x24]/[+0x28]` 三指针，0x5CE8D0 析构时释放） |
| 0x5CE000 | **元素计数减一取值（11 指令）**：`[ecx+8]` → `[+8]` → `[+0x10]` 再 `dec`（0x5CE000–0x5CE009），即“容器元素数-1”（最后一个 run/行索引）；0x5CE130 内联同款表达式并配 gap 寻址取值 |
| 0x5CE010 | **RunStyles 取值转发 thunk（11 指令）**：`push ebp` 后 `add ecx,8; pop ebp; jmp 0x66CB20`（0x5CE010–0x5CE017）——把 `this+8` 的容器与参数直接转交 0x66CB20（run 值读取），尾调用不留栈帧 |
| 0x5CE020 | **RunStyles 区间写值包装（21 指令，`ret 8`，vtable 0xB0C708 槽 7）**：`add ecx,8` 定位容器，把`[ebp-0xC]` 结果槽、`arg0`、`arg1`、立即数 1 压栈调 `0x66C940`（0x5CE026–0x5CE035）——把 [arg0,arg1) 的 run 值设为 1 的包装（`ret 8` 不返回结果） |
| 0x5CE040 | **取 line+1 处 run 值（75 指令，`ret 4`，vtable 0xB0C74C 槽 6）**：`esi=[this+8]` 内层容器，`0x58DE30(esi, line)` 做行→run 索引换算（0x5CE049）；`idx=ret+1` 为负或 `>= [+0x10]` 返 0；`idx<[+0x14]` 用 `[+0]+idx*4` 否则 `[+0]+(idx+[+0x18])*4`（0x5CE060–0x5CE073）；取槽指针后`*(elem) + [esi+4]` 作返回值（0x5CE076–0x5CE07C）——Decoration 的“下一段起始值” |
| 0x5CE090 | **取 line 处 run 值（74 指令，`ret 4`，vtable 0xB0C74C 槽 5）**：与 0x5CE040 完全同构但不 +1（`idx=0x58DE30(...)`，0x5CE09C–0x5CE0A1），越界返 0，否则 gap 寻址取槽后 `*(elem)+[+4]`（0x5CE0C5–0x5CE0CB）——Decoration 的当前段值 |
| 0x5CE0E0 | **取 run 起始值（含兜底，67 指令，`ret 4`，vtable 0xB0C74C 槽 4）**：`esi=[this+0xC]` 为原始数组，`0x58DE30([this+8], line)` 换算索引（0x5CE0E4–0x5CE0ED）；`idx >= [esi+0x14]` 或 `idx<0` 且`idx < [esi+0x10]` 时返回 `[esi+0xC]` 兜底常量（0x5CE0F4–0x5CE102）；否则 `idx<[esi+0x14]` 取`[esi]+idx*4`、否则 `[esi]+(idx+[esi+0x18])*4` 后解引用（0x5CE105–0x5CE11C）——按行取起始位置 |
| 0x5CE130 | **取最后一个 run 的值（58 指令，vtable 0xB0C74C 槽 3）**：`esi=[this+8]`、`eax=[esi+8]`（内层映射），`idx=[eax+0x10]-1` 为负或 `>= [+0x10]` 返 0（0x5CE13A–0x5CE143）；gap 寻址取槽指针，`*(elem)+[esi+4]`（0x5CE15B–0x5CE161）——末尾值（文件末尾 run 值） |
| 0x5CE170 | **“仅两段且第二段为空”判定（55 指令，vtable 0xB0C74C 槽 1，返回 bool）**：`[this+8]->[+8]` 元素数必须 **==2**（0x5CE176）；`[this+0xC]` 取值容器按 gap 双段取第 2 个槽（`[+0x14]>0` 走 `[+0]`，否则`+0xC`/`[+0x18]` 偏移，0x5CE17C–0x5CE199）；槽内值为 0 时返回真（0x5CE19C–0x5CE1A3）——Decoration 空/单值快速判定 |
| 0x5CE1B0 | **Decoration 析构（114 指令，`ret 4`，vtable 0xB0C74C 槽 0）**：`[this]=0xB0C74C` 后释放 `[this+0xC]`（`0x42B260` + `0x7B6DF6 delete(0x20)`，0x5CE1BD–0x5CE1D3）；再释放 `[this+8]` 及其内层 `[+8]`（先 delete 0x20 再 `delete(struct,0xC)`，0x5CE1DD–0x5CE1FA）；末 `[this]=0xB0C698`（基类 IVDecoration），`arg&1` 时 `delete(this,0x10)`（0x5CE203–0x5CE212）——RTTI 直读类名 `.?AV?$Decoration@H@?A0xcdd61e17@@`，对象 0x10 字节 |
| 0x5CE230 | **DecorationList 切换当前 indicator（83 指令，`ret 4`，vtable 0xB0C708 槽 2）**：`[this+4]=arg`；遍历 `[this+0x14]..[+0x18]` 的 Decoration* 向量，逐个 `vcall [eax+8]` 取 indicator 与 arg 比较（0x5CE248–0x5CE259）；命中则 `[this+0xC]=该对象`，未命中则 `[this+0xC]=0`；两种情况都置 `[this+8]=1`（脏标志）——按 indicator 重定位缓存槽 |
| 0x5CE2B0 | **DecorationList 区间着色（333 指令，`ret 0x10`，vtable 0xB0C708 槽 6）**：`[+0xC]` 为空时先在`[+0x14..+0x18]` 向量里按 `vcall [eax+8]` 匹配当前 indicator（0x5CE2C5–0x5CE2EA），仍未命中就`0x5CEA40(this, [+4], [+0x10])` 惰性创建 Decoration（0x5CE2F5–0x5CE302）；随后以 `0x66C940(&局部, start, end, value)` 写 run 区间（0x5CE305–0x5CE315），把返回三元组（byte+两 dword）复制到 arg8 结果结构（0x5CE31D–0x5CE32E）；再 `vcall [eax+4]` 校验该 decoration仍有效（0x5CE331–0x5CE33A）；无效直接返回，有效则 0x5CE340 起在向量中查重、把重复槽删除并`0x5CE9C0`(erase)+`0x5CEC10`(压缩) 收敛为每 indicator 单对象（0x5CE340–0x5CE3C1） |

> 八十八批累计 2,644 条人工语义；`documented` 3,502 → **3,534**，`derived` 降至 **106**。

### 16.88 批次 89：DecorationList 余槽与构造工厂、PropSetSimple 属性展开、LexerModule/FontRealised 析构转发、LineMarker 家族与 Editor+0x2BC 内嵌视图风格对象（31 条）

本批 `0x5CE3F0`–`0x5D2830`。**RTTI 直读（vtable-4→COL→+0xC TypeDescriptor→+8 名字）新增**：`0xB0C77C` = **`.?AVPropSetSimple@Scintilla@@`**（8 字节，单 std::map 成员；槽 0=0x5CEF10 析构、2=0x5CF720、3=0x5CF760、4=0x5CF790；`.text` 内 vtable 写入点只有 0x5CEF6C 与 0x66EAA4）；`0xB0C79C` = **`.?AVLineMarker@Scintilla@@`**（0x24 字节，0x5D1500 初始化 32 个元素）；`0xB0C42C` = **`.?AVRGBAImage@Scintilla@@`**（0x1C 字节，0x5D2830 内深拷贝）；`0xB0C794` = `.?AVFontRealised@Scintilla@@`（0x24 字节）、`0xB0AA14` = `.?AVFont@Scintilla@@`（子对象基类）、`0xB156E0` = `.?AVFontAlias@Scintilla@@`、`0xB0C784` = `.?AVLexerModule@Scintilla@@`（0x24 字节）。**字面量字节直读**：`0xB0A9BC` = `"Verdana"`（0x5D0D60 默认字体名）；`0xB0C774` = `"$("`（字节 `24 28 00 00`，0x5CF2B0 的 2 字节查找模式）；`0xAD965E` = `""`（空串，展开回落值）。**台账缺陷更正（L1 归账）**：本批发现 15 个 vtable/调用链直接可达的函数在 `ui-function-ledger.csv` 中**无行**——`0x5CE450`/`0x5CE580`/`0x5CE620`（DecorationList vtable 0xB0C708 槽 8/9/10）、`0x5CE9C0`/`0x5CEA40`/`0x5CF150`/`0x5CF2B0`/`0x5CF620`（PropSetSimple 与 DecorationList 内部例程）、`0x5D02D0`/`0x5D1A00`/`0x5D1790`/`0x5D18D0`/`0x5D1B20`/`0x5D29C0`/`0x5D29F0`/`0x5D23B0`/`0x5D1500`/`0x5D1470`（LineMarker/风格要素容器例程）。语义已随邻近条目记录，但**行数缺口须在台账修订批次补齐**，因此本批 `verified` 增量（+37）大于本批条目数（31）。

- **DecorationList 余槽补齐（vtable 0xB0C708）**：槽 7 `0x5CE3F0` InsertSpace（`[+0x10]+=len` 后逐 Decoration 走 `0x66CB20`，末尾插入追加 `0x66C940` 零填充）；槽 11 `0x5CE6C0` ValueAt（`0x58DE30` 位置→run 索引 + SplitVector gap 寻址，越界回落 `[+0xC]` 常量）；槽 12 `0x5CE740` Start、槽 13 `0x5CE7C0` End（同构，`idx`/`idx+1` 取 run 边界，`idx>[rs]` 时 `+[rs+4]` 修正）；`0x5CE840` 构造工厂（`new(0x30)`：`[0]=0xB0C708`、`[+4]=0`、`[+8]=1`、`[+0xC..+0x2B]=0`、`[+0x2C]=byte 0`，调用者 0x592CE9/0x592D0A）。槽 8/9/10（`0x5CE450` DeleteRange 逐 Decoration `0x66CC60` 区间删 + 空表清理；`0x5CE580`/`0x5CE620` 以 `vcall [eax+8]` 取 indicator 并做 8/0x20 阈值筛选与位图累加）不在台账，按上述 RTTI 槽位直读结论记录，待补行。
- **PropSetSimple（vtable 0xB0C77C）属性系统**：`0x5CF150` Get（key→std::string→std::map 查找返回 char*）；`0x5CF620` GetExpanded（`0x5CF150` 取值 → `0x5CF2B0` 展开深度 100 → `0x9EF62D` atoi 解析，空值回落默认值）；`0x5CF2B0` 是 `$(...)` 变量递归展开核心（`0x412350` 查 `"$("`、`0x5CF150` 取名取值、关键字链 0x5CF250 命中则清空、深度递减自递归、`0x9E6AB0` memmove + `0x41BE60` 拼接回写，std::string SSO 阈值 0x10）；`0x5CF250` 为关键字单链表递归 strcmp；调用者 0x5A8693（Editor 词法属性应用）、0x5CF69F。`0x5CEF10` 为 PropSetSimple scalar deleting 析构（析构体 0x5CEF40 递归释放 map 红黑树 + `[+0x28]` 二级 string）。
- **LexerModule / FontRealised**：`0x5CF760` Create 转发（`[+8]` 工厂指针 5 参原样转发，`ret 0x14`）、`0x5CF790` Lex 包装（先经 Accessor/Styler `[vt+0x14]/[vt+0x18]/[vt+0x10]` 做行首状态回退，再调 `[+0xC]` 词法函数）、`0x5CF720`/`0x5CF800` 两个 scalar deleting 析构（`arg&1` 时 `delete(this,0x24)`，Font 子对象 `[+0x1C]` 释放后回写 0xB0AA14）。
- **LineMarker 家族（vtable 0xB0C79C，0x24 字节）与 76 字节 FontAlias 风格要素**：`0x5D0D60` 单 marker 重置（Verdana/400/800/0xFFFFFF/1.0f×3/0x101…）；`0x5D1500`/`0x5D1470` 数组构造（32×0x24 与 0x20×0x24）、`0x5D1580`/`0x5D1990`/`0x5D1A20` 0x4C 字节要素初始化/平展化释放/子对象复位、`0x5D16C0`/`0x5D1730`/`0x5D1850` 三种数组释放（POD 块释放 vs 逐元素 vcall）、`0x5D1640`/`0x5D1AA0` 五键下界查找（dword/dword/byte(0 视为最大)/dword/dword）、`0x5D26B0` 元素 placement 构造循环、`0x5D2830` LineMarker 深拷贝（0x18 字节浅拷贝 + `0x5D5090` 共享指针交换 + `0x432250` RGBAImage 深拷贝 + 旧值 vcall 释放）。
- **Editor+0x2BC 内嵌视图风格对象（0x174 字节）**：`0x5CF870` 构造（唯一调用者 0x5AB209 Editor ctor，`ecx=edi+0x2BC`；`[+0xC]=0x436260()`、LineMarker[32]@+0x24、0x4C 要素向量@+0x14、0x5D02D0(this,0x100) 建 256×76 字节数组）；`0x5CFAB0` 拷贝构造（魔数 0x6BCA1AF3 ÷76 计数 + 0x5D23B0 深复制）；`0x5CFA40` 析构体（0x5D1A50 递归树释放 + `delete(obj,0x2C)`）；`0x5D12E0` FontRealised 有序集插入（0x5D1640 定位 + `new(0x24)` 默认值 + 0x5D1AA0/0x5D29C0/0x5D29F0 键复制插入）；`0x5D11D0` `[+0x190]` 写并返回是否变更。

| addr | 人工语义（批 89） |
|---|---|
| 0x5CE3F0 | **DecorationList InsertSpace（91 指令，`ret 8`，vtable 0xB0C708 槽 7）**：`oldLen=[this+0x10]`，`[this+0x10] += arg1`（0x5CE3F9–0x5CE409）；遍历 `[this+0x14]..[this+0x18]` 的 Decoration* 向量，每个先 `0x66CB20(deco+8, arg0, arg1)`（RunStyles 插入空间，0x5CE41E–0x5CE43B）；若 `arg0==oldLen`（末尾插入）再 `0x66C940(&tmp, arg0, 0, arg1)`（RunStyles 写零填充，0x5CE443–0x5CE465）——与批 88 0x5CE2B0 区间着色互补的纯位移路径 |
| 0x5CE6C0 | **DecorationList ValueAt(indicator,position)（127 指令，`ret 8`，vtable 0xB0C708 槽 11）**：遍历 `[this+0x14]..[this+0x18]` 向量，逐个 `vcall [eax+8]` 取 decoration 的 indicator 与 arg0 线性匹配（0x5CE6F0–0x5CE706）；命中后 `idx=0x58DE30(deco->[+8], arg1)`（RunStyles 位置→run 索引），再经 `deco->[+8]->[+8]`（SplitVector）的 `idx<gapStart(+0x14)?body[idx]:body[idx+gapLength(+0x18)]` gap 寻址取 run 值（0x5CE710–0x5CE73F）；索引越界（>=count@+0x10）回落 `SplitVector[+0xC]` 常量值（0x5CE745–0x5CE74C）；未命中 decoration 也返回同一常量 |
| 0x5CE740 | **DecorationList Start(indicator,position)（117 指令，`ret 8`，vtable 0xB0C708 槽 12）**：与 0x5CE6C0 同款 `vcall [eax+8]` 线性匹配 indicator（0x5CE765–0x5CE77B）；命中后 `idx=0x58DE30(deco->[+8], pos)`，经 `rs->[+8]`（SplitVector）gap 寻址取 run 边界值 e；`idx>[rs]`（越界）时 `e += [rs+4]` 修正（0x5CE785–0x5CE7B4）；返回 `pos-e`（position 所在 run 的起点） |
| 0x5CE7C0 | **DecorationList End(indicator,position)（118 指令，`ret 8`，vtable 0xB0C708 槽 13）**：与 0x5CE740 逐指令同构，唯一差异是 `idx+1`（取下一 run 的起点，0x5CE812 附近 `lea eax,[eax+1]`）后同样 gap 寻址 + 越界修正，返回 position 所在 run 的结束位置——三件套 ValueAt/Start/End 全部经 0x58DE30 的 run 索引 |
| 0x5CE840 | **DecorationList 构造工厂（129 指令，无显式参数，`ecx`=写回调用方指针槽，`ret` 无栈清理）**：`0x66EDD3(0x30)` 分配 0x30 字节对象（0x5CE84A–0x5CE854）；失败写回 0 并返回 0（0x5CE859–0x5CE867）；成功则 `[0]=0xB0C708`（vtable）、`[+4]=0`（lengthDocument）、`[+8]=1`（脏标志）、`[+0xC..+0x2B]=0`、`[+0x2C]=byte 0`（0x5CE86A–0x5CE8AB）——布局与批 88 RTTI 直读 `.?AV?$DecorationList@H@` 完全一致；调用者 0x592CE9/0x592D0A（Document 构造） |
| 0x5CEF10 | **PropSetSimple scalar deleting dtor（35 指令，vtable 0xB0C77C 槽 0）**：`call 0x5CEF40`（析构体：`[this]=0xB0C77C`，递归释放 `[this+4]` std::map<std::string,std::string> 红黑树，map 节点值 `[+0x28]` 二级 string 深释放，节点 0x2C 字节 delete），`arg&1` 时 `delete(this,8)`（0x5CEF10–0x5CEF25）——RTTI 直读类名 `.?AVPropSetSimple@Scintilla@@`，对象 8 字节（单 map 成员） |
| 0x5CF250 | **关键字链表递归匹配（90 指令，`ret 4`，返回 bool）**：节点 `{[+0]=char* 关键字, [+4]=next}`；`esi=[ecx]` 起步，`[esi]` 与 arg0 逐字节 strcmp（0x5CF27D–0x5CF298），相等返 1；否则 `ecx=[esi+4]`（next 节点）递归（0x5CF2A0–0x5CF2A5），链尾返 0——调用者 0x5CF293 处位于 PropSetSimple 词法关键字判断体（先查 `[node+4]` 单链表再查 `vcall [vt+0x14]`），0x5CF4A4 处在 0x5CF2B0 展开流程中判空名 |
| 0x5CF2B0 | **PropSetSimple 属性值 $(...) 递归展开（412 指令，SEH 帧 0xA31F50）**：`ecx`=PropSetSimple、`edx`=源 std::string、arg0=展开深度计数、arg1=&结果 string；`0x412350(str, [+0x10], 0, 0xB0C774, 2)`在串内查找 2 字节模式 `"$("`（0xB0C774 字节直读 `24 28 00 00`，0x5CF2F0–0x5CF301）；找不到→`0x413550` 整串拷贝收尾（0x5CF3D4–0x5CF405）；找到→从 `find+2` 起再查下一个 `"$("` 界定名字段，`0x5CF150(this, 名字)` 取属性值（0x5CF41B），构造临时 string（0x5CF422–0x5CF44E）；`[edx]` 已有值与临时串逐字节比较（0x5CF465–0x5CF497），不等时先查关键字链 0x5CF250、不命中再以空串 0xAD965E 回落（0x5CF499–0x5CF4B7）；然后 `深度-1`、`js` 检深度耗尽即停，以 (this, 新值串, 深度-1, &结果) 自递归（0x5CF4BF–0x5CF4EE，入参封装在 [ebp-0x58] 16 字节局部）；递归返回后 `0x9E6AB0` memmove 拼接 `"$("` 前缀段 + 展开结果 + `")` 后缀段（0x5CF4F3–0x5CF529）、`0x41BE60` 前段拷贝（0x5CF52C–0x5CF543），再 `0x412350` 续查剩余 `"$("`（0x5CF54D–0x5CF55F）；临时 string 与源 string 析构（0x5CF566–0x5CF5DE）；`edi==-1`（查不到）时循环终止返回当前计数（0x5CF5E1–0x5CF5EE）；外层 `cmp [esi+0x14],0x10` 是 std::string SSO 判定（>=0x10 走堆指针）——调用者 0x5CF69F（0x5CF620 GetExpanded，初值 0x64）、0x5A8693（Editor 词法属性应用，初值 0x64）、0x5CF4E6 自递归 |
| 0x5CF720 | **LexerModule scalar deleting dtor（36 指令，vtable 0xB0C784 槽 2）**：`call 0x5CF750`（析构体：`[this]=0xB0C784`，内嵌 `0xB0AA14` Font 基类子对象 `[+0x1C]` vcall [vt+8] 释放后写回 0xB0AA14），`arg&1` 时 `delete(this,0x24)`（0x5CF720–0x5CF737）——RTTI 直读 `.?AVLexerModule@Scintilla@@`；vtable 0xB0C784 槽位：0=0xB3A974 1=0xB3A97C 2=0x5CF720 3=0x5CF760 4=0x5CF790 5=0xB3A988（0xB3A9xx 为纯虚桩），构造工厂 0x66EAA4 写入点 |
| 0x5CF760 | **LexerModule Create 转发（34 指令，`ret 0x14`，vtable 0xB0C784 槽 3）**：`eax=[ecx+8]`（工厂函数指针），非 0 则以原 5 个参数原样转发（0x5CF768–0x5CF774）——LexerModule 布局 `{vt, 语言名, [+8]=CreateFn, [+0xC]=LexFn, [+0x10]=FoldFn, [+0x14]=词法器, [+0x1C] Font 子对象}` |
| 0x5CF790 | **LexerModule Lex 包装（110 指令，`ret 0x14`，vtable 0xB0C784 槽 4）**：`[+0xC]` 为词法函数指针；先经 arg4（Accessor/Styler）vtable 做三段预处理：`[vt+0x14](obj, startPos)` 取计数、`[vt+0x18](obj, cnt-1)` 回退到行起点、`[vt+0x10](obj, pos-1)` 取自字符（movsx 符号扩展），再以 5 参调用 `[+0xC]`（0x5CF790–0x5CF7C2）——即 Scintilla `LexerModule::Lex` 的行首状态回退协议 |
| 0x5CF800 | **FontRealised scalar deleting dtor（105 指令，vtable 0xB0C794 槽 0）**：`call 0x5CF830`（析构体），`arg&1` 时 `delete(this,0x24)`（0x5CF800–0x5CF818）——对象 0x24 字节，`[+0x1C]` 为 Font 基类子对象（vcall [vt+8] 释放后 `[edi+0x1C]=0xB0AA14`）；RTTI 直读 `.?AVFontRealised@Scintilla@@`；同款字段默认值在 0x5D12E0 插入路径原样出现（[+4]=1 [+8]=1 [+0xC..+0x14]=1.0f [+0x18]=2） |
| 0x5CF870 | **Editor+0x2BC 内嵌 0x174 字节对象构造（458 指令，无参，唯一调用者 0x5AB209 Editor ctor，`ecx=edi+0x2BC`）**：`[0]/[4]/[8]=0`、`[+0xC]=0x436260()`（无参句柄获取，可能为 LexState 惰性指针）、`[+0x10]=0`、`[+0x14..+0x1C]=0`（0x4C 字节 FontAlias 风格要素向量三指针）、`0x5D1500(this+0x24)`（LineMarker[32] 初始化，0x300 字节）、`0x5D1470(this+0x34+0x300=+0x334)`（0x20 个 0x24 字节标记元素）、随后 `[+0x64..+0x170]` 字段清零，末尾 `0x5D02D0(this, 0x100)`（256 个 76 字节风格要素数组）（0x5CF870–0x5CFA32）——父对象 vtable 0xB0C324 `.?AVEditor@Scintilla@@`，目标即 ViewStyle 前段；同族 0x5CFAB0 拷贝构造以魔数 0x6BCA1AF3 `imul+sar5`（÷76）从源向量计元素数后 0x5D23B0 深复制 |
| 0x5CFA40 | **Editor+0x2BC 对象析构体（105 指令，无外部直接调用，经 0x5D1A50 链式释放）**：`0x5D1A50(this, [obj+4])` 递归释放树/集合节点（`cmp byte[edi+0xD],0` 叶判定、`vcall [vt+0]` 删除 0x2C 字节节点，0x5CFA50–0x5CFA72）；把 `[obj]`/`[obj+4]`/`[obj+8]` 三指针都指向同一节点（自环），`delete(obj, 0x2C)`（0x5CFA76–0x5CFA9C） |
| 0x5D0D60 | **单个 LineMarker 重置（135 指令）**：`esi=[this+0x14]+0x980`（Editor 内 +0x994 定位当前 marker）、`0x5CABB0(esi, "Verdana")` 字体名设置（0xB0A9BC ASCII 直读）、`[esi+0x30]=0`、`[esi+0x34]=0xFFFFFF`、`[esi+0x10]=1`、`[esi+4]=0x190(400)`、`byte[esi+8]=0`、`[esi+0xC]=0x320(800)`、`[esi]=eax`（字体名串指针）、`word[esi+0x38]=0`、`[esi+0x3C]=0`、`word[esi+0x40]=0x101`、`byte[esi+0x42]=0`、`[esi+0x48]=0`、`[esi+0x18]=1`、`[esi+0x1C]=1`、`[esi+0x20/24/28]=0x3F800000`（1.0f×3）、`[esi+0x2C]=2`（0x5D0D60–0x5D0DE0）——值集与 0x5D1580 的 0x4C 字节风格要素默认值同源（0x30 偏移处多 alpha）；调用者 0x5D0321（0x5D02D0 构造路径逐元素初始化）与 0x5BF49C |
| 0x5D11D0 | **风格字段写 + 变更返回（25 指令，`ret 4`）**：`edx=arg0`，`cmp/setne` 比较 `[this+0x190]` 与新值，`[this+0x190]=arg0`，返回是否发生变更（bool）——Editor 内嵌 ViewStyle 的修改指示器（0x5D11D0–0x5D11E6）；调用者 0x5BEB9E |
| 0x5D12E0 | **ViewStyle 有序集插入 0x24 字节 FontRealised 风格元素（358 指令，SEH 帧 0xA32068，`ret 4`）**：`[arg]==0` 快速返回（0x5D1310–0x5D1313）；`0x5D1640(this+0xC, &it, arg)` 树查找插入位置，`*it==*arg` 判在（0x5D1319–0x5D132D）；不在则 `0x66EDD3(0x24)` 分配 FontRealised（失败置 0），默认值 `[+4]=1`、`[+8]=1`、`[+0xC..+0x14]=0x3F800000`（1.0f×3）、`[+0x18]=2`、`[0]=0xB0C794`、`[+0x1C]=0xB0AA14`（Font 基类）、`[+0x20]=0`（0x5D1333–0x5D1381）；`0x5D1AA0` 树下探定位后逐键比较（[+0x10]..[+0x24] 五键：dword/dword/byte(0 视为最大)/dword/dword，`setl/setb/sete` 链，0x5D13A8–0x5D13E8）；命中侧 `0x5D29C0` 复制节点键、`0x5D29F0` 插入（0x5D13EA–0x5D1408）；旧值非 0 时 `vcall [vt+0]` 释放（0x5D1410–0x5D1430）——调用者 0x5D082C/0x5D0843 |
| 0x5D1460 | **thunk（5 字节）**：`jmp 0x5D1730`——转发 0x20 个 0x24 字节元素数组释放（0x5D1730 用魔数 0x38E38E39 `imul+sar3`（÷36? 实际按 0x24 步长 ÷9×4）估元素数，≥0x1000 走块头，`0x7B6DF6` delete） |
| 0x5D14F0 | **thunk（5 字节）**：`jmp 0x5D1850`——转发 0x24 字节 LineMarker/标记元素数组释放（先逐元素 `vcall [vt+0]` 标量删除，再整块 delete） |
| 0x5D1580 | **76 字节（0x4C）FontAlias 风格要素数组初始化（170 指令，`ret 8`，arg0=数组基址、arg1=个数）**：步长 0x4C 逐元素默认值 `[+4]=0x190(400)`、`byte[+8]=0`、`[+0xC]=0x320(800)`、`[+0x10]=1`、`[+0x18]=1`、`[+0x1C]=1`、`[+0x20/24/28]=0x3F800000`（1.0f×3）、`[+0x2C]=2`、`[+0x30]=0`、`[+0x34]=0xFFFFFF`、`word[+0x38]=0`、`[+0x3C]=0`、`word[+0x40]=0x101`、`byte[+0x42]=0`、`[+0x48]=0`、`[+0x44]=0xB156E0`（FontAlias COL，`+8` 处 name 直读 `.?AVFontAlias@Scintilla@@`）（0x5D1580–0x5D1627）——调用者 0x5D1BF4/0x5D1C99（0x5D1B20 扩容路径） |
| 0x5D1640 | **树查找插入位置（下界，119 指令，`ret 8`）**：`0x5D1AA0(this, &hint, arg)` 先把迭代器下探到叶，再以 `*hint` 为起点按 [+0x10]..[+0x24] 五键比较（dword/dword/byte(0 视为最大)/dword/dword，`setb/setl/sete` 链，0x5D165D–0x5D169D）；`arg < *hint` 时 `*out=eax(当前节点)`，否则 `*out=ecx(hint)`（0x5D169F–0x5D16B4）——即 std::map/lower_bound 的展开形式；调用者 0x5D0A05/0x5D1323 |
| 0x5D16C0 | **76 字节元素数组释放（102 指令）**：`(end-begin)` 按魔数 0x2AAAAAAB（`imul+shr`，÷6×? 实际 ÷6 组、再 ×0x4C）估总字节数，≥0x1000 走块头（`[ptr-4]` 校验差值 ≤0x1F），`0x7B6DF6` delete 后三指针清零（0x5D16C0–0x5D1725）——0x5D1450 thunk 目标 |
| 0x5D1730 | **0x24 步长元素数组释放（80 指令，0x5D1460 thunk 目标）**：`(end-begin)&~0x1F` 对齐后按魔数 0x38E38E39 `imul+sar3`（÷9→×4=0x24 步长）估块大小，`≥0x1000` 时 `[ptr-4]` 块头校验（差值 >0x1F 抛 0x9EA02F），`0x7B6DF6` delete，三指针清零（0x5D1730–0x5D177A）——注意此函数不逐元素 vcall，是 POD 元素数组释放（与 0x5D1850 的 LineMarker 版本互补） |
| 0x5D1850 | **0x24 字节 LineMarker 元素数组释放（127 指令，0x5D14F0 thunk 目标）**：`[this]` 为 0 跳过；否则先遍历 `[this]..[this+4]` 逐元素 `push 0; vcall [eax]`（标量 deleting dtor，第 3 参 0 表示不 delete 本体），再 `0x7B6DF6(delete)` 释放整块（0x5D1850–0x5D1910）——LineMarker 带虚析构，必须逐元素 vcall；块大小同样 0x38E38E39 `sar3` 魔数 |
| 0x5D1990 | **76 字节 FontAlias 风格要素数组释放（128 指令，0x5D1630 thunk 目标）**：先逐元素把 `[+0x44]` 写回 `0xB0AA14`（Font 基类 vtable，防 dtor 再递归）、`[+0x48]=0`（0x5D19A1–0x5D19B6）；再按魔数 0x6BCA1AF3 `imul+sar5`（÷76）估块大小、`≥0x1000` 块头校验、`0x7B6DF6` delete、三指针清零（0x5D19B8–0x5D1A0A）——与 0x5CF800 FontRealised dtor 的 `[+0x1C]=0xB0AA14` 同一手法 |
| 0x5D1A20 | **76 字节元素数组 Font 子对象复位（44 指令，`ret 8`）**：从 `arg0+0x48` 起步长 0x4C 循环至 arg1：`[+0x48]=0`、`[+0x44]=0xB0AA14`（Font 基类 vtable 复位）（0x5D1A20–0x5D1A49）——析构前的平展化（降级为 POD 再整块释放），与 0x5D1990 配套 |
| 0x5D1A50 | **红黑树/链表节点递归释放（70 指令，`ret 4`）**：`cmp byte[edi+0xD],0` 判叶；非叶时先递归`0x5D1A50(this, [esi+8])`（右/子链），再对 `[edi+0x28]` 非空节点 `push 1; vcall [vt+0]`（标量 deleting dtor 自删），`delete(edi, 0x2C)`，沿 `[esi]`（next）链继续直至叶（0x5D1A50–0x5D1A93）——调用者 0x5CFA72/0x5D013C/0x5D0197/0x5D07C4/0x5D1A68（ViewStyle 系析构/清理） |
| 0x5D1AA0 | **树迭代器下探（115 指令，`ret 8`）**：`edi=[ecx]` 取根，`eax=[edi+4]`（首子节点）；叶判定同 `byte[+0xD]`；循环内按 `[eax+0x10]..[+0x24]` 五键与 `[edx]`（值指针）比较（dword/dword/byte(0 视为最大)/dword/dword），小则沿 `[eax+8]` 下探、否则停在当前（0x5D1AB6–0x5D1B07）；结束时 `*out=edi`（0x5D1B09–0x5D1B10）——供 0x5D1640（下界）与 0x5D12E0（插入）复用 |
| 0x5D2128 | **nullsub_81（1 字节，`ret`）**：无操作占位/接口桩 |
| 0x5D26B0 | **MarkerHandleSet 向量范围构造/拷贝（112 指令，SEH 帧 0xA32098）**：`edi=arg2（目标基址）`、`esi=arg0`（源起点）、`ebx=arg1`（源终点）；逐元素 `push esi; ecx=edi; call 0x5D33F0`（LineMarker::Init 单元素构造）后 `edi+=0x24; esi+=0x24` 直至 `esi==ebx`（0x5D26F5–0x5D2708）——即 `uninitialized_copy`/placement 构造循环；调用者 0x5D230E/0x5D234B（0x5D23B0 向量复制内） |
| 0x5D2830 | **LineMarker 数组深拷贝（393 指令，SEH 帧 0xA320CF，`ecx`=目标、`edx`=目标尾、arg0=源基址）**：步长 0x24 循环（0x5D2871–0x5D2968）；每元素先按位复制 0x18 字节（[+0]..[+0x14]，0x5D287C–0x5D2899），再处理 `[+0x10]` 旧值：非 0 时 `0x5D5090`（取 RGBAImage/XPM 共享指针）与目标交换、旧块交 0x5D2E60 释放（MarkerHandleSet 析构，0x5D28A0–0x5D28D6）；`[+0x14]` 源 image 指针非 0 时 `new(0x1C)` 复制：`[0]=0xB0C42C`（RTTI 直读 `.?AVRGBAImage@Scintilla@@`）、`[+4..+0xC]=源[+4..+0xC]`、`0x432250(&new+0x10, &源+0x10)`（std::string/pixel 数组深拷贝），替换目标 `[esi+4]` 旧值并把旧值 vcall [vt+0] 释放（0x5D28DB–0x5D298E）；否则直接 `[esi+4]=0`——即 LineMarker 的 image/自定义图形指针深拷贝（浅值 memmove + 深指针复制 + 旧深指针释放）；调用者 0x5D2339/0x5D2370（0x5D23B0 MarkerHandleSet 复制内） |

> 八十九批累计 2,675 条人工语义；`documented` 3,534 → **3,571**，`derived` 降至 **73**，`none` 19,250。

### 16.89 批次 90：EditView 本体构造/析构、Accessor 构造与文档页缓存族、StyleContext 状态机、字符分类与 CharacterSet 匹配、LexerDMIS 与 MetaPost 词法器（32 条）

本批 `0x5D2DE0`–`0x5F5660`。**RTTI 直读新增/核实**：`0xB0C7B4` = **`.?AVEditView@Scintilla@@`**（0x74 字节；槽 0 = 0x5D5840 scalar deleting dtor；`.text` 内 vtable 写入点仅 0x5D56DF 与 0x5D589A）；`0xB0C538` = `.?AVLineLayoutCache@Scintilla@@`（0x5D5870 析构时经 0x5C83F0 释放 `this+0x34`，0x5C9130 释放 `this+0x54` 的 llc 子缓存；第二写入点 0x5C83F7/0x5D5726）；`0xB0CAA8` = 词法辅助类（0x54 字节，槽 0 = 0x5E4580；同段字面量为预处理器指令表 `!ifdef/!else/!ifndef/!endif/.ignorecase/!if/!macro`）；`0xB0D794` = **`.?AVLexerDMIS@@`**（0x1870 字节对象，**26 槽全读** 0xB0D794–0xB0D7FB，COL 0xB0D790，表尾紧邻 0xB0D7FC `"makefile"` 字符串；槽 1 = 0x5F3480 Release thunk，槽 25 （0xB0D7F8）= 0x5F38A0 scalar deleting dtor）；`0xB157C8` = `.?AVDefaultLexer@Scintilla@@`（LexerDMIS 析构末尾 0x5F3A2B 回写的基类 vt）；`0xB0DCFC` = **`.?AUOptionSetNim@?A0x876174e2@@`**（0x3C 字节）、`0xB0DD04` = `.?AV?$OptionSet@UOptionsNim@?A0x876174e2@@@Scintilla@@`（基类）。**`.data` 注册表直读**：`0xB8F5D8`–`0xB8F667` 为 4 条 LexerModule 注册记录（0x24 步长 = {语言名 ptr, 对象{vt `0xB0C784` = `.?AVLexerModule@Scintilla@@`, language id, LexFn, FoldFn, fnFactory, 词表描述 ptr}}）：`conf`（id 0x70，LexFn 0x5F2A10，FoldFn 0x5F2F00，词表 0xAE55B8）、**`DMAP`（id 0x72=114，LexFn/FoldFn 均为 0，fnFactory `0xB8F610` = 0x5F34B0，词表 0xAE55C8 = 6 段 DMIS 词表）**、`DMIS`（id 0xB，LexFn 0x5F4580，词表空）、`makefile`（id 0x32，LexFn 0x5F4990 = MetaPost 着色器，FoldFn 0x5F4FD0，词表 0xAE55E8 = {"MetaPost","MetaFun"}）——0x5F4990 内部调用 0x5F4710（MetaPost interface 探测）并经 0x5CF620 读属性 `lexer.metapost.com`（0xB0D82C）与 `lexer.metapost.int`（0xB0D884）。**字面量字节直读**（ASCII）：`0xB0D808`="interface=none"、`0xB0D818`="interface=metafun"、`0xB0D82C`="lexer.metapost.com"、`0xB0D84C`="interface=metapost"、`0xB0D860`="interface=mp"、`0xB0D024`="%D \module"、`0xB0D870`="verbatimtex"、`0xB0D87C`="etex"、`0xB0D884`="lexer.metapost.int"、`0xB0D8A8`="btex"、`0xB0CC3C`="0123456789"、`0xB0CC54`="abcdefghijklmnopqrstuvwxyz"、`0xB0CC70`="ABCDEFGHIJKLMNOPQRSTUVWXYZ"。

**更正批 89 三处结论（旧记录有误，以下为地址级实证）**：(1) **`0xB0C7B4` 有直接写入引用**——0x5D56DD 处 `[edi]=0xB0C7B4`（EditView 本体构造，SEH 帧 0xA32315），批 89 记为「无直接写入引用」不成立；(2) **`0x5CF870` 构造的不是 EditView 本体**——它构造 Editor+0x2BC 处 0x174 字节 ViewStyle 前段子对象，EditView 本体 0x74 字节由 0x5D56B0 构造（0x5D5840/0x5D5870 为其析构对偶）；(3) **`0x5F33B0` 不是「编码探针」而是 Accessor 构造函数**（`ret 4`，IDocument* 入参，25+ 词法器调用点：0x5E4AE3/0x5E583F/0x5F3B25/0x5F4025/0x5F5B90/0x5F6919/0x5F8AA0/0x5F935A/0x5FC2F4/0x5FE2DD 等），其内 codePage→编码类别分类只是构造尾部逻辑。另更正批 89「`0xB0D7F8` 为独立 vtable/DefaultLexer 基类 vt」：0xB0D7F8 实为 LexerDMIS vtable 0xB0D794 的槽 25（偏移 0x64），全二进制 0 处 dword 引用，真正的 DefaultLexer 基类 vt 是 0xB157C8（22 处 .text 引用，LexerDMIS 析构末尾回写）。

- **EditView 生命周期（vtable 0xB0C7B4，0x74 字节）**：`0x5D56B0` ctor（写 vt + `[+0xC]=1` + 内嵌 LineLayoutCache@+0x34 与 llc 子缓存@+0x54）；`0x5D5840` 槽 0 scalar deleting dtor → 析构体 0x5D5870（先子对象后按 SEH 分层 `vcall [vt+0]` 释放 +0x30/+0x2C/+0x28/+0x10）。**LineMarker 释放链**：`0x5D2DE0`（0x24 字节，vt 0xB0C79C 槽 0；`[+0x1C]` vcall、`[+0x18]`→0x5D2E60）、`0x5D2E20`（0x2C 字节 map 节点，`[+0x28]` vcall）。**std::map 红黑树 insert 展开**：`0x5D2ED0`（`[+4]` 计数、根三指针自环初始化、`byte[ebp+0xC]` 左右侧判据、`[+0xC]` 判色自旋）。
- **Editor 绘制与通知链**：`0x5D7690`（SEH 0xA32428；`[esi+0x298]`→`[+0x80]` Document vtable `[vt+0x1C]` 调用；`0x5D5C80` 绘制主体；`byte[+0x70]`/`[+0x80]==0x100` 与 `[edx+0x26C]` cmove 选 0x6C/0x7C 列度量）；`0x5E0270` 通知链 lower_bound（双 dword 键 `[+0x10]/[+0x14]`，`byte[+0xD]` 判叶；调用者 0x5AB2EE/0x5B77BC/0x5E020B）、`0x5E02B0` watcher 节点初始化（`0x544180` 取节点、`word[+0xC]=0`、`ret 0xC`；调用者 0x5AB31B/0x5E0247）、`0x5E05C0` insert(hint) 全展开（`0x5441C0` 插入、`0x7B6DF6` 释放、`0x9E718A` unexpected；调用者 0x5E0587）。**Editor+0x488 内嵌对象成员访问**：`0x5D5940`（`ret 4`，唯一调用点 0x5BE8E1 `lea ecx,[edi+0x488]`；SplitVector gap 寻址取元素后 `[ptr+4]=[ptr]` 复位，返回 1/0）。
- **Accessor 文档访问族（0x5F33B0 构造）**：布局 {`[0]`=IDocument*、`+4` 起 0xFA0 文本缓冲、`+0xFA8`=startPos(0x7FFFFFFF 空窗)、`+0xFAC`=endPos、`+0xFB0`=codePage(`[vt+0x44]`)、`+0xFB4`=编码类别（0 单字节/1 UTF-8(0xFDE9)/2 DBCS：932/936/949/950/1361）、`+0xFB8`=lenDoc(`[vt+8]`)、`+0xFBC` 起 0xFA0 styleBuf、`+0x1F5C`=lenStyled、`+0x1F60`=startStyled、`+0x1F64`=已写位置、`+0x1F68`=doc 版本(`[vt+0]`)}；`0x5E1430` Fill 页缓存（`arg-0x1F4` 页对齐、按 lenDoc 夹紧、`[vt+8]` GetCharRange 装窗、末尾写 0）、`0x5E1500` SafeGetCharAt(pos,def)（`ret 8`，窗口外先 Fill）、`0x5E1570` Flush（`[doc vt+0x34]` 写回 styleBuf，`[+0x1F64]+=[+0x1F5C]` 后清零）、`0x5E15B0` GetStartStyling（`mov eax,[ecx+0x1F60]; ret`）、`0x5E15C0` ColourTo（待写长度+pos-startStyled+1 超 0xFA0 先 Flush，否则填 styleBuf；startStyled=pos+1）。
- **StyleContext 状态机**：`0x5E22D0` ctor（`ret 0x14`；`[0]`=styler、`[+4]`=multiByteAccess、`[+8]`=endPos、`[+0xC]`=lenDoc、`[+0x1C]`=currentPos、`[+0x20]`/`[+0x24]`=行号/行首、`[+0x28]`=lineEnd、`[+0x2C]/[+0x2D]`=atLineEnd/atLineStart、`[+0x30]`=state(initState&stylingMask)、`[+0x34..+0x44]`=chPrev/ch/width/chNext/widthNext；尾部两次 0x5E2230）；`0x5E2230` 取当前字符（`[vt+0x5C]` 或 Accessor 路径 + 0x5E16A0 分类 + DBCS 掩码）；`0x5E2450` Forward（`[+0x1C]+=[+0x3C]`，到端写 0x100/0x20）；`0x5E24D0` ChangeState（先 0x5E15C0 ColourTo 再写 `[+0x30]`）；`0x5E8310` Match(const char*)（ch/chNext 直比后经 Accessor 窗口逐字符续比）。**字符分类**：`0x5E16A0`（数字/字母→0，标点 `%^&*()-+=|{}[]:;<>,/?!.~`→1，其余 0）；`0x5E4580` 词法辅助类 dtor（0x38E38E39 步长 0x24 向量释放 + 0x42B260 string + 0x66EA10 基类族，`delete(this,0x54)`）。
- **词法器**：`0x5F3480` 基类 Release thunk（`jmp [arg0.vt+0x64]` → 各词法器槽 25 的 scalar deleting dtor；20+ vtable 引用）、`0x5F34A0` `xor eax,eax; ret 0xC` 接口桩（约 40 处 .data 词法器 vtable 槽）、`0x5F34B0` DMAP 语言工厂（`0x66EDD3(0x1870)`→0x5F3520）、`0x5F3520` LexerDMIS ctor（vt 0xB0D794 26 槽 + 6 段 0x410 词表块 {strPtr,buf,len,flag,-1} + 按 0xAE55C8 拼接词表描述以 `\n` 分隔存 `[this+0xC]`）、`0x5F38A0` 槽 25 scalar deleting dtor（回写 vt 0xB0D794、6 组词表双指针各两次 `0x66EE0B` 释放清零、末尾回写基类 vt 0xB157C8、`delete(this,0x1870)`）、`0x5F3A50` 槽 7 WordListSet（索引>5 返 -1，0..5 → +0x10/0x420/0x830/0xC40/0x1050/0x1460，`0x647E10` 重置 + `0x66D850` 设词）、`0x5F3AD0` 槽 6 读 `[arg0+0xC]`。**MetaPost 接口探测**：`0x5F4710`（0x400 行缓冲逐字符收集至 `\n`/`\r\n`，超 0x3FF 抛 0x7B7574，返回 0/1/2，字面量见上）。**Nim OptionSet**：`0x5F5660`（vt 0xB0DCFC 槽 0，`0x5F7050` 释放链，`delete(this,0x3C)`）。

| addr | 人工语义（批 90） |
|---|---|
| 0x5D2DE0 | **LineMarker scalar deleting dtor（56 指令，vtable 0xB0C79C 槽 0）**：`[esi+0x1C]` 非零时 `push 1; vcall [vt+0]`（0x5D2DED–0x5D2DF1，XPM/RGBAImage 共享指针删除）；`[esi+0x18]` 非零时 `0x5D2E60(this+0x18)` 释放（0x5D2DF3–0x5D2DFB，MarkerHandleSet 析构）；`arg&1` 时 `delete(this,0x24)`（0x5D2E06–0x5D2E0E）——对象 0x24 字节，与批 89 0x5D1500 初始化的 32 元素数组布局一致 |
| 0x5D2E20 | **MarkerHandleSet 向量元素释放（36 指令）**：`[this+0x28]` 非零时 `push 1; vcall [vt+0]`（0x5D2E2E–0x5D2E32），随后 `delete(this,0x2C)`（0x5D2E34–0x5D2E3C）——0x2C 字节节点对象（std::map 红黑树节点，见 0x5D2ED0） |
| 0x5D2ED0 | **std::map 红黑树 insert 展开体（549 指令，SEH 帧 0xA32470）**：`[this+4]` 为节点计数，`cmp 0x5D1745C` 是 `.text` 边界（仅代码段指针合法性检查，非字面量），超界走 0x5D30E3 保守路径（0x5D2ED0–0x5D2EDF）；`count++` 后 `[ebx+4]=key`（0x5D2EE5–0x5D2EF0）；空树时节点三指针自环写回（`[edx+4]=ebx`、`[edx]=ebx`、`[edx+8]=ebx`，0x5D2EF9–0x5D2F05）——即根节点初始化；`byte[ebp+0xC]` 为插入侧判据（左/右子树选择，0x5D2F07–0x5D2F26）；随后进入红黑树再平衡自旋（`[eax+0xC]` 判色、`[esi]`/`[esi+8]` 左右旋转、自环改写 0x5D2F2B–0x5D30D0）——调用者 0x5D1B20 附近（ViewStyle 扩容插入路径） |
| 0x5D56B0 | **EditView 本体构造（400 指令，SEH 帧 0xA32315）**：0x5D56DD 处 `[edi]=0xB0C7B4` 写入 EditView vtable（RTTI 直读 `.?AVEditView@Scintilla@@`，即批 89 遗漏点，见 §16.89 更正）；`[edi+4]=0`、`[edi+8]=0`、`[edi+0xC]=1`（0x5D56E3–0x5D56F1）；内嵌 LineLayoutCache 子对象：0x5D58A6 释放 `this+0x34` 处 0x5C83F0（LineLayoutCache dtor），0x5D589E 释放 `this+0x54` 处 0x5C9130（llc 子缓存 dtor，0x5C9BD0 构造的对偶）——对象 0x74 字节，布局 {vt, +0x04 保留, +0x08 保留, +0x0C flag=1, +0x10..0x2C 虚表槽, +0x30 pointer, +0x34 LineLayoutCache 子对象, +0x54 llc 子缓存}；调用者即 EditView 生命周期管理（Editor 内嵌成员） |
| 0x5D5840 | **EditView scalar deleting dtor（35 指令，vtable 0xB0C7B4 槽 0）**：`call 0x5D5870`（析构体）后 `arg&1` 时 `delete(this,0x74)`（0x5D5846–0x5D5859）——对象 0x74 字节，与 0x5D56B0 构造对偶 |
| 0x5D5870 | **EditView 析构体（162 指令，SEH 帧 0xA30F20）**：`[esi]=0xB0C7B4` 写回 vtable（0x5D5898）；`0x5C9130(this+0x54)`（llc 子缓存析构，0x5D5895–0x5D589E）；`0x5C83F0(this+0x34)`（LineLayoutCache dtor，0x5D58A3–0x5D58A6）；随后按序 `vcall [vt+0]` 释放 `[esi+0x30]`（0x5D58AB–0x5D58C6，2 级 SEH 状态）、`[esi+0x2C]`（0x5D58C6–0x5D58E1，1 级）、`[esi+0x28]`（0x5D58E1–0x5D58F5）与 `[esi+0x10]`（0x5D58F5–0x5D5902）——逐层释放内嵌对象，SEH 路径防半析构泄漏 |
| 0x5D5940 | **Editor+0x488 处内嵌对象成员访问（65 指令，`ret 4`，返回 bool）**：唯一调用点 0x5BE8E1 处 `lea ecx,[edi+0x488]`（edi=Editor）——即 Editor+0x488 内嵌子对象；`eax=[this+0x10]`（0x5D5943）为 SplitVector（{[+4]=body, [+0x14]=gapStart, [+0x18]=gapLength? [+0x1C]=part2Length}），`pos<gapStart` 直接 `body+pos*4`，否则 `body+(pos+gapLength)*4`（0x5D594A–0x5D5967）——gap 寻址取元素指针；元素 `[+0]` 写回自身 `[+4]`（0x5D5970–0x5D5972，链表节点 next=prev 自环或 watch 引用计数复位），返回 1；失败返回 0——即 Editor 消息过滤链/notify watcher 注册表成员的标志复位（StyleContext 无关，调用点为 Editor 命令处理） |
| 0x5D7690 | **Editor 绘制路径入口（406 指令，SEH 帧 0xA32428）**：`esi=[ebp+0xC]`（arg1，Editor 侧窗口/重绘上下文），`eax=[esi+0x298]`（Editor→Editor+0x298 的子对象，即 Editor 持有的视图指针），`ecx=[eax+0x80]`、`vcall [vt+0x1C]`（0x5D76C0–0x5D76D8，Document vtable 调用链——取行迭代/样式上下文）；`0x5D5C80(this, ...)`（0x5D76E9，绘制主体）；`[ebp-0x20]=this+0x34`、`[ebp-0x1C]=eax`、`[ebp-0x20]` 起两层 `cmp [ebp+8],0`/`test edi,edi` 判空短路（0x5D76F0–0x5D770F）；`[esi+0x298]` 第二次取用后 `[ecx+0x1FC]/[+0x200]/[+0x204]` 的读写（0x5D7715+）与 b90h1 0x5D7830 段（arg==1 时 `byte[esi+0x70]`/`dword[esi+0x80]==0x100`、`byte[edx+0x26C]` cmove `0x6C/0x7C` 列宽选择）——即 Scintilla Editor::Paint 的水平/垂直列度量与折叠行选择 |
| 0x5E0270 | **Editor/EditorBase 通知链迭代（64 指令，`ret 4`）**：`edx=[ecx]` 取迭代器链表头（Editor watcher 链），`eax=[edx+4]`（当前节点），`byte[eax+0xD]` 判叶（0x5E0278–0x5E027C，与 0x5D2ED0 同款红黑树节点判叶 0xD 偏移），循环内 `[eax+0x10]/[+0x14]` 与 `[edi]/[edi+4]` （即 arg0 的 key 对，8 字节）比较（`setl cl`，0x5E0285–0x5E0297）——下界查找（lower_bound）；命中侧 `[eax+8]`（右子）或 `[eax]`（左子）下探（0x5E0299–0x5E02A2）；返回叶节点指针——调用者 0x5AB2EE/0x5B77BC/0x5E020B（Editor 构造/notify 派发路径） |
| 0x5E02B0 | **Editor WatcherTable 节点初始化（41 指令，`ret 0xC`）**：`0x544180()`（分配/获取节点，arg1 `word[eax+0xC]=0`、`[eax+0x10]=[edx]`、`[eax+0x14]=[edx+4]`、`[eax+0x18]=0`（0x5E02B3–0x5E02D5）——即 watcher 注册表节点 {vt?, +0xC word=0, +0x10/+0x14 key 对, +0x18 next}；调用者 0x5AB31B（Editor ctor 区域）/0x5E0247（通知链操作内） |
| 0x5E05C0 | **Editor 通知链 lower_bound + 判空处理（361 指令，SEH 帧 0xA32730）**：与 0x5E0270 同款红黑树迭代（`byte[+0xD]` 判叶、`[+0x10]/[+0x14]` key 对比较、`setl` 方向选择，0x5E0609–0x5E0637）；`al==0`（树空/全大于）时快速路径（0x5E063C–0x5E0646）；非空时 0x5441C0（节点创建/插入，5 参：`[ebp+0x10]` hint、`[edi]`、1、ecx、`[ebp+0x14]`，0x5E0648–0x5E0656）；若 `[edi+0xD]` 判叶为假（非叶），自旋下探 `[edi]`（左）/[edi+4]（右）平衡（0x5E067A–0x5E06C9，即 map 的 erase/rebalance 展开）；`[esi+0x10]` 与 `[ebx]` 比较后同款 `0x5441C0` 插入或 `0x7B6DF6` `delete(0x1C)` 释放（0x5E06CB–0x5E0700）——即 Editor watcher 链的 std::map insert/erase 全展开；调用者 0x5E0587（通知链操作内） |
| 0x5E1430 | **Accessor 文档页缓存取页（133 指令，`ret 4`）**：`esi` 为 Accessor（布局 {[0]=IDocument*, +4 起 0xFA0 字节文本缓冲, +0xFA8=startPos, +0xFAC=endPos, +0xFB0=codePage, +0xFB4=encodingType, +0xFB8=lenDoc, +0xFBC 起 styleBuf, +0x1F5C=lenStyled, +0x1F60=startStyled, +0x1F64=已写样式总数}）；`arg0 < startPos-0xFA0`（0x5E143B 处 `add edi,0xFFFFFE0C` 即 `arg0-0x1F4`，右移0x3E8=1000 字节窗口对齐到页界 0xFA0）；`[esi+0xFA8]` 与 `[esi+0xFB8]`（lenDoc）夹紧（0x5E1441–0x5E1463）；`[esi+0xFAC]=startPos+0xFA0`（0x5E1473–0x5E1479），超过 lenDoc 则截断（0x5E147F–0x5E1489）；`vcall [vt+8]`（IDocument::GetCharRange，0x5E148D–0x5E14A9 附近）把 [startPos, endPos) 文本填入 `this+4` 缓冲；`0x5E14AB` 处 `word[edi+len-1]=0` 或同位置写 0（末尾写 0 防越界读）——即 Scintilla Accessor::Fill 窗口装载，供 25+ 词法器与 StyleContext 经 `0x5E1500` 读取 |
| 0x5E1500 | **Accessor 按位置取 char（73 指令，`ret 8`，返回字节）**：`arg0` 在 `[+0xFA8]..[+0xFAC]` 窗口外时先 `0x5E1430(this, pos)` 换页（0x5E150A–0x5E151D）；窗口内 `[pos-startPos]` 处直接 `byte[this+4+idx]` 返回（0x5E1534–0x5E1536）；越界（`pos>=endPos`）时返回 `arg1`（调用方提供的默认值，0x5E1540）——调用者 25+ 处（0x5E510E/0x5E7337/0x5F0A69/0x605CB4/0x6100F0 等，全部词法器） |
| 0x5E1570 | **Accessor 刷出待写样式块 Flush（55 指令）**：`[+0x1F5C]`（lenStyled）`<=0` 快速返回（0x5E1573–0x5E157B）；否则 `[doc vt+0x34]`（IDocument::SetStyleAt / SetStyleFor 前半，参 (doc, lenStyled, styleBuf=startStyled 起 0xFBC, startStyled)，0x5E157D–0x5E158E）；`[+0x1F64] += lenStyled`（累计已写样式数）、`[+0x1F5C]=0`（0x5E158E–0x5E15A4）——与 0x5E15C0 ColourTo 的 Flush 分支互为对偶；调用者 0x5E15FA/0x605C59/0x614DCD/0x64B661/0x65E1F8 |
| 0x5E15B0 | **Accessor GetStartStyling（7 指令）**：`mov eax,[ecx+0x1F60]; ret`——返回 startStyled。调用者 10 处（0x613A5D/0x613F5A/0x6142A1/0x614AB0/0x614CAF 族，文档样式写入流程） |
| 0x5E16A0 | **字符分类器（154 指令，`ecx`=字符码）**：`0x30..0x39`（数字）、`0x61..0x7A`/`0x41..0x5A`（字母）→ 返回 0（word 类）（0x5E16A0–0x5E16BC）；标点集 `% ^ & * ( ) - + = | { } [ ] : ; < > , / ? ! . ~`（0x25/0x5E/0x26/0x2A/0x28/0x29/0x2D/0x2B/0x3D/0x7C/0x7B/0x7D/0x5B/0x5D/0x3A/0x3B/0x3C/0x3E/0x2C/0x2F/0x3F/0x21/0x2E/0x7E）→ 返回 1（标点类）（0x5E16BF–0x5E1735）；其余返回 0——调用者 25+ 处（0x5E1D1D/0x5E3137/0x5EB2DB/0x601F92/0x626724 等），词法器的字符类别快速判定 |
| 0x5E2230 | **StyleContext 取当前字符（147 指令）**：`ecx=[this+4]`（multiByteAccess 或第二访问器）非零时 `vcall [vt+0x5C]`（0x5E223A–0x5E224B，文档字符读取）取 `[this+0x3C]+[this+0x1C]`（curPos+byteOffset）处字符写入 `[this+0x44]/[+0x40]/[+0x2D]`（0x5E223F–0x5E2249）；否则走 Accessor 路径：`edi=[this]`（styler）、`0x5E1500(edi, pos)` 换页读字符（0x5E2257–0x5E226E）、`0x5E16A0(ch)` 字符分类（0x5E2270 附近）、DBCS 双宽 `[+0x30]` 掩码（0x5E22A5 附近）——即 StyleContext::GetCurrentCharWithWidth 语义；0x5E2450 Forward 与 0x5E22D0 ctor 依赖 |
| 0x5E22D0 | **StyleContext ctor（283 指令，`ret 0x14`，5 参）**：布局实证 {[0]=styler（Accessor*）， [+4]=multiByteAccess（styler 的 [+0xFB4] 非零时 = styler 本身，0x5E2346–0x5E2351）， [+8]=endPos, [+0xC]=lengthDoc（[styler+0xFB8]）， [+0x10]=stylingMask, [+0x14]=0x7FFFFFFF, [+0x18]=0, [+0x1C]=currentPos（arg startPos）, [+0x20]=currentLine（[doc vt+0x14] 行号，0x5E2371–0x5E2376）, [+0x24]=lineStart（[doc vt+0x14]，0x5E23A6）, [+0x28]=lineEnd（[doc vt+0x18]，0x5E237E–0x5E2389）, [+0x2C]=atLineEnd, [+0x2D]=atLineStart, [+0x30]=state（arg4 `movsx byte[ebp+0x18] & arg3 [ebp+0x10]`，即 initState & stylingMask，0x5E22E6–0x5E2320）, [+0x34]=chPrev, [+0x38]=ch, [+0x3C]=width, [+0x40]=chNext, [+0x44]=widthNext}（0x5E22D0–0x5E2389）；`[styler+0x1F64]=startPos`、`[styler+0x1F60]=startPos`（0x5E235D–0x5E2366）；`0x5E2230` 两次（0x5E23CA/0x5E23DD）取当前与下一字符——调用者全部词法器 |
| 0x5E2450 | **StyleContext::Forward(int)（114 指令）**：`ecx=[+0x1C]`（currentPos）`cmp [edi+8]`（endPos）（0x5E2453–0x5E2459）；到端点时 `word[edi+0x2C]=0x100`、`[+0x34]=0x20`、`[+0x38]=0x20`、`[+0x40]=0x20`（空格/越界标志，0x5E24A5–0x5E24B9）；否则 `atLineStart→atLineEnd`、`[+0x1C]+=[+0x3C]`（currentPos += width）、`[+0x34]=[+0x38]`（chPrev=ch）、`[+0x38]=[+0x40]`（ch=chNext）、`[+0x3C]=[+0x44]`（width=widthNext）、`0x5E2230` 取新 chNext（0x5E245B–0x5E24A0）——标准 StyleContext::Forward 语义，调用者全部词法器 |
| 0x5E24D0 | **StyleContext::ChangeState(int)（41 指令，`ret 4`）**：先 `0x5E15C0(styler, currentPos-chWidth, state)`（ColourTo：为已消费区间着色并推进 startStyled，0x5E24D6–0x5E24E9，实参 edx=[+0x1C]-（[+0xC]<[+0x1C] ? 1:0））、随后 `[+0x30]=arg0`（新 state，0x5E24EE–0x5E24F1）——调用者 25+ 处（0x5E27B4/0x5E2842/0x5E7CD2/0x5E9B0E 等，词法器状态机） |
| 0x5E4580 | **词法辅助类 scalar deleting dtor（144 指令，vtable 0xB0CAA8 槽 0）**：`[esi+0x48]`（128 字节向量三指针）非零时按魔数 0x38E38E39 `imul+sar3`（步长 0x24，0x5E4590–0x5E45A6）、≥0x1000 块头校验（差值>0x1F 抛 0x9EA02F）、`0x7B6DF6` delete 后三指针清零（0x5E45C5–0x5E45DD）；`0x42B260(this+0x3C)`（std::string 析构，0x5E45E4–0x5E45E7）；`0x66EA10(this)`（基类析构族或宏展开链，0x5E45EE）；`arg&1` 时 `delete(this,0x54)`（0x5E45F3–0x5E4601）——对象 0x54 字节；关联字面量 0xB0CA80 区 `!ifdef/!else/!ifndef/!endif/.ignorecase/!if/!macro`（词法器预处理器指令表，0x5E4580 所属类的用途线索） |
| 0x5E8310 | **StyleContext::Match(const char*)（155 指令，`ret 4`）**：`movzx eax,byte[esi]`（s 首字符）与 `[this+0x38]`（ch）比较（0x5E831D–0x5E8323）；命中后 `[esi+1]` 与 `[this+0x40]`（chNext）比较（0x5E8325–0x5E8332）；两字符都命中后循环体：`edi=[this]`（styler）、`ebx=[this+0x1C]+长度`（currentPos+i）、`0x5E1430(styler, pos)` 换页、窗口内 `byte[styler+4+idx]` 与 `s[i]` 逐字符比较（0x5E8344–0x5E8393），全等且到 `s` 的 NUL（`byte[esi]==0`）返回 1，否则 0——调用者 25+ 处（0x5E8E49/0x5EF61E/0x5F6264 族，词法器关键字匹配） |
| 0x5F33B0 | **Accessor 构造函数（201 指令，`ret 4`）**：`[this]=arg0`（IDocument*）、`[+0xFA8]=0x7FFFFFFF`（startPos 空窗口）、`[+0xFAC]=0`、`[+0xFB0]=[doc vt+0x44]`（codePage）、`[+0xFB4]=0`、`[+0xFB8]=[doc vt+8]`（lenDoc）、`[+0x1F5C]=0`、`[+0x1F60]=0`、`[+0x1F64]=0`、`[+0x1F68]=[doc vt+0]`（doc 版本/引用）、`byte[+4]=0`、`byte[+0xFBC]=0`（0x5F33B0–0x5F341E）；DBCS 编码类别分类：`[+0xFB0]`（codePage）按 0x3A4/0x3A6（0x3A8? 见 0x5F3436 `sub eax,0x3A4; je`）与 0x3A5/0x3B6、0x551、0xFDE9 分组，命中组 `[+0xFB4]=2`（混合双字节），0xFDE9 单独 `[+0xFB4]=1`（单字节）（0x5F3429–0x5F346A）——即 codePage 936/950/932/949/1361/549 等 DBCS 判定；调用者 25+ 词法器（0x5E4AE3/0x5E583F/0x5F3B25/0x5F5B90/0x5F6919/0x604345/0x60D9BD/0x6259B4/0x62ED8A/0x633E3C 等） |
| 0x5F3480 | **词法器公共基类转发（35 指令，`ret 4`）**：`arg0`（this）非零时 `eax=[ecx]`、`jmp [eax+0x64]`（基类同名虚函数转发）（0x5F3480–0x5F3494）；this 为零直接返回（0x5F3497–0x5F3498）——被 20+ 个词法器 vtable 引用（0xB0CA48/0xB0D798/0xB0DD10/0xB0E258/0xB0E8DC/0xB0F8B8/0xB0FE84/0xB0FF4C/0xB12228/0xB1283C/0xB12E20/0xB134D0/0xB13CB4/0xB142BC/0xB14460/0xB146AC/0xB149BC/0xB14B98/0xB14CE8/0xB150D0 …），即 LexerBase/ILexer5 通用槽位实现 |
| 0x5F34A0 | **ILexer5 Release 桩（3 指令，`xor eax,eax; ret 0xC`）**：返回 0 的接口桩，被约 40 个 .data 0xA5AA74–0xA5F5FC 的词法器 vtable 槽引用（每词法器 vtable 1 槽）——即 ILexer5::PrivateCall 返回 NULL 的通用实现 |
| 0x5F34B0 | **LexerDMIS 工厂函数（38 指令，SEH 帧 0xA32982）**：`0x66EDD3(0x1870)` 分配（0x5F34D3–0x5F34DD）；成功则 `0x5F3520(obj)` 构造（0x5F34EE–0x5F34F0）；失败返回 0（0x5F3504）——.data 0xB8F610 处静态注册记录（0xB8F5FC，0x24 步长 = {语言名 ptr, 对象{vt 0xB0C784, language, LexFn, FoldFn, fnFactory, 词表描述 ptr}}）即 **DMAP 语言**（id 0x72=114，LexFn/FoldFn 均为 0，词表描述 0xAE55C8 = 6 段 DMIS 词表）的 fnFactory 槽；同组另 3 条：conf（0x70, LexFn 0x5F2A10, FoldFn 0x5F2F00）、DMIS（0xB, LexFn 0x5F4580, 词表空）、makefile（0x32, LexFn 0x5F4990 = MetaPost 着色器, FoldFn 0x5F4FD0, 词表 {MetaPost,MetaFun}） |
| 0x5F3520 | **LexerDMIS 构造（0x1870 字节对象，SEH 帧 0xA329F9）**：`[ebx+4]=0`、`[ebx+8]=0`（0x5F3546–0x5F3552）起始字段清零；`[ebx]=0xB0D794`（LexerDMIS vtable 0xB0D794–0xB0D7FB **26 槽**：槽 0=0x592640 公共桩、槽 1=0x5F3480 Release thunk、槽 2/3/4/5=0x4285E0/0x548030/0x4D05E0/0x560CC0、槽 6=0x5F3AD0、槽 7=0x5F3A50、槽 8=0x5F3AE0、槽 10=0x5F3FE0、槽 11=0x5F34A0、槽 25(0xB0D7F8)=0x5F38A0，表尾紧邻 0xB0D7FC `"makefile"` 字符串）；随后 6 段 0x410 步长词表块（+0x10/0x420/0x830/0xC40/0x1050/0x1460）逐块初始化 {`+0`=strPtr、`+4`=buf、`+8`=len、`+0xC`=byte flag、`+0x10`=0xFFFFFFFF}（0x5F3566–0x5F3671）；再按词表描述数组 0xAE55C8 统计总长并 `0x66EE10` 分配、`0x9E7030` 清零、`rep movsd/movsb` 逐条复制、以字 `[0xAE6758]=0x000A`（`\n`）分隔（0x5F3675–0x5F3713），结果存 `[this+0xC]`（析构时由 0x5F38A0 首个 `0x66EE0B` 释放，互为对偶）；末尾处理 `[+0x10]` 非空的词表项（0x5F3715+）——调用者 0x5F34F0（工厂 0x5F34B0 内） |
| 0x5F38A0 | **LexerDMIS scalar deleting dtor（约 0x1A4 指令，LexerDMIS vtable 0xB0D794 槽 25 / 偏移 0x64，经 0x5F3480 Release thunk `jmp [obj.vt+0x64]` 转发；批 89 记为独立 vt 0xB0D7F8 槽 0 有误，0xB0D7F8 全二进制 0 处 dword 引用）**：`[esi]=0xB0D794` 写回 LexerDMIS vtable（0x5F38A9）、`0x66EE0B([esi+0xC])` 释放（0x5F38A6–0x5F38B4）；随后按 6 组 WordList 双指针逐组释放并清零三字段：`+0x1460/+0x1464`（0x5F38B7–0x5F38ED）、`+0x1050/+0x1054`（0x5F3919–0x5F392D）、`+0xC40/+0xC44`（0x5F3937–0x5F396D）、`+0x830/+0x834`（0x5F3977–0x5F39AD）、`+0x420/+0x424`（0x5F39B7–0x5F39ED）、`+0x10/+0x14`（0x5F39F7–0x5F3A1B），每组两次 `0x66EE0B`（词数组与单词表）；末尾 `[esi]=0xB157C8`（`.?AVDefaultLexer@Scintilla@@`，基类 vtable 复位，0x5F3A29）；`arg&1` 时 `delete(this,0x1870)`（0x5F3A31–0x5F3A3C）——与 0x5F3520 构造、0x5F3A50 的 6 段槽位表完全对偶 |
| 0x5F3A50 | **LexerDMIS::WordListSet（48 指令，`ret 0xC`，vtable 0xB0D794 槽 7）**：`arg0`（索引）`>5` 返回 -1（0x5F3A56–0x5F3A59 与跳转表 0x5F3AB0）；0..5 分别取 `this+0x10/0x420/0x830/0xC40/0x1050/0x1460`（0x5F3A62–0x5F3A8A）；命中后 `0x647E10(sub)`（子对象 reset，0x5F3A90–0x5F3A92）+ `0x66D850(sub, kw)`（关键字设置，0x5F3A97–0x5F3A9C）——即 LexerDMIS 的 6 段 WordList 槽位表 |
| 0x5F3AD0 | **LexerDMIS::GetNamedScopeFor 之前的公共槽（5 指令，`ret 4`，vtable 0xB0D794 槽 6）**：`mov eax,[ebp+8]`（arg0）、`mov eax,[eax+0xC]`、`ret`——即读 arg0 的 [+0xC] 字段返回（词法器基类访问器，DefaultLexer::GetLexerName 之外的通用槽） |
| 0x5F4710 | **MetaPost 词法器接口探测（624 指令，SEH 帧 0xA32BB8）**：0x400 字节行缓冲（`sub esp,0x410`）逐字符收集，遇 `
`/`
` 停（0x5F4726+）；超长（>0x3FF）抛 0x7B7574（越界抛；0x5F4975 附近）；返回 0/1/2 三态（interface 无/match/全匹配）——字面量已直读：`interface=none`（0xB0D808）、`interface=metafun`（0xB0D818）、`interface=metapost`（0xB0D84C）、`interface=mp`（0xB0D860）、`%D \module`（0xB0D024）、`lexer.metapost.com`（0xB0D82C）、`lexer.metapost.int`（0xB0D884）、`verbatimtex`（0xB0D870）、`etex`（0xB0D87C）、`btex`（0xB0D8A8）——即 Context/ConTeXt MetaPost 源的 interface 声明行探测，判定词法模式 |
| 0x5F5660 | **OptionSetNim scalar deleting dtor（35 指令，vtable 0xB0DCFC 槽 0 / 0xB0DD04 槽 0）**：`call 0x5F7050`（Nim 释放链，0x5F5666–0x5F566B）；`arg&1` 时 `delete(this,0x3C)`（0x5F5671–0x5F5679）——对象 0x3C 字节；RTTI 直读 `.?AUOptionSetNim@?A0x876174e2@@`（子类）与 `.?AV?$OptionSet@UOptionsNim@?A0x876174e2@@@Scintilla@@`（基类，0xB0DD04）；基类 vtable 0xB0DD04 槽 1..11 预告批 91 成员：0x5F5690/0x5F56B0/0x5F57C0/0x5F5A60/0x5F58E0/0x5F5A90/0x5F5B60/0x5F68E0 |

> 人工语义累计 **5,097 个地址**（去重；批 90 末 2,706，批 88b +38、批 91 +39、**宇宙 v4 缺口补全 `hand_semantics_gapfill` +2,315**）；台账 `documented` = **7,227**，可达 6,016 = **verified 6,016 + derived 0**（derived 已清零）；`none` 26,038（全部不可达，范围外）。

### 16.90 批次 91：LexerNim/LexerVerilog 词法器族、std::map 树原语族、LexerBasic vtable 槽与字符类表（39 条）

批次范围 `0x5F5900`–`0x5FF5A0`：LexerNim scalar deleting dtor（vtable 0xB0DD0C）、std::map
红黑树原语（头节点分配 0x5F7160 / 树递归销毁 0x5F7180 / 节点键值 string 析构 0x5F71D0 / 单节点销毁
0x5F7700 / `_Insert` + 重平衡 0x5F7720 及其 OptionSetBasic/OptionSetVerilog 孪生实例 0x5FA410/0x5FA430）、
LexerBasic vtable 0xB0E254 槽位（c_str 访问器 0x5F8490/0x5F86E0、属性查询 0x5F8930、WordListSet
0x5F8960）、LexerVerilog 全 vtable 槽（0x5FB6A0–0x5FBA90）、OptionSetVerilog 基类子析构 0x5FF3C0
（vtable 0xB0E944 写回）。**字面量字节直读**：`"map/set<T> too long"`（0xAE70D4）、`0xAD98DB` 处空串
（0x5FBA90 直读证据）。

| addr | 人工语义（批 91） |
|---|---|
| 0x5F5900 | **词法器接口直返桩（10 指令，`ret 8`）**：`mov eax,[ebp+0xC]`（0x5F5903）后直接 `ret 8`——第 2 参数原样回传，无副作用、无 vtable 写入。vtable 双引用直证：LexerBasic vtable 0xB0E254 槽 15/16（0xB0E290/0xB0E294 均为 0x5F5900，.data 直读）——即 ILexer 接口中两个参数透传槽（如 GetNamedScopeFor 类查询的公共空实现），LexerNim/LexerBasic/LexerVerilog 家族共用 |
| 0x5F59E0 | **LexerNim scalar deleting dtor（127 指令，vtable 0xB0DD0C = `.?AVLexerNim@@`，COL 0xB3ACA4 直读；0x5F59EC 处 `[esi]=0xB0DD0C` 写回）**：先 `lea ecx,[esi+0x42C]` + `call 0x5F7050`（0x5F59E6–0x5F59F2，OptionSetNim 子对象基类析构）；`[+0x18]/[+0x1C]` 双指针块非空时两次 `0x66EE0B` 释放（0x5F59F7–0x5F5A0D，WordList 词数组）；`0x66EE0B([+0x14])` 释放词块（0x5F5A25–0x5F5A2D）；清零 `[+0x18]/[+0x1C]/[+0x20]/[+0x14]/[+0xC]`；末尾 `[esi]=0xB157C8`（`.?AVDefaultLexer@Scintilla@@` 基类 vt 复位，0x5F5A42）；`arg&1` 时 `delete(this,0x468)`（0x5F5A4A–0x5F5A55）——对象 0x468 字节 = {0x10 头, +0x14 词块, +0x18/+0x1C WordList 双指针, +0x428 选项结构, +0x42C OptionSetNim 0x3C}；同函数 0x5F5A60（槽 5）转发 0x5F6BB0(属性查询, 参数 (this+0x428, this+0x42C, name, out))，与 LexerBasic 0x5F8930 / LexerVerilog 0x5FB8F0 同型 |
| 0x5F7160 | **std::map 红黑树头节点分配（25 指令）**：`0x66EDD3(0x48)` 分配（0x5F7160–0x5F7167）；`[eax]/[eax+4]/[eax+8]=eax` 三指针自环（0x5F716A–0x5F716F）；字 `[eax+0xC]=0x101`（0x5F7172）——低字节 1 = 红黑树黑，高字节 1 = isnil，即 MSVC `_Tree` 头（header）节点标准布局（{left,parent,right,color\|isnil} + 0x38 值区 = 0x48）；0x5F76E0/0x5F9FB0 买节点时均以其为模板 |
| 0x5F7180 | **std::map 树递归销毁（65 指令，`ret 4`，thiscall）**：`[node+0xD]` isnil 判停（0x5F718D–0x5F7191）；先 `push [node+8]` 递归右子树（0x5F7193–0x5F7198），沿 `[node]` 左链迭代（0x5F719D）；每节点 `0x5F71D0(node+0x10)` 析构键值两段 std::string（0x5F719F–0x5F71A2）后 `delete(node,0x48)`（0x5F71A7–0x5F71AF）——实测 10 处 .text 调用点（0x5F7114、0x5FF484=OptionSetVerilog 基类析构、0x608C94、0x6157B4、0x626034、0x634674、0x645884、0x64AED4、0x661854 等），为 OptionSet 家族 `std::map<std::string,std::string>` 的 `_Erase`/clear 展开实例 |
| 0x5F71D0 | **std::map 节点键值 std::string 析构（140 指令，`ret`，thiscall；参数 = node+0x10）**：先处理值段 string：cap `[+0x34]≥0x10` 时 `0x7B6DF6(buf=[+0x20], cap+1)` 释放（0x5F71D3–0x5F7200，堆块校验上限 0x1000 否则 0x9EA02F 抛）；复位 size `[+0x30]=0`、cap `[+0x34]=0xF`、buf `[+0x20]=0`（0x5F7203–0x5F7211，MSVC SSO 16 字节）；再处理键段 string：cap `[+0x14]≥0x10` 时 `0x7B6DF6(buf=[0], cap+1)` 释放（0x5F7215–0x5F723C）；复位 `[+0x10]=0`、`[+0x14]=0xF`、`byte[0]=0`（0x5F7244–0x5F7252）——节点 0x48 = {0x10 头 + 键 string 0x18@+0x10 + 值 string 0x18@+0x30} |
| 0x5F76C0 | **std::map 节点 operator delete 薄壳（20 指令，`ret 4`）**：`push 0x48; push [ebp+8]; call 0x7B6DF6`（0x5F76C3–0x5F76CF）——仅将节点按 0x48 字节释放，无字段析构；供 0x5FF3C0 等已手动析构键值的路径复用（树头节点释放专用） |
| 0x5F76E0 | **std::map 买节点（29 指令，`ret`，thiscall）**：`0x66EDD3(0x48)` 分配（0x5F76E1–0x5F76EA）后从 `[ecx]`（map 对象持有的头指针）读 3 次并写入新节点 `[eax]/[eax+4]/[eax+8]`（0x5F76EA–0x5F76F8，新节点三指针暂指向老头，颜色/isnil 区尚未写）——对应 `_Buynode(nullptr,head)`，随后由 0x5F7720/0x5F9FB0 接线并着色 |
| 0x5F7700 | **std::map 单节点销毁（31 指令，`ret 4`）**：`0x5F71D0(node+0x10)` 析构键值两段 string（0x5F7707–0x5F770A）后 `delete(node,0x48)`（0x5F770F–0x5F7717）——`_Erase` 单节点路径；与 0x5FA410 完全同构（不同比较器实例化） |
| 0x5F7720 | **std::map _Insert + 红黑树重平衡（549 指令，SEH 帧 0xA32C10，`ret 0x14`）**：入口 `[ecx+4]`（节点计数）与 0x38E38E2 比较，超限走 0x5F7933：`0x5F7700` 销毁候选节点后 `push 0xAE70D4` + `call 0x9E3FB5` 抛 "map/set<T> too long"（0x5F7933–0x5F7940，字面量直读）；计数 +1 写回（0x5F7739–0x5F773A）；按 `[ebp+0x10]`（父）/`[ebp+0x18]`（新节点）接边，根替换时三指针回写（0x5F7740–0x5F7773）；随后标准红黑树修复循环：父黑直接结束，父红时按叔色分两种——叔红则双黑上移（0x5F785D–0x5F7873），叔黑则按 4 种旋转（LL/RR/LR/RL）旋转 + 着色（左右旋转体 0x5F77AA–0x5F7906，`[+0xC]` 为颜色字节）；收敛后根置黑、返回 [ebp+8]=新节点指针（0x5F791E–0x5F792A）；调用者 0x5F7950（下层 lower_bound 0x430310 比较后的插入外层，ret 0x10） |
| 0x5F8360 | **OptionSetBasic scalar deleting dtor（35 指令，vtable 0xB0E24C = `.?AUOptionSetBasic@@`，COL 0xB3AD64 直读）**：`call 0x5F9DD0`（基类子析构，0x5F8366）；`arg&1` 时 `delete(this,0x3C)`（0x5F8371–0x5F8379）——对象 0x3C 字节；即 LexerBasic 内嵌 OptionSetBasic 子对象（LexerBasic+0x108C）的独立 deleting dtor |
| 0x5F8490 | **LexerBasic vtable 槽 2：内嵌 string c_str() 访问器（23 指令，`ret 4`）**：`eax=[ebp+8]+0x1098`（0x5F8493–0x5F8496，= OptionSetBasic 子对象 +0xC 处 std::string 的 buf 字段），`cap [eax+0x14]≥0x10` 时改取 `[eax]`（堆缓冲区），否则返回 SSO 内联 buf —— 即返回该 string 的 c_str()（0x5F849B–0x5F84A1） |
| 0x5F86E0 | **LexerBasic vtable 槽 6：内嵌 string c_str() 访问器（23 指令，`ret 4`）**：`eax=[ebp+8]+0x10B0`（0x5F86E3–0x5F86E6，= OptionSetBasic 子对象 +0x24 处 std::string），cap 判 `[eax+0x14]≥0x10` 取堆 buf 否则 SSO（0x5F86EB–0x5F86F1）——与 0x5F8490 对偶（OptionSet 两条内嵌 name/description 串） |
| 0x5F8880 | **LexerBasic scalar deleting dtor（139 指令，SEH 帧 0xA17A10，vtable 0xB0E254 = `.?AVLexerBasic@@`，COL 0xB0E250→0xB3AD9C 直读；0x5F88B2 处 `[esi]=0xB0E254` 写回）**：`lea ecx,[esi+0x108C]` + `call 0x5F9DD0`（0x5F88AC–0x5F88B8，内嵌 OptionSetBasic 按基类析构）；`lea ecx,[esi+0x1054]` + `call 0x449310`（0x5F88BD–0x5F88C3，+0x1054 处选项/属性结构析构）；`0x7B6E04(elemDtor=0x647E10, 4, 0x410, this+0x14)`（0x5F88C8–0x5F88D8，**4×0x410 词表块数组整体析构**）；`[esi]=0xB157C8` 基类 vt 复位（0x5F88E1）；`arg&1` 时 `delete(this,0x10C8)`（0x5F88E9–0x5F88F4）——对象 0x10C8 字节 = {0x10 头, +0x14 起 4×0x410 WordList, +0x1054 选项结构, +0x108C OptionSetBasic 0x3C}；注意：此前草稿把本函数临时标为 "OptionSetBasic dtor"，RTTI 直证纠正为 **LexerBasic**（OptionSetBasic 的 dtor 是 0x5F8360，小对象 0x3C） |
| 0x5F8930 | **LexerBasic vtable 槽 5：属性查询转发（44 指令，`ret 0xC`）**：`push [ebp+0x10]; ecx=[ebp+8]; push [ebp+0xC]; lea eax,[ecx+0x1054]; add ecx,0x108C; push eax; call 0x5F9760`（0x5F8933–0x5F8949）——以 (选项结构 this+0x1054, OptionSetBasic this+0x108C, name, out) 转发；返回值经 `movzx al` + `neg/sbb/neg/dec` 归一为 0（成功）或 -1（失败）（0x5F894E–0x5F8955）——与 LexerNim 0x5F5A60 / LexerVerilog 0x5FB8F0 同型槽 |
| 0x5F8960 | **LexerBasic vtable 槽 7：WordListSet（255 指令，SEH 帧 0xA32B3B，`ret 0xC`）**：`arg1`（词表索引）`>3` 直接返回 -1（0x5F8999–0x5F899C）；跳转表 0x5F8A60 4 槽分发到 `this+0x14/0x424/0x834/0xC44` 四个 0x410 词表块（0x5F899E–0x5F89BA）；后续：在栈上构造 0x420 字节临时比较器（清 0/0/0/byte0、`[+0x10]=-1`，0x5F89C7–0x5F89F2）；`0x66D850(temp, word)` 设置待查词（0x5F89F9）；`0x66D7A0(temp, slot)` 判定是否已存在（0x5F8A0D–0x5F8A13）；命中则 `0x66D850(slot, word)` 并 edi=0（0x5F8A17–0x5F8A1F）；释放临时比较器两段 `0x66EE0B`（0x5F8A21–0x5F8A3C）；返回 edi（0 成功 / -1 非词表） |
| 0x5F9DD0 | **OptionSet<OptionsBasic> 基类子析构（260 指令，SEH 帧 0xA17580，vtable 0xB0E2C0 = `.?AV?$OptionSet@UOptionsBasic@@@Scintilla@@`，COL 0xB0E2BC→0xB3AD88 直读；0x5F9DF6 `[edi]=0xB0E2C0` 写回）**：值串 cap `[+0x38]≥0x10` 释放 buf `[+0x24]` 并复位（cap=0xF、size `[+0x34]=0`、buf `[+0x24]=0`，0x5F9DFC–0x5F9E3E）；键串 cap `[+0x20]≥0x10` 释放 buf `[+0xC]` 并复位（0x5F9E42–0x5F9E80）；`lea ecx,[edi+4]` + `push [[edi+4]+4]` + `call 0x5F9F60`（0x5F9E8E–0x5F9E94，递归销毁内嵌 map 树）；头节点三指针自环复位 `[head]/[head+4]/[head+8]=esi` + `[edi+8]=0`（0x5F9E99–0x5F9EAC）；`delete(head,0x48)`（0x5F9EB3–0x5F9EBB）——对象 0x3C = {vt@0, map 头指针 +4, 计数 +8, 键 string @+0xC, 值 string @+0x24}；被 0x5F8360 (OptionSetBasic deleting dtor) 与 0x5F8880 (LexerBasic) 直接调用 |
| 0x5F9EE0 | **std::map<std::string,std::string> operator[]（126 指令，`ret 4`）**：`0x4E9A10` lower_bound 定位（0x5F9EF0）；命中比较：`0x430310(node+0x10 键, name)`（0x5F9F08–0x5F9F22，键 cap 判 0x10 的 SSO 分支）；若 `esi==head` 或比较结果 <0 → 走插入（0x5F9F30–0x5F9F4C）：`0x5F9FB0`（买 0x48 节点并从入参搬运键 string，0x5F9FDB–0x5FA02C，键搬移后源复位 SSO）+ `0x5FA090`（_Insert 接线）+ `eax=[ebp+8]`；两分支均返回 `node+0x28`（值段 string 引用）；insert 外层即 0x5F7950 同族实例 (ret 0x10/0x14) |
| 0x5F9F60 | **OptionSetBasic 实例 map 树递归销毁（65 指令，`ret 4`）**：与 0x5F7180 逐指令同构（isnil `[+0xD]` 判停、递归 `[+8]`、迭代 `[0]`、`0x5F71D0(node+0x10)`、`delete(node,0x48)`，0x5F9F6D–0x5F9F9E）——std::map<string,string> 的第二模板实例化（比较器类型不同故独立生成）；被 0x5F9DD0 在 +0x5F9E94 调用 |
| 0x5FA410 | **std::map 单节点销毁孪生实例（31 指令，`ret 4`）**：`0x5F71D0(node+0x10)` + `delete(node,0x48)`（0x5FA417–0x5FA427）——与 0x5F7700 同构的 _Erase 单节点路径（OptionSetBasic 实例） |
| 0x5FA430 | **std::map _Insert + 重平衡孪生实例（549 指令，`ret 0x14`）**：与 0x5F7720 同构：超长检查 0x38E38E2 → `0x5FA410` 销毁后 `push 0xAE70D4` 抛 "map/set<T> too long"（0x5FA43A 起，字面量与 0x5F7720 相同）；接线、4 种旋转、叔红双黑上移、根置黑全同——OptionSetBasic 实例（比较器类型差异导致独立实例化）；调用者 0x5FA660 （下层插入外层，与 0x5F7950 对偶） |
| 0x5FAAF0 | **字符类表记录追加（199 指令，SEH 帧 0xA1C690，`ret 8`）**：`[esi+0]` count、`[esi+4]` chars 数组——线性查找 `arg1`（char，0x5FAB25–0x5FAB30），未命中返回 -1（0x5FAB32–0x5FAB46）；命中后：`edi=[esi+0x14]`（累计 offset）+ `arg2`（长度），若 `edi>[esi+0xC]`（容量）拒绝返回 -1（0x5FAB4D–0x5FAB59）；`[esi+0x14]=edi` 前移；`ebx=[esi+8]+offset`（区间绝对起点）；`records=[esi+0x18]`，写 20 字节记录：`[rec+4]=ebx`（起点）、`[rec+8]=arg2`（长度）、`[rec+0xC]`（子 map 头，经 `0x487270` 分配后三指针自环，0x5FAB7B–0x5FAB99）、`[rec+0x10]=0`（子计数清 0，0x5FAB9C）；返回命中索引——`this` 即词法器 +0x18E0 字符类表结构（{count, chars, ..., limit, 累计 offset, 20 字节记录数组}） |
| 0x5FB090 | **OptionSetVerilog scalar deleting dtor（35 指令，vtable 0xB0E944 槽 0；COL 0xB0E940 = 0xB3AE70）**：`call 0x5FF3C0`（基类子析构，0x5FB096）；`arg&1` 时 `delete(this,0x3C)`（0x5FB0A1–0x5FB0A9）——对象 0x3C 字节；0x5FB0C0 处另有 `jmp 0x5FF3C0` 跳板（基类 vt 0xB0E94C 或子对象第二槽复用）；被 0x5FB3D0 (LexerVerilog dtor 对 this+0x18A4) 直接调用 |
| 0x5FB310 | **LexerVerilog 析构体（902 指令，SEH 帧 0xA32F96，vtable 0xB0E8D8 = `.?AVLexerVerilog@@`，COL 0xB0E8D4→0xB3AE14 直读；0x5FB318 `[esi]=0xB0E8D8`）**：①`lea ecx,[esi+0x1904]` + `0x4B50D0` 间接 Release 指向的 0x18 字节多态对象再 `delete(obj,0x18)`（0x5FB31E–0x5FB340）；② `+0x18F8/+0x18FC/+0x1900` 三指针向量：`0x600000` 析构 20 字节元素（0x5FB357），按 `(end-begin)/20` 释放块（imul 0x66666667 ÷20 直证，0x5FB362–0x5FB3C0）；③ `lea ecx,[esi+0x18A4]` + `call 0x5FF3C0`（OptionSetVerilog 基类析构，0x5FB3CA–0x5FB3D0）；④ `+0x1890` 树头：`0x5FF5F0` 入口递归销毁 0x58 节点树（0x5FB3E8）后 `delete(head,0x58)`（0x5FB3F5）；⑤ `+0x1884/+0x1888/+0x188C` 三指针数组：循环 `0x5FE0F0` 析构每 0x50 字节元素（0x5FB416–0x5FB422），按 ÷0x50 释放块（0x5FB42A–0x5FB486）；⑥ `+0x1878..+0x1880` 0xC 字节元素数组（imul 0x2AAAAAAB ÷12）整体释放（0x5FB490–0x5FB4F4）；⑦ 六组 WordList 双指针块 `+0x1468/+0x146C`、`+0x1058/+0x105C`、`+0xC48/+0xC4C`、`+0x838/+0x83C`、`+0x428/+0x42C`、`+0x18/+0x1C` 各两次 `0x66EE0B` 并清零三字段（0x5FB4FE–0x5FB665），`0x66EE0B([+0x14])` 释放词块（0x5FB66C）；⑧ `[esi+0xC]=0`、`[esi]=0xB157C8` 基类 vt 复位（0x5FB685）——对象 **0x190C** 字节（构造 0x5FBAC3 / scalar dtor 0x5FBB21 双 push 0x190C 直证）；布局：{0x10 头, 六组 WordList (0x410 步长), +0x1878 0xC 元素数组, +0x1884 0x50 元素数组, +0x1890 0x58 节点树, +0x18A4 OptionSetVerilog 0x3C, +0x18E0 字符类表簇, +0x1904 8 字节成员指针} |
| 0x5FB6A0 | **LexerVerilog vtable 槽 2：内嵌 string c_str() 访问器（23 指令，`ret 4`）**：`eax=[ebp+8]+0x18B0`（0x5FB6A3–0x5FB6A6，= OptionSetVerilog+0xC 的 std::string），cap `[eax+0x14]≥0x10` 取堆 buf 否则 SSO（0x5FB6AB–0x5FB6B3）——与 LexerBasic 0x5F8490 同型 |
| 0x5FB8F0 | **LexerVerilog vtable 槽 5：属性查询转发（37 指令，`ret 0xC`）**：`push [ebp+0x10]; ecx=[ebp+8]; push [ebp+0xC]; lea eax,[ecx+0x1898]; add ecx,0x18A4; push eax; call 0x5F6BB0`（0x5FB8F3–0x5FB909）——以 (选项结构 this+0x1898, OptionSetVerilog this+0x18A4, name, out) 转发（0x5F6BB0 为共享属性查询体）；`movzx eax,al` 返回 0/1（0x5FB90E）——与 LexerBasic 0x5F8930 / LexerNim 0x5F5A60 同型槽（此处未归一为 -1） |
| 0x5FB920 | **LexerVerilog vtable 槽 6：内嵌 string c_str() 访问器（23 指令，`ret 4`）**：`eax=[ebp+8]+0x18C8`（0x5FB923–0x5FB926，= OptionSetVerilog+0x24 的 std::string），cap 判 `[eax+0x14]≥0x10`（0x5FB92B–0x5FB931）——与 0x5FB6A0 对偶 |
| 0x5FB940 | **LexerVerilog vtable 槽 12：字符类记录追加转发（27 指令，`ret 0xC`）**：`push [ebp+0x10]; ecx=[ebp+8]; push [ebp+0xC]; lea ecx,[ecx+0x18E0]; call 0x5FAAF0`（0x5FB943–0x5FB952）——this = 词法器 +0x18E0 字符类表；转发的 0x5FAAF0 在 chars 线性查字符、越界拒绝、写 20 字节记录 {+4 区间起点, +8 长度, +0xC 子 map 头, +0x10 子计数} |
| 0x5FB960 | **LexerVerilog vtable 槽 13：字符类索引查找（79 指令，`ret 8`）**：count `[arg0+0x18E0]`、chars 基址 `[arg0+0x18E4]`——线性比对 `arg1`（有符号 char，0x5FB96B–0x5FB98B）；未命中返回 -1（0x5FB98D–0x5FB994）；命中：`idx*5`（×20 字节记录）→ `[arg0+0x18F8]`（records 数组）+ `idx*20 + 4` 取 32 位字段返回（0x5FB997–0x5FB9AC，即记录的区间起点字段） |
| 0x5FB9B0 | **LexerVerilog vtable 槽 14：字符类索引查找（78 指令，`ret 8`）**：与 0x5FB960 同一线性查找（count/chars/records 同源，0x5FB9B7–0x5FB9DB），但未命中返回 0（0x5FB9DD–0x5FB9E3），命中返回记录 `+8` 字段（长度，0x5FB9EA–0x5FB9F6） |
| 0x5FBA00 | **LexerVerilog vtable 槽 15：区间子 map 查询 + 子样式位（37 指令，`ret 8`）**：`eax=arg1 & ~0x40`（清 0x40 位，0x5FBA0A–0x5FBA0C）；`lea ecx,[arg0+0x18E0]; push eax; call 0x5FABC0`（0x5FBA10–0x5FBA16，0x5FABC0 在 20 字节记录区间中按 position 返回子 map 头或原值）；`esi=arg1 & 0x40` 后 `or eax,esi` 把 0x40 位恢复（0x5FBA1B–0x5FBA1E）——即 0x40 位（子样式标记）透传的区间查询槽 |
| 0x5FBA30 | **LexerVerilog vtable 槽 16：清子样式位（13 指令，`ret 8`）**：`mov eax,[ebp+0xC]; and eax,0xFFFFFFBF`（0x5FBA33–0x5FBA36）——返回第 2 参数清除 0x40 位后的值，无其他动作（PrimaryStyleFromStyle 型语义） |
| 0x5FBA40 | **LexerVerilog vtable 槽 17：字符类表枚举/复位转发（21 指令，`ret 4`）**：`mov ecx,[ebp+8]; lea ecx,[ecx+0x18E0]; call 0x5FAC80`（0x5FBA43–0x5FBA4C）——转发至 0x5FAC80（字符类表上的批量操作，ret 4） |
| 0x5FBA60 | **LexerVerilog vtable 槽 18：区间命中插入转发（27 指令，`ret 0xC`）**：`push [ebp+0x10]; ecx=[ebp+8]; push [ebp+0xC]; lea ecx,[ecx+0x18E0]; call 0x5FAC20`（0x5FBA63–0x5FBA72）——0x5FAC20 扫描 20 字节记录（+4 起点/+8 长度），position 命中区间则 `0x5FA810(record, position, val)` 写入该记录的子分类 map，未命中直接返回 |
| 0x5FBA80 | **LexerVerilog vtable 槽 19：常量访问器（8 指令，`ret 4`）**：`mov eax,0x40; ret 4`（0x5FBA80–0x5FBA85）——返回常量 0x40（该类词法器保留的样式上界/子样式位宽）；注意：此前会话草稿误记为 "push ebp/mov ebp,esp 空桩"，按 size=8 逐指令重读后实为常量返回桩，本批更正 |
| 0x5FBA90 | **LexerVerilog vtable 槽 20：空串常量访问器（8 指令，`ret 4`）**：`mov eax,0xAD98DB; ret 4`（0x5FBA90–0x5FBA95）——返回 0xAD98DB 处空字符串（该地址字节 0x00，直读）；紧邻 0xAD98DC 起是 GBK "解码失败：无法解码请求正文"，属字符串池相邻项，与本槽返回内容无关；其他词法器对应槽亦返回空串常量 |
| 0x5FBB10 | **LexerVerilog scalar deleting dtor（38 指令，vtable 0xB0E8D8 槽 25 / Release，`ret 4`）**：`call 0x5FB310`（析构体，0x5FBB16）；`arg&1` 时 `delete(this,0x190C)`（0x5FBB21–0x5FBB2C）——**对象 0x190C 字节**（与构造 0x5FBAC3 的 push 0x190C 双证；此前草稿的 0x1904 是成员偏移，本批更正）；返回 this（0x5FBB2F） |
| 0x5FE0F0 | **0x50 字节三 string 结构子析构（212 指令，`ret`，thiscall；无 vtable 写回、无 map）**：值段 3：cap `[+0x4C]≥0x10` 释放 buf `[+0x38]` 并复位（cap=0xF、size `[+0x48]=0`、buf=0，0x5FE0F3–0x5FE12E）；值段 2：cap `[+0x30]≥0x10` 释放 buf `[+0x1C]` 复位（0x5FE139–0x5FE170）；值段 1：cap `[+0x18]≥0x10` 释放 buf `[+0x4]` 复位（0x5FE17B–0x5FE1B2）——三段 MSVC SSO std::string（buf/16 字节 + size@+0x10 + cap@+0x14，段距 0x1C，结构 0x50）；实测 15 处 .text call 点：0x5FB418（LexerVerilog 析构对 +0x1884 的 0x50 元素数组循环 0x5FB416–0x5FB422）、0x5FC496/0x5FC4F2/0x5FD71A/0x5FD83F/0x5FD970/0x5FDB63/0x5FF354/0x5FFAD7/0x603214/0x6062FA/0x60641D/0x606575/0x6085C2/0x6086E2（同词法器单元 Lex/Fold 局部数组清理与 SEH 展开路径）——数组元素 dtor |
| 0x5FF3C0 | **OptionSetVerilog 基类子析构（260 指令，SEH 帧 0xA17580，vtable 0xB0E944，0x5FF3E6 `[edi]=0xB0E944` 写回）**：值串 cap `[+0x38]≥0x10` 释放 buf `[+0x24]` 并复位（0x5FF3EC–0x5FF42E）；键串 cap `[+0x20]≥0x10` 释放 buf `[+0xC]` 并复位（0x5FF432–0x5FF470）；`lea ecx,[edi+4]` + `push [[edi+4]+4]` + `call 0x5F7180`（0x5FF47E–0x5FF484，递归销毁内嵌 map 树）；头节点三指针自环复位 + `[edi+8]=0`（0x5FF489–0x5FF49C）；`delete(head,0x48)`（0x5FF4A3–0x5FF4AB）——对象 0x3C = {vt@0, map 头 +4, 计数 +8, 键 string @+0xC, 值 string @+0x24}，与 OptionsBasic 版 0x5F9DD0 同型；被 0x5FB090 (OptionSetVerilog deleting dtor) 与 0x5FB310 (LexerVerilog dtor 对 +0x18A4) 调用 |
| 0x5FF5A0 | **0x58 字节节点树递归销毁（65 指令，`ret 4`，thiscall）**：`[node+0xD]`（ishead/isnil）判停（0x5FF5AD–0x5FF5B1）；先 `push [node+8]` 递归子树（0x5FF5B3–0x5FF5B8 自调），沿 `[node]` 链迭代（0x5FF5BD）；每节点 `0x600040(node+0x10)` 析构 0x48 字节值子对象（0x5FF5BF–0x5FF5C2）后 `delete(node,0x58)`（0x5FF5C7–0x5FF5CF）——LexerVerilog +0x1890 树头所用节点族（子树指针 +8、链指针 +0、ishead +0xD、值区 +0x10..0x58）；调用者 0x5FBD12 (LexerVerilog dtor)、0x5FF11B/0x5FF631/0x600205/0x603D3C 等 6 处 |

### 16.91 批次 88b：DecorationList 容器族、`$(...)` 属性替换解析器、样式表 vector/map 原语族（38 条）

批次范围 `0x5CE450`–`0x5D2ED0`：DecorationList 谓词删除（0x5CE450/0x5CE580）、标记掩码累积 0x5CE620、
有序插入 0x5CEA40、镜像向量重建 0x5CEC10、指针向量扩容 0x5CEC80；`$(...)` 递归替换解析器 0x5CF2B0
（strchr 找 `b"$("` + memchr 找 `')'` + 深度上限 100）与解析外壳 0x5CF620；样式表 vector 族
（0x4C 记录扩容 0x5D1B20/0x5D23B0、0x20/0x24/0x18/8 字节元素增长 0x5D1CE0–0x5D2220、逐字段拷贝
0x5D2570）与 map 节点克隆 0x5D29C0 / 有序插入 0x5D29F0。**本批含 3 处对批 88 旧边界的更正**
（0x5CEA40 权威 size=458、0x5D02D0 权威 size=1169 + 0x5D0770 独立函数、0x5D1B20 权威 size=433）。

| addr | 人工语义（批 88b） |
|---|---|
| 0x5CE450 | **DecorationList 谓词删除 + 镜像向量重建（302 字节，`ret 8`，thiscall）**：`sub [this+0x10],arg2`（0x5CE45E，计数先减）；遍历 `[this+0x14]..[this+0x18]` 指针向量，逐元素 `call 0x66CC60(ecx=[elem]+8, arg1, arg2)`（0x5CE490–0x5CE4A6）重建元素内部状态；`[this+0x10]==0` 时直接释放全部元素（`(*(*p))(1)`，0x5CE4C8–0x5CE4D9）并 `[+0x18]=[+0x14]`；否则按虚表槽 `vtbl+4` 返回布尔做 std::remove_if 压缩（保留者前移、被覆盖者 `vtbl+0(p,1)` 释放，0x5CE4F2–0x5CE540）；压缩后 `call 0x5CE9C0(begin,newEnd,&end)` 收缩区间（0x5CE542–0x5CE54D）；末尾比较 `([+0x18]-[+0x14]) xor ([+0x24]-[+0x20])`，`test 0xFFFFFFFC` 非零即尺寸失配 → `[+0xC]=0`（清脏标记）并 `call 0x5CEC10` 重建镜像向量（0x5CE558–0x5CE573） |
| 0x5CE580 | **DecorationList 谓词删除（槽 8 版本，148 字节，`ret`，thiscall 无参）**：与 0x5CE450 同型但谓词不同：逐元素 `call dword ptr [vtbl+8]`（0x5CE5A4），`cmp eax,8 / jl` 判定（0x5CE5A7–0x5CE5AA）——**返回值 ≥ 8 者保留、< 8 者删除**；压缩移动 + `vtbl+0(p,1)` 释放（0x5CE5D0–0x5CE5E4）；`call 0x5CE9C0` 收缩（0x5CE5FA）；随后**无条件** `[+0xC]=0` + `call 0x5CEC10`（0x5CE602–0x5CE609）——本函数用于按“装饰类型 ≥ 8（行标记类）”过滤 |
| 0x5CE620 | **DecorationList 32 位标记掩码累积（148 字节，`ret 4`）**：遍历 `[+0x14]..[+0x18]`，每元素取 `ecx=[elem+8]`、`esi=[elem+0xC]`，`call 0x58DE30(arg1)` 得索引（0x5CE645–0x5CE650）；以 `{base@0, count@+0x10, limit@+0x14, base2@+0x18}` 稀疏表定位 dword 槽：`ecx<[esi+0x14]` → 负索引走 `esi+0xC`，`ecx<[esi+0x10]` → `base+ecx*4`，否则 `base+(base2+ecx)*4`（0x5CE652–0x5CE678）；槽非零时再取 `[vtbl+8]`，`cmp eax,0x20 / jge` 越界即忽略，否则 `bts mask,eax`（0x5CE680–0x5CE699）；返回 32 位掩码 —— **“该行当前生效的装饰位集合”查询** |
| 0x5CE9C0 | **指针向量区间收缩原语（127 字节，`ret 0xC`）**：`ecx=this`、`arg1=新起点`、`arg2=区间终点`、`arg3=输出槽`；`[esi..this+4)` 中存活者前移覆盖 `[edi..)`，每覆盖一个 `vtbl+0(p,1)` 释放被覆盖者（0x5CE9E4–0x5CE9F8）；尾段 `[edi..oldEnd)` 逐个 `vtbl+0(p,1)` 释放（0x5CEA13–0x5CEA24）；`[this+4]=edi` 并 `*arg3=旧 begin`（0x5CEA29–0x5CEA35）——std::vector<装饰指针>::erase 的移动+销毁 |
| 0x5CEA40 | **DecorationList 有序插入（权威 size=458，止 0x5CEC0A；旧批 88 的 1072 含 0x5CEC10/0x5CEC80，本批更正）**：`0x66EDD3(0x10)` 新建 0x10 字节节点并 `[+0]=0xB0C74C`（Decoration<int> RTTI，0x5CEA5x）；`0x66C7B0` 构造、`0x66CB20` 绑定；以 `sar eax,1` 二分定位插入下标；容量不足转 `0x5CEC80` 扩容；元素按 4 字节指针存储，插入后回写计数 `[+0x10]` 并置脏 |
| 0x5CEC10 | **DecorationList 镜像向量重建（99 字节，`ret`，thiscall）**：`[+0x24]=[+0x20]` 先复位（0x5CEC22）；遍历 `[+0x14]..[+0x18]`（元素数 `(end-begin+3)>>2`，begin>end 时为 0，0x5CEC29–0x5CEC3B）；逐个 append 指针到 `[+0x20]` 向量：`[+0x24]!=cap` 直接写入并 `+4`（0x5CEC4A–0x5CEC55），否则 `call 0x5C2100` 扩容（0x5CEC5C）——**把装饰指针向量同步到渲染侧镜像数组**，被 0x5CE450/0x5CE580/0x5CEA40 的收尾调用 |
| 0x5CEC80 | **4 字节指针向量扩容（496 字节，`ret 8`）**：容量上限 `0x3FFFFFFF`（0x5CECxx）；新块 `0x66EDD3`、旧块 `0x7B6DF6` 释放；增长因子 1.5（`cap+cap/2`）；溢出/越界分别抛 `0x9EA02F`（bad_alloc）与 `0x412660`（invalid_argument）；拷贝后回写 begin/end/cap —— DecorationList 指针向量的 `_Reallocate` |
| 0x5CEFD0 | **装饰簇字符串/向量重建（370 字节，SEH 对齐帧 `and esp,0xFFFFFFF8`）**：`0x413550` assign 两处、`0x50AFC0`、`0x413D50` 构造、`0x7B6DE5`/`0x7B6DF6` 释放、`0x9EA02F` 抛 bad_alloc —— 失败路径带 SEH 清理的容器重绑定 |
| 0x5CF150 | **属性名查表（251 字节）**：构造 `std::string` 键后 `call 0x4878A0` lower_bound 查 map（键 `[+0x10]/[+0x20]/[+0x24]`，值 `[+0x28]/[+0x3C]`）；未命中返回 `0xAD965E` **空串**（直读该地址首字节 0x00）——`$(属性名)` 变量替换的名字解析 |
| 0x5CF2B0 | **`$(...)` 递归替换解析器（871 字节）**：`0x412350`（strchr，找 `b"$("` 两字节模式，0x5CF2B0 族常量）、`0x9E8600`（memchr，找 `')'`）、`0x413550` assign 片段、`0x5CF150` 查名、`0x9E6AB0` memmove 原地删除已替换区间、`0x41BE60` insert 替换值、`0x411B10` 抛异常（未闭合括号）——**逐层展开 `$(name)` 变量** |
| 0x5CF620 | **`$(...)` 解析外壳（253 字节）**：`push 0x64` 深度上限 100（0x5CF6xx）；调 0x5CF2B0 完成替换；`0x9EF62D` 把结果转数值 —— 供样式数值项使用 |
| 0x5CFAB0 | **视图/样式聚合对象构造（1573 字节，`ret 4`）**：依次 `0x5D1500`（32 个 LineMarker 记录）、`0x5D1470`（36 个 0x20 字节记录）、`0x5D02D0`（绘制配置构造）、`0x5D23B0`（0x4C 向量 reserve）、`0x5D2220`（0x24 向量增长）、`0x5D20C0`/`0x5D1EC0`/`0x5D1CE0`（0x20/0x18/8 字节向量增长）、`0x5CABB0`、`0x436260` —— **把本批所有成员向量一次性初始化的总装函数** |
| 0x5D00E0 | **聚合对象析构（292 字节，SEH 帧 0xA237B0）**：`0x5D1A50` 清 `[+0xC]` 列表两次、`0x43C0B0`、`0x5D16C0`、`0x5D1730`、`0x5D1850`、`0x5D1990` 各成员析构、`0x7B6DF6` delete、`0x66EE0B` free、`0x599EB0` —— 与 0x5CFAB0 对称的清理路径 |
| 0x5D0210 | **布局缓存失效（188 字节，`ret`，thiscall）**：`[+0xF0]==0` 时缓存值取 0，否则取 `[+0xD0]`（0x5D0210–0x5D0225）；写入 `[+0xEC]`；`[+0xD8]=0xFFFFFFFF`（无效哨兵）；随后遍历 `[+0xE0]..[+0xE4]` 逐项失效（0x5D0237–0x5D0246） |
| 0x5D02D0 | **绘制配置构造 #1（权威 size=1169，止 0x5D0769；旧批 88 的 2492 含 0x5D0770，本批更正）**：`0x5D1210` 基构造；`[+0x20]=0x100`；`[+0x34]` 起三组 XMM 颜色常量 `0xB15BC0/0xB15BD0/0xB15B70`；`[+0x58]/[+0x5C]=0x41000000`(20.0f)、`[+0x60]=0x42800000`(64.0f)；`[+0x6C]/[+0xB4]=0xC0C0C0`、`[+0x78]=0xD7D7D7`、`[+0x7C]=0xB0B0B0`、`[+0x114]=0x7F7F7F`、`[+0xBC]=0xFF0000`、`[+0x94]/[+0xC4]=0xFFFFFF`、`[+0x120]=0xFFFF`；`0xA59A28`=USER32!GetSysColor(15/20) 取系统色；`0x5C23F0` 构造 `[+0xE0]`；末尾 `[+0x190]=0`，`ret 4` |
| 0x5D0770 | **绘制配置构造 #2（权威 size=1308，独立函数起点；旧批 88 将其并入 0x5D02D0）**：`0x5D1A50` 清 `[+0xC]` 列表；`0xA59A28` GetSysColor；`0x5D12E0` 批量初始化 0x4C 元素表；遍历 `[+0xC]` 树调 `0x41F1E0` 迭代；按 `vtbl+0x20/0x6C/0x70/0x74/0x7C/0x68` 取字体度量；`0xAE675C`=" " 参与串接；`fistp` 取整、魔数 `0x66666667` 除 20；收尾 `0x5D0210`，`ret 8` |
| 0x5D0CA0 | **按索引取样式记录（187 字节，`ret 4`）**：以 `0x6BCA1AF3` 魔数（÷0x4C）计算 `[+0x14]` 向量元素数（0x5D0CA0–0x5D0Cxx）；`0x5D1210` 保证容量、`0x66D550` 取元素 —— `style[i]` 访问器 |
| 0x5D0DF0 | **样式表辅助（244 字节，`ret`）**：仅调 `0x66D550`（容器元素访问），其余为内联字段读写 —— 0x4C 记录的属性读取 |
| 0x5D0EF0 | **缓存值读取（19 字节，`ret`）**：`[+0xF0]==0` → 返回 0；否则返回 `[+0xEC]` （0x5D0EF0–0x5D0F02）—— 与 0x5D0210 写入端配对 |
| 0x5D0F10 | **区间参数换算（138 字节，`ret 8`）**：无调用；对两个入参做 0x24/0x4C 步长换算并返回偏移 —— 元素下标 ↔ 字节偏移 |
| 0x5D0FF0 | **四参数区间计算（254 字节，`ret 0x10`）**：无调用；按 `[+0x14]` 向量 base/end 与两个入参计算覆盖区间 —— 绘制裁剪范围 |
| 0x5D10F0 | **模式设置（116 字节，`ret 4`）**：`arg-1` 分四路（0x5D10F8–0x5D1105），分别写 `[+0x180]=1/2/3/0`，返回“是否发生变化”（`setne al`，旧值比较在写入前，0x5D1109–0x5D1161） |
| 0x5D11F0 | **标志判定（21 字节，`ret`）**：`[+0x128]==2` 或 `[+0x128]&0x10` → 返回 1，否则 0（0x5D11F0–0x5D1204） |
| 0x5D1210 | **样式表扩容至 ≥N（199 字节，`ret 4`）**：以 `0x6BCA1AF3`（÷0x4C）取当前元素数，`0x5D1B20` resize 到 arg；超过 0x20 个元素后，从第 0x20 个起用 `0x5D1580` 以 `[+0x9C1]`/`[+0x9C2]` 两字节为参数填充（0x5D1251–0x5D1276）；`0x66D550` 取元素 |
| 0x5D1470 | **vector<0x20>×36 初始化构造（117 字节，`ret 8`）**：`[0]=[4]=[8]=0` 后 `call 0x5D1790`（0x20 字节元素分配，arg=0x24=36）；成功后循环 36 次写默认记录：`+0/+4/+8/+0xC=0`、`byte +0x10=0`、`+0x14=0x1E`(30)、`+0x18=0x32`(50)、`+0x1C=0`，步长 0x20（0x5D14A0–0x5D14DA）；`[+4]=end` |
| 0x5D1500 | **vector<0x24>×32 初始化构造（127 字节，`ret 8`）**：`call 0x5D18D0`（0x24 字节元素分配，arg=0x20=32）；循环 32 次写 LineMarker 默认记录：`[+0]=0xB0C79C`（.?AVLineMarker@Scintilla@@）、`+4/+8=0`、`+0xC=0xFFFFFF`（白）、`+0x10=0xFF`(255)、`+0x14=0x100`(256)、`+0x18/+0x1C/+0x20=0`，步长 0x24（0x5D1530–0x5D1574） |
| 0x5D1790 | **0x20 字节元素分配（181 字节，`ret 4`）**：上限 `0x7FFFFFF`；`0x66EDD3` 分配 `n*0x20+0x23` 后 `and 0xFFFFFFE0` 对齐并把原始指针存于 `[aligned-4]`（SSE 对齐超配模式，0x5D17xx）；失败返回 0 |
| 0x5D18D0 | **0x24 字节元素分配（182 字节，`ret 4`）**：上限 `0x71C71C7`（=0x100000000/0x24）；`lea edi,[eax+eax*8]; shl edi,2` 计算 `n*36`（0x5D18xx）；`0x66EDD3` 分配，失败返回 0 |
| 0x5D1B20 | **vector<0x4C> resize（权威 size=433；旧批 88 的 1544 含 0x5D1CE0/0x5D1EC0/0x5D20C0，本批更正）**：魔数 `0x6BCA1AF3` 除 0x4C 取元素数、上限 `0x35E50D7`；`0x5D1580` 填充新元素、`0x5D2570` 拷贝旧元素；`[+0x44]=0xB0AA14`（Font RTTI）复位；`ret 8` |
| 0x5D1CE0 | **vector<8 字节> 增长（468 字节，`ret 0xC`）**：上限 `0x1FFFFFFF`；旧块 `0x7B6DF6` 释放、新块 `0x66EDD3`；元素搬移 `0x9E6AB0`(memmove)、复制 `0x583300`；析构循环 `0x5D1E00`；溢出抛 `0x9EA02F`/`0x412660` |
| 0x5D1EC0 | **vector<0x18 字节> 增长（506 字节，`ret 0xC`）**：魔数 `0x2AAAAAAB`（÷24）取元素数；同 0x5D1CE0 的搬移/复制/析构骨架（`0x9E6AB0`/`0x583300`/`0x5D1FEA`） |
| 0x5D20C0 | **vector<0x20 字节> 增长（341 字节，`ret 0xC`）**：调用 `0x5D1790`（0x20 字节元素分配，0x5D20xx）；`0x9E6AB0` 搬移、`0x583300` 复制；`0x7B6DF6` 释放旧块 |
| 0x5D2220 | **vector<0x24 字节> 增长（396 字节，`ret 0xC`）**：魔数 `0x38E38E39`（÷36）取元素数；`0x5D18D0` 分配新块、`0x5D26B0`/`0x5D2830` 搬移与析构、`0x7B6DF6` 释放；溢出抛 `0x412660`/`0x9EA02F` |
| 0x5D23B0 | **vector<0x4C> 重分配（权威 size=437；旧批 88 的 754 含 0x5D2570，本批更正）**：魔数 `0x6BCA1AF3`（`sar 5`，÷0x4C）取旧/新元素数（0x5D23B9–0x5D23E3）；上限 `0x35E50D7`；增长因子 `new + new/2`（`shr 1` + `cmovb`，0x5D241F–0x5D2431）；旧区间 `0x5D1A20` 逐元素析构后 `0x7B6DF6` 释放（`cmp ecx,0x1000` 分支 + `[eax-4]` 取原始指针，0x5D2436–0x5D246E）；新块 `0x66EDD3`（大块带 `+0x23`/`&0xFFFFFFE0` 对齐与 `[aligned-4]` 回填，0x5D2489–0x5D24C7）；`0x5D2570` 拷贝旧元素、`[+4]=新 end`（0x5D24E6–0x5D24F7） |
| 0x5D2570 | **0x4C 样式记录逐字段拷贝（272 字节，`ret`）**：无调用，全部内联；目标步长 0x4C、源步长 0x4C；每条写 `[+0]=0xB156E0`（.?AVFontAlias@Scintilla@@）、`+4=0`、`+0x18=0xFFFFFF`、`+0x14=0x190`(400)、`+0x38/+0x3C/+0x40=0x3F800000`(1.0f×3)、`+0x34=2`，再从源记录复制 `[esi-0x50]`/`[esi-0x4C]`/`[esi-0x70]` 等字段（0x5D2590–0x5D2671）—— vector<0x4C> 的移动构造循环 |
| 0x5D2720 | **0x4C 记录就地搬移/比较（261 字节，`ret`）**：无调用；`ebx=edx` 双指针步进 0x4C，逐字段复制 —— 与 0x5D2570 配对的就地版本 |
| 0x5D29C0 | **map 节点克隆（47 字节，`ret 0xC`）**：`call 0x437780` 分配 0x2C 字节并复制空头自环（0x437780: `0x66EDD3(0x2C)` + `[+0]=[+4]=[+8]=[esi]`）；`word [+0xC]=0`；把源 `[arg2]` 的 0x18 字节键值搬入 `[+0x10..+0x28)`（`movups` 16 字节 + `movq` 8 字节，0x5D29D3–0x5D29DF）；`[+0x28]=0` |
| 0x5D29F0 | **map 有序插入（1006 字节，`ret 0x10`，SEH 帧 0xA320F0，cookie 0xB85E44）**：`[this+4]==0` 空树 → `call 0x5D2ED0(this,1,[this],arg2,arg3)` 直接插入（0x5D2A27–0x5D2A39）；否则与 `[this]` 头节点比较 6 字段字典序键：`+0x10`、`+0x14`、`byte +0x18`、`+0x1C`、`+0x20`、`+0x24`（0x5D2A60–0x5D2AA9，逐字段 `cmp/je` + `setb`/`sete`/`setl` 复合比较）；键相等（命中）→ 0x5D2D9B 返回既有节点；否则再走 0x5D2ED0 完成插入与红黑重平衡（0x5D2ED0 内 `[node+0xC]` 颜色字节、左右旋转 0x5D2F61–0x5D3007）；SEH 展开路径 `0x5D2E20` 析构 + `0x9E718A`（0x5D2DCD–0x5D2DD9）—— **0x18 字节 6 字段键的有序 map 插入** |

### 16.92 权威宇宙 v4 重建：L1 函数宇宙补全（33,265 函数，`.text` 字节记账 100%）

**背景与结论**：旧台账基于 IDA 自动分析表（22,894 函数），存在三类漏账：EH funclets 未建、
无 xref 死代码函数漏建（如 0x4BA050 整簇）、部分函数边界误切分。本轮以 `.text` 真实边界
（VA 0x401000，vsize 0x657272；勿用 rawsize 0x657400，会越界读 None）为界完成**权威宇宙 v4**：

| 层级 | 来源 | 数量 | 验证 |
|---|---|---|---|
| 强制分析表 | IDBA 对 `.text` 全段强制分析 | 28,081 | 边界/重叠校验通过 |
| EH funclet 孤儿 | 旧表未覆盖的 unwind/COL 目标（`validate_orphans.py` 全部解码干净） | +1,784 | 0 重叠 |
| 缺口补全 | 指令边界驱动分类器（`universe_final.py`）：函数区间 = [起点, 断点)，断点 = CC 填充/数据表/区域尾 | +3,400（UI 段 346 / 非 UI 3,054） | 证据类分布：calls+dref 2,826 / calls 156 / calls+dref+iat 109 / calls+dref+switchjmp 77 / calls+dref+iat+switchjmp 76 / dref 68 / 其余含 iat/vtbl/frag |
| 错位入口更正 | `0x550042` → `0x550040`（`mov edx,[ecx+4]; push ecx; mov ecx,[ecx]; call 0x54F4F0; pop ecx; ret`；旧表 0x550042 为错位入口，4 处"引用"实为 UTF-16 串 `BUTT ON` 的错位读取 `42 00 55 00`；真实引用为 EH funclet `0xA2C7C3`/`0xA2C813` 的 `jmp`） | 1 处 | `final_universe_check.py` |

**`.text` 字节记账（100%，`validate_univ.py` + 残余核对）**：

| 类别 | 区段数 | 字节数 |
|---|---|---|
| 函数体（33,265 个） | — | 6,444,182 |
| cc-pad（int3 对齐填充） | 21,770 | 168,301 |
| addr-table（switch 跳转表/vtable 内联数据，≥3 个连续 .text 地址 dword） | 372 | 17,348 |
| data（指令/字节填充率过滤器命中的数据 blob，如 0x5B680D 的 0x10/0x01 字符类表 + 内嵌指针） | 71 | 10,223 |
| no-term（无终结指令且无分支引用的碎片） | 110 | 3,523 |
| align-pad（≤16 字节 90/CC/6690/0f1f00 对齐缝） | 543 | 1,060 |
| residual-data（大块残留：指针串 + 字节类表尾） | 19 | 3,797 |
| **合计** | **56,150 区段** | **6,648,434 = .text 全部** |

**闭环校验（全部可复跑）**：
1. **分支归属闭包**：全部函数体内 `call/jmp` 目标 = **0 unowned**（`validate_univ.py` / `final_universe_check.py` check4）。
2. **重叠/重复/0-size**：0（check1）。
3. **旧 IDA 自动表 22,894 条**：22,340 精确起点 + 550 落入新函数体内 + **4 条数据表字节伪函数不补**
   （`0x5C13E0`/`0x5E3264`/`0x6353B4`/`0x6398DC`：`c3` 均为相邻指针如 0x5BEBC3 的最低字节）。
4. **旧结论更正**：`0x5D1A00` 旧表误列（前字节 `00 c3` 误拆，非函数）；`0x5D2128` 是 `ret` 后紧跟的
   后续函数，非独立入口；`0x5CF750` 为真函数（`mov [ecx],0xB0C784; ret`，LineMarker 相关 thunk）已补入。
5. **39 个尾调用入口**（`jmp rel32` 尾跳转的 5 字节函数）已并入宿主函数或独立建条。

**方法学教训（分类器三个陷阱，均已由指令边界驱动解决）**：
1. switch 跳转表内地址字节的 `0xC3` 被误解码为 `ret` 造成假函数终止；数据表必须按"dword 对齐 + ≥3 个
   连续 .text 地址"识别（`66 90` 对齐 + dword 串是 switch 表特征）。
2. `call rel32` 立即数中含 `0xCC` 字节会假切区域（0x4BA050 案例）；不能按字节扫描切分。
3. 线性"遇 ret 即停"会把多出口函数的第二个出口块拆成独立条目；须以 CC 填充/数据表为断点、
   再用分支目标集校正（无终结指令但被分支引用的碎片 = 函数片段，如 0x550040 `pop ecx; ret`）。
4. 指令高度重复（≥60% 同形）或单字节值填充率 ≥40% 的"函数"实为数据表（0x5B680D 案例：0x10/0x01
   字节表被误解码为 `adc [eax],dl` 串）。

> **本节意义**：此后不会再发现"新的未编目函数"——任何 .text 字节要么属于 33,265 个函数之一，
> 要么已按 7 类数据/填充记账（`_raw_ui/univ_funcs.txt` / `univ_data.txt`，本地证据）。
> 台账与可达集随之扩大：函数 22,894→33,265；可达 3,190→6,016（`_data_roots` 现含全部 UI 段
> 数据引用函数）；§11.1/§12/§14/§15 的数字已全部按 v4 重写。


### 16.93 L5 缺口补全：derived 清零（2315 条人工语义，可达集 100% verified）

**背景**：宇宙 v4 重建后可达集由 3,190 扩至 **6,016**，其中 **2,315** 个此前无 xref/EH/vtable 的
补全函数仅有证据派生行（`doc_level=derived`）。本轮对这 2,315 个函数**逐个撰写人工语义**并写入
`findings.json` 的 `hand_semantics_gapfill`（去重后 2315 条），使其全部升级为 `verified`。

| 项 | 值 |
|---|---|
| 补全函数数 | **2,315**（分块 47 批 × 50，末批 15） |
| 语义来源 | 逐函数反汇编 + 证据（IAT 导入 / 内部调用 / 字符串锚点 / 关键指令与立即数） |
| class 分布 | anonymous:no-strings 1,690 / anonymous:other-strings 330 / named-other 198 / product 76 / library:json 14 / library:stl 3 / library:cpp-other 2 / library:zlib 2 |
| 台账 `documented` | 4,416 → **7,227** |
| 可达 `doc_level` | verified **3,701 → 6,016**，derived **2,315 → 0**，none 0 |
| 校验 | `_raw_ui/final_l5_check.py` **8/8 PASS**（退出码 0） |

**方法（可复跑）**：
1. `_raw_ui/export_derived.py`：从台账取 `doc_level=derived` 且 `reachable=1` 的地址，预计算证据
   （IAT/调用/锚点）与前 60 条反汇编，分 47 块写入 `_raw_ui/derived_work/chunk_*.json`。
2. 逐块人工撰写 1–3 句中文语义（`**标题**：` + 证据引用），写 `derived_work/sem_*.json`。
3. `_raw_ui/merge_sem.py`：合并 `sem_*.json` → `findings.json hand_semantics_gapfill`，再串跑
   `extract_doc_addrs3.py → ledger2.py → semantics_reachable.py → recount_batch1.py`。
4. `_raw_ui/final_l5_check.py`：断言 `reachable derived == 0`、`reachable none == 0`、
   `verified == reachable`、台账行数/唯一性/非零长，全部通过。

**结论**：**L5 可达集 6,016/6,016 全部人工 `verified`，derived 清零**。全量语义文本存于
`findings.json` 的 `hand_semantics_batch1..91`（2,782）与 `hand_semantics_gapfill`（2,315）；
逐函数证据行见 [ui-fn-semantics-reachable.md](ui-fn-semantics-reachable.md)（6,016 行）。
不可达的 26,038 个函数属范围外（库内部实现 / 非产品内联），不作逐函数声明。

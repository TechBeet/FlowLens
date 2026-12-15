# 逆向进度分析报告（防丢失 / 成本保护）

> 目的：把当前全部逆向成果的**状态、证据、结论、复现方式**集中到一份可长期保存的文档中。
> 以后任何人（或 AI）接手时，**先读本报告 + `findings.json`，不要重复逆向**。
> 生成日期：2026-12-12。

---

## 0. 一句话结论

- `HTTPDebuggerSvc.exe` 的**应用层逆向已完成**：全部自有子系统（服务生命周期、驱动、捕获、协议、TLS/CA、事务、IPC、存储、配置、规则）均有文档与地址级证据；无未决 Svc 项。
- 其余目标：`HTTPDebuggerMcp.exe` **100% 完成**；`HTTPDebuggerUI.exe` **可达集逐函数 100%（L1–L5 全层，可达 6,016 全 `verified`、`derived` 0）**，全进程 100% 不作声明（26,038 个不可达库内部/内联函数范围外，见 §3.2）；`netfilter2.sys` **IOCTL 契约完成**（19 控制码 + 双环数据面 + 事件/命令格式，动态待验证）；`HTTPDebuggerBrowser.dll` **首轮完成**。
- 当前仓库**不含任何程序代码**（旧实现已删除、历史保留；新一轮实现尚未开始）。

---

- **权威宇宙 v4（2026-12-14 重建）**：`_raw_ui/functions.txt` 现为 **33,265 个函数**（旧 IDA 自动表 22,894 + EH funclet 孤儿 + 缺口补全 3,400），`.text` 字节记账 **100%**（56,150 段 / 6,648,434 字节，0 重叠 0 洞），分支目标 **0 unowned**。详见 `ui-app.md` §16.92。
- **全函数台账**：`docs/reverse-engineering/ui-function-ledger.csv`（**33,265 行** + 表头，9 列 `addr,size,name,class,reachable,documented,doc_level,role,anchor`）；12 类合计**精确等于 33,265**：`anonymous:no-strings` 20,544（可达 4,792）、`named-other` 4,523、`library:mfc` 4,303、`library:cpp-other` 2,489、`anonymous:other-strings` 956（可达 623）、`library:atl` 166、**`product` 152（可达 147，人工 71 + 派生 76）**、`library:stl` 46、`library:std` 45、`library:json` 32、`library:concurrency` 7、`library:zlib` 2。可达性含 `.rdata/.data` 全部 UI 段函数指针根，总可达 **6,016**。生成脚本 `_raw_ui/ledger2.py` + `_raw_ui/semantics_reachable.py`，`verify_ledger3.py` 断言通过。
- **口径（重要）**：台账是**自动锚点判据**，保证"每个函数恰一类 + 可达标记 + 锚点"；人工语义键 2,782 个（批 1–91），二者不等（部分档案函数被台账归入 `library:*` 或 `other-strings`）。
- **文档化列**：`documented=1` 共 **4,416** 个函数（= verified）；人工语义 2,782 个地址（2,655 起点 + 127 容器重映射）——条目数 ≠ 函数数。
- **可达归属闭包（§14）**：6,016/6,016 可达函数归属到 **3,724** 个已文档化锚点（页内优先/最近锚点）；限制：这是区域归属，不是直接调用者关系。
- **逐函数语义层（§15.1）**：6,016 个可达函数**全部有一行语义**（role + IAT + callee + 锚点），其中可达 verified **6,016** / derived **0** / none **0**；全量 doc_level = verified 7,227 / derived 0 / none 26,038。产物 `ui-fn-semantics-reachable.md`（6,016 行）。
- **role 层（§15）**：台账 `role` 列，33,265/33,265 全部具备 IAT 推断角色（pure-helper 24,755 / library 7,090 / ui-window 1,101 / gdi-draw 151 / sync-thread 99 / file-io 35 / registry-config 14 / network 11 / clipboard 9）。
- **收尾口径**：① 归账 33,265/33,265；② 可达归属 6,016/6,016；③ 可达语义 6,016/6,016（verified 6,016 + derived 0，可达无 none）。范围外：库内部实现与非产品匿名内联（见 `CLOSURE.md` §4）。
- **结论**：**函数级归账 100%（33,265/33,265）**；**可达语义覆盖 100%（6,016/6,016，derived 已清零、全部人工 verified）**。仍不宣称"全进程语义 100%"（库内部函数不逐个说明）。
- **更正（2026-12-14）**：旧结论"L5 3,190/3,190、verified 3,655/derived 0"因**旧宇宙不完备**（漏 3,400 无 xref/EH/vtable 函数）而失效；新口径为可达 6,016 = verified 6,016 + derived 0。旧 product 97/97 是锚点判据口径，v4 自动分类后 product=152（人工 71 + 派生 76），差异见 `ui-app.md` §13。

## 1. 目标清单与总体状态

| 目标 | 大小 | 状态 | 进度 | 文档 |
|---|---|---|---|---|
| `HTTPDebuggerSvc.exe` | 4.5 MB | ✅ 应用层逆向完成 | ~100%（静态） | 本轮 12 篇 + `findings.json` + `PHASE0_SVC_REPORT.md` |
| `HTTPDebuggerMcp.exe` | 275 KB | ✅ **100% 完成（本轮）** | 100%（静态） | `mcp-bridge.md` + `legacy/http-debugger-pro-mcp.md`（58 KB） |
| `HTTPDebuggerUI.exe` | 9.5 MB | ✅ **可达集逐函数 100%（L1–L5 全层）** | 权威宇宙 33,265；可达 6,016 全部人工 `verified`，`derived` 0；不宣称全进程 100%（26,038 不可达库内部/内联范围外） | `ui-app.md`（§16.93）+ `CLOSURE.md` + 台账/语义/角色三件套 |
| `HTTPDebuggerBrowser.dll` | 579 KB | ✅ **首轮完成（本轮）** | 应用层 ~90%（静态） | `browser-dll.md` |
| `netfilter2.sys` | 108 KB | ✅ **IOCTL 契约完成（本轮 2026-12-15）** | 静态 100% / 动态 0% | `13-netfilter2-driver.md`（19 控制码 + 双环数据面 + 事件/命令格式）；旧 `legacy/netfilter2-sys.md` 错误已更正 |
| NSS 3.35（12 文件） | — | ⏸ 不逆向（开源） | — | 用途：`nss\certutil` 导入 NSS 信任库 |
| cximage / Office2016 / Scintilla | — | ⏸ 第三方 | — | 公开源码/文档 |
| `激活.exe` | 1 MB | ⛔ 排除（硬性禁止） | — | — |

---

## 2. HTTPDebuggerSvc.exe 完成度核验

### 2.1 目标身份（2026-12-12 实测）

| 项 | 值 |
|---|---|
| 路径 | `C:\Program Files (x86)\HTTPDebuggerPro\HTTPDebuggerSvc.exe` |
| 版本 | 10.0.0.11 |
| 架构 | PE32（x86），基址 0x400000，映像 0x45C000 |
| MD5 | `46a8bb8baad0d8617c1a8327ac932e15`（实测一致） |
| SHA-256 | `170237afb007ecf4b7359a0c794808f2dd1bab4a3641aae6cd0c00ecca472025`（实测一致） |

> 任何后续分析前先校验哈希；哈希变化 = 不同构建，**不要**把本报告地址直接套用。

### 2.2 覆盖清单（全部已验证）

| 子系统 | 结论摘要 | 文档 |
|---|---|---|
| 服务生命周期 | 入口 `__scrt_common_main_seh → wmain 0x484620`；`/install` `/remove` `/run`；ServiceMain 0x4844B0；Handler 0x4843D0；状态机 START_PENDING(180s) → RUNNING(ACCEPT_STOP) → STOP_PENDING(30s) → STOPPED；失败 1066/1 | 02 |
| 驱动部署/清理 | `netfilter2.sys` → `%SystemRoot%\System32\drivers\`（WOW64 处理）→ CopyFile+校验 → `nf_registerDriver`；服务名 `HttpDebuggerSdk%u%u%u%u`；Group=NDIS、DependOnService=tcpip；按前缀清理 + 延迟删除 | 02 |
| 捕获引擎 | 静态 nfapi（`NFEvent/EventQueue/ThreadJob/AutoLock`）；引擎启动 0x48B560（先删 `ProtocolFiltersLog.txt`）；停止 0x48C160（锁+销毁会话表）；命令分发（CA/启停/重启/复位） | 03 |
| 协议过滤 | HTTP/1.x 嗅探（0x4EF4E0）与事务处理（0x4EFCB0）；h2 前言状态机（0x5088F0）+ 9 字节帧循环（0x50CBC0）；WS 升级（0x526A00）+ 帧长上限 **0x7FFFFFFF**；gRPC `:path`（0x48A1B0）+ 5 字节帧（1B 标志 + 4B 大端长度，≤0x7FFFFFFF，记录 0x148B）；SSE 仅内容类型识别 | 04 |
| TLS/CA | OpenSSL 静态链接；RSA-2048 默认 / EC P-256（flag 0x10）；X509 叶证书 CN=host 由 CA 签发；CA 删除→导入→校验到 `LocalMachine\Root`；**`nss\certutil -A -t "TCu" -i … -d …`** 导入 NSS 库（SQL 分支 `-d sql:… -f pwfile`） | 05 |
| 事务模型 | **23 字段 JSON Schema** + 结构体偏移；Timings = 6×u64 毫秒（QPC×1000/频率）；30s 限频截断 | 06 |
| IPC | 6 个 `Global\` 共享内存通道；24 KB 槽 ×128；数据块 24320B；每槽等待 500ms；无进展 30s 放弃；`lock cmpxchg` 原子发布；12B 槽描述数组 | 07 |
| 存储 | 每事务 7 个外置文件（`_request_metadata/header/content`、`_response_metadata/header/content/trailers`），`wb` 写入、`%Y-%m-%d` 目录 | 08 |
| 配置/规则 | `%ProgramData%\HTTPDebuggerPro\settings.xml`（根 `<HTTPDebuggerPro>`）；六类规则（HttpFilter/AutoResponder/HostRedirector/HttpModifier/TcpRedirector/Highlighting）及字段；Submitter 148B 记录；Win10/11 进程排除表 | 09 |

### 2.3 已解决的关键问题（防重复劳动）

| # | 结论 |
|---|---|
| R1 | 服务入口/ServiceMain/SCM 注册（地址与模式） |
| R2 | IPC 超时常量（24320B / 500ms / 30s / WAIT_TIMEOUT 0x102 / ABANDONED 0x80） |
| R3 | 六类规则及字段 |
| R4 | `off_759614` = 注册表值名 "Tag" |
| R5 | `off_75CC14` 区域 = 二进制参数描述符（含 "RSA"），非配置名 |
| R6 | XML 配置 Schema（settings.xml + 键） |
| R7 | WS 帧长：RFC6455 7/16/64 位，上限 0x7FFFFFFF，非最小编码拒绝 |
| R8 | settings 基目录 = `SHGetFolderPathA(CSIDL_COMMON_APPDATA=0x23)` → `%ProgramData%` |
| R9 | `X-EXHDR-REQUEST` = 内部标记头（携带原始请求行/头快照） |
| R10 | 无 CBOR（0x450E70 为 WS 帧长 varint 解析器） |
| R11 | CreateProcessW = 隐藏窗口同步子进程（`sub_4DBE90`） |
| R12 | 引擎停止流程（`loc_48C160`：锁 + 销毁会话表） |
| R13 | IPC 控制块：v9[1]=写位置、v9[2]=读位置、v9[6]=槽大小 |
| R14 | gRPC service/method 来自 h2 伪头 `:path` |
| R15 | gRPC 5 字节帧格式与上限 |
| R16 | 槽复制/发布（0x454990 / 0x454AB0 / 0x454C10 + `lock cmpxchg`） |
| R17 | 序列化器调用上下文（发送函数 0x48F71C/0x48FC7C） |
| R18 | SSE 逐事件切分不在 Svc（仅内容类型识别） |

### 2.4 B1a 的负证据（关键成本保护点）

- `Timings` 的 6×u64 JSON 序列化路径（0x45F510）及其发送函数（0x48F71C/0x48FC7C）、计时记录函数（0x4C48C0）在整份映像中**零调用、零跳转、零数据引用**。
- 对照组：`0x48B560`（引擎启动）能正确扫描到 0x484549/0x4849EF 两个调用点，证明扫描方法有效。
- 结论：该路径在本版本是**不可达死代码**；标签属 UI 批次。**不要**再为此安排动态断点（永不触发）。

### 2.5 证据规模（本地 `_raw/`，92 个文件）

| 证据 | 内容 |
|---|---|
| `strings.txt` | 13,345 条字符串（地址/长度/类型） |
| `functions.txt` | 9,450 个函数（地址/大小/名称） |
| `string_xrefs.txt` | 17,553 条字符串引用 |
| `call_edges.txt` | 24,135 条调用边 |
| `decomp/` | 37 个核心函数反编译结果 |
| `*.asm` | 服务生命周期、ServiceMain、IPC、规则、gRPC、WS、设置路径、槽写入等区段反汇编 |
| `clusters.txt` | 关键词聚类（子系统地图） |
| `export*.py` / `capstone_*.py` / `scan_timing.py` | 可重跑脚本 |

> `_raw/` 仅本地保留（不入 git）。若需长期保存，请另做离线备份（压缩包 + 校验和）。

### 2.6 复现方式

1. IDA 9.3 打开目标（x86），等待自动分析。
2. 启动 ida-pro-mcp（本机端口 18080）。
3. 对 0x45F510、0x451B00、0x4844B0、0x4843D0 执行 `add_func`（若 IDA 未自动识别）。
4. 执行 `_raw/export_all.py`、`export2.py`、`export3.py` 重导出；`capstone_*.py` 重跑反汇编。

---

## 3. 其他目标状态

### 3.1 HTTPDebuggerMcp.exe（275 KB，✅ 100%）
- **专项档案：[mcp-bridge.md](mcp-bridge.md)** —— 本轮用无头 IDA 完成全量静态分析（1,075 函数 / 561 字符串 / 90 导入，400 函数反编译）。
- 结论：stdio ↔ 命名管道 `\\.\pipe\HttpDebuggerMcp` 的**字节中继**（不含工具实现）。
- 连接：`CreateFileA`（OVERLAPPED）；`ERROR_PIPE_BUSY` → `WaitNamedPipeA(2000ms)`；`121` 归一化 `231`。
- 诊断：单实例事件 `Local\HttpDebuggerSingleInstance` + `HKCU\...\Settings\McpServerEnabled`（REG_DWORD）；分类 `application_not_running` / `mcp_disabled` / `pipe_busy` / `pipe_unavailable`。
- 错误响应：先读 stdin 一行（250ms、≤1MB），输出 JSON-RPC `-32000` + `data{category,cause,nextAction,win32Error}`；解析失败 `-32700`/`-32600`。
- 中继：两线程（stdin→pipe 0x401310、pipe→stdout 0x4014F0），16KB 缓冲、重叠 I/O；正常退出 0，异常 1 并打印 `The HTTP Debugger MCP relay ended unexpectedly.`。
- 8 工具：`get_capture_status`、`list_transactions`、`get_transaction`、`export_as_curl`、`search_transactions`、`list_endpoints`、`get_session_stats`、`diagnose_capture`（实现在 UI，见 `legacy/http-debugger-pro-mcp.md`）。

### 3.2 HTTPDebuggerUI.exe（9.5 MB，✅ 可达集逐函数 100%（L1–L5）；全进程 100% 不作声明）
- 专项档案：[ui-app.md](ui-app.md)。**权威宇宙 v4**：33,265 函数 / 16,015 字符串 / 920 导入 / 300 函数反编译。
- MCP Server 全链路：管道 `\\.\pipe\HttpDebuggerMcp`、开关 `McpServerEnabled`、`initialize` 校验、`tools/list`、`tools/call`、错误码（-32601/-32602）。
- **8 工具实现体（本轮取证）**：注册 `sub_498470`→`0x498220`，注册表记录步长 **0x98**、查表 `0x499680`；分派器 `0x4B1AC0`（数据表 0xAED83C 注册）为名称路由，**各工具体为独立函数**：status `0x4B0490`(+`0x498810`)、list_transactions `0x4A29B0`、get_transaction `0x4B0A30`(+分片 `0x4989D0`)、curl `0x4B1350`、search `0x4B15F0`、endpoints `0x4A6D40`、stats `0x4A7840`、diagnose `0x4A9FA0`。输入/输出键逐项见 `ui-app.md` §4.3。
- 新增证据：`list_transactions.isClient` 过滤键；`search_transactions` 的 `preview/scannedBytes/scannedCount/complete`；`list_endpoints.pathTemplate`+`{id}`；`get_session_stats` 的 `grpcCount`/`statusClasses` 六分类；`diagnose_capture` 的输出 schema 自检（0xAEA998）。
- **脱敏结论**：原版 MCP **不做**脱敏（无 REDACT/Authorization 字符串，headers 原样返回）。
- Engine IPC 实现层：通道对象布局、环读原语（`sub_417C90`/`sub_4185F0`/`sub_418710`）、环写线程 `sub_415E30`（0x5F00 分块 / 500 ms 切片 / 30 s 放弃）、读取线程 `0x416190 → 0x416320`、线程组回收 `0x4162C0`、设置写线程 `0x4171A0`。
- **事务消费闭环**：3 通道注册（0x45D763/78/8D，接收槽 `+0/+8/+0x10`）→ 观察者槽 `0x45F6B0`/`0x45F6E0`/`0x45F710`（`SendMessage` 0x7E9/0x7EA/0x7EB，`lock cmpxchg` 发送合并）→ `MFNSyncWnd` 窗口过程 `0x45D7E0`（`0x7EA` 走 `[vft+0x24]` 多参数虚调用）→ `std::vector<0x210 字节记录>`。
- HAR 1.2 导出器 `sub_438F20`（键池逐字节核对：`log`/`version`/`1.1`/`1.2`/`entries`）、JSON 写入 API（0x41EA50/0x41E730/0x41E8A0/0x41E4B0）、条目编解码 `sub_43A8B0`、记录数组遍历 `0x43C1C0`（步长 0x210）。
- **会话持久化（三套格式，逐函数）**：①`HTTPDebuggerSession.xml`（保存链 0x53A1B0 / 打开链 0x4C0760，序列化 `sub_43DBD0`：`LastSave`/`FiddlerVersion`/`AutoResponder`→`State`{`Enabled`,`AcceptAllConnects`,`Fallthrough`,`UseLatency`}/`ResponseRule`）；②SAZ 写 `sub_434F30`（`Session`/`SessionTimers`/`SessionFlags`/`SessionFlag` + `ClientBegin*`/`ClientDone*`，属性 `N`/`V`/`x-usehttps`，`SystemTimeToFileTime`）；③SAZ 读 `sub_4416F0`（`PipeInfo` + OPC `[Content_Types].xml`：`Types`/`xmlns`/`Default`+`Extension`+`ContentType`，`htm→text/html`、`xml→application/xml`、`txt→text/plain`）。设置键 `TmSessions`(0xAEE120)；另更正 `0x4B5D00` 属授权上报（`TmLicOk`/`&ver=10.11`）、`0x4F32CC` 属启动装配。
- **WebSocket/SSE（本轮逐函数）**：帧模型 `IsText`/`PacketId`/`IsWebSocket`/`Timing`/`OpCode`(0xAD9074)/`Final`/`Compress`/`Masked`/`PayloadDecoded`/`PayloadBase64`；消息模型 `Message`/`Direction`/`Number`/`Size`/`Compressed`/`ParseSucceeded`/`Encoding`；SSE 模型 `SseEvents`/`StreamId`/`HasEventId`/`HasEventType`/`EventId`/`EventType`/`Data`。实现：`0x409260` 整型属性读取、`0x40A5A0` deflate 标志、`0x40B240` SSE 解析、`0x558DC0` 握手扩展协商（`x-webkit-deflate-frame` 不支持）、视图 `0x54ACF0/0x54B6C0/0x54B960/0x54D0A0/0x54E2F0`。**更正**：帧级解析存在。
- **规则引擎（6 类）**：AutoResponder(`0xAF160C`/`0xAF1A48`)、Highlighting(`0xAF34FC`)、HttpFilter(`0xAF3BDC`)、HttpModifier(`0xAF6028`)、CaptureOnly(`0xAF81C8`)、Redirector(`0xB08340`)；导入解析 `0x4292F0`（`invalid-rules-source`/`unsupported-rule-matcher`/`unsupported-rule-action`）；模型 `0x466EA0`/`0x468530`/`0x469640`/`0x46A53C`/`0x46CCD0`；命中统计进 `diagnose_capture`（`filterRuleCount`/`filterRuleHits[].hits`/`filter_rules_dropped`）。
- **证书/CA**：PEM 导出 `0x489800`、Java 信任库 `keytool -importcert … -alias httpdebugger`(`0x48ABCC`)、`sslCertificateInstalled`(`0xAEB284`)、missing finding `ssl_certificate_missing`(`0xAECFEC`)。
- **授权（仅结构）**：`TmLicOk`/`TmNag`/`FirstRunDate`(`0x4B5D00`)、许可页 `0x4B2E80`、激活 URL `activate2.ashx`(`0x4B4240`/`0x522460`，指纹取 `GetVolumeInformationA`)；不做绕过分析。
- **WS/SSE 消息 JSON（`0x570204`，24 字段）**：`isText`(0x570540)、`packetId`、`isWebSocket`、`timing`、`opCode`(0x570698)、`final`、`compress`、`masked`、`payloadDecoded`、`payloadBase64`(0x57082E)、`content`、`direction`、`number`、`size`、`isCompressed`、`parseSucceeded`、`encoding`、`rawPayloadBase64`、`streamId`、`hasEventId`、`hasEventType`、`eventId`、`eventType`(0x571114)、`data`；视图 `0x54ACF0`(标签切换 WebSocket/SSE/gRPC)、`0x54B6C0`、`0x54B960`、`0x54D0A0`、`0x54E2F0`。
- **Fiddler 会话 JSON（`0x572444`）**：`Scheme`/`Version`/`ServerName`/`UrlPath`/`ExtraInfo`/`Method`、`TotalSentSize`/`TotalRecvSize`/`TotalSize`/`ContentSize`、`%.17g` 计时、`Request`/`Response`/`ContentType`、`id`/`clientId`/`serverId`/`connectionId`/`streamId`/`protocolVersion`/`processId`/`user`/`application`/`comment`/`is64bit`/`isClient`/`ip`/`url`/`status`。
- **AutoResponder 匹配语法**：`METHOD:`/`NOT:`/`REGEX:`/`HEADER:`/`URLWITHBODY:`/`EXACT:`/`FARX` + 节点 `Match`/`Action`/`Latency`/`Headers`/`Body`，开关 `FiltersEnabled`/`SimpleFilter`/`ExtensionVersion`/`slHosts`/`iFilterActions`。
- **交易 JSON 全字段序（`0x572444`，§5.4）**：顶层 PascalCase 13 项 + 小写标识 19 项 + 镜像 18 项 + SSE 11 项 + `timings{conStart,conEnd,sendStart,sendEnd,recvStart,recvEnd}` + `request{13}` + `response{14}`；gRPC 字段集 = {service,method,encoding,acceptEncoding,messageCount,message,status,messages,metadataRaw,trailersRaw}。
- **过滤器设置块（`0x43EFAA`–`0x43F57D`）**：26 个 `b*` 默认 false、`bHideIfURLContains` 默认 **true**、11 个 `s*` 字符串、`iMinSize=0`/`iMaxSize=1000`/`iResponseType=0`/`iShowOnlyZone=0`、尾部标记 `FFX`。
- **JSON 条件发射（本轮）**：gRPC 组以 `[edi+0xE0]` 为门（`je 0x573F22`）；`response.content` 由 `0x570390` 返回值决定（`je 0x574226`）；`response.sseEvents` 仅在 `[edi+0x210]≠[edi+0x214]` 时写出；`isSse`/`sseFinalResponseStateReceived` 由 `[edi+0x1CC]`/`[edi+0x1D0]` 布尔化。子序列化器 `0x570390`(content)/`0x5709B0`(grpcMessages)/`0x570D90`(sseEvents)。
- **视图刷新（`0x54D0A0`）**：`[+0xB08]`→`0x7D7B00`→vft`+0x58`→`___RTDynamicCast`(0xBA0BB0/BA0BD0)；`[view+0x78]` 为 1-based 选中项，与条目向量 `[+0x1048]/[+0x104C]`（**步长 0x60**）校验；`[+0x1090]` 存选中 id；`[+0x1098]` 与 `"WebSocket"` 比较选分支。
- **规则匹配原语（本轮）**：启用判定 `0x43D580`（`[obj+0xEC]` 非空且字符串非空）；**大小写不敏感带偏移比较 `0x43D5A0`**（A-Z→a-z 折叠，比较 `s1[i]` 与 `s2[i+offset]`）；判空 `0x455E00`；SAZ 条目描述符构造 `0x4412C0`（5 个 std::string + `+0x18=1`）；`[Content_Types].xml` 判定 `0x4413D0`。
- **视图行/项访问器**：`0x54EE10`/`0x54EF00`，越界走 `__CxxThrowException`（`std::vector::at` 语义）。
- **持久化簇补齐（本轮）**：`0x43D710` SAZ 路径展开 + `Fiddler %s %u.%u` 版本串；`0x43FE90` XML 导入源（`xml`/`source`）；`0x441D60` 请求行归一化（`http://`/`https://`/`/?#`/`HTTP/1.1`/`Transfer-Encoding`/`Content-Length`）；`0x4428B0` Composer Scratch。
- **只写不读的键**：`slHosts`、`iFilterActions` 全库仅被 `sub_43DBD0` 引用 → 由 UI 写出、服务端消费；`Settings`(0xADAF8C) 为 MCP 设置读取（6 个 reader）。
- **渲染/方向标记**：`0x54C570`（`->`/`<-`）、`0x54B060`（定时器/重绘）、`0x54B370`（绘图）。
- **簇内覆盖**：persistence 簇 0x43A000–0x444000（38 函数，7 个含字符串）**7/7 已记录**；WS/SSE 簇 0x54A000–0x54F000（23 函数，8 个含字符串）**8/8 已记录**。
- **授权簇（逐函数, 6 个）**：`0x4B5D00` 状态+统计聚合（`TmLicOk`/`TmNag`/`FirstRunDate`/`TmSessions`/`TmCap`/`TmCrashed`/`TmHttps`/`TmAdv`，统计串 `&f=&m=&d=&ver=10.11`）；`0x4B5CC0` nag 计数；`0x4B2E80` 许可页；`0x4B4240` 激活流程（定时器/线程/消息框）；`0x522460` 指纹（`GetVolumeInformationA`+`GetVersion`，`c:\`）；`0x4F32CC` 启动装配（单实例、`\settings.xml`、`AppVer=1.0.0.1`、`DockingPaneLayouts`、`TmCleanExit/TmCrashed/TmInst`）。
- **规则交互 `0x521700`**：`%u %s` + `request`/`rules` 文案，`MessageBoxA` + `PostMessageA` 反馈规则命中/丢弃。
- **`Settings` 读取默认值**：`slHosts=""`、`iFilterActions="0"`、`iResponseType="0"`（0x43F132–0x43F17C），与写出默认一致。
- **ResponseRule 元素读取（本轮）**：`Action`/`Enabled`/`Headers`/`Body`/`Latency` 逐个经 `0x426E70`→`0x4257D0`；**缺失写 NULL，与空串可区分**。组读取 `LastSave`/`ExtensionVersion`/`FiltersEnabled`（0x43EF94–0x43EFF7）后以 `SimpleFilter` 分派。
- **证书 PEM 重置**：`0x489800` 操作 `std::string`（ptr 0x80/buf 0x84/len 0x94/cap 0x98），释放后回到 SSO（`len=0`,`cap=0xF`）；BEGIN/END 由调用方拼接。
- **激活线程体（本轮）**：`0x4B45A0`（`CreateThread` @0x4B44A1，参数 0x4B45A0）：持有 activate2.ashx 模板、`SubscriptionEnds`、续费页；`MessageBoxA` 报结果 + `SetTimer` 重试，传输经 `0x459810`。
- **WS/SSE 刷新链（10 节点）**：`0x54CF50`(绘制/尺寸)、`0x54C3A0`(通知派发) → `0x54D0A0`(刷新主体) → `0x54E2F0`(逐行) → `0x54B960`(渲染) → `0x54EE10`/`0x54EF00`/`0x54F5D0`/`0x54F280`/`0x54FD50`(模型/列表) + `0x54EFB0`/`0x54F0F0`(元素取拷)。
- **SAZ/HAR 与导入（本轮）**：SAZ 条目命名器 `0x433E00`（`[Content_Types].xml`/`_index.htm`/`raw/`/`_c.txt`/`_s.txt`/`_m.xml`/`_w.txt`/`_g.txt`）；归档名净化 `0x42E750`（屏蔽 `CON`/`PRN`/`AUX`/`NUL`/`COM`/`LPT`）；HAR 伙伴 `0x438E80`（`log`/`version`/`1.1`/`1.2`/`entries`/`source`）；导入分派 `0x53A889`/`0x53ADE2`/`0x53AFB0`（`TmImpHar`/`TmImpFid`）/`0x53B5D0`/`0x53C4B0`。
- **gRPC 解析与标签**：`0x503B82`（`content-type: application/grpc`/`grpc-status:`/`grpc-message:`）、`0x503E30`（`HTTP/1.0..3`/`gRPC `/`STATUS_`）。
- **IPC 排空定时器 `0x45F160`**：`SetTimer`→`PostMessageA`→fallback；错误日志 3 条；计时 `QueryPerformanceCounter`。
- **域清单处置（本轮完成）**：session 域 48 命中 → **48 已记录（0 待办）**；WS/SSE 域 28 命中 → 19 已记录、9 个经核对为误命中（JSON-RPC `message`、MFC 布局串、图标字体、功能提示、测试串）。**两个字符串域锚点级覆盖已清零**（`_raw_ui/domain_pending.txt` 可复跑）。
- **本轮新增**：XML 序言/样式头 `0x426920`/`0x429610`；会话文档读写 `0x411020`/`0x4111B0`；保存/打开命令 `0x539FF0`/`0x4C06A0`；工具参数 `0x4B09B0`/查找 `0x4B1190`；日志上报 `0x4F58C7`；样例请求 `0x4F53A0`；MIME 检测 `0x506678`/`0x501680`/`0x4FCA50`；导入提示 `0x51FDE0`/`0x53F6D0`；进度 `0x520310`；gRPC 状态/标签 `0x553C74`/`0x556810`；统计序列化 `0x4A77D0`。
- **调用图展开（本轮）**：从 7 个入口做真实 callee 闭包，应用区可达 **741** 个函数；分类为 **产品逻辑 33**、MSVC STL 22、nlohmann JSON 14、ATL/MFC 2、zlib 2、其他字符串 84、**无字符串 584**。
- **新增 14 个产品函数**：`0x509E64`（`_request_header.txt`/`_request_content.dat`）、`0x5079D0`/`0x507A70`（`RequestRawSize`/`UnzipSize`/`ResponseRawSize`）、`0x507B60`（`h2/h3`）、`0x415D90`（IPC 写日志）、`0x55BB20`（`Ping`/`Pong`）、`0x471CB0`（CA `.cer` 文件名）、`0x4B4014`（购买页）、`0x45ACC0`（注册表 Settings/EnableDiagnosticLogs）、`0x45AD40`（`C:\Logs`/`%s\%s.log`）、`0x45FBF0`（注册表根键）、`0x483A10`（FileVersion）、`0x48CDC0`（`charset`→`cp%u`）、`0x4B5B90`（`TmMsgWs/Sse/Grpc`）。
- **子系统覆盖（实测计数）**：逐函数条目 **259**（MCP 16 / IPC 36 / HAR-SAZ 30 / 会话 47 / WS-SSE 56 / 规则 33 / 证书 7 / 授权 14 / 其他 6）；**可达语义 6,016/6,016 已全覆盖且全部人工 `verified`**（derived 0）。**全进程 100% 仍未达成**（仅因库内部函数不逐个说明；可达集已无待升级项）。
- **簇归属（本轮，§9.2）**：对 586 个"可达但无字符串"函数做反向边 BFS，**586/586 全部归属**到 14 个已记录父节点：`0x47EFC0` JSON DOM 83、`0x46A53C` 规则文档 29、`0x468530` 规则 Profile 27、`0x4428B0` Composer 24、`0x54D0A0` 视图刷新 23、`0x489800` 证书 22、`0x462DB0` 20、`0x55E1B0` WS 视图 17、`0x433E00` SAZ 16、`0x4717A0` 规则匹配 14、`0x465650` 14、`0x40B240` SSE 14、`0x4F1030` 平台标签 14、`0x43DBD0` 会话文档 11；页热点 `0x44C000`(30)/`0x413000`(16)/`0x41F000`(12)。
- **10 个规则加载块（本轮，§9.4）**：实为 **2 族 × 5 字段偏移**的**内联展开块**（非 10 个独立函数）：A 族前导 `0x47CA5E`、B 族 `0x47D8A4`，各自带 SEH 帧（`0xA1BB5B`/`0xA1BC9B`）与 0x198 栈帧；字段偏移 `0x50/0x54/0x6C/0x84/0x88`；B 族另有 `add ecx,0xF0` 基址调整；共享 callee `0x412930`（字符串比较）/`0x477C00`/`0x468EA0`/`0x467800`/`0x467D60`。剩余最后一层：跟踪各块内 `0x412930` 的比较对象以还原字段名。
- **`0x47EFC0` 子树分组（本轮，§9.3）**：更正口径——83 是**反向归属**，**前向**可达 485 个函数；结构指纹得到 365 种形状，其中 10 组为多重实例：叶子 thunk 36、长度助手 22、**std::string SSO** 9（常量 `0x0F/0x10/0x1F`）、字符串赋值 6（callee `0x4134E0` = `string too long`）、**文件读取 6**（callee `0x43FAF0` = `CreateFileW`/`ReadFile`）、容器初始化 5、**规则配置加载 5+5**（callee `0x412930`+`0x467800`+`0x467D60`+`0x468530`=`RulesProfiles`）、文件读取重载 4、结构拷贝 3。
- **关键发现**：该子树**不是纯 JSON DOM**，而是 JSON/DOM 原语 + **规则配置加载器**混合；`0x47CBEF`–`0x47E486` 的 10 个同形函数是**按规则类型展开的加载入口**。
- **口径（历史，已被 §16.93 取代）**：形状级分组（95 个函数落入多重实例组）当时非逐函数语义；现这些函数已由 L5 缺口补全逐个撰写（`hand_semantics_gapfill`）。
- **口径（历史，已被 §16.93 取代）**：簇归属回答"服务哪个子系统"，不等于逐函数说明；当时"剩余 586 个"现已全部纳入 L5 逐函数 `verified`（可达集 derived 0）。
- **全量归账（§11，宇宙 v4）**：33,265 函数中 **7,010 (21.1%) 为 MFC/STL/ATL/Concurrency 修饰名**、1,540 (4.6%) 为 CRT/并行 STL 具名、24,715 (74.3%) 匿名（含缺口补全 `gap_*` 3,400）；直接调用图闭包旧宇宙仅 840 函数（3.7%），因虚表/消息映射/静态初始化无 E8 边，**不能用作覆盖率**。
- **口径（更新）**：全进程 100% 需连 MFC/CRT 内部一并逐函数（约两万函数量级），**明确范围外不作声明**；应用层**可达集**口径下已完成 **6,016/6,016 逐函数 `verified`**（L1–L5 全层 100%，`derived` 0）。

### 3.3 HTTPDebuggerBrowser.dll（579 KB，✅ 首轮完成）
- 专项档案：[browser-dll.md](browser-dll.md)。本轮无头/在线 IDA 导出：4,143 函数 / 1,441 字符串 / 249 导入 / 400 函数反编译。
- 结论：ATL **ActiveX 控件 `vbWB Class`**（CLSID `{20247C83-…}`，TypeLib `{33658027-…}`，Apartment），内部封装 **IE WebBrowser**。
- 抓包机制：静态链接 **PassthroughAPP**，注册临时 **http/https 协议直通**（`RegisterHTTPprotocol/HTTPSprotocol`），实现 `IInternetProtocol*` + `IHttpNegotiate`/`IWinInetInfo`/`IHttpSecurity`/`IWinInetHttpInfo`，在协议层观察/改写请求与响应。
- 上报：通过控件连接点事件（`IvbWBEvents` / `IPropertyNotifySink`）交给宿主 UI；**无命名管道 IPC**。
- 边界：PassthroughAPP 属开源库，未逐函数记录其内部实现；UI 侧事件消费属 UI 批次。

### 3.4 netfilter2.sys（108 KB）
- **本轮（2026-12-15）完成完整 IOCTL 契约**：[13-netfilter2-driver.md](13-netfilter2-driver.md) — 19 个控制码全集 + 每码缓冲区布局、双共享内存环数据面（ring1 事件流 6.25MB / ring2 命令区 256KB，MDL 双映射）、事件记录格式（16B 头 + 14 类 payload）、WRITE 命令集、WFP 动态解析表、内核对象布局速查。
- **身份更正：原版 NetFilter SDK（nfsdk）WFP 驱动**（PDB `C:\projects\projectsJ\nfsdk\...`，版本资源 "NetFilter SDK WFP Driver / NetFilterSDK.com"）——第三方参考件定位（同 OpenSSL），非重写目标。
- 显式更正旧文档（`legacy/netfilter2-sys.md`）三处错误：①IOCTL 真分派在 `sub_140007840`（0x140001010 是 WFP 分类回调）；②池 tag `0x33544C46` = `FLT3`；③共享内存 IOCTL = `0x12C800`（非 0x220194）。
- 部署路径双份确认：nfapi `nf_registerDriver`（`HttpDebuggerSdk%u%u%u%u`）+ 直连路径（`aswstm`/`nisdrv` 候选 + `360netmon`/`symnets` 冲突检测），设备命名协议 `\Device\CtrlSM<ServiceName>`。
- 剩余：动态验证（`legacy/next-steps.md`）、cmd 0x13–0x17 细分语义、32 位版差异比对。

---

## 4. 后续建议（按价值排序）

| 优先级 | 事项 | 说明 |
|---|---|---|
| P0 | ~~`HTTPDebuggerBrowser.dll` 逆向~~ | ✅ 首轮已完成：`browser-dll.md` |
| P1 | `netfilter2.sys` 动态验证 | ~~静态 IOCTL 契约~~ ✅ 已完成（`13-netfilter2-driver.md`）；余运行时验证按 `legacy/next-steps.md` 执行 |
| P1 | ~~MCP 桥独立文档~~ | ✅ 已完成：`mcp-bridge.md` |
| P2 | ~~UI 侧 8 工具 handler 复核~~ | ✅ 已完成：`ui-app.md`（调度/语义/脱敏结论） |
| — | ~~UI 事务消费闭环 / HAR 导出器~~ | ✅ 已完成：观察者槽 → `MFNSyncWnd`(0x45D7E0) → 记录库；`sub_438F20` HAR 1.2 |
| P2 | 重新实现（Rust） | 代码已清零；按 `PROJECT_PLAN.md` 从阶段 1 开始 |

---

## 5. 文档地图（先读哪里）

| 想了解 | 读 |
|---|---|
| 总体结论 | 本报告 + `PHASE0_SVC_REPORT.md` |
| 架构/导入/静态库 | `01-overview.md` |
| 服务与驱动 | `02-service-lifecycle.md` |
| 捕获/规则 | `03-capture-nfapi.md` |
| 协议细节 | `04-protocol-filters.md` |
| TLS/证书 | `05-tls-ca.md` |
| 事务字段 | `06-transaction-model.md` |
| IPC | `07-ipc.md` |
| 存储 | `08-storage.md` |
| 配置/XML | `09-config-registry.md` |
| 函数/字符串索引 | `10-app-function-index.md`、`11-string-catalog.md` |
| 未决/边界 | `12-open-items.md` |
| 机器可读 | `findings.json` |

---

## 6. 成本保护约定

1. **任何新会话先读本报告与 `findings.json`**；不要重新做已列出的分析。
2. **地址只在哈希匹配时有效**；哈希不一致先重新确认构建。
3. `_raw/` 是本地证据；迁移机器时一起打包（含校验和），否则需按 §2.6 重导出。
4. 新增逆向结论必须：写入对应专题文档 + `findings.json` + 本报告的状态表。
5. 禁止把反编译代码大段粘贴进文档；只写规格断言 + 地址。

---

## 7. 安装目录文件盘点与剩余目标（2026-12-12）

目标目录：`C:\Program Files (x86)\HTTPDebuggerPro`（共 26 个文件）。

| # | 文件 | 大小 | 逆向状态 | 说明 |
|---|---|---|---|---|
| 1 | `HTTPDebuggerSvc.exe` | 4.5 MB | ✅ **完成** | 本轮 12 篇档案 + findings.json；哈希已核验 |
| 2 | `HTTPDebuggerMcp.exe` | 275 KB | ✅ **100% 完成（本轮）** | `mcp-bridge.md`：连接/诊断/JSON-RPC 错误/双线程中继/退出码；工具实现在 UI |
| 3 | `HTTPDebuggerUI.exe` | 9.5 MB | ✅ **可达集逐函数 100%（L1–L5）** | `ui-app.md`：MCP 8 工具实现体、IPC、事务消费闭环、HAR 1.2、会话 XML；权威宇宙 33,265、可达 6,016 全 `verified`（derived 0）；全进程 100% 不作声明（库内部/不可达范围外） |
| 4 | `HTTPDebuggerBrowser.dll` | 579 KB | ✅ **首轮完成（本轮）** | `browser-dll.md`：COM 注册、WebBrowser 封装、PassthroughAPP 协议直通、事件模型 |
| 5 | `drv2\x64\netfilter2.sys` | 108 KB | ✅ **IOCTL 契约完成（本轮）** | `13-netfilter2-driver.md`（主）+ `legacy/netfilter2-sys.md`（已部分更正）；剩余：动态验证（`legacy/next-steps.md`） |
| 6 | `drv2\win32\netfilter2.sys` | 94 KB | ✅ 静态（同源） | 与 x64 同代码库，未单独出文档；如需 32 位差异需补 |
| 7 | `nss\`（12 文件） | ~3.4 MB | ⏸ 开源 | Mozilla NSS 3.35；用途：`certutil` 导入 NSS 信任库；不逆向 |
| 8 | `cximagecrt.dll` | 1.0 MB | ⏸ 第三方 | CxImage 图片库；不逆向 |
| 9 | `Styles\Office2016.dll` | 4.1 MB | ⏸ 第三方 | Office 主题资源；不逆向 |
| 10 | `license.rtf` | 4 KB | 📄 文档 | EULA 文本 |
| 11 | `scintilla_license.txt` / `webp_license.txt` / `zlib_license.txt` | <4 KB | 📄 文档 | 第三方许可 |
| 12 | `激活.exe` | 1.0 MB | ⛔ 排除 | 授权激活工具；硬性禁止逆向 |

### 7.1 还需要逆向的（结论）

1. ~~`HTTPDebuggerBrowser.dll`（P0）~~：✅ 首轮完成（`browser-dll.md`）。
2. ~~`HTTPDebuggerUI.exe` MCP/IPC/HAR 项~~：✅ 已闭环（观察者槽 → `MFNSyncWnd`；HAR 1.2 `sub_438F20`；8 工具体逐函数取证）。
3. **`HTTPDebuggerUI.exe` 子系统深度（P1）**：逐函数已完成 239 条；剩余 = 584 个可达但无字符串的应用函数 + 会话 72、WS-SSE 50、授权 26、规则 3、证书 1。两个字符串域已无待办，后续靠 callee 树逐层展开。
4. **`netfilter2.sys` 动态验证（P1）**：静态 IOCTL 契约已完成（`13-netfilter2-driver.md`）；余运行时行为验证。
5. **`drv2\win32\netfilter2.sys`（P2）**：仅当需要 32 位差异时补。

其余文件均属第三方/开源/文档/排除项，**无需逆向**。

### 7.2 仓库目录规范（整理后）

```text
/
├── README.md                     # 项目入口
├── LICENSE
├── .gitattributes / .gitignore / .editorconfig
├── .github/                      # 仅保留模板（旧 CI 已移除）
└── docs/
    ├── PROJECT_PLAN.md
    ├── archive/                  # 旧报告与历史计划
    └── reverse-engineering/
        ├── README.md             # 索引
        ├── PROGRESS_REPORT.md    # 本报告
        ├── PHASE0_SVC_REPORT.md
        ├── 01..12*.md
        ├── findings.json
        ├── legacy/               # 旧批次文档（engine/UI/MCP/driver）
        ├── _raw/                 # 本轮证据（本地，不入库）
        └── _raw_legacy/          # 旧批转储（本地，不入库）
```


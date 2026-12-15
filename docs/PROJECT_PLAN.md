# HTTP Debugger Pro 开源 Rust 重写 —— 项目规划文档

> **范围更新（2026-12-15）**：本文档的范围决策（跨平台代理式、首版不做内核驱动）已被 **[DEVELOPMENT_PLAN.md v2.0](DEVELOPMENT_PLAN.md)** 取代（新决策：Windows 全平台 x64/x86/ARM64、内核与 UI 分离、WinDivert 先行 + 自研 WFP 驱动，见 ADR 0011）。
> 本文档的 §6 关键设计问答、§9 安全与隐私要点、§10 排除项、§11 开源协作仍然有效并被 v2.0 引用。

| 项 | 值 |
|---|---|
| 文档版本 | v1.0（初版基线） |
| 日期 | 2026-12-12 |
| 状态 | 草案，待评审（范围被 v2.0 取代，设计问答仍有效） |
| 目标软件 | HTTP Debugger Pro（`C:\Program Files (x86)\HTTPDebuggerPro`） |
| 重写项目 | **flowlens**（已确认定名） |
| 许可证 | MIT 或 Apache-2.0（双许可证，与参考项目兼容） |

## 0. 文档约定

1. **逆向发现状态标注**：本规划中一切逆向相关结论必须标注三者之一——
   - **已验证**：有公开信息或本机可复核证据支撑；
   - **待动态确认**：已提出假设，需阶段 0 动态分析（IDA 伪代码/运行时行为）确认；
   - **仅基于公开信息推断**：无逆向证据，仅由公开文档/同类实现推断。
   不得把推断写成事实。
2. **净室约束**：逆向分析（阶段 0）与 Rust 实现（阶段 1+）必须由隔离的上下文/会话执行。实现侧只接收**规格断言**（工程结论），不接触 IDA 数据库、伪代码原文或反编译产物。注：实现语言为 Rust，与原版 C++ 完全不同语言，代码级直译风险天然不存在；隔离流程保留的意义在于保证实现依据"工程规格"而非"实现细节"。
3. **法律边界**：已通过法务确认（2026-12-12）。逆向活动仅用于获取互操作性所需的架构信息、协议行为与数据格式，且仅在本机进行实现分析。不复制代码、不提取密钥、不做授权绕过（详见 §3.6 与 §9）。
4. 外部生态事实均已于 2026-12-12 通过 crates.io / docs.rs / 项目官网检索复核，标注"已验证（检索）"；检索时间点之后的变化以实际为准。

---

## 1. 项目概述与差异化定位

> 定位陈述（≤300 字）：

本项目以 Rust 从零重写 HTTP Debugger Pro 的核心能力，交付跨平台（Windows/macOS/Linux）开源 HTTP/HTTPS 调试代理（MIT/Apache-2.0）。定位三支柱：**开源透明**——协议处理、TLS 中间人、事务存储、规则引擎全部为 Rust 原生实现，零 Java/.NET/外部代理进程依赖；**可编程**——CLI/Headless 与声明式规则引擎覆盖 CI、Docker 与自动化场景；**AI 原生**——内置默认关闭的 MCP Server，8 个工具向 AI Agent 暴露捕获状态、事务查询与 cURL 重建，敏感字段默认脱敏。形态采用 Tucano Proxy 式分层：CLI/TUI/本地 Web UI/Tauri 桌面共享同一 Rust 核心，CLI 可在无图形会话下运行。首版聚焦显式代理 + MITM 解密 + 统一事务模型，放弃依赖内核驱动的无代理捕获（CaptureSource trait 预留扩展）。不追求逐像素复刻商业 UI，以功能对齐 + 可编程性 + AI 集成形成差异化。

---

## 2. 功能范围矩阵

### 2.1 捕获与协议覆盖

| 功能 | 优先级 | 所属阶段 | 技术风险 | 逆向依赖 |
|---|---|---|---|---|
| HTTP/1.1 显式代理捕获 + CONNECT 隧道 | P0 | 阶段 1 | 低（hyper 生产级成熟） | 无（RFC 公开标准） |
| HTTPS MITM 解密（根 CA 生成/加载、SNI 动态签发、证书缓存） | P0 | 阶段 1 | 中（客户端信任边界） | 待动态确认（叶证书缓存策略） |
| HTTP/2 捕获（MITM 隧道内解析 h2 帧，只读展示） | P0 | 阶段 2 | 中（h2 逐帧可观测性需自研） | 仅基于公开信息推断 |
| HTTP/2 修改/重放 | P1 | 阶段 4 | 高（流级改写复杂度） | 同上 |
| WebSocket 捕获（逐帧方向/类型/大小/masking/compression/payload 解码，只读） | P0 | 阶段 2 | 中 | 仅基于公开信息推断 |
| WebSocket 逐帧修改 | P1 | 阶段 4 | 中 | 仅基于公开信息推断 |
| Server-Sent Events（逐消息 offset/字节大小/解码文本） | P1 | 阶段 4 | 低 | 无（公开标准） |
| gRPC over HTTP/2（RPC method、stream ID、方向、payload；unary + server-streaming 只读） | P1 | 阶段 4 | 高（trailer/compression/流生命周期） | 仅基于公开信息推断 |
| 无代理系统级捕获 | P2（首版明确排除） | 预留 | 高 | 已验证：驱动购自 netfilters.com，非自研 |

> 可行性锚点：Rama 框架在协议栈中同时支持 HTTP/1.1、h2、SSE、WS 与 gRPC（gRPC 标记部分支持）——已验证（检索）。原版对 gRPC 的 HTTP/1.1 传输支持需动态确认（可能对应 gRPC-Web 回退路径，见 §12-Q11）。

### 2.2 事务模型与详情查看

| 功能 | 优先级 | 所属阶段 | 技术风险 | 逆向依赖 |
|---|---|---|---|---|
| 统一 Transaction 模型（Http11/Http2/WebSocket/Sse/Grpc + stream_meta） | P0 | 阶段 2 | 低（纯设计问题） | 待动态确认（原版事务组装逻辑） |
| Timing 四阶段（Connecting/Waiting/Sending/Receiving） | P0 | 阶段 2 | 低 | 已验证（公开文档） |
| JSON 树查看器 | P0 | 阶段 3 | 中（大 Body 全量解析不可行） | 无 |
| Hex 查看器 | P0 | 阶段 3 | 低 | 无 |
| 图片预览 | P1 | 阶段 3 | 低 | 无 |
| XML 树查看器 | P1 | 阶段 3 | 低 | 无 |
| 语法高亮 Body（HTML/CSS/JS） | P1 | 阶段 3 | 低 | 无 |

### 2.3 修改、重放与 Mock（对齐原版四类语义）

| 功能 | 优先级 | 所属阶段 | 技术风险 | 逆向依赖 |
|---|---|---|---|---|
| 重放任意捕获的请求（Submitter） | P0 | 阶段 4 | 低 | 无 |
| 修改并重发请求 Header/Body（Edit & Resubmit） | P1 | 阶段 4 | 低 | 无 |
| Auto-Reply（自定义状态码 + Body 模拟响应） | P1 | 阶段 4 | 低 | 无 |
| Modify Headers 规则（按 URL/域名匹配，增删改 Header） | P1 | 阶段 4 | 低 | 无 |
| TCP 连接重定向（IP:port → 本地 Mock/staging） | P2（架构预留） | 预留 | 中 | 无 |

### 2.4 过滤、搜索与持久化

| 功能 | 优先级 | 所属阶段 | 技术风险 | 逆向依赖 |
|---|---|---|---|---|
| 快速过滤（application / domain / content-type / method / status） | P0 | 阶段 3 | 低 | 无 |
| 过滤规则（流量进入 UI 前按 application name / URL pattern 丢弃） | P1 | 阶段 3 | 低 | 无 |
| 全量搜索（跨 URL / Header / Body） | P0 | 阶段 3 | 中（10k 事务性能目标） | 无 |
| 会话持久化 + 历史会话重开 | P0 | 阶段 2 | 中 | 待动态确认（原版会话文件结构） |
| HAR 导出 | P0 | 阶段 3 | 低 | 待动态确认（导出格式细节对齐） |

### 2.5 可编程与 AI 集成（差异化重点）

| 功能 | 优先级 | 所属阶段 | 技术风险 | 逆向依赖 |
|---|---|---|---|---|
| 规则引擎（map-local / map-remote / 限速 / 断点 / Body 改写） | P1 | 阶段 4 | 中 | 无 |
| MCP Server（8 工具，默认关闭） | P0（差异化核心，落地于阶段 5） | 阶段 5 | 中（MCP 协议仍在演进） | 已验证：原版 MCP 默认关闭（公开文档） |
| MCP 敏感字段脱敏 | P0 | 阶段 5 | 低 | 已验证 |
| CLI / Headless 模式 | P0 | 阶段 1–5 持续 | 低 | 无 |
| TUI | P1 | 阶段 5 后（可选） | 低 | 无 |
| 本地 Web UI | P1 | 阶段 5 后（可选，与 axum API 同源） | 低 | 无 |
| Tauri 桌面应用 | P0 | 阶段 2–5 持续 | 中（大数据量 UI 通道） | 无 |

---

## 3. 逆向侦察报告摘要

> 本节是**侦察计划 + 当前已知状态的基线摘要**。2026-12-12 已完成本机安装目录实勘、二进制字符串初扫（见 §3.0）与服务层深度分析（见 `docs/reverse-engineering/PHASE0_SVC_REPORT.md`）；锚点地址、伪代码摘要、结构体字段偏移按该报告索引复核。所有尚未验证的假设均标"待动态确认"。

### 3.0 本机安装目录实勘（2026-12-12，已验证）

| 文件 | 版本 | 签名 | 角色 | 逆向处置 |
|---|---|---|---|---|
| `HTTPDebuggerSvc.exe`（4.5 MB） | 10.0.0.11 | 无效（HashMismatch） | 用户态捕获服务（Windows 服务名 `HTTPDebuggerPro`，实勘时运行中） | **主目标**（见 §3.1） |
| `HTTPDebuggerUI.exe`（9.5 MB） | 10.0.0.11 | 未签名 | 主程序 UI + MCP 工具实现宿主 | **主目标**（MCP 工具 schema 在此侧） |
| `HTTPDebuggerMcp.exe`（275 KB） | 10.0.0.11 | 有效 | MCP stdio ↔ 命名管道中继桥 | 高优先级（transport 语义；二进制小、可快速完成） |
| `HTTPDebuggerBrowser.dll`（579 KB） | 10.0.0.11 | 未签名 | 浏览器集成（进程级捕获范围控制） | 低优先级（仅用于理解 application 过滤语义） |
| `drv2\x64\netfilter2.sys`（108 KB） | — | 未签名 | netfilters.com NetFilter SDK 内核驱动 | 低优先级（首版不做；仅存档确认机制） |
| `nss\`（nss3.dll、softokn3.dll、certutil.exe、sqlite3.dll 等 12 个文件） | NSS 3.35 | 未签名 | Mozilla NSS 证书/密钥管理套件 | 不逆向（开源组件，公开源码） |
| `cximagecrt.dll`、`Styles\Office2016.dll`、Scintilla/zlib/webp 许可 | — | — | 图片解码 / UI 主题 / 编辑器与压缩组件 | 不逆向（第三方开源组件） |
| `激活.exe`（1.0.0.0，"DJiNN"） | 1.0.0.0 | 未签名 | 授权激活工具 | **硬性禁止逆向**（§3.6） |
| `license.rtf` | — | — | EULA 文本 | 可读（文档性质），法务已确认范围 |

**字符串初扫关键发现（本机二进制证据，2026-12-12）**：

- **F1 — MCP 架构（已验证）**：`HTTPDebuggerMcp.exe` 内含命名管道 `\\.\pipe\HttpDebuggerMcp`、设置键 `McpServerEnabled`，以及错误文案 "Run the MCP host under the same Windows account as HTTP Debugger"（同账户强制）、"All HTTP Debugger MCP connections are in use"（单客户端）。→ 原版 MCP = stdio 中继桥 + UI 进程内工具实现 + 同账户/单客户端约束。**工程含义**：FlowLens 的 MCP 内嵌于 runtime（架构优于原版的中继），但"默认关闭 + 仅本地 + 同账户"的安全约束需对齐（§9 已覆盖）；8 个工具的确切 schema 应从 UI 侧提取。
- **F2 — 无代理捕获机制（已验证）**：`HTTPDebuggerSvc.exe` 的 RTTI 符号含 `NF_EventHandler@nfapi`、`NetFilterHelper`、`NetFilterEventHandler`、`EngineCommandObserver`、`SettingsObserver` → 用户态通过 **nfapi（NetFilter SDK）** 与 `netfilter2.sys` 驱动交互。§3.4 假设 B 升级为已验证；假设 A（IOCTL 协议）降级为"无需深挖"——nfapi 是公开商业 SDK，驱动交互语义由其公开文档覆盖。
- **F3 — TLS/证书技术栈（已验证）**：Svc 内嵌 OpenSSL（TLS 1.3、`..\crypto\conf\conf_api.c` 路径等字符串），安装目录携带完整 NSS 3.35 套件 → TLS MITM 用 OpenSSL，CA/证书管理走 NSS。**工程含义**：FlowLens 的 rcgen + rustls 路径不受影响；需对齐的是"证书缓存与信任存储行为"规格。
- **F4 — 协议过滤分层（待动态确认）**：RTTI 含 `WebSocketFilter@ProtocolFilters` 类名 → 服务层存在按协议分派的过滤器体系（命名空间 `ProtocolFilters`），可作为 h2/WS 归一化规格的锚点，细节待阶段 0 恢复。
- **F5 — 构建路径泄露（已验证）**：`HTTPDebuggerMcp.pdb` 路径 `C:\Projects\HttpDebugger\Pro\Release\` → 内部工程名为 `HttpDebugger\Pro`，可用于锚点函数命名辅助。

### 3.1 逆向目标分级（按实勘修正）

| 层级 | 目标工件 | 逆向目的 | 优先级 | 理由 |
|---|---|---|---|---|
| 服务层（用户态捕获核心） | `HTTPDebuggerSvc.exe` | TLS MITM 握手时机与证书签发、h2 帧处理边界、WebSocket 升级路径、事务组装逻辑、会话存储与导出 | 最高 | 已证实内含 nfapi 与 `WebSocketFilter@ProtocolFilters` 符号；直接决定 Transaction 字段设计与阶段 1–2 验收标准 |
| MCP 桥 | `HTTPDebuggerMcp.exe` | MCP transport 语义（stdio → 命名管道中继、单客户端、同账户约束、启停握手） | 高 | 已证实 `\\.\pipe\HttpDebuggerMcp`；二进制仅 275 KB，可快速完成并直接指导 §2.5 的 MCP 安全默认值对齐 |
| UI / 主程序 | `HTTPDebuggerUI.exe` | 8 个 MCP 工具名与脱敏行为、配置格式（`McpServerEnabled` 等）、会话文件结构、导出格式（HAR/JSON） | 高（MCP 工具 schema）/ 中（其余） | MCP 工具实现在 UI 侧（由 F1 推得）；功能边界与配置格式靠字符串交叉引用定位 |
| 驱动层 | `drv2\x64\netfilter2.sys` | 确认无代理捕获机制（NetFilter SDK 驱动，NDIS 过滤型） | 低（首版不做，仅存档） | 已证实为 netfilters.com 的 netfilter2 驱动；用户态交互语义由 nfapi 公开文档覆盖，无需深挖 IOCTL |
| 排除项 | `激活.exe`、`license.rtf`、NSS/Scintilla/cximage/Office2016 等第三方组件 | — | 不逆向 | 激活工具属硬性禁止（§3.6）；其余为开源或第三方组件，有公开源码/文档 |

### 3.2 锚点函数分析计划（阶段 0 待执行）

按以下字符串类别在 `HTTPDebuggerUI.exe` 与 `HTTPDebuggerSvc.exe` 中执行 Shift-F12 搜索，按 X 交叉引用回溯到使用函数并命名：

| 锚点类别 | 搜索关键词 | 期望定位的功能 | 实勘状态 |
|---|---|---|---|
| MCP 工具 | `get_capture_status`、`diagnose_capture`、`list_endpoints`、`list_transactions`、`search_transactions`、`get_transaction`、`get_session_stats`、`export_as_curl`、`McpServerEnabled`、`\\.\pipe\HttpDebuggerMcp` | 8 个工具的确切 schema、脱敏行为、启停开关逻辑 | `McpServerEnabled` 与管道名已证实（F1），工具名待阶段 0 确认 |
| 证书 | `root CA`、`BEGIN CERTIFICATE`、`X509`、`SNI`、`certificate` | CA 生命周期、叶证书签发路径 | NSS 套件已证实（F3）；签发时机待确认 |
| 协议过滤 | `ProtocolFilters`、`WebSocketFilter`、`h2`、`grpc`、`Upgrade` | 协议分派过滤器体系、帧解析边界 | `WebSocketFilter@ProtocolFilters` 已证实（F4） |
| 捕获控制 | `StartCapture`、`StopCapture`、`ProcessId`、`nfapi`、`NF_EventHandler`、`loopback` | nfapi 集成点、进程级捕获范围、会话控制 | nfapi 符号已证实（F2） |
| 存储格式 | `HAR`、`session`、`export`、实际发现的会话扩展名 | 会话文件结构、导出逻辑 | 待阶段 0 |

**每个锚点函数的记录模板**：地址 | IDA 伪代码摘要 | 调用子函数 | 涉及全局数据 | 工程结论（一句话规格断言）。产出物为函数命名种子集，供 3.4 的批量重命名使用。

### 3.3 候选结构体清单（初版假设，全部待动态确认）

| 结构体 | 假设字段 | 推断依据 | 置信度 | 状态 |
|---|---|---|---|---|
| `CertificateEntry` | hostname、serial、not_before/not_after、key_handle | 待阶段 0 定位签发函数后填写 | 待确认 | 待动态确认 |
| `TransactionRecord` | id、process_id、url、method、status、timing 四段 | 待阶段 0 定位事务组装函数后填写 | 待确认 | 待动态确认 |
| `Http2StreamContext` | stream_id、state、帧缓冲 | 同上 | 待确认 | 待动态确认 |
| `WebSocketFrame` | opcode、masked、payload_len、direction | 同上 | 待确认 | 待动态确认 |
| `SdkMessage` | record_type、record_length、变长 payload | 同上 | 待确认 | 待动态确认 |

每个结构体最终需标注：字段偏移、推断依据（哪个函数的哪一行伪代码）、置信度（高/中/低）。

### 3.4 通信协议假设（规格断言草案）

- **假设 A（降级处理）**："SDK 通过 IOCTL 与内核驱动通信。" → 实勘后**无需深挖**：驱动为 netfilters.com 的 `netfilter2.sys`，用户态集成点是公开商业 SDK **nfapi**（NetFilter SDK），其交互语义由 SDK 公开文档覆盖（F2）。阶段 0 仅需在 Svc 导入表/符号中确认 nfapi 的调用入口与回调注册点（`NF_EventHandler`），恢复"事件如何进入事务组装管线"的规格断言。
  - **工程含义**：首版不实现任何驱动通信；该信息只用于确认"无代理捕获不可移植"，并作为 CaptureSource trait 与未来 Windows 后端的设计输入。
- **假设 B（已验证，本机二进制证据）**："用户态通过 nfapi 与驱动交互，而非 WinHttp/WinInet hook。" → RTTI 符号 `NF_EventHandler@nfapi`、`NetFilterHelper`、`NetFilterEventHandler` 证实。首版显式代理方案不受影响。

### 3.5 逆向发现 → Rust 设计决策映射表

> 阶段 0 服务层分析已完成。执行摘要：`docs/reverse-engineering/PHASE0_SVC_REPORT.md`；完整逆向档案（12 篇 + 原始证据）：`docs/reverse-engineering/README.md`。

| 逆向发现（待验证） | 对 Rust 重写的含义 | 首版决策 | 状态 |
|---|---|---|---|
| 驱动是 netfilters.com 购买的 Windows 内核驱动（`netfilter2.sys`，win32/x64 双版本），无跨平台等价物 | "无代理模式"在 Linux/macOS 不可移植 | 首版不做无代理；CaptureSource trait 预留，Windows 后端后续可选 | 已验证（本机二进制证据 + 公开信息） |
| 用户态经 nfapi（NetFilter SDK，静态链接）与驱动交互，服务以 CreateServiceA/StartServiceA 部署驱动；非 hook 路径 | 未来 Windows 后端可参照 nfapi 事件模型（NFEvent/EventQueue）设计 CaptureSource | 首版不涉及；仅作 P2 设计输入 | 已验证（本机 RTTI + 导入表） |
| 事务 JSON 文档含 23 个字段：Status/User/IpAddr/Is64Bit/IsClient/Timings/RequestRawSize/RequestUnzipSize/ResponseRawSize/ResponseUnzipSize/ProtocolVersion/ConnectionId/StreamId/NegotiatedAlpn/IsGrpc/GrpcService/GrpcMethod/GrpcStatus/GrpcMessage/GrpcEncoding/GrpcAcceptEncoding/RequestMessageCount/ResponseMessageCount | Transaction 模型字段直接对齐（含连接/流 ID、ALPN、gRPC 元数据、字节大小） | 首版 Transaction 覆盖全部 23 字段语义 | 已验证（序列化函数反汇编级证据） |
| 服务→UI 事务推送 = `Global\HttpDebuggerIpc*` 命名共享内存 + 事件/信号量 + 变长记录（packetSize）+ 背压等待/超时放弃 | FlowLens 用 axum REST+SSE 替代，但保留背压/超时语义 | SSE 实现带心跳与背压 | 已验证（IPC 字符串族 + CreateFileMapping 导入） |
| 每事务外置文件：`_request_metadata.txt`、`_request_header.txt`、`_request_content.dat`、`_response_*`、`_response_trailers.txt`，`wb` 写入，按 `%Y-%m-%d` 分目录 | 存储层"索引 + 外置 Blob"分离得到原版佐证 | SQLite 索引 + 文件系统 Blob；头部留 DB（优于原版头部外置） | 已验证（文件名字符串 + 写入调用点） |
| 服务启动部署驱动：解析打包路径 → `%SystemRoot%\System32\drivers\<name>.sys`（含 WOW64 重定向）→ CopyFile+校验 → `nf_registerDriver`；服务名 `HttpDebuggerSdk%u%u%u%u`；注册 Group=NDIS/DependOnService=tcpip；清理按前缀枚举 + 延迟删除 | 确认无代理捕获的完整生命周期，仅 Windows | 首版不涉及；作为 P2 后端输入 | 已验证（sub_497A70/sub_459330/sub_4B4930 等） |
| 规则配置：`RulesProfiles`→`Main`→规则组链；配置名 `profile-<n>`；Submitter 记录 148 字节（Name/Enabled/Method/Url/Header/Content/File） | 规则引擎与 Auto-Reply/Submitter 字段对齐 | 规则引擎按此语义建模 | 已验证（sub_46F000/sub_4755D0） |
| h2 解析 = 前言状态机（`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`）+ 9 字节帧头增量解析 + 帧分发，双向独立缓冲；gRPC 以 `application/grpc` 识别并落 gRPC 字段；SSE 以 `text/event-stream` 识别 | Transaction 需要 protocol 枚举和 stream_meta，不能只按请求-响应对建模 | 首版 Transaction 带 protocol 和可选 stream_meta | 已验证（协议过滤框架 + 反汇编级证据）；WS 升级判定待动态确认 |
| TLS 终结用静态 OpenSSL；叶密钥默认 RSA-2048、可切 EC P-256；根 CA 为私有 CA（"HTTP DEBUGGER CA for DEBUG ONLY"，版本化 .cer），装入 LocalMachine\Root，删除→导入→校验 | rcgen + rustls 可复现同等行为；FlowLens 改用用户级信任（更安全）并文档说明 | rcgen + rustls + 内存 LRU 缓存 + CA 轮换流程 | 已验证（本机二进制证据） |
| TLS 叶证书按 SNI 动态签发 | rcgen 复现证书生成路径；缓存策略匹配性能预期 | rcgen + 内存 LRU 缓存，不做磁盘缓存 | 待动态确认（EVP 密钥生成已验证，SNI 分支未完整恢复） |
| UI 会话文件包含二进制索引 + 可选大 Body 外置 | 存储层应采用"索引 + 外置 Blob"分离 | SQLite 索引 + 文件系统 Blob，HAR 导出作为互操作格式 | 待动态确认（事务外置文件已验证；会话索引格式属 UI 批次） |
| MCP 为独立中继进程：stdio ↔ 命名管道 `\\.\pipe\HttpDebuggerMcp` ↔ UI，单客户端 + 同账户强制 | FlowLens 的 MCP 内嵌 runtime 即可（优于原版架构），但需对齐"默认关闭 + 仅本地 + 同账户"安全约束 | MCP 默认关闭；127.0.0.1 绑定；stdio/Streamable HTTP | 已验证（本机字符串证据） |
| MCP Server 默认关闭，仅本地访问，敏感 Header 不通过网络暴露 | 安全默认值必须对齐或更严格 | MCP 默认关闭；127.0.0.1 绑定；Cookie/Authorization 默认脱敏 | 已验证（公开文档 + 本机字符串证据） |

### 3.6 IDA MCP / AI 辅助约束与硬性禁止

**使用 IDA MCP 工具（ida-pro-mcp / ida-auto-mcp 等）时的约束**：
1. 只允许读写当前 IDA 数据库，不允许 agent 执行任意外部脚本或访问文件系统。
2. 批量重命名只使用 3.2 的种子集和调用关系推导，每个重命名决策附带一句理由。
3. 算法识别仅用于判断是否使用了标准算法（AES、SHA-256、XOR 混淆等），用于理解证书生成与密钥处理逻辑；**不得用于提取密钥或绕过授权**。
4. 所有逆向产出必须以"规格断言"形式进入工程文档（示例："SDK 通过 IOCTL_HTTPDBG_GET_EVENTS 向用户态推送事务通知，缓冲区为变长记录流，每条记录以 record_type 和 record_length 开头。"）。不允许只粘贴伪代码而不给出工程结论。

**硬性禁止**：
- 不得尝试恢复或生成授权绕过、序列号生成、keygen 相关逻辑。
- 不得将反编译伪代码直接翻译为 Rust 代码，或以"参考实现"名义粘贴大段伪代码。
- 不得以"分析 UI"为由逆向授权对话框或更新检查逻辑。
- 如果逆向发现某功能依赖未公开私有协议或加密常量，将该功能标记为"首版排除"，而不是要求绕过。

---

## 4. 技术选型决策记录（ADR 风格）

### ADR-001 异步运行时：Tokio（唯一运行时）

- **决策**：全 workspace 仅使用 Tokio，禁止引入第二个异步运行时（async-std/smol 等）。
- **选择理由**：生态成熟度最高；与 hyper、rustls、axum、tokio-tungstenite 的集成路径最短；Rama、hudsucker 等所有候选协议栈均基于 Tokio。
- **备选方案**：无（单运行时是硬约束而非权衡项）。
- **风险**：无实质风险；通过编码规范 + CI 的 `cargo tree` 检查（拒绝 async-std 等依赖出现在依赖树中）强制执行，避免运行时嵌套与性能问题。

### ADR-002 HTTP 协议栈：hyper v1 + 自建 CONNECT/MITM 封装（基线），Rama 为有条件替代

- **决策**：主选择 hyper v1（HTTP/1.1 + HTTP/2）+ 自建 CONNECT/MITM 封装层。
- **选择理由**：hyper 是 Rust 生产级 HTTP 栈的事实标准，HTTP/2 支持成熟；hudsucker、Tucano Proxy 等成熟 MITM 工具均以 hyper 为底座（已验证，检索）。
- **备选/补充**：
  1. **Rama**：模块化服务框架，提供传输、TLS、HTTP/1.1、h2、SSE、WS、gRPC 的可编程组合，定位"从透明捕获到 TLS 拦截作为可组合模块"，支持 Rustls 和 BoringSSL，内置 HAR 导出与 curl export（已验证，检索；crates.io 当前版本 0.2.0-alpha.0，规划输入中提及的 0.3.0-alpha 以实际发布为准）。**决策标准**：若阶段 0/1 的 PoC 证明以下任一条件成立，则切换为 Rama 或将其作为补充：(a) h2 逐帧可观测性自研成本 > 3 周；(b) Rama 捕获侧 API 能直接产出帧级事件；(c) HAR/curl 导出可复用。
  2. **hudsucker**：MITM 代理库，提供 HttpHandler trait 与 CA 证书/密钥配置，0.11.1 版（已验证，检索）。可作为轻量 MITM 封装的备选——Tucano Proxy 实测使用 hudsucker + rcgen + SQLite 栈（已验证，检索）。
  3. **mitmproxy_rs**：mitmproxy 核心组件的 Rust 实现（含 WireGuard 模式），目标是与 Python mitmproxy 集成，适合作为协议处理与 MITM 逻辑的参考，不作为直接依赖。
- **风险**：MITM 场景下需要在 hyper 之上处理 CONNECT 隧道、TLS 终结后的协议协商、h2 stream 的逐帧可观测性，这部分必须自研，不能依赖 hyper 的高层 API；Rama 相对年轻（alpha 版本），API 稳定性需评估，gRPC 支持标记为部分支持。
- **PoC Gate**（阶段 0/1 并行，1–2 周）：实现一个最小 h2-over-CONNECT MITM 探针，分别用"hyper 自研"与"Rama"验证帧级事件获取，产出决策记录后冻结 ADR-002。

### ADR-003 TLS：rustls + rcgen

- **决策**：rustls 作为 TLS 栈；rcgen 在启动时生成/加载本地根 CA，按 SNI 动态签发叶证书（内存 LRU 缓存），签发的叶证书通过 rustls 用于 MITM 终结。
- **选择理由**：rustls + rcgen 组合已被多个 Rust MITM 实现验证：NVIDIA OpenShell 使用 rcgen 生成临时 CA 并注入 trust，rcgen + moka 做叶证书缓存是常见模式（已验证，公开信息）；hudsucker 的 RcgenAuthority 同路线（已验证，检索）。
- **备选方案**：aws-lc-rs 作为 rustls 的 crypto provider（hudsucker 使用此组合）；BoringSSL 通过 btls 集成（仅在对握手指纹有特殊需求时考虑）。
- **风险**：rcgen 生成的证书链在部分企业客户端（pinning 严格的移动应用）上可能不被信任。文档明确"不保证绕过证书 pinning"，并提供 per-host SSL allowlist/blocklist（Tucano Proxy 已有此功能，可作为设计参考）。

### ADR-004 WebSocket / SSE / gRPC

- **决策**：WebSocket 优先 tokio-tungstenite（或 hyper upgrade 机制 + tungstenite 帧解析）；SSE 基于 hyper body 流做逐 event 解析；gRPC 基于 h2 帧直接解析 framed message，**不引入 tonic**。
- **选择理由**：tonic 带来 protobuf 代码生成与 gRPC 服务端/客户端抽象，对"只读捕获"场景过重。Rama 的 gRPC 支持可作参考，但需确认其捕获侧 API 成熟度。
- **风险**：gRPC 的 HTTP/2 trailer、compression flag、stream 生命周期与普通 h2 流不同，Transaction 模型需显式处理 grpc-status 与 trailer HEADERS 帧（见 §6-Q2）。

### ADR-005 桌面 UI：Tauri 2（Rust 后端 + Web 前端），egui 为降级路径

- **决策**：首选 Tauri 2 + Web 前端（React/Svelte/Solid）。axum 本地 API 同时服务于 WebView 与 MCP Server，架构收敛。
- **选择理由**：多个 Rust 抓包工具已验证该路径：Tucano Proxy 同时提供 Tauri 桌面、本地 Web UI、TUI 和 CLI，共享 Rust 核心；RelayCraft Desktop 基于 relay-core 的 Tauri 插件；http-interceptor 使用 Tauri 实现了类似 Chrome DevTools 的 UI（以上为公开信息）。表格/虚拟滚动/大数据量 UI 可直接复用前端生态成熟方案（@tanstack/react-virtual 等）。
- **备选方案**：egui（纯 Rust）——虚拟滚动表格、大 Body 渲染、复杂过滤 UI 需额外投入；iced 生态更小。
- **决策标准**：前端能力可用 → Tauri；否则 egui，但需在规划中明确 UI 工程风险与阶段 2 工期影响。
- **风险**：WebView 与 Rust 后端之间的大 Body 传输需分页/流式（见 §6-Q3）。

### ADR-006 存储：内存环形缓冲 + SQLite 索引 + 文件系统 Blob

- **决策**：热数据在内存环形缓冲；SQLite 存索引与元数据；Body 超过阈值（1 MB）时外置为文件。会话格式设计为"单文件可移植"（参考 Tucano Proxy 的 .tucano SQLite 单文件），同时支持 HAR 导出。
- **选择理由**：SQLite 是唯一在单文件可移植性、零部署成本、并发可控性上都满足需求的方案；Tucano Proxy 与 RelayCore 已验证"SQLite 会话 + HAR/curl 导出"分层（已验证，检索）。
- **风险**：SQLite 写入并发需通过单写线程或 WAL 模式控制；大 Body 外置策略必须在阶段 2 实现，不能留到后期重构。

### ADR-007 CLI 与本地 API

- **决策**：CLI 用 clap 构建独立二进制，支持 `--proxy-port`、`--headless`、`--export-har`、`--mcp`、`--session` 等参数，结构化 JSON 输出便于 Agent 消费。本地 API 用 axum，同时作为 Tauri WebView 数据通道与 MCP Server 的 HTTP transport 底座。
- **选择理由**：参考 RelayCore 分层——relay-core-runtime（状态/生命周期/规则/事件）→ relay-core-http（REST + SSE）→ relay-core-probe（MCP adapter）→ relay-core-cli（CLI/TUI/embedded API）。
- **风险**：低。注意 API 必须 session-scoped，避免不同会话数据串扰。

### ADR-008 MCP Server：rust-mcp-sdk 2.x + rust-mcp-axum

- **决策**：rust-mcp-sdk 2.x + rust-mcp-axum（已验证，检索：docs.rs 当前 2.1.0）。
- **选择理由**：完整实现 MCP 2026-07-28 stateless 协议；通过官方 conformance 测试（server 110/110 @ 2026-07-28，检索自项目文档）；提供 `create_axum_server()` 与 `AxumServerOptions`，与 axum 本地 API 层无缝复用；支持 Stdio 和 Streamable HTTP transport，同时覆盖 Tauri 场景与 headless/Agent 场景；Tier 1 SDK（SEP-1730）。
- **备选方案**：mercutio::io::axum 提供 Streamable HTTP transport 和 session 管理——仅当只需要轻量 HTTP 绑定时考虑。
- **风险**：MCP 协议仍在演进，需锁定 SDK 大版本并在升级时运行 conformance 测试；**脱敏逻辑必须位于 SDK 工具 handler 内部**，而不是依赖 transport 层，确保任何 transport 下敏感数据都不会泄露（见 §9）。

---

## 5. 架构分层与模块清单

### 5.1 分层图（Mermaid）

```mermaid
flowchart TB
    subgraph Adapters["Adapters 适配层"]
        CLI["CLI / Headless（clap）"]
        TUI["TUI（可选）"]
        Desktop["Tauri 桌面（WebView + React）"]
        WebUI["本地 Web UI（可选）"]
        MCPC["MCP 客户端（stdio / Streamable HTTP）"]
    end

    subgraph APIL["API Server（axum）"]
        REST["REST + SSE（session-scoped）"]
        MCPM["MCP mount（rust-mcp-axum）"]
    end

    subgraph RT["Runtime 层"]
        State["CoreState / 生命周期 / 会话"]
        Events["规则配置与事件总线"]
        Tools["MCP 8 tools（含脱敏层）"]
    end

    subgraph ENG["Engine 层"]
        Listener["Proxy Listener（CONNECT / MITM 终结）"]
        Normalizer["Normalizer（h11/h2/WS/SSE/gRPC → Transaction）"]
        RulesE["Rules 拦截引擎（middleware）"]
        Store["Store / Session（环形缓冲 + SQLite + Blob）"]
        CA["Certificate Authority（rcgen + rustls）"]
    end

    Capture["CaptureSource trait（首版唯一实现：ProxySource）"]

    CLI --> REST
    TUI --> REST
    Desktop --> REST
    WebUI --> REST
    MCPC --> MCPM
    REST --> State
    MCPM --> Tools
    Tools --> State
    State --> Events
    Capture -->|"原始事件流"| Listener
    Listener -->|"协议层事件"| Normalizer
    Normalizer -->|"Transaction"| RulesE
    RulesE -->|"短路或改写后"| Store
    Store -->|"查询 / 变更订阅"| State
    CA -.->|"CertifiedKey（按 SNI）"| Listener
```

### 5.2 模块清单

| 模块 | 职责 | 输入 | 输出 | 依赖方向 | 可独立测试 | 错误处理策略 |
|---|---|---|---|---|---|---|
| Proxy Listener | 接受 HTTP 代理请求、CONNECT 隧道、MITM TLS 终结；明文 HTTP 直接转发 | TCP 字节流 | 原始 HTTP 事务 / TLS 明文流 | Engine 内部最底层 | 是（mock listener） | thiserror 领域错误（ConnectFailed / TlsHandshakeFailed / TunnelIo） |
| Normalizer | 将 HTTP/1.1、h2 stream、WS frame、SSE event、gRPC message 归一化为 Transaction | 协议层事件 | Transaction | 只依赖协议类型，不依赖 Store/API | 是（协议 fixture 驱动） | 解析失败产生 aborted Transaction + 诊断事件，不中断连接 |
| Certificate Authority | 启动时生成/加载根 CA；按 SNI 动态签发叶证书；内存 LRU 缓存 | SNI hostname | rustls CertifiedKey | 不依赖其他模块 | 是（单元 + 集成测试） | 签发失败（非法 SNI 等）返回 TlsError，回退为拒绝握手 |
| Store / Session | 内存环形缓冲 + SQLite 索引 + Blob 外置；按 session 隔离 | Transaction 写入 / 查询 | 查询结果 / 持久化句柄 | 不依赖 API | 是 | 磁盘写失败降级为仅内存 + 后台重试；满容量按淘汰策略处理 |
| Rules / 拦截引擎 | 转发前后挂载 middleware：修改、Mock、重定向、限速、断点 | Transaction + 规则配置 | 修改后的 Transaction 或短路响应 | 依赖 Transaction 类型，不依赖 Listener/Store | 是 | 规则执行错误记录日志并放行原请求（fail-open，可配置 fail-closed） |
| API / MCP Server | 暴露本地 REST/SSE 与 MCP tools；敏感字段脱敏 | 查询请求 | JSON / MCP response | 只依赖 Runtime 提供的查询接口 | 是（与 Store 解耦测试） | MCP handler 对敏感错误信息（如证书私钥路径）脱敏后返回 |
| CaptureSource trait | 抽象捕获源；首版仅 ProxySource | 配置 | 原始事件流 | 被 Listener 消费 | 是 | 启动失败返回可读的 CaptureError（含非管理员检测） |
| Runtime（CoreState） | 生命周期管理、会话注册、事件总线、MCP 工具装配 | 各层调用 | 状态快照 / 订阅流 | 依赖 Engine，被 Adapters 依赖 | 是 | 领域错误统一封装，Adapters 层转换为用户可见消息 |

**依赖方向**：`Adapters → API → Runtime → Engine → CaptureSource`。硬性规则：Engine 不得依赖 Adapters；Store 不得依赖 API；MCP 工具实现不得直接访问 Proxy Listener。

### 5.3 错误处理策略

- Engine 层用 thiserror 定义领域错误；Adapters 层转换为用户可见消息。
- MCP handler 对敏感错误信息（证书私钥路径、主机凭据等）做脱敏后再返回。
- 日志脱敏独立于 MCP 脱敏开关：日志默认不记录 Authorization/Cookie 值。

---

## 6. 关键工程问题结论（Q&A）

> 本节对规划要求中"必须明确回答"的问题给出结论，不允许含糊。

### Q1 无代理捕获的边界

**结论：是，首版仅显式代理 + MITM。** CaptureSource trait 签名草案：

```rust
pub trait CaptureSource: Send + Sync + 'static {
    type Event;
    fn capabilities(&self) -> Capabilities;
    async fn start(&mut self, config: &CaptureConfig) -> Result<(), CaptureError>;
    async fn stop(&mut self) -> Result<(), CaptureError>;
    fn events(&mut self) -> impl Stream<Item = Self::Event>;
    fn status(&self) -> CaptureStatus;
}

#[derive(Default)]
pub struct Capabilities {
    pub process_attribution: bool, // 事件是否携带进程归属（PID）
    pub ipv6: bool,
    pub transparent: bool,         // 是否无需客户端配置代理
    pub quic: bool,                // 预留
}
```

未来 Windows 后端候选机制对比：

| 机制 | 工程成本 | 平台限制 | 进程归属 |
|---|---|---|---|
| WFP callout | 高：内核驱动开发、EV 代码签名、callout 学习曲线；可用 `FwpmNetEventSubscribe` 获取进程归属 | 仅 Windows，管理员权限 | 精确 |
| Wintun/TUN + 透明重定向 | 中：Wintun 驱动现成且有签名，但需自行实现路由/重定向与连接追踪；管理员安装驱动 | Windows（Wintun）/ Linux/macOS（TUN 已有 Rust 实现） | 差，需旁路关联 |

**结论**：已有 Rust TUN 实现支持 Windows Wintun 与 Linux/macOS TUN，但驱动安装需要管理员权限，不能作为首版默认路径。P2 评估时优先考虑 WFP callout（进程归属是原版核心价值），但两者均不进首版。

### Q2 HTTP/2 / gRPC 与统一事务模型

**h2 stream 生命周期与 TCP 连接生命周期解耦**：Transaction 在协议事件完成后立即提交到 Store，不等待连接关闭；`connection_id` 仅作为关联元数据。连接被杀死时，未完成事务标记为 aborted（UI 显示 cancelled），已完成事务不受影响。

**stream_meta 设计**（同时支持 UI 按流分组与 MCP 平铺查询）：

```rust
struct StreamMeta {
    connection_id: ConnectionId,      // 关联元数据，非生命周期依赖
    stream_id: u32,                   // h2 stream id；WS/SSE 用递增序号
    frame_index: u64,                 // 流内帧/事件序号
    direction: Direction,             // Request | Response
    parent_transaction_id: Option<TransactionId>, // WS 帧 → 升级请求；gRPC message → 调用
    grpc_status: Option<i32>,         // 仅 gRPC：trailer grpc-status
}
```

- UI：按 `connection_id` 分组，`stream_id` 树形展开，`frame_index` 排序。
- MCP：`list_transactions` 平铺返回每条 Transaction 及其 stream_meta，支持按 connection_id 过滤；`get_transaction` 按 transaction_id 精确定位。
- **gRPC trailer 映射**：trailer HEADERS（END_STREAM）帧 → `Transaction.response.trailers: Option<HeaderMap>`；`grpc-status` → `stream_meta.grpc_status`；`grpc-message` 保留在 trailers 中。

**WebSocket 建模**：升级请求本身是一条 Transaction（`protocol=Http11`，标注 upgrade 到 WebSocket）；后续每帧是一条 `protocol=WebSocket` 的 Transaction，`parent_transaction_id` 指向升级请求。

### Q3 大 Body 与长连接

**Body > 100 MB**：
- Store 的 Blob API 提供 Range 分块读取；详情查看器按页加载（默认 1 MB/页），前端分页组件渲染。
- JSON 解析**不使用** `serde_json::from_slice` 全量加载：用 `serde_json::Deserializer` 流式逐 value 构建树，超过阈值（默认 32 MB）降级为 Hex/文本分页视图 + 树懒加载。
- 图片预览使用 Range 分块解码或限制预览尺寸。

**长连接（SSE/WS 持续数小时）**，具体阈值与淘汰策略：
- 内存环形缓冲默认容量：10,000 条事务 / 256 MB 热数据（可配置）。
- 单流 SSE/WS 帧上限：默认 1,000 帧/流（可配置）。
- 淘汰策略：全局 FIFO + 长连接流内按最后活动时间 LRU 淘汰旧帧。
- 被淘汰事务的**元数据**保留在 SQLite（session 仍可统计、可搜索），大 Body blob 按配置保留或删除；session 级聚合元数据（host 计数、字节总量、连接摘要）永不淘汰。

### Q4 根 CA 私钥存储

**结论**：首版仅用文件系统权限（Unix 0600、Windows ACL 限当前用户 + 文件置于用户目录），**不做 OS keychain**。这是明确的风险接受决策：文件权限提供基本隔离，但无法抵御同用户权限的恶意进程。风险写入文档与 release notes，并建议用户使用专用 CA。

- OS keychain（macOS Keychain / Windows DPAPI / Linux Secret Service）：列为阶段 5 增强项（feature-gate 的 keyring 抽象），P2 正式化。
- 硬性要求：私钥绝不写入日志、MCP 响应或错误消息；提供 CA revoke + regenerate 流程。

### Q5 MCP 脱敏策略

**默认拒绝返回的 Header**：`Cookie`、`Set-Cookie`、`Authorization`、`Proxy-Authorization`、`X-Api-Key`、`WWW-Authenticate`。

**默认拒绝返回的 Body 字段名模式**（JSON/表单键名匹配）：`access_token`、`refresh_token`、`id_token`、`token`、`password`、`passwd`、`secret`、`api_key`、`apikey`、`client_secret`、`private_key`、`session_id`、`authorization`。

**脱敏位置**：主防线在 **MCP tool handler 内部**（transport 无关的一致行为，任何 transport 下都脱敏）；Store 提供 `redact()` 视图辅助函数供 handler 复用，但 Store 查询层本身不默认脱敏（UI 需要真实值）。

**用户显式关闭脱敏时**：(a) 按用户意图返回原值；(b) 设置页需二次确认 + 醒目警告（"session 持有真实 cookies、tokens 和 authorization headers"）；(c) **日志脱敏独立于该开关**，日志永不记录敏感值；(d) 聚合类工具（`get_capture_status` / `get_session_stats`）永不返回敏感值。

### Q6 首版明确不做但架构预留的功能

| 功能 | 理由 | 预留扩展点 |
|---|---|---|
| 无代理系统级捕获 | 依赖 Windows 内核驱动（购自 netfilters.com），跨平台无等价物；Linux/macOS 需 eBPF 或 Network Extension，工程量大且权限模型复杂 | CaptureSource trait；未来 Windows 后端可选 |
| HTTP/3 / QUIC | 原版核心覆盖 HTTP/1.1 + HTTP/2；h3 显著扩展协议栈与 Transaction 模型复杂度 | Protocol 枚举可扩展 |
| 证书 pinning 绕过 | 技术上不可靠且涉及安全边界 | per-host allowlist/blocklist |
| 脚本引擎完整沙箱 | 首版规则引擎用声明式配置 + 有限表达式；完整脚本运行时（Lua/WASM）需额外安全设计 | 规则引擎的 RuleAction trait 可扩展 |
| IDE 深度集成 | 原版"Debug without leaving the IDE"是 MCP + IDE 插件的组合效果；首版只保证 MCP，不保证 IDE 插件 | MCP Server 是集成入口 |

---

## 7. 分阶段实施计划（阶段 0–5）

**总览**：串行工期约 18–24 周（4.5–6 个月）。阶段 2–5 的 UI 与引擎部分通过 API 层解耦，可部分并行。

| 阶段 | 内容 | 工期 | 硬性出口 |
|---|---|---|---|
| 0 | 逆向侦察 | 1–2 周 | 《逆向侦察报告》通过评审 |
| 1 | MITM 代理核心跑通 | 3–4 周 | HTTPS 明文捕获到 CLI 结构化输出 |
| 2 | 统一事务模型 + 持久化 + 基础 UI 表格 | 4–5 周 | 10k 事务流畅表格 + 会话重开 |
| 3 | 详情查看器 + 搜索/过滤 + HAR 导出 | 3–4 周 | 搜索 500ms 首屏 + HAR 可回导 |
| 4 | 修改/重放/Mock/规则引擎 + SSE/gRPC | 4–5 周 | 重发事务入 store + 规则生效 + gRPC unary 展示 |
| 5 | MCP Server + 跨平台打包 + 安全审计 | 3–4 周 | conformance 通过 + 三平台安装包 + 安全默认值验证 |

### 阶段 0：逆向侦察（1–2 周）

- **产出**：《逆向侦察报告》，包含 §3.2 的锚点函数清单、§3.3 的候选结构体清单（含字段偏移与置信度）、§3.4 的 IOCTL/通信协议假设、§3.5 映射表初版。
- **DoD**：所有映射表行都有状态标注（已验证/待动态确认/仅基于公开信息推断）；至少完成驱动层和 SDK 层的导入表与字符串锚点分析。**没有这份报告，不进入阶段 1。**
- **净室约束**：逆向分析人员与 Rust 实现人员必须是不同的上下文/会话；实现侧只能接收规格断言，不能接触 IDA 数据库或伪代码原文。
- **已知限制**：netfilters.com 驱动的公开资料有限，驱动层部分结论可能停留在"待动态确认"。

### 阶段 1：MITM 代理核心跑通（3–4 周）

- **DoD**：`cargo run -- --proxy-port 8080` 启动后，配置浏览器代理到 `127.0.0.1:8080`，能捕获 `https://example.com` 的请求/响应 Header/Body 并结构化输出；根 CA 可通过 CLI 子命令生成并导出 PEM，文档包含各平台信任步骤。
- **验收测试**：`curl -x http://127.0.0.1:8080 https://httpbin.org/get` 与浏览器访问 HTTPS 站点；证书生成-签发-握手集成测试；非管理员/无 CA 时的可读错误指引。
- **性能基准**：单连接吞吐 ≥ 50 Mbps；MITM 握手延迟 P95 ≤ 200 ms（目标值，阶段内实测校准）。
- **已知限制**：rcgen 证书在部分企业客户端上可能不被信任（文档明确边界）；仅 HTTP/1.1 + 明文 h2 隧道透传，h2 解析在阶段 2。

### 阶段 2：统一事务模型 + 持久化 + 基础 UI 表格（4–5 周）

- **DoD**：表格可展示至少 10,000 条事务不卡顿；关闭并重新打开应用后能加载历史 session；h2 stream 和 WS frame 在表格中以独立行或可展开子项展示；SQLite 索引 + Blob 外置（阈值 1 MB）落地。
- **验收测试**：10k 事务虚拟滚动帧率 ≥ 50 fps；session 重载后事务数量/内容一致性校验；h2/WS 协议 fixture 驱动的 Normalizer 单元测试。
- **性能基准**：事务写入吞吐 ≥ 5,000 条/秒（不含 Blob 外置）；内存占用随事务数量线性增长但 Blob 外置后 RSS 增长显著降低。
- **已知限制**：Tauri WebView 与后端间的大 Body 传输需分页/流式，表格渲染不传输全量 Body（此限制是设计而非缺陷）。

### 阶段 3：详情查看器 + 搜索/过滤 + HAR 导出（3–4 周）

- **DoD**：任意事务可打开详情面板；JSON Body 可展开树；图片可预览；Hex 查看器支持大 Body 分页加载；搜索在 10k 事务 session 中 500 ms 内返回首屏结果；HAR 导出文件可被 Chrome DevTools 或兼容工具重新导入。
- **验收测试**：HAR schema 校验（round-trip 回导）；搜索召回率/延迟基准；快速过滤与过滤规则生效验证。
- **性能基准**：搜索首屏延迟 ≤ 500 ms（10k 事务）；详情面板打开延迟 ≤ 200 ms（1 MB 以下 Body）。
- **已知限制**：大 Body（> 100 MB）JSON 采用流式/分块策略，不保证任意大小 JSON 的完整树渲染。

### 阶段 4：修改/重放/Mock/规则引擎 + SSE/gRPC 捕获（4–5 周）

- **DoD**：捕获一条请求后可编辑 Header/Body 并重发，重发结果作为新事务进入 store；规则引擎能按 URL pattern 添加/删除 Header 并生效；SSE 事件按消息展示 offset 和文本；gRPC unary 调用能展示 method、stream ID 和 request/response payload。
- **验收测试**：规则引擎单元测试覆盖匹配优先级与短路逻辑；gRPC 使用公开 echo 服务做端到端捕获。
- **性能基准**：规则引擎匹配开销对单事务 < 1 ms（100 条规则内）。
- **已知限制**：gRPC 的 HTTP/2 trailer 和 compression 处理可能超出阶段 4 时间预算；如必要可降级为"gRPC 标记 P2，首版只保证 h2 通用流捕获"（降级决策点：阶段 4 第 2 周末）。

### 阶段 5：MCP Server + 跨平台打包 + 安全审计（3–4 周）

- **DoD**：Claude Code 或任意 MCP 客户端能通过 stdio 连接并成功调用 `get_capture_status`、`list_transactions`、`export_as_curl`；Cookie/Authorization 在 MCP response 中默认显示为 `[REDACTED]`；根 CA 私钥文件权限在 Windows/macOS/Linux 上均限制为当前用户可读。
- **验收测试**：MCP conformance 测试通过（rust-mcp-sdk 声称 server 110/110 @ 2026-07-28，作为 CI gate 本地复跑）；脱敏规则单元测试覆盖所有敏感 Header 与 body 字段名模式；打包产物在干净 VM 上可安装并启动。
- **性能基准**：`list_transactions` 100 条以内响应 ≤ 200 ms；`get_transaction` 含 1 MB Body ≤ 500 ms。
- **已知限制**：跨平台代码签名与公证（macOS notarization、Windows Authenticode）需提前申请证书并配置 CI；时间不足时首版提供未签名构建 + 文档说明，并在 release notes 中明确。

---

## 8. 跨平台与打包策略

| 平台 | 安装包 | CA 安装 | 说明 |
|---|---|---|---|
| Windows | MSI 或 NSIS | `certutil` 或 CryptoAPI，需管理员权限 | 驱动/无代理模式不在首版范围 |
| macOS | dmg + 公证（notarization） | `security add-trusted-cert` 安装到用户登录钥匙串，需文档说明 | 未来无代理需 Network Extension（系统扩展），首版不涉及 |
| Linux | AppImage 或 deb | 导出 PEM 由用户放入 `/usr/local/share/ca-certificates/` 并 `update-ca-certificates`，或提供 `--install-ca` 子命令 | — |
| CLI（三平台） | `cargo install` + release 附件双通道 | 同上 | CLI 不依赖 GUI 库，便于 CI/Docker |

- CI：用 `cross` 或 GitHub Actions matrix 做三平台构建；Tauri 打包使用官方 action；MCP conformance 测试作为阶段 5 的 gate。
- 代码签名：Authenticode / Apple notarization 需提前申请证书并配置 CI；未签名构建必须带文档说明。

---

## 9. 安全与隐私设计要点

1. **MCP 默认关闭**：开启后仅绑定 127.0.0.1；使用 stdio transport 时不监听任何网络端口。原版明确将 MCP Server 默认关闭，并提示"session 持有真实 cookies、tokens 和 authorization headers，这些数据不能通过网络可达"——Rust 实现对齐此默认值（已验证，公开文档）。
2. **脱敏清单**：`Cookie`、`Authorization`、`Proxy-Authorization`、`Set-Cookie` 以及 body 中的常见 token 字段（`access_token`、`refresh_token`、`password`、`secret`、`api_key` 等，完整模式清单见 §6-Q5）默认在 MCP 响应和日志中替换为 `[REDACTED]`。脱敏实现位于 MCP tool handler 内部（transport 无关）。
3. **根 CA 私钥**：文件权限限制 + 文档建议用户使用专用 CA；不得将私钥写入日志或 MCP 响应。OS keychain 为阶段 5 增强/P2 项（见 §6-Q4）。
4. **证书 pinning**：文档明确 MITM 不保证绕过 pinning；提供 per-host SSL allowlist/blocklist，允许用户跳过自己不完全控制的主机的 MITM。
5. **逆向相关**：规划中不包含任何授权绕过、keygen 或破解逻辑；逆向产出仅以规格断言形式进入工程文档。
6. **日志脱敏**：独立于 MCP 脱敏开关，日志永不记录敏感 Header/Body 值。

---

## 10. 首版明确不做的功能及理由

| 排除项 | 理由 | 预留扩展点 |
|---|---|---|
| 无代理系统级捕获 | 依赖 Windows 内核驱动（购自 netfilters.com），跨平台无等价物；Linux/macOS 需 eBPF 或 Network Extension，工程量大且权限模型复杂 | CaptureSource trait；未来 Windows 后端可选 |
| HTTP/3 / QUIC | 原版核心覆盖 HTTP/1.1 + HTTP/2；h3 会显著扩展协议栈和 Transaction 模型复杂度 | Protocol 枚举可扩展 |
| 证书 pinning 绕过 | 技术上不可靠且涉及安全边界 | per-host allowlist/blocklist |
| 脚本引擎完整沙箱 | 首版规则引擎用声明式配置 + 有限表达式；完整脚本运行时（Lua/WASM）需要额外安全设计 | 规则引擎的 RuleAction trait 可扩展 |
| IDE 深度集成 | 原版"Debug without leaving the IDE"是 MCP + IDE 插件的结果；首版只保证 MCP 协议兼容，不开发具体 IDE 插件 | MCP Server 是集成入口 |
| 移动端 / Android | 非桌面工具的核心场景 | 无 |

---

## 11. 开源协作建议

### 11.1 Workspace crate 结构（参考 RelayCore 公开 crate 边界）

```text
flowlens/                       # Cargo workspace
├── crates/
│   ├── capture-source/         # CaptureSource trait + ProxySource 实现
│   ├── engine/                 # Proxy Listener + Normalizer
│   ├── ca/                     # 根 CA + 叶证书签发 + LRU 缓存
│   ├── runtime/                # CoreState / 生命周期 / 规则 / 事件
│   ├── rules/                  # 规则引擎（RuleAction trait）
│   ├── storage/                # SQLite 索引 + Blob 外置
│   ├── api/                    # axum REST + SSE adapter
│   ├── mcp/                    # MCP adapter（8 tools + 脱敏）
│   ├── cli/                    # clap CLI（独立二进制，无 GUI 依赖）
│   ├── tui/                    # 可选 TUI
│   ├── tauri/                  # Tauri 桌面集成
│   └── script/                 # 可选（未来脚本引擎，首版不启用）
```

Engine 和 CaptureSource 作为独立 crate，便于单元测试和未来替换。

### 11.2 测试策略

- **Normalizer**：协议 fixture 驱动——预置 HTTP/1.1、h2、WS、SSE、gRPC 字节流样本，断言归一化后的 Transaction 字段。
- **集成测试**：mock upstream + 真实代理 listener；CA 生成-签发-握手集成测试。
- **MCP conformance**：作为 CI gate（阶段 5）。
- **性能基准**：criterion 或自定义 bench，跟踪事务写入吞吐和 MITM 握手延迟。

### 11.3 License

MIT 或 Apache-2.0（双许可证），与 Rama（MIT/Apache-2.0）、hudsucker、relay-core 等参考项目的许可证兼容。

### 11.4 净室流程

- 逆向分析人员与实现人员隔离；实现侧只接收"规格断言"，不接触 IDA 数据库或伪代码。
- CONTRIBUTING 中明确禁止提交反编译代码的直接翻译。
- 逆向产出统一走 `docs/reverse-engineering/` 目录的规格断言文档，实现侧只读该目录。

---

## 12. 需要进一步调研的问题清单

以下问题信息不足，先调研再决策，不做猜测：

| # | 问题 | 调研方式 | 决策时点 |
|---|---|---|---|
| Q1 | Rama（当前 crates.io 0.2.0-alpha.0）的 API 稳定性、gRPC 捕获侧 API 成熟度、与 hyper 的互操作性是否满足 ADR-002 的切换条件 | 阶段 0/1 并行 PoC（1–2 周）：最小 h2-over-CONNECT MITM 探针双路线对比 | 阶段 1 末冻结 ADR-002 |
| Q2 | rust-mcp-sdk 2.x 与 axum 的版本矩阵、`create_axum_server()` 与现有本地 API 路由的挂载方式 | 阶段 5 前集成 spike + conformance 本地复跑 | 阶段 5 开始前 |
| Q3 | hudsucker（0.x，49 个不稳定发布）的 http2 feature 成熟度 vs 自研 MITM 封装的可观测性成本 | 阶段 1 前 1 周 spike | 阶段 1 开始前 |
| Q4 | 原版会话文件的真实扩展名与结构（索引 + Body 外置方式）→ 事务外置文件命名族已验证（见阶段 0 报告 F6），仅剩"会话索引格式"待 UI 批次确认 | 阶段 0 已部分完成；UI 批次补全 | 阶段 2 存储 schema 设计前 |
| Q5 | ~~驱动与用户态的实际通信协议~~ → 已降级：nfapi 集成点已证实（F2），仅需阶段 0 在 Svc 中定位 nfapi 调用入口与回调注册点 | 阶段 0 逆向（nfapi 符号交叉引用） | 仅影响 P2 预留设计，不阻塞首版 |
| Q6 | rcgen 叶证书在企业 TLS 检查环境与部分严格客户端下的兼容性样本 | 阶段 1 集成测试扩展 | 阶段 1 末 |
| Q7 | WFP callout vs Wintun/TUN 的精确工程成本评估（含签名成本、进程归属实现复杂度） | P2 预留文档（独立调研任务） | P2 立项时 |
| Q8 | 法务确认：EULA 禁止条款与 DMCA §1201 互操作性例外在目标司法辖区的适用性 | 法务评审 | 阶段 0 启动前（硬性前置） |
| Q9 | §7 各性能基准（50 Mbps、200 ms P95、5,000 条/秒、50 fps、500 ms 搜索）的实测校准 | 各阶段内基准测试 | 各阶段 DoD 验收时 |
| Q10 | Tauri 2 + axum 本地 API + WebView 大数据量通道（分页/流式）的模式验证 | 阶段 2 前技术 spike | 阶段 2 开始前 |
| Q11 | 原版 gRPC 对 HTTP/1.1 传输的支持细节（可能对应 gRPC-Web 回退路径，无公开标准） | 阶段 0 动态确认 | 阶段 4 前；首版仅承诺 h2 framed 解析，不受影响 |

---

## 附：本文档引用的外部事实核验记录（2026-12-12）

| 断言 | 核验结果 | 状态 |
|---|---|---|
| Rama 为模块化代理框架，支持 HTTP/1.1、h2、TLS 拦截、HAR 导出，MIT/Apache-2.0 | crates.io 当前 0.2.0-alpha.0；官网/仓库证实（含 http_connect_proxy、transparent interception、har_replay 示例） | 已验证（检索）；版本号以实际发布为准 |
| rust-mcp-sdk 支持 MCP 2026-07-28 stateless 协议，通过官方 conformance，提供 rust-mcp-axum | docs.rs 2.1.0 与项目文档证实；conformance 数字（server 110/110）来自项目公开文档 | 已验证（检索） |
| hudsucker 提供 HttpHandler trait、RcgenAuthority、http2 feature | docs.rs 0.11.1 证实 | 已验证（检索） |
| Tucano Proxy 使用 hudsucker + rcgen + SQLite 栈，CLI/TUI/Web/Tauri 共享核心，.tucano SQLite 会话 | 项目官网 stack 页证实 | 已验证（检索） |
| HttpDebuggerSdk.sys 购自 netfilters.com | 本机安装目录 `drv2\x64\netfilter2.sys`（108 KB，未签名）+ Svc 内 nfapi RTTI 符号证实；Windows 服务名 `HTTPDebuggerPro` | 已验证（本机证据） |
| 原版 MCP Server 默认关闭、本地访问 | 本机 `HTTPDebuggerMcp.exe` 字符串（`McpServerEnabled`、`\\.\pipe\HttpDebuggerMcp`、同账户/单客户端错误文案）+ 公开文档 | 已验证（本机证据 + 公开文档） |
| 原版证书技术栈（OpenSSL + NSS 3.35） | 本机安装目录 NSS 套件（12 文件）+ Svc 内嵌 OpenSSL 字符串 | 已验证（本机证据） |
| 法务确认 | 2026-12-12 用户确认：EULA/DMCA §1201 边界无问题；实现语言不同（Rust vs C++）；逆向仅限本机实现分析 | 已确认（记录在案） |

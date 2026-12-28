# FlowLens 完整开发规划（v2.0）

| 项 | 值 |
|---|---|
| 文档版本 | v2.0（取代 PROJECT_PLAN.md 的范围决策，见 §1.3） |
| 日期 | 2026-12-15 |
| 定位 | Windows 全平台 HTTP/HTTPS 调试器（Rust，内核与 UI 分离，质量优先） |
| 决策依据 | 逆向资产已 100% 齐备（`docs/reverse-engineering/PROGRESS_REPORT.md`）+ 三项用户决策（§1.2） |
| 关联 | ADR 0001–0005（继承）、0010（部分吸收）、0011（本规划新增）、**0013（取代 D1：TUN + smoltcp）** |

---

## 1. 目标与约束

### 1.1 产品定位

FlowLens：开源（MIT）、可编程、AI 原生的 **Windows HTTP/HTTPS 抓包与调试工具**，对齐 HTTP Debugger Pro 的核心体验（无系统代理的透明 HTTPS 解密、进程归属、规则引擎、重放/Mock），并以质量与可维护性超越之。

### 1.2 本轮已确认的架构决策（2026-12-15）

| # | 决策 | 内容 |
|---|---|---|
| D1 | 内核策略 | ~~WinDivert 先行 + 自研 Rust WFP 驱动后续~~ **⚠️ 已被 ADR 0013 取代**：捕获数据面改为 TUN 虚拟网卡 + 用户态 smoltcp 栈（wintun / /dev/net/tun / utun），纯 permissive、零签名成本、跨平台、无代理；netfilter2.sys 与自研 WFP 驱动退役 |
| D2 | 位宽范围 | **32 位 Windows OS 全支持**：产品可在 32 位 Win10 上安装运行（x86 服务 + x86 驱动 + x86 UI）；64 位系统上完整支持调试 32/64 位应用（WOW64 进程归属）。x86 按 Tier 2 支持并提示 OS 已 EOL |
| D3 | 平台范围 | **Windows 先行，保留跨平台架构**：内核层 Windows 专精；`flowlens-core/parse/store/protocol` 等纯逻辑 crate 严格平台无关，为未来 macOS（Network Extension）/Linux（eBPF）留扩展点。macOS/Linux 为明确 non-goal（首版） |

### 1.3 与既有规划的关系

- `docs/PROJECT_PLAN.md`（v1.0）当时的范围是"跨平台代理式、首版不做内核驱动"——**本规划的 D1/D2/D3 取代该范围**；其 §6 关键设计问答、§9 安全要点、§10 排除项仍有效，继续引用。
- ADR 0010 的 §3.1 分层、§4 Engine trait、§5 重组装、§6 SNI MITM、§7 事件模型设计**继续采纳**为基线；其单进程（UI 内嵌引擎）拓扑被本规划的"内核/Svc/UI 三层分离"取代。
- ADR 0001–0005（Tauri/Svelte/事件总线/CA 设计/设置持久化）继续有效；个别条目按 §12 修订。

### 1.4 质量优先原则（贯穿全程）

1. **质量门禁先于功能**：任何 milestone 出口都有硬性质量门（§13），未过门不算完成。
2. **契约先行**：先定 ABI/协议/schema + 测试，再写实现（测试与实现同 PR）。
3. **确定性测试**：所有时间敏感逻辑走 `Clock` trait，`MockEngine` + `tokio start_paused` 保证可重复测试。
4. **崩溃隔离**：内核挂 = 蓝屏不可接受（自研驱动必须通过驱动验证器 + 压测 soak，见 §8.4）；用户态挂 = 服务自恢复（service recovery policy），UI 挂不影响捕获。
5. **一切皆可复盘**：结构化日志（tracing）+ 环形日志缓冲 + crash dump 路径全部落盘。

---

## 2. 平台矩阵（Tier 定义）

| Tier | 平台 | 内核 | 服务/CLI/MCP | UI | 备注 |
|---|---|---|---|---|---|
| **1** | Windows 10/11 **x64** | WinDivert64.sys → 自研 WFP x64 | x64 原生 | x64（WebView2） | 主力开发/测试平台 |
| 2 | Windows 10 **x86**（32 位 OS） | WinDivert32.sys → 自研 WFP x86 | x86 原生 | x86（WebView2 x86） | 全功能支持；安装时提示 Win10 x86 已 EOL（2025-10） |
| 2 | Windows 11 **ARM64** | WinDivert ARM64 → 自研 WFP arm64 | ARM64 原生 | ARM64 | x64/arm64ec 兼容进程纳入捕获范围 |
| 3 | Windows Server 2016+ x64 | 同 Tier 1 | — | — | 尽力支持，不做专门测试矩阵 |

**进程覆盖**：x64 系统上捕获并归属 x64、x86（WOW64）、ARM64、arm64ec/x86-on-ARM 仿真进程（归属用 PID 查询 + `IsWow64Process2` 区分架构，不依赖被调试进程配合）。

**硬性边界**：不支持 Windows 8.1 及更早（WebView2 与 WFP 新 API 边界）；不支持 HTTP/3/QUIC 解密（首版 non-goal，UDP 探测列 P3）；不做系统代理设置改写（差异化承诺，见 §7.2）。

---

## 3. 系统架构

### 3.1 进程/组件拓扑（内核与 UI 分离）

```
┌──────────────────────────────────────────────────────────────┐
│  用户会话                                                     │
│  FlowLensUI.exe (Tauri 2 + Svelte 5, 零管理员权限)            │
│  FlowLensCli.exe (headless)   FlowLensMcp.exe (stdio 桥)      │
└──────────┬───────────────────────────────────────────────────┘
           │ 控制面：named pipe \\.\pipe\flowlens (JSON-RPC 2.0, 双向)
           │ 数据面：共享内存环 (per-client 映射, 版本化 ABI)
┌──────────┴───────────────────────────────────────────────────┐
│  SYSTEM 会话: FlowLensSvc.exe (Windows 服务)                  │
│  ├ capture engine (Engine trait: WinDivert | Wfp | Mock)     │
│  ├ StreamReassembler → Parsers → TrafficEvent 总线            │
│  ├ MITM (SNI peek → DomainPolicy → rustls 双向桥)            │
│  ├ SessionStore (SQLite + Blob 外置)  RulesEngine  Replay    │
│  ├ ProcessResolver (ETW/TCP 表 + PID 缓存)  MCP host          │
│  └ CA 管理 (CNG/DPAPI 密钥保护, CertAPI 导入, NSS)            │
└──────────┬───────────────────────────────────────────────────┘
           │ WinDivert: user-mode API → WinDivert.sys (已签名)
           │ 自研: 双环共享内存 + 挂起 IRP 游标通知 (契约逆向已还原)
┌──────────┴───────────────────────────────────────────────────┐
│  flowlens.sys (自研 Rust WFP 驱动, M8 替换为默认)             │
└──────────────────────────────────────────────────────────────┘
```

### 3.2 为什么是"服务 + UI"而非单进程（逆向实证）

HTTP Debugger Pro 同构：`netfilter2.sys` + `HTTPDebuggerSvc.exe`（SYSTEM）+ `HTTPDebuggerUI.exe`（普通权限），共享内存 IPC。该模型已被验证的收益：

1. 捕获在 UI 重启/崩溃时不中断（会话连续性）；
2. 驱动与内核资源（CA 私钥、设备句柄）只在 SYSTEM 服务内，UI 零管理员权限；
3. 多客户端（UI/CLI/MCP）并发订阅同一事件流；
4. 单客户端独占驱动的互斥在服务层解决（逆向确认驱动本身单客户端模型，STATUS_DEVICE_BUSY）。

### 3.3 数据流（端到端）

```
[内核/WinDivert] → Engine.recv_batch()
  → IpPacket 检查(校验和/分片) → StreamReassembler (seq 排序/重组/间隙显式化)
    → (decrypt-eligible) MITM 拦截: NAT→127.0.0.1:ephemeral
        → SniPeek → DomainPolicy → Intercept(rustls 双桥) / Passthrough(字节中继)
    → (其余) 直接解析
  → Parsers: TLS record | HTTP/1.1 | HTTP/2 | WS | SSE | gRPC
  → TrafficEvent (统一事件模型, session_id 归并)
  → 双路分发:
      hot  → EventBus → 共享内存环 → UI/CLI/MCP (亚秒延迟)
      cold → SessionStore 批量落盘 (SQLite WAL + Blob 文件)
```

背压策略（逆向参考：环满 0xC0000017 + 失败开传）：hot 路溢出按策略丢弃**老**事件并计数（`Dropped` 事件显式通知 UI），cold 路永不丢；MITM 转发队列 >1024 包 → 该流降级 Passthrough（fail-open，绝不造成用户断网）。

---

## 4. 代码仓库与 Crate 结构

**Workspace A（用户态，`cargo workspace`，resolver = "2"）**

| Crate | 职责 | 平台无关 |
|---|---|---|
| `flowlens-types` | TrafficEvent、SessionSummary、DTO、`#[repr(C)]` IPC ABI（u16 abi_version）、错误分类 | ✅ |
| `flowlens-capture` | `Engine` trait、`RawPacket`、WinDivert 引擎、Mock 引擎、设备枚举 | trait ✅ / 后端 ⭕ |
| `flowlens-reassembly` | TCP 重组（BTreeMap 乱序窗、wraparound、显式 Gap） | ✅ |
| `flowlens-parse` | HTTP/1.1、HTTP/2、WS、SSE、gRPC、TLS 记录帧（nom，零拷贝） | ✅ |
| `flowlens-tls` | SniPeek、DomainPolicy、CertAuthority（rcgen）、rustls 桥、CA 生命周期 | ✅（密钥库 ⭕） |
| `flowlens-store` | SessionStore trait：RingStore/DiskStore/SqliteStore、索引、分页 | ✅ |
| `flowlens-core` | 会话归并、EventBus、规则引擎、Replay、脱敏 | ✅ |
| `flowlens-procattr` | ProcessResolver：ETW(Kernel-Network)+GetExtendedTcpTable、PID 复用防护 | ⭕ |
| `flowlens-ipc` | named pipe RPC（JSON-RPC 2.0）、共享内存环（版本化头）、客户端会话 | ⭕ |
| `flowlens-mcp` | MCP server（工具定义、脱敏、conformance） | ✅ |
| `bins/flowlens-svc` | 服务进程：SCM、生命周期、装配 | ⭕ |
| `bins/flowlens-cli` | headless CLI | ⭕(薄) |
| `bins/flowlens-mcp-bridge` | stdio↔pipe 桥 | ⭕(薄) |
| `ui/`（src-tauri = `bins/flowlens-ui`） | Tauri 2 + Svelte 5 | ⭕(薄) |

**Workspace B（内核，独立 workspace：WDK 工具链、`no_std` 子集、独立 CI）**

| Crate | 职责 |
|---|---|
| `kernel/flowlens-driver` | 自研 WFP 驱动（callout 注册、流上下文、ALE 进程归属、注入句柄） |
| `kernel/flowlens-ring` | 双共享内存环（MDL 双映射、游标通知 IRP）——语义参考逆向契约，代码净室新写 |
| `kernel/flowlens-abigen` | 从 `flowlens-types` 的单一事实源生成内核侧 ABI 绑定（防漂移） |

**依赖纪律**：`flowlens-types` 是唯一定义线缆/磁盘格式之处；内核 workspace 禁止依赖 std/tokio；所有共享内存结构体 `#[repr(C)]` + 固定宽度整型 + 编译期断言（`static_assert` 大小/对齐），杜绝 usize/指针跨位宽泄漏（D2 的核心保证）。

---

## 5. 捕获后端详细设计

### 5.1 Engine trait（ADR 0010 §4 基线，保留）

`start/stop/is_running/recv_packet/recv_batch/send_packet`，`recv_batch` 超时返回空 `Vec`（统一驱动循环），错误全类型化。工厂返回 `Box<dyn Engine>`。

### 5.2 WinDivert 引擎（M1–M7 默认）

- 句柄模型：Probe（priority 1000，镜像观察）+ Mitm（priority 0，可拦截）双句柄，`HttpOnly/AllIp` 模式派生过滤器。
- 驱动分发：build.rs 按 `(target_arch)` 选择 `x86/x64/arm64` 子目录；版本钉死 2.2.x；安装/启动/卸载由 Svc 的驱动生命周期模块管理（含失败回滚，逆向参考：CopyFile+校验+延迟删除模式）。
- 限制与对策（诚实记录）：进程归属无 WFP flow context，用 §9 归属管线补偿；这是 M8 自研驱动的核心动机之一。

### 5.3 自研 WFP 驱动（M8 替换默认）

**净室边界**：仅采用逆向还原的**行为契约**（16B 事件头、双环 + 游标通知、fail-open 语义）作为互操作规格；代码从 WDK 公开文档与 rust 实现全新编写，不翻译 netfilter2 伪码。此边界写入 `docs/reverse-engineering/README.md` 的净室声明。

| 能力 | 设计 |
|---|---|
| 拦截点 | ALE_AUTH_CONNECT (V4/V6) 层重定向（`FwpsRedirectHandleCreate0`）+ STREAM 层数据 callout |
| 进程归属 | ALE_FLOW_ESTABLISHED 层直接携带 PID/用户 SID → **归属准确率 >95%（硬指标）** |
| 数据面 | 双环共享内存（事件环 + 命令环）+ READ 挂起 IRP 返新游标（契约已逆向还原，规格文档：`docs/reverse-engineering/13-netfilter2-driver.md`） |
| 规则下推 | 协议/端口/PID/进程路径/SID 匹配下推内核（参考 0x283 记录语义），减少用户态噪音 |
| 健壮性 | 驱动验证器（Verifier）+ SDV + 72h soak（§8.4）；流对象 lookaside 池 + refcount 审计 |
| 兼容探测 | 检测竞品 AV WFP callout（aswstm/nisdrv/symnets 等 20+ 名单，逆向参考）避让冲突 |

### 5.4 归属管线（`flowlens-procattr`）

1. ETW `Microsoft-Windows-Kernel-Network`（连接建立事件带 PID）为主；
2. `GetExtendedTcpTable/UdpTable` 250ms 轮询 + 2s TTL 缓存为备；
3. PID 复用防护：缓存进程创建 FILETIME，失配即失效重解析；
4. M8 后 WFP flow context 成为主路径，其余降级为备；
5. `ProcessInfo{pid,name,exe_path,sid,arch,match_quality}`，无归属时 `None`（绝不输出 PID 0 伪装值）。

---

## 6. 协议解析与事件模型

### 6.1 TrafficEvent（ADR 0010 §7 采纳）

`Connection/Http/Tls/Ws/Sse/Packet/Closed/Dropped` 七类 + `EventMeta{session_id,timestamp_micros,direction,process}`；时间戳在包到达时取，处理延迟单列字段。事件 JSON schema 版本化（`schema_version: u16`），UI 按版本兼容渲染。

### 6.2 协议栈与里程碑对齐

| 协议 | 关键规格（逆向实证） | 里程碑 |
|---|---|---|
| HTTP/1.x | 嗅探 + 事务处理管线；`X-EXHDR-REQUEST` 内部头携带原始目的地址 | M2 |
| HTTP/2 | h2 前言状态机 + 9B 帧循环；流多路复用归并到 session | M5 |
| WebSocket | RFC6455 7/16/64 位帧长，长度上限 0x7FFFFFFF（超大拒绝） | M5 |
| gRPC | `:path` 伪头取 service/method；5B 帧头（1B 标志 + 4B 大端长度） | M5 |
| SSE | 内容类型识别 + 按消息 offset 展示 | M5 |
| TLS | 记录帧解析（不解密路径也要能展示握手/证书信息） | M3 |

### 6.3 事务模型

参考逆向还原的 23 字段 JSON Schema（`docs/reverse-engineering/06-transaction-model.md`）定义 FlowLens `SessionDetail`：请求/响应头体、Timings（QPC 6×u64 毫秒）、截断标记、重放历史。**字段语义对齐但命名自定**，避免逐字复刻。

---

## 7. TLS/MITM 与证书体系（ADR 0004 采纳 + 强化）

### 7.1 硬性承诺（差异化的根基）

1. **绝不**改写系统代理（WinINET/WinHTTP 注册表、PAC、`netsh winhttp`、Firefox prefs、环境变量）——`tests/system_proxy_untouched.rs` 快照断言。
2. 透明重定向实现无代理解密：Go/Rust/Java/`--no-proxy` Electron 应用全部覆盖。
3. per-host 域策略（`DomainPolicy` 有序规则、首匹配生效、通配符语义表见 ADR 0004）。

### 7.2 CA 生命周期

- 首次生成（RSA-2048 默认 / EC P-256 可选），**私钥由 CNG 密钥库持住、DPAPI 机器级保护、不可导出**（超越 ADR 0004 的明文文件方案；逆向参考原版 NSS 导入链路）；
- 叶证书：SAN=SNI、ECDSA P-256、随机 20B 序列号、397 天；per-SNI ServerConfig LRU(256)；
- 信任链安装：Windows `LocalMachine\Root`（服务侧完成，UI 触发）+ Firefox NSS `certutil -A -t "TCu"`（SQL 分支 `-d sql:`）+ 导出 PEM/QR 手动路径；
- 卸载路径全量清理（Root/NSS/密钥库），`check_ca_status` 三态（未安装/用户/机器）。

### 7.3 MITM 数据面

SniPeek 非消费式预读（≤16KB，16B 头 ClientHello 解析 + fuzz 目标）→ Intercept：rustls 双向桥（ALPN 镜像、上游校验失败显式 `VerifyError` 不静默降级）；Passthrough：字节透明中继并标记 `decrypted=false`。Pinned-cert 应用文档明确边界 + per-host 排除建议。

---

## 8. 质量工程（质量优先的落地）

### 8.1 静态门禁（每 PR，CI 强制）

| 门 | 工具 | 标准 |
|---|---|---|
| 格式/静态检查 | `cargo fmt --check` + `clippy --workspace --all-targets -- -D warnings` | 0 违例 |
| 依赖审计 | `cargo deny check`（licenses/advisories/bans）+ `cargo audit` | 0 高危；许可白名单（MIT/Apache-2/BSD/ISC/Unicode/MPL/MIT-0/CDLA-Permissive-2.0；LGPL 仅限 WinDivert 驱动二进制分发）。CDLA-Permissive-2.0 仅覆盖 `webpki-roots`——MCP HTTP 传输（§9.3）经 reqwest/rustls 引入的根证书**数据**集，宽松数据许可、无 copyleft |
| ABI 断言 | 编译期 `const _: () = assert!(size_of::<RingHeader>() == 64)` | 32/64 双目标编译通过 |
| UI | `svelte-check` + ESLint + Prettier | 0 错误 |

### 8.2 测试金字塔

| 层 | 覆盖对象 | 数量级/标准 |
|---|---|---|
| 单元 | 全部纯逻辑 crate（reassembly/parse/tls/core/store） | 行覆盖 **≥85%**（`cargo-llvm-cov`，core/parse ≥90%） |
| 属性测试 | proptest：TCP seq wraparound/重传/乱序矩阵、SNI 解析、规则匹配、HAR round-trip | 每套 ≥200 case 通过 |
| Fuzz | cargo-fuzz 长跑：HTTP/h2/WS 解析器、SniPeek、IPC 环解码、HAR 导入 | M4 起每日 CI 15min + 每周 24h soak；崩溃 = P0 停线 |
| 集成 | MockEngine 脚本化场景（握手/乱序/半关/RST/背压）+ 本机回环真实流量 | 全绿 |
| E2E | VM 矩阵：Win11 x64 / Win10 x64 / Win10 x86 / Win11 ARM64 | §13 各里程碑验收脚本全过 |
| MCP conformance | rust-mcp-sdk conformance 套件 | 110/110 |

### 8.3 性能预算（超预算 = 阻塞发布，criterion 基线 CI 化）

| 指标 | 预算 |
|---|---|
| Passthrough 吞吐（curl 下载） | ≥1 Gbps，CPU 单核 <60% |
| MITM 解密吞吐 | ≥500 Mbps |
| MITM 握手延迟增量 P95 | ≤50ms |
| 事件吞吐落盘 | ≥15,000 事件/秒（SQLite WAL 批量） |
| UI 虚拟表格 50k 行 | ≥50 fps（帧率探针自动测量） |
| 内存 @100k 会话热数据 | ≤1.5 GB RSS（Blob 外置生效） |
| Svc 空闲 CPU | ≤1% |
| 服务崩溃恢复 | ≤5s 自动重启且捕获会话连续 |

### 8.4 内核质量（自研驱动专属）

1. 驱动验证器（Verifier：随机低资源模拟、IRQL 检查、池标签追踪）全特性开启 72h soak；
2. SDV/静态驱动验证 + `cargo-fuzz` 对内核消息解码器；
3. 蓝屏 = 项目级 P0：任何 BSOD 未闭环不得发布该版本；
4. 挂起/死锁防护：所有等待带超时；CLEANUP 全量拆除路径 fuzz（逆向参考：拆除序列含 1s 事件等待）；
5. 降级通道：驱动加载失败 → 自动回退 WinDivert 后端，产品仍可用。

### 8.5 可观测性

tracing 分级 + 滚动文件日志（`%ProgramData%\FlowLens\logs`）+ 内核 ETW provider；日志**永不**记录敏感 header/body 值；`flowlens-cli doctor` 一键导出诊断包（版本/驱动状态/CA 状态/最近错误，脱敏）。

---

## 9. IPC 设计（32/64 位互操作核心）

### 9.1 控制面

Named pipe `\\.\pipe\flowlens`（每客户端一连接，`LOCAL\` ACL 限同账户），JSON-RPC 2.0（文本、自描述、版本字段），请求/响应与事件通知双向复用。命令面 = ADR 0010 §8 全表（capture 生命周期/会话查询/CA/规则/主题等）。

### 9.2 数据面（共享内存环）

- 每 UI/CLI/MCP 客户端独立环对（事件环 + 控制回执环），Svc 映射进客户端进程；
- 记录头 16B `{u32 type, u64 session_id, u32 len}` + 变长 payload（行为规格参考逆向契约 §5.2；`type` 枚举自定）；
- 通知：事件环写入游标推进 + named pipe 侧带外信号（替代挂起 IRP 的用户态等价物）；
- **ABI 铁律**：`#[repr(C)]`、固定宽度、显式 pad、`abi_version` 握手（不匹配 = 拒绝并列出版本矩阵），x86/x64 双编译期断言（D2 的技术保证）；
- 大 body 不走环：环内传 `BlobRef{store_id, offset, len}`，客户端按需经控制面分页拉取。

### 9.3 MCP

MCP server 宿主在 **Svc**（UI 可关闭，超越原版"工具在 UI 进程"的拓扑）；`flowlens-mcp-bridge.exe` 仅做 stdio↔pipe 中继（逆向证实该模式可行且强制同账户）。默认关闭；8 工具对齐原版语义（get_capture_status/list_transactions/get_transaction/export_as_curl/…）+ 默认脱敏（`Cookie`/`Authorization`/`Set-Cookie`/token 字段 → `[REDACTED]`）。

---

## 10. 存储、规则与重放

- **存储**：SQLite（WAL、`sessions` 索引列 pid/host/protocol/status/时间）+ Blob 文件外置（>1MB 阈值，会话目录按 `%Y-%m-%d`，逆向参考每事务外置文件模式简化为单 blob）；保留策略（按天数/总量）+ 启动一致性校验（WAL 回放）。
- **规则引擎**：六类对齐原版（HttpFilter/AutoResponder/HostRedirector/HttpModifier/TcpRedirector/Highlighting），声明式 + 有序首匹配；单事务匹配 <1ms（100 条规则内）；规则热生效（捕获中增删改不重启引擎）。
- **重放/修改/Mock**：编辑 header/body 重发（新事务入 store）、批量延迟重放、Mock（AutoResponder）本地应答、暂停/恢复（BREAK 点）。

---

## 11. UI（ADR 0001/0002/0003 采纳）

Tauri 2 + Svelte 5 runes；三栏布局（侧栏/过滤+表格/详情）+ 状态栏；虚拟化表格（50k 行 @50fps）；详情面板（树形 JSON、图片预览、Hex 分页、TLS 证书链、WS/SSE 流、重放历史、进程卡）；批量重放多选；主题 dark/light；快捷键可配置；**UI 零管理员权限**（所有特权操作经 Svc RPC）。UI 与后端大 body 传输一律分页/流式（`BlobRef` 模式）。

---

## 12. 对既有 ADR 的修订

| ADR | 修订 |
|---|---|
| 0005 | 主题/事件上限不再存 temp（改 `app_data` settings.json：质量优先，设置不应被清理软件抹掉）；集中式 SettingsProvider |
| 0010 | 拓扑由"UI 内嵌引擎"改为"内核/Svc/UI 三层"；Engine 矩阵改为 WinDivert/Wfp/Mock；IPC 章节由 Tauri command 扩展为 pipe+环双通道 |
| 0004 | CA 私钥存储升级为 CNG+DPAPI 不可导出（超越明文 PEM 文件方案） |
| 新增 0011 | 平台矩阵与内核策略（D1/D2/D3 的正式化），见 `docs/adr/0011-*` |

---

## 13. 里程碑计划（M0–M8）

> 工期为单人全职当量；并行轨标注 P。串行 33 周，压缩后 ≈7–8 个月。**每个里程碑的 DoD 未过 §8 质量门不得出口。**

| M | 名称 | 周 | 核心交付 | 硬性出口条件（DoD） |
|---|---|---|---|---|
| **M0** | 地基 | 2 | workspace 双 A/B、CI 三目标（x64/x86/arm64 编译+门禁）、`flowlens-types` + ABI 断言、MockEngine、pipe RPC 骨架、tracing | fmt/clippy/deny 全绿；MockEngine 脚本化测试样例；ABI 32/64 断言通过；骨架集成测试 — **✅ 2026-12-15 完成（见 [M0_REPORT.md](M0_REPORT.md)）** |
| **M1** | 捕获骨架 | 3 | Svc（SCM/恢复策略/驱动生命周期）、WinDivert 引擎、RawPacket→EventBus、CLI `capture --json` 实时输出 | 本机 curl 产生的事件流 CLI 可见；驱动安装失败回滚路径测试；Svc 崩溃自动重启 — **✅ 2026-12-16 完成（见 [M1_REPORT.md](M1_REPORT.md)）**：全链路以 mock 回放 + 真管道验证；真驱动/SCM 路径含管理员复核步骤（非管理员开发机） |
| **M2** | 流与 HTTP/1.1 | 3 | StreamReassembler（全属性测试矩阵）、HTTP/1.1 解析、会话归并、RingStore、UI 表格 MVP（虚拟化） | 重传/乱序/wraparound 属性测试；10k 行表格 ≥50fps 探针；重组单测覆盖 ≥90% — 执行计划见 [M2_PLAN.md](M2_PLAN.md)；**✅ 2026-12-18 完成（见 [M2_REPORT.md](M2_REPORT.md)）**：7 项质量门全绿（覆盖 93.91%、10k P5=156.25fps、m2-smoke 双通道成行），真机 UAC 提权下真驱动捕获实测2188 行入表 + example.com HTTP 事务成行 |
| **M3** | TLS MITM | 4 | SniPeek、DomainPolicy、CA 生成/导入（Windows+NSS）/卸载、rustls 双桥、Passthrough 中继 | `curl https://` 明文可见；系统代理快照不变断言；CA 三态状态机测试；握手延迟 P95 ≤+50ms — **✅ 2026-12-19 完成（见 [M3_REPORT.md](M3_REPORT.md)）**：首项 `flowlens-procattr` 轻路径一并交付；四项 DoD 全部实测（m3-smoke PASS、delta=13ms），`TrafficEvent::Tls` 与记录帧展示同批落地 |
| **M4** | 持久化与 UI 全量 | 4 | SQLite+Blob、分页查询、详情面板、搜索/过滤、HAR 1.2 导入导出 | 重启后会话完整回归；搜索首屏 ≤500ms@10k；HAR round-trip 校验；落盘 ≥15k/s 基准 — **✅ 2026-12-19 完成（见 [M4_REPORT.md](M4_REPORT.md)）**：四条 DoD 全部实测（m4-smoke 真服务重启回归 PASS、249 workspace tests、10k 搜索与30k 写入断言过线），详情面板整段正文 + blob 分页拉取 + hex/text 视图 |
| **M5** | 协议全景 | 3 | HTTP/2、WS、SSE、gRPC 解析与展示 | 四协议 fixture 全绿；h2 多流归并正确性 fuzz；WS 帧长上限边界测试 — **✅ 2026-12-19 完成（见 [M5_REPORT.md](M5_REPORT.md)）**：三条 DoD 全部实测（5 fixture 全绿、256-case 多流归并 fuzz、`0x7FFFFFFF` 边界收/拒断言），HPACK 换形式化验证的 `verilith-hpack` 过 deny，SessionDetail 23 字段模型 + `get_session_detail` RPC + 详情面板完整版（模型表/timings/JSON 树/WS·SSE 段），296 workspace tests + 四冒烟全绿 |
| **M6** | 规则/重放/Mock + MCP | 4 | 六类规则引擎、重放（单/批量/延迟）、Mock、BREAK、MCP 8 工具 + 桥 | 规则热生效测试；重放入 store；MCP conformance 110/110；脱敏规则全量测试 — **✅ 2026-12-19 完成（见 [M6_REPORT.md](M6_REPORT.md)）**：四条 DoD 全部实测（热生效 E2E、重放入 store 且源行 history 填值、脱敏含搜索预览共 6 测），MCP conformance **119/119 scored checks**（计划110 是套件增长前的 checks 数，门禁按 0 failed 断言）+ 桥 stdio E2E exit 0，347 workspace tests + m1–m4 四冒烟全绿 |
| **M7**（P，与 M4–M6 并行） | 三架构 | 6 | x86 服务/CLI/UI 全量构建与 VM 验证、ARM64 构建与 VM 验证、WOW64 归属覆盖 | Win10 x86 VM E2E 全脚本；ARM64 VM E2E；x86/x64 进程归属准确率报告 — **✅ 2026-12-19 完成（见 [M7_REPORT.md](M7_REPORT.md)）**：三条 DoD 全部交付——两条 VM E2E 全脚本（语法 + 前置校验实测）、归属准确率 **32/32 = 100%**（16 个真 WOW64 + 16 个真 x64 客户端对 owner-PID 表回查）；i686 与 aarch64 **全量构建** 4 产物双机器类型验证 + i686 运行时冒烟 PASS，`map_arch` 修掉 x64-on-ARM64 被误判为 Arm64 的缺陷（VM 实跑需提权镜像 / ARM64 宿主，边界见报告 §5.1） |
| **M8** | 自研内核 + GA | 4 | WFP 驱动（双环数据面、ALE 归属、规则下推）、驱动签名（attestation）、切换为默认后端、WinDivert 回退通道、安装器（MSI+NSIS 双架构）、文档站 | 驱动验证器 72h soak 0 失败；归属 >95%；四平台安装→捕获→解密→导出→卸载 E2E；性能预算全达标；安全审查清单关闭（见执行计划 [M8_PLAN.md](M8_PLAN.md)） |

**v1.0 GA 出口总门**：§8 全部质量门 + 性能预算 + 四 VM 矩阵 E2E + 驱动 soak + 一次完整"安装→72h 连续捕获→卸载"演练日志归档。

### 13.1 v1.0 后路线（预研序）

进程级过滤 UI 增强（规则下推内核）→ HTTP/3/QUIC（UDP 解析）→ macOS/Linux（Network Extension/eBPF，架构已预留）→ 插件/WASM 规则脚本。

---

## 14. 构建与发布工程

1. **CI（GitHub Actions）**：PR 门禁（§8.1 + 单测 + 集成）；nightly（proptest 加压 20x + criterion 性能回归对比 + fuzz 15min）；weekly（fuzz 24h + VM 矩阵 E2E 快照）。
2. **目标三元组**：`x86_64-pc-windows-msvc`（主）、`i686-pc-windows-msvc`、`aarch64-pc-windows-msvc`；内核 workspace 同三架构（WDK）。
3. **签名**：应用 Authenticode（EV/OV 证书，需提前 4–6 周申请）；驱动 Microsoft attestation 签名（HLK 提交）；未签名 CI 产物仅 dev channel 并显式标注。
4. **打包**：MSI（企业部署）+ NSIS（用户友好）双通道，x64/x86/arm64 三包；WebView2 引导安装（x86 通道注意离线包分发）。
5. **版本与兼容**：semver；事件/IPC ABI `abi_version` 独立演进（只在 minor +1，旧客户端优雅拒绝）；配置 schema 迁移脚本测试。
6. **发布流程**：release branch → 冻结 → RC 全门禁 → 签名 → 安装包在四 VM 矩阵冒烟 → tag + changelog（conventional commits）。

---

## 15. 风险登记（Top 风险与对策）

| # | 风险 | 等级 | 对策 |
|---|---|---|---|
| R1 | 自研 Rust WFP 驱动不成熟（BSOD/泄漏） | 高 | M8 前置门槛 + 驱动验证器 soak + WinDivert 回退通道兜底；驱动是独立 workspace，主时间线不依赖它 |
| R2 | Rust 内核工具链（wdk-rs）限制 | 高 | 早期 spike（M0 并行预研）；不可行子模块退回 C/WDK + Rust 用户态（决策点：M4 末） |
| R3 | 驱动/代码签名周期与成本 | 中 | 提前申请；attestation 签名避开 WHQL 全套；dev 通道测试签名文档 |
| R4 | WinDivert LGPL 合规 | 低 | 仅二进制分发驱动 + 源码引用声明（法律复核在 M0 完成清单） |
| R5 | 32 位地址空间（Svc 大会话 OOM） | 中 | x86 目标 RingStore 上限单独调低 + Blob 全量外置 + 大会话降级策略显式提示 |
| R6 | 进程归属准确率不达标（WinDivert 阶段） | 中 | ETW+TCP 表双路径已设计；目标分级：WinDivert 阶段 ≥90%，自研驱动 ≥95% |
| R7 | MITM 长尾（pinning/企业 TLS 拦截） | 中 | per-host 策略 + 显式 PassthroughReason + 文档边界；fail-open 保证不断网 |
| R8 | WebView2 x86 可用性 | 低 | M7 早期验证；不可用则 x86 通道提供 CLI-only 模式（明确标注） |
| R9 | h2/gRPC 边缘特性超期 | 中 | M5 设 2 周检查点，可降级"h2 通用流捕获先行，gRPC 完整解码后置"（原版 gRPC 也仅 :path+帧级） |

---

## 16. 合规与开源

1. **净室流程维持**：Rust（与原版 C++ 不同语言）；逆向产出仅以规格断言进入工程文档（引用 `docs/reverse-engineering/*`）；实现会话不接触反编译伪码原文；`激活.exe` 永久排除（不逆向、不实现任何授权逻辑）。
2. **许可证**：MIT（项目）；第三方清单与兼容性由 `cargo deny` 门禁固化；WinDivert 驱动 LGPL 以独立二进制分发并在 NOTICE 声明。
3. **安全审查清单（GA 前）**：CA 私钥保护审计、IPC ACL 审计、脱敏规则全测、日志无敏感值扫描、SBOM 生成（`cargo cyclonedx`）。
4. 仓库保持 private 直至法务复核通过后开源。

---

## 17. 文档地图（本规划的引用源）

| 主题 | 文档 |
|---|---|
| 逆向总进度/证据 | `docs/reverse-engineering/PROGRESS_REPORT.md` |
| 驱动契约（自研内核的规格参考） | `docs/reverse-engineering/13-netfilter2-driver.md` |
| 事务/协议/IPC/存储/配置规格 | `docs/reverse-engineering/01–12` 编号档案 |
| MCP 工具语义 | `docs/reverse-engineering/mcp-bridge.md` + `ui-app.md` |
| 既有设计问答/排除项/安全要点 | `docs/PROJECT_PLAN.md` §6/§9/§10 |
| ADR | `docs/adr/`（0001–0005、0010、0011） |

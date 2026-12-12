# FlowLens 总体规划：逆向重写 HTTP Debugger Pro（Rust 实现）

> 目标：完全通过逆向分析，将 HTTP Debugger Pro 无损复刻为 Rust 实现（FlowLens）。
> 版本：v1.1（2026-12-08，按反馈增加前期准备清单并进一步拆分细化任务）
> 依据：代码勘察（crates/、ui/）、docs/PLAN.md、docs/phase2-4-plan.md、docs/reverse-engineering/、SELF_INSPECT_INDEX.md、构建/测试日志

---

## 1. 摘要

项目目前处于「**代码可编译、单测全绿（101 项自检），但产品端到端不可用**」的状态。本计划先修复断链使产品真正可抓包（Phase 1），再逐步补齐抓包鲁棒性、功能对齐、逆向语义对齐、UI 像素级对齐，最终达到发布级质量。

核心结论：当前"几乎完全不可用"不是某个模块缺失，而是 **7 处系统性断链**（见 §2.3），其中最重要的是：

1. **双状态世界**：`start_capture` 创建的 `Engine`（自带 aggregator/store/bus/policy/tls_engine）与 `AppState` 持有的独立 aggregator/policy/ca_engine 完全脱节——所有读命令（列表/详情/搜索/统计/导出/重放）都读 AppState 的空 aggregator，实时数据只能靠事件流进表格，详情面板等全部失效。
2. **透明重定向设计缺陷**：MITM 绑定 127.0.0.1，其响应报文以回环地址为源、发往真实网卡，Windows 不会发出该报文；且 MITM 自身的上游 443 连接会被重定向规则再次捕获，形成自环。
3. **CA/规则/策略未接入引擎**：UI 生成/安装的 CA、域解密策略、AutoRespond/改写规则全部作用于 AppState 的独立对象，从未注入运行中的引擎。

---

## 2. 现状分析（勘察结论）

### 2.1 架构现状

- **工作区**：14 个 Rust crate + 1 个 Tauri 应用（`Cargo.toml` workspace members）。
  - `flowlens-core`：模型、事件总线、会话存储（RingStore/DiskStore/HybridStore）、rewrite 规则
  - `flowlens-capture`：WinDivert 封装 + 透明重定向（redirect.rs / windivert.rs）
  - `flowlens-engine`：Engine 门面、MITM 监听器、会话聚合器、独立引擎二进制（bin/engine.rs）
  - `flowlens-tls`：rcgen CA + rustls MITM、证书存储（CryptoAPI）、域解密策略
  - `flowlens-protocol`：HTTP/1.1、HTTP/2、WebSocket、SSE、gRPC 解析器
  - `flowlens-export / import`：HAR/CSV/TXT/SAZ/Fiddler(.farx)/HTTPDebugger XML
  - `flowlens-replay / storage / attribution / reassembly / mcp / ipc / cli`
- **前端**：Tauri 2 + Svelte 5 + TypeScript（`ui/src/App.svelte` + 20 个组件）。
- **健康度**：`cargo check --workspace` 通过（仅 warnings）；`cargo test` 全绿（build.log / cargo_test_final.log 证据）；`npm run build` 成功（vite 331ms）。工作区有约 50 个未提交修改（git status M）。
- **逆向资产**（docs/reverse-engineering/）：HTTPDebuggerUI.exe（32 位）与 HTTPDebuggerSvc.exe 的静态逆向已相当完整——MCP 8 工具契约、5 条 `Global\` IPC 管道、驱动 `\\.\CtrlSM` + IOCTL 0x220194–0x2201C4、证书生成链（EC P-256/RSA-2048）、HTTP 事务 22 字段模型、规则配置运行时（profile-<N>）、进程白名单、设置/日志子系统均已文档化。**netfilter2.sys 仅静态覆盖，缺动态验证**。

### 2.2 已有但未接线（"宣称完成、实际无效"清单）

| 项 | 位置 | 状态 |
|---|---|---|
| 域解密策略 | `AppState.domain_policy` vs `Engine.policy`（commands.rs:122 vs engine lib.rs:89） | 两套对象，UI 改的不生效 |
| CA | `AppState.ca_engine` vs `Engine.tls_engine`（commands.rs:134 vs engine lib.rs:84） | `start_capture` 从不调 `init_ca`；`check_installed_windows` 恒 false（tls/lib.rs:298） |
| 改写/AutoRespond 规则 | `start_mitm` 传空 Vec（commands.rs:150-151、engine lib.rs:145-152） | 注释自认"once wired"（commands.rs:110/116） |
| HAR/SAZ 导入 | commands.rs:1088-1120 只 ingest ConnectionEstablished | 请求/响应/正文丢失 |
| Fiddler 规则导入 | commands.rs:1529-1543 只解析不应用 | 无效果 |
| get_stats | commands.rs:1645 dropped/retransmissions 恒 0 | 假数据 |
| list_devices | commands.rs:191-204 返回写死的两条 | 假数据 |
| 引擎独立二进制 | bin/engine.rs 复制了一份 Engine（与 crate Engine 并存） | 未与 UI 集成，双份维护 |

### 2.3 端到端不可用根因（按严重度）

1. **【致命】透明重定向自环 + 回环源不可达**（capture/src/redirect.rs）：
   - filter `tcp and (tcp.DstPort == 443 or tcp.SrcPort == 18080)`（L94）会捕获 MITM 自身的上游 443 连接 → 重定向回自身 → 无限递归。
   - MITM 绑定 127.0.0.1:18080（engine lib.rs EngineConfig 默认）：对客户端的 SYN-ACK/数据以 src=127.0.0.1 发往真实 NIC，Windows 拒发（martian 源）→ TCP 握手停滞。客户端状态机认为对端是"原服务器:443"，只有双向持续改写地址才一致；当前仅改写首包与"响应"包，且响应包根本出不了网卡。
2. **【致命】双状态世界**：见 §1 核心结论 1。所有读命令（list_transactions:297、query_sessions:1605、get_session_detail:855、search:1127、stats:1226/1632、export:1029-1084、clear:1669、replay:336）读 `state.aggregator`，而实时数据在 Engine 内部 aggregator。前端 `querySessions()`（App.svelte:103）会用空数据覆盖实时表格。
3. **【致命】CA 未接入引擎**：`start_capture` 不调 `init_ca`；引擎的 `InMemoryTlsEngine` 无 CA，首连接签叶子证书即失败；UI 的生成/安装/检测状态与引擎无关；`check_installed_windows` 恒 false 导致"已安装"永远不显示。
4. **【严重】规则与策略脱节**：域解密策略、Filter/AutoRespond/改写规则在 UI 改了之后对实时流量零作用。
5. **【严重】运行时环境缺口**：`WinDivert64.sys` 驱动未捆绑（build.rs L21-25 自认需另行提供）；应用需管理员但无提权/检测/引导流程；驱动安装/卸载无 UI 化命令。
6. **【严重】导入/统计假实现**：见 §2.2。
7. **【中】单测覆盖≠行为正确**：101 项自检多为"代码存在即通过"，未验证端到端（如 redirect 单测只测纯函数 rewrite_packet，不测真实 WinDivert 链路；引擎 selftest 不经过 redirect）。

---

## 3. 目标架构（决策）

### 3.1 单一状态世界

- `AppState` 持有唯一 `Arc<tokio::sync::Mutex<Engine>>`（引擎未启动时为 None）。
- **所有**读/写命令经 Engine 的 aggregator/store/bus/policy/tls_engine。
- `AppState` 不再独立创建 aggregator/ca_engine/domain_policy（删除或改为 Engine 的共享引用）。
- 前端事件流保留（`traffic-event-batch` 用于实时表格），但查询类命令必须命中同一数据源。

### 3.2 WinDivert 透明重定向重设计（唯一后端）

- MITM 监听 **非回环本地地址**（默认 `0.0.0.0:18080`，可配）。
- **双向持续改写**：出站 `dst:443 → 127.0.0.1:18080`（客户端后续包仍带 dst:443，每次改写）；入站响应 `src:18080 → 原服务器:443`（报文从真实 NIC 发出，WinDivert 网络层可捕获）。
- **防自环**：MITM 上游连接绑定保留源端口段（如 18100-18199，用 socket2 实现 connect_bound）；filter 排除该段：`tcp and ((tcp.DstPort == 443 and not (tcp.SrcPort >= 18100 and tcp.SrcPort <= 18199)) or tcp.SrcPort == 18080)`。
- **流表**：键 = (src_ip, src_port) → 原服务器地址；FIN/RST 或 60s TTL 清理；防端口复用冲突。
- IPv4 优先（与 HTTP Debugger Pro 32 位客户端一致）；IPv6 支持列入 Phase 2.1 评估。
- 明文 80 端口捕获列入 Phase 2.6（filter 扩展 `dst port in {80,443}`）。

### 3.3 CA 生命周期

- 引擎启动即 `setup_ca("FlowLens Root CA")`（幂等）；`install_ca` 写入 Windows 证书存储（CryptoAPI 已有）；`check_installed` 按 thumbprint 真实查询存储（修复 `check_installed_windows`）。
- 设置页保留手动"生成并安装"，但启动前自动检测 + 引导（未安装时 ErrorBanner 提示跳转设置页）。

### 3.4 规则热生效

- `MitmConfig.rewrite_rules / auto_respond_rules` 改为 `Arc<RwLock<Vec<...>>>`（或共享 provider trait），与 AppState 注册表共用同一 Arc；`mitm_listener` 每次决策时读取最新值。
- 域策略 `Arc<DomainPolicy>` 与 UI 共享。

### 3.5 运行时环境

- 捆绑 `WinDivert.dll` + `WinDivert64.sys`（tauri bundle resources + build.rs 拷贝）；新增 `driver_status / install_driver / uninstall_driver` 命令（OpenSCManager 服务方式，复用 bin/engine.rs L405-521 的 service 代码模式）。
- 启动时检测管理员（IsUserAnAdmin）；非管理员 → 明确引导（Phase 1 报错提示，Phase 2 自动提权重启）。

### 3.6 无损定义（验收基准）

- **功能无损**：HTTP Debugger Pro 全部功能 1:1（抓包/解密/过滤/改写/重放/AutoRespond/导入导出/统计/书签/规则配置）。
- **数据语义无损**：22 字段事务模型、双 ID（clientId/serverId）、双错误标志、encodingSource/textLossy/bodySource、WS/SSE 生命周期、outcome 枚举与 RE 文档逐字段一致。
- **UI 视觉对齐**：14 列表格已对齐；跨框架做到组件/布局/交互视觉一致（不承诺逐像素）。

---

## 4. 分阶段实施计划

### 前置准备清单（Pre-flight，执行任何开发任务前完成）

> 以下条目按"环境 / 工具 / 数据 / 基线"分类。**未完成清单前不要开始写代码**，否则会在驱动、权限、真机验证环节反复阻塞。

**A. 开发环境**
- [ ] A1 确认 Rust 工具链：`rustup show`（MSRV 1.70，建议 stable 最新）；`cargo --version`
- [ ] A2 确认 Node：`node --version` ≥ 20；`cd ui && npm ci` 可成功
- [ ] A3 确认 WebView2 Runtime 已装（Win10/11 自带或单独安装）
- [ ] A4 确认构建通过基线：`cargo check --workspace --all-targets`、`npm run build`（当前已通过，记录下来作为回归基线）

**B. 抓包运行环境（Phase 1 验收必需）**
- [ ] B1 一台可自由安装驱动的 Windows 10/11 x64 真机或 VM（**不要**用日常主力机做驱动实验，蓝屏风险）
- [ ] B2 该机器具有本地管理员账户，且你知道提权密码（UAC）
- [ ] B3 准备 WinDivert 官方发行包：`WinDivert.dll`、`WinDivert64.sys`、`WinDivert32.sys`（版本与 `windivert-sys` 0.11 beta 兼容，建议 2.2.x；放置于 `crates/flowlens-capture/` 下新增 `vendor/` 目录或项目 `resources/` 目录，供 build.rs 拷贝）
- [ ] B4 在测试机上验证 `sc query WinDivert`、`driverquery | findstr /i windivert` 可用（当前未安装属正常，用于对照 install_driver 前后状态）

**C. 逆向分析环境（Phase 4 必需，可后置）**
- [ ] C1 获取 HTTP Debugger Pro 安装包与目标二进制（`HTTPDebuggerUI.exe`、`HTTPDebuggerSvc.exe`、`drv2\x64\netfilter2.sys`，SHA256 与 docs/reverse-engineering/README.md 记录一致）
- [ ] C2 确认 IDA Pro 可用，且 IDA MCP 服务可达（`http://127.0.0.1:13337/mcp`）
- [ ] C3 确认 REA MCP 可用（驱动动态分析用）；准备一台装有 HTTP Debugger Pro 且可加载 `netfilter2.sys` 的测试机（可复用 B1，注意与 FlowLens 驱动并存冲突，建议分开）
- [ ] C4 通读 docs/reverse-engineering/ 全部文档与 docs/PLAN.md、docs/phase2-4-plan.md，建立"RE 文档 → 代码"对应索引（执行 Phase 4 时用）

**D. 项目基线**
- [ ] D1 处理未提交变更（约 50 个 M 文件）：逐文件 review，能编译的提交，不能编译的修复后提交；目标 `git status` 干净
- [ ] D2 清理根目录散落产物（*.log、rea_doctor.txt、query 等）：有价值的归档到 docs/，其余删除或加 .gitignore
- [ ] D3 把本计划文件纳入版本控制（.trae/documents/）
- [ ] D4 确认 UI 运行方式：`cd ui && npm run tauri dev` 能打开窗口（当前可，记录为基线）

**E. 决策确认（已由用户拍板）**
- [ ] E1 抓包后端：仅 WinDivert 透明重定向（不实现 Npcap 主路径）
- [ ] E2 计划粒度：全阶段细粒度；后续每进入新 Phase 前，把该 Phase 再细化到当轮可执行粒度（本文件随进展滚动更新）

---

### Phase 0：基线整理（0.5 天级）

**目标**：工作区干净、基线可复现构建，为后续改动提供可回退锚点。

- [ ] 0.1 执行 D1：review 并提交未提交变更（分批：core → capture → engine → export/import → ui，每批一次 commit + cargo check）
- [ ] 0.2 执行 D2：清理根目录日志与临时文件，更新 .gitignore（`*.log`、`query`、`stop`、`rea_doctor.txt`）
- [ ] 0.3 修正 README 与 docs/USER_GUIDE.md 中的夸大描述（"支持 TLS 1.2/1.3 解密"等改为如实描述当前状态与已知限制）
- [ ] 0.4 记录基线：三命令输出存档（cargo check / cargo test --workspace --lib / npm run build），作为回归对比
- [ ] 0.5 建立 `docs/baseline.md`：记录当前各 crate 职责、命令清单、断链清单（引用 §2.3）

**验收**：`git status` 干净；三命令全绿且输出与 0.4 存档一致。

---

### Phase 1：端到端可用（P0）——"能抓到一条 HTTPS 并看完详情"

**目标**：管理员运行 app → 生成/安装 CA → 开始捕获 → 浏览器访问任意 HTTPS → 表格出现会话 → 详情/导出可用。

**1.A 状态统一（ui/src-tauri/src/commands.rs + crates/flowlens-engine）**

- [ ] 1.A1 `AppState` 重构：`engine: Arc<tokio::sync::Mutex<Option<Engine>>>`；删除独立 `aggregator/tls/ca_engine` 字段；新增辅助方法 `fn live_aggregator(&self) -> Option<Arc<SessionAggregator>>`（引擎运行时取引擎的，否则 None）
- [ ] 1.A2 逐个改造读命令的数据源（每个命令一个 commit）：
  - `list_transactions`（commands.rs:297）
  - `query_sessions`（:1605）、`get_session_detail`（:855）
  - `search_transactions`（:1127）、`get_stats`（:1632）、`get_traffic_stats`（:1226）
  - `export_har/csv/txt`（:1029/:1050/:1069）、`clear_events`（:1669）
  - `replay_transaction`（:336）、`rewrite_transaction`（:373）
  - `import_har/import_saz`（:1088/:1107）
- [ ] 1.A3 引擎未启动时的降级语义：读命令返回空集或明确错误码（前端显示"未开始捕获"），不再静默读空 AppState aggregator
- [ ] 1.A4 `start_capture` 命令重写（commands.rs:207）：创建 Engine → `init_ca` → 注入共享 policy/规则 Arc（见 1.C）→ `start_mitm` → `start_capture` → 存入 AppState → 订阅事件总线桥接前端（保留现有 256 条/150ms 批处理逻辑）
- [ ] 1.A5 `stop_capture`（:284）停止引擎但**保留 Engine 实例**（会话仍可查、可导出），再次 start 时复用或重建

**1.B CA 接入与真实检测（crates/flowlens-tls + commands）**

- [ ] 1.B1 `start_capture` 内幂等调用 `engine.init_ca("FlowLens Root CA")`（engine lib.rs:140 已有）
- [ ] 1.B2 修复 `check_installed_windows`（tls/src/lib.rs:298）：枚举 ROOT 存储按 CN + thumbprint 匹配返回真实布尔值
- [ ] 1.B3 `get_ca_status`（commands.rs:440）改为返回 `{generated, installed}` 两个真实状态（引擎 CA + 系统存储）
- [ ] 1.B4 SettingsView.svelte：按新状态渲染"生成并安装 / 已安装 / 未安装需安装"三态；启动捕获前未安装 CA 时 ErrorBanner 引导跳设置页

**1.C 规则/策略热生效（crates/flowlens-engine/src/mitm_listener.rs + commands）**

- [ ] 1.C1 `MitmConfig` 字段改为共享句柄：`rewrite_rules: Arc<RwLock<Vec<RewriteRule>>>`、`auto_respond_rules: Arc<RwLock<Vec<AutoRespondRule>>>`（或定义 `RuleProvider` trait，二选一：**选 RwLock 方案**，改动面小）
- [ ] 1.C2 `mitm_listener.rs` 决策点改为每次读取最新规则（请求前 :403、响应后、AutoRespond :413-416）
- [ ] 1.C3 AppState 的 `filter_rules/auto_respond_rules/domain_policy` 改为与 Engine 共享同一 Arc（创建 Engine 时注入，删除 AppState 独立实例）
- [ ] 1.C4 Filter 规则（Block/Redirect/Modify/AutoRespond 四种 action，commands.rs:540-575）接入 MITM 请求/响应路径：Block→关闭连接或 403、Redirect→改写目标 URL、Modify→套用 RewriteRule 列表
- [ ] 1.C5 单元测试：规则热更新测试（启动 listener 后插入规则 → 新请求命中）——`mitm_listener` 现有测试模式扩展

**1.D 重定向重设计（crates/flowlens-capture/src/redirect.rs + mitm_listener）**

- [ ] 1.D1 MITM 默认绑定改为 `0.0.0.0:18080`（flowlens-engine EngineConfig 默认值、bin/engine.rs 默认值、tauri commands 调用点同步）
- [ ] 1.D2 `rewrite_packet` 保持双向改写；流表键改 `(src_ip, src_port)`（当前仅 src_port，redirect.rs:61）；FIN/RST 检测删除表项；60s TTL 清理（后台线程或惰性清理）
- [ ] 1.D3 上游防环：`mitm_listener.rs` 上游 TCP connect 改用 socket2 `bind` 保留源端口段 **18100-18199**（`connect_bound` 语义，端口耗尽则轮询）；`RedirectEngine::new` filter 改为 `tcp and ((tcp.DstPort == 443 and not (tcp.SrcPort >= 18100 and tcp.SrcPort <= 18199)) or tcp.SrcPort == 18080)`
- [ ] 1.D4 新增单测：防环 filter 匹配矩阵（上游段包不匹配、客户端 443 包匹配、MITM 响应包匹配）、流表 TTL 清理、FIN 清理、响应源改写后四元组一致性
- [ ] 1.D5 自环回归：捕获期间日志断言"上游连接未被重定向"（统计或 tracing 标记验证）

**1.E 驱动捆绑与提权检测（build.rs + tauri.conf + commands）**

- [ ] 1.E1 新增 `resources/` 目录纳入 `WinDivert.dll`、`WinDivert64.sys`；`flowlens-capture/build.rs` 扩展拷贝 .sys；`ui/src-tauri/tauri.conf.json` bundle `resources` 声明
- [ ] 1.E2 新增命令 `driver_status`：检测 `C:\Windows\System32\drivers\WinDivert.sys` 或服务存在性 + 文件是否存在（返回 `{installed, path}`
- [ ] 1.E3 新增命令 `install_driver`/`uninstall_driver`：OpenSCManager 创建/删除 `WinDivert` kernel 服务（复用 bin/engine.rs:405-521 模式，抽公共函数到 flowlens-capture 或独立 flowlens-driver crate）
- [ ] 1.E4 新增命令 `is_admin`（windows-sys `CheckTokenMembership`）；`start_capture` 错误信息结构化：`{reason: NotAdmin | DriverMissing | CaMissing | Other(msg)}`
- [ ] 1.E5 SettingsView 增加"驱动状态 + 安装/卸载"区块；App.svelte 捕获按钮失败时按 reason 显示对应修复指引（ErrorBanner）

**1.F 导入修复（commands.rs）**

- [ ] 1.F1 `flowlens-core` 新增 `SessionAggregator::ingest_session(TrafficSession)`（内部展开为 ConnectionEstablished/HttpRequest/HttpResponse/帧事件序列）
- [ ] 1.F2 `import_har/import_saz` 改调 `ingest_session`（当前只 ingest 连接，commands.rs:1094-1117）

**1.G 前端修正（ui/src）**

- [ ] 1.G1 `App.svelte`：`querySessions()`（:103）与 `loadTransactions()`（:53）指向同一后端数据源（1.A2 完成后自动一致），确认不再用空数据覆盖实时表
- [ ] 1.G2 `get_ui_state`（commands.rs:163）改为读 settings 文件（theme 持久化，`set_theme` 同步写盘，替换 println）
- [ ] 1.G3 捕获状态机：start 中/started/failed 三态；失败原因与修复指引展示（配合 1.E4）

**Phase 1 验收（M1 里程碑）**：
- 管理员身份 `npm run tauri dev`：装驱动 → 生成并安装 CA → 开始捕获 → 本机浏览器访问 https://example.com → 表格出现 1+ 行；点击行详情含请求/响应头与正文；导出 HAR 含该会话；关闭捕获后列表仍可查
- `cargo test --workspace --lib` 全绿 + 1.D4/1.C5 新测试通过
- 无自环（1.D5）；非管理员启动时给出可读错误与修复指引（1.E4）

---

### Phase 2：抓包正确性与鲁棒性（P1）

**目标**：真实网络环境下稳定抓包、进程归属、统计真实。

- [ ] 2.1 IPv6：2.1.1 评估 HTTP Debugger Pro 32 位客户端是否真处理 IPv6（对照 RE 文档 IP 层结论）；2.1.2 若需要：`rewrite_packet` 增加 IPv6 分支（IPv6 头无校验和，仅改地址+TCP 校验和重算）；2.1.3 否则在文档与 UI 明确"仅 IPv4"并在 filter 加 `ip` 限定
- [ ] 2.2 明文 HTTP：2.2.1 redirect filter 扩展 `tcp.DstPort == 80`；2.2.2 MITM 监听对非 TLS ClientHello（明文 HTTP 请求）直接走 `parse_http1` 路径（已有解析器，接 `pipe_http1_inner`）；2.2.3 端口集合可配（设置项 `capture_ports`，默认 80,443）
- [ ] 2.3 进程归属（WFP）：2.3.1 `flowlens-attribution` 新增 `WfpAttributionEngine`（windows-sys `FwpmNetEventSubscribe`/`FwpmNetEventEnum`）；2.3.2 PID 复用防护（进程启动 FILETIME 比对）；2.3.3 缓存 TTL + 后台刷新；2.3.4 与现有 `WindowsIpHelper` 回退链合并（WFP 优先，IP Helper 兜底）
- [ ] 2.4 时序真实化：2.4.1 redirect 侧记录每流 SYN 时间（写入共享流表结构，MITM 经 flow 查表取 tcp_time）；2.4.2 dns_time 由 attribution/OS 查询或置 None（保持诚实）；2.4.3 验证 timing 瀑布时间轴与真实行为一致
- [ ] 2.5 统计真实化：2.5.1 `RedirectEngine` 增加 AtomicU64 计数（packets/dropped/reinject_failed）；2.5.2 `get_stats` 从引擎读取（当前硬编码 0，commands.rs:1644-1645）；2.5.3 UI StatsPanel 显示丢包与重传
- [ ] 2.6 自动提权：2.6.1 启动检测非管理员 → `ShellExecuteW("runas", exe_path)` 重启自身并退出当前进程；2.6.2 加 `--elevated` 参数防二次弹窗；2.6.3 提权失败（用户拒绝 UAC）时进入只读模式并提示
- [ ] 2.7 稳定性压测：2.7.1 100 并发会话脚本（本地多线程 https 客户端）；2.7.2 event bus lagged 与 UI 批处理上限验证；2.7.3 30 分钟长跑：内存水位、RingStore 容量、DiskStore 轮转
- [ ] 2.8 单实例与生命周期：2.8.1 UI 进程 SingleInstanceGuard（ipc crate 已有）接入 main.rs；2.8.2 关闭窗口时的引擎清理顺序（stop capture → flush → drop）

**Phase 2 验收**：管理员一键启动（自动提权）；30 分钟持续抓包无崩溃、无自环、无内存泄漏；"应用程序"列进程名正确；统计面板数字随流量增长且丢包可见。

---

### Phase 3：功能对齐（P1）——工具链闭环

**目标**：HTTP Debugger Pro 的功能面 1:1 可用。

- [ ] 3.1 HTTP/2 端到端：3.1.1 真机验证下游 h2（浏览器 ALPN h2 经 MITM）；3.1.2 验证上游 h2 转发（对支持 h2 的站点）；3.1.3 流控/GOAWAY/CONTINUATION 帧处理核对（http2.rs 已有解析，检查 mitm_listener 转发完整性）；3.1.4 UI"版本"列显示 HTTP/2
- [ ] 3.2 WS/SSE/gRPC 全链路：3.2.1 WS 升级连接在 MITM 的持续双向转发与帧时间戳；3.2.2 SSE 长连接重建与流式展示；3.2.3 gRPC trailers/status 显示；3.2.4 三种协议在 DetailPanel 标签页的正确展示（WebSocketDetail/SseDetail/GrpcDetail 组件已有）
- [ ] 3.3 Replay/Rewrite/AutoRespond 完整闭环：3.3.1 UI 编辑规则 → 实时流量生效（Phase 1.C 打通后验证）；3.3.2 延迟/断连/状态码改写 UI 配置项生效（rewrite.rs 已有 delay_ms/drop_connection）；3.3.3 重放会话入库不污染原列表（已有单测，补 UI 流验证）
- [ ] 3.4 导入导出补全：3.4.1 HAR 导入完整化（1.F 完成后回归）；3.4.2 SAZ 导出往返验证（导出→再导入→会话一致）；3.4.3 HTTPDebugger XML 双向（导入已有，补导出侧 httpdebugger.rs）；3.4.4 `import_fiddler_rules` 解析后写入 `auto_respond_rules` 并提示条数（当前只解析不应用，commands.rs:1529）
- [ ] 3.5 持久化默认启用：3.5.1 `EngineConfig.persist_path` 指向 app data 目录（HybridStore 已有）；3.5.2 重启后列表/详情恢复验证；3.5.3 DiskStore 索引查询性能与 256MiB 轮转验证
- [ ] 3.6 MCP 服务联调：3.6.1 flowlens-mcp 8 工具与 `\\.\pipe\HttpDebuggerMcp` 契约对齐（RE 文档已给契约）；3.6.2 用 REA/脚本客户端驱动 MCP 管道并校验字段集
- [ ] 3.7 搜索/书签/统计完善：3.7.1 全字段搜索（headers/body/host，search_transactions 已有基础）；3.7.2 书签持久化到 settings；3.7.3 协议分布/方法分布图数据正确性

**Phase 3 验收**：对照 docs/USER_GUIDE.md 逐功能走查通过；AutoRespond 实时拦截验证（浏览器访问被 mock）；重放会话可在列表查看详情；重启应用后会话仍在。

---

### Phase 4：逆向补全与语义对齐（P1）——对照 RE 文档逐项审计

**目标**：数据语义与 HTTP Debugger Pro 二进制行为 1:1。

- [ ] 4.1 事务 22 字段审计（Engine §14）：`Status/IpAddr/Timings/Request/ResponseRawSize/ProtocolVersion/ConnectionId/StreamId/IsGrpc/Grpc*` 逐字段核对 models.rs 与解析/聚合路径，缺失者补齐（含双 ID、双错误标志、encodingSource/textLossy/bodySource 已部分实现，全面核对）。
- [ ] 4.2 规则配置运行时对齐（Engine §13）：`profile-<N>` 命名、`RulesProfiles/Version/ActiveId/CatalogRevision`、规则解析器 `sub_46CB40` 类型分派 → rewrite.rs 支持全部规则类型（当前仅 SetStatus/SetHeader/RemoveHeader/AutoRespond，补 Redirect/Delay/Drop/正则匹配等）。
- [ ] 4.3 IPC 协议对齐（RE §3.1/§9）：5 条 `Global\` 管道（Settings/EngineCommand/HttpNotification/ConnectionInfo/HttpTransaction）消息格式字段级对齐；bin/engine.rs 与 crate Engine 合并（消除双份实现），UI 按需切换进程内/独立引擎进程模式。
- [ ] 4.4 netfilter2.sys 动态分析：在装有 HTTP Debugger Pro 的真机/沙箱用 REA MCP 动态验证驱动加载、IOCTL 0x220194–0x2201C4 处理、WFP callout 行为；更新 netfilter2-sys.md（依赖用户提供环境，见 docs/reverse-engineering/next-steps.md）。
- [ ] 4.5 MCP 语义对齐：`diagnose_capture` 返回真实驱动状态（running/filterRuleCount 非硬编码）；`session_statistics` 字段对齐。
- [ ] 4.6 进程白名单全集（Engine §16）：系统/安全/VPN/浏览器进程名列表落入 attribution 排除/标注逻辑。

**Phase 4 验收**：逐条对照 RE 文档形成"对齐审计表"（docs/reverse-engineering/alignment-audit.md），每条 22 字段/规则类型/IPC 消息标注 ✅/❌；MCP 管道可用 curl/REA 客户端驱动并返回与真机一致的字段集。

---

### Phase 5：UI 像素级对齐（P2）

**目标**：视觉与交互对齐 HTTP Debugger Pro（以截图/录屏为基准）。

- [ ] 5.1 组件级对比（截图基准 1923×1028 已有）：TrafficTable（14 列已对齐，复查列宽/排序/右键菜单）→ DetailPanel（分栏/标签页/解码/时间线瀑布）→ 工具栏/状态栏/主题（明暗）。
- [ ] 5.2 缺失界面补全：进程/域名树（DomainTreeView 已有，对齐原版分组）、规则编辑器、AutoRespond 面板、设置页布局、NpcapSetup 改为"驱动设置"（WinDivert）。
- [ ] 5.3 快捷键：`read_shortcuts/write_shortcuts` 落地（phase2-4-plan §3.5），注册常用组合（Ctrl+F 搜索、Ctrl+R 重放等）。
- [ ] 5.4 大流量体验：虚拟滚动/渲染上限优化、大 JSON/Hex 视图性能、流式截断提示（已有 64KiB，验证）。
- [ ] 5.5 品牌资产：应用图标、窗口标题、菜单项命名与原版对齐（"FlowLens" 品牌下）。
- [ ] 5.6 中文本地化 + 错误文案统一。

**Phase 5 验收**：与 HTTP Debugger Pro 截图并排对比清单（新增 docs/ui-parity.md），主界面无肉眼可辨差异；快捷键可用。

---

### Phase 6：性能/安全/稳定 + CI/CD + 发布（P2）

**目标**：发布级质量。

- [ ] 6.1 性能：解析零拷贝优化、批量事件聚合、UI 帧率（rAF 批处理已有）验证；内存上限与 DiskStore 轮转（256MiB 已有）压测。
- [ ] 6.2 安全：CA 私钥 DPAPI 加密落盘（当前内存/明文 PEM，评估磁盘持久化需求）；驱动文件来源与校验；MITM 仅本机可达（绑定 127.0.0.1/本机 IP，防局域网滥用）；隐私脱敏默认策略（redact.rs 已有）。
- [ ] 6.3 稳定性：崩溃恢复（DiskStore 索引重建已有）真机验证；日志轮转；错误码与用户提示体系。
- [ ] 6.4 CI（.github/workflows）：`cargo fmt --check && cargo clippy -D warnings`（先清零现有 warnings：final_check.log 中 unused imports 等）、`cargo test --workspace --all-targets`、`npm run check && npm run build`、tauri bundle（MSI/NSIS）产物上传。
- [ ] 6.5 发布：版本策略、CHANGELOG、Windows 签名（可选）、README/USER_GUIDE 定稿、发行包包含 WinDivert 驱动与安装说明。

**Phase 6 验收**：CI 全绿；安装包在干净 Windows 10/11 机器上按 USER_GUIDE 三步可完成首次 HTTPS 抓包。

---

## 5. 假设与决策

| # | 决策 | 理由 |
|---|---|---|
| D1 | WinDivert 为唯一抓包后端（Npcap 代码保留不删但非发布目标） | 用户确认；与目标产品驱动级免代理方案最接近 |
| D2 | 管理员权限为硬需求，Phase 2 起自动提权重启 | WinDivert 驱动 + 证书存储的客观要求 |
| D3 | MITM 默认绑定 `0.0.0.0:18080`（非回环） | 透明重定向响应改写的前提（§3.2） |
| D4 | 防自环采用"上游保留源端口段 + filter 排除"单 handle 方案 | 比双 handle 进程匹配更简单可靠 |
| D5 | "无损"= 功能与数据语义 1:1，UI 视觉对齐（非逐像素） | 跨 UI 框架逐像素不可能，RE 文档亦以语义为契约 |
| D6 | 逆向资产继续以 HTTPDebuggerSvc.exe/netfilter2.sys 动态验证为最高优先级补全项 | 静态已覆盖，动态行为是剩余盲区 |
| D7 | 引擎以进程内为主（Tauri 内 Engine），独立 engine.exe 保留作为服务模式（Phase 4 合并实现） | 降低 IPC 复杂度，服务模式供高级场景 |

## 6. 验证方案（各阶段通用命令）

```powershell
# 基线
cargo check --workspace --all-targets
cargo test --workspace --lib
cd ui; npm run check; npm run build

# 单模块
cargo test -p flowlens-capture --lib        # redirect 防环/流表单测
cargo test -p flowlens-engine --lib         # 引擎 selftest、规则热生效
cargo test -p flowlens-tls --test mitm_integration

# 端到端（每阶段里程碑，管理员 PowerShell）
cd ui; npm run tauri dev
# 手动：装驱动→生成/安装CA→开始捕获→浏览器访问 https://example.com → 校验列表/详情/导出
```

**里程碑 e2e 场景（每阶段必跑）**：
1. M1（Phase 1）：单条 HTTPS 全链路（抓→解密→显示→详情→导出）。
2. M2（Phase 2）：30 分钟持续抓包稳定性 + 进程名/统计真实。
3. M3（Phase 3）：AutoRespond 实时拦截 + 重放 + 重启恢复。
4. M4（Phase 4）：RE 对齐审计表 100% ✅（22 字段/规则类型/IPC 消息）。
5. M5（Phase 5）：UI 并排对比清单通过。
6. M6（Phase 6）：干净机器安装包三步首抓。

## 7. 风险与缓解

| 风险 | 缓解 |
|---|---|
| 透明重定向在部分驱动/杀软环境被拦截 | 提供诊断命令（driver_status/diagnose_capture 真实化），文档化兼容矩阵 |
| WinDivert 与 Windows 新版本兼容性 | 锁定 windivert-sys 版本，CI 多 Windows 版本矩阵（可选） |
| HTTP/2 转发正确性（流控/优先级） | 借助 h2 crate 服务端/客户端库而非手写转发（Phase 3.1 评估） |
| 逆向盲区（驱动动态行为）依赖真机环境 | 将 4.4 标记为"依赖用户环境"，其余阶段不阻塞 |
| 现有 50 个未提交变更与计划冲突 | Phase 0 先行整理基线 |

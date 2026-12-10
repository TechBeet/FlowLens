# Phase 1 端到端可用（P0）规格

## Why
当前代码可编译、单测全绿，但产品端到端不可用：存在 7 处系统性断链，其中最致命的是透明重定向自环、双状态世界（AppState 与 Engine 各有一套 aggregator/CA/policy）、CA 未接入引擎。Phase 1 目标：修复这些断链，使管理员能跑通"装驱动 → 装 CA → 抓包 → 详情/导出"全链路。

## What Changes

### 1.A 状态统一（核心重构）
- **BREAKING** `AppState` 重构：删除独立 `aggregator/tls/ca_engine/domain_policy/filter_rules/auto_respond_rules` 字段，改为持有 `engine: Arc<tokio::sync::Mutex<Option<Engine>>>`，所有读命令经引擎内部 aggregator/store/bus/policy/tls_engine
- `list_transactions`、`query_sessions`、`get_session_detail`、`search_transactions`、`get_stats`、`get_traffic_stats`、`export_har/csv/txt`、`clear_events`、`replay_transaction`、`rewrite_transaction`、`import_har/import_saz` 全部改为从 `engine.live_aggregator()` 读取
- `start_capture` 重写：创建 Engine → `init_ca` → 注入共享 policy/规则 Arc → `start_mitm` → `start_capture` → 存入 AppState → 订阅事件总线桥接前端
- `stop_capture` 停止引擎但保留 Engine 实例（会话仍可查/导出），再次 start 复用

### 1.B CA 接入与真实检测
- `start_capture` 幂等调用 `engine.init_ca("FlowLens Root CA")`
- 修复 `check_installed_windows`：枚举 ROOT 存储按 CN + thumbprint 匹配返回真实布尔值
- `get_ca_status` 返回 `{generated, installed}` 两个真实状态
- SettingsView 三态渲染 + ErrorBanner 引导

### 1.C 规则/策略热生效
- `MitmConfig` 改为共享句柄：`rewrite_rules: Arc<RwLock<Vec<RewriteRule>>>`、`auto_respond_rules: Arc<RwLock<Vec<AutoRespondRule>>>`
- `mitm_listener.rs` 决策点每次读取最新规则（请求前、响应后、AutoRespond）
- AppState 的 `filter_rules/auto_respond_rules/domain_policy` 与 Engine 共享同一 Arc（创建 Engine 时注入）
- Filter 规则四种 action（Block/Redirect/Modify/AutoRespond）接入 MITM 请求/响应路径

### 1.D 重定向重设计（防自环 + 回环源可达）
- MITM 默认绑定改为 `0.0.0.0:18080`（EngineConfig、bin/engine.rs、commands 同步）
- `rewrite_packet` 流表键改 `(src_ip, src_port)`；FIN/RST 清理；60s TTL 清理
- 上游防环：MITM 上游 connect 用 socket2 `bind` 源端口段 18100-18199；RedirectEngine filter 排除该段
- 新增单测：防环 filter 矩阵、流表 TTL/FIN 清理、四元组一致性

### 1.E 驱动捆绑与提权检测
- 新增 `resources/` 目录纳入 `WinDivert.dll`、`WinDivert64.sys`；build.rs 拷贝 .sys；tauri.conf.json bundle resources 声明
- 新增命令 `driver_status`、`install_driver`/`uninstall_driver`（OpenSCManager，复用 bin/engine.rs 逻辑）
- 新增命令 `is_admin`（CheckTokenMembership）；`start_capture` 错误结构化：`{reason: NotAdmin|DriverMissing|CaMissing|Other}`
- SettingsView 增加驱动状态/安装区块；捕获失败按 reason 显示修复指引

### 1.F 导入修复
- `flowlens-core` 新增 `SessionAggregator::ingest_session(TrafficSession)` 展开完整事件序列
- `import_har/import_saz` 改调 `ingest_session`

### 1.G 前端修正
- `querySessions()` 与 `loadTransactions()` 指向同一后端数据源
- `get_ui_state` 读 settings 文件（theme 持久化，`set_theme` 写盘）
- 捕获状态机：starting/started/failed 三态；失败原因+修复指引

## Impact
- Affected specs: `flowlens-engine`、`flowlens-capture`、`flowlens-tls`、`flowlens-core`、`ui/src-tauri`、`ui/src`
- Affected code: `ui/src-tauri/src/commands.rs`、`crates/flowlens-engine/src/lib.rs`、`crates/flowlens-engine/src/mitm_listener.rs`、`crates/flowlens-capture/src/redirect.rs`、`crates/flowlens-tls/src/lib.rs`、`crates/flowlens-core/src/session_store.rs`、`ui/src/App.svelte`、`ui/src/lib/components/SettingsView.svelte`、`ui/src-tauri/tauri.conf.json`、`crates/flowlens-capture/build.rs`

## ADDED Requirements

### Requirement: 单一状态世界
The system SHALL maintain a single source of truth for capture state, sessions, CA, and rules.
- **WHEN** engine is running
- **THEN** all read commands (list_transactions, query_sessions, get_session_detail, etc.) return data from the engine's aggregator

#### Scenario: Engine not started
- **WHEN** user calls query_sessions before start_capture
- **THEN** returns empty list or explicit "capture not started" error (not silently empty from stale AppState aggregator)

### Requirement: CA lifecycle integrated with engine
The system SHALL initialize and verify CA through the engine.
- **WHEN** start_capture is called
- **THEN** engine.init_ca("FlowLens Root CA") is called idempotently; get_ca_status reflects real system store state

### Requirement: Rules hot-reload
The system SHALL apply rule changes to live traffic without restart.
- **WHEN** user adds/updates filter or auto-respond rule via UI
- **THEN** next MITM request/response decision uses the new rule (via shared Arc<RwLock<...>>)

### Requirement: Redirect loop prevention
The system SHALL NOT redirect MITM's own upstream connections back to itself.
- **WHEN** MITM connects to upstream :443
- **THEN** connection uses source port in 18100-18199 range; WinDivert filter excludes this range

### Requirement: Loopback source address fix
The system SHALL emit MITM responses from a routable source address so Windows forwards them.
- **WHEN** MITM listener bound to 0.0.0.0:18080
- **THEN** responses have source IP = local NIC IP (not 127.0.0.1); WinDivert rewrites src back to original server

### Requirement: Driver bundled and installable
The system SHALL ship WinDivert driver and provide install/uninstall commands.
- **WHEN** user clicks "安装驱动" in SettingsView
- **THEN** OpenSCManager creates WinDivert kernel service; driver_status returns {installed: true, path}

## MODIFIED Requirements

### Requirement: AppState architecture
**Before**: AppState held independent aggregator, ca_engine, domain_policy, filter_rules, auto_respond_rules
**After**: AppState holds only `engine: Arc<Mutex<Option<Engine>>>`; all sub-state accessed via engine

### Requirement: MITM bind address
**Before**: 127.0.0.1:18080
**After**: 0.0.0.0:18080 (non-loopback)

### Requirement: Flow table key
**Before**: src_port only
**After**: (src_ip, src_port)

## REMOVED Requirements
无

## Verification (M1 里程碑)
1. 管理员 `npm run tauri dev`：装驱动 → 生成并安装 CA → 开始捕获 → 浏览器访问 https://example.com → 表格出现 1+ 行
2. 点击行 → 详情含请求/响应头与正文；导出 HAR 含该会话
3. 关闭捕获后列表仍可查
4. `cargo test --workspace --lib` 全绿 + 新增测试通过
5. 无自环（日志断言上游连接未被重定向）
6. 非管理员启动时给出可读错误与修复指引
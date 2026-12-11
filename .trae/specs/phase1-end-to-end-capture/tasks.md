# Tasks

- [x] 任务 1: 状态统一（AppState 与 Engine 双世界合并）
  - [x] 子任务 1.1: 重构 AppState，删除独立 aggregator/tls/ca_engine 字段，改为 engine: Arc<Mutex<Option<Engine>>>
  - [x] 子任务 1.2: 添加 live_aggregator() 辅助方法
  - [x] 子任务 1.3: 改造 list_transactions 读取 engine
  - [x] 子任务 1.4: 改造 query_sessions 读取 engine
  - [x] 子任务 1.5: 改造 get_session_detail 读取 engine
  - [x] 子任务 1.6: 改造 search_transactions 读取 engine
  - [x] 子任务 1.7: 改造 get_stats 读取 engine
  - [x] 子任务 1.8: 改造 get_traffic_stats 读取 engine
  - [x] 子任务 1.9: 改造 export_har/csv/txt 读取 engine
  - [x] 子任务 1.10: 改造 clear_events 读取 engine
  - [x] 子任务 1.11: 改造 replay_transaction 读取 engine
  - [x] 子任务 1.12: 改造 rewrite_transaction 读取 engine
  - [x] 子任务 1.13: 改造 import_har/import_saz 读取 engine
  - [x] 子任务 1.14: 引擎未启动时降级语义（空集或错误码）
  - [x] 子任务 1.15: 重写 start_capture：创建 Engine → init_ca → 注入共享 policy/规则 Arc → start_mitm → start_capture → 存入 AppState → 事件桥接
  - [x] 子任务 1.16: stop_capture 停止引擎但保留 Engine 实例（会话仍可查/导出）

- [x] 任务 2: CA 接入与真实检测
  - [x] 子任务 2.1: start_capture 内幂等调用 engine.init_ca("FlowLens Root CA")
  - [x] 子任务 2.2: 修复 check_installed_windows：枚举 ROOT 存储按 CN + thumbprint 匹配
  - [x] 子任务 2.3: get_ca_status 返回 {generated, installed} 两个真实状态
  - [x] 子任务 2.4: SettingsView.svelte 三态渲染（生成并安装 / 已安装 / 未安装需安装）
  - [x] 子任务 2.5: 启动捕获前未安装 CA 时 ErrorBanner 引导跳设置页

- [x] 任务 3: 规则/策略热生效
  - [x] 子任务 3.1: MitmConfig 改为共享句柄：rewrite_rules: Arc<RwLock<Vec<RewriteRule>>>，auto_respond_rules: Arc<RwLock<Vec<AutoRespondRule>>>
  - [x] 子任务 3.2: mitm_listener.rs 决策点改为每次读取最新规则（请求前、响应后、AutoRespond）
  - [x] 子任务 3.3: AppState 的 filter_rules/auto_respond_rules/domain_policy 与 Engine 共享同一 Arc
  - [x] 子任务 3.4: Filter 规则四种 action 接入 MITM 请求/响应路径（Block→关闭/403，Redirect→改写 URL，Modify→RewriteRule）
  - [x] 子任务 3.5: 规则热更新单元测试（启动 listener 后插入规则 → 新请求命中）

- [x] 任务 4: 重定向重设计（防自环 + 回环源可达）
  - [x] 子任务 4.1: MITM 默认绑定改为 0.0.0.0:18080（EngineConfig、bin/engine.rs、commands 同步）
  - [x] 子任务 4.2: rewrite_packet 流表键改 (src_ip, src_port)；FIN/RST 检测删除表项；60s TTL 清理
  - [x] 子任务 4.3: 上游防环：mitm_listener.rs 上游 TCP connect 用 socket2 bind 源端口段 18100-18199
  - [x] 子任务 4.4: RedirectEngine::new filter 改为 tcp and ((tcp.DstPort == 443 and not (tcp.SrcPort >= 18100 and tcp.SrcPort <= 18199)) or tcp.SrcPort == 18080)
  - [x] 子任务 4.5: 新增单测：防环 filter 匹配矩阵（上游段包不匹配、客户端 443 包匹配、MITM 响应包匹配）
  - [x] 子任务 4.6: 新增单测：流表 TTL 清理、FIN 清理、响应源改写后四元组一致性
  - [x] 子任务 4.7: 自环回归：捕获期间日志断言"上游连接未被重定向"

- [x] 任务 5: 驱动捆绑与提权检测
  - [x] 子任务 5.1: 新增 resources/ 目录纳入 WinDivert.dll、WinDivert64.sys
  - [x] 子任务 5.2: flowlens-capture/build.rs 扩展拷贝 .sys
  - [x] 子任务 5.3: ui/src-tauri/tauri.conf.json bundle resources 声明
  - [x] 子任务 5.4: 新增命令 driver_status：检测 C:\Windows\System32\drivers\WinDivert.sys 或服务存在性
  - [x] 子任务 5.5: 新增命令 install_driver/uninstall_driver：OpenSCManager 创建/删除 WinDivert kernel 服务
  - [x] 子任务 5.6: 新增命令 is_admin（CheckTokenMembership）
  - [x] 子任务 5.7: start_capture 错误信息结构化：{reason: NotAdmin|DriverMissing|CaMissing|Other}
  - [x] 子任务 5.8: SettingsView 增加"驱动状态 + 安装/卸载"区块
  - [x] 子任务 5.9: App.svelte 捕获按钮失败时按 reason 显示对应修复指引

- [x] 任务 6: 导入修复
  - [x] 子任务 6.1: flowlens-core 新增 SessionAggregator::ingest_session(TrafficSession) 内部展开完整事件序列
  - [x] 子任务 6.2: import_har/import_saz 改调 ingest_session

- [x] 任务 7: 前端修正
  - [x] 子任务 7.1: App.svelte querySessions() 与 loadTransactions() 指向同一后端数据源
  - [x] 子任务 7.2: get_ui_state 读 settings 文件（theme 持久化，set_theme 同步写盘）
  - [x] 子任务 7.3: 捕获状态机：starting/started/failed 三态；失败原因与修复指引展示

- [x] 任务 8: 验收 M1 里程碑
  - [ ] 子任务 8.1: 管理员身份 npm run tauri dev：装驱动 → 生成并安装 CA → 开始捕获 → 浏览器访问 https://example.com → 表格出现 1+ 行
  - [ ] 子任务 8.2: 点击行详情含请求/响应头与正文；导出 HAR 含该会话
  - [ ] 子任务 8.3: 关闭捕获后列表仍可查
  - [x] 子任务 8.4: cargo test --workspace --lib 全绿 + 1.D4/1.C5 新测试通过
  - [x] 子任务 8.5: 无自环（1.D5）；非管理员启动时给出可读错误与修复指引

# Task Dependencies
- 任务 2 依赖于任务 1（需要 Engine 已创建）
- 任务 3 依赖于任务 1（需要 Engine 已创建且规则 Arc 共享）
- 任务 4 依赖于任务 1（需要 MITM 与 RedirectEngine 协作）
- 任务 5 依赖于任务 1（需要命令注册）
- 任务 6 依赖于任务 1（需要 SessionAggregator 可用）
- 任务 7 依赖于任务 1（需要后端数据源统一）
- 任务 8 依赖于所有前置任务

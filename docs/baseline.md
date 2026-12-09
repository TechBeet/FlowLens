# FlowLens 基线记录（2026-12-09）

> Phase 0 输出：开发起点基线。本文件用于回归对比与新人上手。
> 对应规划：.trae/documents/flowlens-full-reimplementation-plan.md（v1.1，已获批）

## 基线验证

| 检查 | 结果 |
|---|---|
| `cargo check --workspace --all-targets` | ✅ 通过（仅 warnings，11.38s） |
| `cargo test --workspace --lib` | ✅ 全绿（约 279 个测试通过，0 失败） |
| `cd ui && npm run build` | ✅ vite 8.4.1，551ms，203.91 kB JS |
| 工具链 | cargo 1.100.0（stable-x86_64-pc-windows-msvc）、Node v26.13.1、npm 11.20.0 |
| Git | Phase 0.1 起工作区干净，未提交变更已分 6 批提交 |

> 备注：`rustup show` 提示 stable 工具链缺 manifest（安装曾被中断），但不影响 cargo 使用；后续可用 `rustup toolchain install stable --force` 修复。

## Crate 职责

| Crate | 职责 |
|---|---|
| flowlens-core | 数据模型、事件总线（BroadcastEventBus）、会话存储（RingStore/DiskStore/HybridStore）、rewrite 规则 |
| flowlens-capture | WinDivert 封装与透明重定向（redirect.rs/windivert.rs）；唯一抓包后端 |
| flowlens-engine | Engine 门面（lib.rs）、MITM 监听器（mitm_listener.rs）、会话聚合器（session_aggregator.rs）、独立引擎二进制（bin/engine.rs，与 lib Engine 双份实现） |
| flowlens-tls | rcgen CA + rustls MITM、Windows 证书存储（CryptoAPI）、域解密策略（policy.rs） |
| flowlens-protocol | HTTP/1.1、HTTP/2、WebSocket、SSE、gRPC 解析、隐私脱敏（redact.rs） |
| flowlens-export | HAR/CSV/TXT/SAZ/Fiddler(.farx)/HTTPDebugger XML 导入导出 |
| flowlens-import | Fiddler 规则解析 |
| flowlens-replay | 会话重放（含上游 TLS） |
| flowlens-storage / attribution / reassembly | 落盘恢复 / IP Helper 进程归属 / TCP 重组 |
| flowlens-mcp | HTTP Debugger Pro 兼容 MCP 服务（8 工具） |
| flowlens-ipc / cli | 命名管道 IPC（5 管道协议）/ 命令行 |
| ui (src-tauri) | Tauri 2 后端命令层（commands.rs，约 2000 行，60+ 命令） |
| ui (src) | Svelte 5 前端（App.svelte + 20 组件） |

## 已知断链清单（Phase 1 修复对象，详见规划 §2.3）

1. 【致命】透明重定向自环 + 回环源不可达（capture/src/redirect.rs）：filter 会捕获 MITM 自身上游 443 连接；MITM 绑定 127.0.0.1 导致响应报文无法出网。
2. 【致命】双状态世界：所有读命令读 `AppState.aggregator`（空），实时数据在 Engine 内部 aggregator；前端 querySessions 会用空数据覆盖实时表格。
3. 【致命】CA 未接入引擎：`start_capture` 不调 `init_ca`；`check_installed_windows` 恒 false；UI 的 CA 引擎与引擎无关。
4. 【严重】规则/策略脱节：域解密策略、Filter/AutoRespond/改写规则改了不生效（MitmConfig 传空 Vec）。
5. 【严重】运行时环境缺口：WinDivert64.sys 未捆绑、无提权检测/引导、无驱动安装命令。
6. 【严重】导入/统计假实现：HAR/SAZ 导入只 ingest 连接；get_stats dropped/retransmissions 恒 0；list_devices 写死。
7. 【中】引擎双份实现：bin/engine.rs 与 crate Engine 并存（Phase 4 合并）。

## 命令清单（ui/src-tauri/src/commands.rs，60+）

- 捕获：start_capture / stop_capture / list_devices / check_npcap / clear_events
- 数据：list_transactions / query_sessions / get_session_detail / search_transactions
- 统计：get_stats / get_traffic_stats
- CA：get_ca_status / generate_ca / install_ca
- 域策略：get_domain_policy / toggle_domain_decrypt / add_domain_rule / remove_domain_rule / list_decrypt_domains / add_decrypt_domain
- 规则：list_filter_rules / add_filter_rule / update_filter_rule / remove_filter_rule / toggle_filter_rule + AutoRespond 系列
- 重放/改写：replay_transaction / rewrite_transaction
- 导入导出：export_har / export_csv / export_txt / import_har / import_saz / import_fiddler_rules
- 其他：get_ui_state / set_theme / exit_app / emit_batch / 书签系列 / 设置持久化（load/save_settings）

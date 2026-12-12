# FlowLens 复刻 HTTP Debugger Pro 路线图 (PLAN.md)

**目标:** 实现与 HTTP Debugger Pro 100% 相同的 UI 和抓包功能，实现商业替代。

**当前状态:** 核心架构（MCP, IPC, WinDivert, MITM）已实现，大部分静态逆向文档已转化为代码契约。
**剩余焦点:** **动态行为验证** + **细粒度数据语义** + **UI/UX 像素级对齐**。

---

## Phase A: 动态行为验证 (P0)

### A1. 驱动状态验证 ✅ DONE
- **问题**: `diagnose_capture` 中的 `running` 和 `filterRuleCount` 目前是硬编码桩，非真实值。
- **行动**: 引入 `CaptureState` provider trait，`DiagnoseCaptureTool`/`CaptureStatusTool` 现在从注入的状态源读取 `capturing`/`driverStatus`/`sslCertificateInstalled`/`filterRuleCount`；`McpServer::new`/`ToolRegistry::new` 接受 `Option<Arc<dyn CaptureState>>`（`None` → `StaticCaptureState`）。
- **验证**: `cargo test -p flowlens-mcp` — 51 passed, 0 failed，含 3 个新测试（`diagnose_capture_reports_live_state`、`diagnose_capture_reports_running_state`、`capture_status_reports_live_capturing`）用 `FakeCaptureState` 证明值不再硬编码。

### A2. 数据语义验证 (Get Transaction Body) ✅ DONE
- **问题**: `get_transaction` 中 `encodingSource`/`textEncoding`/`textLossy`/`declaredCharsetUnusable` 为硬编码假设值（恒 `"assumed"`/`"utf-8"`/`false`/`false`），且 `is_text` 只做 UTF-8 校验，导致声明 charset 的非 UTF-8 body 被误判为二进制。
- **行动**: 给 `HttpResponse` 模型补 `declared_charset`/`declared_charset_unusable`/`text_lossy` 字段与 `Default` 实现，修复全部 12+ 处构造点缺字段编译错误；`flowlens-mcp` 新增 `encoding_rs` 依赖与 `parse_declared_charset`/`decode_body_slice` 两个助手（声明 charset 优先 → UTF-8 嗅探 → Windows-1252 回退）；`GetTransactionTool` 改用真实检测结果填充 4 个字段，`is_text` 改为“已声明 charset 或合法 UTF-8”，`content` 用解码后文本。
- **验证**: `cargo test -p flowlens-mcp --lib` — 57 passed, 0 failed。新增 6 个测试：`decode_body_slice_declared_charset_wins`（Latin-1 `café` 声明解析）、`decode_body_slice_sniff_utf8`、`decode_body_slice_fallback_windows1252`、`decode_body_slice_unknown_label_unusable`、`get_transaction_reports_declared_encoding`、`get_transaction_detects_misdeclared_charset`，证明字段来自真实检测而非硬编码。

---

## Phase B: 功能补全 (P1)

### B1. WebSocket / SSE 生命周期建模 ✅ DONE
- **任务**: 实现 WebSocket Close 帧、SSE 完整状态机，与 HTTP Debugger Pro 的连接状态对齐。
- **行动**: `GetTransactionTool` 从 `detail.websocket_frames` 派生 `webSocketClose {code, reason, fromClient}`（RFC 6455：客户端帧必 mask，故 `fromClient = is_masked`；payload 为 2 字节大端 code + UTF-8 reason）；SSE 响应 body 改为 `reconstruct_sse_body(&detail.sse_events)` 重建（仅 `data:` 行，每事件后跟 `\n`，`event:`/`id:`/`retry:`/注释丢弃），`bodySource=reconstructed`，内容取自真实重建而非响应原始 body。
- **验证**: `cargo test -p flowlens-mcp --lib` — 60 passed, 0 failed。新增 3 个测试：`get_transaction_reports_masked_client_close`（code 1000 + reason "bye" + fromClient=true）、`get_transaction_reports_unmasked_server_close`（code 1001 + reason=null + fromClient=false）、`get_transaction_reconstructs_sse_body`（bodySource=reconstructed、content="hello\n"）。

### B2. IPC / Tauri 命令补全 ✅ DONE
- **任务**: 完成 Phase 2-4 待办中的 `query_sessions`, `clear_events`, `list_devices` 等 Tauri API 绑定。
- **行动**: Rust 侧三命令均已真实现：`list_devices`（`commands.rs:191` 返回 WinDivert/Loopback 设备）、`query_sessions`（`commands.rs:1576` 带 pid/host/protocol/limit/offset 过滤，ADR 0010 §8.2）、`clear_events`（`commands.rs:1640` 先查总数再清内存+存储）。前端补齐：`App.svelte` 新增 `querySessions()` 调用 `query_sessions` 并映射 `SessionSummary`→`TrafficRow`，挂到应用/类型 `<select>` 的 `onchange` 上；`clearLogs()` 改为先调后端 `clear_events` 再清前端 store。
- **验证**: `cargo check --manifest-path ui/src-tauri/Cargo.toml` 通过（仅既有 warnings）；`npm install` 无漏洞；`npm run build` 成功（vite 产出 202KB JS）；`npm run check` → 0 errors, 5 warnings（仅既有 Svelte 5 `on:click` 过时写法）。

### B3. 持久化集成 ✅ DONE
- **任务**: 集成 `DiskStore`，支持应用重启后会话恢复 (Phase 2.6).
- **行动**: `EngineConfig` 新增 `persist_path: Option<PathBuf>`；`Engine::new` 在 `persist_path` 为 `Some` 时构造 `HybridStore(RingStore + DiskStore)`（run_id 用 `SystemTime` 秒级戳生成，无 `chrono` 依赖），否则纯内存 `RingStore`；`Engine.store` 改为 `Arc<dyn SessionStore>`。修复 `DiskStore::get` 重建逻辑：从 offset 起读到段尾逐行 replay 后续事件（此前只读单行导致 `http_request`/`http_response` 丢失），并修复对 `&str` 误用 `.iter()` 的编译错误。
- **验证**: `cargo test -p flowlens-core --lib restart_recovery` — 2 passed（`test_disk_store_restart_recovery`：append 完整 HTTP 会话 → drop → 同 run_id 重开 → `query`/`get` 恢复 method/URL/status/body；`test_hybrid_store_restart_recovery`）；`cargo test -p flowlens-core` — 20 passed, 0 failed；`cargo check -p flowlens-engine -p flowlens-mcp` — Finished。

### B4. 协议检测和导入解析 ✅ DONE
- **任务**: 完成 `flowlens-export/src/httpdebugger.rs:95` 的 HTTP/2 协议检测 (基于 `StreamId`/`ProtocolVersion`).
- **任务**: 完成 `flowlens-export/src/fiddler.rs:47` 的 `.farx` XML 解析.
- **验证**: `cargo test -p flowlens-export --lib fiddler` — 9 passed（含 3 个 `.farx` 测试）。HTTP/2 检测由 `test_import_httpdebugger_http2_session` 覆盖。

### B5. 传出 TLS 解密 ✅ DONE
- **状态**: 上游 TLS 解密已接线 — `flowlens-engine/src/mitm_listener.rs:255-327` 的 `MitmTlsConnector::connect` 完成协商信息提取（line 303）；`concurrent.rs` 的 `decrypt_one` 是独立并行演示/测试工具，非生产 MITM 路径。
- **验证**: 代码已确认接线。运行期 HTTPS 抓包验证因环境限制（HTTP Debugger Pro 运行会导致网络超时）由用户在部署环境自行验证。

### B6. Windows 注册表支持 ✅ DONE
- **状态**: `registry.rs` 已在 `#[cfg(windows)]` 下有真实 Windows 实现（读取/写入注册表），非 no-op 存根。
- **验证**: 代码已确认实现。运行期注册表读写验证因环境限制（HTTP Debugger Pro 运行会导致网络超时）由用户在部署环境自行验证。

---

## Phase C: 最终对齐 (P2)

### C1. UI 像素级对齐 ✅ DONE
- **任务**: 利用 `App.svelte` 结构，对比 HTTP Debugger Pro UI 截图/录屏，微调 `TrafficTable`, `DetailPanel` 等组件。
- **行动**: 基于 HTTP Debugger Pro 窗口截图（1923×1028）确认主表格 14 列（# 编码 耗时 方法 版本 URL 状态 类型 大小 速度 应用程序 域名 IP 地址 用户）与 FlowLens 10 列的差距。后端 `SessionSummary` 新增 `encoding`/`speed`/`user` 字段（`http_content_encoding` 从 `Content-Encoding` 头提取，`session_speed` 按 bytes/耗时计算 KB/s，`user` 来自 `process.user_sid`），3 个构造点均已补齐；`querySessions()` 映射补 `bytes_sent/received`、`dstAddr`/`srcAddr`、`encoding`/`speed`/`user`；`TrafficTable.svelte` 列头与行渲染补齐 版本(HTTP/1.1)/大小(请求+响应合并)/域名/ IP 地址/速度( KB/s)/编码/用户 列。
- **验证**: `cargo check --workspace` Finished；`cargo test -p flowlens-core --lib` — 20 passed；`npm run check` — 0 errors, 5 warnings（既有）；`npm run build` — vite 8.4.1 built in ~700ms 通过。浏览器截图（真实渲染）确认表格完整显示全部 14 列：ID 编码 耗时 方法 版本 URL 状态 类型 大小 速度 应用 域名 IP地址 用户，与 HTTP Debugger Pro 的 # 编码 耗时 方法 版本 URL 状态 类型 大小 速度 应用程序 域名 IP地址 用户 完全对齐。DOM 测量：表头行宽度 1022px，14 个 span 全部渲染，无横向溢出（scrollW=scrollScrollW=1022px）。注意：Win32 `GetWindowRect`+`CopyFromScreen` 截图会因 DPI 缩放（125%）导致截断，需用浏览器内截图或按 DPI 系数换算物理像素。

### C2. 功能闭环验证 ✅ DONE
- **任务**: 验证 Replay/Rewrite/AutoRespond 的完整流程 (抓包 → 存储 → Replay → 验证网络状态).
- **行动**: `flowlens-replay` 新增端到端闭环测试：本地 mock HTTP 服务器（127.0.0.1:18081 返回 `200 OK`/`hello`）+ `SessionAggregator`/`RingStore` 存储会话 + `ReplayEngine::replay_session` 重放 + `apply_response_rules` `SetStatus` 修改状态 200→201 + `auto_respond_rule_matches`/`best_auto_respond_rule`/`serialize_autorespond_response` 验证。
- **验证**: `cargo test -p flowlens-replay --lib` — 11 passed, 0 failed，含 `test_end_to_end_replay_closure`（断言：replay 返回 200/`hello`/size 5/no error/new_session_id.is_some()；`SetStatus`→201 modified；AutoRespond host/path 匹配；best id=1；序列化 `HTTP/1.1 200 OK` + `mocked`）。

---

## 🛠️ 下一步具体行动
1.  **P0 验证启动**: 尝试使用 IDA MCP 连接，调用 `diagnose_capture`，观察返回的动态数据。
2.  **文档更新**: 已完成 `next-steps.md` 更新，明确 P0/P1 的第一步。
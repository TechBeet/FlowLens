# FlowLens 复刻 HTTP Debugger Pro 路线图 (PLAN.md)

**目标:** 实现与 HTTP Debugger Pro 100% 相同的 UI 和抓包功能，实现商业替代。

**当前状态:** 核心架构（MCP, IPC, WinDivert, MITM）已实现，大部分静态逆向文档已转化为代码契约。
**剩余焦点:** **动态行为验证** + **细粒度数据语义** + **UI/UX 像素级对齐**。

---

## Phase A: 动态行为验证 (P0)

### A1. 驱动状态验证
- **问题**: `diagnose_capture` 中的 `running` 和 `filterRuleCount` 目前是硬编码桩，非真实值。
- **行动**: 使用 IDA MCP (`http://127.0.0.1:13337/mcp`) 调用 `diagnose_capture`，结合 `netfilter2-sys.md` 跟踪 IOCTL 调用流程 (`DeviceIoControl(\\.\CtrlSM)`).
- **验证标准**: MCP 返回的 `running` 状态与 `filterRuleCount` 非 0，与真机 HTTP Debugger Pro 的诊断输出完全一致。

### A2. 数据语义验证 (Get Transaction Body)
- **问题**: `get_transaction` 中 body 字段的编码来源 (`encodingSource`)、截断长度 (`bodySizeLimit`) 未确认真实值。
- **行动**: 捕获一个包含复杂 body (如带非标准编码/控制字节的请求)，用 FlowLens 导出/检查，比对真机。
- **验证标准**: FlowLens 导出的 body 字段与 HTTP Debugger Pro 的 `get_transaction` 输出逐字段一致 (`bodySource`, `bodyOmitted`, `bodySizeLimit`, `encodingSource`).

---

## Phase B: 功能补全 (P1)

### B1. WebSocket / SSE 生命周期建模
- **任务**: 实现 WebSocket Close 帧、SSE 完整状态机，与 HTTP Debugger Pro 的连接状态对齐。
- **验证**: 抓包一个 WebSocket 会话，验证 FlowLens 的状态机与真机一致。

### B2. IPC / Tauri 命令补全
- **任务**: 完成 Phase 2-4 待办中的 `query_sessions`, `clear_events`, `list_devices` 等 Tauri API 绑定。
- **验证**: `npm run build` 成功，`tsc --noEmit` 通过。

### B3. 持久化集成
- **任务**: 集成 `DiskStore`，支持应用重启后会话恢复 (Phase 2.6).
- **验证**: 重启 FlowLens，验证会话数据完整恢复。

### B4. 协议检测和导入解析
- **任务**: 完成 `flowlens-export/src/httpdebugger.rs:95` 的 HTTP/2 协议检测 (基于 `StreamId`/`ProtocolVersion`).
- **任务**: 完成 `flowlens-export/src/fiddler.rs:47` 的 `.farx` XML 解析.
- **验证**: 单元测试覆盖这两种情况。

### B5. 传出 TLS 解密
- **任务**: 实现 `flowlens-tls/src/concurrent.rs:84` 的传出流解密 (目前是 pass-through 存根).
- **验证**: 抓包一个 HTTPS 请求，验证数据可解密。

### B6. Windows 注册表支持
- **任务**: 为 `flowlens-mcp/src/registry.rs` 实现 Windows 注册表读取/写入 (目前是 no-op 存根).
- **验证**: 在 Windows 上安装/运行 MCP 服务器。

---

## Phase C: 最终对齐 (P2)

### C1. UI 像素级对齐
- **任务**: 利用 `App.svelte` 结构，对比 HTTP Debugger Pro UI 截图/录屏，微调 `TrafficTable`, `DetailPanel` 等组件。
- **验证**: 视觉上无明显差异。

### C2. 功能闭环验证
- **任务**: 验证 Replay/Rewrite/AutoRespond 的完整流程 (抓包 → 存储 → Replay → 验证网络状态).
- **验证**: 端到端测试通过。

---

## 🛠️ 下一步具体行动
1.  **P0 验证启动**: 尝试使用 IDA MCP 连接，调用 `diagnose_capture`，观察返回的动态数据。
2.  **文档更新**: 已完成 `next-steps.md` 更新，明确 P0/P1 的第一步。
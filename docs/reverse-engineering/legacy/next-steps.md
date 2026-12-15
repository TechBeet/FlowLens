# Next Steps for netfilter2.sys Dynamic Analysis

> 更新（2026-12-15）：**静态 IOCTL 契约已完成**，见 [`../13-netfilter2-driver.md`](../13-netfilter2-driver.md)（19 控制码 + 双环数据面 + 事件/命令格式）。
> 下文 `DeviceIoControl(\\.\CtrlSM, ...)` 应更正为 `\\.\CtrlSM<ServiceName>`（服务名运行时决定：nfapi 路径为 `HttpDebuggerSdk%u%u%u%u`，直连路径候选 `aswstm`/`nisdrv`，见新文档 §1.2）。
> 服务名可能非 `aswstm`：动态验证时先 `Get-ChildItem HKLM:\SYSTEM\CurrentControlSet\Services` 比对 `ImagePath` 指向 `netfilter2.sys` 的键名。

## Prerequisites
1. **Install HTTP Debugger Pro** (https://www.httpdebugger.com/)
2. **Start the capture service** (this loads `netfilter2.sys`)

## Verification Commands
Once installed and running, run these to confirm driver is loaded:

```powershell
# Check service status
sc query aswstm

# Check registry
reg query "HKLM\SYSTEM\CurrentControlSet\Services\aswstm"

# Check driver in memory
driverquery | findstr /i "netfilter"
```

## Expected Results
- `sc query aswstm` → `STATE : 4 RUNNING`
- Registry key exists with `ImagePath` pointing to `drv2\x64\netfilter2.sys`
- `driverquery` shows `netfilter2` in the list

## Once Verified
I will:
1. Use REA MCP server to dynamically analyze the loaded driver
2. Validate IOCTL handling via `DeviceIoControl(\\.\CtrlSM, ...)`
3. Document runtime behavior of WFP callouts
4. Update `netfilter2-sys.md` with dynamic analysis findings

## P0 验证 (动态行为/状态)
- **目标**: 验证 `diagnose_capture` 工具返回的**真实**驱动状态（`running`, `filterRuleCount`），而非硬编码桩。
- **行动**: 使用 IDA MCP (`http://127.0.0.1:13337/mcp`) 调用 `diagnose_capture`，对比真机 HTTP Debugger Pro 的诊断输出。
- **验证标准**: FlowLens 的诊断返回与 HTTP Debugger Pro 的返回一致（如 `filterRuleCount` 非 0，状态为 `running`）。
- **细节**: 参考 `docs/reverse-engineering/http-debugger-pro-mcp.md` $\S 2.8$ 和 `netfilter2-sys.md` 的 IOCTL 跟踪。

## P1 关键功能补全
- **WebSocket/SSE**: 实现 Close 帧、SSE 状态机。
- **IPC**: 完成 `query_sessions`、`clear_events` 等 Tauri 绑定。
- **持久化**: 集成 `DiskStore`，支持重启恢复。

## P2 最终对齐
- **UI 像素对齐**: 组件级 (TrafficTable, DetailPanel) 对比真机 HTTP Debugger Pro。
- **功能闭环**: 验证 Replay/Rewrite/AutoRespond 的完整流程。
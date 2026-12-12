# Reverse Engineering — HTTPDebuggerUI.exe（UI 进程）

## 状态：完成（基于 REA/Ghidra 静态分析 + IDA MCP 补充验证）

## 目标二进制：`C:\Program Files (x86)\HTTPDebuggerPro\HTTPDebuggerUI.exe`
> 格式：PE / x86 / SHA256 `340e14960ea9927b2896cab875cfeb67ec9b4f4aef113af69a50a4e7f0459fba`

## 1. 架构结论

`HTTPDebuggerUI.exe` = **UI 进程**，是 MCP 客户端 ↔ FlowLens Engine IPC 的**客户端**。

- **MCP 传输**：命名管道 `\\.\pipe\HttpDebuggerMcp`（非 TCP），另有一个 `\\.\pipe\HttpDebuggerMcp` 副本作为 `stdio` 桥接
- **单实例**：通过 `Local\HttpDebuggerSingleInstance` 互斥量强制单实例
- **IPC 管道**（5 条，客户端连接方向）：
  | 名称 | 用途 |
  |------|------|
  | `Global\HttpDebuggerUiStarted` | 单实例互斥量 |
  | `\\.\pipe\HttpDebuggerIpcSettings` | 设置同步 |
  | `\\.\pipe\HttpDebuggerIpcEngineCommand` | 引擎命令 (start/stop/clear) |
  | `\\.\pipe\HttpDebuggerIpcHttpNotification` | 新事务/状态通知 |
  | `\\.\pipe\HttpDebuggerIpcConnectionInfo` | 连接信息 |
  | `\\.\pipe\HttpDebuggerIpcHttpTransaction` | 事务体传输 |
- **MCP 协议**：JSON-RPC 2.0，支持协商版本 `2026-07-28`、`2025-11-25`、`2025-06-18`
- **工具数量**：8 个（小写下划线命名：`get_capture_status`, `list_transactions`, `get_transaction`, `export_as_curl`, `search_transactions`, `list_endpoints`, `get_session_stats`, `diagnose_capture`）
- **MCP 桥接**：`HTTPDebuggerMcp.exe` 作为 `stdio` 桥接（`MCP 启用` + `McpServerEnabled` 注册表键）

## 2. 导入库

| DLL | 说明 |
|-----|------|
| VERSION.dll | 版本信息 |
| gdiplus | GDI+ 支持 |
| PSAPI | 进程快照 |
| KERNEL32 | 基础内核函数 |
| USER32 | 用户界面 |
| GDI32 | 图形设备接口 |
| MSIMG32 | 位图图像 |
| COMDLG32 | 对话框 |
| WINSPOOL | 打印机 |
| ADVAPI32 | 高级 Windows API 接口 |
| SHELL32 | Shell 接口 |
| COMCTL32 | 公共控件 |
| SHLWPATH | Shell 工具 |
| UxTheme | 主题 |
| ole32 | OLE |
| OLEAUT32 | 自动化 |
| oledlg | 对话框 |
| WININET | 因特网 |
| cximagecrt | 图像库 |
| WINHTTP | WinHTTP |
| WS2_32 | Winsock |
| OLEACC | OLE 访问 |
| WINMM | Windows Multimédia |
| IMM32 | 输入法编辑器 |

> 注：UI 进程无 driver/cert 导入，仅消费 IPC。

## 3. 关键函数（Ghidra decompile）

| 地址 | Ghidra 函数名 | 作用 | 证据 |
|------|---------------|------|------|
| `0x4167A0` | `FUN_004167a0` | IPC 服务器初始化：打开互斥量 `Global\HttpDebuggerUiStarted`，创建 5 条管道（Settings、EngineCommand、HttpNotification、ConnectionInfo、HttpTransaction），若创建成功则创建 `SettingsResult` 管道并启动 IPC 线程 | `rea decompile 0x4167A0` — 解码输出显示连续调用 `FUN_00413550`（管道创建）对每个管道名，随后 `CreateThread` 启动 `FUN_004171a0` IPC 服务线程。证据已录入 `docs/reverse-engineering/ui_func_4167A0.txt`。 |
| `0x4523c0` | `FUN_004523c0` | IPC 命令处理逻辑（对比 ECX/EDX 字段，调用 `FUN_004508d0`、`FUN_004363b0`、`FUN_00412930`） | `rea decompile 0x452470` — 证据已录入 `docs/reverse-engineering/ui_func_452470.txt`。返回 uVar4 & 0xffffff00 状态码，验证 IPC 命令解析与参数比对逻辑。 |
| `0x452B20` | — | IPC 客户端打开（连接 5 管道 + SettingsResult） | 字符串交叉引用 |
| `0x4845b0` | `WinMain` | 入口点：消息循环 + 参数分发 (`/run` 控制台模式、`/install` 服务安装) | 文档已知 |

## 4. 关键字符串

- `"HTTP Debugger 凉风汉化版"` — 品牌字符串
- `"Copyright (C) 2026 吾爱凉风 HttpDebugger.com. All rights reserved."` — 版权
- `"HTTP Debugger"` — 主窗口标题

## 5. 与 FlowLens 对应实现

| HTTPDebuggerPro 功能 | FlowLens 对应 |
|----------------------|---------------|
| UI ↔ Engine 5 管道 IPC | `crates/flowlens-ipc` + `crates/flowlens-mcp` 管道实现 |
| 单实例守护 | `crates/flowlens-ipc/src/single_instance.rs` |
| EngineCommand (Start/Stop/Clear) | `crates/flowlens-ipc/src/ipc.rs::EngineCommand` |
| 8 MCP 工具 | `crates/flowlens-mcp/src/tools.rs`（已移植） |
| JSON-RPC 协商 | `crates/flowlens-mcp/src/json_rpc.rs` |
| IPC 服务器线程 (`CreateThread` → `FUN_004171a0`) | `crates/flowlens-mcp/src/bin/server.rs`（`PipeListener::serve_loop`） |

# Reverse Engineering — HTTP Debugger Pro

本目录存放针对 **HTTP Debugger Pro**（`HTTPDebuggerUI.exe`）的逆向工程记录，用于指导 FlowLens 的实现。

## 文件

| 文件 | 内容 | 状态 |
|------|------|------|
| [http-debugger-pro-mcp.md](./http-debugger-pro-mcp.md) | MCP 架构、8 工具契约、IPC、数据模型、函数索引、FlowLens 指导 | ✅ 完整 |

## 目标二进制

- **名称**：`HTTPDebuggerUI.exe`（32 位 x86）
- **分析工具**：IDA Pro（通过 MCP `http://127.0.0.1:13337/mcp`）
- **镜像基址**：`0x400000`

## 核心发现（摘要）

1. **MCP 服务器**：命名管道 `\\.\pipe\HttpDebuggerMcp`，JSON-RPC，8 个**只读**工具。
2. **工具**：`capture_status` / `list_transactions` / `get_transaction` / `export_as_curl` / `search_transactions` / `list_endpoints` / `session_statistics` / `diagnose_capture`。
3. **UI↔Engine IPC**：5 个 `Global\` 命名管道（Settings / EngineCommand / HttpNotification / ConnectionInfo / HttpTransaction）+ `Global\HttpDebuggerUiStarted` 单实例互斥体。
4. **抓包/解密位置**：UI 进程**不导入** `DeviceIoControl`/`NtLoadDriver`/`CertOpenStore`/`CreateService` 等 API，实际逻辑在独立 **Engine** 进程/驱动（线索 `HttpEngine`、`\Cert\SSL\`、`.pem`）。
5. **数据模型语义**：双 ID（`clientId`/`serverId`）、双错误标志（`hasHttpError`/`hasConnectionError`）、body 编码追踪（`encodingSource`/`textLossy`/`bodySource`）、WebSocket/SSE 连接生命周期、`outcome` 枚举。

## 遗留（需 Engine/驱动二进制）

- 驱动 IOCTL 码、设备路径（UI 侧无）。
- 证书生成/安装算法（UI 侧无）。
- Engine 进程协议细节（需 `HttpEngine` 二进制）。
- 实际工具 handler 运行时取值路径（UI 侧 handler vtable，按名内部分派）。

> ⚠️ 本记录基于**静态逆向**；所有 `sub_XXXXXX` 为 IDA 自动命名，地址为镜像内 VA。
# MCP Bridge（HTTPDebuggerMcp.exe）逆向档案

> 结论：本二进制是 **stdio ↔ 命名管道字节中继**，不包含 MCP 工具实现（工具在 UI 进程）。
> 本文档覆盖其全部应用行为：连接、诊断、错误响应、中继线程、退出码。
> 生成日期：2026-12-12。

## 1. 目标身份

| 项 | 值 |
|---|---|
| 文件 | `C:\Program Files (x86)\HTTPDebuggerPro\HTTPDebuggerMcp.exe` |
| 版本 | 10.0.0.11（"HTTP Debugger MCP Bridge"） |
| 大小 | 275,112 字节 |
| 架构 | PE32（x86） |
| MD5 | `ed9dfd3906dde15cd89eecb936335b70` |
| SHA-256 | `975cbb95eae26a2bffd357cb3b56bb376d526d50262404554a3de97a3614507b` |
| 导入 | 仅 `KERNEL32` + `ADVAPI32`（无 WS2_32 / 无第三方 JSON 库） |

## 2. 职责与范围

- **职责**：把 MCP 客户端（Claude Code 等）的 stdio 字节流，与 HTTP Debugger UI 的命名管道 `\\.\pipe\HttpDebuggerMcp` 双向转发。
- **不包含**：8 个 MCP 工具的实现、会话数据、脱敏逻辑——这些在 `HTTPDebuggerUI.exe`（见 `legacy/http-debugger-pro-mcp.md`）。
- **传输固定**：无命令行参数解析；始终 stdio ↔ 管道。

## 3. 启动与连接（`main` @ 0x401680）

```text
CreateFileA("\\.\pipe\HttpDebuggerMcp",
            GENERIC_READ|GENERIC_WRITE (0xC0000000),
            share=0, sa=0,
            OPEN_EXISTING (3),
            FILE_FLAG_OVERLAPPED (0x40000000),
            0)
```

- 成功 → 进入中继（§5）。
- 失败：
  1. `GetLastError()`；若为 **ERROR_PIPE_BUSY (231)**：
     `WaitNamedPipeA(pipe, 2000ms)`；
     若失败且错误为 **ERROR_SEM_TIMEOUT (121)** → 归一化为 231；
  2. 再次尝试 `CreateFileA`（一次重试）；仍失败 → 诊断（§4）。

## 4. 失败诊断与错误响应

### 4.1 诊断分类（`sub_4020A0` @ 0x4020A0）

| 条件 | category | cause（人类可读） | nextAction |
|---|---|---|---|
| UI 未运行 | `application_not_running` | HTTP Debugger is not running. | Start HTTP Debugger, enable MCP if needed, and retry. |
| UI 运行但 MCP 关闭 | `mcp_disabled` | HTTP Debugger is running, but MCP is turned off. | Enable MCP in HTTP Debugger and retry. |
| 管道忙（231） | `pipe_busy` | All HTTP Debugger MCP connections are in use. | Close another MCP client or wait for a connection, then retry. |
| 拒绝访问（5） | `pipe_unavailable` | The MCP bridge cannot access HTTP Debugger's local pipe. | Run the MCP host under the same Windows account as HTTP Debugger, then retry. |
| 其他 | `pipe_unavailable` | HTTP Debugger's local MCP pipe is unavailable. | Restart MCP in HTTP Debugger, then retry. |

判定"UI 是否运行"：
- `OpenEventA(SYNCHRONIZE, FALSE, "Local\\HttpDebuggerSingleInstance")` 是否存在（单实例事件）。

判定"MCP 是否开启"：
- `HKCU\Software\MadeForNet\HTTPDebuggerPro\Settings`，值 **`McpServerEnabled`**（REG_DWORD，必须为 4 字节且非 0）。
- 注意：Svc 侧的诊断日志开关在 `HKLM`，此处是 `HKCU`。

### 4.2 stderr 输出格式

```text
%s\nCategory: %s\nWindows error: %lu\nNext action: %s\n
```

### 4.3 stdout 的 JSON-RPC 错误（`sub_402920` / `sub_402740`）

- 先读取客户端第一行 JSON-RPC 请求（`sub_401120` @ 0x401120）：
  - 输入句柄 = `STD_INPUT_HANDLE`；`PeekNamedPipe` + `ReadFile`，缓冲 4096 B，单行上限 1 MB；
  - 250 ms 超时（0xFA）；行尾 `\r` 会被去掉。
- JSON-RPC 校验：`jsonrpc == "2.0"` 且存在 `method`；否则返回 `-32700 Parse error` / `-32600 Invalid Request`。
- 管道不可用时输出：

```json
{
  "jsonrpc": "2.0",
  "id": <请求 id>,
  "error": {
    "code": -32000,
    "message": "HTTP Debugger MCP server is unavailable",
    "data": {
      "category": "<application_not_running|mcp_disabled|pipe_busy|pipe_unavailable>",
      "cause": "<cause>",
      "nextAction": "<nextAction>",
      "win32Error": <GetLastError>
    }
  }
}
```

## 5. 中继线程（成功路径）

| 线程 | 入口 | 方向 | 实现 |
|---|---|---|---|
| T1 | `StartAddress` @ **0x401310** | stdin → pipe | 16 KB 缓冲；同步 `ReadFile(stdin)`；`WriteFile(pipe, OVERLAPPED)`，循环处理部分写 |
| T2 | **0x4014F0** | pipe → stdout | 16 KB 缓冲；`ReadFile(pipe, OVERLAPPED)` + `GetOverlappedResult`；`WriteFile(stdout)` |

- 主线程 `WaitForMultipleObjects(2, {T1,T2}, FALSE, INFINITE)`。
- 结束清理：`CancelIoEx` + `CancelSynchronousIo`（`sub_401610` @ 0x401610，最长等 2 s），关闭线程/管道句柄。
- 退出码取最先结束线程的退出码：
  - 正常 EOF/断管（错误 109/38/232 或 0 字节）→ 线程返回 0 → 进程 **0**；
  - 其他错误 → 线程返回 1 → 进程 **1**，并向 stderr 输出
    `The HTTP Debugger MCP relay ended unexpectedly.`。

## 6. 退出码与关键常量

| 项 | 值 |
|---|---|
| 正常退出 | 0 |
| 失败退出 | 1 |
| 管道忙 | 231（ERROR_PIPE_BUSY） |
| 等待超时 | 121（ERROR_SEM_TIMEOUT）→ 归一化 231 |
| 拒绝访问 | 5（ERROR_ACCESS_DENIED）→ pipe_unavailable |
| WaitNamedPipe 超时 | 2000 ms |
| 失败路径读 stdin 超时 | 250 ms |
| 中继缓冲 | 16 KB（两方向） |
| 失败路径行上限 | 1 MB |

## 7. 关键地址与字符串

| 地址 | 内容 |
|---|---|
| 0x401680 | `main`（连接/诊断/线程） |
| 0x401310 | stdin→pipe 线程 |
| 0x4014F0 | pipe→stdout 线程 |
| 0x401120 | 失败路径读取 stdin 一行 |
| 0x401610 | 线程取消辅助 |
| 0x4020A0 | 诊断分类 |
| 0x402740 | JSON-RPC 错误对象构造 |
| 0x402920 | 请求校验 + 错误响应组装 |
| 0x43B5B0 | `\\.\pipe\HttpDebuggerMcp` |
| 0x43B5FC | `McpServerEnabled` |
| 0x43B73C / 0x43B7BC / 0x43B854 | `mcp_disabled` / `pipe_busy` / `pipe_unavailable` |
| 0x43B554 | `The HTTP Debugger MCP relay ended unexpectedly.` |
| 0x43B8D0 | `jsonrpc` 键 |

## 8. 复现方式

1. 复制 `HTTPDebuggerMcp.exe` 到可写目录（Program Files 只读，IDB 无法写入）。
2. 无头分析：
   ```powershell
   & "C:\Program Files\IDA Professional 9.3\idat.exe" -A `
       -L"<out>\ida.log" -S"<out>\export_mcp.py" "<out>\HTTPDebuggerMcp.exe"
   ```
3. `export_mcp.py` 导出函数/字符串/导入/调用边/字符串引用，并反编译前 400 个函数到 `<out>\decomp\`。
4. 证据目录：`docs/reverse-engineering/_raw_mcp/`（本地，不入库）。

## 9. 结论

- 本二进制的应用行为已 **100% 静态还原**：连接策略、诊断分类、错误响应、双线程中继、退出码。
- 剩余未逐函数记录的只有自带的通用 JSON 解析/序列化实现（与行为无关，无需逆向）。
- MCP 工具语义属于 UI 进程，见 `legacy/http-debugger-pro-mcp.md`。

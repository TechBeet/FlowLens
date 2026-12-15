# 逆向档案索引

> **先读：[PROGRESS_REPORT.md](PROGRESS_REPORT.md)**（状态、结论、证据、复现方式、防重复劳动约定）。

## A. HTTPDebuggerSvc.exe 全量档案（本轮，独立批次）

| 文件 | 内容 |
|---|---|
| [PHASE0_SVC_REPORT.md](PHASE0_SVC_REPORT.md) | 执行摘要 |
| [01-overview.md](01-overview.md) | 二进制布局、导入、静态库、RTTI、统计 |
| [02-service-lifecycle.md](02-service-lifecycle.md) | 服务入口/ServiceMain/控制处理、驱动部署与清理、注册表 |
| [03-capture-nfapi.md](03-capture-nfapi.md) | nfapi 集成、引擎启动/停止、命令分发、规则引擎 |
| [04-protocol-filters.md](04-protocol-filters.md) | HTTP/1.x、HTTP/2、WebSocket、gRPC、SSE、CONNECT |
| [05-tls-ca.md](05-tls-ca.md) | OpenSSL 密钥策略、叶证书签发、CA 生命周期、NSS certutil 导入 |
| [06-transaction-model.md](06-transaction-model.md) | 23 字段事务 JSON Schema、Timings、截断 |
| [07-ipc.md](07-ipc.md) | 共享内存通道、槽布局、流控、原子发布 |
| [08-storage.md](08-storage.md) | 每事务外置文件布局 |
| [09-config-registry.md](09-config-registry.md) | settings.xml、六类规则 Schema、进程排除表 |
| [10-app-function-index.md](10-app-function-index.md) | 应用函数索引（473 行） |
| [11-string-catalog.md](11-string-catalog.md) | 应用字符串目录（933 条） |
| [12-open-items.md](12-open-items.md) | 未决项与边界（Svc 无未决项） |
| [findings.json](findings.json) | 机器可读索引（地址、结构、Schema） |

## B. 其他目标档案

| 文件 | 内容 |
|---|---|
| [mcp-bridge.md](mcp-bridge.md) | `HTTPDebuggerMcp.exe` 全量逆向：连接/诊断/JSON-RPC 错误/双线程中继/退出码（100%） |
| [browser-dll.md](browser-dll.md) | `HTTPDebuggerBrowser.dll` 逆向：COM 注册、WebBrowser 封装、PassthroughAPP 协议直通、事件模型 |
| [ui-app.md](ui-app.md) | `HTTPDebuggerUI.exe`：MCP Server 全链路（8 工具/调度/脱敏结论）、Engine IPC、HAR 导入、会话窗口 |
| [13-netfilter2-driver.md](13-netfilter2-driver.md) | `netfilter2.sys`：**完整 IOCTL 契约**（19 控制码 + 缓冲区布局）、双共享内存环数据面、事件/命令格式、WFP 集成；含旧文档错误更正表 |

### 旧批次（[legacy/](legacy/)）

| 文件 | 内容 |
|---|---|
| [http-debugger-svc-engine.md](legacy/http-debugger-svc-engine.md) | Engine 深度分析（§9.14–§19：IOCTL、证书、IPC、规则、事务、协议） |
| [http-debugger-ui.md](legacy/http-debugger-ui.md) | UI 进程静态分析 |
| [http-debugger-pro-mcp.md](legacy/http-debugger-pro-mcp.md) | MCP 架构与 8 工具 schema |
| [netfilter2-sys.md](legacy/netfilter2-sys.md) | 驱动静态分析（WFP/IOCTL） |
| [next-steps.md](legacy/next-steps.md) | 驱动动态验证计划 |

## C. 原始证据（仅本地，不入库）

- `_raw/`：本轮证据（字符串/函数/调用图/反编译/反汇编/脚本，92 个文件）
- `_raw_legacy/`：旧批次 Ghidra/IDA 转储

## D. 归档

- `docs/archive/`：旧报告与历史计划（A_G_report、SELF_INSPECT_INDEX、full-reimplementation-plan）

## 注意

- 本轮档案对应目标哈希见 `findings.json`（MD5 `46a8bb8b…` / SHA-256 `170237af…`）。
- 旧批次文档中的地址基线与本轮可能不同，引用时以本轮档案为准。

## 收尾清单

- [CLOSURE.md](CLOSURE.md)：三层判据（归账 22,894/22,894、product 97/97、可达归属 3,190/3,190）与验证命令。

# Reverse Engineering — HTTP Debugger Pro

本目录存放针对 **HTTP Debugger Pro**（`HTTPDebuggerUI.exe`）的逆向工程记录，用于指导 FlowLens 的实现。

## 文件

| 文件 | 内容 | 状态 |
|------|------|------|
| [http-debugger-pro-mcp.md](./http-debugger-pro-mcp.md) | MCP 架构、8 工具契约、IPC、数据模型、函数索引、FlowLens 指导 | ✅ 完整 |
| [http-debugger-ui.md](./http-debugger-ui.md) | UI 进程 `HTTPDebuggerUI.exe` 完整逆向：架构结论、导入库、关键函数（Ghidra decompile）、关键字符串、FlowLens 对应实现 | ✅ 完整 |

## 目标二进制

- **名称**：`HTTPDebuggerUI.exe`（32 位 x86）/ `HTTPDebuggerSvc.exe`（Engine，32 位 x86）
- **分析工具**：IDA Pro（通过 MCP `http://127.0.0.1:13337/mcp`）
- **镜像基址**：`0x400000`
- **Engine SHA256**：`14f2a800a63fc16aec86c4372dc449e693e22248d61e4954c75c84ad7577db22`
- **驱动**：`drv2\x64\netfilter2.sys`（x64，SHA256 `056efdf7950c6b93dec5fae356e5b158010370e3370a3c63bf25354795f41240`）

## 核心发现（摘要）

1. **MCP 服务器**：命名管道 `\\.\pipe\HttpDebuggerMcp`，JSON-RPC，8 个**只读**工具。
2. **工具**：`capture_status` / `list_transactions` / `get_transaction` / `export_as_curl` / `search_transactions` / `list_endpoints` / `session_statistics` / `diagnose_capture`。
3. **UI↔Engine IPC**：5 个 `Global\` 命名管道（Settings / EngineCommand / HttpNotification / ConnectionInfo / HttpTransaction）+ `Global\HttpDebuggerUiStarted` 单实例互斥体。
4. **抓包/解密位置**：UI 进程**不导入** `DeviceIoControl`/`NtLoadDriver`/`CertOpenStore`/`CreateService` 等 API，实际逻辑在独立 **Engine** 进程/驱动（线索 `HttpEngine`、`\Cert\SSL\`、`.pem`）。
5. **数据模型语义**：双 ID（`clientId`/`serverId`）、双错误标志（`hasHttpError`/`hasConnectionError`）、body 编码追踪（`encodingSource`/`textLossy`/`bodySource`）、WebSocket/SSE 连接生命周期、`outcome` 枚举。

## 遗留（需 Engine/驱动二进制）

- ~~驱动 IOCTL 码、设备路径~~ — **已覆盖**（Engine `http-debugger-svc-engine.md` §9.14：设备 `\\.\CtrlSM`，IOCTL `0x220194`–`0x2201C4`；驱动文件 `drv2\x64\netfilter2.sys`，服务名 `aswstm`）。
- ~~证书生成/安装算法~~ — **已覆盖**（Engine §9：EC P-256 / RSA-2048，`critical,keyCertSign,cRLSign`，OpenSSL 初始化链）。
- ~~Engine 进程协议细节~~ — **已覆盖**（Engine §9：nfapi 线程链、`sub_4C5120` 消息泵、`sub_4C51C0` AutoLock 消费循环、`sub_4C52C0` 线程体、NetFilterHelper 虚表 12 方法、`sub_48DD10` 事件回调分发）。
- ~~实际工具 handler 运行时取值路径~~ — **已覆盖**（Engine §9.15/§9.16：`sub_48DD10` 分发 HTTP 事务类型 200/201/204，配置键 `Method/Url/Header/Content/File/Name`，`sub_4700F0` 配置树初始化）。
- ~~服务生命周期（安装/卸载/服务分发/前台运行）~~ — **已覆盖**（Engine §11：`WinMain@0x4845b0` 四模式分派、`/install`/`/remove`/`/run`、`ServiceMain@0x4843C8`、运行初始化 `loc_48B4C0`）。
- ~~设置与日志子系统~~ — **已覆盖**（Engine §12：注册表 `SOFTWARE\MadeForNet\HTTPDebuggerPro\Settings`、`EnableDiagnosticLogs`、`C:\Logs\<exe>.log`）。
- ~~规则配置运行时~~ — **已覆盖**（Engine §13：`profile-<N>` 命名、`RulesProfiles/Version/ActiveId/CatalogRevision`、规则解析器 `sub_46CB40` 按类型分派）。
- ~~HTTP 事务数据模型~~ — **已覆盖**（Engine §14：`Status/IpAddr/Timings/Request/ResponseRawSize/ProtocolVersion/ConnectionId/StreamId/IsGrpc/Grpc*` 等 22 字段）。
- ~~IPC 写韧性/截断~~ — **已覆盖**（Engine §15：部分写+读端进度监控+超时放弃+重试，大事务截断）。
- ~~进程白名单~~ — **已覆盖**（Engine §16：系统/安全/VPN/浏览器进程名全集）。
- ~~证书导入/清理流~~ — **已覆盖**（Engine §17：按 CN 清理旧 CA → 导入 `.cer` → 枚举验证）。
- ~~驱动生命周期/清理~~ — **已覆盖**（Engine §18：`drv2\{win32|x64}` 路径、`nf_registerDriver/nf_init/pf_init`、保守删除日志）。
- ~~协议处理~~ — **已覆盖**（Engine §19：HTTP/2 伪头、gRPC、WebSocket 帧、SSE）。

> ⚠️ 本记录基于**静态逆向**；所有 `sub_XXXXXX` 为 IDA 自动命名，地址为镜像内 VA。

## 补充档案：Svc 全量逆向（2026-12，独立批次）

- [执行摘要](PHASE0_SVC_REPORT.md)
- 分专题：01-overview、02-service-lifecycle、03-capture-nfapi、04-protocol-filters、05-tls-ca、06-transaction-model、07-ipc、08-storage、09-config-registry、10-app-function-index、11-string-catalog、12-open-items
- 机器可读索引：[findings.json](findings.json)
- 原始证据：`_raw/`（本地保留，不入库）

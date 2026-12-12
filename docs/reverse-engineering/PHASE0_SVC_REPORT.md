# 阶段 0 逆向侦察报告：HTTPDebuggerSvc.exe

> **本报告为执行摘要。完整逆向档案见同目录 `README.md` 索引（01–12 号文档）与 `_raw/` 证据文件。**
> **第二轮补全（2026-12-12）**：服务入口/ServiceMain/控制处理、IPC 超时常量、六类规则 Schema、配置 XML、证书目录、注册表值名已解决，详见 `02`、`07`、`09`、`12` 文档。

| 项 | 值 |
|---|---|
| 目标 | `C:\Program Files (x86)\HTTPDebuggerPro\HTTPDebuggerSvc.exe` |
| 版本 | 10.0.0.11（文件版本） |
| 架构 | 32-bit x86 PE（基址 0x400000，映像大小 0x45C000） |
| MD5 | 46a8bb8baad0d8617c1a8327ac932e15 |
| SHA-256 | 170237afb007ecf4b7359a0c794808f2dd1bab4a3641aae6cd0c00ecca472025 |
| 分析工具 | IDA Professional 9.3 + ida-pro-mcp（本地，仅实现分析） |
| 分析日期 | 2026-12-12 |
| 状态标注约定 | 已验证（本机二进制证据）/ 待动态确认 / 仅基于公开信息推断 |

> **净室声明**：本报告只输出"规格断言"（工程结论），不包含反编译代码的直接翻译或大段伪代码。所有结论均可用下列地址/字符串在本地 IDA 数据库中复核。法务已确认范围（EULA/DMCA §1201 互操作性、仅本机实现分析、Rust 净室重写）。

---

## 1. 方法与范围

- 静态分析：导入表、字符串（含 RTTI 类名）、字符串交叉引用、函数反编译/反汇编。
- 覆盖目标：本报告完成对 **服务层**（用户态捕获核心）的分析。`HTTPDebuggerMcp.exe`（MCP 桥）与 `HTTPDebuggerUI.exe`（MCP 工具 schema）为下一批次。
- 反编译器对部分区域（SEH 大函数、IDA 未识别函数）显示异常，这些区域改用**反汇编级**证据（字段名 + 结构体偏移），证据等级不降低。

---

## 2. 模块与依赖清单（已验证）

### 2.1 动态导入（共 301 项，模块级汇总）

| 模块 | 关键导入 | 工程含义 |
|---|---|---|
| WS2_32 | 全套 Winsock（socket/accept/bind/connect/send/recv/select/WSAIoctl/getpeername…） | 自身实现 TCP 端点与隧道转发 |
| KERNEL32 | `CreateFileMappingA`、`MapViewOfFile`、`UnmapViewOfFile`、`CreateEventA/W`、`CreateMutexA`、`CreateSemaphoreA`、`WaitForSingleObject(Ex)`、`DeviceIoControl`、`CreateProcessW`、`PeekNamedPipe` | **共享内存 IPC** + **驱动 IOCTL** + 进程管理 |
| KERNEL32（服务） | `CreateServiceA/W`、`OpenSCManagerA`、`StartServiceA`、`DeleteService` | **安装/启动内核驱动服务** |
| ADVAPI32 | `CryptCreateHash`、`CryptSignHashW`、`CryptSetHashParam`、`RegSetValueExA`、`RegQueryValueExA/W` | 证书哈希/签名 + 驱动/配置注册表 |
| CRYPT32 | `CertOpenSystemStoreA/W`、`CertAddEncodedCertificateToStore`、`CertSetCertificateContextProperty`、`CertFindCertificateInStore`、`CertEnumCertificatesInStore`、`CertGetCertificateChain`、`CertVerifyCertificateChainPolicy`、`PFXExportCertStoreEx`、`CertDeleteCertificateFromStore` | **本机证书库管理**（LocalMachine\Root 等） |
| USER32/SHELL32/SHLWAPI/PSAPI/VERSION | 常规 UI/进程查询 | 辅助功能 |

### 2.2 静态链接库（由 RTTI 与源码路径字符串证明，已验证）

| 组件 | 证据 | 说明 |
|---|---|---|
| **NetFilter SDK（nfapi）** | RTTI：`.?AVNFEvent@nfapi@@`、`.?AVThreadJob@nfapi@@`、`.?AV?$EventQueue@VNFEvent@nfapi@@@nfapi@@`、`NetFilterHelper`、`NetFilterEventHandler`；字符串 `NetFilterSDK`（0x75CBFC） | 无代理捕获的用户态 SDK，静态链接，无动态 nfapi 导入 |
| **OpenSSL** | CRYPTOGAMS 汇编标记、`OPENSSL_init_ssl`、源码路径 `C:\projects\projectsJ\nfsdk\protocolfilters\sources\openssl\...` | TLS 引擎，静态链接 |
| **tinyxml2** | RTTI `tinyxml2::XMLDocument` 等 | XML 解析（配置/会话） |
| **ProtocolFilters 框架** | RTTI 类清单见 §3.3 | 协议过滤器框架（含 HTTP/2、WebSocket、SSL） |

---

## 3. 发现（规格断言）

### F1 无代理捕获：静态 nfapi + netfilter2.sys 驱动部署（已验证）

- 驱动文件路径字符串：`win32\netfilter2.sys`（0x83092C）、`x64\netfilter2.sys`（0x830944）。
- 服务安装 API：`CreateServiceA/W` + `OpenSCManagerA` + `StartServiceA` + `DeleteService` + `RegSetValueExA`（导入表）。
- 与驱动通信：`DeviceIoControl` 在 IAT；用户态经 **nfapi**（静态链接，见 §2.2）封装。
- **规格断言**：服务按操作系统位数选择 `drv2\win32\netfilter2.sys` 或 `drv2\x64\netfilter2.sys`，注册并启动内核服务，通过 nfapi 注册事件回调（`NF_EventHandler`）接收连接/数据事件。
- **对 FlowLens 的含义**：无代理捕获完全绑定 Windows 内核驱动模型，确认不可移植；`CaptureSource` trait 预留成立。nfapi 事件模型可作为未来 Windows 后端（WFP/Wintun）设计的参照。

### F2 TLS 与证书链（部分验证）

- **TLS 引擎**：OpenSSL 静态链接；`SSLFilter`/`SSLDataprovider` 组件（RTTI + 源码路径 `sslfilter.cpp`、`ssldataprovider.cpp`）。
- **叶密钥生成**（sub_4C2450，0x4C2450）：通过 OpenSSL EVP 接口创建密钥对——默认 **RSA-2048**（`EVP_PKEY` 类型常量 2048），当配置位 `flags & 0x10` 置位时使用 **EC P-256**（字符串 `P-256` 参与构建曲线参数）。
  - **规格断言**：MITM 叶证书密钥策略 = 默认 RSA-2048，可切换 EC P-256（配置驱动）。
- **根 CA 管理**（sub_48C0A0，0x48C0A0）：
  1. 删除既有 `"HTTP DEBUGGER CA for DEBUG ONLY"` 根证书（统计并以 `"Deleted %lu HTTP Debugger root certificate(s) before reimport."` 记录）；
  2. 导入 CA 证书文件（`"HTTP DEBUGGER CA for DEBUG ONLY 4.cer"`，0x833088；历史版本 3.cer/0x8337E4）；
  3. 复核导入结果（`"Root certificate import did not leave an HTTP Debugger certificate in LocalMachine\Root."`，0x834C58）。
  - 目标存储：**`LocalMachine\Root`**（0x834AE4/0x834B74/0x834C58 错误串）。
- **规格断言**：CA 为私有根（subject 前缀 "HTTP DEBUGGER CA for DEBUG ONLY"，版本化 .cer 轮换），安装到机器级受信任根；重导入采用"先删后装再校验"流程。
- **待动态确认**：按 SNI 动态签发叶证书的调用链（已见 EVP 密钥生成与 SSLFilter 框架，未完整恢复 SNI→签发分支）。不过 `NegotiatedAlpn` 字段与 h2 状态机表明 TLS 终结+协议协商在服务内完成，与"动态签发"设计一致。

### F3 协议归一化框架（已验证框架级，细节部分）

- **ProtocolFilters 类清单**（RTTI，已验证）：
  - 基础：`PFObject`、`PFObjectImpl`、`PFStream`、`MFStream`、`IOB`、`MemoryStream`、`FileStream`、`PFHeader`、`ProxySession`、`Proxy`
  - 过滤器：`IFilterBase`、`HTTPFilter`、**`HTTP2Filter`**、**`WebSocketFilter`**、`SSLFilter`、`ProxyFilter`、`RawFilter`、`POP3Filter`、`SMTPFilter`、`FTPFilter`、`FTPDataFilter`、`NNTPFilter`、`XMPPFilter`、`IMAPFilter`
- **HTTP/2**：
  - 前言常量 `PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`（0x75E924）。
  - 前言状态机（sub_5088F0，0x5088F0）：状态 0 → 缓冲至 16 字节匹配 `PRI * HTTP/2.0\r\n` → 状态 1 → 24 字节完整前言 → 状态 2；每方向独立缓冲。
  - 帧循环（sub_50CBC0，0x50CBC0）：`while (buffered >= 9)` —— **9 字节帧头**（RFC 7540 固定帧头）→ 计算 `frame_len + 9` → 不足则等待 → 完整帧交 `loc_509750` 分发；方向由参数选择缓冲（`this+5` / `this+56`）。
  - **规格断言**：h2 解析 = 前言状态机 + 9 字节帧头增量解析 + 每帧分发，双向独立缓冲；与"stream 级事务"建模一致。
- **gRPC**：内容类型 `application/grpc`（0x8348F4）；JSON 字段 `IsGrpc/GrpcService/GrpcMethod/GrpcStatus/GrpcMessage/GrpcEncoding/GrpcAcceptEncoding`（0x831614 起）；头部名 `grpc-status`/`grpc-message`/`grpc-encoding`/`grpc-accept-encoding`。
  - **规格断言**：gRPC 经 content-type 识别；RPC 元数据（service/method/status/message/encoding）落入响应对象与事务对象（见 §4 偏移）。
- **SSE**：`text/event-stream`（0x834954）——内容类型识别存在；逐消息模型待动态确认。
- **WebSocket**：`WebSocketFilter` 类 + `Sec-WebSocket-Extensions` 字符串；升级判定细节待动态确认。
- **HTTP/1.1 代理**：`"CONNECT "`（0x75DD8C）、`"http/1.1"`（0x75E0BC）——CONNECT 隧道处理存在。

### F4 服务↔UI IPC：命名共享内存 + 事件驱动 + 流控（已验证）

- **命名内核对象**（字符串，已验证）：
  - `Global\HttpDebuggerIpcSettings`
  - `Global\HttpDebuggerIpcSettingsResult`
  - `Global\HttpDebuggerIpcEngineCommand`
  - `Global\HttpDebuggerIpcHttpNotification`
  - `Global\HttpDebuggerIpcConnectionInfo`
  - `Global\HttpDebuggerIpcHttpTransaction`（0x830EEC）
  - `Global\HttpDebuggerUiStarted`
- **机制**：`CreateFileMappingA` + `MapViewOfFile`（共享内存段）+ `CreateEventA/W`、`CreateMutexA`、`CreateSemaphoreA`、`WaitForSingleObject(Ex)`（同步与唤醒）。
- **IPC 控制器类**：`IPCControllerBase` / `IPCControllerClient` / `IPCControllerServer`（RTTI）。
- **流控错误串**（已验证）：
  - `HTTP transaction IPC write is still waiting for reader space. packetSize=%lu`（0x830DC0）
  - `IPC write returned partial packet. written=%lu, expected=%lu`
  - `IPC write gave up: no reader progress for %lu ms. packetSize=%lu, written=%d of %d`
  - `Settings IPC writer drain timed out; stopping the pending write.`
- **规格断言**：事务从服务推送到 UI 走**变长记录（packetSize）的共享内存环形缓冲**，写方等待 reader space 并设超时；记录为"事务 JSON 文档"（见 F5）。
- **对 FlowLens 的含义**：FlowLens 用 axum+SSE 替代该 IPC（架构更简单），但需保留"变长记录 + 背压 + 超时失败可观测"的语义（SSE 天然满足）。

### F5 事务 JSON Schema（已验证字段集）

序列化函数位于 0x45F510–0x4605C0（IDA 未自动定义，已用 `add_func` 界定边界后取得反汇编级证据）。字段与目标对象偏移映射如下（`tx` = 事务对象；`resp` = 响应对象）：

| JSON 字段 | 来源偏移 | 类型推断 | 证据地址 |
|---|---|---|---|
| `Status` | resp+0x50 | string | 0x45FEFC |
| `User` | tx+0x54 | string | 0x45FF13 |
| `IpAddr` | tx+0x8C | string | 0x45FF44 |
| `Is64Bit` | tx+0x84 | bool/int | 0x45FF5E |
| `IsClient` | tx+0x88 | bool/int | 0x45FF77 |
| `Timings` | 构造（冒号连接数值序列） | string | 0x4600D8（语义待动态确认） |
| `RequestRawSize` | tx+0xE8 | u32 | 0x46012A |
| `RequestUnzipSize` | tx+0xEC | u32 | 0x460143 |
| `ResponseRawSize` | resp+0x80 | u32 | 0x46015C |
| `ResponseUnzipSize` | resp+0x84 | u32 | 0x460175 |
| `ProtocolVersion` | tx+0xAC | u32 | 0x46018E |
| `ConnectionId` | tx+0xA8 | u32 | 0x4601A7 |
| `StreamId` | 局部计算 | u32 | 0x4601C0 |
| `NegotiatedAlpn` | tx+0xF4 | std::string | 0x4601D6 |
| `IsGrpc` | tx+0x10C | bool/int | 0x4601F0 |
| `GrpcService` | tx+0x110 | std::string | 0x460209 |
| `GrpcMethod` | tx+0x128 | std::string | 0x460223 |
| `GrpcStatus` | resp+0x90 | string | 0x46023D |
| `GrpcMessage` | resp+0xA8 | std::string | 0x460257 |
| `GrpcEncoding` | tx+0x140 | std::string | 0x460271 |
| `GrpcAcceptEncoding` | tx+0x158 | std::string | 0x46028B |
| `RequestMessageCount` | tx+0x188 | u32 | 0x4602A5 |
| `ResponseMessageCount` | resp+0xF0 | u32 | 0x4602BE |

**结构推断**：字符串成员以 24 字节间隔排列（0x110→0x128→0x140→0x158），符合 MSVC x86 `std::string`（24 字节）布局；`IsGrpc` 位于 0x10C，恰好填补 `NegotiatedAlpn`(0xF4+0x18) 与 `GrpcService`(0x110) 之间。

其他相关键（证据未完整定位，状态：待动态确认）：
- `ResponseHeader`（0x832DC8）、`RequestHeaders`/`ResponseHeaders`/`ModifyHeaders`（0x832E9C/0x832EBC/0x832ECC）——响应/请求明细与"修改头"规则结构。
- `:method`（h2 伪头处理）、`x-exhdr-method`（私有头）。

### F6 事务外部文件布局（已验证命名，已验证写入）

- 命名（0x830A40–0x830AE0）：
  - `_response_trailers.txt`
  - `_response_metadata.txt`
  - `_response_content.dat`
  - `_response_header.txt`
  - `_request_metadata.txt`
  - `_request_content.dat`
  - `_request_header.txt`
- 写入方式：`"wb"`（0x460423/0x4604A9 调用点）+ `"%Y-%m-%d"`（0x45F989，按日期组织目录）。
- **规格断言**：每事务以"元数据 + 头 + 内容（.dat）+ trailers"外置文件存储（正文与头分离），与"SQLite 索引 + 外置 Blob"设计同构。
- **对 FlowLens 的含义**：SQLite 索引 + Blob 外置的选择被原版实现佐证；注意原版把 header 也外置为文件，FlowLens 可在 DB 内保留小 header、仅外置大 body（更优）。

### F7 私有伪头（已验证字符串，语义待确认）

- `X-EXHDR-RAW-CONTENT-SIZE` / `x-exhdr-raw-content-size`（0x75DED0/0x75E9F8）——内部过滤器层间传递原始内容大小的私有头。
- **对 FlowLens 的含义**：不复刻；若未来抓取涉及该头的上游流量，按普通头展示即可，不当作公开协议。

### F8 其他观察（已验证）

- `WTSQuerySessionInformationA/W` + `SESSIONID: ` 字符串 → 会话/进程归属信息收集（用于 `User`/`IsClient` 等字段）。
- `CreateProcessW` → 服务拉起子进程（UI/助手），具体用途待动态确认。
- `PeekNamedPipe` → 存在管道使用（可能用于 UI 启动探测或辅助通道）。

---

## 4. 候选结构体（字段偏移 + 置信度）

| 结构体 | 字段（偏移） | 依据 | 置信度 | 状态 |
|---|---|---|---|---|
| `TransactionRecord`（tx） | User@0x54, IpAddr@0x8C, Is64Bit@0x84, IsClient@0x88, ConnectionId@0xA8, ProtocolVersion@0xAC, RequestRawSize@0xE8, RequestUnzipSize@0xEC, NegotiatedAlpn@0xF4(std::string), IsGrpc@0x10C, GrpcService@0x110, GrpcMethod@0x128, GrpcEncoding@0x140, GrpcAcceptEncoding@0x158, RequestMessageCount@0x188 | 0x45F510 序列化器（反汇编级） | 高 | 已验证 |
| `ResponseRecord`（resp） | Status@0x50(string), ResponseRawSize@0x80, ResponseUnzipSize@0x84, GrpcStatus@0x90(string), GrpcMessage@0xA8(std::string), ResponseMessageCount@0xF0 | 同上 | 高 | 已验证 |
| `TransactionJsonDoc` | 23 个字段（§F5 表） | 序列化函数 | 高 | 已验证 |
| `IPCController` | 共享内存段句柄、事件/信号量、写指针、读指针、packetSize 流控状态 | IPC 错误串 + CreateFileMapping 导入 + RTTI | 中 | 待动态确认（布局细节未恢复） |
| `PFHeader` | 协议过滤器专用头结构 | RTTI + `headerSize too small`（0x848D40） | 低 | 待动态确认 |
| `NFEvent` / `NFEventOut` | nfapi 事件对象 | RTTI | 中 | 仅框架已知（nfapi 公开 SDK） |
| `ProxySession` | 代理会话（每连接状态） | RTTI | 低 | 待动态确认 |

---

## 5. 规格断言汇总（工程结论）

| # | 断言 | 状态 |
|---|---|---|
| S1 | 无代理捕获 = 静态 nfapi + `netfilter2.sys`（win32/x64 双版本），服务以 CreateServiceA 注册并启动；事件经 nfapi 回调进入协议管线 | 已验证 |
| S2 | TLS 终结使用静态 OpenSSL；叶密钥默认 RSA-2048，可切 EC P-256（配置位 0x10）；根证书为私有 CA，安装到 `LocalMachine\Root`，采用"删除→导入→校验"流程 | 已验证（SNI 动态签发细节待动态确认） |
| S3 | 协议过滤器框架含 HTTPFilter/HTTP2Filter/WebSocketFilter/SSLFilter 等；h2 = 前言状态机（0→1→2）+ 9 字节帧头增量解析 + 帧分发，双向独立缓冲 | 已验证 |
| S4 | gRPC 以 `application/grpc` 识别；service/method/status/message/encoding 进入事务/响应对象；有请求/响应消息计数 | 已验证 |
| S5 | SSE 以 `text/event-stream` 识别 | 已验证（字符串级） |
| S6 | 服务→UI 事务推送 = 命名共享内存（`Global\HttpDebuggerIpc*`）+ 事件/信号量 + 变长记录（packetSize）+ 背压等待与超时放弃 | 已验证 |
| S7 | 事务 JSON 文档含 23 个字段（§F5），含计时、字节大小、连接/流 ID、ALPN、gRPC 元数据 | 已验证 |
| S8 | 每事务外置文件：metadata/header/content(.dat)/trailers，按日期目录组织，`wb` 写入 | 已验证 |
| S9 | 私有伪头 `x-exhdr-raw-content-size` 为内部层间传递，非公开协议 | 已验证（字符串） |
| S10 | 按 SNI 动态签发叶证书 | 待动态确认 |

---

## 6. 对 FlowLens 设计的影响

| 发现 | 对 FlowLens 的决策影响 |
|---|---|
| F1 nfapi + netfilter2.sys | 确认首版不做无代理；`CaptureSource` trait 的 `Capabilities.process_attribution` 等字段按 nfapi 事件模型设计 |
| F2 OpenSSL + LocalMachine\Root CA | rcgen+rustls 方案不受影响；FlowLens 明确用**用户级钥匙串/专用 CA** 而非机器级根（更安全），文档说明差异 |
| F3 ProtocolFilters/HTTP2Filter/WebSocketFilter | 佐证"协议分派过滤器"分层；FlowLens 的 Normalizer 按协议分派实现（与规划一致） |
| F4 共享内存 IPC + 背压 | FlowLens 用 axum REST+SSE 替代；SSE 需带背压/心跳/超时语义 |
| F5 事务 JSON schema | 直接作为 FlowLens `Transaction` 的字段对齐参照（ConnectionId/StreamId/ALPN/Grpc* 全部纳入） |
| F6 外置文件布局 | 佐证"索引 + 外置 Blob"；FlowLens 采用 SQLite 存头部、Blob 存大 body |
| F9 CA 版本化 | FlowLens 提供 CA 轮换（revoke + regenerate）流程，与规划 §6-Q4 一致 |

---

## 7. 未解决与下一批次

**本报告未完成（待动态确认）**：
1. SNI → 叶证书签发的完整调用链（`SSLFilter` 内部）。
2. `Timings` 字符串的精确阶段切分（冒号连接数值序列语义）。
3. WebSocket 升级判定的具体头组合与帧级事务映射。
4. SSE 逐消息 offset 的生成方式。
5. IPC 环形缓冲的精确布局（头结构、读写指针、包长字段）。

**下一批次目标**：
- `HTTPDebuggerMcp.exe`：MCP transport/单客户端/同账户约束（规划 §3.1）。
- `HTTPDebuggerUI.exe`：8 个 MCP 工具 schema、脱敏行为、会话文件结构、导出格式。

---

## 附录 A：关键地址索引

| 地址 | 内容 |
|---|---|
| 0x5088F0 | HTTP/2 前言状态机 |
| 0x50CBC0 | HTTP/2 帧循环（9 字节帧头） |
| 0x45F510 | 事务 JSON 序列化函数（0x45F510–0x4605C0） |
| 0x48C0A0 | CA 删除→导入→校验流程 |
| 0x4C2450 | OpenSSL EVP 密钥初始化（RSA-2048 / EC P-256） |
| 0x4C6D50 | SSLDataprovider 全局锁初始化 |
| 0x452470 / 0x452B20 | IPC 写/读控制器 |
| 0x75E924 | h2 前言常量 |
| 0x834C58 | CA 导入校验错误串 |
| 0x830EEC | `Global\HttpDebuggerIpcHttpTransaction` |
| 0x830DC0 | IPC 背压错误串 |
| 0x830A40–0x830AE0 | 事务外置文件名族 |
| 0x831588 | `Timings` 字段 |
| 0x831614–0x831684 | gRPC 字段族 |
| 0x8348F4 / 0x834954 | `application/grpc` / `text/event-stream` |
| 0x8566E0+ | nfapi RTTI |
| 0x856744 | `NetFilterHelper` RTTI |

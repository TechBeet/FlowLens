# 01 概览：二进制布局、导入与静态库

## 1. 段表（已验证）

| 段 | 起址 | 止址 | 权限 | 说明 |
|---|---|---|---|---|
| `.text` | 0x401000 | 0x756000 | R+X | 代码（含静态链接库） |
| `.idata` | 0x756000 | 0x7564D8 | R | 导入表 |
| `.rdata` | 0x7564D8 | 0x848000 | R | 只读数据/字符串/RTTI |
| `.data` | 0x848000 | 0x85B000 | R+W | 全局变量 |
| `.rsrc` | 0x85B000 | 0x85C000 | R | 资源 |

- PE 入口：`start @ 0x72124F`（CRT 启动；非服务入口）。

## 2. 动态导入（301 项，模块级）

| 模块 | 关键函数 | 子系统含义 |
|---|---|---|
| `WS2_32` | socket/accept/bind/connect/send/recv/select/`WSAIoctl`/getsockname/getpeername | 自建 TCP 端点（代理/隧道/环回） |
| `KERNEL32` | `CreateFileMappingA`、`MapViewOfFile`、`UnmapViewOfFile`、`CreateEventA/W`、`CreateMutexA`、`CreateSemaphoreA`、`WaitForSingleObject(Ex)`、`DeviceIoControl`、`CreateProcessW`、`PeekNamedPipe` | IPC 共享内存 + 驱动 IOCTL + 进程 |
| `KERNEL32` | `CreateServiceA/W`、`OpenSCManagerA`、`StartServiceA`、`DeleteService` | 驱动服务部署 |
| `ADVAPI32` | `CryptCreateHash`、`CryptSignHashW`、`CryptSetHashParam`、`RegSetValueExA`、`RegQueryValueExA/W` | 证书哈希/签名、注册表 |
| `CRYPT32` | `CertOpenSystemStoreA/W`、`CertAddEncodedCertificateToStore`、`CertSetCertificateContextProperty`、`CertFindCertificateInStore`、`CertEnumCertificatesInStore`、`CertGetCertificateChain`、`CertVerifyCertificateChainPolicy`、`PFXExportCertStoreEx`、`CertDeleteCertificateFromStore`、`CertGetNameStringA` | 证书库（LocalMachine\Root 等） |
| `USER32`/`SHELL32`/`SHLWAPI`/`PSAPI`/`VERSION` | 常规 | 辅助 |

## 3. 静态链接库（已验证）

| 库 | 证据 | 用途 |
|---|---|---|
| **NetFilter SDK（nfapi）** | RTTI：`NFEvent`、`NFEventOut`、`EventQueue<NFEvent>`、`ThreadJob`、`ThreadJobSource`、`AutoLock`、`AutoUnlock`；符号 `NetFilterHelper`、`NetFilterEventHandler`、`EngineCommandObserver`、`SettingsObserver`；字符串 `NetFilterSDK`（0x75CBFC） | 无代理捕获（用户态 SDK） |
| **OpenSSL** | CRYPTOGAMS 汇编标记、`OPENSSL_init_ssl`、源码路径 `C:\projects\projectsJ\nfsdk\protocolfilters\sources\openssl\...`；TLS 1.3、QUIC 代码 | TLS/MITM 引擎 |
| **tinyxml2** | RTTI `tinyxml2::XMLDocument` 等 | XML 配置/会话解析 |
| **zlib / zstd / brotli 相关** | `ZSTD_buildSeqTable`（0x51E670）等 | 响应体解压（对应 `*UnzipSize` 字段） |
| **varint 长度解析器** | 0x450E70 区域：7/16/64 位长度与“最小字节”校验（错误串 `The minimal number of bytes MUST be used...`），用于 WebSocket 帧长度（非 CBOR，全二进制无 cbor 串） | 长度字段解析 |

## 4. ProtocolFilters 框架类清单（RTTI，已验证）

- 基础：`PFObject`、`PFObjectImpl`、`PFStream`、`MFStream`、`IOB`、`MemoryStream`、`FileStream`、`PFHeader`、`ProxySession`、`Proxy`
- 过滤器：`IFilterBase`、`HTTPFilter`、`HTTP2Filter`、`WebSocketFilter`、`SSLFilter`、`ProxyFilter`、`RawFilter`、`POP3Filter`、`SMTPFilter`、`FTPFilter`、`FTPDataFilter`、`NNTPFilter`、`XMPPFilter`、`IMAPFilter`
- IPC：`IPCControllerBase`、`IPCControllerClient`、`IPCControllerServer`
- nfapi：见 §3

> 说明：ProtocolFilters 是 netfilters.com 的通用协议过滤框架（含邮件/FTP 过滤器），HTTPDebugger 复用了其中 HTTP/HTTP2/WS/SSL 部分。

## 5. 统计

| 项 | 数量 |
|---|---|
| 函数 | 9,450（其中未命名 `sub_` 7,950） |
| 字符串 | 13,345 |
| 字符串引用 | 17,553 |
| 调用边 | 24,135 |
| 动态导入 | 301 |
| 应用消息字符串（0x82E000–0x850000） | 941 |

## 6. 构建特征

- 内部工程路径：`C:\projects\httpdebugger\sdk2\protocolfilters\sources\`（`ssldataprovider.cpp`、`sslfilter.cpp`）
- 第三方构建路径：`C:\projects\projectsJ\nfsdk\protocolfilters\sources\openssl\...`（NetFilter SDK 内置 OpenSSL 构建）
- PDB 名：`HTTPDebuggerMcp.pdb`（属 MCP 桥，见下一批次）

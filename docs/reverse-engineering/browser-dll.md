# Browser DLL（HTTPDebuggerBrowser.dll）逆向档案

> 结论：`HTTPDebuggerBrowser.dll` 是一个 **ATL ActiveX 控件 `vbWB Class`**，内部封装 IE WebBrowser 控件，并通过 **PassthroughAPP 协议直通** 模式注册临时 HTTP/HTTPS 协议处理器，在嵌入的浏览器内拦截请求/响应并触发事件给宿主（HTTP Debugger UI）。
> 生成日期：2026-12-12。

## 1. 目标身份

| 项 | 值 |
|---|---|
| 文件 | `C:\Program Files (x86)\HTTPDebuggerPro\HTTPDebuggerBrowser.dll` |
| 大小 | 579,072 字节（映像 0x92000） |
| 架构 | PE32（x86），基址 0x10000000 |
| MD5 | `e6164a2d285cb93e908630019ab67c2c` |
| SHA-256 | `31c408fd6020b41f66a3822152b599ecc2d1557a297ceb35bb421a2d803f6a87` |
| 导入 | KERNEL32、USER32、GDI32、OLEAUT32、ole32、ADVAPI32、urlmon、WININET、SHELL32 |
| 导出 | `DllCanUnloadNow`、`DllGetClassObject`、`DllRegisterServer`、`DllUnregisterServer` |

## 2. COM 注册（`DllRegisterServer` 注册脚本 @ 0x10080790）

```text
HKCR\VbMHWB.vbWB.1 = 'vbWB Class'   CLSID = {20247C83-3429-47B1-817F-C99F29D2BF3A}
HKCR\VbMHWB.vbWB   = 'vbWB Class'   CLSID 同上, CurVer = .1
HKCR\CLSID\{20247C83-3429-47B1-817F-C99F29D2BF3A}
    ProgID = VbMHWB.vbWB.1
    VersionIndependentProgID = VbMHWB.vbWB
    Programmable / Control / Insertable
    InprocServer32 = <module>   ThreadingModel = Apartment
    ToolboxBitmap32 = <module>, 101
    MiscStatus = 131473
    TypeLib = {33658027-1004-4E1E-8D35-C9146DF87919}
    Version = 1.0
```

- **CLSID**：`{20247C83-3429-47B1-817F-C99F29D2BF3A}`（类常量 @ 0x10060C30）
- **TypeLib LIBID**：`{33658027-1004-4E1E-8D35-C9146DF87919}`（@ 0x10060C10）
- 注册实现：`DllRegisterServer` @ 0x1000BE80 → `sub_1000A53B(1,0)`（ATL 模块注册）。
- `DllGetClassObject` @ 0x1000BDE1 → `sub_10007973`：遍历 ATL 对象映射（36 字节/项），`IsEqualGUID` 匹配 CLSID 后调用类工厂 `CreateInstance`。
- `DllCanUnloadNow` @ 0x1000BDD5：`lock count != 0 ? S_FALSE : S_OK`。

## 3. 角色与实现

- ATL 控件类：`CComCoClass<CvbWB, CLSID_vbWB>`（RTTI），事件接口 `DIID__IvbWBEvents`，类型库 `LIBID_VBMHWBLib`。
- 宿主侧通过连接点接收事件：`IConnectionPointImpl<CvbWB, IID_IPropertyNotifySink, …>`、`IPropertyNotifySinkCP`。
- 内部是 **IE WebBrowser 控件宿主**（窗口类 `Internet Explorer_Server`、`Shell DocObject View`、`Shell Embedding`），实现 WebBrowser 宿主接口来观察网络行为。

### 3.1 协议直通（核心抓包机制）

DLL 静态链接 **PassthroughAPP**（开源 ATL 协议直通库），RTTI 证据：

| 类（RTTI） | 地址 |
|---|---|
| `PassthroughAPP::IPassthroughObject` | 0x1007E008 |
| `PassthroughAPP::IInternetProtocolImpl` | 0x1007E02C |
| `PassthroughAPP::IInternetProtocolSinkImpl` | 0x1007E060 |
| `CInternetProtocolSinkTM<...>` | 0x1007E098 |
| `CInternetProtocol<CustomSinkStartPolicy<WBPassthruSink>, ...>` | 0x1007E3A8 |
| `CustomSinkStartPolicy<WBPassthruSink>` | 0x1007E438 |
| `CInternetProtocolSinkWithSP<WBPassthruSink, ...>` | 0x1007E4A0 |
| `CComObjectSharedRef<WBPassthruSink>` | 0x1007E510 |
| `CComClassFactoryProtocol` | 0x1007E558 |

- 通过 `RegisterHTTPprotocol` / `RegisterHTTPSprotocol`（控件方法）把自身注册为**临时 http/https 协议直通处理器**；WebBrowser 内所有 http(s) 导航都会经过 `WBPassthruSink`。
- 同时实现 WinINet/UrlMon 观察接口（RTTI）：
  - `IHttpNegotiate`（0x1007DDB4）——`BeginningTransaction` / `OnResponse`，可增删请求头、读取响应头；
  - `IWinInetInfo`（0x1007DDF8）、`IWinInetHttpInfo`（0x1007DE30）；
  - `IHttpSecurity`（0x1007DE14）→ `WBHttpSecurity`（0x1007E2F4）——HTTPS 证书/安全错误回调。

**数据流**：浏览器导航 → 临时协议处理器（PassthroughAPP）→ `WBPassthruSink`（请求开始/响应到达）→ 触发控件事件 → 宿主（HTTP Debugger UI）。**无命名管道 IPC**（本 DLL 不直接与 Svc 通信）。

### 3.2 事件/方法模型（TypeLib 帮助字符串，已验证）

| 类别 | 说明（原文要点） | 地址 |
|---|---|---|
| 协议-请求 | "Potocol Handler, fired before sending request to server and BeforeNavigate2." | 0x10084C22 |
| 协议-响应 | "Potocol Handler, fired after a response have been received from server." | 0x10084C72 |
| 请求头 | "Before sending request headers to server. Gives client a chance to add additional headers." | 0x10084AF6 |
| 首个响应 | "After receiving the first initial response from server." | 0x10084A96 |
| 下载 | "Fired before a download begins… bStopDownload… SendProgressEvents…" | 0x1008497E |
| 错误 | "Fires due to an ERROR_INTERNET_xxx or ERROR_HTTP_xxx…" | 0x10084BBA |
| 导航 | BeforeNavigate / DocumentComplete / NavigateComplete2 / WindowClosing 等 | 0x100843D6 起 |
| 隐私 | "Fired when an event … impacts privacy …" | 0x10084906 |
| 方法 | `RegisterHTTPprotocol` / `RegisterHTTPSprotocol` | 0x10083E04 / 0x10083E23 |
| 方法 | 显示 HTTPS 证书对话框（同 IE6 锁图标） | 0x100862DA |
| 方法 | 取消下载（用 uid） | 0x100861EA |
| 方法 | 设置注册表覆盖键（`HKCU/Software/…`） | 0x10084D42 |

## 4. 与 FlowLens 的关系

- 这是**旧版 IE/WebBrowser 的进程内集成**：把浏览器导航流量在 UI 进程内拦截并上报，不依赖内核驱动。
- 对 FlowLens（现代浏览器 + 显式代理/MITM）不是必须组件；但可作为"浏览器内嵌视图捕获"的参考实现（协议直通 + `IHttpNegotiate` 观察）。
- 不涉及 TCP 重定向或系统级捕获；与 `netfilter2.sys` 路径相互独立。

## 5. 关键地址

| 地址 | 内容 |
|---|---|
| 0x1000BDE1 | `DllGetClassObject` |
| 0x10007973 | 类工厂查找（ATL 对象映射） |
| 0x1000BE80 / 0x1000BE8F | `DllRegisterServer` / `DllUnregisterServer` |
| 0x1000BDD5 | `DllCanUnloadNow` |
| 0x10060C30 | CLSID `{20247C83-…}` 常量 |
| 0x10060C10 | LIBID `{33658027-…}` 常量 |
| 0x10080790 | 注册脚本字符串 |
| 0x1007DE70 / 0x1007DE94 / 0x1007DEB4 / 0x1007DF1C | `IInternetProtocolRoot/Protocol/Sink/Info` RTTI |
| 0x1007DDB4 / 0x1007DDF8 / 0x1007DE14 / 0x1007DE30 | `IHttpNegotiate` / `IWinInetInfo` / `IHttpSecurity` / `IWinInetHttpInfo` RTTI |
| 0x1007E3A8 / 0x1007E438 / 0x1007E4A0 / 0x1007E558 | PassthroughAPP 协议实现类 RTTI |

## 6. 证据与复现

- 原始证据：`docs/reverse-engineering/_raw_browser/`（本地，不入库）——4,143 函数、1,441 字符串、249 导入、400 函数反编译。
- 导出脚本：[tools/export_browser.py](tools/export_browser.py)。
- 复现：IDA 打开 DLL → 运行脚本（或 IDA CLI）→ 读取 `functions.txt` / `strings.txt` / `string_xrefs.txt` / `decomp/`。

## 7. 状态与边界

- **已完成**：身份/哈希、COM 注册（CLSID/ProgID/TypeLib）、角色判定、协议直通与观察接口清单、事件/方法模型、关键地址。
- **未逐函数记录**：PassthroughAPP 库内部实现（开源库，行为由公开源码定义）与 ATL 模板样板。
- **待补（可选）**：`WBPassthruSink` 各虚方法的具体地址映射；UI 侧对事件的消费逻辑（`HTTPDebuggerUI.exe` 批次）。

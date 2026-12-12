# 03 捕获引擎（nfapi）与规则引擎

## 1. nfapi 集成（已验证）

- **静态链接**：无动态 nfapi 导入；RTTI 提供类清单：
  - `nfapi::NFEvent`、`nfapi::NFEventOut`（事件对象）
  - `nfapi::EventQueue<NFEvent>`、`EventQueue<NFEventOut>`（事件队列）
  - `nfapi::ThreadJob`、`ThreadJobSource`（工作线程）
  - `nfapi::AutoLock`、`AutoUnlock`（锁守卫）
- 应用层封装：`NetFilterHelper`（含 `EngineCommandObserver`、`SettingsObserver` 内部类）、`NetFilterEventHandler`。
- 驱动交互：`DeviceIoControl`（IAT）由 nfapi 内部使用；驱动 `netfilter2.sys` 经服务部署（见 `02-service-lifecycle.md`）。
- 字符串 `NetFilterSDK`（0x75CBFC）由 `sub_4C2450` 引用。

**规格断言**：捕获路径 = netfilter2.sys（NDIS 过滤）→ nfapi 事件队列 → `NFEvent` 回调 → 应用层协议过滤器链。事件至少包含连接建立/数据收发/连接关闭三类（由 nfapi 公开 SDK 语义约束）。

## 2. 引擎初始化（`sub_4C2450`，0x4C2450）

- 调用 `sub_44EF90("NetFilterSDK")`（记录/初始化标记）；
- 密钥策略：
  - 若配置位 `flags & 0x10`：`strstr("P-256", ...)` → `loc_5A9CA0(0, 0, "EC", curve)` 生成 **EC P-256** 密钥；
  - 否则 `loc_5A9CA0(0, 0, &off_75CC14, 2048)` → **RSA-2048**；
- 随后通过 `sub_4C77D0` 读取 4 组参数描述符（`&off_75CC18`、`&off_75CC2C`、`&off_75CC3C`、`&off_75CC50`），对每组调用 `sub_4D52D0`/`sub_4D5430` 应用配置；全部成功后 `sub_4C5320` 完成初始化。

**修正说明（本轮）**：`off_75CC14` 不是字符串指针——其指向的数据为小整数/零化模板，`off_75CC18/2C/3C/50` 指向的数据块（0x63002F/0x78002F）并非可打印配置节名；该区域实际包含 **"RSA"** 类型串与全零参数模板（IDAPython `get_bytes(0x75CC10)` 可见 `...RSA\0...`）。它们是**二进制参数描述符**（推断为 OpenSSL 3 EVP 密钥类型/参数模板，供 `loc_5A9CA0` 消费），具体 API 映射待确认（见 `12-open-items.md`）。

### 2.1 引擎启动与停止（已验证）

- 启动：`0x48B560`（wmain `/run` 与 ServiceMain 共用）。函数开头先
  `DeleteFileA("ProtocolFiltersLog.txt")` 并引用 `stru_854B1C`，随后完成引擎/过滤器初始化。
- 停止：`0x48C160`（ServiceCtrlHandler 的 STOP 分支调用）：`loc_4B8950` → `sub_4BDC50` →
  `EnterCriticalSection(&stru_854B1C)` → 遍历/销毁会话表（`dword_854D10` 的红黑树/链表节点，0x48C1A6–0x48C1F4）→ 释放。证据：`_raw/engine_stop.asm`。
- 日志：引擎运行期写入 `ProtocolFiltersLog.txt`（工作目录）。

**规格断言**：引擎初始化时同时完成 TLS 密钥材料准备与过滤器配置装载；任一配置失败则引擎不可用（`this+24` 置 1 表示失败）。

## 3. 引擎命令分发（`sub_498020`，0x498020）

`switch (msg->type)`：

| case | 行为 | 证据 |
|---|---|---|
| 1 | 设置引擎字段 + 字符串（`this+448`/`this+452`） | 0x498020 |
| 2 | `loc_497E20`（未命名子处理） | 同上 |
| 3 | `sub_48C0A0`（CA 清理→导入→校验），并置原子标志 `this+544=1` | 同上；CA 见 `05-tls-ca.md` |
| 4 | `sub_4BDE00(5)` + `sub_4BDDB0("HTTP DEBUGGER CA for DEBUG ONLY")`（安装/删除 CA） | 同上 |
| 9 | `sub_4BEB40(0)` + `loc_48C8B0(1)`（启用） | 同上 |
| 0xA | `loc_48C8B0(0)`（停用） | 同上 |
| 0xB | 若 `this+500` 非空：`sub_49C8A0`、构造命令并 `sub_48F500`（重启/切换） | 同上 |
| 0xC | `sub_4BEB40(0)`（复位） | 同上 |

**规格断言**：UI→服务通过 `EngineCommand` 通道下发命令，命令类型 3/4/9/0xA/0xB/0xC 分别对应"重新导入 CA/清理 CA/启用/停用/重启/复位"。

## 4. 规则引擎初始化（`sub_46F000`，0x46F000）

- 遍历配置树：查找 `"HTTPDebuggerPro"` 节点 → 查找 `"RulesProfiles"` 节点；
- 若无 `RulesProfiles`：创建默认配置（多个标志置 1），命名 `"Main"`，并初始化一组规则处理器：
  - `loc_470C60`、`loc_471990`、`loc_472520`、`loc_473170`、`loc_473B90`、`loc_474A00`（六个规则组初始化器，对应不同规则类别，如 ModifyHeaders/AutoReply/Filter 等，具体映射待确认）；
  - `sub_477140`（未命名处理器）；
  - `sub_4755D0`（**Submitter/Auto-Reply 规则装载**）；
  - `loc_46E040`、`loc_46DD80`（收尾/校验）。
- 失败时置状态 4（`this+83=4`）并返回 0。
- 规则配置节点结构（推断）：配置树节点含 `+24` 子节点链、`+36` 链表 next、`+12` 名称字符串。

## 5. Submitter / Auto-Reply 记录（`sub_4755D0`，0x4755D0）

配置路径：`HTTPDebuggerPro` → `HttpSubmitter`。每条记录 **148 字节**：

| 偏移 | 字段 | 类型 |
|---|---|---|
| +0 | Name | std::string（24B） |
| +24 | Enabled | int |
| +28 | Method | std::string |
| +52 | Url | std::string |
| +76 | Header | std::string |
| +100 | Content | std::string |
| +124 | File | std::string |

读取项：`"Enabled"`、`"Name"`、`"Method"`、`"http://…"`（URL）、`"Header"`、`"Content"`、`"File"`。

**规格断言**：Submitter 规则 = 名称+启用+方法+URL+头+内容+文件；用于"重放/自动响应"类规则。

## 6. 规则配置命名（`sub_46DC40`，0x46DC40）

- 生成规则配置名 `"profile-<counter>"`（`sprintf("profile-%d")` 风格），用于新增规则配置的自动命名。

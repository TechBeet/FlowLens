# netfilter2.sys 驱动契约 — IOCTL / 数据面 / 事件格式（完整版）

> 目标：`C:\Program Files (x86)\HTTPDebuggerPro\drv2\x64\netfilter2.sys`（x64）
> 方法：IDA MCP（live 反编译/反汇编）+ 本地 pefile/capstone 字节级复核
> 状态：**静态逆向 + 动态验证完成**（IOCTL 契约 + 数据面 + 事件格式 + 回注协议；实测记录见 §14）
> 本文取代 `legacy/netfilter2-sys.md` 中被证伪的结论（更正表见 §11）。

---

## 0. 身份与定位（结论：原版第三方 SDK，非定制）

| 项 | 值 | 证据 |
|---|---|---|
| 文件 | 108,288 字节（0x1A700） | pefile |
| MD5 | `01fb01117f8b05657ee3592a76dcda25` | pefile/hashlib，与 IDA MCP 报告一致 |
| SHA-256 | `e18ea0af5a41d2b0fa35adb75de84c28511d295f453e44558dde3e5636c35d02` | IDA MCP `get_metadata` |
| Image base / size | `0x140000000` / `0x1E000` | 同上 |
| 版本资源 | FileDescription `NetFilter SDK WFP Driver`，InternalName `netfilter2.sys`，CompanyName `Windows (R) Win 7 DDK provider`，Copyright `NetFilterSDK.com` | .rsrc UTF-16（0x14001c1a0/0x14001c2e6） |
| PDB 路径 | `C:\projects\projectsJ\nfsdk\nfsdk\wfp\driver\msvc\Win8Release\X64\netfilter2.pdb` | 字符串 0x140014948 |
| WFP 对象名 | `NFSDK Sublayer` / `NFSDK Recv Sublayer` / `NFSDK Recv SublayerPROT` / `NFSDK Recv SublayerIP` / `NFSDK Provider` / `NFSDK Stream Callout` / `NFSDK Flow Established Callout` | UTF-16 字符串 0x140012eb0–0x140012f60 |
| Callout GUID | `dd38f7fc-d7bd-488b-9242-7d8754cde80d`（字符串 `SAMPLE_IDENTIFIER{...}` @ 0x14001c0b0） | .rdata |

**结论：这是 NetFilter SDK（NetFilterSDK.com）的 WFP 驱动原版二进制，属第三方静态库件（同 OpenSSL 定位），其价值是"语义参考 + 可直接复用的捕获后端"，不是重写目标。**

### 段表
| 段 | RVA | VSize | RawSize |
|---|---|---|---|
| .text | 0x1000 | 0x126EF | 0x12800 |
| .rdata | 0x14000 | 0x21FC | 0x2200 |
| .data | 0x17000 | 0x1C00 | 0xA00 |
| .pdata | 0x19000 | 0x1068 | 0x1200 |
| INIT | 0x1B000 | 0x904 | 0xA00 |
| .rsrc | 0x1C000 | 0x438 | 0x600 |
| .reloc | 0x1D000 | 0x282 | 0x400 |

函数总数（IDA）：231。入口 `start` @ 0x14001B070（INIT 段），`DriverEntry` @ 0x14000C580。

---

## 1. 部署与命名（运行时拼接，非固定 CtrlSM）

### 1.1 设备名 = `\Device\CtrlSM` + 服务名

`sub_140008200`（DriverEntry 初始化，0x14000C580 调用）尾部：

1. 从 `RegistryPath` 取 basename（最后一个 `\` 或 `/` 之后、`.` 之前）= **服务名**（0x1400085BF–0x140008675）。
2. `RtlCompareMemory(basename, L"netfilter2", 0x16)` → 若不等，置 `byte_140017D5C = 1`（"改名部署"标记，0x1400086AD–0x1400086E5）。
3. 设备名 = `RtlAppendUnicodeToString`(`\Device\CtrlSM` @ 0x140013010, basename)（0x1400086EB–0x140008704）。
4. 符号链接 = `\DosDevices\CtrlSM`（0x140013030）+ basename（0x14000870A–0x14000874A）。
5. `IoCreateDevice(DriverObject, 0, name, DeviceType=0x22, Characteristics=0x100, Exclusive=FALSE, &dev)`（0x14000877B）。
6. `IoCreateSymbolicLink(link, dev)`；失败则 `IoDeleteDevice`（0x1400087A7/0x1400087BA）。
7. 设备标志：清 `DO_DEVICE_INITIALIZING`，置 `DO_DIRECT_IO`（0x10）（0x1400087A0/0x1400087E4）→ **ReadFile/WriteFile 走 MDL，IOCTL 按各自 METHOD**。
8. `sub_14000C540(dev, RegistryPath)`：读本服务键 `seclevel` 值 → `sub_14000C2F0(dev, level)` 设置设备 DACL（0x1400087EF）。
9. 再读本服务键 `disabledcallouts` → `dword_140017D0C`（0x1400087F4–0x140008803）。

**DACL 语义**（`sub_14000C2F0` @ 0x14000C2F0）：level 位域 1=LocalSystem、2=Administrators、4=AuthenticatedUsers；为置位的每个主体加 `ACCESS_ALLOWED_ACE`，掩码 `0xC0010000`（= GENERIC_READ|GENERIC_WRITE|DELETE）；不设 seclevel 则不改 DACL（默认仅管理员可写）。

### 1.2 HTTP Debugger 侧的部署（HTTPDebuggerSvc.exe，32 位，交叉验证）

Svc 内存在**两条独立的部署/打开路径**（字符串与代码均双份，关系=主/备未完全复原）：

**(a) nfapi 标准路径（主路径，见 02-service-lifecycle.md）**：内嵌 nfapi 库的 `nf_registerDriver`（日志格式串 `nf_registerDriver returned %d for %s` @ 0x4337CC）注册服务，服务名 = **`HttpDebuggerSdk%u%u%u%u`**（模板 0x42FAC4/0x42FAD4，VA 0x8314C4/D4），Group=`NDIS`（0x357BAC）、DependOnService=`tcpip`（0x357BB4），驱动拷贝至 `%SystemRoot%\System32\drivers\`。

**(b) 直连路径（函数 `sub_4B4270`，VA 0x4B4270）**：
1. `sprintf("%s%s", "\\\\.\\CtrlSM", 服务名)`（模板 VA 0x7595DC/0x7595E8）→ `CreateFileA(..., OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS)`；失败则调 `sub_4B45B0`（安装/启动）后重试一次。
2. 成功后 `DeviceIoControl(h, 0x22019C, NULL, 0, &ver, 4, &ret, NULL)` 握手（VA 0x4B438F，[0x75630C]=DeviceIoControl）。
3. 服务名管理走 `SYSTEM\CurrentControlSet\Services\%s`（VA 0x759528）：`RegOpenKeyExA(HKLM, ..., KEY_QUERY_VALUE)`（[0x7560CC]）；候选名 **`aswstm`（0x7595F0）、`nisdrv`（0x7595F8）**；`sub_4B48B0(name)` 探测 **`360netmon`（0x759600）、`symnets`（0x75960C）** 服务键是否已存在（防与真实 AV 驱动撞名）；`sub_4B4040` 做 `Tag`（0x759614）/GroupOrderList（0x759618）/`DisableTaskOffload`（0x759688）/Group=`PNP_TDI`（0x357BBC）等键值设置。OS 版本分支（`OSVERSIONINFO` @ [ebp-0x2A4]，0x4B43F8）：握手失败时仅 Vista/7（major<6 或 6.x≤6.1）继续尝试 `nisdrv`，Win8+ 放弃本路径。

即：**若驱动以服务名 `aswstm` 部署，则用户态打开 `\\.\CtrlSMaswstm`，内核设备为 `\Device\CtrlSMaswstm`，符号链接 `\DosDevices\CtrlSMaswstm`**；两条路径最终都落到同一 `\Device\CtrlSM<ServiceName>` 命名协议（§1.1）。

### 1.3 兼容性探测名单（驱动侧）

驱动用 `ZwQuerySystemInformation(SystemModuleInformation)` 手工枚举内核模块（`sub_140011CB0` @ 0x140011CB0），并以格式串 `\Registry\Machine\SYSTEM\ControlSet001\services\%s`（0x140012C70）逐个探测下列服务键是否存在（`sub_14000C7B0`；webssx 探测结果存 `byte_140017D0A`）：

`klwfp.sys`、`klwtp.sys`（Kaspersky）、`nisdrv`、`symnets`（Norton）、`amoncdw8`、`amoncdw7`、`BdNet`、`fpnetcon`、`iwdmwfp`、`swi_callout`、`sntp`、`gpfltdrv`、`fsni`、`bdfwfpf_pc`、`bdfwfpf`（Bitdefender）、`BdDci`、`BdDci4`、`epfwwfp`、`epfwwfpr`（ESET）、`aswstm`（Avast/AVG）、`netfilter2`（自身）、`acsock`、`entstmg`、`entsagnt`、`DellOptimizer`、`webssx`

（UTF-16 字符串 0x140012C10–0x140012E90；`klwfp`/`klwtp` 同时也作为 WFP 模块名探测备选，见 §9。）

---

## 2. IRP 主分派（`sub_140007840` @ 0x140007840）

DriverEntry 将全部 28 个 MajorFunction 指到该函数（0x14000C5EC–0x14000C637），Unload=`sub_14000C750`。

| MajorFunction | 处理器 | 语义 |
|---|---|---|
| 0 CREATE | `sub_1400075B0` | 注册唯一客户端（§4.1） |
| 3 READ | `sub_14000ACA0` | 挂起 IRP 等事件（§4.2） |
| 4 WRITE | `sub_14000BFA0` | 命令包（§4.3） |
| 14 DEVICE_CONTROL | 0x140007887 起 | IOCTL 分派（§3） |
| 18 CLEANUP | `sub_140006B50` | 拆除客户端（§4.4） |
| 其余 | 0x140007950 | 直接 `STATUS_SUCCESS`、Information=0 完成 |

---

## 3. IOCTL 控制码全集

分派逻辑（0x140007887–0x1400078E1）：`IoControlCode`（IO_STACK_LOCATION+0x18）先特判 `0x220198` 与 `0x12C800`，其余在 `[0x22019C, 0x2201DC]` 范围走跳表（字节索引表 @ 0x140007A44，目标偏移表 @ 0x1400079FC，相对 image base）。**范围外一律 STATUS_SUCCESS + Information=0（静默忽略）。**

全部为 **METHOD_BUFFERED**（处理器读 `Irp->AssociatedIrp.SystemBuffer`，即 IRP+0x18；下文记 `BUF`；`a2+8`=OutputBufferLength，`a2+0x10`=InputBufferLength——`a2` 为驱动包装的栈位置结构）。

### 3.1 控制码总表（19 个有效码）

| 码 | 处理器 | InLen | OutLen | 一句话语义 |
|---|---|---|---|---|
| `0x12C800` | `sub_140008BB0` | 0 | ≥0x20 | 建立双共享内存环，输出 32B（§5.1） |
| `0x220198` | `sub_1400080C0` | ≥4 | 变长 | 按 PID 查进程映像路径（§3.2） |
| `0x22019C` | `sub_140007F30` | 0 | ≥4 | 协议版本，本驱动恒返回 u32=2（§3.3） |
| `0x2201A0` | `sub_14000B330` | ≥8 | 0 | 关闭流（u64 流 id） |
| `0x2201A4` | `sub_140006780` | ≥0x10 | ≥4 | 创建流上下文 → u32 句柄（§3.4） |
| `0x2201A8` | `sub_1400077D0` | ≥4 | 0 | 销毁流上下文（u32 句柄；0=全部） |
| `0x2201AC` | `sub_14000AF20` | ≥0xC | 0 | 关流并累计统计（§3.5） |
| `0x2201B0` | `sub_14000B110` | ≥0xC | 0 | 关流并清零统计（§3.5） |
| `0x2201B4` | `sub_140008B40` | ≥0x14 | 0 | 设置流阈值/限速参数（§3.6） |
| `0x2201B8` | `sub_140007F90` | ≥4 | ≥0x10 | 查询流统计 → 2×u64（§3.7） |
| `0x2201BC` | `sub_14000F6B0` | 0 | 0 | 清空过滤器/规则列表 A（0x53+0x283 混合列表） |
| `0x2201C0` | `sub_140006880` | ≥0x53 | 0 | 追加 0x53 字节 TCP 过滤器记录（§6.1） |
| `0x2201C4` | `sub_14000F7A0` | 0 | 0 | 清空列表 B（0x24A）并重算协议标志（§6.2） |
| `0x2201C8` | `sub_140006710`→`sub_14000E190`(r8b=1) | ≥0x24A | 0 | 追加 0x24A 连接记录（尾插） |
| `0x2201CC` | 同上(r8b=0) | ≥0x24A | 0 | 插入 0x24A 连接记录（头插） |
| `0x2201D0` | `sub_14000E320` | 0 | 0 | 清空列表 B（0x24A） |
| `0x2201D4` | `sub_140006810`→`sub_14000DC20`(r8b=1) | ≥0x283 | 0 | 追加 0x283 规则记录（尾插） |
| `0x2201D8` | 同上(r8b=0) | ≥0x283 | 0 | 插入 0x283 规则记录（头插） |
| `0x2201DC` | `sub_1400068F0`→`sub_14000DF70` | ≥0x283 | 0 | 追加 0x283 规则记录（另一变体，同列表 A） |

> **HTTP Debugger 实际只使用 6 个码**（HTTPDebuggerSvc.exe 中常量出现）：`0x12C800`、`0x22019C`、`0x2201A0`、`0x2201BC`、`0x2201C4`、`0x2201DC`。其余为 nfapi 完整协议面（HTTP Debugger 未用）。

返回码（除非注明）：成功 STATUS_SUCCESS(0)；长度不足 STATUS_INVALID_PARAMETER(0xC000000D)；坏句柄同 0xC000000D；环满/缓冲不足 STATUS_NO_MEMORY(0xC0000017)；资源不足 STATUS_INSUFFICIENT_RESOURCES(0xC000009A)。

### 3.2 `0x220198` — 查进程映像路径

- In：`{u32 pid}`；Out：UTF-16 路径 + NUL。
- 路径：`PsLookupProcessByProcessId` → `ObOpenObjectByPointer`(内核句柄) → 动态解析的 `ZwQueryInformationProcess`(class 27 = ProcessImageFileName) 两阶段取 `UNICODE_STRING`（`sub_14000C070` @ 0x14000C070）。
- OutLen < `Length+2` 时返回 `0xC0000017` 且 **Information = 所需字节数**（重试协议）。
- 拷贝经 `sub_140006530`（wchar 逐字拷贝），Information = 实际字节数（=Length+2）。

### 3.3 `0x22019C` — 版本/存活探测

Out ≥4 时写 `*(u32*)BUF = 2`，Information=4，恒 STATUS_SUCCESS（Out<4 也成功但无输出）。Svc 侧用它做握手（DeviceIoControl 成功且返回 4 字节即认为驱动可用，VA 0x4B4389 附近）。

### 3.4 `0x2201A4` / `0x2201A8` — 流上下文（nfapi flow）

- 创建：In `{u64 key0, u64 key1}`（取 12 字节：u64+u32，见 0x1400067B3 参数装载）→ Out `u32 handle`。
  实现：`sub_14000C830` @ 0x14000C830 — **0x58 字节**记录从 lookaside `0x140018480`（size 0x58, tag `FLT3`）取，键对写入记录+0x20/+0x28，句柄 = 递增序号 `dword_140018500`，挂入链表 0x140018450，哈希表 = `qword_140018440`（**3019 桶**，`sub_14000D180(3019)` 分配），条目上限 `dword_140018504 ≤ 0x100000`（1,048,576）。
- 销毁：In `{u32 handle}`；handle=0 时销毁全部（`sub_14000C980`，随后内部调 `sub_14000FEE0`/`sub_140011070` 清流/套接字关联）。

### 3.5 `0x2201AC` / `0x2201B0` — 关流（累计/清零统计）

In（12B）：`{u64 streamId, u32 flowHandle}`。处理器 `sub_14000AF20`/`sub_14000B110` → `sub_140010AB0` @ 0x140010AB0：
- 若 flowHandle ≠ 0 且流上下文表无此句柄 → 返回 0（放弃，仍 STATUS_SUCCESS）。
- 取流对象（`sub_14000FF50`，`qword_1400187C0` 哈希表，refcount ++@+0x374）。
- 置 `ctx+272 = flowHandle`、`ctx+280/288 = 0`。
- 0x2201AC（cmd 变体 A）：把流对象 `+296/+304`（收/发字节数）**累加**进流上下文记录（`sub_14000D0E0`：total += 值）；0x2201B0（变体 B）只把 `+296/+304` 读出后清零。
- 末尾统一 `sub_1400105D0`（流对象延迟释放：两个待处理链表清空、关联解除、归还 0x2A0 lookaside）。

### 3.6 `0x2201B4` — 设置流阈值

In（0x14B）：`{u32 flowHandle, u64 limitIn @+4, u64 limitOut @+0xC}` → `sub_14000CE40`：写入记录 +0x20（in 阈值）与 +0x28（out 阈值）。内部 `sub_14000CED0`/`sub_14000CFA0` 用它们决定"到达阈值后是否继续上报"（方向字节数计数 vs 阈值）。

### 3.7 `0x2201B8` — 查流统计

In `{u32 flowHandle}`；Out `{u64 totalIn, u64 totalOut}`（记录 +0x40/+0x48），Information=0x10。

### 3.8 `0x2201A0` — 关流（仅流对象）

In `{u64 streamId}`；`sub_14000FF50` 查流对象，置 `ctx+0xF3 = 1`（closed 标记）后 `sub_1400105D0` 释放。找不到返回 0xC000000D。

---

## 4. 数据面（非 IOCTL）：CREATE / READ / WRITE / CLEANUP

### 4.1 CREATE — 单客户端注册（`sub_1400075B0`）

- 自旋锁下检查 `word_140017D5D`：非 0 → **STATUS_INVALID_DEVICE_REQUEST(0xC0000010)**（已有客户端）；否则记录 `qword_140018280 = PsGetCurrentProcessId()`、`word_140017D5D = 1`。
- CLEANUP 将其置 `0x100`（高字节=清理中）→ 结束后清高字节。

### 4.2 READ — 事件通知（`sub_14000ACA0`）

- 要求 `Irp->MdlAddress`（**DO_DIRECT_IO**）且 `OutputBufferLength ≥ 8`。
- 挂到待答 IRP 链 `qword_140018250`（尾插，CancelRoutine=`sub_140006960`），`KeSetEvent(&Event@0x140018268)`，返回 STATUS_PENDING(0x103)。
- 系统线程 `sub_1400089D0`（见 §4.5）在事件触发后调 `sub_14000ADA0`：摘取一个挂起 IRP，把 `sub_140007AA0()` 的返回值（**u64 = 事件环写游标**，§5.2）写入用户缓冲前 8 字节，`Information=8`，STATUS_SUCCESS 完成。**一次 ReadFile 完成 = 一条事件已序列化进环，返回值是新游标**。取消时 STATUS_CANCELLED(0xC0000120)。

### 4.3 WRITE — 命令通道（`sub_14000BFA0`）

- 要求 MDL 且 `OutputBufferLength`（=写长度）≥8；`0xC000009A` 否则；无 MDL → 0xC000000D。
- 语义：**用户缓冲首 u32 = 命令总长度（字节）**；驱动据 `a1 < *(u32*)(命令区+12)+16` 校验后，从**环 2 的内核映射**（`qword_1400182B8` = ring2.kernVA）读命令执行（`sub_1400094B0` @ 0x1400094B0）。即：用户态先把命令写进环 2（用户 VA），再 `WriteFile(h, &totalLen_u32, 4..N, ...)` 通知。
- `Information` = 命令处理返回值（消耗字节数；0=失败/未知）。

**命令包头（16B，位于环 2）**：`{u32 cmd, u64 id, u32 len, u32 pad}`，随后 `len` 字节 payload。

### 4.4 CLEANUP — 全量拆除（`sub_140006B50`）

顺序：`sub_14000F5B0`（停采集）→ `sub_14000C980(0)`（销毁全部流上下文）→ 清客户端标记（`word_140017D5D=0x100`）→ `sub_14000FDF0` + `NdisWaitEvent(1000ms)` → `sub_140010950` → 逐个释放流对象链 `0x1400182E0`（`+0xDC` 标记+`sub_1400105D0`）→ `sub_1400069E0`（取消挂起 IRP）→ `sub_140010E40`/`sub_14000D3F0` → **`sub_140007EA0(&ring1)/(&ring2)` 释放双环** → 完成（STATUS_SUCCESS）→ 最后清 `word_140017D5D` 高字节。

### 4.5 系统线程

`sub_140008200` 创建 2 个 `PsCreateSystemThread` 线程（对象引用存 `0x140017D00`/`0x140017D50`，`ZwSetInformationThread` 后关闭句柄保留 PETHREAD 引用）：

- `sub_1400089D0`：`KeWaitForSingleObject(&Event@0x140018268)`（READ 挂起时 `KeSetEvent` 唤醒）→ 投递循环；`byte_140017D09` 置位时 `PsTerminateSystemThread` 退出。
- `sub_140008840`：`KeWaitForSingleObject(&Event2@0x1400182C8)`（初始化时创建的第二个通知事件）→ 清理/冲刷循环，同退出条件。

---

## 5. 共享内存双环（`0x12C800`）

### 5.1 建立与输出布局

`sub_140008BB0`：Out ≥0x20；两次 `sub_140007640(结构基址, size)`：

| 环 | 大小 | 用途 | 内核 VA 存于 | 用户 VA 存于 |
|---|---|---|---|---|
| ring1 | **6,553,600 B（0x640000 = 6.25MB）** | **事件流（驱动写，用户读）** | 0x140018298 | 0x140018290 |
| ring2 | **262,144 B（0x40000 = 256KB）** | **命令区（用户写，驱动读）** | 0x1400182A8+0x10=0x1400182B8 | 0x1400182B0 |

`sub_140007640`（0x140007640）：`MmAllocatePagesForMdl(0, MAX, 0, size)` → `MmMapLockedPagesSpecifyCache(kernel)` → `MmMapLockedPagesSpecifyCache(UserMode, index=1)`（映射进**调用进程**地址空间）→ 存 {MDL, userVA, kernVA, size} 四元组。释放 = `sub_140007EA0`（unmap 双侧 + free）。

**IOCTL 输出 32 字节（SystemBuffer）**：
```
+0x00 u64  ring1_userVA
+0x08 u64  ring1_size     (0x640000)
+0x10 u64  ring2_userVA
+0x18 u64  ring2_size     (0x40000)
```
（装配点 0x140008C53–0x140008C73。）建环成功后调 `sub_1400113E0`（冲刷 `qword_140018958` 链上遗留的流关联）。

### 5.2 ring1 事件记录格式

事件先入内核待发链（0x140018240，lookaside 0x1400181C0），`sub_140007AA0`（0x140007AA0）摘 1 条按类型序列化进 ring1（kernVA+游标），返回新游标（u64）。**事件头 16B**：

```
+0x00 u32  type
+0x04 u64  id       （流/连接 id，来自事件对象+0x18）
+0x0C u32  len      （payload 字节数；不含头）
+0x10 ..   payload[len]
```
游标按 `16+len` 递增；剩余空间不足 → STATUS_NO_MEMORY(0xC0000017)（事件留在链上等下次）。

**类型与 payload（`sub_140008CB0`/`sub_140008EE0`/`sub_140006EB0`/`sub_140007260`/`sub_140006D00`）：**

| type | len | payload（偏移自记录头 +0x10） | 语义（推断依据） |
|---|---|---|---|
| 0, 19 | 67 | `+0 u32 action, +4 u32 pid, +8 u8 role(1=accept 服务端 / 2=outbound 客户端), +9 u16(=2), +11 u16 family1, +13 u16 port1(BE), +15 4B v4a, +19 16B v6a, +35 u32(=0), +39 u16 family2, +41 u16 port2(BE), +43 4B v4b, +47 16B v6b, +63 u32(=0)` | **流上下文（已实测解码）**：role=2 时端点1=本地客户端、端点2=远端服务器；role=1 时端点1=本地监听/accept 套接字、端点2=远端客户端。family 2=IPv4/23=IPv6；同一回环连接会产生 role=2 与 role=1 两个流对象（双向各一） |
| 1 | 16 | `u64 @0, u64 @8`（会话对象 +312/+320） | 流关闭 + 双向字节计数 |
| 2, 3 | 变长 | **裸流数据**（无 chunk 框架）：`sub_140006EB0` 直接 `FwpsCopyStreamDataToBuffer0` 到 16B 记录头之后；大节点按 ≤0x2000 拆成多条同 id/type 的独立记录 | **流数据：type=2 入站（server→app）、type=3 出站（app→server）**；len=0 表示该方向 EOF/半关闭（实测连接关闭前出现） |
| 4, 5 | 0 | 无 | 用户态注入成功后的完成 ack（`sub_14000B4B0`） |
| 25, 27 | 0 | 无 | 流事件通知（27 出现在 FIN/暂停路径） |
| 8 | 34 | `u32 @0, u16 @4, u64 @6, u64 @14, u64 @22, u32 @30`（来自 0x1C0 记录 +56..+86） | 连接表项信息（0x24A 记录投递） |
| 9 | 16 | `u64 @0, u64 @8`（会话 +296/+304） | 连接字节数 |
| 0xA, 0xB | 变长 | 96B 定长 + 可选路径串(len@+0x64)+数据(len@+0x78)；总长 = 96+pathLen+dataLen | **原始数据报事件（含 IP 头重构信息；0xA=收 0xB=发）** |
| 0xC, 0xD | 0 | 无 | 数据报发送结果/错误 |
| 0x14 | 66 | `u32 @0, u32 @4, u16 @8, u64 @10, u64 @18, u64 @26, u32 @34, u64 @38, u64 @46, u64 @54, u32 @62`（连接对象 +52..+114） | 连接建立信息（五元组+方向+标志） |
| 0x1C, 0x1D | 变长 | `u64 @0, u64 @8, u32 @16, u16 @20, data[len]`（type 值 = 28/29） | 变长通知（含字符串数据） |

**消费协议（用户态，已实测更正）**：驱动序列化器 `sub_140007AA0` **每批都把游标清 0 重写 ring1**，`sub_14000ADA0` 把本批总字节数写入 ReadFile 输出缓冲。因此 `ReadFile(8B)` 返回值 = **本批写入 ring1[0..n) 的总字节数**（不是单调游标）。用户态应按 `[0, n)` 区间逐条解析 `{u32 type, u64 id, u32 len}` + payload。（旧文档"保存上次游标→[old,new)"是错的，会导致游标回退/解析垃圾。）

---

## 6. 过滤器 / 连接表 / 规则（0x53 / 0x24A / 0x283 记录）

三条内核列表（锁 `qword_1400186D0`）：

- **列表 A = 0x1400186E0**：0x53 TCP 过滤器（0x2201C0）+ 0x283 规则（0x2201D4/D8/DC，三者同表！分配器 `sub_14000E120`，lookaside 0x140018640 size 0x2A0）。
- **列表 B = 0x1400186C0**：0x24A 连接记录（0x2201C8/CC，分配器 `sub_14000E0B0`，lookaside 0x140018700 size 0x268）。清空 = 0x2201C4 / 0x2201D0。
- **列表 C = 0x140018780**：0x24A 连接记录（0x2201C8/CC 尾插目标，`sub_14000E190`），0x2201D0 清空。

> 注：0x2201C4 = 清列表 B + 重算 `dword_1400186D8` 协议标志（见 §6.2）。

### 6.1 0x53 记录（TCP 过滤器，0x2201C0）

`sub_14000DE80` 逐字段拷贝到 entry+0x10（payload 起）：

```
+0x00 u32 protocol        （6=TCP、17=UDP；0x2201BC 清表重算用）
+0x04 ..
+0x0D u16 addressFamily   （23 = IPv6）
+0x0F 16B  地址 #1（与 ::1 全零模板比较 → "any" 检测）
+0x2F 16B  地址 #2
+0x40 u64  （有符号：负值 → 协议标志 bit2）
+0x48 u64
+0x50 u16
+0x52 u8
```
（字段读取方：`sub_14000F7A0` @ 0x14000F8AA–0x14000F976。）

### 6.2 协议标志重算（`sub_14000F7A0`，0x2201C4）

清空列表 B 后遍历列表 A：`dword_1400186D8 |=` —
- 记录 protocol==6 → `|1`；且 family==23 且两地址之一非全零模板 → `|8`
- protocol==17 → `|2`
- `+0x40` 有符号负值 → `|4`

匹配器 `sub_14000EA90`（0x14000EA90）用 bit3(8) 决定 IPv6 快速路径（避免对 ::1 环回报事件）。

### 6.3 0x24A 连接记录（0x2201C8/CC）

`sub_14000E190`：整块 memcpy 0x24A → entry+0x10；随后若 `*(u16*)(payload+0x18) != 0` 且是 `L"s-1-"` 开头（`sub_14000E410` = SDDL SID 解析，`RtlValidSid` 校验）→ 二进制 SID 存 `entry+0x260`（payload+0x250）并把原字段清零。**已知字段：payload+0x18 起为宽字符串（进程路径或 `S-1-…` SID）**。

### 6.4 0x283 规则记录（0x2201D4/D8/DC — HTTP Debugger 主用）

`sub_14000DC20`（0x2201D4/D8）与 `sub_14000DF70`（0x2201DC）都整块拷 0x283 → entry+0x10；差异在插入位置（头/尾，r8b 参数）。`payload+0x53` 起为宽字符串（进程路径或 `S-1-…` SID，SID 解析后存 entry+0x298）。

**匹配语义**（`sub_14000EA90`，TCP 路径；全部字段 0 = 不限）：

| payload 偏移 | 类型 | 匹配目标 |
|---|---|---|
| +0x00 | u32 | 协议（须 0 或 6；本匹配器 TCP 专用） |
| +0x04 | u32 | 进程 PID（≠0 时须等于目标 PID） |
| +0x08 | u8 | 方向掩码（与流方向位域按位与） |
| +0x09 | u16 | 本地端口（网络序，精确） |
| +0x0B | u16 | 远端端口（网络序，精确） |
| +0x0D | u16 | 地址族（0=any、2=IPv4、23=IPv6） |
| +0x0F | 16B | 地址匹配 #1（v4 取前 4B，v6 取 16B） |
| +0x1F | 16B | 地址匹配 #2 |
| +0x2F | 16B | 第二组地址匹配 #1（`sub_14000EA90` 对端点2 调用 `loc_14000F370`） |
| +0x3F | 16B | 第二组地址匹配 #2 |
| +0x25B | u16 | 本地端口区间 low |
| +0x25D | u16 | 本地端口区间 high |
| +0x25F | u16 | 远端端口区间 low |
| +0x261 | u16 | 远端端口区间 high |
| +0x288(entry+0x298) | SID* | 用户 SID |
| +0x53 | wchar[] | 进程路径（去盘符后缀匹配）/ SID 字符串 |
| **返回** | u32 @ +0x4F | **action/filterId**（匹配成功时返回给分类逻辑） |

（字段偏移证据：0x14000EC3B–0x14000EE10；地址/掩码逐位比较的细节在 0x14000ED98 起的尾块，未逐位复原——标"部分验证"。）

**内建排除：设备持有进程的流量不会被捕获**。`sub_14000EA90` 开头：`if (!sub_140008AC0() || *(u32*)(flow+104) == (u32)sub_1400081C0()) return 0;`
- `sub_1400081C0()` 返回 `qword_140018280` = **打开设备（CREATE）的进程 PID**（`sub_1400075B0`：`qword_140018280 = PsGetCurrentProcessId()`；CLEANUP `sub_140006B50` 清零）。
- `flow+104` = 该流本地套接字的所属 PID。
- 因此**同一进程**（打开设备的那个）发起的连接/其上游连接自动不匹配任何规则 → 不产生事件、不被拦截。FlowLens 正是利用这一点：flowlens-svc 进程同时持有设备并运行 MITM 上游连接，上游连接天然豁免，不会形成捕获回环。

### 6.5 Svc 侧使用序列（HTTPDebuggerSvc.exe VA 0x4B93A0–0x4B94CA）

```
对每条规则记录（0x283B 数组）:
    若 [rec+0x53] 路径串长度>3 且第 2 字符 == L':' → memmove 去掉盘符（"C:\x" → "\x"）
DeviceIoControl(h, 0x2201BC, ...)                       # 清列表 A
对每条: DeviceIoControl(h, 0x2201DC, rec, 0x283, ...)   # 逐条追加
DeviceIoControl(h, 0x2201C4, ...)                       # 清列表 B + 重算协议标志
```

---

## 7. WRITE 命令集（`sub_1400094B0`）

命令头 `{u32 cmd, u64 id, u32 len}` + payload，全部在 ring2：

| cmd | 处理器 | 语义 |
|---|---|---|
| 2, 3 | `sub_1400098D0` | **流数据注入（实测确认）**：id=流句柄；payload=len 字节数据。cmd=3 → 注入方向 out（发，app→server），cmd=2 → 注入方向 in（收，server→app）。**WriteFile 返回值：成功 = `len+16`；流已关闭/被拒 = `0`（或错误）**。**每个 type 2/3 事件都必须按相同 id/方向回注相同数据**（驱动 BLOCK+ABSORB 吸收原数据），否则连接停滞。len=0 也有效（EOF/flush），但实测连接收尾无需回注零长事件 |
| 6, 7 | `sub_14000AF90` | **流暂停/恢复**：id=流句柄。cmd=6：若会话+100 bit2 置位则置 bit4；cmd=7：若 bit2&bit4 → 清 bit4 并对每条挂起项发完成事件（type 2）；`sub_140006EB0` 序列化时 SEND 事件被暂停位扣住 |
| 0xA, 0xB | `sub_140009E40` | **数据报发送**（0xA=收方向 0xB=发方向）：payload ≥0x25；id→套接字表；按模板分配 NBL（`FwpsAllocateNetBufferAndNetBufferList0`），写 UDP 头（端口/长度），`FwpsConstructIpHeaderForTransportPacket0` 或 `FwpsInjectTransport*Async0` 注入 |
| 0xE, 0xF | `sub_14000B180` | 套接字暂停/恢复（同 6/7，套接字对象 +52 位域） |
| 0x10 | （内联） | `sub_14000DA20(ring2+0x10, 1)` — 列表 B（0x24A）**启用** |
| 0x11 | （内联） | `sub_14000DA20(ring2+0x10, 0)` — 列表 B **停用** |
| 0x12 | （内联） | `sub_14000F5B0()` — 采集停止 |
| 0x13 | `sub_140009650` | 写流对象 `flow+100` 的动作/标志字（初步确认） |
| 0x14 | `sub_140009CC0` | （套接字控制，另一对象） |
| 0x15 | `sub_14000B3F0` | 置流对象 `flow+408 = 1/2`（初步确认） |
| 0x16 | `sub_14000B9F0` | 置 socket 对象 `+312 = 1`（初步确认） |
| 0x17 | `sub_14000B090` | 设流对象 `flow+248`（影响 cmd3 注入 flags 0x40000，初步确认） |
| 0x18 | （内联） | 返回 0x10 若 `sub_140010280(*(u32*)(cmd+4))` 成功（状态查询） |
| 0x1C, 0x1D | `sub_1400091A0` | （变长，原始包注入） |
| 其他 | — | 返回 0（WriteFile Information=0） |

> cmd 0x13–0x17 只做了字段级初判（标"部分验证"，处理器地址已列）；流数据路径不需要它们。

---

## 8. WFP 集成

- **动态 API 解析**：`sub_140011EF0` → `sub_140011F10`（0x140011F10）先用 `sub_140011CB0("fwpkclnt.sys")` 取模块基址，再 `sub_140011DD0`（手工 PE 导出表解析：e_lfanew→导出目录→按名匹配）解析 **50+ 个 Fwps/Fwpm 函数**存入 0x140018A80–0x140018BF8 指针表。能力级别 `dword_140017878 = 7~10`（RedirectHandle/FlowAbort 可用性探测）。
- **BFE 状态机**：`FwpmBfeStateGet0`==3（运行中）→ `sub_140005850`（打开引擎+注册 callout，34 个 UUID @ 0x1400178D0）；否则 `FwpmBfeStateSubscribeChanges0`（回调 `sub_14000C730`）等引擎上线。
- **6 个注入句柄**（`FwpsInjectionHandleCreate0`，0x14000851E–0x1400085B3）：`(STREAM,af=0)`、`(TRANSPORT,af=0)`、`(NETWORK,af=2)`、`(NETWORK,af=23)`、`(NETWORK,af=2)`、`(NETWORK,af=23)`（flags：1=STREAM、2=TRANSPORT、4=NETWORK）。
- **分类回调**（DriverEntry 后注册）：`sub_140001010`（传输层）、`sub_140001230`（0x24A 记录构建 + 0x44/0x45 判定，见 §11 更正）等。
- 早期行为：Win8+（6.2+）→ `PoolType=NonPagedPoolNx(0x200)`、`dword_1400178C4=0x40000000`（MM_PAGE_PRIORITY 高位）；否则旧池类型。

---

## 9. 内核对象布局速查

| 对象 | 大小 | lookaside/tag | 关键字段 |
|---|---|---|---|
| 流上下文（nfapi flow） | 0x58 | 0x140018480 / `FLT3`（链头 0x140018450） | +0x10 u32 句柄；+0x20/+0x28 阈值(in/out)；+0x30/+0x38 计数；+0x40/+0x48 总字节 |
| 流/会话对象 | **0x3C0** | 0x140018800 / `FLTT`（`sub_140010170`，0x1400101ED） | +0x10 LIST_ENTRY→挂起链；+0x3C 流 id；+0x64 事件 id；+0x98 计数；+0x374 refcount(u32)；+0x11C/0x128 收/发字节数；+0x190 数据长度 |
| 套接字/UDP 对象 #1 | 0x370 | 0x140018980 / `FLUU`（`sub_1400112D0`） | — |
| 套接字/UDP 对象 #2 | 0xA0 | 0x140018A00 / `FLUP`（`sub_1400112D0`） | — |
| TCP 过滤器/规则条目 | 0x2A0（有效 0x53/0x283） | 0x140018640 / `FLT3` | +0x10 起用户数据（§6.1/§6.4） |
| 连接记录条目 | 0x268（有效 0x24A） | 0x140018700 / `FLT3` | +0x10 起 0x24A 用户数据；entry+0x260 SID 指针 |
| 事件对象 | 0x28 | 0x1400181C0 / `FLTQ` | +0x10 u32 type；+0x18 u64 id；+0x20 ctx* |
| 池 tag 全集 | — | — | `FLT3`(0x33544C46 主)、`FLTQ`(0x51544C46, 0x28)、`FLUI`(0x49554C46, 0x28 @0x140018300)、`FLII`(0x49494C46, 0x18 @0x140018380)、`FLTT`(0x54544C46, 0x3C0)、`FLTP`(0x50544C46, 0x70 @0x140018880)、`FLUU`(0x55554C46, 0x370)、`FLUP`(0x50554C46, 0xA0)、`FLUD`(0x44554C46)、`FLUC`(0x43554C46) |

**哈希表（全部 3019=0xBCB 桶，`sub_14000D180(3019)` 分配）**：`0x140018440` 流上下文表；`0x1400187C0`+`0x1400187C8` 流对象双表；`0x140018940`+`0x140018948` 套接字双表。

**全局变量速查**：0x140018240 事件待发链；0x140018250 挂起 READ IRP 链；0x140018260/0x140018268 Event/锁；0x140018280 客户端 PID；0x140018288/0x1400182A8 双环四元组；0x1400182B8 ring2 内核 VA（命令读区）；0x140018298 ring1 内核 VA（事件写区）；0x1400182A0 ring1 大小；0x140018440 流上下文哈希表（3019 桶）；0x1400187C0 流对象哈希表；0x140017D5D 客户端状态字（低字节=占用，高字节=清理中）；0x1400186D8 协议标志。

---

## 10. FlowLens 影响（选型依据）

1. **复用该驱动**的完整契约已齐：单客户端模型（一个 Svc 进程独占）、CREATE→`0x12C800` 建环→`ReadFile`(8B) 收游标→ring1 解析事件→ring2 写命令+WriteFile 通知→CLEANUP 拆除。事件格式（§5.2）与命令格式（§4.3/§7）可直接编码。
2. 该驱动 = 原版 NetFilter SDK：若复用，等于依赖闭源第三方驱动（许可证与供应链风险，需评估 NetFilterSDK.com 授权条款）。
3. WinDivert 路线无需本契约，此文档降级为"参考实现语义"。
4. 自研 Rust WFP 驱动可直接抄本契约的事件/命令模型（16B 头 + 双环 + 游标通知是被验证可行的高吞吐设计）。

---

## 11. 对旧文档（legacy/netfilter2-sys.md）的更正

| 旧结论 | 更正 | 证据 |
|---|---|---|
| `FUN_140001010` 是 "IOCTL 主分派" | **错误**。IOCTL 分派在 `sub_140007840`（MajorFunction 分派）内；0x140001010 是 WFP 分类回调 | 0x140007840 反汇编 + 跳表 0x140007A44 |
| `FUN_140001230` = "IOCTL 0x44/0x45 分流处理器" | **错误**。0x44/0x45（68/69）是 callout/层 ID，出现在分类回调的数据判断里；0x140001230 是构建 0x24A 记录的分类回调 | sub_140001230 反编译（memset 0x24A + `*(_WORD*)a1 == 68`） |
| 设备名 `\Device\CtrlSM` 固定 | **不完整**。= `\Device\CtrlSM`+服务名（运行时拼接）；HTTP Debugger 部署名四选一（aswstm 等），打开 `\\.\CtrlSM<svc>` | §1.1/§1.2 |
| "IOCTL 0x44/0x45 控制码" | **不存在**。有效码全集见 §3.1 | 跳表全量复原 |
| 共享内存 IOCTL = 0x220194 | **错误**。= `0x12C800`（0x220194 落在默认分支=静默成功） | 0x140007893/0x140007898 |
| 流上下文 tag `FLT D`=0x33544C46 | tag 为 `FLT3`（0x33544C46 小端读出 "FLT3"） | 0x1400084E5 等 |
| 文件 SHA256 `056efdf7…` | 与实测不符：x64 实测 MD5 `01fb0111…` / SHA256 `e18ea0af…`，大小 **108,288** 字节 | 本地 hashlib 复核 |

---

## 12. 未完成 / 部分验证

- [x] 动态验证：服务 `FlowLensNf` 加载 netfilter2.sys，用户态 `\\.\CtrlSMFlowLensNf` 完成 握手→建环→catch-all 规则→流捕获→双向回注 全链路（§14）。
- [x] 流上下文 type 0/19 payload 字段实测解码（PID/role/双端点 IPv4+IPv6，§5.2）。
- [x] type 2/3 裸流数据 + 每批 `[0,n)` 读取 + cmd 2/3 回注语义（§5.2/§7）。
- [x] 设备持有进程 PID 内建豁免（§6.4）。
- [ ] cmd 0x13–0x17 细分语义（处理器已定位：`sub_140009650/9CC0/B3F0/B9F0/B090`；仅字段级初判）。
- [ ] 0x283 记录 IP 地址/掩码逐位比较细节（0x14000ED98 尾块）。
- [ ] 事件 type 的 nfapi 回调名映射（可用 SDK 公开文档 nfapi.h 对照编号）。
- [ ] win32 版（94KB）差异未比对（同源结论基于字符串/结构同构，未逐函数）。

## 13. 复现

- IDA MCP（live netfilter2.sys, base 0x140000000）：`check_connection`/`get_metadata`/`decompile_function`/`disassemble_function`/`list_strings`。
- 本地脚本（pefile+capstone，x64 驱动与 32 位 Svc 反汇编、跳表还原、UTF-16 字符串提取）：`_raw/nf_dis.py`（驱动）、`_raw/svc_dis.py`（Svc）。
- 关键哈希：见 §0。
- 用户态实现与实测探针：`crates/flowlens-netfilter/src/lib.rs`（设备/双环/事件解析/注入/FlowCtx）、`crates/flowlens-netfilter/examples/live_probe.rs`（纯回注探针）、`crates/flowlens-core/src/netfilter.rs`（捕获后端：明文镜像 + TLS MITM 隧道）。

---

## 14. 动态验证记录（2026-12-26 实测）

**服务/设备**：`sc create FlowLensNf type= kernel binPath= ...\netfilter2.sys` → 设备 `\\.\CtrlSMFlowLensNf`，握手 IOCTL `0x22019C` 返回 2。

**连接序列（已跑通）**：
1. `CreateFile("\\.\CtrlSMFlowLensNf")`（单客户端；CREATE 把 `qword_140018280` 设为当前进程 PID）
2. `DeviceIoControl(0x22019C)` 握手
3. `DeviceIoControl(0x12C800)` 输出 32B：ring1 VA/size、ring2 VA/size
4. `enable_capture_all_tcp`：`0x2201BC` 清列表A → `0x2201DC` 追加 catch-all TCP 规则（action=2 @ payload+0x4F）→ `0x2201C4` 清列表B + 重算协议标志
5. `enable_stream_capture`：ring2 写 cmd `0x10` payload `[1,0,0,0]` + WriteFile 8B 通知（启用列表B/连接记录）

**事件循环**：`ReadFile(8B)` 阻塞等待 → 返回本批总字节数 n → 解析 ring1 `[0, n)`；对每个 type=3 调 `inject_send(id, payload)`（cmd 3），每个 type=2 调 `inject_recv(id, payload)`（cmd 2）。

**实测观察**：
- loopback HTTP（`curl --noproxy '*' http://127.0.0.1:18099/test-local` → tiny_http 返回 `HELLO-FLOWLENS-RESPONSE`）：
  `[SEND] type=3 id=0xc2 "GET /test-local ..." inject=Ok(105)`；`[RECV] type=2 id=0xc3 同字节`；`[SEND] type=3 id=0xc3 "HELLO-FLOWLENS-RESPONSE" inject=Ok(39)`；`[RECV] type=2 id=0xc2 同字节`；curl 收到 200，服务器日志命中。
- **回环连接有两个流对象**（role=2 客户端流 + role=1 服务端流）：同一份字节在客户端流是 type3(发)/type2(收)，在服务端流是 type2(收)/type3(发)；两个流各自的事件都要回注，连接才能通。非回环（远端服务器）只有 role=2 一个流对象。
- **PID 豁免实测**：`flowlens-svc`（设备持有者）自己发起的上游 TLS 连接不产生任何事件，MITM 上游直连目标服务器无回环。
- **TLS 解密集成实测**：Chrome（无代理）访问 `https://example.com` / `https://www.python.org`，netfilter 后端把 TLS 流经内部回环 MITM 监听（`CONNECT ip:port` 前导 + 剥离 `200 Connection Established`）交给既有 `MitmProxy` 桥接：事件流出现 `type:"tls"`（sni=example.com, decrypted=true, process=chrome.exe）与 `type:"http"`（`GET / HTTP/2`、完整请求/响应头、engine=netfilter）。本地上游证书校验失败（自签名/CA-as-end-entity/名称不匹配）时，在应答客户端前回退为原样透传中继（客户端自己校验真实证书），不破坏原连接。
- 其他事件：type 0（67B，流上下文）、type 1（16B，关闭+字节计数）、type 4/5（注入完成 ack）、type 8（34B 连接表项，启动时列出已有连接）、type 9（16B 字节数通知）、type 27（FIN 附近）、零长 type 2/3（EOF 半关闭）。

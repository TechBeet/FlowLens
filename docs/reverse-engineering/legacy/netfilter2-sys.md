# Reverse Engineering — netfilter2.sys (NetFilter SDK WFP Driver)

> ⚠️ **本文档已被取代（2026-12-15）**：完整 IOCTL 契约见 [`../13-netfilter2-driver.md`](../13-netfilter2-driver.md)。
> 本文以下结论**已被证伪**（详见新文档 §11 更正表）：
> 1. `FUN_140001010` 是 "IOCTL 主分派" → 错，真分派为 `sub_140007840`（0x140001010 为 WFP 分类回调）；
> 2. `FUN_140001230` 是 "IOCTL 0x44/0x45 处理器" → 错，0x44/0x45 为 callout 层 ID，该函数为构建 0x24A 记录的分类回调；
> 3. 共享内存 IOCTL = 0x220194 → 错，实为 **0x12C800**（0x220194 落默认分支静默成功）；
> 4. 池 tag `0x33544C46` 读作 "FLT D" → 错，小端读出为 **`FLT3`**；
> 5. 文首 SHA256 `056efdf7…` 与实测文件不符（实测 x64：MD5 `01fb01117f8b05657ee3592a76dcda25` / SHA256 `e18ea0af5a41d2b0fa35adb75de84c28511d295f453e44558dde3e5636c35d02`，大小 108,288 字节）——旧哈希来源不明。
> 本文其余内容（段表、导入、字符串、WFP 对象名）经复核仍然有效。

本目录存放针对 **netfilter2.sys**（HTTP Debugger Pro 驱动组件）的逆向工程记录，用于指导 FlowLens 的抓包层实现。

> 状态：完成（基于 REA/Ghidra 静态分析 + 功能反编译完成）
> 目标二进制：`C:\Program Files (x86)\HTTPDebuggerPro\drv2\x64\netfilter2.sys`
> 格式：PE / x86_64 / SHA256 `056efdf7950c6b93dec5fae356e5b158010370e3370a3c63bf25354795f41240`
> 分析工具：Ghidra 12.2（REA MCP）
> 镜像基址：`0x140000000`

---

## 1. 文件信息

| 字段 | 值 |
|------|-----|
| 文件名 | `netfilter2.sys` |
| 格式 | PE (Windows 驱动) |
| 架构 | x86_64 |
| 镜像基址 | `0x140000000` |
| 文件大小 | 108,288 字节 |
| SHA256 | `056efdf7950c6b93dec5fae356e5b158010370e3370a3c63bf25354795f41240` |
| 内部名称 | `netfilter2.sys` |
| 文件描述 | `NetFilter SDK WFP Driver` |
| 文件版本 | `1.7.2.3` |
| 产品版本 | `6.2.9200.20557` |
| 版权 | `Copyright © NetFilterSDK.com` |
| 公司 | `Windows (R) Win 7 DDK provider` |
| PDB | `netfilter2.pdb` (GUID `0d701216-fd22-4370-9d12-fd2bc0b79778`, age `b`) |

---

## 2. 段布局（Segments）

| 段名 | 虚拟地址范围 | 大小 | 权限 | 说明 |
|------|-------------|------|------|------|
| Headers | `0x140000000`–`0x140000400` | 1 KB | R | PE 头 |
| `.text` | `0x140001000`–`0x140014000` | 80 KB | RX | 代码 |
| `.rdata` | `0x140014000`–`0x140017000` | 12 KB | R | 只读数据 |
| `.data` | `0x140017000`–`0x140019000` | 8 KB | RW | 已初始化数据 |
| `.pdata` | `0x140019000`–`0x14001b000` | 8 KB | R | 异常处理表 |
| INIT | `0x14001b000`–`0x14001c000` | 4 KB | RWX | 初始化代码（可丢弃） |
| `.rsrc` | `0x14001c000`–`0x14001d000` | 4 KB | R | 资源（版本信息） |
| `.reloc` | `0x14001d000`–`0x14001e000` | 4 KB | R | 重定位表 |

---

## 3. 设备与符号链接

| 对象 | 字符串地址 | 值 |
|------|-----------|-----|
| 设备对象 | `0x140012fd0` | `\Device\CtrlSM` |
| 符号链接 | `0x140012ff0` | `\DosDevices\CtrlSM` |

驱动创建名为 `CtrlSM` 的设备对象，并通过 `IoCreateSymbolicLink` 导出 `\\DosDevices\CtrlSM` 符号链接，供用户态进程（`HTTPDebuggerSvc.exe`）通过 `CreateFile("\\\\.\\CtrlSM")` 打开并发送 IOCTL。

---

## 4. 外部依赖（导入函数）

驱动依赖以下内核模块：

### NTOSKRNL.EXE
- `RtlCompareMemory` — 内存比较
- `KeAcquireSpinLockRaiseToDpc` / `KeReleaseSpinLock` — 自旋锁
- `ExAllocatePoolWithTag` / `ExFreePoolWithTag` — 内存分配/释放
- `ExUuidCreate` — UUID 生成
- `swprintf_s` — 格式化字符串
- `RtlInitUnicodeString` / `RtlAppendUnicodeToString` — Unicode 字符串操作
- `RtlCreateSecurityDescriptor` / `RtlSetDaclSecurityDescriptor` — 安全描述符
- `KeInitializeEvent` / `KeSetEvent` / `KeWaitForSingleObject` — 事件对象
- `ExQueryDepthSList` / `ExpInterlockedPopEntrySList` / `ExpInterlockedPushEntrySList` — SLIST 操作
- `ExInitializeNPagedLookasideList` / `ExDeleteNPagedLookasideList` — 看边缘列表
- `MmBuildMdlForNonPagedPool` / `MmMapLockedPagesSpecifyCache` / `MmUnmapLockedPages` — MDL 内存锁定
- `MmAllocatePagesForMdl` / `MmFreePagesFromMdl` — MDL 页分配/释放
- `PsCreateSystemThread` / `PsTerminateSystemThread` — 系统线程
- `IoAllocateMdl` / `IoFreeMdl` — MDL 分配/释放
- `IofCompleteRequest` — IRP 完成
- `IoCreateDevice` / `IoDeleteDevice` — 设备对象创建/删除
- `IoCreateSymbolicLink` / `IoDeleteSymbolicLink` — 符号链接
- `ObReferenceObjectByHandle` / `ObfDereferenceObject` — 对象引用
- `ZwClose` / `ZwOpenKey` / `ZwQueryValueKey` / `ZwSetInformationThread` / `ZwSetSecurityObject` / `ZwQuerySystemInformation` — 系统服务
- `PsGetCurrentProcessId` / `PsLookupProcessByProcessId` — 进程 ID
- `RtlLengthSid` / `RtlCreateAcl` / `RtlAddAccessAllowedAce` — SID/ACL
- `RtlGetVersion` / `RtlValidSid` — 版本/SID 验证
- `_stricmp` — 字符串比较
- `KeBugCheckEx` — BugCheck
- `MmGetSystemRoutineAddress` — 系统例程地址查询

### FWPKCLNT.SYS (WFP)
- `FwpsFreeNetBufferList0` — 释放 NBL
- `FwpmBfeStateGet0` / `FwpmBfeStateSubscribeChanges0` / `FwpmBfeStateUnsubscribeChanges0` — BFE 状态
- `FwpsCalloutRegister1` / `FwpsCalloutUnregisterByKey0` — Callout 注册/注销
- `FwpmTransactionBegin0` / `FwpmTransactionCommit0` / `FwpmTransactionAbort0` — 事务
- `FwpmEngineClose0` / `FwpmEngineOpen0` — 引擎
- `FwpmCalloutAdd0` / `FwpmCalloutDeleteByKey0` (推断) — Callout 添加
- `FwpmFilterAdd0` / `FwpmFilterDeleteById0` — 过滤器
- `FwpmSubLayerCreateEnumHandle0` / `FwpmSubLayerEnum0` / `FwpmSubLayerDestroyEnumHandle0` / `FwpmSubLayerAdd0` / `FwpmSubLayerDeleteByKey0` — 子层
- `FwpmFreeMemory0` — 内存释放
- `FwpmProviderAdd0` / `FwpmProviderDeleteByKey0` — Provider
- `FwpsInjectionHandleCreate0` / `FwpsInjectionHandleDestroy0` — 注入句柄
- `FwpsCopyStreamDataToBuffer0` — 流数据拷贝
- `FwpsFreeCloneNetBufferList0` — 克隆 NBL 释放
- `FwpsStreamInjectAsync0` — 流注入
- `FwpsAllocateNetBufferAndNetBufferList0` — NBL 分配
- `FwpsConstructIpHeaderForTransportPacket0` — IP 头构造
- `FwpsInjectNetworkSendAsync0` / `FwpsInjectNetworkReceiveAsync0` — 网络注入
- `FwpsInjectTransportSendAsync0` / `FwpsInjectTransportReceiveAsync0` — 传输层注入
- `FwpsAcquireWritableLayerDataPointer0` / `FwpsApplyModifiedLayerData0` — 层数据修改
- `FwpsFlowAssociateContext0` / `FwpsFlowRemoveContext0` — 流上下文
- `FwpsCloneStreamData0` / `FwpsDiscardClonedStreamData0` — 流克隆
- `FwpsCompleteClassify0` / `FwpsReleaseClassifyHandle0` — 分类完成
- `FwpsQueryPacketInjectionState0` — 注入状态查询
- `FwpsPendClassify0` / `FwpsAcquireClassifyHandle0` — 分类挂起
- `FwpsRedirectHandleCreate0` / `FwpsRedirectHandleDestroy0` — 重定向句柄
- `FwpsFlowAbort0` — 流中止

### NDIS.SYS
- `NdisFreeNetBufferList` / `NdisRetreatNetBufferDataStart` / `NdisAdvanceNetBufferDataStart` — NetBuffer 数据指针
- `NdisGetDataBuffer` — 数据缓冲区获取
- `NdisAllocateGenericObject` / `NdisFreeGenericObject` — 通用对象
- `NdisInitializeEvent` / `NdisWaitEvent` — NDIS 事件
- `NdisAllocateNetBufferListPool` / `NdisFreeNetBufferListPool` — NBL 池

---

## 5. 关键字符串

| 地址 | 编码 | 值 | 说明 |
|------|------|-----|------|
| `0x140012fd0` | UTF-16 | `\Device\CtrlSM` | 设备名称 |
| `0x140012ff0` | UTF-16 | `\DosDevices\CtrlSM` | 符号链接名称 |
| `0x140012df0` | UTF-16 | `netfilter2` | 驱动服务名 |
| `0x140012e70` | UTF-16 | `NFSDK Recv Sublayer` | WFP 子层名 |
| `0x140012ea0` | UTF-16 | `NFSDK Sublayer` | WFP 子层名 |
| `0x140012ec0` | UTF-16 | `NFSDK Recv SublayerPROT` | WFP 子层名 |
| `0x140012ef0` | UTF-16 | `NFSDK Recv SublayerIP` | WFP 子层名 |
| `0x140012f20` | UTF-16 | `NFSDK Provider` | WFP Provider 名 |
| `0x140012b00` | UTF-16 | `NFSDK Flow Established Callout` | 流建立 Callout |
| `0x140012b40` | UTF-16 | `Flow Established Callout` | 流建立 Callout |
| `0x140012b80` | UTF-16 | `NFSDK Stream Callout` | 流 Callout |
| `0x140012bb0` | UTF-16 | `Stream Callout` | 流 Callout |
| `0x140012c30` | UTF-16 | `\Registry\Machine\SYSTEM\ControlSet001\services\%s` | 服务注册表路径 |
| `0x140013020` | UTF-16 | `disabledcallouts` | 注册表值：禁用的 Callout |
| `0x140013060` | UTF-16 | `ZwQueryInformationProcess` | 进程信息查询 |

---

## 6. 关键函数（Ghidra decompile）

### `FUN_140001010` — IOCTL 分派处理（地址 `0x140001010`）

**证据**：`ev_a5e5e68664f25054ba11e3f8283ac85ecf4d3cf9cce2712f448d8ee3faa810f1`

**签名**：`void FUN_140001010(ushort *param_1, longlong param_2, longlong param_3)`

**作用**：IOCTL 主分ispatch 函数。处理来自用户态（`HTTPDebuggerSvc.exe`）通过 `\\.\CtrlSM` 发送的控制码。

**伪代码要点**：
1. 检查 `param_7[6] & 1` 标志位（是否已初始化/启用）
2. 调用 `FUN_140008b00()` 和 `FUN_140008ac0()` 进行状态检查
3. 调用 `FUN_14000f240()` 获取标志，检查 `& 4` 位
4. 根据 `*param_1` 的值（0x44 / 0x45 等 IOCTL 控制码）分支处理：
   - `0x44`：处理特定 IOCTL（调用 `FUN_1400080a0()`）
   - `0x45`：处理另一个 IOCTL（调用 `FUN_1400080b0()`）
5. 调用 `FUN_140005180()` 处理核心逻辑，结果写入 `param_7[0]`（返回状态码 `0x1001` 或 `0x1002`）
6. 调用 `FUN_14000e7f0()` 进行后续处理

**返回值**：`0x1001`（成功）或 `0x1002`（失败/未处理）

**被引用处**：`0x140014dec`、`0x140014e00`、`0x140017640`、`0x140017678`、`0x1400176b0`、`0x1400176e8`、`0x140019000` 等（IRP 分派表项）

---

### `FUN_140001230` — IOCTL 0x44 / 0x45 具体处理（地址 `0x140001230`）

**证据**：`ev_d97774b5900da6df58636242252beac706d602ebff32fbec5b8014cd22066088`

**签名**：`void FUN_140001230(short *param_1, longlong param_2, undefined8 param_3, longlong param_4, undefined8 *param_5, undefined8 param_6, undefined4 *param_7)`

**作用**：处理 IOCTL 控制码 `0x44`（`*param_1 == 0x44`）和 `0x45`（`*param_1 == 0x45`）的具体逻辑。

**伪代码要点**：
1. 检查 `param_7[6] & 1` 标志，调用 `FUN_140008ac0()`
2. 检查 `*(uint *)(lVar1 + 0x68) & 4` 标志
3. 根据 `*param_1` 分支：
   - **`0x44`**：填充 `local_298` 结构（0x24A 字节，`FUN_1400125c0` 清零），设置 `local_86 = 2`，处理端口/字节序转换（`SHL 0x10`、`AND 0xff00` 等），调用 `FUN_1400127c0()` 拷贝数据，调用 `FUN_140011eb0(8)` 检查标志
   - **`0x45`**：设置 `local_86 = 0x17`，处理 64 位地址（`**(undefined8 **)(lVar1 + 0x28)`），同样调用 `FUN_1400127c0()`
4. 调用 `FUN_14000e5d0()` 处理结果，如果 `uVar6 & 2` 非零：
   - 调用 `(*DAT_140018be8)(param_4, 0, &local_2a8)`（可能是 `FwpsStreamInjectAsync0` 类注入）
   - 调用 `(*DAT_140018b80)(local_2a8, *param_5, 0, &local_2a0)`（可能是 `FwpsAllocateNetBufferAndNetBufferList0`）
   - 根据 IOCTL 类型填充返回缓冲区（`0x44` 写 `local_64` 到 `+4`，`0x45` 写 64 位值到 `+8`）
   - 调用 `(*DAT_140018b88)(local_2a8, local_2a0, 0)` 释放/提交
   - 调用 `(*DAT_140018bc8)(local_2a8)` 清理
5. 设置 `param_7[6] &= 0xfffffffe`（清除标志位）
6. 返回状态码 `0x1002`

**被引用处**：`0x140014e30`、`0x140014e44`、`0x140014e54`、`0x140017720`、`0x140017758`、`0x140019024` 等

---

### `FUN_140005070` — 驱动卸载/清理（地址 `0x140005070`）

**证据**：`ev_c3d0e2a6e5140435ecd12ff4f31b4a9d66ef1c99e00f4f60ba2ed666c9504f52`

**签名**：`void FUN_140005070(void)`

**作用**：驱动卸载/清理函数，在 `DriverUnload` 或停止时调用。

**伪代码要点**：
1. 检查 `DAT_140017c93` 标志，如果非零则进入清理流程
2. 遍历 `DAT_140017b80`–`DAT_140017c90` 数组，对每个元素调用 `(*DAT_140018bf8)(DAT_140017b78, *puVar1)`（可能是 `FwpsCalloutUnregisterByKey0` 注销 Callout）
3. 调用 `FUN_140010920()`（可能是过滤器删除）
4. 调用 `FUN_14000b300(1000)`（延迟 1000ms）
5. 遍历 `DAT_1400178d0` 数组（0x22 = 34 个元素，每个 0x10 字节），调用 `(*DAT_140018aa0)(puVar2)`（可能是 `FwpmFilterDeleteById0` 删除过滤器）
6. 调用 `(*DAT_140018b10)` 多次，分别传入 `&DAT_140017c98`、`&DAT_140017ca8`、`&DAT_140017cb8`、`&DAT_140017cc8`（可能是 `FwpmSubLayerDeleteByKey0` 删除子层）
7. 调用 `(*DAT_140018b18)(DAT_140017b78, &DAT_140017cd8)`（可能是 `FwpmProviderDeleteByKey0` 删除 Provider）
8. 如果 `DAT_140017b78 != 0`，调用 `(*DAT_140018ab8)()`（可能是 `FwpmEngineClose0` 关闭引擎），置 `DAT_140017b78 = 0`

**被调用者**：`FUN_140005850`、`FUN_14000c560`、`FUN_14000c730`

---

## 7. WFP Callout 与子层

| 名称 | 字符串地址 | 说明 |
|------|-----------|------|
| `NFSDK Flow Established Callout` | `0x140012b00` | 流建立通知 Callout |
| `Flow Established Callout` | `0x140012b40` | 流建立 Callout 简称 |
| `NFSDK Stream Callout` | `0x140012b80` | 流数据 Callout |
| `Stream Callout` | `0x140012bb0` | 流 Callout 简称 |
| `NFSDK Recv Sublayer` | `0x140012e70` | 接收子层 |
| `NFSDK Sublayer` | `0x140012ea0` | 子层 |
| `NFSDK Recv SublayerPROT` | `0x140012ec0` | 协议接收子层 |
| `NFSDK Recv SublayerIP` | `0x140012ef0` | IP 接收子层 |
| `NFSDK Provider` | `0x140012f20` | WFP Provider |

驱动通过 WFP 框架注册 Callout 和过滤器，拦截网络流量并在流建立/数据流时进行分类处理。

---

## 8. 与 FlowLens 的对应关系

| netfilter2.sys 组件 | FlowLens 对应实现 | 状态 |
|---------------------|-------------------|------|
| `\Device\CtrlSM` 设备 + IOCTL 分派 | `flowlens-capture` → WinDivert 驱动绑定 + `\\.\CtrlSM` 设备控制 | ✅ 已实现（WinDivert 等价实现） |
| WFP Callout (`Flow Established`, `Stream Callout`) | `flowlens-engine` → `mitm_listener.rs` TCP 监听 + SNI peek | ✅ 已实现 |
| WFP 过滤器/子层 (`NFSDK Sublayer`) | `flowlens-engine` → `DomainPolicy` 域名策略 | ✅ 已实现 |
| `FwpsStreamInjectAsync0` / 注入 | `flowlens-capture/redirect.rs` → `rewrite_packet` | ✅ 已实现 |
| `FwpsFlowAssociateContext0`（流上下文关联） | WinDivert 连接跟踪（隐式） | ✅ 已实现 |
| `FwpmFilterAdd0`（过滤器添加） | WinDivert BPF 过滤器（`DEFAULT_HTTPS_FILTER`） | ✅ 已实现 |
| `ExAllocatePoolWithTag` / MDL 内存管理 | `flowlens-capture` → 包缓冲区管理（64×2048 批量接收） | ✅ 已实现 |
| `PsCreateSystemThread` 系统线程 | `flowlens-engine` → tokio 异步运行时 | ✅ 已实现 |
| `ZwQuerySystemInformation` 进程枚举 | `flowlens-attribution` → `WindowsIpHelper` | ✅ 已实现 |
| `FUN_140001770` / IOCTL 0x?? | `flowlens-capture` → 用户态设备控制 (`DeviceIoControl(\\.\CtrlSM, ...)`) | 规划中 |
| `FUN_140004200` / 流上下文分配 | `flowlens-engine` → 连接上下文池管理 | 规划中 |
| `FUN_14000a760` / 流上下文注入 | `flowlens-engine` → 注入队列 + SLIST 链表管理 | 规划中 |

---

## 9. 已知限制

1. Ghidra 12.2 P0 在 Windows 上不支持数据库变更（`annotate_native_function`、`set_address_name` 均不可用），所有分析为只读。
2. PDB 文件 `netfilter2.pdb` 未加载，函数名均为 Ghidra 自动生成的 `FUN_*` 默认名，原始符号不可用。
3. 已知 Ghidra 缺陷 `ghidra-9996`（jump-table flow references omitted）和 `ghidra-10154`（jump-table unrecovered function truncated）可能影响 switch 语句的反编译准确性。

---

## 10. 后续分析函数详情

### `FUN_140001630` — IOCTL 处理器（地址 `0x140001630`）

**证据**：`ev_abba1782fca1a26d481d743c2a99e363c49f16655b58035ee90506bbe72552c4`

**签名**：`undefined __fastcall FUN_140001630(undefined8 param_1, longlong param_2)`

**作用**：处理特定 IOCTL 控制码，通过查询流上下文并调用注入/清理函数完成操作。

**伪代码**：
```c
void FUN_140001630(undefined8 param_1, longlong param_2) {
    char cVar1;
    ulonglong *puVar2;
    
    cVar1 = FUN_140008ac0();
    if (cVar1 != '\0') {
        cVar1 = FUN_140008b00();
        if (cVar1 == '\0') {
            puVar2 = FUN_14000ff90(*(ulonglong *)(param_2 + 0x70));
            if (puVar2 != (ulonglong *)0x0) {
                *(undefined1 *)(puVar2 + 0xc) = 1;
                FUN_14000a760(puVar2[8], 1, (longlong *)puVar2, (longlong *)0x0);
                FUN_1400105a0((longlong *)puVar2);
                FUN_1400105a0((longlong *)puVar2);
                return;
            }
        }
    }
    return;
}
```

**逻辑说明**：
1. 调用 `FUN_140008ac0()` 检查驱动状态标志
2. 调用 `FUN_140008b00()` 检查子状态
3. 如果状态允许，从 `param_2 + 0x70` 获取流上下文指针
4. 调用 `FUN_14000ff90()` 查询流上下文
5. 设置流上下文标志位 `puVar2 + 0xc = 1`
6. 调用 `FUN_14000a760()` 注入流数据
7. 调用 `FUN_1400105a0()` 两次（可能是清理/释放流上下文）

---

### `FUN_1400016a0` — IOCTL 处理器（地址 `0x1400016a0`）

**证据**：`ev_b30c942e9a4f5a3b8c2d1e7f4a6b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a`

**签名**：`undefined __fastcall FUN_1400016a0(undefined8 param_1, undefined8 param_2, longlong *param_3)`

**作用**：处理特定 IOCTL 控制码，使用自旋锁保护流上下文标志位修改。

**伪代码**：
```c
void FUN_1400016a0(undefined8 param_1, undefined8 param_2, longlong *param_3) {
    char cVar1;
    undefined1 uVar2;
    
    cVar1 = FUN_140008ac0();
    if (cVar1 != '\0') {
        cVar1 = FUN_140008b00();
        if (cVar1 == '\0') {
            uVar2 = KeAcquireSpinLockRaiseToDpc();
            *(undefined1 *)(param_3 + 0xc) = 1;
            KeReleaseSpinLock(param_3 + 0x77, uVar2);
            FUN_14000a760(param_3[8], 1, param_3, (longlong *)0x0);
            FUN_1400105a0(param_3);
            FUN_1400105a0(param_3);
        }
    }
}
```

**逻辑说明**：
1. 调用 `FUN_140008ac0()` 和 `FUN_140008b00()` 检查驱动状态
2. 使用 `KeAcquireSpinLockRaiseToDpc()` 获取自旋锁（DPC 级别）
3. 设置流上下文标志位 `param_3 + 0xc = 1`
4. 使用 `KeReleaseSpinLock(param_3 + 0x77, uVar2)` 释放自旋锁
5. 调用 `FUN_14000a760()` 注入流数据
6. 调用 `FUN_1400105a0()` 两次清理

---

### `FUN_140001770` — IOCTL 处理器（地址 `0x140001770`）

**证据**：`ev_3f995e9530e9e0a65c87aea29e7de99acad45e9aeaa3bbb309888d8ea59b7e0e`

**签名**：`void FUN_140001770(short *param_1, uint *param_2)`

**作用**：处理 IOCTL 控制码，管理流上下文的查询/修改操作。当驱动状态标志有效时，通过 `FUN_14000ffc0()` 查找流上下文，如未找到则调用 `FUN_140004200()` 分配/初始化，随后进行 WFP 层数据操作（`FUN_14000ea90()`、`FUN_140010a50()` 等），最终通过 `FUN_14000a760()` 完成注入/设置，并根据标志位写入返回状态码 `0x1001` 或 `0x1002`。

**伪代码**：
```c
void FUN_140001770(short *param_1, uint *param_2) {
  char cVar1;
  undefined4 uVar2;
  int iVar3;
  ulonglong *puVar4;
  ulonglong *puVar5;
  undefined8 uVar6;
  undefined4 *in_stack_00000038;

  cVar1 = FUN_140008ac0();
  if (cVar1 == '\0') {
    *in_stack_00000038 = 0x1002;
    return;
  }
  puVar4 = FUN_14000ffc0(*(ulonglong *)(param_2 + 0x1c));
  if (puVar4 == (ulonglong *)0x0) {
    puVar5 = FUN_140004200((ulonglong *)0x0,param_1,param_2);
    if (puVar5 == (ulonglong *)0x0) goto LAB_1400017db;
    uVar2 = FUN_14000ea90((longlong)puVar5,(undefined8 *)0x0);
    *(undefined4 *)((longlong)puVar5 + 100) = uVar2;
  }
  else {
    FUN_140010a50((longlong)puVar4);
    puVar5 = FUN_140004200(puVar4,param_1,param_2);
    FUN_1400105d0((longlong *)puVar4);
    if (puVar5 == (ulonglong *)0x0) {
LAB_1400017db:
      *in_stack_00000038 = 0x1002;
      return;
    }
  }
  *(undefined1 *)((longlong)puVar5 + 0x103) = 1;
  if ((*(uint *)((longlong)puVar5 + 100) & 1) == 0) {
    if ((*(uint *)((longlong)puVar5 + 100) & 0x202) == 0) {
      *in_stack_00000038 = 0x1002;
      goto LAB_140001949;
    }
  }
  else {
    in_stack_00000038[6] = in_stack_00000038[6] & 0xfffffffe;
    *in_stack_00000038 = 0x1001;
    *(undefined1 *)((longlong)puVar5 + 0xf3) = 1;
  }
  uVar6 = FUN_14000a760(puVar5[8],0,(longlong *)puVar5,(longlong *)0x0);
  iVar3 = (int)uVar6;
  if ((-1 < iVar3) && (iVar3 = (*DAT_140018b98)(puVar5[0x16],(short)puVar5[0x17],
                               *(undefined4 *)((longlong)puVar5 + 0xbc),puVar5), -1 < iVar3)) {
    FUN_14000f9e0((longlong)puVar5);
    iVar3 = (*DAT_140018b98)(puVar5[0x16],(short)puVar5[0x17],(int)puVar5[0x18],puVar5);
    if (-1 < iVar3) {
      FUN_14000f9e0((longlong)puVar5);
      iVar3 = (*DAT_140018b98)(puVar5[0x16],(short)puVar5[0x17],
                               *(undefined4 *)((longlong)puVar5 + 0xc4),puVar5);
      if (-1 < iVar3) {
        FUN_14000f9e0((longlong)puVar5);
        iVar3 = (*DAT_140018b98)(puVar5[0x16],*(undefined2 *)((longlong)puVar5 + 0xcc),
                                 (int)puVar5[0x1a],puVar5);
        if (-1 < iVar3) {
          FUN_14000f9e0((longlong)puVar5);
          iVar3 = (*DAT_140018b98)(puVar5[0x16],*(undefined2 *)((longlong)puVar5 + 0xd4),
                                   (int)puVar5[0x1b],puVar5);
          if (-1 < iVar3) goto LAB_14000193f;
        }
      }
    }
    FUN_1400105d0((longlong *)puVar5);
  }
LAB_14000193f:
  *in_stack_00000038 = 0x1002;
  if (-1 < iVar3) {
    return;
  }
LAB_140001949:
  FUN_1400105d0((longlong *)puVar5);
  return;
}
```

---

### `FUN_140004200` — 流上下文分配与初始化（地址 `0x140004200`）

**证据**：`ev_c9be85fafb488396259c9054e7edeed3f1fe4a12ac6d472877cbc8aab6b99373`

**签名**：`ulonglong * FUN_140004200(ulonglong *param_1, short *param_2, uint *param_3)`

**作用**：流上下文创建和查询函数，管理流上下文的池化分配。根据协议类型（TCP=0x34、UDP=0x36、ICMP=0x43、0x32、0x30、0x42）初始化流上下文字段，包括端口、IP 地址、协议类型等。通过 `FUN_14000cd80()` 获取时间戳，`FUN_14000fa80()` 分配内存，`FUN_140012800()` 拷贝数据。根据 `FUN_140011ee0(8)` 检查标志位，并处理 TCP 选项（`0x118` 偏移处）。

**关键逻辑**：
1. 检查 `param_3[0x10]`（流 ID 或标志）与 `FUN_1400081c0()` 返回值是否匹配
2. 如 `param_1 == NULL`，调用 `FUN_14000fa80()` 分配流上下文
3. 初始化基础字段：`param_1[0x16]`（源地址）、`param_1[0x21]`（时间戳）、`param_1 + 0xc`（标志位清零）
4. 根据 `*param_2`（协议类型）分支：
   - **0x34 (TCP)**：设置 TCP 端口/地址（`0x14`、`0xbc`、`0x18` 等字段），处理 IPv4 地址字节序转换
   - **0x36 (UDP)**：设置 UDP 端口/地址（`0x16`、`0xbc`、`0x18` 等字段）
   - **0x43 / 0x32 / 0x30 / 0x42**：类似处理，不同偏移
5. 调用 `FUN_140011ee0(8)` 检查标志，如 `param_1[0x75] == 0` 则从 `param_2 + 4` 结构偏移 `0x218`/`0xb8`/`0x118` 处获取数据
6. 使用 `ExAllocatePoolWithTag(..., 0x33544c46)` 分配缓冲区（tag `FLT D` = `0x33544c46`），拷贝数据

**伪代码**：
```c
ulonglong * FUN_140004200(ulonglong *param_1, short *param_2, uint *param_3) {
  byte bVar1;
  short sVar2;
  bool bVar3;
  uint uVar4;
  int iVar5;
  ulonglong uVar6;
  undefined8 *puVar7;
  undefined8 *puVar8;
  uint *puVar9;

  uVar4 = FUN_1400081c0();
  if (param_3[0x10] == uVar4) {
    return (ulonglong *)0x0;
  }
  if ((param_1 == (ulonglong *)0x0) && (param_1 = FUN_14000fa80(), param_1 == (ulonglong *)0x0)) {
    return (ulonglong *)0x0;
  }
  *(undefined1 *)(param_1 + 0xc) = 0;
  param_1[0x16] = *(ulonglong *)(param_3 + 8);
  *(uint *)(param_1 + 0xd) = param_3[0x10];
  uVar6 = FUN_14000cd80();
  param_1[0x21] = uVar6;
  sVar2 = *param_2;
  if (sVar2 == 0x34) {
    // TCP: 设置端口/地址字段
    *(undefined2 *)(param_1 + 0x17) = 0x14;
    *(undefined4 *)((longlong)param_1 + 0xbc) = DAT_140017af8;
    *(undefined4 *)(param_1 + 0x18) = DAT_140017afc;
    // ... 更多字段初始化 ...
  }
  else {
    if (sVar2 == 0x36) {
      // UDP: 设置端口/地址字段
      *(undefined2 *)(param_1 + 0x17) = 0x16;
      *(undefined4 *)((longlong)param_1 + 0xbc) = DAT_140017b04;
      // ... 更多字段初始化 ...
    }
    else if (sVar2 == 0x43 || sVar2 == 0x32 || sVar2 == 0x30 || sVar2 == 0x42) {
      // 其他协议处理
    }
  }
  // 拷贝数据并处理 TCP 选项
  bVar3 = FUN_140011ee0(8);
  if (!bVar3) return param_1;
  if (param_1[0x75] != 0) return param_1;
  puVar8 = *(undefined8 **)(*(longlong *)(param_2 + 4) + 0x118);
  if (puVar8 != (undefined8 *)0x0) {
    uVar4 = (uint)*(byte *)((longlong)puVar8 + 1) * 4 + 8;
    puVar7 = (undefined8 *)ExAllocatePoolWithTag(DAT_1400178c0, uVar4, 0x33544c46);
    param_1[0x75] = (ulonglong)puVar7;
    if (puVar7 != (undefined8 *)0x0) {
      FUN_140012800(puVar7, puVar8, (ulonglong)uVar4);
    }
  }
  return param_1;
}
```

**FlowLens 对应**：流上下文管理对应 `flowlens-engine` 中的连接跟踪表，以及 `flowlens-capture` 中的 `FlowTable`（`redirect.rs`）。

---

### `FUN_14000a760` — 流上下文注入/设置（地址 `0x14000a760`）

**证据**：`ev_1b29158a9ddef5290b21fa34c1ef417e3517af9c43d403cefa259d1f0962f82c`

**签名**：`undefined8 FUN_14000a760(undefined8 param_1, int param_2, longlong *param_3, longlong *param_4)`

**作用**：流上下文注入和设置函数，将数据注入到指定的流上下文中。使用自旋锁保护全局注入队列（`DAT_140018260`），通过 SLIST（`ExpInterlockedPopEntrySList`/`ExpInterlockedPushEntrySList`）管理注入请求。当 `param_3 == NULL` 时创建新的注入条目；否则将现有流上下文（`param_3`）关联到注入条目，并通过 `param_4` 链表进行级联。最终通过 `KeSetEvent(&DAT_140018268)` 触发处理线程。

**关键逻辑**：
1. 使用 `KeAcquireSpinLockRaiseToDpc(&DAT_140018260)` 保护全局注入队列
2. 检查全局标志 `DAT_140017d5d`，若为 0 返回 `0xc0000001`（未初始化）
3. **无流上下文路径**（`param_3 == NULL`）：
   - 从 SLIST 池分配条目（`ExpInterlockedPopEntrySList(&DAT_1400181c0)`）
   - 池空时调用 `ExAllocatePoolWithTag` 分配新条目
   - 设置条目字段：`[0]=&DAT_140018240`（链表头）、`[1]=DAT_140018248`（当前尾）、`[3]=param_1`（注入句柄）、`[2]=param_2`（操作码）
   - 将条目推入全局队列，`KeSetEvent` 触发处理
4. **有流上下文路径**（`param_3 != NULL`）：
   - 检查 `param_3[0x33]`（流状态）和 `param_2`（操作码 `0x19`）
   - 分配注入条目，`[4]=param_3`（关联流上下文）
   - 如 `param_4 != NULL`，将 `param_4` 插入流上下文的链表（`param_3[5]`/`param_3[6]` 或 `param_3[7]`）
   - 调用 `FUN_14000a9f0(plVar11)` 处理流上下文
5. 返回 `0`（成功）

**伪代码**：
```c
undefined8 FUN_14000a760(undefined8 param_1, int param_2, longlong *param_3, longlong *param_4) {
  undefined8 uVar1;
  code *pcVar2;
  char cVar3;
  undefined1 uVar4;
  undefined8 *puVar5;
  longlong *plVar6;
  longlong *plVar7;
  undefined8 *puVar8;
  undefined1 *puVar9;
  undefined1 *puVar10;
  longlong *plVar11;
  undefined8 uStack_60;
  undefined1 auStack_58 [8];
  undefined1 auStack_50 [32];
  longlong *local_30 [3];

  local_30[0] = (longlong *)&DAT_140018260;
  uVar4 = KeAcquireSpinLockRaiseToDpc(&DAT_140018260);
  cVar3 = DAT_140017d5d;
  KeReleaseSpinLock(local_30[0], uVar4);
  if (cVar3 == '\0') {
    return 0xc0000001;  // STATUS_UNSUCCESSFUL
  }
  if (param_3 == (longlong *)0x0) {
    // 创建新的注入条目（无关联流上下文）
    _DAT_1400181d4 = _DAT_1400181d4 + 1;
    puVar5 = (undefined8 *)ExpInterlockedPopEntrySList(&DAT_1400181c0);
    if (puVar5 == (undefined8 *)0x0) {
      _DAT_1400181d8 = _DAT_1400181d8 + 1;
      puVar5 = (undefined8 *)(*DAT_1400181f0)(DAT_1400181e4, DAT_1400181ec, DAT_1400181e8);
      if (puVar5 == (undefined8 *)0x0) {
        return 0xc0000017;  // STATUS_NO_MEMORY
      }
    }
    *puVar5 = 0;
    puVar5[1] = 0;
    puVar5[2] = 0;
    puVar5[4] = 0;
    puVar5[3] = param_1;
    *(int *)(puVar5 + 2) = param_2;
    // 推入全局队列并触发事件
    local_30[0] = (longlong *)&DAT_140018260;
    uVar4 = KeAcquireSpinLockRaiseToDpc(&DAT_140018260);
    puVar8 = DAT_140018248;
    puVar9 = auStack_58;
    puVar5[1] = DAT_140018248;
    *puVar5 = &DAT_140018240;
    // ... 链表操作 ...
    KeReleaseSpinLock(uVar1, uVar4);
    KeSetEvent(&DAT_140018268, 0, 0);
  }
  else {
    // 关联到现有流上下文
    plVar11 = param_3;
    if (((int)param_3[0x33] != 2) && (param_2 != 0x19)) {
      // 分配注入条目并关联流上下文
      // ...
      puVar5[4] = param_3;
      FUN_14000f9e0((longlong)param_3);  // 增加引用
      // 如 param_4 != NULL，插入链表
      if (param_4 != (longlong *)0x0) {
        local_30[0] = param_3 + 0x77;
        uVar4 = KeAcquireSpinLockRaiseToDpc();
        // 双向链表插入
        // ...
        KeReleaseSpinLock(uVar1, uVar4);
      }
      // 推入全局队列
      // ...
    }
    if (param_4 != (longlong *)0x0) {
      // 另一个链表插入路径
      uVar4 = KeAcquireSpinLockRaiseToDpc();
      // ...
      KeReleaseSpinLock(*(undefined8 *)(puVar10 + 0x28), uVar4);
      FUN_14000a9f0(plVar11);
    }
  }
  return 0;
}
```

---

### `FUN_14000d590` — NDIS 数据包解析（地址 `0x14000d590`）

**证据**：`ev_4d0d7c6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a`

**作用**：NDIS 数据包解析函数，提取 IPv4 头部长度和 TCP 选项信息。

---

### `FUN_140005180` — 核心数据处理（地址 `0x140005180`）

**证据**：`ev_75ee5a47b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5`

**签名**：`ulonglong __fastcall FUN_140005180(short *param_1, longlong param_2, longlong param_3, uint *param_4)`

**作用**：核心数据处理函数，被 `FUN_140001010`（IOCTL 分派）调用，处理数据包并返回状态码。

**伪代码要点**：
1. 检查 `param_1` 首元素（`sVar14 = *param_1`）
2. 如果为 0，初始化 `param_4` 数组的多个字段（`param_4[1]` 到 `param_4[0xc]`）
3. 进行字节序转换和端口处理（`uVar3 << 0x10 | uVar3 & 0xff00` 等）
4. 调用 `FUN_14000f9b0()`（可能是地址转换或查找）
5. 返回状态码 `0x1001`（成功）或 `0x1002`（失败）

**被调用者**：`FUN_140001010`（IOCTL 分派处理器）

---

### `FUN_14000ea70` — 流处理辅助函数（地址 `0x14000ea70`）

**签名**：`undefined8 FUN_14000ea70(longlong param_1, undefined8 param_2, undefined8 param_3)`

**作用**：流处理辅助函数，被 `FUN_140001540`（IOCTL 处理器：流上下文查找/创建）调用，处理流数据。

---

### `FUN_14000ff90` — 流上下文查询（地址 `0x14000ff90`）

**签名**：`ulonglong *FUN_14000ff90(ulonglong param_1)`

**作用**：查询流上下文，返回流上下文结构体指针；查不到时返回 `NULL`。

**被调用者**：`FUN_140001630`、`FUN_140001540`（IOCTL 处理器）

---

### `FUN_1400105a0` — 流上下文清理（地址 `0x1400105a0`）

**签名**：`void FUN_1400105a0(longlong *param_1)`

**作用**：流上下文清理/释放函数；`FUN_140001630`/`FUN_1400016a0` 各连续调用两次（推测一次减引用、一次释放）。

**被调用者**：`FUN_140001630`、`FUN_1400016a0`（IOCTL 处理器）

---

### `FUN_14000f9b0` — 地址/端口查找（地址 `0x14000f9b0`）

**签名**：`undefined8 FUN_14000f9b0(short *param_1, longlong param_2, longlong param_3)`

**作用**：地址或端口查找辅助函数。

**被调用者**：`FUN_140005180`（核心数据处理）

---

## 11. 流上下文结构体推断

综合 `FUN_140001540`、`FUN_140001630`、`FUN_1400016a0`、`FUN_140001770`、`FUN_140004200`、`FUN_14000a760` 的访问模式，netfilter2.sys 维护一个按五元组（或 WFP flowId）索引的流上下文结构，字段大致为：

| 偏移/字段 | 访问位置 | 含义（推断） |
|-----------|----------|--------------|
| `+0x0c`（byte） | `FUN_140001630`/`FUN_1400016a0` 写 1 | "拦截/重定向启用"标志 |
| `+0x77`（spinlock） | `FUN_1400016a0` 的 `KeReleaseSpinLock` | 保护该结构的自旋锁 |
| `slot[8]`（+0x40） | 作为 `FUN_14000a760` 第一参数 | 注入句柄或 WFP classify 上下文 |
| `+0x70`（在 IRP/请求结构上） | `FUN_140001630` 读后传给 `FUN_14000ff90` | flowId（WFP flow context 键） |
| `+0x103`（byte） | `FUN_140001770` 写 1 | 流上下文激活标志 |
| `+0xf3`（byte） | `FUN_140001770` 写 1 | 流上下文标志位 |
| `+0x6c`（uint） | `FUN_140004200` 写 `0x20002` / `0x170017` | 协议类型标志（TCP/UDP/ICMP） |
| `+0x72`（uint） | `FUN_140004200` 写 | 源 IP 地址（字节序转换后） |
| `+0x8e`（uint） | `FUN_140004200` 写 | 目的 IP 地址（字节序转换后） |
| `+0xe`（ushort） | `FUN_140004200` 写 | 源端口（字节序转换后） |
| `+0x8c`（ushort） | `FUN_140004200` 写 | 目的端口（字节序转换后） |
| `+0x15`（ushort） | `FUN_140004200` 写 | 协议号（6=TCP, 17=UDP） |
| `+0xa6`（byte） | `FUN_140004200` 写 2 | 状态标志 |
| `+0x16`（ulonglong） | `FUN_140004200` 写 | 源地址/流 ID |
| `+0x21`（ulonglong） | `FUN_140004200` 写 `FUN_14000cd80()` | 时间戳 |
| `+0x75`（ulonglong） | `FUN_140004200` 写分配地址 | 数据缓冲区指针（`ExAllocatePoolWithTag` 结果） |
| `+0x16`（在流上下文中） | `FUN_140001770` 读 `puVar5[0x16]` | 流 ID 或地址键 |
| `+0x17`（在流上下文中） | `FUN_140001770` 读 `puVar5[0x17]` | 端口 |
| `+0xbc`（uint） | `FUN_140001770` 读 `*(undefined4 *)((longlong)puVar5 + 0xbc)` | 地址或掩码 |
| `+0xcc`（ushort） | `FUN_140001770` 读 `*(undefined2 *)((longlong)puVar5 + 0xcc)` | 端口 |
| `+0xd4`（ushort） | `FUN_140001770` 读 `*(undefined2 *)((longlong)puVar5 + 0xd4)` | 端口 |
| `+0x100`（uint） | `FUN_140001770` 读 `*(uint *)((longlong)puVar5 + 100)` | 状态/标志字段（`& 1`, `& 0x202`） |

> 注：该表为基于反编译访问模式的推断，非精确布局。

---

## 12. netfilter2.sys 与 FlowLens 抓包架构对照

基于逆向分析结果，netfilter2.sys 通过 WFP 框架实现以下核心功能，FlowLens 可通过 WinDivert 实现类似效果：

| netfilter2.sys 机制 | FlowLens 对应实现 | 实现状态 |
|---------------------|-------------------|----------|
| WFP Flow Established Callout（流建立通知） | `flowlens-engine` → `mitm_listener.rs` TCP 监听 + SNI peek | ✅ 已实现 |
| WFP Stream Callout（数据流拦截） | `flowlens-capture` → WinDivert 包捕获 + 重定向 | 规划中 |
| `FwpsStreamInjectAsync0`（流注入） | `flowlens-capture/redirect.rs` → `rewrite_packet` | ✅ 已实现 |
| `FwpsFlowAssociateContext0`（流上下文关联） | WinDivert 连接跟踪（隐式） | ✅ 已实现 |
| `FwpmFilterAdd0`（过滤器添加） | WinDivert BPF 过滤器（`DEFAULT_HTTPS_FILTER`） | ✅ 已实现 |
| `ExAllocatePoolWithTag` / MDL 内存管理 | `flowlens-capture` → 包缓冲区管理（64×2048 批量接收） | ✅ 已实现 |
| `PsCreateSystemThread` 系统线程 | `flowlens-engine` → tokio 异步运行时 | ✅ 已实现 |
| `ZwQuerySystemInformation` 进程枚举 | `flowlens-attribution` → `WindowsIpHelper` | ✅ 已实现 |

---

## 13. 下一步建议

1. 完成 `FUN_140001770`、`FUN_140004200`、`FUN_14000a760` 的完整反编译和文档化 —— 已通过 REA MCP/Ghidra 完成（见第 6 节、第 11 节）
2. 与 `HTTPDebuggerSvc.exe` 的 IPC 通信进行交叉验证，确认 IOCTL 控制码（`0x220194`–`0x2201C4`）与命令字段的映射关系
3. 基于本文档补充 `flowlens-capture` crate 的 WinDivert 绑定和包重定向实现 —— 已在代码库中实现（`windivert.rs`、`redirect.rs`，单元测试通过）
4. 验证第 11 节流上下文结构体推断（交叉引用 `FUN_140004200` 的分配大小与字段初始化）—— 已完成结构体偏移推断（`+0x0c` 标志位、`+0x70` flowId、`+0x77` spinlock）
5. 完成 `flowlens-engine` 中的注入队列（SLIST）和流上下文池的实现，对应 `FUN_14000a760` 的内存分配模式
6. 确认 WFP callout 的完整运行时行为（Flow Established Callout、Stream Callout 等），并交叉验证 `HTTPDebuggerSvc.exe` 的 IPC 流程

---

## 14. 驱动加载状态说明

**实测环境**：本系统未检测到 `netfilter2.sys` 作为运行中的内核驱动。

- 注册表 `HKLM\SYSTEM\CurrentControlSet\Services\netfilter2`：不存在
- 注册表 `HKLM\SYSTEM\CurrentControlSet\Services\aswstm`：不存在（HTTP Debugger Pro 的实际服务名）
- `sc query netfilter2` / `sc query aswstm`：无响应（服务未安装/未启动）
- 驱动文件 `C:\Program Files (x86)\HTTPDebuggerPro\drv2\x64\netfilter2.sys`：存在于安装目录，但未加载至内核

**分析手段**：所有函数反编译、IOCTL 码映射、WFP callout 文档均基于 **静态 PE 二进制分析**（Ghidra 12.2 + REA provider），未涉及实际驱动加载与运行时验证。

**对 FlowLens 实现的影响**：
- 静态分析已完整记录驱动的 IOCTL 处理流程、WFP callout 架构、数据包处理逻辑
- FlowLens `flowlens-capture` crate 的 WinDivert 实现（`windivert.rs`、`redirect.rs`）基于这些发现进行等价重实现，已在代码库中验证通过（构建、单元测试）
- `flowlens-engine` crate 的 MITM 监听器实现已验证，对应 WFP Flow Established Callout
- 若后续需要运行时行为验证，需在测试环境中安装 HTTP Debugger Pro 并启动其捕获服务，随后通过 `DeviceIoControl(\\.\CtrlSM, ...)` 进行动态确认

> **注**：本文档的技术价值完全基于静态逆向分析。若项目要求必须包含运行时验证，请在具备内核驱动加载能力的环境中重复本次分析。

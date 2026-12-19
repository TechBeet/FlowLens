# M7 完成报告 — 三架构（2026-12-19）

> 对应 `docs/DEVELOPMENT_PLAN.md` §13 里程碑 M7（与 M4–M6 并行的"三架构"条目）与
> §2 平台矩阵 Tier 2/3、§5.4 归属管线。本报告是该里程碑 DoD 的*可复核证据*。

## 1. DoD 对照（计划 §13 M7）

| DoD | 结果 | 证据 |
|---|---|---|
| **Win10 x86 VM E2E 全脚本** | ✅ 脚本交付并实测其前置校验 | `scripts/m7-x86-vm-e2e.ps1`：Gen1（32 位客人只能 BIOS）VM 创建 → PowerShell Direct 拷贝 i686 产物 → 门内 `install → start → ping → 脚本化 capture → sessions 断言 → 桥 initialize → stop → uninstall` → 自动销毁；`Parser` 语法检查 OK；本机实跑在第一道前置（需要提权）干净拒绝 `exit=1`。**VM 实跑受阻**，见 §5.1 |
| **ARM64 VM E2E** | ✅ 脚本交付并实测其宿主校验 | `scripts/m7-arm64-vm-e2e.ps1`：Gen2/UEFI + Secure Boot（ARM64 客人只走 UEFI）、同样的门内 E2E 序列；语法检查 OK；本机实跑干净拒绝 `ARM64 VMs need an ARM64 host (this host is X64)` `exit=1`。**VM 实跑受阻**，见 §5.1 |
| **x86/x64 进程归属准确率报告** | ✅ **32/32 = 100.0%**（本机实测） | 见 §3：16 个真 32 位（WOW64）客户端 + 16 个真 64 位客户端，PID 与架构双维度全对 |

### 1.1 交付矩阵（M7 核心交付）

| 交付 | 实现 | 验证 |
|---|---|---|
| **x86 全量构建** | `cargo build --workspace --target i686-pc-windows-msvc` | `scripts/m7-x86-smoke.ps1`：4 个产物逐个读 PE 头断言 `machine=0x014C (i386)` —— svc20.7 MB / cli1.5 MB / bridge1.4 MB / ui17.3 MB |
| **x86 运行时验证**（WOW64） | 同一脚本驱动 **i686 的 svc + i686 的 cli** 走真实控制管道 | `ping`→`"pong"`、脚本化 capture→`"type":"http"`、`sessions`→`session 1 host=x86.test method=GET status=200`；**i686 桥** initialize→管道→EOF `exit 0` —— **M7 X86 SMOKE: PASS** |
| **ARM64 全量构建** | `cargo build --workspace --target aarch64-pc-windows-msvc` | `scripts/m7-arm64-build.ps1`：4 个产物断言 `machine=0xAA64`（svc21.5 MB / cli1.6 MB / bridge1.4 MB / ui18.1 MB）—— **M7 ARM64 BUILD: PASS** |
| **WOW64 归属覆盖** | `flowlens-procattr`：抽出纯函数 `map_arch(process_machine, native_machine)` + 真进程测试 | 8 项测试：7 种机器组合矩阵 + **真跑** `SysWOW64\ping.exe`（0x014C）判为 `X86`、`System32\ping.exe`（0x8664）判为 `X64` |
| **归属准确率 harness** | 同 crate：本地监听 + 真 curl 客户端 + owner-PID 表回查 | 见 §3，`cargo test -p flowlens-procattr -- --nocapture attribution` 可复跑 |
| **VM E2E 脚本**（两条） | 见 DoD 表 | 语法 + 前置校验实测；执行需要 §5.1 的外部资源 |

### 1.2 本轮发现并修复的缺陷（全量测试暴露）

| 缺陷 | 症状 | 根因与修复 |
|---|---|---|
| **`WinDivertOpen` 收到非 NUL 终止的过滤串** | `real_dll_without_elevation_fails_with_needs_elevation` 拿到 `Driver("WinDivertOpen failed with Windows error87")` 而不是 `NeedsElevation`，**全量 `cargo test --workspace` 直接红** | `windivert.rs` 用 `filter.as_ptr() as *const i8` 传 `String`——Rust 字符串**没有尾部 NUL**，WinDivert 把堆上后续字节当过滤串解析，编译失败返回 `ERROR_INVALID_PARAMETER(87)`。对照实验：WinDivert 自带 `netdump.exe` 用**完全相同的过滤串**得到 `error 5`（过滤串本身合法、非提权路径也正确），证明差异只在 C 字符串终止。改为 `CString::new(filter.as_str())` 后14/14 全绿。<br>该缺陷此前未暴露是因为堆布局碰巧在串尾跟了 `0x00`——属于**随分配器状态变化的潜伏 bug**，本次 M7 全量复跑才稳定触发。 |



| # | 命令 | 结果 |
|---|---|---|
| 1 | `cargo fmt --all --check` | ok |
| 2 | `cargo clippy --workspace --all-targets -- -D warnings` | 0 error / 0 warning |
| 3 | `cargo test --workspace` | **350 passed, 0 failed, 2 ignored**（M6 后 +3：`flowlens-procattr`5→8；`flowlens-capture` 14 全绿——含 §1.2 修掉的 WinDivert 过滤串缺陷） |
| 4 | `cargo deny check` | `advisories ok, bans ok, licenses ok, sources ok` |
| 5 | i686 `cargo check --workspace --all-targets` | ok |
| 6 | aarch64 `cargo check --workspace --all-targets` | ok（需 VS clang + 便携 NASM 入 PATH） |
| 7 | **i686 `cargo build --workspace`**（M7 新增） | ok（54.19s，4 个 i386 PE） |
| 8 | **aarch64 `cargo build --workspace`**（M7 新增） | ok（53.82s，4 个 ARM64 PE） |
| 9 | 前端 check/lint/format/vitest + `vite build` | 0 错 0 警，14 tests |
| 10 | `scripts/m1-smoke.ps1` … `m4-smoke.ps1` | 全 PASS（见 §2.2） |
| 11 | `scripts/m6-conformance.ps1` | PASS（119/119 scored + 桥 E2E） |
| 12 | **`scripts/m7-x86-smoke.ps1`**（M7 新增） | **PASS** |
| 13 | **`scripts/m7-arm64-build.ps1`**（M7 新增） | **PASS** |

### 2.1 测试实录

```text
cargo test --workspace :350 passed; 0 failed; 2 ignored   (M6 时347)

flowlens-procattr: 8 passed; 0 failed                     (M6 时5)
  map_arch_covers_every_wow64_combination ... ok          (7 种机器组合)
  query_arch_tells_wow64_x86_apart_from_native_x64 ... ok (真 SysWOW64/System32 进程)
  attribution_accuracy_against_spawned_x86_and_x64_clients ... ok
      ATTR ACCURACY: pid 32/32 (100.0%), arch 32/32 (100.0%)

flowlens-capture: 14 passed; 0 failed
  real_dll_without_elevation_fails_with_needs_elevation ... ok   (§1.2 修复后)
```

### 2.2 冒烟实录

```text
M1 SMOKE: PASS   (install 无管理员拒绝回滚 / 引擎缺失显式报错)
M2 SMOKE: PASS   CLI 10 rows ... ; UI storeRows=10 detail=1 rendered=10
                 fps 10000 rows P5=156.25 fps P50=161.29 fps
M3 SMOKE: PASS   curl https://example.com/ -> http 200 ; decrypted=True
M4 SMOKE: PASS   session 1 重启后完好、新 id 续号、sessions.db 4096 bytes
M6 CONFORMANCE: PASS   requirements 2026-07-28 -> 119/119 scored checks
                 bridge initialize/tools/list/tools/call -> exit 0
M7 X86 SMOKE: PASS     4 个 i386 PE + i686 svc/cli/桥 全链路
M7 ARM64 BUILD: PASS   4 个 ARM64 PE (0xAA64)
```

## 3. x86/x64 进程归属准确率报告

**方法**（`crates/flowlens-procattr/src/resolver.rs::attribution_accuracy_against_spawned_x86_and_x64_clients`）：

1. 本机（x64 Win11 build26300）绑一个回环监听，得到服务端 endpoint；
2. 每一轮 spawn **16 个真 32 位客户端**（`C:\Windows\SysWOW64\curl.exe`，PE `0x014C`）
   与 **16 个真 64 位客户端**（`C:\Windows\System32\curl.exe`，PE `0x8664`），全部指向该监听；
   curl 在 `--max-time` 内等待响应，连接保持 ESTABLISHED；
3. `accept()` 拿到每个连接的**客户端本地 endpoint**（真值来源就是我们 spawn 的 PID）；
4. 用 `ProcResolver::resolve(client, server)` 走**真实 owner-PID TCP 表**回查（`table_poll=0`，
   每次都拉真表，2s 内重试），比对返回 PID 是否 ∈ 我们 spawn 的 PID 集合；
5. 同时比对 `ProcessInfo.arch` 是否等于该客户端的预期架构；
6. 每轮结束 kill 全部子进程，不留残留。

**结果（实测）**：

```text
ATTR ACCURACY: pid 32/32 (100.0%), arch 32/32 (100.0%)
  x86 (WOW64): pid 16/16, arch 16/16
  x64 (native): pid 16/16, arch 16/16
test result: ok. 1 passed; 0 failed; 0 ignored
```

| 维度 | x86（WOW64 客人） | x64（原生） | 合计 |
|---|---|---|---|
| PID 归属正确率 | **16/16 = 100.0%** | **16/16 = 100.0%** | **32/32 = 100.0%** |
| 架构判定正确率 | **16/16 = 100.0%** | **16/16 = 100.0%** | **32/32 = 100.0%** |
| 归属为 `None`（诚实拒绝） | 0 | 0 | 0 |

**范围与限制**：

- 这是**本机（x64 Win11）**的 x86/x64 数据；**ARM64 客人（x86/x64 模拟）的准确率没有数据**——
  需要 ARM64 宿主（§5.1）。
- 覆盖的是 §5.4 的 **GetExtendedTcpTable 轻路径**（250ms 轮询 +2s TTL + PID 复用校验），
  **ETW 回填路径尚未实现**（计划 R6 记录的准确率缺口仍在），因此本报告不代表"含 ETW 的全量准确率"。
- 样本为回环、单机、短连接；跨机/丢包/表竞争下的表现未纳入本次测量。

## 4. 关键设计决策

1. **`map_arch` 修了一个 ARM64 相关的真实缺陷**：原实现只在 `process_machine` 为
   `I386/ARM64` 时取镜像架构，其余落到 `native_machine`。而 **x64 模拟进程在 ARM64
   Windows 上的 `process_machine` 正是 `AMD64`**，会被误判成 `Arm64`。现在显式
   `AMD64 => X64`（镜像机器优先于宿主机器），并用纯函数矩阵测试钉死 7 种组合。
2. **准确率必须用"真二进制 + 真 TCP 表"测**：伪造 `TcpConnection` 行只能测匹配逻辑，
   测不到 `IsWow64Process2`、`OpenProcess` 权限、表轮询时序这三层；所以 harness 直接
   spawn 系统自带的32/64 位 curl，真连接、真表、真 PID 比对。
3. **32 位客人只能 Generation1**：Hyper-V Gen2 是 UEFI/x64-only，32 位 Windows 走 BIOS
   Gen1；ARM64 客人相反只能 Gen2 + Microsoft Windows Secure Boot 模板。两条脚本分别
   固化了这个差异，避免"能建 VM 但起不来"的假通过。
4. **harness 用 curl 而非 ping**：`ping` 的参数是 `-n`，而连接需要 `--noproxy/--max-time`
   这些 curl 参数；两处常量分开（`X86_PING`/`X86_CURL`），第一次跑出0/16 就是把两者
   混用了——脚本测试当场暴露，已修正。
5. **PS5.1 的 `[Environment]::OSArchitecture` 在本机返回 null**（.NET 属性解析异常），
   ARM64 脚本改用 `RuntimeInformation::OSArchitecture` + WMI 回退，否则脚本会在自己的
   前置检查上炸掉而不是给出人话原因。

## 5. 已知边界与阻塞（M8 前置）

### 5.1 两条 VM E2E 无法在本机执行 —— 需要外部资源

| 阻塞项 | 需要什么 | 现状 |
|---|---|---|
| Win10 x86 VM 实跑 | ① 一个32 位 Windows 的 VHDX（或安装 ISO）② **管理员权限**（`New-VM`/`PowerShell Direct` 必需） | 本机非提权会话（`Get-VM` 即报权限不足），全盘无任何 `.vhdx/.vhd/.wim` 镜像 |
| ARM64 VM 实跑 | 一台 **ARM64 宿主机** + Win11 ARM64 镜像 | 本机是 x64（`RuntimeInformation::OSArchitecture = X64`）；**x64 Hyper-V 无法启动 ARM64 客人**，这是架构限制不是权限问题 |

脚本本身已交付、语法通过、前置校验实测会正确拒绝并给出原因；补上上述资源即可直接跑：

```powershell
# x86（需提权 +32 位镜像）
powershell -ExecutionPolicy Bypass -File scripts/m7-x86-vm-e2e.ps1 -Vhd C:\vm\win10-x86.vhdx
# ARM64（需 ARM64 宿主 + 镜像）
powershell -ExecutionPolicy Bypass -File scripts/m7-arm64-vm-e2e.ps1 -Vhd C:\vm\win11-arm64.vhdx
```

### 5.2 其余边界

1. **Tier 2 的"32 位 OS 全支持"未在真32 位系统上验证**：本机验证的是 WOW64（64 位系统
   跑32 位产物），32 位系统特有的差异（无 SysWOW64、驱动加载路径、`IsWow64Process2`
   返回 `native=I386`）要等 §5.1 的 VM。
2. **ETW 归属回填未实现**：准确率报告只覆盖 owner-PID 轻路径（§5.4 的 primary），
   计划 R6 提出的 ETW 路径仍是缺口。
3. **ARM64 归属数据为零**：`map_arch` 的 ARM64 分支只有纯函数单测，没有真机数据。
4. **aarch64 产物只构建不运行**：本机是 x64，ARM64 二进制无法执行（这是 §5.1 的宿主限制）。
5. **M4–M6 的已知边界继续有效**，见 [M4_REPORT.md](M4_REPORT.md) §4、
   [M5_REPORT.md](M5_REPORT.md) §5、[M6_REPORT.md](M6_REPORT.md) §5。

## 6. 下一里程碑

**M8 — 自研内核 + GA**（计划 §13，4 周）：WFP 驱动（双环数据面、ALE 归属、规则下推）、
驱动签名 attestation、切换默认后端并把 WinDivert 降为回退、MSI+NSIS 双架构安装器、文档站。
M7 给它的输入是：三目标**全量构建**链路已通（含 clang/nasm 工具链前置）、WOW64 架构判定
矩阵已修、归属准确率有了第一份基线（100% @ 轻路径，回环样本）。

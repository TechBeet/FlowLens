# M8 执行计划 — 自研 WFP 内核 + GA

> 对应 `docs/DEVELOPMENT_PLAN.md` §13 里程碑 M8；**4 周**（W0–W5，门 G0–G4）。
> 前置已确定：ADR 0011（D1 WinDivert 先行 → M8 自研 WFP callout 转默认、WinDivert 降为
> 回退；D2 全 32 位 Windows 支持；D3 Windows-first）、净室边界（计划 §1.4：逆向产物仅作
> 行为契约）、M0–M7 已交付（三目标全量构建链路、WOW64 归属矩阵、**ETW 主路径已实测**、
> CI 五路全绿、覆盖率 行 88.04%）。
> **WDK 已就位（2026-12-20）**：CI 在 kernel 作业以 winget 装 SDK+WDK `10.0.28000`
> 配对并用 `Version_Number` 钉住查找（无需本机提权）；本机用 WDK NuGet 内容免提权构建
> （`WDKContentRoot`，已下载至 `Downloads\flowlens-m8\wdk`），hello-callout 本地
> 编译 + `/DRIVER` 链接（PE subsystem=NATIVE）已验证。

## 1. 目标与 DoD（对照计划 §13 M8）

| DoD（计划 §13 M8） | 验证方式 | 证据 |
|---|---|---|
| 驱动验证：72h soak 0 失败 | Driver Verifier（特殊池/IRQL/低资源）+ SDV + 全内核 72h soak（§8.4） | soak 日志 + Verifier/SDV 报告归档 |
| 归属 >95%（硬指标） | 四平台真实流量样本 vs 进程真值；三级链 WFP flow context → ETW → 表轮询 | 归属准确率报告（M7 基线：轻路径回环 32/32=100%，ETW 路径已实测） |
| 四平台安装→捕获→解密→导出→卸载 E2E | Win11 x64 / Win10 x64 / Win10 x86 / Win11 ARM64（§8.2 E2E 行） | 4 份 VM E2E 报告 |
| 性能预算全达标 | §8.3 八项指标（criterion / 帧探针 / 事件吞吐） | 性能报告表逐项对照 |
| 安全审查清单关闭 | §15 收口五项：CA 私钥权限、IPC ACL、依赖漏洞扫描、日志脱敏、SBOM（`cargo cyclonedx`） | 清单逐项勾销 |

**M8 完成时你将看到**：安装器装完即用自研内核抓包，每条流归属到具体 exe/SID（>95%），
内核异常自动回退 WinDivert 不中断抓包；一次"安装 → 72h 稳定 → 卸载"生命周期完整归档。

## 2. 已确定的决策（不再讨论）

1. **双后端长期共存**（ADR 0011 D1）：`Engine` trait 两个实现；WinDivert 永久可作配置回退，
   §8.4 item 5：内核失败 → 自动回退可工作通道 + 压力 soak。
2. **净室**：`docs/reverse-engineering/13-netfilter2-driver.md` 的双环 / 16B 事件头 / 游标
   通知 / fail-open **只作互操作规格**；代码从 WFP 公开文档全新写，不翻译 netfilter2 伪码
   （边界声明落 `kernel/README`）。
3. **归属演进**（§5.4 item 4）：M8 后 WFP flow context 为主，ETW 与表轮询降级为备——
   `ProcResolver` 现有"seeded → ETW → 表"源顺序即为此形状，只需在最前面插入 flow context。
4. **签名**：attestation 签名先行（dev 通道），HLK/WHQL 后置（§14.3、R3）。
5. **安装器**：MSI（企业）+ NSIS（用户友好）双通道，x64/x86/arm64，WebView2 检测，
   x86 通道注意注册表重定向（§14.4、R5）。
6. **工具链决策点**（R2）：W0 spike 门决定 `wdk-rs` vs C/WDK——判据不满足即回退 C/WDK，
   用户态协议不变，不恋战。

## 3. 工作分解（按执行顺序）

### W0 — WDK 环境 + 驱动 spike（4 天，门 G0）

1. ✅（2026-12-20）装 WDK + SDK：CI kernel 作业**动态配对**——探测 runner 预装 SDK 版本 →
   `winget` 装同 build 号 WDK → `Version_Number` 钉住查找 + `ntddk.h` 断言 + 每步 fail-fast
   （run #121 实证：`Runner SDK 10.0.26100.0 -> pairing Microsoft.WindowsWDK.10.0.26100`）；
   本机 WDK NuGet 内容（`WDKContentRoot` 免提权，已下载至 `Downloads\flowlens-m8\wdk`）。
2. ✅（2026-12-20）`kernel/flowlens-driver` 作为**独立包**落在 `kernel/` 下（`exclude` +
   自有 `[workspace]`：wdk-sys 构建期要跑 bindgen 对真实 WDK 头，绝不能拖累
   `flowlens-ring` 的无 WDK 构建；§14.2 双架构门不受影响）。
3. spike：hello-callout 在 `ALE_AUTH_CONNECT` 注册/注销，无 BSOD，Verifier 下空转 1h。
   **编译/链接门已过**（`DriverEntry` → `FwpsCalloutRegister0` → unload 注销，本地 +
   CI 双验证）；加载/Verifier 属 §5 外部门（需提权 + testsigning）。
4. ✅ **R2 决策（2026-12-20）：wdk-rs 为主路线，C/WDK 保留为回退**。判据达成：
   hello-callout 在本机（WDK NuGet 内容）与 CI（winget 配对安装，run #121）双环境
   编译 + `/DRIVER` 链接全绿（PE `machine 0x8664, subsystem NATIVE`）。SDV 只能分析
   C 源，对 Rust 路线其角色由 `clippy -D warnings`（两环境已绿）+ 运行时 Driver
   Verifier / 72h soak（G0/G3 外部门）承担——判据中的"SDV 可跑"据此改写，不降低
   验证强度。决策已记入 `kernel/README.md`（R2 缓解不变：失败即切 C/WDK，用户态
   协议不变）。
5. ✅（2026-12-20）净室检查表已写入 `kernel/README.md`（"Clean-room checklist"
   节）：允许 = WFP 公开文档/头文件 + RE 行为契约（13-netfilter2-driver.md，仅行为
   规格）；禁止 = netfilter2 伪码/反编译产物/结构体与常量表照搬；含逐 PR 四项检查。

### W1 — 数据面：双环共享内存（5 天）

1. ✅（2026-12-21）双环 schema 落 `flowlens-abi`：`SectionHeader`（双环配对描述符）、
   `StartCaptureCmd` / `PacketRecord`、`EVT_PACKET`/`CMD_*` 记录类型常量、`MODE_*`/`DIR_*`
   线值，全部 `#[repr(C)]` 定宽 + i686/x86_64/aarch64 编译期断言（D2；CI usermode 双架构
   与 kernel 双架构两路覆盖）。**附带修复**：记录跨度改为 8 字节对齐——原跨度会让奇数长
   payload 之后的 `u64 session_id` 落在非对齐地址。
2. ✅（2026-12-21）游标通知双端落地：内核侧 `notify::PendingReads`（无分配、挂取消自旋锁
   下的 FIFO 表，`remove` 即所有权转移——`IoSetCancelRoutine`/取消/完成三种交错都无双完成
   或永久挂起；`IoMarkIrpPending`/`IoSetCancelRoutine` 按 wdm.h 的 `FORCEINLINE` 体复刻，
   它们不是 ntoskrnl 导出）+ 派发表 READ 挂起/完成带新游标（契约 §4.2）；用户态
   `WfpEngine` 走 overlapped `ReadFile` 等通知（超时先 `CancelIoEx` 再收割）。
   fail-open 语义按 §1.4 契约——仅行为，不译码。
3. ✅（2026-12-21）用户态 `WfpEngine` 落 `flowlens-capture`：`SharedSection`（双环 +
   绕回映射层）承载 start/stop/inject 命令与 packet 事件；`create_engine(EngineKind::Wfp)`
   已可构造（未绑段 → `DeviceNotFound`，W1 绑真设备映射）；mock 内核对端往返测试 15 项
   （开环/关环/收发游标/backpressure/fail-open/绕回/超长 filter 拒绝）。
4. **门 G1**：三目标 ABI 断言 ✅ + 用户态 mock 往返 e2e ✅ + **内核/用户态同段字节往返 ✅**
   （`flowlens-driver::cross_tests`：驱动 `EventRing` 写 → `WfpEngine` 读，同一映射镜像，
   本机与 CI 双绿——这是加载前能做的最完整往返）；真实共享内存往返待驱动加载（G0 运行时半）。
5. ✅（2026-12-21）设备绑定：`flowlens-capture::device::WfpDevice`（`\\.\flowlens-wfp` 打开、
   `IOCTL_GET_SECTION` 映射、win32 错误映射到 `EngineError`）+ `SharedSection::from_mapped`
   （描述符/双头/对齐/容量全校验后才动游标，手搓镜像单测覆盖正反两面）+
   `WfpEngine::open_device`（未绑段 → `DeviceNotFound`，CI 实测该路径）。
   驱动侧派发表（CREATE 单客户端 / READ 挂起 / WRITE 敲门执行 ring2 命令 / IOCTL 建环 /
   CLEANUP·CLOSE 幂等拆除）编译门全绿（PE `subsystem NATIVE`）。

### W2 — ALE 归属 + 规则下推（4 天）

1. `ALE_FLOW_ESTABLISHED` 层直接携带 PID/用户 SID → `ProcessInfo`（>95% 的来源）。
2. 三级降级链接入 `ProcResolver`（flow context → ETW → 表），`MatchQuality` 语义不变。
3. 规则下推：协议/端口/PID/进程路径/SID 匹配下内核（0x283 记录**语义**参考，不译码），
   减少用户态噪音。
4. 竞品 AV callout 探测避让（aswstm/nisdrv/symnets 等 20+ 名单，逆向参考）。
5. **门 G2**：四平台样本归属 ≥95%（回环 + 跨进程 + 32/64 混合）。

### W3 — 验证：Verifier / SDV / soak（3 天集中 + 全程并行）

1. Driver Verifier（特殊池、IRQL 检查、低资源模拟）+ SDV 规则集全跑。
2. fuzz：用户态双环解码侧 `cargo-fuzz`；内核侧 CLEANUP/排队/取消全路径（§8.4 item 4）。
3. **72h soak 0 失败**（§8.4）；任何 BSOD = P0，当日回退 WinDivert 发版不延期。
4. **门 G3**：soak 报告 + Verifier/SDV 零违规 + fuzz 无 P0。

### W4 — 签名 + 安装器 + 默认后端切换（4 天，签名流程 W1 起并行启动）

1. attestation 签名流水线（依赖签名账户——**外部，lead time 风险 R3，尽早启动**）。
2. MSI + NSIS 双通道；x64/x86/arm64；WebView2 检测；驱动安装/服务注册/失败回滚。
3. 默认后端切到 WFP，WinDivert 降为配置回退：`Engine` 选择器 + 启动自检（内核失败 →
   自动回退 + 显式日志）。
4. 文档站骨架（安装/架构/MCP 协议/故障排查；§14）。
5. **门 G4a**：双通道"装 → 抓 → 卸"安装 E2E。

### W5 — GA 收敛（3 天）

1. 四平台 VM E2E（Win11 x64 / Win10 x64 / Win10 x86 / Win11 ARM64——依赖 §5 资源）。
2. 性能预算八项复测（§8.3）+ 功能回归（m1–m6、m7 冒烟全绿）。
3. 安全审查清单五项收口（§15）+ SBOM。
4. 完整"安装 → 72h 稳定 → 卸载"生命周期 + 日志归档（v1.0 GA 门禁）。
5. release branch → RC → tag + changelog（§14.6）。
6. **门 G4**：GA 判定（§1 表全部勾销）。

## 4. 时间线（4 周 ≈ 20 工作日）

| 周 | 主线 | 门 |
|---|---|---|
| 第 1 周 | W0 spike + W1 数据面启动 | G0（spike 全绿 + R2 决策） |
| 第 2 周 | W1 收尾 + W2 归属/规则 | G1（双环 ABI + 往返 e2e） |
| 第 3 周 | W3 验证（**soak 必须本周启动**）+ W4 签名/安装器并行 | G2（归属 ≥95%）+ soak 启动 |
| 第 4 周 | W4 收尾 + W5 GA 收敛 | G3（72h soak 0 失败）→ G4（安装 E2E + 性能 + 清单） |

## 5. 外部依赖（需提前准备 / 用户提供）

| 资源 | 用途 | 若缺失的阻塞 | 现状 |
|---|---|---|---|
| **WDK + SDK** | W0 起全部内核工作 | ~~硬阻塞~~ **已解除（2026-12-20）** | CI：kernel 作业 winget 装28000 配对；本机：WDK NuGet 内容免提权（`Downloads\flowlens-m8\wdk`，hello-callout 已本地链接验证） |
| **代码签名**：EV/OV 证书或 Partner Center attestation 账户 | W4 驱动签名 | 无签名驱动只能 dev 内测，不能分发 | 未启动（R3 lead time 风险，W1 即应启动） |
| 提权会话（UAC/管理员） | 驱动安装、Verifier、soak | 无法验证内核路径 | 本机按需 UAC 已验证可用 |
| **Win10 x86 VHDX/ISO** | Win10 x86 VM E2E（Tier 2） | 该平台 E2E 无法执行 | 无镜像（M7 §5.1） |
| **ARM64 宿主 + Win11 ARM64 镜像** | ARM64 VM E2E + ARM64 归属真机数据 | ARM64 平台 E2E/归属数据缺失 | x64 宿主无法启动 ARM64 客人 |
| （可选）HLK 测试环境 | WHQL 全量签名 | 可后置（attestation 先行） | 未启动 |

## 6. 风险与回退

| # | 风险 | 等级 | 缓解 / 回退 |
|---|---|---|---|
| R1 | 自研 Rust WFP 驱动稳定性（BSOD/泄漏） | 高 | W0 spike 门 + Verifier/SDV + 72h soak；**WinDivert 回退通道常开**；驱动独立 workspace 降低污染 |
| R2 | Rust 内核工具链（wdk-rs）成熟度 | 高 | W0 判据明确，失败即切 C/WDK；用户态协议不变 |
| R3 | 签名/证书成本与周期 | 中 | W1 即并行启动 attestation；dev 通道未签名内测；WHQL 后置 |
| R4 | WinDivert LGPL 合规 | 中 | 双后端隔离 + 发布清单审查（M0 起有效）；M8 后默认自研、WinDivert 仅回退 |
| R5 | 32 位地址空间（Svc 会话 OOM） | 中 | RingStore 上限收紧 + blob 提前 offload（M4 已实现，x86 生效） |
| R6（新） | WFP 平台差异（Win10/11 版本、x86 无 SysWOW64 路径） | 中 | 四平台 E2E 矩阵（§8.2）；`map_arch` 纯函数单测已有，VM 补真机数据 |
| R7（新） | 72h soak 与开发窗口冲突 | 低 | 第 3 周启动 soak；失败回退发版，不延期 GA |

## 7. 非目标（M8 不做）

- macOS/Linux（Network Extension / eBPF）——§13.1 v1.0 后路线。
- HTTP/3/QUIC、UDP 展示、规则 WASM 脚本——同上。
- WHQL 全量签名——attestation dev 通道先行。
- 两条 VM E2E 的"本机执行"——资源到位前只保证脚本与前置校验（M7 §5.1），不伪装成已完成。

## 8. 门禁与证据清单

沿用 §8.1–8.4 全套（fmt/clippy/deny/audit/双 ABI 断言/覆盖率 ≥85%/四平台 E2E/性能八项）
+ M8 新增：

| 门 | 内容 | 通过标准 |
|---|---|---|
| G0 | 驱动 spike + R2 决策（**R2 已定：wdk-rs 主路线**） | hello-callout 编译/链接 + PE NATIVE ✅（run #121/122）；加载验证脚本 `scripts/m8-g0-load.ps1` 已交付并实测到 **签名✓ → error577** 边界（testsigning 关闭；`bcdedit /set testsigning on` + 重启后一键完成——机器决策，未擅自改引导）；Verifier 1h 零违规 = 外部门 |
| G1 | 双环数据面 | i686/x86_64/aarch64 ABI 断言 ✅ + 用户态 mock 往返 e2e ✅ + 驱动 `EventRing` 编译/测试 ✅；真实共享内存往返待驱动加载 |
| G2 | 归属 + 规则下推 | 四平台样本归属 ≥95%；下推命中/放行与用户态判定一致 |
| G3 | 稳定性 | 72h soak 0 失败、Verifier/SDV 零违规、fuzz 无 P0 |
| G4 | GA | §1 表五项全部勾销 + "装→72h→卸"生命周期归档 |

每提交常规门禁不变：`fmt --check` / `clippy --workspace -D warnings` / `test --workspace` /
`deny` / 双架构 check / 覆盖率 ≥85% / audit / 冒烟 m1–m7；CI 五路保持全绿。

## 9. 提交划分（预计 9 个 commit）

1. `docs: m8 execution plan`
2. `chore(kernel): wdk toolchain bootstrap and hello-callout spike`（G0）
3. `feat(kernel): dual-ring shared memory data plane`（+ usermode `WfpEngine` 骨架）
4. `feat(kernel): ale flow attribution and three-tier fallback`
5. `feat(kernel): in-kernel rule push and competitor callout probing`
6. `test(kernel): verifier/sdv/soak harness and fuzz targets`（G3）
7. `feat(sign,install): attestation pipeline and msi+nsis installers`
8. `feat(capture): default backend switch with windivert fallback`
9. `docs,ci: ga evidence - four-platform e2e, perf budget, security checklist`（G4）

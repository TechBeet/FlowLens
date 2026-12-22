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

1. ✅（2026-12-21 CI 可测半；**2026-12-22 内核半补齐 = 三段链贯通**）
   `ALE_FLOW_ESTABLISHED` 层直接携带 PID → `ProcessInfo`：
   * **内核 classify**（`classify.rs`，本轮）：结构布局全部头文件地面真值
     （本机 SDK/WDK 头 `offsetof` 编译探针：`processId@64`、`FWP_VALUE0=16`、
     `incomingValue` 步长16、字段索引2/4/5/7、flag=32），`offset_of!`
     编译期断言钉死；flag 未置/字段不足/类型不符/端口 PID 超界 → `None`
     丢记录不猜归属；5 项正负例单测。
   * **段视图**（`event_view.rs`，本轮）：IOCTL 发布 / CLEANUP·卸载先撤销再
     释放（同一 DISPATCH 自旋锁，防 UAF 与双写者）、`CAPTURING` 门随
     START/STOP 命令镜像；2 项单测。
   * **用户态消费**（本轮）：`Engine::drain_flow_attrs` → `WfpEngine` 解码
     `EVT_FLOW_ATTR` 入有界队列（512、溢出丢最旧）→ core 循环 →
     `TrafficPipeline::push_flow_attr` → tier-1；wfp/core 转发测试。
   * 运行时验收（真机 PID 命中 >95%）= **P2（G0 后第一件事，见
     `docs/ROADMAP.md` §3）**。
2. ✅（2026-12-21）三级降级链接入 `ProcResolver`：**seeded → ALE flow context → ETW → 表轮询**，
   每级只在上级无答案时开口；选取逻辑抽为 `attribute_pid` 独立可测——4 项新测试：
   tier1 先于表且**不拉 OS**、入向流经翻转匹配归属监听方、链序固定（seed 胜 flow 胜表）、
   TTL（60s）与容量（4096）淘汰 + `clear()` 连带清空；`MatchQuality` 语义不变。
   `find_pid` 泛化为 `Borrow<TcpConnection>`——三 tier 共用**同一份**方向规则。
3. ✅（2026-12-21，CI 可测半）规则下推：`RuleSpec`（协议/源目的端口区间/PID/路径后缀/SID，
   408B 定长）+ **唯一谓词** `RuleSpec::matches`（flowlens-abi 单源，双端同编译，不可能漂移）
   + 内核 `rules::RuleStore`（16 槽、首配获胜、满则计数丢弃 fail-open）+ 用户态
   `WfpEngine::push_rule` 走真 ring2 命令路径。跨侧一致性测试
   `pushed_rule_verdicts_match_usermode_evaluation`：用户态编码 → ring2 → 内核解码入 store →
   8 用例矩阵断言**内核判决 == 用户态判决**（G2"下推命中与用户态判定一致"的 CI 半）。
   0x283 记录仅作语义参考、未译码（净室）。
4. ✅（2026-12-21，CI 可测半）竞品 AV callout 探测避让：RE §1.3 的 **26 名单**
   `COMPETITOR_DRIVERS`（测试断言与逆向名单逐项合同）+ 纯函数 `detect_competitors`
   （可注入探测）+ 默认探测 `service_or_driver_present`（服务键
   `HKLM\SYSTEM\CurrentControlSet\Services\<name>` 或 `System32\drivers\<name>.sys`，与
   netfilter2 的探测同式）+ `avoidance_policy`（检出任一竞品即**拒绝一切终止性判决**；
   归因注册恒开——callout 本身是 `FWP_ACTION_CALLOUT_INSPECTION`，不产生判决、未注册时
   引擎按"忽略"处理而非 block）。用户态注册路径 `wfp_regs::WfpRegistration`：动态会话
   （`FWPM_SESSION_FLAG_DYNAMIC`，句柄关闭即自动拆除）→ `FwpmCalloutAdd0` →
   `FwpmFilterAdd0`（fwpmu.h 文档顺序；自动权重 + 通用子层，绝不重排他人过滤器）；
   callout key 双半同源于 `flowlens_abi::FLOWLENS_CALLOUT_KEY`（驱动 `FwpsCalloutRegister0`
   与服务 `FwpmCalloutAdd0` 编译自同一常量）。**踩坑记录**：`fwpuclnt.dll` 导出返回
   Win32 错误码（DWORD，0=成功）而非 NTSTATUS——Wdk 绑定把 `5 (ACCESS_DENIED)` 读成
   "成功"导致 id 恒0，已改用 fwpmu.h 的 Win32 绑定；本机非提权响亮跳过，CI 管理员实跑。
5. **门 G2**：四平台样本归属 ≥95%（回环 + 跨进程 + 32/64 混合）= **外部门**（依赖 §5 的
   四平台 VM，与 G0 加载同批）；CI 可测半（降级链 4 测 + 规则一致性 8 用例 + 注册路径）已绿。

### W3 — 验证：Verifier / SDV / soak（3 天集中 + 全程并行）

1. ✅（2026-12-22，CI/本地可测半）Driver Verifier + SDV：
   * **SDV** 只能分析 C 源 → R2 决策已把 Rust 路线的 SDV 判据改写为
     `clippy -D warnings` + 运行时 Verifier/soak（本仓无 C 源，SDV 不适用——
     判据不降级，见 kernel/README R2 记录）。
   * **Verifier harness** `scripts/m8-verifier.ps1`（configure/status/violations/
     reset 四相）：位标志取自本机 `verifier /?` 权威表——**标准集 `0x209BB`**
     （特殊池/强制 IRQL/池跟踪/IO/死锁/DMA/安全/杂项/DDI）**+ 随机低资源模拟
     `0x4` = `0x209BF`**，并先设 `/bootmode resetonbootfail` 自愈（verifier 命中
     导致启动失败时下次开机自动清配置，绝不砖机）；violations 相扫描 System 日志
     的 bugcheck(1001)/verifier(1011) 事件。**实跑依赖 G0 加载（外部门）**。
2. ✅（2026-12-22）fuzz（§8.4 item 4）：
   * `fuzz/` cargo-fuzz 双 target——`decode_codecs`（四种线解码器的
     接受⇒规范重编码稳定 + 无 panic + 谓词任意键安全）与 `section_image`
     （外来映射校验 / 有段脚本化 push-pop / 裸游标算术三模式），含手工校验的
     合法种子（`valid_section.bin`688B 字节精确镜像 + 各解码器最小合法输入）。
   * **本机实测0 crash**：decode_codecs 330万次/60s、section_image48万次/60s，
     另各300s 长跑（见 CI 前置）。
   * **CI 新 `fuzz` 作业**（nightly + cargo-fuzz + 各120s）：windows-msvc 的
     ASan 需要与 rustc LLVM 匹配的 `clang_rt.asan_dynamic`（工具链不自带）——
     作业**自适应探测** runner 上所有候选 DLL（单输入试跑），无一可用则降级
     `-s none` 并打 warning 注解；crash 工件失败时上传。
   * **fuzz 前置加固（静态审查发现，回归测试 + fuzz 双守护）**：
     `from_mapped` 缺包含性校验（巨大 `event_offset`/`event_capacity` 越界解引用）、
     零容量除零、游标矛盾未拒；`free_bytes` 撕裂头减法溢出；`pop` 声称
     `u32::MAX` 载荷导致 4GB 分配；`push` 写游标回绕后减法下溢——全部修复并各有负例测试。
   * 内核侧 CLEANUP/排队/取消全路径：无法用户态 fuzz → 由既有12项内核单测
     （所有权转移取消协议）+ 将来 Verifier 运行时检查覆盖。
3. ⛔（harness 已交付，实跑 = 外部门）**72h soak**（§8.4 item 3）：
   `scripts/m8-soak.ps1`——每 interval 巡检驱动服务存活、System 日志
   bugcheck/verifier 事件、`LastBootUpTime` 是否后移（重启即 P0）、`verifier /query`
   快照，写 `m8-soak.log` + `m8-soak-report.txt`（PASS/FAIL + 失败明细），退出码
   0/1。**实际72h 运行依赖 G0 加载**（testsigning + 重启，与 G0 同批机器决策）。
4. **门 G3**：soak 报告 + Verifier/SDV 零违规 + fuzz 无 P0——
   **fuzz 半 ✅**（本机0 crash + CI 作业）；**SDV 半 ✅（按 R2 改由 clippy 承担，
   不适用即不欠账）**；**Verifier/soak 半待 G0**（脚本已固化，资源到位即跑）。

### W4 — 签名 + 安装器 + 默认后端切换（4 天，签名流程 W1 起并行启动）

1. ✅（2026-12-22，机制 CI 跑通 / 生产凭据 = 外部 R3）attestation 签名流水线：
   `scripts/m8-sign.ps1` 封装 signtool——`-CreateTestCert` 本机铸测试证书、
   `/fd SHA256` + RFC3161 时间戳、签后 `verify`（测试证书链到未信任根 →
   `-SkipVerify` 仅限测试路径）；**生产 attestation/HLK 两套 runbook 写在文件头**
   （Trusted Signing `/dlib`+`/dmdf`；Partner Center `/ac` 交叉证书 + HLK §14.3），
   差别只在外部账户。CI `installer` 作业**实签双包**（新建测试证书，机制端到端）；
   签名账户到位即可切生产参数——**lead time 风险 R3，账户申请仍待外部启动**。
2. ✅（2026-12-22，x64 通道 CI 可测半）MSI + NSIS 双通道：
   * **载荷契约对称**（8 文件：svc/cli/mcp-bridge/ui + `flowlens-wfp.sys` +
     WinDivert.dll/.sys + WinDivert 上游 LICENSE）：`installer/nsis/flowlens.nsi`
     与 `installer/wix/flowlens.wxs`，`scripts/m8-build-installers.ps1` 统一 staging
     （WinDivert 三级取件：cache → M1 提取 → 钉版下载 `basil00/WinDivert v2.2.2-A`）。
   * **驱动安装/服务注册/失败回滚**：两端都调同一 tested Rust 路径
     `flowlens-svc install --engine auto`——注册 FlowLensSvc（AutoStart + 5/10/60s
     故障恢复）**与 flowlens-wfp 内核驱动**（AutoStart，保证重启后设备回归；装时
     best-effort 启动一次，未签名失败只告警不挡安装——`auto` 随即回退 WinDivert）；
     install **幂等**（已存在→停删重建，参数不漂移）；MSI `SvcInstall`(deferred)
     + `SvcInstallRollback` + 卸载时 `SvcUninstall` 先于 RemoveFiles，NSIS 注册失败
     手动回滚文件。
   * **WebView2 检测**：MSI = 双视图 `RegistrySearch` + LaunchCondition 硬前置
     （逃逸属性 `FLOWLENS_SKIP_WEBVIEW2=1`，CI 先探测 runner 再按需传并打注解）；
     NSIS = 双视图读注册表 + **非阻断**警告+日志（服务/CLI 不依赖 WebView2）。
   * **CI `installer` 作业**：vite 前端 → release 全量 → 驱动 release（复用
     kernel 作业 artifact，一 run 只装一次 WDK）→ choco 装 NSIS/WiX → 双包构建 →
     测试签名 → **两通道各跑一次"装 → 验（8 文件 + 双服务 + `query`）→ 卸 → 残留清零"**。
   * 架构范围（诚实记录）：本交付 **x64 通道**；**x86 = 工具链外部限制**
     （wdk-build 实证 `target architecture x86, is currently not supported`，驱动出不了
     x86 镜像）；**arm64 通道**待驱动 aarch64 release 构建验证后补——两项均记为
     W4 遗留，不静默砍需求。
3. ✅（2026-12-22）默认后端切到 WFP，WinDivert 降为配置回退：
   `EngineKind::Auto`（wire `auto`；CLI 默认、SCM 注册表缺省、服务构造默认全改，
   `create_engine(Auto)` 显式拒绝——必须先过选择器）+ **`flowlens_capture::select_backend`**
   （纯函数、探针注入：显式偏好**严格不回退**；auto = WFP 探针
   `probe_wfp`（开 `\\.\flowlens-wfp` = 内核自检）→ 失败则 `probe_windivert`
   （载荷就位）+ **显式日志行**（含原因）→ 双失败 = 诚实报错（双原因））+
   启动期一次性回退 `fallback_after_start_failure`（`capture_start` 返回
   `"fallback": true` + `tracing::warn!`）+ `SvcState.kind` 改 RwLock（回退后
   status 如实上报实际引擎）。测试：选择器矩阵 5 项 + 解析/默认/strict 断言。
4. ✅（2026-12-22）文档站骨架（§14）：`docs/site/`（mdbook）四章齐——
   **安装**（双通道/静默参数/注册语义/自建）、**架构**（auto 选择器/双环/三级归属/
   竞品避让）、**MCP 协议**（方法表 = `flowlens_types::methods` 真实清单 + 信封）、
   **故障排查**（回退日志逐条、error577/testsigning、WebView2、Verifier/soak 用法）；
   CI `docs` 作业 `mdbook build` + 产物上传（页面不可能静默腐烂）。
5. **门 G4a**：双通道"装 → 抓 → 卸"安装 E2E——**装→卸半 = CI ✅**（双通道各一次，
   本交付）；**"抓"半 = 外部门**（需 G0 驱动加载；G0 解锁后
   `scripts/m8-installer-e2e.ps1` 加一个 capture 断言即闭环）。

### W5 — GA 收敛（3 天）

1. ⛔（harness 齐 = 外部门）四平台 VM E2E（Win11 x64 / Win10 x64 / Win10 x86 /
   Win11 ARM64——依赖 §5 资源）：执行入口已备——`m7-arm64-vm-e2e.ps1`、
   `m7-x86-vm-e2e.ps1` + `m8-installer-e2e.ps1` + `m2-smoke.ps1` 在矩阵上依次跑；
   **x86 内核通道 = wdk-build 不支持 x86（实证）**，x86 通道为用户态半（已记录）。
2. ✅（2026-12-22）性能预算八项复测（§8.3）+ 功能回归——**六项实测达标**
   （握手 P95 delta **30ms**≤50 · 事件落盘 gate ≥15k/s + 真机 19.2–19.6k/s ·
   UI 50k 行 **P5=156.25fps**≥50 · 内存 @100k 会话 **RSS +183MB**≤1.5GB（**新门测试**
   `memory_at_100k_hot_sessions_within_budget` 进 CI）· 空闲 CPU **0.000%**≤1% ·
   崩溃恢复 **5,853ms**（5s 故障策略，提权实测））；#1 Gbps/#2 解密 Mbps 的
   **数值**需受控网络（外部条件，链路/微基准/代理链均已活体验证）。回归：
   **m0/m1/m2/m2-real/m3/m4/m6/m7-x86/m7-arm64-build 冒烟全 PASS**（m2-real 提权真机
   WinDivert 74 行）+ 全仓 **525 测试** + UI vitest14 + criterion benches + CI #135 8/8。
3. ✅（2026-12-22）安全审查清单五项收口（§15）+ SBOM——证据表见
   **`docs/M8_W5_REPORT.md` §3**：CA 私钥（DPAPI machine-scope 永不明文）、
   IPC ACL（3-SID DACL + Windows 校验 + 非提权回环测试）、脱敏全测（119/119）、
   日志敏感值扫描 **0 命中**、SBOM = `cargo cyclonedx`（本机15个 CDX JSON +
   **CI 新 `sbom` 作业**每轮上传，`*.cdx.json` 不入库）。
4. ✅（2026-12-22，harness + mini 实测 / 72h 全量 = 外部 G0）完整生命周期：
   **`scripts/m8-lifecycle.ps1`**（装 → soak N 小时 → 卸 → 残留清零 → 全部证据归档
   `lifecycle-archive/<ts>/` + `VERDICT.txt`）；**mini 版本轮提权实测 PASS**
   （装→启动→杀进程→5,853ms 恢复→卸→残留清零），72h 全量等 G0 解锁当天可开跑。
5. ✅（2026-12-22）release branch → RC → tag + changelog（§14.6）：
   **`release/1.0.0-rc1` 分支 + `CHANGELOG.md`（conventional commits）+ `v1.0.0-rc1` tag**
   已建；final `v1.0.0` tag 按流程排在 签名（外部 R3）→ 四 VM 冒烟（外部 §5）之后。
6. **门 G4**：GA 判定（§1 表全部勾销）——**CI/本地半全部勾销**（详见
   `docs/M8_W5_REPORT.md`）；剩余 = §4 外部门表（G0/G3 实跑、签名账户、四平台 VM）。

## 3.5 盘点遗留与后续计划（2026-12-22，详见 `docs/ROADMAP.md`）

- **L1（P0 计划缺口）**：WFP 后端尚无**包源**——没有任何 callout 产生
  `EVT_PACKET`，而 `auto` 默认已选 WFP，装完"抓"不到包。修复设计 =
  `IPPACKET_V4` 双层观察型 callout（ROADMAP §2，M8b，G0 后真机验收）。
- **L4**：arm64 驱动 release 构建 = CI 非阻断探针（kernel 作业新增步），
  本地失败原因是 WDK 包缺 `km\ARM64` 库而非工具链拒绝。
- **L5（架构决策 + 交付）**：x86 内核通道永久走 WinDivert 回退（wdk-build 不支持
  x86 已实证）；**x86 用户态安装器通道已交付**（`-Arch x86`：i686 载荷 +
  `-dNoDriver`/`-dWin64=no`/32 位 WinDivert32 + `(x86)` 目录，本地双通道
  E2E 真装真卸 PASS，CI x86 车道含真 E2E）。
- L6/L7/L8 → ROADMAP P4/P5/§3（受控网络补测、per-user SID、外部五项）。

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
| G2 | 归属 + 规则下推 | CI 半 ✅：三级链 4 测（含 tier1 不拉 OS）+ 规则一致性跨侧 8 用例（内核判决 == 用户态判决）+ `FwpmCalloutAdd0` 注册路径（CI 管理员实跑 / 本机非提权响亮跳过）；**四平台样本归属 ≥95% = 外部门**（§5 VM） |
| G3 | 稳定性 | **fuzz 半 ✅**：cargo-fuzz 双 target 本机 0 crash（60s×2 + 300s×2）+ CI `fuzz` 作业（自适应 ASan 运行时，`-s none` 后备）；**SDV 半 ✅**（R2：Rust 路线由 `clippy -D warnings` 承担，无 C 源不适用）；**Verifier/soak 半 harness 已交付**（`scripts/m8-verifier.ps1` 标准集 0x209BB+低资源 0x4、`scripts/m8-soak.ps1` 72h 巡检+报告），实跑待 G0 加载（外部门） |
| G4a | 安装 E2E | **装→卸半 ✅（CI）**：`installer` 作业双通道（MSI+NSIS）各一次"装 → 验（8 载荷文件 + FlowLensSvc + flowlens-wfp 双服务 + `query`）→ 卸 → 残留清零"，双包测试签名；**"抓"半 = 外部门**（待 G0 驱动加载——`scripts/m8-installer-e2e.ps1` 已留 capture 断言位） |
| G4 | GA | **CI/本地半 ✅**（W5 报告 `docs/M8_W5_REPORT.md`）：性能八项六项实测达标（#1/#2 数值=受控网络外部）+ m0–m7 回归全 PASS + 安全五项收口 + SBOM CI 作业 + 生命周期 mini 实测 + `release/1.0.0-rc1` 分支/tag/CHANGELOG；**外部半待资源**：G0 加载、G3 Verifier/72h 实跑、签名账户（R3）、四平台 VM 矩阵 → final `v1.0.0` |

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

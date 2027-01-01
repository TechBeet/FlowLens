# FlowLens 开发计划（v1.0.0-rc1 之后）

2026-12-22 盘点全部遗留后制定。状态标记：✅ 本轮已完成 · 🔜 计划内下一步 ·
⛔ 外部依赖（脚本/门禁已固化，资源到位即跑）。

> **⚠️ 方向变更（2026-12-28，ADR 0013）**：本路线图中大量条目（L1–L9 的自研 WFP 驱动、
> `kernel/` 归属三段链、WFP 包源 callout 等）属于「自研内核驱动」路线，已被 ADR 0013 取代。
> 新方向为 **TUN + smoltcp 纯 permissive 捕获**（零签名成本、跨平台、无代理），详见
> `docs/adr/0013-tun-smoltcp-permissive-capture.md` 与 `docs/M9_TUN_SMOLTCP_MIGRATION.md`。
> 自研 WFP 驱动代码**归档保留**（MIT 无侵权），但不再处于发布路径；以下 L 条目仅作历史记录。

---

## 0. 本轮盘点结论（遗留问题全清单）

| # | 问题 | 类别 | 状态 |
|---|---|---|---|
| L1 | **WFP 后端没有包源**（计划缺口）：驱动只产 `EVT_FLOW_ATTR` 归属，没有任何 callout 产生 `EVT_PACKET`——而 W4 已把默认后端切成 `auto`→WFP，装完"抓"不到包 | 代码（P0） | ✅ **P1 已交付**（见 §1；真机验收 = P2/G0 后随三段链一起跑） |
| L2 | ALE classifyFn 内核半（W2 item1）未写 | 代码 | ✅ 已补齐（见 §1） |
| L3 | `EVT_FLOW_ATTR` 用户态无人消费（`recv` 跳过非 PACKET 类型） | 代码 | ✅ 已补齐（见 §1） |
| L4 | arm64 驱动 release 构建未验证（本地 WDK 包缺 `km\ARM64` 库；wdk-build 只拒 x86） | 构建 | ✅ CI 探针绿（run #139）+ **arm64 安装器通道已交付并在 run #142 全车道实证绿**（aarch64 全量构建 + 打包 + MSI 提取校验；ARM64 主机运行时 E2E = 外部矩阵） |
| L5 | x86 内核通道：wdk-build 实证不支持 x86 | 架构 | ✅ **决策 + 用户态安装器通道均已交付**：内核 = `auto` 回退 WinDivert（功能不缺）；**x86 安装器**（i686 载荷 + 32 位 WinDivert32 + `NoDriver`/`Win64=no` 条件 + `(x86)` 目录重定向）本地**双通道 E2E 真装真卸 PASS**（WoW64），CI x86 车道（真 E2E）随本次上线 |
| L6 | 性能 #1 Gbps / #2 解密 Mbps 数值未测（需受控网络） | 测量 | 🔜→ **#1 脚本已交付并环回实测达标**（`m8-perf-net.ps1`：1.91 Gbps / 单核17.1% / WinDivert loopback 活体2793包；物理 NIC 受控网络数字 = 外部）；#2 解密 = 外部专项 |
| L7 | 管道 per-user SID 强化（§16.3，计划标注 GA 后） | 增强 | 🔜 P5 |
| L8 | G0 加载 / G3 Verifier+72h 实跑 / 签名账户(R3) / 四平台 VM / final tag | 外部 | ⛔ 见 §3 |
| L9 | Verifier harness 与 lifecycle 包装器此前只做过解析级验证 | 验证 | ✅ 提权实跑烟测完成（configure 写入 `0x209bf` / violations=0 / reset 后置态 / lifecycle 全流程 PASS），3 缺陷已修 |

---

## 1. ✅ 本轮完成：归属三段链全线贯通（W2 item1 收口）

内核 → 环 → 用户态 → 三级链的第一级，此前三段各缺一段：

1. **内核 classify**（`kernel/flowlens-driver/src/classify.rs`）：从
   `ALE_FLOW_ESTABLISHED` 的 classify 输入提取端点 + PID。结构布局全部
   **头文件地面真值**（用本机 SDK/WDK 头编译 `offsetof` 探针 + 人工核算）：
   `processId @64`、`FWP_VALUE0=16B`（type@0/union@8）、`incomingValue`
   步长16、字段索引2/4/5/7、`FWPS_METADATA_FIELD_PROCESS_ID=32`；
   `offset_of!` 编译期断言钉死布局（头文件漂移 = 构建失败而非运行时错读）。
   任何意外（flag 未置/字段数不足/类型不符/端口或 PID 超界）→ `None`
   = 丢记录，绝不猜归属。**5 项单测**（正/负例矩阵）。
2. **段视图发布**（`event_view.rs`）：classify 走 WFP 线程、无 IRP 上下文，
   段指针由 IOCTL 发布、CLEANUP/卸载**先撤销再释放**（同一自旋锁，
   DISPATCH 安全、无分配）；`CMD_START/STOP_CAPTURE` 的意图镜像为
   `CAPTURING` 门（只在捕捉中推送）；`try_push` 单写者语义由锁串行化。
   **2 项单测**（武装/撤销/停捉三态 + 锁）。
3. **用户态消费**（三处）：`Engine::drain_flow_attrs`（trait 默认空）→
   `WfpEngine` 收包时把 `EVT_FLOW_ATTR` 解码入有界队列（512 上限、
   溢出丢最旧）→ core 捕捉循环每轮 drain →
   `TrafficPipeline::push_flow_attr` → `ProcResolver` tier-1。
   **测试**：wfp 收-取一次语义、core 转发落链。

**门禁**：驱动 **19 测**（+7）、capture **10 wfp 测**、core **64 测** 全绿；
编译/PE 门不变。**运行时验证 = P2（G0 后第一件事：真机跑通
"流建立 → 归属事件 → resolve 返回 PID"）。**

## 1b. ✅ P1 交付：WFP 包源 callout（L1 计划缺口已补）

- **内核**（`packet.rs` + 两个新 callout）：`INBOUND/OUTBOUND_IPPACKET_V4`
  各注册一个 callout（FWPM_CALLOUT0 单层绑定 → 双 key 双注册），classify
  遍历引擎的 `NET_BUFFER_LIST`，逐帧拷入 `event_view` 的共享帧暂存
  （`EVT_PACKET`，时间戳0由 core 打戳；任何拷贝意外丢该帧、绝不截断）。
  NBL/NB 布局**头文件地面真值**（`km/ndis/nbl.h` offsetof 探针：NBL
  `Next@0/FirstNetBuffer@8` 240B、NB `CurrentMdl@8/offset@16/Length@24`
  176B、MDL 48B）+ `offset_of!` 常量断言钉死；拷贝核心把地址解析器
  作参数注入——测试走预映射分支，**不把 ntoskrnl 调用链进测试二进制**。
  `driver_entry` 注册全部三个 callout（任一失败全量回滚），unload 先
  注销（`FwpsCalloutUnregisterById0` 会等在途 classify 结束）再拆段。
  **驱动门：24 测 / clippy -D / PE NATIVE 全绿。**
- **用户态**（`wfp_regs` + 服务接线）：`register_packet_callouts`
  （双向 callout+filter，仅 inspection、自动权重）+ `ensure_registered`
  （进程级动态会话一次性注册全部栈：进程亡对象消、次启动重注册、成功幂等
  失败重试）；服务在后端解析为 `Wfp` 时调用，拒绝时**响亮告警不致命**。
- **测试竞态修复**（run #141/#142 教训）：BFE callout key 是全局的——并行
  测试同 key 相撞 `FWP_E_ALREADY_EXISTS(0x80320009)`；容忍 already-exists
  又让 filter 引用了**别的（正在异步拆除的）动态会话**的 callout →
  `FWP_E_WRONG_SESSION(0x8032000C)`（`FwpmFilterAdd0 failed: Win32 error
  2150760460`，本机非提权全跳过故两次都只在 CI 暴露）。双管齐下：
  同 key 测试过进程内串行锁（锁先声明、engine 先关再放锁）+ **共享
  `register_all_with_retry`**（对 transient 错误退避重试——等前会话对象
  拆完后在**本会话**重建，filter 因此永远引用自己的 callout）；
  `ensure_registered` 与两个注册测试统一走它；packet id 落回注册对象
  供断言。
- **运行时验收**：G0 后与三段链一起真机跑（P2）。

## 2. P1（最高优先）：WFP 包源 callout —— 补计划缺口

**问题**：`auto` 默认选 WFP，但 WFP 后端零包源 → 装完"抓"是空的。
**设计**（新里程碑 M8b，估3–4 天 + G0 后2天真机调试）：

- 层：`FWPM_LAYER_INBOUND_IPPACKET_V4` / `OUTBOUND_IPPACKET_V4` 各注册
  一个 callout（新 GUID；用户态 `wfp_regs` 相应加 `FWPM_CALLOUT0` +
  零条件 filter，动作仍 `FWP_ACTION_CALLOUT_INSPECTION`——观察型、
  不产生判决，竞品避让语义不变）。
- `layerData` = `NET_BUFFER_LIST`：手搼 `#[repr(C)]` 布局（公开文档
  净室，同 classify 先例）+ 首 MDL `MmGetSystemAddressForMdlSafe`
  （`NormalPagePriority | MdlMappingNoExecute`，DISPATCH 合法）；拷入
  设备扩展内的**非分页 scratch（16KB）**后整段 `try_push(EVT_PACKET)`
  （避免 scatter 复杂度；chained MDL 超过 scratch 的巨型包截断并计入
  drop 计数，fail-open）。
- `PacketRecord.timestamp_micros = 0`（内核不取墙钟；core 循环已有
  `0 → SystemClock` 打戳逻辑）；方向取层（IN/OUT → `DIR_*`）；
  `capturing` 门复用 `event_view`。
- **可 CI 测**：IP/TCP/UDP 头解析纯函数（首片字节 → 四元组）单测、
  截断/坏头拒绝、PE/编译门；**运行时 = P2 真机**。
- 验收：G0 后 `m2-real` 换 WFP 后端跑同款断言（example.com 行入库）。

**排序理由**：它是"装→抓→卸"G4a 与"默认后端=WFP"两个已交付承诺的
前提；其余都建立在"能抓到包"之上。

## 3. P2：G0 解锁后的验证周（一次性清空全部 ⛔）

按顺序（每步有脚本，全部固化）：

1. **G0**：关 Secure Boot（如开）→ `bcdedit /set testsigning on` → 重启 →
   `scripts/m8-g0-load.ps1`（自签→签名→SCM→start→RUNNING）。
2. **三段链真机验收**：装（installer E2E）→ 起捕捉 → 真流量 →
   `get_status`/会话详情确认 **PID 归属命中**（tier-1 = flow context；
   对照 procattr 的 >95% 判据样本）。
3. **P1 包源真机验收**：WFP 后端收包 = `m2-real` 断言套件切 WFP 复跑。
4. **G3**：`m8-verifier.ps1 configure`（已实证写入 `0x209bf`）→ 重启 →
   带 Verifier 负载1h → `violations`（扫描逻辑已收紧为系统级崩溃）→
   `reset`；随后 **`m8-lifecycle.ps1 -Hours72`** 一键 =
   装→72h soak→卸→残留清零→`lifecycle-archive/` 归档（G3+G4a+§1 行5
   一次完成）。
5. **签名（R3，宜即刻启动）**：账户到位 → `m8-sign.ps1` 换生产参数
   （runbook 在文件头）→ 重打安装包。
6. **四平台 VM 矩阵（§5）**：`m7-*-vm-e2e` + installer E2E + m2-smoke
   依次跑（x86 平台走 §2 的 WinDivert 后端路径）。
7. ~~**final `v1.0.0` tag**~~ ✅ **已完成（2027-01-01）**：`v1.0.0` → `b0574b6`
   （tag CI 9/9 绿：Windows x64/x86/arm64 + installer + ubuntu 含 TUN e2e +
   macos + deny/sbom/docs），`release/1.0.0` 分支与 CHANGELOG `[1.0.0]` 节
   就绪，GitHub Release 已发布。签名永久豁免、四 VM 非 Windows 腿与
   物理 NIC 性能按既定决策豁免/推迟，不阻塞本 tag。

## 4. P3：架构通道收尾

- **arm64**：✅ **交付完成（2026-12-22）**——`m8-build-installers.ps1 -Arch arm64`
  全参数化（三元组路径 + PE 机器断言 `0xAA64` + **无 WinDivert 载荷**——
  上游无 ARM64 驱动，`auto` 在 arm64 上本就只走自家驱动）；NSIS `!ifndef ARM64`
  条件载荷、WiX `<?if?>` + `-arch arm64`/`-dArch`；**内容校验** = MSI
  administrative 提取（不执行任何二进制）+ 提取件 PE 断言 + NSIS 体积下限。
  本地编译级验证双通道 exit0；CI 车道 = kernel 作业产 arm64 驱动 artifact →
  installer 作业 aarch64 全量 release 构建 → 打包+提取校验 → 随 dist 上传。
  **运行时 E2E = ARM64 主机（§5 矩阵）**，外部。
- **x86**：✅ **交付完成（2026-12-22）**——内核通道 = 永久决策（wdk-build
  不支持；`auto` 回退 WinDivert，功能不缺）；**用户态安装器通道**（四平台
  Win10 x86 矩阵腿需要，原判"可选"更正为必须）：`-Arch x86` 构建
  （i686 三元组 + PE `0x014C` 断言 + **无自家驱动** → WiX `-dNoDriver`
  条件掉驱动组件 + `-dWin64=no` 过 ICE80 + 32 位 WinDivert 载荷 +
  NSIS `ARCH_X86` 分支装 `(x86)` 目录）。本地验证：**MSI+NSIS 双通道
  E2E 真装真卸 PASS**（WoW64 下 i686 服务真跑 `query`），CI x86 车道 =
  i686 全量 release 构建（nasm 已入 choco 清单）+ 打包 + **双通道真 E2E**。
  NASM 注：aws-lc-sys（rustls→rcgen/jsonwebtoken）的 i686 release 需
  nasm 现场汇编（x86_64 有预编译 asm 不需要）——本机与 CI 均已装。

## 5. P4：性能补测（受控网络）

`scripts/m8-perf-net.ps1` ✅ **已交付并实测**：起真服务（console +
指定后端）→ arm 捕捉 → curl 批量下载测吞吐 + 服务单核 CPU 采样 →
`stats` 捕捉健全性 → 报告（默认 report-only，`-Assert` 才卡预算）。
**环回实测（2026-12-22，python 源 + WinDivert）：1.91 Gbps ≥1 ✓ /
单核 CPU17.1% ≤60 ✓ / loopback 被抓（2793包116MB）** —— 解析与存储
路径在近1G下有余量。剩余：物理 NIC 的受控网络数字（`-Url` 指向
测试床源 + `-Assert`）与 **#2 解密吞吐专项**（需本地 TLS origin 过
MITM 代理，随测试床一起跑）——外部条件，不阻塞 tag。

## 6. P5：GA 后增强（2026-12-31 全部完成，spec complete-optional-scope）

- ✅ 管道 per-user SID 强化（§16.3：安装时记录安装者 SID 进 DACL）——`pipe_acl.rs` 第三 ACE + 权限矩阵测试。
- ✅ docs site 增补 roadmap/安全页（把本文件与 W5 报告纳入站点）。
- ✅ `flowlens-cli doctor` 诊断包导出（§8.5）。
- ✅ **M9-2 gVisor 数据面交付**（同 spec）：`datapath/` TUN + Forwarder 透明代理 + FLDP IPC + 路由接管，`tun.rs` 客户端接线，跨平台编译门控与 CI ubuntu/macos 车道落地——**linux e2e `TUN e2e: ALL PASS`**（明文经 TUN + HTTPS 无 `--cacert` 解密 + 防环事件上限）。

## 7. 外部依赖一览（⛔，全部一键化）

| 项 | 一键入口 | 阻塞 |
|---|---|---|
| G0 测试模式 | ~~前置已备 → 一次重启~~ **❌ 路线废弃（2026-12-23 实证）**：进入调试模式 = **断网**（Verifier `0x209bf /all` 对全驱动施加特殊池/低资源模拟/IO 验证，网络栈首当其冲；用户修复耗时数小时）。已撤销：`bcdedit /set testsigning off`（确认 `No`）+ Verifier flags 清除。**今后不再进入调试模式（用户指令）** | G0/G3 改走新路线：**等 R3 签名账户 → 正式签名驱动在正常模式直接加载**（根本不需要测试模式）；若将来必须用 Verifier，只对 `flowlens_driver.sys` 单驱动开（`verifier /flags ... /driver flowlens_driver.sys`），**绝不 `/all`** |
| 签名账户 R3 | `m8-sign.ps1`（runbook 已备、机制 CI 实测） | **仅用户**：注册/付费账户 + 凭据（仓库与环境零配置，已核实） |
| 四平台 VM §5 | `m7-*-vm-e2e` + installer E2E（x64 双平台与 x86 腿的包与 E2E 已在 CI 绿） | **仅用户**：本机 Hyper-V Enabled 但**零 VM、零 ISO/VHDX 镜像**（已搜）；ARM64 腿还需 ARM64 物理主机（x64 宿主无法承载） |
| 受控网络 | `m8-perf-net.ps1 -Url <testbed> -Assert`（环回已实测1.91Gbps/17.1%达标） | **仅用户**：千兆受控环境；#2 解密吞吐同床 |
| ~~final `v1.0.0` tag~~ | ✅ **已完成（2027-01-01）**：`v1.0.0` + `release/1.0.0` + CHANGELOG `[1.0.0]` + GitHub Release 全部在远端，tag CI 9/9 绿 | — |

### 功能补齐批次（2026-12-24）：距 HDP 100% 的7项差距全部完成

对照基准 = `PROJECT_PLAN §2` 功能矩阵 + 逆向文档；全部本机可做、零外部
依赖，逐项过门禁后提交（`8692d8c`、`402c0cc`、`96c8368`、`c73364e`）：

| # | 差距 | 交付 | 验收 |
|---|---|---|---|
|1|**全量搜索**（P0，跨 URL/Header/Body）|`filter.ts` haystack 扩展到全部 header 对与内联 body + WeakMap 行缓存（10k 行键入零重拼接）|搜索矩阵 vitest；identity 快径保持|
|2|图片预览（P1）|`preview.ts`（content-type 嗅探 + hex→base64 data URL）+ DetailPanel `image` 视图（blob 字节 / 内联 SVG / 诚实回退）|RFC4648 向量测试|
|3|XML 树查看器（P1）|`xml.ts` 手写解析器（实体/CDATA/注释/DOCTYPE/双根拒绝）+ `XmlTree` 组件|8 例解析矩阵|
|4|语法高亮 HTML/CSS/JS（P1）|`highlight.ts` 三个**无损** tokenizer + `code` 视图（按 content-type 入循环）|9 例（lossless round-trip 断言）|
|5|**HTTP/2 修改/重放**（P1）|`flowlens-tls/h2_client`（ALPN h2 / h2c prior-knowledge + `NoHttp2` 回退信号）+ replay 按 protocol 分发、`assemble(over_h2)`（HTTP/2 状态行、protocol_version 20、存储协议 Http2）|h2 回环 3 测 + replay 端到端 2 测（真过 h2 / h1-only 回退）|
|6|**WebSocket 逐帧修改**（P1）|`ws_rewrite` 帧改写器（text 帧 find/replace、client mask 重编码、跨块方向降级透传）+ 第七类规则 `WsModify` + bridge pump chunk hook 可返回替换字节 + `MitmSettings.ws_rules` + `mitm_runner --ws-modify`|7 帧矩阵单测 + 规则 serde/映射 + **全链路 e2e：client→MITM 改写→origin 与反向、101 事务上报**|
|7|gRPC over HTTP/1.1（gRPC-Web）|`GrpcParser` trailer 帧（flag bit7）→ `take_trailers`；`grpc_detail`/`assemble` 三源 pick（h2 trailers → headers → body 尾帧）|trailer 矩阵用例 + http1 `application/grpc-web+proto` detail 测试（计数与 status 断言）|

**门禁**：每项 `cargo fmt` / `clippy -D warnings` / 全量 test 全绿；UI 项
vitest（23→46）+ svelte-check 0 错误 + `m2-smoke -FpsRows50000` fps 门。
**已知边界**：replay 侧 gRPC body 仍走 `String`（既有架构；捕获侧字节
精确）；WS 改写遇跨块帧该方向降级为透传（不丢不改字节）；图片预览二进制
需 blob 字节（内联仅 SVG 文本）。

### 签名澄清 + 本机"完整跑起来"路径（2026-12-23 更新：调试模式已废弃）

**⚠ 不再进入调试模式（2026-12-23 用户指令）**：testsigning + Verifier
`0x209bf /all` 的组合会**打断联网**（全驱动重型验证拖垮网络栈），实证
代价是数小时的人工修复。已全部撤销（testsigning=`No`、Verifier flags
清除、flowlens_driver 服务不存在）。**不要再配置 testsigning、不要再
用 `verifier /flags ... /all`、不要再要求重启进测试模式。**

**签名账户不阻塞本机运行**：`m8-g0-load.ps1` 自动创建 dev 测试签名证书
（`New-SelfSignedCertificate -Type CodeSigningCert`）并用 signtool 签驱动——
但**测试证书驱动只有 testsigning 模式才可加载，而该模式已废弃**。因此：

- **G0/G3（内核驱动加载实测）的新路线**：等 R3 签名账户 → 正式签名的
  驱动在**正常模式**直接 `sc start`（无需任何测试模式）；届时若加
  Verifier，只对 `flowlens_driver.sys` 单驱动开（`/driver`），绝不 `/all`。
- R3 正式签名同时解锁对外分发与 final tag——**R3 是 G0/G3 与 final tag
  的唯一共同前置**。

本机闭环步骤（不需要任何调试模式）：

1. 现在即可复跑的本机全量回归（当前全部已绿）：`m0`–`m7-x86` 各冒烟、
   `m6-p6-smoke`（装 CA→解密→UI14列）、`m2-smoke -FpsRows50000`（fps 门）、
   installer E2E（msi/nsis/x86 通道）、cargo/vitest/mdbook 门禁、
   `m8-perf-net.ps1`（环回1.91Gbps/17.1% 达标）。
2. 纯外部项（本机无法替代）：**R3 签名账户（同时解锁 G0/G3 + final tag）**、
   四平台 VM 镜像/ARM64 主机、千兆受控网络。

## 8. P6（新增，2026-12-23 用户反馈）：UI 对齐 HDP 核心体验

**反馈**：实跑时 UI 不完整、看到的是"底层简单数据包"而非 HTTP Debugger
Pro 的详细信息。实地盘点（`ui/src` 源码 + `flowlens-types` 事件模型）后的
双根因：

1. **数据管线已达 HDP 级深度，UI 只是没把它摆出来**（后端证据）：
   `TransactionDetail` = method/path/host/status/protocol + **完整
   请求/响应头部对** + 内联 body/`*_ref` 大 body（blob 分页）；
   `EventMeta.process`（进程归属）+ SID（procattr）；`SessionSummary`
   = 端点/包数/上下行字节/host/method/status/关闭原因；HAR 导入导出、
   自动响应（`mock` 徽章）、TLS raw/unzip 尺寸 —— **全部已存在**。
2. **UI 是 M2/W4 MVP**（`App.svelte` 自述徽章）：
   - 主表仅 **5 列**（序号/方向/时间/合成 detail/hex 预览），HDP 是
     **14 列独立可扫读**：偏移、耗时、方法、版本、URL、状态、类型、
     大小、速度、应用程序、域名、IP、用户；
   - 无右侧**结构树**（域名→计数/字节聚合面板）；
   - 过滤只有 kind chips + path 搜索，缺 **应用/域名/类型/状态/方法**；
   - 详情是**单面板**（headers/body 有，但非 HDP 的"请求|响应并排 +
     头部/内容/原始/URL参数"四 tab 布局）；
   - 无**速度/耗时**列、无列头排序。
3. **另一个"只见底层包"的现实根因**：未安装 FlowLens CA 时 HTTPS 不解密
   → 只有 connection/packet 行（m3 的 `install_ca` 流程才给 HTTPS 详情）。

**任务拆解（估8–12 工作日，与外部等待期完全并行）**：

| # | 任务 | 估时 | 验收 |
|---|---|---|---|
| P6.1 | 主表 14 列重构（数据全部来自现有事件模型）+ 列头排序 + 保持虚拟化 | 2–3d | `m2-smoke -FpsRows50000` fps 门不回退；列断言测试 |
| P6.2 | 结构树面板（域名/应用聚合 count+size，源自 sessions/http 行） | 1–2d | 聚合数与 store 一致的单测 |
| P6.3 | 过滤条扩展：应用（procattr）/域名/类型/状态/方法 | 1–2d | `filter.test.ts` 矩阵扩展 |
| P6.4 | 详情布局：请求\|响应并排 + 头部/内容/原始/URL参数 tabs（复用现有 DetailPanel 数据） | 1–2d | vitest 组件测试 |
| P6.5 | 速度/耗时列（时间差/字节速率计算） | 0.5d | 计算单测 |
| P6.6 | 端到端：真机"装 CA → 解密 HTTPS → UI 显示完整请求"冒烟（并入 m3/m2 冒烟） | 1d | 冒烟 PASS |
| P6.7 | 文档站补 UI 章节 | 0.5d | mdbook CI 绿 |

**排序**：P6.1→P6.3→P6.2→P6.4→P6.5→P6.6→P6.7；P6.6 依赖 G0/CA
（本机可做，m3 的 CA 流程已具备）。

**状态（2026-12-23）：P6.1–P6.7 全部完成，本地验收全绿**：

| # | 验收证据 |
|---|---|
| P6.1/P6.5 | `ui/src/lib/columns.ts`（14 列纯函数模型 + 排序 + facet 提取）+ `TrafficTable`14 列头/列排序/横向滚动，虚拟化与探针钩子保持；`columns.test.ts` 列断言；`m2-smoke -FpsRows50000` **PASS**（P5=156.25 fps，门 ≥50 不回退；replay 探针新增 `columnCount=14`/`httpCells` 断言） |
| P6.3 | `filter.ts` 应用/域名/类型/状态/方法 五面 facet + `filter.test.ts` 矩阵扩展；vitest **23/23** |
| P6.2 | `StructureTree.svelte`：host/SNI/连接 IP 聚合 count+bytes（按字节降序），点击联动域名 facet |
| P6.4 | `DetailPanel` 请求\|响应并排 + 头部/内容/原始/URL参数 四 tab（原始头按线格式重建、query 解码、body 文本/hex/JSON 三视图与 blob 分页保留） |
| P6.6 | **`scripts/m6-p6-smoke.ps1` PASS**：`ca_tool` 示例真机装 CA（`Current User\Root` 三态断言）→ mitm 解密 `https://example.com`（curl **storeTrust=True**，无 `--cacert` 亦信任）→ 解密事务回放入 UI，14 列单元格全断言（method/status/url/domain/type/size/dur + detail 头数）；finally 清理，机器无残留 |
| P6.7 | `docs/site/src/ui.md` + SUMMARY/introduction 接入；`mdbook build docs/site` 本地绿（CI `docs` job 同路径） |

**附带根因修复**（冒烟实测发现）：
1. `bins/flowlens-ui/build.rs` 不跟踪 `ui/dist` → cargo 不重嵌新前端，
   冒烟静默跑旧 UI。现将 dist 树 FNV hash 写入 `OUT_DIR/frontend.stamp`
   + `rerun-if-changed`，换前端必重编。
2. PS5.1 `Get-Content` 默认 ANSI 读 UTF-8：报告里的 em-dash（`—` 单元格）
   乱码破坏 JSON。m2/m3/m6 报告读取统一 `-Encoding UTF8`，三脚本补 UTF-8
   BOM（CP936/CP1252 下代码串内中文与 `—` 均安全）。

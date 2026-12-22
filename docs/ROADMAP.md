# FlowLens 开发计划（v1.0.0-rc1 之后）

2026-12-22 盘点全部遗留后制定。状态标记：✅ 本轮已完成 · 🔜 计划内下一步 ·
⛔ 外部依赖（脚本/门禁已固化，资源到位即跑）。

---

## 0. 本轮盘点结论（遗留问题全清单）

| # | 问题 | 类别 | 状态 |
|---|---|---|---|
| L1 | **WFP 后端没有包源**（计划缺口）：驱动只产 `EVT_FLOW_ATTR` 归属，没有任何 callout 产生 `EVT_PACKET`——而 W4 已把默认后端切成 `auto`→WFP，装完"抓"不到包 | 代码（P0） | 🔜 P1 |
| L2 | ALE classifyFn 内核半（W2 item1）未写 | 代码 | ✅ **本轮补齐**（见 §1） |
| L3 | `EVT_FLOW_ATTR` 用户态无人消费（`recv` 跳过非 PACKET 类型） | 代码 | ✅ **本轮补齐**（见 §1） |
| L4 | arm64 驱动 release 构建未验证（本地 WDK 包缺 `km\ARM64` 库；wdk-build 只拒 x86） | 构建 | ✅ **CI 探针绿**（run #139：`Probe ARM64 driver release build -> success`）——arm64 通道前提达成，安装器交付进 P3 |
| L5 | x86 内核通道：wdk-build 实证不支持 x86 | 架构 | ✅ **架构决策**（见 §2）：x86 = WinDivert 后端（auto 回退已实现）；x86 安装器通道为可选项 |
| L6 | 性能 #1 Gbps / #2 解密 Mbps 数值未测（需受控网络） | 测量 | 🔜 P4 |
| L7 | 管道 per-user SID 强化（§16.3，计划标注 GA 后） | 增强 | 🔜 P5 |
| L8 | G0 加载 / G3 Verifier+72h 实跑 / 签名账户(R3) / 四平台 VM / final tag | 外部 | ⛔ 见 §3 |
| L9 | Verifier harness 与 lifecycle 包装器此前只做过解析级验证 | 验证 | 🔜 本轮烟测进行中（configure 已实证写入 `0x209bf`） |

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
7. **final `v1.0.0` tag**（§14.6：签名 + 四 VM 冒烟之后）。

## 4. P3：架构通道收尾

- **arm64**：**CI 探针已绿（run #139，`Probe ARM64 driver release build ->
  success`）**——全量 WDK 下 aarch64 驱动 release 构建成立（本地败因确认为
  WDK 包缺 `km\ARM64` 库）。交付 arm64 安装器（变体：**无 WinDivert 载荷**
  （WinDivert 无 ARM64 驱动）、payload 列表参数化、`-arch arm64` WiX +
  NSIS 视图、E2E 矩阵 +1）；估2–3 天。若后续在 ARM64 真机上遇链接/加载
  问题 → 评估 R2 的 C/WDK 回退预案。
- **x86**：内核通道 = **永久决策**（wdk-build 不支持；x86 主机由
  `auto` 回退 WinDivert，功能不缺）；x86 *用户态*安装器通道为可选
  增强（i686 二进制 CI 已绿 + WinDivert32 载荷），仅当 x86 装机量
  有需求时启动（估2天）。

## 5. P4：性能补测（受控网络）

`scripts/m8-perf-net.ps1`（设计）：内网 iperf/本地大文件源 + `m2-real`
同款服务 → 测 (a) passthrough 吞吐与服务单核 CPU（预算 ≥1Gbps/<60%）、
(b) MITM 解密吞吐（预算 ≥500Mbps，本地 origin TLS 流）。在有千兆
受控环境的机器上跑一次，数字回填 `M8_W5_REPORT.md` §1 的 #1/#2 行。
（现有旁证：解析微基准 ~4.6GiB/s ≫ 预算；链路活体 PASS。）

## 6. P5：GA 后增强

- 管道 per-user SID 强化（§16.3：安装时记录安装者 SID 进 DACL）。
- docs site 增补 roadmap/安全页（把本文件与 W5 报告纳入站点）。
- `flowlens-cli doctor` 诊断包导出（§8.5，尚未实现——盘点新发现）。

## 7. 外部依赖一览（⛔，全部一键化）

| 项 | 一键入口 | 阻塞 |
|---|---|---|
| G0 测试模式 | `scripts/m8-g0-load.ps1` | P2 全部 |
| G3 Verifier/72h | `m8-verifier.ps1` + `m8-lifecycle.ps1` | final tag |
| 签名账户 R3 | `m8-sign.ps1`（runbook 已备） | 正式签名包 |
| 四平台 VM §5 | `m7-*-vm-e2e` + installer E2E + m2-smoke | final tag |
| 受控网络 | `m8-perf-net.ps1`（P4 建成后） | #1/#2 数字回填 |

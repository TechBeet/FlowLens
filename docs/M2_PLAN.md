# M2 执行计划 — 流重组与 HTTP/1.1 + UI 表格 MVP

> 对应 `docs/DEVELOPMENT_PLAN.md` §13 里程碑 M2（3 周）。
> 技术栈已定：Tauri 2 + Svelte 5 + WebView2，桥接经 Svc pipe（ADR 0012）。
> 质量优先原则（§1.4）：**门禁不达标就顺延，不砍质量门**。

## 1. 目标与 DoD 对照

| DoD（计划 §13 M2） | 验证方式 | 交付物 |
|---|---|---|
| 重传/乱序/wraparound 属性测试矩阵 | proptest ≥200 case/套，全部通过 | `flowlens-reassembly` 测试套件 |
| 10k 行表格 ≥50fps 探针 | 帧率探针脚本（rAF 采样 10s，取 P5/P50） | `ui/scripts/fps-probe.mjs` + 基线记录 |
| 重组单测覆盖 ≥90% | `cargo-llvm-cov -p flowlens-reassembly -p flowlens-parse` | 覆盖率报告入库 |
| 会话归并（计划 §6.1/§6.3） | 真机回环 + 录制回放 E2E | `flowlens-core` 会话归并器 |
| RingStore（计划 §4/§10 内存形态） | 容量/溢出/分页单测 | `flowlens-store` RingStore |
| UI 表格 MVP（虚拟化） | 探针 + 真机浏览器流量成行 | `ui/` + `bins/flowlens-ui` |

**M2 结束时必须能演示**：`sudo flowlens-svc.exe start` → 打开 UI → 浏览器访问任意站点 →
表格实时成行 → 点开一行看到请求/响应头与 body 预览 → 表格滚动 50fps 不卡。

## 2. 已确认的决策（本轮新增）

- **UI 栈维持 A**：Tauri 2 + Svelte 5 + WebView2，否决 egui/Slint/iced（ADR 0012）。
- **桥接**：Tauri 壳 = 非提权 pipe 客户端；command → `flowlens-ipc::Client::call`，
  事件 → `subscribe` 后壳转发 Tauri event。共享内存环按实测触发（M4 基准后定），
  M2 不预建。
- **M1 遗留边界关闭**：`session_id` 真实化（M2 核心产出）。

## 3. 工作分解（按依赖排序）

### W0 — 技术探针（3 天，门槛 G0）

目的：把两个“一旦不达标就要改方案”的未知数在写业务代码前钉死。

1. `ui/` 脚手架：Vite + Svelte 5 runes + TypeScript；`bins/flowlens-ui`：Tauri 2 空壳，
   `frontendDist` 指向 `ui/dist`。
2. 桥接打通：`svc_call` command（pipe ping）+ `subscribe` 事件转发到 Tauri event，
   前端 `eventStore`（ADR 0003 语义：50ms 批、pending 5000、ring 溢出丢最旧）。
3. **10k 行探针**：固定行高虚拟化表格 + rAF 帧率采样，合成事件灌入，10 秒滚动录
   P5/P50；同时录 50k 行观察基线（正式预算 §8.3 是 50k@50fps）。
4. WebView2 探测：确认本机 runtime 版本与 Evergreen 分发链；x86 真机验证属 M7（R8）。

**G0 出口**：事件从 Svc 流到表格；10k 行 P5 ≥50fps；桥接无丢事件的压测记录
（10k 事件连发，丢弃数 = 0）。不达标 → 先按 §6 的 A 栈内优化，不换栈。
— **✅ 2026-12-16 G0 达标**（见 [M2_W0_REPORT.md](M2_W0_REPORT.md)）：10k/50k 行 P5=156fps；
10k 压测 0 丢失 @19.2k ev/s；两个实测缺陷（逐事件 emit 40 ev/s、广播环溢出静默丢）已修复。

### W1 — `flowlens-reassembly`（5 天，M2 技术核心）

1. 会话表：四元组归并（含方向翻转）、ISN 归一、活跃/超时收割。
2. 序号处理：RFC 1987 风格回绕比较、`BTreeMap` 乱序窗、**显式 Gap**（不静默填零）、
   重传首见优先（字节级冲突记 Diagnostics，不 panic）。
3. 事件：`StreamOpen` / `StreamData` / `StreamGap` / `StreamClose{RST,FIN,半关}`。
4. **proptest 矩阵**（每套 ≥200 case）：乱序窗口、字节级部分重叠重传、ISN 近 2^32
   回绕、乱序到达的 FIN、零窗探测、分节/合并边界。
5. criterion 基准：单流 10MB 重组吞吐（M2 只记基线，不设阻塞阈值）。
6. 覆盖率 ≥90%（llvm-cov，仅本 crate 口径）。

— **✅ 2026-12-16 W1 完成**（见 [M2_W1_REPORT.md](M2_W1_REPORT.md)）：7 条属性 × 256 case 全绿；
覆盖率 94.29% 行；基准 287 MiB/s（顺序）/ 537 MiB/s（乱序对）；4 个实现缺陷由属性矩阵暴露并修复。
半关（HalfClose）按方向交付表达，不单独发事件（W2 需要再加）。

### W2 — 会话归并 + TrafficEvent（2 天，`flowlens-types` + `flowlens-core`）

1. `flowlens-types`：`TrafficEvent` 先落四类（Connection/Http/Packet/Closed）+
   `EventMeta{session_id, timestamp_micros, direction, process: None}`，
   `schema_version` 不动（M2 内部演进不破坏线上格式）。
2. `flowlens-core`：PacketEvent → reassembly → parse → TrafficEvent 管线；
   `session_id` 分配与回收；活跃会话快照 API。
3. Svc RPC 扩展：`list_sessions`（分页 + host/method/status 过滤参数，M2 内存实现）。
4. 单测：会话超时收割、id 复用防护、事件顺序（复用 M1 的 biased 泵保证）。

— **✅ 2026-12-17 W2 完成**（见 [M2_W2_REPORT.md](M2_W2_REPORT.md)）：四类 `TrafficEvent` + `EventMeta`；
`TrafficPipeline`（reassembly → `StreamParser` 接缝 → session table，W3 接入 HTTP 解析）；
`session_id` 单调续号 + 迟到包新 epoch 防护；`list_sessions` RPC（分页/过滤/参数校验）；
workspace 120 tests 全绿。E2E 7 事件顺序 + `list_sessions` 实测通过（m1-smoke 仅被本机遗留的已注册
`FlowLensSvc` 服务卡在非提权无法删除的 SCM 步骤，已述于报告）。

### W3 — `flowlens-parse` HTTP/1.1（4 天）

1. 请求行/状态行、头（大小写不敏感、重复头保序）、`Content-Length`、chunked（含
   trailer）、keep-alive 流水线、HEAD/204/304 无体、101 Upgrade 标记（WS 解析 M5）。
2. nom 零拷贝解析 + `&str` 校验；与 `flowlens-reassembly` 的事件流对接。
3. fixture：本机回环录制的真实流量（curl / Chrome / Python requests）+ 畸形样本
   （超长 URL、坏 chunk 长度、头区溢出）→ 同时作为 M4 fuzz 种子。
4. 覆盖率 ≥90%。

### W4 — RingStore + UI 表格 MVP（5 天，与 W3 并行推进）

1. `flowlens-store`：RingStore（默认 10k，x86 目标 5k——R5 地址空间预算）、
   溢出丢最旧、分页与过滤接口、单测（边界/回绕/过滤组合）。
2. UI 三栏骨架：侧栏（捕获状态/统计）+ 过滤条 + 虚拟化表格（固定行高窗口化）+
   详情面板最小版（请求/响应头 + body 前 4KB preview）。
3. ADR 0003 批处理实现 + Vitest 单测（批/背压/ring 溢出/释放）。
4. 前端门禁：`svelte-check` + ESLint + Prettier 全绿。

### W5 — 集成、真机与报告（1 天）

1. `scripts/m2-smoke.ps1`：mock 回放 → CLI 与 UI 双通道成行断言 + 探针跑分。
2. 真机：sudo 启动 Svc，浏览器 + curl 产生真实流量，UI 表格成行、详情可看。
3. `docs/M2_REPORT.md`（DoD 对照 + 实录 + 已知边界）；`DEVELOPMENT_PLAN.md` §13
   标记完成。

### 顺延项（不作为 M2 出口）

- **进程归属 `flowlens-procattr`**：M1 报告挂账在“M2 起”，但 §13 M2 的 DoD 不含 PID，
  且 3 周口径已满。决策：M2 只在表格预留 process 列（`EventMeta.process=None`），
  `flowlens-procattr` 的 `GetExtendedTcpTable` 轻路径作为 **M3 首项**（与 TLS/MITM
  一起交付，那时收益最大）；ETW 路径视 R6 准确率缺口再定。

## 4. 时间线（15 个工作日）

| 周 | 内容 | 出口 |
|---|---|---|
| 第 1 周 | W0 探针（3d）+ W1 开工（2d） | **G0**：探针达标 / 桥接压测 0 丢事件 |
| 第 2 周 | W1 完成（3d）+ W2（2d） | 重组属性矩阵全绿、`session_id` 真实化 |
| 第 3 周 | W3（2d，与 W4 并行）+ W4（3d）+ W5（1d） | HTTP 事务成行 + 探针达标 + 报告 |

超期政策：**任何质量门未过 → 里程碑顺延，不降标准**（§1.4）。W0 的探针若有
返工，先从 W3 的 fixture 扩展里砍（保持 DoD 最小集）。

## 5. 质量门（M2 新增，叠加 M0/M1 既有 9 项）

| # | 门 | 标准 |
|---|---|---|
| 1 | `cargo test -p flowlens-reassembly -p flowlens-parse` | 全绿 |
| 2 | proptest 矩阵 | 每套 ≥200 case |
| 3 | `cargo-llvm-cov`（reassembly/parse） | 行覆盖 ≥90% |
| 4 | `cargo check` i686/aarch64（含 `flowlens-ui`） | 通过（Tauri 2 支持双目标，若门禁耗时不可接受 → `flowlens-ui` 移独立 workspace，G0 决策点） |
| 5 | `pnpm -C ui check` + `lint` + `format:check` + `vitest` | 0 错误 |
| 6 | `scripts/m2-smoke.ps1` | PASS（含探针基线） |
| 7 | `scripts/fps-probe` | 10k 行 P5 ≥50fps |

## 6. 风险与决策点

| 风险 | 触发条件 | 对策（A 栈内） |
|---|---|---|
| 10k 行未达 50fps | G0 探针 | 固定行高 → `contain: strict` → 行池复用 → canvas 行渲染；**不换栈** |
| Tauri 拉长交叉架构门禁 | G0 观察到 `cargo check i686/aarch64` 超时 | `bins/flowlens-ui` 移独立 workspace，workspace A 门禁不背 Tauri |
| HTTP/1.1 边界爆炸 | W3 中期 | 以 fixture 驱动收敛（curl/Chrome/requests 主流 + 畸形种子），长尾记 M5 |
| WebView2 x86 不可用（R8） | M7 真机 | x86 通道降级 CLI-only（已登记），M2 不受影响 |
| 探针数据造假/过拟合 | 任何阶段 | 探针脚本与基线数据入库，评审批次可复跑 |

## 7. 非目标（M2 明确不做）

- TLS 解密、CA、SNI（M3）；HTTP/2、WS、SSE、gRPC（M5）。
- SQLite 持久化（M4）——M2 只做内存 RingStore。
- 共享内存环数据面（§9.2）——按 M4 实测吞吐决定，不预建抽象。
- 规则/重放/Mock/MCP（M6）；进程归属（顺延 M3，见 §3 尾）。
- 安装器/签名（M8）。

## 8. 提交切分（7 个 commit）

1. `docs: m2 execution plan and adr 0012 (ui stack confirmation)`
2. `feat(ui): workspace scaffold - tauri shell, svelte app, pipe bridge, fps probe`（G0）
3. `feat(reassembly): tcp stream reassembly with property test matrix`
4. `feat(core): session correlation and traffic events`（+ `types` 扩展 + RPC）
5. `feat(parse): http/1.1 parser with real-world fixtures`
6. `feat(store,ui): ring store and virtualized traffic table`
7. `test,docs: m2 smoke, coverage evidence, report`

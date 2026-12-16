# M2 / W0 探针报告 — G0 门槛证据（2026-12-16）

> 对应 `docs/M2_PLAN.md` §3 W0（技术探针）。复现命令：
> `powershell -ExecutionPolicy Bypass -File scripts/w0-probe.ps1`（报告 JSON 落在 `%TEMP%\flowlens-w0\`）。

## 1. G0 门槛对照（全部达标）

| G0 出口（M2_PLAN §3 W0） | 实测 | 判定 |
|---|---|---|
| 事件从 Svc 流到表格（桥接全链路） | `stress` 模式：Svc(mock) → named pipe → 壳桥 → WebView2 前端，10k 事件全量到达 | ✅ |
| 10k 行 P5 ≥ 50fps | **P5 = 156.25 fps**（P50 158.73，p95 帧耗时 6.4ms，160Hz 高刷屏） | ✅ |
| 压测 0 丢事件（10k 连发） | **10000/10000，dropped=0，laggedSkipped=0**，520ms，≈19.2k ev/s | ✅ |

50k 行基线（§8.3 预算是 50k @50fps）：P5 = 156.25 fps —— M2 尚未到，预算已提前满足。

## 2. 交付物

```text
ui/                                # ★ Svelte 5 + Vite 前端
  src/App.svelte                   # 三态应用：live / fps 探针 / stress 探针
  src/lib/TrafficTable.svelte      # 固定行高虚拟化表格（contain:strict）
  src/lib/eventStore.svelte.ts     # ADR 0003 批处理存储（50ms 批 / pending 5k / ring 10k）
  src/lib/eventStore.svelte.test.ts# Vitest 5 项（批合并/背压/ring 溢出/reset/dispose）
  src/lib/fpsProbe.ts              # rAF 帧率探针（P5/P50/帧耗时分位）
  src/lib/synthetic.ts             # 合成事件
  src/lib/bridge.ts                # Tauri 命令封装
  eslint.config.js                 # ESLint 10 + typescript-eslint + eslint-plugin-svelte
bins/flowlens-ui/                  # ★ Tauri 2 壳（workspace A 成员）
  src/main.rs                      # 管道桥（长连接 subscribe + 批处理转发）+ 4 个命令
  tauri.conf.json                  # frontendDist=ui/dist，CSP=null 待 GA 收紧
scripts/w0-probe.ps1               # 探针驱动（三项测量 + 门槛判定）
```

前端门禁全绿：`svelte-check` 0 错误、ESLint 0 问题、Prettier 通过、Vitest 5/5、`vite build` ok。
Rust 门禁全绿：fmt / clippy `-D warnings` / `cargo test --workspace`（59）+ kernel（3）/ deny / i686 + aarch64 check（含 flowlens-ui）。

## 3. 探针暴露并修复的两个真实缺陷

这正是 G0 的价值——两个问题都在真实 WebView2/管道路径上，单测永远发现不了：

1. **逐事件 `emit` 只有 ~40 ev/s**：Windows 上 Tauri `emit` 是 webview UI 线程的同步
   eval 往返（实测 ~25ms/次），逐事件转发把整条管线限流在 40 ev/s。
   修复：壳桥**批处理转发**（`traffic-batch`，每 25ms 或满 1024 条 flush 一次），
   上限 ~40k ev/s，最坏延迟 ~50ms（恰好对齐 ADR 0003 的批处理窗口）。
2. **广播环容量不足 + 静默丢失**：mock 引擎瞬时回放 10k 时，core→pump 环（4096）与
   pump→连接环（1024）双双溢出；且 pump 侧 Lagged 只写 debug 日志，客户端无从对账。
   修复：两处容量提到 16384；pump 的 Lagged 现在也发 `events-lagged` 显式通知
   （前端 stress 统计 `laggedSkipped`，报告可对账）。

## 4. 探针实测数据（最终验收轮）

```text
fps   10000 rows: P5=156.25 fps  P50=158.73 fps  p95 frame=6.4ms   worst=12.6ms
fps   50000 rows: P5=156.25 fps  P50=158.73 fps  p95 frame=6.4ms   (10s 滚动, 40px/帧)
stress: received 10000/10000 in 520ms (19231 ev/s)  dropped=0  lagged=0
```

（设备：160Hz 高刷屏，rAF 上限 ~160fps；50fps 门槛在 60Hz 屏上同样有 3 倍余量。）

## 5. 已知边界 / 后续

- `svc_call` 每次调用新建管道连接（探针规模无碍；连接池/复用进 W2 的 RPC 扩展时定）。
- `traffic-batch` 25ms 批引入 ≤50ms 显示延迟（ADR 0003 既定折衷）。
- CSP 暂为 `null`（探针阶段）；GA 前按 ADR 0001 收紧为 `'self'`。
- toolchain pin 1.88.0 → 1.92.0（Tauri 2.13 的 wry/tao MSRV），三架构目标已随 1.92 重装。
- G0 已过 → 按 M2_PLAN 进入 W1（`flowlens-reassembly`）。

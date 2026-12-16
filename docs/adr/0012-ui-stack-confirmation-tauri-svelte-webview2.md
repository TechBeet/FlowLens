# ADR 0012 — UI 技术栈确认：维持 Tauri 2 + Svelte 5 + WebView2（否决 egui 分叉）

**Status:** Accepted
**Decisors:** FlowLens maintainers
**Date:** 2026-12-16

## Context

M1 完成后、M2（UI 表格 MVP）开工前，重新评估了 UI 层技术栈是否维持 ADR 0001/0002 的选择
（Tauri 2 + Svelte 5，Windows 上由 WebView2 承载）。评估动机：M2 起进入 5 个连续的 UI 重
里程碑（M2 表格 → M4 全量 → M5 协议全景 → M6 规则/重放 → M8 GA），换栈的最后窗口在
M2 前半段，此后返工成本陡增。

评估的四类候选：A. WebView2 + Web 前端（现状 ADR）；B. 纯原生 egui；C. Slint；
D. iced/Dioxus。评估维度是调试器类 UI 的真实需求：10k 行虚拟化表格、可折叠 JSON 树、
语法高亮、字节视图、多标签详情、搜索高亮、大段文本复制。

## Decision

**维持方案 A（Tauri 2 + Svelte 5 + WebView2）**，并补充两条工程决策：

1. **桥接通道**：前端 ↔ 后端一律走 Svc 的 named pipe JSON-RPC（`flowlens-ipc`），
   Tauri 壳进程（`bins/flowlens-ui`）作为普通非提权客户端转发 command 与事件。
   桌面壳与“浏览器直连本地 Web UI”复用同一条通路（headless 形态 M4 后启用）。
   共享内存环数据面（主计划 §9.2）按**实测触发**引入：当事件吞吐超出 pipe 承载
   （M4 基准阶段测量）再升级，不在 M2 预建。
2. **仓库结构**：`ui/`（Svelte/Vite 前端）+ `bins/flowlens-ui`（Tauri 壳 crate，
   属 workspace A，参与 fmt/clippy/deny/交叉架构门禁）；前端门禁为
   `svelte-check` + ESLint + Prettier + Vitest（主计划 §8.1）。

## Rationale（否决备选的理由）

| 候选 | 结论 |
|---|---|
| **B. egui** | 效果能“够用且干净”，但 M4–M6 的 JSON 树/高亮/文本选区/Hex 全部自写（工期 ~6 周 vs ~3 周）；且架构要求保留“本地 Web UI”形态，选 egui 等于**维护两套界面**。 |
| **C. Slint** | 声明式 DSL 精致，但调试器级控件生态为零，同样自建债。 |
| **D. iced/Dioxus** | 同 C，且文本选区/CJK 排版弱。 |

方案 A 的已知风险与对策：
- **R8（Win10 x86 WebView2 runtime）**：M7 真机验证；不可用则 x86 通道降级
  CLI-only（显式标注），已在主计划登记。
- **10k 行 @50fps**：M2 开工首周以探针钉死（G0 门槛），不达标时先在 A 栈内
  优化（固定行高、分层提交、canvas 行渲染），**不作为换栈理由**。

## Consequences

### Positive

- 一套前端同时服务桌面壳与本地 Web UI 两个形态（架构契合）。
- 调试器级 UI 的控件（虚拟表格、代码视图、JSON 树）全部有成熟生态。
- ADR 0001/0002/0003 无需修订，既有文档连续有效。

### Negative

- 双工具链（cargo + pnpm），CI 门禁多一组合前端检查。
- WebView2 运行时依赖（Win10 x86 需引导安装，安装器在 M8 处理）。

## Alternatives considered

见上表；Electron 的否决理由见 ADR 0001，不重复。

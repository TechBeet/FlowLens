# FlowLens

开源（MIT）、可编程、AI 原生的跨平台 HTTP/HTTPS 调试代理 —— 基于对 HTTP Debugger Pro 的净室逆向规格，用 Rust 重建。

> **当前阶段：逆向与规格整理（仓库内暂无程序代码）。**
> 旧实现已按要求删除（历史保留在 git 中）；新一轮实现尚未开始。

## 逆向进度（先读这里）

- **[逆向进度分析报告](docs/reverse-engineering/PROGRESS_REPORT.md)** —— 状态、结论、证据、复现方式、防重复劳动约定
- [逆向档案索引](docs/reverse-engineering/README.md)
  - [Svc 执行摘要](docs/reverse-engineering/PHASE0_SVC_REPORT.md)
  - 01–12 分专题 + `findings.json`
  - 旧档案：`docs/reverse-engineering/legacy/`（engine/UI/MCP/driver）

## 项目规划

- **[完整开发规划（v2.0，当前有效）](docs/DEVELOPMENT_PLAN.md)**：Windows 全平台（x64/x86/ARM64）、内核与 UI 分离、质量优先的完整里程碑与质量门
- [项目规划文档 v1.0](docs/PROJECT_PLAN.md)：功能矩阵、设计问答、安全与合规要点（范围决策已被 v2.0 取代）
- [ADR 索引](docs/adr/README.md)。

## 合规

- 实现将使用 Rust（与原版 C++ 不同语言）；逆向仅在本机做实现分析。
- 文档只含规格断言，不含反编译代码翻译。
- `docs/reverse-engineering/_raw/` 仅本地保留（不入库）；建议仓库保持 private 直至合规复核。

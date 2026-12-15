# FlowLens

开源（MIT）、可编程、AI 原生的 **Windows** HTTP/HTTPS 抓包与调试工具（内核与 UI 分离）—— 基于对 HTTP Debugger Pro 的净室逆向规格，用 Rust 重建。

> **当前阶段：M0 完成（地基）** —— workspace A（用户态）+ workspace B（内核）双轨、共享内存 ABI（32/64 位编译期断言）、MockEngine、JSON-RPC 控制面、tracing 全部落地；8 项本地质量门 + 端到端冒烟通过。

## 快速开始（M0）

```powershell
cargo build --workspace          # workspace A：types/abi/capture/ipc + svc/cli
cargo test --workspace           # 27 项测试
cargo test --manifest-path kernel/Cargo.toml   # workspace B：no_std ABI 环形游标（3 项）
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
cargo deny check

# 端到端（控制面冒烟）：启动 console 服务 + CLI 查询 + 关闭
powershell -ExecutionPolicy Bypass -File scripts/m0-smoke.ps1
```

| 可执行文件 | 用途（M0） |
|---|---|
| `flowlens-svc.exe --console [--engine mock]` | 控制面服务骨架（named pipe `\\.\pipe\flowlens`，JSON-RPC 2.0） |
| `flowlens-cli.exe status` / `ping` | headless 客户端 |

## 逆向进度（先读这里）

- **[逆向进度分析报告](docs/reverse-engineering/PROGRESS_REPORT.md)** —— 状态、结论、证据、复现方式、防重复劳动约定
- [逆向档案索引](docs/reverse-engineering/README.md)
  - [Svc 执行摘要](docs/reverse-engineering/PHASE0_SVC_REPORT.md)
  - 01–13 分专题 + `findings.json`（13 = 驱动完整 IOCTL/数据面契约）
  - 旧档案：`docs/reverse-engineering/legacy/`（engine/UI/MCP/driver）

## 项目规划

- **[完整开发规划（v2.0，当前有效）](docs/DEVELOPMENT_PLAN.md)**：Windows 全平台（x64/x86/ARM64）、内核与 UI 分离、质量优先的完整里程碑与质量门
- [项目规划文档 v1.0](docs/PROJECT_PLAN.md)：功能矩阵、设计问答、安全与合规要点（范围决策已被 v2.0 取代）
- [ADR 索引](docs/adr/README.md)。

## 合规

- 实现将使用 Rust（与原版 C++ 不同语言）；逆向仅在本机做实现分析。
- 文档只含规格断言，不含反编译代码翻译。
- `docs/reverse-engineering/_raw/` 仅本地保留（不入库）；建议仓库保持 private 直至合规复核。

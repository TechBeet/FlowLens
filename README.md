# FlowLens（暂未处于可用状态，目前进度大约60%）

开源（MIT）、可编程、AI 原生的 **Windows** HTTP/HTTPS 抓包与调试工具（内核与 UI 分离）—— 基于对 HTTP Debugger Pro 的净室逆向规格，用 Rust 重建。

> **当前阶段：M1 完成（捕获骨架）** —— SCM 服务（AutoStart + 崩溃重启 + 失败回滚）、WinDivert 2.2.x 引擎（observe-only）、捕获控制器 + broadcast 事件总线、CLI 实时 JSONL 事件流全部落地；驱动缺失/非提权/SCM 安装失败三条回滚路径实测；9 项本地质量门 + 两套冒烟（回放 E2E、真实 WinDivert 包非提权路径）通过。**M1 三条 DoD 硬出口已真机实测**：真驱动 + curl 事件流 CLI 可见、`sc qfailure` + `taskkill` 崩溃自动拉起、非提权 CLI 连通 LocalSystem 服务（管道显式 DACL）；证据见 [docs/M1_REPORT.md](docs/M1_REPORT.md) §4。

## 快速开始（M1）

```powershell
cargo build --workspace          # workspace A：types/abi/capture/core/ipc + svc/cli
cargo test --workspace           # 59 项测试
cargo test --manifest-path kernel/Cargo.toml   # workspace B：no_std ABI 环形游标（3 项）
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
cargo deny check

# 端到端（回放引擎，无需驱动/管理员）：
powershell -ExecutionPolicy Bypass -File scripts/m1-smoke.ps1
# 真实 WinDivert 2.2.x 包的非提权失败路径（可选）：
powershell -ExecutionPolicy Bypass -File scripts/m1-smoke.ps1 -WinDivertDir <WinDivert-x64 目录>
```

| 可执行文件 | 用途（M1） |
|---|---|
| `flowlens-svc.exe --console [--engine mock\|windivert] [--replay <jsonl>]` | 控制面 + 捕获服务（console 模式） |
| `flowlens-svc.exe install\|uninstall\|start\|stop\|query` | SCM 生命周期（需管理员；`query` 除外） |
| `flowlens-cli.exe capture [--mode …] [--script …] [--limit n]` | 实时 JSONL 事件流 |
| `flowlens-cli.exe start\|stop\|stats\|status\|ping` | 一次性控制/查询 |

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

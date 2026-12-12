# FlowLens

开源（MIT）、可编程、AI 原生的跨平台 HTTP/HTTPS 调试代理 —— 基于对 HTTP Debugger Pro 的净室逆向规格，用 Rust 从零重建。

> 状态：**全新实现启动中**。仓库历史中保留了旧实现（已按要求删除当前代码），当前代码为按 `docs/PROJECT_PLAN.md` 重新搭建的第一批骨架。

## 文档

- [项目规划](docs/PROJECT_PLAN.md)
- [逆向档案索引](docs/reverse-engineering/README.md)
  - [Svc 执行摘要](docs/reverse-engineering/PHASE0_SVC_REPORT.md)
  - 01–12 分专题 + `findings.json`
  - 既有旧档案：`http-debugger-svc-engine.md`、`http-debugger-ui.md`、`http-debugger-pro-mcp.md`、`netfilter2-sys.md`

## 当前代码结构（重新搭建）

```text
crates/
  flowlens-protocol/   统一 Transaction 模型（协议/流/时序/消息）
  flowlens-ca/         根 CA 生成与按主机叶证书签发（rcgen）
  flowlens-capture/    CaptureSource trait（首版：显式代理）
  flowlens-engine/     代理监听：HTTP/1.1 转发 + CONNECT 隧道
  flowlens-cli/        CLI（ca / proxy 子命令）
```

构建：

```bash
cargo build
cargo test
cargo run -p flowlens-cli -- ca dir
cargo run -p flowlens-cli -- proxy 8080
```

## 合规

- Rust 实现，与原版 C++ 不同语言；逆向仅本机做实现分析。
- 文档只含规格断言，不含反编译代码翻译。
- `docs/reverse-engineering/_raw/` 仅本地保留（不入库）；建议仓库保持 private 直至合规复核。

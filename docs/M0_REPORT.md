# M0 完成报告 — 地基（2026-12-15）

> 对应 `docs/DEVELOPMENT_PLAN.md` §13 里程碑 M0。本报告是该里程碑 DoD 的**可复核证据**。

## 1. DoD 对照

| DoD（计划 §13 M0） | 结果 | 证据 |
|---|---|---|
| workspace 双 A/B | ✅ | 根 `Cargo.toml`（6 members，`exclude = ["kernel"]`）+ `kernel/Cargo.toml`（独立 workspace） |
| CI 三目标（x64/x86/arm64 编译 + 门禁） | ✅ | `.github/workflows/ci.yml`（3 目标矩阵 + kernel job + cargo-deny job）；本地三目标 check 全过（§3） |
| `flowlens-types` + ABI 断言 | ✅ | `crates/flowlens-abi`（唯一事实源，no_std）+ `flowlens-types`（serde DTO）；`const _: () = assert!(size_of::<RingHeader>() == 64)` 等 4 条断言 |
| MockEngine | ✅ | `flowlens-capture::MockEngine`（脚本化 packet/error 回放、注入时钟、发送记录）；9 项测试 |
| pipe RPC 骨架 | ✅ | `flowlens-ipc`：newline-delimited JSON-RPC 2.0、`FrameReader`（自缓冲、坏帧可恢复）、`serve_named_pipe`（Windows named pipe）、`Client`；8 项测试 |
| tracing | ✅ | `flowlens-svc` 的 `tracing-subscriber`（EnvFilter，默认 `info`）；`flowlens-ipc` 连接级 debug 日志 |
| fmt/clippy/deny 全绿 | ✅ | §3 全部门禁 exit 0 |
| 骨架集成测试 | ✅ | 单元/流程测试 30 项（A 27 + B 3）+ 真管道端到端冒烟 |

## 2. 交付物清单

```text
Cargo.toml                      # workspace A（用户态）
rust-toolchain.toml             # 1.88.0 钉死（reproducible builds）
rustfmt.toml / clippy.toml      # 格式与 lint 门禁
deny.toml                       # 许可证/公告/来源白名单
.github/workflows/ci.yml        # 三目标矩阵 + kernel + cargo-deny
crates/flowlens-abi/            # ★ 共享内存 ABI 单一事实源（no_std，双 workspace 共享）
crates/flowlens-types/          # JSON-RPC 信封、错误分类、服务状态 DTO
crates/flowlens-capture/        # Engine trait + 确定性 MockEngine + 注入时钟 + 工厂
crates/flowlens-ipc/            # 控制面：分帧、服务端循环、Windows 管道、客户端
bins/flowlens-svc/              # 服务骨架（console 模式；SCM 在 M1）
bins/flowlens-cli/              # headless CLI（status / ping）
kernel/Cargo.toml               # workspace B（独立工具链）
kernel/flowlens-ring/           # no_std 游标算术 + 溢出记账（ABI 单源证明）
kernel/flowlens-driver/README.md# M8 驱动占位（决策门 M4）
scripts/m0-smoke.ps1            # 端到端冒烟脚本
```

## 3. 质量门实测（全部 exit 0）

| # | 命令 | 结果 |
|---|---|---|
| 1 | `cargo fmt --all --check` | ok |
| 2 | `cargo clippy --workspace --all-targets -- -D warnings` | 0 error / 0 warning |
| 3 | `cargo test --workspace` | **27 passed, 0 failed** |
| 4 | `cargo test --manifest-path kernel/Cargo.toml` | **3 passed, 0 failed** |
| 5 | `cargo deny check` | `advisories ok, bans ok, licenses ok, sources ok` |
| 6 | `cargo check --workspace --all-targets --target i686-pc-windows-msvc` | ok（ABI 断言在 32 位下成立） |
| 7 | `cargo check --workspace --all-targets --target aarch64-pc-windows-msvc` | ok |
| 8 | `cargo check --manifest-path kernel/Cargo.toml --target {i686,aarch64}-pc-windows-msvc` | ok（no_std 双目标） |
| 9 | `scripts/m0-smoke.ps1` | **PASS**（真管道往返） |

工具链：`rustc 1.88.0`（本机 `stable` 清单损坏，已改用 1.88.0 并装齐 i686/aarch64 目标；CI 用 `dtolnay/rust-toolchain@1.88.0`）。

### 端到端冒烟实录

```text
INFO flowlens_svc: flowlens service starting (M0 skeleton: console mode)
     pipe="\\.\pipe\flowlens" engine="mock" abi=1 version="0.1.0"
--- flowlens-cli ping ---
{ "now_micros": 1797346488814288, "pong": true }
--- flowlens-cli status ---
{ "abi_version": 1, "engine": "mock", "running": false,
  "started_at_micros": 1797346488512088, "version": "0.1.0" }
M0 SMOKE: PASS
```

## 4. 关键设计决定（落地记录）

1. **ABI 单一事实源**：`flowlens-abi` 同时被 workspace A（`flowlens-types` 重导出）与 workspace B（`flowlens-ring` path 依赖）使用；同一组 `const assert` 在 x86_64/i686/aarch64 三个目标上编译验证 —— D2（32/64 位互操作）是**机械保证**。
2. **与逆向契约的差异（已在源码注释中声明）**：参考驱动的事件头把 `u64` 放在 offset 4（非对齐 16B）。我们的 ABI 采用 `{u32 record_type, u32 payload_len, u64 session_id}`（仍 16B，u64 自然对齐），避免 Rust 引用未对齐字段的健全性风险；两端都是我们自己的代码，帧自描述。
3. **坏帧可恢复**：`FrameReader` 把「非法 JSON 行」作为 `IpcError::BadFrame` 消费掉，服务端回 `-32700` 后继续服务；测试覆盖 `{bad}\n` 之后同连接正常请求。
4. **通知不回复**：无 `id` 的 JSON-RPC 请求被执行但不产生响应；测试断言后续请求仍是第一个响应。
5. **孤儿规则**：`RpcHandler`（定义在 `flowlens-ipc`）不能直接为 `Arc<SvcState>`（外类型）实现，故用 `Handler` newtype 包装 —— 已在源码注释记录原因。
6. **引擎未实现必须显性失败**：`create_engine(WinDivert|Wfp)` 返回 `EngineError::Unsupported` 并带里程碑提示，绝不静默空转。

## 5. 已知边界 / 留给后续里程碑

| 项 | 里程碑 |
|---|---|
| SCM 安装/启动/恢复策略、驱动生命周期 | M1 |
| WinDivert 引擎（本次仅 trait + 工厂 + Mock） | M1 |
| 共享内存环的**映射**与游标通知（本次仅 ABI 结构 + 游标记账） | M2（服务侧）/ M8（内核侧） |
| TCP 重组、HTTP 解析、事件模型 | M2 |
| TLS MITM、CA 生命周期 | M3 |
| UI（Tauri/Svelte） | M2 起（表格 MVP） |

## 6. 复现

```powershell
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test --manifest-path kernel/Cargo.toml
cargo deny check
cargo check --workspace --all-targets --target i686-pc-windows-msvc
cargo check --workspace --all-targets --target aarch64-pc-windows-msvc
cargo check --manifest-path kernel/Cargo.toml --target i686-pc-windows-msvc
scripts\m0-smoke.ps1        # 需先 cargo build --workspace
```

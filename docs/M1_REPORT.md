# M1 完成报告 — 捕获骨架（2026-12-16）

> 对应 `docs/DEVELOPMENT_PLAN.md` §13 里程碑 M1。本报告是该里程碑 DoD 的**可复核证据**。
> 开发机为**非管理员**账户：真驱动加载与 SCM 安装无法在该机自动执行，相关 DoD 以
> "代码 + 单元测试 + 冒烟降级路径 + 管理员复核步骤"三层证据覆盖，见 §4。

## 1. DoD 对照

| DoD（计划 §13 M1） | 结果 | 证据 |
|---|---|---|
| Svc（SCM/恢复策略/驱动生命周期） | ✅ 代码 + 单测；管理员复核步骤见 §4.3 | `bins/flowlens-svc/src/winsvc.rs`：`install`（AutoStart + 失败恢复策略 5s/10s/60s 重启 + 失败即回滚删除）、`uninstall`、`start`、`stop`、`query`、`--run-as-service`（`define_windows_service!` 入口，Stop/Shutdown → watch 通道 → 捕获清理后 Stopped）；恢复策略结构单测 4 项 |
| WinDivert 引擎 | ✅ | `crates/flowlens-capture/src/windivert.rs`：动态加载（`libloading`，`LoadLibrary` 布局探测：显式目录 → `FLOWLENS_WINDIVERT_DIR` → exe 目录）、`WINDIVERT_ADDRESS` 80B 布局断言（`repr(C)` + 编译期 `size_of`/`align_of`）、SNIFF 只读句柄、`WinDivertShutdown` 解除阻塞的停止路径、错误映射（`NeedsElevation`/`DeviceNotFound`/`Driver`）；5 项单测（含真实 2.2.2 DLL 的非提权失败路径） |
| RawPacket → EventBus | ✅ | `crates/flowlens-core`：`CaptureController`（`spawn_blocking` 引擎循环 → `broadcast` 事件总线，容量 4096；`PacketEvent` 带 `schema_version` 预演 M2 模型；`CaptureStats` 计数器）；引擎启动失败**同步上报**（oneshot + 10s 预算），`capture_start` 不再谎报成功；5 项单测 |
| CLI 实时事件输出 | ✅ | `flowlens-cli capture [--mode] [--script <jsonl>] [--limit n]`：subscribe → capture_start → stdout JSONL 逐行输出，Ctrl-C/`--limit`/`capture-stopped` 三种收尾；`start`/`stop`/`stats` 单发命令 |
| 事件流 CLI 可见（DoD 硬出口） | ✅（降级 + 管理员复核步骤） | 非管理员机无法加载真驱动 → 用确定性回放引擎走通**全链路**（引擎→总线→named pipe→CLI JSONL，§3.2 实录）；真 curl 流量的复核命令见 §4.1 |
| 驱动安装失败回滚路径测试 | ✅ | 三条路径全部实测：① DLL/驱动文件缺失 → `DeviceNotFound` 且引擎可重试、无残留（单测 `missing_dll_is_a_clean_rollback` + 冒烟）；② 非提权 `WinDivertOpen` → `NeedsElevation`，无句柄无服务（单测 `real_dll_without_elevation_fails_with_needs_elevation` + 冒烟，真实 WinDivert 2.2.2 x64 包）；③ SCM `install` 失败 → `query` 证实无半配置服务残留（冒烟 §3.4） |
| Svc 崩溃自动重启 | ✅ 代码 + 单测；管理员复核步骤见 §4.3 | `build_failure_actions()`：SC_ACTION_RESTART 5s/10s/60s，失败计数 24h 重置（`ChangeServiceConfig2W`）；写入失败 → **回滚删除服务**；结构断言单测。真机重启验证需管理员（§4.3） |

## 2. 交付物清单（M1 新增/变更）

```text
crates/flowlens-core/            # ★ 新增：捕获控制器 + broadcast 事件总线 + 计数器
crates/flowlens-capture/
  src/windivert.rs               # ★ 新增：WinDivert 2.2.x 引擎（observe-only，SNIFF）
  src/engine.rs                  # Engine trait +is_exhausted()（回放引擎终止语义）
  src/mock.rs                    # MockEngine 实现耗尽语义
crates/flowlens-types/src/events.rs  # ★ 新增：PacketEvent/CaptureStats（versioned schema）
crates/flowlens-ipc/
  src/server.rs                  # serve_connection 支持事件推送（subscribe 后双向 select）
  src/client.rs                  # Client::read_incoming + 通知缓冲（call 期间不丢事件）
bins/flowlens-svc/
  src/winsvc.rs                  # ★ 新增：SCM 生命周期 + 恢复策略 + 服务入口
  src/serve.rs                   # ★ 新增：console/SCM 共用主循环（事件泵 + 退出清理）
  src/state.rs                   # capture_start/stop/subscribe/get_stats + 内联回放脚本
  src/replay.rs                  # ★ 新增：JSONL 回放脚本解析（行号错误、注释容忍）
bins/flowlens-cli/src/main.rs    # capture/start/stop/stats 命令 + JSONL 流式输出
scripts/m1-smoke.ps1             # ★ 新增：端到端冒烟（回放 E2E + 两条失败路径 + SCM 回滚）
```

## 3. 质量门实测（全部 exit 0）

| # | 命令 | 结果 |
|---|---|---|
| 1 | `cargo fmt --all --check` | ok |
| 2 | `cargo clippy --workspace --all-targets -- -D warnings` | 0 error / 0 warning |
| 3 | `cargo test --workspace` | **57 passed, 0 failed**（abi 3 / capture 14 / cli 2 / core 5 / ipc 11 / svc 16 / types 6） |
| 4 | `cargo test --manifest-path kernel/Cargo.toml` | **3 passed, 0 failed** |
| 5 | `cargo deny check` | `advisories ok, bans ok, licenses ok, sources ok` |
| 6 | `cargo check --workspace --all-targets --target i686-pc-windows-msvc` | ok |
| 7 | `cargo check --workspace --all-targets --target aarch64-pc-windows-msvc` | ok |
| 8 | `scripts/m1-smoke.ps1` | **PASS**（回放 E2E + DeviceNotFound + SCM 回滚） |
| 9 | `scripts/m1-smoke.ps1 -WinDivertDir <真实 2.2.2 x64 目录>` | **PASS**（NeedsElevation 路径） |

### 3.2 端到端冒烟实录（mock 回放，真 named pipe）

```text
$ flowlens-svc.exe --console --engine mock
INFO flowlens_svc: flowlens service starting (console mode) engine="mock" abi=1
INFO flowlens_svc::serve: flowlens service accepting control-plane connections
     pipe="\\.\pipe\flowlens" engine="mock"

$ flowlens-cli.exe capture --script demo.jsonl --limit 3
{"direction":"outbound","engine":"mock","len":24,"preview_hex":"4500003c000000004006b1bd0a0000010a00000201bb0050","schema_version":1,"session_id":0,"timestamp_micros":1797420335615652}
{"direction":"inbound","engine":"mock","len":24,"preview_hex":"4500002c000000004006b1cd0a0000020a000001005001bb","schema_version":1,"session_id":0,"timestamp_micros":1797420335615666}
{"direction":"outbound","engine":"mock","len":4,"preview_hex":"deadbeef","schema_version":1,"session_id":0,"timestamp_micros":1797420335615669}

$ flowlens-cli.exe stats
{ "bytes": 52, "dropped_events": 0, "packets": 3, "running": false }
```

### 3.3 事件顺序保证（M1 期间发现并修复的两个真实缺陷）

1. **客户端丢通知**：`Client::call` 等响应期间到达的 `traffic-event` 曾被静默丢弃
   （回放引擎在 `capture_start` 应答前就把全部事件推完）→ 现在 `call` 期间的通知进入
   `pending` 有序缓冲，`read_incoming` 优先返回。回归测试：
   `notifications_arriving_during_a_call_are_buffered_in_order`。
2. **事件泵乱序**：`pump_events` 的无偏 `select!` 可能先广播 `capture-stopped` 再处理
   缓冲中的事件 → 改为 `biased` + 事件优先（广播 FIFO 保证事件先于 stop 入队）。
   回归测试：`event_pump_forwards_packets_and_stop_signal` 断言**全部事件先于** stop 标记。

### 3.4 SCM 回滚实录（非管理员）

```text
$ flowlens-svc.exe install --engine mock
flowlens-svc: open service manager (administrator rights required): IO error in winapi call
$ flowlens-svc.exe query     # exit != 0 —— 失败安装不留任何残留
```

## 4. 非管理员机的 DoD 降级说明与复核步骤

### 4.1 真实 curl 事件流（DoD「本机 curl 产生的事件流 CLI 可见」）

需一次管理员 PowerShell（驱动加载 + SCM 服务）：

```powershell
# 1. 安装服务（AutoStart + 5s/10s/60s 崩溃重启）并启动
flowlens-svc.exe install --engine windivert --exe <flowlens-svc.exe 绝对路径>
flowlens-svc.exe start

# 2. 另开普通窗口（UI/CLI 零管理员），产生真实流量并观察事件流
flowlens-cli.exe capture --mode all_ip --limit 20   # 窗口 1
curl.exe https://example.com                        # 窗口 2

# 3. 验证 SCM 恢复策略（崩溃自动重启）
sc qfailure FlowLensSvc                             # 应显示 RESTART 5000/10000/60000
taskkill /f /im flowlens-svc.exe
flowlens-svc.exe query                               # ~5s 后回到 Running（SCM 自动拉起）

# 4. 卸载
flowlens-svc.exe stop; flowlens-svc.exe uninstall
```

WinDivert 2.2.2 官方包（x64/x86/arm64 的 DLL+SYS）需放置于 `flowlens-svc.exe` 同目录或
`FLOWLENS_WINDIVERT_DIR` 指向的目录；`.sys` 依文件存在性优先选择 64 位驱动（WOW64 正确）。
本机已验证：`WinDivertOpen` 在非提权下返回 `NeedsElevation` 且零残留（§3.3/§3.4 与单测）。

### 4.2 覆盖矩阵

| 验证点 | 自动（非管理员） | 管理员复核 |
|---|---|---|
| 引擎→总线→管道→CLI 全链路 | ✅ mock 回放 E2E | — |
| 真驱动句柄/收包 | NeedsElevation 失败路径 | `install → capture → curl` |
| 驱动缺失回滚 | ✅ 单测 + 冒烟 | — |
| SCM install 失败回滚 | ✅ 冒烟（拒绝且无残留） | — |
| 恢复策略写入学 | ✅ 结构单测 + 写失败即回滚 | `sc qfailure` + `taskkill` 拉起验证 |

## 5. 已知边界（M2+ 处理）

- `session_id` 恒为 0：会话归并与 `TrafficEvent` 全量模型在 M2（`events.rs` 已带
  `schema_version` 保证线上兼容）。
- 回放引擎的时间戳在控制器入口盖到达时间戳（脚本本身不携带时间）。
- WinDivert 引擎 observe-only（SNIFF）；`send_packet` 返回 `Unsupported`，MITM 句柄对在 M3。
- 进程归属（PID）不在 M1 事件中：M2 起以 ETW+TCP 表双路径补齐（R6）。
- 管道 ACL 目前默认；IPC ACL 审计在 GA 安全清单（§16.3）。

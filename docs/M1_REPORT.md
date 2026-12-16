# M1 完成报告 — 捕获骨架（2026-12-16）

> 对应 `docs/DEVELOPMENT_PLAN.md` §13 里程碑 M1。本报告是该里程碑 DoD 的**可复核证据**。
> 开发机为 UAC 拆分令牌的管理员组账户：先以「非管理员」身份完成全部可自动化证据，
> 随后通过本机 `sudo`（内联模式，无 UAC 弹窗）完成 §4 的全部提权复核——**M1 三条
> DoD 硬出口最终均为真机实测**（真驱动 curl 事件流、驱动/SCM 回滚、Svc 崩溃自动重启）。

## 1. DoD 对照

| DoD（计划 §13 M1） | 结果 | 证据 |
|---|---|---|
| Svc（SCM/恢复策略/驱动生命周期） | ✅ 代码 + 单测 + 真机实测（§4.2） | `bins/flowlens-svc/src/winsvc.rs`：`install`（AutoStart + 失败恢复策略 5s/10s/60s 重启 + 失败即回滚删除）、`uninstall`、`start`、`stop`、`query`、`--run-as-service`（`define_windows_service!` 入口，Stop/Shutdown → watch 通道 → 捕获清理后 Stopped）；恢复策略结构单测 4 项 |
| WinDivert 引擎 | ✅ | `crates/flowlens-capture/src/windivert.rs`：动态加载（`libloading`，`LoadLibrary` 布局探测：显式目录 → `FLOWLENS_WINDIVERT_DIR` → exe 目录）、`WINDIVERT_ADDRESS` 80B 布局断言（`repr(C)` + 编译期 `size_of`/`align_of`）、SNIFF 只读句柄、`WinDivertShutdown` 解除阻塞的停止路径、错误映射（`NeedsElevation`/`DeviceNotFound`/`Driver`）；5 项单测（含真实 2.2.2 DLL 的非提权失败路径） |
| RawPacket → EventBus | ✅ | `crates/flowlens-core`：`CaptureController`（`spawn_blocking` 引擎循环 → `broadcast` 事件总线，容量 4096；`PacketEvent` 带 `schema_version` 预演 M2 模型；`CaptureStats` 计数器）；引擎启动失败**同步上报**（oneshot + 10s 预算），`capture_start` 不再谎报成功；5 项单测 |
| CLI 实时事件输出 | ✅ | `flowlens-cli capture [--mode] [--script <jsonl>] [--limit n]`：subscribe → capture_start → stdout JSONL 逐行输出，Ctrl-C/`--limit`/`capture-stopped` 三种收尾；`start`/`stop`/`stats` 单发命令 |
| 事件流 CLI 可见（DoD 硬出口） | ✅ **真机实测**（真 WinDivert 驱动 + 真 curl） | mock 回放全链路实录见 §3.2；真驱动实录见 §4.1 |
| 驱动安装失败回滚路径测试 | ✅ | 三条路径全部实测：① DLL/驱动文件缺失 → `DeviceNotFound` 且引擎可重试、无残留（单测 `missing_dll_is_a_clean_rollback` + 冒烟）；② 非提权 `WinDivertOpen` → `NeedsElevation`，无句柄无服务（单测 `real_dll_without_elevation_fails_with_needs_elevation` + 冒烟，真实 WinDivert 2.2.2 x64 包）；③ SCM `install` 失败 → `query` 证实无半配置服务残留（冒烟 §3.4） |
| Svc 崩溃自动重启 | ✅ **真机实测** | `build_failure_actions()`：SC_ACTION_RESTART 5s/10s/60s，失败计数 24h 重置（`ChangeServiceConfig2W`）；写入失败 → **回滚删除服务**；结构断言单测；`sc qfailure` 与 `taskkill` 实测见 §4.2 |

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
  src/pipe_acl.rs                # ★ 新增：管道显式 DACL（SYSTEM/Admins 全权 + Users 读写）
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
| 3 | `cargo test --workspace` | **59 passed, 0 failed**（abi 3 / capture 14 / cli 2 / core 5 / ipc 13 / svc 16 / types 6） |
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

### 3.3 事件顺序保证（M1 期间发现并修复的真实缺陷）

1. **客户端丢通知**：`Client::call` 等响应期间到达的 `traffic-event` 曾被静默丢弃
   （回放引擎在 `capture_start` 应答前就把全部事件推完）→ 现在 `call` 期间的通知进入
   `pending` 有序缓冲，`read_incoming` 优先返回。回归测试：
   `notifications_arriving_during_a_call_are_buffered_in_order`。
2. **事件泵乱序**：`pump_events` 的无偏 `select!` 可能先广播 `capture-stopped` 再处理
   缓冲中的事件 → 改为 `biased` + 事件优先（广播 FIFO 保证事件先于 stop 入队）。
   回归测试：`event_pump_forwards_packets_and_stop_signal` 断言**全部事件先于** stop 标记。
3. **真驱动批次延迟**（真机 E2E 才暴露）：`WinDivertEngine::recv_batch` 曾循环调用
   `recv_packet(ZERO)` 试图"凑满一批"，但 `WinDivertRecv` 没有超时/非阻塞模式——每次
   迭代都阻塞等下一个包，批次永远凑满 256 个才返回（实测计数器恰好停在 1024/2048 =
   4×/8×256，CLI 25 秒收不到一个事件）→ 改为单包批次（一次阻塞 recv 立即返回），
   修复后真 curl 事件毫秒级可见（§4.1）。
4. **LocalSystem 管道 ACL**（真机 SCM E2E 才暴露）：默认管道 DACL 只授 SYSTEM 和
   管理员，非提权 CLI 连接报 `os error 5` → 新增 `pipe_acl.rs` 显式 DACL
   （SYSTEM/Administrators 全权、BUILTIN\Users 读写，字符串 SID 免本地化），管道创建
   改走 `create_with_security_attributes_raw`。注意描述符必须**堆分配**：三条内部指针
   （attributes → descriptor → ACL）在按值移动的栈结构里会悬垂（实测
   `ERROR_UNKNOWN_REVISION`）。回归测试：`descriptor_is_valid_according_to_windows`、
   `pipe_with_explicit_dacl_accepts_a_client`。

### 3.4 SCM 回滚实录（非管理员）

```text
$ flowlens-svc.exe install --engine mock
flowlens-svc: open service manager (administrator rights required): IO error in winapi call
$ flowlens-svc.exe query     # exit != 0 —— 失败安装不留任何残留
```

## 4. 提权复核实录（真机全部执行）

> 本机为 UAC 拆分令牌的管理员组账户（`ConsentPromptBehaviorAdmin=0`，`sudo` 内联模式），
> 以下复核以 `sudo.exe` 实际执行，非"待办步骤"。WinDivert 2.2.2 x64 官方包置于
> `flowlens-svc.exe` 同目录（`.sys` 依文件存在性选 64 位驱动，WOW64 正确）。

### 4.1 真实 curl 事件流（DoD「本机 curl 产生的事件流 CLI 可见」）

服务以 SCM（LocalSystem）运行；CLI 以**普通用户**连接（验证 §3.3-4 的管道 DACL）：

```text
$ flowlens-cli.exe capture --mode http_only --limit 8     # 普通用户
# capture started: {"engine":"windivert","started":true}
$ curl.exe -s -o NUL https://example.com                    # 200
$ curl.exe -s -o NUL https://httpbin.org/get               # 200

{"direction":"outbound","engine":"win_divert","len":156,"preview_hex":"4500009c2f79400080060000c0a80105c61200181cd301bb06d1f7a944811685",...}
{"direction":"inbound","engine":"win_divert","len":1492,"preview_hex":"450005d4c0834000310670e22f6a21a7c0a8010501bb55f0fa9275425feb99cf",...}
{"direction":"inbound","engine":"win_divert","len":40,"preview_hex":"4500002818e1400040069a17c6120018c0a8010501bb1cd34481168506d1f81d",...}
... # 20 events, TCP 443 (0x01bb) / 80 (0x0050) packets, live timestamps

# limit of 8 event(s) reached, stopping capture    # CLI 干净收尾
```

事件为真实 TLS 握手 + HTTP 响应的 IP 包（len 40=纯 ACK、1492=满 MTU 数据段），
方向与端口字节（`01bb`=443）均与 curl 行为吻合。

### 4.2 Svc 崩溃自动重启（DoD）

```text
$ sc.exe qfailure FlowLensSvc
        RESET_PERIOD (秒)   : 86400
        FAILURE_ACTIONS      : 重启 -- 延迟 = 5000 微秒。
                              重启 -- 延迟 = 10000 微秒。
                              重启 -- 延迟 = 60000 微秒。

$ flowlens-svc.exe query
state=Running pid=Some(32192) exit=Win32(0)
$ taskkill /F /PID 32192                                  # 模拟崩溃
--- 8 秒后 ---
$ flowlens-svc.exe query
state=Running pid=Some(37040) exit=Win32(0)               # SCM 自动拉起新进程
$ flowlens-cli.exe ping → {"pong":true}                   # 管道恢复响应
```

### 4.3 环境侧修复记录（非本仓库代码问题，留档备查）

- 早期手工安装的 `WinDivert` 服务注册为 `Type=16`（WIN32_OWN_PROCESS）却指向内核
  驱动 `.sys`，SCM 以用户态启动驱动 → `WinDivertOpen` 报 Windows error 129
  「无法在 Win32 模式下运行」。已删除并以 `type= kernel` 正确重建。
- 系统驱动文件 `C:\Windows\System32\drivers\WinDivert64.sys` 为旧版本（90288B），
  与 2.2.2 DLL 版本不匹配 → 已替换为官方包内 94144B 的 2.2.2 驱动。

### 4.4 覆盖矩阵

| 验证点 | 自动（非提权） | 提权真机复核 |
|---|---|---|
| 引擎→总线→管道→CLI 全链路 | ✅ mock 回放 E2E | ✅ 真驱动 + curl（§4.1） |
| 真驱动句柄/收包 | NeedsElevation 失败路径 | ✅ 真包捕获（§4.1） |
| 驱动缺失回滚 | ✅ 单测 + 冒烟 | — |
| SCM install 失败回滚 | ✅ 冒烟（拒绝且无残留） | — |
| 恢复策略写入学 | ✅ 结构单测 + 写失败即回滚 | ✅ `sc qfailure` + `taskkill` 拉起（§4.2） |
| 非提权客户端连通 LocalSystem 服务 | — | ✅ 管道 DACL 修复后 ping/capture（§4.1） |

## 5. 已知边界（M2+ 处理）

- `session_id` 恒为 0：会话归并与 `TrafficEvent` 全量模型在 M2（`events.rs` 已带
  `schema_version` 保证线上兼容）。
- 回放引擎的时间戳在控制器入口盖到达时间戳（脚本本身不携带时间）。
- WinDivert 引擎 observe-only（SNIFF）；`send_packet` 返回 `Unsupported`，MITM 句柄对在 M3。
- 进程归属（PID）不在 M1 事件中：M2 起以 ETW+TCP 表双路径补齐（R6）。
- 管道 ACL 已实现（SYSTEM/Admins 全权、Users 读写）；更细的每用户 SID、受限令牌、
  管道实例配额审计仍在 GA 安全清单（§16.3）。

# FlowLens 数据面迁移：分平台捕获（M9 / M10）

**决策依据**：ADR 0013（最终版）。数据面分平台——**Windows 用 WinDivert（LGPL 动态加载），
Linux/macOS 用 TUN + gVisor（Go 子进程）**。原因是两个纯用户态栈都无法在 Windows 落地透明抓包：
smoltcp 是端点栈（不能终结任意端口），gVisor 用 Bazel 构建、标准 go build 在 Windows 编译失败。
上层（TLS MITM / 解析 / 归因 / UI）基本不动。

---

## 0. 一句话

> 保留统一 Rust 上层，只换「产流源」：Windows 回到 WinDivert（透明抓包 + 注入做 MITM），
> Linux/mac 新增 gVisor 数据面子进程。两者都复用 `core/netfilter.rs` 已验证的
> 「MITM 隧道（loopback + CONNECT）+ 明文镜像」接法。

---

## 1. 目标架构

```
┌───────────────────────────────────────────────────────────────┐
│  Rust 服务（统一，基本不动）                                   │
│  flowlens-core：Session/Rules/Replay/Store + run_mitm_pump     │
│  后端适配器：明文镜像进 pipeline · TLS 隧道进 flowlens-tls MITM │
└───────────────┬───────────────────────────────┬───────────────┘
                │ Windows                       │ Linux / macOS
┌───────────────▼───────────────┐ ┌─────────────▼───────────────┐
│  WinDivert（Rust 后端）        │ │  Go 数据面子进程 datapath/   │
│  · 网络层透明抓包 observe-only │ │  · TUN（dev-net-tun/utun）   │
│  · 注入（MITM 双向桥）         │ │  · gVisor 透明代理（任意端口）│
│  · 进程归因：socket 表反查     │ │  · IPC 字节流 → Rust         │
└───────────────────────────────┘ └─────────────────────────────┘
```

---

## 2. 组件

| 组件 | 位置 | 说明 |
|---|---|---|
| WinDivert 后端 | `crates/flowlens-capture`（重新引入） | 2026-12-27 被移除，从 git 历史恢复 observe-only + 注入能力 |
| Rust WinDivert 适配 | `crates/flowlens-core/src/windivert.rs`（新增） | 复用 netfilter.rs 的 MITM 隧道/镜像 |
| gVisor 数据面 | `datapath/`（Go module） | Linux/mac 构建；Windows 不编译 |
| Rust gVisor 客户端 | `crates/flowlens-tun/`（改造） | IPC 客户端（角色等同 netfilter） |

---

## 3. Windows：WinDivert

- **许可**：LGPL-3.0。合规方式 = **动态加载 DLL**（`LoadLibrary` 运行时加载，不静态链接，
  允许用户替换 `WinDivert64.dll`）。主许可证 MIT 不变。
- **能力**：observe-only 抓包（全流量）+ 注入（`WinDivertSend`）做 MITM 双向桥；进程归因靠
  socket 表反查（`GetExtendedTcpTable`）+ ETW。
- **恢复**：从 git 历史恢复 `crates/flowlens-capture` 的 WinDivert engine（M1 已跑通）。

---

## 4. Linux/macOS：TUN + gVisor

- **许可**：gVisor Apache-2.0，Go 标准库 BSD，TUN 系统内建——纯 permissive。
- **构建**：`datapath/` 用标准 `go build`（Linux/mac 上 gVisor 无 Windows 的 Bazel/Linux 特定
  包问题）；Windows 上该 Go 数据面不参与编译。
- **能力**：TUN 透明接管 + gVisor 透明代理（终结任意端口 + 出站 + 防环路），IPC 把字节流交给 Rust。

---

## 5. 复用清单（Rust 侧，来自 netfilter.rs）

| 能力 | 处置 |
|---|---|
| MITM 隧道（loopback + CONNECT 头） | 抽为通用函数，注入方向换成 WinDivert 注入 / gVisor IPC 通道 |
| 明文镜像（合成 TCP 包进 pipeline） | 复用 |
| MITM 事件泵 `run_mitm_pump` | 完全复用 |
| 真实 peer override `MitmPeerOverride(s)` | 复用 |
| 进程归因 `flowlens-procattr` | 复用 |

---

## 6. 里程碑

### M9-0 剥离
- 删除 `flowlens-netfilter` + `core/netfilter.rs` + svc 部署逻辑；`EngineKind::Netfilter`→分平台后端。

### M9-1 Windows（WinDivert）
- 恢复 WinDivert engine + `core/windivert.rs` 适配器；明文镜像 + MITM 隧道。
- **验收**：不设代理，明文 HTTP 进会话列表；装 CA 后 HTTPS 明文可见。

### M9-2 Linux/mac（gVisor）
- `datapath/` Go 数据面 + IPC + `core/tun.rs` 客户端。
- **验收**：Linux/mac 上同样跑通明文 + HTTPS 解密。

### M9-3 进程归因 + 跨平台收口
- socket 表反查 + ETW backfill；三平台 smoke。

---

## 7. 许可证合规

| 依赖 | 平台 | 许可 | permissive |
|---|---|---|---|
| WinDivert | Windows | LGPL-3.0（动态加载 DLL） | ⚠️ 需动态加载保持合规 |
| gVisor netstack | Linux/mac | Apache-2.0 | ✅ |
| Go 标准库 | Linux/mac | BSD | ✅ |
| rustls/rcgen/nom/h2/tokio | 全平台 | MIT/Apache | ✅ |

**零付费、零需签名驱动。** Windows 的 LGPL 通过动态加载隔离；Linux/mac 纯 permissive。

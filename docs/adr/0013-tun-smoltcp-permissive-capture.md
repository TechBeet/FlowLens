# ADR 0013: Permissive Cross-Platform Capture — WinDivert (Windows) + gVisor (Linux/macOS)

**Status:** Accepted (amended 2026-12-28 ×2: smoltcp→gVisor→分平台)
**Date:** 2026-12-28
**Deciders:** FlowLens maintainers (user-confirmed 2026-12-28)
**Supersedes:** ADR 0011 §Decision D1（「M8 自研 WFP 驱动成为默认内核」一段）
**Retires:** `flowlens-netfilter`（对 HTTP Debugger Pro `netfilter2.sys` 的净室逆向客户端）及其在 `flowlens-core::netfilter` / `flowlens-svc` 中的接线
**Related:** ADR 0004（CA/TLS 拦截）、ADR 0010（引擎/事件模型）、ADR 0011（平台矩阵，D2/D3 继续有效）

## Context

FlowLens 的生产捕获路径目前依赖两层与新要求冲突的东西：

1. **闭源第三方驱动依赖**：`flowlens-netfilter` 是对 `netfilter2.sys`（NetFilter SDK 闭源第三方）
   的净室逆向 IOCTL + 共享内存环客户端，`flowlens-svc` 从用户本机指定的驱动副本部署并驱动它。
2. **自研内核驱动路线**（ADR 0011 D1）：自研 WFP callout 驱动需 EV 证书 + attestation 签名 = 额外成本。

2026-12-28 用户确认的约束：R1 不自研驱动、R2 零成本、R3 不用收费/侵权组件、R4 开源（主 MIT）、
R5 以后多系统、R6 无代理。

### 选型修正记录（两轮）

- **smoltcp → gVisor**：smoltcp 是端点栈（`listen` 拒绝 port 0、accept 要求固定端口），虽有
  `set_any_ip` 但端口必须固定，无法终结「任意端口」的透明代理连接。
- **gVisor → 分平台**：gVisor netstack 用 Bazel 构建，其依赖的 `pkg/sync`（模板汇编
  `.tmpl.s`）、`pkg/errors/linuxerr`（直接 import `x/sys/unix`，缺 build tag）、`pkg/hostarch`
  （无 Windows 实现）均为 Linux/sentry 特定，**标准 `go build` 在 Windows 上无法编译**。
  实测：旧版 linuxerr 报错、新版 bridge_test 分包冲突、最新 release 依旧（Bazel 模板问题）。
  故 Windows 与 Linux/macOS 分开选型。

## Decision

1. **分平台捕获后端**：
   - **Windows**：`WinDivert`（LGPL-3.0，**动态加载 DLL** 而非静态链接，官方签名、零成本），
     网络层透明抓包（observe-only）+ 注入（MITM）。
   - **Linux / macOS**：`TUN` 虚拟网卡 + **gVisor netstack**（Go 数据面子进程，Apache-2.0），
     透明代理终结任意端口 TCP；TUN 设备用 `/dev/net/tun` / `utun`（系统内建，零驱动）。
2. **统一上层（Rust，不变）**：`flowlens-tls` MITM（rustls+rcgen）、`flowlens-parse`（nom/h2）、
   `flowlens-procattr`（socket 表 + ETW）、`flowlens-core/store/ipc/mcp` + Tauri。两个后端都复用
   `core/netfilter.rs` 已验证的「MITM 隧道（loopback + CONNECT）+ 明文镜像」接法。
3. **退役两条内核路径**：删除 `flowlens-netfilter` 及接线；暂停归档自研 WFP 驱动（`kernel/`）。
4. **许可证**：主许可证 MIT。
   - Windows 依赖 WinDivert：LGPL-3.0，通过**动态加载 DLL**（运行时 `LoadLibrary`，不静态链接、
     允许用户替换）满足 LGPL 合规——这是常见做法，但非「纯 permissive」。
   - Linux/mac 依赖 gVisor：Apache-2.0；wintun/Go 标准库：MIT/BSD。**拒绝 GPL/AGPL**。

## Consequences

### Positive

- **零授权成本**：WinDivert 官方签名、`/dev/net/tun`/`utun` 系统内建，无签名证书/审核成本。
- **成熟透明抓包**：WinDivert 在 Windows 上是事实标准（抓包 + 注入），gVisor 在 Linux 是
  TUN 透明代理的事实标准（sing-box 等）。
- **上层复用**：MITM 数据面已被 `core/netfilter.rs` 通过 loopback + CONNECT 驱动过，改动集中
  在后端产流源，解析/解密/UI 不变。
- **保留跨平台**（R5）：Windows 用 WinDivert，Linux/mac 用 gVisor，统一抽象。

### Negative

- **Windows 引入 LGPL 依赖**（WinDivert）：非「纯 permissive」，需动态加载 DLL 保持合规。
- **双后端维护成本**：WinDivert（Rust）与 gVisor（Go）两套数据面，测试与发布矩阵翻倍；
  Linux/mac 侧引入 Go 子进程 + IPC。
- **放弃自研 WFP 驱动的既有投资**：内核进程归因（>95%）与内核规则推送不再可用；进程归因
  降级为 socket 表反查 + ETW backfill。
- **Windows loopback 抓不到**（WinDivert 默认不覆盖回环；TUN 同理）。
- **QUIC/HTTP3 无法全量明文**（仅 SNI 嗅探 / keylog / 降级）。

## Alternatives considered

| Alternative | Rejected because |
|---|---|
| smoltcp（Rust 用户态栈） | 端点栈：不能终结「任意端口」的透明代理连接 |
| gVisor（全平台，含 Windows） | Windows 上标准 go build 无法编译（Bazel 模板 + Linux 特定底层包） |
| WinDivert（全平台） | 仅 Windows（违背 R5） |
| 自研 WFP callout 驱动 | 需签名证书 = 额外成本（违背 R1/R2） |
| 复用 netfilter2.sys | 闭源第三方收费（违背 R3） |
| 自研透明 TCP 终结 | 工作量不现实 |
| npcap / WinPcap | Npcap 商业许可有成本；WinPcap 老旧无维护 |

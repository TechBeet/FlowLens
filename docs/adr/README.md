# 架构决策记录（ADR）

本目录使用 **MADR-lite** 格式记录 FlowLens 的架构决策。每条 ADR 包含：

- **Context**：背景与约束
- **Decision**：决策内容
- **Consequences**：正面 / 负面影响
- **Alternatives considered**：备选方案与取舍

| 编号 | 决策 | 状态 |
|------|------|------|
| [0001](0001-use-tauri-over-electron.md) | 使用 Tauri 而非 Electron | 已接受 |
| [0002](0002-use-svelte-5-runes.md) | 使用 Svelte 5 Runes | 已接受 |
| [0003](0003-event-bus-and-batched-ui-updates.md) | 事件总线与批量 UI 更新 | 已接受 |
| [0004](0004-ca-and-tls-interception-design.md) | CA 与 TLS 拦截设计 | 已接受（密钥存储被 0011 强化） |
| [0005](0005-pathprovider-settings-persistence.md) | PathProvider 与设置持久化 | 已接受（部分被 DEVELOPMENT_PLAN §12 修订） |
| [0010](0010-rewrite-architecture.md) | 统一捕获管线与事件模型 | 已接受（拓扑被 0011 部分取代） |
| [0011](0011-platform-matrix-and-kernel-strategy.md) | 平台矩阵与内核策略（WinDivert→自研 WFP、32/64 位、Windows 先行） | 已接受 |
| [0012](0012-ui-stack-confirmation-tauri-svelte-webview2.md) | UI 技术栈确认：维持 Tauri 2 + Svelte 5 + WebView2，否决 egui 分叉；桥接走 Svc pipe | 已接受 |
| [0013](0013-tun-smoltcp-permissive-capture.md) | 分平台捕获：WinDivert(Windows) + gVisor(Linux/mac)，退役 netfilter2.sys 与自研 WFP 驱动 | 已接受（取代 0011 D1；smoltcp→gVisor→分平台） |
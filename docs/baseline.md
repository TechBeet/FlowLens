# FlowLens 开发基线记录 (docs/baseline.md)

> 2026-12-09 建立。记录工作区干净后的各 crate 职责、构建/测试基线输出、已知断链清单，作为 Phase 0 验收锚点与后续回归对比。

## 1. 基线构建/测试输出

已存档到 `docs/baseline-build.log`（`cargo check --workspace --all-targets` + `cargo test --workspace --lib` + `npm run check` + `npm run build`）：

| 命令 | 结果 | 备注 |
|---|---|---|
| `cargo check --workspace --all-targets` | ✅ Finished | 仅 warnings（unused imports/dead code），无 error |
| `cargo test --workspace --lib` | ✅ 全绿 | 101 项自检全部通过 |
| `npm run check` | ✅ 0 errors, 5 warnings | 仅既有 Svelte 5 `on:click` 过时写法 |
| `npm run build` | ✅ vite built | ~551ms，产物入 `target/debug/ui/` |

## 2. 各 crate 职责（按当前代码）

| Crate | 路径 | 职责 | 状态 |
|---|---|---|---|
| flowlens-core | `crates/flowlens-core` | 模型、事件总线、会话存储（RingStore/DiskStore/HybridStore）、rewrite 规则 | 可编译，单测全绿 |
| flowlens-capture | `crates/flowlens-capture` | WinDivert 封装 + 透明重定向（redirect.rs / windivert.rs） | 唯一抓包后端，存在自环与回环源缺陷（见断链） |
| flowlens-engine | `crates/flowlens-engine` | Engine 门面、MITM 监听器、会话聚合器；独立二进制 `bin/engine.rs` | 与 AppState 存在双状态脱节 |
| flowlens-tls | `crates/flowlens-tls` | rcgen CA + rustls MITM、证书存储（CryptoAPI）、域解密策略 | CA 未接入引擎；check_installed_windows 恒 false |
| flowlens-protocol | `crates/flowlens-protocol` | HTTP/1.1、HTTP/2、WebSocket、SSE、gRPC 解析器 | 解析器已实现 |
| flowlens-export | `crates/flowlens-export` | HAR/CSV/TXT/SAZ/Fiddler(.farx)/HTTPDebugger XML 导出 | 导出已实现，导入仅 ingest 连接 |
| flowlens-import | `crates/flowlens-import` | Fiddler 规则解析 | 仅解析不应用 |
| flowlens-replay | `crates/flowlens-replay` | 会话重放与重写 | 逻辑已实现，未与 UI 端到端验证 |
| flowlens-storage | `crates/flowlens-storage` | 持久化与恢复 | DiskStore 索引重建已实现 |
| flowlens-attribution | `crates/flowlens-attribution` | 进程归属（IP Helper，WFP 未实现） | PID 归属为 0/unknown |
| flowlens-mcp | `crates/flowlens-mcp` | HTTP Debugger Pro 兼容 MCP 服务（8 工具） | 契约文档完整，运行时状态为硬编码 |
| flowlens-ipc | `crates/flowlens-ipc` | 命名管道 IPC | 独立 engine.exe 用，UI 未集成 |
| flowlens-cli | `crates/flowlens-cli` | CLI 入口 | 较轻量 |
| flowlens-reassembly | `crates/flowlens-reassembly` | TCP 流重组 | 已实现 |

前端：Tauri 2 + Svelte 5 + TypeScript（`ui/src/`）。

## 3. 已知断链清单（Phase 1 优先修复）

| 严重度 | 断链 | 位置 | 表现 |
|---|---|---|---|
| 致命 | 透明重定向自环 + 回环源不可达 | `crates/flowlens-capture/src/redirect.rs`, `flowlens-engine` | MITM 绑定 127.0.0.1，响应报文无法出网卡；上游 443 连接被重定向回自身 |
| 致命 | 双状态世界 | `ui/src-tauri/src/commands.rs` vs `crates/flowlens-engine/src/lib.rs` | 读命令（列表/详情/搜索/统计/导出）读 AppState 空 aggregator，实时数据在 Engine 内部 |
| 致命 | CA 未接入引擎 | `start_capture` 不调 `init_ca`；`tls/lib.rs:298` 恒 false | 引擎无 CA，首连签叶子证书失败；UI 安装状态与引擎无关 |
| 严重 | 规则与策略脱节 | `commands.rs` 域策略/改写/AutoRespond 与 Engine 独立对象 | UI 改规则对实时流量零作用 |
| 严重 | 驱动未捆绑/无提权引导 | `build.rs` 需另行提供 WinDivert64.sys；无 is_admin 命令 | 普通用户无法启动捕获 |
| 严重 | 导入/统计假实现 | `commands.rs:1088-1120`, `:1644-1645` | HAR/SAZ 导入只 ingest 连接；get_stats dropped/retransmissions 恒 0 |
| 中 | 单测覆盖≠行为正确 | 各 crate tests | 101 项自测多为代码存在即通过，未验证端到端 |

## 4. 验收锚点（Phase 0）

- `git status --porcelain` 为空（工作区干净）。
- 三条基线命令输出与 `docs/baseline-build.log` 一致（可回归对比）。

# FlowLens 开发交接文档（Development Handoff）

> 生成于 2026-12-28。本文件是一份**开发状态快照**，目的是让新会话 / 新开发者
> 无需翻历史对话即可接续开发。相关决策与设计以 `docs/adr/` 为准，本文件是执行层的
> 进度记录与下一步清单。

---

## 1. 项目是什么

**FlowLens** —— 一个 Rust + Tauri 2 + Svelte 5 的抓包 / HTTP 调试工具，定位对标
HTTP Debugger Pro：透明抓取本机全部 TCP 流量、解密 HTTPS、展示请求/响应明细、
支持规则、回放、MCP。MIT 许可证。

- 工作区：`D:\github\FlowLens`（git 仓库，Windows 开发机）
- 技术栈：Rust（workspace 多 crate）+ Tauri/Svelte UI + Go（数据面子进程，仅 Linux/mac）
- 关键文档：`README.md`、`docs/DEVELOPMENT_PLAN.md`、`docs/ROADMAP.md`、`docs/adr/`

---

## 2. 本次改造任务（本会话目标）

**彻底移除对 HTTP Debugger Pro（HDP）闭源驱动 `netfilter2.sys` 的依赖**，同时满足：

| # | 约束 |
|---|---|
| R1 | 不自研驱动 |
| R2 | 零额外成本（不申请证书/审核） |
| R3 | 不用收费/侵权组件（含 netfilter2.sys） |
| R4 | 可开源（主 MIT，依赖仅 permissive） |
| R5 | 以后支持多系统 |
| R6 | 无代理 |

---

## 3. 最终架构决策（ADR 0013，分平台）

> 完整记录见 `docs/adr/0013-tun-smoltcp-permissive-capture.md`（文件名仍含 smoltcp，
> 是历史遗留，内容已更新为最终分平台决策）。

**Windows：WinDivert（LGPL-3.0，动态加载 DLL，官方签名，零成本）**
**Linux / macOS：TUN + gVisor netstack（Go 数据面子进程，Apache-2.0）**

**两次选型修正过程（重要，避免新会话重走弯路）**：
1. ~~smoltcp~~：是端点栈，`listen()` 拒绝 port 0、accept 要求固定端口，无法终结
   「任意端口」的透明代理连接（虽 `set_any_ip` 支持任意 IP，端口仍必须固定）。
2. ~~gVisor 全平台~~：gVisor 用 Bazel 构建，其 `pkg/sync`（模板汇编 `.tmpl.s`）、
   `pkg/errors/linuxerr`（直接 import `x/sys/unix`，缺 build tag）、`pkg/hostarch`
   （无 Windows 实现）均为 Linux/sentry 特定，**标准 `go build` 在 Windows 上无法编译**。
   实测旧版/新版/latest release 均失败（linuxerr 报错 / bridge_test 分包冲突 / Bazel 模板）。
3. **结论**：Windows 与 Linux/mac 分选 → WinDivert + gVisor。

---

## 4. 已完成的工作

### 4.1 文档
- 新增 `docs/adr/0013-tun-smoltcp-permissive-capture.md`（分平台决策 + 选型修正记录）
- 新增 `docs/M9_TUN_GVISOR_MIGRATION.md`（迁移方案：架构/组件/复用清单/里程碑/许可证）
- 更新 `docs/adr/README.md`、`docs/DEVELOPMENT_PLAN.md`（D1 标注被取代）、`docs/ROADMAP.md`（方向变更说明）

### 4.2 引擎枚举（`flowlens-types/src/status.rs`）
最终 `EngineKind`：`Auto | WinDivert | Tun | Mock`（**已删除 Netfilter**）。

### 4.3 恢复 WinDivert 后端（Windows）
- `crates/flowlens-capture/src/windivert.rs`（observe-only 抓包，从 git 历史 `10fb822^` 恢复）
- `crates/flowlens-capture/src/backend.rs`（`select_backend`/`probe_windivert`）
- `crates/flowlens-capture/src/redirect.rs`（`RedirectEngine` 重定向 + MITM 注入）
- `crates/flowlens-capture/src/exempt.rs`（`ProxyExemption` 进程豁免）
- `crates/flowlens-core/src/lib.rs`：`start_windivert_transparent` + `start_mitm` +
  `RunningCapture.redirect` 字段 + `stop()` 里 `redirect.stop()`（从 `9ddb4ba^` 恢复）
- `bins/flowlens-svc/src/state.rs`：`start_windivert_capture` + RPC 接线；`auto` → WinDivert
- `bins/flowlens-svc/src/main.rs`：usage 文本改为 `auto|windivert|tun|mock`

### 4.4 删除 netfilter2.sys 依赖（M9-0）
- 删除整个 `crates/flowlens-netfilter/` crate（HDP 驱动逆向 IOCTL 客户端）
- 删除 `crates/flowlens-core/src/netfilter.rs`（963 行流拦截后端）
- 删除 `svc` 的 `nf_driver_path`/`set_nf_driver_path`/`start_netfilter_capture`/
  `probe_driver_service` + RPC 方法 `NF_DRIVER_SET_PATH`/`NF_DRIVER_STATUS`
- 删除 `svc/winsvc.rs` 的 `FlowLensNf` 驱动服务 + `grant_driver_control` + SDDL
- 删除 `types` 的 `EngineKind::Netfilter` 变体 + `NF_DRIVER_*` 方法常量
- **验证**：代码中 `flowlens_netfilter / netfilter2 / DRIVER_SERVICE_NAME / nf_driver_path`
  零命中。

### 4.5 跨平台数据面（spec complete-optional-scope，2026-12-31 完成）
- `datapath/`（Go module `flowlens-datapath`）—— gVisor 透明代理数据面已全量实现：
  TUN 设备 + netstack Forwarder 终止任意端口 TCP + 首数据分流（TLS → tunnel 模式
  完整客户端⟷Go⟷Rust⟷MITM 路径；明文 → 拨真实 origin 双泵镜像）+ FLDP IPC +
  路由接管与 fwmark 防环（`route.go` FlowLensMark + `ip rule` bypass）。三平台交叉
  编译 + linux vet/test 全绿；gvisor vendor 已改造为 Go 工具链可编译形态
  （`fc50fb6`，codegen 幂等流水线见 `.tmp/gvisor_codegen_replay.py`）。
- `crates/flowlens-core/src/tun.rs`—— FLDP 编解码（全平台 12 单测）+ unix 会话层：
  UDS 握手、帧循环、明文合成包 ingest、TLS 隧道至 MITM（MitmPeerOverride 回填）、
  双 FIN 关流；`start_tun` spawn/监督 datapath 子进程。
- `flowlens-ipc`—— unix domain socket 控制面（serve/connect 双侧，`socket_path`
  统一解析，回环集成测试）；`EngineKind::Tun` 非 Windows 启动真实后端。
- MITM 上游 Linux SO_MARK 防环（`upstream.rs` FlowLensMark，与 datapath ip rule 契约对齐）。
- 端到端：`scripts/m-e2e-tun.sh`（明文经 TUN + HTTPS 无 --cacert 解密 + 防环事件
  上限断言），挂 CI linux 车道（`sudo -E`，逐项探测 + ::notice 跳过原因）。
- `crates/flowlens-tun/`（smoltcp 实验遗留）与 `EngineKind` 旧占位已清理。

### 4.6 许可证合规
- `deny.toml`：license 白名单加入 `WTFPL`（`tun` crate 的许可，用户已确认接受）。
- WinDivert 通过**动态加载 DLL**（不静态链接）满足 LGPL，不进 cargo graph。

---

## 5. 验证状态

| 项 | 状态 |
|---|---|
| `cargo build --workspace` | ✅ 通过 |
| `cargo test --workspace` | ✅ 全绿（0 failed） |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ 无警告 |
| `cargo fmt --all -- --check` | ✅ 通过 |
| `cargo deny check` licenses | ✅ 通过 |
| 服务启动（`--engine windivert` / `--engine mock`） | ✅ 正常（CLI 解析 + CA 安装 + auto_start + 稳定运行） |
| **真机 WinDivert 抓包 + HTTPS 解密** | ✅ 已测（2026-12-29：明文/HTTPS 解密、进程归属 application/user、ClassIn 回放 20/20 全 200） |
| **严格客户端 TLS 兼容（P3）** | ✅ 已测（2026-12-30：OpenSSL / Schannel(curl) / Go x509 / Java JSSE 四类对 FlowLens MITM 链验证 **4/4 PASS**，issuer=FlowLens Local CA，example.org 5 行解密事件含进程归因） |
| gVisor Linux/mac 数据面 | ✅ 已交付（spec complete-optional-scope，2026-12-31：`datapath/` 全量 + CI linux e2e `TUN e2e: ALL PASS`——明文经 TUN、HTTPS 无 `--cacert` 解密、事件计数有界） |
| UI 门禁（`ui/`，`align-hdp-parity`） | ✅ `npm run check` 0 error（3 条既有 warning）、`npm run test` 183 通过（19 文件）、`npm run build` 成功、`npm run lint` 0 error（2027-01-02） |

**已知既有问题**（非本次引入）：
- ~~`cargo deny check advisories` FAILED：`zip v2.6.1`~~ → 已修复（`4e8a4b3` 升级 zip 9.10.1，
  advisories 检查通过）。
- ~~`redirect.rs` 可能有历史 bug（`3b09861`「WinDivert redirect broke ClassIn」）~~ →
  已真机回放确认**不复现**（2026-12-29：ClassIn 启动后 20 条事件全部解密、状态全 200）。
- 进程归因：IPv6 客户端已支持（P1：owner 表扩 AF_INET6 + 透明劫持翻开 V6 闸，
  curl -6 真机验证 application/user 非空）。

---

## 6. 剩余工作（下一步清单）

1. ~~真机验证~~ ✅（`cbc1d55` 自环修复 + 2026-12-29 真机 e2e：明文/HTTPS/进程归属/ClassIn 回放全 PASS）。
2. ~~恢复 WinDivert payload 打包~~ ✅（`38fd3d4`：NSIS/WiX/构建脚本/e2e 断言，x64 双通道 e2e PASS）。
3. ~~M9-2：gVisor Linux/mac 数据面~~ ✅（spec complete-optional-scope，2026-12-31：
   `datapath/` TUN + Forwarder 透明代理 + FLDP IPC + 路由接管，`tun.rs` 客户端接线，
   CI ubuntu 车道 e2e **ALL PASS**；macOS 车道 go build/test 绿——运行态 smoke 仍 ⛔ 需真机）。
4. ~~清理垃圾文件 `start`~~ ✅（P0 已删）。
5. ~~处理 zip advisory~~ ✅（`4e8a4b3`：zip 2.6.1 → 9.10.1，6 条 Dependabot 告警全关）。
6. ~~M9-3 IPv6 客户端归因~~ ✅（P1：`TcpConnection` 端点统一 `SocketAddr` +
   `query_owner_pid6_table`（MIB_TCP6ROW_OWNER_PID）+ redirect 翻开 V6 劫持闸 +
   upstream V6 拨号绑定 18100-18199 排除段；curl -6 真机 e2e PASS）。
   **M9-3 剩余**：Linux/mac 三平台 smoke（⛔ 需环境）。
7. ~~安装器 x86/arm64 通道验证~~ ✅（P2，2026-12-30：i686 双通道真机 e2e PASS
   ——MSI/NSIS 各「安装→七文件+服务注册+卸载→无残留」，WoW64 下验证；arm64
   MSI 行政解压断言 PASS（四文件 PE `0xAA64`，无 WinDivert 载荷——上游不发
   ARM64 驱动）。dist 三架构六件套齐：x64/x86/arm64 各 `.msi` + `-setup.exe`。
   构建环境修复见 §7）。
8. ~~严格客户端 TLS 兼容（CA 链对齐 HDP）~~ ✅（P3，2026-12-30：四类严格客户端
   矩阵 **4/4 PASS**——`[leaf, ca]` 链形态（cache.rs 发根）实测兼容
   OpenSSL/Schannel/Go/Java，**无需改码**；FlowLens CA 与 HDP 同构（单层自签
   RSA2048；HDP `pathlen:0` vs FlowLens 无 pathLen，宽松无兼容影响）。实测对比：
   本机 HDP 对 example.org **V4 直通不解密、V6 超时黑洞**，FlowLens V4/V6 均
   劫持解密。**e2e 测试要点**：引擎由 `capture_start` 启动（`auto_start` 只装
   CA），console 测试必须跑 `flowlens-cli capture`；手动运行 release exe 需
   `WinDivert.dll/WinDivert64.sys` 在 exe 同目录；停 HDP 要连内核驱动
   `HttpDebuggerSdk1730` 一起停，恢复按「驱动→服务」顺序）。

---

## 7. 编译环境注意事项（本机，重要！）

**Git link.exe 干扰**：本机 PATH 里 `C:\Program Files\Git\usr\bin\link.exe`（GNU link）
掩盖了 MSVC linker，且普通终端未初始化 vcvars。

**已根治**：写入了全局 cargo config `C:\Users\21306\.cargo\config.toml`，显式指定：
- `[target.x86_64-pc-windows-msvc] linker` = MSVC `link.exe`
- `[env] CC` / `CXX` = MSVC `cl.exe`（`CXX` 是给 `vswhom-sys` 这类 C++ build 用的）
- `[env] AR` = MSVC `lib.exe`
- `[env] LIB` / `INCLUDE` = MSVC 14.53 + Windows SDK 10.0.28000.0 路径

路径基准：
- MSVC：`C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC\14.53\bin\Hostx64\x64\`
- SDK：`C:\Program Files (x86)\Windows Kits\10\Lib\10.0.28000.0\` 和 `...\Include\10.0.28000.0\`

> 若将来升级 VS/SDK，需同步更新该 config 里的版本号。在 VS 开发者命令提示符里跑
> cargo 则不需要这些。

**交叉编译（i686 / aarch64，P2 补充）**——VS18 更新后 per-target 工具必须显式配置：

- **per-target `CC_*`/`AR_*`**（`[env]` 段）：不设则交叉 C 依赖用 x64 cl 编译、
  x64 lib.exe 打包，产出机种混杂对象（ring LNK1112 / aws-lc-sys LNK1181）。
  i686 → `Hostx64\x86\cl.exe` + `x86\lib.exe`；aarch64 → `clang-cl.exe` + `arm64\lib.exe`。
- **aarch64 的 `.S` 汇编必须用 clang-cl**：aws-lc-sys win-aarch64 用 CC 编
  `chacha-armv8.S` 等 GNU 汇编，MSVC cl 不认识（D9024「假定为对象文件」→
  忽略 → lib 阶段 LNK1181 缺 `.o`）。`CC_PREFER_CLANG_CL_OVER_MSVC=1` 实测
  **不覆盖** `.S` 路径，须直接 `CC_aarch64_pc_windows_msvc = clang-cl.exe`。
  clang 来自 LLVM 23.1.3（`C:\Program Files\LLVM\bin`）。
- **nasm 必须在 PATH**（`C:\Program Files\NASM`）：aws-lc-sys 的 x86 汇编用。
- **交叉链接用 per-target rustflags `/LIBPATH`**（link.exe 的 /LIBPATH 优先于
  `LIB` 环境变量；`LIB` env 保持 x64 供 host build script）。路径须用 **8.3
  短路径**——带空格+引号会在 link.exe 响应文件里被空格切断（LNK1181
  `"Files\Microsoft.obj"`）。
- 构建命令前置：`$env:PATH = "C:\Program Files\LLVM\bin;C:\Program Files\NASM;$env:PATH"`，
  并 `Remove-Item Env:LIB`（避免全局 x64 LIB 干扰交叉目标）。

---

## 8. 关键文件速查

| 主题 | 文件 |
|---|---|
| 架构决策 | `docs/adr/0013-tun-smoltcp-permissive-capture.md` |
| 迁移方案 | `docs/M9_TUN_GVISOR_MIGRATION.md` |
| 引擎枚举 | `crates/flowlens-types/src/status.rs` |
| WinDivert 抓包 | `crates/flowlens-capture/src/windivert.rs` |
| WinDivert 重定向/MITM 注入 | `crates/flowlens-capture/src/redirect.rs` |
| 后端选择 | `crates/flowlens-capture/src/backend.rs` |
| MITM 启动入口 | `crates/flowlens-core/src/lib.rs`（`start_windivert_transparent`/`start_mitm`） |
| 服务 RPC 启动 | `bins/flowlens-svc/src/state.rs`（`start_windivert_capture`） |
| gVisor 客户端（FLDP/会话/隧道） | `crates/flowlens-core/src/tun.rs` |
| gVisor 数据面（TUN/Forwarder/路由） | `datapath/`（Go module，linux+darwin） |
| TUN 端到端测试 | `scripts/m-e2e-tun.sh`（CI ubuntu 车道） |
| 许可证白名单 | `deny.toml` |

---

## 9. 如何继续开发

- **Windows 抓包闭环**：接 §6 第 1、2 步（真机验证 + 恢复 payload 打包）。
- **跨平台**：M9-2 已交付（§6 第 3 步 ✅，CI linux e2e ALL PASS）；剩余为
  macOS 运行态 smoke 与 M9-3 三平台进程归因细化——**按2026-12-31 决定推迟**
  （优先保证 Windows 完全可用；两者均 ⛔ 需对应真机环境，不阻塞 Windows 主线）。
- **代码卫生**：所有改动都在 git 工作区未提交，用 `git diff` 审查，`git status` 看清单。
- **本轮 UI/规则/安全变更**：见 §10（`align-hdp-parity` 摘要）。

---

## 10. `align-hdp-parity` 变更摘要（2027-01-02）

- **状态栏与操作反馈**：恢复底部 `ui/src/lib/StatusBar.svelte`（捕获模式、操作反馈 5 秒回退、`MCP: 开/关`、`N 个请求 / KB / 秒` 汇总），`App.svelte` 装配；统一 `feedback.notify(kind, text)` 替换裸 `status`；工具栏补「规则：<配置>」下拉。
- **HDP 快捷键与书签**：F4 摘要 / F5 时间线 / F6 结构 / Shift+2 转换 / Shift+5·4·7·3 统计 / F2 下一书签 / Ctrl+F2 切换当前行书签 / Ctrl+Y 重置界面 / Ctrl+Z 撤销删除 / Ctrl+L 清空 / Ctrl+E 导出 Excel / Del 删除选中 / Ctrl+1·2 聚焦详情；输入框/文本域聚焦忽略；书签随会话与设置持久化；SideRail 徽标与菜单提示同步。
- **规则引擎扩展**：`crates/flowlens-core/src/rules.rs` 的 `Condition` 增 `deny_unknown_fields`、URL 匹配语义 `path_op`、高亮字段（`field/op/value/use_regex` + 双色/加粗/整行）、`RuleAction::OnlyCapture`、`Rule::validate()`；规则落盘持久化 + 多配置（默认 `Main`，`rules_profiles_list/select/create/rename/delete` RPC）；自动响应支持本地文件与自定义头、修改头部支持多条请求/响应头、重定向统一 `tcp_redirect` 并校验 `host:port`。
- **安全加固**：`bins/flowlens-ui/tauri.conf.json` 严格 CSP；`bins/flowlens-ui/src/main.rs` 文件命令扩展名白名单 + 大小上限 + 路径规范化、`svc_call` 方法白名单、`open_external` 白名单；`mcp_enabled` 后端默认 `false` 且对话框/菜单/状态栏同步；ESLint `svelte/no-at-html-tags: error`（仅 `SideRail.svelte` 静态 SVG 例外），`security.test.ts` 扫描禁止 `{@html}`/`innerHTML` 等 sink。
- **组件架构拆分**：`App.svelte` 收敛为 157 行装配；拆分为 `lib/stores/{capture,selection,ui,rules,dialogs,feedback}.svelte.ts`、`lib/actions/*`、`lib/shell/*`、`lib/panes/*`（registry）、`lib/detail/*`、`lib/dialogs/*`；消息/事件合并为单一 `MessagesPane.svelte`；`DetailPanel`/`AuxPanes`/`RuleDialogs` 变体组件化；`fmtSize`/`kb`/`hostOf`/`sizeOf`/`durationOf` 收口到 `columns.ts`/`hdp.ts`。
- **测试门禁**：`ui/` 命令 `npm run check && npm run test && npm run build`（另跑 `npm run lint`）；新增 devDeps `@testing-library/svelte@^5.4.2`、`jsdom@^31.3.0`，`ui/vitest.config.ts` 接入 `svelteTesting()`；新增 `StatusBar.test.ts`（3）、`stores/ui.test.ts`（6）、`stores/capture.test.ts`（4）、`actions/rules.test.ts`（3）、`actions/keyboard.test.ts`（5），并补 `shortcuts.test.ts`（+1）与 `ruleForm.test.ts`（+1）；测试总数 160 → 183（19 文件）。
- **已知限制**：UI 组件测试在 jsdom 中挂载（文件级 `// @vitest-environment jsdom`），与真实 Tauri webview 不同，IPC/RPC 路径以 mock `svcCall` 验证；实机 release 验收与既有 probe（fps/replay）仍属 `tasks.md` Task 11.3 人工/外部步骤；`svelte-check` 保留 3 条既有 a11y/弃用 warning（非 error）。

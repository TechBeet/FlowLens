# M6 完成报告 — 规则/重放/Mock + MCP（2026-12-19）

> 对应 `docs/DEVELOPMENT_PLAN.md` §13 里程碑 M6 与 §9.3（MCP）、§10（存储、规则与重放）。
> 本报告是该里程碑 DoD 的*可复核证据*。全部门禁与四条冒烟（m1–m4）以非提权身份跑通；
> MCP conformance 由 `scripts/m6-conformance.ps1` 一键复跑（起真服务 → 官方套件 → 桥 E2E）。

## 1. DoD 对照（计划 §13 M6）

| DoD | 结果 | 证据 |
|---|---|---|
| 规则热生效测试 | ✅ | svc `rules_hot_reload_filters_capture_without_restart`：add → 第二段捕获被滤除（`filtered_count=1`、该规则 `hits=1`）→ update 禁用 → 同一脚本再捕获**记录** → remove；全程不重启引擎。core 侧 `rules.rs` 8 测覆盖条件匹配/首匹配/热增改删/pause latch/100 条 <1ms |
| 重放入 store | ✅ | svc `replay_start_stores_a_new_transaction_and_history`：回环 one-shot server → 捕获 → `REPLAY_START` → 轮询 `transaction_count==2` → 新行 `replayed_from=源id`、`response_body=="pong"`、源行 `replay_history[0].status==200` 且 `error==None`；core `replay.rs` 9 测覆盖明文/TLS、RPC 编辑覆盖规则、AutoResponder 本地应答 + `mocked` 标记、连接失败记录、id 往返 |
| MCP conformance **110/110** | ✅ 实测 **119/119** | `scripts/m6-conformance.ps1`：`requirements 2026-07-28` → **scored 119/119 passed、0 failed、npx exit 0**；not-scored（extension/pending）33 passed / 31 failed 明细照录。计划写的是 110/110——那是计划期套件的 checks 数，冻结 requirement set 后套件已增长到 119 项 scored checks（本报告一律报实测分母） |
| 脱敏规则全量测试 | ✅ | `redact.rs` 5 测：精确名（Cookie/Authorization/Set-Cookie 任意大小写）+ `token` 子串（x-csrf-token/refresh_token…）+ 8 个负例（`cookie-policy`/`authorization-state` 不误伤）+ 列表顺序与原值零泄漏 + `redact_pair` + 空表；新增 `search_haystacks_are_redacted_before_matching` 守住**搜索预览**这条最容易漏的出口 |

### 1.1 交付矩阵（M6 核心交付）

| 交付 | 实现 | 测试 |
|---|---|---|
| **六类规则引擎**（§10） | `flowlens-core/src/rules.rs`：`HttpFilter`/`AutoResponder`/`HostRedirector`/`HttpModifier`/`TcpRedirector`/`Highlighting`，声明式（serde `type` snake_case 标签）、条件全 AND + 大小写不敏感、**per-lane 有序首匹配**（六类是可组合的独立通道）、`add/update/remove/list/hits/filtered_count` 全走 `RwLock` **热生效** | core `rules.rs` 8 测：条件矩阵、首匹配、滤除计数、热增改删、pause latch、`replay_only_rules_never_consume_capture_events`、**100 条 <1ms**、序列化 tag |
| **效果落点**（capture 侧） | Filter/Highlight 在 pipeline `ingest` 末尾、`record_details` **之前**——被滤事务不进 store 也不上总线；Highlight 写 `EventMeta.highlight`（CSS 色）；`pause_on_match` 置 `AtomicBool` latch，控制器在**该批发送之后**置 paused（触发批先送达，不丢行） | core `break_gate_holds_while_paused_and_releases_on_resume`、`pause_state_survives_stop_until_explicit_resume`；svc `break_rule_pauses_the_stream_until_resume`（跨 stop 持续、显式 resume 清除、held 行 flush 后到达） |
| **重放**（单/批量/延迟 + 编辑） | `flowlens-core/src/replay.rs`：`build_headers` 剥 hop-by-hop → 规则 Modify → **RPC `edits` 覆盖规则** → 重算 Content-Length/Connection + `X-FlowLens-Replay: 1`；`connect()` **逐 IP 尝试**（`localhost` 解析 v4+v6 时不再因先试 `::1` 误报 refused）；port 443 走 `flowlens_tls::connect_tls`（native roots + SNI + 超时）；新事务 id = `{connection_id}-{timestamp}`，`replayed_from` 指向源 | core `replay.rs` 9 测（含回环真实 TCP）；svc `REPLAY_START` RPC 校验 + `tokio::spawn` 循环（`delay_ms` 间隔、`timeout_ms`、未知 id 跳过不致命） |
| **Mock（AutoResponder）** | 重放时命中规则 → 本地应答、**不联网**，新行 `mocked=true`；未命中路径照常走网络（失败 → `ReplayRecord{error}`，无新事务） | `autoresponder_answers_locally_and_marks_the_row_mocked`、`non_matching_path_goes_to_the_network_and_fails_cleanly` |
| **BREAK 暂停/恢复**（§10） | 控制器 `paused: AtomicBool` + `held: Vec<TrafficEvent>`；`deliver_event()` 单元化（无订阅者不持有、paused 持有、否则发送并计 dropped）；**stop flush held 但保留 flag**（BREAK 跨 stop 持续到显式 resume），`capture_start` 重置 flag + flush | `break_rule_pauses_the_stream_until_resume`（svc E2E：pause → 捕获 → drain → `is_paused()==true` 跨 stop → resume → held 行到达） |
| **MCP 8 工具**（§9.3） | `flowlens-mcp/src/tools.rs`：`get_capture_status/list_transactions/get_transaction/export_as_curl/search_transactions/list_endpoints/get_session_stats/diagnose_capture`，字段词表对齐原版（RE `http-debugger-pro-mcp.md` §2/§8），数据不足的字段回 `null` 并附诚实 finding 而非编造 | `flowlens-mcp` 单测：版本/scheme、path 模板折叠、6 槽 timings、content-type 文本判定、findings 集合（healthy 与 session_empty 互斥） |
| **默认脱敏**（§9.3） | `redact.rs`：`Cookie`/`Authorization`/`Set-Cookie` 精确 + 名称含 `token` → `[REDACTED]`，接到 `get_transaction`/`export_as_curl`/**`search_transactions` 预览** | 6 测（见 DoD 表） |
| **conformance 参考工具** | `fixtures.rs` 7 个（text/image/audio/embedded/mixed/error/progress）+ `mrtr.rs` 9 个结构工具 + `catalog.rs` prompts/resources/templates/completion；全部由 `FLOWLENS_MCP_CONFORMANCE` 门控，**生产 `tools/list` 恒为 8 个** | `fixtures_are_gated_and_answer_the_contract`、`round_one_shapes_match_the_suite_fixtures`、`tampered_state_is_rejected_with_invalid_params`、`multi_round_walks_both_steps`、`capability_gate_only_asks_for_declared_capabilities`、`everything_is_hidden_without_the_flag` 等 |
| **SEP-2322 / SEP-2575** | `mrtr.rs`：8 个 input-required 工具（round1 `InputRequiredResult` + HMAC `requestState`、round2 `inputResponses` 完成/重问/拒篡改）+ `test_missing_capability`（`required_capabilities_for_tool_call` 让 SDK 先拒 `-32021`，HTTP 400）；`catalog.rs` 按套件要求提供 `test_simple_prompt`/`test://static-text`/`test://static-binary`/`test://template/{id}/data` 等固定夹具 | 见上；`prompt_input_required` 让 `prompts/get` 也能返回 `InputRequiredResult` |
| **MCP 双传输** | `http.rs`：`FLOWLENS_MCP_HTTP` opt-in 的 streamable-HTTP（默认关闭）；`pipe.rs`：主管道 `\\.\pipe\flowlens` 上的 initialize/tools_list/tools_call envelope（通知按 IPC 语义不回包）；两者共用同一 `Mcp` 核 | svc `mcp_envelope_over_the_control_pipe`（initialize 协商 + 8 工具 + 未知工具报错）；`scripts/m6-conformance.ps1` 走 HTTP |
| **桥**（§9.3） | `bins/flowlens-mcp-bridge`：纯 stdio↔pipe 字节中继，16 KB 双向、busy 等 2s 重试一次、失败按 RE §4 分类打 stderr 诊断 + 按 RE §4.3 回 JSON-RPC 错误信封、EOF/断管退 0 | 桥内 3 测（首行校验三态、Win32 分类、clean break）+ 脚本 E2E（initialize→tools/list→tools/call → exit 0） |
| **UI**（§11） | `EventMeta.highlight` 行着色（inline 背景 + 选中环仍可见）、http 行 `replay`/`mock` 徽章、详情面板 **replay now** 按钮（`replay_start` RPC + 结果回执）、`replayed_from` 来源标注 | svelte-check 0 错 0 警、eslint 0、prettier 0、vitest 14 |

## 2. 交付物清单（提交切分）

```text
<本提交> feat: m6 rules/replay/mock/break, mcp tools + bridge, conformance report
  crates/flowlens-types/src/{events,detail,lib}.rs      # highlight / replayed_from /
                                                          # mocked / port / M6 方法常量
  crates/flowlens-core/src/rules.rs                     # 六类规则引擎（新增）
  crates/flowlens-core/src/replay.rs                    # 重放/Mock/编辑（新增）
  crates/flowlens-core/src/{session,lib}.rs             # store 写穿、BREAK 门、publish、
                                                          # all_transactions/stream_counters
  crates/flowlens-tls/src/{relay,lib}.rs                # connect_tls（重放 TLS）
  bins/flowlens-svc/src/{state,serve}.rs               # 7 个 M6 RPC + MCP envelope +
                                                          # opt-in HTTP 端点 + 3 E2E 测试
  crates/flowlens-mcp/                                  # 整 crate 新增：tools/fixtures/
                                                          # mrtr/catalog/handler/pipe/http/
                                                          # redact
  bins/flowlens-mcp-bridge/                             # 整 bin 新增：stdio<->pipe 中继
  ui/src/lib/{eventStore.svelte.ts,TrafficTable.svelte,
      DetailPanel.svelte}                               # highlight/徽章/重放按钮
  scripts/m6-conformance.ps1                            # conformance + 桥 E2E 门禁
  deny.toml                                             # 许可白名单 +CDLA-Permissive-2.0
  docs/DEVELOPMENT_PLAN.md                              # §8.1 白名单、§13 M6 标记
  docs/M6_REPORT.md                                     # 本报告
```

## 3. 质量门实测（全部 exit 0）

| # | 命令 | 结果 |
|---|---|---|
| 1 | `cargo fmt --all --check` | ok |
| 2 | `cargo clippy --workspace --all-targets -- -D warnings` | 0 error / 0 warning |
| 3 | `cargo test --workspace` | **347 passed, 0 failed, 2 ignored**（M5 后 +51；M6 新增集中在 core 62 / mcp 26 / svc 26） |
| 4 | `cargo deny check` | `advisories ok, bans ok, licenses ok, sources ok`（`webpki-roots` 的 CDLA-Permissive-2.0 经确认入白名单，见 §4.6） |
| 5 | i686 `cargo check --workspace --all-targets` | ok |
| 6 | aarch64 `cargo check --workspace --all-targets` | ok（**需 VS 自带 clang 入 PATH**：`ring` 的 aarch64 汇编；与既有 NASM 要求同为工具链前置，见 §5.7） |
| 7 | 前端 `svelte-check` / `eslint` / `prettier` / `vitest` / `vite build` | 0 错 0 警、**14 tests**、vite 产物已重建入 `ui/dist` |
| 8 | `scripts/m1-smoke.ps1` | PASS |
| 9 | `scripts/m2-smoke.ps1` | PASS（CLI 10 行 + UI 行/详情 + **fps P5=156.25 P50=161.29**，门 ≥50） |
| 10 | `scripts/m3-smoke.ps1` | PASS（真机 curl HTTPS → 明文 `decrypted=True`） |
| 11 | `scripts/m4-smoke.ps1` | PASS（重启回归：session 1 完好、续号 id=2、`sessions.db` 4096B） |
| 12 | `scripts/m6-conformance.ps1` | **PASS**（见 §3.1） |

### 3.1 MCP conformance 实录

```text
== conformance: requirements 2026-07-28
    scored  : 119/119 passed
    other   : 33 passed / 31 failed in not-scored scenarios (extensions, pending)
== conformance: requirements 2025-11-25 (informational)
    scored  : 29/59 passed (exit 1; single-wire SDK, see M6_REPORT)
== bridge round-trip over stdio <-> named pipe
    initialize/tools/list/tools/call answered through the relay (exit 0)
M6 CONFORMANCE: PASS
```

- **scored 119/119** = 冻结 requirement set（`@modelcontextprotocol/conformance` 的
  `requirements/2026-07-28.yaml`，anchor `0.2.0-alpha.10`）中 `server` 腿的全部 checks；
  31 项失败全部落在 `not_scored` 段（`tasks-*` 扩展、`json-schema-2020-12` /
  `http-*-validation` pending），按该文件自己的规则不计分。
- 工具类场景全绿：`tools-list4/4`、`tools-call-*` 七项各 `2/2`（含 image/audio/
  embedded/mixed/error/**progress 三条通知**）、`caching8/8`（SEP-2549 五个端点的
  `ttlMs`+`cacheScope`）、`input-required-result-*` 十四项、`server-stateless 28/28`
  （含 `_meta` 校验、`server/discover`、`-32021` 拒绝、404 路由）。
- 原始输出留存：`%TEMP%\flowlens-m6\conformance-2026-07-28.txt`（及2025-11-25 一份）。

### 3.2 四冒烟实录

```text
M1 SMOKE: PASS   (install 无管理员拒绝回滚 / 引擎缺失显式报错)
M2 SMOKE: PASS   CLI 10 rows, http host=smoke.test method=GET status=200 detail=ok
                 UI storeRows=10 connection=1 http=1 closed=1 detail=1 rendered=10
                 fps 10000 rows P5=156.25 fps P50=161.29 fps
M3 SMOKE: PASS   curl https://example.com/ -> http 200,577 byte body
                 proxy: sni=example.com decision=intercept decrypted=True
M4 SMOKE: PASS   session 1 重启后完好、新 id 续号、sessions.db 4096 bytes
```

## 4. 关键设计决策

1. **六类规则是六个独立通道，不是一条链**：原版每类各有一张有序列表，通道内首匹配、
   通道间可组合。合成一条链会让"Filter 命中后 Highlight 还要不要涂"这类问题无解；
   `first_of_kind(kind, …)` 之后每个通道各自 `count_hit`，语义可测（`first_match_wins_within_a_lane`）。
2. **Filter/Highlight 在 `record_details` 之前**：被滤掉的事务既不入 store 也不上总线，
   否则 UI 会看到"表格里没有、详情里却有"的鬼行。`hits` 只统计**动作执行数**——capture
   侧只计 filter/highlight，mock/modify/redirect 由重放显式 `count_hit`
   （`replay_only_rules_never_consume_capture_events` 把这条语义钉死）。
3. **BREAK 是 latch 不是开关**：`pause_on_match` 在一批事件**发送之后**才置位，保证触发批
   不丢；stop 时 flush held 却**保留 flag**，于是"BREAK 中重启捕获"仍保持暂停，直到显式
   resume——`pause_state_survives_stop_until_explicit_resume` 守这条。
4. **重放失败也要留痕**：连接失败/超时写 `ReplayRecord{error}` 进源事务的
   `replay_history` 而不是静默丢弃；只有请求都没发出去才不产生新事务。
   `resolve_host` 返回**全部**地址逐个尝试，是因为 `localhost` 会同时解析出 v4/v6，
   只试第一个会把"v6 没人监听"误报成连接失败。
5. **MCP 宿主在 Svc，桥是纯字节中继**（§9.3）：pipe 路径直接在控制面 handler 上路由四个
   MCP 方法，与 HTTP 端点共用同一个 `Mcp` 核，因此两种传输的 `tools/list`、脱敏、
   夹具门控天然一致；桥里没有一行协议逻辑（RE `mcp-bridge.md` 已证明该拓扑可行）。
6. **许可白名单新增 `CDLA-Permissive-2.0`**：MCP HTTP 传输（rust-mcp-sdk/axum →
   reqwest → rustls）带入 `webpki-roots`（Mozilla/Chrome 根证书**数据**集）。它是宽松
   数据许可、无 copyleft/字段限制；`deny.toml` 与计划 §8.1 已同步（经确认）。
7. **conformance 夹具全部 env 门控**：`FLOWLENS_MCP_CONFORMANCE` 同时控制"是否列出"与
   "是否可调用"，生产 `tools/list` 恒为 8 个产品工具；门控测试与产品测试共用一个进程级
   互斥锁（`flag_guard`），否则并发测试会互相看见对方的环境变量。

## 5. 已知边界（M7+ 遗留）

1. **2025-11-25 requirement set 只跑出 29/59**：`rust-mcp-schema` 的 wire 版本是**编译期
   feature**（default = `2026_07_28`），而该版本的修订取消了 `initialize` 握手、改为每请求
   `_meta`。老修订的场景先发 `initialize`，SDK 按"已移除端点"回 `-32601`，因此整腿不通过。
   计划的目标修订是 2026-07-28（该腿全绿）；脚本把这条腿标为 informational，不参与门禁。
2. **计划写的 110/110 是计划期的 checks 数**：冻结 requirement set 的分母随套件演进变成
   119，本报告一律给出实测 `passed/denominator`，脚本也按"0 failed"而非固定分母断言。
3. **MITM 路径未接规则/重放**：`MitMProxy` 仍是 standalone example，Svc 的解密链路没有
   挂 bridge，因此 AutoResponder/HttpModifier/HostRedirector 在 capture 阶段不动作，只在
   replay 生效（`replay_only_rules_never_consume_capture_events` 固化该边界）。TcpRedirector
   同理只作用于重放目标。
4. **UI 批量重放多选未做**（§11）：RPC 已支持批量（`ids[]` + `delay_ms`），UI 目前是详情
   面板单条 "replay now"；多选交互留待后续里程碑。
5. **规则条件目前是单值匹配**（host/path/method/status/body 子串、大小写不敏感），没有
   正则与组合嵌套——对齐原版声明式常用子集；正则需要 no-panic 保证（§8.2），单独评估。
6. **MCP HTTP 端点默认关闭**（`FLOWLENS_MCP_HTTP`），conformance 夹具默认关闭
   （`FLOWLENS_MCP_CONFORMANCE`）；两者都是进程级 env，改配置需重启服务（与"规则热生效"
   不同层——规则是数据，端点是进程配置）。
7. **交叉架构门禁的工具链前置**：i686/aarch64 check 除便携 NASM（aws-lc-sys）外，现在
   还需要 **VS 自带 clang**（`VC\Tools\Llvm\x64\bin`，`ring` 的 aarch64 汇编）。两者都要
   显式入 PATH；CI 镜像若未装 Clang 组件需补装。
8. **`ui/dist` 不会随 `cargo build` 重建**：Tauri 只在 bundle 阶段跑 `beforeBuildCommand`。
   改前端后必须先 `npm run build`（`ui/` 下）再 `cargo build -p flowlens-ui`，否则冒烟跑的
   是旧产物（本次 M6 已重建，m2 基线回到 156.25 即为佐证）。
9. **M4 遗留边界继续有效**（数据目录 opt-in、恢复时机、blob torn tail、HAR 推导值、单写者、
   1MB 内联上限），见 [M4_REPORT.md](M4_REPORT.md) §4；M5 边界见
   [M5_REPORT.md](M5_REPORT.md) §5。

## 6. 下一里程碑

**M7 — 三架构**（计划 §13，6 周，与 M4–M6 并行）：x86 服务/CLI/UI 全量构建与 VM 验证、
ARM64 构建与 VM 验证、WOW64 归属覆盖。M6 的双架构 check 已是其编译侧前置（i686/aarch64
`cargo check --workspace --all-targets` 全绿），后续补 VM E2E 脚本与归属准确率报告。

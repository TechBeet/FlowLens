# M2 完成报告 — 流与 HTTP/1.1（2026-12-18）

> 对应 `docs/DEVELOPMENT_PLAN.md` §13 里程碑 M2，执行计划 `docs/M2_PLAN.md`。
> 本报告是该里程碑 DoD 与质量门的*可复核证据*。
> 开发机为非管理员账户：先以「非管理员」身份完成全部可自动化证据（mock 回放 +
> 真管道 + 前端探针），随后通过本机 `sudo`（UAC 提权）完成 §4 的真机提权实测——
> **M2 的"HTTP 事务成行"在 mock 与真驱动两条通道上均为实测**。

## 1. DoD 对照

### 1.1 硬出口（计划 §13 M2）

| DoD | 结果 | 证据 |
|---|---|---|
| 重传/乱序/wraparound 属性测试 | ✅ | W1 `flowlens-reassembly` proptest 属性矩阵（重传幂等、乱序/置换同流、RFC1987 wraparound、显式 Gap）；W3 `flowlens-parse` 另加 **8 套 × 256 case** 矩阵（请求行/重复头/CL/chunked/状态类/升级标记/任意字节不 panic/任意切分） |
| 10k 行表格 ≥50fps 探针 | ✅ **P5 = 156.25 fps** | `scripts/w0-probe.ps1` 与 `scripts/m2-smoke.ps1` 内置基线，实录见 §3.3；50k 行基线 P5 = 158.73 fps |
| 重组单测覆盖 ≥90% | ✅ **行覆盖 93.91%**（reassembly + parse 合并） | `cargo llvm-cov -p flowlens-reassembly -p flowlens-parse --summary-only`，分文件明细见 §3.4；`flowlens-parse` 单包 93.70% |

### 1.2 执行计划逐周出口（M2_PLAN §4）

| 周 | 出口 | 结果 |
|---|---|---|
| W0 | **G0**：事件从 Svc 流到表格、10k 行 P5 ≥50fps、压测 0 丢事件 | ✅ P5=156.25；stress 10000/10000、dropped=0（22371 ev/s） |
| W1 | 重组属性矩阵全绿 | ✅ `04b0554` |
| W2 | `session_id` 真实化、会话归并关闭遗留边界 | ✅ `55ef402` |
| W3 | HTTP/1.1 解析、fixture 驱动、覆盖 ≥90% | ✅ `faadd47`（17 个真实回环 fixture + 畸形种子；93.70%） |
| W4 | RingStore + UI 表格 MVP + 质量门 #7 | ✅ `4577b20`（14 项契约测试）、`15c28b7`（三栏 + 过滤 + 详情） |
| W5 | m2-smoke、真机实测、报告 | ✅ 本报告（`scripts/m2-smoke.ps1`、`scripts/m2-real.ps1`） |

### 1.3 质量门（M2_PLAN §5，7 项全绿）

| # | 门 | 标准 | 结果 |
|---|---|---|---|
| 1 | `cargo test -p flowlens-reassembly -p flowlens-parse` | 全绿 | ✅ |
| 2 | proptest 矩阵 | 每套 ≥200 case | ✅ 8 套 × 256（parse）+ reassembly 属性矩阵 |
| 3 | `cargo-llvm-cov`（reassembly/parse） | 行覆盖 ≥90% | ✅ **93.91%** |
| 4 | `cargo check` i686/aarch64（含 `flowlens-ui`） | 通过 | ✅ 双目标 `--all-targets` 0 error |
| 5 | 前端 `svelte-check` + `lint` + `format:check` + `vitest` | 0 错误 | ✅ 0 错 0 警；12 tests |
| 6 | `scripts/m2-smoke.ps1` | PASS（含探针基线） | ✅ 实录见 §3.2 |
| 7 | `scripts/fps-probe`（`w0-probe.ps1` 内置） | 10k 行 P5 ≥50fps | ✅ **156.25 fps** |

## 2. 交付物清单（提交切分 §8，7 项全齐）

```text
fa2d559 docs(m2): execution plan and adr 0012 - ui stack confirmed          # 计划1
75cc277 feat(ui): w0 probe scaffold - tauri shell, svelte app, ...           # 计划2（G0）
04b0554 feat(reassembly): w1 tcp stream reassembly - four-tuple merge ...    # 计划3
55ef402 feat(core): session correlation, traffic events and list_sessions    # 计划4
faadd47 feat(parse): w3 http/1.1 parser wired into the traffic pipeline      # 计划5
4577b20 feat(store): ring store with bounded capacity, eviction ...          # 计划6
15c28b7 feat(ui): three-column shell with filter bar, detail panel ...       # 计划6
<本提交> test,docs: m2 smoke, coverage evidence, report                      # 计划7
```

要点：
- `crates/flowlens-reassembly`：四元组归并、RFC1987 seq 回绕、BTreeMap 乱序窗、显式 Gap、重传幂等。
- `crates/flowlens-parse`：nom 零拷贝增量解析（请求/状态行、大小写不敏感重复头、CL、chunked+trailer、
  流水线、HEAD/204/304/1xx 无体、101 停止、64KiB 头区上限、截断 vs 畸形的可区分报错）。
- `crates/flowlens-core`：`HttpStreamParser` 实现 `StreamParser` 并成为默认构造；请求完成
  `annotate_http(host, method)`，响应完成 `annotate_http(status)` + 每事务一个 `Http` 事件
  （FIFO 配对、1xx 不完结事务、HEAD 尾部抑制、会话关闭释放解析状态）。
- `crates/flowlens-store`：`SessionStore` trait + `RingStore`（10k 默认 / x86 5k、FIFO 逐出、
  过滤分页与 `list_sessions` 同契约），14 项契约测试（边界/回绕/过滤组合）。
- `ui/`：三栏骨架（侧栏捕获状态与统计 / 过滤条 + 固定行高窗口化表格 / 详情面板 + 状态栏）、
  行选中、`filter.ts` 纯谓词、ADR 0003 批处理（50ms 批窗、ring 溢出、背压、dispose）+ Vitest。
- `HttpEvent.detail`（`HttpDetail`）：请求/响应头 + body 预览，**采集期截断 4096 字节**。

## 3. 质量门实测（全部 exit 0）

| # | 命令 | 结果 |
|---|---|---|
| 1 | `cargo fmt --all --check` | ok |
| 2 | `cargo clippy --workspace --all-targets -- -D warnings` | 0 error / 0 warning |
| 3 | `cargo test --workspace` | **184 passed, 0 failed**（23 个测试套件） |
| 4 | `cargo deny check` | `advisories ok, bans ok, licenses ok, sources ok` |
| 5 | `cargo check --workspace --all-targets --target i686-pc-windows-msvc` | ok |
| 6 | `cargo check --workspace --all-targets --target aarch64-pc-windows-msvc` | ok |
| 7 | 前端 `check` / `lint` / `format:check` / `test` | 0 错 0 警 / ok / ok / **12 passed** |
| 8 | `cargo llvm-cov -p flowlens-reassembly -p flowlens-parse --summary-only` | **93.91% 行覆盖** |
| 9 | `scripts/m1-smoke.ps1` | **PASS**（M1 回归未破坏） |
| 10 | `scripts/m2-smoke.ps1` | **PASS**（§3.2） |
| 11 | `scripts/w0-probe.ps1` | **PASS**（§3.3） |

### 3.2 m2-smoke 实录（质量门 #6，mock 回放 → CLI/UI 双通道成行断言）

脚本先以 PS 构造与 `ipv4_tcp_packet` 同布局的7包会话（SYN/SYN-ACK/ACK + GET +200 响应 + 双 FIN，
校验和按实现不校验置零），随后：

```text
== channel 1: flowlens-cli capture (http row over JSONL)
{"content_type":"text/plain","detail":{"request_headers":[["host","smoke.test"],
 ["user-agent","m2-smoke"]],"response_body":"ok","response_headers":
 [["content-type","text/plain"],["content-length","2"]]},"duration_micros":75,
 "engine":"mock","host":"smoke.test","meta":{...},"method":"GET","path":"/smoke",
 "request_bytes":63,"response_bytes":66,"status":200,"type":"http"}

== channel 2: flowlens-ui replay probe (rows in the table)
== probe baseline: fps 10000 rows (gate P5 >= 50)

---- M2 smoke summary ----
CLI :10 event rows, http host=smoke.test method=GET status=200 detail=ok
UI : storeRows=10 connection=1 http=1 closed=1 detail=1 rendered=10 (110 ms)
base: fps10000 rows P5=156.25 fps P50=161.29 fps
M2 SMOKE: PASS
```

断言点：CLI JSONL 中存在 `type=http` 行且 host/method/path/status/detail/response_body 全中；
UI 表内 storeRows=10、connection/http/closed/detail 各 ≥1、`renderedRows`（DOM 窗口实际渲染行）≥1；
探针基线 10k 行 P5 ≥50。

### 3.3 探针实录（质量门 #7 与 G0 基线）

```text
fps  10000 rows: P5=156.25 fps, P50=161.29 fps, p95 frame=6.4 ms
fps  50000 rows: P5=158.73 fps, P50=158.73 fps, p95 frame=6.3 ms
stress: received10000/10000 in447 ms (22371 ev/s), dropped=0
W0 PROBE: PASS
```

报告 JSON 落盘 `%TEMP%\flowlens-w0\{fps,fps50k,stress}.json`，脚本与基线入库可复跑（§6 风险表要求）。

### 3.4 覆盖证据（`--summary-only` 分文件行覆盖）

| 文件 | 行覆盖 |
|---|---|
| `flowlens-reassembly/src/flow.rs` | 99.29% |
| `flowlens-reassembly/src/ip.rs` | 97.13% |
| `flowlens-reassembly/src/reassembler.rs` | 91.76% |
| `flowlens-reassembly/src/seq.rs` | 100% |
| `flowlens-parse/src/headers.rs` | 100% |
| `flowlens-parse/src/request.rs` / `response.rs` | 100% / 100% |
| `flowlens-parse/src/lib.rs` | 97.92% |
| `flowlens-parse/src/parser.rs` | 90.80% |
| **TOTAL（两包合并）** | **93.91%**（1772 行 /108 未覆盖） |

## 4. 真机提核实录（UAC sudo，真 WinDivert 驱动）

`scripts/m2-real.ps1` 自提权（UAC）后以 `--engine windivert` 启动 Svc，UI 以 replay-wait
模式跑**无脚本**捕获（行必须来自网线），流量由 `curl http://example.com/` ×6 + 默认浏览器产生：

```text
INFO flowlens_svc: flowlens service starting (console mode) engine="windivert"
INFO flowlens_capture::windivert: opening WinDivert handle
     dir=C:\Users\21306\AppData\Local\Temp\opencode\windivert-2.2.2\WinDivert-2.2.2-A\x64
     filter=tcp.DstPort == 80 or tcp.SrcPort == 80 or tcp.DstPort == 443 or tcp.SrcPort == 443
INFO flowlens_core: capture started engine="windivert"
FRONTEND: status: replay:2188 rows, http=1, rendered=37

real-report.json（%TEMP%\flowlens-m2\）：
  storeRows=2188, connectionRows=32, closedRows=2,
  httpRows=1, httpHosts=["example.com"], httpStatusOk=true,
  detailRows=1, renderedRows=37, elapsedMs=6880
M2 REAL: PASS（exit0）
```

即：真驱动捕获 → 重组 → HTTP 解析 → 事件总线 → 管道 → WebView 表格成行
（2188 行入环、37 行 DOM 渲染），其中一条**真实 HTTP 事务**（example.com、200、detail
含请求/响应头与 body 预览）；`scripts/m2-real.ps1` 断言 store/connection/http/detail/rendered
与 host 全中。

## 5. 已知边界（M3+ 遗留）

1. **TLS**：443 流量只有 packet/connection 行，无 HTTP 事务与 SNI —— M3 TLS/MITM（CA/SNI）。
2. **协议长尾**：HTTP/2、WS（101 后停止解析）、SSE、gRPC 记 M5；HTTP/1.1 边界以 fixture 收敛，
   畸形样本已入库兼作 M4 fuzz 种子。
3. **进程归属**：`EventMeta.process = None` —— `flowlens-procattr` 为 M3 首项（已登记）。
4. **`flowlens-store`**：`SessionStore` + `RingStore` 已交付（14 项契约测试），但
   `list_sessions` 仍由 `SessionTable` 服务；DiskStore/SqliteStore 与接线随 M4 持久化一并切换。
5. **body 预览**：`HttpDetail` 为采集期 4096 字节 lossy UTF-8 截断；全量 body 外置（`BlobRef`）随 M4。
6. **解析启发式边界**：中流捕获的 `client_side` 仍取"首包发送方"，未按 HTTP 请求方向校正
   （`SessionRecord` 注释预留）；HEAD 的无体标记为会话级——同会话内 HEAD 无响应时，
   下一响应的 body 会被误抑制（HTTP/1.1 顺序语义下窗口极小，记 M4 观察项）。
7. **真机捕获过滤**：`http_only` 模式仅80/443；`m2-real` 依赖本机 UAC 与 WinDivert2.2.2 x64
   目录（自动探测 `%TEMP%`）及外网可达（example.com）。
8. **UI 行选择/详情为内存态**：刷新即失；持久化与跨重启回归随 M4。
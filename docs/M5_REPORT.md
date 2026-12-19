# M5 完成报告 — 协议全景（2026-12-19）

> 对应 `docs/DEVELOPMENT_PLAN.md` §13 里程碑 M5 与 §6.2/§6.3（协议栈、事务模型）。
> 本报告是该里程碑 DoD 的*可复核证据*。全部门禁与四条冒烟（m1–m4）以非提权身份
> 跑通；四协议解析全部落在 `flowlens-parse`（纯字节层，fixture 驱动），展示链路为
> core 路由 → 事件 → UI 行/详情面板。

## 1. DoD 对照（计划 §13 M5）

| DoD | 结果 | 证据 |
|---|---|---|
| 四协议 fixture 全绿 | ✅ | 5 个新 fixture 全部入库并被断言：`h2-get-plain.bin`/`h2-multiplexed.bin`（`h2_matrix`18 项）、`ws-echo.bin`/`sse-events.bin`/`grpc-hello.bin`（`protocol_matrix`16 项）；h1 侧原有 `fixtures`18 项不受影响 |
| h2 多流归并正确性 fuzz | ✅ | `multiplex_pairing_survives_any_response_order`（proptest **256 cases**：任意条数流 × 由 seed 决定的任意响应乱序，逐条断言 stream id ↔ path/status 配对不串线）+ `arbitrary_splits_are_transparent`（任意切点增量喂入 ≡ 一次性喂入）+ `arbitrary_bytes_never_panic`（双向任意字节：显式错误或干净输出，绝不 panic——计划 §8.2 fuzz 契约） |
| WS 帧长上限边界测试 | ✅ | `ws_frame_length_ceiling_is_exact`：声明长度恰为 `0x7FFFFFFF` → 解析通过并等待字节；`0x80000000` → **超限即拒**且错误文案点名 `0x7FFFFFFF` 上限（分配前拒绝，RFC6455 §5.2 + 规格 §6.2） |

### 1.1 交付矩阵（M5 核心交付）

| 交付 | 实现 | 测试 |
|---|---|---|
| **HTTP/2 解析**（§6.2 前言状态机 + 9B 帧循环 + 流归并） | `h2.rs`：前言状态机（部分前言等待/背离即拒）、逐帧9字节头循环、**按方向分缓冲 + 按方向 HPACK 上下文**（RFC7541 动态表每方向独立，共享会把索引字段解错）、HEADERS/CONTINUATION/PADDED/PRIORITY 剥离、`:authority`→host、trailer 路由、RST 丢流、DATA 按方向归边（服务端早响应不会把响应体错记进请求）、`1xx` 被终态响应取代、逐流4元组时间戳 + 双侧帧字节计数 | `h2_matrix`18（含 encoder 往返、逐字节喂入等价、midstream、计时/字节数断言）+ `write_fixtures` 可再生 |
| **HPACK 解码器选型** | **`verilith-hpack`0.1**（形式化验证、MIT/Apache-2.0）替代 `hpack`0.3——后者带 RUSTSEC-2023-0084（unmaintained）与 RUSTSEC-2023-0085（**无效输入 panic**），直接违反计划 §8.2 的 no-panic fuzz 契约，deny 门禁也会拒绝 | `cargo deny check` 全绿；encoder 生成的静态索引/huffman/动态表块经 `encoder_generated_blocks_decode_through_h2` 解码断言 |
| **WebSocket 解析**（RFC6455） | `ws.rs`：7/16/64 位帧长、掩码按方向强制（客户端必掩码/服务端必不掩码）、分片重组、close/ping/pong 控制帧、保留位与保留 opcode 拒绝、**`0x7FFFFFFF` 长度上限分配前拒绝** | `protocol_matrix` ws7 项（含 DoD 边界）+ `ws-echo.bin` fixture |
| **SSE 解析**（内容类型 + offset） | `sse.rs`：WHATWG §9.2 字段语法（`event/data/id/retry`、多行 data 拼接、注释行）、**逐消息字节 offset**、CRLF 容错、逐字节喂入等价 | `protocol_matrix` sse4 项 + `sse-events.bin` fixture（offset 断言） |
| **gRPC 解析**（R9 深度） | `grpc.rs`：content-type 识别（含 grpc-web 变体）、`:path` 拆 service/method、5B 帧头（1B 标志 + 4B 大端长度）消息计数、压缩标志 | `protocol_matrix` grpc2 项 + `grpc-hello.bin` fixture |
| **协议路由**（core 展示链路） | `http_parser.rs` 状态机：`Detect`（双向首字节缓冲分类：前言→h2、`HTTP/`→h1、合法帧头启发式→**midstream h2 附着**、TLS 记录被长度检查排除）→ `Http1`/`Http2`/`Ws`；`101+upgrade: websocket` 整会话切 WS（状态块后余字节即首批帧）；响应头 **SSE 嗅探**（until-close 流式分流 / CL·chunked 打包到完成时批量解析） | core 新增6测：`h2_preface_routes_to_http2_and_emits_paired_transaction`、`h2_midstream_attach_without_preface`、`websocket_upgrade_switches_to_frame_layer`、`sse_response_diverts_body_to_message_events`、`grpc_content_type_fills_the_model_fields`、`tls_record_is_not_misdetected_as_http2` |
| **SessionDetail 23 字段模型**（§6.3） | `flowlens-types/detail.rs`：`TxScalars`（23 字段语义对齐、命名自定）+ `TransactionDetail`（头体/截断标记/重放历史槽位）+ `SessionDetail`（summary + process + 事务序列）；`HttpEvent` 增 `protocol`/`stream_id`/`tx` | `scalars_carry_the_aligned_field_names`（**序列化恰为23键**逐一对表）、`transaction_detail_assembles_from_event`、`colon_timings_match_the_original_wire_shape`（`0:0:1:2:3:4`）、JSON 往返 |
| **事务持久化 + RPC** | `sessions.db` 新增 `transactions(session_id,seq,primary key)` 表；pipeline 逐事务写穿（内存日志200/会话、2048会话双界，seq 单调不撞）；`get_session_detail` RPC（参数校验、未知会话显式报错） | store `transaction_details_roundtrip_in_arrival_order`（顺序/替换幂等/孤儿清扫）+ svc `get_session_detail_returns_the_23_field_transactions` |
| **详情面板完整版**（§11） | `DetailPanel`：**23 字段模型表**、**6 槽 timings 条形图**、协议/stream 徽章、**JSON 树形视图**（`JsonTree` 递归折叠，text/hex/tree 三态切换）、截断标记、replay history 段、**WS 段**（kind/len/close code/payload）、**SSE 段**（offset/id/event/data/host）、ws/sse 行类型 + 过滤 chips + 搜索 | svelte-check **0 错0警**、eslint0、prettier0、vitest **14 tests**（新增 ws/sse 过滤与文本命中） |

## 2. 交付物清单（提交切分）

```text
<本提交> feat: m5 http2/ws/sse/grpc parsing, session detail model and report
  crates/flowlens-parse/src/{h2,ws,sse,grpc}.rs          # 新增四协议解析器
  crates/flowlens-parse/src/{parser,headers,lib}.rs      # Transaction 变体、
                                                          # take_buffer、from_pairs
  crates/flowlens-parse/Cargo.toml                       # hpack -> verilith-hpack
  crates/flowlens-parse/tests/{h2_matrix,protocol_matrix}.rs
  crates/flowlens-parse/tests/fixtures/{h2-get-plain,h2-multiplexed,
      ws-echo,sse-events,grpc-hello}.bin                 # 5 fixture 入库
  crates/flowlens-types/src/detail.rs                    # SessionDetail/23 字段
  crates/flowlens-types/src/{events,lib}.rs              # Ws/Sse 变体、Http 增
                                                          # protocol/stream_id/tx、
                                                          # GET_SESSION_DETAIL 常量
  crates/flowlens-core/src/http_parser.rs                # 协议路由状态机重写
  crates/flowlens-core/src/{session,lib}.rs              # 事务记录/详情 RPC 控制器
  crates/flowlens-store/src/sqlite.rs                    # transactions 表
  bins/flowlens-svc/src/state.rs                         # get_session_detail RPC
  bins/flowlens-ui/src/main.rs                           # Box<HttpEvent> 适配
  ui/src/lib/{DetailPanel,TrafficTable,filter,eventStore} # 行类型 + 面板完整版
  ui/src/lib/JsonTree.svelte                             # 树形 JSON 组件
  docs/M5_REPORT.md                                      # 本报告
```

## 3. 质量门实测（全部 exit 0）

| # | 命令 | 结果 |
|---|---|---|
| 1 | `cargo fmt --all --check` | ok |
| 2 | `cargo clippy --workspace --all-targets -- -D warnings` | 0 error / 0 warning |
| 3 | `cargo test --workspace` | **296 passed, 0 failed**（M4 后 +47：parse+33 / types+1 / core+6 / store+1 / svc+1，余为既有套件重跑） |
| 4 | `cargo deny check` | `advisories ok, bans ok, licenses ok, sources ok`（verilith-hpack 过审） |
| 5 | i686 + aarch64 `cargo check --workspace` | ok |
| 6 | 前端 check/lint/format/vitest | 0 错 0 警，**14 tests** |
| 7 | `scripts/m1-smoke.ps1` | PASS |
| 8 | `scripts/m2-smoke.ps1` | PASS（CLI10 行 + UI 行/详情 + fps P5=158.73） |
| 9 | `scripts/m3-smoke.ps1` | PASS（真机 curl HTTPS → 明文 `decrypted=True`） |
| 10 | `scripts/m4-smoke.ps1` | PASS（重启回归：session 1 完好、续号 id=2、`sessions.db`4096B） |

### 3.1 DoD 三项实录

```text
h2_matrix: test result: ok. 18 passed; 0 failed; 1 ignored
    multiplex_pairing_survives_any_response_order ... ok (256 cases)
    arbitrary_splits_are_transparent ... ok
    arbitrary_bytes_never_panic ... ok
protocol_matrix: test result: ok. 16 passed; 0 failed; 1 ignored
    ws_frame_length_ceiling_is_exact ... ok   (0x7FFFFFFF 收 / 0x80000000 拒)
    ws_* / sse_* / grpc_* + 三 fixture 全绿
```

fixture 为**方向标记行格式**（`c<hex>`/`s<hex>`，与 `ws-echo.bin` 一致）——h2 每方向
是独立字节流（帧序 + HPACK 上下文均按方向），单流拼接会把方向信息丢掉；`write_fixtures`
（`--ignored`）可随时再生。

### 3.2 四冒烟实录

```text
M1 SMOKE: PASS   (install 无管理员拒绝回滚 / 引擎缺失显式报错)
M2 SMOKE: PASS   CLI10 rows, http host=smoke.test ... ; UI storeRows=10 detail=1 rendered=10
                 fps 10000 rows P5=158.73 fps P50=158.73 fps
M3 SMOKE: PASS   curl https://example.com/ -> http 200,577 byte body
                 proxy: sni=example.com decision=intercept decrypted=True
M4 SMOKE: PASS   session1 重启后完好、新 id 续号、sessions.db4096 bytes
```

## 4. 关键设计决策

1. **HPACK 换库不是口味问题**：`hpack`0.3 的 panic advisory 与 §8.2 no-panic 契约直接
   冲突；`verilith-hpack` 是 Verus 形式化验证实现（MIT/Apache-2.0，deny 白名单内），
   API 为增量 `feed(&[u8], fin)`，按块驱动即可。
2. **h2 必须按方向分状态**：RFC7540 每方向是独立帧序列，RFC7541 动态表每方向独立。
   单缓冲单解码器在真实双向流量下会跨方向读帧边界、把索引字段解成垃圾——测试 fixture
   因此改为方向标记格式，DATA 归边也从"请求未完归请求"改为**按方向**（服务端早响应
   不再错记）。
3. **分类启发式保守且可证伪**：帧头可行性 = 长度 ≤1MB + 已知类型 + 流号规则；TLS 记录
   首3字节 `16 03 xx` 长度恒 >1MB 被排除、HTTP 方法第4字节是大写字母被类型表排除——
   `tls_record_is_not_misdetected_as_http2` 实测守住该边界。
4. **SSE 双模**：until-close（无 CL 无 chunked，EventSource 常态）在头块处分流 → 逐消息
   实时事件；CL/chunked 由 h1 组装到完成 → 批量解析（offset 仍为 body 相对）。嗅探仅在
   响应之间武装，避免把响应体里的空行误判成头。
5. **事件联合体 boxing**：23 字段让 `HttpEvent` 涨到752B（其余变体224B），`TrafficEvent::Http`
   改 `Box<HttpEvent>`——serde 内部标签下 JSON 形状不变（m2-smoke 的 UI 回放断言原样通过），
   逐订阅者克隆也变便宜。
6. **`Timings` 六槽沿用原品冒号连接表示**，标签自定（blocked/dns 捕获路径不可观测恒0；
   connect/send/wait/receive 由四个到达时间戳推导），`to_colon_string` 保持 `0:0:1:2:3:4`
   线上形状。

## 5. 已知边界（M6+ 遗留）

1. **midstream h2 附着**依赖首字节启发式：客户端前言（新连接）最可靠；服务端首块为
   合法帧头次之。**未解密的 h2（无 MITM）只见 TLS 行**，不解密则帧不可见——与 §7 边界一致。
2. **SSE 嗅探窗口**：若上一响应恰在同 chunk 内结束且新响应头也被 h1 吃掉（管道化响应
   跨 chunk 边界的极端情形），该响应的 SSE 识别可能漏掉；单连接独占的 EventSource
   （实际常态）不受影响。分片/chunked SSE 在流结束时批量出消息（非逐条实时）。
3. **WS 早发帧**：客户端若违反 RFC 在收到 `101` 前发帧，字节会被 h1 请求解析器冲刷
   （规范要求客户端等待 `101`）；非 websocket 的 `101`（如 h2c 升级）不切帧层。
4. **`*UnzipSize`**：捕获路径不解压，编码体报0（不报错值）；`unzip` 仅在无
   content-encoding/identity 时等于体长。`blocked/dns` 两槽恒0（路径不可观测）。
5. **SessionDetail 内存日志双界**（200 事务/会话、2048 会话，最旧先逐出）：开启持久化时
   `get_session_detail` 读 sqlite（完整、跨重启），内存日志仅服务无持久化场景；事务逐条
   写穿为同步 autocommit，超高事务率捕获可改批量（当前量级无忧）。
6. **面板未做**（依赖后续里程碑）：图片预览（需二进制安全的正文通道，当前内联正文为
   lossy UTF-8）、TLS 证书链（§7 MITM 证书展示）、重放历史填值（M6 重放落地后回填，
   槽位与形状已就位）。
7. **M4 遗留边界继续有效**（数据目录 opt-in、恢复时机、blob torn tail、HAR 推导值、
   单写者、1MB 内联上限），见 [M4_REPORT.md](M4_REPORT.md) §4。

## 6. 下一里程碑

**M6 — 规则/重放/Mock + MCP**（计划 §13，4 周）：六类规则引擎、重放（单/批量/延迟）、
Mock（AutoResponder）、BREAK、MCP8 工具 + 桥。重放落地后 `TransactionDetail.replay_history`
开始填值（槽位已在 §6.3 模型中就位），重放产生的新事务按计划"入 store"走本里程碑的
`transactions` 表。

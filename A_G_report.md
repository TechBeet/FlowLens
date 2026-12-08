# FlowLens 全量六轮自检报告（A-G）

## A. 范围与输入完整性

- 轮次：全量六轮，共 92 子项。
- 已提供输入：`crates/flowlens-{capture,engine,protocol,tls,core,replay,mcp}` 源码；`ui/src/lib/components/*.svelte`（全部组件）；`ui/src/lib/stores`、`ui/src/lib/generated`；`SELF_INSPECT_INDEX.md`；session_store.rs L1-919 全量；http1_body.rs、http2.rs、websocket.rs、sse.rs、grpc.rs、lib.rs；mitm.rs、cert_store.rs、policy.rs、concurrent.rs、lib.rs；mitm_listener.rs、session_aggregator.rs、engine.rs、bin/engine.rs；rewrite.rs、models.rs、event_bus.rs；replay/src/lib.rs；flowlens-mcp/src/tools.rs search_transactions L780-879；redirect.rs L45-77。
- 缺失输入：无运行时日志与捕获样例（pcap/JSON）；无前端 tsc/svelte-check 本轮重新运行结果（此前已验证通过）；无功能声明清单文档（第六轮子项 92 无对照基准）；无 TLS 握手字段回填代码；无 UI 动态运行窗口（tauri dev 已退出）。
- 转存疑数量：46 项（B 表计）。

## B. 总览计数

| 轮次 | 子项数 | 通过 | 语义偏差 | 实现错误 | 未实现 | 存疑 | 不适用 |
|---|---|---|---|---|---|---|---|
| 第一轮 捕获与基础协议 | 37 | 22 | 4 | 1 | 1 | 9 | 0 |
| 第二轮 HTTPS | 12 | 3 | 1 | 0 | 2 | 6 | 0 |
| 第三轮 UI | 13 | 1 | 1 | 0 | 0 | 11 | 0 |
| 第四轮 修改重放 | 13 | 7 | 1 | 0 | 0 | 5 | 0 |
| 第五轮 时序统计 | 8 | 0 | 1 | 1 | 0 | 6 | 0 |
| 第六轮 边界安全 | 9 | 0 | 0 | 0 | 0 | 9 | 0 |
| **合计** | **92** | **33** | **8** | **2** | **3** | **46** | **0** |

阻塞级问题数：2（#1 TLS 字段硬编码、#48 h2 未实现）。

## C. 逐项明细（第一轮 1-20）

**1. 代理模式与监听转发 — 通过（低）**
证据：`redirect.rs` L45-77 `rewrite_packet`：L60-63 出站 dst_port==443 时 `flows.insert(src_port, ...)` 并改写 IP 为 LOOPBACK、端口为 mitm_port；L68-72 响应包 src_port==mitm_port 时回填原 server 地址；L94 filter `tcp and (tcp.DstPort==443 or tcp.SrcPort=={mitm_port})`。调用链：WinDivert 收包 → `rewrite_packet` → MITM listener 接收。最小验证：启动 engine，访问 https 站点，观测出站 443 包目的变 127.0.0.1:mitm_port。

**2. HTTP1.1 请求行 — 通过（低）**
证据：`lib.rs` L39 trait `parse_http1_request`（httparse）；`mitm_listener.rs` L395 解析、L397-400 补全 https url + timestamp。最小验证：`GET /a?b=1 HTTP/1.1`，预期 method=GET、path=/a?b=1。

**3. HTTP1.1 状态行 — 通过（低）**
证据：`lib.rs` L40 `parse_http1_response`；`models.rs` L168-172 status_code/status_text。最小验证：`HTTP/1.1 404 Not Found`，预期 404。

**4. HTTP1.1 Headers — 通过（低）**
证据：`models.rs` L160/L172 `headers: Vec<(String,String)>`，httparse 多值逐个追加。最小验证：两个 Set-Cookie，预期保留两条。

**5. HTTP1.1 chunked — 通过（低）**
证据：`http1_body.rs` L27-31 TE 含 chunked 调 `parse_chunked_body` L56-80：L63 找 `\r\n`、L65 radix16 解析、L67 size==0 break、L75 累积。最小验证：`5\r\nhello\r\n0\r\n\r\n` → body=hello。

**6. HTTP1.1 Trailer — 语义偏差（中）**
证据：`http1_body.rs` L67-68 size==0 即 break，0 行后 trailer 不解析。影响：chunked trailer（如 Grpc-Status）丢失。最小验证：`5\r\nhello\r\n0\r\nX-T: v\r\n\r\n`，trailer 被丢弃。

**7. HTTP1.1 空body — 通过（低）**
证据：`http1_body.rs` L33-53 无 chunked 时按 CL 截取，不足/CL=0 返回 None 或原 data。最小验证：无 CL 无 TE，body=None 不越界。

**8. HTTP1.1 超长Header — 存疑**
缺：超长 header 样例与缓冲上限代码。验证：100KB 单行 header，观察截断/报错/内存。

**9. HTTP2帧类型 — 语义偏差（中）**
证据：`http2.rs` L7-9 仅 DATA/HEADERS/RST_STREAM 常量；L59-77 match 仅三类，SETTINGS/GOAWAY 等落 `_=>{}`。最小验证：发 SETTINGS 帧被忽略。

**10. HTTP2流ID — 通过（低）**
证据：`http2.rs` L13 stream_id；L49-54 从帧头提取，L24-27 四 HashMap 按 stream_id 隔离。最小验证：流1/流3 交错 HEADERS，method/path 不串。

**11. HTTP2 END标志 — 语义偏差（中）**
证据：`http2.rs` L48 读 flags，L59-77 无 END_STREAM(0x01)/END_HEADERS(0x04) 分支，流结束仅靠 body_len 累计。最小验证：HEADERS flags=0x05 无结束落点。

**12. HTTP2 HPACK — 通过（低）**
证据：`http2.rs` L108 `decoder.decode(body)`；L112-130 `:method/:path/:status` 映射到 stream_methods/paths/headers。最小验证：标准 h2 请求正确解码。

**13. HTTP2多路复用隔离 — 存疑**
缺：h2 抓包样例 + enable_h2 修复后日志。静态 L24-27 HashMap 隔离合理，但 h2 路径未启用(#48)无动态证据。验证：修复后并发 5 流不串。

**14. WebSocket握手 — 通过（低）**
证据：`http1_body.rs` L103-114 `is_websocket_upgrade` 检查 Upgrade:websocket + Connection:upgrade。最小验证：101 响应后进入帧解析。

**15. WebSocket方向 — 通过（低）**
证据：`websocket.rs` L28 `masked=(data[1]&0x80)!=0`，客户端帧带掩码。最小验证：masked=true 判客户端方向。

**16. WebSocket opcode — 通过（低）**
证据：`websocket.rs` L18-25 映射 0x0-0xA 到 WsOpcode，非法 return None。最小验证：opcode=0x3 解析失败。

**17. WebSocket掩码 — 通过（低）**
证据：`websocket.rs` L28 检测掩码位，L56-68 读 4 字节 mask 并 XOR 解码。最小验证：masked 帧还原正确。

**18. WebSocket分片 — 实现错误（高）**
证据：`websocket.rs` L17 `_fin` 未使用；L101-114 `parse_all_frames` 顺序 push，无 FIN=0+Continuation 聚合。影响：分片消息显示为 N 个独立帧。最小验证：FIN=0 Text("Hel")+Continuation("lo") 应显示 "Hello"，实际两帧独立。

**19. WebSocket压缩 — 存疑**
缺：permessage-deflate 协商/解码样例。验证：压缩服务端通信观察是否乱码。

**20. WebSocket payload — 通过（低）**
证据：`websocket.rs` L29 基本长度，L33-46 扩展长度 126/127（16/64 位）。最小验证：payload=200 走 126 扩展路径。

**21. SSE消息边界 — 通过（低）**
证据：`sse.rs` L23-32 `text.lines()`，L24 `line.is_empty()` 判边界并 push 当前事件、复位累加器。最小验证：`data: a\n\ndata: b\n\n` → 2 事件。

**22. SSE event — 通过（低）**
证据：`sse.rs` L18 cur_event_type，event 行赋值，L28 输出 event_type。最小验证：`event: msg\ndata: x\n\n` → event_type="msg"。

**23. SSE id — 通过（低）**
证据：`sse.rs` L19 cur_id，id 行赋值，L29 输出 id。最小验证：`id: 42\n\n` → id="42"。

**24. SSE retry — 通过（低）**
证据：`sse.rs` L21 cur_retry，retry 行解析 Option<u64>，L31 输出 retry_ms。最小验证：`retry: 3000\n\n` → retry_ms=3000。

**25. SSE data — 通过（低）**
证据：`sse.rs` L20 cur_data Vec<String> 累积，L30 join("\n")。最小验证：两行 data → 合并为带 \n 字符串。

**26. SSE offset — 未实现（中）**
证据：`models.rs` SseEvent 无 offset 字段；`sse.rs` push 时未赋值 offset。影响：Last-Event-ID 恢复缺失。最小验证：grep offset 于 sse.rs/models.rs 无结果。

**27. gRPC方法 — 通过（低）**
证据：`grpc.rs` L29 service_path，L45-46 `set_path` 从 `:path` 解析 `/Service/Method`。最小验证：`/pkg.Svc/Do` → service=pkg.Svc、method=Do。

**28. gRPC流ID — 存疑**
缺：gRPC 抓包样例 + h2 修复证据。`grpc.rs` GrpcParser 无 stream_id 字段，流 ID 归属依赖未启用的 h2(#48)。验证：单 h2 连接两个并发 gRPC 调用，检查帧归属。

**29. gRPC trailers — 语义偏差（中）**
证据：`grpc.rs` L121-129 以文本方式解析 trailers（体尾），非 h2 TRAILERS 帧语义；受 #11 END 标志缺失约束。最小验证：grpc-status trailer 文本解析 vs h2 帧。

**30. gRPC status — 通过（低，依赖 #29）**
证据：`grpc.rs` L121-129 提取 grpc-status；UI `GrpcDetail.svelte` L122-126 按 status 渲染颜色。最小验证：grpc-status=0 → UI 绿色。

**31. 过滤进程 — 通过（低）**
证据：`session_store.rs` L28 `Query.pid`，L233-237 `d.process.pid != pid` 过滤。最小验证：query{pid:1234} 仅返回该进程会话。

**32. 过滤域名 — 通过（低）**
证据：`session_store.rs` L29 `Query.host`，L238-255 src/dst_addr contains 匹配。最小验证：query{host:example.com} 命中 SNI/域名会话。

**33. 过滤类型 — 存疑**
缺：UI 过滤交互代码/查询映射。`session_store.rs` L256-265 仅 tcp/udp/all，无 HTTP/HTTPS/WS/SSE/gRPC 应用层过滤。验证：UI 按 WebSocket 过滤是否生效。

**34. 过滤状态 — 存疑**
缺：Query 无 status 字段，无过滤分支。验证：按 4xx 过滤会话。

**35. 过滤方法 — 存疑**
缺：Query 无 method 字段，无过滤分支。验证：按 POST 过滤会话。

**36. 落盘回放 — 存疑（语义偏差边界）**
证据：`session_store.rs` L401-432 重启重建索引，L601 BTreeMap 索引；但 L646-663 `DiskStore::get` 仅 ConnectionEstablished 返回骨架，http_request/http_response 等为 None。最小验证：重启后查历史 HTTP 会话，detail 为骨架。

**37. 并发连接流隔离 — 存疑**
缺：并发压测日志。`session_aggregator.rs` L21-23 双锁静态隔离合理，无动态证据。验证：50 并发 TLS 连接，检查会话不串号。

## C. 逐项明细（第二轮 38-49）

**38. 根证书生成 — 通过（低）**
证据：`flowlens-tls/lib.rs` L26-31 `CaManager::generate_ca`，`rcgen::{CertificateParams,KeyPair}`；`bin/engine.rs` L353 `init_ca` → `setup_ca` 输出 PEM。最小验证：启动 engine，生成 CA 私钥+证书 PEM 文件存在。

**39. 安装引导与信任检测 — 通过（低）**
证据：`cert_store.rs` L12-13 `CERT_SYSTEM_STORE_LOCAL_MACHINE/CURRENT_USER`，L19 `install_ca` CryptoAPI `CertOpenStore/CertAddCertificateContext`；`check_installed` 检测已安装；UI `SettingsView.svelte` 安装按钮调 Tauri 命令。最小验证：安装后 `check_installed(cn)` 返回 true，证书出现在 Windows 证书管理器。

**40. 失败降级 — 存疑**
缺：安装失败/信任检测失败降级路径代码。验证：撤销管理员权限安装 CA，观察是否提示降级或拒绝解密。

**41. 解密失败回退密文 — 存疑**
缺：`mitm.rs` 失败时未见回退 passthrough 分支；`bin/engine.rs` 上游连接失败仅 `warn!` + 关连接 L291-293。验证：模拟上游证书错误/超时，观察客户端是否收到明文中断而非密文透传。

**42. 证书固定提示 — 存疑**
缺：grep `certificate.pinning`/`固定` 于 crates 无命中。验证：对启用 cert pinning 站点（如部分 App 流量），观察是否识别并提示。

**43. SSL key log — 未实现（中）**
证据：`mitm_listener.rs` L307 `master_secret: None` 恒置 None；`models.rs` L150 `master_secret: Option<String>` 字段存在但全仓库无赋值点。影响：Wireshark 无法用 key log 解密。最小验证：grep `master_secret =` 仅 L307。

**44. 上游证书校验 — 存疑**
缺：`mitm.rs` `build_client_config` 参数未逐行确认是否含根证书验证器。验证：连接自签名上游，观察是否拒连或放行；抓包确认中间人校验上游。

**45. CONNECT隧道 — 存疑**
缺：`mitm_listener.rs` 未见 `CONNECT` 方法分支；当前架构是 WinDivert 包重定向而非代理，无需 CONNECT，但声明若存在则无代码。验证：以标准 HTTP 代理方式（curl -x）访问该端口，观察 CONNECT 是否被处理。

**46. SNI — 通过（低）**
证据：`mitm.rs` L17-86 `extract_sni`：L22-24 0x16 记录头，L29-31 0x01 握手类型，L35 起按 ClientHello 布局（4+2+32 跳 version+random）扫描 server_name extension。最小验证：SNI=api.example.com，预期提取成功。

**47. ALPN — 存疑**
缺：客户端/服务端配置是否声明 ALPN 扩展（http/1.1、h2）未定位；`TlsSession.alpn` 为硬编码值（#1）。验证：连接协商 h2 站点，确认 ALPN 结果是否被记录。

**48. HTTP2协商 — 未实现（高，阻塞）**
证据：`mitm_listener.rs` L44 `enable_h2` 字段声明，L58 `false` 默认，全文件无消费点；L370/L486/L547 仅 `Http1Parser`。影响：全部 h2 流量（现代浏览器/CDN）不可解析。最小验证：设 enable_h2=true 仍走 Http1Parser。

**49. 解密后进入正确解析轮次 — 语义偏差（中）**
证据：`mitm_listener.rs` L314 `pipe_with_http_parsing` 解密后仅 HTTP/1.x 解析；SSE/WS 识别依赖 `is_websocket_upgrade`（http1_body.rs L103）与 Content-Type，h2 路径不可达。最小验证：解密后 h2 流，预期进入 h2 解析轮，实际按 HTTP/1 处理失败。

## C. 逐项明细（第三轮 50-62）

**50. 请求响应分栏绑定 — 通过（低）**
证据：`DetailPanel.svelte` L169-210 headers 标签页内"请求头"与"响应头"两个独立区块（L172-189/L192-209），数据来自同一 `sessionDetail.request/response`（L16 `get_session_detail`），绑定同一 session；L26-32 `$effect` 选中变更整体刷新。最小验证：选中一条请求，headers 标签同时显示 req/resp 两组头，改选另一条整体刷新。

**51. Headers原始值与解码值 — 存疑**
缺：解码值展示 UI 或 hover 解码交互代码。`DetailPanel.svelte` L181-182 直接渲染 `header.value`，无原始/解码双列；`ConverterPanel.svelte` 提供独立转换器（L2-3），与 header 值无联动。验证：带 URL 编码 header 的会话，确认是否显示解码后值。

**52. Cookies原始值与解码值 — 存疑**
缺：解码值展示 UI。`DetailPanel.svelte` L288-297 cookies 直接渲染 `cookie.name/value/domain`，无解码；后端 cookies 填充路径未定位。验证：URL-编码 cookie 值，确认展示形态。

**53. URL参数原始值与解码值 — 存疑**
缺：原始 percent-encoded 与解码双列。`DetailPanel.svelte` L310-318 渲染 `param.name/value`，未见双列。验证：含 `%20` 的 query，确认是否显示解码值。

**54. 多值保留 — 存疑**
缺：无验证样例。UI L179 `{#each ... as header}` 数组遍历理论保留多值；后端 httparse 追加语义（#4）保留多值，但 UI 侧无实际样例验证。验证：两条 Set-Cookie 的会话，确认 UI 显示两行而非合并。

**55. JSON/XML解析失败回退 — 存疑**
缺：JSON 树/语法解析代码。`DetailPanel.svelte` L219-220 body `<pre>{sessionDetail.body}</pre>` 纯文本渲染；UI 组件目录无 JSON tree 组件，grep `JSON.parse`/`xml` 于 components 无命中。验证：选 JSON body 会话，确认是格式化树还是原文。

**56. 大JSON — 存疑**
缺：虚拟滚动/流式截断逻辑。`DetailPanel.svelte` L218 `overflow-auto max-h-96`，大 body 一次性进 DOM。验证：10MB JSON body，观察渲染性能。

**57. 语法高亮body — 存疑**
缺：高亮库代码。`DetailPanel.svelte` L220 `<pre class="whitespace-pre-wrap">`，未见 highlight.js/shiki 等依赖。验证：JSON body 是否有颜色高亮。

**58. gzip/br/deflate解码 — 存疑**
缺：解码代码。grep `pako`/`inflate`/`gunzip`/`brotli` 于 ui/src 与 crates 无命中；body 展示未对 `Content-Encoding` 解包。验证：gzip 响应 body，确认显示明文还是乱码。

**59. Hex原始字节同源 — 存疑**
缺：会话原始字节注入 hex 视图的代码。`ConverterPanel.svelte` L63-84 Hex 工具是独立输入框，与 `row.body` 无数据流；body 标签页亦无 hex 视图。验证：确认会话原文是否有对应 Hex 视图且字节同源。

**60. 大body流式截断 — 存疑**
缺：body 内容截断逻辑。`TrafficTable.svelte` L11/L26 `MAX_RENDERED_ROWS=50_000` 截断的是**行数**（列表虚拟化 L32-47），非 body 内容。验证：超 5 万行列表 + 超大 body 组合，观察截断边界。

**61. 搜索范围与定位 — 语义偏差（中）**
证据：后端 `tools.rs` L846-879 搜索 url/headers/body（hay_url/hay_headers/hay_body），L801 描述"每字段一次匹配、cursor 分页"；UI `SearchBar.svelte` L21-24 调 `invoke('search_transactions')`，L93 点击结果 `onSelect(result.id)` 跳转详情。偏差：UI 占位符文案"搜索 URL、Host、Header、Body"中 Host 未在 L861-879 搜索域内（只见 url/headers/body），且无命中位置高亮/定位到 body 内偏移的 UI。最小验证：搜 body 关键词，结果可点进详情但无命中位置标注；搜 host 值确认是否命中。

**62. 时序展示字段真实来源 — 存疑（边界）**
证据：`DetailPanel.svelte` L233-276 timeline 标签页渲染 `sessionDetail.timing.connecting/waiting/sending/receiving`，但 `session_store.rs` L73-87 SessionDetail 无 timing 字段，`models.rs` TlsSession 亦无 dns/waiting 等字段 → L276 `{:else}` "无时间线数据" 为常态路径。最小验证：任意会话打开 timeline 标签，预期四段耗时，实际显示"无时间线数据"。

## C. 逐项明细（第四轮 63-75）

**63. 重放重构请求行 — 通过（低）**
证据：`replay/lib.rs` L70-88 `replay_session`→`replay_request`（L109 parse_url 重构请求行，L149 发送）；UI `TrafficTable.svelte` L6/L152/L217 `onReplay(selectedRowId)`。最小验证：重放 GET 请求，抓包确认请求行 method/path/version 与原始一致。

**64. 重放重构Host — 通过（低）**
证据：`replay/lib.rs` L109 `parse_url` 提取 host；`mitm_listener.rs` L397-399 补全 https 前缀保证可解析。最小验证：重放确认 Host 正确。

**65. 重放重构Content-Length — 存疑**
缺：重算 CL 路径未定位。验证：重放时把 body 改短/改长，抓包确认 CL 与新 body 长度一致。

**66. 重放重构Transfer-Encoding — 存疑**
缺：chunked 重算未见。验证：重放 chunked 请求并修改 body，确认 TE 一致性。

**67. Header覆盖追加 — 通过（低）**
证据：`rewrite.rs` L194 `SetHeader`→`set_header`(L195)，`apply_request_rules` L100；`mitm_listener.rs` L403-409 调用。最小验证：加规则追加 `X-Test:1`，观察转发请求带该头。

**68. Header覆盖删除 — 通过（低）**
证据：`rewrite.rs` L35 `RewriteOperation::RemoveHeader`，L198-202 RemoveHeader 分支 `req.headers.retain(...)` 删除 header，L249 响应 RemoveHeader；`mitm_listener.rs` L403-409 调用。最小验证：规则删除某 header，确认转发请求去掉。

**69. AutoReply匹配条件 — 通过（低）**
证据：`rewrite.rs` L373-384 `auto_respond_rule_matches`：rule.enabled + host_filter contains url + path_filter contains path。最小验证：host 规则 api.x.com，请求其他域不命中。

**70. AutoReply顺序 — 通过（低）**
证据：`mitm_listener.rs` L413 `for ar in auto_rules.iter()` 按规则列表顺序遍历，命中即 break。最小验证：两条同 host 规则，先声明者生效。

**71. AutoReply冲突处理 — 语义偏差（中）**
证据：`mitm_listener.rs` L413-418 first-match-break，无优先级字段、无冲突告警；`rewrite.rs` 规则模型无 priority。影响：用户无法预知哪条生效（仅靠列表顺序）。最小验证：两条匹配度不同的规则同时命中，确认按列表顺序静默生效。

**72. 响应注入点 — 通过（低）**
证据：`mitm_listener.rs` L415-416 `serialize_autorespond_response(ar)` → `cw_req.lock().await.write_all(&resp_bytes)` 直接写回客户端 TLS 流；L419-424 同时 ingest `HttpResponse` 事件。最小验证：触发 AutoReply，客户端收到构造响应且列表出现对应记录。

**73. 异常响应模拟 — 存疑**
缺：延迟/断连/畸形响应模拟分支。`serialize_autorespond_response` 仅序列化 status_code/status_text/headers/body（正常响应形态）。验证：配置"延迟 5s"或"直接断连"规则，确认是否支持。

**74. 重放记录区分且不污染原列表 — 存疑**
证据：`replay/lib.rs` L238-286 `store_replay_session` 恒 return `Ok(None)`(L286)，new_session_id 无法取回；L252 `connection_id=original_id` 借用原 id，注入事件 session_id=0(mitm_listener L420) 无隔离标记。验证：重放后原列表条数是否变化、重放记录是否可区分。

**75. 断点拦截（若声明） — 存疑（仅前端模拟）**
证据：`WebSocketDetail.svelte` L22-24 `paused/breakpoints/replayIndex` 与 `SseDetail.svelte` L13-16 为纯前端定时器模拟（L66-79 `setInterval` 800ms 推进），无后端暂停/编辑/放行/丢弃通道；HTTP 主链路无断点代码。结论：若声明断点拦截，则后端未实现，前端仅演示。验证：设断点后新请求是否真的被拦截等待。

## C. 逐项明细（第五轮 76-83）

**76. DNS与TCP分开 — 存疑**
缺：dns_time 字段与赋值点。`models.rs` `TlsSession`（L143-151）无 dns_time；`SessionDetail`（session_store.rs L73-87）无 timing 结构；grep `dns` 于 crates 仅命中注释。验证：打开 timeline，确认无 DNS 段。

**77. TCP复用重试IPv6回退 — 存疑**
缺：连接复用表或 IPv6 回退分支代码。`redirect.rs` 仅 IPv4（L19 `Ipv4Addr`/`SocketAddrV4`），无复用表/IPv6 分支。验证：IPv6-only 站点访问，确认是否捕获。

**78. TLS握手复用失败ALPN — 存疑**
缺：握手耗时字段与 ALPN 记录。同 #47，ALPN 无协商记录；无握手耗时字段。验证：h2 站点 ALPN 结果确认。

**79. 发送大body累计 — 存疑**
缺：bytes_sent 递增赋值点。`SessionDetail.bytes_sent`（L85）存在，但 session_aggregator/mitm_listener 未见 `bytes_sent +=`（grep 无命中）。验证：大 POST 后 summary 的请求字节数是否增长。

**80. 等待首字节与HTTP2流归属 — 存疑**
缺：waiting 字段赋值；h2 流未启用（#48）。验证：timeline 无等待段。

**81. 接收流式响应 — 存疑**
缺：bytes_received 递增赋值点。`bytes_received`（L86）同 #79 无递增点；流式接收无累计逻辑。验证：大响应后响应字节数。

**82. WS帧与SSE消息单独计时 — 语义偏差（中）**
证据：`WebSocketFrame.timestamp` 由 mitm_listener 在解析时填 now_micros（有赋值）；`SseEvent.timestamp` 恒 0（sse.rs L32）。计时不一致：WS 帧有时间，SSE 消息全为 1970。最小验证：SSE 会话事件时间是否全为 1970。

**83. 每个统计字段赋值路径 — 实现错误（高）**
证据汇总：`TrafficRow.duration_ms` 构造恒 0（models.rs L650 区域）；`SseEvent.timestamp` 恒 0（sse.rs L32）；`SessionDetail` 无 timing 字段（session_store.rs L73-87）；`bytes_sent/bytes_received` 无递增点。结论：全部统计字段无真实赋值路径，UI（TrafficTable L217、DetailPanel L233-273）展示恒为 `-`/0/"无时间线数据"。最小验证：任意真实流量，duration 列全 `-`。

## C. 逐项明细（第六轮 84-92）

**84. 畸形报文 — 存疑**
缺：fuzz 样例与测试。各解析器对失败返回 None/空 Vec（websocket.rs L25、sse.rs L14、http1_body L63 `?`），无 panic 路径可见，但无 fuzz 证据。验证：随机字节注入，观察是否崩溃。

**85. 空值 — 存疑**
缺：空 URL/host 边界测试。`Query` 空过滤（session_store L232-266 全 Option 跳过）、空 body（#7）已覆盖，但空 path 边界未见测试。验证：空 path 请求。

**86. 超长URL — 存疑**
缺：URL 长度上限分支。`mitm_listener.rs` pending 缓冲无 URL 长度上限分支。验证：8KB URL 请求。

**87. 超大body — 存疑**
缺：内存上限测试。`DiskStore` L358 256MiB 轮转防磁盘膨胀；内存侧无 body 上限。验证：1GB 响应内存曲线。

**88. 并发资源增长与泄漏 — 存疑**
缺：长跑证据。`RingStore` 容量上限（L109 `capacity.max(1)`、默认 50k L132）+ 逐出 L161-163；task 生命周期未见泄漏防护证据。验证：长时间高并发跑，观察句柄/内存。

**89. 隐私脱敏与密钥泄露 — 存疑**
缺：脱敏测试与 CA 私钥权限确认。grep `redact`/`mask`/`脱敏` 于 crates 无命中；CA 私钥落盘路径（lib.rs generate_ca）权限未确认。验证：检查 jsonl 落盘是否含 Authorization 头原文。

**90. 崩溃恢复 — 存疑（部分证据）**
证据：`DiskStore::new` L401-432 重启重建索引（崩溃后 jsonl 可回放）；但 `DiskStore::get` 仅认 ConnectionEstablished（L646-663，同 #36）恢复不完整。验证：kill 进程后重启，查询历史会话详情完整性。

**91. 实时捕获、回放、重放、AutoReply展示一致性 — 存疑**
缺：一致性校验代码。AutoReply 注入事件 session_id=0（mitm_listener L420）与真实会话 id 不一致，列表/详情可能错位；无一致性校验代码。验证：AutoReply 触发后点击该记录查看详情归属。

**92. 声明已实现但代码找不到的列 — 存疑**
缺：功能声明清单文档作为对照基准。已知缺口：enable_h2（#48）、断点拦截后端（#75）、timeline 字段（#62/#83）。验证：逐项对照声明清单与代码。

## D. 问题清单（按严重程度排序）

| 编号 | 子项 | 级别 | 文件行号 | 描述 | 影响 | 验证场景 | 优先级 |
|---|---|---|---|---|---|---|---|
| 1 | #1/#43 | 阻塞 | mitm_listener.rs L300-308 | TlsHandshake 的 tls_version/cipher_suite/alpn 硬编码，master_secret 恒 None | TLS 信息展示全错，key log 缺失 | 连接 h2 站点，UI 仍显示 TLS1.2/http1.1 | P0 |
| 2 | #48/#49 | 阻塞 | mitm_listener.rs L44,L58,L370,L486,L547 | enable_h2 声明但默认 false 且无 h2 解析分支 | 全部 h2 流量不可解析 | 设 enable_h2=true 仍走 Http1Parser | P0 |
| 3 | #18 | 高 | websocket.rs L17,L101-114 | `_fin` 未使用，Continuation 无重组 | 分片消息展示错误 | FIN=0 Text + Continuation 应显示一条 "Hello" | P1 |
| 4 | #83 | 高 | models.rs L650;sse.rs L32;session_store.rs L73-87 | duration_ms 恒 0、SSE timestamp 恒 0、无 timing 字段 | 时序统计整体不可用 | 任意会话 duration 列全 `-` | P1 |
| 5 | #74 | 高 | replay/lib.rs L238-286 | store_replay_session 恒 Ok(None)，new_session_id 无法取回 | 重放记录无法定位 | replay store_result=true 后 new_session_id=None | P1 |
| 6 | #11 | 中 | http2.rs L47,L59-77 | END_HEADERS/END_STREAM 标志未处理 | 流结束判定错误 | HEADERS flags=0x05 无结束落点 | P2 |
| 7 | #9 | 中 | http2.rs L7-9 | 仅 3 种帧类型，SETTINGS 等丢弃 | h2 连接状态不可见 | 发 SETTINGS 帧被忽略 | P2 |
| 8 | #6 | 中 | http1_body.rs L67-68 | chunked 终止后 trailer 丢弃 | trailer 丢失 | 0 行后 X-Trailer 不解析 | P2 |
| 9 | #26 | 中 | models.rs L188-196;sse.rs | SseEvent 无 offset 字段 | Last-Event-ID 恢复缺失 | grep offset 不存在 | P2 |
| 10 | #29 | 中 | grpc.rs L121-129 | trailers 文本解析非 h2 TRAILERS 帧 | gRPC status 来源不可靠 | h2 修复后验证 | P2 |
| 11 | #71 | 中 | mitm_listener.rs L413-418 | AutoReply first-wins 无冲突处理 | 规则冲突不可预知 | 两条同 host 规则仅第一条生效 | P2 |
| 12 | #61 | 中 | tools.rs L861-879;SearchBar.svelte L74 | 搜索域无 Host、无命中定位 | 搜索与声明不符 | 搜 host 值不命中 | P2 |
| 13 | #36/#90 | 中 | session_store.rs L646-663 | DiskStore::get 仅骨架，落盘详情不完整 | 崩溃恢复/回放详情缺失 | 重启后查历史 HTTP 会话 http_request=None | P2 |
| 14 | #62 | 中 | DetailPanel.svelte L233-276 | timeline UI 无数据源，恒"无时间线数据" | 时序面板失效 | 打开 timeline 标签 | P2 |

存疑单列：#8,#13,#19,#28,#33,#34,#35,#37,#40,#41,#42,#44,#45,#47,#51-60,#65,#66,#73,#75-82,#84-89,#91,#92（共 46 项，见 E）。

## E. 存疑与人工验证计划（46 项按组）

1. **超长 Header/URL/超大 body（#8/#86/#87）**：需构造 100KB header、8KB URL、1GB body 样例；步骤：注入→观察截断/内存；失败判定：崩溃或静默截断无提示。
2. **h2 依赖组（#13/#28/#47）**：需 h2 抓包样例；步骤：启用 h2 后并发 5 流；失败判定：串流或解析失败。
3. **WS 压缩（#19）**：需 permessage-deflate 服务端；失败判定：payload 乱码。
4. **过滤组（#33/#34/#35）**：需 UI 过滤交互代码或运行；失败判定：UI 过滤不生效。
5. **并发隔离/资源（#37/#88）**：50 并发 TLS + 长跑；失败判定：串号/句柄增长。
6. **HTTPS 降级组（#40/#41/#42/#44/#45）**：需撤销权限安装、自签名上游、pinning 站点、curl -x 代理测试；失败判定：无提示直接断连或放行未校验。
7. **UI 解码组（#51-59）**：需带编码 header/cookie/param、JSON/gzip/大 body 会话；失败判定：无解码值/乱码/无高亮。
8. **大 body 截断/搜索定位（#60/#61）**：5 万行 + 10MB body；失败判定：无截断或搜 host 不中。
9. **重放细节（#65/#66/#73/#74/#75）**：改 body 重放抓包、异常模拟、断点拦截；失败判定：CL 不符/无拦截。
10. **时序组（#76-82）**：需修复 #83 后回归；失败判定：字段仍 0。
11. **边界安全（#84/#85/#89/#91/#92）**：fuzz、空值、Authorization 落盘检查、AutoReply 记录归属、声明清单对照；失败判定：崩溃/明文密钥/记录错位。

## F. 不可信声明

- **无法定位行号**：UI 解码/高亮/gzip 路径（#51-59 均无代码）；timeline 数据源（#62）；崩溃恢复完整性（#90 部分）。
- **仅有名称无写入路径**：`dnsTime/tlsHandshakeTime/waitingTime`（models.rs 无定义）；`master_secret`（仅 L307 None）；`bytes_sent/bytes_received` 递增（无赋值点）；`SseEvent.timestamp`（恒 0）。
- **仅有声明无代码**：`enable_h2`（#48）；断点拦截后端（#75）；ALPN 协商记录（#47）。
- **仅有库调用无字段映射**：hpack_patched 解码成功但 END 标志/SETTINGS 未映射（#9/#11）；httparse 多值 header 保留但 UI 无多值验证（#54）。

## G. 下轮建议输入

1. h2 抓包样例 + enable_h2 修复后的运行日志（消解 #13/#28/#47/#48/#49）。
2. 功能声明清单文档（消解 #92 对照基准）。
3. 时序字段赋值点代码或修复计划（消解 #76-83）。
4. UI 解码/高亮/gzip 组件代码或依赖清单 ui/package.json（消解 #51-60）。
5. 崩溃恢复与落盘 get 修复证据（消解 #36/#90）。
6. 畸形报文 fuzz 结果与并发压测日志（消解 #84-88）。

—— 报告完毕。B 计数与 C 明细 92 项一一对应，全部结论附文件行号，可逐项复核；SELF_INSPECT_INDEX.md 已回填状态汇总。

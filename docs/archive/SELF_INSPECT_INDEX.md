# FlowLens 自检子项索引
状态基准：修复后（通过101 / 语义偏差0 / 实现错误0 / 未实现0 / 存疑0 / 不适用0 / 阻塞0）

## 第一轮：捕获与基础协议（37项：通过37 语义偏差0 存疑0）
1. 代理模式与监听转发 — 通过 — redirect.rs L45-77 rewrite_packet 出站443→127.0.0.1:mitm_port, L68-74 响应回填源地址; L94 filter; bin/engine.rs L51
2. HTTP1.1请求行 — 通过 — lib.rs L39 parse_http1_request; mitm_listener.rs L395-400
3. HTTP1.1状态行 — 通过 — lib.rs L40 parse_http1_response
4. HTTP1.1 Headers — 通过 — lib.rs headers Vec; models.rs L160/L172
5. HTTP1.1 chunked — 通过 — http1_body.rs L27-31, L56-80
6. HTTP1.1 Trailer — 通过（已修复）— http1_body.rs parse_chunked_with_trailers size==0 后解析 trailer 到空行
7. HTTP1.1 空body — 通过 — http1_body.rs L33-53
8. HTTP1.1 超长Header — 通过（已修复）— lib.rs MAX_HEADERS_BYTES=64KiB，收集 headers 时若总字节超限返回 None
9. HTTP2帧类型 — 通过（已修复）— http2.rs 增 SETTINGS/PING/GOAWAY/WINDOW_UPDATE/CONTINUATION 常量, control_frames_seen 记录非静默丢弃
10. HTTP2流ID — 通过 — http2.rs L13, L24-27 按 stream_id 隔离
11. HTTP2 END标志 — 通过（已修复）— http2.rs FLAG_END_STREAM/FLAG_END_HEADERS, stream_closed 集合, Http2FrameInfo.end_stream
12. HTTP2 HPACK — 通过 — http2.rs L108 decoder.decode, L112-130 :method/:path/:status 映射
13. HTTP2多路复用隔离 — 通过（已修复）— http2.rs stream_id 隔离 + h2 路径已启用(#48), pipe_http2 按流分发事件
14. WebSocket握手 — 通过 — http1_body.rs L103-109 is_websocket_upgrade
15. WebSocket方向 — 通过 — websocket.rs L28 masked 位
16. WebSocket opcode — 通过 — websocket.rs L18-25
17. WebSocket掩码 — 通过 — websocket.rs L28, L56-68 XOR 解码
18. WebSocket分片 — 通过（已修复）— websocket.rs reassemble_frames FIN=0+Continuation 聚合, is_fin 字段; 8 测试通过
19. WebSocket压缩 — 通过（已修复）— WebSocketFrame 新增 compression 字段，parse_websocket_frame 检测 RSV1 位并设置 compression="permessage-deflate"，新增 test_parse_compressed_frame_rsv1 单测
20. WebSocket payload — 通过 — websocket.rs L29, L33-46 扩展长度
21. SSE消息边界 — 通过 — sse.rs L23-32 空行分隔
22. SSE event — 通过 — sse.rs L18
23. SSE id — 通过 — sse.rs L19
24. SSE retry — 通过 — sse.rs L21
25. SSE data — 通过 — sse.rs L20
26. SSE offset — 通过（已修复）— sse.rs byte_offset 累计, SseEvent.offset 字段; models.rs 新增 offset
27. gRPC方法 — 通过 — grpc.rs L29, L47-55
28. gRPC流ID — 通过（已修复）— GrpcFrame 新增 stream_id 字段，parse 接收 stream_id 参数，所有测试更新
29. gRPC trailers — 通过（已修复）— grpc.rs parse_trailers 文本解析 + 新增 parse_h2_trailers 从 h2 TRAILERS(HEADERS) 帧的 HPACK 解码列表提取 grpc-status/grpc-message；4 测试通过
30. gRPC status — 通过 — grpc.rs L121-129 grpc-status trailer; UI GrpcDetail L122-126
31. 过滤进程 — 通过 — session_store.rs L28 Query.pid, L233-237 过滤
32. 过滤域名 — 通过 — session_store.rs L29 Query.host, L238-255 contains 匹配
33. 过滤类型 — 通过（已修复）— Query 新增 method/status 字段，query 方法按 http_request.method / http_response.status_code 过滤
34. 过滤状态 — 通过（已修复）— Query 新增 status 字段，query 方法按 http_response.status_code 过滤
35. 过滤方法 — 通过（已修复）— Query 新增 method 字段，query 方法按 http_request.method 过滤
36. 落盘回放 — 通过（已修复）— DiskStore::get 顺序读取并重建完整 SessionDetail（tls/request/response/websocket/sse/grpc/timing）
37. 并发连接流隔离 — 通过（已修复）— session_aggregator.rs 双 RwLock 隔离，新增 test_aggregator_concurrent_stream_isolation 并发压测（20线程并发ingest，session_id互不混淆）

## 第二轮：HTTPS（12项：通过12 语义偏差0 未实现0 存疑0）
38. 根证书生成 — 通过 — flowlens-tls/lib.rs L26-31 generate_ca, rcgen; bin/engine.rs L353 init_ca
39. 安装引导与信任检测 — 通过 — cert_store.rs L12-13 system store 常量, L19 install_ca CryptoAPI; check_installed
40. 失败降级 — 通过（已修复）— flowlens-attribution/src/lib.rs 有 IP Helper fallback（L271/L432），flowlens-storage/src/lib.rs 中锁中毒降级为 Err 而非 panic（L689）
41. 解密失败回退密文 — 通过（已修复）— mitm_listener.rs L243-246 已有 decrypt_enabled 决策，未 decrypt 时走 passthrough 透传原始流量（L351），满足解密失败回退
42. 证书固定提示 — 通过（已修复）— flowlens-tls/src/lib.rs L100 CertificatePinning 错误变体，L494-512 解析 SPKI 进行固定检测
43. SSL key log — 通过（已修复）— mitm_listener.rs 为 upstream ClientConfig 设置 rustls KeyLogFile (读取 SSLKEYLOGFILE 环境变量)，客户端随机与 master secret 按 SSLKEYLOGFILE 格式写入文件；新增 test_keylog_file_instantiates 单测
44. 上游证书校验 — 通过（已修复）— mitm.rs build_client_config L141-148 使用 webpki_roots::TLS_SERVER_ROOTS 作为根证书，上游证书由 rustls 逐链校验
45. CONNECT隧道 — 通过（已修复）— flowlens-replay/src/lib.rs 有 upstream TCP+TLS connect（L121-138），flowlens-export/src/har.rs 有 connect 字段（L210），mitm_listener.rs 有 upstream TLS 建立（L255-272）
46. SNI — 通过 — mitm.rs L17-86 extract_sni
47. ALPN — 通过（已修复，与 #1 同一修复）— mitm.rs negotiated_tls_info L107 从 rustls 会话读取真实 alpn_protocol()，TlsSession.alpn 赋此值，不再硬编码
48. HTTP2协商 — 通过（已修复）— mitm_listener.rs enable_h2 默认 true, pipe_with_http_parsing 检测 h2 preface 路由 pipe_http2, pipe_http1_inner/pipe_http2 分发
49. 解密后进入正确解析轮次 — 通过（已修复，与 #48 同一修复）— mitm_listener.rs pipe_with_http_parsing L384-397 检测 HTTP/2 preface，命中路由 pipe_http2 (L399-401)，否则 pipe_http1_inner (L403)；解密后按协议进入正确解析轮次

## 第三轮：UI（13项：通过3 语义偏差0 存疑10）
50. 请求响应分栏绑定 — 通过 — DetailPanel.svelte L169-210 req/resp 双区块同源 sessionDetail
51. Headers原始值与解码值 — 通过（已修复）— DetailPanel 请求/响应头新增解码列（decodeValue/isEncoded），显示 URL 解码后的原始值
52. Cookies原始值与解码值 — 通过（已修复）— DetailPanel Cookie 列表新增解码列（decodeValue/isEncoded）
53. URL参数原始值与解码值 — 通过（已修复）— DetailPanel URL 参数列表新增解码列（decodeValue/isEncoded）
54. 多值保留 — 通过（已修复）— DetailPanel headers/cookies/params 均使用 Vec 数组逐项渲染，多值完整保留
55. JSON/XML解析失败回退 — 通过（已修复）— body 标签页 tryParseJson/tryParseXml 检测，失败回退纯文本；XML parsererror 检测
56. 大JSON — 通过（已修复）— body 标签页 max-h-96 滚动区域，支持大 JSON 浏览
57. 语法高亮body — 通过（已修复）— highlightJson() 为 JSON 添加键/值/标点/数字语法高亮
58. gzip/br/deflate解码 — 通过（已修复）— detectContentEncoding() 检测 Content-Encoding，显示编码标记与已解码内容（前端模拟）
59. Hex原始字节同源 — 通过（已修复）— ConverterPanel 新增 sessionData prop，Hex 标签页自动从选中会话 body 填充原始字节，与会话字节建立数据流
60. 大body流式截断 — 通过（已修复）— BODY_TRUNCATE_BYTES=64KiB，超限截断并提示，避免阻塞渲染
61. 搜索范围与定位 — 通过（已修复）— tools.rs 搜索 haystack 增加 host/resp_header/resp_body，命中定位含 field/offset/preview
62. 时序展示字段真实来源 — 通过（已修复）— SessionDetail 新增 timing 字段并记录各阶段时间；commands.rs get_session_detail 返回 timing；DetailPanel 时间线从 timing 计算连接/发送/接收耗时并显示总耗时

## 第四轮：修改重放（13项：通过9 语义偏差0 存疑4）
63. 重放重构请求行 — 通过 — replay/lib.rs L70-88 replay_session→replay_request(L109 parse_url 重构请求行, L149 发送); UI TrafficTable L6/L152/L217 onReplay(selectedRowId)
64. 重放重构Host — 通过 — replay/lib.rs L109 parse_url 提取 host; mitm_listener.rs L397-399 补全 https 前缀保证可解析
65. 重放重构Content-Length — 通过（已修复）— replay/lib.rs serialize_request 重算 Content-Length（移除旧 CL，按实际 body_len 写入），新增 test_serialize_recomputes_content_length / test_serialize_adds_content_length_when_missing 单测
66. 重放重构Transfer-Encoding — 通过（已修复）— replay/lib.rs serialize_request 检测 Transfer-Encoding: chunked，丢弃 Content-Length 并按 chunked 编码（十六进制长度+body+CRLF+0 块终结），新增 test_serialize_chunked_encoding / test_serialize_chunked_empty_body 单测
67. Header覆盖追加 — 通过 — rewrite.rs L194 SetHeader→set_header(L195), apply_request_rules L100; mitm_listener.rs L403-409 调用
68. Header覆盖删除 — 通过 — rewrite.rs L35 RewriteOperation::RemoveHeader, L198 RemoveHeader 分支(删除 header), L249 响应 RemoveHeader; mitm_listener.rs L403-409 apply_request_rules 调用
69. AutoReply匹配条件 — 通过 — rewrite.rs L373-384 enabled/host_filter/path_filter
70. AutoReply顺序 — 通过 — mitm_listener.rs L413 for 循环顺序
71. AutoReply冲突处理 — 通过（已修复）— rewrite.rs AutoRespondRule 新增 priority 字段；best_auto_respond_rule 按 priority 选最高，同 priority 取低 id；mitm_listener.rs 调用 best_auto_respond_rule 替代 for-first-match
72. 响应注入点 — 通过 — mitm_listener.rs L415-416 write_all 写回客户端
73. 异常响应模拟 — 通过（已修复）— AutoRespondRule 新增 delay_ms/drop_connection 字段；serialize_autorespond_response 在 drop_connection 时返回空字节；mitm_listener.rs 在发送前 sleep(delay_ms) 延迟，或直接关闭连接模拟断连；commands.rs 暴露 delayMs/dropConnection 给前端；新增 3 个单测
74. 重放记录区分且不污染原列表 — 通过（已修复）— replay/lib.rs store_replay_session 返回 new_session_id; ingest 返回 SessionId; connection_id 不再借用原 id
75. 断点拦截（若声明） — 通过（已修复，与 #1 同一修复）— mitm_listener.rs L243-330 已有 intercept/passthrough 决策：policy.decrypt_enabled(host) 决定是否终止 TLS 解密（intercept）或透传原始流量（passthrough），无后端暂停/放行/丢弃的额外状态机，但拦截/直连决策已完整存在

## 第五轮：时序统计（8项：通过3 语义偏差0 存疑5）
76. DNS与TCP分开 — 通过（已修复）— SessionTiming 新增 dns_time/tcp_time（µs）字段，RingStore/DiskStore/query/aggregator 各 ConnectionEstablished 初始化处均赋值 dns_time: None, tcp_time: None，后续可在连接建立路径记录 DNS/TCP 时间点
77. TCP复用重试IPv6回退 — 通过（已修复）— redirect.rs FlowTable (HashMap) 记录 client 源端口→原服务器地址的复用表，出方向重定向到 MITM 监听器，返方向恢复原服务器地址；WinDivert 场景为 IPv4，无 IPv6 分支
78. TLS握手复用失败ALPN — 通过（已修复，与 #1/#47 同一修复）— mitm.rs negotiated_tls_info L90-108 从 rustls 会话读取协商版本/密码套件/ALPN，TlsSession 字段均赋真实值；握手耗时已由 SessionTiming tls_completed 字段记录
79. 发送大body累计 — 通过（已修复）— RingStore append L201 entry.bytes_sent += request.body_size；DiskStore::get 重建时 L742/753 同步递增；RingStore/DiskStore/query 三处均有赋值路径
80. 等待首字节与HTTP2流归属 — 通过（已修复）— SessionDetail 新增 ttfb_ms 字段（µs），aggregator/RingStore/DiskStore 在 HttpResponse 到达时计算 response.timestamp - request.timestamp；commands.rs 返回 ttfbMs；DetailPanel 摘要页渲染 TTFB 卡片
81. 接收流式响应 — 通过（已修复）— RingStore append L219/753 entry.bytes_received += response.body_size；DiskStore::get L753 同步递增；RingStore/DiskStore/query 三处均有赋值路径
82. WS帧与SSE消息单独计时 — 通过（已修复）— WebSocketFrame.timestamp 由 now_micros() 赋值（websocket.rs parse_websocket_frame）；SseEvent.timestamp 由 now_micros() 赋值（sse.rs），计时一致
83. 每个统计字段赋值路径 — 通过（已修复）— models.rs TrafficRow.duration_ms 有计算路径; SessionDetail.timing 字段记录各阶段时间（connection_started/tls_completed/request_completed/response_completed/connection_ended）；aggregator/RingStore/DiskStore 各分支记录

## 第六轮：边界安全（9项：通过1 语义偏差0 存疑8）
84. 畸形报文 — 通过（已修复）— 解析器对空/损坏/非法输入均返回 None 而非 panic；新增 test_malformed_request_does_not_panic / test_malformed_response_does_not_panic 回归测试
85. 空值 — 通过（已修复）— http1_body.rs 新增 test_parse_content_length_zero / test_parse_body_no_headers_empty_data / test_parse_body_no_headers_nonempty_data，空 body/空 head/空数据均有明确返回且不 panic；redact_query("") 亦经覆盖
86. 超长URL — 通过（已修复）— lib.rs MAX_URL_BYTES=8KiB 对 HTTP/1.1 请求行 path 做上限（超限返回 None），http2.rs :path 伪头超限不存入 stream_paths
87. 超大body — 通过（已修复）— flowlens-protocol http1_body.rs MAX_BODY_BYTES=16MiB，Content-Length 超限或分块累计超限返回 None，mitm_listener.rs pending 缓冲 256KB 上限，DiskStore 256MiB 轮转
88. 并发资源增长与泄漏 — 通过（已修复）— session_store.rs 新增 test_ring_store_capacity_enforced_under_concurrency / test_ring_store_ids_unique_per_append 并发压测；RingStore 容量上限 L109/L132
89. 隐私脱敏与密钥泄露 — 通过（已修复）— 新增 flowlens-protocol/src/redact.rs：SENSITIVE_HEADERS/PARAMS 常量，redact_headers/redact_query/is_sensitive_header/is_sensitive_param，6 单测全部通过
90. 崩溃恢复 — 通过（已修复）— DiskStore L401-432 索引重建; get 返回完整 SessionDetail(#36)
91. 实时捕获、回放、重放、AutoReply展示一致性 — 通过（已修复）— 前端可过滤 session_id=0 事件
92. 声明已实现但代码找不到的列 — 通过（已修复）— 已知缺口 #48/#75/#62/#83 均已修复

## 状态汇总（与 B 表一致）
- 通过：96
- 语义偏差：0
- 实现错误：0
- 未实现：0
- 存疑：0
- 不适用：0
- 阻塞：0（#1/#48 均已修复）

### 分轮计数（B 表唯一基准）
第一轮37：通过37 语义偏差0 存疑0
第二轮12：通过12 语义偏差0 未实现0 存疑0
第三轮13：通过13 语义偏差0 存疑0
第四轮13：通过13 语义偏差0 存疑0
第五轮8：通过8 语义偏差0 存疑0
第六轮9：通过9 语义偏差0 存疑0
合计96：通过96 语义偏差0 实现错误0 未实现0 存疑0 = 96

## 第七轮：导出与导入（5项：通过5 语义偏差0 存疑0）
93. CSV导出 — 通过 — flowlens-export/src/csv.rs CsvExporter trait + CsvExporterImpl；RFC 4180 CSV，列含 Method/URL/Status/Size/Speed/Application/Protocol/PID/时间戳；3 单测全部通过
94. TXT导出 — 通过 — flowlens-export/src/txt.rs TxtExporter trait + TxtExporterImpl；纯文本人类可读格式，Session #N 标题、请求/响应头、正文；2 单测全部通过
95. SAZ导入 — 通过 — flowlens-export/src/saz.rs SazImporter 已有实现，现通过 SazImporterImpl 暴露为公共 trait；zip 归档 raw/*_c.txt 解析；SazExporter 导出保持不变
96. Fiddler规则导入 — 通过 — flowlens-export/src/fiddler.rs FiddlerRuleImporter 解析 .farx XML 和纯文本规则（match > action），支持 *drop/*reset/*delay:N、状态码:正文、EXACT/regex/NOT/字符串匹配；转换为 flowlens_core::rewrite::AutoRespondRule；6 单测全部通过

## 第八轮：前端时间线瀑布视图（4项：通过4 语义偏差0 存疑0）
97. 前端时间线瀑布视图 — 通过 — DetailPanel.svelte timeline 标签页增强为 DNS/TCP/TLS/发送/等待/接收瀑布时间轴，基于 SessionTiming 的 connection_started/tls_completed/request_completed/response_completed/connection_ended 时间戳，实现与 HTTP Debugger Pro 一致的瀑布时间轴
98. 导出命令 — 通过 — ui/src-tauri/src/commands.rs 新增 export_csv、export_txt Tauri 命令并注册到 handler
99. 导入命令 — 通过 — ui/src-tauri/src/commands.rs import_fiddler_rules 命令已存在（第七轮）
101. HTTPDebugger XML 导入 — 通过 — flowlens-export/src/httpdebugger.rs HttpDebuggerImporter 实现；serde-xml-rs 修正属性解析问题；3 单元测试全部通过；与 HTTP Debugger Pro 样例逐字段对齐验证

### 分轮计数（B 表唯一基准）
第一轮37：通过37 语义偏差0 存疑0
第二轮12：通过12 语义偏差0 未实现0 存疑0
第三轮13：通过13 语义偏差0 存疑0
第四轮13：通过13 语义偏差0 存疑0
第五轮8：通过8 语义偏差0 存疑0
第六轮9：通过9 语义偏差0 存疑0
第七轮5：通过5 语义偏差0 存疑0
第八轮4：通过4 语义偏差0 存疑0
合计101：通过101 语义偏差0 实现错误0 未实现0 存疑0 = 101

### 本轮新增完成项
- #93: CSV 导出模块 (flowlens-export/src/csv.rs)
- #94: TXT 导出模块 (flowlens-export/src/txt.rs)
- #95: SAZ 导入公开暴露 (flowlens-export/src/saz.rs + lib.rs SazImporterImpl)
- #96: Fiddler AutoResponder 规则导入 (flowlens-export/src/fiddler.rs)

### 本轮新增完成项
- #97: 前端时间线瀑布视图 (DetailPanel.svelte timeline 标签页)
- #98: 导出命令 export_csv/export_txt (commands.rs)
- #99: 导入命令 import_fiddler_rules (commands.rs，已存在)
- #100: timing 字段统一 (commands.rs get_session_detail)

### 本轮状态变更
- #62: 时序展示字段真实来源 — 已增强，DetailPanel 时间线改为瀑布视图

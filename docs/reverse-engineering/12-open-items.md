# 12 未决项与下一批次

> 第三轮（本轮）已解决 WS 帧长度、settings 基目录、X-EXHDR-REQUEST、CBOR 误判、CreateProcess 机制、引擎停止、IPC 控制块字段、gRPC :path 解析。剩余项均标注"静态不可判/需动态"并给证据位置。

## A. 已解决（累计）

| # | 项 | 结论 | 证据 |
|---|---|---|---|
| R1 | 服务入口/ServiceMain/SCM | wmain 0x484620 → StartServiceCtrlDispatcherA → ServiceMain 0x4844B0 → Handler 0x4843D0；/install /remove /run | `_raw/svcmain_capstone.asm`、`svc_lifecycle.asm` |
| R2 | IPC 超时常量 | 24320 B 块；500 ms/槽；30000 ms 总超时；WAIT_OBJECT_0/ABANDONED 接受，TIMEOUT 重试 | `_raw/ipc_writer_capstone.asm` |
| R3 | 六类规则 | HttpFilter/AutoResponder/HostRedirector/HttpModifier/TcpRedirector/Highlighting + 字段 | `_raw/rules_region.asm`、`09` |
| R4 | `off_759614` | 内联字符串 "Tag"（注册表值名） | `get_bytes(0x759614)` |
| R5 | `off_75CC14` 区域 | 二进制描述符（含 "RSA" 类型串），非配置名 | `get_bytes(0x75CC10)` |
| R6 | 配置 Schema | `%ProgramData%\HTTPDebuggerPro\settings.xml`、XML 键、规则字段、进程排除表 | `09` |
| R7 | WS 帧长度 | RFC 6455 7/16/64 位；上限 **0x7FFFFFFF**；非最小编码拒绝；+4 溢出拒绝 | `_raw/ws_check.asm` |
| R8 | settings 基目录 | `SHGetFolderPathA(CSIDL_COMMON_APPDATA=0x23)` → `%ProgramData%` | `_raw/settings_base.asm` |
| R9 | `X-EXHDR-REQUEST` | 内部标记头，携带原始请求行/头快照（0x44FB70 构造，模板 `unk_75DDA8`） | `_raw/xexhdr_code.asm` |
| R10 | CBOR 断言 | **无 CBOR**（全二进制无 "cbor" 串）；0x450E70 为 WS 长度 varint 解析器 | `list_strings_filter("cbor")`、`ws_check.asm` |
| R11 | CreateProcessW | `sub_4DBE90` = 隐藏窗口同步子进程（CREATE_NO_WINDOW=8，等待结束）；调用者 `sub_4DBF20` 动态拼命令行 | `decomp/4DBE90`（RPC 输出）、`_raw/proc_cmd.asm` |
| R12 | 引擎停止 0x48C160 | 锁 `stru_854B1C` → 销毁会话表（0x854D10 树/链）→ 释放 | `_raw/engine_stop.asm` |
| R13 | IPC 控制块 | 映射头 v9[0]=槽数、**[1]=写位置、[2]=读位置**、[5]=槽数副本、[6]=槽大小、[7]=总字节；写方比较两位置，复制后更新 | `_raw/ring_write.asm`、`ring_head_cap.asm` |
| R14 | gRPC `:path` | 0x48A1B0 解析 h2 伪头 `:path`（0x834908），service/method 由此派生 | `_raw/grpc_framing_cap.asm` |
| R15 | gRPC 消息帧 | 1B 压缩标志(0/1) + 4B 大端长度(≤0x7FFFFFFF) + payload；记录 0x148B；流块 0x5E00 | `_raw/grpc_framing_real.asm` |
| R16 | 槽复制/发布 | 0x454990 槽查找（12B 描述数组 +0x40）；0x454AB0 核心写；0x454C10 `lock cmpxchg` 发布 | `_raw/slot_copy.asm` |
| R17 | 序列化器调用上下文 | 发送函数 0x48F71C/0x48FC7C；调用点 0x48FB6F/0x49019F；a1=*(响应)，a3=响应，a4=事务 | `_raw/tx_sender1_cap.asm` |
| R18 | SSE 归属 | Svc 仅做内容类型识别，逐事件切分不在 Svc（无解析串） | `strings.txt`、全文检索 |

## B. 剩余项（静态已尽，标注边界）

| # | 项 | 状态 | 证据/定位 |
|---|---|---|---|
| B1a | Timings 6 个 u64 的语义标签 | **已闭合（负证据）**：Svc 内该 JSON/Timings 路径为**死代码**（0x45F510/0x48F71C/0x48FC7C/0x4C48C0 均 0 引用；对照组 0x48B560 可正常找到调用点）；标签属 UI 批次 | `06` §3.1 |
| B4 | gRPC 5 字节消息前缀 | **已解决**：1B 压缩标志（仅 0/1）+ 4B 大端长度（≤0x7FFFFFFF）+ payload；记录 0x148 字节；流块 0x5E00 | `_raw/grpc_framing_real.asm`（0x492CD0/0x492EF7） |
| B5 | SSE 逐事件 offset | **Svc 内不存在**：无 SSE 解析字符串/表（仅 `text/event-stream` 内容类型 token，0x830C88 表项）；逐事件切分属 UI/前端 | `strings.txt`（0x834954）、全文无 "data:"/"event:" 解析串 |
| B11 | 槽复制 loc_454990 | **已解决**：偏移/粒度求索引 → 12B 槽描述（+4 数据指针）→ 原子等待辅助 | `_raw/slot_copy.asm` |
| B12 | 写包装 0x454C10 | **已解决**：调 0x454AB0 写入 → `lock cmpxchg [pos],1` 原子发布 → 按 `index×slot_size` 定位 | `_raw/slot_copy.asm` |
| B13 | CreateProcess 命令行 | **已解决**：`nss\certutil -A -t "TCu" -i "<cert>" -n "<name>" -d "<db>"`；SQL 分支 `-d sql:"..." -f pwfile`；隐藏窗口同步执行 | `_raw/strings_probe.txt`、`proc_full.asm`、`proc_cmd2.asm` |
| B14 | varint 解析器调用者 | 无直接 xref（函数指针）；但已确认其为 WS 帧长解析（0x450EA0 区），与 gRPC 固定 5 字节前缀无关 | `_raw/ws_check.asm`、`grpc_framing_real.asm` |

> 说明：B1a 已用**负证据闭合**——Svc 内 JSON/Timings 路径（0x45F510/0x48F71C/0x48FC7C/0x4C48C0）全为零引用（对照 0x48B560 能正常找到调用点），判定为不可达死代码；6 个值的标签映射属于 UI 批次，Svc 侧不存在可断点的活路径。

## C. 下一批次（不同二进制）

| # | 目标 | 目的 |
|---|---|---|
| C1 | `HTTPDebuggerMcp.exe` | MCP 中继协议、单客户端/同账户 |
| C2 | `HTTPDebuggerUI.exe` | 8 个 MCP 工具 schema、脱敏、会话索引、HAR |
| C3 | `HTTPDebuggerBrowser.dll` | 浏览器集成 |
| C4 | `drv2\x64\netfilter2.sys` | 存档（nfapi 公开文档覆盖） |

## D. 说明

- 静态分析已把可判定的应用语义全部落档；剩余项集中在"需要动态运行才能确定的语义标签/运行时值"。
- 所有 capstone 反汇编证据在 `_raw/`，可重跑 `capstone_*.py` 复核。

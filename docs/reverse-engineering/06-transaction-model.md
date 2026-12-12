# 06 事务模型（JSON Schema 与结构偏移）

## 1. 序列化函数

- 位置：`0x45F510 – 0x4605C0`（IDA 未自动定义，已用 `add_func(0x45F510,0x4605C0)` 界定；反汇编证据见 `_raw/decomp/` 及 `_raw/ida_disasm.txt`）。
- 函数形式：MSVC SEH 大栈帧（`sub esp, 86Ch`），输出到 `std::ostringstream` 类对象（`[ebp-0ECh]`）。
- 字段写入模式：
  - 整型字段：`sub_45F400(key, value)`；
  - 64 位/长整型：`sub_45F440(key, value)`；
  - 字符串字段：`loc_45F290(key, &std_string)`。

## 2. 字段表（23 字段，已验证）

`tx` = 事务对象（`edi`）；`resp` = 响应对象（`ebx`）；字符串成员均为 MSVC x86 `std::string`（24 字节）。

| # | JSON 字段 | 来源 | 类型 | 证据地址 |
|---|---|---|---|---|
| 1 | `Status` | resp+0x50 | string | 0x45FEFC |
| 2 | `User` | tx+0x54 | string | 0x45FF13 |
| 3 | `IpAddr` | tx+0x8C | string | 0x45FF44 |
| 4 | `Is64Bit` | tx+0x84 | int/bool | 0x45FF5E |
| 5 | `IsClient` | tx+0x88 | int/bool | 0x45FF77 |
| 6 | `Timings` | 构造（冒号连接数值序列） | string | 0x4600D8 |
| 7 | `RequestRawSize` | tx+0xE8 | u32 | 0x46012A |
| 8 | `RequestUnzipSize` | tx+0xEC | u32 | 0x460143 |
| 9 | `ResponseRawSize` | resp+0x80 | u32 | 0x46015C |
| 10 | `ResponseUnzipSize` | resp+0x84 | u32 | 0x460175 |
| 11 | `ProtocolVersion` | tx+0xAC | u32 | 0x46018E |
| 12 | `ConnectionId` | tx+0xA8 | u32 | 0x4601A7 |
| 13 | `StreamId` | 局部计算 | u32 | 0x4601C0 |
| 14 | `NegotiatedAlpn` | tx+0xF4 | std::string | 0x4601D6 |
| 15 | `IsGrpc` | tx+0x10C | int/bool | 0x4601F0 |
| 16 | `GrpcService` | tx+0x110 | std::string | 0x460209 |
| 17 | `GrpcMethod` | tx+0x128 | std::string | 0x460223 |
| 18 | `GrpcStatus` | resp+0x90 | string | 0x46023D |
| 19 | `GrpcMessage` | resp+0xA8 | std::string | 0x460257 |
| 20 | `GrpcEncoding` | tx+0x140 | std::string | 0x460271 |
| 21 | `GrpcAcceptEncoding` | tx+0x158 | std::string | 0x46028B |
| 22 | `RequestMessageCount` | tx+0x188 | u32 | 0x4602A5 |
| 23 | `ResponseMessageCount` | resp+0xF0 | u32 | 0x4602BE |

### 布局推断

- `NegotiatedAlpn`(0xF4) + 24 → 0x10C，恰为 `IsGrpc`；`GrpcService`(0x110)+24 → 0x128；`GrpcMethod`(0x128)+24 → 0x140；`GrpcEncoding`(0x140)+24 → 0x158；`GrpcAcceptEncoding`(0x158)+24 → 0x170 —— 与 MSVC `std::string` 24 字节布局完全吻合（高置信）。
- `RequestMessageCount` 在 0x188、`ResponseMessageCount` 在 resp+0xF0。
- `Status` 在响应对象（resp+0x50）→ 状态行属于响应侧。

## 3. Timings（表示已验证；**该 JSON 路径为死代码**，负证据充分）

- 序列化：**6 个 64 位值**（12 dword，`esi+0x00/0x08/…/0x28`）以 `":"` 连接后写 `Timings` 键（0x45FF9B–0x4600E2）。
- 来源：序列化器 `a1 = *(响应对象)` —— 响应对象偏移 0 持有指向计时块的指针；调用点 0x48FB6F / 0x49019F（函数 0x48F71C / 0x48FC7C）。
- 时间基准：`QueryPerformanceCounter` + 频率换算为 64 位毫秒值（0x48D6D9 区）。

### 3.1 可达性验证（负证据，本轮）

对整份映像做 `E8/E9` 调用/跳转扫描与 4 字节数据引用扫描：

| 目标 | 结果 |
|---|---|
| `0x45F510`（序列化器） | 仅 0x48FB6F/0x49019F 两个调用点（均位于下列函数内） |
| `0x48F71C` / `0x48FC7C`（发送函数） | **0 个调用、0 个跳转、0 个数据引用** |
| `0x4C48C0`（计时记录函数） | **0 个引用** |
| 对照：`0x48B560`（引擎启动） | 找到 0x484549、0x4849EF 两个调用点（方法有效性证明） |

**结论（已验证）**：发送函数及其内部的 JSON 序列化器在本版本中**不可达（死代码）**；因此该 `Timings` JSON 不是运行时活路径。服务实际发给 UI 的事务数据走二进制 IPC 记录（0x451B00 环写），JSON 组装应在 **UI 侧**（`HTTPDebuggerUI.exe`）完成。

**对 B1a 的含义**：6 个值的标签无法通过断点 0x48D6D9/0x45F510 获得（断点永不触发）；标签属于 **UI 批次**的职责。Svc 侧不再有需要动态确认的 Timings 逻辑。

### 3.2 旧动态流程（保留供参考，已判定不适用）

~~断点 0x48D6D9 / 0x45F510 / 0x451B00~~ —— 因目标代码不可达，该流程取消。

## 4. 截断策略（已验证）

`sub_487770`（0x487770）：

- 当发送到 IPC 前字符串被截断，记录：
  `"HTTP transaction strings truncated before IPC send. type=%d, originalSize=%d, finalSize=%d"`；
- 日志**限频 30,000 ms**（`GetTickCount` 差值 < 0x7530 不记录）。

**规格断言**：事务发往 UI 的 JSON 受 IPC 槽大小（24,576 字节，见 `07-ipc.md`）约束，超长头/体被截断并限频告警。

## 5. 关联的响应字段

- `ResponseHeader`（0x832DC8）、`RequestHeaders`/`ResponseHeaders`（0x832EB/…）、`ModifyHeaders`（0x832E9C）为头相关键/结构名（引用位置在未识别函数区，映射待补）。
- `:method`（h2 伪头）与 `x-exhdr-method`、`X-EXHDR-RAW-CONTENT-SIZE`/`x-exhdr-raw-content-size` 为内部伪头（见 `04-protocol-filters.md`）。

### 5.1 `X-EXHDR-REQUEST` 语义（本轮验证）

- 由 HTTPFilter（`sub_4EF6A0`，引用点 0x4EF795）构造：
  `sub_44FB70("X-EXHDR-REQUEST", unk_75DDA8, <请求头快照>)`，随后追加请求信息（`loc_44F5E0`）。
- 结论：它是**内部标记头**，用于在过滤器链中携带原始请求行/头快照（便于事务归属与重放），不是发往上游的公开头；WS 升级路径（`sub_526A00`，引用点 0x526A78）也使用同一标记。
- 证据：`_raw/xexhdr_code.asm`。

### 5.2 关于 CBOR（更正）

- 全二进制**无 "cbor" 字符串**；0x450E70 区域的 varint/“最小字节”校验实际属于 **WebSocket 帧长度解析器**（见 `04-protocol-filters.md` §4.2），不是 CBOR。
- 证据：`list_strings_filter("cbor")` 返回空；`_raw/ws_check.asm`。

## 6. 每事务消息计数

- gRPC 请求/响应消息计数分别写入 `RequestMessageCount`/`ResponseMessageCount`；
- `RequestUnzipSize`/`ResponseUnzipSize` 与 zlib/zstd 解压路径关联（`ZSTD_buildSeqTable` 等）。

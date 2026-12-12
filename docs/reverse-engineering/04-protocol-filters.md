# 04 协议过滤器框架与各协议处理

## 1. 框架总览

ProtocolFilters（netfilters.com 通用框架）在本二进制中以静态链接形式存在，RTTI 类清单：

| 类别 | 类 |
|---|---|
| 对象/流 | `PFObject`、`PFObjectImpl`、`PFStream`、`MFStream`、`IOB`、`MemoryStream`、`FileStream`、`PFHeader` |
| 代理 | `Proxy`、`ProxySession`、`ProxyFilter`、`RawFilter` |
| 协议 | `IFilterBase`、`HTTPFilter`、`HTTP2Filter`、`WebSocketFilter`、`SSLFilter`、`POP3Filter`、`SMTPFilter`、`FTPFilter`、`FTPDataFilter`、`NNTPFilter`、`XMPPFilter`、`IMAPFilter` |

**规格断言**：协议分派是"连接字节流 → 早期嗅探/内容类型判定 → 选择过滤器 → 逐帧/逐事务处理"。应用在此基础上加 HTTP/2、WebSocket、gRPC 语义。

## 2. HTTP/1.x 识别与处理

### 2.1 请求行嗅探（`sub_4EF4E0`，0x4EF4E0）

- 输入：缓冲区 + 长度；要求 ≥12 字节；
- 拒绝 `RPC_IN_DATA ` / `RPC_OUT_DATA `（RPC over HTTP）；
- 拒绝 `CONNECT `（交由代理/tunnel 逻辑）；
- 扫描：跳过方法（第一个空格前）、URL（第二个空格前），第三个 token 必须逐字符匹配 `HTTP/1.` 或 `http/1.`，遇到 CR/LF 返回 1；
- 返回 0 表示"不是 HTTP/1.x 请求行"。

**规格断言**：HTTP/1.x 识别基于请求行结构 + 版本字面量（大小写两种），而非仅方法白名单。

### 2.2 事务处理（`sub_4EFCB0`，0x4EFCB0）

- 对每个事务上下文（`this`）：
  - 注入私有头 `X-EXHDR-REQUEST`（`loc_44FB70`）；
  - 取请求方法（`sub_45BC30`/`sub_44F880`）与 `"CONNECT"` 比较（`_strnicmp` 7 字节），命中则置 `this+72 = 1`（tunnel 标志）；
  - 响应状态串检索 `" 101 "`：命中则置 `this+72 = 1`（升级/隧道）；
  - 检索 `" 100 "`（100-continue）：特殊处理；
  - 循环调用 `sub_4F3460`（读帧）、`sub_4F33F0`（输出缓冲可见性）、虚函数 `(this->vtbl+4)(...)`（协议步进），直到返回 3/4（完成/错误）。
- 结构偏移：`this+48` 为流对象；`this+144` 为输出流；`this+520` 为读缓冲；`this+72` 为 tunnel 标志；`this+896` 为状态标志；`this+225*4` 为标志位（`&0x10`）。

### 2.3 连接头处理（`sub_527B10`，0x527B10）

- 解析 `Connection` 头（keep-alive/close）、chunked 编码相关状态；具体 token 列表见函数体（反编译于 `_raw/decomp/527b10.c`）。

### 2.4 Pipelining

- 字符串 `PIPELINING`（0x4FF590 区域引用）表明 HTTP/1.1 管道化被显式识别（响应顺序/队列）。

## 3. HTTP/2

### 3.1 前言状态机（`sub_5088F0`，0x5088F0）

- 仅当 `*(this+456)==2`（TLS 已终结、明文可解析）时进入；
- 方向参数 `a3`：1 = 客户端→服务端方向，其他 = 反方向；
- 缓冲：方向 1 用 `this+20`（字节偏移），方向 0 用 `this+224`；EOF（`Size==0`）时冲刷四个缓冲（`+100`/`+152`/`+304`/`+356`）并复位计数；
- 状态字段 `*(this+16)`：
  - 0：等待前言；若缓冲 ≥ 0x18（24 字节）匹配完整 `PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n` → 状态 2；否则若 ≥0x10 匹配 `PRI * HTTP/2.0\r\n` → 状态 1；
  - 1：等待剩余 `\r\nSM\r\n\r\n`（8 字节）→ 状态 2；
  - 2：交由帧循环；
- 状态 2 时调用 `sub_4F3BF0(1)`（协议切换通知）与 `sub_50CBC0(dir)`（帧循环）；
- `Size==0`（EOF）时冲刷四个缓冲并复位计数。

**规格断言**：h2 检测为 RFC 7540 §3.5 前言逐字节匹配，允许 16 字节半前言跨包；每方向独立状态与缓冲。

### 3.2 帧循环（`sub_50CBC0`，0x50CBC0）

- `while (缓冲长度 >= 9)`：9 字节固定帧头（长度 3B + 类型 1B + 标志 1B + 流 ID 4B）；
- `sub_512170(帧头)` 解析长度，`sub_512130` 取长度值；需要 `长度 + 9` 字节完整帧；
- 完整帧交 `loc_509750(this, dir, frame_ptr, frame_len+9)` 分发；
- 返回 4 或状态 3 时终止并回退缓冲（`sub_52D700`）；
- 缓冲：方向 1 用 `this+5`（即 this+20 字节区），方向 0 用 `this+56`（this+224 字节区）。

**规格断言**：h2 帧处理为"读满帧头→等满帧→分发"的增量状态机，天然支持跨 TCP 段；错误时置终止状态并保留未处理字节。

## 4. WebSocket

### 4.1 升级判定（`sub_526A00`，0x526A00）

- 头 `Upgrade` 值包含 `"websocket"`（不区分大小写，`loc_44E460` 子串匹配）；
- 读取 `Sec-WebSocket-Extensions`，识别 `"x-webkit-deflate-frame"`（历史扩展名），用于压缩帧标记；
- 响应状态 == 101 时置升级标志；同时检查响应 `upgrade` 头包含 `"upgrade"`；
- 判定后进入帧解析路径（`case 101` 分支）。

### 4.2 帧约束（本轮解析）

- 帧长度采用 RFC 6455 的 7/16/64 位编码：
  - 首字节长度 ≤ `0x7D`（125）为 7 位；
  - `0x7E`（126）→ 后随 16 位长度；
  - `0x7F`（127）→ 后随 64 位长度；
  - 非最小编码被拒绝（错误串 `The minimal number of bytes MUST be used...`）。
- 64 位长度上限：**`0x7FFFFFFF`（2^31−1）**；且 `length + 4` 溢出（> 0xFFFFFFFF）亦拒绝。
- 超限错误：`WebSocket frame length too large`（0x830D00，引用点 0x451054），返回码 2。
- 证据：`_raw/ws_check.asm`（0x450F00–0x451020）。

**规格断言**：WS 帧头解析器同时服务长度校验与缓冲切片；最大帧 2 GiB−1，非最小 varint 编码直接拒绝。

## 5. gRPC

### 5.1 识别

- 内容类型 `application/grpc`（0x8348F4）；
- 伪头/头名：`grpc-status`、`grpc-message`、`grpc-encoding`、`grpc-accept-encoding`（0x831614 起的字段族）。

### 5.2 头解析（`sub_48B0B0`，0x48B0B0）

- 初始化 gRPC 字段串（`this+68/74/80/86` 为 std::string 区）；
- 若启用：读取 `grpc-encoding:` 头值 → 存入 `this+80`；读取 `grpc-accept-encoding:` → 存入 `this+86`；
- 调用 `loc_48A1B0` 与 `loc_48A5A0` 解析（填充 `this+74` 等，具体字段映射见 `06-transaction-model.md` 的 Grpc* 字段）。
- **本轮补充**：`0x48A1B0` 为 **HTTP/2 伪头解析器**——从请求头块中提取 `:path`（字符串 0x834908），写入请求映射；因此 gRPC 的 `GrpcService`/`GrpcMethod` 来源于 `:path`（`/Service/Method`）而非独立字段。证据：`_raw/grpc_framing_cap.asm`。

**规格断言**：gRPC 元数据从 HTTP/2 头（而非 body）解析；服务/方法来自 `:path`，状态/消息来自响应头/trailer。gRPC 帧的 5 字节前缀解析路径尚未定位（见 `12-open-items.md`）。

### 5.3 消息帧（本轮定位）

- 帧格式（0x492EF7 起）：**1 字节压缩标志**（0=未压缩，1=压缩，>1 拒绝）+ **4 字节大端长度** + payload；
  长度上限 **0x7FFFFFFF**；整帧 = `length + 5`，缓冲不足时等待。
- 多消息连续解析：每条消息记录 **0x148 字节**（`add edi, 0x148`），并递增请求/响应消息计数（`RequestMessageCount`/`ResponseMessageCount`）。
- 流式读取块大小常量 `0x5E00`（24064）。
- 证据：`_raw/grpc_framing_real.asm`（函数起点约 0x492CD0）。

**规格断言**：gRPC over h2 的 DATA 负载按 gRPC length-prefixed message 解析；压缩标志仅接受 0/1；单消息 ≤ 2 GiB−1；消息计数即由该循环产生。

## 6. SSE

- 字符串 `text/event-stream`（0x834954）→ 内容类型识别存在；
- 逐事件 offset/文本模型在事务层（具体 offset 字段见 `12-open-items.md`）。

## 7. CONNECT 与隧道

- `sub_4EF4E0` 明确排除 `CONNECT ` 请求行（不走普通 HTTP 解析）；
- `sub_4EFCB0` 将 `CONNECT` 方法与 `101` 响应统一置 tunnel 标志（`this+72=1`）；
- 字符串 `"CONNECT "`（0x75DD8C）、`"CONNECT"`（0x75DE34）为隧道路径锚点。

**规格断言**：HTTP/1.1 CONNECT 与 101 升级共用"隧道模式"状态，后续字节不再按 HTTP 解析（或按新协议重新分派）。

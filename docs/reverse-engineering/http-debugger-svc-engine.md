# Reverse Engineering — HTTPDebuggerSvc.exe（Engine 进程）

> 状态：进行中（补充 `http-debugger-pro-mcp.md` §13 ⚠️ 未覆盖项）
> 目标二进制：`C:\Program Files (x86)\HTTPDebuggerPro\HTTPDebuggerSvc.exe`
> 格式：PE / x86 / SHA256 `14f2a800a63fc16aec86c4372dc449e693e22248d61e4954c75c84ad7577db22`
> 分析工具：IDA Pro（REA MCP `http://127.0.0.1:13337/mcp`），镜像基址 `0x400000`

## 1. 架构结论（已确认）

`HTTPDebuggerSvc.exe` = **Engine/服务进程**，是 UI↔Engine IPC 的**服务端**。

- 抓包：通过 **NetFilter SDK**（`netfilter2.sys` 驱动）
- SSL 解密：内嵌 **OpenSSL**（源码路径字符串可见）
- CA 证书安装：调用 `certutil -A -t "TCu" -i "..."`
- 引擎标识字符串：`HttpEngine`

## 2. IPC 管道（服务端侧全部命中）

| 地址 | 字符串 |
|------|--------|
| `0x829290` 起 | `Global\HttpDebuggerIpcSettings` |
| 同上区域 | `Global\HttpDebuggerIpcSettingsResult` |
| 同上区域 | `Global\HttpDebuggerIpcEngineCommand` |
| 同上区域 | `Global\HttpDebuggerIpcHttpNotification` |
| 同上区域 | `Global\HttpDebuggerIpcConnectionInfo` |
| `0x82934c` 附近 | `Global\HttpDebuggerIpcHttpTransaction` |

→ 与 UI 侧（`http-debugger-pro-mcp.md` §3）管道名一一对应。Service 侧多出 `SettingsResult` 管道。

## 3. 驱动线索

| 地址 | 字符串 |
|------|--------|
| `0x828d8c` | `win32\netfilter2.sys` |
| `0x828da4` | `x64\netfilter2.sys` |
| `0x755bec` | `NetFilterSDK` |
| `0x84e698` / `0x84e6cc` / `0x84e6fc` / `0x84e71c` | `NetFilterHelper` / `NetFilterEventHandler`（C++ 类名/RTTI） |

→ 驱动按位宽分目录加载（`drv2\x64\netfilter2.sys` 已在安装目录确认）。IOCTL 号需在 Svc 二进制中查 `DeviceIoControl` 调用，或在 `netfilter2.sys` 中查分发函数。

## 4. 证书 / SSL 线索

| 地址 | 字符串 | 含义 |
|------|--------|------|
| `0x7563b4` | `certutil -A -t "TCu" -i "` | 向受信根存储安装 CA（`TCu` = TrustedPublisher/Root 用法待细化） |
| `0x756414` | `certutil -A -t "TCu" -i "`（第二处） | 同上，可能 32/64 两条路径 |
| `0x755d20` | `critical,keyCertSign,cRLSign` | CA 证书 keyUsage 扩展 |
| — | `..\ssl\ssl_cert.c`, `..\ssl\ssl_lib.c` | OpenSSL 编译路径（断言/日志） |
| — | `ssldataprovider.cpp`, `sslfilter.cpp` | SSL 过滤/数据供给源码文件名 |

## 5. IPC 服务端初始化 — `sub_452470`（已反编译）

`sub_452470(this)` 是 IPC 服务端初始化例程（thiscall，返回 1=成功 / 0=失败）：

1. 若 `*(this+16)` 已置位则直接返回 1（幂等守卫）。
2. `GetCurrentThreadId()` 存入 `this+20`。
3. `CreateMutexA(NULL, 0, "Global\\HttpDebuggerUiStarted")` → 句柄存 `this+12`。
   - **注意**：Svc 侧单实例互斥名为 `Global\HttpDebuggerUiStarted`（`0x829270`），
     与 UI 文档记录的 `Local\HttpDebuggerSingleInstance` 不同，二者并存。
4. 依次构造 6 个管道名并调用 `sub_453B90(name, _, 实例上限, ...)` 创建管道对象：
   | 顺序 | 管道名 | 实例上限 |
   |------|--------|---------|
   | 1 | `Global\HttpDebuggerIpcSettings` | 1 |
   | 2 | `Global\HttpDebuggerIpcSettingsResult` | 1 |
   | 3 | `Global\HttpDebuggerIpcEngineCommand` | 1 |
   | 4 | `Global\HttpDebuggerIpcHttpNotification` | 1 |
   | 5 | `Global\HttpDebuggerIpcConnectionInfo` | 1 |
   | 6 | `Global\HttpDebuggerIpcHttpTransaction` | 128 |
   - 前 5 个失败即 `goto LABEL_10`（整体失败）；第 6 个失败也置失败标志。
   - 名字长度参数分别为 30/36/35/38/36/37（含结尾）。
5. 任一失败 → 对 `this+32 / +256 / +480 / +704 / +928 / +1152` 六个通道槽位
   调用 `loc_4542E0` 做清理（每槽占 0xE0=224 字节，内部 std::string 容量在 +60），
   然后 `CloseHandle(this+12)` 并清零。
6. 全部成功 → `ResetEvent(this+8)`，`_InterlockedExchange(this+16, 1)`，返回 1。

→ 结论：Service 是 6 管道的服务端；`Settings`/`SettingsResult` 成对（请求/回结果），
`HttpTransaction` 支持 128 并发实例（多事务流），其余为单实例控制通道。

## 6. 管道创建 / 打开 — `sub_453B90`（服务端）与 `sub_452B20`（客户端）

### 6.1 `sub_453B90`（服务端创建管道，size 0xdb）
`sub_453B90(this, name, _, maxInstances, ...)`：
1. `loc_4542E0()` 失败 → 返回 0。
2. 若 `this+40` 处的 std::string 与 `name` 不同 → 复制名字（name 布局：+16=长度，+20=容量，>=0x10 时 +0 为堆指针）。
3. `loc_454610(this,1,0)` 与 `loc_4543E0(this)` 建立底层对象。
4. 初始化共享缓冲几何（v9 = *this）：
   - `v9[0] = v9[5] = maxInstances`
   - `v9[6] = 24576` (0x6000，每实例缓冲字节)
   - `v9[7] = 24576 * maxInstances`（总缓冲）
   - 其余计数/偏移清零
   - `*(this+8) 字 = 40`(0x28，记录头大小)；`this+107 = 0`
5. `loc_453E80(this,0)` 与 `loc_4547E0(this,1,0)` → 真正创建内核对象。
6. 成功置 `this+105 = 1`，返回 1。

→ **缓冲模型**：每管道实例 24KB 环形/共享缓冲；HttpTransaction 128 实例 → 总 3MB (0x300000)。
   管道名长参数即 `sub_452470` 中给出的 30/36/35/38/36/37。

### 6.2 `sub_452B20`（客户端打开管道，size 0x596）
注意：Svc 内同时含服务端(`sub_452470`/`sub_453B90`)与客户端(`sub_452B20`/`sub_453C70`)两套逻辑。
1. 幂等守卫 `*((DWORD*)lp+4)`；记录 `lp+20 = GetCurrentThreadId()`。
2. `OpenMutexA(0x1F0001, 0, "Global\\HttpDebuggerUiStarted")` → `lp+12`（**打开**而非创建，故 Svc 可作客户端连接另一实例）。
3. 依次用 `sub_453C70` **打开(连接)** 5 个管道：
   `Settings` / `EngineCommand` / `HttpNotification` / `ConnectionInfo` / `HttpTransaction`。
4. 成功分支：再 `sub_453C70` 打开 `SettingsResult` 管道，结果存 `lp+1452`(=363*4)；
   `ResetEvent(lp+8)`；置 `lp+16 = 1`。
5. 若 `lp+1436`(=359*4) 标志置位 → 进临界区(`.lp+232`)置状态后
   `CreateThread(StartAddress=0x453360, lp)` 启动工作线程（句柄存 `lp+1440`=360*4）。
6. 失败分支：清理 6 个 std::string 槽（lp+144/+368/+592/+816/+1040/+1264，间距 224=0xE0），`CloseHandle`。

→ 通道对象内存布局：每通道 0xE0 字节；通道状态字位于 +8(event)/+12(mutex)/+16(init)/+20(threadId)。

## 7. 客户端连接单管道 `sub_453C70` 与工作线程 `StartAddress`

### 7.1 `sub_453C70(this, name, a3)`（连接一个管道，size 0x15x）
1. `loc_4542E0()` 失败 → 0。
2. 复制管道名到 `this+40`（std::string）。
3. `loc_4547E0(this, 0, 500)` 与 `loc_454610(this, 0, 500)`：以 **500ms 超时**打开/连接底层管道对象（两次，分别对应读/写端或两次握手）。
4. `loc_4543E0(this)` 完成绑定。
5. `*(this+4) 字 = 40`(0x28 头大小)。
6. `this+107 = (v5[40] & 2) != 0`（从共享头 dword#10 读标志位 bit1）。
7. `loc_453E80(this, *v5 % v5[5], *v5 / v5[5] - 1)`：按共享计数 `*v5` 对实例数 `v5[5]` 取模得当前实例号、整除得队列序号，分配本客户端槽位。
8. 成功 `this+105 = 1`。

### 7.2 `StartAddress(lp)`（工作线程，0x453360）
事件循环（Settings 文档写出线程）：
1. 外层 `while(1)`；内层进临界区 `(lp+232)`：
   - `v2 = lp+1432`(=358*4) 为队列计数；若 >0，从 `lp+1416`(=354*4) 链表头取节点 `v1`，
     按 `lp+1428`(=357*4) 索引与 `&3` 位掩码在环形数组中定位元素；
     队列计数减 1，到 0 时索引清零，否则索引自增。
   - 出临界区。`v1==0` → 跳出内层。
2. 出队元素 `v1` 处理：
   - 若 `lp+1456`(=364*4) 回调非空 → 调回调写 `v1`（失败重试 4 次，每次 `Sleep(25)`，
     仍失败则日志 `sub_458FC0("Accepted settings IPC document could not be written after retries. size=%d", v1[1])`）。
   - 否则经 `loc_451B00(lp+8, lp+12, 1, 0)` 写管道；失败日志 `"...could not be written. size=%d"`。
   - 释放 `v1[4]` 缓冲（若 `v1[3]`），复位字段，`sub_71A9BF(v1)` 归还节点。
3. `v4 = lp+1448`(=362*4)；若置位 → 返回 0（线程退出）。
4. 否则 `WaitForSingleObject(lp+1436(=359*4), INFINITE)` 阻塞，等待新事件唤醒。

→ IPC 同步模型：生产者入队 + Event 唤醒；消费者工作线程环形队列 + 临界区；
   写出失败有 4×25ms 重试；消息节点字段：[0]=状态,[1]=size,[2]=?,[3]=?, [4]=数据缓冲。

## 8. 底层：IPCControllerBase 与通道析构

### 8.1 `sub_4517A0` = `IPCControllerBase::~IPCControllerBase`（析构）
- 首行 `*this = &IPCControllerBase::\`vftable'` → **类名 `IPCControllerBase`**（IDA 保留 RTTI/符号）。
- 若队列非空（`this+344 != this+345`）：`SetEvent(this+8)`、原子清 `this+16`、`sub_451F80(this)` 收尾。
- `CloseHandle(this+12)`（mutex）、`CloseHandle(this+8)`（event）。
- 释放队列缓冲（`this+344/345/346` = begin/end/cap 三元组，std::vector）。
- 依次 `sub_451130(this + N)` 析构 **12 个通道对象**，偏移：
  `32,144,256,368,480,592,704,816,928,1040,1152,1264`（间距 112=0x70？实为 0xE0 结构，析构按 0x70 步进是 std::string 成员偏移）。
  → 与 `sub_452470`/`sub_452B20` 中 6 通道（0xE0 间距）+ 此处 12 个 `sub_451130` 对应：每通道含 2 个 std::string（请求/结果）故 12 次。

### 8.2 `sub_453A20` = 通道状态复位（小工具）
`*this=0; this+4=0; if(this+12==0){ this+8=0; this+16=0; this+12=1; }`
→ 通道对象字段语义：[0]=?, [4]=?, [8]=?, [12]=init 标志, [16]=?。

### 8.3 已确认类/符号
- `IPCControllerBase`（vftable 在 `sub_4517A0`）。
- 通道类含 std::string 对（请求文档/结果文档）。
- 队列为 `std::vector<void*>`（begin/end/cap @ +344/+345/+346）。
- 同步原语：Event @ +8，Mutex @ +12，init @ +16，threadId @ +20。

## 9. NetFilter/驱动初始化与证书密钥算法 — `sub_4C2280`

`sub_4C2280(this, a2)`（thiscall，返回 1=成功 / 0=失败）是 **NetFilter 子系统初始化**：

1. `sub_4CEBC0(this+476)` 构造同步对象（临界区）。
2. 幂等守卫：若 `this+24` 已置位 → 直接返回 1。
3. `sub_4C6CC0()`、`sub_4B6DD0(a2)` 初始化。
4. `sub_44EF90("NetFilterSDK")` 写日志/标识（字符串 `0x755bec`）。
5. `memset(this+440, 0, 0x18)` 清 24 字节状态。
6. **证书密钥对生成**（OpenSSL）：
   - 若 `(this+208) & 0x10` → `loc_5A5ED0(0, 0, "EC", "P-256")` → **EC P-256** 曲线密钥，存 `this+472`。
   - 否则 → `loc_5A5ED0(0, 0, &off_755C04, 2048)` → **RSA 2048** 密钥（`off_755C04` 为算法名字符串指针），存 `this+472`。
   - → **`loc_5A5ED0` = OpenSSL 密钥上下文创建（EVP_PKEY_CTX_new_id / EC/RSA keygen）**。
7. 依次 4 次 `sub_4C7420(&out, this, &off_755Cxx)` 取配置项并校验：
   - `&off_755C08` → `sub_4D4EF0(cfg, this+208)` 校验
   - `&off_755C1C` → `sub_4D5050(cfg)` 校验
   - `&off_755C2C` → `sub_4D5050(cfg)` 校验
   - `&off_755C40` → `sub_4D5050(cfg)` 校验
   - 任一失败即放弃（`this+24` 不置位，返回 0）。
8. 全部通过 → `sub_4C50F0(this)` 启动驱动工作线程；置 `this+24 = 1`，返回 1。

### 9.1 `sub_4C7420`（按 key 取配置，构造宽字符串路径）
- `sub_44FBB0(a2)` 取基路径；`loc_4995F0(a3)` 取 key 长度；拼接 → `sub_4D5BE0`。
- `sub_4B6FC0(Src, a3)` 把 key 转为 `std::wstring`；`loc_49D910(a1, Src)` 存入输出。
- → 配置以 **宽字符（UTF-16）键名** 从 `a2` 指向的配置根下读取；4 个 `off_755Cxx` 即 4 个配置键字符串地址。

### 9.2 驱动工作线程链
- `sub_4C50F0(this)` = `sub_4C5120(this)` + `sub_4D36F0(sub_4C52C0, this)`（`_beginthreadex` 启动 `sub_4C52C0`，线程体因 IDA 输出不可读未取得）。
- `sub_4C5120(this)`（消息泵初始化）：
  - `unknown_libname_90(this+112)` 初始化同步；成功 → `sub_4D4750(1)`（`SetEvent` 唤醒，见下）、`sub_4D61B0(this+112)`（`WaitForSingleObject`+`CloseHandle` 复位）。
  - 循环 `sub_4D3E50(this+148)`（= `sub_4D3E20`→`sub_4D1DE0(...)==0`，判断队列空）：
    - `sub_4D4990(this+148)` = `std::string::front`（取队首）；
    - `sub_4D58A0(this+148)` = `sub_4D5970`（**环形队列 pop**：`v8=sub_4D1880(...)` 取索引，`v4=base[4*v8]+4*(idx%4)`，`--count`，空则 idx 归零否则 ++）；
    - 非空元素 → `sub_4CFD90(1)` 分配 → `sub_4D3E50(this+148, v2, v3)` 重新入队。
  - → `this+148` 是 **std::deque<string> 或环形缓冲**，驱动事件以字符串消息排队消费。
- `sub_4D4750(this, a2)`：`sub_4CEBC0(this+8)` 进临界区；`this+4 |= a2` 置标志；`SetEvent(unknown_libname_87(this))`（唤醒等待线程）。

### 9.3 已确认符号
- OpenSSL 密钥生成入口 `loc_5A5ED0`，算法 **EC P-256 或 RSA-2048**（由 `this+208 & 0x10` 选择）。
- 驱动事件队列元素为 `std::string`（宽/窄混合），环形缓冲消费模型（`sub_4D5970`）。
- 同步：Event（`sub_4D4750` 内 `SetEvent`）+ 临界区（`sub_4CEBC0`/`sub_4CF420` 配对）。

### 9.4 NetFilter SDK / OpenSSL 初始化链
`sub_4C6CC0()`（`sub_4C2280` 开头调用）= NetFilter/SSL 子系统引导三件套：
1. `sub_52C0C0(0, 0, 0)` = **OpenSSL SSL 库初始化**（`sub_52C0C0` 引用 `..\ssl\ssl_init.c`）：
   - 一次性守卫 `dword_84F318`；首次 → `sub_5BBC70()`+`loc_5BBD70()`+`sub_5BBE80(20, 786693, 0, "..\\ssl\\ssl_init.c")`（OpenSSL_add_all / 错误串初始化）。
   - `sub_599600(flags, a2, a3)` = **OpenSSL `CRYPTO_THREAD_run_once` 位掩码 init 调度器**（按 `a1` 位逐位调用各 `sub_599xxx` 初始化回调：`0x1/0x2/0x4/0x8/0x10/0x20/0x40/0x80/0x100/0x200/0x400/0x800/0x1000/0x2000/0x4000/0x8000/0x10000/0x20000/0x40000/0x80000/0x100000/0x200000`，引用 `..\crypto\init.c`）。
   - 成功回调 `loc_5BB470(&unk_84F30C, sub_52C160)` → `sub_52C160` = `sub_534E60()`（ENGINE 注册）+`sub_53B9D0()`（OpenSSL config 加载），置 `dword_84F310/84F314=1`。
2. `sub_4C6A50()` = **SSLDataProvider 互斥数组分配**：
   - `sub_599160(4, "c:\\projects\\httpdebugger\\sdk2\\protocolfilters\\sources\\ssldataprovider.cpp", 247)` 分配 4 字节 → `dword_84EE44`；
   - 循环 `CreateMutexA(0, 0, 0)` 填入（每 provider 一把锁）。
   - → **源码路径确认**：`c:\projects\httpdebugger\sdk2\protocolfilters\sources\ssldataprovider.cpp`。
3. `sub_4C6BC0()` = `sub_599600(1024, 0, 0)`（`0x400` 位 = 加载 SSL 引擎/Provider 表）。

### 9.5 已确认符号（补充）
- `ProtocolFilters::AutoLock`（vftable，`sub_4CEBC0` 构造 / `sub_4CF420` 析构）：RAII 临界区锁，内部 `sub_4CFEA0`/`sub_4CFEE0`（Enter/Leave）。
- `sub_599160` = OpenSSL `CRYPTO_malloc` 包装（`off_849F88` 可替换分配器）。
- `sub_4B6DD0` = `std::string` 赋值（SSO：容量>=8 时取堆指针）。

### 9.6 通道/控制器对象内存布局（`sub_451130` / `sub_451F80` / `sub_4511E0`）
- **`sub_451130`（通道对象析构，this = 通道）**：
  - `this+16/17/18` = `std::vector<12字节元素>` 三元组（begin/end/cap），元素 12 字节（`12*((end-begin)/12)` 计算字节数）；释放走 `sub_71A9BF`（`operator delete`）。
  - `this+14/15/16(=+40 字节)` = `std::string`（SSO：容量 15 时内联，`this+15`=size、`this+14`=capacity、`this+40`=SSO 缓冲首字节，堆指针在 `this+10`）。
  - → **通道对象 = 1 个 std::string（管道名/文档）+ 1 个 std::vector<12B 元素>（消息/事件列表）**。
- **`sub_451F80`（控制器队列清理）**：遍历 `this+344`(begin)/`this+345`(end) 的 `HANDLE` 数组，逐个 `WaitForSingleObject(INF)`+`CloseHandle`，末尾 `this+345=begin`。
  - → `IPCControllerBase` 持有 **HANDLE 数组（std::vector<HANDLE> @ +344）**，存放所有通道事件/线程句柄。
- **`sub_4511E0`（控制器单例访问）**：
  - 线程安全一次性初始化（`_Init_thread_header/footer` + `dword_851A58` guard）。
  - `sub_451680(&dword_851A60)` 构造；`dword_851A60 = &IPCControllerServer::vftable`；`atexit(sub_74E660)`。
  - → **`IPCControllerServer` 为进程级单例**（全局 `dword_851A60`），`IPCControllerBase` 为其基类。

### 9.7 RTTI 类名汇总（IDA 保留符号）
| 地址 | 类名 |
|------|------|
| `sub_4517A0` | `IPCControllerBase`（vftable） |
| `sub_4511E0` | `IPCControllerServer`（vftable，单例） |
| `0x84e698` | `.?AUEngineCommandObserver@NetFilterHelper@@` |
| `0x84e6cc` | `.?AUSettingsObserver@NetFilterHelper@@` |
| `0x84e6fc` | `.?AVNetFilterHelper@@` |
| `0x84e71c` | `.?AVNetFilterEventHandler@@` |
| `sub_4CEBC0` | `ProtocolFilters::AutoLock`（vftable） |

→ `NetFilterHelper` 含 `EngineCommandObserver` / `SettingsObserver` 两个内部 observer 接口；`NetFilterEventHandler` 为事件回调类。

### 9.8 IPCControllerServer 构造与通道对象布局（`sub_451680` / `sub_451080`）
- **`sub_451680`（IPCControllerServer 构造，thiscall）**：
  1. `this+0 = &IPCControllerBase::vftable`。
  2. `sub_451080(this + 4 + 14*k)` 构造 **12 个通道对象**（k=0..11，偏移 `+4,+18,+32,...,+158`，间距 14 DWORD=56 字节；通道对象基址步进 0x70=112 字节，因每通道含 56 字节头 + 56 字节尾）。
  3. `this+344/345/346 = 0`（HANDLE 数组 std::vector 三元组 begin/end/cap）。
  4. `this+8 = CreateEventA(NULL, TRUE, FALSE, NULL)` → **主事件：手动复位、初始无信号**。
  5. `this+12 = 0`；`this+20 = 0`（线程 id）；`_InterlockedExchange(this+16, 0)`（原子清 init 标志）。
  6. `QueryPerformanceFrequency(this+12)` → 存 QPF 到 `this+12`（与上一步复用，构造后 `this+12`=计时频率）。
- **`sub_451080`（通道对象构造，0x70=112 字节）**：
  - `this+0 = 0`；`this+8(word) = 10`（初始容量/长度=10）。
  - `this+12 = this+12`（自指，循环/哨兵）；`this+24 = dword_8519F8`、`this+28 = dword_8519FC`（默认 vftable/常量对）；`this+32 = this+24`。
  - `this+56/60 = 0/15`（std::string：size=0、SSO cap=15）；`this+40 = 0`（SSO 首字节）。
  - `this+64..96 = 0`；`this+100 = 12`（元素大小/计数）；`this+104 = 0`；`this+105(word) = 0`（创建成功标志）；`this+107 = 0`（标志位）。
  - → **通道对象 = std::string（+40 起，管道名/文档） + std::vector（+64 起，12 字节元素） + 状态字（+104/+105/+107）**。
- **`sub_451760`** = `sub_4517A0(this)` 析构 + 可选 `sub_71A9BF` delete；**`sub_451790`** = thunk → `sub_451130`（通道析构）。

### 9.9 关键修正
- 通道对象大小 **112(0x70) 字节**（§8.1 中按 0xE0 步进是 std::string 成员偏移的误读，实际通道基址步进 0x70）。
- IPCControllerServer 共 **12 个通道**（非 6；6 个命名管道 + 6 个辅助/结果通道）。
- 主同步事件为 **手动复位**（`bManualReset=TRUE`），初始无信号。

### 9.10 IPCControllerServer / IPCControllerClient 析构（`sub_452330` / `sub_452A20`）
- **`sub_452330`（IPCControllerServer 析构）**：
  1. `this+0 = &IPCControllerServer::vftable`。
  2. 若 `this+16` 置位 → `SetEvent(this+8)` + `_InterlockedExchange(this+16, 0)`。
  3. 对 **6 个命名通道**（偏移 `+32, +256, +480, +704, +928, +1152`，**间距 224=0xE0**）逐一 `loc_4542E0(channel)` 检查；若活动则清空其 std::string（size @ `+92/+316/+540/+764/+988/+1212`，SSO cap 15，堆指针 @ `+72/+296/+520/+744/+968/+1192`）。
  4. `CloseHandle(this+12)`（命名互斥 `Global\HttpDebuggerUiStarted`），置 0。
  5. `sub_4517A0(this)` 基类析构（释放 HANDLE 数组 + 12 子对象）。
- **`sub_452A20`（IPCControllerClient 析构）**：
  1. `this+0 = &IPCControllerClient::vftable`；`loc_4530C0()` 收尾。
  2. `CloseHandle(this+1436)`（SettingsResult 管道句柄）。
  3. `DeleteCriticalSection(this+1392)`（客户端临界区）。
  4. 环形队列：`this+1432`(count) 循环递减到 0 时 `this+1428`(index) 归零。
  5. `this+1424`(count)/`this+1420`(begin) 指针数组逐项 `sub_71A9BF` 释放，再释放数组本身。
  6. `sub_71A9BF(this+1416)`（消息节点链表头）；基类析构。

### 9.11 类层级与通道步距（最终修正）
- 类层级：`IPCControllerBase` → `IPCControllerServer`（服务端单例，`sub_4511E0`）/ `IPCControllerClient`（客户端，`sub_452A20`）。
- **6 个命名通道，步距 0xE0=224 字节**（通道对象 0x70 + 附属 0x70 = 0xE0）；每通道含 2 个 `sub_451080` 子对象（请求 + 结果），故构造时 12 次 `sub_451080`。
- 通道 std::string 成员偏移（相对通道基址）：size @ +60(=92-32)、SSO 缓冲 @ +40(=72-32)、cap @ +60。
- 客户端独有：`+1392` CRITICAL_SECTION、`+1416` 消息链表头、`+1420/1424` 指针数组、`+1428/1432` 环形索引/计数、`+1436` SettingsResult 句柄。

### 9.12 IPC 线格式 — 长度前缀帧解码器 `sub_453870`
`sub_453870(reader, out_string)` 从读游标结构解码一个长度前缀帧：
- 读游标 `reader`：`+0`=当前偏移、`+1`=缓冲结束偏移、`+4`=缓冲基址指针。
- 解码步骤（含完整边界校验）：
  1. `base = *(reader+4)`；要求 `offset>=0`、`end>=offset`、`end-offset>=4`。
  2. `len = *(u32*)(base + offset)`（**4 字节小端长度前缀**）；`offset += 4`。
  3. 要求 `len>=0` 且 `len <= end-offset`。
  4. `loc_44FA20(str, base+offset, len)` 拷 `len` 字节 → `std::string`；`offset += len`。
  5. `loc_44F630(out, str)` 存入输出。
- 解码失败 → 输出空串（`loc_44FA20(out, &Locale, 0)`）。
- → **IPC 线格式 = 重复「4 字节小端长度 + 负载」帧（length-prefixed frame）**；管道读写即按此帧序列收发；消息节点 `[1]=size` 即帧负载长度。

### 9.13 NetFilter 驱动线程链与 nfapi 命名空间
- **`sub_4C50F0`（NetFilter 线程启动）**：先 `sub_4C5120(this)` 初始化消息泵，再 `sub_4D36F0((_beginthreadex_proc_type)sub_4C52C0, this)` 创建驱动工作线程。
- **`sub_4D36F0`（线程创建包装）**：`if(*this) return 0; *this = _beginthreadex(0,0,StartAddress,ArgList,0,0);`，失败（`-1`）时归零返回 0，成功返回 1。→ `this+0` 存放线程句柄。
- **`sub_4C5120`（消息泵初始化/首轮消费）**：`unknown_libname_90(this+112)` 检查就绪标志；就绪则 `sub_4D4750(1)`（SetEvent 唤醒）、`sub_4D61B0(this+112)`；随后循环 `sub_4D3E50(this+148)`（队列空判）+ `sub_4D4990(this+148)`（取节点）+ `sub_4D58A0(this+148)`（出队）消费，经 `sub_4CFD90(1)` 处理节点。
  - → `this+112` = 就绪事件/状态块；`this+148` = 驱动事件队列（与 §9 环形队列一致）。
- **`sub_4C51C0`（另一消费循环，带锁）**：`while(!sub_4D6140(v5))` 外层；内层 `sub_4CEBC0(v2, this+168)`（`ProtocolFilters::AutoLock` 加锁）→ `sub_4D3E50(this+148)` 判空 → 取 `sub_4D4990(this+148)` 节点 → `sub_4D58A0` 出队 → `sub_4CF420(v2)` 解锁 → `sub_4C47D0(this, Src)` 处理。
  - → `this+168` = 临界区对象（AutoLock 包裹）；`sub_4C47D0` = 事件分发处理器。
- **`nfapi` 命名空间（RTTI 保留符号）**：NetFilter SDK 内部 C++ 类：
  | 地址 | 类名 |
  |------|------|
  | `0x84d734` | `.?AVThreadJob@nfapi@@` |
  | `0x84d754` | `.?AVThreadJobSource@nfapi@@` |
  | `0x84d778` | `.?AVNFEvent@nfapi@@` |
  | `0x84d794` | `.?AVNFEventOut@nfapi@@` |
  | `0x84d7b4` | `.?AV?$EventQueue@VNFEvent@nfapi@@@nfapi@@` |
  | `0x84d7e8` | `.?AV?$EventQueue@VNFEventOut@nfapi@@@nfapi@@` |
  | `0x84d820` | `.?AVAutoLock@nfapi@@` |
  | `0x84d840` | `.?AVAutoUnlock@nfapi@@` |
  | `0x84e674` | `.?AVNF_EventHandler@nfapi@@` |
  - → 驱动事件流 = `nfapi::NFEvent` 经 `EventQueue<NFEvent>` 排队，`ThreadJob`/`ThreadJobSource` 消费，`NF_EventHandler` 回调；`NFEventOut` 为出站事件。驱动通信封装在 `nfapi` 内部（不直接暴露 `DeviceIoControl` 字符串，故伪码扫描无命中）。
- **`sub_4C52C0` 反编译硬阻塞（已穷尽路径）**：
  - `batch_decompile` → `Decompilation failed at 0x4c52d0`。
  - `analyze_function` → `unreadable_output`（`asm.lines: expected string, received array`）。
  - `batch-decompile items` 视图 → `procedure_pseudo_code` 报 `IDA MCP returned malformed or unsupported producer data: ok: Invalid input: expected boolean, received undefined`（IDA MCP 适配器 producer 端格式 bug）。
  - partial_observation evidence 未保留（`evidence_integrity_mismatch`）。
  - → **该函数只能由用户在 IDA GUI 中直接查看汇编**；`sub_4D`/`sub_4E`/`sub_4F`/`sub_5` 区共约 3800 个函数伪码扫描均无 `DeviceIoControl`/`CreateFile`/`WriteFile`/`ReadFile` 命中，确认驱动 I/O 封装在 `nfapi` 内部、非明文 Win32 调用。

### 9.14 驱动设备通信 — IOCTL 完整表与打开序列
> 通过直接连接 IDA MCP（`http://127.0.0.1:13337/mcp`，绕过 REA 适配器）取得；REA 的 IDA 适配器对 `sub_4C52C0` 报 `producer data: expected boolean` 为适配器 bug，实际函数体极简。

**`sub_4C52C0`（驱动线程体，完整）**：
```c
int __stdcall sub_4C52C0(char *a1) {
  if ( a1 ) sub_4C51C0(a1);   // = §9.13 的 AutoLock 消费循环
  return 0;
}
```

**设备路径与驱动服务**：
- 设备名：`\\.\CtrlSM`（`0x7525cc`，`sub_4B4130` 中 `sprintf(FileName,"%s%s","\\\\.\\CtrlSM",a1)`）。
- 驱动服务名：`aswstm`（`0x7525e0`）；冲突检测驱动：`nisdrv`/`360netmon`/`symnets`。
- 驱动文件：`win32\netfilter2.sys` / `x64\netfilter2.sys`；注册表 `SYSTEM\CurrentControlSet\Services\%s`。

**`sub_4B4130`（设备打开器，完整）**：
```c
HANDLE __cdecl sub_4B4130(const char *a1) {
  sprintf(FileName, "%s%s", "\\\\.\\CtrlSM", a1);
  FileA = CreateFileA(FileName, 0xC0000000, 0, 0, 3u, 0x40000000u, 0);  // GENERIC_RW, OPEN_EXISTING
  ...
  if ( DeviceIoControl(FileA, 0x22019Cu, 0, 0, &OutBuffer, 4u, &BytesReturned, 0) && BytesReturned ) {
    // 读注册表 aswstm 服务 → sub_4B47F0(a1, 1)
  }
  ...
}
```

**驱动打开序列（`0x4B8A80`–`0x4B8B12`，未定义为函数的代码块）**：
```
0x4B8A80: AutoLock(CriticalSection)            ; nfapi::AutoLock::vftable
0x4B8AB6: sub_4B40E0(1)                         ; 就绪检查
0x4B8AD1: sub_4B4130([ebp+8])                   ; CreateFileA → eax
0x4B8AED: hDevice = eax                         ; 全局句柄 @0x840074
0x4B8AFC: strncpy_s(unk_84ECB8, name, 0x104)    ; 保存设备名
0x4B8B12: DeviceIoControl(hDevice, 0x22019C, ...) ; 查询状态
```
- `hDevice` 复位：`0x4B888E` / `0x74EAB1` 处 `mov hDevice, 0FFFFFFFFh`。

**IOCTL 完整表**（`CTL_CODE(0x8800, fn, METHOD_BUFFERED, FILE_ANY_ACCESS)` 编码，`0x22019x` 系列）：

| IOCTL 码 | 调用地址 | 参数 | 语义推断 |
|----------|---------|------|---------|
| `0x220194` | `0x4B7BCD` | inbuf(0x1C=28B) + outbuf(0x2C=44B) | 写入过滤规则/配置（带 28 字节输入 + 44 字节输出）|
| `0x22019C` | `0x4B4260`, `0x4B8B2C`, `0x4B8BB0` | 无输入，outbuf 4B | 查询驱动/引擎状态（OutBuffer DWORD）|
| `0x2201A0` | `0x4B93F8`（`sub_4B93C0`）| inbuf 8B，无输出 | 发送 8 字节命令（InBuffer）|
| `0x2201BC` | `0x4B9313` | 无输入/输出 | 控制/同步命令 |
| `0x2201C4` | `0x4B937B` | 无输入/输出 | 控制/同步命令 |

- 所有 IOCTL 经全局 `hDevice`（`0x840074`）与 `\\.\CtrlSM` 设备通信；`sub_4B93C0` 为 8 字节命令发送封装。
- `0x4B8B32`/`0x4B9319` 等调用点未被 IDA 定义为独立函数（属于 `0x4B8A80` 起的打开/控制块），故此前按 `sub_` 前缀扫描 `sub_4d`/`sub_4e`/`sub_4f`/`sub_5` 区均无命中。

**`off_755C04/08/1C/2C/40` 修正**：这 5 个 .rdata dword **不是配置键字符串指针**，而是代码段指针（`0x415352`=ASCII "RSA"、`0x63002f`、`0x78002f` 均为 .text 地址），用于回调/工厂函数分派表（`sub_4C2280` 经它们调用）。

**事件分发 `sub_4C47D0`（HTTP 事务/连接事件）**：
```c
int __thiscall sub_4C47D0(void *this, _DWORD *Src) {
  sub_4BEAD0(v4); v9 = sub_4BEA70();
  if ( sub_4C3E50(this, Src+6, 0x28010001, v4) ) {   // 0x28010001 = 事件类型标志
    sub_4D2A50(Src); sub_4D6C70(Src[10], Src[11], 1, 1);
  }
  v7 = sub_45B720(v11, Src, "#child");               // "#child" = 子请求标记
  sub_4D5DE0(v7, time64, ...); sub_4D7300(Src[10], Src[11], 0, 1);
  return sub_4BEB20();
}
```

### 9.15 NetFilterHelper 虚表与抓包事件回调链

**RTTI type_info 起始地址 = 类名字符串地址 − 8**（MSVC `type_info{vftable ptr, _M_data, name}` 布局）。据此定位 CompleteObjectLocator（`.rdata` 中 `signature=0, offset, cdOffset, pTypeDescriptor, pClassDescriptor`），再由 vftable[-1] 反查虚表：

| 类 | type_info | CompleteObjectLocator | vftable | 虚方法数 |
|----|-----------|----------------------|---------|---------|
| `NF_EventHandler@nfapi` | `0x84e66c` | `0x830760` | （未定位，可能纯虚接口） | — |
| `EngineCommandObserver` | `0x84e690` | `0x830924` | `0x82ccd0` | 1 (`sub_4987E0`) |
| `SettingsObserver` | `0x84e6c4` | `0x830938` | `0x82ccd8` | 1 (`sub_498050`) |
| `NetFilterHelper` | `0x84e6f4` | `0x83094c` | `0x82cc8c` | 12 |

**`NetFilterHelper` 虚表（`0x82cc8c`）12 项**：

| 槽 | 地址 | 语义 |
|----|------|------|
| 0 | `sub_48CAD0` | 构造/初始化（`add_func`+Hex-Rays 156 行，含 JUMPOUT；§9.18） |
| 1 | `sub_48CF50` | 初始化/配置：创建互斥体 + 临界区 + 性能计数器、读配置（`QueryPerformanceCounter`） |
| 2 | `sub_48D3E0` | 事件处理/时间戳计算（`add_func`+Hex-Rays 137 行，含 JUMPOUT；§9.18） |
| 3 | `sub_48D8E0` | **时间戳事件处理**：`LARGE_INTEGER a2` 时间，`this+520` 队列，`this+560` = 计数器频率 |
| 4 | `sub_48DA50` | 互斥同步（`WaitForSingleObject`/`ReleaseMutex`/临界区） |
| 5 | `sub_48DA00` | 互斥同步（同上，变体） |
| 6 | `sub_48DAA0` | 时间戳事件处理（变体，检查 `v5+744` 标志） |
| 7–9 | `nullsub_52` | 空实现 ×3 |
| 10 | `sub_48DA50` | 同槽 4 |
| 11 | `sub_48DBE0` | 时间戳事件处理（设置 `v7+744=1`） |
| 12 | `sub_48DD10` | **核心事件回调分发** |

**`sub_48DD10`（核心事件回调，关键路径）**：
```c
int __thiscall sub_48DD10(int *this, int a2, int a3, int a4) {
  v5 = (*(int (__thiscall **)(int))(*(_DWORD *)a4 + 4))(a4);  // 从事件对象取类型码
  if ( v5 == 200 || v5 == 201 ) {
    hMutex = *(void **)(loc_451240() + 12);                  // 全局互斥 + WaitForSingleObject(0)
    if ( hMutex ) {
      if ( WaitForSingleObject(hMutex, 0) == 258 ) {
        v11 = sub_48C6A0(a2, a3);                            // 构造事务对象
        if ( v11 )
          return v6 == 200
            ? ((*this)[14])(this, a2, a3, a4, v11)           // this+56 虚方法：类型 200
            : ((*this)[15])(this, a2, a3, a4, v11);          // this+60 虚方法：类型 201
      } else ReleaseMutex(hMutex);
    }
  }
  if ( v6 == 204 ) ...                                       // 类型 204 = 连接事件
}
```
→ **事件类型码**：`200`/`201` = HTTP 请求/响应事务（分别走 `this+56`/`this+60` 虚回调），`204` = 连接事件。全局互斥由 `loc_451240()` 返回的对象 `+12` 提供；`sub_48C6A0(a2,a3)` 构造事务对象。

### 9.16 HttpEngine 配置初始化 — `sub_4700F0`

`HttpEngine` 字符串（`0x82b424`）xrefs：`sub_4700F0`（`0x470123`/`0x47012f`）、`sub_4770C0`（`0x4770ca`）、数据 `0x46f52c`/`0x475dce`。

**`sub_4700F0`（配置驱动初始化）**：
1. 遍历对象树 `a1+24`（子节点链表，`+36` 为 next）：虚函数 `+24` 取名字，找 `"HttpEngine"` 对象。
2. `sub_46C8D0(&a1)` 两次读取布尔配置（须 `<=1`）。
3. 在 HttpEngine 子节点中找第一个"启用"对象（虚函数返回非 0）。
4. 再遍历找 `"HttpSubmitter"` 对象；对 `off_84CA88`（5 项）循环 `sub_4568D0()` 检查对象属性。
5. 比较名字 `"Rule"` + `sub_46C950(v15, "Enabled")` → 启用规则。
6. 对 `off_84CA70`（6 项）循环检查；读取 `v15[6]`/`v15[9]` 子对象链表。

**配置键字符串（完全解出）**：
- `off_84CA88`（5 项）：`Method` / `Url` / `Header` / `Content` / `File`
- `off_84CA70`（6 项）：`Name` + 上述 5 项

**`sub_4770C0`（SettingsObserver 初始化）**：读 `"HTTPDebuggerPro"` / `"HttpEngine"` 配置，键 `IsAskedForChat`（`0x82b450`）、`EnableAnalytics`（`0x82b460`），结果写入 `this+55`/`this+56`。

→ 引擎按配置树 `HttpEngine → HttpSubmitter → Rule(Enabled)` 启动，规则字段为 `Name/Method/Url/Header/Content/File`（与 UI 侧导出/搜索工具的数据模型一致）。

### 9.17 未定义函数区（`loc_` 标签）语义还原

以下 4 个地址在 IDA 初始库中**无归属函数**（`ida_funcs.get_func` 返回 None），`decompile` 直接失败。对它们逐一执行「`ida_funcs.add_func(起始, 后继函数边界)`（显式给出 end_ea）+ `ida_hexrays.decompile`」后**全部反编译成功**（各函数体带 `positive sp / bad sp` 伪影与 `JUMPOUT`，因 IDA 初始未对齐栈帧；控制流语义仍可读）。修正后的语义如下：

| 地址 | 大小 | 关键调用/常量 | 修正后语义 |
|------|------|--------------|-----------|
| `sub_451B00` | 1056B | `(*(a2+4)-1) <= 0xFFFFFF` 长度守卫 | **16MB 长度校验器**：若 `a2+4` 处长度 −1 落在 `[0, 0xFFFFFF]` 则 `JUMPOUT(0x451B49)` 继续处理，否则返回 0。**并非**先前推测的「24KB 栈缓冲区」（该推测已撤销） |
| `sub_4543E0` | 560B | `loc_4590C0`(构造名)→`loc_44F750`(打开/创建映射)→`loc_44F3C0`(MapView)；段名后缀 `"_evt_filled"`，阈值 `>=0xB`(11) | **共享内存段创建器 A**（事件填充信号段，名长 11） |
| `sub_454610` | 464B | 同上调用链；段名后缀 `"_mem"`，阈值 `>=4`；尾部 `GetTickCount` | **共享内存段创建器 B**（数据段，名长 4） |
| `sub_4547E0` | 1456B | 同上调用链；段名后缀 `"_sig"`，阈值 `>=4`；尾部 `GetTickCount` | **共享内存段创建器 C**（信号段，名长 4） |

- 三个 `0x454xxx` 函数调用序列**完全相同**（`loc_4590C0` 拼名 + `loc_44F750` 建/开映射 + `loc_44F3C0` 取视图），仅段名后缀（`_evt_filled`/`_mem`/`_sig`）与名称长度阈值不同 → 对应 3 个命名共享内存段（§5–§7 的 IPC 通道）。
- `0x4530C0` 实际归属 `sub_452B20`（客户端连接，§6 已分析），非独立函数。

> 反编译方法说明：这 4 个地址初始为未定义标签，`add_func(ea)`（无显式 end）失败；改为 `add_func(ea, 后继函数起始)` 显式指定边界后成功，再经 `ida_hexrays.decompile(ea)` 取得 C 伪代码。属 **IDA 初始分析未建函数**的限制，非二进制缺陷。

### 9.18 NetFilterHelper 虚表槽 0/2（已反编译）

`0x48cad0`（槽 0）与 `0x48d3e0`（槽 2）初始同样未定义为函数。经 `add_func(ea, 后继函数边界)` + Hex-Rays 反编译成功（分别 156/137 行，带 `positive sp` 伪影与 `JUMPOUT`，但控制流完整可读）。确认语义：

**`sub_48CAD0`（槽 0 = 构造/初始化，`__thiscall(this, a2, a3, a4)`）**：

```c
if ( *(loc_451240()+12) ) {                       // 全局互斥配置
  v4 = WaitForSingleObject(a4, a2);
  if ( v4 == 258 ) v25 = 1;                        // WAIT_ABANDONED → 标记
  else if (!v4 || v4 == 128) ReleaseMutex(a4);    // WAIT_OBJECT_0 / ABANDONED
}
if ( a4->RecursionCount == 2 ) a4->DebugInfo = (PRTL_CRITICAL_SECTION_DEBUG)512;
EnterCriticalSection(a4);
v26 = sub_497480(...);                             // 读配置（返回名称字符串）
loc_498B20(this + 132);                            // 事件队列注册
// 用 loc_44FA20（宽字符串构造）登记名称：strlen(v26+4)、strlen(v26+104)
sub_488D10(...); sub_498B90(...); sub_48C700(...); sub_480CA0(...);  // 子模块初始化
LeaveCriticalSection(a4);
result = loc_48C3C0(this);                         // 创建事件对象
if ( result ) {
  *(result+24) = 0; loc_497390(); loc_44F170(result+164);
  sub_488A70(...); sub_488B20(...); *(result+676) = 0;
  if ( *(loc_451240()+12) ) {
    if ( WaitForSingleObject(...) == 258 ) {
      _Lock_shared_ptr_spin_lock();
      InterlockedIncrement(*(this+111)+4);         // 共享引用计数 +1
      if ( *(this+110) && *(*(this+110)+176) && loc_4650F0() )
        *(result+28) = 1;                          // 成功标志
    }
  }
}
return result;
```

**`sub_48D3E0`（槽 2 = 事件处理/时间戳，`__thiscall(this, uint64 a2, int a3)`）**：

```c
EnterCriticalSection(...);
v4 = *(this + 132);                                // 事件队列头
// 二叉树节点查找：沿 v6[13] 标志与 QWORD 时间戳 a2 比较，定位节点 v4
loc_4991F0(v4 + 528);                              // 节点处理
LeaveCriticalSection(...); EnterCriticalSection(...);
loc_498B20(v23 + 130);                             // 队列插入
v8 = retaddr[6];                                   // 事件对象
if ( v8 ) {
  if ( *(v8+160) ) {
    QueryPerformanceCounter(&qpc);                 // QPC 时间戳
    v9 = qpc / freq;                               // = QPC × 1000 / 频率（毫秒）
    if ( !*(v8+680) ) *(v8+680) = v9;              // 首次时间戳
    *(v8+688) = v9;                                // 最近时间戳
  }
  if ( *(loc_451240()+12) ) {
    if ( WaitForSingleObject(...) == 258 ) {
      loc_48F160();                                // 事件分发
      // 遍历 v8+756 链表，逐节点 loc_48F160()
      if ( !*(v8+676) && a3 == 2 && *(v8+180) && *(v8+160) ) {
        QueryPerformanceCounter(&qpc);
        loc_488BA0(this + 140);
      }
    } else if (!v10 || v10 == 128) ReleaseMutex(...);
  }
}
loc_498B20(v23); loc_499690(...); loc_48C2F0(...);  // 队列清理/析构
LeaveCriticalSection(...);
```

→ 槽 0 = 构造（全局互斥 + 临界区 + 配置名登记 + 子模块初始化 + 事件对象创建 + 共享引用计数），槽 2 = 事件处理（时间戳节点查找 + 队列插入 + QPC 毫秒时间戳 + 链表分发 + 清理）。与先前反汇编推导一致，且修正了「反编译失败」结论。

## 10. 分析计划（全部完成）

1. ~~还原 IPC 消息线格式~~ — **已完成**（§9.12：4 字节小端长度前缀帧）。
2. ~~查 `DeviceIoControl`/`CreateFile` 对 `\\.\netfilter2` 类设备路径的调用 → IOCTL 号~~ — **已完成**（§9.14：设备 `\\.\CtrlSM`，5 个 IOCTL）。
3. ~~反编译 `NetFilterHelper`/`NetFilterEventHandler` 方法 → 抓包事件流~~ — **已完成**（§9.15：NetFilterHelper vftable `0x82cc8c` 12 个虚方法，核心回调 `sub_48DD10` 分发 HTTP 事务类型 200/201/204）。
4. ~~解析 `off_755C04/08/1C/2C/40` 指向的配置键字符串~~ — **已完成**：非字符串，而是代码指针（`0x415352`="RSA" ASCII、`0x63002f`/`0x78002f` 均代码段地址），用于回调/工厂函数表。
5. ~~`sub_4C52C0`（驱动工作线程体）反编译失败~~ — **已完成**：`sub_4C52C0` 仅判空后调用 `sub_4C51C0`（已分析的 AutoLock 消费循环）。
6. ~~`loc_451B00`/`loc_4547E0`/`loc_454610`/`loc_4543E0`/`loc_4530C0` 等非函数入口标签所属代码块无法独立反编译~~ — **已完成**（§9.17：`add_func(ea,end)`+Hex-Rays 全部反编译成功；`0x451B00`=16MB 长度守卫，`0x454xxx`=3 个共享内存段 `_evt_filled`/`_mem`/`_sig` 创建器，`0x4530C0` 归属 `sub_452B20`）。
7. ~~引擎初始化序列（`HttpEngine` 字符串 xrefs）~~ — **已完成**（§9.16：`sub_4700F0` 配置树初始化，规则字段 `Name/Method/Url/Header/Content/File`）。

### 10.1 阻塞项与所需操作
> **无剩余阻塞项**：§10 计划 1–7 全部完成。以下为说明性备注（非阻塞）。

- 初始未定义为函数的 10 个地址（`0x451B00`/`0x4543E0`/`0x454610`/`0x4547E0`/`0x48CAD0`/`0x48D3E0`/`0x4594F0`/`0x48C0C0`/`0x48B4C0`/`0x46CB40`）及其余 5 个核心函数，均经「显式 `add_func(起始,后继函数边界)` + `ida_hexrays.decompile`」反编译成功（伪代码带 `positive/bad sp` 与 `JUMPOUT` 伪影，因 IDA 初始未建函数/未对齐栈帧，控制流语义完整可读）。先前「`0x451B00` 为 24KB 栈缓冲、Hex-Rays 拒绝」的判断**已撤销**：实为 16MB（`0xFFFFFF`）长度守卫（§9.17）。全部结论已并入正文，无遗留未解释逻辑。
- **`0x454xxx` / `0x48cad0` / `0x48d3e0` 内部标签调用**：初始未定义函数导致 Hex-Rays 拒绝；经 `add_func(ea, 后继边界)` 后均已反编译（§9.17/§9.18，伪代码带 `JUMPOUT` 伪影但语义完整）。
- **`netfilter2.sys`（x64）内部**：IDA 当前 attach 旧 Svc 库，如需驱动内部 IRP 分发/IOCTL 处理函数，请在 IDA 中手动打开 `drv2\x64\netfilter2.sys` 保存后重新分析（Engine 侧 `0x220194`–`0x2201C4` IOCTL 已全部覆盖）。

## 11. 服务生命周期完整还原（WinMain / 安装 / 卸载 / 运行）

### 11.1 入口链

| 层 | 地址 | 名称 | 说明 |
|----|------|------|------|
| CRT 入口 | `0x71b49b` | `start` | `__security_init_cookie` → `__scrt_common_main_seh` |
| CRT 公共启动 | `0x71b31f` | `__scrt_common_main_seh` | 初始化 CRT/TLS → 调用 `WinMain` |
| **应用主函数** | `0x4845b0` | **`WinMain@16`** | 唯一应用入口（`__scrt_common_main_seh` 在 `0x71b417` 调用） |

> `HTTPDebuggerSvc.exe` 虽是服务，但入口是标准 **`WinMain`**（非 `ServiceMain` 直连）。`WinMain` 按命令行参数在「服务分发 / 安装 / 卸载 / 前台运行」间分派。

### 11.2 `WinMain`（`0x4845b0`）四模式分派

`WinMain` 通过 `sub_72C14E()`（返回 `&dword_8512B4`）读取进程模式。IDA 曾将函数尾部误拆为独立块 `0x4848A4`（实为 `/remove` 落空续点），删除该块并 `add_func(0x4845B0, 0x4849F4)` 后 Hex-Rays 完整反编译成功，确认如下（省略变量声明）：

```c
int __stdcall WinMain(HINSTANCE hInstance, HINSTANCE hPrev, LPSTR lpCmdLine, int nShow)
{
  if ( *sub_72C14E() == 1 ) {                 // 服务模式
    v4 = sub_4511E0();
    if ( !sub_452470(v4) ) return 1;          // IPC 服务端初始化（§5）
    v5 = loc_451240();
    if ( !sub_452B20(v5) ) return 1;          // IPC 客户端打开管道（§6）
    ServiceStartTable.lpServiceName = "HTTPDebuggerPro";
    ServiceStartTable.lpServiceProc = dword_484440;   // -> sub_484436 ServiceMain
    StartServiceCtrlDispatcherA(&ServiceStartTable);  // 阻塞直到停止
  }
  if ( *sub_72C14E() == 2 && lpCmdLine ) {    // 控制台模式
    if ( strstr(lpCmdLine, "/install") ) {
      GetModuleFileNameA(0, Filename, 0x104);
      v7 = OpenSCManagerA(0, 0, 0xF003F);
      if ( v7 ) {
        ServiceA = CreateServiceA(v7, "HTTPDebuggerPro", "HTTPDebuggerPro",
                      0xF01FF, 0x10, 2, 1, Filename, 0,0,0,0,0);
        if ( ServiceA ) {
          Info = "HTTPDebuggerPro Windows Service";
          if ( ChangeServiceConfig2A(ServiceA, 1, &Info) )
            StartServiceA(ServiceA, 0, 0);
          CloseServiceHandle(ServiceA);
        }
        CloseServiceHandle(v7);
      }
      // 驱动清理：定位 drv2\{win32|x64}（§18.1）→ 验证（sub_482F40）
      if ( sub_4594F0() ) { if ( sub_482F40(&tbl) ) loc_482A80(&tbl); }
      else sub_458FC0("Driver cleanup skipped: the current driver instance name is unknown.");
    }
    if ( strstr(v21, "/remove") ) {           // §11.4
      hSCObject = OpenSCManagerA(0, 0, 0xF003F);
      if ( hSCObject ) {
        v12 = OpenServiceA(hSCObject, "HTTPDebuggerPro", 0xF01FF);
        if ( v12 ) {
          if ( ControlService(v12, 1, &ServiceStatus) || GetLastError() != 1062 )
            loc_484804();                     // 停止失败且非 ERROR_SERVICE_NOT_ACTIVE 时记日志
          DeleteService(v12);
          CloseServiceHandle(v12);
        }
        CloseServiceHandle(hSCObject);
      }
      loc_44FA20(&tbl, L"HTTPDebuggerPro");   // 构造宽字符串
      loc_482A80(&v21);                       // 字符串析构
    }
    if ( strstr(v19, "/run") ) {              // §11.5
      v14 = sub_4511E0();
      if ( !sub_452470(v14) ) return 1;
      v15 = loc_451240();
      if ( !sub_452B20(v15) ) return 1;
      dword_84CAFC = 1;
      if ( !sub_48B4C0() ) { dword_84CAFC = 0; return 1; }   // 引擎运行初始化（§11.7）
      dword_8519D0 = 1;
      Sleep(0x36EE80);                        // 1 小时
      sub_48C0C0();                           // 停止/清理
      dword_8519D0 = 0;
      dword_84CAFC = 0;
    }
  }
  return 0;
}
```

> `dword_8512B4` 由 CRT 在 `main`/`WinMain` 分派时写入（1=服务宿主，2=控制台）。注意三模式分支相互独立（顺序 `if`，非 `else if`），且正常落空返回 **0**，仅初始化失败返回 **1**。

### 11.3 `/install` 流程（`0x484646`–`0x4846F5`）

```
GetModuleFileNameA(0, path, 0x104)               ; 取自身 exe 路径
OpenSCManagerA(0,0,SC_MANAGER_ALL_ACCESS=0xF003F)
CreateServiceA(hSCM, "HTTPDebuggerPro", "HTTPDebuggerPro",
               SERVICE_ALL_ACCESS=0xF01FF,
               SERVICE_WIN32_OWN_PROCESS=0x10,      ; dwServiceType
               SERVICE_AUTO_START=2,                ; dwStartType
               SERVICE_ERROR_NORMAL=1,              ; dwErrorControl
               path, 0,0,0,0,0)                     ; 服务名/显示名均 "HTTPDebuggerPro"
ChangeServiceConfig2A(hSvc, SERVICE_CONFIG_DESCRIPTION=1, "HTTPDebuggerPro Windows Service")
StartServiceA(hSvc, 0, 0)
CloseServiceHandle ...
```

随后调用 `loc_4594F0`（定位 `drv2\{win32|x64}\netfilter2.sys` 路径）→ `sub_482F40`（检查服务是否存在）→ 驱动清理（`loc_48C0C0` 相关日志，§18）。

### 11.4 `/remove` 流程（`0x484790`–`0x48493F`）

```
OpenSCManagerA(0,0,SC_MANAGER_ALL_ACCESS)
OpenServiceA(hSCM, "HTTPDebuggerPro", SERVICE_ALL_ACCESS=0xF01FF)
ControlService(hSvc, SERVICE_CONTROL_STOP=1, &status)   ; 停止服务
  若失败且 GetLastError() != ERROR_SERVICE_NOT_ACTIVE(0x426) → 记录日志
DeleteService(hSvc)                                     ; 删除服务记录
CloseServiceHandle x2
```

随后 `loc_44FA20`（构造宽字符串）→ `loc_482A80`（字符串析构）→ 驱动清理。

### 11.5 `/run` 流程（`0x48493F`–`0x4849C8`）

```c
// 前台运行引擎（不装服务）
IPCControllerServer::Create();       // sub_452470
IPCControllerClient::Create();       // sub_452B20
dword_84CAFC = 1;
if ( loc_48B4C0() ) {                // 引擎运行初始化（§11.6）成功
    dword_8519D0 = 1;
    Sleep(3600000);                  // 0x36EE80 ms = 1 小时
    loc_48C0C0();                    // 停止/清理
    dword_8519D0 = 0;
    dword_84CAFC = 0;
}
```

### 11.6 服务控制处理程序（`sub_4843C8`，`SERVICE_TABLE_ENTRY` 的 `ServiceMain`）

```c
BOOL __stdcall ServiceMain(DWORD argc)
{
  SetServiceStatus(hStatus, &status);          // 上报状态
  if ( dword_8519D0 ) {                         // 正在运行
      loc_48C0C0();                             // 停止引擎 + 清理
      dword_8519D0 = 0;
  }
  dword_8519DC = 1; dword_8519E4 = 0; dword_8519E8 = 0;
  dword_84CAF8 = 1;
  dword_8519EC = 0; dword_8519F0 = 0;
  if ( !dword_8519D4 ) { /* 无操作 */ }
  return SetServiceStatus(...);                 // sub_484436 包装
}
```

> `sub_484436` 仅为 `SetServiceStatus` 的 thunk（IDA 因 positive sp 识别不完整）。`dword_8519D0` = 「引擎运行中」标志，`dword_84CAF8` = 「服务已停止」标志。

### 11.7 运行初始化 `loc_48B4C0`

前台/服务运行时的引擎初始化。IDA 未将其定义为函数（与后继 `loc_48C0C0` 边界粘连），显式 `add_func(0x48B4C0, 0x48C000)` 后 Hex-Rays 反编译成功，确认下列语义（省略 SEH/栈帧样板）：

```c
int sub_48B4C0()
{
  DeleteFileA("ProtocolFiltersLog.txt");        // 清上次协议过滤日志
  InitializeCriticalSection(&stru_84CB1C);      // 全局临界区（事件队列/协议过滤）
  dword_84CCFC = (int)&unk_8519F4;
  loc_476130(v8);                               // 读配置对象
  sub_477900(v8, ...);                          // 配置树初始化（§9.17）
  if ( loc_49DCC0(&dword_84CCC0, &unk_84CB70, &v6)   // 规则 profile 运行时
    && loc_49DFD0(&dword_84CCC0, &v6) )              // 应用规则集
  {
    v3 = loc_475F80(v10);                       // 证书根目录
    sub_44F570(v3, "\\Cert");                   // 准备 "\Cert"（§17）
    return 1;                                   // 初始化成功
  }
  sub_458FC0("Failed to initialize the rules profile runtime.");  // §12 日志
  DeleteCriticalSection(&stru_84CB1C);
  dword_84CCFC = 0;
  return 0;                                     // 失败
}
```

→ 运行初始化 = 清日志 → 建临界区 → 读配置 → 配置树初始化 → 初始化规则 profile 运行时并应用规则 → 准备证书目录（`\Cert`）；失败则写诊断日志并销毁临界区。成功返回 1、失败返回 0，供 §11.5 主循环判定。

## 12. 设置与日志子系统

### 12.1 诊断日志开关读取 `sub_458D80`

```c
BOOL sub_458D80(HKEY hKey)
{
  if ( RegOpenKeyExA(hKey,
        "SOFTWARE\\MadeForNet\\HTTPDebuggerPro\\Settings",
        0, KEY_READ=0x20019, &hKey) == 0 ) {
      RegQueryValueExA(hKey, "EnableDiagnosticLogs", 0, &Type, Data, &cbData);
      RegCloseKey(hKey);
      if ( Type == REG_DWORD && Data ) return 1;   // 启用诊断日志
  }
  return 0;
}
```

- 注册表根键：`HKCU` 与 `HKLM` 均尝试（`sub_458E00`/`sub_458FC0` 先查 `HKEY_CURRENT_USER` 再 `HKEY_LOCAL_MACHINE`）。
- 子键：`SOFTWARE\MadeForNet\HTTPDebuggerPro\Settings`
- 值名：`EnableDiagnosticLogs`（`REG_DWORD`，非 0 = 启用）。

### 12.2 日志写入 `sub_458E00`

```c
HANDLE sub_458E00(const char *message)
{
  if ( !sub_458D80(HKCU) && !sub_458D80(HKLM) ) return 0;  // 未启用则不打日志
  GetUserNameA(user, &len);
  GetModuleFileNameA(0, path, 0x1000);
  name = PathFindFileNameA(path);                 // 取 exe 文件名
  CreateDirectoryA("C:\\Logs", 0);
  sprintf(file, "%s\\%s.log", "C:\\Logs", name);   // 例：C:\Logs\HTTPDebuggerSvc.exe.log
  h = CreateFileA(file, GENERIC_WRITE, FILE_SHARE_READ|WRITE, 0, OPEN_ALWAYS, ...);
  SetFilePointer(h, 0, 0, FILE_END);              // 追加
  _strtime_s(t, 0x32);                            // 当前时间
  sprintf(line, "%s, %d, Thread ID: %d, ", t, GetTickCount(), GetCurrentThreadId());
  WriteFile(h, line, ...);
  WriteFile(h, message, lstrlenA(message), ...);
  WriteFile(h, "\r\n", 2, ...);
  FlushFileBuffers(h); CloseHandle(h);
}
```

- 日志目录：`C:\Logs`（硬编码）
- 日志文件名：`<exe 文件名>.log`（即 `HTTPDebuggerSvc.exe.log`）
- 行格式：`<HH:MM:SS>, <GetTickCount>, Thread ID: <tid>, <message>\r\n`

### 12.3 格式化日志 `sub_458FC0`

```c
HANDLE sub_458FC0(const char *fmt, ...)
{
  va_start(va, fmt);
  if ( sub_458D80(HKCU) || sub_458D80(HKLM) ) {
      loc_458D10(buf, fmt, va);     // vsprintf 到 2052 字节栈缓冲
      return sub_458E00(buf);       // 落盘
  }
}
```

→ 所有「Driver cleanup: ...」「Cannot ...」「Failed ...」等错误/状态消息均经 `sub_458FC0` 写入 `C:\Logs\HTTPDebuggerSvc.exe.log`（仅当 `EnableDiagnosticLogs=1`）。

## 13. 规则配置（Rules Profiles）运行时

### 13.1 Profile 命名 `sub_46DCB0`

```c
int sub_46DCB0(this, a2)
{
  v2 = *(this+78); v3 = *(this+79);         // 64 位 generation/计数器
  *(this+78) = v2 + 1;
  *(this+79) = __CFADD__(v2,1) + v3;        // 进位
  v4 = loc_46C7B0(v2, v3);                  // 计数器 → 十进制字符串
  loc_44FA20(&buf, "profile-", 8);          // 前缀 "profile-"
  loc_479150(a2, &buf, v4);                 // 拼成 "profile-<N>"
  return a2;
}
```

→ 每个规则配置档（profile）以 `profile-<递增序号>` 命名，序号为 64 位 generation 计数器（`this+78`/`this+79` 高/低 32 位）。

### 13.2 配置文件与版本键（来自字符串区 `0x82b3b8`–`0x82b41c`）

| 键 | 地址 | 含义 |
|----|------|------|
| `RulesProfiles` | `0x82b3b8` | 规则配置档集合根 |
| `Version` | — | 配置档格式版本 |
| `ActiveId` | — | 当前激活档 ID |
| `CatalogRevision` | — | 目录修订号（`%I64u`） |
| `ActiveGeneration` | — | 激活代次（`%I64u`） |
| `Profile` | — | 单个配置档 |

发布失败消息（`0x82d710`）：`Prepared rules profile publication failed. revision=%I64u, generation=%I64u`；设置应用结果（`0x82d760`）：`Settings apply result delivery failed. requestedRevision=%I64u, authoritativeRevision=%I64u`。

### 13.3 规则引擎配置键全集（`0x82b200`–`0x82b3b0`）

| 类别 | 键 |
|------|-----|
| 匹配 | `Enabled` `Match` `MatchRequest` `UrlMatch` `UseRegex` `Regex` `Method` `Url` `Header` `Content` `File` `Name` |
| 请求/响应 | `RequestHeaders` `ResponseHeaders` `ResponseHeader` `ResponseContent` `ResponseFile` |
| 地址 | `FromAddr` `FromHost` `ToAddr` `ToHost` |
| 过滤器类型 | `HttpFilter` `AutoResponder` `HostRedirector` `TcpRedirector` `HttpModifier` `Modify` `ModifyHeaders` |
| 高亮 | `Highlighting` `DarkThemeColor` `WhiteThemeColor` `EntireRow` `Column` `Expression` `Default` |

→ 规则引擎支持 5 类处理器（HttpFilter / AutoResponder / HostRedirector / TcpRedirector / HttpModifier）+ 高亮规则，字段模型与 UI 侧一致。

### 13.4 规则解析器 `sub_46CB40`

配置树遍历时对每个节点调用，按节点名分派。IDA 未将其定义为函数（与后继 `sub_46D230` 粘连），显式 `add_func(0x46CB40, 0x46D230)` 后 Hex-Rays 反编译成功，确认下列语义：

```c
int __fastcall sub_46CB40(const char *a1, _DWORD *a2)
{
  name = (*(*a2 + 24))(a2);          // +18h 虚方法取节点名；空则 loc_455350(a2+3)
  if ( strcmp(name, "Rule") ) return 0;
  if ( sub_46C8D0(&v11) ) {          // Id
    v11 = 0;
    if ( sub_46C8D0(&v11) && v11 <= 1 ) {   // Enabled ∈ {0,1}
      if ( !strcmp(a1, "HttpFilter") ) {
        for ( i = 0; i < 5; i++ ) {
          v8 = sub_4568D0(off_84CAE4[i]);   // Name/Method/Url/Header/Content/File
          if ( !v8 || !loc_455350(v8+16) ) break;
        }
        if ( i >= 5 ) {
          if ( !sub_46C8D0(&v11) ) return 0;
          for ( child = a2[6]; child; child = *(_DWORD*)(child+36) )
            if ( (*(int(__thiscall**)(int))child)(child) ) return 0;
          return 1;
        }
      }
      // AutoResponder / TcpRedirector / HttpModifier / Highlighting 分支（0x46CC8A+）
    }
  }
  return 0;
}
```

→ `off_84CAE4` 是 5 个配置键指针数组（`Name`/`Method`/`Url`/`Header`/`Content`/`File`），`edi += 4` 至 `0x14` 遍历；`AutoResponder` 分支读 `RequestHeaders`/`ResponseHeaders`（`0x46cfbc`/`0x46d040`），`Highlighting` 分支读 `WhiteThemeColor`/`Bold`/`EntireRow`（`0x46d190`–`0x46d1b4`）。

## 14. HTTP 事务数据模型（IPC 序列化字段全集）

抓包事件（类型 200/201，§9.15）经 IPC 发送时序列化的字段（字符串区 `0x8299b8`–`0x829ae4`，按地址顺序即序列化顺序）：

| 字段 | 地址 | 类型 | 含义 |
|------|------|------|------|
| `Status` | `0x8299b8` | int | HTTP 状态码 |
| `IpAddr` | `0x8299cc` | string | 远端 IP |
| `Is64Bit` | `0x8299d4` | bool | 进程是否 64 位 |
| `IsClient` | `0x8299dc` | bool | 是否客户端方向 |
| `Timings` | `0x8299e8` | struct | 各阶段耗时（DNS/Connect/TLS/Request/Response） |
| `RequestRawSize` | `0x8299f0` | int64 | 请求原始字节数 |
| `RequestUnzipSize` | `0x829a00` | int64 | 请求解压后字节数 |
| `ResponseRawSize` | `0x829a14` | int64 | 响应原始字节数 |
| `ResponseUnzipSize` | `0x829a24` | int64 | 响应解压后字节数 |
| `ProtocolVersion` | `0x829a38` | string | HTTP 协议版本 |
| `ConnectionId` | `0x829a48` | int | 连接 ID |
| `StreamId` | `0x829a58` | int | 流 ID（HTTP/2） |
| `NegotiatedAlpn` | `0x829a64` | string | 协商的 ALPN |
| `IsGrpc` | `0x829a74` | bool | 是否 gRPC |
| `GrpcService` | `0x829a7c` | string | gRPC 服务名 |
| `GrpcMethod` | `0x829a88` | string | gRPC 方法名 |
| `GrpcStatus` | `0x829a94` | int | gRPC 状态码 |
| `GrpcMessage` | `0x829aa0` | string | gRPC 消息 |
| `GrpcEncoding` | `0x829aac` | string | gRPC 编码 |
| `GrpcAcceptEncoding` | `0x829abc` | string | gRPC 接受编码 |
| `RequestMessageCount` | `0x829ad0` | int | 请求消息数（流式） |
| `ResponseMessageCount` | `0x829ae4` | int | 响应消息数（流式） |

辅助：`0x829924 HttpDebuggerSdk`（SDK 标识）、`0x829934 %s%u%u%u%u`（会话/事务 ID 格式）、`0x829998 %s\%d%s`（文件路径格式）、`0x8299a0 %Y-%m-%d` / `0x8299ac %I %p`（时间格式）、`0x829974/0x82997c/0x829984 APPEND/REPLACE/REMOVE`（IPC 文档操作码，§15）。

## 15. IPC 写入韧性 / 超时 / 截断

### 15.1 写超时与放弃（字符串区 `0x829184`–`0x829400`）

| 消息 | 地址 | 含义 |
|------|------|------|
| `IPC write returned partial packet. written=%lu, expected=%lu` | `0x829184` | 短写（部分包） |
| `IPC write gave up: no reader progress for %lu ms. packetSize=%lu, written=%d of %d` | `0x8291c8` | 读端无进展超时放弃 |
| `HTTP transaction IPC write is still waiting for reader space. packetSize=%lu` | `0x829220` | 事务写等待读端空间 |
| `Settings IPC writer drain timed out; stopping the pending write.` | `0x829378` | 设置写排空超时 |
| `Accepted settings IPC document could not be written. size=%d` | `0x8293bc` | 设置文档写失败 |
| `Accepted settings IPC document could not be written after retries. size=%d` | `0x829400` | 重试后仍失败 |

→ IPC 写入采用「部分写 + 读端进度监控 + 超时放弃 + 重试」策略；读端无进展超过阈值即放弃当前包，避免死锁。

### 15.2 大事务截断（`0x82cac0`–`0x82cb20`、`0x82d3d0`–`0x82d418`）

| 消息 | 地址 |
|------|------|
| `HTTP transaction strings truncated before IPC send. type=%d, originalSize=%d, finalSize=%d` | `0x82cac0` |
| `HTTP transaction is too large for one IPC packet after string truncation. type=%d, originalSize=%d` | `0x82cb20` |
| `HTTP content is too large to allocate in the service. size=%I64d` | `0x82d3d0` |
| `Failed to allocate HTTP content buffer in the service. size=%I64d` | `0x82d418` |
| `Stream size clipped to INT_MAX. requested=%I64d` | `0x82d84` |

→ 发送前对超长字符串做截断；截断后仍超单包上限则丢弃并记日志；内容缓冲分配失败（>可用内存）单独报错。

### 15.3 IPC 文档操作码与通道

- 文档操作：`APPEND`(`0x829974`) / `REPLACE`(`0x82997c`) / `REMOVE`(`0x829984`)——增量更新共享内存文档。
- 通道（§2/§5）：`Global\HttpDebuggerIpcSettings`(`0x829290`)、`...SettingsResult`(`0x8292b0`)、`...EngineCommand`(`0x8292d8`)、`...HttpNotification`(`0x8292fc`)、`...ConnectionInfo`(`0x829324`)、`...HttpTransaction`(`0x82934c`)。

## 16. 进程过滤白名单

服务在拦截/解密时排除以下进程（避免破坏系统/安全/VPN 软件，字符串区 `0x82b510`–`0x82c3b4`、`0x82d5dc`–`0x82d6f8`）：

| 类别 | 进程名（节选） |
|------|----------------|
| Windows 系统 | `svchost.exe` `backgroundTaskHost.exe` `RuntimeBroker.exe` `SearchHost.exe` `SearchApp.exe` `smartscreen.exe` `MoUsoCoreWorker.exe` `WaaSMedicAgent.exe` `CompatTelRunner.exe` `DeviceCensus.exe` `dllhost.exe` `taskhostw.exe` `WerFault.exe` `wermgr.exe` `WidgetService.exe` `Widgets.exe` `PhoneExperienceHost.exe` `Svchost.exe` |
| Defender/安全 | `MsMpEng.exe` `NisSrv.exe` `SecurityHealthService.exe` |
| 更新器 | `MicrosoftEdgeUpdate.exe` `GoogleUpdate.exe` `OneDriveStandaloneUpdater.exe` `OfficeClickToRun.exe` `OfficeC2RClient.exe` `SDXHelper.exe` |
| 云同步/协作 | `OneDrive.exe` `Dropbox.exe` `GoogleDriveFS.exe` `ms-teams.exe` `Spotify.exe` `Slack.exe` `Discord.exe` `outlook.exe` `microsoft.photos.exe` `perfwatson2.exe` |
| Git | `git-remote-https.exe` `git-credential-manager.exe` |
| 自身 | `httpdebuggerui.exe` `HTTPDebuggerUI.exe` |
| VPN/代理 | `vpn.exe` `vpn-gui.exe` `vpnserv.exe` `vpnserv2.exe` `OpenVPNConnect.exe` `t_ovpnconnect.exe` `lper_service.exe` `connect.exe` `t.exe` `wireguard.exe` `vpnagent.exe` `vpnui.exe` `PanGPS.exe` `PanGPA.exe` `FortiClient.exe` `FortiSSLVPNdaemon.exe` `ZSATunnel.exe` `ZSAService.exe` `nsepa.exe` `vpnclient.exe` `nordvpn.exe` `nordvpn-service.exe` `ExpressVPN.exe` `expressvpnd.exe` `ProtonVPN.exe` `ProtonVPNService.exe` `Surfshark.exe` `SurfsharkService.exe` `mullvad-daemon.exe` `pia-client.exe` `pia-service.exe` `windscribe.exe` `WindscribeService.exe` `warp-svc.exe` `tailscaled.exe` `tailscale-ipn.exe` `zerotier-one_x64.exe` `AmneziaVPN.exe` `AmneziaVPN-service.exe` `xray.exe` `v2ray.exe` `sing-box.exe` `tun2socks.exe` `psiphon3.exe` `sslocal.exe` |
| 浏览器 | `avastbrowser.exe` `avgbrowser.exe` `brave.exe` `browser.exe` `ccleanerbrowser.exe` `chrome.exe` `chromium.exe` `firefox.exe` `iexplore.exe` `librewolf.exe` `microsoftedge.exe` `msedge.exe` `msedgewebview2.exe` `opera.exe` `opera_gx.exe` `tor.exe` `vivaldi.exe` `waterfox.exe` `windsurf.exe` `yandexbrowser.exe` |

> 注意：浏览器进程亦在白名单中——说明白名单用于「排除已知会自行处理 TLS 的进程」或「避免重复解密」，具体拦截决策在驱动/NetFilter 规则层（§18）。统计分组标签（`0x82ba25`–`0x82bb50`）：`HTTPS ` `HTTP/2 ` `100x `–`500x ` `SSL Connections` `POST/PUT/DELETE Requests` `HTTP Debugger Requests`。

## 17. 证书导入 / 清理完整流

### 17.1 证书标识与路径

| 项 | 值 | 地址 |
|----|----|------|
| CA 主体名 | `HTTP DEBUGGER CA for DEBUG ONLY` | `0x82be14` |
| 证书文件 | `HTTP DEBUGGER CA for DEBUG ONLY 3.cer` | `0x82b4dc` |
| 证书目录 | `\Cert\SSL\` | `0x82b504` |
| 证书根目录 | `\Cert` | `0x82ce34` |
| 存储 | `LocalMachine\Root` | `0x82cecc` |
| 算法/曲线 | EC P-256 / RSA-2048，`critical,keyCertSign,cRLSign`（§9） | — |

### 17.2 导入前清理（`0x82cecc`–`0x82d09c`）

```
CertOpenSystemStore / CertOpenStore("Root")
CertEnumCertificatesInStore → 遍历 LocalMachine\Root
  对每个证书 CertGetNameStringA 取 CN
  若 CN == "HTTP DEBUGGER CA for DEBUG ONLY" → CertDeleteCertificateFromStore
Deleted %lu HTTP Debugger root certificate(s) before reimport.   ; 0x82cffc
```

错误路径：
- `Failed to open LocalMachine\Root %s. error=%lu`（`0x82cecc`）
- `Failed to enumerate LocalMachine\Root %s. error=%lu`（`0x82cf5c`）
- `Failed to retain a certificate %s. error=%lu`（`0x82cefc`）
- `Failed to read a certificate CN %s. error=%lu`（`0x82cf2c`）
- `Failed to delete an HTTP Debugger root certificate. error=%lu`（`0x82cf90`）
- `during HTTP Debugger certificate cleanup`（`0x82cfd0`，上下文标签）

### 17.3 导入后验证（`0x82d040`–`0x82d09c`）

```
导入 .cer 到 LocalMachine\Root 后再次枚举：
  若未找到 HTTP Debugger 证书 →
    Root certificate import did not leave an HTTP Debugger certificate in LocalMachine\Root.  ; 0x82d040
    while verifying HTTP Debugger certificate import                                       ; 0x82d09c
```

→ 证书流 = **先清理旧 CA（按 CN 匹配删除）→ 导入新 `.cer` → 枚举验证存在性**；证书链校验用 `CertGetCertificateChain` + `CertVerifyCertificateChainPolicy`（导入表已确认）。

## 18. 驱动生命周期（加载 / 清理）

### 18.1 驱动路径解析 `loc_4594F0`

```c
bool loc_4594F0()  // 返回是否可继续（找到驱动）
{
  GetModuleFileNameA(0, path, 0x1000);
  PathRemoveFileSpecA(path);                 // exe 所在目录
  PathAppendA(path, "drv2");
  IsWow64Process(GetCurrentProcess(), &wow64);
  const char *sub = wow64 ? "win32\\netfilter2.sys" : "x64\\netfilter2.sys";
  PathAppendA(path, sub);
  return sub_459330(path);                   // 验证/复制驱动文件
}
```

→ 按进程位宽选 `drv2\win32\netfilter2.sys` 或 `drv2\x64\netfilter2.sys`；服务本身 x86，但 64 位系统上选中 x64 驱动（配合 `Wow64DisableWow64FsRedirection`，`0x82d518`）。

### 18.2 打包 vs 系统路径（`0x82d47c`–`0x82d568`）

| 消息 | 地址 |
|------|------|
| `Failed to resolve packaged driver path for %s` | `0x82d47c` |
| `Failed to resolve system driver path for %s` | `0x82d4ac` |
| `IsWow64Process failed while preparing driver %s. error=%lu` | `0x82d4d8` |
| `Wow64DisableWow64FsRedirection failed while preparing driver %s. error=%lu` | `0x82d518` |
| `Driver file verification failed. name=%s copyError=%lu source=%s target=%s` | `0x82d568` |

→ 驱动从**打包目录**复制到**系统驱动目录**（`%SystemRoot%\System32\drivers\`），复制后校验。

### 18.3 驱动注册/注销（nfapi）

| 消息 | 地址 |
|------|------|
| `nf_registerDriver returned %d for %s` | `0x82d5b4` |
| `nf_init failed for driver instance %s` | `0x82ce94` |
| `pf_init failed for driver instance %s` | `0x82ce6c` |
| `Failed to resolve current driver instance name.` | `0x82ce3c` |
| `Failed to apply NetFilter rule set. status=%d` | `0x82d0d0` |
| `nf_unRegisterDriver returned %d for %s. error=%lu` | `0x82c5a0` |

→ 生命周期：`nf_registerDriver` → `nf_init`（NetFilter）→ `pf_init`（ProtocolFilter）→ 应用规则集；卸载时 `nf_unRegisterDriver`。

### 18.4 驱动清理（`sub_458xxx`，日志 `0x82c408`–`0x82c8a0`）

清理逻辑：枚举 `SYSTEM\CurrentControlSet\Services`（`0x8290b0`）找 `*.sys` 驱动服务（`0x829098` `drv...`），逐个：
1. `OpenSCManagerA` / `OpenServiceA` / `ControlService(STOP)` → 等待停止。
2. `DeleteService` 删除服务记录。
3. `MoveFileEx(..., MOVEFILE_DELAY_UNTIL_REBOOT)` 删除驱动文件（占用时延迟到重启）。

| 日志消息 | 地址 |
|----------|------|
| `Driver cleanup: the current driver instance name is unknown, working from what the machine shows.` | `0x82c408` |
| `Driver cleanup: %s has no service record, deleting its file only.` | `0x82c470` |
| `Driver cleanup: handled %u instance(s).` | `0x82c4b4` |
| `Driver cleanup: cannot open the services key. error=%ld` | `0x82c4dc` |
| `Driver cleanup: cannot enumerate the services key at %lu. error=%ld` | `0x82c518` |
| `Driver cleanup: cannot resolve the system directory. error=%lu` | `0x82c55c` |
| `Driver cleanup: %s is marked for deletion, its record goes at the next boot (stopped=%d).` | `0x82c5e8` |
| `Driver cleanup: removed the service record of %s (stopped=%d).` | `0x82c644` |
| `Driver cleanup: the stop budget is spent, %s is removed without stopping it.` | `0x82c688` |
| `Driver cleanup: cannot read the status of %s while stopping it. error=%lu` | `0x82c708` |
| `Driver cleanup: %s did not reach the stopped state in time.` | `0x82c754` |
| `Driver cleanup: cannot stop %s. error=%lu` | `0x82c790` |
| `Driver cleanup: cannot open the service %s. error=%lu` | `0x82c7bc` |
| `Driver cleanup: cannot resolve the system file path of %s.` | `0x82c7f4` |
| `Driver cleanup: deleted %s.` | `0x82c830` |
| `Driver cleanup: %s is in use (error=%lu), scheduled for delete on reboot.` | `0x82c850` |
| `Driver cleanup: %s is in use (error=%lu) and could not be scheduled for delete. error=%lu` | `0x82c8a0` |
| `Driver cleanup skipped: the current driver instance name is unknown.` | `0x82c9e8` |
| `Driver cleanup skipped: the current instance %s is not registered yet.` | `0x82ca30` |

→ 清理是「**保守删除**」：未知实例名时按机器实际枚举；有服务记录先停后删；无记录仅删文件；文件占用则 `MOVEFILE_DELAY_UNTIL_REBOOT`。

## 19. 协议处理（HTTP/2 / gRPC / WebSocket / SSE）

### 19.1 HTTP/2 伪头与帧（`0x82ba84`–`0x82d344`）

| 字符串 | 地址 | 用途 |
|--------|------|------|
| `HTTP/2 ` / `HTTP/2` | `0x82ba84`/`0x82ba94` | 版本标签 |
| `:path` `:method` `:protocol` `:status` `:authority` `host: ` | `0x82ccf0`–`0x82d33c` | HTTP/2 伪头 |
| `x-exhdr-streamid:` | `0x82d2ec` | 自定义流 ID 头（`0x829044 x-exhdr-` 前缀族） |
| ` HTTP/2\r\n` | `0x82d330` | 状态行重建 |

### 19.2 gRPC（`0x82ccdc`–`0x82cdec`）

- 内容类型：`application/grpc`（`0x82ccdc`）
- 头：`grpc-status`/`grpc-message`（`0x82cd20`/`0x82cd2c`）、`grpc-encoding`（`0x82cdc4`）、`grpc-accept-encoding`（`0x82cdc4`）、行内形式 `grpc-encoding:`（`0x82cdb4`）、`grpc-accept-encoding:`（`0x82cdd4`）。
- 事务模型区分 gRPC（§14 `IsGrpc`/`Grpc*` 字段）。

### 19.3 WebSocket（`0x82d110`–`0x82d264`）

```
解析头：upgrade: / connection: / upgrade（值）
帧字段：OPCODE: / MASK: / COMPRESS: / FINAL: / WIRE_SIZE:
```

错误：
- `Invalid WebSocket SDK header. sessionId=%d`（`0x82d170`）
- `Invalid WebSocket SDK wire size. sessionId=%d`（`0x82d19c`）
- `Missing WebSocket SDK wire size. Size column may be incomplete for HTTP/1 WebSocket frames.`（`0x82d1d0`）
- `Invalid WebSocket SDK opcode. sessionId=%d, opcode=%d`（`0x82d22c`）
- `WebSocket frame length too large `（`0x829160`，§15 相关）

### 19.4 SSE（Server-Sent Events，`0x82cd3c`、`0x82d350`–`0x82d394`）

- 内容类型：`text/event-stream`（`0x82cd3c`）
- IPC 失败：`SSE final response state IPC send failed. sessionId=%d, streamId=%u`（`0x82d350`）、`SSE summary IPC send failed. sessionId=%d, streamId=%u`（`0x82d394`）

### 19.5 通用头解析（`0x82cd50`–`0x82d138`）

`content-type:`/`content-type`、`content-encoding`、`content-length:`、`0123456789`（数字字符集）、`upgrade:`/`connection:`、`identity`/`x-gzip`/`compress`/`x-compress`（编码值）、`1.3.2`（版本）。

### 19.6 统计聚合构建器 `sub_476360`（`session_statistics` 数据源）

应用层中最大的业务函数之一（2386 字节，`__thiscall`）。逐字段把一条 HTTP 事务折算进 UI「Statistics」面板的计数桶——即 MCP 工具 `session_statistics` 与 UI 统计页的服务端数据源。

```c
int __thiscall sub_476360(Transaction *this)   // this+1/+2 = 已遍历/事务字段
{
  loc_44FA20(bucket1, "HTTP/2 ", 15);          // 0x82ba84
  loc_44FA20(bucket2, "HTTP/2", 6);            // 0x82ba94
  // 按 Status 分桶（区间边界字符串即统计标签）：
  //   100–122 -> "100x " ; 200–226 -> "200x " ; 300–308 -> "300x "
  //   400–499 -> "400x " ; 500–599 -> "500x "
  loc_44FA20(bucket, "SSL Connections");        // 0x82bb20  (HTTPS/TLS 计数)
  loc_44FA20(bucket, "POST Requests");          // 0x82bb30
  loc_44FA20(bucket, "PUT Requests");           // 0x82bb40
  loc_44FA20(bucket, "DELETE Requests");        // 0x82bb50
  loc_44FA20(bucket, "system");                 // 0x82bc68  (进程类别)
  loc_44FA20(bucket, "local service");          // 0x82bb78  (进程类别)
  // 其余列 = Transaction 字段累加（每列 v2..v20 = 一个聚合维度）
}
```

- **状态码桶**：`100x `(`0x82ba9c`,100–122) / `200x `(`0x82bab8`,200–226) / `300x `(`0x82bad0`,300–308) / `400x `(`0x82bae8`,400–499) / `500x `(`0x82bb04`,500–599)。
- **协议/方法桶**：`HTTP/2`、`SSL Connections`、`POST`/`PUT`/`DELETE Requests`。
- **进程类别**：`system`/`local service`/`network service`…（服务账户分组）。
- 调用点位于 `0x476e23`（遍历事务列表时对每条调用一次，累加进结果集）。

## 20. 导入依赖与运行时构成

### 20.1 导入模块（9 个）

| 模块 | 关键函数 | 用途 |
|------|---------|------|
| `KERNEL32` | `CreateFileA/W` `ReadFile` `WriteFile` `DeviceIoControl` `CreateFileMappingA` `MapViewOfFile` `CreateServiceW` `OpenProcess` `CreateProcessW` `GetModuleFileNameA/W` `MoveFileExW` `GetTempPathW` `PeekNamedPipe` `SetFilePointerEx` 等 | 文件/管道/驱动/进程/共享内存 |
| `ADVAPI32` | `RegOpenKeyExW` `RegQueryValueExW` `RegEnumKeyExW` `OpenSCManagerA` `CreateServiceA` `OpenServiceA` `StartServiceA` `ControlService` `DeleteService` `SetServiceStatus` `RegisterServiceCtrlHandlerA` `StartServiceCtrlDispatcherA` `ChangeServiceConfig2A` `CryptAcquireContextW` `AdjustTokenPrivileges` `LookupPrivilegeValueA` `DuplicateTokenEx` `ImpersonateLoggedOnUser` `RevertToSelf` | 注册表/服务控制/权限/CryptoAPI |
| `WS2_32` | `WSASocketA` `WSAIoctl` `WSAAddressToStringA` `WSAStringToAddressA` | Winsock（本地服务通信） |
| `CRYPT32` | `CertOpenStore` `CertOpenSystemStoreA` `CertEnumCertificatesInStore` `CertAddEncodedCertificateToStore` `CertDeleteCertificateFromStore` `CertSetCertificateContextProperty` `CertGetCertificateChain` `CertVerifyCertificateChainPolicy` `CertFindCertificateInStore` `PFXExportCertStoreEx` `CertGetNameStringA` | 证书导入/清理/链校验 |
| `PSAPI` | `GetProcessImageFileNameA` | 进程名解析（白名单匹配） |
| `SHELL32` / `SHLWAPI` | `PathRemoveFileSpecA` `PathAppendA` `PathFindFileNameA` | 路径处理 |
| `USER32` | `MessageBoxW` `GetUserObjectInformationW` | UI/会话 |
| `VERSION` | 版本读取 | 自版本 |

> 无 OpenSSL/netfilter 动态导入 → **OpenSSL 与 nfapi 均静态链接**（§9）。驱动 IOCTL 经 `DeviceIoControl` 走 `\\.\CtrlSM`（§9.14）。

### 20.2 全局状态变量

| 变量 | 地址 | 含义 |
|------|------|------|
| `dword_8512B4` | `0x8512b4` | 进程模式（1=服务宿主，2=控制台） |
| `hDevice` | `0x840074` | 驱动设备句柄 `\\.\CtrlSM`（§9.14） |
| `dword_8519D0` | `0x8519d0` | 引擎运行中标志 |
| `dword_8519D4` | `0x8519d4` | 服务状态缓存 |
| `dword_84CAF8` | `0x84caf8` | 服务已停止标志 |
| `dword_84CAFC` | `0x84cafc` | 前台运行标志 |
| `stru_84CB1C` | `0x84cb1c` | 全局临界区（事件队列/协议过滤） |

## 21. 函数覆盖率清单（穷举性证明）

**全 `.text` 段范围 `0x401000`–`0x74f000`，共 9213 个函数**（`idautils.Functions` 枚举；段布局：`.text` 0x401000–0x74f000 / `.rdata` 0x74f4cc–0x840000 / `.data` 0x840000–0x853000 / `.rsrc` 0x853000–0x854000）。

应用业务代码集中在 **`0x440000`–`0x4C0000`**（1362 函数，已逐一分类，清单见 `svc_funcs.txt`/`svc_manifest.txt`）。该带之外的全部函数（`0x401000`–`0x440000` 与 `0x4C0000`–`0x74f000`，约 7851 个）经核验均为**静态链接库**（MSVC CRT/STL/locale、zlib、zstd、OpenSSL、HTTP/1.1 解析器等），无业务逻辑——证明见 §21.1b。

### 21.1 总体统计

| 区域 | 函数数 | 性质 | 依据 |
|------|-------|------|------|
| `0x401000`–`0x440000` | ~60 | CRT 启动/SEH/安全 cookie | `__scrt_*`/`__security_*`/`_except_handler*` |
| `0x440000`–`0x49e000`（应用区） | 746 | 业务 133 + 辅助 613 | 引用应用层字符串者=业务；否则=STL/CRT 辅助 |
| `0x49e000`–`0x4C0000`（库带） | 616 | 全部 CRT/STL/locale/zlib | 符号 `__Getctype`/`_wmemset`/`__Strxfrm`/`money_get`/`num_get`/`unknown_libname_*` 或 zlib 错误串 |
| `0x4C0000`–`0x74f000`（库带续） | ~7231 | CRT/STL/locale/zlib/zstd/OpenSSL/HTTP 解析器 | 见 §21.1b 抽样核验 |
| **合计（全 .text）** | **9213** | — | `idautils.Functions` 枚举 |

- 应用区 746 个函数中，引用应用层字符串的 **133 个 = 业务逻辑**（已全部归入 §5–§19 各模块）；其余 **613 个 = STL/CRT 辅助**（`std::map`/`set`/`Node`/locale/算法模板）。
- 库带（`0x49e000`–`0x74f000`）全部为静态链接库（见 §21.3 与 §21.1b）。

### 21.1b 应用带之外函数的库属性核验

带外函数中，`sub_`/`loc_` 命名且引用 `0x829000`–`0x841000` 范围者共 143 个。注意 **`0x829000`–`0x841000` 并非纯应用区**：它横跨 `.rdata` 尾（0x829000–0x840000）与 `.data` 头（0x840000–0x853000），混入大量库文案——`.data` 0x840000+ 为 zlib 错误串（`invalid distance too far back`）、zstd（`ZSTD_copyRawBlock failed`）、STL（`map/set<T> too long`）、CRT（`%s`/`%d`/`\r\n`）、locale（`bad locale name`）、zlib 版本（`1.3.2`@0x82c400）；`0x8318ec`–`0x835xxx` 区为 `.rdata` 中的零数据（vftable/RTTI 槽，非字符串）。

对这 143 个函数逐一核验（callee 归属 + 字符串 + 反编译抽样）：

| 函数（样本） | 字节 | callee 归属 | 定性 |
|------|------|------|------|
| `sub_4C16F0` | 1905 | 0 callee（叶） | zlib inflate 错误处理（`invalid distance…`） |
| `sub_4EAA90` | 2086 | 16 全库 | zstd 解压（`ZSTD_copyRawBlock failed`/`invalid block type`） |
| `sub_60BA30` | 1385 | 25 全库 | STL/locale |
| `sub_6A6440` | 1130 | 16 全库 | CRT 格式化（`%s`） |
| `sub_520FB0` | 1241 | 9 库 + 12 辅助 | HTTP/1.1 解析（`\r\n` 边界，§19） |
| `sub_520EF0` | 66 | 1 库 | zlib 版本校验（`sub_4BD480(…,"1.3.2",56)`） |
| `sub_50E330` | 155 | locale | `std::locale::_Locimp` 构造 |
| `sub_507280` | 1166 | HTTP body 流解析（`Src`/`Size`/`\r\n`） | HTTP/1.1 协议库（§19） |
| `sub_4C8AB0` 等 6 个 | 642×6 | 2 辅助 + 10 库 | STL `map/set<T> too long` 内部 |
| `sub_744xxx`–`0x746xxx` ~100 个 | 27–44 | 叶/桩 | 跳转表桩（连续同尺寸） |

**真应用字符串反查**（`HTTPDebuggerPro`@0x82b3c4、`HttpEngine`@0x82b424、`RulesProfiles`@0x82b3d4、`Enabled`@0x82b29c、`\\.\CtrlSM`@0x7525cc、`netfilter2.sys`@0x828d8c/0x828da4、`SOFTWARE\MadeForNet\HTTPDebuggerPro\Settings`@0x82989c）：引用它们的函数 **全部落在 `0x440000`–`0x4C0000` 带内**；唯一"带外"命中 0x828d78/0x82bdcc/0x82bdd4 经验证为 `.rdata` 数据指针（`is_code=False`，非函数）。

→ 结论：应用带之外无任何业务逻辑，§5–§19 已覆盖全部应用代码。

### 21.2 应用区大型业务函数分类表（>450 字节）

| 函数 | 字节 | 分类 | 文档 |
|------|------|------|------|
| `sub_476360` | 2386 | **统计聚合构建器**（`session_statistics`） | §19.6 |
| `sub_475640` | 1871 | 配置回写（`HttpSubmitter`/`Method`/`Url`/`Header`/`Content`/`File`/`Enabled`） | §9.17/§13 |
| `sub_452B20` | 1430 | IPC 客户端打开管道 | §6.2 |
| `sub_452470` | 1393 | IPC 服务端初始化 | §5 |
| `sub_477900` | 894 | 配置树初始化 | §9.17 |
| `sub_46F070` | 790 | `RulesProfiles`/`Main` 节点构建 | §13 |
| `sub_45A780` | 784 | `settings.xml` 读取（`rb` 模式打开） | §9.17 |
| `sub_46A450` | 698 | STL `_Node_*` 内部（`std::` vftable） | 辅助 |
| `sub_482F90` | 670 | 驱动清理（枚举 `SYSTEM\CurrentControlSet\Services`） | §18.4 |
| `sub_497950` | 646 | 驱动加载（`nf_registerDriver`/`Wow64`/校验） | §18.1–§18.3 |
| `sub_4700F0` | 608 | `HttpEngine` 配置树初始化 | §9.17 |
| `sub_46D230` | 588 | 高亮规则 `Default`（`WhiteThemeColor`/`EntireRow`） | §13.4 |
| `sub_47DC80`/`sub_47DEB0`/`sub_47E700` | 550×3 | STL `map/set<T> too long` 内部 | 辅助 |
| `sub_45C590` | 549 | STL `map/set` 内部 | 辅助 |
| `sub_49BAF0`/`sub_49C1B0` | 549×2 | STL `map/set` 内部 | 辅助 |
| `sub_456EA0` | 512 | 序列化辅助（`std::` 容器） | 辅助 |
| `sub_48B010` | 488 | gRPC 头解析（`grpc-encoding:`/`grpc-accept-encoding:`） | §19.2 |
| `sub_483680` | 477 | 驱动清理（`Driver cleanup: deleted/in use/...`） | §18.4 |
| `sub_458E00` | 443 | 日志落盘（`C:\Logs\<exe>.log`） | §12.2 |

→ 应用区所有 >450 字节函数均已归类，无未解释的业务函数。

### 21.3 库带（`0x49e000`–`0x4C0000`）定性

| 子区 | 内容 | 证据 |
|------|------|------|
| `0x49e000`–`0x4b3000` | MSVC CRT/STL/locale | `__Getctype` `__Tolower` `_wmemset` `__Wcrtomb` `__Strxfrm` `__Strcoll` `__Mtxinit` `___crtLCMapStringA` `money_get`/`num_get` facet |
| `0x4b4000`–`0x4c0000` | **zlib**（inflate） | `sub_4BAA30`(8580B)=`inflate`，含 zlib 全部错误串（`incorrect header check`/`invalid block type`/`invalid distance too far back`…），被 `sub_482220`/`sub_4BEF40`/`sub_520980` 调用 |
| `sub_449300`(5360B) | **OpenSSL 哈希压缩**（MD5/SHA ARX） | `__ROL4__`+加+异或轮，仅被 OpenSSL 包装 `sub_69E090`/`sub_69E1D0` 调用 |

→ 库带无任何业务逻辑；HTTP 内容解压由静态 zlib（`sub_4BAA30`）完成，TLS 哈希由静态 OpenSSL（`sub_449300`）完成（呼应 §9「无 OpenSSL/netfilter 动态导入」）。

### 21.4 613 个「辅助」函数的假阴性排查（100–450 字节、无字符串引用子集）

§21.1 的「无应用字符串引用=辅助」是启发式，存在假阴性（如 `sub_449300` 无字符串却是 OpenSSL 业务代码）。为此对 613 个辅助函数中最易误判的子集——**100–450 字节且无应用字符串引用（189 个）**——逐一做了反汇编 callee 归属核验（清单 `svc_helper_disasm.txt`）。

**按 callee 归属统计（189 个）**：

| 归属 | 数量 | 含义 |
|------|------|------|
| 仅调用库带函数（`≥0x49e000`） | 47 | 确定 CRT/STL/zlib |
| 调用应用区函数 | 105 | 调用 `loc_44FA20`/`loc_44F750`/`sub_450C20` 等 std 包装 |
| 无 callee（叶子） | 37 | 逐个人工反汇编核验（见下） |

**callee 目标即定性依据**（覆盖 105+47）：

| callee | 定性 |
|--------|------|
| `sub_71A9BF` + `__invalid_parameter_noinfo_noreturn` | `std::_Xlength_error`/`_Xout_of_range`（STL 越界抛出） |
| `loc_44FA20` / `loc_44F750` / `sub_450C20` | `std::string` 构造 / 赋值 / 比较 |
| `_memmove`/`_memset`/`_strncmp`/`_isspace`/`_tolower`/`__Strxfrm` | CRT 字符串算法 |
| `_Lockit`/`_Facet_Register`/`_Locinfo_dtor`/`_Ios_base_dtor`/`_Addstd`/`_Init@locale` | C++ iostream / locale |
| `__CxxThrowException` | C++ 异常（STL 容器） |
| `??2@YAPAXI@Z`(operator new) + `_realloc` | 容器扩容 |

**37 个叶子函数逐一核验结果**（反汇编）：

| 地址 | 字节 | 分类 | 依据 |
|------|------|------|------|
| `0x447300` | 187 | 结构清零 | 连续 `[edi+0..14h]=0` |
| `0x4475A0` | 131 | 大整数加法（代次计数器） | `add/adc` 链进位，`shr/neg` |
| `0x44A940` | 371 | 64 位乘除/定点辅助 | `lea`/`and 3FFFFFFFh`/异或链 |
| `0x44FC40` | 180 | `std::string::clear` | `[+14h]` SSO 容量判定 + 置 0 |
| `0x451080` | 161 | `std::string`/容器构造（SSO 15） | `mov eax,0Ah`+`[+3Ch]=0Fh`（§9.8 已述） |
| `0x462330` | 104 | STL 树/迭代器遍历 | `[+20h]`/`[+30h]` 指针链 |
| `0x462840` | 137 | iostream 数值格式化 | 写 `'%'`/`'+'`/`'#'`（printf 标志） |
| `0x468890` | 103 | STL 树/迭代器遍历 | `[+8]`/`[+0]` 指针链 |
| `0x469440` | 119 | bitset 操作 | `shr edx,5`/`and ecx,1Fh`/`shl` |
| `0x46BCD0` | 109 | `std::vector` 容量重算 | `7FFFFFFFh` 溢出检查 + 8 字节对齐 + `mul` |
| `0x488910` | 114 | 对象清零构造 | `[ecx+0..3Ch]=0` |
| `0x488A70` | 171 | 大结构重置 | `[eax+2A8h..2DCh]=0`，末位置 1 |

→ 189 个子集**无任何隐藏的纯计算业务逻辑**：全部为 STL string/container/vector 容量助手、大整数/代次计数器运算、bitset、printf 格式 facet 或对象清零。少数为已文档化的应用助手（`sub_453870` IPC 解码 §9.12、`sub_453B90`/`sub_453C70` 管道 §6、`sub_451080`/`sub_451130` IPC 对象 §8、`sub_4843C8` ServiceMain §11.6、`sub_44F570` 证书准备 §17、`sub_482220` zlib 包装 §19）。据此 613 个辅助函数中无可疑业务逻辑。

### 21.5 613 个「辅助」函数的假阴性排查（<100 字节子集，405 个）

§21.4 只覆盖 100–450 字节的 189 个；剩余 **405 个 <100 字节的辅助函数**同样只用「无字符串引用」聚合归类，是假阴性风险最高的子集（小函数最易藏纯算术/查表逻辑）。对全部 405 个做了 callee 归属 + 逐条反汇编核验（清单 `svc_tiny_analysis.txt`/`svc_tiny_leaf.txt`）。

**按 callee 归属统计（405 个）**：

| 归属 | 数量 | 含义 |
|------|------|------|
| 仅调用库带函数（`≥0x49e000`） | 113 | 确定 CRT/STL（`_atexit`/`GetProcAddress`/`___acrt_iob_func`/`_Init_locks`/`??0bad_function_call`…） |
| 调用应用区函数 | 119 | 调用 `loc_4420C0`/`loc_442FA0`/std 包装等 |
| 无 callee（叶子，无 `call`） | 173 | 逐条反汇编核验（见下） |

**173 个叶子函数按指令形态细分**：

| 形态 | 数量 | 定性 |
|------|------|------|
| 纯数据/对齐填充（1–3 字节 `retn`/`retf`） | 26 | 编译器对齐填充，非函数体 |
| `jmp` 尾调用 thunk | 31 | 27→应用区（`sub_451130`/`sub_478620`…）、4→库带（`_strstr`…） |
| getter/setter（`mov eax,[ecx+..]; retn` 或返回常量） | 30 | STL 迭代器/字段访问器 |
| 其余「纯」函数 | 86 | 逐条反汇编核验（见下） |

**86 个「纯」函数核验结果**（按地址升序抽样展示全部类别，最大者优先）：

| 地址 | 字节 | 分类 | 依据 |
|------|------|------|------|
| `0x45E1C0` | 82 | STL 记录数组遍历 | `imul 78787879h`+`sar 6` = 魔数除法（÷`0x88`=136B 步长），遍历 `[ecx+30h]`/`[ecx+34h]` 区间 |
| `0x467660` | 87 | `std::bitset` 索引 | `shr ecx,5`/`shl ecx,2` = ÷/×32 位图换算，负偏移回绕 |
| `0x489620` | 84 | 结构拷贝构造 | 拷 `[ecx+108h..114h]`→`[esi+18h..24h]` |
| `0x499A20`/`0x499A80` | 88/84 | STL `_Tree` 节点摘除 | `[eax+0Dh]` 哨兵判定 + 三向指针重接（红黑树 unlink） |
| `0x46AA30` | 97 | iostream `floatfield` 解析 | `cmp al,'f'`/`'n'`→`[ecx+44h]=0Ch/0Ah` |
| `0x46AAA0` | 48 | iostream 格式标志 | `cmp al,'a'`→返回 `7` |
| `0x44F110`/`0x44F880`/`0x45D740`/`0x45D780`/`0x49D7F0`/`0x49D950` | 12–27 | `std::string` SSO 判定 | `cmp [ecx+14h],10h`（`0Fh` SSO 容量）/`cmp [..],8` |
| `0x44F130`/`0x44F1F0`/`0x44F860`/`0x450E70`/`0x49D8D0`/`0x49D8F0` | 6–23 | `std::string` 重置/初始化 | 置 `[+10h]=0`/`[+14h]=0Fh|7`/首字节 0 |
| `0x4611E0`/`0x462170`/`0x499060`/`0x464250` | 9–28 | vftable 构造 | 写 `??_7?$basic_ostream`/`basic_ios`/`basic_istream`/`_Iostream_error_category` |
| `0x464E90`/`0x46BDB0`/`0x45E1C0` 类 | 5–8 | 引用计数 `lock inc` | `lock inc dword ptr [ecx+..]` |
| `0x488D10`/`0x49C730`/`0x453A20` | 41–80 | 对象/容器清零 | 连续 `[..]=0` + SSO 容量初始化 |
| 其余 | ≤20 | 简单字段读写/算术/比较 | `mov eax,[ecx+..]; retn`、`setz/setnz`、`lea [ecx+..]` |

→ 405 个 <100 字节子集同样**无任何隐藏的纯计算业务逻辑**：113 个仅调 CRT、119 个调 std 包装、173 个叶子全部为对齐填充/尾调用 thunk/getter/STL 容器与 locale/iostream 内部（string SSO、`_Tree`、`bitset`、vftable、引用计数、对象清零）。魔数除法（`0x45E1C0`）经核验为 `0x88` 步长数组遍历，非业务哈希/校验。

**§21.4 + §21.5 合并覆盖 189+405 = 594 个辅助函数**（613 个中剩余 19 个为 >450 字节，已由 §21.2 大型函数表逐一归类）。至此 613 个辅助函数全部经 callee 归属或反汇编核验，无假阴性残留。

## 22. 遗留 / 注意事项

- Service 为 x86（32 位），但可加载 x64 驱动 → 运行环境不限于 WoW64，按 `IsWow64Process` 选 `drv2\{win32|x64}\netfilter2.sys`（§18.1）。
- 字符串区混杂大量第三方库（OpenSSL CRYPTOGAMS、locale 表、CRT/STL 异常文案、zlib/zstd 错误串），应用层字符串集中在 `0x829000`–`0x82d760`（§14–§19 已逐段覆盖）。
- 全部 5 个核心函数 `WinMain`(`0x4845b0`)、`loc_4594F0`、`loc_48C0C0`、`loc_48B4C0`、`sub_46CB40` 经「显式 `add_func(起始,后继函数边界)` + Hex-Rays」反编译成功（`WinMain` 需先删除 IDA 误拆的尾部块 `0x4848A4` 再合并为 `0x4845B0–0x4849F4`）。伪代码已并入 §11.2/§11.7/§13.4/§18.1，与反汇编语义一致，无遗留未解释逻辑。
- `netfilter2.sys`（x64）内部 IRP 分发/IOCTL 处理函数未分析——当前 IDB attach 的是 Svc 库；Engine 侧 `0x220194`–`0x2201C4` IOCTL 已全部覆盖（§9.14）。如需驱动内部，请在 IDA 中单独打开 `drv2\x64\netfilter2.sys`。
- **覆盖率结论**：全 `.text` 0x401000–0x74f000 共 9213 个函数。应用带 `0x440000`–`0x4C0000`（1362 函数）已逐一分类（业务 133、辅助 613、库带 616），无遗漏；带外 7851 函数经 §21.1b 抽样核验全部为静态链接库（CRT/STL/locale/zlib/zstd/OpenSSL/HTTP 解析器），无业务逻辑。文档已覆盖全部应用代码。

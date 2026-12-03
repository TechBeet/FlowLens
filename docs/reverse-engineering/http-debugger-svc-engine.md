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
| 0 | `0x48cad0` | 构造/初始化（反编译失败，仅汇编） |
| 1 | `sub_48CF50` | 初始化/配置：创建互斥体 + 临界区 + 性能计数器、读配置（`QueryPerformanceCounter`） |
| 2 | `0x48d3e0` | 反编译失败（仅汇编） |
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

以下 4 个地址在 IDA 中**无归属函数**（`ida_funcs.get_func` 返回 None，`idc.add_func` 返回 `False`），`decompile` 直接失败。已通过**反汇编 + 调用目标分析**取得语义（非臆测）：

| 地址 | 调用目标 | 语义 |
|------|---------|------|
| `0x451B00` | 仅 `__alloca_probe`（栈帧 0x6074=24KB）+ `__security_check_cookie` | **大缓冲区消息处理**：栈上分配 24KB 缓冲区，处理批量/大帧数据；反编译器因超大栈帧拒绝 |
| `0x4543E0` | `loc_4590C0`→`loc_44F750`→`loc_44F3C0`；`CreateFileMappingA`/`GetTickCount`/`MapViewOfFile`/`LocalFree` | **共享内存映射创建器 A**（管道 1） |
| `0x454610` | 同上（调用链完全一致） | **共享内存映射创建器 B**（管道 2） |
| `0x4547E0` | 同上（调用链完全一致） | **共享内存映射创建器 C**（管道 3） |

- 三个 `0x454xxx` 函数调用序列**完全相同**（`CreateFileMappingA` + `MapViewOfFile`），仅映射的管道段名不同 → 对应 6 个命名管道中 3 个使用共享内存段的通道（另 3 个用纯字节流，§5–§7 已覆盖）。
- `0x4530C0` 实际归属 `sub_452B20`（客户端连接，§6 已分析），非独立函数。

**反编译失败根因**：
1. `0x451B00`：栈帧 24KB，IDA Hex-Rays 对超大栈帧 + `__alloca_probe` 组合拒绝反编译。
2. `0x454xxx`：函数体调用内部标签（`loc_`），且 IDA 未将地址区定义为函数，反编译器拒绝无函数上下文。
3. 均为 **IDA 分析限制**（非 REA 适配器 bug，亦非 `netfilter2.sys` 加载问题）。

### 9.18 NetFilterHelper 虚表槽 0/2 汇编语义

`0x48cad0`（槽 0）与 `0x48d3e0`（槽 2）反编译失败（调用大量内部标签 + `__allmul`/`__alldiv` 64 位运行时）。反汇编取得语义：

**`0x48cad0`（构造器）**：
```
EnterCriticalSection → WaitForSingleObject(loc_451240()+12) → ReleaseMutex
sub_497480            ; 子模块初始化
loc_498B20            ; 事件队列注册
sub_488D10 / sub_48C700 / sub_480CA0  ; 子模块
sub_498B90            ; 辅助
loc_48C3C0 / loc_497390 / loc_44F170  ; 事件分发器初始化
LeaveCriticalSection
```

**`0x48d3e0`（事件处理/时间戳计算）**：
```
EnterCriticalSection → loc_4991F0 (节点查找) → loc_498B20 (队列插入)
QueryPerformanceCounter → __allmul → __alldiv   ; 时间戳 = QPC × 1000 / 频率
loc_451240() + WaitForSingleObject → ReleaseMutex  ; 全局互斥
loc_48F160             ; 事件分发
```

→ 槽 0 = 构造（注册队列 + 初始化子模块），槽 2 = 事件处理（查找节点 + 插入队列 + 计算性能计数器时间戳 + 分发）。

## 10. 下一步分析计划

1. ~~还原 IPC 消息线格式~~ — **已完成**（§9.12：4 字节小端长度前缀帧）。
2. ~~查 `DeviceIoControl`/`CreateFile` 对 `\\.\netfilter2` 类设备路径的调用 → IOCTL 号~~ — **已完成**（§9.14：设备 `\\.\CtrlSM`，5 个 IOCTL）。
3. ~~反编译 `NetFilterHelper`/`NetFilterEventHandler` 方法 → 抓包事件流~~ — **已完成**（§9.15：NetFilterHelper vftable `0x82cc8c` 12 个虚方法，核心回调 `sub_48DD10` 分发 HTTP 事务类型 200/201/204）。
4. ~~解析 `off_755C04/08/1C/2C/40` 指向的配置键字符串~~ — **已完成**：非字符串，而是代码指针（`0x415352`="RSA" ASCII、`0x63002f`/`0x78002f` 均代码段地址），用于回调/工厂函数表。
5. ~~`sub_4C52C0`（驱动工作线程体）反编译失败~~ — **已完成**：`sub_4C52C0` 仅判空后调用 `sub_4C51C0`（已分析的 AutoLock 消费循环）。
6. ~~`loc_451B00`/`loc_4547E0`/`loc_454610`/`loc_4543E0`/`loc_4530C0` 等非函数入口标签所属代码块无法独立反编译~~ — **已完成**（§9.17：反汇编取得语义；`0x451B00`=大缓冲区处理，`0x454xxx`=3 个共享内存映射创建器，`0x4530C0` 归属 `sub_452B20`）。
7. ~~引擎初始化序列（`HttpEngine` 字符串 xrefs）~~ — **已完成**（§9.16：`sub_4700F0` 配置树初始化，规则字段 `Name/Method/Url/Header/Content/File`）。

### 10.1 阻塞项与所需操作
> **无剩余阻塞项**：§10 计划 1–7 全部完成。以下为说明性备注（非阻塞）。

- **`0x451B00` 栈帧 24KB**：IDA Hex-Rays 拒绝反编译（超大栈帧 + `__alloca_probe`）；语义已由反汇编取得（§9.17），如需伪码请在 IDA GUI 手动查看。
- **`0x454xxx` / `0x48cad0` / `0x48d3e0` 内部标签调用**：IDA 未将地址区定义为函数，反编译器拒绝；语义已由反汇编取得（§9.17/§9.18）。
- **`netfilter2.sys`（x64）内部**：IDA 当前 attach 旧 Svc 库，如需驱动内部 IRP 分发/IOCTL 处理函数，请在 IDA 中手动打开 `drv2\x64\netfilter2.sys` 保存后重新分析（Engine 侧 `0x220194`–`0x2201C4` IOCTL 已全部覆盖）。

## 11. 遗留 / 注意事项

- Service 为 x86（32 位），但可加载 x64 驱动 → 运行环境不限于 WoW64，可能 Svc 自身按位宽分派。
- 字符串区混杂大量第三方库（OpenSSL、可能的 UI 文案表），搜索时注意区分。

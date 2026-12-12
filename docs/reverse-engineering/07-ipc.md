# 07 服务↔UI IPC（共享内存环形缓冲）

## 1. 通道清单（已验证）

命名内核对象（字符串，0x830EEC 起）：

| 通道 | 用途 |
|---|---|
| `Global\HttpDebuggerIpcSettings` | 设置文档（服务→UI） |
| `Global\HttpDebuggerIpcSettingsResult` | 设置结果（UI→服务） |
| `Global\HttpDebuggerIpcEngineCommand` | 引擎命令（UI→服务） |
| `Global\HttpDebuggerIpcHttpNotification` | HTTP 通知 |
| `Global\HttpDebuggerIpcConnectionInfo` | 连接信息 |
| `Global\HttpDebuggerIpcHttpTransaction` | **HTTP 事务**（主要数据流） |
| `Global\HttpDebuggerUiStarted` | UI 启动互斥量（`CreateMutexA`） |

## 2. 通道初始化（`sub_452470`，0x452470；已验证）

对每个通道调用 `sub_453B90(name, ..., create, slots, ...)`：

| 通道 | 槽数参数 |
|---|---|
| Settings | 1 |
| SettingsResult | 1 |
| EngineCommand | 1 |
| HttpNotification | 1 |
| ConnectionInfo | 1 |
| HttpTransaction | **128**（调用处第 4 参数 128） |

- 全部创建成功后置 `this+16=1`（已初始化标志），失败则清理已建通道并返回 0。
- 另有 `sub_452B20`（0x452B20）为对应另一端（读端/控制器），同样以 `GetCurrentThreadId` 记录线程归属。

## 3. 通道结构（`sub_453B90` + `0x4547xx` 创建函数，已验证）

### 3.1 通道对象（进程内）

| 偏移 | 字段 | 说明 |
|---|---|---|
| +0x10 | 总大小 | 与 +0x14 相除得槽数（`div dword ptr [esi+0x14]`） |
| +0x14 | 槽大小 | 24576 |
| +0x18 | 槽大小副本 | — |
| +0x28 | 名称（std::string） | 通道名 |
| +0x40 | 计数/值 | — |
| +0x4C | 状态值 | — |
| +0x50 | 映射句柄 | `CreateFileMappingA` 结果 |
| +0x5C | 事件句柄 | 写方 `WaitForMultipleObjects` 等待 |
| +0x60 | 槽数 | 创建时校验 |
| +0x68..0x6B | 标志字节 | 初始化/就绪/错误标志 |

- 创建时名称以 `"_sig"`（0x83104C）为标记前缀，再拼通道名；`CreateFileMappingA` 后 `MapViewOfFile`。
- 证据：`_raw/ring_head_cap.asm`、`_raw/ring_write.asm`。

### 3.2 映射控制块（共享内存头，`sub_453B90` 初始化）

| 索引 | 字段 | 初值 |
|---|---|---|
| v9[0] | 槽数 | `a4` |
| v9[1] | **写位置** | 0 |
| v9[2] | **读位置** | 0 |
| v9[3] | 保留/标志 | 0 |
| v9[4] | 保留/标志 | 0 |
| v9[5] | 槽数副本 | `a4` |
| v9[6] | 槽大小 | 24576 |
| v9[7] | 总字节 | `24576 * a4` |
| v9[8..10] | 预留 | 0 |

- 写方比较 `*[写位置]` 与 `*[读位置]` 判断是否有空闲槽；复制槽后更新位置（`mov [edi], eax`，0x454B33），复制函数 `loc_454990`。
- 置信度：高（初始化 + 比较/更新逻辑一致）。

## 4. 写入路径（本轮补全：常量与等待语义）

- 核心写函数 `0x451B00`（IDA 未识别，已 `add_func`；反汇编见 `_raw/ipc_write.txt` 与 capstone 补全 `_raw/ipc_writer_capstone.asm`）：
  - 大栈缓冲 `0x6074` 字节（≈24 KB+，与槽大小一致）；
  - 包长校验：`[edx+4]`（包大小）满足 `<= 0xFFFFFF`（16 MB），否则返回 0；
  - **分块大小 `0x5F00 = 24320` 字节**（= 槽 24576 − 256 字节头预留），`cmovb` 取 `min(remaining, 0x5F00)`；
  - **每槽等待 `0x1F4 = 500 ms`**（默认等待时间写入 `[esp+3C]`）；
  - 写尝试 `0x454C10`；成功后释放互斥量；
  - 等待返回值接受 `0`（WAIT_OBJECT_0）与 `0x80`（WAIT_ABANDONED）；`0x102`（WAIT_TIMEOUT）进入重试；
  - **无进展总超时 `0x7530 = 30000 ms`**：自开始写起超过 30 s 仍无 reader space → 记录
    `"HTTP transaction IPC write is still waiting for reader space. packetSize=%lu"` 并放弃；
- 写入包装层 `0x4518E0`：分配 0x18 字节节点、校验线程归属（`[edi+14h]` 线程 ID）、调用 `loc_451B00`；
- 部分写：`"IPC write returned partial packet. written=%lu, expected=%lu"`（0x451E1D）；
- 互斥量：写路径使用 `ReleaseMutex`（`0x451E00`），即每通道受互斥量保护；
- 设置文档写线程（`StartAddress`，0x453360）：队列消费 + 4 次重试 × 25 ms。

**规格断言（更新）**：写方以 24320 字节块写入 24576 字节槽；每槽最多等 500 ms，整体最多等 30 s；无进展即放弃并记录，不阻塞引擎主路径；>24 KB 的事务字符串被截断（见 `06-transaction-model.md` §4）。

### 4.1 等待机制（本轮验证）

- 槽不可用时：`SwitchToThread` 自旋让出，最多 **100 次**（计数字段在通道对象附近，0x454A16/0x454B22），随后 `WaitForMultipleObjects` 等待两个句柄（通道对象 `+0x5C` 的事件与另一句柄，0x454BAF）。
- 切片大小由 `[写位置]` / `[读位置]` 差值决定；复制完成后更新位置（0x454B33）。
- 证据：`_raw/ring_write.asm`、`_raw/ring_head_cap.asm`。

### 4.2 槽布局与发布（本轮验证）

| 结构 | 内容 |
|---|---|
| 槽描述数组 | 通道对象 `+0x40` 指向，**每项 12 字节**：`{+0: ?, +4: 数据指针, +8: 长度/偏移}`（`lea ecx,[eax+eax*2]; lea edx,[base+ecx*4]`） |
| 槽查找 `0x454990` | `offset / [ctrl+0x14]` 求索引与槽内偏移；按 `[ctrl+0x18]`（槽大小）计算字节地址；等待用原子辅助 `0x453B20`/`0x453A70`；重试上限为对象 `+8` 的 word |
| 核心写 `0x454AB0` | 比较控制块首个 dword 与写索引；`SwitchToThread` 自旋（上限 `[obj+0x64]`）→ `WaitForMultipleObjects`（事件 `[obj+0x5C]` + 另一句柄）；成功路径调用 0x454990 映射槽并更新位置（0x454B33） |
| 发布 `0x454C10` | 调用 0x454AB0 写入后执行 **`lock cmpxchg [pos], 1`** 原子发布（0→1 表示可读），再按 `index × slot_size` 计算目标槽地址 |

- 结论：IPC 环 = 控制块（位置/粒度/槽大小）+ 12 字节槽描述数组 + 共享数据区；写入采用"自旋→事件等待→原子发布"三段式，读者通过位置差判断可读槽。
- 证据：`_raw/slot_copy.asm`（0x454900–0x454F00）。

### 4.3 通道对象（进程内，补充）

| 偏移 | 字段 |
|---|---|
| +0x10/+0x14 | 总大小 / 粒度（索引除法） |
| +0x18 | 槽大小（字节偏移乘法） |
| +0x40 | 槽描述数组 |
| +0x50 | 映射句柄 |
| +0x5C | 事件句柄 |
| +0x60 | 槽数 |
| +0x64 | 自旋上限 |
| +0x68..0x6B | 标志 |

## 5. 读端

- `sub_452B20`（0x452B20）为读端控制器：同样初始化通道集合，线程归属校验，负责取槽/通知。
- 类名 `IPCControllerBase/Client/Server`（RTTI）表明控制器有基类接口（创建/打开/读/写/关闭）。

## 6. 失败与边界

- 通道创建失败 → 整体 IPC 不可用（各字段清零，避免半初始化）。
- 互斥量 `Global\HttpDebuggerUiStarted` 用于判断 UI 是否运行；UI 未运行时的行为（缓冲/丢弃）**待动态确认**。

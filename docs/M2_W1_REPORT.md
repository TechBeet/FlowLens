# M2 / W1 报告 — `flowlens-reassembly`（2026-12-16）

> 对应 `docs/M2_PLAN.md` §3 W1。crate：`crates/flowlens-reassembly`（纯逻辑、平台无关，无 I/O）。

## 1. W1 出口对照（全部达标）

| W1 出口（M2_PLAN §3 W1） | 实测 | 判定 |
|---|---|---|
| 会话表：四元组归并（含方向翻转）、ISN 归一、活跃/超时收割 | `FlowKey::orient`（a≤b 规范键 + Side 标注）；SYN 定锚 ISN+1、中途抓包首字节定锚；`sweep()` 超时收割 + `max_streams` LRU 驱逐 | ✅ |
| RFC 1987 回绕比较、BTreeMap 乱序窗、显式 Gap、首见优先 | `seq.rs`（seq_lt/gt/le/distance/offset_from）；`Half.pending: BTreeMap<u64, Vec<u8>>`；窗口超限/关流时发显式 `Gap` 事件（绝不填零）；重传与已交付冲突记入 `Diagnostics`（含 8KB 已交付尾部窗口做冲突检测） | ✅ |
| 事件四类 | `StreamEvent::Open / Data{from: Side} / Gap / Close{FinBoth, Reset, Timeout, Evicted}` | ✅ |
| proptest 矩阵 ≥200 case | 7 条属性 × **256 case**（P1–P7）+ 策略测试，全绿 | ✅ |
| criterion 基线（只记不卡） | 顺序 16×1460B：**4.85µs/批 ≈ 287 MiB/s**；乱序对：**≈537 MiB/s** | ✅ |
| 覆盖率 ≥90%（本 crate 口径） | **行 94.29% / regions 94.41% / functions 95.65%**（llvm-cov） | ✅ |

## 2. 交付物

```text
crates/flowlens-reassembly/
  src/seq.rs          # RFC 1987 序号算术（模 2^32 严格序，半空间对称）
  src/flow.rs         # FlowKey/Endpoint/Side/TcpSegment/StreamEvent/Diagnostics
  src/ip.rs           # IPv4/IPv6 → TCP 提取；IP 分片与 v6 扩展头显式拒绝
  src/reassembler.rs  # 核心：双向 Half、乱序窗、显式 Gap、收割/驱逐
  src/lib.rs          # 公共 API
  tests/properties.rs # proptest 矩阵 P1–P7（256 case/条）
  benches/reassembly.rs # criterion：顺序/乱序吞吐
```

测试总量：单元 22 + 属性 8（7×256 case + 收割策略）+ 文档 1；门禁 fmt / clippy `-D warnings` / deny / i686 + aarch64 check 全绿。

## 3. 属性矩阵（tests/properties.rs）

| # | 属性 | 覆盖的 W1 风险 |
|---|---|---|
| P1 | 任意到达顺序（SYN 固定首位，数据/FIN 全排列 ×6 种洗牌）重组结果一致、零 Gap、零冲突 | 乱序窗、合并、乱序 FIN |
| P2 | ISN 临近 2^32 的回绕流（正序 + 数据逆序）精确重组 | RFC 1987 回绕 |
| P3 | 任意重传/子区间部分重传不改变、不重复已交付内容 | 首见优先、幂等 |
| P4 | 窗内洞静默容忍（usize::MAX 窗）vs 零窗显式精确 Gap `(at, len)` | 零窗探测、显式 Gap 边界 |
| P5 | RST 关流：缓冲冲刷 + 精确 Gap，不伪造字节 | 关流语义 |
| P6 | 双向交错合并为一流，各自方向字节独立正确 | 四元组归并 + 方向翻转 |
| P7 | 序号算术：任意 a、δ<2^31 的严格模序 + 距离 | 算术正确性 |

## 4. 开发中暴露并修复的实现缺陷

1. **FIN 消耗序号未裁剪**：FIN 先到、其后尾随携带数据的段会把数据"延长"过 FIN 边界 → 现在 `merge_data` 以 `fin_offset` 为硬边界，越界载荷按重传丢弃。
2. **晚到 SYN 重锚**：洗牌抓包中数据先于 SYN 到达时，SYN 不能重设 base（所有偏移会整体错位）→ base 一旦建立（SYN 或首数据段）不再移动。
3. **无数据方向的 FIN 无法关流**：对端纯 FIN（无载荷）时 base 永不可知 → `both_fin`/`delivered_through_fin` 对"无数据半开"按定义视为完成。
4. **已交付字节的冲突检测缺数据**：不保留已交付内容就无法发现"重传内容与已交付不一致" → 保留 8KB 已交付尾部窗口（`TAIL_RETENTION`）做字节级比对，计入 `conflicting_retransmit_bytes`。

## 5. 设计决策与边界（诚实记录）

- **半关不单独发事件**：每方向独立交付（`Data.from = Side`），M2 消费者不需要显式 HalfClose；若 W2 会话映射需要再加（一行决策，非阻塞）。
- **中途抓包（无 SYN）**：首见数据段定锚 offset 0；更早的字节永远无法恢复（诚实边界，UI 显示截断标记由 W2 负责）。
- **IP 分片 / IPv6 扩展头**：显式拒绝（返回 None），不静默损坏；M2 范围外（计划 §5/§6）。
- **基准口径**：`Reassembler::push` 单线程同步调用（W4 接入 core 管线后的端到端吞吐另行测）。

## 6. 下一步

W2（会话归并 + TrafficEvent）：`flowlens-types` 四类 TrafficEvent + `flowlens-core` PacketEvent→reassembly→parse 管线 + `list_sessions` RPC。

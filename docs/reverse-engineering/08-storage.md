# 08 存储：每事务外置文件

## 1. 文件命名族（已验证）

| 文件名 | 内容 |
|---|---|
| `_request_metadata.txt` | 请求元数据 |
| `_request_header.txt` | 请求头 |
| `_request_content.dat` | 请求体（二进制） |
| `_response_metadata.txt` | 响应元数据 |
| `_response_header.txt` | 响应头 |
| `_response_content.dat` | 响应体（二进制） |
| `_response_trailers.txt` | 响应 trailers（gRPC/分块） |

- 地址区间：0x830A40–0x830AE0。
- 写入方式：`"wb"`（0x460423、0x4604A9 附近），即二进制/文本覆盖写。
- 目录组织：`"%Y-%m-%d"`（0x45F989）——按日期分目录存储。

## 2. 与事务模型的关系

- 事务 JSON（`06-transaction-model.md`）只携带**大小**（`RequestRawSize`/`RequestUnzipSize`/`ResponseRawSize`/`ResponseUnzipSize`）与元数据；
- 实际头/体落在上述外置文件；
- **规格断言**：原版存储模型 = "索引/元数据 + 外置内容文件"，与 FlowLens 规划的 "SQLite 索引 + 文件系统 Blob" 同构（差异：原版连 header 也外置，FlowLens 可把 header 留在 DB）。

## 3. 写入调用点

- `0x460423` / `0x4604A9`（同一函数族，位于事务序列化/落盘路径附近）；
- 文件名常量与 JSON 序列化函数（0x45F510）同处一个模块簇（0x45F5xx–0x4605xx）。

## 4. 会话索引（未覆盖）

- 会话索引/`.hdb` 等会话容器格式**不在 Svc 中**发现（字符串与导入均无会话 DB 迹象）；推测由 UI 侧维护（`12-open-items.md` 下一批次）。
- Svc 侧只负责"每事务落盘 + 通过 IPC 通知 UI"。

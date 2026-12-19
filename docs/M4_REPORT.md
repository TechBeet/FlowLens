# M4 完成报告 — 持久化与 UI 全量（2026-12-19）

> 对应 `docs/DEVELOPMENT_PLAN.md` §13 里程碑 M4 与 §9.2/§10（存储与数据面）。
> 本报告是该里程碑 DoD 的*可复核证据*。开发机为非管理员账户：全部门禁与
> 四条冒烟（m1–m4）均以非提权身份跑通；持久化与 Blob 卸载走真实服务进程。

## 1. DoD 对照（计划 §13 M4）

| DoD | 结果 | 证据 |
|---|---|---|
| 重启后会话完整回归 | ✅ | 双层证据：① 单测 `persistence_restores_sessions_across_restarts`（关→重启→host/method/status/close_reason 全量还原，且新会话从 id=2 续号、绝不覆写旧行）；② `scripts/m4-smoke.ps1` 实跑真实服务：session 1 重启后完好、新捕获续号、`sessions.db` 落盘（§3.2 实录） |
| 搜索首屏 ≤500ms@10k | ✅ | `search_first_page_is_well_under_500ms_at_10k`：10k 行库上 host 子串搜索 + 首页分页，断言 `<500ms`（SQL 索引 + `instr(lower())` 过滤 + `LIMIT/OFFSET`） |
| HAR round-trip 校验 | ✅ | `har_roundtrip`4 项：well-formed HAR1.2 文档字段、往返保持 method/path/host/status/头/体/微秒时间戳（≤1ms 时序容差）、无 detail 事件往返、畸形文档拒绝 |
| 落盘 ≥15k/s 基准 | ✅ | `write_throughput_meets_the_15k_per_second_gate`：单行 `upsert` 写入30k 行，实测速率断言 ≥15k/s（WAL、逐行 autocommit） |

### 1.1 交付矩阵（M4 核心交付）

| 交付 | 实现 | 测试 |
|---|---|---|
| **SQLite 持久化**（§10） | `SqliteStore`：WAL + `synchronous=NORMAL`、五列索引（host/method/status/last_seen/session_id 主键）、`ON CONFLICT` upsert、崩溃恢复（遗留 `open` 行终结为 `capture_stopped`）、按天保留 `prune_older_than` | `sqlite_store`7 项（CRUD/全字段往返/过滤分页/10k 搜索/30k 吞吐/重启恢复/保留） |
| **Blob 外置**（§9.2/§10 >1MB 不走环） | `BlobStore`：按 `%Y-%m-%d` 追加日志（`[len][bytes]` 记录）、`BlobRef{store_id,offset,len}`、分页读（长度前缀校验拒绝伪造 ref）、按天保留 | `blob_store`4 项（往返/分页/尾部篡改/日目录布局） |
| **事件侧卸载** | `HttpDetail` 增 `*_body_ref`；解析阶段 ≤1MB 正文整段随事件、>1MB 写 Blob、无存储时降级4KB 预览（`split_body`） | core `persistence_offloads_oversized_bodies_to_blobs`（回读逐字节相等）+ 降级/内联两测 |
| **服务接线** | `FLOWLENS_DATA_DIR` 开启：pipeline 构建时建库+恢复+建 blob 目录；关闭会话写穿；`blob_read` RPC（hex 分页、参数校验、未配置显式报错） | svc `blob_read_pages_hex_out_of_the_store`；`m4-smoke` 真进程 |
| **分页查询** | trait `get` 改 owned 以适配 SQL 后端；`list` = `WHERE`+`ORDER BY id DESC`+`LIMIT/OFFSET`，`total` 独立 `COUNT` | 上述 sqlite 分页/过滤组合测试；`flowlens-cli sessions` 新增无头查询命令 |
| **详情面板全量**（§11 方向） | 正文整段内联显示、blob 正文**按需分页拉取**（首屏 + load more）、**text/hex 视图切换**（二进制安全）、请求/响应头表格、进程徽章、HAR 导出/导入按钮 | svelte-check0 错；`blob_read` 分页 RPC 测试 |
| **HAR1.2 导入导出** | `export_har`/`import_har`（camelCase schema、RFC3339 微秒时间、queryString 从 path 推导、timings `-1` 语义）；UI shell `har_export`/`har_import` 命令（导入回灌带 `type` 标签的事件） | `har_roundtrip`4 项 + 命令编译期接线 |

## 2. 交付物清单（提交切分）

```text
<本提交> test,docs: m4 persistence, blob paging, har roundtrip and report
  crates/flowlens-store/src/{sqlite,blob,har,error}.rs   # 新增
  crates/flowlens-store/tests/{sqlite_store,blob_store,har_roundtrip}.rs
  crates/flowlens-core: PipelineConfig.persistence、restore_closed 续号、
      写穿关闭、split_body 卸载、HttpDetail refs
  crates/flowlens-types: BlobRef + HttpDetail 扩展 + blob_read 方法常量
  bins/flowlens-svc: FLOWLENS_DATA_DIR 装配 + blob_read RPC
  bins/flowlens-ui: har_export/har_import 命令
  bins/flowlens-cli: sessions 无头命令
  ui/: HAR 面板、blob 分页 + hex/text 正文视图
  scripts/m4-smoke.ps1                                 # 重启回归实跑
```

## 3. 质量门实测（全部 exit 0）

| # | 命令 | 结果 |
|---|---|---|
| 1 | `cargo fmt --all --check` | ok |
| 2 | `cargo clippy --workspace --all-targets -- -D warnings` | 0 error / 0 warning |
| 3 | `cargo test --workspace` | **249 passed, 0 failed**（M3 后 +19：store15 / core+3 / svc+1） |
| 4 | `cargo deny check` | `advisories ok, bans ok, licenses ok, sources ok` |
| 5 | i686 + aarch64 `cargo check --all-targets` | ok |
| 6 | 前端 check/lint/format/vitest | 0 错 0 警，**13 tests** |
| 7 | `scripts/m1-smoke.ps1` | PASS |
| 8 | `scripts/m2-smoke.ps1` | PASS（fps P5=156.25） |
| 9 | `scripts/m3-smoke.ps1` | PASS（curl 明文） |
| 10 | `scripts/m4-smoke.ps1` | **PASS**（§3.2） |

### 3.1 性能门实录

```text
search_first_page_is_well_under_500ms_at_10k ... ok   (10k 行，断言 <500ms)
write_throughput_meets_the_15k_per_second_gate ... ok  (30k 行，断言 ≥15k/s)
```

### 3.2 m4-smoke 实录（质量门 #10，真实服务重启回归）

```text
== round1: capture an annotated HTTP conversation
    session 1 persisted (host=smoke.test method=GET status=200)
== round2: restart the service over the same data dir
    session 1 restored intact after restart
    new sessions continue at id 2 (restored row kept)
    database: %TEMP%\flowlens-m4\data\sessions.db (4096 bytes)

---- M4 smoke summary ----
rows : session 1 survived restart, new ids continue at id 2
http : host=smoke.test method=GET status=200 (annotated + persisted)
db   : sessions.db (4096 bytes)
M4 SMOKE: PASS
```

断言链：捕获 → `flowlens-cli sessions` 读回注解 → 杀进程重启同数据目录 → 同 id 行原样回归
（host/method/status/state=closed）→ 新捕获从 max+1 续号且旧行不被覆写 → DB 文件存在非空。
注：恢复发生在**捕获启动时**（M2 "每轮捕获新表" 架构），故重启后的首次 `sessions`
在首次捕获前为空——冒烟按此语义编排（脚本内注释）。

## 4. 已知边界（M5+ 遗留）

1. **详情面板"全量"边界**：当前为头表 + 整段/hex 正文 + 分页 blob；§11 的交互树形 JSON、
   图片预览、Hex 分页（多页视图）未做——依赖 M5 事务详情模型（`SessionDetail` 23 字段）。
2. **数据目录为 `FLOWLENS_DATA_DIR` 环境变量 opt-in**（未设置 = M2 行为，保证 m1–m3 冒烟
   零回归）；服务端默认目录与 UI 侧读取的一致性由同一环境变量保证，常驻安装的目录策略
   随安装器（M8）定。
3. **恢复时机**：pipeline 每轮捕获新建，恢复在 capture_start（见 §3.2 注）；同一服务生命周期
   内的跨捕获历史同样依赖该路径（M2 的"新表"语义因此变为"新表+历史回填"，仅在开启持久化时）。
4. **Blob 尾部一致性**：追加日志若崩溃可能留 torn tail——读取端以长度前缀校验拒绝（fail
   loud），启动端截断修复未做（SQLite 侧 WAL 已覆盖会话数据）。
5. **HAR 字节计数为推导值**：HAR 无 `request_bytes` 概念，导入时由正文长度推导；状态短语
   `statusText` 导出为空（事件未保留 reason phrase）。
6. **单写者**：SQLite 连接每 pipeline 一份、写穿同步执行；多服务实例共享同目录未考虑（安装器
   层面唯一化，M8）。
7. **正文内联上限1MB** 为计划值；超过上限且未开持久化时降级为4KB 预览（`...` 截断标记）。
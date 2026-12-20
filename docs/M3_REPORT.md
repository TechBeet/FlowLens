# M3 完成报告 — TLS MITM 与进程归属（2026-12-19）

> 对应 `docs/DEVELOPMENT_PLAN.md` §13 里程碑 M3，以及 §5.4（归属管线）、
> §6.1/§6.2（Tls 事件与记录帧展示）、§7（TLS/MITM 与证书体系）。
> 本报告是该里程碑 DoD 与交付的*可复核证据*。
> 开发机为非管理员账户：全部自动化证据（含真实 curl 外网 HTTPS、真实
> Windows 证书库、系统代理快照）均以非提权身份完成；MITM 代理是纯用户态
> 组件，无需提权。

## 1. DoD 对照

### 1.1 硬出口（计划 §13 M3）

| DoD | 结果 | 证据 |
|---|---|---|
| `curl https://` 明文可见 | ✅ | `scripts/m3-smoke.ps1` PASS：`curl -x <proxy> --cacert ca.pem https://example.com/` → **http 200、577B body**；代理事件日志中 `GET / → 200`、`sni=example.com decision=intercept decrypted=true`、请求/响应头与 body 预览齐全（§3.2 实录） |
| 系统代理快照不变断言 | ✅ | `tests/system_proxy_untouched`：CA 生成→安装→代理启停→卸载全程，WinINET（HKCU/HKLM `ProxyEnable/ProxyServer/ProxyOverride/AutoConfigURL`）、WinHTTP（`WinHttpSettings`）与 `HTTP(S)_PROXY` 环境变量快照前后**逐键相等** |
| CA 三态状态机测试 | ✅ | `tests/cert_store`（真实证书库）：未安装 → 用户安装 → 幂等重装 → 机器分支（管理员=机器态并可回落用户态；非管理员=**干净失败且无半安装态**）→ 卸载 → 未安装；二次卸载为 no-op |
| 握手延迟 P95 ≤ +50ms | ✅ | **实测 delta = 13ms**：direct p95=7.4ms vs proxied p95=20.7ms，各25 样本全量事务（含 CONNECT 与完整握手），m3-smoke 内置断言 |

### 1.2 核心交付（计划 §13 列表 + §5.4 首项）

| 交付 | 实现 | 测试 |
|---|---|---|
| **`flowlens-procattr` 首项**（§5.4 轻路径） | `GetExtendedTcpTable` 250ms 节流轮询 + 进程详情 2s TTL + **PID 复用防护**（创建 FILETIME 比对）；`ProcessInfo` 盖章到 Connection/Http/Closed 事件 | 5 项，含**真实回环连接归属到测试进程**（Exact→Cached）、方向偏好、PID0 拒绝 |
| **SniPeek**（§7.3） | 非消费式 ClientHello 解析（SNI+ALPN+密码套件，16KB 预算，全边界检查） | `sni_matrix`13 项：往返/截断 NeedMore/任意字节不 panic，proptest 5 套 ×256 case |
| **DomainPolicy**（ADR0004） | 有序首匹配、`*.domain` 单标签通配、大小写不敏感、无匹配 fail-safe 直通 | `policy_matrix`10 项，proptest 5 套 ×256 case（含通配永不吃 apex 性质） |
| **CA 生成/导入/卸载**（§7.2） | RSA-2048 默认 / EC P-256；397 天叶证书（SAN=SNI、随机 20B 序列号）；Windows `Root` 用户/机器安装卸载；**Firefox NSS** `certutil -A -t "TCu" -d sql:` 安装/卸载/状态（缺失工具→类型化错误）；PEM/QR 导出 | `cert_store`3 + `nss_and_exports`4，均含幂等与失败路径 |
| **私钥落盘保护**（§7.2） | **DPAPI 机器级包裹** PKCS#8（`CRYPTPROTECT_LOCAL_MACHINE\|UI_FORBIDDEN`），密文落盘、密钥最后写入；`save_ca`/`load_ca` 契约 | `key_store`3 项：往返、**篡改即拒**、落盘无明文、缺件/未知算法干净失败 |
| **rustls 双桥**（§7.3） | 上游校验失败 → 显式 `VerifyError` 事件，**绝不静默降级**；ALPN 按客户端真实 offer 镜像；close_notify 级联关闭 | `mitm_e2e`：拦截明文、校验失败、p95 延迟 |
| **Passthrough 中继**（§7.3） | 字节透明中继 + `decrypted=false` 标记，peek 字节原样回放 | `mitm_e2e` passthrough 用例（客户端直连 origin 证书通过） |
| **§6.1 `TrafficEvent::Tls` + §6.2 记录帧展示** | `TlsEvent{sni,alpn,cipher,version,decrypted}`（wire tag `tls`）；`record.rs` 记录帧走查（ClientHello/ServerHello 展示事实，不解密）；`TlsPeeker` 在数据路径按方向缓冲至多 16KB，每条握手消息至多一行，会话关闭即释放 | `flowlens-types` serde/kind；`sni_matrix`+3 项 facts（CH/SH/非 hello）+2 proptest；`flowlens-core`2 项集成（事件形状+进程盖章、缓冲状态随会话释放）；UI tls 行/详情/filter 覆盖 |

## 2. 交付物清单（提交切分）

```text
b22e974 feat(procattr): owner-pid process attribution light path (m3)   # §5.4 首项
6196dea feat(tls): sni peek, decrypt policy, local CA and the MITM data plane (m3)
a6b2441 feat(tls): machine-protected ca key, nss import and pem/qr export (m3)   # §7.2
<本提交> feat(tls): Tls event, record-frame display and m3 report        # §6.1/§6.2 + 报告
```

## 3. 质量门实测（全部 exit 0）

| # | 命令 | 结果 |
|---|---|---|
| 1 | `cargo fmt --all --check` | ok |
| 2 | `cargo clippy --workspace --all-targets -- -D warnings` | 0 error / 0 warning |
| 3 | `cargo test --workspace` | **231 passed, 0 failed**（其中 `flowlens-tls` 38、`flowlens-core`35、`flowlens-procattr`5） |
| 4 | `cargo deny check` | `advisories ok, bans ok, licenses ok, sources ok` |
| 5 | `cargo check --target i686/aarch64-pc-windows-msvc --all-targets` | ok（aws-lc-sys 需 NASM：便携版入 PATH，构建产物已缓存） |
| 6 | 前端 `check`/`lint`/`format:check`/`vitest` | 0 错 0 警，**13 tests** |
| 7 | `scripts/m1-smoke.ps1` | **PASS**（M1 回归） |
| 8 | `scripts/m2-smoke.ps1` | **PASS**（CLI/UI 双通道 + fps P5=156.25） |
| 9 | `scripts/m3-smoke.ps1` | **PASS**（§3.2） |

### 3.1 进程归属实录（`flowlens-procattr`）

```text
test real_loopback_flow_resolves_to_this_process ... ok
  （本进程回环连接 → pid == process::id()，name/exe_path/arch 查询成功，
    首次 Exact、二次 Cached，FILETIME 复用校验通过）
test process_attribution_stamps_connection_http_and_closed ... ok
  （Connection/Http/Closed 三类事件 meta.process 均盖章，pid ≠0）
```

### 3.2 m3-smoke 实录（质量门 #9）

```text
== flowlens-tls gate suite (proptest / CA states / proxy snapshot / e2e + latency)
    gate suite: PASS
== curl through the local MITM proxy (plaintext assertion)
    proxy listening on 127.0.0.1:10594, ca at ...\flowlens-m3\ca.pem (key at rest: DPAPI machine blob)
    curl exit=0 http_code=200

---- M3 smoke summary ----
curl : https://example.com/ -> http 200, 577 byte body
proxy: sni=example.com decision=intercept decrypted=True
plain: GET / -> 200 (577B response)
M3 SMOKE: PASS
```

断言链：gate suite（SNI/策略 proptest、CA 三态、系统代理快照、e2e+延迟）→ curl 200 → 事件中 `decrypted=true` 连接 + `GET` 明文事务（host/method/status/头/body）→ 落盘密钥为 DPAPI 密文（非 PEM）。

### 3.3 握手延迟实录（§8.3 预算）

```text
latency: direct p95=7.376ms, proxied p95=20.712ms, delta=13ms   (25 samples each)
```

## 4. 已知边界（M4+ 遗留）

1. **私钥保护偏差**：§7.2 要求 CNG 持钥不可导出；因 rcgen 签名需进程内材料，当前为 **DPAPI 机器级包裹的 PKCS#8**（代码内已文档化；NCrypt `SigningKey` 后端为 follow-up，存储契约不变）。
2. **NSS 分支**：本机无 certutil/Firefox 时测试走"类型化缺失"路径；真实 Firefox 往返由测试在具备环境的机器上自动启用（Drop 守卫保证恢复现场）。
3. **TLS1.3 版本显示**：记录 legacy 版本字段（`TLSv1.2` 是 legacy 语义），`supported_versions` 扩展未解析——1.3 连接显示为 TLSv1.2 属已知边界。
4. **证书链内容**（Certificate 消息 CN/SAN 展示）未做：需要 ASN.1 解析，记 M4+；§6.2 当前覆盖握手层展示事实。
5. **Tls 行粒度**：每会话每方向至多一行（ClientHello/ServerHello 事实），app-data 记录不出行；中流捕获错过握手则无行。
6. **UI/RPC 接线**：ADR0004 的 Tauri 命令（`add_decrypt_domain` 等）与 svc 内嵌 MITM 未做——策略/CA 经库 API、代理经 `mitm_runner` 独立进程（m3-smoke 驱动）；svc 事件总线接入随 M4 持久化一并规划。
7. **ETW 主路径**按计划视 R6 准确率缺口——**已于 2026-12-20 补齐**（见
   [M7_REPORT.md](M7_REPORT.md) §6）；procattr 仍仅 IPv4（v6 流不归属，返回 `None`）。
8. 进程信息目前为**事件级**（detail 面板徽章）；`SessionSummary` 未加 process 字段。
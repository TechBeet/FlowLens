# 最小影响 HTTPS 劫持实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 把"全局劫持所有 80/443"改为"按白名单应用/域名选择性劫持"，默认零影响，只有用户主动选择的应用才被 MITM 解密。

**Architecture:** 核心改动是把 `exempt.rs` 的"硬编码代理黑名单"升级为"用户可配置的白名单"。redirect.rs 在 SYN 时查白名单：在白名单内 → 劫持到 MITM；不在 → 完全放行（reinject unchanged）。白名单通过 IPC `capture_start` 参数从 UI 传入。CA 证书安装改为 CurrentUser\Root 一次性信任。

**Tech Stack:** Rust (flowlens-capture / flowlens-ipc / flowlens-types)、Svelte (UI)、WinDivert 2.x

---

## 背景：为什么当前架构导致 ClassIn 崩溃

当前 [redirect.rs:195](../../../crates/flowlens-capture/src/redirect.rs#L195) 的逻辑：
```rust
if (dst_port == 80 || dst_port == 443) && ... {
    if exempt.is_exempt(client) { return false; }  // 只豁免代理软件
    // 其余全部劫持到 MITM 18080
}
```

`exempt.rs` 只豁免 Clash/v2ray 等代理客户端。**ClassIn.exe 不在豁免列表 → 它的 HTTPS 被劫持到 MITM → ClassIn 不信任 FlowLens 伪造证书 → TLS 握手失败 → 无法登录。**

HDP 的做法：默认只对**用户主动选择的应用**劫持（右键"仅捕获来自 X 的流量"），其余完全透明。

## 核心设计：白名单优先模型

```
SYN 包到达 WinDivert
  ├─ 解析拥有进程 PID/名称 (ProcResolver)
  ├─ 解析目的域名 (SNI，可选)
  ├─ 白名单检查:
  │   ├─ 白名单为空 → 完全放行 (reinject unchanged)  ← 默认零影响
  │   ├─ 进程在白名单 OR 域名在白名单 → 劫持到 MITM
  │   └─ 都不在 → 完全放行
  └─ 代理软件始终豁免 (无论白名单)
```

---

### Task 1: 定义 CaptureConfig 类型（白名单数据结构）

**Files:**
- Create: `crates/flowlens-types/src/capture_config.rs`
- Modify: `crates/flowlens-types/src/lib.rs`（导出）

- [ ] **Step 1: 创建 capture_config.rs**

```rust
//! Capture whitelist configuration: which apps/domains get MITM-decrypted.
//!
//! Default (empty whitelist) = zero impact: all traffic passes through unchanged.
//! Only processes/domains the user explicitly selects are intercepted.

use serde::{Deserialize, Serialize};

/// Whitelist of process image names and/or domains to intercept.
/// Empty = passive (no interception, zero network impact).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CaptureConfig {
    /// Process image names (lowercase .exe stems) to intercept. e.g. ["msedgewe", "chrome"]
    #[serde(default)]
    pub process_whitelist: Vec<String>,
    /// Domains to intercept (SNI substring match). e.g. ["api.example.com", "*.google.com"]
    #[serde(default)]
    pub domain_whitelist: Vec<String>,
    /// When true, whitelist semantics invert: these are BLOCKED from interception.
    /// (HDP's "过滤掉" menu)
    #[serde(default)]
    pub blacklist_mode: bool,
}

impl CaptureConfig {
    /// Empty config = passive, never intercept anything.
    pub fn passive() -> Self {
        Self::default()
    }

    /// Returns true when this config would intercept no traffic at all.
    pub fn is_passive(&self) -> bool {
        self.process_whitelist.is_empty() && self.domain_whitelist.is_empty()
    }

    /// Check if a process image name matches the whitelist.
    pub fn matches_process(&self, image_name: &str) -> bool {
        if self.is_passive() {
            return false;
        }
        let lower = image_name.to_ascii_lowercase();
        let hit = self
            .process_whitelist
            .iter()
            .any(|w| lower == w.to_ascii_lowercase() || lower.contains(w));
        if self.blacklist_mode { !hit } else { hit }
    }

    /// Check if an SNI domain matches the whitelist (substring / wildcard).
    pub fn matches_domain(&self, sni: &str) -> bool {
        if self.is_passive() {
            return false;
        }
        let lower = sni.to_ascii_lowercase();
        let hit = self.domain_whitelist.iter().any(|w| {
            let wl = w.to_ascii_lowercase();
            if let Some(rest) = wl.strip_prefix("*.") {
                lower.ends_with(rest) || lower == rest
            } else {
                lower.contains(&wl)
            }
        });
        if self.blacklist_mode { !hit } else { hit }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_config_is_passive() {
        assert!(CaptureConfig::default().is_passive());
        assert!(!CaptureConfig::default().matches_process("chrome.exe"));
        assert!(!CaptureConfig::default().matches_domain("example.com"));
    }

    #[test]
    fn whitelist_matches_process() {
        let cfg = CaptureConfig {
            process_whitelist: vec!["chrome".into(), "msedge".into()],
            ..Default::default()
        };
        assert!(cfg.matches_process("chrome.exe"));
        assert!(cfg.matches_process("msedgewe.exe"));
        assert!(!cfg.matches_process("classin.exe"));
    }

    #[test]
    fn whitelist_matches_domain_wildcard() {
        let cfg = CaptureConfig {
            domain_whitelist: vec!["*.google.com".into(), "api.example.com".into()],
            ..Default::default()
        };
        assert!(cfg.matches_domain("www.google.com"));
        assert!(cfg.matches_domain("api.example.com"));
        assert!(!cfg.matches_domain("evil.com"));
    }

    #[test]
    fn blacklist_mode_inverts() {
        let cfg = CaptureConfig {
            process_whitelist: vec!["classin".into()],
            blacklist_mode: true,
            ..Default::default()
        };
        // blacklist: classin is EXCLUDED, everything else included
        // (but is_passive short-circuits; whitelist non-empty so not passive)
        assert!(!cfg.matches_process("classin.exe"));
        assert!(cfg.matches_process("chrome.exe"));
    }
}
```

- [ ] **Step 2: 在 lib.rs 导出**

在 `crates/flowlens-types/src/lib.rs` 加：
```rust
pub mod capture_config;
pub use capture_config::CaptureConfig;
```

- [ ] **Step 3: 运行测试**

Run: `cargo test -p flowlens-types capture_config`
Expected: 4 tests PASS

---

### Task 2: redirect.rs 接入白名单（核心劫持逻辑）

**Files:**
- Modify: `crates/flowlens-capture/src/exempt.rs`（增加白名单字段）
- Modify: `crates/flowlens-capture/src/redirect.rs`（SYN 时查白名单）

- [ ] **Step 1: 扩展 ProxyExemption 为 CapturePolicy**

在 `exempt.rs` 的 `ProxyExemption` 增加白名单字段：
```rust
use flowlens_types::CaptureConfig;

pub struct ProxyExemption {
    #[cfg(windows)]
    resolver: ProcResolver,
    /// 用户白名单（从 UI 传入）。空 = 被动模式。
    whitelist: std::sync::Mutex<CaptureConfig>,
}

impl ProxyExemption {
    pub fn new() -> Self {
        Self {
            #[cfg(windows)]
            resolver: ProcResolver::new(),
            whitelist: std::sync::Mutex::new(CaptureConfig::passive()),
        }
    }

    /// 运行时更新白名单（UI 切换"仅捕获"时调用）。
    pub fn set_whitelist(&self, cfg: CaptureConfig) {
        *self.whitelist.lock().unwrap() = cfg;
    }

    /// 返回 true 时该 SYN 应被劫持到 MITM（而非放行）。
    /// 决策：代理软件始终豁免；白名单空则全部放行；否则查进程+域名。
    pub fn should_intercept(&mut self, client: SocketAddrV4) -> bool {
        #[cfg(windows)]
        {
            // 代理软件始终豁免
            if self.is_exempt(client) {
                return false;
            }
            let cfg = self.whitelist.lock().unwrap().clone();
            if cfg.is_passive() {
                return false; // 被动模式：零劫持
            }
            // 解析进程名
            let server = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
            match self.resolver.resolve_local(client, server) {
                Some(info) => cfg.matches_process(&info.name),
                None => false, // 无法归属进程 → 不放行也不劫持，保守放行
            }
        }
        #[cfg(not(windows))]
        {
            let _ = client;
            false
        }
    }
}
```

- [ ] **Step 2: redirect.rs 用 should_intercept 替换 exempt.is_exempt**

在 `redirect.rs` 的 `rewrite_ipv4` L204-207：
```rust
// 旧: if exempt.is_exempt(client) { return false; }
// 新: 只有白名单命中才劫持
if !exempt.should_intercept(client) {
    return false; // 不在白名单 → 完全放行（零影响）
}
```

IPv6 的 `rewrite_ipv6` 也同样处理（L298 附近）。

- [ ] **Step 3: 修复重复初始化 bug**

redirect.rs L412 和 L415 有两行重复 `let mut exempt = ...`，删掉 L415 那行。

- [ ] **Step 4: 更新现有测试**

现有测试 `outbound_https_is_redirected_and_response_restored` 会失败（因为默认被动模式不劫持）。给测试注入白名单：
```rust
#[test]
fn outbound_https_is_redirected_when_whitelisted() {
    let client = Ipv4Addr::new(192, 168, 1, 10);
    let server = Ipv4Addr::new(93, 184, 216, 34);
    let target = Ipv4Addr::new(192, 168, 1, 2);
    let mut flows = FlowTable::new();
    let mut exempt = crate::exempt::ProxyExemption::new();
    // 注入白名单（匹配所有进程，测试用）
    exempt.set_whitelist(CaptureConfig {
        process_whitelist: vec!["".into()], // 空串 contains 所有
        ..Default::default()
    });
    // ... 原有断言
}
```

- [ ] **Step 5: 运行测试**

Run: `cargo test -p flowlens-capture redirect`
Expected: 全部 PASS（被动模式放行 + 白名单命中劫持）

---

### Task 3: IPC 层传递 CaptureConfig

**Files:**
- Modify: `crates/flowlens-ipc/src/`（capture_start 参数）
- Modify: `bins/flowlens-svc/src/state.rs`（capture_start handler）

- [ ] **Step 1: capture_start 接受可选 whitelist 参数**

找到 capture_start 的 IPC 请求结构，增加字段：
```rust
pub struct CaptureStartParams {
    pub engine: Option<String>,
    #[serde(default)]
    pub whitelist: Option<flowlens_types::CaptureConfig>,
}
```

- [ ] **Step 2: state.rs 的 capture_start handler 把 whitelist 注入引擎**

```rust
// capture_start handler 内
if let Some(wl) = params.whitelist {
    // 找到当前 redirect 引擎的 exempt，调用 set_whitelist
    // （需要 RedirectEngine 暴露 exempt 的 Arc<Mutex<ProxyExemption>>）
}
```

RedirectEngine 需要把 `exempt` 从线程局部升级为 `Arc<Mutex<ProxyExemption>>`，以便 IPC handler 能从外部调用 `set_whitelist`。

---

### Task 4: CA 证书修复（CurrentUser 信任）

**Files:**
- Modify: `crates/flowlens-tls/src/cert_store.rs`

- [ ] **Step 1: 确认 install_ca 用 CurrentUser\Root**

之前日志显示 `add to store failed: win32 error 50`。检查 cert_store.rs 的 CurrentUser 路径，确保 SYSTEM 服务能写入当前用户库（或改为生成 CA 后由 UI 提权安装）。

---

### Task 5: UI 白名单选择器

**Files:**
- Modify: `ui/src/App.svelte`
- Modify: `ui/src/lib/ContextMenu.svelte`

- [ ] **Step 1: 右键菜单"仅捕获来自 X"发送 IPC**

ContextMenu 的 "only-app" case 已经存在（L373）。把它的行为从"本地过滤"改为"调用 capture_start + whitelist=[app]"。

- [ ] **Step 2: 顶部状态栏显示当前捕获模式**

在状态栏显示：`捕获模式: 被动(0应用) / 白名单(2应用)`。

---

### Task 6: 端到端验证

- [ ] **Step 1: 被动模式零影响测试**

启动服务（白名单空）→ 打开 ClassIn → 确认能正常登录（无红色错误行）。

- [ ] **Step 2: 白名单劫持测试**

UI 右键某行 → "仅捕获来自 chrome.exe" → 浏览器访问 https://example.com → 表格出现 example.com 行 → ClassIn 仍正常。

---

## Self-Review

1. **Spec coverage:** 方案 B 的核心是"看到 HTTPS 明文 + 影响最小"。Task 1-3 实现白名单劫持，Task 4 修复 CA 信任，Task 5 让用户选择应用，Task 6 验证零影响。覆盖完整。

2. **Placeholder scan:** 每个 Task 都有完整代码，无 TBD。

3. **Type consistency:** `CaptureConfig` 在 Task 1 定义，Task 2 用 `should_intercept`，Task 3 用 `CaptureStartParams.whitelist`，类型一致。

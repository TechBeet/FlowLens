//! Rule engine (plan §10: 六类对齐原版、声明式 + 有序首匹配、热生效).
//!
//! Six rule types aligned with the original product:
//!
//! | Type | Action | Where it fires |
//! |---|---|---|
//! | HttpFilter | drop matching transactions | capture pipeline (before the detail store) |
//! | Highlighting | color matching rows | capture pipeline (`EventMeta::highlight`) |
//! | AutoResponder | answer locally | replay (M6 groups Mock under 重放/修改/Mock, §10) |
//! | HttpModifier | rewrite headers/body | replay |
//! | HostRedirector | replay to another host | replay |
//! | TcpRedirector | replay to another ip:port | replay |
//!
//! Rules are declarative, evaluated **in order, first match wins**
//! (§10). The engine is behind an `RwLock`: `rules_add` / `rules_update`
//! / `rules_remove` mutate it while a capture is running and the next
//! transaction sees the change — hot reload without restarting anything
//! (§10 热生效). A matched rule bumps its hit counter; filter hits sum to
//! `filteredRequestCount` for `diagnose_capture` (§9.3).
//!
//! `pause_on_match` turns a rule into a BREAK point (§10 暂停/恢复):
//! after the matching transaction is emitted, the pipeline holds every
//! subsequent event until `capture_resume`.

use std::collections::HashMap;
use std::sync::RwLock;

use flowlens_types::events::TrafficEvent;
use serde::{Deserialize, Serialize};

/// What a matched rule asks the pipeline to do with one event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyOutcome {
    /// Forward the event (possibly annotated).
    Send,
    /// Drop it (HttpFilter).
    Drop,
    /// Forward this one, then hold every later event (BREAK point).
    PauseAfter,
}

/// Declarative match condition; every present field must match (AND).
/// Empty = matches everything.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Condition {
    /// Exact host, case-insensitive.
    pub host: Option<String>,
    /// Exact HTTP method, case-insensitive (`GET`).
    pub method: Option<String>,
    /// Substring match against the path (see [`Condition::path_op`] for
    /// the other URL matching modes).
    pub path_contains: Option<String>,
    /// How `path_contains` is interpreted: `contains` (default when
    /// omitted, backward compatible), `prefix` or `exact`. Case-sensitive.
    pub path_op: Option<String>,
    /// Exact status code.
    pub status: Option<u16>,
    /// Server port.
    pub port: Option<u16>,
    /// Owning process name, case-insensitive substring.
    pub process: Option<String>,
    /// Response content type, case-insensitive substring (HDP "type=X"
    /// highlight leaf; `typeOf` hands over the full MIME string).
    pub content_type: Option<String>,
    /// Peer IP address, case-insensitive exact match (HDP "IP address"
    /// filter row — the UI's `filter-ip` used to be dropped on the floor).
    pub ip: Option<String>,
    /// Minimum observed duration in microseconds (HDP "duration above").
    pub duration_min_micros: Option<i64>,
    /// Minimum total wire size in bytes, request + response (HDP "size
    /// above").
    pub size_min: Option<u64>,
    /// Maximum transfer rate in bytes/second (HDP's slow-row "speed <= X
    /// KB/s" highlight): wire size vs the observed duration.
    pub speed_max_bps: Option<u64>,
    /// Generic field matcher (highlight / custom rules): `url|host|method|
    /// path|status|type|process|ip|domain|duration|size|speed`.
    pub field: Option<String>,
    /// Generic matcher operator: `equals|contains|prefix|suffix|regex`.
    /// Defaults to `contains` for string fields and `equals` for numeric
    /// fields.
    pub op: Option<String>,
    /// Value the generic matcher compares against.
    pub value: Option<String>,
    /// When `Some(true)` (or `op == "regex"`), `value` is a regular
    /// expression. Invalid regexes are rejected by [`Condition::validate`]
    /// and never match in [`Condition::matches`].
    pub use_regex: Option<bool>,
}

/// Case-insensitive substring helper (ASCII fold, like the rest of the
/// matcher).
fn ci_contains(haystack: &str, needle: &str) -> bool {
    haystack
        .to_ascii_lowercase()
        .contains(&needle.to_ascii_lowercase())
}

fn ci_starts_with(haystack: &str, prefix: &str) -> bool {
    haystack
        .to_ascii_lowercase()
        .starts_with(&prefix.to_ascii_lowercase())
}

fn ci_ends_with(haystack: &str, suffix: &str) -> bool {
    haystack
        .to_ascii_lowercase()
        .ends_with(&suffix.to_ascii_lowercase())
}

/// Compile and run `pattern`; an invalid regex simply never matches (the
/// validator rejects it before a rule is stored).
fn regex_is_match(haystack: &str, pattern: &str) -> bool {
    regex::Regex::new(pattern)
        .map(|re| re.is_match(haystack))
        .unwrap_or(false)
}

fn format_number(value: f64) -> String {
    if (value.fract()).abs() < 1e-9 {
        format!("{}", value.round() as i64)
    } else {
        let text = format!("{value:.3}");
        text.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}

/// Numeric matcher for `status` / `duration` / `size` / `speed`.
/// `equals` parses `value` as a number (parse failure = no match);
/// `contains`/`prefix`/`suffix`/`regex` compare against the canonical
/// decimal text of the observed number.
fn numeric_match(actual: Option<f64>, value: &str, op: Option<&str>, use_regex: bool) -> bool {
    let Some(actual) = actual else {
        return false;
    };
    let text = format_number(actual);
    if use_regex {
        return regex_is_match(&text, value);
    }
    match op.unwrap_or("equals") {
        "equals" => value
            .trim()
            .parse::<f64>()
            .map(|want| (actual - want).abs() < 1e-6)
            .unwrap_or(false),
        "contains" => ci_contains(&text, value),
        "prefix" => ci_starts_with(&text, value),
        "suffix" => ci_ends_with(&text, value),
        _ => false,
    }
}

/// String matcher shared by host/method/path/type/process.
fn string_match(
    actual: &str,
    value: &str,
    op: Option<&str>,
    use_regex: bool,
    default_op: &str,
) -> bool {
    if use_regex {
        return regex_is_match(actual, value);
    }
    match op.unwrap_or(default_op) {
        "equals" => actual.eq_ignore_ascii_case(value),
        "contains" => ci_contains(actual, value),
        "prefix" => ci_starts_with(actual, value),
        "suffix" => ci_ends_with(actual, value),
        _ => false,
    }
}

const FIELDS: [&str; 12] = [
    "url", "host", "method", "path", "status", "type", "process", "ip", "domain", "duration", "size",
    "speed",
];
const OPS: [&str; 5] = ["equals", "contains", "prefix", "suffix", "regex"];

/// Strip the `:port` suffix (and `[...]` brackets) from an address so
/// `1.2.3.4:443`, `[::1]:443` and a bare IP entered in the UI all compare
/// equal. Bare IPv6 (multiple colons, no brackets) is returned untouched.
fn ip_host(addr: &str) -> &str {
    if let Some(i) = addr.rfind(':') {
        let (head, tail) = (&addr[..i], &addr[i + 1..]);
        if !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()) {
            if head.ends_with(']') {
                return head.trim_start_matches('[').trim_end_matches(']');
            }
            if !head.contains(':') {
                return head;
            }
        }
    }
    addr.trim_start_matches('[').trim_end_matches(']')
}

/// One transaction as seen by the matcher (borrowed fields).
#[derive(Debug, Clone)]
pub struct TxContext<'a> {
    pub host: Option<&'a str>,
    pub method: &'a str,
    pub path: &'a str,
    pub status: Option<u16>,
    pub port: u16,
    pub process: Option<&'a str>,
    /// Response MIME type for [`Condition::content_type`].
    pub content_type: Option<&'a str>,
    /// Peer IP for [`Condition::ip`] (`None` when attribution failed).
    pub ip: Option<&'a str>,
    /// Observed duration; `None` = unknown, never satisfies a minimum.
    pub duration_micros: Option<i64>,
    /// Request + response bytes on the wire.
    pub size: u64,
}

impl Condition {
    /// True when no field is set (matches everything). Filter/OnlyCapture
    /// rules refuse empty conditions so a blank rule can never drop all
    /// traffic.
    pub fn is_empty(&self) -> bool {
        self.host.is_none()
            && self.method.is_none()
            && self.path_contains.is_none()
            && self.path_op.is_none()
            && self.status.is_none()
            && self.port.is_none()
            && self.process.is_none()
            && self.content_type.is_none()
            && self.ip.is_none()
            && self.duration_min_micros.is_none()
            && self.size_min.is_none()
            && self.speed_max_bps.is_none()
            && self.field.is_none()
            && self.op.is_none()
            && self.value.is_none()
            && self.use_regex.is_none()
    }

    /// Validate field values, regex syntax, status range and the generic
    /// matcher's field/op/value consistency. Invalid rules must be rejected
    /// before they enter the engine.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(op) = &self.path_op {
            if !matches!(op.as_str(), "contains" | "prefix" | "exact") {
                return Err(format!(
                    "invalid path_op {op:?}: expected contains|prefix|exact"
                ));
            }
            if self.path_contains.is_none() {
                return Err("path_op requires path_contains".to_string());
            }
        }
        if let Some(status) = self.status {
            if !(100..=599).contains(&status) {
                return Err(format!(
                    "invalid status {status}: expected a code in 100-599"
                ));
            }
        }
        if self.field.is_some() || self.op.is_some() || self.value.is_some() || self.use_regex.is_some()
        {
            let Some(field) = self.field.as_deref() else {
                return Err(
                    "condition.field is required when op/value/use_regex is set".to_string(),
                );
            };
            if !FIELDS.contains(&field) {
                return Err(format!(
                    "invalid field {field:?}: expected one of {}",
                    FIELDS.join("|")
                ));
            }
            if let Some(op) = self.op.as_deref() {
                if !OPS.contains(&op) {
                    return Err(format!(
                        "invalid op {op:?}: expected one of {}",
                        OPS.join("|")
                    ));
                }
            }
            let Some(value) = self.value.as_deref() else {
                return Err("condition.value is required when field/op is set".to_string());
            };
            if value.is_empty() {
                return Err("condition.value must not be empty".to_string());
            }
            if self.use_regex == Some(true) || self.op.as_deref() == Some("regex") {
                regex::Regex::new(value)
                    .map_err(|e| format!("invalid regex {value:?}: {e}"))?;
            }
        }
        Ok(())
    }

    /// Evaluate the generic `field`/`op`/`value`/`use_regex` matcher.
    fn matches_generic(&self, tx: &TxContext<'_>) -> bool {
        let Some(field) = self.field.as_deref() else {
            return false;
        };
        let Some(value) = self.value.as_deref() else {
            return false;
        };
        if value.is_empty() {
            return false;
        }
        let op = self.op.as_deref();
        let use_regex = self.use_regex == Some(true) || op == Some("regex");
        match field {
            "url" => {
                let url = format!("{}{}", tx.host.unwrap_or(""), tx.path);
                if use_regex {
                    return regex_is_match(&url, value);
                }
                match op.unwrap_or("contains") {
                    // `/api` must hit even when the URL includes a host.
                    "contains" => ci_contains(&url, value) || ci_contains(tx.path, value),
                    "equals" => url.eq_ignore_ascii_case(value),
                    "prefix" => ci_starts_with(&url, value),
                    "suffix" => ci_ends_with(&url, value),
                    _ => false,
                }
            }
            "domain" | "host" => match tx.host {
                Some(host) => string_match(host, value, op, use_regex, "contains"),
                None => false,
            },
            "method" => string_match(tx.method, value, op, use_regex, "contains"),
            "path" => string_match(tx.path, value, op, use_regex, "contains"),
            "type" => match tx.content_type {
                Some(ctype) => string_match(ctype, value, op, use_regex, "contains"),
                None => false,
            },
            "process" => match tx.process {
                Some(process) => string_match(process, value, op, use_regex, "contains"),
                None => false,
            },
            "ip" => match tx.ip {
                Some(ip) => {
                    if use_regex {
                        regex_is_match(ip, value)
                    } else if op.is_none() || op == Some("equals") {
                        ip_host(ip).eq_ignore_ascii_case(ip_host(value))
                    } else {
                        string_match(ip, value, op, false, "contains")
                    }
                }
                None => false,
            },
            "status" => numeric_match(tx.status.map(|s| s as f64), value, op, use_regex),
            // duration is matched in milliseconds.
            "duration" => {
                numeric_match(tx.duration_micros.map(|d| d as f64 / 1000.0), value, op, use_regex)
            }
            // size is matched in bytes (request + response).
            "size" => numeric_match(Some(tx.size as f64), value, op, use_regex),
            // speed is matched in KB/s (1024 bytes per second).
            "speed" => numeric_match(
                match tx.duration_micros {
                    Some(d) if d > 0 => {
                        Some((tx.size as f64 * 1_000_000.0 / d as f64) / 1024.0)
                    }
                    _ => None,
                },
                value,
                op,
                use_regex,
            ),
            _ => false,
        }
    }

    pub fn matches(&self, tx: &TxContext<'_>) -> bool {
        let ci = |a: &str, b: &str| a.eq_ignore_ascii_case(b);
        if let Some(h) = &self.host {
            match tx.host {
                Some(host) if ci(host, h) => {}
                _ => return false,
            }
        }
        if let Some(m) = &self.method {
            if !ci(tx.method, m) {
                return false;
            }
        }
        // `path_op` only qualifies `path_contains`; a missing value fails
        // closed instead of matching everything.
        if self.path_op.is_some() && self.path_contains.is_none() {
            return false;
        }
        if let Some(p) = &self.path_contains {
            let matched = match self.path_op.as_deref() {
                None | Some("contains") => tx.path.contains(p.as_str()),
                Some("prefix") => tx.path.starts_with(p.as_str()),
                Some("exact") => tx.path == p.as_str(),
                Some(_) => false,
            };
            if !matched {
                return false;
            }
        }
        if let Some(s) = self.status {
            if tx.status != Some(s) {
                return false;
            }
        }
        if let Some(p) = self.port {
            if tx.port != p {
                return false;
            }
        }
        if let Some(proc) = &self.process {
            match tx.process {
                Some(name)
                    if name
                        .to_ascii_lowercase()
                        .contains(&proc.to_ascii_lowercase()) => {}
                _ => return false,
            }
        }
        if let Some(ctype) = &self.content_type {
            match tx.content_type {
                Some(c)
                    if c.eq_ignore_ascii_case(ctype)
                        || c.to_ascii_lowercase().contains(&ctype.to_ascii_lowercase()) => {}
                _ => return false,
            }
        }
        if let Some(want) = &self.ip {
            match tx.ip {
                Some(ip) if ip_host(ip).eq_ignore_ascii_case(ip_host(want)) => {}
                _ => return false,
            }
        }
        if let Some(min) = self.duration_min_micros {
            match tx.duration_micros {
                Some(d) if d >= min => {}
                _ => return false,
            }
        }
        if let Some(min) = self.size_min {
            if tx.size < min {
                return false;
            }
        }
        if let Some(max_bps) = self.speed_max_bps {
            // bytes/s = bytes * 1_000_000 / micros; a slow row must not
            // exceed the cap, and unknown duration never matches.
            match tx.duration_micros {
                Some(d) if d > 0 && tx.size.saturating_mul(1_000_000) / (d as u64) <= max_bps => {}
                _ => return false,
            }
        }
        if self.field.is_some()
            || self.op.is_some()
            || self.value.is_some()
            || self.use_regex.is_some()
        {
            if !self.matches_generic(tx) {
                return false;
            }
        }
        true
    }
}

/// The six rule actions (tagged `type` on the wire, snake_case).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RuleAction {
    /// HttpFilter: drop matching transactions from the stream.
    Filter,
    /// AutoResponder: answer matching requests locally during replay.
    Mock {
        status: u16,
        #[serde(default)]
        headers: Vec<(String, String)>,
        #[serde(default)]
        body: String,
    },
    /// HostRedirector: replay/connect to another host (port optional).
    HostRedirect {
        host: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        port: Option<u16>,
    },
    /// HttpModifier: rewrite the replayed request.
    Modify {
        #[serde(default)]
        set: Vec<(String, String)>,
        #[serde(default)]
        remove: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body: Option<String>,
        /// Response headers to replace-or-append (case-insensitive).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        response_set: Vec<(String, String)>,
        /// Response headers to drop (case-insensitive).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        response_remove: Vec<String>,
    },
    /// TcpRedirector: connect to another `ip:port` instead of the target.
    TcpRedirect { addr: String },
    /// Highlighting: paint matching rows. `color` is the legacy single
    /// color and the fallback when the theme-specific colors are absent;
    /// `light_color`/`dark_color` override it per theme, `bold` and
    /// `whole_row` style the row further. Old `{type:"highlight",color}`
    /// payloads still deserialize (all new fields default).
    Highlight {
        color: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        light_color: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dark_color: Option<String>,
        #[serde(default)]
        bold: bool,
        #[serde(default)]
        whole_row: bool,
    },
    /// OnlyCapture: keep matching transactions, drop everything else
    /// (capture-time filter, symmetric with Filter).
    OnlyCapture,
    /// WebSocket frame modifier (P-ws 逐帧修改): replace `find` with
    /// `replace` inside every complete *text* frame of a matching
    /// upgraded connection on the MITM data path. Binary and control
    /// frames pass through untouched; applied per frame, first hit wins.
    WsModify {
        find: String,
        #[serde(default)]
        replace: String,
    },
}

impl RuleAction {
    pub fn kind(&self) -> &'static str {
        match self {
            RuleAction::Filter => "filter",
            RuleAction::OnlyCapture => "only_capture",
            RuleAction::Mock { .. } => "mock",
            RuleAction::HostRedirect { .. } => "host_redirect",
            RuleAction::Modify { .. } => "modify",
            RuleAction::TcpRedirect { .. } => "tcp_redirect",
            RuleAction::Highlight { .. } => "highlight",
            RuleAction::WsModify { .. } => "ws_modify",
        }
    }
}

/// `#rgb` or `#rrggbb` (hex digits only).
fn validate_color(color: &str) -> Result<(), String> {
    let hex = color
        .strip_prefix('#')
        .ok_or_else(|| format!("invalid color {color:?}: expected #rgb or #rrggbb"))?;
    let valid_len = hex.len() == 3 || hex.len() == 6;
    if !valid_len || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("invalid color {color:?}: expected #rgb or #rrggbb"));
    }
    Ok(())
}

/// `host:port` with port 1..=65535; IPv6 literals must be bracketed
/// (`[addr]:port`).
fn validate_host_port(addr: &str) -> Result<(), String> {
    let err = || format!("invalid tcp_redirect addr {addr:?}: expected host:port");
    let (host, port_text) = if let Some(rest) = addr.strip_prefix('[') {
        let end = rest.find(']').ok_or_else(err)?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        let port = after.strip_prefix(':').ok_or_else(err)?;
        (host, port)
    } else {
        let (host, port) = addr.rsplit_once(':').ok_or_else(err)?;
        // More than one colon means an unbracketed IPv6 literal.
        if host.contains(':') || host.contains('[') || host.contains(']') {
            return Err(err());
        }
        (host, port)
    };
    if host.trim().is_empty() || host.chars().any(char::is_whitespace) {
        return Err(err());
    }
    let port: u16 = port_text.parse().map_err(|_| err())?;
    if port == 0 {
        return Err(err());
    }
    Ok(())
}

/// One ordered rule. `id` is assigned by the engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    #[serde(default)]
    pub id: u64,
    pub name: String,
    #[serde(default = "enabled_default")]
    pub enabled: bool,
    #[serde(default)]
    pub condition: Condition,
    pub action: RuleAction,
    /// BREAK point: pause the stream right after a match (plan §10).
    #[serde(default)]
    pub pause_on_match: bool,
}

fn enabled_default() -> bool {
    true
}

impl Rule {
    pub fn new(name: impl Into<String>, action: RuleAction) -> Self {
        Self {
            id: 0,
            name: name.into(),
            enabled: true,
            condition: Condition::default(),
            action,
            pause_on_match: false,
        }
    }

    pub fn with_condition(mut self, condition: Condition) -> Self {
        self.condition = condition;
        self
    }

    /// Reject malformed conditions/actions before they reach the engine.
    pub fn validate(&self) -> Result<(), String> {
        self.condition.validate()?;
        match &self.action {
            RuleAction::Filter => {
                if self.condition.is_empty() {
                    return Err(
                        "filter rule requires a non-empty condition (an empty condition would drop all traffic)"
                            .to_string(),
                    );
                }
            }
            RuleAction::OnlyCapture => {
                if self.condition.is_empty() {
                    return Err(
                        "only_capture rule requires a non-empty condition (an empty condition would drop all traffic)"
                            .to_string(),
                    );
                }
            }
            RuleAction::Mock { status, .. } => {
                if !(100..=599).contains(status) {
                    return Err(format!(
                        "invalid mock status {status}: expected a code in 100-599"
                    ));
                }
            }
            RuleAction::HostRedirect { host, port } => {
                if host.trim().is_empty() {
                    return Err("host_redirect host must not be empty".to_string());
                }
                if let Some(p) = port {
                    if *p == 0 {
                        return Err("host_redirect port must be in 1-65535".to_string());
                    }
                }
            }
            RuleAction::TcpRedirect { addr } => validate_host_port(addr)?,
            RuleAction::Highlight {
                color,
                light_color,
                dark_color,
                ..
            } => {
                validate_color(color)?;
                if let Some(c) = light_color {
                    validate_color(c)?;
                }
                if let Some(c) = dark_color {
                    validate_color(c)?;
                }
            }
            RuleAction::WsModify { find, .. } => {
                if find.is_empty() {
                    return Err("ws_modify find must not be empty".to_string());
                }
            }
            RuleAction::Modify { .. } => {}
        }
        Ok(())
    }
}

#[derive(Debug, Default)]
struct RuleInner {
    next_id: u64,
    rules: Vec<Rule>,
    /// rule id → matches that fired the rule's action.
    hits: HashMap<u64, u64>,
}

/// Shared, hot-reloadable rule set (plan §10).
///
/// `PartialEq`/`Eq` compare by identity so `PipelineConfig` can keep
/// deriving them while holding an `Arc<RuleEngine>`.
#[derive(Debug)]
pub struct RuleEngine {
    inner: RwLock<RuleInner>,
}

impl PartialEq for RuleEngine {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}
impl Eq for RuleEngine {}

impl Default for RuleEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl RuleEngine {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(RuleInner::default()),
        }
    }

    /// All rules in evaluation order (a snapshot clone).
    pub fn list(&self) -> Vec<Rule> {
        self.inner.read().expect("rules lock").rules.clone()
    }

    /// Number of rules (plan: `filterRuleCount` counts filter rules; this
    /// is the total — diagnose narrows by kind).
    pub fn len(&self) -> usize {
        self.inner.read().expect("rules lock").rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Add a rule (assigning its id) — hot: visible to the next transaction.
    pub fn add(&self, mut rule: Rule) -> Rule {
        let mut inner = self.inner.write().expect("rules lock");
        inner.next_id += 1;
        rule.id = inner.next_id;
        inner.hits.insert(rule.id, 0);
        inner.rules.push(rule);
        inner.rules.last().cloned().expect("just pushed")
    }

    /// Replace the rule with the same id; `false` when unknown.
    pub fn update(&self, rule: Rule) -> bool {
        let mut inner = self.inner.write().expect("rules lock");
        let Some(slot) = inner.rules.iter_mut().find(|r| r.id == rule.id) else {
            return false;
        };
        *slot = rule;
        true
    }

    /// Remove by id; `false` when unknown (counters of the removed rule
    /// are dropped with it).
    pub fn remove(&self, id: u64) -> bool {
        let mut inner = self.inner.write().expect("rules lock");
        let before = inner.rules.len();
        inner.rules.retain(|r| r.id != id);
        inner.hits.remove(&id);
        inner.rules.len() != before
    }

    /// Enable/disable a rule by id; `false` when unknown.
    pub fn set_enabled(&self, id: u64, enabled: bool) -> bool {
        let mut inner = self.inner.write().expect("rules lock");
        let Some(rule) = inner.rules.iter_mut().find(|r| r.id == id) else {
            return false;
        };
        rule.enabled = enabled;
        true
    }

    /// Replace the whole rule set (profile switch / startup load).
    ///
    /// Existing non-zero, unique ids are preserved; `0` or duplicate ids
    /// are reassigned so every rule keeps a stable slot. Hit counters are
    /// reset to 0 and `next_id` becomes `max(id) + 1`.
    pub fn replace_all(&self, rules: Vec<Rule>) -> Vec<Rule> {
        let mut inner = self.inner.write().expect("rules lock");
        let max_id = rules.iter().map(|r| r.id).max().unwrap_or(0);
        let mut next_id = max_id;
        let mut seen = std::collections::HashSet::new();
        let mut assigned = Vec::with_capacity(rules.len());
        for mut rule in rules {
            if rule.id == 0 || !seen.insert(rule.id) {
                next_id += 1;
                rule.id = next_id;
                seen.insert(rule.id);
            }
            assigned.push(rule);
        }
        inner.next_id = next_id;
        inner.hits.clear();
        for rule in &assigned {
            inner.hits.insert(rule.id, 0);
        }
        inner.rules = assigned.clone();
        assigned
    }

    /// Whether any enabled rule of this action kind exists.
    fn has_enabled_kind(&self, kind: &str) -> bool {
        let inner = self.inner.read().expect("rules lock");
        inner
            .rules
            .iter()
            .any(|r| r.enabled && r.action.kind() == kind)
    }

    /// `rule id → hits` for every rule (diagnose filterRuleHits).
    pub fn hits(&self) -> Vec<(u64, u64)> {
        let inner = self.inner.read().expect("rules lock");
        inner
            .rules
            .iter()
            .map(|r| (r.id, inner.hits.get(&r.id).copied().unwrap_or(0)))
            .collect()
    }

    /// Total hits of `HttpFilter` rules (diagnose filteredRequestCount).
    pub fn filtered_count(&self) -> u64 {
        let inner = self.inner.read().expect("rules lock");
        inner
            .rules
            .iter()
            .filter(|r| matches!(r.action, RuleAction::Filter))
            .map(|r| inner.hits.get(&r.id).copied().unwrap_or(0))
            .sum()
    }

    /// First enabled rule of this action kind matching `tx`.
    ///
    /// The six types are independent lanes that **compose** (a Mock rule
    /// and a Modify rule can both fire on one replay); order matters
    /// *within* a lane — first match wins (plan §10 有序首匹配).
    pub fn first_of_kind(&self, kind: &str, tx: &TxContext<'_>) -> Option<Rule> {
        let inner = self.inner.read().expect("rules lock");
        inner
            .rules
            .iter()
            .find(|r| r.enabled && r.action.kind() == kind && r.condition.matches(tx))
            .cloned()
    }

    /// Record that `id`'s action fired (replay-time rules: mock, modify,
    /// redirects; capture-time counting happens inside `apply_with_port`).
    pub fn count_hit(&self, id: u64) {
        let mut inner = self.inner.write().expect("rules lock");
        *inner.hits.entry(id).or_insert(0) += 1;
    }

    /// The enabled `ws_modify` rules as data-plane specs for the MITM
    /// bridge (P-ws 逐帧修改). The bridge matches path/host against the
    /// upgrade request at `101 Switching Protocols` time and applies the
    /// first matching spec to that connection's text frames.
    pub fn ws_rewrite_specs(&self) -> Vec<flowlens_tls::WsRewrite> {
        let inner = self.inner.read().expect("rules lock");
        inner
            .rules
            .iter()
            .filter(|r| r.enabled)
            .filter_map(|r| match &r.action {
                RuleAction::WsModify { find, replace } if !find.is_empty() => {
                    Some(flowlens_tls::WsRewrite {
                        path_contains: r.condition.path_contains.clone(),
                        host: r.condition.host.clone(),
                        find: find.as_bytes().to_vec(),
                        replace: replace.as_bytes().to_vec(),
                    })
                }
                _ => None,
            })
            .collect()
    }

    /// Evaluate a capture-bound event: counts Filter/Highlight matches,
    /// applies them in place, and reports BREAK points. Replay-only
    /// actions (mock/modify/redirect) never consume a capture event —
    /// they only decide whether a `pause_on_match` fires here and are
    /// counted when the replay actually executes them.
    ///
    /// Without a session port context, `Condition::port` cannot match
    /// (port rules need [`RuleEngine::apply_with_port`]).
    pub fn apply(&self, event: &mut TrafficEvent) -> ApplyOutcome {
        self.apply_with_port(event, 0)
    }

    /// Like [`RuleEngine::apply`] but with the real server port for
    /// port-conditioned rules.
    pub fn apply_with_port(&self, event: &mut TrafficEvent, port: u16) -> ApplyOutcome {
        let TrafficEvent::Http(http) = event else {
            return ApplyOutcome::Send;
        };
        let process = http.meta.process.as_ref().map(|p| p.name.as_str());
        // Peer address lives on the 23-field scalars as `ip:port` (HDP `ip`
        // column); the matcher strips the port before comparing.
        let ip_owned: Option<String> = http.tx.as_ref().map(|t| t.ip_addr.clone());
        let tx = TxContext {
            host: http.host.as_deref(),
            method: &http.method,
            path: &http.path,
            status: http.status,
            port,
            process,
            content_type: http.content_type.as_deref(),
            ip: ip_owned.as_deref(),
            duration_micros: http.duration_micros,
            size: http.request_bytes.saturating_add(http.response_bytes),
        };
        // Filter beats highlight: a dropped row is never painted.
        if let Some(rule) = self.first_of_kind("filter", &tx) {
            let mut inner = self.inner.write().expect("rules lock");
            *inner.hits.entry(rule.id).or_insert(0) += 1;
            return ApplyOutcome::Drop;
        }
        // OnlyCapture runs after Filter: when at least one enabled
        // only_capture rule exists, a transaction survives only if it
        // matches the first matching rule; no match drops it.
        if self.has_enabled_kind("only_capture") {
            match self.first_of_kind("only_capture", &tx) {
                Some(rule) => {
                    let mut inner = self.inner.write().expect("rules lock");
                    *inner.hits.entry(rule.id).or_insert(0) += 1;
                }
                None => return ApplyOutcome::Drop,
            }
        }
        let mut outcome = ApplyOutcome::Send;
        if let Some(rule) = self.first_of_kind("highlight", &tx) {
            let mut inner = self.inner.write().expect("rules lock");
            *inner.hits.entry(rule.id).or_insert(0) += 1;
            drop(inner);
            if let RuleAction::Highlight {
                color,
                light_color,
                dark_color,
                bold,
                whole_row,
            } = &rule.action
            {
                // Convention: `meta.highlight` stays the legacy/fallback
                // color and prefers `dark_color` when set, otherwise the
                // rule's `color`. Theme-aware clients read the explicit
                // `highlight_dark` / `highlight_light` fields.
                http.meta.highlight = Some(dark_color.clone().unwrap_or_else(|| color.clone()));
                http.meta.highlight_dark = dark_color.clone();
                http.meta.highlight_light = light_color.clone();
                http.meta.highlight_bold = *bold;
                http.meta.highlight_whole_row = *whole_row;
            }
            if rule.pause_on_match {
                outcome = ApplyOutcome::PauseAfter;
            }
        }
        if outcome == ApplyOutcome::Send {
            // A BREAK point may sit on any lane: pause when a matching
            // rule asks for it (the filter lane already returned above).
            for kind in ["mock", "modify", "host_redirect", "tcp_redirect"] {
                if let Some(rule) = self.first_of_kind(kind, &tx) {
                    if rule.pause_on_match {
                        outcome = ApplyOutcome::PauseAfter;
                        break;
                    }
                }
            }
        }
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flowlens_types::events::{EventDirection, EventMeta, HttpEvent, TrafficEvent};
    use flowlens_types::status::EngineKind;
    use std::time::Instant;

    fn hl(color: &str) -> RuleAction {
        RuleAction::Highlight {
            color: color.into(),
            light_color: None,
            dark_color: None,
            bold: false,
            whole_row: false,
        }
    }

    fn http_event(host: &str, path: &str, status: u16) -> TrafficEvent {
        TrafficEvent::Http(Box::new(HttpEvent {
            meta: EventMeta::new(Some(1), 1_000, EventDirection::Inbound),
            host: Some(host.into()),
            method: "GET".into(),
            path: path.into(),
            status: Some(status),
            content_type: None,
            request_bytes: 0,
            response_bytes: 0,
            duration_micros: None,
            detail: None,
            protocol: flowlens_types::events::HttpProtocol::Http1,
            stream_id: None,
            tx: None,
            replayed_from: None,
            mocked: false,
            engine: EngineKind::Mock,
        }))
    }

    #[test]
    fn condition_matches_all_ands_and_is_case_insensitive() {
        let cond = Condition {
            host: Some("API.Example.com".into()),
            method: Some("get".into()),
            path_contains: Some("/v1".into()),
            status: Some(200),
            port: Some(443),
            process: Some("chrome".into()),
            ..Default::default()
        };
        let hit = TxContext {
            host: Some("api.example.com"),
            method: "GET",
            path: "/v1/users",
            status: Some(200),
            port: 443,
            process: Some("chrome.exe"),
            content_type: None,
            ip: None,
            duration_micros: None,
            size: 0,
        };
        assert!(cond.matches(&hit));
        let mut miss = hit.clone();
        miss.status = Some(500);
        assert!(!cond.matches(&miss));
        let mut miss = hit.clone();
        miss.path = "/v2/users";
        assert!(!cond.matches(&miss));
        // Empty condition matches everything.
        assert!(Condition::default().matches(&hit));
        // A host condition with no observed host never matches.
        let host_only = Condition {
            host: Some("x.test".into()),
            ..Default::default()
        };
        assert!(!host_only.matches(&TxContext { host: None, ..hit }));
    }

    #[test]
    fn first_match_wins_in_order() {
        let engine = RuleEngine::new();
        engine.add(Rule::new("any", hl("#111111")));
        engine.add(
            Rule::new("errors", hl("#ff0000"))
            .with_condition(Condition {
                status: Some(500),
                ..Default::default()
            }),
        );
        let mut ev = http_event("a.test", "/", 500);
        let out = engine.apply(&mut ev);
        assert_eq!(out, ApplyOutcome::Send);
        let TrafficEvent::Http(h) = &ev else {
            panic!("http");
        };
        assert_eq!(
            h.meta.highlight.as_deref(),
            Some("#111111"),
            "first rule wins even though the second also matches"
        );
    }

    #[test]
    fn filter_drops_and_counts_hits() {
        let engine = RuleEngine::new();
        engine.add(
            Rule::new("drop-metrics", RuleAction::Filter).with_condition(Condition {
                path_contains: Some("/metrics".into()),
                ..Default::default()
            }),
        );
        let mut keep = http_event("a.test", "/api", 200);
        assert_eq!(engine.apply(&mut keep), ApplyOutcome::Send);
        let mut drop = http_event("a.test", "/metrics", 200);
        assert_eq!(engine.apply(&mut drop), ApplyOutcome::Drop);
        let mut drop2 = http_event("a.test", "/metricsx", 200);
        assert_eq!(engine.apply(&mut drop2), ApplyOutcome::Drop);
        assert_eq!(engine.filtered_count(), 2, "filter hits sum");
        let hits = engine.hits();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].1, 2);
        // Non-http events are never consumed.
        let mut pkt = TrafficEvent::Packet(flowlens_types::events::PacketEvent::new(
            EventMeta::new(None, 0, EventDirection::Inbound),
            &[1, 2, 3],
            EngineKind::Mock,
        ));
        assert_eq!(engine.apply(&mut pkt), ApplyOutcome::Send);
    }

    #[test]
    fn hot_reload_add_update_remove_mid_stream() {
        let engine = RuleEngine::new();
        let mut ev = http_event("a.test", "/x", 200);
        assert_eq!(engine.apply(&mut ev), ApplyOutcome::Send);

        // Add while "capturing": the very next event sees it.
        let added = engine.add(Rule::new("block-x", RuleAction::Filter).with_condition(
            Condition {
                path_contains: Some("/x".into()),
                ..Default::default()
            },
        ));
        assert!(added.id > 0, "id assigned");
        let mut ev = http_event("a.test", "/x", 200);
        assert_eq!(engine.apply(&mut ev), ApplyOutcome::Drop);

        // Update (disable): next event passes.
        let mut disabled = engine.list()[0].clone();
        disabled.enabled = false;
        assert!(engine.update(disabled));
        let mut ev = http_event("a.test", "/x", 200);
        assert_eq!(engine.apply(&mut ev), ApplyOutcome::Send);

        // Re-enable via update with a tighter condition.
        let mut tightened = engine.list()[0].clone();
        tightened.enabled = true;
        tightened.condition.path_contains = Some("/only-this".into());
        assert!(engine.update(tightened));
        let mut ev = http_event("a.test", "/x", 200);
        assert_eq!(engine.apply(&mut ev), ApplyOutcome::Send);

        // Remove: id unknown afterwards.
        assert!(engine.remove(added.id));
        assert!(!engine.remove(added.id));
        assert!(engine.is_empty());
        assert!(!engine.update(Rule::new("ghost", RuleAction::Filter)),);
    }

    #[test]
    fn pause_on_match_reports_break_point() {
        let engine = RuleEngine::new();
        let mut rule = Rule::new("break-on-login", hl("#ffcc00"));
        rule.pause_on_match = true;
        rule.condition = Condition {
            path_contains: Some("/login".into()),
            ..Default::default()
        };
        engine.add(rule);
        let mut ev = http_event("a.test", "/login", 302);
        assert_eq!(
            engine.apply(&mut ev),
            ApplyOutcome::PauseAfter,
            "the matching event is still sent, then the stream pauses"
        );
        let mut ev = http_event("a.test", "/after", 200);
        assert_eq!(engine.apply(&mut ev), ApplyOutcome::Send);
    }

    #[test]
    fn replay_only_rules_never_consume_capture_events() {
        let engine = RuleEngine::new();
        let added = engine.add(Rule::new(
            "mock-all",
            RuleAction::Mock {
                status: 200,
                headers: vec![],
                body: "ok".into(),
            },
        ));
        let mut ev = http_event("a.test", "/", 200);
        // A Mock rule passes the capture event through untouched and is
        // NOT counted here — it counts when the replay executes it.
        assert_eq!(engine.apply(&mut ev), ApplyOutcome::Send);
        assert_eq!(engine.filtered_count(), 0, "mock is not a filter");
        assert_eq!(engine.hits()[0].1, 0, "capture does not count mocks");
        engine.count_hit(added.id);
        assert_eq!(engine.hits()[0].1, 1, "replay execution counts");
    }

    #[test]
    fn hundred_rules_match_under_one_millisecond() {
        let engine = RuleEngine::new();
        for i in 0..100 {
            engine.add(
                Rule::new(format!("r{i}"), hl("#333333"))
                .with_condition(Condition {
                    path_contains: Some(format!("/path-{i}")),
                    ..Default::default()
                }),
            );
        }
        // The last rule matches: full scan of100 conditions.
        let mut ev = http_event("a.test", "/path-99", 200);
        let start = Instant::now();
        let out = engine.apply(&mut ev);
        let elapsed = start.elapsed();
        assert_eq!(out, ApplyOutcome::Send);
        assert!(
            elapsed.as_nanos() < 1_000_000,
            "100-rule first-match must stay under1ms, took {elapsed:?}"
        );
    }

    #[test]
    fn rules_serialize_with_type_tags() {
        let rule = Rule::new(
            "redirect-api",
            RuleAction::HostRedirect {
                host: "other.test".into(),
                port: Some(8443),
            },
        );
        let json = serde_json::to_string(&rule).unwrap();
        assert!(json.contains("\"type\":\"host_redirect\""), "{json}");
        let back: Rule = serde_json::from_str(&json).unwrap();
        assert_eq!(back, rule);
        let mock = Rule::new(
            "m",
            RuleAction::Mock {
                status: 503,
                headers: vec![("x".into(), "y".into())],
                body: "down".into(),
            },
        );
        let back: Rule = serde_json::from_str(&serde_json::to_string(&mock).unwrap()).unwrap();
        assert_eq!(back, mock);
    }

    #[test]
    fn ws_modify_serializes_and_maps_to_bridge_specs() {
        // Wire format: tagged type + find/replace fields.
        let rule = Rule::new(
            "ws-rewrite",
            RuleAction::WsModify {
                find: "old".into(),
                replace: "new".into(),
            },
        )
        .with_condition(Condition {
            path_contains: Some("/chat".into()),
            host: Some("ws.test".into()),
            ..Default::default()
        });
        let json = serde_json::to_string(&rule).unwrap();
        assert!(json.contains("\"type\":\"ws_modify\""), "{json}");
        let back: Rule = serde_json::from_str(&json).unwrap();
        assert_eq!(back, rule);
        assert_eq!(rule.action.kind(), "ws_modify");

        // Only enabled, non-empty specs reach the data plane, carrying
        // the condition the bridge evaluates at upgrade time.
        let engine = RuleEngine::new();
        let added = engine.add(rule);
        let mut disabled = Rule::new(
            "off",
            RuleAction::WsModify {
                find: "x".into(),
                replace: "y".into(),
            },
        );
        disabled.enabled = false;
        engine.add(disabled);
        engine.add(Rule::new(
            "empty-find-never-matches",
            RuleAction::WsModify {
                find: String::new(),
                replace: "y".into(),
            },
        ));
        engine.add(Rule::new("not-ws", hl("#fff")));

        let specs = engine.ws_rewrite_specs();
        assert_eq!(specs.len(), 1, "only the enabled non-empty ws rule");
        assert_eq!(specs[0].path_contains.as_deref(), Some("/chat"));
        assert_eq!(specs[0].host.as_deref(), Some("ws.test"));
        assert_eq!(specs[0].find, b"old");
        assert_eq!(specs[0].replace, b"new");

        // The lane lookup the bridge-style consumers use also sees it.
        let ctx = TxContext {
            host: Some("ws.test"),
            method: "GET",
            path: "/chat/socket",
            status: None,
            port: 443,
            process: None,
            content_type: None,
            ip: None,
            duration_micros: None,
            size: 0,
        };
        let hit = engine.first_of_kind("ws_modify", &ctx).expect("matched");
        assert_eq!(hit.id, added.id);
    }

    /// The five UI condition extensions (IP / content type / duration /
    /// size / speed) must match the way the right-click menus emit them.
    #[test]
    fn matches_condition_extensions() {
        let base = TxContext {
            host: Some("api.test"),
            method: "GET",
            path: "/v1/data",
            status: Some(200),
            port: 443,
            process: None,
            content_type: Some("application/json"),
            ip: Some("1.2.3.4:443"),
            duration_micros: Some(500_000), // 0.5 s
            size: 2048,                     // 2 KiB -> 4096 B/s
        };

        // ip: the menu passes the raw "ip:port" cell value; the engine
        // strips the port (and IPv6 brackets) before comparing.
        let ip = |v: &str| Condition {
            ip: Some(v.into()),
            ..Default::default()
        };
        assert!(ip("1.2.3.4").matches(&base), "port stripped before compare");
        assert!(ip("1.2.3.4:8443").matches(&base), "any port matches");
        assert!(!ip("9.9.9.9").matches(&base));
        let v6 = TxContext {
            ip: Some("[::1]:8080"),
            ..base.clone()
        };
        assert!(ip("::1").matches(&v6), "IPv6 brackets stripped");

        // content_type: substring, case-insensitive.
        let ct = |v: &str| Condition {
            content_type: Some(v.into()),
            ..Default::default()
        };
        assert!(ct("json").matches(&base));
        assert!(ct("JSON").matches(&base), "case-insensitive");
        assert!(!ct("xml").matches(&base));

        // duration_min_micros: >= semantics; None never satisfies.
        let dur = |v: i64| Condition {
            duration_min_micros: Some(v),
            ..Default::default()
        };
        assert!(dur(400_000).matches(&base));
        assert!(dur(500_000).matches(&base), "boundary is inclusive");
        assert!(!dur(600_000).matches(&base));
        let no_dur = TxContext {
            duration_micros: None,
            ..base.clone()
        };
        assert!(!dur(1).matches(&no_dur), "missing duration never matches");

        // size_min: total bytes, >=.
        let size = |v: u64| Condition {
            size_min: Some(v),
            ..Default::default()
        };
        assert!(size(1024).matches(&base));
        assert!(size(2048).matches(&base), "boundary is inclusive");
        assert!(!size(4096).matches(&base));

        // speed_max_bps: bytes/second, <= (the slow-line highlight menu).
        let speed = |v: u64| Condition {
            speed_max_bps: Some(v),
            ..Default::default()
        };
        assert!(speed(8192).matches(&base), "4096 B/s <= 8192");
        assert!(speed(4096).matches(&base), "boundary is inclusive");
        assert!(!speed(1024).matches(&base));
        let no_dur2 = TxContext {
            duration_micros: None,
            ..base.clone()
        };
        assert!(!speed(1).matches(&no_dur2), "speed needs a duration");

        // Combined with a path condition, the fields AND together.
        let both = Condition {
            path_contains: Some("/v1".into()),
            ip: Some("1.2.3.4".into()),
            ..Default::default()
        };
        assert!(both.matches(&base));
        let miss = Condition {
            path_contains: Some("/v2".into()),
            ip: Some("1.2.3.4".into()),
            ..Default::default()
        };
        assert!(!miss.matches(&base));
    }

    // ===================== Task 5: validation / matchers =====================

    fn full_ctx() -> TxContext<'static> {
        TxContext {
            host: Some("api.example.com"),
            method: "GET",
            path: "/v1/users",
            status: Some(200),
            port: 443,
            process: Some("chrome.exe"),
            content_type: Some("application/json"),
            ip: Some("1.2.3.4:443"),
            duration_micros: Some(500_000),
            size: 2048,
        }
    }

    fn http_with_extra(
        host: &str,
        path: &str,
        status: u16,
        content_type: Option<&str>,
        ip: Option<&str>,
        duration_micros: Option<i64>,
        size: u64,
    ) -> TrafficEvent {
        let mut ev = http_event(host, path, status);
        let TrafficEvent::Http(h) = &mut ev else {
            unreachable!("http");
        };
        h.content_type = content_type.map(str::to_string);
        h.duration_micros = duration_micros;
        h.request_bytes = size / 2;
        h.response_bytes = size - size / 2;
        h.tx = ip.map(|ip| flowlens_types::events::TxScalars {
            ip_addr: ip.to_string(),
            ..Default::default()
        });
        ev
    }

    #[test]
    fn condition_rejects_unknown_fields_on_the_wire() {
        let bad = serde_json::from_str::<Condition>(r#"{"host":"a.test","bogus":1}"#);
        assert!(bad.is_err(), "unknown condition keys must fail to deserialize");
        let unknown_generic = serde_json::from_str::<Condition>(r#"{"foo":"bar"}"#);
        assert!(unknown_generic.is_err());
        // Known keys still deserialize (with defaults for the rest).
        let ok: Condition =
            serde_json::from_str(r#"{"host":"a.test","path_contains":"/api","path_op":"prefix"}"#)
                .unwrap();
        assert_eq!(ok.path_op.as_deref(), Some("prefix"));
        assert!(ok.validate().is_ok());
    }

    #[test]
    fn path_op_contains_prefix_and_exact() {
        let tx = full_ctx();
        let cond = |op: Option<&str>, value: &str| Condition {
            path_contains: Some(value.into()),
            path_op: op.map(str::to_string),
            ..Default::default()
        };
        // None is backward-compatible contains.
        assert!(cond(None, "/v1").matches(&tx));
        assert!(cond(None, "users").matches(&tx));
        assert!(cond(Some("contains"), "/v1/").matches(&tx));
        assert!(!cond(Some("contains"), "/v2").matches(&tx));
        // prefix
        assert!(cond(Some("prefix"), "/v1").matches(&tx));
        assert!(!cond(Some("prefix"), "/users").matches(&tx));
        // exact
        assert!(cond(Some("exact"), "/v1/users").matches(&tx));
        assert!(!cond(Some("exact"), "/v1").matches(&tx));
        // Invalid op never matches and fails validation.
        assert!(!cond(Some("glob"), "/v1").matches(&tx));
        assert!(cond(Some("glob"), "/v1").validate().is_err());
        // path_op without path_contains is rejected.
        let lonely = Condition {
            path_op: Some("prefix".into()),
            ..Default::default()
        };
        assert!(lonely.validate().is_err());
    }

    #[test]
    fn generic_field_op_matching() {
        let tx = full_ctx();
        let c = |field: &str, op: Option<&str>, value: &str, use_regex: Option<bool>| Condition {
            field: Some(field.into()),
            op: op.map(str::to_string),
            value: Some(value.into()),
            use_regex,
            ..Default::default()
        };
        // String ops, case-insensitive.
        assert!(c("host", Some("equals"), "API.EXAMPLE.COM", None).matches(&tx));
        assert!(c("domain", Some("equals"), "api.example.com", None).matches(&tx));
        assert!(c("host", Some("contains"), "example", None).matches(&tx));
        assert!(c("host", Some("prefix"), "api.", None).matches(&tx));
        assert!(c("host", Some("suffix"), ".com", None).matches(&tx));
        assert!(!c("host", Some("suffix"), ".org", None).matches(&tx));
        assert!(c("method", Some("equals"), "get", None).matches(&tx));
        assert!(c("path", Some("prefix"), "/v1/", None).matches(&tx));
        assert!(c("type", Some("contains"), "json", None).matches(&tx));
        assert!(c("process", Some("equals"), "CHROME.EXE", None).matches(&tx));
        assert!(c("ip", Some("equals"), "1.2.3.4", None).matches(&tx));
        // url = host + path; contains also checks the bare path.
        assert!(c("url", Some("contains"), "/v1/users", None).matches(&tx));
        assert!(c("url", Some("contains"), "/v1", None).matches(&tx));
        assert!(c("url", Some("prefix"), "api.example.com/v1", None).matches(&tx));
        assert!(c("url", Some("equals"), "api.example.com/v1/users", None).matches(&tx));
        // regex (op or use_regex)
        assert!(c("url", Some("regex"), r"^api\.example\.com/v\d+/", None).matches(&tx));
        assert!(c("host", Some("equals"), r"api\.example\.com", Some(true)).matches(&tx));
        assert!(!c("host", Some("equals"), r"^example", Some(true)).matches(&tx));
        // Numeric fields: duration ms, size bytes, speed KB/s, status code.
        assert!(c("status", Some("equals"), "200", None).matches(&tx));
        assert!(!c("status", Some("equals"), "404", None).matches(&tx));
        assert!(c("duration", Some("equals"), "500", None).matches(&tx));
        assert!(!c("duration", Some("equals"), "0.4", None).matches(&tx));
        assert!(c("size", Some("equals"), "2048", None).matches(&tx));
        assert!(!c("size", Some("equals"), "1024", None).matches(&tx));
        // 2048 bytes / 0.5 s = 4096 B/s = 4 KB/s
        assert!(c("speed", Some("equals"), "4", None).matches(&tx));
        assert!(!c("speed", Some("equals"), "5", None).matches(&tx));
        // Parse failure never matches.
        assert!(!c("duration", Some("equals"), "fast", None).matches(&tx));
        // Missing observed value never matches.
        let mut no_host = tx.clone();
        no_host.host = None;
        assert!(!c("host", None, "api", None).matches(&no_host));
        assert!(!c("domain", Some("equals"), "api.example.com", None).matches(&no_host));
        let mut no_dur = tx.clone();
        no_dur.duration_micros = None;
        assert!(!c("speed", Some("equals"), "4", None).matches(&no_dur));
        // Unknown field never matches; all generic fields AND with the rest.
        assert!(!c("nope", Some("equals"), "x", None).matches(&tx));
        let combined = Condition {
            host: Some("api.example.com".into()),
            field: Some("path".into()),
            op: Some("prefix".into()),
            value: Some("/v1".into()),
            ..Default::default()
        };
        assert!(combined.matches(&tx));
        let mut mismatch = tx.clone();
        mismatch.path = "/v2/users";
        assert!(!combined.matches(&mismatch));
    }

    #[test]
    fn generic_validation_rejects_bad_inputs() {
        let bad_regex = Condition {
            field: Some("url".into()),
            op: Some("regex".into()),
            value: Some("[unclosed".into()),
            ..Default::default()
        };
        let err = bad_regex.validate().unwrap_err();
        assert!(err.contains("regex"), "{err}");
        let bad_regex2 = Condition {
            field: Some("url".into()),
            value: Some("(".into()),
            use_regex: Some(true),
            ..Default::default()
        };
        assert!(bad_regex2.validate().is_err());
        // op without value
        let no_value = Condition {
            field: Some("host".into()),
            op: Some("equals".into()),
            ..Default::default()
        };
        assert!(no_value.validate().is_err());
        // invalid field / op
        let bad_field = Condition {
            field: Some("cookie".into()),
            op: Some("equals".into()),
            value: Some("x".into()),
            ..Default::default()
        };
        assert!(bad_field.validate().is_err());
        let bad_op = Condition {
            field: Some("host".into()),
            op: Some("like".into()),
            value: Some("x".into()),
            ..Default::default()
        };
        assert!(bad_op.validate().is_err());
        // status range
        for status in [0u16, 99, 600, 999] {
            let c = Condition {
                status: Some(status),
                ..Default::default()
            };
            assert!(c.validate().is_err(), "status {status} must be rejected");
        }
        for status in [100u16, 200, 404, 599] {
            let c = Condition {
                status: Some(status),
                ..Default::default()
            };
            assert!(c.validate().is_ok(), "status {status} must be accepted");
        }
    }

    #[test]
    fn highlight_action_old_and_new_json_and_meta_fields() {
        // Old payload: {type:"highlight", color} still deserializes.
        let old: RuleAction =
            serde_json::from_str(r##"{"type":"highlight","color":"#ff0000"}"##).unwrap();
        assert_eq!(old, hl("#ff0000"));
        assert_eq!(old.kind(), "highlight");
        let old_rule_id = serde_json::from_str::<Rule>(
            r##"{"id":7,"name":"old","action":{"type":"highlight","color":"#ff0000"}}"##,
        )
        .unwrap();
        assert!(old_rule_id.validate().is_ok());

        // New payload round-trips with all fields.
        let new_action: RuleAction = serde_json::from_str(
            r##"{"type":"highlight","color":"#ffd966","light_color":"#ffd966","dark_color":"#333333","bold":true,"whole_row":true}"##,
        )
        .unwrap();
        assert_eq!(new_action.kind(), "highlight");
        let back: RuleAction =
            serde_json::from_str(&serde_json::to_string(&new_action).unwrap()).unwrap();
        assert_eq!(back, new_action);

        let engine = RuleEngine::new();
        engine.add(
            Rule::new(
                "paint",
                RuleAction::Highlight {
                    color: "#ffd966".into(),
                    light_color: Some("#ffd966".into()),
                    dark_color: Some("#333333".into()),
                    bold: true,
                    whole_row: true,
                },
            )
            .with_condition(Condition {
                field: Some("url".into()),
                op: Some("regex".into()),
                value: Some(r"^example\.com/a".into()),
                ..Default::default()
            }),
        );
        let mut ev = http_event("example.com", "/a/b", 200);
        assert_eq!(engine.apply(&mut ev), ApplyOutcome::Send);
        let TrafficEvent::Http(h) = &ev else {
            panic!("http");
        };
        assert_eq!(h.meta.highlight.as_deref(), Some("#333333"));
        assert_eq!(h.meta.highlight_dark.as_deref(), Some("#333333"));
        assert_eq!(h.meta.highlight_light.as_deref(), Some("#ffd966"));
        assert!(h.meta.highlight_bold);
        assert!(h.meta.highlight_whole_row);
        assert_eq!(engine.hits()[0].1, 1, "highlight hit counted");

        // Old-style rule keeps meta.highlight == color (no explicit dark).
        let engine2 = RuleEngine::new();
        engine2.add(Rule::new("plain", hl("#123456")));
        let mut ev2 = http_event("a.test", "/", 200);
        engine2.apply(&mut ev2);
        let TrafficEvent::Http(h2) = &ev2 else {
            panic!("http");
        };
        assert_eq!(h2.meta.highlight.as_deref(), Some("#123456"));
        assert!(h2.meta.highlight_dark.is_none());
        assert!(h2.meta.highlight_light.is_none());
        assert!(!h2.meta.highlight_bold);
        assert!(!h2.meta.highlight_whole_row);
    }

    #[test]
    fn only_capture_keeps_matches_drops_rest_and_composes_with_filter() {
        // No only_capture rule: nothing is filtered.
        let empty = RuleEngine::new();
        let mut ev = http_event("a.test", "/x", 200);
        assert_eq!(empty.apply(&mut ev), ApplyOutcome::Send);

        // only_capture keeps matching transactions and counts its hits.
        let engine = RuleEngine::new();
        let added = engine.add(
            Rule::new("only-api", RuleAction::OnlyCapture).with_condition(Condition {
                path_contains: Some("/api".into()),
                ..Default::default()
            }),
        );
        assert_eq!(added.action.kind(), "only_capture");
        let mut keep = http_event("a.test", "/api/users", 200);
        assert_eq!(engine.apply(&mut keep), ApplyOutcome::Send);
        let mut drop = http_event("a.test", "/static/app.js", 200);
        assert_eq!(engine.apply(&mut drop), ApplyOutcome::Drop);
        // Dropped transactions do not count as hits of the rule.
        let hits: HashMap<u64, u64> = engine.hits().into_iter().collect();
        assert_eq!(hits[&added.id], 1);
        // only_capture never contributes to filtered_count (Filter only).
        assert_eq!(engine.filtered_count(), 0);

        // Disabled only_capture rules are ignored entirely.
        assert!(engine.set_enabled(added.id, false));
        let mut other = http_event("a.test", "/static/app.js", 200);
        assert_eq!(engine.apply(&mut other), ApplyOutcome::Send);
        assert!(engine.set_enabled(added.id, true));
        let mut other = http_event("a.test", "/static/app.js", 200);
        assert_eq!(engine.apply(&mut other), ApplyOutcome::Drop);

        // Filter runs before only_capture: a filter match drops even if the
        // transaction matches the only_capture rule; a non-matching
        // transaction dropped by only_capture never reaches later rules.
        engine.add(
            Rule::new("drop-secret", RuleAction::Filter).with_condition(Condition {
                path_contains: Some("/api/secret".into()),
                ..Default::default()
            }),
        );
        let mut secret = http_event("a.test", "/api/secret", 200);
        assert_eq!(engine.apply(&mut secret), ApplyOutcome::Drop);
        assert_eq!(engine.filtered_count(), 1, "filter hit wins first");
        // Highlight lane is not reached for dropped rows.
        engine.add(Rule::new("paint", hl("#ff0000")));
        let mut dropped = http_event("a.test", "/nope", 200);
        assert_eq!(engine.apply(&mut dropped), ApplyOutcome::Drop);
        let TrafficEvent::Http(h) = &dropped else {
            panic!("http");
        };
        assert!(h.meta.highlight.is_none(), "dropped rows are not painted");
    }

    #[test]
    fn hits_cover_all_extended_condition_fields() {
        // Each extended condition field bumps its rule's hit counter.
        let cases: Vec<(Condition, TrafficEvent)> = vec![
            (
                Condition {
                    ip: Some("1.2.3.4".into()),
                    ..Default::default()
                },
                http_with_extra("a.test", "/", 200, None, Some("1.2.3.4:443"), None, 10),
            ),
            (
                Condition {
                    content_type: Some("json".into()),
                    ..Default::default()
                },
                http_with_extra(
                    "a.test",
                    "/",
                    200,
                    Some("application/json"),
                    None,
                    None,
                    10,
                ),
            ),
            (
                Condition {
                    duration_min_micros: Some(1_000),
                    ..Default::default()
                },
                http_with_extra("a.test", "/", 200, None, None, Some(5_000), 10),
            ),
            (
                Condition {
                    size_min: Some(100),
                    ..Default::default()
                },
                http_with_extra("a.test", "/", 200, None, None, None, 500),
            ),
            (
                Condition {
                    speed_max_bps: Some(10_000),
                    ..Default::default()
                },
                http_with_extra("a.test", "/", 200, None, None, Some(1_000_000), 500),
            ),
        ];
        for (condition, mut event) in cases {
            let engine = RuleEngine::new();
            let added = engine.add(
                Rule::new("f", RuleAction::Filter).with_condition(condition),
            );
            assert_eq!(engine.apply(&mut event), ApplyOutcome::Drop);
            let hits: HashMap<u64, u64> = engine.hits().into_iter().collect();
            assert_eq!(hits[&added.id], 1, "rule {} hit", added.name);
            assert_eq!(engine.filtered_count(), 1);
        }
    }

    #[test]
    fn rule_validate_rejects_bad_conditions_and_actions() {
        // Empty condition is rejected for filter / only_capture.
        assert!(Rule::new("f", RuleAction::Filter).validate().is_err());
        assert!(Rule::new("oc", RuleAction::OnlyCapture).validate().is_err());
        // ... but allowed for highlight (paint everything).
        assert!(Rule::new("h", hl("#fff")).validate().is_ok());
        // Non-empty filter passes.
        assert!(Rule::new("f", RuleAction::Filter)
            .with_condition(Condition {
                host: Some("a.test".into()),
                ..Default::default()
            })
            .validate()
            .is_ok());

        // Mock status range.
        for status in [0u16, 99, 600] {
            let r = Rule::new(
                "m",
                RuleAction::Mock {
                    status,
                    headers: vec![],
                    body: String::new(),
                },
            );
            assert!(r.validate().is_err(), "mock status {status}");
        }
        assert!(Rule::new(
            "m",
            RuleAction::Mock {
                status: 204,
                headers: vec![],
                body: String::new(),
            }
        )
        .validate()
        .is_ok());

        // tcp_redirect addr must be host:port (port 1..=65535, IPv6 bracketed).
        for bad in [
            "127.0.0.1",
            "127.0.0.1:",
            ":80",
            ":",
            "host:0",
            "host:65536",
            "host:abc",
            "::1:80",
            "[::1]",
            "[::1]:0",
            "[::1]:99999",
            "ho st:80",
            "",
        ] {
            let r = Rule::new(
                "r",
                RuleAction::TcpRedirect {
                    addr: bad.to_string(),
                },
            );
            assert!(r.validate().is_err(), "addr {bad:?} must be rejected");
        }
        for ok in ["127.0.0.1:8080", "example.test:443", "[::1]:8080", "localhost:1"] {
            let r = Rule::new(
                "r",
                RuleAction::TcpRedirect {
                    addr: ok.to_string(),
                },
            );
            assert!(r.validate().is_ok(), "addr {ok:?} must pass");
        }

        // Highlight colors.
        for bad in ["", "red", "#12", "#12345", "#gggggg", "ff0000"] {
            let r = Rule::new(
                "h",
                RuleAction::Highlight {
                    color: bad.into(),
                    light_color: None,
                    dark_color: None,
                    bold: false,
                    whole_row: false,
                },
            );
            assert!(r.validate().is_err(), "color {bad:?} must be rejected");
        }
        for ok in ["#fff", "#FFFFFF", "#12abEF"] {
            assert!(Rule::new("h", hl(ok)).validate().is_ok(), "color {ok:?}");
        }
        let bad_light = Rule::new(
            "h",
            RuleAction::Highlight {
                color: "#fff".into(),
                light_color: Some("nope".into()),
                dark_color: None,
                bold: false,
                whole_row: false,
            },
        );
        assert!(bad_light.validate().is_err());

        // WsModify find must be non-empty.
        assert!(Rule::new(
            "ws",
            RuleAction::WsModify {
                find: String::new(),
                replace: "x".into(),
            }
        )
        .validate()
        .is_err());
    }

    #[test]
    fn replace_all_preserves_ids_and_resets_hits_and_set_enabled() {
        let engine = RuleEngine::new();
        engine.add(Rule::new("old", hl("#111111")));
        let mut ev = http_event("a.test", "/", 200);
        engine.apply(&mut ev);
        assert_eq!(engine.hits()[0].1, 1);

        let mut a = Rule::new("a", hl("#222222"));
        a.id = 5;
        let b = Rule::new("b", hl("#333333")); // id 0 -> assigned
        let mut dup = Rule::new("dup", hl("#444444"));
        dup.id = 5; // duplicate -> reassigned
        let assigned = engine.replace_all(vec![a, b, dup]);
        assert_eq!(assigned[0].id, 5, "non-zero unique id preserved");
        assert!(assigned[1].id > 5);
        assert!(assigned[2].id > 5);
        assert_ne!(assigned[1].id, assigned[2].id);
        assert_eq!(engine.len(), 3);
        assert!(engine.hits().iter().all(|(_, h)| *h == 0), "hits reset");
        // next_id continues after loaded ids (no id collisions on add).
        let added = engine.add(Rule::new("new", hl("#555555")));
        assert!(added.id > 5);
        assert_eq!(
            engine.list().iter().map(|r| r.id).collect::<Vec<_>>(),
            vec![5, assigned[1].id, assigned[2].id, added.id]
        );

        // set_enabled toggles and reports unknown ids.
        assert!(engine.set_enabled(5, false));
        assert!(!engine.list()[0].enabled);
        assert!(engine.set_enabled(5, true));
        assert!(engine.list()[0].enabled);
        assert!(!engine.set_enabled(999, true));
    }
}

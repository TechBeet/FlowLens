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
#[serde(default)]
pub struct Condition {
    /// Exact host, case-insensitive.
    pub host: Option<String>,
    /// Exact HTTP method, case-insensitive (`GET`).
    pub method: Option<String>,
    /// Substring match against the path.
    pub path_contains: Option<String>,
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
}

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
        if let Some(p) = &self.path_contains {
            if !tx.path.contains(p.as_str()) {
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
    },
    /// TcpRedirector: connect to another `ip:port` instead of the target.
    TcpRedirect { addr: String },
    /// Highlighting: paint matching rows with this CSS color.
    Highlight { color: String },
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
            RuleAction::Mock { .. } => "mock",
            RuleAction::HostRedirect { .. } => "host_redirect",
            RuleAction::Modify { .. } => "modify",
            RuleAction::TcpRedirect { .. } => "tcp_redirect",
            RuleAction::Highlight { .. } => "highlight",
            RuleAction::WsModify { .. } => "ws_modify",
        }
    }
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
        let mut outcome = ApplyOutcome::Send;
        if let Some(rule) = self.first_of_kind("highlight", &tx) {
            let color = match &rule.action {
                RuleAction::Highlight { color } => color.clone(),
                _ => unreachable!("lane filter"),
            };
            let mut inner = self.inner.write().expect("rules lock");
            *inner.hits.entry(rule.id).or_insert(0) += 1;
            http.meta.highlight = Some(color);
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
        engine.add(Rule::new(
            "any",
            RuleAction::Highlight {
                color: "#111111".into(),
            },
        ));
        engine.add(
            Rule::new(
                "errors",
                RuleAction::Highlight {
                    color: "#ff0000".into(),
                },
            )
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
        let mut rule = Rule::new(
            "break-on-login",
            RuleAction::Highlight {
                color: "#ffcc00".into(),
            },
        );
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
                Rule::new(
                    format!("r{i}"),
                    RuleAction::Highlight {
                        color: "#333333".into(),
                    },
                )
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
        engine.add(Rule::new(
            "not-ws",
            RuleAction::Highlight {
                color: "#fff".into(),
            },
        ));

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
}

//! SQLite-backed session persistence (plan §10: WAL、索引列、分页).
//!
//! The store is the durable half of the M4 seam: closed sessions are
//! written through on close and the latest budget is loaded back on
//! startup ("重启后会话完整回归"). Queries are real SQL — indexed
//! `WHERE` + `ORDER BY session_id DESC LIMIT/OFFSET` — so the first page
//! of a10k-row search stays far under the500ms budget (§13 DoD).

use std::path::Path;

use flowlens_types::detail::TransactionDetail;
use flowlens_types::events::{
    CloseReasonDto, NetEndpoint, SessionFilter, SessionPage, SessionState, SessionSummary,
    StatusFilter,
};
use rusqlite::{params, Connection, OptionalExtension};
use time::OffsetDateTime;

use crate::error::StoreError;
use crate::SessionStore;

/// Columns shared by every query (kept in one place so COUNT and SELECT
/// can never drift apart).
const COLUMNS: &str = "session_id, state, client_ip, client_port, server_ip, server_port, \
                       started_at, last_seen, packets, bytes_up, bytes_down, \
                       host, method, status, close_reason";

const SCHEMA: &str = "
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
CREATE TABLE IF NOT EXISTS sessions (
    session_id  INTEGER PRIMARY KEY,
    state       TEXT    NOT NULL,
    client_ip   TEXT    NOT NULL,
    client_port INTEGER NOT NULL,
    server_ip   TEXT    NOT NULL,
    server_port INTEGER NOT NULL,
    started_at  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL,
    packets     INTEGER NOT NULL,
    bytes_up    INTEGER NOT NULL,
    bytes_down  INTEGER NOT NULL,
    host        TEXT,
    method      TEXT,
    status      INTEGER,
    close_reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_host   ON sessions(host);
CREATE INDEX IF NOT EXISTS idx_sessions_method ON sessions(method);
CREATE INDEX IF NOT EXISTS idx_sessions_status ON sessions(status);
CREATE INDEX IF NOT EXISTS idx_sessions_seen   ON sessions(last_seen);
CREATE TABLE IF NOT EXISTS transactions (
    session_id INTEGER NOT NULL,
    seq        INTEGER NOT NULL,
    detail     TEXT    NOT NULL,
    PRIMARY KEY (session_id, seq)
);
";

/// Persistent session rows over SQLite (WAL).
#[derive(Debug)]
pub struct SqliteStore {
    conn: Connection,
}

impl SqliteStore {
    /// Open (creating if needed) the database at `path` and run crash
    /// recovery: rows still marked `open` belong to a dead process and are
    /// finalized as `capture_stopped`.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let conn = Connection::open(path)?;
        Self::from_connection(conn)
    }

    /// In-memory database (tests).
    pub fn open_in_memory() -> Result<Self, StoreError> {
        Self::from_connection(Connection::open_in_memory()?)
    }

    fn from_connection(conn: Connection) -> Result<Self, StoreError> {
        conn.execute_batch(SCHEMA)?;
        // Crash recovery: nothing can still be live after a restart.
        conn.execute(
            "UPDATE sessions SET state = 'closed', close_reason = 'capture_stopped' \
             WHERE state = 'open'",
            [],
        )?;
        Ok(Self { conn })
    }

    /// The newest `limit` rows (startup reload into the in-memory table).
    pub fn load_latest(&self, limit: usize) -> Result<Vec<SessionSummary>, StoreError> {
        let sql = format!("SELECT {COLUMNS} FROM sessions ORDER BY session_id DESC LIMIT ?1");
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params![limit as i64], row_to_summary)?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Retention: drop rows not seen since `days` days ago (plan §10
    /// 保留策略按天数); returns how many rows were deleted.
    pub fn prune_older_than(&self, days: u32) -> Result<usize, StoreError> {
        let cutoff = OffsetDateTime::now_utc() - time::Duration::days(days as i64);
        // `last_seen` is stored in microseconds; keep the units aligned or
        // every realistic row would look "fresh" against a seconds cutoff.
        let cutoff_micros = cutoff.unix_timestamp() * 1_000_000;
        let deleted = self.conn.execute(
            "DELETE FROM sessions WHERE last_seen < ?1",
            params![cutoff_micros],
        )?;
        Ok(deleted)
    }

    /// Rows matching `filter` without pagination (used by callers that
    /// merge with other sources before paging).
    pub fn list_matching(&self, filter: &SessionFilter) -> Result<Vec<SessionSummary>, StoreError> {
        let (clause, binds) = where_clause(filter);
        let sql = format!("SELECT {COLUMNS} FROM sessions {clause} ORDER BY session_id DESC");
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(binds), row_to_summary)?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Persist one transaction detail (M5 plan §6.3) under its session,
    /// in arrival order. The JSON round trip keeps the schema in one
    /// place: [`TransactionDetail`] is both the wire and the disk shape.
    pub fn insert_transaction(
        &self,
        session_id: u64,
        seq: u32,
        detail: &TransactionDetail,
    ) -> Result<(), StoreError> {
        let json = serde_json::to_string(detail)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO transactions (session_id, seq, detail) VALUES (?1, ?2, ?3)",
            params![session_id as i64, seq as i64, json],
        )?;
        Ok(())
    }

    /// Every persisted transaction of one session, in arrival order.
    pub fn load_transactions(&self, session_id: u64) -> Result<Vec<TransactionDetail>, StoreError> {
        Ok(self
            .load_transactions_seq(session_id)?
            .into_iter()
            .map(|(_, tx)| tx)
            .collect())
    }

    /// Like [`SqliteStore::load_transactions`] but keeps the storage
    /// sequence number, so a row can be replaced in place (M6 replay
    /// history updates).
    pub fn load_transactions_seq(
        &self,
        session_id: u64,
    ) -> Result<Vec<(u32, TransactionDetail)>, StoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT seq, detail FROM transactions WHERE session_id = ?1 ORDER BY seq")?;
        let rows = stmt.query_map(params![session_id as i64], |row| {
            Ok((row.get::<_, i64>(0)? as u32, row.get::<_, String>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (seq, json) = row?;
            out.push((seq, serde_json::from_str(&json)?));
        }
        Ok(out)
    }

    /// Append a replay attempt to a stored transaction's history (M6
    /// plan §6.3 重放历史). A source that was never persisted (filtered
    /// before the store, or persistence off) is a no-op.
    pub fn append_replay(
        &self,
        session_id: u64,
        timestamp_micros: i64,
        record: &flowlens_types::detail::ReplayRecord,
    ) -> Result<(), StoreError> {
        for (seq, mut tx) in self.load_transactions_seq(session_id)? {
            if tx.timestamp_micros == timestamp_micros {
                tx.replay_history.push(record.clone());
                let json = serde_json::to_string(&tx)?;
                self.conn.execute(
                    "INSERT OR REPLACE INTO transactions (session_id, seq, detail) \
                     VALUES (?1, ?2, ?3)",
                    params![session_id as i64, seq as i64, json],
                )?;
                return Ok(());
            }
        }
        Ok(())
    }

    /// Transactions of sessions that no longer exist (retention sweep).
    pub fn prune_orphan_transactions(&self) -> Result<usize, StoreError> {
        let deleted = self.conn.execute(
            "DELETE FROM transactions WHERE session_id NOT IN (SELECT session_id FROM sessions)",
            [],
        )?;
        Ok(deleted)
    }
}

/// `WHERE` fragment + bound values for a filter (values are only ever
/// bound, never interpolated).
fn where_clause(filter: &SessionFilter) -> (String, Vec<rusqlite::types::Value>) {
    use rusqlite::types::Value;
    let mut clause = String::from("WHERE 1=1");
    let mut binds: Vec<Value> = Vec::new();
    if let Some(host) = &filter.host {
        clause.push_str(" AND host IS NOT NULL AND instr(lower(host), ?) > 0");
        binds.push(Value::Text(host.to_ascii_lowercase()));
    }
    if let Some(method) = &filter.method {
        clause.push_str(" AND lower(method) = ?");
        binds.push(Value::Text(method.to_ascii_lowercase()));
    }
    if let Some(status) = filter.status {
        match status {
            StatusFilter::Exact(code) => {
                clause.push_str(" AND status = ?");
                binds.push(Value::Integer(code as i64));
            }
            StatusFilter::Class(class) => {
                clause.push_str(" AND status >= ? AND status <= ?");
                binds.push(Value::Integer((class as i64) * 100));
                binds.push(Value::Integer((class as i64) * 100 + 99));
            }
        }
    }
    (clause, binds)
}

fn row_to_summary(row: &rusqlite::Row<'_>) -> rusqlite::Result<SessionSummary> {
    let state: String = row.get("state")?;
    let close_reason: Option<String> = row.get("close_reason")?;
    Ok(SessionSummary {
        session_id: row.get::<_, i64>("session_id")? as u64,
        state: match state.as_str() {
            "closed" => SessionState::Closed,
            _ => SessionState::Open,
        },
        client: NetEndpoint {
            ip: row
                .get::<_, String>("client_ip")?
                .parse()
                .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
            port: row.get::<_, i64>("client_port")? as u16,
        },
        server: NetEndpoint {
            ip: row
                .get::<_, String>("server_ip")?
                .parse()
                .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
            port: row.get::<_, i64>("server_port")? as u16,
        },
        started_at_micros: row.get("started_at")?,
        last_seen_micros: row.get("last_seen")?,
        packets: row.get::<_, i64>("packets")? as u64,
        bytes_up: row.get::<_, i64>("bytes_up")? as u64,
        bytes_down: row.get::<_, i64>("bytes_down")? as u64,
        host: row.get("host")?,
        method: row.get("method")?,
        status: row.get::<_, Option<i64>>("status")?.map(|s| s as u16),
        close_reason: close_reason.and_then(parse_close_reason),
    })
}

fn state_str(state: SessionState) -> &'static str {
    match state {
        SessionState::Open => "open",
        SessionState::Closed => "closed",
    }
}

fn close_reason_str(reason: &CloseReasonDto) -> &'static str {
    match reason {
        CloseReasonDto::Fin => "fin",
        CloseReasonDto::Reset => "reset",
        CloseReasonDto::Timeout => "timeout",
        CloseReasonDto::Evicted => "evicted",
        CloseReasonDto::CaptureStopped => "capture_stopped",
    }
}

fn parse_close_reason(text: String) -> Option<CloseReasonDto> {
    match text.as_str() {
        "fin" => Some(CloseReasonDto::Fin),
        "reset" => Some(CloseReasonDto::Reset),
        "timeout" => Some(CloseReasonDto::Timeout),
        "evicted" => Some(CloseReasonDto::Evicted),
        "capture_stopped" => Some(CloseReasonDto::CaptureStopped),
        _ => None,
    }
}

impl SessionStore for SqliteStore {
    fn upsert(&mut self, row: SessionSummary) -> Option<SessionSummary> {
        // Persistence never evicts: the return slot stays `None`.
        let sql = format!(
            "INSERT INTO sessions ({COLUMNS}) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15) \
             ON CONFLICT(session_id) DO UPDATE SET \
               state=excluded.state, client_ip=excluded.client_ip, client_port=excluded.client_port, \
               server_ip=excluded.server_ip, server_port=excluded.server_port, \
               started_at=excluded.started_at, last_seen=excluded.last_seen, \
               packets=excluded.packets, bytes_up=excluded.bytes_up, bytes_down=excluded.bytes_down, \
               host=excluded.host, method=excluded.method, status=excluded.status, \
               close_reason=excluded.close_reason"
        );
        let reason = row.close_reason.as_ref().map(close_reason_str);
        let _ = self.conn.execute(
            &sql,
            params![
                row.session_id as i64,
                state_str(row.state),
                row.client.ip.to_string(),
                row.client.port as i64,
                row.server.ip.to_string(),
                row.server.port as i64,
                row.started_at_micros,
                row.last_seen_micros,
                row.packets as i64,
                row.bytes_up as i64,
                row.bytes_down as i64,
                row.host,
                row.method,
                row.status.map(|s| s as i64),
                reason,
            ],
        );
        None
    }

    fn get(&self, session_id: u64) -> Option<SessionSummary> {
        let sql = format!("SELECT {COLUMNS} FROM sessions WHERE session_id = ?1");
        self.conn
            .query_row(&sql, params![session_id as i64], row_to_summary)
            .optional()
            .ok()
            .flatten()
    }

    fn remove(&mut self, session_id: u64) -> Option<SessionSummary> {
        let row = self.get(session_id)?;
        let _ = self.conn.execute(
            "DELETE FROM sessions WHERE session_id = ?1",
            params![session_id as i64],
        );
        Some(row)
    }

    fn list(&self, filter: &SessionFilter) -> SessionPage {
        let filter = filter.clone().clamped();
        let (clause, binds) = where_clause(&filter);

        let count_sql = format!("SELECT COUNT(*) FROM sessions {clause}");
        let total: i64 = self
            .conn
            .query_row(&count_sql, rusqlite::params_from_iter(binds), |r| r.get(0))
            .unwrap_or(0);

        let page_sql = format!(
            "SELECT {COLUMNS} FROM sessions {clause} ORDER BY session_id DESC LIMIT ? OFFSET ?"
        );
        let mut page_binds = where_clause(&filter).1;
        page_binds.push(rusqlite::types::Value::Integer(filter.limit as i64));
        page_binds.push(rusqlite::types::Value::Integer(filter.offset as i64));
        let sessions = self
            .conn
            .prepare(&page_sql)
            .and_then(|mut stmt| {
                stmt.query_map(rusqlite::params_from_iter(page_binds), row_to_summary)?
                    .collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap_or_default();

        SessionPage {
            sessions,
            total: total as usize,
            offset: filter.offset,
            limit: filter.limit,
        }
    }

    fn len(&self) -> usize {
        self.conn
            .query_row("SELECT COUNT(*) FROM sessions", [], |r| r.get::<_, i64>(0))
            .map(|n| n as usize)
            .unwrap_or(0)
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn capacity(&self) -> usize {
        // Durable storage is not row-bounded; retention is time-based
        // (`prune_older_than`), not capacity-based.
        usize::MAX
    }

    fn dropped(&self) -> u64 {
        // Persistence never evicts.
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flowlens_types::detail::ReplayRecord;
    use std::net::{IpAddr, Ipv4Addr};

    /// Minimal row helper (mirrors the integration-test builder).
    fn row(id: u64) -> SessionSummary {
        SessionSummary {
            session_id: id,
            state: SessionState::Closed,
            client: NetEndpoint {
                ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                port: 40_000,
            },
            server: NetEndpoint {
                ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                port: 80,
            },
            started_at_micros: id as i64 * 1_000,
            last_seen_micros: id as i64 * 1_000 + 500,
            packets: 3,
            bytes_up: 100,
            bytes_down: 200,
            host: None,
            method: None,
            status: None,
            close_reason: Some(CloseReasonDto::Fin),
        }
    }

    fn http_row(id: u64, host: &str, method: &str, status: u16) -> SessionSummary {
        let mut r = row(id);
        r.host = Some(host.into());
        r.method = Some(method.into());
        r.status = Some(status);
        r
    }

    /// Per-test database directory: unique per tag + process, wiped on
    /// entry so a crashed previous run cannot leak state into this one.
    fn temp_db(tag: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("flowlens-sqlite-unit-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join("sessions.db")
    }

    fn cleanup(path: &Path) {
        if let Some(dir) = path.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    fn detail(path: &str, timestamp_micros: i64) -> TransactionDetail {
        TransactionDetail {
            scalars: flowlens_types::events::TxScalars::default(),
            timestamp_micros,
            method: "GET".into(),
            path: path.into(),
            host: Some("example.com".into()),
            status: Some(200),
            protocol: flowlens_types::events::HttpProtocol::Http1,
            request_headers: Vec::new(),
            response_headers: Vec::new(),
            request_body: None,
            response_body: None,
            request_body_ref: None,
            response_body_ref: None,
            request_truncated: false,
            response_truncated: false,
            replay_history: Vec::new(),
            replayed_from: None,
            port: 0,
        }
    }

    #[test]
    fn list_matching_returns_all_hits_newest_first() {
        let mut store = SqliteStore::open_in_memory().expect("open");
        store.upsert(http_row(1, "api.example.com", "GET", 200));
        store.upsert(http_row(2, "cdn.example.net", "POST", 500));
        store.upsert(http_row(3, "api.example.com", "POST", 404));

        // No pagination: every match, newest first.
        let all = store.list_matching(&SessionFilter::default()).expect("all");
        let ids: Vec<u64> = all.iter().map(|s| s.session_id).collect();
        assert_eq!(ids, vec![3, 2, 1]);

        // Filters apply exactly as in `list` (case-insensitive host
        // substring + exact method), just without LIMIT/OFFSET.
        let hits = store
            .list_matching(&SessionFilter {
                host: Some("API.".into()),
                method: Some("post".into()),
                ..SessionFilter::default()
            })
            .expect("hits");
        let ids: Vec<u64> = hits.iter().map(|s| s.session_id).collect();
        assert_eq!(ids, vec![3]);

        let none = store
            .list_matching(&SessionFilter {
                host: Some("no-such-host".into()),
                ..SessionFilter::default()
            })
            .expect("empty");
        assert!(none.is_empty());
    }

    #[test]
    fn exact_status_filter_and_close_reasons_roundtrip() {
        let mut store = SqliteStore::open_in_memory().expect("open");
        let reasons = [
            CloseReasonDto::Fin,
            CloseReasonDto::Reset,
            CloseReasonDto::Timeout,
            CloseReasonDto::Evicted,
            CloseReasonDto::CaptureStopped,
        ];
        for (i, reason) in reasons.iter().enumerate() {
            let mut r = http_row(
                i as u64 + 1,
                "api.example.com",
                "GET",
                if i == 0 { 404 } else { 200 },
            );
            r.close_reason = Some(*reason);
            store.upsert(r);
        }

        // Exact status selects only its own row (the class filter is
        // covered by the integration tests).
        let page = store.list(&SessionFilter {
            status: Some(StatusFilter::Exact(404)),
            ..SessionFilter::default()
        });
        assert_eq!(page.total, 1);
        assert_eq!(page.sessions[0].session_id, 1);

        // Every close-reason spelling survives the disk round trip.
        for (i, reason) in reasons.iter().enumerate() {
            let got = store.get(i as u64 + 1).expect("row");
            assert_eq!(got.close_reason.as_ref(), Some(reason));
        }
    }

    /// Rows corrupted out-of-band (bad state, bad IPs, unknown close
    /// reason) must read back through the documented fallbacks instead of
    /// failing the whole query.
    #[test]
    fn corrupt_rows_degrade_to_documented_fallbacks() {
        let store = SqliteStore::open_in_memory().expect("open");
        store
            .conn
            .execute(
                "INSERT INTO sessions (session_id, state, client_ip, client_port, \
                 server_ip, server_port, started_at, last_seen, packets, bytes_up, \
                 bytes_down, host, method, status, close_reason) \
                 VALUES (1, 'zombie', 'not-an-ip', 443, '999.999.999.999', 80, \
                         1, 2, 1, 1, 1, NULL, NULL, NULL, 'mystery')",
                [],
            )
            .expect("raw insert");

        let got = store.get(1).expect("row");
        assert_eq!(got.state, SessionState::Open, "unknown state reads as open");
        assert_eq!(
            got.client.ip,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            "unparseable client ip falls back to 0.0.0.0"
        );
        assert_eq!(
            got.server.ip,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            "unparseable server ip falls back to 0.0.0.0"
        );
        assert_eq!(got.close_reason, None, "unknown close reason reads as none");

        // The bulk loader maps the same row the same way.
        let latest = store.load_latest(10).expect("load_latest");
        assert_eq!(latest.len(), 1);
        assert_eq!(latest[0].state, SessionState::Open);
    }

    /// A transaction row whose JSON went bad on disk surfaces as a typed
    /// error, not a panic or a silently skipped row.
    #[test]
    fn corrupt_transaction_detail_is_a_json_error() {
        let store = SqliteStore::open_in_memory().expect("open");
        store
            .conn
            .execute(
                "INSERT INTO transactions (session_id, seq, detail) \
                 VALUES (7, 0, '{not json')",
                [],
            )
            .expect("raw insert");

        let err = store
            .load_transactions(7)
            .expect_err("bad json is an error");
        assert!(matches!(err, StoreError::Json(_)), "got {err:?}");
        let err = store
            .load_transactions_seq(7)
            .expect_err("bad json is an error");
        assert!(matches!(err, StoreError::Json(_)), "got {err:?}");
    }

    #[test]
    fn append_replay_updates_only_the_matching_transaction() {
        let store = SqliteStore::open_in_memory().expect("open");
        store
            .insert_transaction(7, 0, &detail("/first", 1_000))
            .expect("insert0");
        store
            .insert_transaction(7, 1, &detail("/second", 2_000))
            .expect("insert1");

        let record = ReplayRecord {
            timestamp_micros: 9_000,
            status: Some(200),
            duration_micros: Some(42),
            error: None,
        };

        // Unknown session and unknown timestamp are documented no-ops.
        store
            .append_replay(42, 1_000, &record)
            .expect("unknown session is a no-op");
        store
            .append_replay(7, 9_999, &record)
            .expect("unknown timestamp is a no-op");
        assert!(store
            .load_transactions(7)
            .expect("load")
            .iter()
            .all(|tx| tx.replay_history.is_empty()));

        // The matching transaction keeps its storage seq and gains the
        // record; the sibling is untouched.
        store.append_replay(7, 2_000, &record).expect("append");
        let loaded = store.load_transactions_seq(7).expect("load seq");
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].0, 0);
        assert!(loaded[0].1.replay_history.is_empty());
        assert_eq!(loaded[1].0, 1);
        assert_eq!(loaded[1].1.replay_history, vec![record]);
    }

    /// A path that terminates in a root has no parent: the directory
    /// creation prologue is skipped and SQLite itself rejects the path.
    #[test]
    fn open_without_a_parent_directory_skips_dir_creation() {
        let err = SqliteStore::open(Path::new("/")).expect_err("root is not a database");
        assert!(
            matches!(err, StoreError::Sqlite(_)),
            "expected Sqlite, got {err:?}"
        );
    }

    /// `open` must surface unusable paths as typed errors: a parent path
    /// that is not a directory (io), a database path that is a directory
    /// (sqlite), and a file that is not a database at all (schema time).
    #[test]
    fn open_reports_unusable_paths() {
        let base = temp_db("open-err").parent().unwrap().to_path_buf();
        std::fs::create_dir_all(&base).expect("temp base");

        // (a) parent is a regular file: create_dir_all fails.
        let blocker = base.join("blocker");
        std::fs::write(&blocker, b"i am a file, not a directory").expect("write");
        let err = SqliteStore::open(&blocker.join("sessions.db")).expect_err("must fail");
        assert!(matches!(err, StoreError::Io(_)), "expected Io, got {err:?}");

        // (b) the database path itself is a directory: SQLite cannot open it.
        let dir_db = base.join("dirdb");
        std::fs::create_dir_all(&dir_db).expect("mkdir");
        let err = SqliteStore::open(&dir_db).expect_err("must fail");
        assert!(
            matches!(err, StoreError::Sqlite(_)),
            "expected Sqlite, got {err:?}"
        );

        // (c) a file that is not a database fails while running the schema.
        let garbage = base.join("garbage.db");
        std::fs::write(&garbage, b"this is definitely not a database").expect("write");
        let err = SqliteStore::open(&garbage).expect_err("must fail");
        assert!(
            matches!(err, StoreError::Sqlite(_)),
            "expected Sqlite, got {err:?}"
        );

        cleanup(&garbage);
    }
}

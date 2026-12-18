//! Contract tests for [`RingStore`]: capacity boundaries, ring wraparound
//! (FIFO eviction across repeated capacity cycles), and filter/pagination
//! combinations matching the `list_sessions` RPC.

use std::net::{IpAddr, Ipv4Addr};

use flowlens_store::{
    default_capacity, RingStore, SessionStore, DEFAULT_CAPACITY_32, DEFAULT_CAPACITY_64,
};
use flowlens_types::events::{
    NetEndpoint, SessionFilter, SessionPage, SessionState, SessionSummary, StatusFilter,
    DEFAULT_SESSION_PAGE, MAX_SESSION_PAGE,
};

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
        packets: 1,
        bytes_up: 10,
        bytes_down: 20,
        host: None,
        method: None,
        status: None,
        close_reason: None,
    }
}

fn http(mut s: SessionSummary, host: &str, method: &str, status: u16) -> SessionSummary {
    s.host = Some(host.to_string());
    s.method = Some(method.to_string());
    s.status = Some(status);
    s
}

fn ids(page: &SessionPage) -> Vec<u64> {
    page.sessions.iter().map(|s| s.session_id).collect()
}

// ===================== Boundaries =====================

#[test]
fn zero_capacity_is_raised_to_one() {
    let mut s = RingStore::new(0);
    assert_eq!(
        s.capacity(),
        1,
        "capacity 0 must not make the store write-only"
    );
    assert!(s.upsert(row(1)).is_none());
    assert_eq!(s.len(), 1);
    let evicted = s.upsert(row(2));
    assert_eq!(evicted.map(|e| e.session_id), Some(1));
    assert_eq!(s.dropped(), 1);
    assert_eq!(s.len(), 1);
    assert_eq!(s.get(2).map(|r| r.session_id), Some(2));
}

#[test]
fn replacement_updates_in_place_without_evicting() {
    let mut s = RingStore::new(2);
    assert!(s.upsert(row(1)).is_none());
    assert!(s.upsert(row(2)).is_none());

    let mut updated = row(1);
    updated.packets = 99;
    assert!(s.upsert(updated).is_none(), "replace must not evict");
    assert_eq!(s.len(), 2);
    assert_eq!(s.dropped(), 0);
    assert_eq!(s.get(1).unwrap().packets, 99);
    // Replacement keeps the row where it was: newest-first is still 2, 1.
    assert_eq!(ids(&s.list(&SessionFilter::default())), vec![2, 1]);
}

#[test]
fn capacity_is_a_hard_bound() {
    const CAP: usize = 8;
    let mut s = RingStore::new(CAP);
    for id in 1..=20 {
        s.upsert(row(id));
    }
    assert_eq!(s.len(), CAP, "never exceeds capacity");
    assert_eq!(s.capacity(), CAP);
    assert_eq!(s.dropped(), (20 - CAP) as u64);

    // Only the newest CAP ids survive, newest first.
    let expect: Vec<u64> = (13..=20).rev().collect();
    assert_eq!(ids(&s.list(&SessionFilter::default())), expect);
    assert!(s.get(1).is_none());
    assert!(s.get(12).is_none());
    assert!(s.get(13).is_some());
    assert!(s.get(20).is_some());
}

#[test]
fn eviction_returns_rows_in_fifo_order() {
    let mut s = RingStore::new(3);
    assert!(s.upsert(row(1)).is_none());
    assert!(s.upsert(row(2)).is_none());
    assert!(s.upsert(row(3)).is_none());

    let mut evicted = Vec::new();
    for id in 4..=6 {
        evicted.push(s.upsert(row(id)).expect("ring is full").session_id);
    }
    assert_eq!(evicted, vec![1, 2, 3], "oldest inserted leaves first");
    assert_eq!(s.dropped(), 3);
}

#[test]
fn remove_shrinks_len_and_frees_a_slot() {
    let mut s = RingStore::new(2);
    s.upsert(row(1));
    s.upsert(row(2));

    assert_eq!(s.remove(1).map(|r| r.session_id), Some(1));
    assert!(s.remove(1).is_none(), "second remove finds nothing");
    assert!(s.get(1).is_none());
    assert_eq!(s.len(), 1);

    // The freed slot means the next insert must not evict anything.
    assert!(s.upsert(row(3)).is_none());
    assert_eq!(s.dropped(), 0);
    assert_eq!(s.len(), 2);

    // Order stayed exact after the middle removal: 2 is now the oldest.
    assert_eq!(
        s.upsert(row(4)).map(|e| e.session_id),
        Some(2),
        "eviction order survives a hole in the middle"
    );
    assert_eq!(ids(&s.list(&SessionFilter::default())), vec![4, 3]);
}

#[test]
fn empty_store_contract() {
    let mut s = RingStore::new(4);
    assert_eq!(s.len(), 0);
    assert!(s.is_empty());
    assert_eq!(s.capacity(), 4);
    assert_eq!(s.dropped(), 0);
    assert!(s.get(1).is_none());
    assert!(s.remove(1).is_none());

    let page = s.list(&SessionFilter::default());
    assert_eq!(page.total, 0);
    assert!(page.sessions.is_empty());
    assert_eq!(page.offset, 0);
    assert_eq!(page.limit, DEFAULT_SESSION_PAGE);
}

#[test]
fn default_capacity_follows_target_width() {
    assert_eq!(
        default_capacity(),
        if cfg!(target_pointer_width = "32") {
            DEFAULT_CAPACITY_32
        } else {
            DEFAULT_CAPACITY_64
        }
    );
    assert_eq!(RingStore::default().capacity(), default_capacity());
    assert_eq!(DEFAULT_CAPACITY_64, 10_000, "plan default");
    assert_eq!(DEFAULT_CAPACITY_32, 5_000, "R5 x86 budget");
}

// ===================== Wraparound =====================

#[test]
fn ring_wraps_repeatedly_and_keeps_only_the_newest() {
    // 100 full capacity cycles: eviction must stay FIFO across every wrap
    // and never leak ids from a previous cycle.
    let mut s = RingStore::new(4);
    for cycle in 0..100u64 {
        for i in 0..4 {
            s.upsert(row(cycle * 4 + i + 1));
        }
        assert_eq!(s.len(), 4, "cycle {cycle} stays at capacity");
    }
    assert_eq!(s.dropped(), 100 * 4 - 4);
    assert_eq!(
        ids(&s.list(&SessionFilter::default())),
        vec![400, 399, 398, 397]
    );
    assert!(s.get(396).is_none());
    assert!(s.get(397).is_some());
}

#[test]
fn wraparound_with_interleaved_removals_keeps_order_exact() {
    let mut s = RingStore::new(4);
    for id in 1..=4 {
        s.upsert(row(id));
    }
    // Punch holes, then wrap past capacity again.
    assert!(s.remove(2).is_some());
    assert!(s.remove(4).is_some());
    assert_eq!(s.len(), 2);
    let mut evicted = Vec::new();
    for id in 5..=8 {
        evicted.push(s.upsert(row(id)).map(|e| e.session_id));
    }
    // Remaining pre-wrap rows are 1 then 3 (insertion order), so they are
    // evicted in that order — but only after the two freed slots are used.
    assert_eq!(evicted, vec![None, None, Some(1), Some(3)]);
    assert_eq!(s.dropped(), 2);
    assert_eq!(ids(&s.list(&SessionFilter::default())), vec![8, 7, 6, 5]);
}

// ===================== Filters & pagination =====================

fn seeded_store() -> RingStore {
    let mut s = RingStore::new(10);
    s.upsert(http(row(1), "api.example.com", "GET", 200));
    s.upsert(http(row(2), "api.example.com", "POST", 404));
    s.upsert(http(row(3), "cdn.example.com", "GET", 200));
    s.upsert(http(row(4), "api.example.com", "GET", 500));
    s.upsert(http(row(5), "other.test", "GET", 204));
    s
}

fn filter(f: impl FnOnce(SessionFilter) -> SessionFilter) -> SessionFilter {
    f(SessionFilter::default())
}

#[test]
fn filters_return_exact_sets_newest_first() {
    let s = seeded_store();

    let page = s.list(&filter(|mut f| {
        f.host = Some("api.example.com".into());
        f
    }));
    assert_eq!(ids(&page), vec![4, 2, 1]);

    let page = s.list(&filter(|mut f| {
        f.host = Some("example".into());
        f
    }));
    assert_eq!(ids(&page), vec![4, 3, 2, 1], "substring, newest first");

    let page = s.list(&filter(|mut f| {
        f.method = Some("GET".into());
        f
    }));
    assert_eq!(ids(&page), vec![5, 4, 3, 1]);

    let page = s.list(&filter(|mut f| {
        f.status = Some(StatusFilter::Exact(404));
        f
    }));
    assert_eq!(ids(&page), vec![2]);

    let page = s.list(&filter(|mut f| {
        f.status = Some(StatusFilter::Class(2));
        f
    }));
    assert_eq!(ids(&page), vec![5, 3, 1], "2xx class matches 200/204");
}

#[test]
fn filters_combine_and_ignore_case() {
    let s = seeded_store();

    // host + method
    let page = s.list(&filter(|mut f| {
        f.host = Some("api.example.com".into());
        f.method = Some("GET".into());
        f
    }));
    assert_eq!(ids(&page), vec![4, 1]);

    // host + method, both differently cased
    let page = s.list(&filter(|mut f| {
        f.host = Some("API.EXAMPLE.COM".into());
        f.method = Some("get".into());
        f
    }));
    assert_eq!(
        ids(&page),
        vec![4, 1],
        "host and method match case-insensitively"
    );

    // all three combined -> exactly one row
    let page = s.list(&filter(|mut f| {
        f.host = Some("api.example.com".into());
        f.method = Some("GET".into());
        f.status = Some(StatusFilter::Class(5));
        f
    }));
    assert_eq!(ids(&page), vec![4]);
    assert_eq!(page.total, 1);

    // contradiction -> empty, but total reports 0
    let page = s.list(&filter(|mut f| {
        f.host = Some("cdn.example.com".into());
        f.method = Some("POST".into());
        f
    }));
    assert_eq!(page.total, 0);
    assert!(page.sessions.is_empty());
}

#[test]
fn pagination_partitions_all_matches_without_gaps_or_dupes() {
    let mut s = RingStore::new(30);
    for id in 1..=25 {
        s.upsert(http(row(id), "h.test", "GET", 200));
    }
    let page_of = |offset: usize| {
        s.list(&SessionFilter {
            offset,
            limit: 10,
            host: Some("h.test".into()),
            ..SessionFilter::default()
        })
    };

    let p0 = page_of(0);
    assert_eq!(p0.total, 25, "total ignores pagination");
    assert_eq!(ids(&p0), (16..=25).rev().collect::<Vec<_>>());

    let p1 = page_of(10);
    assert_eq!(p1.total, 25);
    assert_eq!(ids(&p1), (6..=15).rev().collect::<Vec<_>>());

    let p2 = page_of(20);
    assert_eq!(p2.total, 25);
    assert_eq!(ids(&p2), (1..=5).rev().collect::<Vec<_>>());

    let mut all = ids(&p0);
    all.extend(ids(&p1));
    all.extend(ids(&p2));
    assert_eq!(all.len(), 25, "pages neither overlap nor drop rows");
    let mut sorted = all.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted, (1..=25).collect::<Vec<_>>());
}

#[test]
fn offset_beyond_matches_keeps_total_but_returns_no_rows() {
    let s = seeded_store();
    let page = s.list(&SessionFilter {
        offset: 99,
        ..SessionFilter::default()
    });
    assert_eq!(page.total, 5);
    assert!(page.sessions.is_empty());
    assert_eq!(page.offset, 99);
}

#[test]
fn limit_is_clamped_to_the_page_bounds() {
    let s = seeded_store();

    let page = s.list(&SessionFilter {
        limit: 0,
        ..SessionFilter::default()
    });
    assert_eq!(page.limit, 1, "limit 0 clamps up to 1");

    let page = s.list(&SessionFilter {
        limit: usize::MAX,
        ..SessionFilter::default()
    });
    assert_eq!(page.limit, MAX_SESSION_PAGE, "limit clamps down to the max");
    assert_eq!(page.sessions.len(), 5, "all rows still fit in one page");
}

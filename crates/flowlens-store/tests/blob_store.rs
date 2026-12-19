//! BlobStore contract: daily append log, paged reads, torn-ref detection
//! and day-based retention (plan §9.2/§10).

use flowlens_store::BlobStore;
use flowlens_types::events::BlobRef;

#[test]
fn write_read_roundtrip_and_paging() {
    let root = std::env::temp_dir().join(format!("flowlens-blob-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let store = BlobStore::new(&root).expect("open");

    let payload: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
    let blob = store.write(&payload).expect("write");
    assert_eq!(blob.len, payload.len() as u64);
    assert_eq!(blob.offset, 0, "first record starts at the file head");

    // Whole payload.
    assert_eq!(store.read_all(&blob).expect("read_all"), payload);

    // Paged reads (the control-plane contract): arbitrary windows.
    let page = store.read(&blob, 4_096, 1_024).expect("page");
    assert_eq!(page, payload[4_096..5_120]);
    let tail = store.read(&blob, 9_990, 1_000).expect("clamped tail");
    assert_eq!(tail, payload[9_990..], "reads clamp at the payload end");
    assert!(store
        .read(&blob, payload.len() as u64, 10)
        .expect("past end")
        .is_empty());

    // Second write appends; both refs address their own records.
    let second = store.write(b"second").expect("write2");
    assert!(second.offset > blob.offset, "records append");
    assert_eq!(store.read_all(&blob).expect("first still intact"), payload);
    assert_eq!(store.read_all(&second).expect("second"), b"second");

    // A forged ref (length mismatch) fails loudly instead of lying.
    let forged = BlobRef {
        store_id: blob.store_id,
        offset: blob.offset,
        len: blob.len + 1,
    };
    assert!(store.read_all(&forged).is_err(), "tampered ref rejected");

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn daily_layout_and_retention() {
    let root = std::env::temp_dir().join(format!("flowlens-blob-days-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let store = BlobStore::new(&root).expect("open");

    store.write(b"today").expect("write");

    // Exactly one yyyy-mm-dd directory with the append log inside.
    let dirs: Vec<_> = std::fs::read_dir(&root)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(dirs.len(), 1);
    assert_eq!(dirs[0].len(), 10, "day directory is yyyy-mm-dd");
    assert!(root.join(&dirs[0]).join("bodies.bin").is_file());

    // Retention removes only directories older than the cutoff; today's
    // directory always survives a positive keep window.
    let removed = store.prune_older_than(30).expect("prune");
    assert_eq!(removed, 0, "fresh data is never pruned");
    assert!(
        store.prune_older_than(0).is_ok(),
        "zero-day window still runs"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn missing_files_are_clean_errors() {
    let root = std::env::temp_dir().join(format!("flowlens-blob-missing-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let store = BlobStore::new(&root).expect("open");

    let ghost = BlobRef {
        store_id: 42_000,
        offset: 0,
        len: 10,
    };
    assert!(
        store.read_all(&ghost).is_err(),
        "absent day file fails cleanly"
    );

    let _ = std::fs::remove_dir_all(&root);
}

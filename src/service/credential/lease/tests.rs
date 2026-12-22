use {
    super::{ApprovalLeaseTable, LEASE_TABLE_MAX_ENTRIES, LeaseKey},
    std::{
        panic::{AssertUnwindSafe, catch_unwind},
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    },
};

fn mk_key(path: &str, hash: &str, entry: &str, field: Option<&str>, token: bool) -> LeaseKey {
    LeaseKey {
        caller_path: path.to_string(),
        caller_hash: hash.to_string(),
        entry: entry.to_string(),
        field: field.map(str::to_string),
        use_token: token,
    }
}

fn base_key() -> LeaseKey { mk_key("/bin/a", "hash-a", "条目A", Some("字段B"), true) }

#[test]
fn default_capacity_and_debug_redaction() {
    let mut table = ApprovalLeaseTable::default();
    assert_eq!(table.granted_total(), 0);
    assert_eq!(table.hit_total(), 0);
    assert_eq!(LEASE_TABLE_MAX_ENTRIES, 4096);
    let now = Instant::now();
    assert!(table.issue(base_key(), now, 120, 8));
    assert!(table.issue(mk_key("/bin/b", "hash-b", "条目A", None, true), now, 120, 8));
    assert_eq!(table.len_active(now), 2, "Default 容量须为固定上限而非 0");

    let key = base_key();
    let debug = format!("{key:?}");
    for raw in ["/bin/a", "hash-a", "条目A", "字段B"] {
        assert!(
            !debug.contains(raw),
            "LeaseKey Debug 泄漏原值 {raw}: {debug}"
        );
    }
    assert!(debug.contains("redacted"));

    let table_debug = format!("{table:?}");
    assert!(!table_debug.contains("LeaseKey"));
    assert!(table_debug.contains("ApprovalLeaseTable"));
}

#[test]
#[should_panic(expected = "max_entries must be > 0")]
fn with_max_entries_rejects_zero() { let _ = ApprovalLeaseTable::with_max_entries(0); }

#[test]
fn scope_isolation_covers_every_tuple_dimension() {
    let now = Instant::now();
    let mut table = ApprovalLeaseTable::with_max_entries(8);
    let key = base_key();
    assert!(table.issue(key.clone(), now, 60, 3));

    let variants = [
        mk_key("/bin/b", "hash-a", "条目A", Some("字段B"), true),
        mk_key("/bin/a", "hash-b", "条目A", Some("字段B"), true),
        mk_key("/bin/a", "hash-a", "条目B", Some("字段B"), true),
        mk_key("/bin/a", "hash-a", "条目A", Some("字段C"), true),
        mk_key("/bin/a", "hash-a", "条目A", None, true),
        mk_key("/bin/a", "hash-a", "条目A", Some("字段B"), false),
    ];
    for variant in variants {
        assert!(!table.has_active(&variant, now), "不应命中 {variant:?}");
        assert!(!table.try_consume(&variant, now), "不应消费 {variant:?}");
    }
    assert_eq!(table.remaining_uses(&key), Some(3));
    assert_eq!(table.hit_total(), 0);
}

#[test]
fn ttl_boundary_and_lazy_sweep() {
    let now = Instant::now();
    let mut table = ApprovalLeaseTable::with_max_entries(8);
    let key = base_key();
    assert!(table.issue(key.clone(), now, 10, 2));

    let expires_at = now + Duration::from_secs(10);
    assert!(table.has_active(&key, expires_at - Duration::from_nanos(1)));
    assert!(!table.has_active(&key, expires_at));
    assert_eq!(table.len_active(expires_at), 0);
    assert_eq!(table.entry_snapshot(&key), None);
}

#[test]
fn consume_decrements_and_removes_at_zero() {
    let now = Instant::now();
    let mut table = ApprovalLeaseTable::with_max_entries(8);
    let key = base_key();
    assert!(table.issue(key.clone(), now, 60, 2));

    assert!(table.try_consume(&key, now));
    assert_eq!(table.remaining_uses(&key), Some(1));
    assert_eq!(table.hit_total(), 1);

    assert!(table.try_consume(&key, now));
    assert_eq!(table.remaining_uses(&key), None);
    assert_eq!(table.len_active(now), 0);
    assert_eq!(table.hit_total(), 2);

    assert!(!table.try_consume(&key, now));
    assert_eq!(table.hit_total(), 2);
}

#[test]
fn issue_with_overflow_does_not_panic_or_insert() {
    let now = Instant::now();
    let mut table = ApprovalLeaseTable::with_max_entries(8);
    let key = base_key();
    assert!(!table.issue(key.clone(), now, u64::MAX, 8));
    assert_eq!(table.len_active(now), 0);
    assert_eq!(table.granted_total(), 0);
    assert!(!table.has_active(&key, now));

    assert!(!table.issue(key.clone(), now, 0, 8));
    assert!(!table.issue(key, now, 60, 0));
    assert_eq!(table.len_active(now), 0);
}

#[test]
fn full_table_evicts_earliest_expiry_with_deterministic_tie_break() {
    let now = Instant::now();
    let mut table = ApprovalLeaseTable::with_max_entries(2);
    let k1 = mk_key("/bin/a", "h", "e1", None, true);
    let k2 = mk_key("/bin/b", "h", "e2", None, true);
    let k3 = mk_key("/bin/c", "h", "e3", None, true);

    assert!(table.issue(k1.clone(), now, 30, 1));
    assert!(table.issue(k2.clone(), now, 10, 1));
    assert!(table.issue(k3.clone(), now, 20, 1));

    assert!(!table.has_active(&k2, now), "最早过期项应被驱逐");
    assert!(table.has_active(&k1, now));
    assert!(table.has_active(&k3, now));
    assert_eq!(table.len_active(now), 2);

    // 同 expires_at 时按 key Ord 顺序驱逐较小者。
    let tie_a = mk_key("/bin/a", "h", "tie", None, true);
    let tie_b = mk_key("/bin/b", "h", "tie", None, true);
    let tie_c = mk_key("/bin/c", "h", "tie", None, true);
    let mut tied = ApprovalLeaseTable::with_max_entries(2);
    assert!(tied.issue(tie_b.clone(), now, 5, 1));
    assert!(tied.issue(tie_a.clone(), now, 5, 1));
    assert!(tied.issue(tie_c.clone(), now, 5, 1));
    assert!(!tied.has_active(&tie_a, now));
    assert!(tied.has_active(&tie_b, now));
    assert!(tied.has_active(&tie_c, now));
}

#[test]
fn reissue_same_key_on_full_table_overwrites_without_eviction() {
    let now = Instant::now();
    let mut table = ApprovalLeaseTable::with_max_entries(3);
    let k1 = mk_key("/bin/a", "h", "e1", None, true);
    let k2 = mk_key("/bin/b", "h", "e2", None, true);
    let k3 = mk_key("/bin/c", "h", "e3", None, true);
    for k in [&k1, &k2, &k3] {
        assert!(table.issue(k.clone(), now, 10, 1));
    }
    let refreshed_expiry = now + Duration::from_secs(60);
    assert!(table.issue(k2.clone(), now, 60, 5));
    assert_eq!(table.len_active(now), 3);
    assert_eq!(table.remaining_uses(&k1), Some(1));
    assert_eq!(table.remaining_uses(&k3), Some(1));
    assert_eq!(table.entry_snapshot(&k2), Some((refreshed_expiry, 5)));
    assert_eq!(table.granted_total(), 4);

    // 满表新增不同键才触发驱逐（k1 最早过期）。
    let k4 = mk_key("/bin/d", "h", "e4", None, true);
    assert!(table.issue(k4.clone(), now, 10, 1));
    assert_eq!(table.len_active(now), 3);
    assert_eq!(table.remaining_uses(&k1), None);
    assert_eq!(table.remaining_uses(&k2), Some(5));
    assert_eq!(table.remaining_uses(&k4), Some(1));
}

#[test]
fn clear_with_now_counts_only_active_and_remove_caller_isolates() {
    let now = Instant::now();
    let mut table = ApprovalLeaseTable::with_max_entries(8);
    let k1 = mk_key("/bin/a", "h1", "e1", None, true);
    let k2 = mk_key("/bin/a", "h2", "e2", None, true);
    let k3 = mk_key("/bin/b", "h3", "e3", None, true);
    assert!(table.issue(k1.clone(), now, 60, 1));
    assert!(table.issue(k2.clone(), now, 60, 1));
    assert!(table.issue(k3.clone(), now, 60, 1));

    assert!(table.set_expires_at(&k1, now));
    assert_eq!(table.clear_with_now(now), 2);
    assert_eq!(table.len_active(now), 0);
    assert_eq!(table.granted_total(), 3);

    let mut table = ApprovalLeaseTable::with_max_entries(8);
    assert!(table.issue(k1.clone(), now, 60, 1));
    assert!(table.issue(k2.clone(), now, 60, 1));
    assert!(table.issue(k3.clone(), now, 60, 1));
    assert_eq!(table.remove_caller("/bin/a"), 2);
    assert_eq!(table.len_active(now), 1);
    assert!(table.has_active(&k3, now));
    assert_eq!(table.remove_caller("/bin/none"), 0);
    assert_eq!(table.granted_total(), 3);
}

#[test]
fn has_active_is_side_effect_free() {
    let now = Instant::now();
    let mut table = ApprovalLeaseTable::with_max_entries(8);
    let key = base_key();
    assert!(table.issue(key.clone(), now, 60, 1));
    assert!(table.has_active(&key, now));
    assert!(table.has_active(&key, now));
    assert_eq!(table.remaining_uses(&key), Some(1));
    assert_eq!(table.hit_total(), 0);
}

#[test]
fn concurrent_consume_never_exceeds_max_uses() {
    let now = Instant::now();
    let table = Arc::new(Mutex::new(ApprovalLeaseTable::with_max_entries(8)));
    let key = base_key();
    assert!(table.lock().unwrap().issue(key.clone(), now, 60, 4));

    let mut handles = Vec::new();
    for _ in 0..16 {
        let table = Arc::clone(&table);
        let key = key.clone();
        handles.push(std::thread::spawn(move || {
            table.lock().unwrap().try_consume(&key, now)
        }));
    }
    let consumed = handles
        .into_iter()
        .filter_map(|h| h.join().unwrap().then_some(()))
        .count();
    assert_eq!(consumed, 4);
    let guard = table.lock().unwrap();
    assert_eq!(guard.hit_total(), 4);
    assert_eq!(guard.remaining_uses(&key), None);
}

#[test]
fn poisoned_table_lock_fails_closed() {
    let mutex = Mutex::new(ApprovalLeaseTable::new());
    let key = base_key();
    let now = Instant::now();
    mutex.lock().unwrap().issue(key.clone(), now, 60, 1);

    let poisoned = catch_unwind(AssertUnwindSafe(|| {
        let _guard = mutex.lock().unwrap();
        panic!("poison lease table lock");
    }));
    assert!(poisoned.is_err());
    assert!(mutex.lock().is_err());
    // 中毒时调用方走 `.lock().ok()` fail-safe：不命中、不消费。
    assert!(
        !mutex
            .lock()
            .ok()
            .is_some_and(|mut t| t.try_consume(&key, now))
    );
}

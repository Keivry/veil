use {
    super::*,
    std::{
        net::{IpAddr, Ipv4Addr},
        sync::atomic::{AtomicU64, Ordering},
    },
};

fn key(port: u16, ingress: Option<u16>) -> ConversationAutoKey {
    ConversationAutoKey {
        peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)), port),
        ingress_port: ingress,
    }
}

fn hooks(fail: Arc<AtomicBool>) -> (EntropyFn, Arc<AtomicU64>) {
    let next = Arc::new(AtomicU64::new(1));
    let seq = Arc::clone(&next);
    let entropy: EntropyFn = Arc::new(move |buf: &mut [u8]| {
        if fail.load(Ordering::SeqCst) {
            return Err("injected failure");
        }
        let value = seq.fetch_add(1, Ordering::SeqCst);
        buf.fill(0);
        buf[..8].copy_from_slice(&value.to_be_bytes());
        Ok(())
    });
    (entropy, next)
}

fn registry(
    idle_secs: u64,
    max_entries: usize,
    fail: Arc<AtomicBool>,
) -> (ConversationAutoRegistry, Arc<GatewayMetrics>) {
    let metrics = Arc::new(GatewayMetrics::default());
    let (entropy, _) = hooks(fail);
    let reg = ConversationAutoRegistry::with_hooks(
        idle_secs,
        max_entries,
        Arc::clone(&metrics),
        entropy,
        Arc::new(Instant::now),
    );
    (reg, metrics)
}

fn in_flight(reg: &ConversationAutoRegistry, k: ConversationAutoKey) -> u32 {
    lock_or_recover(reg.inner.entries.lock())
        .get(&k)
        .map_or(0, |entry| entry.in_flight)
}

fn current_id(reg: &ConversationAutoRegistry, k: ConversationAutoKey) -> Option<String> {
    lock_or_recover(reg.inner.entries.lock())
        .get(&k)
        .map(|entry| entry.current_id.clone())
}

#[test]
fn first_request_generates_opaque_id_and_reuses_in_idle_window() {
    let base = Instant::now();
    let (reg, metrics) = registry(30, 8, Arc::new(AtomicBool::new(false)));
    let k = key(50001, Some(8877));
    let lease = reg.acquire_at(k, base).expect("首请求须生成 id");
    let id = lease.id().to_string();
    assert_eq!(id.len(), 32);
    assert!(id.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_eq!(metrics.conversation_auto_generated_count(), 1);
    assert_eq!(metrics.conversation_auto_reused_count(), 0);
    assert_eq!(in_flight(&reg, k), 1);
    assert_eq!(current_id(&reg, k).as_deref(), Some(id.as_str()));

    lease.complete_at(base + Duration::from_secs(5));
    assert_eq!(in_flight(&reg, k), 0);
    assert_eq!(
        lock_or_recover(reg.inner.entries.lock())
            .get(&k)
            .and_then(|entry| entry.last_completed_at),
        Some(base + Duration::from_secs(5))
    );

    let reused = reg
        .acquire_at(k, base + Duration::from_secs(35))
        .expect("空闲窗口边界须复用");
    assert_eq!(reused.id(), id);
    assert_eq!(metrics.conversation_auto_reused_count(), 1);
    assert_eq!(metrics.conversation_auto_generated_count(), 1);
    reused.complete_at(base + Duration::from_secs(36));

    let rotated = reg
        .acquire_at(k, base + Duration::from_secs(67))
        .expect("超过窗口须轮换");
    assert_ne!(rotated.id(), id);
    assert_eq!(metrics.conversation_auto_generated_count(), 2);
    rotated.complete_at(base + Duration::from_secs(68));
}

#[test]
fn concurrent_in_flight_reuses_without_rotation_and_completion_is_idempotent() {
    let base = Instant::now();
    let (reg, metrics) = registry(30, 8, Arc::new(AtomicBool::new(false)));
    let k = key(50001, Some(8877));
    let first = reg.acquire_at(k, base).expect("首请求");
    let second = reg
        .acquire_at(k, base + Duration::from_secs(1))
        .expect("在途请求");
    assert_eq!(first.id(), second.id());
    assert_eq!(in_flight(&reg, k), 2);
    assert_eq!(metrics.conversation_auto_reused_count(), 1);
    assert_eq!(
        lock_or_recover(reg.inner.entries.lock())
            .get(&k)
            .and_then(|entry| entry.last_completed_at),
        None
    );

    let clone = first.clone();
    drop(clone);
    assert_eq!(in_flight(&reg, k), 2);

    first.complete_at(base + Duration::from_secs(2));
    first.complete_at(base + Duration::from_secs(2));
    assert_eq!(in_flight(&reg, k), 1);
    assert_eq!(
        lock_or_recover(reg.inner.entries.lock())
            .get(&k)
            .and_then(|entry| entry.last_completed_at),
        Some(base + Duration::from_secs(2))
    );

    second.complete_at(base + Duration::from_secs(3));
    second.complete_at(base + Duration::from_secs(3));
    assert_eq!(in_flight(&reg, k), 0);
    assert_eq!(
        lock_or_recover(reg.inner.entries.lock())
            .get(&k)
            .and_then(|entry| entry.last_completed_at),
        Some(base + Duration::from_secs(3))
    );
}

#[test]
fn stale_id_completion_does_not_update_last_completed_at() {
    let base = Instant::now();
    let (reg, _) = registry(30, 8, Arc::new(AtomicBool::new(false)));
    let k = key(50001, Some(8877));
    let old = reg.acquire_at(k, base).expect("首请求");
    let old_id = old.id().to_string();
    old.complete_at(base + Duration::from_secs(1));
    let new = reg
        .acquire_at(k, base + Duration::from_secs(32))
        .expect("轮换");
    assert_ne!(new.id(), old_id);
    new.complete_at(base + Duration::from_secs(33));

    let stale = reg.lease(k, old_id, true);
    stale.complete_at(base + Duration::from_secs(40));
    assert_eq!(
        lock_or_recover(reg.inner.entries.lock())
            .get(&k)
            .and_then(|entry| entry.last_completed_at),
        Some(base + Duration::from_secs(33))
    );
}

#[test]
fn slot_memoizes_id_and_guard_is_only_completion_owner() {
    let (reg, metrics) = registry(30, 8, Arc::new(AtomicBool::new(false)));
    let k = key(50001, Some(8877));
    let reg = Arc::new(reg);
    let slot = Arc::new(AutoRequestSlot::new(Arc::clone(&reg), k));
    let guard = AutoCompletionGuard::new(Arc::clone(&slot));

    let first = slot.resolve().expect("槽须解析");
    let second = slot.resolve().expect("二次展开须复用");
    assert_eq!(first, second);
    assert_eq!(metrics.conversation_auto_generated_count(), 1);
    assert_eq!(in_flight(&reg, k), 1);

    slot.complete();
    assert_eq!(in_flight(&reg, k), 0);
    guard.complete();
    assert_eq!(in_flight(&reg, k), 0);
    drop(guard);
    assert_eq!(in_flight(&reg, k), 0);
}

#[test]
fn eviction_skips_in_flight_and_evicts_oldest_idle() {
    let base = Instant::now();
    let (reg, metrics) = registry(30, 3, Arc::new(AtomicBool::new(false)));
    let in_flight_key = key(50001, Some(8877));
    let oldest_idle = key(50002, Some(8877));
    let newer_idle = key(50003, Some(8877));
    let new_key = key(50004, Some(8877));

    let active = reg.acquire_at(in_flight_key, base).expect("在途");
    let oldest = reg.acquire_at(oldest_idle, base).expect("空闲一");
    oldest.complete_at(base + Duration::from_secs(1));
    let newer = reg.acquire_at(newer_idle, base).expect("空闲二");
    newer.complete_at(base + Duration::from_secs(2));

    let evicted_id = current_id(&reg, oldest_idle).expect("淘汰前有值");
    let created = reg
        .acquire_at(new_key, base + Duration::from_secs(3))
        .expect("新 key");
    assert!(
        current_id(&reg, oldest_idle).is_none(),
        "最旧空闲条目须被淘汰"
    );
    assert!(current_id(&reg, newer_idle).is_some(), "较新空闲条目须保留");
    assert_eq!(
        current_id(&reg, in_flight_key).as_deref(),
        Some(active.id())
    );
    assert_ne!(created.id(), evicted_id);
    assert_eq!(in_flight(&reg, in_flight_key), 1);
    assert_eq!(metrics.conversation_auto_generated_count(), 4);

    active.complete_at(base + Duration::from_secs(4));
    created.complete_at(base + Duration::from_secs(4));
}

#[test]
fn all_in_flight_capacity_uses_ephemeral_id_without_state_mutation() {
    let base = Instant::now();
    let (reg, metrics) = registry(30, 1, Arc::new(AtomicBool::new(false)));
    let active_key = key(50001, Some(8877));
    let other_key = key(50002, Some(8877));
    let active = reg.acquire_at(active_key, base).expect("在途");
    let active_id = active.id().to_string();

    let ephemeral = reg
        .acquire_at(other_key, base + Duration::from_secs(1))
        .expect("全在途须返回临时 id");
    assert_ne!(ephemeral.id(), active_id);
    assert_eq!(metrics.conversation_auto_generated_count(), 2);
    assert_eq!(in_flight(&reg, active_key), 1);
    assert!(current_id(&reg, other_key).is_none());
    assert_eq!(
        current_id(&reg, active_key).as_deref(),
        Some(active_id.as_str())
    );

    ephemeral.complete_at(base + Duration::from_secs(2));
    ephemeral.complete_at(base + Duration::from_secs(2));
    assert_eq!(in_flight(&reg, active_key), 1);
    assert_eq!(
        lock_or_recover(reg.inner.entries.lock())
            .get(&active_key)
            .and_then(|entry| entry.last_completed_at),
        None
    );
    active.complete_at(base + Duration::from_secs(3));
    assert_eq!(in_flight(&reg, active_key), 0);
}

#[test]
fn entropy_failure_preserves_entries_for_all_three_paths() {
    let fail = Arc::new(AtomicBool::new(false));
    let base = Instant::now();

    let (reg, metrics) = registry(30, 2, Arc::clone(&fail));
    let a = key(50001, Some(8877));
    let b = key(50002, Some(8877));
    let c = key(50003, Some(8877));
    let lease_a = reg.acquire_at(a, base).expect("a");
    let id_a = lease_a.id().to_string();
    lease_a.complete_at(base + Duration::from_secs(1));
    let lease_b = reg.acquire_at(b, base).expect("b");
    let id_b = lease_b.id().to_string();
    lease_b.complete_at(base + Duration::from_secs(2));

    fail.store(true, Ordering::SeqCst);
    assert!(reg.acquire_at(c, base + Duration::from_secs(3)).is_none());
    assert_eq!(current_id(&reg, a).as_deref(), Some(id_a.as_str()));
    assert_eq!(current_id(&reg, b).as_deref(), Some(id_b.as_str()));
    assert!(current_id(&reg, c).is_none());
    assert_eq!(metrics.conversation_auto_generated_count(), 2);

    assert!(reg.acquire_at(a, base + Duration::from_secs(40)).is_none());
    assert_eq!(current_id(&reg, a).as_deref(), Some(id_a.as_str()));
    assert_eq!(
        lock_or_recover(reg.inner.entries.lock())
            .get(&a)
            .and_then(|entry| entry.last_completed_at),
        Some(base + Duration::from_secs(1))
    );
    assert_eq!(metrics.conversation_auto_generated_count(), 2);
}

#[test]
fn all_in_flight_ephemeral_entropy_failure_skips_without_mutation() {
    let fail = Arc::new(AtomicBool::new(false));
    let base = Instant::now();
    let (reg, metrics) = registry(30, 1, Arc::clone(&fail));
    let active_key = key(50001, Some(8877));
    let other_key = key(50002, Some(8877));
    let active = reg.acquire_at(active_key, base).expect("在途");
    let active_id = active.id().to_string();

    fail.store(true, Ordering::SeqCst);
    assert!(
        reg.acquire_at(other_key, base + Duration::from_secs(1))
            .is_none()
    );
    assert_eq!(
        current_id(&reg, active_key).as_deref(),
        Some(active_id.as_str())
    );
    assert_eq!(in_flight(&reg, active_key), 1);
    assert_eq!(metrics.conversation_auto_generated_count(), 1);
    active.complete_at(base + Duration::from_secs(2));
}

#[test]
fn key_isolated_by_source_port_and_ingress_port() {
    let base = Instant::now();
    let (reg, metrics) = registry(30, 8, Arc::new(AtomicBool::new(false)));
    let same_peer_other_source = key(50002, Some(8877));
    let same_source = key(50001, Some(8877));
    let other_ingress = key(50001, Some(8878));
    let no_ingress = key(50001, None);

    let a = reg.acquire_at(same_source, base).expect("a");
    let b = reg.acquire_at(same_peer_other_source, base).expect("b");
    let c = reg.acquire_at(other_ingress, base).expect("c");
    let d = reg.acquire_at(no_ingress, base).expect("d");
    let ids = [a.id(), b.id(), c.id(), d.id()];
    for (left, right) in [(0, 1), (0, 2), (0, 3), (2, 3)] {
        assert_ne!(ids[left], ids[right]);
    }
    assert_eq!(metrics.conversation_auto_generated_count(), 4);
    a.complete_at(base + Duration::from_secs(1));
    b.complete_at(base + Duration::from_secs(1));
    c.complete_at(base + Duration::from_secs(1));
    d.complete_at(base + Duration::from_secs(1));
}

#[test]
fn debug_output_redacts_ids_peer_and_key() {
    let base = Instant::now();
    let (reg, _) = registry(30, 8, Arc::new(AtomicBool::new(false)));
    let k = key(50001, Some(8877));
    let reg = Arc::new(reg);
    let lease = reg.acquire_at(k, base).expect("generated");
    let id = lease.id().to_string();
    let slot = Arc::new(AutoRequestSlot::new(Arc::clone(&reg), k));
    let guard = AutoCompletionGuard::new(slot);
    for debug in [
        format!("{k:?}"),
        format!("{reg:?}"),
        format!("{lease:?}"),
        format!("{guard:?}"),
    ] {
        assert!(!debug.contains(&id), "Debug 不得输出 id: {debug}");
        assert!(!debug.contains("203.0.113.7"), "Debug 不得输出 IP: {debug}");
        assert!(!debug.contains("50001"), "Debug 不得输出端口: {debug}");
    }
    lease.complete_at(base + Duration::from_secs(1));
}

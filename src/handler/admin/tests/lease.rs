use {
    super::{admin_test_state, metrics_body, metrics_test_dir},
    crate::service::credential::lease::LeaseKey,
    std::time::Instant,
};

fn lease_key(path: &str, hash: &str) -> LeaseKey {
    LeaseKey {
        caller_path: path.to_string(),
        caller_hash: hash.to_string(),
        entry: "受限条目".to_string(),
        field: Some("受限字段".to_string()),
        use_token: true,
    }
}

#[tokio::test]
async fn lease_metrics_keys_exist_and_are_zero_on_cold_start() {
    let dir = metrics_test_dir("lease-metrics-cold");
    let state = admin_test_state(dir.clone(), dir.join("m.sqlite"));
    let body = metrics_body(state.clone()).await;
    for key in [
        "credential_lease_table_size",
        "credential_lease_granted_total",
        "credential_lease_hit_total",
    ] {
        assert_eq!(
            body[key].as_u64(),
            Some(0),
            "冷启动 {key} 须为数值 0: {body}"
        );
    }
    for key in ["approval_decision_overflow_total", "decision_table_size"] {
        assert!(body.get(key).is_some(), "既有键 {key} 须保留: {body}");
    }
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn lease_metrics_track_grant_hit_and_clear_without_value_leak() {
    let dir = metrics_test_dir("lease-metrics-counts");
    let state = admin_test_state(dir.clone(), dir.join("m.sqlite"));
    let key = lease_key("/s/metrics-secret-path.sh", "metrics-secret-hash");
    {
        let mut table = state.approval_leases.lock().expect("租约表锁可获取");
        assert!(table.issue(key.clone(), Instant::now(), 120, 8));
        assert!(table.try_consume(&key, Instant::now()));
    }
    let body = metrics_body(state.clone()).await;
    assert_eq!(body["credential_lease_granted_total"], 1);
    assert_eq!(body["credential_lease_hit_total"], 1);
    assert_eq!(body["credential_lease_table_size"], 1);
    let raw = serde_json::to_string(&body).unwrap();
    for secret in [
        "metrics-secret-path",
        "metrics-secret-hash",
        "受限条目",
        "受限字段",
    ] {
        assert!(
            !raw.contains(secret),
            "指标不得泄漏租约作用域 {secret}: {raw}"
        );
    }

    {
        let mut table = state.approval_leases.lock().expect("租约表锁可获取");
        let _ = table.clear_with_now(Instant::now());
    }
    let body = metrics_body(state.clone()).await;
    assert_eq!(body["credential_lease_table_size"], 0, "清理后表大小归零");
    assert_eq!(
        body["credential_lease_granted_total"], 1,
        "累计签发计数不回退"
    );
    assert_eq!(body["credential_lease_hit_total"], 1, "累计命中计数不回退");
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn lease_metrics_degrade_to_zero_when_mutex_poisoned() {
    let dir = metrics_test_dir("lease-metrics-poison");
    let state = admin_test_state(dir.clone(), dir.join("m.sqlite"));
    {
        let mut table = state.approval_leases.lock().expect("租约表锁可获取");
        assert!(table.issue(
            lease_key("/s/poison-path.sh", "poison-hash"),
            Instant::now(),
            120,
            8
        ));
    }
    let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = state.approval_leases.lock().expect("租约表锁可获取");
        panic!("测试毒化租约表锁");
    }));
    assert!(poisoned.is_err());
    assert!(state.approval_leases.is_poisoned());

    let body = metrics_body(state.clone()).await;
    assert_eq!(body["ok"], true, "{body}");
    for key in [
        "credential_lease_table_size",
        "credential_lease_granted_total",
        "credential_lease_hit_total",
    ] {
        assert_eq!(body[key].as_u64(), Some(0), "锁中毒 {key} 须降级 0: {body}");
    }
    assert!(
        body.get("decision_table_size").is_some(),
        "租约锁中毒不得影响其余指标: {body}"
    );
    std::fs::remove_dir_all(&dir).ok();
}

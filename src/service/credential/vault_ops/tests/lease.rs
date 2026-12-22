use {
    crate::{
        registry::{HashChangeOutcome, RegisterParams},
        service::credential::{
            approve_hash_change,
            emergency_revoke,
            lease::LeaseKey,
            register_caller_extended,
            revoke_caller,
            test_support::*,
        },
        state::AppState,
    },
    std::time::Instant,
};

fn lease_key(path: &str, hash: &str) -> LeaseKey {
    LeaseKey {
        caller_path: path.to_string(),
        caller_hash: hash.to_string(),
        entry: "网易".to_string(),
        field: Some("授权码".to_string()),
        use_token: true,
    }
}

fn seed_lease(state: &AppState, path: &str, hash: &str) -> LeaseKey {
    let key = lease_key(path, hash);
    let mut table = state.approval_leases.lock().expect("租约表锁可获取");
    assert!(table.issue_at(key.clone(), Instant::now(), 120, 8));
    key
}

async fn register(state: &AppState, path: &str, hash: &str) {
    register_caller_extended(
        state,
        &RegisterParams {
            caller_path: path.to_string(),
            caller_hash: hash.to_string(),
            name: path.to_string(),
            entries: entries_for("网易", &["授权码"]),
            ..RegisterParams::default()
        },
        &format!("lease-test-{path}"),
    )
    .await
    .unwrap();
    state
        .registry
        .write()
        .await
        .set_enabled(path, true)
        .unwrap();
}

#[tokio::test]
async fn revoke_caller_clears_only_target_caller_leases() {
    let state = cred_state(&cred_env(&[]));
    register(&state, "/s/lv-revoke-a.sh", "hash-a").await;
    register(&state, "/s/lv-revoke-b.sh", "hash-b").await;
    let key_a = seed_lease(&state, "/s/lv-revoke-a.sh", "hash-a");
    let key_b = seed_lease(&state, "/s/lv-revoke-b.sh", "hash-b");

    revoke_caller(&state, "/s/lv-revoke-a.sh")
        .await
        .expect("吊销须成功");
    let mut table = state.approval_leases.lock().expect("租约表锁可获取");
    assert_eq!(table.entry_snapshot(&key_a), None, "被吊销调用方租约须清除");
    assert_eq!(
        table.remaining_uses(&key_b),
        Some(8),
        "其他调用方租约须保留"
    );
    assert!(table.has_active(&key_b, Instant::now()));
}

#[tokio::test]
async fn emergency_revoke_clears_only_target_caller_leases() {
    let state = cred_state(&cred_env(&[]));
    register(&state, "/s/lv-em-a.sh", "hash-ea").await;
    register(&state, "/s/lv-em-b.sh", "hash-eb").await;
    let key_a = seed_lease(&state, "/s/lv-em-a.sh", "hash-ea");
    let key_b = seed_lease(&state, "/s/lv-em-b.sh", "hash-eb");

    emergency_revoke(
        &state,
        "/s/lv-em-a.sh",
        Some("observability-admin-token-0123456789"),
    )
    .await
    .expect("紧急吊销须成功");
    let mut table = state.approval_leases.lock().expect("租约表锁可获取");
    assert_eq!(
        table.entry_snapshot(&key_a),
        None,
        "紧急吊销须清该调用方租约"
    );
    assert_eq!(
        table.remaining_uses(&key_b),
        Some(8),
        "其他调用方租约须保留"
    );
    assert!(table.has_active(&key_b, Instant::now()));
}

#[tokio::test]
async fn hash_change_disable_clears_only_target_caller_leases() {
    let state = cred_state(&cred_env(&[]));
    register(&state, "/s/lv-dis-a.sh", "hash-da").await;
    register(&state, "/s/lv-dis-b.sh", "hash-db").await;
    let key_a = seed_lease(&state, "/s/lv-dis-a.sh", "hash-da");
    let key_b = seed_lease(&state, "/s/lv-dis-b.sh", "hash-db");

    let view = approve_hash_change(
        &state,
        "/s/lv-dis-a.sh",
        "hash-da-new",
        HashChangeOutcome::Disable,
    )
    .await
    .expect("禁用落定须成功");
    assert_eq!(view.status, "❎");
    let mut table = state.approval_leases.lock().expect("租约表锁可获取");
    assert_eq!(table.entry_snapshot(&key_a), None, "Disable 须清目标租约");
    assert_eq!(
        table.remaining_uses(&key_b),
        Some(8),
        "其他调用方租约须保留"
    );
    assert!(table.has_active(&key_b, Instant::now()));
}

#[tokio::test]
async fn hash_change_other_outcomes_and_failures_keep_leases() {
    let state = cred_state(&cred_env(&[]));
    register(&state, "/s/lv-keep-a.sh", "hash-ka").await;
    register(&state, "/s/lv-keep-b.sh", "hash-kb").await;
    let key_a = seed_lease(&state, "/s/lv-keep-a.sh", "hash-ka");
    let key_b = seed_lease(&state, "/s/lv-keep-b.sh", "hash-kb");

    approve_hash_change(
        &state,
        "/s/lv-keep-a.sh",
        "hash-ka-new",
        HashChangeOutcome::ApproveAlways,
    )
    .await
    .expect("ApproveAlways 须成功");
    {
        let table = state.approval_leases.lock().expect("租约表锁可获取");
        assert_eq!(
            table.remaining_uses(&key_a),
            Some(8),
            "ApproveAlways 不得清租约"
        );
        assert_eq!(table.remaining_uses(&key_b), Some(8));
    }

    approve_hash_change(
        &state,
        "/s/lv-keep-a.sh",
        "hash-ka-manual",
        HashChangeOutcome::DemoteManual,
    )
    .await
    .expect("DemoteManual 须成功");
    {
        let table = state.approval_leases.lock().expect("租约表锁可获取");
        assert_eq!(
            table.remaining_uses(&key_a),
            Some(8),
            "DemoteManual 不得清租约"
        );
        assert_eq!(table.remaining_uses(&key_b), Some(8));
    }

    let err = approve_hash_change(
        &state,
        "/s/lv-missing.sh",
        "hash-missing",
        HashChangeOutcome::Disable,
    )
    .await
    .unwrap_err();
    assert_eq!(err.status_code(), axum::http::StatusCode::BAD_REQUEST);
    let table = state.approval_leases.lock().expect("租约表锁可获取");
    assert_eq!(table.remaining_uses(&key_a), Some(8), "失败不得误清租约");
    assert_eq!(table.remaining_uses(&key_b), Some(8));
}

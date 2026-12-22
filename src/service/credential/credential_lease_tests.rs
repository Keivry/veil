use {
    super::{
        CredentialBody,
        approval::{DecisionSlot, credential_decision_slot},
        handle_credential,
        lease::LeaseKey,
        test_support::*,
    },
    crate::{
        config::{AutoApprove, Config},
        error::{Result, VeilError},
        keepass::{CustomProp, EntrySnapshot, KeePassBackend, MockKeePass},
        service::matrix::MatrixBranch,
        state::{AppState, SqliteOutcome},
    },
    axum::http::StatusCode,
    std::{
        future::Future,
        path::PathBuf,
        pin::Pin,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    },
};

fn lease_env(extra: &[(&str, &str)]) -> std::collections::HashMap<String, String> {
    let mut env = cred_env(&[]);
    env.insert(
        "APPROVAL_WHITELIST".to_string(),
        "@admin:example.com".to_string(),
    );
    for (key, value) in extra {
        env.insert((*key).to_string(), (*value).to_string());
    }
    env
}

fn lease_config(
    lease_secs: u64,
    lease_max_uses: usize,
    block_wait: bool,
    extra: &[(&str, &str)],
) -> Config {
    let env = lease_env(extra);
    let mut config = Config::load_from(&env).expect("测试 config 可加载");
    config.credential_lease_secs = lease_secs;
    config.credential_lease_max_uses = lease_max_uses;
    config.credential_block_wait = block_wait;
    config
}

fn state_with_config_and_backend(
    config: Config,
    backend: Arc<dyn KeePassBackend>,
) -> (AppState, Arc<InjectSink>) {
    let sink = InjectSink::success();
    let state = AppState::new(
        config,
        SqliteOutcome {
            sqlite_ok: true,
            sqlite_error: None,
            db_path: PathBuf::from("/tmp/x.sqlite"),
        },
    )
    .with_keepass(backend);
    (inject_sink(state, sink.clone()), sink)
}

fn lease_state(
    lease_secs: u64,
    lease_max_uses: usize,
    block_wait: bool,
    extra: &[(&str, &str)],
) -> (AppState, Arc<InjectSink>) {
    state_with_config_and_backend(
        lease_config(lease_secs, lease_max_uses, block_wait, extra),
        Arc::new(MockKeePass::unlocked()),
    )
}

async fn wait_event_id(state: &AppState) -> String {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(id) = state.approval.pending_event_ids().await.into_iter().next() {
                return id;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("审批须先建单")
}

async fn wait_slot(state: &AppState, key: &str, want: DecisionSlot) {
    let reached = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if credential_decision_slot(state, key) == Some(want) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or(false);
    assert!(reached, "决策表未在超时内落定 {key}: {want:?}");
}

async fn clear_rate(state: &AppState) { state.credential_hits.lock().await.clear(); }

fn lease_key(
    path: &str,
    hash: &str,
    entry: &str,
    field: Option<&str>,
    use_token: bool,
) -> LeaseKey {
    LeaseKey {
        caller_path: path.to_string(),
        caller_hash: hash.to_string(),
        entry: entry.to_string(),
        field: field.map(str::to_string),
        use_token,
    }
}

fn seed_lease(state: &AppState, key: LeaseKey, ttl_secs: u64, max_uses: usize) {
    let mut table = state.approval_leases.lock().expect("租约表锁可获取");
    assert!(table.issue_at(key, Instant::now(), ttl_secs, max_uses));
}

async fn drive_approved_async_retry_without_lease(
    state: &AppState,
    request: &CredentialBody,
    decision_key: &str,
    sink: &InjectSink,
) {
    let err = handle_credential(state, &headers("gethash", Some("s3cr3t")), request)
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), StatusCode::ACCEPTED);
    let texts = sink.texts();
    assert_eq!(texts.len(), 1, "首次请求须建票一次");
    assert!(
        !texts[0].contains("免审租约"),
        "非未注册原因票面不得出现租约事实: {}",
        texts[0]
    );
    let event_id = wait_event_id(state).await;
    assert_eq!(
        state
            .approval
            .resolve(&event_id, "@admin:example.com", true)
            .await,
        crate::service::matrix::ResolveOutcome::Applied(true)
    );
    wait_slot(state, decision_key, DecisionSlot::Approved).await;
    clear_rate(state).await;
    let out = handle_credential(state, &headers("gethash", Some("s3cr3t")), request)
        .await
        .unwrap();
    assert!(
        !credential_value(&out).is_empty(),
        "批准重试须返回凭据: {out}"
    );
    {
        let table = state.approval_leases.lock().expect("租约表锁可获取");
        assert_eq!(table.granted_total(), 0, "非未注册原因不得签发租约");
        assert_eq!(table.hit_total(), 0, "非租约路径不得命中租约");
    }
    clear_rate(state).await;
    let err = handle_credential(state, &headers("gethash", Some("s3cr3t")), request)
        .await
        .unwrap_err();
    assert_eq!(
        err.status_code(),
        StatusCode::ACCEPTED,
        "下一次仍须重新审批"
    );
    assert_eq!(sink.texts().len(), 2, "须再次建票");
}

async fn assert_retry_lease_binds_actual_scope(
    label: &str,
    retry_request: CredentialBody,
    actual: LeaseKey,
    original: &LeaseKey,
) {
    let (state, _) = lease_state(120, 8, false, &[]);
    let decision_key = "/s/scope.sh:scopehash";
    let initial = body("scopehash", "/s/scope.sh", None);
    let err = handle_credential(&state, &headers("gethash", Some("s3cr3t")), &initial)
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), StatusCode::ACCEPTED, "{label}");
    let event_id = wait_event_id(&state).await;
    assert_eq!(
        state
            .approval
            .resolve(&event_id, "@admin:example.com", true)
            .await,
        crate::service::matrix::ResolveOutcome::Applied(true),
        "{label}"
    );
    wait_slot(&state, decision_key, DecisionSlot::Approved).await;
    clear_rate(&state).await;
    let out = handle_credential(&state, &headers("gethash", Some("s3cr3t")), &retry_request)
        .await
        .unwrap_or_else(|e| panic!("{label} 批准重试须成功: {e}"));
    assert!(!credential_value(&out).is_empty(), "{label}");
    let table = state.approval_leases.lock().expect("租约表锁可获取");
    assert!(
        table.entry_snapshot(&actual).is_some(),
        "{label} 租约须绑定实际取库请求作用域"
    );
    assert!(
        table.entry_snapshot(original).is_none(),
        "{label} 不得为原票面作用域签发租约"
    );
}

#[tokio::test]
async fn async_202_approval_issues_lease_and_hit_skips_ticket() {
    let (state, sink) = lease_state(120, 8, false, &[]);
    let request = || body("leasehash-a", "/s/lease-a.sh", None);

    let err = handle_credential(&state, &headers("gethash", Some("s3cr3t")), &request())
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), StatusCode::ACCEPTED);
    let event_id = wait_event_id(&state).await;
    let texts = sink.texts();
    assert_eq!(texts.len(), 1, "首次请求须建单一次");
    let text = &texts[0];
    assert!(text.contains("免审租约"), "票面须含租约事实: {text}");
    assert!(text.contains("120s"), "票面须含租约时长: {text}");
    assert!(text.contains("最多 8 次"), "票面须含最多次数: {text}");
    assert!(!text.contains("s3cr3t"), "票面不得含部署 Secret: {text}");
    assert!(!text.contains("__MOCK_CRED_"), "票面不得含凭据: {text}");
    assert!(
        !MatrixBranch::Credential.reaction_presets().contains(&"♾️"),
        "Credential 仍不受理 ♾️"
    );

    assert_eq!(
        state
            .approval
            .resolve(&event_id, "@admin:example.com", true)
            .await,
        crate::service::matrix::ResolveOutcome::Applied(true)
    );
    let decision_key = "/s/lease-a.sh:leasehash-a";
    wait_slot(&state, decision_key, DecisionSlot::Approved).await;

    clear_rate(&state).await;
    let out = handle_credential(&state, &headers("gethash", Some("s3cr3t")), &request())
        .await
        .unwrap();
    assert!(
        !credential_value(&out).is_empty(),
        "批准后重试须返回凭据: {out}"
    );
    let key = lease_key("/s/lease-a.sh", "leasehash-a", "网易", Some("授权码"), true);
    let (expires_at, remaining) = {
        let table = state.approval_leases.lock().expect("租约表锁可获取");
        assert_eq!(table.granted_total(), 1, "批准成功须签发一次租约");
        table.entry_snapshot(&key).expect("租约须存在")
    };
    assert_eq!(remaining, 8, "签发后剩余次数为 lease_max_uses");
    assert_eq!(state.pending.len(), 0, "决策表终态后 pending 清零");
    assert_eq!(
        credential_decision_slot(&state, decision_key),
        None,
        "批准动作成功后决策被消费"
    );

    clear_rate(&state).await;
    let hit = handle_credential(&state, &headers("gethash", Some("s3cr3t")), &request())
        .await
        .unwrap();
    assert!(
        !credential_value(&hit).is_empty(),
        "租约命中须直接返回凭据: {hit}"
    );
    {
        let table = state.approval_leases.lock().expect("租约表锁可获取");
        let (after_expires, after_remaining) = table.entry_snapshot(&key).expect("租约仍须存在");
        assert_eq!(after_remaining, 7, "租约命中扣减一次");
        assert_eq!(
            after_expires, expires_at,
            "租约命中不得延长有效期（仅再次审批刷新 TTL）"
        );
        assert_eq!(table.hit_total(), 1, "租约命中累计一次");
    }
    assert_eq!(state.pending.len(), 0, "租约命中不得建单");
    assert_eq!(
        credential_decision_slot(&state, decision_key),
        None,
        "租约命中不得产生决策表条目"
    );
    assert_eq!(sink.texts().len(), 1, "租约命中不得新增审批票消息");
}

#[tokio::test]
async fn block_wait_approval_issues_lease_and_hit_skips_ticket() {
    let (state, sink) = lease_state(120, 8, true, &[]);
    let state_for_request = state.clone();
    let request = tokio::spawn(async move {
        handle_credential(
            &state_for_request,
            &headers("gethash", Some("s3cr3t")),
            &body("leasehash-b", "/s/lease-b.sh", None),
        )
        .await
    });

    let event_id = wait_event_id(&state).await;
    assert_eq!(
        state
            .approval
            .resolve(&event_id, "@admin:example.com", true)
            .await,
        crate::service::matrix::ResolveOutcome::Applied(true)
    );
    let out = tokio::time::timeout(Duration::from_secs(5), request)
        .await
        .expect("阻塞审批批准后须返回")
        .expect("请求任务不崩")
        .unwrap();
    assert!(
        !credential_value(&out).is_empty(),
        "阻塞模式批准须返回凭据: {out}"
    );
    let key = lease_key("/s/lease-b.sh", "leasehash-b", "网易", Some("授权码"), true);
    assert_eq!(
        state
            .approval_leases
            .lock()
            .expect("租约表锁可获取")
            .remaining_uses(&key),
        Some(8),
        "阻塞模式批准成功也须签发租约"
    );
    assert_eq!(state.pending.len(), 0);
    assert_eq!(state.approval.pending_len().await, 0);
    let text_count = sink.texts().len();

    clear_rate(&state).await;
    let hit = handle_credential(
        &state,
        &headers("gethash", Some("s3cr3t")),
        &body("leasehash-b", "/s/lease-b.sh", None),
    )
    .await
    .unwrap();
    assert!(!credential_value(&hit).is_empty());
    assert_eq!(
        state
            .approval_leases
            .lock()
            .expect("租约表锁可获取")
            .remaining_uses(&key),
        Some(7)
    );
    assert_eq!(sink.texts().len(), text_count, "租约命中不得再次建票");
    assert_eq!(state.pending.len(), 0);
}

#[derive(Debug)]
struct FlakyKeePass {
    remaining_failures: AtomicUsize,
}

impl FlakyKeePass {
    fn new(fail_times: usize) -> Self {
        Self {
            remaining_failures: AtomicUsize::new(fail_times),
        }
    }
}

impl KeePassBackend for FlakyKeePass {
    fn is_unlocked(&self) -> bool { true }

    fn fetch_entry(
        &self,
        title: String,
    ) -> Pin<Box<dyn Future<Output = Result<EntrySnapshot>> + Send + '_>> {
        Box::pin(async move {
            if self.remaining_failures.load(Ordering::SeqCst) > 0 {
                self.remaining_failures.fetch_sub(1, Ordering::SeqCst);
                return Err(VeilError::Unavailable {
                    message: "KeePass 密码库未载入（瞬时）".to_string(),
                });
            }
            Ok(EntrySnapshot {
                title: title.clone(),
                username: format!("{title}-user"),
                password: "p".to_string(),
                url: String::new(),
                custom: vec![CustomProp {
                    name: "授权码".to_string(),
                    value: format!("__MOCK_CRED_{title}-授权码__"),
                    protected: true,
                }],
            })
        })
    }
}

#[tokio::test]
async fn failed_fetch_does_not_issue_lease_and_keeps_approved_decision() {
    let config = lease_config(120, 8, false, &[]);
    let (state, _) = state_with_config_and_backend(config, Arc::new(FlakyKeePass::new(1)));
    let request = || body("leasehash-f", "/s/lease-f.sh", None);
    let decision_key = "/s/lease-f.sh:leasehash-f";
    let key = lease_key("/s/lease-f.sh", "leasehash-f", "网易", Some("授权码"), true);

    let err = handle_credential(&state, &headers("gethash", Some("s3cr3t")), &request())
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), StatusCode::ACCEPTED);
    let event_id = wait_event_id(&state).await;
    state
        .approval
        .resolve(&event_id, "@admin:example.com", true)
        .await;
    wait_slot(&state, decision_key, DecisionSlot::Approved).await;

    clear_rate(&state).await;
    let err = handle_credential(&state, &headers("gethash", Some("s3cr3t")), &request())
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        credential_decision_slot(&state, decision_key),
        Some(DecisionSlot::Approved),
        "取库失败后批准态须保留"
    );
    assert_eq!(
        state
            .approval_leases
            .lock()
            .expect("租约表锁可获取")
            .entry_snapshot(&key),
        None,
        "取库失败不得签发租约"
    );

    clear_rate(&state).await;
    let out = handle_credential(&state, &headers("gethash", Some("s3cr3t")), &request())
        .await
        .unwrap();
    assert!(!credential_value(&out).is_empty());
    assert_eq!(
        state
            .approval_leases
            .lock()
            .expect("租约表锁可获取")
            .remaining_uses(&key),
        Some(8),
        "重试成功后签发租约"
    );
    assert_eq!(credential_decision_slot(&state, decision_key), None);
}

#[tokio::test]
async fn rejected_and_timed_out_approval_does_not_issue_lease() {
    let (state, _) = lease_state(120, 8, false, &[]);
    let decision_key = "/s/lease-r.sh:leasehash-r";
    let err = handle_credential(
        &state,
        &headers("gethash", Some("s3cr3t")),
        &body("leasehash-r", "/s/lease-r.sh", None),
    )
    .await
    .unwrap_err();
    assert_eq!(err.status_code(), StatusCode::ACCEPTED);
    let event_id = wait_event_id(&state).await;
    state
        .approval
        .resolve(&event_id, "@admin:example.com", false)
        .await;
    wait_slot(&state, decision_key, DecisionSlot::Denied).await;
    clear_rate(&state).await;
    let err = handle_credential(
        &state,
        &headers("gethash", Some("s3cr3t")),
        &body("leasehash-r", "/s/lease-r.sh", None),
    )
    .await
    .unwrap_err();
    assert_eq!(err.status_code(), StatusCode::FORBIDDEN);
    assert_eq!(
        state
            .approval_leases
            .lock()
            .expect("租约表锁可获取")
            .granted_total(),
        0,
        "拒绝不得签发租约"
    );

    let mut config = lease_config(120, 8, false, &[]);
    config.credential_approval_timeout_secs = 1;
    let (state, _) = state_with_config_and_backend(config, Arc::new(MockKeePass::unlocked()));
    let decision_key = "/s/lease-t.sh:leasehash-t";
    let err = handle_credential(
        &state,
        &headers("gethash", Some("s3cr3t")),
        &body("leasehash-t", "/s/lease-t.sh", None),
    )
    .await
    .unwrap_err();
    assert_eq!(err.status_code(), StatusCode::ACCEPTED);
    wait_slot(&state, decision_key, DecisionSlot::TimedOut).await;
    clear_rate(&state).await;
    let err = handle_credential(
        &state,
        &headers("gethash", Some("s3cr3t")),
        &body("leasehash-t", "/s/lease-t.sh", None),
    )
    .await
    .unwrap_err();
    assert_eq!(err.status_code(), StatusCode::FORBIDDEN);
    assert_eq!(
        state
            .approval_leases
            .lock()
            .expect("租约表锁可获取")
            .granted_total(),
        0,
        "超时不得签发租约"
    );
}

#[tokio::test]
async fn lease_scope_isolation_and_hit() {
    let seed = lease_key("/s/iso.sh", "isohash", "网易", Some("授权码"), true);
    let mut field_change = body("isohash", "/s/iso.sh", None);
    field_change.field = Some("其他字段".to_string());
    let mut entry_change = body("isohash", "/s/iso.sh", None);
    entry_change.entry = Some("其他条目".to_string());
    let mut raw_change = body("isohash", "/s/iso.sh", None);
    raw_change.token = Some(false);
    let variants: Vec<(&str, CredentialBody)> = vec![
        ("field", field_change),
        ("entry", entry_change),
        ("use_token", raw_change),
        ("caller_hash", body("otherhash", "/s/iso.sh", None)),
    ];
    for (label, request) in variants {
        let (state, _) = lease_state(120, 8, false, &[]);
        seed_lease(&state, seed.clone(), 120, 8);
        let err = handle_credential(&state, &headers("gethash", Some("s3cr3t")), &request)
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), StatusCode::ACCEPTED, "{label} 须不命中");
        assert_eq!(state.pending.len(), 1, "{label} 须进入正常审批");
        let table = state.approval_leases.lock().expect("租约表锁可获取");
        assert_eq!(
            table.remaining_uses(&seed),
            Some(8),
            "{label} 不得消耗原租约"
        );
        assert_eq!(table.hit_total(), 0, "{label} 不得累计命中");
    }

    let (state, sink) = lease_state(120, 8, false, &[]);
    seed_lease(&state, seed.clone(), 120, 8);
    let out = handle_credential(
        &state,
        &headers("gethash", Some("s3cr3t")),
        &body("isohash", "/s/iso.sh", None),
    )
    .await
    .unwrap();
    assert!(!credential_value(&out).is_empty());
    {
        let table = state.approval_leases.lock().expect("租约表锁可获取");
        assert_eq!(table.remaining_uses(&seed), Some(7));
        assert_eq!(table.hit_total(), 1);
    }
    assert_eq!(state.pending.len(), 0);
    assert!(sink.texts().is_empty(), "命中租约不得建票");
}

#[tokio::test]
async fn lease_exhaustion_and_expiry_fall_back_to_approval() {
    let key = lease_key("/s/exhaust.sh", "exhausthash", "网易", Some("授权码"), true);
    let (state, _) = lease_state(120, 8, false, &[]);
    seed_lease(&state, key.clone(), 120, 1);
    let out = handle_credential(
        &state,
        &headers("gethash", Some("s3cr3t")),
        &body("exhausthash", "/s/exhaust.sh", None),
    )
    .await
    .unwrap();
    assert!(!credential_value(&out).is_empty());
    assert_eq!(
        state
            .approval_leases
            .lock()
            .expect("租约表锁可获取")
            .remaining_uses(&key),
        None,
        "max_uses=1 命中后移除"
    );
    clear_rate(&state).await;
    let err = handle_credential(
        &state,
        &headers("gethash", Some("s3cr3t")),
        &body("exhausthash", "/s/exhaust.sh", None),
    )
    .await
    .unwrap_err();
    assert_eq!(err.status_code(), StatusCode::ACCEPTED, "次数耗尽回退审批");
    assert_eq!(state.pending.len(), 1);

    let expired_key = lease_key("/s/expired.sh", "expiredhash", "网易", Some("授权码"), true);
    let (state, _) = lease_state(120, 8, false, &[]);
    seed_lease(&state, expired_key.clone(), 120, 8);
    assert!(
        state
            .approval_leases
            .lock()
            .expect("租约表锁可获取")
            .set_expires_at(&expired_key, Instant::now())
    );
    let err = handle_credential(
        &state,
        &headers("gethash", Some("s3cr3t")),
        &body("expiredhash", "/s/expired.sh", None),
    )
    .await
    .unwrap_err();
    assert_eq!(err.status_code(), StatusCode::ACCEPTED, "过期回退审批");
    assert_eq!(
        state
            .approval_leases
            .lock()
            .expect("租约表锁可获取")
            .remaining_uses(&expired_key),
        None,
        "过期租约被惰性清扫"
    );
    assert_eq!(state.pending.len(), 1);
}

#[tokio::test]
async fn lease_cannot_bypass_deny_hash_mismatch_or_llm_only() {
    let key = lease_key("/s/gate.sh", "gatehash", "网易", Some("授权码"), true);
    let (state, _) = lease_state(120, 8, false, &[("AUTO_APPROVE", "false")]);
    seed_lease(&state, key.clone(), 120, 8);
    let err = handle_credential(
        &state,
        &headers("gethash", Some("s3cr3t")),
        &body("gatehash", "/s/gate.sh", None),
    )
    .await
    .unwrap_err();
    assert_eq!(err.status_code(), StatusCode::FORBIDDEN, "deny 优先于租约");
    {
        let table = state.approval_leases.lock().expect("租约表锁可获取");
        assert_eq!(table.remaining_uses(&key), Some(8));
        assert_eq!(table.hit_total(), 0);
    }

    let hash_key = lease_key(
        "/s/hashmismatch.sh",
        "badhash",
        "网易",
        Some("授权码"),
        true,
    );
    let (state, _) = lease_state(120, 8, false, &[]);
    enrolled_with_entries(
        &state,
        "/s/hashmismatch.sh",
        "goodhash",
        entries_for("网易", &["授权码"]),
    )
    .await;
    seed_lease(&state, hash_key.clone(), 120, 8);
    let err = handle_credential(
        &state,
        &headers("gethash", Some("s3cr3t")),
        &body("badhash", "/s/hashmismatch.sh", None),
    )
    .await
    .unwrap_err();
    assert_eq!(
        err.status_code(),
        StatusCode::ACCEPTED,
        "hash_mismatch 仍转审批"
    );
    {
        let table = state.approval_leases.lock().expect("租约表锁可获取");
        assert_eq!(table.remaining_uses(&hash_key), Some(8));
        assert_eq!(table.hit_total(), 0);
    }

    let llm_key = lease_key("/s/llm.sh", "llmhash", "网易", Some("授权码"), true);
    let (state, _) = lease_state(120, 8, false, &[("VEIL_ENTRY_MODE", "llm_only")]);
    seed_lease(&state, llm_key.clone(), 120, 8);
    let err = handle_credential(
        &state,
        &headers("gethash", Some("s3cr3t")),
        &body("llmhash", "/s/llm.sh", None),
    )
    .await
    .unwrap_err();
    assert_eq!(
        err.status_code(),
        StatusCode::FORBIDDEN,
        "llm_only 优先于租约"
    );
    {
        let table = state.approval_leases.lock().expect("租约表锁可获取");
        assert_eq!(table.remaining_uses(&llm_key), Some(8));
        assert_eq!(table.hit_total(), 0);
    }
}

#[tokio::test]
async fn lease_disabled_by_default_and_env_ignored() {
    let (state, sink) = lease_state(
        0,
        8,
        false,
        &[
            ("CREDENTIAL_LEASE_SECS", "120"),
            ("CREDENTIAL_LEASE_MAX_USES", "99"),
        ],
    );
    assert_eq!(state.config.credential_lease_secs, 0, "env 不得开启租约");
    assert_eq!(
        state.config.credential_lease_max_uses, 8,
        "env 不得覆盖次数"
    );
    let request = || body("leasehash-off", "/s/lease-off.sh", None);
    let err = handle_credential(&state, &headers("gethash", Some("s3cr3t")), &request())
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), StatusCode::ACCEPTED);
    let event_id = wait_event_id(&state).await;
    let texts = sink.texts();
    assert_eq!(texts.len(), 1);
    assert!(
        !texts[0].contains("免审租约"),
        "lease_secs=0 时票面不得含租约事实: {}",
        texts[0]
    );
    state
        .approval
        .resolve(&event_id, "@admin:example.com", true)
        .await;
    let decision_key = "/s/lease-off.sh:leasehash-off";
    wait_slot(&state, decision_key, DecisionSlot::Approved).await;
    clear_rate(&state).await;
    let out = handle_credential(&state, &headers("gethash", Some("s3cr3t")), &request())
        .await
        .unwrap();
    assert!(!credential_value(&out).is_empty());
    {
        let mut table = state.approval_leases.lock().expect("租约表锁可获取");
        assert_eq!(table.granted_total(), 0, "lease_secs=0 不得签发");
        assert_eq!(table.len_active(Instant::now()), 0);
    }
    clear_rate(&state).await;
    let err = handle_credential(&state, &headers("gethash", Some("s3cr3t")), &request())
        .await
        .unwrap_err();
    assert_eq!(
        err.status_code(),
        StatusCode::ACCEPTED,
        "禁用时下一次仍重新审批"
    );
    assert_eq!(sink.texts().len(), 2, "禁用时每次审批均建票");
}

#[tokio::test]
async fn async_approved_retry_changed_scope_binds_lease_to_actual_request() {
    let (state, _) = lease_state(120, 8, false, &[]);
    let decision_key = "/s/scope.sh:scopehash";
    let field_request = || body("scopehash", "/s/scope.sh", None);
    let err = handle_credential(
        &state,
        &headers("gethash", Some("s3cr3t")),
        &field_request(),
    )
    .await
    .unwrap_err();
    assert_eq!(err.status_code(), StatusCode::ACCEPTED);
    let event_id = wait_event_id(&state).await;
    state
        .approval
        .resolve(&event_id, "@admin:example.com", true)
        .await;
    wait_slot(&state, decision_key, DecisionSlot::Approved).await;

    clear_rate(&state).await;
    let mut raw_request = body("scopehash", "/s/scope.sh", None);
    raw_request.token = Some(false);
    let out = handle_credential(&state, &headers("gethash", Some("s3cr3t")), &raw_request)
        .await
        .unwrap();
    assert!(!credential_value(&out).is_empty());
    let actual = lease_key("/s/scope.sh", "scopehash", "网易", Some("授权码"), false);
    let original = lease_key("/s/scope.sh", "scopehash", "网易", Some("授权码"), true);
    let table = state.approval_leases.lock().expect("租约表锁可获取");
    assert!(
        table.entry_snapshot(&actual).is_some(),
        "租约须绑定实际取库请求作用域（use_token=false）"
    );
    assert!(
        table.entry_snapshot(&original).is_none(),
        "不得为原票面作用域签发租约（既有 DecisionTable 行为锚点）"
    );
}

#[tokio::test]
async fn lease_hit_still_rate_limited_and_429_does_not_consume() {
    let (state, _) = lease_state(120, 8, false, &[]);
    let key = lease_key("/s/rate.sh", "ratehash", "网易", Some("授权码"), true);
    seed_lease(&state, key.clone(), 120, 8);
    let request = || body("ratehash", "/s/rate.sh", None);

    let out = handle_credential(&state, &headers("gethash", Some("s3cr3t")), &request())
        .await
        .unwrap();
    assert!(!credential_value(&out).is_empty());
    let err = handle_credential(&state, &headers("gethash", Some("s3cr3t")), &request())
        .await
        .unwrap_err();
    assert_eq!(
        err.status_code(),
        StatusCode::TOO_MANY_REQUESTS,
        "租约命中不享受审批幂等重试限流豁免"
    );
    {
        let table = state.approval_leases.lock().expect("租约表锁可获取");
        assert_eq!(table.remaining_uses(&key), Some(7), "429 不得消耗租约次数");
        assert_eq!(table.hit_total(), 1, "429 不得累计命中");
    }
    assert_eq!(state.pending.len(), 0, "429 不得建票");

    clear_rate(&state).await;
    let out = handle_credential(&state, &headers("gethash", Some("s3cr3t")), &request())
        .await
        .unwrap();
    assert!(!credential_value(&out).is_empty());
    let table = state.approval_leases.lock().expect("租约表锁可获取");
    assert_eq!(table.remaining_uses(&key), Some(6), "冷却后仍可消费租约");
    assert_eq!(table.hit_total(), 2);
}

#[tokio::test]
async fn non_unenrolled_approval_reasons_never_issue_lease() {
    let (state, sink) = lease_state(120, 8, false, &[]);
    enrolled_with_entries(
        &state,
        "/s/nm-hash.sh",
        "good-nm",
        entries_for("网易", &["授权码"]),
    )
    .await;
    let request = body("bad-nm", "/s/nm-hash.sh", None);
    drive_approved_async_retry_without_lease(&state, &request, "/s/nm-hash.sh:bad-nm", &sink).await;

    let (state, sink) = lease_state(120, 8, false, &[]);
    enrolled_with_entries(
        &state,
        "/s/nm-pending.sh",
        "hash-nm-pending",
        entries_for("网易", &["授权码"]),
    )
    .await;
    state
        .registry
        .write()
        .await
        .set_allow_mode("/s/nm-pending.sh", Some(AutoApprove::Pending))
        .unwrap();
    let request = body("hash-nm-pending", "/s/nm-pending.sh", None);
    drive_approved_async_retry_without_lease(
        &state,
        &request,
        "/s/nm-pending.sh:hash-nm-pending",
        &sink,
    )
    .await;

    let (state, sink) = lease_state(120, 8, false, &[]);
    enrolled_with_entries(
        &state,
        "/s/nm-expired.sh",
        "hash-nm-expired",
        entries_for("网易", &["授权码"]),
    )
    .await;
    state
        .registry
        .write()
        .await
        .set_allow_mode("/s/nm-expired.sh", Some(AutoApprove::Pending))
        .unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("系统时钟")
        .as_secs();
    state
        .registry
        .write()
        .await
        .set_authorization_window(
            "/s/nm-expired.sh",
            Some(now.saturating_sub(3_601)),
            Some(3_600),
        )
        .unwrap();
    let request = body("hash-nm-expired", "/s/nm-expired.sh", None);
    drive_approved_async_retry_without_lease(
        &state,
        &request,
        "/s/nm-expired.sh:hash-nm-expired",
        &sink,
    )
    .await;
}

#[tokio::test]
async fn extreme_lease_secs_does_not_panic_and_requires_reapproval() {
    let (state, sink) = lease_state(u64::MAX, 8, false, &[]);
    let request = || body("leasehash-max", "/s/lease-max.sh", None);
    let decision_key = "/s/lease-max.sh:leasehash-max";
    let err = handle_credential(&state, &headers("gethash", Some("s3cr3t")), &request())
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), StatusCode::ACCEPTED);
    let event_id = wait_event_id(&state).await;
    assert_eq!(
        state
            .approval
            .resolve(&event_id, "@admin:example.com", true)
            .await,
        crate::service::matrix::ResolveOutcome::Applied(true)
    );
    wait_slot(&state, decision_key, DecisionSlot::Approved).await;
    clear_rate(&state).await;
    let out = handle_credential(&state, &headers("gethash", Some("s3cr3t")), &request())
        .await
        .unwrap();
    assert!(!credential_value(&out).is_empty(), "已批准响应不受溢出影响");
    {
        let mut table = state.approval_leases.lock().expect("租约表锁可获取");
        assert_eq!(table.granted_total(), 0, "溢出时不得签发租约");
        assert_eq!(table.len_active(Instant::now()), 0);
    }
    clear_rate(&state).await;
    let err = handle_credential(&state, &headers("gethash", Some("s3cr3t")), &request())
        .await
        .unwrap_err();
    assert_eq!(
        err.status_code(),
        StatusCode::ACCEPTED,
        "未签发租约后下一次仍需重新审批"
    );
    assert_eq!(sink.texts().len(), 2);
}

#[tokio::test]
async fn lease_hit_query_failure_does_not_refund_use() {
    let config = lease_config(120, 8, false, &[]);
    let (state, _) = state_with_config_and_backend(config, Arc::new(FlakyKeePass::new(1)));
    let key = lease_key("/s/hitfail.sh", "hitfailhash", "网易", Some("授权码"), true);
    seed_lease(&state, key.clone(), 120, 8);
    let granted_before = state
        .approval_leases
        .lock()
        .expect("租约表锁可获取")
        .granted_total();
    let request = || body("hitfailhash", "/s/hitfail.sh", None);
    let err = handle_credential(&state, &headers("gethash", Some("s3cr3t")), &request())
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), StatusCode::SERVICE_UNAVAILABLE);
    {
        let table = state.approval_leases.lock().expect("租约表锁可获取");
        assert_eq!(table.remaining_uses(&key), Some(7), "命中失败不得返还次数");
        assert_eq!(table.hit_total(), 1);
        assert_eq!(
            table.granted_total(),
            granted_before,
            "命中失败不得新增签发"
        );
    }
    assert_eq!(state.pending.len(), 0, "租约命中失败不得建票");

    clear_rate(&state).await;
    let out = handle_credential(&state, &headers("gethash", Some("s3cr3t")), &request())
        .await
        .unwrap();
    assert!(!credential_value(&out).is_empty());
    let table = state.approval_leases.lock().expect("租约表锁可获取");
    assert_eq!(table.remaining_uses(&key), Some(6));
    assert_eq!(table.hit_total(), 2);
}

#[tokio::test]
async fn async_approved_retry_entry_and_field_scope_binding_anchor() {
    let original = lease_key("/s/scope.sh", "scopehash", "网易", Some("授权码"), true);
    let mut entry_request = body("scopehash", "/s/scope.sh", None);
    entry_request.entry = Some("其他条目".to_string());
    assert_retry_lease_binds_actual_scope(
        "entry",
        entry_request,
        lease_key("/s/scope.sh", "scopehash", "其他条目", Some("授权码"), true),
        &original,
    )
    .await;

    let mut field_request = body("scopehash", "/s/scope.sh", None);
    field_request.field = Some("password".to_string());
    assert_retry_lease_binds_actual_scope(
        "field",
        field_request,
        lease_key("/s/scope.sh", "scopehash", "网易", Some("password"), true),
        &original,
    )
    .await;
}

#[tokio::test]
async fn poisoned_lease_lock_falls_back_to_approval_and_cleanup_reports_zero() {
    let (state, _) = lease_state(120, 8, false, &[]);
    let key = lease_key("/s/poison.sh", "poisonhash", "网易", Some("授权码"), true);
    seed_lease(&state, key, 120, 8);
    let leases = state.approval_leases.clone();
    let _ = std::thread::spawn(move || {
        let _guard = leases.lock().expect("首次取锁成功");
        panic!("poison lease table");
    })
    .join();
    assert!(state.approval_leases.is_poisoned(), "互斥锁须已中毒");

    let err = handle_credential(
        &state,
        &headers("gethash", Some("s3cr3t")),
        &body("poisonhash", "/s/poison.sh", None),
    )
    .await
    .unwrap_err();
    assert_eq!(
        err.status_code(),
        StatusCode::ACCEPTED,
        "锁中毒时租约路径须 fail-safe 回退审批"
    );
    assert_eq!(state.pending.len(), 1);
    state.vault.register("poison-secret-1234").unwrap();
    let lock_report = crate::service::matrix::GatewayCleanup::lock_cleanup(&state);
    assert_eq!(lock_report.vault_cleared, 1, "其余清理仍须执行");
    assert_eq!(lock_report.leases_cleared, 0, "锁中毒时租约清理报 0");
    state.vault.register("poison-secret-5678").unwrap();
    let forget_report = crate::service::matrix::GatewayCleanup::forget_cleanup(&state);
    assert_eq!(forget_report.vault_cleared, 1);
    assert_eq!(forget_report.leases_cleared, 0);
}

use super::{flush_on_shutdown, join_listeners_bounded, preflight_whitelist};

#[test]
fn shutdown_wired() {
    // 多监听停机：信号驱动一次广播 → 有界收敛（超时也不阻塞后续清理）→
    // 清理（刷盘/notify.shutdown）恰一次且在所有监听停止之后。
    let src = include_str!("main.rs");
    let signal = src
        .find("shutdown_signal().await")
        .expect("优雅关闭信号等待点");
    let broadcast = src.find("shutdown_tx.send(true)").expect("关闭广播发送点");
    let join = src
        .find("join_listeners_bounded(serves, SHUTDOWN_JOIN_TIMEOUT).await")
        .expect("监听任务收敛点");
    let flush = src
        .find("flush_on_shutdown(state.admin.metrics.clone())")
        .expect("关闭刷盘点");
    let shutdown = src
        .find("state.notify.shutdown()")
        .expect("notify.shutdown 接线点");
    assert!(signal < broadcast, "关闭广播须在信号之后");
    assert!(broadcast < join, "监听收敛须在广播之后");
    assert!(join < flush, "关闭刷盘须在所有监听停止之后");
    assert!(flush < shutdown, "停机通知须在刷盘之后");
    // 收敛必须有界：SSE / 长 LLM 流不自行结束，无超时会永久挂住关闭路径。
    let bounded = src
        .find("tokio::time::timeout(timeout, drain)")
        .expect("监听收敛须带超时上限");
    assert!(join < bounded, "超时包装须位于收敛点之后");
    assert!(
        src.contains("const SHUTDOWN_JOIN_TIMEOUT: std::time::Duration"),
        "关闭收敛超时须为具名常量"
    );
    assert!(
        src.contains("条监听未停止"),
        "超时须 warn 报告未停止的监听数"
    );
    let production = src
        .split("\n#[cfg(test)]\nmod tests {")
        .next()
        .expect("生产段须存在");
    assert_eq!(
        production.matches("state.notify.shutdown()").count(),
        1,
        "停机通知须恰触发一次"
    );
    assert_eq!(
        production
            .matches("flush_on_shutdown(state.admin.metrics.clone())")
            .count(),
        1,
        "关闭刷盘须恰触发一次"
    );
    assert!(
        src.contains("tokio::spawn(serve_listener("),
        "每条监听须独立 spawn 同一 serve 封装"
    );
    assert!(
        src.contains(".with_graceful_shutdown("),
        "serve 须接到优雅关闭信号"
    );
    let banned = format!("Arc::new(state{})", ".clone())");
    assert!(
        !src.contains(&banned),
        "GatewayCleanup 不得构造第二个 AppState"
    );
    assert!(
        src.contains("CleanupHandles"),
        "清理须复用既有 AppState 的共享子句柄"
    );
}

#[test]
fn sighup_is_separate_from_shutdown_and_register_failure_exits() {
    let src = include_str!("main.rs");
    let production = src
        .split("\n#[cfg(test)]\nmod tests {")
        .next()
        .expect("生产段须存在");
    let start = production
        .find("async fn shutdown_signal(")
        .expect("shutdown_signal 须存在");
    let end = production
        .find("/// 把 Unix `SIGHUP`")
        .expect("SIGHUP 转发函数须存在");
    let shutdown = &production[start..end];
    assert!(
        shutdown.contains("ctrl_c") && shutdown.contains("terminate"),
        "优雅关闭仍须只 select ctrl_c 与 terminate"
    );
    assert!(
        !shutdown.contains("hangup") && !shutdown.contains("SIGHUP"),
        "SIGHUP 不得并入 shutdown_signal"
    );
    let reg = production
        .find("SignalKind::hangup()")
        .expect("SIGHUP 注册点须存在");
    let branch = &production[reg..(reg + 600).min(production.len())];
    assert!(
        branch.contains("SIGHUP 监听注册失败，拒绝启动"),
        "注册失败须记录拒绝启动原因"
    );
    assert!(
        branch.contains("ExitCode::from(1)"),
        "注册失败须以退出码 1 拒绝启动"
    );
}

/// 无上限收敛会永久挂住：一个永不结束的任务（模拟 SSE / 长 LLM 流）必须在
/// 超时后放弃并返回，不阻塞调用方继续清理。
#[tokio::test]
async fn join_listeners_bounded_times_out_on_hung_listener() {
    let hung = tokio::spawn(async { std::future::pending::<std::io::Result<()>>().await });
    let done = tokio::spawn(async { Ok(()) });
    let started = std::time::Instant::now();
    let failed =
        join_listeners_bounded(vec![done, hung], std::time::Duration::from_millis(50)).await;
    assert!(!failed, "无失败任务时不得置退出码");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "超时须有界返回，实际 {:?}",
        started.elapsed()
    );
}

/// 失败标记须保留：serve 任务返回错误即令退出码为 1，即使同时存在未退出任务。
#[tokio::test]
async fn join_listeners_bounded_keeps_failure_flag() {
    let failed_serve =
        tokio::spawn(async { Err(std::io::Error::other("模拟 serve 异常退出")) });
    let hung = tokio::spawn(async { std::future::pending::<std::io::Result<()>>().await });
    assert!(
        join_listeners_bounded(
            vec![failed_serve, hung],
            std::time::Duration::from_millis(50)
        )
        .await,
        "任一 serve 失败须令退出码为 1"
    );
}

#[tokio::test]
async fn metrics_flush_on_shutdown() {
    let dir = std::env::temp_dir().join(format!("veil-shutdown-flush-{}", std::process::id()));
    std::fs::create_dir_all(&dir).ok();
    let db = dir.join("metrics.sqlite");
    let _ = std::fs::remove_file(&db);
    let store = std::sync::Arc::new(veil::service::metrics::MetricsStore::new(db.clone()));
    store.record_aux_counts_extended(
        veil::service::llm_gateway::Protocol::Chat,
        86_400,
        7,
        4,
        3,
        1,
    );
    assert!(flush_on_shutdown(store.clone()).await, "关闭刷盘须成功");
    let pts = store.query_series("daily", None, None).await.unwrap();
    assert!(!pts.is_empty(), "关闭刷盘后 sqlite 须含窗口");
    let _ = std::fs::remove_file(&db);
}

/// tasks 6.3：`main.rs` 的 `CleanupHandles::lock_cleanup` 实现同样须同时清空
/// `ConversationScopeStore` 与 `SessionAliasMap`，并分别报告真实条数。
#[test]
fn cleanup_handles_lock_clears_both_session_tables() {
    use veil::service::redaction::{
        ConversationScopeStore,
        SessionAliasMap,
        conversation_key::scoped_key,
    };
    const SECRET: &[u8] = b"cleanup-handles-secret";
    const TENANT: &str = "tenant-cleanup";

    let store = std::sync::Arc::new(ConversationScopeStore::new(
        8,
        std::time::Duration::from_secs(1800),
    ));
    let scopes = [0u8, 1, 2].map(|i| scoped_key(SECRET, TENANT, &format!("conv-{i}")));
    for key in &scopes {
        store.get_or_insert(key);
    }
    let alias = std::sync::Arc::new(SessionAliasMap::new(8));
    let aliases = [0u8, 1].map(|i| scoped_key(SECRET, TENANT, &format!("resp-{i}")));
    for (i, key) in aliases.iter().enumerate() {
        alias.bind(SECRET, TENANT, &format!("upstream-{i}"), key);
    }

    let leases = std::sync::Arc::new(std::sync::Mutex::new(
        veil::service::credential::lease::ApprovalLeaseTable::new(),
    ));
    let seed = |path: &str, hash: &str| {
        let key = veil::service::credential::lease::LeaseKey {
            caller_path: path.to_string(),
            caller_hash: hash.to_string(),
            entry: "网易".to_string(),
            field: Some("授权码".to_string()),
            use_token: true,
        };
        assert!(leases.lock().expect("租约表锁可获取").issue(
            key,
            std::time::Instant::now(),
            120,
            8
        ));
    };
    seed("/s/main-lease-1.sh", "h1");
    seed("/s/main-lease-2.sh", "h2");

    let handles = super::CleanupHandles {
        keepass: std::sync::Arc::new(veil::keepass::MockKeePass::locked()),
        vault: std::sync::Arc::new(veil::service::credential_vault::CredentialVault::new()),
        pending: std::sync::Arc::new(veil::approval::PendingApprovals::default()),
        approval_leases: std::sync::Arc::clone(&leases),
        conversation_scope_store: Some(std::sync::Arc::clone(&store)),
        session_alias_map: std::sync::Arc::clone(&alias),
    };
    let report = veil::service::matrix::GatewayCleanup::lock_cleanup(&handles);
    assert_eq!(report.pii_scopes_cleared, 3, "须报真实作用域清理条数");
    assert_eq!(report.alias_entries_cleared, 2, "须报真实别名清理条数");
    assert_eq!(report.leases_cleared, 2, "须报真实租约清理条数");
    assert_eq!(store.len(), 0, "lock 后会话作用域须清空");
    assert_eq!(alias.len(), 0, "lock 后别名表须清空");
    assert_eq!(
        leases
            .lock()
            .expect("租约表锁可获取")
            .len_active(std::time::Instant::now()),
        0,
        "lock 后租约表须清空"
    );

    let again = veil::service::matrix::GatewayCleanup::lock_cleanup(&handles);
    assert_eq!(again.pii_scopes_cleared, 0);
    assert_eq!(again.alias_entries_cleared, 0);
    assert_eq!(again.leases_cleared, 0);

    seed("/s/main-lease-3.sh", "h3");
    seed("/s/main-lease-4.sh", "h4");
    seed("/s/main-lease-5.sh", "h5");
    let forget = veil::service::matrix::GatewayCleanup::forget_cleanup(&handles);
    assert_eq!(forget.vault_cleared, 0);
    assert_eq!(forget.leases_cleared, 3, "forget 须报真实租约清理条数");
    let forget_again = veil::service::matrix::GatewayCleanup::forget_cleanup(&handles);
    assert_eq!(
        forget_again,
        veil::service::matrix::ForgetCleanupReport::default()
    );
}

/// 真实门禁函数行为（非法拒绝/合法放行）+ 生产启动序不变量——门禁调用须早于
/// TPM/sqlite/后台任务等副作用点；门禁纯校验零副作用，其失败即 fail-fast，不触盘/触
/// TPM/起任务。
#[test]
fn startup_whitelist_fail_fast() {
    assert!(
        preflight_whitelist(&["@a@b:c".to_string()]).is_err(),
        "非法白名单须拒绝"
    );
    assert!(
        preflight_whitelist(&["@admin:example.com".to_string()]).is_ok(),
        "合法白名单须放行"
    );
    let src = include_str!("main.rs");
    let gate = src
        .find("preflight_whitelist(&config.approval_whitelist)")
        .expect("白名单门禁调用点");
    let policy_load = src
        .find("AuditPolicy::load_startup(")
        .expect("策略 fail-fast 加载调用点");
    assert!(
        gate < policy_load,
        "策略加载须在白名单门禁之后（启动序：配置 → 白名单 → 策略）"
    );
    for after in [
        "startup_tpm_in(&config.tpm_dir",
        "init_sqlite(&config.data_dir)",
        ".spawn_sweeper()",
    ] {
        let at = src
            .find(after)
            .unwrap_or_else(|| panic!("缺少启动点 {after}"));
        assert!(gate < at, "白名单门禁须早于 {after}");
        assert!(policy_load < at, "策略加载须早于副作用点 {after}");
    }
}

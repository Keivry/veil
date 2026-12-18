use {
    super::{capture_loopback_complete, test_app_state_with_targets},
    crate::{
        handler::llm::dispatch::gateway_serve,
        service::{request_log::RequestFilter, session_identity::ConversationAutoKey},
        state::AppState,
    },
    axum::{
        extract::ConnectInfo,
        http::{Request, StatusCode},
        response::Response,
    },
    std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        path::PathBuf,
        sync::Arc,
    },
};

const AUTO_TOML: &str =
    "[llm.targets.default.headers]\nx-commandcode-session-id = \"$conversation-auto\"\n";
const AUTO_MULTI_TOML: &str = "[llm.targets.default.headers]\n\
    x-auto-one = \"$conversation-auto\"\n\
    x-auto-two = \"pre-$conversation-auto-post\"\n";
const AUTO_MERGE_TOML: &str = "[llm.targets.default]\noverride_existing = false\n\
    [llm.targets.default.headers]\nx-commandcode-session-id = \"$conversation-auto\"\n";
const CHAT_OK: &[u8] =
    br#"{"id":"x","choices":[{"message":{"content":"hi"}}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}"#;

fn peer(source_port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), source_port)
}

fn auto_key(source_port: u16, ingress: Option<u16>) -> ConversationAutoKey {
    ConversationAutoKey {
        peer: peer(source_port),
        ingress_port: ingress,
    }
}

fn request_parts(
    uri: &str,
    peer_addr: Option<SocketAddr>,
    host: Option<&str>,
    headers: &[(&str, &str)],
) -> axum::http::request::Parts {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(host) = host {
        builder = builder.header("host", host);
    }
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let (mut parts, ()) = builder.body(()).expect("请求构造须成功").into_parts();
    if let Some(peer_addr) = peer_addr {
        parts.extensions.insert(ConnectInfo(peer_addr));
    }
    parts
}

fn header_of(raw: &[u8], name: &str) -> Option<String> {
    let end = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map_or(raw.len(), |pos| pos + 4);
    let head = String::from_utf8_lossy(&raw[..end]);
    head.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name)
            .then(|| value.trim().to_string())
    })
}

fn auto_state(url: &str, targets: &str, extra: &[(&str, &str)]) -> (AppState, PathBuf) {
    let mut env = vec![("LLM_UPSTREAM", url)];
    env.extend_from_slice(extra);
    test_app_state_with_targets(&env, Some(targets))
}

async fn drain(resp: Response) -> Vec<u8> {
    axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("响应体须可读")
        .to_vec()
}

#[tokio::test]
async fn auto_header_generated_and_reused_after_normal_nonstream_completion() {
    let (url, captured, server) =
        capture_loopback_complete("application/json", CHAT_OK.to_vec()).await;
    let (state, dir) = auto_state(&url, AUTO_TOML, &[]);
    let body = br#"{"model":"m","messages":[]}"#.to_vec();

    let mut parts = request_parts(
        "/v1/chat/completions",
        Some(peer(41001)),
        Some("127.0.0.1:8877"),
        &[],
    );
    let resp = gateway_serve(&state, &mut parts, "/v1/chat/completions", body.clone()).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = drain(resp).await;
    let key = auto_key(41001, Some(8877));
    assert_eq!(state.conversation_auto.in_flight_for(key), 0);
    assert_eq!(state.conversation_auto.table_len(), 1);
    let first_raw = captured.lock().expect("捕获锁不得中毒").clone();
    let first = header_of(&first_raw, "x-commandcode-session-id").expect("自动头须注入");
    assert_eq!(first.len(), 32);
    assert!(
        first
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    );
    assert_eq!(state.gateway_metrics.conversation_auto_generated_count(), 1);
    assert_eq!(state.gateway_metrics.conversation_auto_reused_count(), 0);

    captured.lock().expect("捕获锁不得中毒").clear();
    let mut parts = request_parts(
        "/v1/chat/completions",
        Some(peer(41001)),
        Some("127.0.0.1:8877"),
        &[],
    );
    let resp = gateway_serve(&state, &mut parts, "/v1/chat/completions", body).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = drain(resp).await;
    let second_raw = captured.lock().expect("捕获锁不得中毒").clone();
    let second =
        header_of(&second_raw, "x-commandcode-session-id").expect("第二次请求须注入自动头");
    assert_eq!(second, first, "空闲窗口内须复用同一自动 id");
    assert_eq!(state.gateway_metrics.conversation_auto_generated_count(), 1);
    assert_eq!(state.gateway_metrics.conversation_auto_reused_count(), 1);
    assert_eq!(state.conversation_auto.in_flight_for(key), 0);
    server.abort();
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn missing_connect_info_skips_once_per_request_without_shared_bucket() {
    let (url, captured, server) =
        capture_loopback_complete("application/json", CHAT_OK.to_vec()).await;
    let (state, dir) = auto_state(&url, AUTO_MULTI_TOML, &[]);
    let body = br#"{"model":"m","messages":[]}"#.to_vec();

    for expected_skipped in [1, 2] {
        captured.lock().expect("捕获锁不得中毒").clear();
        let mut parts = request_parts("/v1/chat/completions", None, Some("127.0.0.1:8877"), &[]);
        let resp = gateway_serve(&state, &mut parts, "/v1/chat/completions", body.clone()).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = drain(resp).await;
        let raw =
            String::from_utf8_lossy(&captured.lock().expect("捕获锁不得中毒")).to_ascii_lowercase();
        assert!(
            !raw.contains("x-auto-one"),
            "缺 ConnectInfo 不得注入: {raw}"
        );
        assert!(
            !raw.contains("x-auto-two"),
            "缺 ConnectInfo 不得注入: {raw}"
        );
        assert_eq!(
            state
                .gateway_metrics
                .conversation_auto_skipped_missing_peer_count(),
            expected_skipped,
            "同一请求多模板展开仅计一次跳过，跨请求递增"
        );
        assert_eq!(state.conversation_auto.table_len(), 0);
        assert_eq!(state.gateway_metrics.conversation_auto_generated_count(), 0);
    }
    server.abort();
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn missing_connect_info_with_anchor_uses_anchor_without_skip_or_state() {
    let (url, captured, server) =
        capture_loopback_complete("application/json", CHAT_OK.to_vec()).await;
    let (state, dir) = auto_state(&url, AUTO_TOML, &[]);
    let body = br#"{"model":"m","messages":[]}"#.to_vec();

    for (peer_addr, anchor) in [
        (None, "client-anchor-no-peer"),
        (Some(peer(41002)), "client-anchor-with-peer"),
    ] {
        captured.lock().expect("捕获锁不得中毒").clear();
        let mut parts = request_parts(
            "/v1/chat/completions",
            peer_addr,
            Some("127.0.0.1:8877"),
            &[("x-veil-conversation-id", anchor)],
        );
        let resp = gateway_serve(&state, &mut parts, "/v1/chat/completions", body.clone()).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = drain(resp).await;
        let raw = captured.lock().expect("捕获锁不得中毒").clone();
        assert_eq!(
            header_of(&raw, "x-commandcode-session-id").as_deref(),
            Some(anchor),
            "有客户端锚点时须输出锚点值"
        );
    }
    assert_eq!(
        state
            .gateway_metrics
            .conversation_auto_skipped_missing_peer_count(),
        0
    );
    assert_eq!(state.gateway_metrics.conversation_auto_generated_count(), 0);
    assert_eq!(state.gateway_metrics.conversation_auto_reused_count(), 0);
    assert_eq!(state.conversation_auto.table_len(), 0);
    server.abort();
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn connect_info_used_and_proxy_headers_ignored() {
    let (url, captured, server) =
        capture_loopback_complete("application/json", CHAT_OK.to_vec()).await;
    let (state, dir) = auto_state(&url, AUTO_TOML, &[]);
    let body = br#"{"model":"m","messages":[]}"#.to_vec();

    let mut first_ids = Vec::new();
    for (xff, xri) in [
        ("203.0.113.1", "198.51.100.1"),
        ("203.0.113.2", "198.51.100.2"),
    ] {
        captured.lock().expect("捕获锁不得中毒").clear();
        let mut parts = request_parts(
            "/v1/chat/completions",
            Some(peer(41003)),
            Some("127.0.0.1:8877"),
            &[("x-forwarded-for", xff), ("x-real-ip", xri)],
        );
        let resp = gateway_serve(&state, &mut parts, "/v1/chat/completions", body.clone()).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = drain(resp).await;
        let raw = captured.lock().expect("捕获锁不得中毒").clone();
        first_ids.push(header_of(&raw, "x-commandcode-session-id").expect("须注入"));
    }
    assert_eq!(first_ids[0], first_ids[1], "代理头变化不得拆 key");
    assert_eq!(state.gateway_metrics.conversation_auto_generated_count(), 1);
    assert_eq!(state.gateway_metrics.conversation_auto_reused_count(), 1);
    assert_eq!(
        state
            .conversation_auto
            .current_id_for(auto_key(41003, Some(8877)))
            .as_deref(),
        Some(first_ids[0].as_str())
    );
    server.abort();
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn source_port_and_ingress_port_isolate_keys() {
    let (url, captured, server) =
        capture_loopback_complete("application/json", CHAT_OK.to_vec()).await;
    let (state, dir) = auto_state(&url, AUTO_TOML, &[]);
    let body = br#"{"model":"m","messages":[]}"#.to_vec();
    let cases = [
        (peer(41010), Some("127.0.0.1:8877")),
        (peer(41011), Some("127.0.0.1:8877")),
        (peer(41010), Some("127.0.0.1:8878")),
        (peer(41010), None),
    ];
    let mut ids = Vec::new();
    for (peer_addr, host) in cases {
        captured.lock().expect("捕获锁不得中毒").clear();
        let mut parts = request_parts("/v1/chat/completions", Some(peer_addr), host, &[]);
        let resp = gateway_serve(&state, &mut parts, "/v1/chat/completions", body.clone()).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = drain(resp).await;
        let raw = captured.lock().expect("捕获锁不得中毒").clone();
        ids.push(header_of(&raw, "x-commandcode-session-id").expect("须注入"));
    }
    for (i, left) in ids.iter().enumerate() {
        for right in &ids[i + 1..] {
            assert_ne!(left, right, "源端口或入口端口不同须隔离: {ids:?}");
        }
    }
    assert_eq!(state.gateway_metrics.conversation_auto_generated_count(), 4);
    assert_eq!(state.conversation_auto.table_len(), 4);
    server.abort();
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn non_dialog_and_redact_only_skip_with_or_without_anchor() {
    let (url, captured, server) =
        capture_loopback_complete("application/json", CHAT_OK.to_vec()).await;
    let (state, dir) = auto_state(&url, AUTO_TOML, &[]);

    for anchor in [None, Some("client-anchor-nondialog")] {
        captured.lock().expect("捕获锁不得中毒").clear();
        let headers: Vec<(&str, &str)> = anchor
            .map(|value| vec![("x-veil-conversation-id", value)])
            .unwrap_or_default();
        let mut parts = request_parts(
            "/v1/models",
            Some(peer(41030)),
            Some("127.0.0.1:8877"),
            &headers,
        );
        let resp = gateway_serve(&state, &mut parts, "/v1/models", b"{}".to_vec()).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = drain(resp).await;
        let raw = captured.lock().expect("捕获锁不得中毒").clone();
        assert!(
            header_of(&raw, "x-commandcode-session-id").is_none(),
            "NonDialog 即使带锚点也不得注入自动头"
        );
    }
    assert_eq!(state.gateway_metrics.session_outbound_hmac_count(), 0);
    assert_eq!(state.gateway_metrics.conversation_auto_generated_count(), 0);
    assert_eq!(
        state
            .gateway_metrics
            .conversation_auto_skipped_missing_peer_count(),
        0
    );
    assert_eq!(state.conversation_auto.table_len(), 0);
    server.abort();
    std::fs::remove_dir_all(&dir).ok();

    let (url, captured, server) =
        capture_loopback_complete("application/json", br#"{"input_tokens":1}"#.to_vec()).await;
    let (state, dir) = auto_state(&url, AUTO_TOML, &[]);
    for anchor in [None, Some("client-anchor-count-tokens")] {
        captured.lock().expect("捕获锁不得中毒").clear();
        let headers: Vec<(&str, &str)> = anchor
            .map(|value| vec![("x-veil-conversation-id", value)])
            .unwrap_or_default();
        let mut parts = request_parts(
            "/v1/messages/count_tokens",
            Some(peer(41031)),
            Some("127.0.0.1:8877"),
            &headers,
        );
        let resp = gateway_serve(
            &state,
            &mut parts,
            "/v1/messages/count_tokens",
            br#"{"model":"m","messages":[]}"#.to_vec(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = drain(resp).await;
        let raw = captured.lock().expect("捕获锁不得中毒").clone();
        assert!(
            header_of(&raw, "x-commandcode-session-id").is_none(),
            "redact_only 即使带锚点也不得注入自动头"
        );
    }
    assert_eq!(state.gateway_metrics.session_outbound_hmac_count(), 0);
    assert_eq!(state.gateway_metrics.conversation_auto_generated_count(), 0);
    assert_eq!(
        state
            .gateway_metrics
            .conversation_auto_skipped_missing_peer_count(),
        0
    );
    assert_eq!(state.conversation_auto.table_len(), 0);
    server.abort();
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn merge_mode_preserves_client_header_without_state_and_override_mode_replaces() {
    let body = br#"{"model":"m","messages":[]}"#.to_vec();

    let (url, captured, server) =
        capture_loopback_complete("application/json", CHAT_OK.to_vec()).await;
    let (state, dir) = auto_state(&url, AUTO_MERGE_TOML, &[]);
    let mut parts = request_parts(
        "/v1/chat/completions",
        Some(peer(41020)),
        Some("127.0.0.1:8877"),
        &[("x-commandcode-session-id", "client-existing")],
    );
    let resp = gateway_serve(&state, &mut parts, "/v1/chat/completions", body.clone()).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = drain(resp).await;
    let raw = captured.lock().expect("捕获锁不得中毒").clone();
    assert_eq!(
        header_of(&raw, "x-commandcode-session-id").as_deref(),
        Some("client-existing"),
        "合并模式须保留客户端同名头"
    );
    assert_eq!(state.conversation_auto.table_len(), 0);
    assert_eq!(state.gateway_metrics.conversation_auto_generated_count(), 0);
    server.abort();
    std::fs::remove_dir_all(&dir).ok();

    let (url, captured, server) =
        capture_loopback_complete("application/json", CHAT_OK.to_vec()).await;
    let (state, dir) = auto_state(&url, AUTO_TOML, &[]);
    let mut parts = request_parts(
        "/v1/chat/completions",
        Some(peer(41021)),
        Some("127.0.0.1:8877"),
        &[("x-commandcode-session-id", "client-existing")],
    );
    let resp = gateway_serve(&state, &mut parts, "/v1/chat/completions", body).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = drain(resp).await;
    let raw = captured.lock().expect("捕获锁不得中毒").clone();
    let generated = header_of(&raw, "x-commandcode-session-id").expect("覆盖模式须生成");
    assert_ne!(generated, "client-existing");
    assert_eq!(generated.len(), 32);
    assert_eq!(state.gateway_metrics.conversation_auto_generated_count(), 1);
    assert_eq!(state.conversation_auto.table_len(), 1);
    assert_eq!(
        state
            .conversation_auto
            .in_flight_for(auto_key(41021, Some(8877))),
        0
    );
    server.abort();
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn unreachable_upstream_completes_guard_on_early_error() {
    let (state, dir) = auto_state("http://127.0.0.1:1", AUTO_TOML, &[]);
    let mut parts = request_parts(
        "/v1/chat/completions",
        Some(peer(41030)),
        Some("127.0.0.1:8877"),
        &[],
    );
    let resp = gateway_serve(
        &state,
        &mut parts,
        "/v1/chat/completions",
        br#"{"model":"m","messages":[]}"#.to_vec(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    let _ = drain(resp).await;
    let key = auto_key(41030, Some(8877));
    assert_eq!(state.gateway_metrics.conversation_auto_generated_count(), 1);
    assert_eq!(state.conversation_auto.in_flight_for(key), 0);
    assert_eq!(state.conversation_auto.table_len(), 1);
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn pii_fail_closed_before_expansion_leaves_no_state() {
    let (url, captured, server) =
        capture_loopback_complete("application/json", CHAT_OK.to_vec()).await;
    let (state, dir) = auto_state(
        &url,
        AUTO_TOML,
        &[
            ("PII_SCOPE_MODE", "conversation"),
            ("REDACTION_ENABLED", "1"),
        ],
    );
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        "x-veil-conversation-id",
        "conv-auto-fail-closed".parse().expect("头值合法"),
    );
    let upstream = crate::service::llm_gateway::resolve_upstream(&state.config, None)
        .expect("测试配置须有上游");
    let scope = crate::handler::llm::dispatch::build_request_scope_for_tests(
        &state,
        &headers,
        crate::service::llm_gateway::Protocol::Chat,
        &upstream,
        Some(&serde_json::json!({"messages": []})),
    );
    scope.pii_scope().force_entropy_failure(true);
    let mut parts = request_parts(
        "/v1/chat/completions",
        Some(peer(41050)),
        Some("127.0.0.1:8877"),
        &[("x-veil-conversation-id", "conv-auto-fail-closed")],
    );
    let resp = gateway_serve(
        &state,
        &mut parts,
        "/v1/chat/completions",
        br#"{"model":"m","messages":[{"role":"user","content":"call 13812345678"}]}"#.to_vec(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    let _ = drain(resp).await;
    assert!(captured.lock().expect("捕获锁不得中毒").is_empty());
    assert_eq!(state.gateway_metrics.conversation_auto_generated_count(), 0);
    assert_eq!(state.conversation_auto.table_len(), 0);
    assert_eq!(
        state
            .conversation_auto
            .in_flight_for(auto_key(41050, Some(8877))),
        0
    );
    server.abort();
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn stream_error_passthrough_completes_on_body_end_and_drop() {
    let (url, server) = crate::handler::llm::tests::loopback_server(
        500,
        "application/json",
        br#"{"error":{"message":"boom"}}"#.to_vec(),
    )
    .await;
    let (state, dir) = auto_state(&url, AUTO_TOML, &[]);
    let body = br#"{"model":"m","messages":[],"stream":true}"#.to_vec();

    let mut parts = request_parts(
        "/v1/chat/completions",
        Some(peer(41060)),
        Some("127.0.0.1:8877"),
        &[],
    );
    let resp = gateway_serve(&state, &mut parts, "/v1/chat/completions", body.clone()).await;
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let key = auto_key(41060, Some(8877));
    assert_eq!(state.conversation_auto.in_flight_for(key), 1);
    let _ = drain(resp).await;
    assert_eq!(state.conversation_auto.in_flight_for(key), 0);

    let mut parts = request_parts(
        "/v1/chat/completions",
        Some(peer(41061)),
        Some("127.0.0.1:8877"),
        &[],
    );
    let resp = gateway_serve(&state, &mut parts, "/v1/chat/completions", body).await;
    let drop_key = auto_key(41061, Some(8877));
    assert_eq!(state.conversation_auto.in_flight_for(drop_key), 1);
    drop(resp);
    assert_eq!(state.conversation_auto.in_flight_for(drop_key), 0);
    assert_eq!(state.gateway_metrics.conversation_auto_generated_count(), 2);
    server.abort();
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn stream_non_sse_json_completes_before_body_read() {
    let (url, server) =
        crate::handler::llm::tests::loopback_server(200, "application/json", CHAT_OK.to_vec())
            .await;
    let (state, dir) = auto_state(&url, AUTO_TOML, &[]);
    let mut parts = request_parts(
        "/v1/chat/completions",
        Some(peer(41070)),
        Some("127.0.0.1:8877"),
        &[],
    );
    let resp = gateway_serve(
        &state,
        &mut parts,
        "/v1/chat/completions",
        br#"{"model":"m","messages":[],"stream":true}"#.to_vec(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let key = auto_key(41070, Some(8877));
    assert_eq!(
        state.conversation_auto.in_flight_for(key),
        0,
        "非错误非 SSE 有界读完返回前须完成"
    );
    let _ = drain(resp).await;
    assert_eq!(state.conversation_auto.in_flight_for(key), 0);
    server.abort();
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn stream_pump_normal_end_completes_and_reuses_on_next_request() {
    let sse = b"data: {\"id\":\"x\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n".to_vec();
    let (url, captured, server) = capture_loopback_complete("text/event-stream", sse).await;
    let (state, dir) = auto_state(&url, AUTO_TOML, &[]);
    let body = br#"{"model":"m","messages":[],"stream":true}"#.to_vec();
    let key = auto_key(41080, Some(8877));

    let mut ids = Vec::new();
    for _ in 0..2 {
        captured.lock().expect("捕获锁不得中毒").clear();
        let mut parts = request_parts(
            "/v1/chat/completions",
            Some(peer(41080)),
            Some("127.0.0.1:8877"),
            &[],
        );
        let resp = gateway_serve(&state, &mut parts, "/v1/chat/completions", body.clone()).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = drain(resp).await;
        assert_eq!(state.conversation_auto.in_flight_for(key), 0);
        let raw = captured.lock().expect("捕获锁不得中毒").clone();
        ids.push(header_of(&raw, "x-commandcode-session-id").expect("须注入"));
    }
    assert_eq!(ids[0], ids[1], "流完成后须更新完成时刻以允许下一次复用");
    assert_eq!(state.gateway_metrics.conversation_auto_generated_count(), 1);
    assert_eq!(state.gateway_metrics.conversation_auto_reused_count(), 1);
    server.abort();
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn nonstream_path_upstream_sse_switches_to_pump_and_completes() {
    let sse = b"data: {\"id\":\"x\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n".to_vec();
    let (url, captured, server) = capture_loopback_complete("text/event-stream", sse).await;
    let (state, dir) = auto_state(&url, AUTO_TOML, &[]);
    let body = br#"{"model":"m","messages":[]}"#.to_vec();
    let key = auto_key(41081, Some(8877));

    captured.lock().expect("捕获锁不得中毒").clear();
    let mut parts = request_parts(
        "/v1/chat/completions",
        Some(peer(41081)),
        Some("127.0.0.1:8877"),
        &[],
    );
    let resp = gateway_serve(&state, &mut parts, "/v1/chat/completions", body.clone()).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = drain(resp).await;
    assert_eq!(state.conversation_auto.in_flight_for(key), 0);
    let raw = captured.lock().expect("捕获锁不得中毒").clone();
    let first = header_of(&raw, "x-commandcode-session-id").expect("须注入");
    assert_eq!(state.gateway_metrics.conversation_auto_generated_count(), 1);

    captured.lock().expect("捕获锁不得中毒").clear();
    let mut parts = request_parts(
        "/v1/chat/completions",
        Some(peer(41081)),
        Some("127.0.0.1:8877"),
        &[],
    );
    let resp = gateway_serve(&state, &mut parts, "/v1/chat/completions", body).await;
    let _ = drain(resp).await;
    let raw = captured.lock().expect("捕获锁不得中毒").clone();
    assert_eq!(
        header_of(&raw, "x-commandcode-session-id").as_deref(),
        Some(first.as_str())
    );
    assert_eq!(state.gateway_metrics.conversation_auto_reused_count(), 1);
    server.abort();
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn auto_id_does_not_change_stable_prefix_pii_scope_reuse() {
    let (url, captured, server) =
        capture_loopback_complete("application/json", CHAT_OK.to_vec()).await;
    let (state, dir) = auto_state(&url, AUTO_TOML, &[("PII_SCOPE_MODE", "conversation")]);
    let body = br#"{"model":"m","system":"be concise","tools":[{"name":"t"}],"messages":[{"role":"system","content":"s"},{"role":"user","content":"u"}]}"#.to_vec();
    let mut ids = Vec::new();
    for source_port in [41095, 41096] {
        captured.lock().expect("捕获锁不得中毒").clear();
        let mut parts = request_parts(
            "/v1/chat/completions",
            Some(peer(source_port)),
            Some("127.0.0.1:8877"),
            &[],
        );
        let resp = gateway_serve(&state, &mut parts, "/v1/chat/completions", body.clone()).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = drain(resp).await;
        let raw = captured.lock().expect("捕获锁不得中毒").clone();
        ids.push(header_of(&raw, "x-commandcode-session-id").expect("须注入"));
    }
    assert_ne!(ids[0], ids[1], "不同连接应生成不同自动 id");
    assert_eq!(
        state.gateway_metrics.conversation_reuse_count(),
        1,
        "稳定前缀 canonical 须保持跨连接复用，不受自动 id 影响"
    );
    assert_eq!(state.gateway_metrics.request_fallback_count(), 0);
    state.request_log.flush_blocking().expect("刷盘须成功");
    let rows = state
        .request_log
        .query(&RequestFilter {
            limit: Some(10),
            ..RequestFilter::default()
        })
        .expect("查询须成功")
        .rows;
    assert_eq!(rows.len(), 2);
    for row in &rows {
        assert_eq!(row.session_source, "none");
        assert_eq!(row.session_id, None);
        assert_eq!(row.session_scope, "none");
        let debug = format!("{row:?}");
        for id in &ids {
            assert!(!debug.contains(id), "请求日志不得含自动 id: {debug}");
        }
    }
    server.abort();
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn nonstream_error_body_streaming_completes_on_read_and_drop() {
    let big = vec![b'x'; 1024];
    let (url, server) =
        crate::handler::llm::tests::loopback_server(500, "application/json", big).await;
    let (state, dir) = auto_state(&url, AUTO_TOML, &[("NONSTREAM_MAX_BYTES", "16")]);
    let body = br#"{"model":"m","messages":[]}"#.to_vec();

    let mut parts = request_parts(
        "/v1/chat/completions",
        Some(peer(41090)),
        Some("127.0.0.1:8877"),
        &[],
    );
    let resp = gateway_serve(&state, &mut parts, "/v1/chat/completions", body.clone()).await;
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let key = auto_key(41090, Some(8877));
    assert_eq!(state.conversation_auto.in_flight_for(key), 1);
    let _ = drain(resp).await;
    assert_eq!(state.conversation_auto.in_flight_for(key), 0);

    let mut parts = request_parts(
        "/v1/chat/completions",
        Some(peer(41091)),
        Some("127.0.0.1:8877"),
        &[],
    );
    let resp = gateway_serve(&state, &mut parts, "/v1/chat/completions", body).await;
    let drop_key = auto_key(41091, Some(8877));
    assert_eq!(state.conversation_auto.in_flight_for(drop_key), 1);
    drop(resp);
    assert_eq!(state.conversation_auto.in_flight_for(drop_key), 0);
    assert_eq!(state.gateway_metrics.conversation_auto_generated_count(), 2);
    server.abort();
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn auto_id_does_not_affect_request_log_identity_columns() {
    let (url, captured, server) =
        capture_loopback_complete("application/json", CHAT_OK.to_vec()).await;
    let (state, dir) = auto_state(&url, AUTO_TOML, &[]);
    let mut parts = request_parts(
        "/v1/chat/completions",
        Some(peer(41100)),
        Some("127.0.0.1:8877"),
        &[],
    );
    let resp = gateway_serve(
        &state,
        &mut parts,
        "/v1/chat/completions",
        br#"{"model":"m","messages":[]}"#.to_vec(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = drain(resp).await;
    let raw = captured.lock().expect("捕获锁不得中毒").clone();
    let auto_id = header_of(&raw, "x-commandcode-session-id").expect("须注入");
    state.request_log.flush_blocking().expect("刷盘须成功");
    let rows = state
        .request_log
        .query(&RequestFilter {
            limit: Some(10),
            ..RequestFilter::default()
        })
        .expect("查询须成功")
        .rows;
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.session_source, "none");
    assert_eq!(row.session_id, None);
    assert!(
        !format!("{row:?}").contains(&auto_id),
        "请求日志不得记录自动 id"
    );
    server.abort();
    std::fs::remove_dir_all(&dir).ok();
}

#[derive(Clone, Default)]
struct LogCapture(Arc<std::sync::Mutex<Vec<String>>>);

struct FieldVisitor<'a>(&'a mut String);

impl tracing::field::Visit for FieldVisitor<'_> {
    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        use std::fmt::Write as _;
        let _ = write!(self.0, " {}={value}", field.name());
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        use std::fmt::Write as _;
        let _ = write!(self.0, " {}={value}", field.name());
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write as _;
        let _ = write!(self.0, " {}={:?}", field.name(), value);
    }
}

impl tracing::Subscriber for LogCapture {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool { true }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut line = event.metadata().level().to_string();
        event.record(&mut FieldVisitor(&mut line));
        self.0.lock().expect("日志锁不得中毒").push(line);
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

#[test]
fn auto_id_and_peer_are_not_logged() {
    let capture = LogCapture::default();
    let sink = capture.0.clone();
    let handle = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("测试运行时须可构造");
        let (auto_id, logs) = crate::test_support::with_capture_subscriber(capture, || {
            rt.block_on(async {
                let (url, captured, server) =
                    capture_loopback_complete("application/json", CHAT_OK.to_vec()).await;
                let (state, dir) = auto_state(&url, AUTO_TOML, &[]);
                let peer_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)), 41097);
                let mut parts = request_parts(
                    "/v1/chat/completions",
                    Some(peer_addr),
                    Some("127.0.0.1:8877"),
                    &[],
                );
                let resp = gateway_serve(
                    &state,
                    &mut parts,
                    "/v1/chat/completions",
                    br#"{"model":"m","messages":[]}"#.to_vec(),
                )
                .await;
                assert_eq!(resp.status(), StatusCode::OK);
                let _ = drain(resp).await;
                let raw = captured.lock().expect("捕获锁不得中毒").clone();
                let auto_id = header_of(&raw, "x-commandcode-session-id").expect("须注入");
                server.abort();
                std::fs::remove_dir_all(&dir).ok();
                let logs = sink.lock().expect("日志锁不得中毒").clone();
                (auto_id, logs)
            })
        });
        (auto_id, logs)
    });
    let (auto_id, logs) = handle.join().expect("线程不得 panic");
    assert_eq!(auto_id.len(), 32);
    for line in &logs {
        assert!(!line.contains(&auto_id), "日志不得记录完整自动 id: {line}");
        assert!(
            !line.contains("198.51.100.77"),
            "日志不得记录原始对端 IP: {line}"
        );
    }
}

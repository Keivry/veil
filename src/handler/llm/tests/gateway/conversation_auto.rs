use {
    super::*,
    crate::{
        config::UpstreamOverrides,
        handler::llm::{ConversationAutoCtx, ExpandCtx, forward_headers},
        service::session_identity::{
            AutoCompletionGuard,
            AutoLease,
            AutoRequestSlot,
            ConversationAutoKey,
            ConversationAutoRegistry,
        },
    },
    axum::http::{HeaderMap, HeaderName},
    std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        sync::{Arc, atomic::AtomicBool},
    },
};

fn key() -> ConversationAutoKey {
    ConversationAutoKey {
        peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 50001),
        ingress_port: Some(8877),
    }
}

fn overrides(specs: &[(&'static str, Vec<HeaderValueSegment>)]) -> UpstreamOverrides {
    let mut headers = HeaderMap::<HeaderValueSpec>::with_capacity(2);
    for (name, segments) in specs {
        headers.insert(
            HeaderName::from_static(name),
            HeaderValueSpec::Template(segments.clone()),
        );
    }
    UpstreamOverrides {
        headers,
        ..UpstreamOverrides::default()
    }
}

fn header_value(map: &HeaderMap, name: &str) -> Option<String> {
    map.get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
}

fn auto_spec() -> Vec<(&'static str, Vec<HeaderValueSegment>)> {
    vec![
        ("x-auto", vec![HeaderValueSegment::ConversationAuto]),
        (
            "x-auto-mixed",
            vec![
                HeaderValueSegment::Literal("pre-".to_string()),
                HeaderValueSegment::ConversationAuto,
                HeaderValueSegment::Literal("-post".to_string()),
            ],
        ),
    ]
}

#[test]
fn ready_and_no_peer_with_outbound_use_outbound_without_state_or_skip() {
    let metrics = Arc::new(GatewayMetrics::default());
    let registry = Arc::new(ConversationAutoRegistry::new(30, 8, Arc::clone(&metrics)));
    let inbound = HeaderMap::new();
    let overrides = overrides(&auto_spec());

    let slot = Arc::new(AutoRequestSlot::new(Arc::clone(&registry), key()));
    let ready = ExpandCtx {
        inbound: &inbound,
        outbound_id: Some(OutboundId::Client("client-anchor".to_string())),
        model: None,
        conversation_auto: ConversationAutoCtx::Ready(slot),
    };
    let fwd = forward_headers(&inbound, &metrics, Some(&overrides), &ready);
    assert_eq!(
        header_value(&fwd, "x-auto").as_deref(),
        Some("client-anchor")
    );
    assert_eq!(
        header_value(&fwd, "x-auto-mixed").as_deref(),
        Some("pre-client-anchor-post")
    );
    assert_eq!(metrics.conversation_auto_generated_count(), 0);
    assert_eq!(metrics.conversation_auto_reused_count(), 0);
    assert_eq!(metrics.conversation_auto_skipped_missing_peer_count(), 0);
    assert_eq!(metrics.session_outbound_hmac_count(), 0);
    assert_eq!(registry.table_len(), 0);

    let skip_once = Arc::new(AtomicBool::new(false));
    let no_peer = ExpandCtx {
        inbound: &inbound,
        outbound_id: Some(OutboundId::ServerHmac("server-hmac".to_string())),
        model: None,
        conversation_auto: ConversationAutoCtx::NoPeer(Arc::clone(&skip_once)),
    };
    let fwd = forward_headers(&inbound, &metrics, Some(&overrides), &no_peer);
    assert_eq!(header_value(&fwd, "x-auto").as_deref(), Some("server-hmac"));
    assert_eq!(
        metrics.session_outbound_hmac_count(),
        2,
        "两个头值各含一个服务端 HMAC 段须各计一次"
    );
    assert_eq!(metrics.conversation_auto_skipped_missing_peer_count(), 0);
    assert_eq!(metrics.conversation_auto_generated_count(), 0);
    assert_eq!(registry.table_len(), 0);
}

#[test]
fn ready_without_outbound_memoizes_auto_id_without_completion_on_drop() {
    let metrics = Arc::new(GatewayMetrics::default());
    let registry = Arc::new(ConversationAutoRegistry::new(30, 8, Arc::clone(&metrics)));
    let inbound = HeaderMap::new();
    let overrides = overrides(&auto_spec());
    let k = key();
    let slot = Arc::new(AutoRequestSlot::new(Arc::clone(&registry), k));
    let ctx = ExpandCtx {
        inbound: &inbound,
        outbound_id: None,
        model: None,
        conversation_auto: ConversationAutoCtx::Ready(Arc::clone(&slot)),
    };

    let first = forward_headers(&inbound, &metrics, Some(&overrides), &ctx);
    let id = header_value(&first, "x-auto").expect("自动 id 须注入");
    assert_eq!(id.len(), 32);
    assert!(id.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_eq!(
        header_value(&first, "x-auto-mixed").as_deref(),
        Some(format!("pre-{id}-post").as_str())
    );
    assert_eq!(metrics.conversation_auto_generated_count(), 1);
    assert_eq!(metrics.conversation_auto_reused_count(), 0);
    assert_eq!(registry.table_len(), 1);
    assert_eq!(registry.in_flight_for(k), 1);

    let mut second = forward_headers(&inbound, &metrics, Some(&overrides), &ctx);
    assert_eq!(
        header_value(&second, "x-auto").as_deref(),
        Some(id.as_str())
    );
    assert_eq!(metrics.conversation_auto_generated_count(), 1);
    assert_eq!(registry.in_flight_for(k), 1);
    let _temporary = slot.resolve();
    second.clear();
    assert_eq!(metrics.conversation_auto_generated_count(), 1);
    assert_eq!(registry.in_flight_for(k), 1);

    let guard = AutoCompletionGuard::new(Arc::clone(&slot));
    guard.complete();
    assert_eq!(registry.in_flight_for(k), 0);
    drop(guard);
    assert_eq!(registry.in_flight_for(k), 0);
    assert_eq!(registry.current_id_for(k).as_deref(), Some(id.as_str()));
}

#[test]
fn no_peer_without_outbound_counts_skipped_once_per_request() {
    let metrics = Arc::new(GatewayMetrics::default());
    let inbound = HeaderMap::new();
    let overrides = overrides(&auto_spec());
    let ctx = ExpandCtx {
        inbound: &inbound,
        outbound_id: None,
        model: None,
        conversation_auto: ConversationAutoCtx::NoPeer(Arc::new(AtomicBool::new(false))),
    };
    for _ in 0..2 {
        let fwd = forward_headers(&inbound, &metrics, Some(&overrides), &ctx.clone());
        assert!(header_value(&fwd, "x-auto").is_none());
        assert!(header_value(&fwd, "x-auto-mixed").is_none());
    }
    assert_eq!(metrics.conversation_auto_skipped_missing_peer_count(), 1);
    assert_eq!(metrics.conversation_auto_generated_count(), 0);
    assert_eq!(metrics.conversation_auto_reused_count(), 0);
}

#[test]
fn disabled_skips_even_with_outbound_and_does_not_count_hmac_or_skip() {
    let metrics = Arc::new(GatewayMetrics::default());
    let inbound = HeaderMap::new();
    let overrides = overrides(&auto_spec());
    for outbound_id in [
        Some(OutboundId::Client("client-anchor".to_string())),
        Some(OutboundId::ServerHmac("server-hmac".to_string())),
        None,
    ] {
        let ctx = ExpandCtx {
            inbound: &inbound,
            outbound_id,
            model: None,
            conversation_auto: ConversationAutoCtx::Disabled,
        };
        let fwd = forward_headers(&inbound, &metrics, Some(&overrides), &ctx);
        assert!(header_value(&fwd, "x-auto").is_none());
        assert!(header_value(&fwd, "x-auto-mixed").is_none());
    }
    assert_eq!(metrics.session_outbound_hmac_count(), 0);
    assert_eq!(metrics.conversation_auto_skipped_missing_peer_count(), 0);
    assert_eq!(metrics.conversation_auto_generated_count(), 0);
    assert_eq!(metrics.conversation_auto_reused_count(), 0);
}

#[test]
fn dropping_auto_lease_handle_does_not_complete() {
    let metrics = Arc::new(GatewayMetrics::default());
    let registry = Arc::new(ConversationAutoRegistry::new(30, 8, Arc::clone(&metrics)));
    let k = key();
    let lease = registry.acquire(k).expect("acquire");
    let cloned: AutoLease = lease.clone();
    drop(cloned);
    assert_eq!(registry.in_flight_for(k), 1);
    lease.complete();
    assert_eq!(registry.in_flight_for(k), 0);
}

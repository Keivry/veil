//! 断连中止回归：客户端断开后中止上游读取并回收泵任务，
//! 不等于继续拉取 `chunk()`；终端恰一语义不被破坏。

use {
    super::super::{StreamPumpCtx, spawn::spawn_stream_pump},
    crate::{
        handler::llm::tests::{collect_pump, fresh_arcs, loopback_server, pump_ctx},
        service::{
            block_inject,
            llm_gateway::{GatewayMetrics, Protocol},
            session_identity::{
                AutoCompletionGuard,
                AutoRequestSlot,
                ConversationAutoKey,
                ConversationAutoRegistry,
            },
        },
    },
    std::{
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::Duration,
    },
};

/// 无限 SSE 上游：连接建立后持续投递 content 帧直到写入失败（下游关闭），
/// 写入失败时置 `closed`，供「上游连接被关闭」断言。
async fn infinite_sse_server() -> (String, tokio::task::JoinHandle<()>, Arc<AtomicBool>) {
    use tokio::io::AsyncWriteExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("回环监听须成功");
    let url = format!(
        "http://{}/v1/chat/completions",
        listener.local_addr().expect("回环地址须可读")
    );
    let closed = Arc::new(AtomicBool::new(false));
    let flag = closed.clone();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let head =
                "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n";
            if sock.write_all(head.as_bytes()).await.is_err() {
                flag.store(true, Ordering::SeqCst);
                continue;
            }
            let frame = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"x\"}}]}\n\n";
            loop {
                if sock.write_all(frame).await.is_err() {
                    flag.store(true, Ordering::SeqCst);
                    break;
                }
                tokio::task::yield_now().await;
            }
        }
    });
    (url, handle, closed)
}

fn chat_ctx() -> StreamPumpCtx {
    let (scope, vault, detector) = fresh_arcs();
    pump_ctx(Protocol::Chat, scope, vault, detector)
}

#[tokio::test]
async fn disconnect_aborts_upstream_read() {
    // 下游断开后外层循环须跳出，泵任务在有限时间内结束（中止上游读取）。
    let (url, server, _closed) = infinite_sse_server().await;
    let upstream = reqwest::Client::new()
        .get(&url)
        .send()
        .await
        .expect("回环上游须可达");
    let (tx, rx) = tokio::sync::mpsc::channel::<String>(64);
    let handle = spawn_stream_pump(upstream, tx, chat_ctx());
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(rx);
    let outcome = tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("断连后泵任务须在有限时间内结束（中止上游读取）");
    assert!(outcome.is_ok(), "泵任务不得 panic");
    server.abort();
}

#[tokio::test]
async fn disconnect_closes_upstream_connection() {
    // 断连回收泵任务后上游连接被关闭，mock 上游观察到写入失败。
    let (url, server, closed) = infinite_sse_server().await;
    let upstream = reqwest::Client::new()
        .get(&url)
        .send()
        .await
        .expect("回环上游须可达");
    let (tx, rx) = tokio::sync::mpsc::channel::<String>(64);
    let handle = spawn_stream_pump(upstream, tx, chat_ctx());
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(rx);
    tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("断连后泵任务须结束")
        .expect("泵任务不得 panic");
    let observed = tokio::time::timeout(Duration::from_secs(2), async {
        while !closed.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(
        observed.is_ok(),
        "断连后上游连接须被关闭（mock 观察到写入失败）"
    );
    server.abort();
}

#[tokio::test]
async fn disconnect_terminal_exactly_once() {
    // 正常收尾：Chat 终端恰一。
    let sse = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"}}]}\n\n".to_vec();
    let (url, server) = loopback_server(200, "text/event-stream", sse).await;
    let upstream = reqwest::Client::new()
        .get(&url)
        .send()
        .await
        .expect("回环上游须可达");
    let (outcome, frames) = collect_pump(upstream, chat_ctx()).await;
    assert!(outcome.terminal_injected, "正常收尾须有终端");
    assert_eq!(
        block_inject::terminal_count(&frames, "chat"),
        1,
        "正常收尾终端恰一"
    );
    server.abort();

    // 断连即中止：下游在终端前断开，泵任务结束且已收帧无重复终端。
    let sse2 = b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"a\"}}]}\n\ndata: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"b\"}}]}\n\ndata: [DONE]\n\n".to_vec();
    let (url2, server2) = loopback_server(200, "text/event-stream", sse2).await;
    let upstream2 = reqwest::Client::new()
        .get(&url2)
        .send()
        .await
        .expect("回环上游须可达");
    let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(64);
    let handle = spawn_stream_pump(upstream2, tx, chat_ctx());
    let mut frames = Vec::new();
    if let Ok(Some(f)) = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await {
        frames.push(f);
    }
    drop(rx);
    tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("断连后泵任务须在规定时间内结束")
        .expect("泵任务不得 panic");
    assert!(
        block_inject::terminal_count(&frames, "chat") <= 1,
        "断连不得产生重复终端: {frames:?}"
    );
    server2.abort();
}

#[tokio::test]
async fn responses_error_send_failure_records_client_aborted() {
    use crate::{
        handler::llm::trace::{RequestTrace, StreamLog},
        service::request_log::{RequestFilter, RequestLog, StreamLifecycle},
    };

    let sse = b"data: {\"type\":\"error\",\"error\":{\"message\":\"boom\"}}\n\n".to_vec();
    let (url, server) = loopback_server(200, "text/event-stream", sse).await;
    let upstream = reqwest::Client::new()
        .get(&url)
        .send()
        .await
        .expect("回环上游须可达");
    let (scope, vault, detector) = fresh_arcs();
    let mut ctx = pump_ctx(Protocol::Responses, scope, vault, detector);
    let dir = std::env::temp_dir().join(format!(
        "veil-abort-row-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).ok();
    let log = Arc::new(RequestLog::new(dir.join("metrics.sqlite"), true, 0));
    let lifecycle = Arc::new(StreamLifecycle::new());
    ctx.stream_log = Some(StreamLog {
        guard: log.stream_guard_with_lifecycle(
            RequestTrace::new(
                "req-responses-abort".to_string(),
                Protocol::Responses,
                None,
                false,
                std::time::Instant::now(),
            )
            .into_row(),
            Arc::clone(&lifecycle),
        ),
        request_log: Arc::clone(&log),
        upstream_status: 200,
        lifecycle,
    });
    let (tx, rx) = tokio::sync::mpsc::channel::<String>(1);
    drop(rx);
    let handle = spawn_stream_pump(upstream, tx, ctx);
    tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("下游已关闭时泵须收尾")
        .expect("泵任务不得 panic");
    log.flush_blocking().expect("刷盘");
    let page = log.query(&RequestFilter::default()).expect("查询");
    assert_eq!(page.total, 1, "须落一行");
    assert_eq!(
        page.rows[0].error_kind.as_deref(),
        Some("client_aborted"),
        "Responses error 合成帧发送失败须记中断"
    );
    assert_eq!(log.aborted_total(), 1);
    server.abort();
    std::fs::remove_dir_all(&dir).ok();
}

fn auto_slot() -> (
    Arc<ConversationAutoRegistry>,
    Arc<AutoRequestSlot>,
    ConversationAutoKey,
) {
    let registry = Arc::new(ConversationAutoRegistry::new(
        30,
        1024,
        Arc::new(GatewayMetrics::default()),
    ));
    let key = ConversationAutoKey {
        peer: "127.0.0.1:42001".parse().expect("地址合法"),
        ingress_port: Some(8877),
    };
    let slot = Arc::new(AutoRequestSlot::new(registry.clone(), key));
    (registry, slot, key)
}

#[tokio::test]
async fn pump_normal_finish_completes_auto_guard() {
    let (registry, slot, key) = auto_slot();
    let guard = AutoCompletionGuard::new(Arc::clone(&slot));
    let _id = slot.resolve().expect("首请求须生成 id");
    assert_eq!(registry.in_flight_for(key), 1);
    let sse =
        b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"}}]}\n\ndata: [DONE]\n\n"
            .to_vec();
    let (url, server) = loopback_server(200, "text/event-stream", sse).await;
    let upstream = reqwest::Client::new()
        .get(&url)
        .send()
        .await
        .expect("回环上游须可达");
    let mut ctx = chat_ctx();
    ctx.auto_guard = Some(guard);
    let (_outcome, _frames) = collect_pump(upstream, ctx).await;
    assert_eq!(registry.in_flight_for(key), 0, "正常 finish 须完成守卫");
    let next = Arc::new(AutoRequestSlot::new(registry.clone(), key));
    let next_guard = AutoCompletionGuard::new(Arc::clone(&next));
    assert!(next.resolve().is_some(), "完成后窗口内须可复用");
    assert_eq!(registry.in_flight_for(key), 1, "旧守卫不得重复扣减");
    next_guard.complete();
    assert_eq!(registry.in_flight_for(key), 0);
    server.abort();
}

#[tokio::test]
async fn pump_client_abort_completes_auto_guard() {
    let (registry, slot, key) = auto_slot();
    let guard = AutoCompletionGuard::new(Arc::clone(&slot));
    let _id = slot.resolve().expect("首请求须生成 id");
    let (url, server, _closed) = infinite_sse_server().await;
    let upstream = reqwest::Client::new()
        .get(&url)
        .send()
        .await
        .expect("回环上游须可达");
    let (tx, rx) = tokio::sync::mpsc::channel::<String>(64);
    let mut ctx = chat_ctx();
    ctx.auto_guard = Some(guard);
    let handle = spawn_stream_pump(upstream, tx, ctx);
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(rx);
    let outcome = tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("断连后泵任务须结束");
    assert!(outcome.is_ok(), "泵任务不得 panic");
    assert_eq!(registry.in_flight_for(key), 0, "客户端中断须完成守卫");
    server.abort();
}

#[tokio::test]
async fn pump_abort_drop_fallback_completes_auto_guard() {
    let (registry, slot, key) = auto_slot();
    let guard = AutoCompletionGuard::new(Arc::clone(&slot));
    let _id = slot.resolve().expect("首请求须生成 id");
    let (url, server, _closed) = infinite_sse_server().await;
    let upstream = reqwest::Client::new()
        .get(&url)
        .send()
        .await
        .expect("回环上游须可达");
    let (tx, rx) = tokio::sync::mpsc::channel::<String>(64);
    let mut ctx = chat_ctx();
    ctx.auto_guard = Some(guard);
    let handle = spawn_stream_pump(upstream, tx, ctx);
    tokio::time::sleep(Duration::from_millis(100)).await;
    handle.abort();
    let _ = handle.await;
    assert_eq!(registry.in_flight_for(key), 0, "abort Drop 兜底须完成守卫");
    drop(rx);
    server.abort();
}

//! 流泵收尾——`terminal::finalize` 调用 + 指标记录 + `PumpOutcome`。

use {
    super::{
        super::{PumpOutcome, event::now_secs},
        event_loop::PumpEnd,
        setup::{PumpEnv, PumpLoopState},
        terminal::{self, TerminalCtx},
    },
    crate::service::{
        metrics::ChatRecord,
        request_log::{CLIENT_ABORTED_KIND, StreamOutcome},
        sse::{SseParser, TruncatedMode},
    },
    std::sync::atomic::Ordering,
};

/// 收尾薄层——终结合成、指标记录与 `PumpOutcome` 组装（行为不变）。
pub(super) async fn finish(
    env: &PumpEnv,
    mut state: PumpLoopState,
    parser: &mut SseParser,
    end: PumpEnd,
) -> PumpOutcome {
    let transport_error = end.transport_error;
    let blocked_index = terminal::finalize(TerminalCtx {
        protocol: env.protocol,
        conv_id: &state.conv_id,
        stream_model: state.stream_model.as_deref(),
        transport_error,
        chat_finish_seen: state.chat_finish_seen,
        responses_seq_cursor: state.responses_seq_cursor,
        terminator: &mut state.terminator,
        forwarded: &mut state.forwarded,
        pending_tool_frames: &mut state.pending_tool_frames,
        metrics: &env.metrics,
        agg: &mut state.agg,
        pump_tx: &env.pump_tx,
        resp_scope: &env.resp_scope,
        resp_vault: &env.resp_vault,
        parser,
        meta: &mut state.meta,
        carry: &mut state.carry,
        hold: &mut state.hold,
        audit_sink: env.audit_sink.as_ref(),
        audit_mode: env.audit_mode,
        audit_policy: env.audit_policy.as_ref(),
        approval_whitelist: env.approval_whitelist.as_slice(),
        audit_pending: &env.audit_pending,
        ttft: &env.ttft,
        lifecycle: &env.lifecycle,
    })
    .await;
    if let Some(guard) = &env.auto_guard {
        guard.complete();
    }
    env.hold_gate.store(false, Ordering::Relaxed);
    // 会话捕获的**一次性**收尾计数（每响应至多一次，且与 writeback miss 互斥）。
    // 仅「非截断 + 无传输错误 + 无 hold 阻断 + 上游 2xx」的干净完成才计数：
    // 截断/中断流 MUST NOT 计 `conversation_writeback_miss`（design D8 边界）。
    let upstream_status = env
        .stream_log
        .as_ref()
        .map_or(200u16, |log| log.upstream_status);
    // 中断判定同时看泵内发送失败与共享关闭位：响应体先 drop `rx`、后 drop 回收
    // 守卫，`send` 失败可能早于 `downstream_closed` 置位，单看共享位会漏判。
    let client_aborted = !env.lifecycle.natural_end()
        && (end.downstream_abort || env.lifecycle.downstream_closed() || env.pump_tx.is_closed());
    let clean_completion = !transport_error
        && !client_aborted
        && state.meta.truncated_mode.is_none()
        && !state.audit_hold_overflow;
    if clean_completion {
        state.capture.finish(
            env.resp_scope.as_ref(),
            env.protocol,
            upstream_status,
            &env.metrics,
        );
    }
    let counted = !client_aborted
        && env.admin_metrics.record_chat(ChatRecord {
            protocol: env.protocol,
            model: state.stream_model.as_deref().unwrap_or(""),
            latency_ms: env.req_start.elapsed().as_millis() as u64,
            usage: state.stream_usage.as_ref(),
            truncated_mode: state.meta.truncated_mode.as_ref().map(|m| m.as_str()),
            is_precise: env.sqlite_precise,
            ts_secs: now_secs(),
        });
    let tally = env.redaction_tally;
    env.admin_metrics.record_aux_counts_extended(
        env.protocol,
        now_secs(),
        tally.pii_hits,
        tally.pii_miss,
        tally.cred_hits,
        u64::from(state.terminator.audit_blocked()),
    );
    record_request_row(env, &state, counted, client_aborted);
    PumpOutcome {
        forwarded: state.forwarded,
        block_injected: state.terminator.block_injected(),
        terminal_injected: state.meta.terminal_injected,
        blocked_index,
    }
}

/// 流式请求的「恰好一行」落点（design §1.2）：真实上游状态 + 终态字段一次补全，
/// 由 [`StreamGuard::finish`] 取走待写行后交 `RequestLog::record`（幂等，只写一行）。
/// `counted` 取 `record_chat` 返回值——与 KPI `requests` 按构造同集合（design §2）。
fn record_request_row(env: &PumpEnv, state: &PumpLoopState, counted: bool, client_aborted: bool) {
    let Some(log) = env.stream_log.as_ref() else {
        return;
    };
    // 审计 hold 缓冲超限是「阻断非截断」：`truncated_mode` 保持 `None`（不污染
    // 截断指标），改由 `error_kind` 让该失败在 `/_admin/requests` 可见。
    // 上游 4xx/5xx 的真实状态分类优先（那才是根因）。
    let overflow_kind = state.audit_hold_overflow.then_some("audit_hold_overflow");
    let outcome = StreamOutcome {
        // 中断行沿用既有契约：状态为空；正常行照抄上游状态。
        status: (!client_aborted).then_some(log.upstream_status),
        error_kind: (log.upstream_status >= 400)
            .then_some("upstream_status")
            .or(overflow_kind)
            .or(client_aborted.then_some(CLIENT_ABORTED_KIND)),
        upstream_id: state.stream_first_id.as_deref(),
        finish_reason: state.stream_finish_reason.as_deref(),
        // 中断行与 Drop 兜底行对齐：客户端中断不是上游截断，不落截断观测。
        truncated_mode: if client_aborted {
            None
        } else {
            state
                .meta
                .truncated_mode
                .as_ref()
                .map(TruncatedMode::as_str)
        },
        usage: state.stream_usage.as_ref(),
        latency_ms: Some(env.req_start.elapsed().as_millis() as u64),
        ttft_ms: env.ttft.first_ms(),
        counted_metrics: Some(counted),
    };
    if let Some(row) = log.guard.finish(&outcome) {
        if client_aborted {
            log.guard.note_aborted();
        }
        log.request_log.record(row);
    }
}

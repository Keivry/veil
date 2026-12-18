//! 流泵 setup——`StreamPumpCtx` 解构、循环可变状态聚合与只读依赖装配。

use {
    super::{
        super::{
            RequestCtx,
            StreamPumpCtx,
            carry::TokenCarry,
            toolbuf::{PendingToolFrame, clamp_pump_limits},
            ttft::TtftTracker,
        },
        terminator::StreamTerminator,
    },
    crate::{
        approval::PendingApprovals,
        config::AuditMode,
        service::{
            audit::{AuditHold, AuditPolicy, AuditSink, RequestKeepalive},
            credential_vault::CredentialVault,
            llm_gateway::{self, GatewayMetrics, Protocol},
            metrics::MetricsStore,
            redaction::{Scope, leaf::RedactionTally},
            request_log::StreamLifecycle,
            sse::{Speed, SseParser, StreamMeta},
        },
    },
    std::{
        sync::{Arc, atomic::AtomicBool},
        time::Instant,
    },
};

/// 单事件处理的只读依赖与出口通道（setup 装配，主循环/单事件处理共享）。
pub(super) struct PumpEnv {
    pub protocol: Protocol,
    pub resp_scope: Arc<Scope>,
    pub resp_vault: Arc<CredentialVault>,
    pub audit_mode: AuditMode,
    pub audit_policy: Arc<AuditPolicy>,
    pub approval_whitelist: Vec<String>,
    pub audit_sink: Arc<AuditSink>,
    pub metrics: Arc<GatewayMetrics>,
    pub admin_metrics: Arc<MetricsStore>,
    pub sqlite_precise: bool,
    pub req_start: Instant,
    pub audit_pending: Arc<PendingApprovals>,
    pub pump_tx: tokio::sync::mpsc::Sender<String>,
    pub speed: Speed,
    pub hold_gate: Arc<AtomicBool>,
    /// 请求侧 `model`，流式响应帧缺失有效 model 时回退分桶。
    pub req_model: String,
    /// 请求侧三项脱敏计数（收尾 `record_aux_counts_extended` 只读）。
    pub redaction_tally: RedactionTally,
    /// 保活任务句柄（持有即存活），仅供生命周期持有。
    pub _keepalive: RequestKeepalive,
    /// 请求日志落行凭据（`None` = 单测直调泵，不落行）。
    pub stream_log: Option<crate::handler::llm::trace::StreamLog>,
    /// 与守卫/响应体共享的生命周期位（自然终点判定）。
    pub lifecycle: Arc<StreamLifecycle>,
    /// 首 token 时延采样（首个内容帧真正下行时定格）。
    pub ttft: TtftTracker,
    /// `$conversation-auto` 请求级完成守卫。
    pub auto_guard: Option<crate::service::session_identity::AutoCompletionGuard>,
}

/// 循环可变状态（setup 构造，主循环与单事件处理共享）。
pub(super) struct PumpLoopState {
    pub conv_id: Option<String>,
    pub stream_first_id: Option<String>,
    pub stream_model: Option<String>,
    /// 响应帧是否已提供有效 model（用于请求侧 model 回退判定）。
    pub stream_model_from_resp: bool,
    pub stream_usage: Option<llm_gateway::Usage>,
    pub hold: AuditHold,
    pub carry: TokenCarry,
    pub pending_tool_frames: Vec<PendingToolFrame>,
    pub meta: StreamMeta,
    pub agg: String,
    pub forwarded: usize,
    /// 终端状态机（`StreamTerminator` 为终端状态**唯一所有者**，取代此前 7 枚
    /// 散落 bool：`any_frame_sent`/`terminated`/`rejected_sticky`/`block_injected`/
    /// `audit_blocked`/`terminal_sent`/`responses_failed_sent`），经访问器/变更器读写。
    /// `decide.rs`/`event.rs` 中的同名项为**纯函数入参**，不构成第二份状态。
    pub terminator: StreamTerminator,
    /// Responses「已见上游序号上界」游标（仅 Responses 帧更新；
    /// 缺 `sequence_number` 不推进、回退忽略），供阻断/截断合成取 `base = max + 1`。
    pub responses_seq_cursor: Option<u64>,
    /// Chat 已见非空 `finish_reason`（干净收尾信号）。
    pub chat_finish_seen: bool,
    /// 流内首个结束原因（Chat `finish_reason` / Anthropic `stop_reason` /
    /// Responses `incomplete_details.reason`），供请求日志落行。
    pub stream_finish_reason: Option<String>,
    /// 本流是否因审计 hold 缓冲超限被 fail-closed 阻断（`audit-hold-overflow`）。
    ///
    /// 阻断不属截断，故不写 `truncated_mode`（`阻断非截断` 不变量）；改由请求行
    /// `error_kind = "audit_hold_overflow"` 承载，使 `/_admin/requests` 可见。
    pub audit_hold_overflow: bool,
    /// 响应级捕获状态（别名绑定 + 每响应至多一次的 miss 计数）；
    /// 一次性计数在 `finish.rs` 收尾完成（截断流不计写回失败）。
    pub capture: crate::service::redaction::CaptureTracker,
}

/// setup 构造器——解构 `StreamPumpCtx`，钳位配置，装配环境、循环状态与解析器。
pub(super) fn setup(
    ctx: StreamPumpCtx,
    tx: tokio::sync::mpsc::Sender<String>,
) -> (PumpEnv, PumpLoopState, SseParser) {
    let StreamPumpCtx {
        req,
        hold_max,
        hold_max_frames,
        sse_frame_hard_bytes,
        init_conv,
        req_model,
        stream_log,
        auto_guard,
    } = ctx;
    let lifecycle = stream_log.as_ref().map_or_else(
        || Arc::new(StreamLifecycle::new()),
        |log| Arc::clone(&log.lifecycle),
    );
    let RequestCtx {
        protocol,
        scope: resp_scope,
        vault: resp_vault,
        detector: _,
        audit_mode,
        audit_policy,
        approval_whitelist,
        audit_sink,
        gateway_metrics: metrics,
        admin_metrics,
        sqlite_precise,
        req_start,
        pending: audit_pending,
        normalized_out: _,
        redact_only: _,
        redaction_tally,
    } = req;
    let hold_max = clamp_pump_limits(hold_max);
    let speed = if matches!(audit_mode, AuditMode::Off) {
        Speed::Fast
    } else {
        Speed::Slow
    };
    let hold_gate = Arc::new(AtomicBool::new(false));
    let keepalive = RequestKeepalive::spawn_gated(tx.clone(), hold_gate.clone());
    let state = PumpLoopState {
        conv_id: init_conv.clone(),
        stream_first_id: init_conv,
        stream_model: None,
        stream_model_from_resp: false,
        stream_usage: None,
        hold: AuditHold::with_limits(hold_max, hold_max_frames),
        carry: TokenCarry::new(),
        pending_tool_frames: Vec::new(),
        meta: StreamMeta::default(),
        agg: String::new(),
        forwarded: 0,
        terminator: StreamTerminator::new(),
        responses_seq_cursor: None,
        chat_finish_seen: false,
        stream_finish_reason: None,
        audit_hold_overflow: false,
        capture: crate::service::redaction::CaptureTracker::default(),
    };
    let env = PumpEnv {
        protocol,
        resp_scope,
        resp_vault,
        audit_mode,
        audit_policy,
        approval_whitelist,
        audit_sink,
        metrics,
        admin_metrics,
        sqlite_precise,
        req_start,
        audit_pending,
        pump_tx: tx,
        speed,
        hold_gate,
        req_model,
        redaction_tally,
        _keepalive: keepalive,
        stream_log,
        lifecycle,
        ttft: TtftTracker::new(req_start),
        auto_guard,
    };
    (env, state, SseParser::with_hard_bytes(sse_frame_hard_bytes))
}

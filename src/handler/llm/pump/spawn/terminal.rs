//! 流泵终止收尾（自 `spawn.rs` 拆出）：截断丢弃、残余分类、断流终端
//! 与真空流最小终止合成。帧循环主体留在 `spawn.rs`，此处仅收尾，行为不变。

use {
    super::{
        super::{
            super::protocol_header_value,
            carry::TokenCarry,
            decide,
            event::{record_emitted_events, should_synthesize_empty_stream},
            synth_flush::midstream_terminal,
            ttft::{TtftTracker, carries_output_token},
        },
        frames::{FrameSink, RestoredFrame, emit_restored_json_frame, residual_frame_payload},
        release::{self, ReleaseCtx},
        terminator::{StreamTerminator, TerminalPlan},
    },
    crate::{
        approval::{PendingApprovals, PendingRecord},
        config::AuditMode,
        service::{
            audit::{self, AuditHold, AuditPolicy, AuditSink},
            credential_vault::CredentialVault,
            llm_gateway::{self, GatewayMetrics, Protocol},
            redaction::Scope,
            sse::{SseParser, StreamMeta, set_truncated},
        },
    },
};

/// 收尾上下文：帧循环可变状态与只读依赖经借用传入，避免跨模块可变借用 churn。
pub(super) struct TerminalCtx<'a> {
    pub protocol: Protocol,
    pub conv_id: &'a Option<String>,
    /// 流式回显模型（阻断/截断/真空合成帧回显，缺失归 `unknown_model`）。
    pub stream_model: Option<&'a str>,
    pub transport_error: bool,
    /// Chat 干净收尾（已见非空 `finish_reason`），断流终端不记 open_ended。
    pub chat_finish_seen: bool,
    /// Responses 上游序号上界游标（阻断 7 帧序列与截断单帧的 base 来源）。
    pub responses_seq_cursor: Option<u64>,
    /// 终端状态机（取代 `terminal_sent`/`block_injected`/`any_frame_sent` 借用字段）。
    pub terminator: &'a mut StreamTerminator,
    pub forwarded: &'a mut usize,
    pub pending_tool_frames: &'a mut Vec<super::super::toolbuf::PendingToolFrame>,
    pub metrics: &'a GatewayMetrics,
    pub agg: &'a mut String,
    pub pump_tx: &'a tokio::sync::mpsc::Sender<String>,
    pub resp_scope: &'a Scope,
    pub resp_vault: &'a CredentialVault,
    pub parser: &'a mut SseParser,
    pub meta: &'a mut StreamMeta,
    pub carry: &'a mut TokenCarry,
    /// 终端最终审计的持仓（清除前对未判定 tool 参数恰一次幂等审计）。
    pub hold: &'a mut AuditHold,
    pub audit_sink: &'a AuditSink,
    pub audit_mode: AuditMode,
    pub audit_policy: &'a AuditPolicy,
    pub approval_whitelist: &'a [String],
    pub audit_pending: &'a PendingApprovals,
    /// 首 token 时延采样（收尾滞留帧/合成帧同样可能是首帧）。
    pub ttft: &'a TtftTracker,
    /// 与守卫/响应体共享的生命周期位：收尾发送成功即自然终点，失败即下游关闭。
    pub lifecycle: &'a crate::service::request_log::StreamLifecycle,
}

pub(super) async fn finalize(ctx: TerminalCtx<'_>) -> Option<u32> {
    let TerminalCtx {
        protocol,
        conv_id,
        stream_model,
        transport_error,
        chat_finish_seen,
        responses_seq_cursor,
        terminator,
        forwarded,
        pending_tool_frames,
        metrics,
        agg,
        pump_tx,
        resp_scope,
        resp_vault,
        parser,
        meta,
        carry,
        hold,
        audit_sink,
        audit_mode,
        audit_policy,
        approval_whitelist,
        audit_pending,
        ttft,
        lifecycle,
    } = ctx;

    // 截断未完成 tool 分片信息（清除前捕获，供审计/告警；不含参数明文）。
    let truncated_tool_dropped = !pending_tool_frames.is_empty();
    let truncated_count = pending_tool_frames.len() as u64;
    let truncated_slots: Vec<u32> = {
        let mut v: Vec<u32> = pending_tool_frames
            .iter()
            .flat_map(|frame| frame.buckets.iter().copied())
            .collect();
        v.sort_unstable();
        v.dedup();
        v
    };

    // 终端最终审计（恰一次幂等）——清除持仓/收尾前对未判定 tool 参数
    // 执行评估：截断/未完成或晚到分片在此被审且 `block` 模式阻断；已判定参数
    // 已由流内 `release_audited` 移出持仓，空持仓天然 no-op，不重复评估。
    let mut blocked_index: Option<u32> = None;
    if !matches!(audit_mode, AuditMode::Off) && !hold.is_rejected() {
        let mut blocked = false;
        for (idx, name, args) in hold.tool_triples() {
            match audit_sink
                .evaluate_and_record(
                    audit_mode,
                    &name,
                    &args,
                    audit_policy,
                    approval_whitelist,
                    Some(protocol_header_value(protocol)),
                )
                .await
            {
                audit::AuditVerdict::Block { .. } => {
                    hold.mark_rejected();
                    blocked_index = Some(idx);
                    blocked = true;
                    break;
                }
                audit::AuditVerdict::NeedApproval { reason, summary } => {
                    audit_pending.insert(PendingRecord::new(
                        &format!("audit-hold-{idx}-{name}"),
                        &format!("{reason}: {summary}"),
                    ));
                }
                audit::AuditVerdict::Allow => {}
            }
        }
        // pending 槽终端最终审计（done 槽在前、pending 槽在后）——
        // 门控 `protocol.is_responses() && !hold.is_rejected()`；verdict 处置与
        // 上方 done 循环逐字一致（`blocked_index` 取该 triple 自身 `output_index`）。
        // 无截断的清理完成流已在全局完成臂 `release_pending_audited()` 释放，此处
        // 集合为空天然 no-op，同一槽 SHALL NOT 被二次审计。
        if !blocked && protocol.is_responses() && !hold.is_rejected() {
            for (idx, name, args) in hold.responses_pending_triples() {
                match audit_sink
                    .evaluate_and_record(
                        audit_mode,
                        &name,
                        &args,
                        audit_policy,
                        approval_whitelist,
                        Some(protocol_header_value(protocol)),
                    )
                    .await
                {
                    audit::AuditVerdict::Block { .. } => {
                        hold.mark_rejected();
                        blocked_index = Some(idx);
                        blocked = true;
                        break;
                    }
                    audit::AuditVerdict::NeedApproval { reason, summary } => {
                        audit_pending.insert(PendingRecord::new(
                            &format!("audit-hold-{idx}-{name}"),
                            &format!("{reason}: {summary}"),
                        ));
                    }
                    audit::AuditVerdict::Allow => {}
                }
            }
        }
        if blocked {
            agg.clear();
            pending_tool_frames.clear();
            // 收敛：`metrics` 保持现状 `None`；计数无 `add_sse_event`；
            // Block commit 无条件置终端/阻断位并回填 `mark_terminal`（现状 :153/:171）。
            if let TerminalPlan::Frames { kind, frames, .. } = terminator.plan_block(
                protocol,
                "audit-policy-block",
                conv_id.as_deref(),
                stream_model.unwrap_or(""),
                blocked_index.unwrap_or(0),
                responses_seq_cursor,
                None,
            ) {
                let mut delivered = true;
                for f in frames {
                    if pump_tx.send(f).await.is_err() {
                        delivered = false;
                        lifecycle.mark_downstream_closed();
                    }
                }
                if delivered {
                    lifecycle.mark_natural_end();
                }
                terminator.commit(meta, kind, true, true);
            } else {
                // 已终端后收尾审计命中 Block——不注入第二终端，但保留
                // 阻断语义与观测（warn 不含明文/token；audit_blocks 经 audit_blocked）。
                terminator.note_terminal_reject_block();
                tracing::warn!(
                    protocol = protocol_header_value(protocol),
                    "已终端流收尾审计命中 Block，不注入第二终端（保留阻断语义与计数）"
                );
            }
        } else {
            hold.release_audited();
        }
    }

    // 截断丢弃未完成 tool 分片（缓冲帧永不透传下游），
    // 记 `truncated_tool_dropped` + warn（含槽号/分片数，不含参数明文）并经审计
    // sink 记录「截断未完成」事件；终端策略统一交下方收尾路径。
    if truncated_tool_dropped {
        pending_tool_frames.clear();
        metrics.record_truncated_tool_dropped(truncated_count);
        tracing::warn!(
            slots = ?truncated_slots,
            frames = truncated_count,
            "LLM 截断丢弃残缺 tool 分片（不含参数明文）"
        );
        audit_sink.admin().push_event(
            "audit",
            &format!(
                "truncated unfinished tool: slots={truncated_slots:?} frames={truncated_count}"
            ),
            Some(protocol_header_value(protocol).to_string()),
        );
    }
    let stream_truncated = transport_error || truncated_tool_dropped;
    // carry 残段回吐期间是否出现过承载生成 token 文本的帧（TTFT 定格依据；
    // 工具参数/签名等残段不算）。留到下方 `agg` flush 时一次性定格。
    let mut carry_carried_token = false;
    // 正常结束（Chat 已见 finish_reason 的干净 EOF）前 fail-open 回吐 carry 残段；
    // 截断/上游错误维持 fail-closed 剥离（下方 `carry.drain()` 丢弃载荷）。
    if !stream_truncated && chat_finish_seen {
        let residuals = carry.drain();
        if !residuals.is_empty() {
            let ctx = ReleaseCtx {
                protocol,
                id: conv_id.as_deref(),
                model: stream_model,
            };
            for residual in &residuals {
                if let Some((prefix, data)) =
                    release::release_frame(&ctx, &residual.path, &residual.literal)
                {
                    // fix 3：与 `release_carry_residual` 同口径——仅当合成残余帧
                    // 含完整 token 形态时经响应还原管线（部分前缀逐字节回吐），
                    // 守卫失败回退占位符帧。
                    let restored =
                        if crate::service::redaction::leaf::scan_token_forms(&data).is_empty() {
                            data.clone()
                        } else {
                            resp_scope
                                .restore_response_with_spans_json(resp_vault, &data)
                                .0
                        };
                    let _ = emit_restored_json_frame(
                        &mut FrameSink { agg: &mut *agg },
                        RestoredFrame {
                            prefix: &prefix,
                            restored,
                            placeholder: &data,
                            placeholder_parsed: None,
                            json_aware: true,
                            feed: true,
                        },
                        metrics,
                    )
                    .await;
                    // 残段帧同样按唯一判据定格：Chat 工具形参/Anthropic 签名等
                    // 非生成文本残段不构成首个可见 token。
                    carry_carried_token |= crate::service::json_walk::jloads(&data)
                        .ok()
                        .is_some_and(|v| carries_output_token(protocol, &v));
                }
            }
        }
    }
    if !agg.is_empty() {
        record_emitted_events(metrics, agg);
        // 此处 `agg` = 主循环未达攒批边界的真实内容帧（入队时已定格 pending）
        // + 刚回吐的 carry 残段。只有后者才可能漏记，且仅当它承载生成 token 文本；
        // 纯簿记滞留帧（`finish_reason` 块 / `[DONE]`）不得伪造 TTFT。
        if carry_carried_token {
            ttft.note_content();
        }
        let sent = pump_tx.send(std::mem::take(agg)).await.is_ok();
        if sent {
            ttft.note_sent();
            if terminator.terminal_sent() {
                lifecycle.mark_natural_end();
            }
        } else {
            lifecycle.mark_downstream_closed();
        }
        *forwarded += 1;
        terminator.note_frame_sent();
    }
    let residual = parser.residual_json_aware();
    // 残余分类 + 半帧丢弃——BOM/`[DONE]`/空白/半帧/非 JSON 一律
    // 丢弃；仅完整 JSON 载荷（已剥 `data:` 前缀）才放行，杜绝二次加前缀转发。
    if let Some(payload) = residual_frame_payload(&residual) {
        // 残余帧由 `residual_frame_payload` 保证为完整 JSON，还原须走
        // `_json` 变体（按深度转义）——明文含 `"`/`\`/控制字符时仍为合法 JSON，
        // 与正常帧（`event_loop.rs` 两处）同口径；逐字插入变体会破帧。
        let (restored, _spans) = resp_scope.restore_response_with_spans_json(resp_vault, &payload);
        if !restored.is_empty() {
            // 残余帧与正常帧共用 `emit_restored_json_frame`（守卫失败
            // 回退占位符帧），消除残余路径缺守卫的回退缺口。
            let _ = emit_restored_json_frame(
                &mut FrameSink { agg: &mut *agg },
                RestoredFrame {
                    prefix: "",
                    restored,
                    placeholder: &payload,
                    placeholder_parsed: None,
                    json_aware: true,
                    feed: true,
                },
                metrics,
            )
            .await;
            if !agg.is_empty() {
                // 残余帧同样按唯一判据定格（簿记帧残余不得伪造 TTFT）。
                if carries_output_token(
                    protocol,
                    &crate::service::json_walk::jloads(&payload).unwrap_or_default(),
                ) {
                    ttft.note_content();
                }
                if pump_tx.send(std::mem::take(agg)).await.is_ok() {
                    ttft.note_sent();
                    if terminator.terminal_sent() {
                        lifecycle.mark_natural_end();
                    }
                } else {
                    lifecycle.mark_downstream_closed();
                }
                terminator.note_frame_sent();
            }
        }
    }
    // 统一断流终端收尾（合并既有 `finish_reason` 补发与截断合成，
    // 消除 `truncated_mode_set` 条件竞态）：未终端、未阻断且已发帧时按协议注入；
    // 真空流（零帧零残余）交下方空流守门补最小终止。
    if decide::should_apply_midstream_terminal(
        protocol,
        terminator.terminal_sent(),
        terminator.block_injected(),
        terminator.any_frame_sent(),
        stream_truncated,
    ) {
        // 收敛：终端帧选择迁入 `plan_midstream`（`metrics` 供 Responses
        // 归档回退计数）；`None` 即未开放/已终端（幂等，调用点零动作）。
        if let TerminalPlan::Frames {
            kind,
            frames,
            truncated,
        } = terminator.plan_midstream(
            protocol,
            conv_id.as_deref(),
            stream_model.unwrap_or(""),
            protocol.is_chat() && chat_finish_seen,
            responses_seq_cursor,
            Some(metrics),
        ) {
            let mid =
                midstream_terminal(protocol, &frames, truncated, agg, pump_tx, metrics, ttft).await;
            *forwarded += mid.forwarded as usize;
            if mid.forwarded > 0 {
                terminator.note_frame_sent();
            }
            // 调用点按 plan 携带的观测落 `set_truncated`（口径不变）。
            if let Some(mode) = truncated {
                let _ = set_truncated(meta, protocol, mode, Some(metrics));
            }
            // 仅合成终端实际下行/收尾成立才置位（Chat/Responses 送成即标，
            // Anthropic 零合成帧按收尾成立计；下游早断 `frames_sent=false` 不置位）。
            // `delivered` 须以终端帧集非空为准，不用 `mid.forwarded`（其含
            // `flush_pre_terminal` 滞留帧，非终端帧）。
            let delivered = !frames.is_empty() && mid.terminal_sent;
            if delivered {
                lifecycle.mark_natural_end();
            }
            terminator.commit(meta, kind, mid.terminal_sent, delivered);
        }
    }
    // 空流合成守门以终端/任意帧状态位为准（残余 `send` 即记位），
    // 不依赖 `forwarded` 计数器；真空流（三位全假）仍合成三协议恰一终端帧。
    if should_synthesize_empty_stream(
        terminator.terminal_sent(),
        terminator.any_frame_sent(),
        terminator.block_injected(),
    ) {
        let proto_name = protocol_header_value(protocol);
        let tid = conv_id.clone().unwrap_or_else(|| {
            llm_gateway::resolve_conv_id(None, &serde_json::Value::Null, Some(metrics), "truncated")
                .0
        });
        // 收敛：真空流帧集与截断观测交 `plan_empty_stream`；无 `add_sse_event`
        // （不得新增）。空帧集（未知/非对话协议）仅落 `set_truncated`；
        // 非空帧集先 `commit` 再落对应 truncation。
        if let TerminalPlan::Frames {
            kind,
            frames,
            truncated,
        } = terminator.plan_empty_stream(proto_name, &tid, stream_model.unwrap_or(""))
        {
            if frames.is_empty() {
                if let Some(mode) = truncated {
                    let _ = set_truncated(meta, protocol, mode, Some(metrics));
                }
            } else {
                let mut delivered = true;
                for f in frames {
                    if pump_tx.send(f).await.is_err() {
                        delivered = false;
                        lifecycle.mark_downstream_closed();
                    }
                }
                if delivered {
                    lifecycle.mark_natural_end();
                }
                terminator.commit(meta, kind, true, true);
                if let Some(mode) = truncated {
                    let _ = set_truncated(meta, protocol, mode, Some(metrics));
                }
            }
        }
    }
    let _ = carry.drain();
    blocked_index
}

#[cfg(test)]
mod residual_tests {
    use {
        super::*,
        crate::handler::llm::tests::{collect_pump, fresh_arcs, loopback_server, pump_ctx},
    };

    #[tokio::test]
    async fn residual_frame_json_escape_restore() {
        // 残余帧还原走 `_json` 变体——明文含 `"`/`\` 时仍为合法 JSON
        // （逐字插入变体会破帧），还原值精确、下游无解析错误。
        // 授权前提：token 须由本请求脱敏实际产出（minted-set）方可还原——
        // 先注册再经请求侧脱敏产出（其返回值经残缺清理剥离 token，不消费）；
        // 未产出 token 会被按未授权剥离，本用例即无从还原。
        let (scope, vault, detector) = fresh_arcs();
        let secret = "a\"b\\c";
        let token = vault.register(secret).expect("注册恒成功");
        let _ = scope.redact_request_plain(&vault, &detector, secret).await;
        let body =
            format!("data: {{\"type\":\"response.output_text.delta\",\"delta\":\"{token}\"}}")
                .into_bytes();
        let (url, server) = loopback_server(200, "text/event-stream", body).await;
        let upstream = reqwest::Client::new()
            .get(&url)
            .send()
            .await
            .expect("回环上游须可达");
        let ctx = pump_ctx(Protocol::Responses, scope, vault, detector);
        let (_outcome, frames) = collect_pump(upstream, ctx).await;
        server.abort();
        let payload = frames
            .iter()
            .flat_map(|f| f.lines())
            .filter_map(|l| l.strip_prefix("data: "))
            .find(|p| p.contains("output_text.delta"))
            .expect("残余帧须送达下游");
        let v: serde_json::Value = serde_json::from_str(payload).expect("残余还原后须为合法 JSON");
        assert_eq!(v["delta"], secret, "明文须按 JSON 转义精确还原: {payload}");
    }
}

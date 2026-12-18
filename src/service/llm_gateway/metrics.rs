//! 网关度量与固定键原子计数（自 `mod.rs` 拆出；触 800 红线后按模块
//! 外迁模板拆分，结构/方法/注释逐字搬移、语义不变）。

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// 固定键原子计数：已知键编译期枚举，热路径无锁写入；未知键归 `other`
/// 桶并每进程仅告警一次（不静默丢失，也不无限刷屏）。
#[derive(Debug)]
struct KeyedCounters<const N: usize> {
    keys: [&'static str; N],
    counts: [AtomicU64; N],
    other: AtomicU64,
    other_warned: AtomicBool,
}

impl<const N: usize> KeyedCounters<N> {
    fn new(keys: [&'static str; N]) -> Self {
        Self {
            keys,
            counts: std::array::from_fn(|_| AtomicU64::new(0)),
            other: AtomicU64::new(0),
            other_warned: AtomicBool::new(false),
        }
    }

    fn record(&self, key: &str, n: u64) {
        if n == 0 {
            return;
        }
        match self.index_of(key) {
            Some(i) => {
                self.counts[i].fetch_add(n, Ordering::Relaxed);
            }
            None => {
                self.other.fetch_add(n, Ordering::Relaxed);
                if !self.other_warned.swap(true, Ordering::Relaxed) {
                    tracing::warn!(key = %key, "网关度量未知键归 other 桶（本进程仅提示一次）");
                }
            }
        }
    }

    fn get(&self, key: &str) -> u64 {
        match self.index_of(key) {
            Some(i) => self.counts[i].load(Ordering::Relaxed),
            None => self.other.load(Ordering::Relaxed),
        }
    }

    fn index_of(&self, key: &str) -> Option<usize> { self.keys.iter().position(|k| *k == key) }
}

pub(super) const LENIENT_TAIL_KEYS: [&str; 3] = ["chat/completions", "v1/messages", "v1/responses"];
/// 截断态白名单（四态，与 `sse::TruncatedMode` 四变体及 `aggregate::TRUNCATED_MODES` 同集）。
/// `pub(crate)`：四态落点行为测试需跨模块比对白名单。
pub(crate) const TRUNCATED_MODE_KEYS: [&str; 4] = [
    "silent_discard",
    "open_ended",
    "synthesized_failed",
    "upstream_error",
];

pub(super) const HOP_DIR_KEYS: [&str; 2] = ["upstream", "downstream"];
pub(super) const CONV_MISSING_KEYS: [&str; 5] = [
    "failed",
    "block",
    "truncated",
    "nondialog-stream",
    "nonstream-block",
];

#[derive(Debug)]
pub struct GatewayMetrics {
    lenient: KeyedCounters<3>,
    truncated: KeyedCounters<4>,
    hop_filtered: KeyedCounters<2>,
    conv_missing: KeyedCounters<5>,
    sse_events: AtomicU64,
    /// 截断丢弃的残缺 tool 分片帧数。
    truncated_tool_dropped: AtomicU64,
    /// 超长 SSE 行截断丢弃的尾部字节数（旧截断口径，生产恒 0，保留兼容）。
    truncated_line_dropped_bytes: AtomicU64,
    /// 超软限但完整交付的 SSE 帧字节数累计（`oversize` 观测口径）。
    oversize_frame_bytes: AtomicU64,
    /// 超软限但完整交付的 SSE 帧数累计。
    oversize_frames: AtomicU64,
    /// carry 条目上界（`PENDING_MAX_ENTRIES`）外的新候选因超限未持有的次数。
    carry_over_limit_dropped: AtomicU64,
    /// NonDialog 非对话臂透传次数（流量验证用）。
    nondialog_passthrough: AtomicU64,
    /// 非流还原破裂重试仍失败、回退上游原文的次数。
    restore_fallback: AtomicU64,
    /// Responses/Anthropic 终止判定 JSON 解析失败回退 contains 的次数。
    terminal_fallback: AtomicU64,
    /// 管理面限流条目超上限被驱逐的累计次数。
    admin_rate_evicted: AtomicU64,
    /// 上游响应体读取失败（`chunk()`/`bytes()` 报错）的累计次数。
    upstream_read_errors: AtomicU64,
    /// 会话作用域——`get_or_insert` 命中既有会话条目的复用次数。
    conversation_reuse: AtomicU64,
    /// 会话作用域——LRU 容量/空闲 TTL 淘汰的条目累计条数。
    conversation_eviction: AtomicU64,
    /// 会话作用域——会话键推导失败回退逐请求的次数（`request` 模式恒 0）。
    request_fallback: AtomicU64,
    /// `ConversationScopeStore` 缺失导致的回退次数（`conversation` 模式）。
    conversation_store_missing: AtomicU64,
    /// 显式会话键头存在但非法被静默丢弃的次数。
    conversation_header_invalid: AtomicU64,
    /// Responses 响应 id 缺失/为空的写回失败次数（仅真实写回失败）。
    conversation_writeback_miss: AtomicU64,
    /// 会话别名表——`upstream_id` 解析命中既有绑定的累计次数。
    session_alias_hit: AtomicU64,
    /// 会话别名表——同一 `upstream_id` 已绑定到不同 canonical 键、拒绝覆盖的次数
    /// （每响应内同一 `upstream_id` 至多计一次）。
    session_alias_conflict: AtomicU64,
    /// 会话别名表——达容量逐出最旧条目的累计次数。
    session_alias_evict: AtomicU64,
    /// 响应阶段拿到可用上游 id 但无 canonical 可绑定的累计次数（每响应至多一次）。
    session_bind_miss: AtomicU64,
    /// `$conversation` 实际展开为服务端锚点域分离 HMAC 的累计次数。
    session_outbound_hmac: AtomicU64,
    /// `$conversation-auto` 实际生成新自动会话 id 的累计次数（含全在途临时 id）。
    conversation_auto_generated: AtomicU64,
    /// `$conversation-auto` 复用所在 key 当前 id 的累计次数。
    conversation_auto_reused: AtomicU64,
    /// 需要自动兜底但 `ConnectInfo` 缺失而跳过的请求累计次数（每请求至多一次）。
    conversation_auto_skipped_missing_peer: AtomicU64,
}

impl Default for GatewayMetrics {
    fn default() -> Self {
        Self {
            lenient: KeyedCounters::new(LENIENT_TAIL_KEYS),
            truncated: KeyedCounters::new(TRUNCATED_MODE_KEYS),
            hop_filtered: KeyedCounters::new(HOP_DIR_KEYS),
            conv_missing: KeyedCounters::new(CONV_MISSING_KEYS),
            sse_events: AtomicU64::new(0),
            truncated_tool_dropped: AtomicU64::new(0),
            truncated_line_dropped_bytes: AtomicU64::new(0),
            oversize_frame_bytes: AtomicU64::new(0),
            oversize_frames: AtomicU64::new(0),
            carry_over_limit_dropped: AtomicU64::new(0),
            nondialog_passthrough: AtomicU64::new(0),
            restore_fallback: AtomicU64::new(0),
            terminal_fallback: AtomicU64::new(0),
            admin_rate_evicted: AtomicU64::new(0),
            upstream_read_errors: AtomicU64::new(0),
            conversation_reuse: AtomicU64::new(0),
            conversation_eviction: AtomicU64::new(0),
            request_fallback: AtomicU64::new(0),
            conversation_store_missing: AtomicU64::new(0),
            conversation_header_invalid: AtomicU64::new(0),
            conversation_writeback_miss: AtomicU64::new(0),
            session_alias_hit: AtomicU64::new(0),
            session_alias_conflict: AtomicU64::new(0),
            session_alias_evict: AtomicU64::new(0),
            session_bind_miss: AtomicU64::new(0),
            session_outbound_hmac: AtomicU64::new(0),
            conversation_auto_generated: AtomicU64::new(0),
            conversation_auto_reused: AtomicU64::new(0),
            conversation_auto_skipped_missing_peer: AtomicU64::new(0),
        }
    }
}

impl GatewayMetrics {
    pub fn record_lenient(&self, tail: &str) { self.lenient.record(tail, 1); }

    pub fn lenient_count(&self, tail: &str) -> u64 { self.lenient.get(tail) }

    pub fn record_truncated(&self, mode: &str) { self.truncated.record(mode, 1); }

    #[cfg(test)]
    pub(crate) fn truncated_count(&self, mode: &str) -> u64 { self.truncated.get(mode) }

    pub fn add_sse_event(&self) { self.sse_events.fetch_add(1, Ordering::Relaxed); }

    pub fn sse_event_total(&self) -> u64 { self.sse_events.load(Ordering::Relaxed) }

    pub fn record_hop_filtered(&self, dir: &str, count: u64) {
        self.hop_filtered.record(dir, count);
    }

    // 本方法仅测试引用，但集成测试 `tests/http_e2e_nondialog_passthrough.rs`
    // 以非 `cfg(test)` 构建链接本库并直接调用；降级 `#[cfg(test)] pub(crate)` 会破坏
    // 该 e2e 编译，故暂保留 `pub`（待 e2e 访问面改造后再收敛）。
    pub fn hop_filtered_count(&self, dir: &str) -> u64 { self.hop_filtered.get(dir) }

    pub fn record_conv_missing(&self, reason: &str) { self.conv_missing.record(reason, 1); }

    #[cfg(test)]
    pub(crate) fn conv_missing_count(&self, reason: &str) -> u64 { self.conv_missing.get(reason) }

    pub fn record_truncated_tool_dropped(&self, n: u64) {
        self.truncated_tool_dropped.fetch_add(n, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn truncated_tool_dropped_count(&self) -> u64 {
        self.truncated_tool_dropped.load(Ordering::Relaxed)
    }

    pub fn record_truncated_line_dropped_bytes(&self, n: u64) {
        self.truncated_line_dropped_bytes
            .fetch_add(n, Ordering::Relaxed);
    }

    /// 超软限完整交付帧的观测落账（帧数 + 字节数）。
    pub fn record_oversize_frames(&self, frames: u64, bytes: u64) {
        self.oversize_frames.fetch_add(frames, Ordering::Relaxed);
        self.oversize_frame_bytes
            .fetch_add(bytes, Ordering::Relaxed);
    }

    /// 超软限完整交付帧数读取（管理面只读观测 + 单测断言）。
    pub fn oversize_frames_count(&self) -> u64 { self.oversize_frames.load(Ordering::Relaxed) }

    /// 超软限完整交付字节读取（管理面只读观测 + 单测断言）。
    pub fn oversize_frame_bytes_count(&self) -> u64 {
        self.oversize_frame_bytes.load(Ordering::Relaxed)
    }

    pub fn record_carry_over_limit_dropped(&self, n: u64) {
        self.carry_over_limit_dropped
            .fetch_add(n, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn carry_over_limit_dropped_count(&self) -> u64 {
        self.carry_over_limit_dropped.load(Ordering::Relaxed)
    }

    pub fn record_nondialog_passthrough(&self) {
        self.nondialog_passthrough.fetch_add(1, Ordering::Relaxed);
    }

    // 同 `hop_filtered_count`——集成测试 `tests/http_e2e_nondialog_passthrough.rs`
    // 以非 `cfg(test)` 构建链接本库并直接调用，暂保留 `pub`。
    pub fn nondialog_passthrough_count(&self) -> u64 {
        self.nondialog_passthrough.load(Ordering::Relaxed)
    }

    pub fn record_terminal_fallback(&self) {
        self.terminal_fallback.fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn terminal_fallback_count(&self) -> u64 {
        self.terminal_fallback.load(Ordering::Relaxed)
    }

    pub fn record_restore_fallback(&self) { self.restore_fallback.fetch_add(1, Ordering::Relaxed); }

    #[cfg(test)]
    pub(crate) fn restore_fallback_count(&self) -> u64 {
        self.restore_fallback.load(Ordering::Relaxed)
    }

    pub fn record_admin_rate_evicted(&self, n: u64) {
        self.admin_rate_evicted.fetch_add(n, Ordering::Relaxed);
    }

    pub fn admin_rate_evicted_count(&self) -> u64 {
        self.admin_rate_evicted.load(Ordering::Relaxed)
    }

    pub fn record_upstream_read_error(&self) {
        self.upstream_read_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn upstream_read_error_count(&self) -> u64 {
        self.upstream_read_errors.load(Ordering::Relaxed)
    }

    /// 会话作用域条目复用（`get_or_insert` 命中既有键）。
    pub fn record_conversation_reuse(&self) {
        self.conversation_reuse.fetch_add(1, Ordering::Relaxed);
    }

    /// 会话作用域条目淘汰条数（LRU 容量 + 空闲 TTL），零不写入。
    pub fn record_conversation_eviction(&self, n: u64) {
        if n > 0 {
            self.conversation_eviction.fetch_add(n, Ordering::Relaxed);
        }
    }

    /// 会话键推导失败回退逐请求；`request` 模式恒 0（不触本方法）。
    pub fn record_request_fallback(&self) { self.request_fallback.fetch_add(1, Ordering::Relaxed); }

    pub fn conversation_reuse_count(&self) -> u64 {
        self.conversation_reuse.load(Ordering::Relaxed)
    }

    pub fn conversation_eviction_count(&self) -> u64 {
        self.conversation_eviction.load(Ordering::Relaxed)
    }

    pub fn request_fallback_count(&self) -> u64 { self.request_fallback.load(Ordering::Relaxed) }

    /// `ConversationScopeStore` 缺失回退（`conversation` 模式）。
    pub fn record_conversation_store_missing(&self) {
        self.conversation_store_missing
            .fetch_add(1, Ordering::Relaxed);
    }

    /// 显式会话键头存在但非法（超长/控制字符）被丢弃。
    pub fn record_conversation_header_invalid(&self) {
        self.conversation_header_invalid
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Responses 响应 id 缺失/为空的写回失败（仅 (c) 类计一次）。
    pub fn record_conversation_writeback_miss(&self) {
        self.conversation_writeback_miss
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn conversation_store_missing_count(&self) -> u64 {
        self.conversation_store_missing.load(Ordering::Relaxed)
    }

    pub fn conversation_header_invalid_count(&self) -> u64 {
        self.conversation_header_invalid.load(Ordering::Relaxed)
    }

    pub fn conversation_writeback_miss_count(&self) -> u64 {
        self.conversation_writeback_miss.load(Ordering::Relaxed)
    }

    /// 会话别名解析命中既有绑定一次。
    pub fn record_session_alias_hit(&self) {
        self.session_alias_hit.fetch_add(1, Ordering::Relaxed);
    }

    /// 会话别名冲突一次（同一上游 id 已绑定不同 canonical，拒绝覆盖）。
    pub fn record_session_alias_conflict(&self) {
        self.session_alias_conflict.fetch_add(1, Ordering::Relaxed);
    }

    /// 会话别名表逐出最旧条目一次。
    pub fn record_session_alias_evict(&self) {
        self.session_alias_evict.fetch_add(1, Ordering::Relaxed);
    }

    /// 响应阶段无 canonical 可绑定一次（调用方保证每响应至多一次）。
    pub fn record_session_bind_miss(&self) {
        self.session_bind_miss.fetch_add(1, Ordering::Relaxed);
    }

    /// `$conversation` 展开为服务端锚点 HMAC 一次。
    pub fn record_session_outbound_hmac(&self) {
        self.session_outbound_hmac.fetch_add(1, Ordering::Relaxed);
    }

    pub fn session_alias_hit_count(&self) -> u64 { self.session_alias_hit.load(Ordering::Relaxed) }

    pub fn session_alias_conflict_count(&self) -> u64 {
        self.session_alias_conflict.load(Ordering::Relaxed)
    }

    pub fn session_alias_evict_count(&self) -> u64 {
        self.session_alias_evict.load(Ordering::Relaxed)
    }

    pub fn session_bind_miss_count(&self) -> u64 { self.session_bind_miss.load(Ordering::Relaxed) }

    pub fn session_outbound_hmac_count(&self) -> u64 {
        self.session_outbound_hmac.load(Ordering::Relaxed)
    }

    pub fn record_conversation_auto_generated(&self) {
        self.conversation_auto_generated
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_conversation_auto_reused(&self) {
        self.conversation_auto_reused
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_conversation_auto_skipped_missing_peer(&self) {
        self.conversation_auto_skipped_missing_peer
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn conversation_auto_generated_count(&self) -> u64 {
        self.conversation_auto_generated.load(Ordering::Relaxed)
    }

    pub fn conversation_auto_reused_count(&self) -> u64 {
        self.conversation_auto_reused.load(Ordering::Relaxed)
    }

    pub fn conversation_auto_skipped_missing_peer_count(&self) -> u64 {
        self.conversation_auto_skipped_missing_peer
            .load(Ordering::Relaxed)
    }
}

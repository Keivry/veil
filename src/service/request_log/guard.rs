//! 流式请求的「恰好一行」守卫：`Arc<Mutex<Option<RequestRow>>>`。
//!
//! 流式请求的完成点在 `spawn` 出去的泵任务里，`gateway_serve` 只返回响应头，
//! 故用可克隆守卫在派生任务中落行（design §1.2）：
//!
//! - [`StreamGuard::finish`] 按终态补全后取走 `Option<RequestRow>`，**至多一次生效**
//!   （幂等）：多个克隆各调一次只写一行；
//! - `Drop`：若行仍未被取走，按共享生命周期判定——自然终点之前中断则 `aborted` +1 并补写
//!   `client_aborted`；自然终点之后仅补写 `client_closed_after_end`、不计数。 写入走 `record`（零
//!   I/O，只入队），不阻塞、不 panic；`Weak` 升级失败时只计数。

use {
    super::store::{RequestLog, RequestRow, cache_input_tokens, tokens_per_sec},
    crate::service::{llm_gateway::Usage, lock_recover::lock_or_recover},
    std::{
        sync::{
            Arc,
            Mutex,
            Weak,
            atomic::{AtomicBool, AtomicU64, Ordering},
        },
        time::Instant,
    },
};

/// 客户端在自然终点之前中途断开（未 finish）时补写行的错误分类。
pub const CLIENT_ABORTED_KIND: &str = "client_aborted";

/// 自然终点之后响应体才被丢弃、且收尾被硬兜底回收时的错误分类。
///
/// 它表示「客户端已收到完整响应」，因此 SHALL NOT 计入 `requests_aborted`，
/// 也不得再以 [`CLIENT_ABORTED_KIND`] 呈现。
pub const CLIENT_CLOSED_AFTER_END_KIND: &str = "client_closed_after_end";

/// 流生命周期共享位：泵任务写、请求守卫读。
///
/// 收尾竞态的根因是「行是否被 `finish` 取走」无法区分「正常收尾」与「中断」，
/// 本结构补上两个事实：
/// - [`Self::mark_natural_end`]：协议终端帧已成功下发，或上游干净 EOF；
/// - [`Self::mark_downstream_closed`]：SSE 响应体被下游丢弃（连接关闭）。
///
/// `started` 为请求起始时刻，供兜底行计算**真实毫秒**耗时（旧实现按整秒截断）。
#[derive(Debug)]
pub struct StreamLifecycle {
    natural_end: AtomicBool,
    downstream_closed: AtomicBool,
    started: Instant,
}

impl Default for StreamLifecycle {
    fn default() -> Self { Self::new() }
}

impl StreamLifecycle {
    /// 以当前时刻为起始建生命周期（单测/缺省装配用）。
    pub fn new() -> Self {
        Self {
            natural_end: AtomicBool::new(false),
            downstream_closed: AtomicBool::new(false),
            started: Instant::now(),
        }
    }

    /// 以请求起始时刻建生命周期（生产装配点，保证耗时口径准确）。
    pub fn new_at(started: Instant) -> Self {
        Self {
            natural_end: AtomicBool::new(false),
            downstream_closed: AtomicBool::new(false),
            started,
        }
    }

    /// 标记已到达自然终点（终端帧成功下行或上游干净 EOF）。
    pub fn mark_natural_end(&self) { self.natural_end.store(true, Ordering::Release); }

    /// 已到达自然终点。
    pub fn natural_end(&self) -> bool { self.natural_end.load(Ordering::Acquire) }

    /// 标记响应体已被下游丢弃（连接关闭）。
    pub fn mark_downstream_closed(&self) { self.downstream_closed.store(true, Ordering::Release); }

    /// 下游已关闭（响应体被 drop）。
    pub fn downstream_closed(&self) -> bool { self.downstream_closed.load(Ordering::Acquire) }

    /// 客户端在自然终点之前断开。
    pub fn client_aborted(&self) -> bool { self.downstream_closed() && !self.natural_end() }

    /// 请求起始至今的真实毫秒。
    pub fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(0)
    }
}

/// 流式终态数据：由泵任务在真终态处一次性填充，交 [`StreamGuard::finish`] 记账。
///
/// 与 group 4 的 `Outcome` 解耦——后者是网关侧的分支枚举，本结构只承载**落库字段**。
#[derive(Debug, Clone, Default)]
pub struct StreamOutcome<'a> {
    /// 上游/合成状态码（成功 `200`、fetch 失败 `502`）。
    pub status: Option<u16>,
    /// `upstream_unreachable` 等终态分类。
    pub error_kind: Option<&'a str>,
    /// Chat `chatcmpl-…` / Responses `resp_…`。
    pub upstream_id: Option<&'a str>,
    pub finish_reason: Option<&'a str>,
    /// `silent_discard` / `open_ended` / `synthesized_failed` / `upstream_error`。
    pub truncated_mode: Option<&'a str>,
    pub usage: Option<&'a Usage>,
    /// 测量耗时（省略则保留行内原值）。
    pub latency_ms: Option<u64>,
    /// 首 token 时延（毫秒，请求起始 → 首个内容帧真正下行）。
    pub ttft_ms: Option<u32>,
    /// 是否计入 metrics（取 `record_chat*` 的返回值）。
    pub counted_metrics: Option<bool>,
}

impl StreamOutcome<'_> {
    /// 把终态写进行（仅覆盖有值字段；`cache_input_tokens` 随之重算）。
    fn apply(&self, row: &mut RequestRow) {
        if let Some(status) = self.status {
            row.status = Some(status);
        }
        if let Some(kind) = self.error_kind {
            row.error_kind = Some(kind.to_string());
        }
        if let Some(id) = self.upstream_id {
            row.upstream_id = Some(id.to_string());
        }
        if let Some(reason) = self.finish_reason {
            row.finish_reason = Some(reason.to_string());
        }
        if let Some(mode) = self.truncated_mode {
            row.truncated_mode = Some(mode.to_string());
        }
        if let Some(latency) = self.latency_ms {
            row.latency_ms = latency;
        }
        if let Some(counted) = self.counted_metrics {
            row.counted_metrics = counted;
        }
        if let Some(usage) = self.usage {
            row.prompt_tokens = usage.prompt_tokens;
            row.completion_tokens = usage.completion_tokens;
            row.total_tokens = usage.total_tokens;
            row.cached_read = usage.cached_read;
            row.cached_write = usage.cached_write;
            row.cache_input_tokens = cache_input_tokens(
                &row.protocol,
                usage.prompt_tokens,
                usage.cached_read,
                usage.cached_write,
            );
        }
        if let Some(ttft) = self.ttft_ms {
            row.ttft_ms = Some(ttft);
        }
        // `tps` 依赖 `latency_ms` 与 `completion_tokens`，须在两者补齐后统一重算。
        row.tps = tokens_per_sec(row.completion_tokens, row.latency_ms, row.ttft_ms);
    }
}

/// 流式落行守卫（可克隆；`finish` 幂等）。
#[derive(Clone)]
pub struct StreamGuard {
    inner: Arc<Mutex<Option<RequestRow>>>,
    /// 进程级 `aborted` 计数（与 [`super::store::RequestLog`] 共享同一原子）。
    aborted: Arc<AtomicU64>,
    /// 补写中断行用的弱引用（不延长 `RequestLog` 生命周期）。
    log: Weak<RequestLog>,
    /// 与泵任务共享的终止/关闭事实（`Drop` 判定依据）。
    lifecycle: Arc<StreamLifecycle>,
}

impl std::fmt::Debug for StreamGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamGuard")
            .field("finished", &self.is_finished())
            .finish()
    }
}

impl StreamGuard {
    /// 以完整行新建守卫（自带私有 `aborted` 计数与无存储的弱引用；仅供单测直调守卫）。
    pub fn new(row: RequestRow) -> Self {
        Self::with_log(row, Arc::new(AtomicU64::new(0)), Weak::new())
    }

    /// 生产装配点：共享 `aborted` 计数并持日志实例的弱引用（`Drop` 补写中断行）。
    pub fn with_log(row: RequestRow, aborted: Arc<AtomicU64>, log: Weak<RequestLog>) -> Self {
        Self::with_lifecycle(row, aborted, log, Arc::new(StreamLifecycle::new()))
    }

    /// 全量装配：额外共享泵任务写入的生命周期位（生产流式路径使用）。
    pub fn with_lifecycle(
        row: RequestRow,
        aborted: Arc<AtomicU64>,
        log: Weak<RequestLog>,
        lifecycle: Arc<StreamLifecycle>,
    ) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Some(row))),
            aborted,
            log,
            lifecycle,
        }
    }

    /// 已完成（行已被取走）。
    pub fn is_finished(&self) -> bool { lock_or_recover(self.inner.lock()).is_none() }

    /// 补全终态并取走待写行：`apply` 只对**首个**调用者执行，返回 `Some(row)` 供调用方
    /// 唯一的 `request_log.record(...)` 写入，其余调用者与 `Drop` 均得 `None`。
    pub fn finish(&self, outcome: &StreamOutcome<'_>) -> Option<RequestRow> {
        let mut slot = lock_or_recover(self.inner.lock());
        let row = slot.as_mut()?;
        outcome.apply(row);
        slot.take()
    }

    /// 放弃计数（`/_admin/metrics` 的 `requests_aborted` 来源）。
    pub fn aborted_count(&self) -> u64 { self.aborted.load(Ordering::Relaxed) }

    /// 记录一次真实中断（`finish` 路径识别到终端前下游关闭时调用，至多一次）。
    pub fn note_aborted(&self) { self.aborted.fetch_add(1, Ordering::Relaxed); }

    /// 取走未完成的待写行（`Drop` 专用：命中即 `finish` 从未生效）。
    fn take_unfinished(&self) -> Option<RequestRow> { lock_or_recover(self.inner.lock()).take() }
}

/// 未完成行补全：保留请求级字段，清状态并落真实毫秒耗时。
fn unfinished_row(mut row: RequestRow, kind: &str, latency_ms: u64) -> RequestRow {
    row.error_kind = Some(kind.to_string());
    row.status = None;
    row.latency_ms = latency_ms;
    // 中断行保留已测得的第一帧时延，`tps` 按样本延迟重算（窗口内无输出则 NULL）。
    row.tps = tokens_per_sec(row.completion_tokens, row.latency_ms, row.ttft_ms);
    row
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        if Arc::strong_count(&self.inner) != 1 {
            return;
        }
        let Some(row) = self.take_unfinished() else {
            return;
        };
        let latency_ms = self.lifecycle.elapsed_ms();
        // 自然终点之后才关闭连接：不是客户端中断，不计数。
        let kind = if self.lifecycle.natural_end() {
            CLIENT_CLOSED_AFTER_END_KIND
        } else {
            self.aborted.fetch_add(1, Ordering::Relaxed);
            CLIENT_ABORTED_KIND
        };
        match self.log.upgrade() {
            Some(log) => log.record(unfinished_row(row, kind, latency_ms)),
            None => {
                tracing::warn!(
                    "流式请求行未被 finish 落库，且日志存储已释放（只计 aborted，不写行）"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests;

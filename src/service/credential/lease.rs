//! 短期凭据审批租约：未注册调用方批准后，在有限时间与次数内免重复建票。
//!
//! 仅保存在进程内存；键精确绑定 `(caller_path, caller_hash, entry, field, use_token)`，
//! 表容量固定、惰性清扫过期条目、满表时驱逐最早过期项。生命周期清理由调用方
//! （`lock`/`forget`/`reload`/`revoke`/禁用）显式驱动。

use {
    serde::{Deserialize, Serialize},
    std::{
        collections::HashMap,
        fmt,
        time::{Duration, Instant},
    },
};

/// 租约表固定容量上限（与审批决策表同量级，避免突发审批撑爆内存）。
pub const LEASE_TABLE_MAX_ENTRIES: usize = 4096;

/// 租约作用域键：任一维度不同都不命中。
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct LeaseKey {
    pub caller_path: String,
    pub caller_hash: String,
    pub entry: String,
    pub field: Option<String>,
    pub use_token: bool,
}

impl fmt::Debug for LeaseKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // 路径/哈希/条目/字段均可能敏感，调试输出只保留类型摘要。
        f.write_str("LeaseKey([redacted])")
    }
}

/// 租约条目：到期时刻（单调时钟）与剩余可用次数。
#[derive(Debug, Clone)]
pub struct LeaseEntry {
    pub expires_at: Instant,
    pub remaining_uses: usize,
}

/// 内存租约表；`Debug` 仅打印摘要，不逐条输出作用域键。
pub struct ApprovalLeaseTable {
    entries: HashMap<LeaseKey, LeaseEntry>,
    max_entries: usize,
    granted_total: u64,
    hit_total: u64,
}

impl Default for ApprovalLeaseTable {
    fn default() -> Self { Self::new() }
}

impl fmt::Debug for ApprovalLeaseTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApprovalLeaseTable")
            .field("len", &self.entries.len())
            .field("max_entries", &self.max_entries)
            .field("granted_total", &self.granted_total)
            .field("hit_total", &self.hit_total)
            .finish()
    }
}

impl ApprovalLeaseTable {
    pub fn new() -> Self { Self::with_max_entries(LEASE_TABLE_MAX_ENTRIES) }

    /// 构造指定容量的租约表；容量 0 会破坏驱逐前提，直接拒绝。
    pub fn with_max_entries(max_entries: usize) -> Self {
        assert!(max_entries > 0, "lease table max_entries must be > 0");
        Self {
            entries: HashMap::new(),
            max_entries,
            granted_total: 0,
            hit_total: 0,
        }
    }

    /// 清除已到期条目（`expires_at <= now` 即过期）。
    pub fn sweep(&mut self, now: Instant) {
        self.entries.retain(|_, entry| entry.expires_at > now);
    }

    /// 非消费预检：仅回答当前是否存在未过期且尚有次数的匹配租约。
    pub fn has_active(&mut self, key: &LeaseKey, now: Instant) -> bool {
        self.sweep(now);
        self.entries
            .get(key)
            .is_some_and(|entry| entry.expires_at > now && entry.remaining_uses > 0)
    }

    /// 原子消费一次：命中则扣减一次（减到 0 即移除），返回是否命中。
    pub fn try_consume(&mut self, key: &LeaseKey, now: Instant) -> bool {
        self.sweep(now);
        let Some(entry) = self.entries.get_mut(key) else {
            return false;
        };
        if entry.remaining_uses == 0 {
            self.entries.remove(key);
            return false;
        }
        entry.remaining_uses -= 1;
        if entry.remaining_uses == 0 {
            self.entries.remove(key);
        }
        self.hit_total = self.hit_total.saturating_add(1);
        true
    }

    /// 签发（或刷新同键）租约。时间溢出时不签发并告警；满表且新增键时
    /// 驱逐 `expires_at` 最早者（同刻按作用域键确定性顺序）后插入。
    pub fn issue(&mut self, key: LeaseKey, now: Instant, ttl_secs: u64, max_uses: usize) -> bool {
        if ttl_secs == 0 || max_uses == 0 {
            return false;
        }
        let Some(expires_at) = now.checked_add(Duration::from_secs(ttl_secs)) else {
            tracing::warn!(
                ttl_secs,
                "审批租约到期时刻计算溢出，放弃签发租约（不影响本次已批准请求）"
            );
            return false;
        };
        self.sweep(now);
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.expires_at = expires_at;
            entry.remaining_uses = max_uses;
            self.granted_total = self.granted_total.saturating_add(1);
            return true;
        }
        if self.entries.len() >= self.max_entries {
            let victim = self
                .entries
                .iter()
                .min_by(|(ka, ea), (kb, eb)| {
                    ea.expires_at.cmp(&eb.expires_at).then_with(|| ka.cmp(kb))
                })
                .map(|(k, _)| k.clone());
            if let Some(victim) = victim {
                self.entries.remove(&victim);
                tracing::warn!(
                    entries = self.entries.len().saturating_add(1),
                    max = self.max_entries,
                    "审批租约表已满，驱逐最早过期条目以插入新租约"
                );
            }
        }
        self.entries.insert(
            key,
            LeaseEntry {
                expires_at,
                remaining_uses: max_uses,
            },
        );
        self.granted_total = self.granted_total.saturating_add(1);
        true
    }

    /// 惰性清扫后的当前活跃条目数。
    pub fn len_active(&mut self, now: Instant) -> usize {
        self.sweep(now);
        self.entries.len()
    }

    /// 清理全部租约并返回清理前未过期的有效条目数（过期条目不计入回执）。
    pub fn clear_with_now(&mut self, now: Instant) -> usize {
        self.sweep(now);
        let removed = self.entries.len();
        self.entries.clear();
        removed
    }

    /// 按 `caller_path` 清除该调用方全部租约（覆盖旧/新哈希残留），返回删除数。
    pub fn remove_caller(&mut self, caller_path: &str) -> usize {
        let before = self.entries.len();
        self.entries.retain(|key, _| key.caller_path != caller_path);
        before - self.entries.len()
    }

    pub fn granted_total(&self) -> u64 { self.granted_total }

    pub fn hit_total(&self) -> u64 { self.hit_total }

    #[cfg(test)]
    pub fn issue_at(
        &mut self,
        key: LeaseKey,
        now: Instant,
        ttl_secs: u64,
        max_uses: usize,
    ) -> bool {
        self.issue(key, now, ttl_secs, max_uses)
    }

    #[cfg(test)]
    pub fn entry_snapshot(&self, key: &LeaseKey) -> Option<(Instant, usize)> {
        self.entries
            .get(key)
            .map(|entry| (entry.expires_at, entry.remaining_uses))
    }

    #[cfg(test)]
    pub fn remaining_uses(&self, key: &LeaseKey) -> Option<usize> {
        self.entries.get(key).map(|entry| entry.remaining_uses)
    }

    #[cfg(test)]
    pub fn set_expires_at(&mut self, key: &LeaseKey, expires_at: Instant) -> bool {
        match self.entries.get_mut(key) {
            Some(entry) => {
                entry.expires_at = expires_at;
                true
            }
            None => false,
        }
    }

    #[cfg(test)]
    pub fn set_remaining_uses(&mut self, key: &LeaseKey, remaining_uses: usize) -> bool {
        match self.entries.get_mut(key) {
            Some(entry) => {
                entry.remaining_uses = remaining_uses;
                true
            }
            None => false,
        }
    }
}

#[cfg(test)]
mod tests;

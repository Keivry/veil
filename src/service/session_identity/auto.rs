use {
    crate::service::{llm_gateway::GatewayMetrics, lock_recover::lock_or_recover},
    rand::{rand_core::TryRng as _, rngs::SysRng},
    std::{
        collections::HashMap,
        fmt::{self, Write as _},
        net::SocketAddr,
        sync::{
            Arc,
            Mutex,
            atomic::{AtomicBool, Ordering},
        },
        time::{Duration, Instant},
    },
};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConversationAutoKey {
    pub peer: SocketAddr,
    pub ingress_port: Option<u16>,
}

impl fmt::Debug for ConversationAutoKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConversationAutoKey([redacted])")
    }
}

type EntropyFn = Arc<dyn Fn(&mut [u8]) -> Result<(), &'static str> + Send + Sync>;
type ClockFn = Arc<dyn Fn() -> Instant + Send + Sync>;

struct Entry {
    current_id: String,
    in_flight: u32,
    last_completed_at: Option<Instant>,
    last_used_at: Instant,
}

struct RegistryInner {
    idle: Duration,
    max_entries: usize,
    entries: Mutex<HashMap<ConversationAutoKey, Entry>>,
    metrics: Arc<GatewayMetrics>,
    entropy: EntropyFn,
    clock: ClockFn,
}

#[derive(Clone)]
pub struct ConversationAutoRegistry {
    inner: Arc<RegistryInner>,
}

impl fmt::Debug for ConversationAutoRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConversationAutoRegistry([redacted])")
    }
}

impl ConversationAutoRegistry {
    pub fn new(idle_secs: u64, max_entries: usize, metrics: Arc<GatewayMetrics>) -> Self {
        Self::with_hooks(
            idle_secs,
            max_entries,
            metrics,
            Arc::new(default_entropy),
            Arc::new(Instant::now),
        )
    }

    fn with_hooks(
        idle_secs: u64,
        max_entries: usize,
        metrics: Arc<GatewayMetrics>,
        entropy: EntropyFn,
        clock: ClockFn,
    ) -> Self {
        Self {
            inner: Arc::new(RegistryInner {
                idle: Duration::from_secs(idle_secs),
                max_entries,
                entries: Mutex::new(HashMap::new()),
                metrics,
                entropy,
                clock,
            }),
        }
    }

    pub fn acquire(&self, key: ConversationAutoKey) -> Option<AutoLease> {
        self.acquire_at(key, (self.inner.clock)())
    }

    fn acquire_at(&self, key: ConversationAutoKey, now: Instant) -> Option<AutoLease> {
        let mut entries = lock_or_recover(self.inner.entries.lock());
        let reused_id = match entries.get_mut(&key) {
            Some(entry) => {
                let idle_fresh = entry.last_completed_at.is_some_and(|completed| {
                    now.saturating_duration_since(completed) <= self.inner.idle
                });
                if entry.in_flight > 0 || idle_fresh {
                    entry.in_flight = entry.in_flight.saturating_add(1);
                    entry.last_used_at = now;
                    Some(entry.current_id.clone())
                } else {
                    None
                }
            }
            None => None,
        };
        if let Some(id) = reused_id {
            let lease = self.lease(key, id, true);
            drop(entries);
            self.inner.metrics.record_conversation_auto_reused();
            return Some(lease);
        }

        let Some(new_id) = generate_id(&self.inner.entropy) else {
            tracing::warn!("自动会话 id 随机源不可用，跳过注入并保留既有状态");
            return None;
        };

        if let Some(entry) = entries.get_mut(&key) {
            entry.current_id = new_id.clone();
            entry.in_flight = 1;
            entry.last_completed_at = None;
            entry.last_used_at = now;
            let lease = self.lease(key, new_id, true);
            drop(entries);
            self.inner.metrics.record_conversation_auto_generated();
            return Some(lease);
        }

        if entries.len() >= self.inner.max_entries {
            let victim = entries
                .iter()
                .filter(|(_, entry)| entry.in_flight == 0)
                .min_by_key(|(key, entry)| (entry.last_used_at, **key))
                .map(|(key, _)| *key);
            let Some(victim) = victim else {
                let lease = self.lease(key, new_id, false);
                drop(entries);
                self.inner.metrics.record_conversation_auto_generated();
                return Some(lease);
            };
            entries.remove(&victim);
        }

        entries.insert(
            key,
            Entry {
                current_id: new_id.clone(),
                in_flight: 1,
                last_completed_at: None,
                last_used_at: now,
            },
        );
        let lease = self.lease(key, new_id, true);
        drop(entries);
        self.inner.metrics.record_conversation_auto_generated();
        Some(lease)
    }

    #[cfg(test)]
    pub(crate) fn in_flight_for(&self, key: ConversationAutoKey) -> u32 {
        lock_or_recover(self.inner.entries.lock())
            .get(&key)
            .map_or(0, |entry| entry.in_flight)
    }

    #[cfg(test)]
    pub(crate) fn table_len(&self) -> usize { lock_or_recover(self.inner.entries.lock()).len() }

    #[cfg(test)]
    pub(crate) fn current_id_for(&self, key: ConversationAutoKey) -> Option<String> {
        lock_or_recover(self.inner.entries.lock())
            .get(&key)
            .map(|entry| entry.current_id.clone())
    }

    fn lease(&self, key: ConversationAutoKey, id: String, registered: bool) -> AutoLease {
        AutoLease {
            inner: Arc::new(AutoLeaseInner {
                registry: Arc::clone(&self.inner),
                key,
                id,
                registered,
                completed: AtomicBool::new(false),
            }),
        }
    }
}

#[derive(Clone)]
pub struct AutoLease {
    inner: Arc<AutoLeaseInner>,
}

struct AutoLeaseInner {
    registry: Arc<RegistryInner>,
    key: ConversationAutoKey,
    id: String,
    registered: bool,
    completed: AtomicBool,
}

impl fmt::Debug for AutoLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AutoLease([redacted])")
    }
}

impl AutoLease {
    pub fn id(&self) -> &str { &self.inner.id }

    pub fn complete(&self) { self.complete_at((self.inner.registry.clock)()); }

    fn complete_at(&self, now: Instant) {
        if self.inner.completed.swap(true, Ordering::AcqRel) {
            return;
        }
        if !self.inner.registered {
            return;
        }
        let mut entries = lock_or_recover(self.inner.registry.entries.lock());
        let Some(entry) = entries.get_mut(&self.inner.key) else {
            return;
        };
        entry.in_flight = entry.in_flight.saturating_sub(1);
        if entry.current_id == self.inner.id {
            entry.last_completed_at = Some(now);
            if now > entry.last_used_at {
                entry.last_used_at = now;
            }
        }
    }
}

enum SlotState {
    Pending,
    Resolved(Option<AutoLease>),
}

pub struct AutoRequestSlot {
    registry: Arc<ConversationAutoRegistry>,
    key: ConversationAutoKey,
    state: Mutex<SlotState>,
}

impl fmt::Debug for AutoRequestSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AutoRequestSlot([redacted])")
    }
}

impl AutoRequestSlot {
    pub fn new(registry: Arc<ConversationAutoRegistry>, key: ConversationAutoKey) -> Self {
        Self {
            registry,
            key,
            state: Mutex::new(SlotState::Pending),
        }
    }

    pub fn resolve(&self) -> Option<String> {
        let mut state = lock_or_recover(self.state.lock());
        if matches!(&*state, SlotState::Pending) {
            let lease = self.registry.acquire(self.key);
            *state = SlotState::Resolved(lease);
        }
        match &*state {
            SlotState::Resolved(Some(lease)) => Some(lease.id().to_string()),
            _ => None,
        }
    }

    pub fn complete(&self) {
        let lease = {
            let state = lock_or_recover(self.state.lock());
            match &*state {
                SlotState::Resolved(Some(lease)) => Some(lease.clone()),
                _ => None,
            }
        };
        if let Some(lease) = lease {
            lease.complete();
        }
    }
}

pub struct AutoCompletionGuard {
    slot: Option<Arc<AutoRequestSlot>>,
}

impl fmt::Debug for AutoCompletionGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AutoCompletionGuard([redacted])")
    }
}

impl AutoCompletionGuard {
    pub fn new(slot: Arc<AutoRequestSlot>) -> Self { Self { slot: Some(slot) } }

    pub fn complete(&self) {
        if let Some(slot) = &self.slot {
            slot.complete();
        }
    }
}

impl Drop for AutoCompletionGuard {
    fn drop(&mut self) { self.complete(); }
}

fn default_entropy(buf: &mut [u8]) -> Result<(), &'static str> {
    SysRng
        .try_fill_bytes(buf)
        .map_err(|_| "CSPRNG entropy unavailable")
}

fn generate_id(entropy: &EntropyFn) -> Option<String> {
    let mut buf = [0u8; 16];
    entropy(&mut buf).ok()?;
    let mut out = String::with_capacity(32);
    for byte in buf {
        let _ = write!(&mut out, "{byte:02x}");
    }
    Some(out)
}

#[cfg(test)]
mod tests;

use std::future::Future;
use std::hash::Hash;
use std::sync::Arc;

use dashmap::DashMap;
use tokio::sync::watch;

use crate::error::{CacheError, CacheResult};

/// Outcome of a singleflight execution, indicating whether the caller received a shared result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SingleflightOutcome<V> {
    pub value: V,
    pub shared: bool,
}

struct InFlightSlot<V> {
    tx: watch::Sender<Option<Result<V, String>>>,
    rx: watch::Receiver<Option<Result<V, String>>>,
}

impl<V> InFlightSlot<V> {
    fn new() -> Self {
        let (tx, rx) = watch::channel(None);
        Self { tx, rx }
    }
}

/// RAII guard guaranteeing the in-flight slot is ALWAYS removed and all waiters are woken,
/// even if the leader future is cancelled, times out, or panics.
struct LeaderGuard<K, V>
where
    K: Eq + Hash + Clone,
    V: Clone,
{
    map: Arc<DashMap<K, Arc<InFlightSlot<V>>>>,
    key: K,
    slot: Arc<InFlightSlot<V>>,
    completed: bool,
}

impl<K, V> LeaderGuard<K, V>
where
    K: Eq + Hash + Clone,
    V: Clone,
{
    fn complete(mut self, result: Result<V, String>) {
        self.completed = true;
        self.remove_if_same_slot();
        let _ = self.slot.tx.send(Some(result));
    }

    fn remove_if_same_slot(&self) {
        self.map
            .remove_if(&self.key, |_, existing| Arc::ptr_eq(existing, &self.slot));
    }
}

impl<K, V> Drop for LeaderGuard<K, V>
where
    K: Eq + Hash + Clone,
    V: Clone,
{
    fn drop(&mut self) {
        if !self.completed {
            self.remove_if_same_slot();
            let _ = self
                .slot
                .tx
                .send(Some(Err("singleflight leader cancelled or panicked".to_string())));
        }
    }
}

/// Async Singleflight deduplication group preventing cache stampedes.
///
/// Ensures at most one concurrent in-flight execution per key; concurrent followers share
/// the leader's result. Cancellation, timeout, or panic of the leader cleanly releases the
/// slot via RAII so followers never deadlock.
pub struct SingleflightGroup<K, V>
where
    K: Eq + Hash + Clone,
    V: Clone,
{
    in_flight: Arc<DashMap<K, Arc<InFlightSlot<V>>>>,
}

impl<K, V> Default for SingleflightGroup<K, V>
where
    K: Eq + Hash + Clone,
    V: Clone,
{
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> SingleflightGroup<K, V>
where
    K: Eq + Hash + Clone,
    V: Clone,
{
    pub fn new() -> Self {
        Self {
            in_flight: Arc::new(DashMap::new()),
        }
    }

    /// Number of keys currently executing in flight.
    pub fn in_flight_count(&self) -> usize {
        self.in_flight.len()
    }

    /// Execute `work` for `key`, deduplicating concurrent callers with the same key.
    pub async fn do_work<F, Fut>(&self, key: K, work: F) -> CacheResult<SingleflightOutcome<V>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = CacheResult<V>>,
    {
        enum Role<V> {
            Leader(Arc<InFlightSlot<V>>),
            Follower(watch::Receiver<Option<Result<V, String>>>),
        }

        let role = {
            use dashmap::mapref::entry::Entry;
            match self.in_flight.entry(key.clone()) {
                Entry::Occupied(occ) => Role::Follower(occ.get().rx.clone()),
                Entry::Vacant(vac) => {
                    let slot = Arc::new(InFlightSlot::new());
                    vac.insert(Arc::clone(&slot));
                    Role::Leader(slot)
                }
            }
        };

        let slot = match role {
            Role::Follower(mut rx) => {
                let outcome = rx.wait_for(|opt| opt.is_some()).await.map_err(|_| {
                    CacheError::Singleflight(
                        "singleflight channel closed unexpectedly".to_string(),
                    )
                })?;

                return match outcome.as_ref() {
                    Some(Ok(val)) => Ok(SingleflightOutcome {
                        value: val.clone(),
                        shared: true,
                    }),
                    Some(Err(msg)) => Err(CacheError::Singleflight(msg.clone())),
                    None => Err(CacheError::Singleflight(
                        "empty singleflight result".to_string(),
                    )),
                };
            }
            Role::Leader(slot) => slot,
        };

        let guard = LeaderGuard {
            map: Arc::clone(&self.in_flight),
            key,
            slot,
            completed: false,
        };

        match work().await {
            Ok(val) => {
                guard.complete(Ok(val.clone()));
                Ok(SingleflightOutcome {
                    value: val,
                    shared: false,
                })
            }
            Err(err) => {
                let msg = err.to_string();
                guard.complete(Err(msg));
                Err(err)
            }
        }
    }
}

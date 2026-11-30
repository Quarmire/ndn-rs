//! The state hub (`SHAPES-ATTACH.md` §4.10): one `get` of the state notices per open space,
//! shared by every connection that holds the space open.
//!
//! An attached `Heap` answers `members()`, `ready()` and the other synchronous reads from the
//! mirror that `SPACE_STATE` fills. The hub is how the holder knows the mirror is stale: its one
//! `get` (`state: StateNotices::ALL`, `kept: false`, `live: Off`) tells a notice whenever the
//! members, the epoch, the readiness, the key or an alert changes, and the hub tells each
//! interested connection that the state of the space may have changed. The connection re-reads
//! the synchronous snapshot reads and pushes at most one `SPACE_STATE` per window; **the hub
//! carries no state of its own**, so what the app is told is always what the reads answer when
//! the connection pushes.
//!
//! A connection joins with [`StateHub::join`] and holds the [`Interest`] it gets back; dropping
//! it leaves, and the hub's `get` ends with the last interest.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};

use ndn_foundation_types::Name;
use parking_lot::Mutex;
use tokio::task::AbortHandle;

use crate::attach::holder::Counters;
use crate::chan::verbs::{GetOptions, Live, Select, StateNotices};
use crate::space::HeldHeap;

/// Whoever wants to hear that the state of a space may have changed.
pub(crate) trait Listener: Send + Sync {
    /// The state of `space` may have changed: read it again, and push what is new.
    fn state_changed(&self, space: &Name);
}

struct HubSpace {
    listeners: Vec<(u64, Weak<dyn Listener>)>,
    /// The `get`'s task; `None` when the space refused the `get`.
    task: Option<AbortHandle>,
}

struct Inner {
    spaces: Mutex<HashMap<Name, HubSpace>>,
    next: AtomicU64,
    counters: Arc<Counters>,
}

/// The hub of one holder.
pub(crate) struct StateHub {
    inner: Arc<Inner>,
}

/// A connection's interest in the state of one space: it holds the space and, by living, keeps
/// the hub's `get` alive.
pub(crate) struct Interest {
    inner: Arc<Inner>,
    space: Name,
    id: u64,
    heap: HeldHeap,
}

impl Interest {
    /// The space.
    pub(crate) fn heap(&self) -> &HeldHeap {
        &self.heap
    }
}

impl Drop for Interest {
    fn drop(&mut self) {
        let ended = {
            let mut spaces = self.inner.spaces.lock();
            let Some(entry) = spaces.get_mut(&self.space) else {
                return;
            };
            entry.listeners.retain(|(id, _)| *id != self.id);
            if entry.listeners.is_empty() {
                spaces.remove(&self.space)
            } else {
                None
            }
        };
        let c = &self.inner.counters;
        c.sub(&c.interests, 1);
        if let Some(space) = ended {
            if let Some(task) = space.task {
                task.abort();
            }
            c.sub(&c.hub_spaces, 1);
        }
    }
}

impl StateHub {
    pub(crate) fn new(counters: Arc<Counters>) -> StateHub {
        StateHub {
            inner: Arc::new(Inner {
                spaces: Mutex::new(HashMap::new()),
                next: AtomicU64::new(1),
                counters,
            }),
        }
    }

    /// Hear of every change of the state of `heap`'s space, until the interest is dropped.
    pub(crate) fn join(&self, heap: &HeldHeap, listener: Weak<dyn Listener>) -> Interest {
        let inner = &self.inner;
        let id = inner.next.fetch_add(1, Ordering::Relaxed);
        let space = heap.name().clone();
        let mut spaces = inner.spaces.lock();
        match spaces.get_mut(&space) {
            Some(entry) => entry.listeners.push((id, listener)),
            None => {
                let task = Self::feed(inner, heap);
                spaces.insert(
                    space.clone(),
                    HubSpace {
                        listeners: vec![(id, listener)],
                        task,
                    },
                );
                inner.counters.add(&inner.counters.hub_spaces);
            }
        }
        drop(spaces);
        inner.counters.add(&inner.counters.interests);
        Interest {
            inner: Arc::clone(inner),
            space,
            id,
            heap: heap.clone(),
        }
    }

    /// The hub's `get` of `heap`: every notice tells the listeners.
    fn feed(inner: &Arc<Inner>, heap: &HeldHeap) -> Option<AbortHandle> {
        let space = heap.name().clone();
        let mut items = match heap.get(
            Select::Prefix(Name::root()),
            GetOptions {
                kept: false,
                live: Live::Off,
                state: StateNotices::ALL,
                ..GetOptions::default()
            },
        ) {
            Ok(items) => items,
            Err(e) => {
                tracing::warn!(%space, "the state hub cannot follow the space: {e}");
                return None;
            }
        };
        let hub = Arc::downgrade(inner);
        let task = tokio::spawn(async move {
            while items.next().await.is_some() {
                let Some(inner) = hub.upgrade() else {
                    return;
                };
                let listeners: Vec<Arc<dyn Listener>> = inner
                    .spaces
                    .lock()
                    .get(&space)
                    .map(|entry| {
                        entry
                            .listeners
                            .iter()
                            .filter_map(|(_, w)| w.upgrade())
                            .collect()
                    })
                    .unwrap_or_default();
                for listener in listeners {
                    listener.state_changed(&space);
                }
            }
        });
        Some(task.abort_handle())
    }
}

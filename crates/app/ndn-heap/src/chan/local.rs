//! The local feed: a node's own emissions reach the `Items` of the node that made them
//! (docs/specs/channel.md, The verbs: put, emit, get; SHAPES-RING.md §8, layer 1).
//!
//! A node never asks itself for a session, so its own `emit` has no route to its own `get`: the
//! frames go to other devices. The feed is the other half. After the writer gate, the mode's
//! checks and the sequence taken, [`TxChannel`](super::tx::TxChannel) hands each message to
//! [`Local`], which gives it to the `Items` of this node whose selector and modes take it, **in
//! process, before it is sealed**: no frame, no ring, no carrier, no forwarder. It works with no
//! receiver and no connection (the rule that a device with no receiver sends nothing is about
//! frames; a local message is not one).
//!
//! The lane is the one a frame fills: the same [`Sink`] queues, so `Latest` keeps the newest per
//! path (here per channel, which is per author slot, and path), `Reliable` and `Window` are in
//! order with the reader's [`Congestion`](super::verbs::Congestion) (`Block` holds the emission
//! until the reader has room, `Drop` discards the oldest and tells `Lagged`), and a notice is
//! told in its place.
//!
//! The item is `verified`: this node signed it itself and it never left the process, so there is
//! no holder to be wrong about it (a `Trust::Verified` reader takes it at once). The author is
//! this node's device and its person; the slot is the channel's.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use ndn_foundation_types::Name;
use parking_lot::{Mutex, MutexGuard, RwLock};

use super::FastMap;
use super::items::{Out, Sink};
use super::latest::{PAIRS_MAX, Pair};
use super::verbs::{Author, Emitted, Got, Kind};
use super::wire::ChannelMode;

/// The `Items` of a node: every sink the node has, and a generation that moves when the list
/// does, so a reader of it knows its cached selection is stale. Shared by the receiver, which
/// pushes what frames deliver, and the senders, which push what the node emits.
#[derive(Default)]
pub(crate) struct SinkSet {
    sinks: Mutex<Vec<Arc<Sink>>>,
    generation: AtomicU64,
}

impl SinkSet {
    pub(crate) fn add(&self, sink: Arc<Sink>) {
        self.sinks.lock().push(sink);
        self.generation.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn remove(&self, sink: &Arc<Sink>) {
        self.sinks.lock().retain(|s| !Arc::ptr_eq(s, sink));
        self.generation.fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, Vec<Arc<Sink>>> {
        self.sinks.lock()
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }
}

/// The ids `Latest` coalesces by: one per path, and a count that moves when the ids start over, so
/// an id never stands for two paths in one queue (the queue's key is `(local, channel, id, bound)`,
/// and a session's pairs are never `local`: [`Pair`]).
#[derive(Default)]
struct Ids {
    ids: FastMap<Name, u32>,
    bound: u32,
}

impl Ids {
    fn of(&mut self, path: &Name) -> (u32, u32) {
        if let Some(id) = self.ids.get(path) {
            return (*id, self.bound);
        }
        // As many paths as a queue holds pairs: past it the ids start over.
        if self.ids.len() >= PAIRS_MAX {
            self.ids.clear();
            self.bound = self.bound.wrapping_add(1);
        }
        let id = self.ids.len() as u32;
        self.ids.insert(path.clone(), id);
        (id, self.bound)
    }
}

/// A payload of at most this many octets is **copied** when it is queued for a reader (once, the
/// copy shared by every reader). A queued item is charged its payload's length, and `Bytes` does
/// not say how much of a buffer a slice keeps alive: a few octets cut from a large buffer would
/// pin the whole buffer for as long as a reader leaves it queued. A larger payload is shared and
/// charged its length, so at most 1 MiB / (this + 64) of them are queued at once.
const COPY_MAX: usize = 16 * 1024;

/// One channel's local feed: the sinks of its space and mode, and what an item of it carries.
pub(crate) struct Local {
    set: Arc<SinkSet>,
    space: Name,
    mode: ChannelMode,
    author: Arc<Author>,
    slot: u16,
    /// The sinks that take this channel's space and mode, as of the set's generation.
    cached: RwLock<(u64, Arc<[Arc<Sink>]>)>,
    ids: Mutex<Ids>,
}

impl Local {
    /// The feed of the channel of `(space, mode)` in author slot `slot`, whose items name `author`.
    pub(crate) fn new(
        set: Arc<SinkSet>,
        space: Name,
        mode: ChannelMode,
        author: Arc<Author>,
        slot: u16,
    ) -> Local {
        Local {
            set,
            space,
            mode,
            author,
            slot,
            cached: RwLock::new((u64::MAX, Arc::from([]))),
            ids: Mutex::new(Ids::default()),
        }
    }

    /// The sinks that take this channel's messages now; empty when no `Items` does. Read with no
    /// lock but the cache's, so a node with no reader pays one atomic and one shared lock.
    pub(crate) fn sinks(&self) -> Arc<[Arc<Sink>]> {
        let generation = self.set.generation();
        {
            let cached = self.cached.read();
            if cached.0 == generation {
                return Arc::clone(&cached.1);
            }
        }
        let mine: Arc<[Arc<Sink>]> = self
            .set
            .lock()
            .iter()
            .filter(|s| s.takes(&self.space, self.mode))
            .cloned()
            .collect();
        *self.cached.write() = (generation, Arc::clone(&mine));
        mine
    }

    /// Forget the readers this feed last saw: its channel ended, and a reader that is gone must
    /// not stay alive because the feed names it.
    pub(crate) fn release(&self) {
        *self.cached.write() = (u64::MAX, Arc::from([]));
    }

    /// The first of `sinks` that takes `path`, is a `Block` reader and has no room for a message
    /// of `payload` octets: an emission of a `Reliable` or `Window` channel waits for it.
    pub(crate) fn blocked_by(
        sinks: &[Arc<Sink>],
        path: &Name,
        payload: usize,
    ) -> Option<Arc<Sink>> {
        sinks.iter().find(|s| s.blocks_path(path, payload)).cloned()
    }

    /// Give `payload`, emitted at `path` as sequence `seq` of channel `channel`, to every sink
    /// that takes it. Wakes each reader once.
    pub(crate) fn deliver(
        &self,
        sinks: &[Arc<Sink>],
        channel: u64,
        path: &Name,
        payload: Bytes,
        seq: u64,
    ) {
        // Nothing is made for a message no reader's selector keeps.
        if !sinks.iter().any(|s| s.wants(path)) {
            return;
        }
        let last = sinks.len() - 1;
        let (id, bound) = if self.mode == ChannelMode::Latest {
            self.ids.lock().of(path)
        } else {
            (0, 0)
        };
        let payload = if payload.len() <= COPY_MAX {
            Bytes::copy_from_slice(&payload)
        } else {
            payload
        };
        let weight = payload.len();
        let mut out = [Out {
            pair: Pair::local(channel, id, bound),
            seq,
            weight,
            got: Some(Got {
                path: path.clone(),
                bytes: payload,
                author: Arc::clone(&self.author),
                kind: Kind::Emitted(Emitted {
                    seq,
                    slot: self.slot,
                    stands: None,
                    verified: true,
                }),
            }),
        }];
        for (at, sink) in sinks.iter().enumerate() {
            sink.deliver(self.mode, &mut out, at == last);
        }
    }
}

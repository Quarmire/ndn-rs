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

use std::ops::Deref;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::Waker;
use std::time::Duration;

use arc_swap::{ArcSwap, Guard};
use bytes::Bytes;
use futures::task::AtomicWaker;
use ndn_foundation_types::Name;
use parking_lot::{Mutex, MutexGuard};

use crate::rt::{Instant, sleep, spawn};

use super::FastMap;
use super::items::Sink;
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

/// The least time between two wakes of a reader that the local feed gives (`T`, see
/// [`ReaderWaker`]): a message that finds the reader parked wakes it at once when its last wake is
/// at least this old, and otherwise leaves the wake to a flush armed for the end of the gap. So
/// the added latency of a message is at most `WAKE_GAP` plus the timer's granularity (1 ms on
/// tokio's wheel, which rounds a sleep up to its next millisecond; exact on a virtual-time
/// runtime), and a reader that drains faster than the emitter emits is woken at most once per gap
/// instead of once per few messages.
///
/// Measured (channel.md §18.11, N2R 8 B, node's own `get` drained): the publisher call fell from
/// 1,544 to 848 ns and the sender's kernel time from 1.27 to 0.15 us a message. 20, 50 and 100 us
/// gave the same (846, 836, 837 ns): under a flood the flush's sleep is rounded up to tokio's
/// 1 ms tick whatever this is, so it decides only what is woken at once. The worst added latency
/// is this gap plus that tick.
pub(crate) const WAKE_GAP: Duration = Duration::from_micros(50);

/// "No wake yet": the first wake of a sink is never deferred.
const NEVER: u64 = u64::MAX;

/// A sink's reader wake: the reader's waker, and the rule that spaces the local feed's wakes.
///
/// **The rule** ([`Self::wake_coalesced`], called after every push of the local feed): with no
/// waker registered (the reader is running, or has not found the queue empty) nothing is done and
/// the clock is not read. With one registered, the reader is woken at once when its last wake is
/// at least [`WAKE_GAP`] old (an isolated emission has no added latency); otherwise a **flush is
/// armed** for the rest of the gap (at most one at a time), which wakes the reader if a waker is
/// then registered. The deferral is therefore never open-ended: liveness does not depend on a
/// later emission. Every other wake ([`Self::wake`]: the receiver's, `close`, `cancel`, a notice,
/// an emitter that must wait for room) is immediate.
///
/// **No wake is lost.** The reader's poll is `take; register; take` ([`Items::poll_live`]), and
/// [`Self::register`] sets `parked` after it stored the waker, before the second take. A pusher
/// pushes under the sink's lock and reads `parked` after releasing it. Either the push is before
/// the reader's second take (the reader sees the item), or the second take is before the push:
/// then `parked` was set before the second take's critical section, which happens before the
/// push's, so the pusher sees `parked` set. A pusher that sees it, and that neither wakes nor
/// arms a flush, saw `armed` set: a flush F is armed, and F clears `armed` and only then reads
/// `parked` (all `SeqCst`), so its read follows the pusher's read of `armed` and, unless a wake
/// since then took the waker (which schedules the reader's next poll, and that poll's takes see
/// the push or its own register/second take repeats the argument), sees `parked` and wakes. A
/// pusher that finds no flush armed arms one itself, or wakes at once.
///
/// `parked` can be left set with the waker already taken (a wake between the register and the
/// flag, which has scheduled the reader to poll again) and a spurious wake is harmless, so the
/// flag errs only toward one wake more.
pub(crate) struct ReaderWaker {
    slot: AtomicWaker,
    /// A waker was registered and not taken since.
    parked: AtomicBool,
    /// A flush is armed (at most one).
    armed: AtomicBool,
    /// Nanoseconds since `epoch` of the last wake the local feed made, or [`NEVER`].
    last: AtomicU64,
    epoch: Instant,
}

impl ReaderWaker {
    pub(crate) fn new() -> ReaderWaker {
        ReaderWaker {
            slot: AtomicWaker::new(),
            parked: AtomicBool::new(false),
            armed: AtomicBool::new(false),
            last: AtomicU64::new(NEVER),
            epoch: Instant::now(),
        }
    }

    /// Register the reader's waker: it is woken by the next [`Self::wake`] or the next local push
    /// that is not deferred. The caller looks at the queue again afterwards.
    #[inline]
    pub(crate) fn register(&self, waker: &Waker) {
        self.slot.register(waker);
        self.parked.store(true, Ordering::Release);
    }

    /// Wake the reader now, if a waker is registered.
    #[inline]
    pub(crate) fn wake(&self) {
        // Stored before the waker is taken (a release): a reader that this wake schedules and
        // that registers again sets the flag after this store, never before it.
        self.parked.store(false, Ordering::Release);
        self.slot.wake();
    }

    /// A message of the local feed was pushed: wake the reader by the rule above.
    #[inline]
    pub(crate) fn wake_coalesced(self: &Arc<Self>) {
        if !self.parked.load(Ordering::SeqCst) || self.armed.load(Ordering::SeqCst) {
            return;
        }
        self.coalesce();
    }

    #[cold]
    fn coalesce(self: &Arc<Self>) {
        self.coalesce_at(self.now());
    }

    /// [`Self::coalesce`] at the clock reading `now` (the tests give a reading that another
    /// thread's later wake has already passed).
    pub(crate) fn coalesce_at(self: &Arc<Self>, now: u64) {
        let last = self.last.load(Ordering::Relaxed);
        let gap = WAKE_GAP.as_nanos() as u64;
        // A reading older than `last` (a later wake, by another thread, since this thread read
        // the clock) is an age of nothing.
        let age = now.saturating_sub(last);
        if last == NEVER || age >= gap {
            self.last.store(now, Ordering::Relaxed);
            self.wake();
            return;
        }
        if !self.armed.swap(true, Ordering::SeqCst) {
            // The guard is made before the spawn: a spawn that panics (no runtime) or a task
            // that is dropped with its sleep pending (its runtime ended) drops it, and the drop
            // is the flush, so `armed` is never left set with nothing behind it.
            let flush = Flush(Arc::clone(self));
            let rest = Duration::from_nanos(gap - age);
            spawn(async move {
                sleep(rest).await;
                drop(flush);
            });
        }
    }

    /// The armed flush: disarm, then wake if the reader is still parked.
    fn flush(&self) {
        self.armed.store(false, Ordering::SeqCst);
        if self.parked.load(Ordering::SeqCst) {
            self.last.store(self.now(), Ordering::Relaxed);
            self.wake();
        }
    }

    fn now(&self) -> u64 {
        self.epoch.elapsed().as_nanos() as u64
    }
}

/// The armed flush of a [`ReaderWaker`]: dropping it is the flush (the task's end, or the task
/// dropped unrun, or the spawn that panicked).
struct Flush(Arc<ReaderWaker>);

impl Drop for Flush {
    fn drop(&mut self) {
        self.0.flush();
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

/// The sinks a [`Local`] selected from a [`SinkSet`] at one of its generations.
struct Selected {
    generation: u64,
    sinks: Box<[Arc<Sink>]>,
}

/// The sinks that take a channel's messages now, as [`Local::sinks`] read them: a borrow of the
/// feed's cached selection (a slice), held for as long as this is. Reading it clones no `Arc`
/// and takes no lock; it is not kept across an `await`.
pub(crate) struct Readers(Guard<Arc<Selected>>);

impl Deref for Readers {
    type Target = [Arc<Sink>];

    fn deref(&self) -> &[Arc<Sink>] {
        &self.0.sinks
    }
}

/// One channel's local feed: the sinks of its space and mode, and what an item of it carries.
pub(crate) struct Local {
    set: Arc<SinkSet>,
    space: Name,
    mode: ChannelMode,
    author: Arc<Author>,
    slot: u16,
    /// The sinks that take this channel's space and mode, as of the set's generation.
    cached: ArcSwap<Selected>,
    ids: Mutex<Ids>,
}

/// What a feed holds before it has selected, and after it let go: the generation no set has.
fn nothing_selected() -> Arc<Selected> {
    Arc::new(Selected {
        generation: u64::MAX,
        sinks: Box::new([]),
    })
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
            cached: ArcSwap::new(nothing_selected()),
            ids: Mutex::new(Ids::default()),
        }
    }

    /// The sinks that take this channel's messages now; empty when no `Items` does. A node with
    /// no reader pays one atomic load of the set's generation and one borrow of the cache (no
    /// lock, no reference count); the cache is built again only when the set's generation moved,
    /// so a reader added or removed between two emissions is seen by the next one.
    pub(crate) fn sinks(&self) -> Readers {
        let generation = self.set.generation();
        let cached = self.cached.load();
        if cached.generation == generation {
            return Readers(cached);
        }
        drop(cached);
        let mine: Box<[Arc<Sink>]> = self
            .set
            .lock()
            .iter()
            .filter(|s| s.takes(&self.space, self.mode))
            .cloned()
            .collect();
        self.cached.store(Arc::new(Selected {
            generation,
            sinks: mine,
        }));
        Readers(self.cached.load())
    }

    /// Forget the readers this feed last saw: its channel ended, and a reader that is gone must
    /// not stay alive because the feed names it.
    pub(crate) fn release(&self) {
        self.cached.store(nothing_selected());
    }

    /// The first of `sinks` that takes `path`, is a `Block` reader and has no room for a message
    /// of `payload` octets: an emission of a `Reliable` or `Window` channel waits for it. Every
    /// sink is asked before anything is given to any (the caller delivers only when none
    /// blocks), and the answer for a sink with room is a load of one atomic, no lock
    /// ([`Sink::blocks_path`]).
    pub(crate) fn blocked_by(
        sinks: &[Arc<Sink>],
        path: &Name,
        payload: usize,
    ) -> Option<Arc<Sink>> {
        sinks.iter().find(|s| s.blocks_path(path, payload)).cloned()
    }

    /// Give `payload`, emitted at `path` as sequence `seq` of channel `channel`, to every sink
    /// that takes it. Each reader is woken by [`ReaderWaker`]'s rule (at once after a quiet gap,
    /// else by a flush armed for the end of the gap). The payload is borrowed: a copy is made for
    /// the readers (item 9), and only a payload too large to copy is cloned, so the sender's own
    /// buffer is not made shared for a message that is copied (a clone of a `Bytes` that is one
    /// vector's allocates a shared header, and later frees it).
    ///
    /// The item is built once and **moved** into the last reader that wants it (cloned for each
    /// one before it): with one reader, the item goes from where it is built into the reader's
    /// queue under that sink's one lock.
    pub(crate) fn deliver(
        &self,
        sinks: &[Arc<Sink>],
        channel: u64,
        path: &Name,
        payload: &Bytes,
        seq: u64,
    ) {
        // Nothing is made for a message no reader's selector keeps.
        let mut wanting = sinks.iter().filter(|s| s.wants(path));
        let Some(mut sink) = wanting.next() else {
            return;
        };
        let (id, bound) = if self.mode == ChannelMode::Latest {
            self.ids.lock().of(path)
        } else {
            (0, 0)
        };
        let payload = if payload.len() <= COPY_MAX {
            Bytes::copy_from_slice(payload)
        } else {
            payload.clone()
        };
        let pair = Pair::local(channel, id, bound);
        let weight = payload.len();
        let got = Got {
            path: path.clone(),
            bytes: payload,
            author: Arc::clone(&self.author),
            kind: Kind::Emitted(Emitted {
                seq,
                slot: self.slot,
                stands: None,
                verified: true,
            }),
        };
        for next in wanting {
            sink.deliver_local(self.mode, pair, seq, weight, got.clone());
            sink = next;
        }
        sink.deliver_local(self.mode, pair, seq, weight, got);
    }
}

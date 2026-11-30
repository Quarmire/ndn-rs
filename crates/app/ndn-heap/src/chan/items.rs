//! `Items`, what `Heap::get` returns (docs/specs/channel.md, The verbs: put, emit, get): the one
//! stream of a space's kept values and of what its channels deliver to this device, and the sink
//! the receiver pushes emissions into.
//!
//! A [`Sink`] is one `Items`' queues. A `Latest` channel's messages go to a coalescing queue (the
//! newest per author slot of a sender and name, at most 4,096 pairs); a `Reliable` or `Window` channel's go to a
//! FIFO of at most `queue_bytes` (1 MiB). A full FIFO either stalls the stream (the receiver waits
//! before it takes the next stream frame: back pressure to the sender) or discards the oldest and
//! says [`GetNotice::Lagged`], as [`Congestion`] says.
//!
//! The consumer is the limit worth watching (one `poll_next` per message costs about 100 ns), so
//! [`Items::next_batch`] hands over everything queued in one call under one lock, with no wake per
//! item. [`Items::poll_next`](futures::Stream::poll_next) does the same for a run of messages: the
//! poll that finds one takes it with the next few (a *run*, at most [`RUN_ITEMS`] messages and
//! [`RUN_BYTES`] octets of charge) under one lock of a `Block` sink, and the polls that follow
//! hand the run out with no lock. The run stays charged to the sink's bound until each message is
//! handed out, so the queue holds exactly what it held before there was a run.

use std::collections::VecDeque;
use std::ops::{Deref, DerefMut};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};

use futures::Stream;
use ndn_foundation_types::Name;
use parking_lot::{Mutex, MutexGuard};
use tokio::sync::Notify;

use super::fifo::{Entry, Fifo, QUEUE_BYTES};
use super::hub::Listen;
use super::latest::{Coalescing, LATEST_BYTES, PAIRS_MAX, Pair};
use super::local::ReaderWaker;
use super::sessions::EndReason;
use super::verbs::{Congestion, GetNotice, GetOptions, Got, Live, LiveEnd, Modes, Select, Trust};
use super::wire::ChannelMode;
use crate::error::HeapError;
use crate::node::NodeInner;
use crate::query::AnswerSink;
use crate::space::{HeldHeap, KeptFeed, KeptListing, KeptStep, StateFeed};

/// A message on its way to the sinks: the key of its pair, its sequence, the octets it is
/// charged for (what it pins, [`super::message::Message::pinned`]) and the item. The item is
/// taken out by the last sink (moved once, where a drained `Out` would move twice); `None` only
/// after that.
#[derive(Clone, Debug)]
pub(crate) struct Out {
    pub(crate) pair: Pair,
    pub(crate) seq: u64,
    pub(crate) weight: usize,
    pub(crate) got: Option<Got>,
}

/// The most messages the reader of an `Items` takes out of its sink's FIFO in one lock, besides
/// the one it hands out at once: the *run* (see [`Items`]).
pub(crate) const RUN_ITEMS: usize = 64;

/// The most octets, as the FIFO charges them (a message's weight and an entry's overhead), that a
/// run holds. A run takes a message only if it fits in what is left of this. The run **stays
/// charged** to the sink's bound ([`Sink::run_charge`]) until each message is handed out, so this
/// caps only the work of the reader's bookkeeping, never the bound.
pub(crate) const RUN_BYTES: usize = 64 * 1024;

/// The queues of one `Items`.
pub(crate) struct SinkState {
    latest: Coalescing<Got>,
    fifo: Fifo<Got>,
    /// Sessions that ended, told after what is queued: [`GetNotice::LiveEnded`] for the last of a
    /// sender's, [`GetNotice::AuthorEnded`] for a slot whose siblings go on.
    ends: VecDeque<GetNotice>,
    /// Notices that say something about items already given (a retraction), told after what is
    /// queued and before a session's end.
    notices: VecDeque<GetNotice>,
    closed: bool,
}

impl SinkState {
    /// Nothing queued, open.
    fn empty() -> SinkState {
        SinkState {
            latest: Coalescing::new(PAIRS_MAX, LATEST_BYTES),
            fifo: Fifo::new(QUEUE_BYTES),
            ends: VecDeque::new(),
            notices: VecDeque::new(),
            closed: false,
        }
    }

    #[inline(always)]
    fn take_notice_first(&mut self) -> Option<Result<Got, GetNotice>> {
        let missed = self.latest.take_missed();
        if missed > 0 {
            return Some(Err(GetNotice::Lagged { missed }));
        }
        match self.fifo.pop() {
            Some(Entry::Item(got)) => return Some(Ok(got)),
            Some(Entry::Lagged(missed)) => return Some(Err(GetNotice::Lagged { missed })),
            None => {}
        }
        if let Some((_, _, got)) = self.latest.take() {
            return Some(Ok(got));
        }
        if let Some(notice) = self.notices.pop_front() {
            return Some(Err(notice));
        }
        self.ends.pop_front().map(Err)
    }

    /// The next item if the next thing queued is an item, never a notice.
    fn take_item(&mut self) -> Option<Got> {
        if self.latest.pending_missed() > 0 {
            return None;
        }
        match self.fifo.front() {
            Some(Entry::Lagged(_)) => return None,
            Some(Entry::Item(_)) => {
                return match self.fifo.pop() {
                    Some(Entry::Item(got)) => Some(got),
                    _ => unreachable!("the front was an item"),
                };
            }
            None => {}
        }
        self.latest.take().map(|(_, _, got)| got)
    }

    /// After the reader took an item from the front of the FIFO: take the messages that follow
    /// it into `run`, each with its weight, while the next thing queued is a message (never past
    /// a `Lagged` entry or a pending notice of `Latest`, as [`Self::take_item`]), at most
    /// [`RUN_ITEMS`] of them and [`RUN_BYTES`] octets of charge. They are the reader's, taken in
    /// the order they were queued, ahead of whatever is queued after, but their weight is still
    /// charged ([`Sink::run_charge`]: the caller adds what this returns before it lets go of the
    /// lock). Returns the octets taken into the run.
    #[inline(always)]
    fn take_run(&mut self, run: &mut VecDeque<(Got, usize)>) -> usize {
        let mut octets = 0usize;
        while run.len() < RUN_ITEMS && self.latest.pending_missed() == 0 {
            let Some(weight) = self.fifo.front_item_weight() else {
                break;
            };
            if weight > RUN_BYTES - octets {
                break;
            }
            octets += weight;
            match self.fifo.pop() {
                Some(Entry::Item(got)) => run.push_back((got, weight)),
                _ => unreachable!("the front was a message"),
            }
        }
        octets
    }

    /// Queue one message of `mode` that this sink keeps: the one place the receiver's frames and
    /// the local feed put a message into the queues, whatever the reader's congestion says (a
    /// `Block` reader's room is the caller's to have asked first, a `Drop` reader's is made here).
    #[inline(always)]
    fn offer(
        &mut self,
        mode: ChannelMode,
        overflow: Congestion,
        pair: Pair,
        seq: u64,
        weight: usize,
        got: Got,
    ) {
        match mode {
            // An `Ask` channel delivers no message (the receiver drops its frames); were one to
            // arrive it is held as the newest of its name, never queued.
            ChannelMode::Latest | ChannelMode::Ask => {
                self.latest.offer(pair, seq, weight, got);
            }
            ChannelMode::Reliable | ChannelMode::Window => match overflow {
                Congestion::Block => self.fifo.push(got, weight),
                Congestion::Drop => {
                    self.fifo.push_dropping_oldest(got, weight);
                }
            },
        }
    }
}

/// Whether a message of `payload` octets stays within the FIFO's bound when `charged` octets are
/// queued (its messages and the reader's run), or nothing is: the queue takes one message over
/// the bound alone. The test every room question of a sink makes, on a number that may have been
/// read without the lock.
const fn room_for(charged: usize, payload: usize) -> bool {
    charged == 0 || charged.saturating_add(Fifo::<Got>::weight(payload)) <= QUEUE_BYTES
}

/// A sink's state under its lock. Where the lock is let go it records, for the emitters that ask
/// whether this reader has room, what the FIFO holds ([`Sink::blocking`]), so that a question
/// that finds room needs no lock.
struct StateGuard<'a> {
    st: MutexGuard<'a, SinkState>,
    sink: &'a Sink,
}

impl Deref for StateGuard<'_> {
    type Target = SinkState;

    #[inline(always)]
    fn deref(&self) -> &SinkState {
        &self.st
    }
}

impl DerefMut for StateGuard<'_> {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut SinkState {
        &mut self.st
    }
}

impl Drop for StateGuard<'_> {
    #[inline(always)]
    fn drop(&mut self) {
        // Written before the lock is let go (this runs before the field drops), so the value is
        // what the state held at the last release, never an intermediate one.
        if self.sink.overflow == Congestion::Block {
            let charged = if self.st.closed {
                0
            } else {
                self.st.fifo.bytes()
            };
            self.sink.blocking.store(charged, Ordering::Release);
        }
    }
}

/// One `Items`' side of the receiver.
pub(crate) struct Sink {
    pub(crate) space: Name,
    select: Select,
    modes: Modes,
    overflow: Congestion,
    /// Whether this sink waits for a signed checkpoint to cover a frame before it is given it.
    pub(crate) trust: Trust,
    /// A `HELLO` came on a channel this sink takes: the path to a sender works.
    hello: AtomicBool,
    state: Mutex<SinkState>,
    /// For a `Block` reader that is open: the octets its FIFO held when its lock was last let go;
    /// `0` for any other (a closed or dropping reader never makes an emitter wait). Read with no
    /// lock by [`Self::blocks_path`], so an emission that finds room takes none.
    blocking: AtomicUsize,
    /// The octets of the messages in the reader's run ([`Items`]) that it has not handed out
    /// yet: they left the FIFO but are still charged, so every room test counts
    /// `fifo bytes + run_charge` and the queue holds exactly what it held before there was a
    /// run. Added under the lock when a run is taken, taken off (`SeqCst`, with a wake for an
    /// emitter that waits) as each message is handed out ([`Self::run_pop`]).
    run_charge: AtomicUsize,
    waker: Arc<ReaderWaker>,
    /// Woken when the FIFO has room again, or the sink is closed.
    room: Notify,
    /// How many emitters wait on `room` ([`Self::wait_room_for`]): a pop wakes them only then.
    waiting: AtomicUsize,
}

impl Sink {
    pub(crate) fn new(
        space: Name,
        select: Select,
        modes: Modes,
        overflow: Congestion,
        trust: Trust,
    ) -> Sink {
        Sink {
            space,
            select,
            modes,
            overflow,
            trust,
            hello: AtomicBool::new(false),
            state: Mutex::new(SinkState::empty()),
            blocking: AtomicUsize::new(0),
            run_charge: AtomicUsize::new(0),
            waker: Arc::new(ReaderWaker::new()),
            room: Notify::new(),
            waiting: AtomicUsize::new(0),
        }
    }

    /// Whether this sink takes the channels of `space` in `mode`.
    pub(crate) fn takes(&self, space: &Name, mode: ChannelMode) -> bool {
        self.space == *space && self.modes.contains(mode)
    }

    /// Push `outs` of a channel of `mode` that this sink's path filter keeps. `last` says no other
    /// sink follows, so the messages are moved instead of cloned. Wakes the consumer once.
    pub(crate) fn deliver(&self, mode: ChannelMode, outs: &mut [Out], last: bool) {
        if self.push(mode, outs, last) {
            self.waker.wake();
        }
    }

    /// [`Self::deliver`] for the node's own emissions (the local feed): one message, already
    /// known to be wanted by this sink's filter, moved into the queue under the sink's one lock.
    /// The consumer is woken by [`ReaderWaker`]'s rule, not once per call, so a reader that keeps
    /// up with an emitter is not woken for every few messages.
    pub(crate) fn deliver_local(
        &self,
        mode: ChannelMode,
        pair: Pair,
        seq: u64,
        weight: usize,
        got: Got,
    ) {
        {
            let mut st = self.lock();
            if st.closed {
                return;
            }
            st.offer(mode, self.overflow, pair, seq, weight, got);
        }
        self.waker.wake_coalesced();
    }

    /// The sink's state, locked.
    #[inline(always)]
    fn lock(&self) -> StateGuard<'_> {
        StateGuard {
            st: self.state.lock(),
            sink: self,
        }
    }

    /// Queue what this sink's filter keeps of `outs`; whether anything was queued.
    #[inline(always)]
    fn push(&self, mode: ChannelMode, outs: &mut [Out], last: bool) -> bool {
        let mut pushed = false;
        {
            let mut st = self.lock();
            if st.closed {
                return false;
            }
            for out in outs.iter_mut() {
                let wanted = out
                    .got
                    .as_ref()
                    .is_some_and(|got| self.select.matches(&got.path));
                if !wanted {
                    continue;
                }
                let got = if last {
                    out.got.take()
                } else {
                    out.got.clone()
                };
                if let Some(got) = got {
                    pushed = true;
                    st.offer(mode, self.overflow, out.pair, out.seq, out.weight, got);
                }
            }
        }
        pushed
    }

    /// `missed` sequences of a `Reliable` or `Window` channel never came: a notice, in its place
    /// in the queue.
    pub(crate) fn gap(&self, missed: u64) {
        {
            let mut st = self.lock();
            if st.closed {
                return;
            }
            st.fifo.lagged(missed);
        }
        self.waker.wake();
    }

    /// `missed` sequences of a channel of `mode` carried octets of a large message that could not
    /// be gathered (channel.md §19.6): `Lagged` in its place for `Reliable` and `Window`, and the
    /// queue's own count for `Latest`.
    pub(crate) fn lost(&self, mode: ChannelMode, missed: u64) {
        {
            let mut st = self.lock();
            if st.closed {
                return;
            }
            match mode {
                ChannelMode::Latest | ChannelMode::Ask => st.latest.lose(missed),
                ChannelMode::Reliable | ChannelMode::Window => st.fifo.lagged(missed),
            }
        }
        self.waker.wake();
    }

    /// A session of this sink's space ended and no other of its sender's slots is held: told after
    /// what is queued.
    pub(crate) fn end(&self, channel: u64, end: LiveEnd) {
        self.ended(channel, GetNotice::LiveEnded(end));
    }

    /// The session of author `slot` of `writer` ended while the sender's other slots are held: told
    /// after what is queued, and the stream goes on.
    pub(crate) fn author_end(&self, channel: u64, writer: &Name, slot: u16, reason: EndReason) {
        self.ended(
            channel,
            GetNotice::AuthorEnded {
                writer: writer.clone(),
                slot,
                reason,
            },
        );
    }

    fn ended(&self, channel: u64, notice: GetNotice) {
        {
            let mut st = self.lock();
            if st.closed {
                return;
            }
            st.latest.forget_idle(channel);
            st.ends.push_back(notice);
        }
        self.waker.wake();
    }

    /// A signed checkpoint contradicted the frames of `writer`'s channel of author `slot` with
    /// sequences `from` to `to`: told after what is queued, so a consumer that read the items
    /// reads the retraction next.
    pub(crate) fn retract(&self, writer: &Name, slot: u16, from: u64, to: u64) {
        {
            let mut st = self.lock();
            if st.closed {
                return;
            }
            st.notices.push_back(GetNotice::Retracted {
                writer: writer.clone(),
                slot,
                from,
                to,
            });
        }
        self.waker.wake();
    }

    /// A `HELLO` came.
    pub(crate) fn hello_seen(&self) {
        self.hello.store(true, Ordering::Release);
    }

    /// Stop taking messages: the stream ends when what is queued has been read.
    pub(crate) fn close(&self) {
        self.lock().closed = true;
        self.waker.wake();
        self.room.notify_waiters();
    }

    /// The reader is gone: stop taking messages **and let go of what is queued** (its octets are
    /// freed now, not when the last holder of the `Sink` lets go: the senders' local feed names
    /// the sink until its channel emits or ends).
    pub(crate) fn cancel(&self) {
        let queued = std::mem::replace(
            &mut *self.lock(),
            SinkState {
                closed: true,
                ..SinkState::empty()
            },
        );
        drop(queued);
        // Whatever the reader's run held is let go with the reader.
        self.run_charge.store(0, Ordering::SeqCst);
        self.waker.wake();
        self.room.notify_waiters();
    }

    /// The octets charged to this sink's FIFO bound: what it holds and what the reader's run has
    /// yet to hand out.
    fn charged_in(&self, st: &SinkState) -> usize {
        st.fifo.bytes() + self.run_charge.load(Ordering::SeqCst)
    }

    /// The reader hands out run messages that weighed `weight` in all: their charge ends now, as
    /// a FIFO pop's does, and an emitter that waits for room looks again.
    #[inline(always)]
    fn run_pop(&self, weight: usize) {
        self.run_charge.fetch_sub(weight, Ordering::SeqCst);
        if self.waiting.load(Ordering::SeqCst) > 0 {
            self.room.notify_waiters();
        }
    }

    /// Whether this sink's path filter keeps `path`.
    pub(crate) fn wants(&self, path: &Name) -> bool {
        self.select.matches(path)
    }

    /// Every item queued, taken in order (tests of what the feed hands a sink).
    #[cfg(test)]
    pub(crate) fn queued(&self) -> Vec<Got> {
        let mut st = self.lock();
        std::iter::from_fn(|| st.take_item()).collect()
    }

    /// The octets the sink is charged for: its FIFO and the reader's run (tests of the bound).
    #[cfg(test)]
    pub(crate) fn charged(&self) -> usize {
        let st = self.lock();
        self.charged_in(&st)
    }

    /// Whether a `Reliable` or `Window` message cannot be taken now without discarding or
    /// passing the bound: the receiver does not take the next stream frame while this holds.
    pub(crate) fn blocks(&self) -> bool {
        let st = self.lock();
        !st.closed && self.overflow == Congestion::Block && self.charged_in(&st) >= QUEUE_BYTES
    }

    /// Whether a message of `payload` octets cannot be queued now without passing the bound
    /// ([`room_for`] on the charged octets: it fits, or the queue is empty and takes it alone) and the reader is a
    /// `Block` one: the emission of this node waits (the local feed). Unlike [`Self::blocks`] it
    /// is about the message in hand, so a message far over what is left of the bound waits for
    /// the room it needs and never rides on a queue that is merely not full.
    fn blocks_for(&self, payload: usize) -> bool {
        let st = self.lock();
        !st.closed && self.overflow == Congestion::Block && !room_for(self.charged_in(&st), payload)
    }

    /// Whether this sink takes `path` and [`Self::blocks_for`] a message of `payload` octets:
    /// the emission of a `Reliable` or `Window` message at `path` by this node waits for it.
    /// A sink with room answers from [`Self::blocking`] with no lock (the usual case: one atomic
    /// load); only a sink that looks full takes the lock to be sure, so a reader that just made
    /// room is never waited for, and the answer for a blocked reader is the exact one.
    pub(crate) fn blocks_path(&self, path: &Name, payload: usize) -> bool {
        self.select.matches(path)
            && self.overflow == Congestion::Block
            && !room_for(
                self.blocking
                    .load(Ordering::Acquire)
                    .saturating_add(self.run_charge.load(Ordering::SeqCst)),
                payload,
            )
            && self.blocks_for(payload)
    }

    /// Wait until the FIFO has room (or the sink is closed). Returns at once when it has.
    pub(crate) async fn wait_room(&self) {
        self.wait_while(|| self.blocks()).await;
    }

    /// Wait until a message of `payload` octets can be queued (or the sink is closed). The reader
    /// is woken first, whatever the local feed deferred: an emitter that waits for it is the case
    /// where its latency is the emitter's.
    pub(crate) async fn wait_room_for(&self, payload: usize) {
        self.waker.wake();
        self.wait_while(|| self.blocks_for(payload)).await;
    }

    async fn wait_while(&self, blocked: impl Fn() -> bool) {
        // Counted for as long as the wait lives, cancelled or not.
        struct Waiting<'a>(&'a AtomicUsize);
        impl Drop for Waiting<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        self.waiting.fetch_add(1, Ordering::SeqCst);
        let _waiting = Waiting(&self.waiting);
        loop {
            let mut notified = pin!(self.room.notified());
            notified.as_mut().enable();
            if !blocked() {
                return;
            }
            notified.await;
        }
    }

    /// Whether the queue shrank from `was` octets to what it holds in `st` while an emitter
    /// waits for room: the waiter looks again (what it needs is its own to say).
    fn freed(&self, was: usize, st: &SinkState) -> bool {
        self.charged_in(st) < was && self.waiting.load(Ordering::SeqCst) > 0
    }
}

/// What `Heap::get` returns: the kept values of one space whose path matches, then the changes of
/// kept values, and every message the channels of the space deliver to this device whose path
/// matches, and notices, as a [`Stream`] of `Result<Got, GetNotice>`. `Got::kind` says which an
/// item is: [`Kind::Kept`](super::verbs::Kind::Kept) is the register's head of its path (durable,
/// signed), [`Kind::Emitted`](super::verbs::Kind::Emitted) is not (and is never the current
/// value of a path).
///
/// * **Creating it does no I/O.** It registers its kept watcher and its emission sink at
///   creation, so nothing between creation and the first poll is lost. It receives the messages
///   of every session of the space this device holds, in the modes it asked for. Which senders to
///   ask for a session is the caller's (`NodeHandle::ask_channel_in`) in this stage.
/// * **Order.** The kept listing first, always: every path with a value under the selector, in
///   path order, whatever was emitted meanwhile (that is held until the listing was yielded).
///   Then the changes of kept values and the emissions, taken in turn so that neither starves the
///   other, with no order promised between the two. Within the kept source: the register's apply
///   order, never an older value of a path after a newer. Within the emissions: the mode's
///   (below). A notice is told after what is queued before it, as it always was.
/// * **A slow reader never loses a kept value.** The kept queue is bounded
///   (`Config::watch_queue`); when it overflowed the stream is not told a loss, it reads the
///   current value of each path it was not given from the store and goes on. A path that
///   changed several times meanwhile is given its latest value, never an older one after a newer;
///   a path removed meanwhile is told as a removal. `get` gives no history. The
///   queue holds only what the feed can tell (values under the selector and withdrawals), so
///   members changes, alerts and other paths never make it read again. The kept part ends with
///   [`GetNotice::KeptEnded`] when its reader is removed from the sealed space, and when it must
///   read again while an entry of the space is held closed.
/// * **A path put and emitted** gives two items, one `Kept` and one `Emitted`, never merged and
///   never one for the other.
/// * **Order of the emissions.** Within one channel: `Reliable` and `Window` in sequence order,
///   with a [`GetNotice::Lagged`] where messages are missing; `Latest`: the newest message per
///   sender and name, never an older after a newer. Across channels: arrival order.
/// * **A run is read ahead.** The poll that finds a `Reliable` or `Window` message at the front of
///   the emissions' queue of a `Block` reader takes it and the messages that directly follow it
///   (none past a [`GetNotice::Lagged`], and never a `Latest` message, which stays in its
///   coalescing queue until it is handed out) into the `Items`' own buffer, at most 64 messages
///   and 64 KiB of charge, and hands them out one by one. The order is unchanged (a notice that
///   is queued after them is told after them, as it always was), and **the bound is unchanged**:
///   a message of the run stays charged to the queue's 1 MiB until it is handed out (an emitter
///   that waits for room (`Congestion::Block`) goes on at the pop of a run message as at a
///   queue's), so a reader that stops reading holds exactly what the queue would have held;
///   dropping the `Items` frees the run and its charge.
/// * **A gap is never silent** in `Reliable` and `Window`: a frame that does not continue the
///   last one is a `Lagged { missed }` in its place in the stream (`missed` counts sequences,
///   and a control record takes one like a message does). `Latest` expects gaps and notices none;
///   its `Lagged` says only that this consumer was too slow for the bound of 4,096 names.
/// * **A full queue** of a `Reliable` or `Window` channel stalls the stream (the default,
///   [`Congestion::Block`]) or discards the oldest and says `Lagged` ([`Congestion::Drop`]).
/// * **Author slots.** One `Items` takes every slot of a sender's channel of a mode (SHAPES-RING
///   §4.5), with no order between slots: `Reliable` and `Window` are in order within a slot,
///   `Latest` keeps the newest per (slot, path) so two apps writing one path both deliver, and
///   `Lagged` is per slot. `Emitted::slot` tells them apart.
/// * **The end of a session** is told once what was queued before it has been read:
///   `LiveEnded` when no session of any slot of that sender is held any more, and
///   [`GetNotice::AuthorEnded`] for a slot that ends while the sender's others go on. A removed
///   sender is told the first frame after this device holds the removing record.
/// * **Dropping it** cancels the sink: nothing more is queued for it, and a stalled stream is
///   freed.
/// * **What a delivery is worth** (docs/specs/channel.md, Checkpoints). With
///   [`Trust::Prompt`] (the default) an item is delivered as soon as its AEAD opens: it is
///   authenticated as "a holder of the channel key's", never as the sender's:
///   [`Author::by`](super::verbs::Author::by) and [`Author::writer`](super::verbs::Author::writer)
///   (in `Got::author`) name the channel's sender, and [`Emitted::verified`](super::verbs::Emitted)
///   is `false`. A signed checkpoint of the sender then
///   covers it, at most `W = P + d + epsilon` later (the checkpoint period `P`, 20 ms by default,
///   the stream's one-way delay `d` and 1 ms of verification: about **22 ms** on a 1 ms path;
///   [`crate::ChannelInfo::detection_window`] computes it, and
///   [`crate::ChannelConfig::checkpoint`] sets `P`), and the item is the sender's. A frame a key
///   holder forged is exposed by the next checkpoint instead: a
///   [`GetNotice::Retracted`] for its sequences follows what was delivered, evidence is kept
///   ([`crate::host::NodeHandle::channel_evidence`]), the face it came over is asked to be barred
///   from channel frames ([`crate::IngressBar`]; with none attached nothing is barred) and
///   [`crate::Alert::ChannelForgery`] is raised. With
///   [`Trust::Verified`] nothing is delivered before its checkpoint verified: no forgery of a
///   holder is ever delivered, at up to one period of latency. **Checkpoints detect; `Prompt` does
///   not prevent.**
/// * **Silence is not trust.** A `Prompt` receiver that holds frames no verified checkpoint
///   covers for `max(4 x period, 100 ms)` holds what follows until one verifies, and ends the
///   session when none does within 3 s ([`crate::EndReason::Unverifiable`]).
///
/// The stream ends when the node stops. Poll it with [`futures::StreamExt::next`], or take
/// everything queued at once with [`Items::next_batch`].
pub struct Items {
    space: Name,
    /// The emissions, when asked for.
    live: Option<Emission>,
    /// The kept values, when asked for, from the register of a held space or the `WATCH` of an
    /// attached one.
    kept: Option<KeptFeed>,
    /// The answers of a query (`GetOptions::ask`), when asked for: a source of its own, with a
    /// queue of its own.
    answers: Option<Arc<AnswerSink>>,
    /// The state of the space as notices (`GetOptions::state`), when asked for: a source of its
    /// own. Without kept values, emissions or a query it keeps the stream open until it is
    /// dropped or the node stops.
    state: Option<StateFeed>,
    /// The kept listing that [`Items::caught_up`] read before it was asked for.
    ready: VecDeque<Got>,
    /// The source taken last (0 kept, 1 emissions, 2 answers, 3 state): the next poll starts
    /// after it, so the sources take turns.
    last: u8,
    /// What an attached `get` keeps alive while it is read: its space's cell (the last handle
    /// on it sends `RELEASE`) and the guard of its query's `WATCH`.
    #[cfg(feature = "attach")]
    _hold: Option<crate::attach::feed::Hold>,
}

/// The emission side of an `Items`.
struct Emission {
    sink: Arc<Sink>,
    node: Arc<NodeInner>,
    /// Messages the last poll took out of the sink with the one it handed out, in order, not yet
    /// handed out: read with no lock ([`Items::poll_live`]).
    run: VecDeque<(Got, usize)>,
    /// While held, announces of senders over the space make this device ask them.
    _listen: Listen,
}

impl Items {
    /// The next item or notice; `None` once the node has stopped and the queues are read.
    pub async fn next(&mut self) -> Option<Result<Got, GetNotice>> {
        futures::StreamExt::next(self).await
    }

    /// Move everything queued **that is an item** into `buf` in one call, under one lock per
    /// source and with no wake per item, and return how many: the kept listing first, then the
    /// kept changes, then the emissions. It stops, in each source, before a notice: when it
    /// returns `0` with something queued, the next thing is a notice, which [`Items::next`]
    /// yields. Returns `0` with nothing queued too; it never waits.
    pub fn next_batch(&mut self, buf: &mut Vec<Got>) -> usize {
        let before = buf.len();
        buf.extend(self.ready.drain(..));
        if self.kept.is_some() {
            #[cfg(feature = "attach")]
            self.follow_promotion();
            if !self.drain_kept(buf) {
                return buf.len() - before;
            }
            // The old holder's last word is given: the source may change now.
            #[cfg(feature = "attach")]
            if self.follow_promotion() && !self.drain_kept(buf) {
                return buf.len() - before;
            }
        }
        if let Some(live) = &mut self.live {
            // What the last poll took, which was queued before whatever the sink holds now: its
            // charge ends here.
            let released: usize = live.run.iter().map(|(_, weight)| weight).sum();
            buf.extend(live.run.drain(..).map(|(got, _)| got));
            if released > 0 {
                live.sink.run_pop(released);
            }
            let node = &live.node;
            node.chan.rx.sweep_held_if_any(&node.chan.stats.rx);
            let mut st = live.sink.lock();
            let was = live.sink.charged_in(&st);
            while let Some(got) = st.take_item() {
                buf.push(got);
            }
            let freed = live.sink.freed(was, &st);
            drop(st);
            if freed {
                live.sink.room.notify_waiters();
            }
        }
        if let Some(answers) = &self.answers {
            answers.take_items(buf);
        }
        buf.len() - before
    }

    /// Whether a `HELLO` has come on a channel this `Items` takes: the sender says the path
    /// works. `false` says only that none has come yet (and always for an `Items` with
    /// [`Live::Off`]).
    pub fn hello_seen(&self) -> bool {
        self.live
            .as_ref()
            .is_some_and(|live| live.sink.hello.load(Ordering::Acquire))
    }

    /// Resolves once the kept listing was yielded: every path that had a value under the selector
    /// when this `Items` was made has been given by [`Items::next`] or [`Items::next_batch`].
    /// Called before the listing was read, it reads the rest of it into this `Items`' own buffer
    /// first (the next call of `next` gives it, before anything else), so it does not wait for
    /// the caller to read it. At once for an `Items` with `kept: false`.
    pub async fn caught_up(&mut self) {
        if self.kept.is_none() {
            return;
        }
        let ready = &mut self.ready;
        #[cfg(feature = "attach")]
        let (space, kept, state, answers, hold) = (
            &self.space,
            &mut self.kept,
            &mut self.state,
            &self.answers,
            &mut self._hold,
        );
        #[cfg(not(feature = "attach"))]
        let kept = &mut self.kept;
        std::future::poll_fn(|cx| {
            loop {
                let Some(feed) = kept.as_mut() else {
                    return Poll::Ready(());
                };
                match feed.listing(Some(cx.waker())) {
                    KeptListing::Got(got) => ready.push_back(got),
                    KeptListing::Done => return Poll::Ready(()),
                    KeptListing::Waiting => {
                        // The old holder's last word is given and the listing is not all here:
                        // a process that holds the space now has the rest.
                        #[cfg(feature = "attach")]
                        if follow_promotion(space, kept, state, answers, hold) {
                            continue;
                        }
                        return Poll::Pending;
                    }
                }
            }
        })
        .await;
    }

    /// The next item of the kept listing, `None` once the listing is told: the first two steps
    /// of `Stream::poll_next` (what [`Items::caught_up`] buffered, then the feed's listing),
    /// one item at a time and never waiting. The holder's `WATCH` stream reads the listing with
    /// it so that it reads no further ahead than the connection's queue has room for.
    #[cfg(feature = "attach")]
    pub(crate) fn listing_next(&mut self) -> Option<Got> {
        if let Some(got) = self.ready.pop_front() {
            return Some(got);
        }
        match self.kept.as_mut()?.listing(None) {
            KeptListing::Got(got) => Some(got),
            KeptListing::Done | KeptListing::Waiting => None,
        }
    }

    /// The `Items` of an attached `get`: the sources it was given, no emissions (they arrive
    /// with delegated channels), and what keeps its space's cell and its query alive.
    #[cfg(feature = "attach")]
    pub(crate) fn attached(
        space: Name,
        kept: Option<KeptFeed>,
        answers: Option<Arc<AnswerSink>>,
        state: Option<StateFeed>,
        hold: crate::attach::feed::Hold,
    ) -> Items {
        Items {
            space,
            live: None,
            kept,
            answers,
            state,
            ready: VecDeque::new(),
            last: 0,
            _hold: Some(hold),
        }
    }

    /// This `Items` of a held `get` follows the cell of the handle it was made through: when the
    /// cell's backend is replaced (`Node::demote`) its feeds go on from the new one.
    #[cfg(feature = "attach")]
    pub(crate) fn bound_to(mut self, cell: &Arc<crate::space::SpaceCell>) -> Items {
        self._hold = Some(crate::attach::feed::Hold::of(cell));
        self
    }

    /// Read the kept listing and the changes queued into `buf`, without waiting. `false` when
    /// the rest of the listing is on its way (nothing after it is given before it).
    fn drain_kept(&mut self, buf: &mut Vec<Got>) -> bool {
        let Some(feed) = &mut self.kept else {
            return true;
        };
        loop {
            match feed.listing(None) {
                KeptListing::Got(got) => buf.push(got),
                KeptListing::Waiting => return false,
                KeptListing::Done => break,
            }
        }
        while let Some(got) = feed.next_item() {
            buf.push(got);
        }
        true
    }

    /// See [`follow_promotion`].
    #[cfg(feature = "attach")]
    fn follow_promotion(&mut self) -> bool {
        follow_promotion(
            &self.space,
            &mut self.kept,
            &mut self.state,
            &self.answers,
            &mut self._hold,
        )
    }

    /// The emissions side: the next item or notice, as the sink holds it. A poll that finds a
    /// message at the front of the FIFO takes it **and the messages that follow it** (a run,
    /// [`SinkState::take_run`]) under one lock of a `Block` sink, and the next polls hand the
    /// run out with no lock and no sweep: one lock and one wake-up per run and not per message.
    /// The run stays charged to the sink's bound; each message's charge ends as it is handed
    /// out ([`Sink::run_pop`]), as a FIFO pop's does.
    fn poll_live(
        live: &mut Emission,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Got, GetNotice>>> {
        let Emission {
            sink, node, run, ..
        } = live;
        if let Some((got, weight)) = run.pop_front() {
            sink.run_pop(weight);
            return Poll::Ready(Some(Ok(got)));
        }
        node.chan.rx.sweep_held_if_any(&node.chan.stats.rx);
        // What is ready is taken without registering the waker: only a poll that finds nothing
        // registers it, and then looks again, so a message queued between the two is not missed.
        match Self::take_live(sink, run) {
            (Some(item), _) => return Poll::Ready(Some(item)),
            (None, true) => return Poll::Ready(None),
            (None, false) => {}
        }
        sink.waker.register(cx.waker());
        match Self::take_live(sink, run) {
            (Some(item), _) => Poll::Ready(Some(item)),
            (None, true) => Poll::Ready(None),
            (None, false) => Poll::Pending,
        }
    }

    /// The next item or notice the sink holds (with the run behind an item, in `run`), and whether
    /// the sink is closed. Only a `Block` sink gives a run: a `Drop` sink's bound is kept by
    /// discarding from its FIFO, which a run would take messages out of.
    #[inline(always)]
    fn take_live(
        sink: &Sink,
        run: &mut VecDeque<(Got, usize)>,
    ) -> (Option<Result<Got, GetNotice>>, bool) {
        let mut st = sink.lock();
        let was = sink.charged_in(&st);
        let next = st.take_notice_first();
        if matches!(next, Some(Ok(_))) && sink.overflow == Congestion::Block {
            let octets = st.take_run(run);
            if octets > 0 {
                // Before the lock is let go: the FIFO's bytes fall as the run's rise.
                sink.run_charge.fetch_add(octets, Ordering::SeqCst);
            }
        }
        let closed = st.closed;
        let freed = sink.freed(was, &st);
        drop(st);
        if freed {
            sink.room.notify_waiters();
        }
        (next, closed)
    }

    /// The kept side: the next change as an item or a notice.
    fn poll_kept(
        feed: &mut KeptFeed,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Got, GetNotice>>> {
        feed.watch(cx.waker());
        match feed.step() {
            KeptStep::Got(got) => Poll::Ready(Some(Ok(got))),
            KeptStep::Notice(notice) => Poll::Ready(Some(Err(notice))),
            KeptStep::Pending => Poll::Pending,
            KeptStep::Ended => Poll::Ready(None),
        }
    }
}

impl Stream for Items {
    type Item = Result<Got, GetNotice>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        // An attached `Items` whose space this process holds now goes on from the register.
        #[cfg(feature = "attach")]
        {
            this.follow_promotion();
            loop {
                let polled = Items::poll_sources(this, cx);
                // Pending with the old holder's last word given: the source may change now.
                if polled.is_pending() && this.follow_promotion() {
                    continue;
                }
                return polled;
            }
        }
        #[cfg(not(feature = "attach"))]
        Items::poll_sources(this, cx)
    }
}

impl Items {
    /// One pass over the sources: the kept listing first, then each source in turn.
    fn poll_sources(
        this: &mut Items,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Got, GetNotice>>> {
        // The kept listing first, whatever the emissions hold.
        if let Some(got) = this.ready.pop_front() {
            return Poll::Ready(Some(Ok(got)));
        }
        if let Some(feed) = &mut this.kept {
            match feed.listing(Some(cx.waker())) {
                KeptListing::Got(got) => return Poll::Ready(Some(Ok(got))),
                // The listing is read before anything else, so a listing still on its way
                // holds the stream (the feed has the waker).
                KeptListing::Waiting => return Poll::Pending,
                KeptListing::Done => {}
            }
        }
        // Then the sources in turn: the poll starts after the one that gave last.
        let (mut kept_ended, mut live_ended, mut answers_ended, mut state_ended) = (
            this.kept.is_none(),
            this.live.is_none(),
            this.answers.is_none(),
            this.state.is_none(),
        );
        for step in 1..=4 {
            match (this.last + step) % 4 {
                0 => {
                    if let Some(feed) = &mut this.kept {
                        match Self::poll_kept(feed, cx) {
                            Poll::Ready(Some(next)) => {
                                this.last = 0;
                                return Poll::Ready(Some(next));
                            }
                            Poll::Ready(None) => kept_ended = true,
                            Poll::Pending => {}
                        }
                    }
                }
                1 => {
                    if let Some(live) = &mut this.live {
                        match Self::poll_live(live, cx) {
                            Poll::Ready(Some(next)) => {
                                this.last = 1;
                                return Poll::Ready(Some(next));
                            }
                            Poll::Ready(None) => live_ended = true,
                            Poll::Pending => {}
                        }
                    }
                }
                2 => {
                    if let Some(answers) = &this.answers {
                        match answers.poll_next(cx) {
                            Poll::Ready(Some(next)) => {
                                this.last = 2;
                                return Poll::Ready(Some(next));
                            }
                            Poll::Ready(None) => answers_ended = true,
                            Poll::Pending => {}
                        }
                    }
                }
                _ => {
                    if let Some(state) = &mut this.state {
                        match state.poll(cx) {
                            Poll::Ready(Some(notice)) => {
                                this.last = 3;
                                return Poll::Ready(Some(Err(notice)));
                            }
                            Poll::Ready(None) => state_ended = true,
                            Poll::Pending => {}
                        }
                    }
                }
            }
        }
        // A query alone (no kept values, no emissions) ends after its `AnswersDone`, and a state
        // feed alone when the node stops; with any of the others on, the stream goes on.
        if kept_ended && live_ended && answers_ended && state_ended {
            Poll::Ready(None)
        } else {
            Poll::Pending
        }
    }
}

/// An `Items` whose cell moved (`AttachedNode::promote` swapped it to the held space, `Node::demote`
/// to an attached one) goes on from the backend the cell has now: its kept feed from the register
/// or the holder's `WATCH` ([`KeptFeed::follow_cell`]: after the old source's last word is given,
/// with the same memory of what it told, and [`GetNotice::HolderChanged`] first), its state feed
/// from the space or the mirror ([`StateFeed::follow_cell`]). A query that ran at the node the cell
/// left ended with it: it is told so, once. Returns whether the kept source changed, so the
/// caller reads it again. A cell that never moved costs one atomic load.
///
/// What the `Items` keeps of its cell stays (a later move is followed the same way); the guard of
/// a query's `WATCH` at an attached node is let go once the kept part is not that node's.
#[cfg(feature = "attach")]
pub(crate) fn follow_promotion(
    space: &Name,
    kept: &mut Option<KeptFeed>,
    state: &mut Option<StateFeed>,
    answers: &Option<Arc<AnswerSink>>,
    hold: &mut Option<crate::attach::feed::Hold>,
) -> bool {
    use crate::space::Follow;
    let Some(h) = hold.as_mut() else {
        return false;
    };
    if !h.moved() {
        return false;
    }
    // The epoch before the backend: a move in between is followed at the next poll.
    let epoch = h.epoch();
    let backend = h.backend();
    if let Some(answers) = answers {
        crate::attach::feed::end_query(
            answers,
            space,
            "this process handed the node over, or took it, while this query ran: its answers \
             are over, and the query is not asked again (ask again with a new `get`)"
                .into(),
            crate::error::NextStep::RetryLater,
        );
    }
    let mut settled = true;
    if let Some(state) = state
        && state.follow_cell(&backend) == Follow::Waiting
    {
        settled = false;
    }
    let mut moved = false;
    if let Some(feed) = kept {
        match feed.follow_cell(&backend) {
            Follow::Moved => moved = true,
            Follow::Waiting => settled = false,
            Follow::Settled => {}
        }
    }
    if settled {
        h.settle(epoch, matches!(kept, Some(KeptFeed::Remote(_))));
    }
    moved
}

impl Drop for Items {
    fn drop(&mut self) {
        // The kept feed closes its watcher as it is dropped.
        if let Some(live) = &self.live {
            live.sink.cancel();
            live.node.chan.rx.remove_sink(&live.sink);
            // A session no other `Items` takes lapses, and its route is given up.
            live.node.chan_route_release(&live.sink);
        }
        // The query is cancelled: its Interests are dropped, its pending slots released, and a
        // late answer is discarded.
        if let Some(answers) = &self.answers {
            answers.close();
        }
    }
}

impl std::fmt::Debug for Items {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Items")
            .field("space", &self.space)
            .finish_non_exhaustive()
    }
}

/// The refusal of live data (emissions, channels) of a space this device only follows: a
/// follower takes no part in channels. `get` and the attached `READ_OPEN` refuse it in these
/// words.
pub(crate) fn follower_refusal(space: &Name) -> HeapError {
    HeapError::NotAllowed {
        space: space.clone(),
        why: "this device only follows the space and takes no part in its channels: open it as a \
              member, or read the kept values with `Live::Off`"
            .into(),
    }
}

impl HeldHeap {
    /// What this space holds and what its channels deliver, as one stream: the kept values of
    /// the paths under `what` (a path, or everything under a prefix) in path order, then the
    /// changes of kept values as they arrive, and, with [`GetOptions::live`] of
    /// [`Live::Emitted`] (the default), the emissions of the sessions this device holds
    /// ([`crate::host::NodeHandle::ask_channel_in`] asks a sender for one) in the modes
    /// `opts.modes` joins. Creating it does no network I/O and registers both feeds, so nothing
    /// that comes after this call is lost. See [`Items`] for the order, what a slow reader
    /// keeps and loses, and what `by` is.
    ///
    /// With [`GetOptions::ask`] the same stream also carries the answers of a query to the
    /// space's servers (docs/specs/query.md): the call judges the request and **spawns** the
    /// query on the node's tasks, so it does no I/O here; each answer is a
    /// [`Kind::Answered`](super::verbs::Kind::Answered) item, a failed server is a
    /// [`GetNotice::QueryFailed`], and [`GetNotice::AnswersDone`] ends the query. With
    /// `kept: false` and [`Live::Off`] the stream is that query alone and ends after
    /// `AnswersDone`. Dropping the `Items` cancels the query.
    ///
    /// # Errors
    ///
    /// [`HeapError::BadRequest`] for `kept: false` with [`Live::Off`] and no `ask` (it asks for
    /// nothing: ask for kept values, emissions, a query, or a combination), and for an `ask`
    /// that is over a limit (a query over 2,048 octets, or over 1,024 on [`QueryPath::Channel`],
    /// or one whose frame would pass 1,150 octets there; a deadline of zero or over 10 s; more
    /// than 16 devices named; an `answer_max` of zero or over 4,096 on [`QueryPath::Signed`] and
    /// over 65,536 on `Channel` and `Auto`; [`Ask::proof`] on `Channel`), each with its reason;
    /// [`HeapError::NotAllowed`] for emissions or a query of a space this device only follows
    /// (a follower takes no part in channels or queries: open the space as a member; it may
    /// read kept values with [`Live::Off`]) and for a query from a device that is no listed
    /// member; [`HeapError::NotReady`] for a query before the space's record is held;
    /// [`HeapError::Sealed`] when the space is sealed and this device's person is no reader of
    /// it (kept values only: with `kept: false` a non-member gets no session, so no emission).
    ///
    /// [`QueryPath::Channel`]: crate::QueryPath::Channel
    /// [`QueryPath::Signed`]: crate::QueryPath::Signed
    /// [`Ask::proof`]: crate::Ask::proof
    pub fn get(&self, what: Select, opts: GetOptions) -> Result<Items, HeapError> {
        let run = match &opts.ask {
            Some(ask) => Some(self.node.query_prepare(&self.inner, &what, ask.clone())?),
            None => None,
        };
        let items = self.items(what, opts, run.as_ref().map(|run| Arc::clone(&run.sink)))?;
        if let Some(run) = run {
            self.node.query_spawn(run);
        }
        Ok(items)
    }

    /// [`Heap::get`] with the answer queue given: nothing asks the servers for it.
    pub(crate) fn items(
        &self,
        what: Select,
        opts: GetOptions,
        answers: Option<Arc<AnswerSink>>,
    ) -> Result<Items, HeapError> {
        let live = opts.live == Live::Emitted;
        if !opts.kept && !live && answers.is_none() && opts.state.is_empty() {
            return Err(HeapError::BadRequest {
                why:
                    "`kept: false` with `Live::Off`, no `ask` and no `state` asks for nothing: ask \
                      for kept values (`kept: true`), for emissions (`live: Live::Emitted`), for a \
                      query (`ask`), for notices of the state of the space (`state`), or a \
                      combination"
                        .into(),
            });
        }
        if live && self.inner.follower {
            return Err(follower_refusal(&self.inner.name));
        }
        let kept = if opts.kept {
            Some(KeptFeed::Register(self.inner.kept_feed(
                &self.node,
                what.clone(),
                opts.heads,
            )?))
        } else {
            None
        };
        // Before the emission sink is registered: a refusal leaves nothing behind.
        let state = if opts.state.is_empty() {
            None
        } else {
            Some(self.inner.state_feed(&self.node, opts.state)?)
        };
        let live = live.then(|| {
            let sink = Arc::new(Sink::new(
                self.inner.name.clone(),
                what,
                opts.modes,
                opts.congestion,
                opts.trust,
            ));
            let listen = self.node.chan_listen(&self.inner.name);
            self.node.chan.rx.add_sink(Arc::clone(&sink));
            Emission {
                sink,
                node: Arc::clone(&self.node),
                _listen: listen,
                run: VecDeque::new(),
            }
        });
        Ok(Items {
            space: self.inner.name.clone(),
            live,
            kept,
            answers,
            state,
            ready: VecDeque::new(),
            last: 0,
            #[cfg(feature = "attach")]
            _hold: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The room test an emitter makes on the number it read with no lock is the FIFO's own
    /// ([`Fifo::fits`]), for every fill and message size around the bound.
    #[test]
    fn room_for_is_what_the_fifo_says() {
        let sizes = [
            0,
            1,
            63,
            64,
            65,
            1000,
            QUEUE_BYTES / 2,
            QUEUE_BYTES - 65,
            QUEUE_BYTES - 64,
            QUEUE_BYTES - 63,
            QUEUE_BYTES,
            QUEUE_BYTES * 2,
            usize::MAX - 63,
            usize::MAX,
        ];
        for queued in std::iter::once(None).chain(sizes.iter().map(Some)) {
            let mut fifo = Fifo::<()>::new(QUEUE_BYTES);
            if let Some(&payload) = queued
                && payload < QUEUE_BYTES * 2
            {
                fifo.push((), payload);
            }
            for &payload in &sizes {
                assert_eq!(
                    room_for(fifo.bytes(), payload),
                    fifo.fits(payload),
                    "{} queued, {payload} octets",
                    fifo.bytes()
                );
            }
        }
    }
}

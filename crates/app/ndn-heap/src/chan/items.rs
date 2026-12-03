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
//! item.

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
use crate::error::{Access, HeapError};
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
    /// A fence is the last thing queued and nothing came since: another fence adds nothing, read
    /// or not (a demotion and the promotion that ends its window are one change of holder).
    #[cfg(feature = "attach")]
    fenced: bool,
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
            #[cfg(feature = "attach")]
            fenced: false,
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
            Some(Entry::Fence) => return Some(Err(GetNotice::HolderChanged)),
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
            Some(Entry::Lagged(_) | Entry::Fence) => return None,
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

    /// What is queued came from one source and what follows comes from another (the holder
    /// changed): the queued items are kept and given first (a `Latest` queue's newest-per-name
    /// items join the FIFO, whose order they had never promised among themselves), then
    /// [`GetNotice::HolderChanged`], then whatever the new source brings. Nothing offered after
    /// this call can be given before the notice: the notice is in its place in the FIFO, which
    /// every take drains before the newest-per-name queue. A second fence with nothing offered
    /// since the first is nothing: it is the same change of holder.
    #[cfg(feature = "attach")]
    fn fence(&mut self) {
        if self.fenced {
            return;
        }
        while let Some((_, _, got)) = self.latest.take() {
            let payload = got.bytes.len();
            self.fifo.push(got, payload);
        }
        self.fifo.fence();
        self.fenced = true;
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
        #[cfg(feature = "attach")]
        {
            self.fenced = false;
        }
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
/// queued, or nothing is ([`Fifo::fits`], on a number that was read without the lock).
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
    waker: Arc<ReaderWaker>,
    /// Woken when the FIFO has room again, or the sink is closed.
    room: Notify,
    /// How many emitters wait on `room` ([`Self::wait_room_for`]): a pop wakes them only then.
    waiting: AtomicUsize,
    /// The `Items` of this sink follows its cell: a demotion leaves it in place when the node
    /// stops, and its `Items` moves it to the new holder's node as it is next polled.
    #[cfg(feature = "attach")]
    carried: AtomicBool,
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
            waker: Arc::new(ReaderWaker::new()),
            room: Notify::new(),
            waiting: AtomicUsize::new(0),
            #[cfg(feature = "attach")]
            carried: AtomicBool::new(false),
        }
    }

    /// Whether this sink takes the channels of `space` in `mode`.
    pub(crate) fn takes(&self, space: &Name, mode: ChannelMode) -> bool {
        self.space == *space && self.modes.contains(mode)
    }

    /// The modes this sink takes.
    #[cfg(feature = "attach")]
    pub(crate) fn modes(&self) -> Modes {
        self.modes
    }

    /// This sink's `Items` follows its cell ([`crate::space::SpaceCell`]): a demotion does not end
    /// it.
    #[cfg(feature = "attach")]
    pub(crate) fn carry(&self) {
        self.carried.store(true, Ordering::Release);
    }

    /// Whether [`Self::carry`] was called.
    #[cfg(feature = "attach")]
    pub(crate) fn is_carried(&self) -> bool {
        self.carried.load(Ordering::Acquire)
    }

    /// The source of this sink's frames is another holder's from here on: see
    /// [`SinkState::fence`]. The `Items` tells the notice once per change of holder, whichever of
    /// its parts reaches its marker first ([`Rounds`]).
    #[cfg(feature = "attach")]
    pub(crate) fn holder_changed(&self) {
        {
            let mut st = self.lock();
            if st.closed {
                return;
            }
            st.fence();
        }
        self.waker.wake();
    }

    /// Wake the reader of this sink: its `Items` polls again (a handover moved its cell).
    #[cfg(feature = "attach")]
    pub(crate) fn wake_reader(&self) {
        self.waker.wake();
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
        self.waker.wake();
        self.room.notify_waiters();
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

    /// The octets the FIFO is charged for (tests of the bound).
    #[cfg(test)]
    pub(crate) fn charged(&self) -> usize {
        self.lock().fifo.bytes()
    }

    /// Whether a `Reliable` or `Window` message cannot be taken now without discarding or
    /// passing the bound: the receiver does not take the next stream frame while this holds.
    pub(crate) fn blocks(&self) -> bool {
        let st = self.lock();
        !st.closed && self.overflow == Congestion::Block && st.fifo.is_full()
    }

    /// Whether a message of `payload` octets cannot be queued now without passing the bound
    /// ([`Fifo::fits`]: it fits, or the queue is empty and takes it alone) and the reader is a
    /// `Block` one: the emission of this node waits (the local feed). Unlike [`Self::blocks`] it
    /// is about the message in hand, so a message far over what is left of the bound waits for
    /// the room it needs and never rides on a queue that is merely not full.
    fn blocks_for(&self, payload: usize) -> bool {
        let st = self.lock();
        !st.closed && self.overflow == Congestion::Block && !st.fifo.fits(payload)
    }

    /// Whether this sink takes `path` and [`Self::blocks_for`] a message of `payload` octets:
    /// the emission of a `Reliable` or `Window` message at `path` by this node waits for it.
    /// A sink with room answers from [`Self::blocking`] with no lock (the usual case: one atomic
    /// load); only a sink that looks full takes the lock to be sure, so a reader that just made
    /// room is never waited for, and the answer for a blocked reader is the exact one.
    pub(crate) fn blocks_path(&self, path: &Name, payload: usize) -> bool {
        self.select.matches(path)
            && self.overflow == Congestion::Block
            && !room_for(self.blocking.load(Ordering::Acquire), payload)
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
        st.fifo.bytes() < was && self.waiting.load(Ordering::SeqCst) > 0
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
    /// How many `HolderChanged` each part reached and how many were told.
    #[cfg(feature = "attach")]
    notices: Rounds,
}

/// `GetNotice::HolderChanged` once per change of holder for an `Items` with several parts: each
/// part (the kept feed, the emission sink) puts its own marker at each change of holder, and the
/// first part to reach its `n`-th marker tells the `n`-th notice; the others' `n`-th is not told.
#[cfg(feature = "attach")]
#[derive(Default)]
struct Rounds {
    kept: u64,
    live: u64,
    told: u64,
}

#[cfg(feature = "attach")]
impl Rounds {
    /// Part `part` (0 kept, 1 emissions, as `Items::last`) reached a marker: whether to tell it.
    fn admit(&mut self, part: u8) -> bool {
        let reached = match part {
            0 => &mut self.kept,
            _ => &mut self.live,
        };
        *reached += 1;
        if *reached > self.told {
            self.told = *reached;
            true
        } else {
            false
        }
    }
}

/// Where the emissions an `Items` reads are delivered: the receiver of the node that holds the
/// space, or the channel-only node of an attached app.
pub(crate) enum Source {
    /// A held node: frames come from its forwarder or its rings, its own emissions from its local
    /// feed.
    Held(Arc<NodeInner>),
    /// An attached app's node: its own emissions from its local feed, and what its reading half
    /// delivers into the sinks of its set (the rings the holder names).
    #[cfg(feature = "attach")]
    Attached(Arc<crate::attach::node::Shared>),
}

impl Source {
    /// Give a sink what a receiver held back for a clock that moved (a held node's frames
    /// waiting for a checkpoint): one test of one flag on a held node, the same on an attached
    /// one.
    #[inline(always)]
    #[cfg_attr(not(feature = "attach"), allow(irrefutable_let_patterns))]
    fn sweep(&self) {
        if let Source::Held(node) = self {
            node.chan.rx.sweep_held_if_any(&node.chan.stats.rx);
        }
        #[cfg(feature = "attach")]
        if let Source::Attached(shared) = self {
            shared.chan.sweep_held();
        }
    }
}

/// The emission side of an `Items`.
pub(crate) struct Emission {
    sink: Arc<Sink>,
    node: Source,
    /// While held, announces of senders over the space make this device ask them.
    _listen: Option<Listen>,
    /// While attached, the listener at the holder that has it push the sessions of siblings and
    /// remote senders (`READ_OPEN` with no sender): shared by every `get` of the app over the
    /// same space and modes, closed with the last of them.
    #[cfg(feature = "attach")]
    reading: Option<Arc<crate::attach::reader::Listener>>,
}

impl Emission {
    /// The emissions of an attached `get`: a sink in the channel-only node's set, which the local
    /// feed of each channel the app writes delivers into (verified), and which the app's reader
    /// delivers into from the rings the holder names; and the listener at the holder.
    /// Registered before `get` returns, as a held `get`'s are.
    #[cfg(feature = "attach")]
    pub(crate) fn attached(
        shared: &Arc<crate::attach::node::Shared>,
        space: Name,
        what: Select,
        opts: &GetOptions,
    ) -> Emission {
        let sink = Arc::new(Sink::new(
            space.clone(),
            what,
            opts.modes,
            opts.congestion,
            opts.trust,
        ));
        // An attached `get` follows its cell (a promotion moves it to the node's receiver).
        sink.carry();
        shared.chan.add_sink(Arc::clone(&sink));
        let reading = shared.reader.listen(shared, &space, opts.modes);
        Emission {
            sink,
            node: Source::Attached(Arc::clone(shared)),
            _listen: None,
            reading,
        }
    }

    /// Keep the listener open on the link the node has now: a rebind opened a new one, and the
    /// listener asks the new holder again as this `Items` is next polled (one atomic load while
    /// the link has not changed).
    #[inline(always)]
    fn refresh(&self) {
        #[cfg(feature = "attach")]
        if let (Source::Attached(shared), Some(listener)) = (&self.node, &self.reading) {
            listener.keep_open(shared);
        }
    }

    /// Take the sink out of the source that feeds it.
    fn detach(&self) {
        match &self.node {
            Source::Held(node) => {
                node.chan.rx.remove_sink(&self.sink);
                // A session no other `Items` takes lapses, and its route is given up.
                node.chan_route_release(&self.sink);
            }
            #[cfg(feature = "attach")]
            Source::Attached(shared) => shared.chan.remove_sink(&self.sink),
        }
    }

    /// The cell this `Items` follows moved (a promotion, a demotion): the live part goes on from
    /// the source the cell's backend is now. What the sink queued stays and is given first; then
    /// its marker, [`GetNotice::HolderChanged`] (told once per change of holder by the `Items`,
    /// [`Rounds`]); then what the new source brings (the marker is in place before the sink can
    /// be given anything of the new source, whenever the new source starts). A source the sink
    /// is in already is left alone.
    #[cfg(feature = "attach")]
    fn follow_cell(&mut self, backend: &crate::space::Backend) {
        use crate::space::Backend;
        match (backend, &self.node) {
            (Backend::Held(held), Source::Held(node)) if Arc::ptr_eq(&held.node, node) => return,
            (Backend::Attached(space), Source::Attached(shared))
                if Arc::ptr_eq(space.node(), shared) =>
            {
                return;
            }
            (Backend::Held(held), _) if held.node.chan.rx.holds(&self.sink) => {
                // A promotion moved the sink at once, fenced: the `Items` takes the node as its
                // source.
                self.detach();
                self._listen = Some(held.node.chan_listen(&self.sink.space));
                self.node = Source::Held(Arc::clone(&held.node));
                self.reading = None;
                return;
            }
            (Backend::Attached(space), _) if space.node().chan.rx().holds(&self.sink) => {
                // The demotion put the sink in the attached node's receiver at once, fenced.
                let shared = space.node();
                self.detach();
                self.reading = shared
                    .reader
                    .listen(shared, &self.sink.space, self.sink.modes());
                self._listen = None;
                self.node = Source::Attached(Arc::clone(shared));
                return;
            }
            _ => {}
        }
        match (backend, &self.node) {
            (Backend::Held(held), _) => {
                self.detach();
                self.sink.holder_changed();
                held.node.chan.rx.add_sink(Arc::clone(&self.sink));
                self._listen = Some(held.node.chan_listen(&self.sink.space));
                self.node = Source::Held(Arc::clone(&held.node));
                // The listener at the old holder is let go with it: its sessions go silently.
                self.reading = None;
            }
            (Backend::Attached(space), _) => {
                self.detach();
                self.sink.holder_changed();
                let shared = space.node();
                shared.chan.add_sink(Arc::clone(&self.sink));
                self.reading = shared
                    .reader
                    .listen(shared, &self.sink.space, self.sink.modes());
                self._listen = None;
                self.node = Source::Attached(Arc::clone(shared));
            }
        }
    }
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
        #[cfg(feature = "attach")]
        self.follow_promotion();
        if self.kept.is_some() {
            if !self.drain_kept(buf) {
                return buf.len() - before;
            }
            // The old holder's last word is given: the source may change now.
            #[cfg(feature = "attach")]
            if self.follow_promotion() && !self.drain_kept(buf) {
                return buf.len() - before;
            }
        }
        if let Some(live) = &self.live {
            live.refresh();
            live.node.sweep();
            let mut st = live.sink.lock();
            let was = st.fifo.bytes();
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
        let (space, live, kept, state, answers, hold) = (
            &self.space,
            &mut self.live,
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
                        if follow_promotion(space, live, kept, state, answers, hold) {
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

    /// The `Items` of an attached `get`: the sources it was given (its emissions are the app's
    /// own, at the channel-only node's local feed), and what keeps its space's cell and its
    /// query alive.
    #[cfg(feature = "attach")]
    pub(crate) fn attached(
        space: Name,
        live: Option<Emission>,
        kept: Option<KeptFeed>,
        answers: Option<Arc<AnswerSink>>,
        state: Option<StateFeed>,
        hold: crate::attach::feed::Hold,
    ) -> Items {
        Items {
            space,
            live,
            kept,
            answers,
            state,
            ready: VecDeque::new(),
            last: 0,
            notices: Rounds::default(),
            _hold: Some(hold),
        }
    }

    /// This `Items` of a held `get` follows the cell of the handle it was made through: when the
    /// cell's backend is replaced (`Node::demote`) its feeds go on from the new one.
    #[cfg(feature = "attach")]
    pub(crate) fn bound_to(mut self, cell: &Arc<crate::space::SpaceCell>) -> Items {
        self._hold = Some(crate::attach::feed::Hold::of(cell));
        if let Some(live) = &self.live {
            live.sink.carry();
        }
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
            &mut self.live,
            &mut self.kept,
            &mut self.state,
            &self.answers,
            &mut self._hold,
        )
    }

    /// The emissions side: the next item or notice, as the sink holds it.
    fn poll_live(
        node: &Source,
        sink: &Sink,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Got, GetNotice>>> {
        node.sweep();
        // What is ready is taken without registering the waker: only a poll that finds nothing
        // registers it, and then looks again, so a message queued between the two is not missed.
        match Self::take_live(sink) {
            (Some(item), _) => return Poll::Ready(Some(item)),
            (None, true) => return Poll::Ready(None),
            (None, false) => {}
        }
        sink.waker.register(cx.waker());
        match Self::take_live(sink) {
            (Some(item), _) => Poll::Ready(Some(item)),
            (None, true) => Poll::Ready(None),
            (None, false) => Poll::Pending,
        }
    }

    /// The next item or notice the sink holds, and whether the sink is closed.
    #[inline(always)]
    fn take_live(sink: &Sink) -> (Option<Result<Got, GetNotice>>, bool) {
        let mut st = sink.lock();
        let was = st.fifo.bytes();
        let next = st.take_notice_first();
        let closed = st.closed;
        let freed = sink.freed(was, &st);
        drop(st);
        if freed {
            sink.room.notify_waiters();
        }
        (next, closed)
    }

    /// The next item or notice the sink holds, if it holds one now: [`Self::poll_live`]'s first
    /// take, with no waker registered. A closed sink with nothing queued is told by `poll_live`.
    fn ready_live(node: &Source, sink: &Sink) -> Option<Result<Got, GetNotice>> {
        node.sweep();
        Self::take_live(sink).0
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
                // One `HolderChanged` per change of holder: the part that reaches its marker
                // second is not told again.
                if let Poll::Ready(Some(Err(GetNotice::HolderChanged))) = &polled
                    && !this.notices.admit(this.last)
                {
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
        if let Some(live) = &this.live {
            live.refresh();
        }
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
        // With a kept feed and no query and no state feed (which register their wakers as they
        // are polled, and would be starved if skipped) the kept changes and the emissions are the
        // sources. A first pass takes what is ready, in the order and with the turns the pass
        // below has, and registers no waker: a poll that finds something does not pay for a
        // registration it does not need (with no kept feed there is nothing to save). Only a poll
        // that finds nothing runs the pass below, which registers and looks again, so no wake is
        // lost (the argument of [`Self::poll_live`] stands: every `Pending` is returned by that
        // pass, after every waker was registered and every source looked at once more).
        if this.kept.is_some() && this.answers.is_none() && this.state.is_none() {
            let live_first = this.last == 0;
            for live_turn in [live_first, !live_first] {
                if live_turn {
                    if let Some(live) = &this.live
                        && let Some(next) = Self::ready_live(&live.node, &live.sink)
                    {
                        this.last = 1;
                        return Poll::Ready(Some(next));
                    }
                } else if let Some(feed) = &mut this.kept {
                    match feed.step() {
                        KeptStep::Got(got) => {
                            this.last = 0;
                            return Poll::Ready(Some(Ok(got)));
                        }
                        KeptStep::Notice(notice) => {
                            this.last = 0;
                            return Poll::Ready(Some(Err(notice)));
                        }
                        // Told by the pass below, which has the waker to register.
                        KeptStep::Pending | KeptStep::Ended => {}
                    }
                }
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
                    if let Some(live) = &this.live {
                        match Self::poll_live(&live.node, &live.sink, cx) {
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
/// with the same memory of what it told), its live part at the new source
/// ([`Emission::follow_cell`]), its state feed from the space or the mirror
/// ([`StateFeed::follow_cell`]). A query that ran at the node the cell left ended with it: it is
/// told so, once. Returns whether the kept source changed, so the caller reads it again. A cell
/// that never moved costs one atomic load.
///
/// **[`GetNotice::HolderChanged`] is told exactly once per change of holder.** Each part keeps
/// its own order: the kept feed's marker comes before the first thing the new source gives it,
/// however many polls the new source takes to be reached; the sink's marker comes after every
/// emission of the old source and before any of the new (a second marker with nothing between
/// is no marker: a demotion and the promotion or rebind that ends its window are one change).
/// The `Items` tells the marker of whichever part reaches it first and not the other's
/// ([`Rounds`]).
///
/// **No wakeup is lost across the handover.** A kept feed that cannot go on yet (its node is not
/// live: between `demote` and `rebind`, or after a rebind whose link was lost again) returns
/// `Waiting`; the caller polls the sources (which registers its waker on the feed's queue) and
/// then calls this again, so a commit that lands between the two is seen by the second call,
/// and one that lands after it wakes the queue: every rebind and promotion wakes the handover's
/// spaces (`SpaceInner::wake_feeds` reaches the queues the demotion's close closed) and the
/// carried sinks of live-only `get`s (`Handover::wake`).
///
/// What the `Items` keeps of its cell stays (a later move is followed the same way); the guard of
/// a query's `WATCH` at an attached node is let go once the kept part is not that node's.
#[cfg(feature = "attach")]
pub(crate) fn follow_promotion(
    space: &Name,
    live: &mut Option<Emission>,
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
    if let Some(live) = live {
        live.follow_cell(&backend);
    }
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
            live.detach();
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
        refused: Access::TakePart,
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
                node: Source::Held(Arc::clone(&self.node)),
                _listen: Some(listen),
                #[cfg(feature = "attach")]
                reading: None,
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
            notices: Rounds::default(),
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

    /// A follower can read the kept values; what it is refused is taking part in channels.
    #[test]
    fn a_follower_is_refused_taking_part_not_reading() {
        let words = follower_refusal(&crate::test_kit::n("/s")).to_string();
        assert!(
            words.starts_with("this device may not take part in /s"),
            "{words}"
        );
    }
}

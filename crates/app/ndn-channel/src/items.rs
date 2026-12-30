//! `Items`, what `get` returns: the stream of what the channels of a collection deliver to this
//! process, and the sink the receiver pushes messages into.
//!
//! A [`Sink`] is one `Items`' queues. A `Latest` channel's messages go to a coalescing queue (the
//! newest per channel and path, at most 4,096 pairs); a `Reliable` or `Window` channel's go to a
//! FIFO of at most `queue_bytes` (1 MiB). A full FIFO stalls the stream (the receiver waits
//! before it takes the next stream frame: back pressure to the sender).

use std::collections::VecDeque;
use std::ops::{Deref, DerefMut};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};

use bytes::Bytes;
use futures::Stream;
use futures::future::select;
use ndn_packet::Name;
use ndn_policy::PolicyId;
use ndn_refusal::{NextStep, Refused};
use parking_lot::{Mutex, MutexGuard};
use tokio::sync::Notify;
use tokio::sync::futures::OwnedNotified;

use super::api::{Got, Kept, Message, Notice, Select};
use super::core::{CoreFuture, Standing};
use super::fifo::{Entry, Fifo, QUEUE_BYTES};
use super::kept::{self, Next, Owed, Reader, Shelf};
use super::latest::{Coalescing, LATEST_BYTES, PAIRS_MAX, Pair};
use super::local::ReaderWaker;
use super::task::{Hub, Over};
use super::wire::ChannelMode;

/// A message on its way to the sinks: the key of its pair, the octets it is
/// charged for (what it pins, [`super::message::Message::pinned`]) and the item. The item is
/// taken out by the last sink (moved once, where a drained `Out` would move twice); `None` only
/// after that.
#[derive(Clone, Debug)]
pub(crate) struct Out {
    pub(crate) pair: Pair,
    pub(crate) weight: usize,
    pub(crate) got: Option<Message>,
}

/// The retractions of `Latest` channels a reader that is behind is told one by one: past them a
/// channel's are joined.
const RETRACTIONS_MAX: usize = 64;

/// The queues of one `Items`. What it is told of a channel stands where the channel's messages do,
/// so a steady backlog never hides it: in the queue of the ordered ones behind them; of `Latest`
/// ones, a retraction first of all (what it names and was not read yet is gone from the queue) and
/// the end of a sender after what is queued now.
pub(crate) struct SinkState {
    latest: Coalescing<Message>,
    fifo: Fifo<Message>,
    /// What was taken back of `Latest` channels.
    retracted: VecDeque<Notice>,
    /// Senders of `Latest` channels that ended, and those never heard: told once so many messages
    /// of `latest` were taken.
    ends: VecDeque<(u64, Notice)>,
    /// How many messages of `latest` were taken.
    taken: u64,
    /// It is the turn of `latest`: neither queue waits for the other to be empty.
    turn: bool,
    closed: bool,
}

impl SinkState {
    /// Nothing queued, open.
    fn empty() -> SinkState {
        SinkState {
            latest: Coalescing::new(PAIRS_MAX, LATEST_BYTES),
            fifo: Fifo::new(QUEUE_BYTES),
            retracted: VecDeque::new(),
            ends: VecDeque::new(),
            taken: 0,
            turn: false,
            closed: false,
        }
    }

    #[inline(always)]
    fn take_notice_first(&mut self) -> Option<Result<Message, Notice>> {
        let missed = self.latest.take_missed();
        if missed > 0 {
            return Some(Err(Notice::Lagged { missed }));
        }
        if let Some(notice) = self.retracted.pop_front() {
            return Some(Err(notice));
        }
        if let Some((after, _)) = self.ends.front()
            && (*after <= self.taken || self.latest.is_empty())
        {
            return self.ends.pop_front().map(|(_, notice)| Err(notice));
        }
        for _ in 0..2 {
            self.turn = !self.turn;
            if !self.turn {
                if let Some((_, _, got)) = self.latest.take() {
                    self.taken += 1;
                    return Some(Ok(got));
                }
                continue;
            }
            match self.fifo.pop() {
                Some(Entry::Item(got)) => return Some(Ok(got)),
                Some(Entry::Lagged(missed)) => return Some(Err(Notice::Lagged { missed })),
                Some(Entry::Note(notice)) => return Some(Err(*notice)),
                None => {}
            }
        }
        None
    }

    /// `from` to `to` of a `Latest` channel are taken back: what is queued of them goes. What they
    /// replaced or outdated is told as missed.
    fn retract_latest(&mut self, device: &Name, channel: u64, (mut from, mut to): (u64, u64)) {
        if self.retracted.len() >= RETRACTIONS_MAX {
            let of =
                |n: &Notice| matches!(n, Notice::Retracted { channel: c, .. } if *c == channel);
            if let Some(at) = self.retracted.iter().rposition(of)
                && let Some(Notice::Retracted {
                    from: first,
                    to: last,
                    ..
                }) = self.retracted.remove(at)
            {
                (from, to) = (from.min(first), to.max(last));
            }
        }
        let hidden = self.latest.take_back(channel, from, to);
        self.latest.lose(hidden);
        self.retracted.push_back(Notice::Retracted {
            device: device.clone(),
            channel,
            from,
            to,
        });
    }

    fn end_after_what_waits(&mut self, notice: Notice) {
        let after = self.taken + self.latest.len() as u64;
        self.ends.push_back((after, notice));
    }

    /// Queue one message of `mode` that this sink keeps: the one place the receiver's frames and
    /// the local feed put a message into the queues, whatever the reader's room (the
    /// room is the caller's to have asked first).
    #[inline(always)]
    fn offer(&mut self, mode: ChannelMode, pair: Pair, weight: usize, got: Message) {
        match mode {
            ChannelMode::Latest => {
                self.latest.offer(pair, got.seq, weight, got);
            }
            ChannelMode::Reliable | ChannelMode::Window => self.fifo.push(got, weight),
        }
    }
}

/// Whether a message of `payload` octets stays within the FIFO's bound when `charged` octets are
/// queued, or nothing is ([`Fifo::fits`], on a number that was read without the lock).
const fn room_for(charged: usize, payload: usize) -> bool {
    charged == 0 || charged.saturating_add(Fifo::<Message>::weight(payload)) <= QUEUE_BYTES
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
        let charged = if self.st.closed {
            0
        } else {
            self.st.fifo.bytes()
        };
        self.sink.blocking.store(charged, Ordering::Release);
    }
}

/// One `Items`' side of the receiver.
pub(crate) struct Sink {
    pub(crate) policy: PolicyId,
    select: Select,
    state: Mutex<SinkState>,
    /// The octets the FIFO held when its lock was last let go;
    /// `0` once closed (a closed reader never makes an emitter wait). Read with no
    /// lock by [`Self::blocks_path`], so an emission that finds room takes none.
    blocking: AtomicUsize,
    waker: Arc<ReaderWaker>,
    /// Woken when the FIFO has room again, or the sink is closed.
    room: Notify,
    /// How many emitters wait on `room` ([`Self::wait_room_for`]): a pop wakes them only then.
    waiting: AtomicUsize,
}

impl Sink {
    pub(crate) fn new(policy: PolicyId, select: Select) -> Sink {
        Sink {
            policy,
            select,
            state: Mutex::new(SinkState::empty()),
            blocking: AtomicUsize::new(0),
            waker: Arc::new(ReaderWaker::new()),
            room: Notify::new(),
            waiting: AtomicUsize::new(0),
        }
    }

    /// Whether this sink takes the channels of `policy`.
    pub(crate) fn takes(&self, policy: &PolicyId) -> bool {
        self.policy == *policy
    }

    /// Push `outs` of a channel of `mode` that this sink's path filter keeps. `last` says no other
    /// sink follows, so the messages are moved instead of cloned. Wakes the consumer once.
    pub(crate) fn deliver(&self, mode: ChannelMode, outs: &mut [Out], last: bool) {
        if self.push(mode, outs, last) {
            self.waker.wake();
        }
    }

    /// [`Self::deliver`] for the process's own emissions (the local feed): one message, already
    /// known to be wanted by this sink's filter, moved into the queue under the sink's one lock.
    /// The consumer is woken by [`ReaderWaker`]'s rule, not once per call, so a reader that keeps
    /// up with an emitter is not woken for every few messages.
    pub(crate) fn deliver_local(&self, mode: ChannelMode, pair: Pair, weight: usize, got: Message) {
        {
            let mut st = self.lock();
            if st.closed {
                return;
            }
            st.offer(mode, pair, weight, got);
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
                    st.offer(mode, out.pair, out.weight, got);
                }
            }
        }
        pushed
    }

    /// `missed` sequences of a channel of `mode` never came, or carried what could not be given:
    /// `Lagged` in its place for `Reliable` and `Window`, and the
    /// queue's own count for `Latest`.
    pub(crate) fn lost(&self, mode: ChannelMode, missed: u64) {
        {
            let mut st = self.lock();
            if st.closed {
                return;
            }
            match mode {
                ChannelMode::Latest => st.latest.lose(missed),
                ChannelMode::Reliable | ChannelMode::Window => st.fifo.lagged(missed),
            }
        }
        self.waker.wake();
    }

    /// `device` cannot be heard because of `why`: it never was.
    pub(crate) fn unheard(&self, device: &Name, why: Refused) {
        {
            let mut st = self.lock();
            if st.closed {
                return;
            }
            st.end_after_what_waits(Notice::SenderEnded {
                device: device.clone(),
                why,
            });
        }
        self.waker.wake();
    }

    /// The session of channel `channel` of `mode` ended because of `why`: told after what is queued
    /// of it.
    pub(crate) fn end(&self, mode: ChannelMode, channel: u64, device: &Name, why: Refused) {
        {
            let mut st = self.lock();
            if st.closed {
                return;
            }
            let ended = Notice::SenderEnded {
                device: device.clone(),
                why,
            };
            if mode == ChannelMode::Latest {
                st.latest.forget_idle(channel);
                st.end_after_what_waits(ended);
            } else {
                st.fifo.note(ended);
            }
        }
        self.waker.wake();
    }

    /// The sequences `from` to `to` of `device`'s channel of `mode` were given and are not proven.
    /// `lost`: something of the sender's may have been there, which a mode that promises every
    /// message tells as missed.
    pub(crate) fn retract(
        &self,
        mode: ChannelMode,
        device: &Name,
        channel: u64,
        (from, to): (u64, u64),
        lost: bool,
    ) {
        {
            let mut st = self.lock();
            if st.closed {
                return;
            }
            if mode == ChannelMode::Latest {
                st.retract_latest(device, channel, (from, to));
            } else {
                st.fifo.note(Notice::Retracted {
                    device: device.clone(),
                    channel,
                    from,
                    to,
                });
                if lost {
                    st.fifo.lagged((to - from).saturating_add(1));
                }
            }
        }
        self.waker.wake();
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

    fn is_closed(&self) -> bool {
        self.lock().closed
    }

    /// Whether this sink's path filter keeps `path`.
    pub(crate) fn wants(&self, path: &Name) -> bool {
        self.select.matches(path)
    }

    /// Everything queued, taken in order (tests of what the feed hands a sink).
    #[cfg(test)]
    pub(crate) fn queued(&self) -> Vec<Result<Message, Notice>> {
        let mut st = self.lock();
        std::iter::from_fn(|| st.take_notice_first()).collect()
    }

    /// The octets the FIFO is charged for (tests of the bound).
    #[cfg(test)]
    pub(crate) fn charged(&self) -> usize {
        self.lock().fifo.bytes()
    }

    /// Whether a `Reliable` or `Window` message cannot be taken now without
    /// passing the bound: the receiver does not take the next stream frame while this holds.
    pub(crate) fn blocks(&self) -> bool {
        let st = self.lock();
        !st.closed && st.fifo.is_full()
    }

    /// Whether a message of `payload` octets cannot be queued now without passing the bound
    /// ([`Fifo::fits`]: it fits, or the queue is empty and takes it alone): the emission of this
    /// process waits (the local feed). Unlike [`Self::blocks`] it
    /// is about the message in hand, so a message far over what is left of the bound waits for
    /// the room it needs and never rides on a queue that is merely not full.
    fn blocks_for(&self, payload: usize) -> bool {
        let st = self.lock();
        !st.closed && !st.fifo.fits(payload)
    }

    /// Whether this sink takes `path` and [`Self::blocks_for`] a message of `payload` octets:
    /// the emission of a `Reliable` or `Window` message at `path` by this process waits for it.
    /// A sink with room answers from [`Self::blocking`] with no lock (the usual case: one atomic
    /// load); only a sink that looks full takes the lock to be sure, so a reader that just made
    /// room is never waited for, and the answer for a blocked reader is the exact one.
    pub(crate) fn blocks_path(&self, path: &Name, payload: usize) -> bool {
        self.select.matches(path)
            && !room_for(self.blocking.load(Ordering::Acquire), payload)
            && self.blocks_for(payload)
    }

    /// Wait until the FIFO has room (or the sink is closed). Returns at once when it has.
    pub(crate) async fn wait_room(&self) {
        self.wait_while(|| self.blocks()).await;
    }

    /// Wait until a message of `payload` octets can be queued (or the sink is closed), or until
    /// `other` is told. The reader
    /// is woken first, whatever the local feed deferred: an emitter that waits for it is the case
    /// where its latency is the emitter's.
    pub(crate) async fn wait_room_for(&self, payload: usize, other: OwnedNotified) {
        self.waker.wake();
        select(
            pin!(self.wait_while(|| self.blocks_for(payload))),
            pin!(other),
        )
        .await;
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

    /// The next item or notice the sink holds, and whether the sink is closed.
    #[inline(always)]
    fn take(&self) -> (Option<Result<Message, Notice>>, bool) {
        let mut st = self.lock();
        let was = st.fifo.bytes();
        let next = st.take_notice_first();
        let closed = st.closed;
        let freed = self.freed(was, &st);
        drop(st);
        if freed {
            self.room.notify_waiters();
        }
        (next, closed)
    }
}

/// What `get` returns: what stands in the collection and every message its channels deliver to this
/// process, at the paths asked for, and notices.
///
/// * **What is kept comes first:** every path at which something stands and whose value is here, in
///   the order of the paths. Then a path that changed is given as it is when the stream comes to it,
///   so what stood for a moment in between may be left out and nothing older follows. A value that
///   is not here yet is fetched and given when it is whole. Changes and messages take turns.
/// * **Order.** Within one channel: `Reliable` and `Window` in sequence order,
///   with a [`Notice::Lagged`] where messages are missing; `Latest`: the newest message per
///   path, never an older after a newer. Across channels: arrival order.
/// * **A gap is never silent** in `Reliable` and `Window`: a frame that does not continue the
///   last one is a `Lagged { missed }` in its place in the stream (`missed` counts sequences,
///   and a control record takes one like a message does). `Latest` expects gaps and tells none;
///   its `Lagged` says only that this consumer was too slow for the bound of 4,096 paths.
/// * **A full queue** of a `Reliable` or `Window` channel stalls the stream, and with it whatever
///   else the same link carries: read what you asked for.
/// * **What a message is worth.** It is given as soon as it opens, when it is known to come from
///   somebody who holds the channel's key. A checkpoint of the sender follows a moment later (20
///   ms, the way, and one verification) and proves it, or it is taken back:
///   [`Notice::Retracted`] names its sequences.
/// * **Dropping it** cancels it: nothing more is queued for it, and a stalled stream is freed.
///
/// The stream ends when the `Channels` it is of closes, and after [`Notice::KeptEnded`], which it
/// gives too when the connection ends.
pub struct Items {
    sink: Arc<Sink>,
    hub: Arc<Hub>,
    shelf: Arc<Shelf>,
    reader: Arc<Reader>,
    /// The value being read.
    reading: Option<Reading>,
    /// The kept half is asked first this time.
    turn: bool,
    over: bool,
}

struct Reading {
    path: Name,
    stands: Arc<Standing>,
    value: CoreFuture<'static, Result<Bytes, Refused>>,
}

impl Items {
    /// The stream of `what` in `policy`: both halves are registered when this returns.
    pub(crate) async fn open(hub: &Arc<Hub>, policy: &PolicyId, what: Select) -> Items {
        let sink = Arc::new(Sink::new(policy.clone(), what.clone()));
        hub.rx.add_sink(Arc::clone(&sink));
        let (shelf, reader) = hub
            .shelves
            .join(&hub.core, policy, what, Arc::clone(&sink.waker));
        // From here on dropping it lets go of both.
        let items = Items {
            sink,
            hub: Arc::clone(hub),
            shelf: Arc::clone(&shelf),
            reader,
            reading: None,
            turn: false,
            over: false,
        };
        if shelf.look(Owed::default()).await.is_some() {
            hub.shelves.kick.notify_one();
        }
        items
    }

    fn poll_kept(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Got, Notice>>> {
        loop {
            if let Some(mut reading) = self.reading.take() {
                let Poll::Ready(value) = reading.value.as_mut().poll(cx) else {
                    self.reading = Some(reading);
                    return Poll::Pending;
                };
                let Reading { path, stands, .. } = reading;
                match value {
                    Ok(value) => {
                        if let Some(kept) = self.shelf.give(&self.reader, path, &stands, value) {
                            return Poll::Ready(Some(Ok(Got::Kept(kept))));
                        }
                    }
                    Err(why) if why.reason.next() == NextStep::RetryLater => {
                        let v = stands.version.clone();
                        self.shelf.fetch(&self.hub.tasks, path, v);
                    }
                    Err(why) => kept::unreadable(&path, &stands.version, &why),
                }
            }
            if !self.reader.is_due() {
                return Poll::Pending;
            }
            match self.shelf.next(&self.reader) {
                Next::Read(path, stands) => {
                    let value = Box::pin(self.shelf.read(stands.version.clone()));
                    self.reading = Some(Reading {
                        path,
                        stands,
                        value,
                    });
                }
                Next::Unplaced(stands) => {
                    return Poll::Ready(Some(Ok(Got::Kept(kept::of(Name::root(), &stands, None)))));
                }
                Next::Gone(path) => {
                    return Poll::Ready(Some(Ok(Got::Kept(Kept {
                        path,
                        value: None,
                        version: None,
                        by: Name::root(),
                        device: Name::root(),
                        said_again_by: None,
                        heads: Vec::new(),
                        omitted: 0,
                    }))));
                }
                Next::Ended(why) => {
                    self.over = true;
                    self.let_go();
                    return Poll::Ready(Some(Err(Notice::KeptEnded { why })));
                }
                Next::Nothing => return Poll::Pending,
            }
        }
    }

    /// How many paths wait to be told, and of how many it is known what was told.
    #[cfg(test)]
    pub(crate) fn kept_sizes(&self) -> (usize, usize) {
        self.reader.sizes()
    }

    /// Whether the connection ended: what is kept is here still, and is given first.
    fn has_lost_it(&self) -> bool {
        self.sink.is_closed() && self.hub.ended() == Some(Over::ConnectionEnded)
    }

    /// No message is left and none comes: what is kept, then what the stream says last.
    fn end(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Got, Notice>>> {
        let lost = self.has_lost_it();
        if lost {
            let kept = self.poll_kept(cx);
            if kept.is_ready() || self.reading.is_some() {
                return kept;
            }
        }
        self.over = true;
        Poll::Ready(lost.then(|| {
            Err(Notice::KeptEnded {
                why: Over::ConnectionEnded.refusal(),
            })
        }))
    }

    /// Whether what was kept at the beginning was given, so that messages come too.
    pub fn has_begun(&self) -> bool {
        self.reader.has_begun()
    }

    /// The next message or notice alone, also before what was kept is given: for who has no room
    /// for more of that, and must not hold up what else the connection carries. What is kept waits,
    /// as the paths that changed. `None` once no message comes any more; what the stream says last
    /// gives [`poll_next`](Stream::poll_next).
    pub fn poll_message(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Message, Notice>>> {
        self.poll_live(cx)
    }

    /// Nothing more is taken for this stream.
    fn let_go(&self) {
        self.sink.cancel();
        self.hub.let_go(&self.sink);
        self.hub.shelves.leave(&self.shelf, &self.reader);
    }

    fn poll_live(&self, cx: &mut Context<'_>) -> Poll<Option<Result<Message, Notice>>> {
        self.hub.rx.sweep_held_if_any(&self.hub.rx_node());
        // What is ready is taken without registering the waker: only a poll that finds nothing
        // registers it, and then looks again, so a message queued between the two is not missed.
        match self.sink.take() {
            (Some(item), _) => return Poll::Ready(Some(item)),
            (None, true) => return Poll::Ready(None),
            (None, false) => {}
        }
        self.sink.waker.register(cx.waker());
        match self.sink.take() {
            (Some(item), _) => Poll::Ready(Some(item)),
            (None, true) => Poll::Ready(None),
            (None, false) => Poll::Pending,
        }
    }
}

impl Stream for Items {
    type Item = Result<Got, Notice>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.over {
            return Poll::Ready(None);
        }
        if !this.reader.has_begun() {
            this.sink.waker.register(cx.waker());
            let first = this.poll_kept(cx);
            if first.is_ready() {
                this.turn = true;
                return first;
            }
            // Messages wait until what was kept is given. Closing ends the wait; when the connection
            // ended, what cannot be read now never is, and holds up no message.
            if !this.reader.has_begun() && (!this.has_lost_it() || this.reading.is_some()) {
                return match this.sink.is_closed() && !this.has_lost_it() {
                    true => this.end(cx),
                    false => Poll::Pending,
                };
            }
        }
        this.turn = !this.turn;
        if this.turn {
            let kept = this.poll_kept(cx);
            if kept.is_ready() {
                return kept;
            }
        }
        match this.poll_live(cx) {
            Poll::Ready(Some(item)) => Poll::Ready(Some(item.map(Got::Live))),
            Poll::Ready(None) => this.end(cx),
            // The waker is registered: what changes after this look wakes it.
            Poll::Pending => this.poll_kept(cx),
        }
    }
}

impl Drop for Items {
    fn drop(&mut self) {
        self.let_go();
    }
}

impl std::fmt::Debug for Items {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Items")
            .field("policy", &self.sink.policy)
            .finish_non_exhaustive()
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

//! One connection: the reader that judges and starts every record, the writer, the state pusher,
//! the changed-grant step and the teardown (`SHAPES-ATTACH.md` §5.1, §5.3-§5.6).
//!
//! **The reader** is `Conn::serve_link`: it reads a record, reads the grant (every record),
//! judges ([`judge`](super::judge)), and starts the handler: each handler is polled once, in ring
//! order, before the next record is read, and then runs on its own task (a `put` on a detached
//! one, which the loss of the link does not cancel). **The writer** is the only task that awaits
//! `send` ([`super::queues`]). Everything a request task produces goes through [`Conn::reply`]
//! and friends, which never wait.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::task::Poll;
use std::time::Duration;

use bytes::Bytes;
use futures::future::BoxFuture;
use ndn_foundation_types::Name;
use parking_lot::Mutex;
use tokio::sync::Notify;
use tokio::time::Instant;

use super::Shared;
use super::delegate::StateAsk;
use super::judge::{self, Denial, Judgement, Pass};
use super::queues::{NotQueued, Out, Outbox, Puts, StreamCtl, Tasks};
use super::read::Read;
use super::serve::{ServeEntry, Ticket};
use super::stats::Counters;
use super::watch::Stream;
use crate::attach::auth::{AppGrant, Right};
use crate::attach::error_map::AttachReason;
use crate::attach::extra::{self, ExtraBlock, Urgent};
use crate::attach::limits::{Bucket, retry_ms};
use crate::attach::link::{AttachLink, CloseWhy, LinkLost, Peer, Received};
use crate::attach::state_hub::{Interest, Listener};
use crate::attach::wire::{
    self, GrantChanged, Opened, Record, Refused, SpaceState, SpaceStateBody, WireError,
};
use crate::chan::standing::{Who, gate};
use crate::error::{HeapError, NextStep};
use crate::host::NodeHandle;
use crate::space::HeldHeap;

/// What a connection holds that the tasks of its requests share.
pub(super) struct State {
    /// The grant the dispatcher last acted on.
    pub(super) grant: Arc<AppGrant>,
    /// The connection is ending: nothing starts, answers are discarded.
    pub(super) closing: bool,
    /// The (space, right) pairs `AttachAuth::asked` was called for.
    pub(super) asked: HashSet<(Name, Right)>,
    /// The spaces this connection asked the state of (`OPEN`, `CREATE`, `JOIN`).
    pub(super) interests: HashMap<Name, Interest>,
    /// The `WATCH` streams, by their request id.
    pub(super) streams: HashMap<u64, Stream>,
    /// The `SERVE`s, by their request id.
    pub(super) serves: HashMap<u64, ServeEntry>,
    /// The questions awaiting a reply, by ticket.
    pub(super) tickets: HashMap<u64, Ticket>,
    pub(super) next_ticket: u64,
    /// The requests awaiting an answer.
    pub(super) requests: HashSet<u64>,
    /// The extra block's records handed and not yet let go of (their `ReplyTo` lives): they
    /// count against `requests_in_flight` with `requests`.
    pub(super) extra_in_flight: usize,
    /// The extra block's released replies alive (`Notices`): at most `notices_per_connection`.
    pub(super) notices: usize,
    /// Blob octets of this connection's `put`s in flight.
    pub(super) blob_octets: u64,
    /// The last state pushed for each space: a push that says what the last said is not sent.
    pub(super) last_pushed: HashMap<Name, SpaceStateBody>,
    /// The delegated channels issued to this connection, by id (R9, `delegate`).
    pub(super) channels: HashSet<u64>,
    /// The `CHAN_STATE_ASK`s the holder made and awaits the answer of, by the request id it drew.
    pub(super) state_asks: HashMap<u64, StateAsk>,
    /// The `READ_OPEN`s of this connection that are live, by request id (R9, `read`).
    pub(super) reads: HashMap<u64, Arc<Read>>,
    /// What the connection may still have raise an alert with its `EVIDENCE`.
    pub(super) evidence: Bucket,
}

/// The `SPACE_STATE` pushes that are due: coalesced to one per window per space.
#[derive(Default)]
struct Pushes {
    dirty: BTreeSet<Name>,
    last: HashMap<Name, Instant>,
}

pub(super) struct Conn {
    pub(super) shared: Arc<Shared>,
    pub(super) link: Arc<dyn AttachLink>,
    pub(super) peer: Peer,
    pub(super) out: Outbox,
    pub(super) tasks: Arc<Tasks>,
    pub(super) puts: Arc<Puts>,
    pub(super) st: Mutex<State>,
    pushes: Mutex<Pushes>,
    pushed: Notify,
    /// The grant is moved to a new generation one at a time.
    grant_step: Mutex<()>,
    uncounted: AtomicBool,
    /// Which connection of the dispatcher this is: a channel is issued to one, and signs for no
    /// other.
    pub(super) serial: u64,
    /// The connection's pull gate (see `gate`).
    pub(super) pull: Arc<super::gate::PullGate>,
    /// Set once the connection has reached the node: a demotion of the node waits for it to end.
    link_guard: std::sync::OnceLock<crate::attach::demote::LinkGuard>,
    /// The block of records this connection hands to another handler (R19), if any.
    extra: Option<ExtraBlock>,
}

/// An admitted request: it is counted until it is answered.
pub(super) struct InFlight {
    conn: Arc<Conn>,
    req: u64,
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.conn.st.lock().requests.remove(&self.req);
    }
}

/// Blob octets a `put` holds against the connection's and the holder's bounds.
pub(super) struct BlobBudget {
    conn: Arc<Conn>,
    octets: u64,
}

impl Drop for BlobBudget {
    fn drop(&mut self) {
        let mut st = self.conn.st.lock();
        st.blob_octets = st.blob_octets.saturating_sub(self.octets);
        drop(st);
        self.conn
            .shared
            .counters
            .sub(&self.conn.shared.counters.blob_octets, self.octets);
        self.conn.shared.budget_freed.notify_waiters();
    }
}

/// What the reader does after a record.
pub(super) enum Flow {
    Go,
    Close(CloseWhy),
}

/// The reader's own bookkeeping: the record rate, the flood, the malformed run, the replies for
/// requests the holder never made, the `put` rate.
struct Gate {
    records: Bucket,
    flood: Bucket,
    flooding_since: Option<Instant>,
    last_fail: Instant,
    malformed: usize,
    unknown: VecDeque<Instant>,
    puts: Bucket,
    put_bytes: Bucket,
    put_reserve: Bucket,
    creates: Bucket,
    serves: Bucket,
    forgets: Bucket,
}

enum Admit {
    Go,
    Busy(Duration),
    Flood,
}

impl Gate {
    fn new(shared: &Shared, now: Instant) -> Gate {
        let l = &shared.limits;
        let mut flood = l.record_rate;
        flood.per_second = flood.per_second.saturating_mul(l.flood_factor);
        flood.burst = flood.burst.saturating_mul(l.flood_factor);
        Gate {
            records: Bucket::new(l.record_rate, now),
            flood: Bucket::new(flood, now),
            flooding_since: None,
            last_fail: now,
            malformed: 0,
            unknown: VecDeque::new(),
            puts: Bucket::new(l.put_rate, now),
            put_bytes: Bucket::octets(l.put_bytes, now),
            put_reserve: Bucket::new(l.put_reserve, now),
            creates: Bucket::new(l.create_rate, now),
            serves: Bucket::new(l.serve_rate, now),
            forgets: Bucket::new(l.forget_rate, now),
        }
    }

    /// A record arrived: within the rate, over it (refused `Busy`), or so far over it for so
    /// long that the link is closed.
    fn admit(&mut self, now: Instant, flood_for: Duration) -> Admit {
        if self.flood.take(now).is_err() {
            self.last_fail = now;
            let since = *self.flooding_since.get_or_insert(now);
            if now.saturating_duration_since(since) >= flood_for {
                return Admit::Flood;
            }
        } else if self.flooding_since.is_some()
            && now.saturating_duration_since(self.last_fail) > Duration::from_secs(1)
        {
            self.flooding_since = None;
        }
        match self.records.take(now) {
            Ok(()) => Admit::Go,
            Err(wait) => Admit::Busy(wait),
        }
    }
}

enum Event {
    Record(Result<Received, LinkLost>),
    GrantMoved,
    Closed(LinkLost),
}

impl Conn {
    pub(super) fn new(
        shared: Arc<Shared>,
        link: Arc<dyn AttachLink>,
        extra: Option<ExtraBlock>,
    ) -> Arc<Conn> {
        let peer = link.peer().clone();
        let grant = shared.auth.grant(&peer);
        let limits = &shared.limits;
        let counters = Arc::clone(&shared.counters);
        let pull_permits = limits.pull_permits_per_connection;
        shared.counters.add(&shared.counters.connections);
        let serial = shared.next_serial.fetch_add(1, Ordering::Relaxed);
        let evidence = Conn::evidence_bucket(&shared, Instant::now());
        Arc::new(Conn {
            out: Outbox::new(
                limits.urgent_queue,
                limits.bulk_queue,
                Arc::clone(&shared.counters),
                Arc::clone(&link),
            ),
            shared,
            link,
            serial,
            peer,
            tasks: Tasks::new(counters),
            uncounted: AtomicBool::new(false),
            pull: super::gate::PullGate::new(pull_permits),
            link_guard: std::sync::OnceLock::new(),
            extra,
            puts: Arc::new(Puts::default()),
            st: Mutex::new(State {
                grant,
                closing: false,
                asked: HashSet::new(),
                interests: HashMap::new(),
                streams: HashMap::new(),
                serves: HashMap::new(),
                tickets: HashMap::new(),
                next_ticket: 1,
                requests: HashSet::new(),
                extra_in_flight: 0,
                notices: 0,
                blob_octets: 0,
                last_pushed: HashMap::new(),
                channels: HashSet::new(),
                state_asks: HashMap::new(),
                reads: HashMap::new(),
                evidence,
            }),
            pushes: Mutex::new(Pushes::default()),
            pushed: Notify::new(),
            grant_step: Mutex::new(()),
        })
    }

    /// The connection is no longer served: counted out once, whichever of the teardown and the
    /// drop of `run` gets there first.
    fn uncount(&self) {
        if !self.uncounted.swap(true, Ordering::AcqRel) {
            self.counters().sub(&self.counters().connections, 1);
        }
    }

    pub(super) fn counters(&self) -> &Counters {
        &self.shared.counters
    }

    // -- Output --------------------------------------------------------------------------------

    /// Close the link: `why`. Idempotent; the reader sees the loss.
    pub(super) fn close(&self, why: CloseWhy) {
        self.link.close(why);
    }

    fn octets(&self, record: &Record) -> Option<Bytes> {
        match record.encode() {
            Ok(octets) => Some(octets),
            Err(e) => {
                tracing::error!(
                    record = record.name(),
                    "the holder could not encode an answer: {e}"
                );
                None
            }
        }
    }

    /// An answer in the urgent queue. Discarded, and counted, when the connection is ending.
    pub(super) fn reply(&self, record: Record) {
        if self.st.lock().closing {
            self.counters().add(&self.counters().answers_discarded);
            return;
        }
        self.push_urgent(record, true);
    }

    /// A record in the urgent queue with no check of the connection's state: pushes and the
    /// endings of streams.
    pub(super) fn push_urgent(&self, record: Record, retry_encode: bool) {
        let octets = match self.octets(&record) {
            Some(octets) => octets,
            None => {
                if let (true, Some(req)) = (retry_encode, record.req()) {
                    let e = HeapError::Local {
                        reason: "the holder could not encode its answer: see its log".into(),
                    };
                    if let Some(octets) = self.octets(&Record::Refused(Refused::from_heap(req, &e)))
                    {
                        self.push_octets(octets);
                    }
                }
                return;
            }
        };
        self.push_octets(octets);
    }

    /// Send `octets` urgent; `false` when the connection is over (the record is dropped with
    /// it) or the urgent queue was over its bound and the link is being closed.
    fn push_octets(&self, octets: Bytes) -> bool {
        match self.out.push_urgent(Out::new(octets)) {
            Ok(()) => true,
            Err(NotQueued::Closed) => false,
            Err(NotQueued::Over(queued)) => {
                self.close(CloseWhy::Protocol(format!(
                    "the urgent queue holds {queued} octets, over its bound of {}: the app sends \
                     requests and reads no answer",
                    self.shared.limits.urgent_queue
                )));
                false
            }
        }
    }

    pub(super) fn refuse(&self, refused: Refused) {
        self.reply(Record::Refused(refused));
    }

    /// A refusal for a `HeapError`. **An internal failure (`Local`) is not told to an app**: its
    /// words can name keys, paths and disks of the person's device; the detail is logged at the
    /// holder and the app is told to look there.
    pub(super) fn refuse_heap(&self, req: u64, e: &HeapError) {
        self.refuse(self.heap_refusal(req, e));
    }

    /// The refusal [`Self::refuse_heap`] sends.
    pub(super) fn heap_refusal(&self, req: u64, e: &HeapError) -> Refused {
        if let HeapError::Local { reason } = e {
            tracing::warn!(req, "a local failure answered to an attached app: {reason}");
            return Refused::from_heap(
                req,
                &HeapError::Local {
                    reason: "the holder failed locally (see the holder's log)".into(),
                },
            );
        }
        Refused::from_heap(req, e)
    }

    /// A refusal of an attach limit, counted.
    pub(super) fn refuse_limit(
        &self,
        req: u64,
        reason: AttachReason,
        text: String,
        retry: Option<Duration>,
    ) {
        let c = self.counters();
        match reason {
            AttachReason::Busy => c.add(&c.refused_busy),
            _ => c.add(&c.refused_too_many),
        }
        self.refuse(Refused::attach(
            req,
            reason,
            NextStep::RetryLater,
            text,
            retry.map(retry_ms),
        ));
    }

    /// A record in the bulk queue once it fits: a reply that can be large. `hold` is what the
    /// record's value is reserved by until the writer has sent it. `needs` is the right the app
    /// must still have on a space when the record goes in the queue: a withdrawal in between
    /// drops it. A record the codec cannot carry is answered with a refusal that says so.
    pub(super) async fn reply_bulk(
        &self,
        record: Record,
        blob: Option<Bytes>,
        tag: u64,
        hold: Option<Box<dyn Send + Sync>>,
        needs: Option<(&Name, Right)>,
    ) {
        let octets = match record.encode() {
            Ok(octets) => octets,
            Err(e) => {
                tracing::warn!(record = record.name(), "an answer cannot be encoded: {e}");
                if let Some(req) = record.req() {
                    self.refuse_heap(
                        req,
                        &HeapError::BadRequest {
                            why: format!(
                                "the holder cannot send this answer: something in it is too big \
                                 or too long for the link ({e}); ask for less, or use shorter \
                                 names"
                            ),
                        },
                    );
                }
                return;
            }
        };
        let out = Out {
            record: octets,
            blob,
            tag,
            hold,
        };
        let still = || {
            let st = self.st.lock();
            !st.closing
                && needs.is_none_or(|(space, right)| {
                    st.grant.right(space).is_some_and(|r| r.allows(right))
                })
        };
        if !self.out.push_fit(None, out, &still).await {
            self.counters().add(&self.counters().answers_discarded);
        }
    }

    // -- Requests ------------------------------------------------------------------------------

    /// Admit a request: its id is not in use on this connection and the connection is under its
    /// bound of requests awaiting an answer, the extra block's records in flight counted.
    pub(super) fn admit(self: &Arc<Conn>, req: u64) -> Result<InFlight, Flow> {
        let limit = self.shared.limits.requests_in_flight;
        let mut st = self.st.lock();
        if st.requests.contains(&req)
            || st.streams.contains_key(&req)
            || st.reads.contains_key(&req)
            || st.serves.contains_key(&req)
        {
            return Err(Flow::Close(CloseWhy::Protocol(format!(
                "request id {req} is in use by a request that is still open on this connection: \
                 an app uses a new id for every request"
            ))));
        }
        let n = st.requests.len() + st.extra_in_flight;
        if n >= limit {
            drop(st);
            self.refuse_limit(
                req,
                AttachReason::Busy,
                format!(
                    "this connection has {n} requests awaiting an answer, the most the holder \
                     allows ({limit}, requests in flight): wait for an answer, then ask again"
                ),
                Some(self.shared.limits.request_retry),
            );
            return Err(Flow::Go);
        }
        st.requests.insert(req);
        drop(st);
        Ok(InFlight {
            conn: Arc::clone(self),
            req,
        })
    }

    /// Count a record of the extra block in flight, under the bound ndn-heap's requests share:
    /// `true` when it is counted (its `ReplyTo`'s drop releases it), `false` when the
    /// connection is at `requests_in_flight` already and the record is refused `busy`.
    fn admit_extra(&self) -> bool {
        let mut st = self.st.lock();
        if st.requests.len() + st.extra_in_flight >= self.shared.limits.requests_in_flight {
            return false;
        }
        st.extra_in_flight += 1;
        true
    }

    /// Reserve `octets` of blob against this connection's budget and the holder's, for a value
    /// that comes in (a `PUT`'s blob) or goes out (what the holder read for the app): taken
    /// before the value is read, released when the writer has sent it or the put returned.
    /// `Err`: the words of the refusal, naming the limit.
    pub(super) fn try_reserve(self: &Arc<Conn>, octets: u64) -> Result<BlobBudget, String> {
        let limits = &self.shared.limits;
        let counters = self.counters();
        let mut st = self.st.lock();
        if st.blob_octets + octets > limits.blob_octets_per_connection {
            return Err(format!(
                "this connection has {} blob octets in flight and this value is {octets} more, \
                 over the most the holder allows ({}, blob octets per connection): wait for an \
                 answer, then ask again",
                st.blob_octets, limits.blob_octets_per_connection
            ));
        }
        // The holder's bound is taken with one atomic step, so that two connections do not both
        // pass it.
        let taken =
            counters
                .blob_octets
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |held| {
                    (held + octets <= limits.blob_octets_per_holder).then_some(held + octets)
                });
        let Ok(before) = taken else {
            return Err(format!(
                "the holder has its most blob octets in flight for all apps together ({}, blob \
                 octets in the holder): wait, then ask again",
                limits.blob_octets_per_holder
            ));
        };
        counters
            .blob_high_water
            .fetch_max(before + octets, Ordering::AcqRel);
        st.blob_octets += octets;
        drop(st);
        Ok(BlobBudget {
            conn: Arc::clone(self),
            octets,
        })
    }

    /// [`Self::try_reserve`], refused `Busy` with the words when it does not fit.
    pub(super) fn budget(self: &Arc<Conn>, req: u64, octets: u64) -> Option<BlobBudget> {
        match self.try_reserve(octets) {
            Ok(budget) => Some(budget),
            Err(text) => {
                self.refuse_limit(
                    req,
                    AttachReason::Busy,
                    text,
                    Some(self.shared.limits.request_retry * 10),
                );
                None
            }
        }
    }

    /// [`Self::try_reserve`], waiting up to the stall bound for the budget to be given back.
    pub(super) async fn reserve_wait(self: &Arc<Conn>, octets: u64) -> Option<BlobBudget> {
        let deadline = Instant::now() + self.shared.limits.app_stall;
        loop {
            let freed = self.shared.budget_freed.notified();
            tokio::pin!(freed);
            freed.as_mut().enable();
            if let Ok(budget) = self.try_reserve(octets) {
                return Some(budget);
            }
            if tokio::time::timeout_at(deadline, freed).await.is_err() {
                return None;
            }
        }
    }

    /// Refuse `Busy` when `taken` is an `Err(wait)`.
    fn bucket(&self, req: u64, taken: Result<(), Duration>, text: impl FnOnce() -> String) -> bool {
        match taken {
            Ok(()) => true,
            Err(wait) => {
                self.refuse_limit(req, AttachReason::Busy, text(), Some(wait));
                false
            }
        }
    }

    /// Whether `put` of `octets` may start now: this connection's rate and the holder's, in puts
    /// and in octets. `false`: refused.
    fn put_rate(self: &Arc<Conn>, gate: &mut Gate, req: u64, octets: u64) -> bool {
        let limits = &self.shared.limits;
        let now = Instant::now();
        let (puts, bytes) = (limits.put_rate, limits.put_bytes);
        self.bucket(req, gate.puts.take(now), || {
            format!(
                "this connection writes more than {} puts a second (bucket of {}), the most the \
                 holder allows: ask again after the delay",
                puts.per_second, puts.burst
            )
        }) && self.bucket(req, gate.put_bytes.take_n(now, octets as f64), || {
            format!(
                "this connection writes more than {} octets a second (bucket of {}), the most \
                 the holder allows: ask again after the delay",
                bytes.per_second, bytes.burst
            )
        }) && self.bucket(
            req,
            // A connection within its own reserve is not starved by the others.
            self.shared
                .put_bucket
                .lock()
                .take(now)
                .or_else(|wait| gate.put_reserve.take(now).map_err(|_| wait)),
            || {
            format!(
                "the holder as a whole is at its most of {} puts a second for all apps together \
                 (bucket of {}): ask again after the delay",
                limits.put_rate_holder.per_second, limits.put_rate_holder.burst
            )
        }) && self.bucket(
            req,
            self.shared
                .put_bytes_bucket
                .lock()
                .take_n(now, octets as f64),
            || {
                format!(
                    "the holder as a whole is at its most of {} octets a second for all apps \
                     together: ask again after the delay",
                    limits.put_bytes_holder.per_second
                )
            },
        )
    }

    /// Whether an `OPEN` of `space` would make the holder hold a space it does not hold, on the
    /// strength of a prefix alone: it writes the space's records and joins its sync group, so it
    /// is charged as a `JOIN` is ([`Self::create_rate`]).
    fn opens_new_by_prefix(&self, space: &Name) -> bool {
        let named = (self.st.lock().grant.spaces.iter()).any(|(name, _)| name == space);
        !named && self.shared.spaces.node().space_held(space).is_none()
    }

    /// Whether a `CREATE` or `JOIN` may start now: this connection's rate and the holder's.
    fn create_rate(self: &Arc<Conn>, gate: &mut Gate, req: u64) -> bool {
        let limits = &self.shared.limits;
        let now = Instant::now();
        self.bucket(req, gate.creates.take(now), || {
            format!(
                "this connection makes or joins more than {} spaces a second (creates, bucket of \
                 {}): ask again after the delay",
                limits.create_rate.per_second, limits.create_rate.burst
            )
        }) && self.bucket(req, self.shared.create_bucket.lock().take(now), || {
            format!(
                "the holder as a whole is at its most of {} creates a second for all apps \
                 together: ask again after the delay",
                limits.create_rate_holder.per_second
            )
        })
    }

    /// Whether a `SERVE` may start now: every serve and its end announce to the space's peers.
    fn serve_rate(self: &Arc<Conn>, gate: &mut Gate, req: u64) -> bool {
        let limits = &self.shared.limits;
        self.bucket(req, gate.serves.take(Instant::now()), || {
            format!(
                "this connection starts more than {} serves a second (bucket of {}): ask again \
                 after the delay",
                limits.serve_rate.per_second, limits.serve_rate.burst
            )
        })
    }

    /// Whether a `FORGET` may start now: each reads up to `FORGET_VISIT_MAX` entries.
    fn forget_rate(self: &Arc<Conn>, gate: &mut Gate, req: u64) -> bool {
        let limits = &self.shared.limits;
        self.bucket(req, gate.forgets.take(Instant::now()), || {
            format!(
                "this connection starts more than {} forgets a second (bucket of {}): ask \
                 again after the delay",
                limits.forget_rate.per_second, limits.forget_rate.burst
            )
        })
    }

    // -- The heap, only for a judged record ----------------------------------------------------

    /// The space `pass` names, open at the holder.
    pub(super) fn reach(&self, pass: &Pass) -> Result<HeldHeap, HeapError> {
        let space = judged_space(pass)?;
        self.counters().add(&self.counters().heap_reached);
        let node = self.shared.spaces.node();
        self.note_node(&node);
        handing_over(&node, space)?;
        node.space_held(space)
            .ok_or_else(|| HeapError::Unavailable {
                name: space.clone(),
            })
    }

    /// The space `pass` names, opened at the holder (`OPEN`: idempotent, never waits for the
    /// network).
    pub(super) async fn reach_open(&self, pass: &Pass) -> Result<HeldHeap, HeapError> {
        let space = judged_space(pass)?;
        self.counters().add(&self.counters().heap_reached);
        let node = self.shared.spaces.node();
        self.note_node(&node);
        handing_over(&node, space)?;
        node.open_held(space).await
    }

    /// This connection has reached the node: while it lives, a demotion of the node is refused
    /// ([`Node::demote`](crate::Node::demote)), since an attached app is still served. Runtime
    /// input (the node's handle) decides it, once.
    pub(super) fn note_node(&self, node: &NodeHandle) {
        self.link_guard.get_or_init(|| node.link_guard());
    }

    // -- State of a space ----------------------------------------------------------------------

    /// Hold `heap` open for this connection's `SPACE_STATE`, once. `Err`: over the bound.
    pub(super) fn hold_interest(
        self: &Arc<Conn>,
        heap: &HeldHeap,
        req: u64,
    ) -> Result<(), Refused> {
        let limit = self.shared.limits.open_interests;
        let mut st = self.st.lock();
        if st.interests.contains_key(heap.name()) {
            return Ok(());
        }
        if st.interests.len() >= limit {
            let n = st.interests.len();
            drop(st);
            let c = self.counters();
            c.add(&c.refused_too_many);
            return Err(Refused::attach(
                req,
                AttachReason::TooMany,
                NextStep::FixRequest,
                format!(
                    "this connection has {n} spaces open, the most the holder allows ({limit}, \
                     open spaces): RELEASE one first"
                ),
                None,
            ));
        }
        let listener: Arc<dyn Listener> = Arc::clone(self) as Arc<dyn Listener>;
        let interest = self.shared.hub.join(heap, Arc::downgrade(&listener));
        st.interests.insert(heap.name().clone(), interest);
        Ok(())
    }

    /// This connection no longer wants the state of `space`.
    pub(super) fn release_interest(&self, space: &Name) {
        let interest = {
            let mut st = self.st.lock();
            st.last_pushed.remove(space);
            st.interests.remove(space)
        };
        drop(interest);
        self.pushes.lock().dirty.remove(space);
    }

    /// Push the state of `space`: urgent, so it is sent before the answer that follows it.
    /// Nothing when the connection did not ask for it or the grant gives no read; nothing when
    /// it says what the last push said, unless `force`. **A list of members the record cannot
    /// carry (over 1,024 writers or readers) is told as its first 1,024**: the rule is stated
    /// in the design note, and an app that needs the rest reads the space. `false` only when the
    /// state cannot be encoded even so, which the caller of an `OPEN` turns into a refusal.
    pub(super) fn push_state(&self, space: &Name, force: bool) -> bool {
        // One push at a time, so that what is queued is in the order it was read.
        let mut pushes = self.pushes.lock();
        let (heap, right) = {
            let st = self.st.lock();
            if st.closing {
                return true;
            }
            let Some(interest) = st.interests.get(space) else {
                return true;
            };
            let Some(right) = st.grant.right(space).filter(|r| r.allows(Right::Read)) else {
                return true;
            };
            (interest.heap().clone(), right)
        };
        let mut body = state_body(&heap, right);
        body.members.writers.truncate(STATE_LIST_MAX);
        if let crate::Readers::Persons(readers) = &mut body.members.readers {
            readers.truncate(STATE_LIST_MAX);
        }
        let record = Record::SpaceState(SpaceState {
            space: space.clone(),
            state: body.clone(),
        });
        if let Err(e) = record.encode() {
            tracing::warn!(%space, "the state of a space cannot be encoded: {e}");
            return false;
        }
        {
            let mut st = self.st.lock();
            if !force && st.last_pushed.get(space) == Some(&body) {
                return true;
            }
            st.last_pushed.insert(space.clone(), body);
        }
        pushes.last.insert(space.clone(), Instant::now());
        self.counters().add(&self.counters().state_pushes);
        self.push_urgent(record, false);
        true
    }

    /// The pusher: a space whose state may have changed is pushed when its window allows, once
    /// for all the changes of the window.
    async fn pusher(self: Arc<Conn>) {
        loop {
            let notified = self.pushed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let window = self.shared.limits.state_push_window;
            let now = Instant::now();
            let (due, next) = {
                let mut pushes = self.pushes.lock();
                let mut due = Vec::new();
                let mut next: Option<Instant> = None;
                for space in &pushes.dirty {
                    let at = pushes
                        .last
                        .get(space)
                        .map_or(now, |last| (*last + window).max(now));
                    if at <= now {
                        due.push(space.clone());
                    } else {
                        next = Some(next.map_or(at, |n| n.min(at)));
                    }
                }
                for space in &due {
                    pushes.dirty.remove(space);
                }
                (due, next)
            };
            if !due.is_empty() {
                for space in due {
                    self.push_state(&space, false);
                }
                continue;
            }
            match next {
                Some(at) => {
                    let sleep = tokio::time::sleep_until(at);
                    tokio::pin!(sleep);
                    futures::future::select(sleep, notified).await;
                }
                None => notified.await,
            }
        }
    }

    // -- A changed grant (§5.5) ----------------------------------------------------------------

    /// Read the grant and, if its generation is newer than the one acted on, act on it. The read
    /// is made inside `grant_step`, and an older read than the one acted on is ignored (and not
    /// used to judge), so that two tasks cannot put an older grant back.
    pub(super) fn refresh_grant(self: &Arc<Conn>) -> Arc<AppGrant> {
        let _step = self.grant_step.lock();
        let read = self.shared.auth.grant(&self.peer);
        let current = self.st.lock().grant.clone();
        if read.generation > current.generation {
            self.grant_moved(Arc::clone(&read));
            read
        } else {
            current
        }
    }

    /// The grant is `new`: end what its right no longer covers, tell the app, resume what it
    /// now covers.
    fn grant_moved(self: &Arc<Conn>, new: Arc<AppGrant>) {
        // Called with `grant_step` held (see `refresh_grant`).
        let (streams, serves, tell) = {
            let mut st = self.st.lock();
            if st.grant.generation >= new.generation || st.closing {
                return;
            }
            let old = std::mem::replace(&mut st.grant, Arc::clone(&new));
            let fallen = |space: &Name, needs: Right| {
                !new.right(space).is_some_and(|right| right.allows(needs))
            };
            let ended: Vec<u64> = st
                .streams
                .iter()
                .filter(|(_, s)| fallen(&s.space, Right::Read))
                .map(|(req, _)| *req)
                .collect();
            let streams: Vec<(u64, Stream)> = ended
                .into_iter()
                .filter_map(|req| st.streams.remove(&req).map(|s| (req, s)))
                .collect();
            let ended: Vec<u64> = st
                .serves
                .iter()
                .filter(|(_, s)| fallen(&s.space, Right::Write))
                .map(|(req, _)| *req)
                .collect();
            let serves: Vec<(u64, ServeEntry)> = ended
                .into_iter()
                .filter_map(|req| st.serves.remove(&req).map(|s| (req, s)))
                .collect();
            // Tickets of a serve that ended are answered by nobody.
            let gone: HashSet<u64> = serves.iter().map(|(req, _)| *req).collect();
            let dead: Vec<u64> = st
                .tickets
                .iter()
                .filter(|(_, t)| gone.contains(&t.req))
                .map(|(ticket, _)| *ticket)
                .collect();
            for ticket in dead {
                st.tickets.remove(&ticket);
                self.counters().sub(&self.counters().questions, 1);
            }
            // The spaces whose state the app should be told again: its right on them changed
            // and it can still read them.
            let tell: Vec<Name> = st
                .interests
                .keys()
                .filter(|space| {
                    let now = new.right(space).filter(|r| r.allows(Right::Read));
                    now.is_some() && now != old.right(space)
                })
                .cloned()
                .collect();
            // What stopped being pushed is pushed in full when it comes back.
            for space in st.interests.keys().cloned().collect::<Vec<_>>() {
                if new.right(&space).is_none() {
                    st.last_pushed.remove(&space);
                }
            }
            (streams, serves, tell)
        };
        for (req, stream) in streams {
            let why = format!(
                "the person withdrew {}'s access to {}: ask the person to allow this app in the \
                 space again",
                new.app, stream.space
            );
            let tail = [
                Record::Notice(wire::NoticeRecord {
                    req,
                    notice: wire::NoticeBody::KeptEnded { why },
                }),
                Record::Done(wire::Done {
                    req,
                    entry: None,
                    open: None,
                }),
            ]
            .iter()
            .filter_map(|r| self.octets(r).map(Out::new))
            .collect();
            stream.abort();
            self.out.end_stream_now(&stream.ctl, req, tail);
        }
        for (req, serve) in serves {
            self.out.drop_tagged(req);
            let space = serve.space.clone();
            drop(serve);
            self.push_urgent(
                Record::Refused(Refused::attach(
                    req,
                    AttachReason::GrantWithdrawn,
                    NextStep::AskOwner,
                    format!(
                        "the person withdrew {}'s right to write {space}, so its serve ended: ask \
                         the person to allow this app in the space again",
                        new.app
                    ),
                    None,
                )),
                false,
            );
        }
        // The app's delegated channels it may no longer write end in this same step, before
        // `GRANT_CHANGED` (SHAPES-ATTACH §5.5).
        self.reading_grant_moved(&new);
        self.delegate_grant_moved(&new);
        // A grant of more spaces or prefixes than a record can name is told as its first 1,024
        // of each (the holder still judges by the whole grant).
        let mut told = (*new).clone();
        told.spaces.truncate(1024);
        told.prefixes.truncate(1024);
        self.push_urgent(Record::GrantChanged(GrantChanged { grant: told }), false);
        for space in tell {
            self.push_state(&space, true);
        }
    }

    // -- The reader ----------------------------------------------------------------------------

    /// Serve the connection from its first record until the link is lost.
    pub(super) async fn serve_link(self: &Arc<Conn>) -> LinkLost {
        self.tasks.spawn(Arc::clone(self).writer());
        self.tasks.spawn(Arc::clone(self).pusher());
        let mut gate = Gate::new(&self.shared, Instant::now());
        let mut changes = self.shared.auth.changes();
        let mut changes_alive = true;
        loop {
            let event = {
                let mut recv = self.link.recv();
                let mut closed = self.link.closed();
                let mut changed = Box::pin(changes.changed());
                futures::future::poll_fn(|cx| {
                    if let Poll::Ready(r) = recv.as_mut().poll(cx) {
                        return Poll::Ready(Event::Record(r));
                    }
                    if changes_alive && let Poll::Ready(r) = changed.as_mut().poll(cx) {
                        return Poll::Ready(match r {
                            Ok(()) => Event::GrantMoved,
                            Err(_) => Event::Closed(LinkLost {
                                why: crate::attach::link::LostWhy::Closed,
                            }),
                        });
                    }
                    if let Poll::Ready(lost) = closed.as_mut().poll(cx) {
                        return Poll::Ready(Event::Closed(lost));
                    }
                    Poll::Pending
                })
                .await
            };
            match event {
                Event::Record(Ok(received)) => {
                    if let Flow::Close(why) = self.on_record(received, &mut gate).await {
                        self.link.close(why);
                        return self.link.closed().await;
                    }
                }
                Event::Record(Err(lost)) => return lost,
                Event::Closed(lost) => {
                    // The grant table's sender is gone: the table is fixed from here on.
                    if self.link_is_up() {
                        changes_alive = false;
                        continue;
                    }
                    return lost;
                }
                Event::GrantMoved => {
                    self.refresh_grant();
                }
            }
        }
    }

    fn link_is_up(&self) -> bool {
        futures::FutureExt::now_or_never(self.link.closed()).is_none()
    }

    async fn writer(self: Arc<Conn>) {
        let stall = self.shared.limits.app_stall;
        while let Some(out) = self.out.next().await {
            let send = async {
                match out.blob {
                    Some(blob) => self.link.send_with_blob(out.record, blob).await,
                    None => self.link.send(out.record).await,
                }
            };
            match tokio::time::timeout(stall, send).await {
                Ok(Ok(())) => {}
                Ok(Err(_lost)) => return,
                Err(_elapsed) => {
                    self.close(CloseWhy::Silent);
                    return;
                }
            }
        }
    }

    /// One record of the link: the gate, the codec, the grant, the judgement, the handler.
    async fn on_record(self: &Arc<Conn>, received: Received, gate: &mut Gate) -> Flow {
        let counters = self.counters();
        counters.add(&counters.records);
        let limits = &self.shared.limits;
        let octets = received.record.clone();
        // Another block's record (R19): its handler's, never the judge's. A type of ndn-heap's
        // own block never is (`ExtraBlock::claims`).
        let extra = self.extra.as_ref().filter(|extra| extra.owns(&octets));
        // Before the gate: a blob with the block's record breaks the protocol whatever the rate.
        if extra.is_some() && received.blob.is_some() {
            return Flow::Close(CloseWhy::Protocol(
                "a blob came with a record of the extra block, which carries none".into(),
            ));
        }
        match gate.admit(Instant::now(), limits.flood_for) {
            Admit::Go => {}
            Admit::Busy(wait) => {
                if let Some(extra) = extra {
                    // The block's refusal is the handler's: the peer's handler never sees ours.
                    counters.add(&counters.refused_busy);
                    extra.busy(octets, &self.peer, wait, Arc::downgrade(self) as Weak<Conn>);
                } else if let Some(req) = peek_req(&octets) {
                    self.refuse_limit(
                        req,
                        AttachReason::Busy,
                        format!(
                            "this connection sends more than {} records a second (burst of {}), \
                             the most the holder allows: slow down and ask again after the delay",
                            limits.record_rate.per_second, limits.record_rate.burst
                        ),
                        Some(wait),
                    );
                }
                return Flow::Go;
            }
            Admit::Flood => {
                return Flow::Close(CloseWhy::Protocol(format!(
                    "a flood: more than {} times the most of {} records a second for {:?}",
                    limits.flood_factor, limits.record_rate.per_second, limits.flood_for
                )));
            }
        }
        if let Some(extra) = extra {
            // Neither counted malformed nor ending a malformed run: the run is ndn-heap's
            // block's alone, so an empty extra record between malformed ones never resets it.
            counters.add(&counters.extra_records);
            let me: Weak<Conn> = Arc::downgrade(self);
            // In flight until its `ReplyTo` drops, under the bound the heap's requests share:
            // over it the handler refuses it in its own words, with the delay.
            if self.admit_extra() {
                extra.hand(octets, &self.peer, me, true);
            } else {
                counters.add(&counters.refused_busy);
                extra.busy(octets, &self.peer, limits.request_retry, me);
            }
            return Flow::Go;
        }
        let opened = match wire::open(received) {
            Ok(Some(opened)) => opened,
            Ok(None) => return Flow::Go,
            Err(e) if e.is_protocol() => return Flow::Close(CloseWhy::Protocol(e.to_string())),
            Err(e) => return self.malformed(gate, &octets, &e),
        };
        let grant = self.refresh_grant();
        let Opened { record, blob } = opened;
        match judge::judge(&record, &grant) {
            Judgement::Go(pass) => {
                let flow = self.handle(record, blob, pass, gate).await;
                if matches!(flow, Flow::Go) {
                    // Only a handled record ends the run of malformed and misdirected ones.
                    gate.malformed = 0;
                }
                flow
            }
            Judgement::Denied(denial) => {
                gate.malformed = 0;
                self.deny(&denial, record.req());
                Flow::Go
            }
            Judgement::Misdirected => {
                let e = WireError::Malformed {
                    what: "a record the holder sends, from an app",
                };
                if let Some(req) = record.req() {
                    self.refuse(judge::misdirected(&record, req));
                }
                self.count_malformed(gate, &e)
            }
            Judgement::Issued(needs) => {
                gate.malformed = 0;
                match record {
                    // A signature request is judged by the channel's issue, which only the
                    // connection's delegate can look up (`delegate::sign_checkpoint`).
                    Record::CkptSign(r) if self.shared.delegate.is_some() => {
                        match self.admit(r.req) {
                            Err(flow) => flow,
                            Ok(flight) => {
                                let fut = Arc::clone(self).ckpt_sign(r, flight);
                                self.start(fut, false).await;
                                Flow::Go
                            }
                        }
                    }
                    record => {
                        self.refuse_r9(&record, Some(needs));
                        Flow::Go
                    }
                }
            }
        }
    }

    /// An R9 record this dispatcher does not serve (R9 is not enabled): it is refused when it has a
    /// request to refuse and counted whether it has or not.
    fn refuse_r9(&self, record: &Record, needs: Option<Right>) {
        let counters = self.counters();
        counters.add(&counters.delegated_refused);
        if let Some(req) = record.req() {
            self.refuse(judge::r9_not_enabled(record, req, needs));
        }
    }

    /// A record the codec refused: answered when its request id can be read, and eight in a
    /// row close the link.
    fn malformed(self: &Arc<Conn>, gate: &mut Gate, octets: &Bytes, e: &WireError) -> Flow {
        if let Some(req) = peek_req(octets) {
            self.refuse(Refused::attach(
                req,
                AttachReason::Malformed,
                NextStep::FixRequest,
                format!("the record is malformed: {e}"),
                None,
            ));
        }
        self.count_malformed(gate, e)
    }

    fn count_malformed(&self, gate: &mut Gate, e: &WireError) -> Flow {
        let counters = self.counters();
        counters.add(&counters.records_malformed);
        gate.malformed += 1;
        let limit = self.shared.limits.malformed_in_a_row;
        if gate.malformed >= limit {
            return Flow::Close(CloseWhy::Protocol(format!(
                "{limit} malformed records in a row (the last: {e}): the app and the holder do \
                 not speak the same records"
            )));
        }
        Flow::Go
    }

    /// A request the grant does not allow: refused as a space that does not exist is, and the
    /// person's panel told once per (app, space, right).
    fn deny(&self, denial: &Denial, req: Option<u64>) {
        let counters = self.counters();
        counters.add(&counters.refused_denied);
        if let Some(right) = denial.asked() {
            let first = {
                let mut st = self.st.lock();
                let key = (denial.space.clone(), right);
                st.asked.len() < self.shared.limits.asks_per_connection && st.asked.insert(key)
            };
            if first {
                self.shared.auth.asked(&self.peer, &denial.space, right);
            }
        }
        if let Some(req) = req {
            self.refuse(denial.refused(req));
        }
    }

    /// A reply for a request the holder never made: counted, and 64 in 10 s close the link.
    pub(super) fn unknown_reply(&self, gate_unknown: &mut VecDeque<Instant>) -> Flow {
        let counters = self.counters();
        counters.add(&counters.unknown_req_replies);
        let limits = &self.shared.limits;
        let now = Instant::now();
        gate_unknown.push_back(now);
        while gate_unknown
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) > limits.unknown_replies_window)
        {
            gate_unknown.pop_front();
        }
        if gate_unknown.len() >= limits.unknown_replies {
            return Flow::Close(CloseWhy::Protocol(format!(
                "{} replies for requests the holder never made in {:?}: a reply answers a \
                 question the holder asked on this connection",
                gate_unknown.len(),
                limits.unknown_replies_window
            )));
        }
        Flow::Go
    }

    // -- The handlers --------------------------------------------------------------------------

    /// Start the handler of a judged record: polled once now, in ring order, and then on its own
    /// task.
    async fn handle(
        self: &Arc<Conn>,
        record: Record,
        blob: Option<crate::attach::link::Blob>,
        pass: Pass,
        gate: &mut Gate,
    ) -> Flow {
        let conn = Arc::clone(self);
        let started: Result<(BoxFuture<'static, ()>, bool), Flow> = match record {
            Record::Open(r) => match self.admit(r.req) {
                Err(flow) => Err(flow),
                Ok(flight) => {
                    if self.opens_new_by_prefix(&r.space) && !self.create_rate(gate, r.req) {
                        return Flow::Go;
                    }
                    Ok((conn.verb_open(r, pass, flight), false))
                }
            },
            Record::Kept(r) => self
                .admit(r.req)
                .map(|f| (conn.verb_kept(r, pass, f), false)),
            Record::KeptEntry(r) => self
                .admit(r.req)
                .map(|f| (conn.verb_kept_entry(r, pass, f), false)),
            Record::Earlier(r) => self
                .admit(r.req)
                .map(|f| (conn.verb_earlier(r, pass, f), false)),
            Record::Forget(r) => match self.admit(r.req) {
                Err(flow) => Err(flow),
                Ok(flight) => {
                    if !self.forget_rate(gate, r.req) {
                        return Flow::Go;
                    }
                    Ok((conn.verb_forget(r, pass, flight), false))
                }
            },
            Record::Verify(r) => self
                .admit(r.req)
                .map(|f| (conn.verb_verify(r, pass, f), false)),
            Record::Change(r) => self
                .admit(r.req)
                .map(|f| (conn.verb_change(r, pass, f), false)),
            Record::Invite(r) => self
                .admit(r.req)
                .map(|f| (conn.verb_invite(r, pass, f), false)),
            Record::Create(r) => match self.admit(r.req) {
                Err(flow) => Err(flow),
                Ok(flight) => {
                    if !self.create_rate(gate, r.req) {
                        return Flow::Go;
                    }
                    Ok((conn.verb_create(r, flight), false))
                }
            },
            Record::Join(r) => match self.admit(r.req) {
                Err(flow) => Err(flow),
                Ok(flight) => {
                    if !self.create_rate(gate, r.req) {
                        return Flow::Go;
                    }
                    Ok((conn.verb_join(r, flight), false))
                }
            },
            Record::Spaces(r) => self.admit(r.req).map(|f| (conn.verb_spaces(r, f), false)),
            Record::Put(r) => {
                let req = r.req;
                match self.admit(req) {
                    Err(flow) => Err(flow),
                    Ok(flight) => {
                        let value_len = match &r.value {
                            wire::Value::Inline(bytes) => bytes.len() as u64,
                            wire::Value::Blob(n) => *n,
                        };
                        if !self.put_rate(gate, req, value_len) {
                            return Flow::Go;
                        }
                        let octets = blob.as_ref().map_or(0, |b| b.len() as u64);
                        let budget = if octets > 0 {
                            match self.budget(req, octets) {
                                Some(b) => Some(b),
                                None => return Flow::Go,
                            }
                        } else {
                            None
                        };
                        Ok((conn.verb_put(r, blob, pass, flight, budget), true))
                    }
                }
            }
            Record::PutMany(r) => match self.admit(r.req) {
                Err(flow) => Err(flow),
                Ok(flight) => {
                    let octets = r.puts.iter().map(|p| p.bytes.len() as u64).sum();
                    if !self.put_rate(gate, r.req, octets) {
                        return Flow::Go;
                    }
                    Ok((conn.verb_put_many(r, pass, flight), true))
                }
            },
            Record::Serve(r) => match self.admit(r.req) {
                Err(flow) => Err(flow),
                Ok(flight) => {
                    if !self.serve_rate(gate, r.req) {
                        return Flow::Go;
                    }
                    Ok((conn.verb_serve(r, pass, flight), false))
                }
            },
            Record::Watch(r) => return self.verb_watch(r, pass),
            Record::Unwatch(r) => {
                self.verb_unwatch(r.req);
                return Flow::Go;
            }
            Record::Unserve(r) => {
                self.verb_unserve(r.req);
                return Flow::Go;
            }
            Record::Reply(r) => return self.verb_reply(r, &mut gate.unknown),
            Record::Release(r) => {
                self.release_interest(&r.space);
                return Flow::Go;
            }
            Record::Bye => return Flow::Close(CloseWhy::Normal),
            // R9's records an app sends, judged. With R9 enabled (the dispatcher's
            // `DispatcherLimits::delegate`) the writing half is served here (`CKPT_SIGN` in
            // `on_record`: it is judged by the channel's issue) and so is the reading half.
            Record::ChanOpen(r) if self.shared.delegate.is_some() => self
                .admit(r.req)
                .map(|f| (conn.chan_open(r, pass, f), false)),
            Record::ChanState(r) if self.shared.delegate.is_some() => {
                return self.chan_state(r, &mut gate.unknown);
            }
            Record::ChanClose(r) if self.shared.delegate.is_some() => {
                self.chan_close(r.id);
                return Flow::Go;
            }
            Record::ReadOpen(r) if self.shared.delegate.is_some() => {
                return self.read_open(r, &pass);
            }
            Record::ReadClose(r) if self.shared.delegate.is_some() => {
                self.read_close(r.req);
                return Flow::Go;
            }
            Record::Evidence(e) if self.shared.delegate.is_some() => {
                self.evidence(e);
                return Flow::Go;
            }
            // The rest is not served here: R9 while it is not enabled.
            Record::ChanOpen(_)
            | Record::ChanState(_)
            | Record::CkptSign(_)
            | Record::ReadOpen(_)
            | Record::ReadClose(_)
            | Record::ChanClose(_)
            | Record::Evidence(_) => {
                self.refuse_r9(&record, None);
                return Flow::Go;
            }
            // The judgement refused these: they cannot get here. If one does, the link is
            // broken and closes.
            Record::Hello(_)
            | Record::Welcome(_)
            | Record::Refused(_)
            | Record::Done(_)
            | Record::GrantChanged(_)
            | Record::HolderLeaving
            | Record::KeptIs(_)
            | Record::Forgotten(_)
            | Record::Item(_)
            | Record::Notice(_)
            | Record::Question(_)
            | Record::SpaceIs(_)
            | Record::CodeIs(_)
            | Record::SpacesAre(_)
            | Record::SpaceState(_)
            | Record::Verified(_)
            | Record::ChanOpened(_)
            | Record::ChanStateAsk(_)
            | Record::CkptSigned(_)
            | Record::CkptRefused(_)
            | Record::ReceiverAdded(_)
            | Record::Rekey(_)
            | Record::ChanEnd(_)
            | Record::ReadOpened(_)
            | Record::ReadRekey(_)
            | Record::ReadEnd(_) => {
                return Flow::Close(CloseWhy::Protocol(
                    "internal: a record the judgement refused reached a handler".into(),
                ));
            }
        };
        match started {
            Ok((fut, detached)) => {
                self.start(fut, detached).await;
                Flow::Go
            }
            Err(flow) => flow,
        }
    }

    /// Poll `fut` once, here, so that records are started in ring order; what is not done is
    /// spawned. A put is spawned detached: the loss of the link does not cancel it.
    async fn start(self: &Arc<Conn>, mut fut: BoxFuture<'static, ()>, detached: bool) {
        let first = futures::future::poll_fn(|cx| Poll::Ready(fut.as_mut().poll(cx))).await;
        if first.is_pending() {
            if detached {
                self.puts.spawn(fut);
            } else {
                self.tasks.spawn(fut);
            }
        }
    }

    // -- Teardown (§5.4) -----------------------------------------------------------------------

    /// The connection is lost: stop everything it started, free what it held. The `put`s it had
    /// read are waited for, up to the drain bound, and run on if they take longer.
    pub(super) async fn teardown(self: &Arc<Conn>, lost: &LinkLost) {
        let (streams, serves, interests, tickets) = {
            let mut st = self.st.lock();
            st.closing = true;
            (
                std::mem::take(&mut st.streams),
                std::mem::take(&mut st.serves),
                std::mem::take(&mut st.interests),
                std::mem::take(&mut st.tickets),
            )
        };
        // The app's delegated channels end with no `END` (SHAPES-RING §6.8): their slots are free
        // and `K` is zeroed before anything else is waited for.
        self.reading_teardown();
        self.delegate_teardown();
        self.out.close();
        // The writer, the pusher, the request tasks and the streams end; the `Items` they hold
        // drop, and so do the kept feeds and the queries.
        self.tasks.close();
        for stream in streams.values() {
            stream.abort();
        }
        drop(streams);
        // The prefixes are free at once; a handler already running is not told.
        drop(serves);
        self.counters()
            .sub(&self.counters().questions, tickets.len() as u64);
        drop(tickets);
        // Interests and the blob budgets of puts that ended are free; a put still running keeps
        // its octets until it returns.
        drop(interests);
        self.puts.drain(self.shared.limits.drain).await;
        self.uncount();
        self.counters().lost(lost);
    }

    /// What `Drop` of the run future does when it is cancelled before the teardown: the part
    /// that needs no await.
    pub(super) fn abandon(self: &Arc<Conn>) {
        let (streams, serves, interests, tickets, was_closing) = {
            let mut st = self.st.lock();
            let was = st.closing;
            st.closing = true;
            (
                std::mem::take(&mut st.streams),
                std::mem::take(&mut st.serves),
                std::mem::take(&mut st.interests),
                std::mem::take(&mut st.tickets),
                was,
            )
        };
        if was_closing {
            self.uncount();
            return;
        }
        // The run future was dropped: the app is not left to find out by its own time-out.
        self.link.close(CloseWhy::Normal);
        self.reading_teardown();
        self.delegate_teardown();
        self.out.close();
        self.tasks.close();
        for stream in streams.values() {
            stream.abort();
        }
        self.counters()
            .sub(&self.counters().questions, tickets.len() as u64);
        self.uncount();
        drop((streams, serves, interests, tickets));
    }
}

/// The replies of the extra block's handler: the connection's urgent output, refused once the
/// connection is ending.
impl Urgent for Conn {
    fn urgent(&self, record: Bytes) -> Result<(), HeapError> {
        if self.st.lock().closing {
            self.counters().add(&self.counters().answers_discarded);
            return Err(extra::connection_over());
        }
        if self.push_octets(record) {
            Ok(())
        } else {
            Err(extra::connection_over())
        }
    }

    fn release(&self) {
        let mut st = self.st.lock();
        st.extra_in_flight = st.extra_in_flight.saturating_sub(1);
    }

    fn take_notices(&self) -> bool {
        let mut st = self.st.lock();
        if st.notices >= self.shared.limits.notices_per_connection {
            return false;
        }
        st.notices += 1;
        true
    }

    fn drop_notices(&self) {
        let mut st = self.st.lock();
        st.notices = st.notices.saturating_sub(1);
    }
}

impl Listener for Conn {
    fn state_changed(&self, space: &Name) {
        self.pushes.lock().dirty.insert(space.clone());
        self.pushed.notify_one();
    }
}

/// The `H_REQ` of a record that did not decode: the first field of that type in its body, when
/// it is there and not 0. A refusal needs the id to be addressed.
pub(super) fn peek_req(octets: &Bytes) -> Option<u64> {
    let mut outer = ndn_tlv::TlvReader::new(octets.clone());
    let (_, body) = outer.read_tlv().ok()?;
    peek_req_in(body)
}

/// [`peek_req`] over the fields of a record, outer TLV already open.
pub(super) fn peek_req_in(body: Bytes) -> Option<u64> {
    let mut fields = ndn_tlv::TlvReader::new(body);
    while !fields.is_empty() {
        let (ty, value) = fields.read_tlv().ok()?;
        if ty == wire::H_REQ {
            let n = match value.len() {
                1 | 2 | 4 | 8 => value.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b)),
                _ => return None,
            };
            return (n != 0).then_some(n);
        }
    }
    None
}

/// What a space's synchronous reads answer, as `SPACE_STATE` carries them, for an app whose
/// right is `right`.
pub(crate) fn state_body(heap: &HeldHeap, right: Right) -> SpaceStateBody {
    let writer = {
        let log = heap.inner.log.lock();
        gate(&log, &heap.node.judge, Who::Writer, "attach").is_ok()
    };
    SpaceStateBody {
        members: heap.members(),
        members_known: heap.members_known(),
        ready: heap.ready(),
        holds_epoch_key: heap.holds_epoch_key(),
        epoch: heap.epoch(),
        owner_device: heap.owner_device().map_err(|e| e.to_string()),
        started_unclean: heap.started_unclean(),
        rolled_back: heap.rolled_back(),
        rollbacks: heap.rollbacks(),
        writer,
        right,
    }
}

/// The space a judged space verb names. A pass without one reaching a space verb is a fault of
/// the dispatcher's own, answered as a local failure.
fn judged_space(pass: &Pass) -> Result<&Name, HeapError> {
    pass.space().ok_or_else(|| HeapError::Local {
        reason: "internal: a request that names no space reached a space verb".into(),
    })
}

/// Used by the verbs that end with a stream's `DONE` or `NOTICE`.
pub(super) fn ctl() -> Arc<StreamCtl> {
    Arc::new(StreamCtl::default())
}

/// The most persons of a list (writers, readers) a `SPACE_STATE` tells: the codec's bound.
const STATE_LIST_MAX: usize = 1024;

/// A node whose demotion has begun reaches no app: its channels are being ended and it opens
/// none (`Node::demote`, part 1). One a failed demotion left half handed over tells the app what
/// it can do, which is not the holder's "open it again from its store": reattach to the next
/// holder.
fn handing_over(node: &NodeHandle, space: &Name) -> Result<(), HeapError> {
    if node.inner.half_handed_over().is_err() {
        return Err(HeapError::NotReady {
            name: space.clone(),
            why: "this holder failed to hand the node over and must be restarted: reattach to \
                  the next holder, then ask again"
                .into(),
        });
    }
    if node.inner.is_demoting() {
        return Err(HeapError::NotReady {
            name: space.clone(),
            why: "this node is being handed over to another holder: reattach to the holder that \
                  takes over, then ask again"
                .into(),
        });
    }
    Ok(())
}

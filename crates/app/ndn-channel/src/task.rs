//! What a process keeps of its channels, and the one task that runs them: the sender's table, the
//! receiver's sessions, the counters.
//!
//! **The task alone judges what is open.** It waits for the core to say that something moved, for a
//! sender or a listener that found so by comparing the epoch, and for the nearest of the times kept
//! (a right that ends, a lease, a `Keep`, an idle channel's checkpoint, the wait for a checkpoint).
//! While nobody's right in a collection in use is known it also looks every [`UNDECIDED_EVERY`]: the
//! list of readers can become readable without anything of the policy moving. It waits for nothing
//! else. What must be sent or signed (an announce, an ask) runs in a task of its own.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::future::{Future, pending};
use std::pin::pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

use futures::future::{join_all, select};
use ndn_app::Connection;
use ndn_packet::Name;
use ndn_policy::{PolicyId, Signer};
use ndn_refusal::Refused;
use ndn_security::ReplayGuard;
use ndn_security::confidentiality::RecipientKey;
use ndn_signer::PacketSigner;
use ndn_transport::{FramePool, SideClass};
use parking_lot::Mutex;
use tokio::sync::{Notify, Semaphore, watch};

use super::announce::Hearing;
use super::answer::SIGNING_MAX;
use super::bar::IngressBar;
use super::channels::{CHANNELS_PER_SENDER, Channels, NotAdmitted, Opening, SendKey};
use super::checkpoint::CHECKPOINT_DEFAULT;
use super::core::{Core, Parties};
use super::gates::Gates;
use super::kept::Shelves;
use super::limits::FRAME_POOL_BYTES;
use super::local::{Author, Local};
use super::names;
use super::net::{self, Waiting};
use super::refusal;
use super::route::{ConnectionBar, ConnectionCarrier, Routes};
use super::rx::{AskAgain, Receivers, RxHost, RxStats};
use super::sessions::{Answered, EndReason, RecvSession, RecvSessions, Taken};
use super::tx::{KeySource, Tx, TxChannel};
use super::wire::ChannelMode;
use crate::rt::{self, Instant, Tasks};

/// How often a collection in use is judged again while nobody's right in it is known.
pub(crate) const UNDECIDED_EVERY: Duration = Duration::from_secs(2);

/// How long closing waits for the channels' `END` frames to be written.
const END_WAIT: Duration = Duration::from_millis(500);

/// The longest a right is taken to stand without being asked about again.
const STANDS_MAX: Duration = Duration::from_secs(24 * 3600);

/// How many asks of one key are remembered, so that a copy of one is refused: more than a key may
/// make in the 240 s an ask is good for.
const REPLAYS_PER_KEY: usize = 1_024;

/// How long after a renewal began the next is made if it came to nothing.
const RENEW_AGAIN: Duration = Duration::from_secs(10);

/// A counter.
#[derive(Default)]
pub(crate) struct Counter(AtomicU64);

impl Counter {
    pub(crate) fn bump(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn add(&self, n: u64) {
        self.0.fetch_add(n, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// What was counted.
#[derive(Default)]
pub(crate) struct Stats {
    /// Channels that changed their key.
    pub(crate) rekeys: Counter,
    /// Passes of the task.
    pub(crate) passes: Counter,
    /// What the receiver counted: why each frame was dropped, and what each cost.
    pub(crate) rx: RxStats,
}

/// Why the channels of a process are over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Over {
    /// This process closed them.
    Closed,
    /// Their connection ended.
    ConnectionEnded,
}

impl Over {
    pub(crate) fn refusal(self) -> Refused {
        match self {
            Over::Closed => refusal::closed(),
            Over::ConnectionEnded => refusal::connection_ended(),
        }
    }
}

/// What a process keeps of its channels.
pub(crate) struct Hub {
    pub(crate) core: Arc<dyn Core>,
    pub(crate) signer: Arc<dyn PacketSigner>,
    pub(crate) conn: Arc<dyn Connection>,
    device: Name,
    /// The name this process sends under: one program of its device.
    pub(crate) me: Name,
    /// What the keys of the sessions are wrapped to: made for this process, never stored.
    pub(crate) recipient: RecipientKey,
    pub(crate) clock: fn() -> u64,
    /// This process's channels as a sender.
    pub(crate) channels: Channels,
    /// The sessions this device holds as a receiver.
    pub(crate) sessions: RecvSessions,
    /// The sender's frame layer: its channels' writers and the carrier.
    pub(crate) tx: Tx,
    /// The receiver: the channels this process takes frames of, and the `Items` it pushes to.
    pub(crate) rx: Receivers,
    pub(crate) stats: Stats,
    /// What is kept in the collections somebody here reads.
    pub(crate) shelves: Shelves,
    /// The pool of large buffers frames are built and opened in: a sender's stream
    /// frame, a receiver's copy to open in. Bounded by [`FRAME_POOL_BYTES`] and emptied by the
    /// task when idle.
    pub(crate) pool: FramePool,
    /// The routes in the forwarder.
    pub(crate) route: Arc<Routes>,
    /// What bars a face from channel frames when a frame it carried was forged.
    bar: Box<dyn IngressBar>,
    /// What an ask may cost before its signature is checked, and the copies of asks.
    pub(crate) gates: Gates,
    pub(crate) replays: ReplayGuard,
    /// The places for answers that are being made.
    pub(crate) answers: Semaphore,
    /// The senders asked, and the asks that wait for an answer.
    pub(crate) hearing: Mutex<Hearing>,
    pub(crate) waiting: Waiting,
    /// The prefixes registered, and the collections this process takes part in by sync group.
    pub(crate) registered: tokio::sync::Mutex<HashSet<Name>>,
    pub(crate) groups: Mutex<HashMap<Name, PolicyId>>,
    /// The parties of each collection this process sends in, when they were last known: it announces
    /// again when they differ.
    pub(crate) told_of: Mutex<HashMap<PolicyId, Parties>>,
    /// The collections this process listens in and may not now, though it could.
    shut_out: Mutex<HashSet<PolicyId>>,
    pub(crate) tasks: Arc<Tasks>,
    /// Wakes the task.
    pub(crate) wake: Arc<Notify>,
    /// Tells that the task judged what was due.
    pub(crate) judged: Notify,
    /// When the receiver wants to be looked at, since the task last looked.
    pub(crate) look: Mutex<Option<Instant>>,
    /// The senders to ask again, by channel.
    asks: Mutex<HashMap<u64, AskAgain>>,
    over: OnceLock<Over>,
}

impl Drop for Hub {
    fn drop(&mut self) {
        self.tasks.stop();
    }
}

/// The least of the instants there are.
fn first(instants: impl IntoIterator<Item = Option<Instant>>) -> Option<Instant> {
    instants.into_iter().flatten().min()
}

impl Hub {
    /// The channels of `device` over `conn`, their task and the one that reads the frames.
    pub(crate) fn open(
        core: Arc<dyn Core>,
        signer: Arc<dyn PacketSigner>,
        conn: Arc<dyn Connection>,
        device: Name,
        clock: fn() -> u64,
    ) -> Result<Arc<Hub>, Refused> {
        if conn.side_frame_max() == 0 {
            return Err(refusal::no_channel_frames("channel frames"));
        }
        if !conn.side_carries_here(SideClass::Stream) {
            return Err(refusal::no_channel_frames("ordered stream"));
        }
        // A connection to a daemon says it reads side frames before it asks or answers anything.
        conn.open_side();
        let bar = Box::new(ConnectionBar {
            conn: Arc::clone(&conn),
        });
        let hub = Hub::over(core, signer, conn, device, clock, bar);
        let carrier = ConnectionCarrier::new(Arc::clone(&hub.conn), Arc::clone(&hub.route));
        hub.tx.carrier.set(Arc::new(carrier));
        let (frames, me) = (Arc::clone(&hub.conn), Arc::downgrade(&hub));
        hub.tasks.spawn(async move {
            while let Some((frame, ingress)) = frames.recv_side().await {
                let Some(hub) = me.upgrade() else { return };
                hub.side_frame(frame, ingress).await;
            }
            if let Some(hub) = me.upgrade() {
                hub.connection_ended();
            }
        });
        hub.tasks
            .spawn(net::read(Arc::clone(&hub.conn), Arc::downgrade(&hub)));
        let moved = hub.core.moved();
        hub.tasks
            .spawn(Hub::run(Arc::downgrade(&hub), Arc::clone(&hub.wake), moved));
        let (kick, moved) = (Arc::clone(&hub.shelves.kick), hub.core.moved());
        hub.tasks
            .spawn(Hub::follow(Arc::downgrade(&hub), kick, moved));
        Ok(hub)
    }

    /// The parts, with nothing running: [`Self::open`] starts the tasks.
    pub(crate) fn over(
        core: Arc<dyn Core>,
        signer: Arc<dyn PacketSigner>,
        conn: Arc<dyn Connection>,
        device: Name,
        clock: fn() -> u64,
        bar: Box<dyn IngressBar>,
    ) -> Arc<Hub> {
        Arc::new(Hub {
            core,
            signer,
            conn,
            me: names::new_sender(&device),
            recipient: RecipientKey::generate(),
            device,
            clock,
            channels: Channels::default(),
            sessions: RecvSessions::default(),
            tx: Tx::default(),
            rx: Receivers::default(),
            stats: Stats::default(),
            shelves: Shelves::default(),
            pool: FramePool::new(FRAME_POOL_BYTES),
            route: Arc::default(),
            bar,
            gates: Gates::default(),
            replays: ReplayGuard::new(REPLAYS_PER_KEY, false),
            answers: Semaphore::new(SIGNING_MAX),
            hearing: Mutex::default(),
            waiting: Waiting::default(),
            registered: tokio::sync::Mutex::default(),
            groups: Mutex::default(),
            told_of: Mutex::default(),
            shut_out: Mutex::default(),
            tasks: Tasks::new(),
            wake: Arc::default(),
            judged: Notify::new(),
            look: Mutex::new(None),
            asks: Mutex::default(),
            over: OnceLock::new(),
        })
    }

    /// The process dies: nothing is said and nothing runs any more.
    #[cfg(test)]
    pub(crate) fn crash(&self) {
        self.tasks.stop();
    }

    /// Why the channels are over, once they are.
    pub(crate) fn ended(&self) -> Option<Over> {
        self.over.get().copied()
    }

    /// Refused once the channels are over.
    pub(crate) fn runs(&self) -> Result<(), Refused> {
        self.ended().map_or(Ok(()), |over| Err(over.refusal()))
    }

    /// `why` something was refused; once the channels are over, that is why.
    pub(crate) fn why(&self, why: Refused) -> Refused {
        self.ended().map_or(why, Over::refusal)
    }

    /// `until` (ms since 1970) as an instant from `now` on.
    fn instant_of(&self, until: u64, now: Instant) -> Instant {
        now + Duration::from_millis(until.saturating_sub((self.clock)())).min(STANDS_MAX)
    }

    /// Until when `signer`'s key may act, if it may now.
    pub(crate) fn stands(&self, signer: &Signer, now: Instant) -> Result<Instant, Refused> {
        self.core
            .stands(signer)
            .map(|until| self.instant_of(until, now))
    }

    /// Who this device is and until when it may send in a collection of `parties`.
    pub(crate) fn may_send(
        &self,
        parties: &Parties,
        now: Instant,
    ) -> Result<(Signer, Instant), Refused> {
        let me = self
            .core
            .me()
            .map_err(|refused| refusal::may_not_write(refused.why))?;
        let until = self
            .stands(&me, now)
            .map_err(|refused| refusal::may_not_write(refused.why))?;
        if !parties.writers.contains(&me.person) {
            return Err(refusal::may_not_write(format_args!(
                "{} is no writer of the collection",
                me.person
            )));
        }
        Ok((me, until))
    }

    /// Until when `signer` may listen in a collection of `parties`, if it may.
    pub(crate) fn may_listen(
        &self,
        parties: &Parties,
        signer: &Signer,
        now: Instant,
    ) -> Option<Instant> {
        let named =
            parties.writers.contains(&signer.person) || parties.readers.contains(&signer.person);
        named.then(|| self.stands(signer, now).ok()).flatten()
    }

    /// The sender of `(policy, mode)`, made if there is none and this device may send, and the
    /// [`Tx::epoch`] it was looked up at.
    pub(crate) async fn sender(
        self: &Arc<Self>,
        policy: &PolicyId,
        mode: ChannelMode,
    ) -> Result<(u64, Arc<TxChannel>), Refused> {
        // Read before the sender is looked up: a replacement that races leaves the entry stale.
        let at = self.tx.epoch();
        if let Some(held) = self.tx.get(policy, mode)
            && !held.live().closed.load(Ordering::Acquire)
        {
            return Ok((at, held));
        }
        self.runs()?;
        self.may_send(&self.core.parties(policy).await?.0, Instant::now())?;
        // Both before the channel is announced: whoever hears that asks at once.
        self.joins(policy).await?;
        self.register(self.me.clone()).await?;
        let (parties, judged) = self.core.parties(policy).await?;
        let now = Instant::now();
        let (me, until) = self.may_send(&parties, now)?;
        let opening = Opening {
            epoch: self.core.epoch_of(policy),
            task: Arc::clone(&self.wake),
            judged,
            until,
            sender: self.me.clone(),
        };
        let key = self
            .channels
            .open(policy, mode, opening, now)
            .map_err(|cap| match cap {
                NotAdmitted::Closed => self.ended().unwrap_or(Over::Closed).refusal(),
                _ => refusal::too_large(
                    "number of collections and modes this process sends in",
                    CHANNELS_PER_SENDER + 1,
                    CHANNELS_PER_SENDER,
                ),
            })?;
        self.opened(policy, parties);
        Ok((at, self.tx_for(policy, mode, &key, me)))
    }

    /// The sender of the channel `key` names, made if there is none yet.
    pub(crate) fn tx_for(
        self: &Arc<Self>,
        policy: &PolicyId,
        mode: ChannelMode,
        key: &SendKey,
        me: Signer,
    ) -> Arc<TxChannel> {
        let tx = self.tx.get_or_make(policy, mode, key.id, || {
            self.route.opened(key.id);
            let keys = HubKeys {
                hub: Arc::downgrade(self),
                policy: policy.clone(),
                mode,
                local: Local::new(
                    self.rx.sink_set(),
                    policy.clone(),
                    mode,
                    Author {
                        by: me.person,
                        device: self.device.clone(),
                    },
                ),
            };
            TxChannel::new(
                mode,
                key,
                CHECKPOINT_DEFAULT,
                Arc::new(keys),
                Arc::clone(&self.tasks),
                Arc::clone(&self.tx.carrier),
                Arc::clone(&self.tx.stats),
                self.pool.clone(),
                Arc::clone(&self.tx.big),
            )
        });
        // The end of the connection cut the senders it found: one made beside it cuts itself.
        if let Some(Over::ConnectionEnded) = self.ended() {
            tx.cut();
        }
        tx
    }

    /// Hold what `answer`, which was judged, gives: a session installed or renewed at `now`, with
    /// the frames that waited for it. `new`: it was asked for as a new one.
    pub(crate) async fn install(
        self: &Arc<Self>,
        answer: Answered,
        new: bool,
        now: Instant,
    ) -> Result<Arc<RecvSession>, Refused> {
        let id = answer.record.id;
        let held = self.sessions.get(id).filter(|s| {
            s.sender() == &answer.record.sender
                && s.policy() == &answer.policy
                && s.mode() == answer.record.mode
        });
        // Begun first: a frame that finds the session queues behind those held for it.
        let replay = self.rx.begin_replay(id);
        let renew = |session: Arc<RecvSession>, answer| {
            session.renewed(answer, now)?;
            if let Some(channel) = self.rx.channel(id) {
                channel.renewed();
            }
            Ok(session)
        };
        let session = match held {
            Some(session) => renew(session, answer)?,
            None => {
                let device = &answer.signer.device;
                let session = Arc::new(RecvSession::new(answer.clone(), now)?);
                match self.sessions.insert(Arc::clone(&session), device) {
                    Ok(leave) => {
                        for old in leave {
                            let why = refusal::sender_closed(&old.signer().device);
                            self.rx_node().end_session(&old, &EndReason::Told(why));
                        }
                        session
                    }
                    // Another answer of the channel came first.
                    Err(Taken::Held(held)) => renew(held, answer)?,
                    Err(Taken::By(sender)) => {
                        return Err(refusal::senseless(format_args!(
                            "it names the channel {id:016x}, which {sender} holds"
                        )));
                    }
                }
            }
        };
        self.route_installed(&session, new, now);
        self.replay_held(id, replay).await;
        Ok(session)
    }

    /// The senders to ask again now, taken.
    pub(crate) fn take_asks(&self) -> Vec<AskAgain> {
        let now = Instant::now();
        let mut asks = self.asks.lock();
        asks.retain(|_, ask| ask.session.ended().is_none());
        let hearing = self.hearing.lock();
        // One whose sender is being asked waits until that is over.
        asks.extract_if(|_, ask| ask.at <= now && !hearing.is_asking(&ask.session.wanted()))
            .map(|(_, ask)| ask)
            .collect()
    }

    /// Ask for the sessions the receiver wants again, and renew those that are due at `now`. Returns
    /// when the next is.
    fn ask_due(self: &Arc<Self>, now: Instant) -> Option<Instant> {
        for ask in self.take_asks() {
            self.ask(ask.session.wanted(), ask.since, ask.anew);
        }
        let owed = self.asks.lock().values().map(|ask| ask.at).min();
        // One that waits for another ask to be over is looked at when that is.
        let mut next = owed.filter(|at| *at > now);
        for session in self.sessions.all() {
            if session.renew_at() <= now {
                session.renew_by(now + RENEW_AGAIN);
                self.ask(session.wanted(), None, false);
            }
            next = first([next, Some(session.renew_at())]);
        }
        let (lost, later) = self.hearing.lock().take_lost(now);
        for wanted in lost {
            let held = |s: &Arc<RecvSession>| s.usable(now) && s.is_of(&wanted);
            if self.rx.wanted(&wanted.policy) && !self.sessions.all().iter().any(held) {
                self.ask(wanted, None, false);
            }
        }
        first([next, later])
    }

    /// Announce what is due at `now`. Returns when the next is.
    fn announce_due(&self, now: Instant) -> Option<Instant> {
        self.told_of
            .lock()
            .retain(|policy, _| self.channels.sends_in(policy));
        for policy in self.channels.announce_due(now) {
            self.announce(&policy);
        }
        self.channels.next_announce()
    }

    // ---- judging -----------------------------------------------------------------------------

    /// Judge every channel and session that waits for it. Returns when to do it again for a
    /// collection in which nobody's right is known.
    pub(crate) async fn judge_due(self: &Arc<Self>, now: Instant) -> Option<Instant> {
        let mut due: BTreeSet<PolicyId> = self.channels.to_judge(now).into_iter().collect();
        for session in self.sessions.all() {
            if session.is_undecided() || !session.is_current() || session.until() <= now {
                due.insert(session.policy().clone());
            }
        }
        let mut undecided = false;
        for policy in due {
            let epoch = self.core.epoch_of(&policy);
            let before = epoch();
            match self.core.parties(&policy).await {
                Ok((parties, at)) => self.decide(&policy, &parties, at, now),
                Err(why) => {
                    undecided = true;
                    // The announce that ends the pause is due whatever it ends with.
                    self.told_of.lock().remove(&policy);
                    self.channels.undecided(&policy, before, &why);
                    for session in self.sessions_of(&policy) {
                        session.pause(before);
                    }
                }
            }
            // Every emission that waits looks again, and what is queued goes on if it may.
            for tx in self.tx.of(&policy) {
                tx.resume();
            }
        }
        self.judged.notify_waiters();
        undecided.then(|| now + UNDECIDED_EVERY)
    }

    fn sessions_of(&self, policy: &PolicyId) -> Vec<Arc<RecvSession>> {
        let mut all = self.sessions.all();
        all.retain(|s| s.policy() == policy);
        all
    }

    /// `parties` take part in `policy`, which is true for its epoch `at`: a channel somebody who may
    /// no longer listen holds the key of changes it, this device's channels end if it may no longer
    /// send, and so does the session of a sender that may not.
    fn decide(self: &Arc<Self>, policy: &PolicyId, parties: &Parties, at: u64, now: Instant) {
        match self.may_send(parties, now) {
            Ok((_, until)) => {
                let changed = self.channels.judged(policy, at, until, now, |signer| {
                    self.may_listen(parties, signer, now)
                });
                self.stats.rekeys.add(changed.len() as u64);
                if self.channels.sends_in(policy) {
                    let told = self.told_of.lock().insert(policy.clone(), parties.clone());
                    if told.as_ref() != Some(parties) || !changed.is_empty() {
                        self.channels.announce_soon(policy);
                    }
                }
            }
            Err(_) => {
                for (mode, ended) in self.channels.close_policy(policy) {
                    if let Some(tx) = self.tx.get(policy, mode) {
                        // What waits was not sent while this device could: it is not sent now.
                        tx.end(&ended.key(), true);
                    }
                }
            }
        }
        let sessions = self.sessions_of(policy);
        if !sessions.is_empty() {
            let me = self.core.me().ok();
            let listens = me.is_some_and(|me| self.may_listen(parties, &me, now).is_some());
            let back = {
                let mut shut_out = self.shut_out.lock();
                if listens {
                    shut_out.remove(policy)
                } else {
                    shut_out.insert(policy.clone());
                    false
                }
            };
            if back {
                // A sender let this device go meanwhile, or will not know of it: each is asked, now
                // and, should it not know yet, when it announces.
                for session in &sessions {
                    session.doubt();
                    self.ask(session.wanted(), None, false);
                }
            }
        }
        for session in sessions {
            let signer = session.signer();
            let judged = if parties.writers.contains(&signer.person) {
                self.stands(&signer, now)
            } else {
                Err(refusal::sender_lost(format_args!(
                    "{} is no writer of the collection any more",
                    signer.person
                )))
            };
            match judged {
                Ok(until) => {
                    session.stands_until(until);
                    session.decided(at);
                }
                Err(why) => {
                    let why = refusal::sender_lost(why.why);
                    self.rx_node().end_session(&session, &EndReason::Told(why));
                }
            }
        }
    }

    // ---- the task ----------------------------------------------------------------------------

    /// One pass of the task at `now`. Returns when the next is due; none when nothing is kept.
    pub(crate) async fn pass(self: &Arc<Self>, now: Instant) -> Option<Instant> {
        self.stats.passes.bump();
        *self.look.lock() = None;
        let again = self.judge_due(now).await;
        let expired = self.channels.expire(now);
        // A sender of a channel that ended (closed, expired, at its limit) is let go; then an idle
        // channel says it is alive: an empty checkpoint every 5 s, nothing else.
        self.tx.sweep_closed();
        let senders = self.tx.all();
        let idle = first(senders.iter().map(|tx| tx.idle_checkpoint(now)));
        let mut sessions = None;
        for session in self.sessions.all() {
            let lapses = session.lapses_at();
            if lapses <= now {
                let why = refusal::lapsed(&session.signer().device);
                self.rx_node().end_session(&session, &EndReason::Told(why));
            } else {
                // While nobody's right is known no right ends: the task looks again soon.
                let until = (!session.is_undecided()).then(|| session.until());
                sessions = first([sessions, Some(lapses), until]);
            }
        }
        let routes = self.route_tick(now);
        let waits = self.rx.look(&self.rx_node(), now);
        let asks = self.ask_due(now);
        let announce = self.announce_due(now);
        self.pool.sweep();
        first([
            again, expired, idle, sessions, routes, waits, asks, announce,
        ])
    }

    /// The task of what is kept: whenever something moved, the shelves are brought up to date.
    async fn follow(hub: Weak<Hub>, kick: Arc<Notify>, mut moved: watch::Receiver<u64>) {
        let mut listening = true;
        loop {
            let again = {
                let Some(hub) = hub.upgrade() else { return };
                let again = hub.shelves.follow(&hub.core).await;
                again.then(|| Instant::now() + UNDECIDED_EVERY)
            };
            wait_for(&kick, &mut moved, &mut listening, again).await;
        }
    }

    /// The task: a pass, then the wait for what comes first, until the channels are gone.
    async fn run(hub: Weak<Hub>, wake: Arc<Notify>, mut moved: watch::Receiver<u64>) {
        let mut listening = true;
        loop {
            let next = {
                let Some(hub) = hub.upgrade() else { return };
                let next = hub.pass(Instant::now()).await;
                first([next, *hub.look.lock()])
            };
            wait_for(&wake, &mut moved, &mut listening, next).await;
        }
    }

    /// The connection ended: nothing can be sent or heard over it again. Every stream gives what it
    /// has and then says so ([`super::items::Items`]), whoever waits is refused, and the keys go. No
    /// listener is told: there is no way to him.
    pub(crate) fn connection_ended(&self) {
        if self.over.set(Over::ConnectionEnded).is_err() {
            return;
        }
        tracing::warn!("{}", refusal::connection_ended().why);
        self.tasks.stop();
        drop(self.channels.close_all());
        for tx in self.tx.all() {
            tx.cut();
        }
        self.tx.sweep_closed();
        for session in self.sessions.all() {
            self.rx_node().end_session(&session, &EndReason::Left);
        }
        self.rx.close_all();
    }

    /// End every channel and session: see [`super::api::Channels::close`].
    pub(crate) async fn close(self: &Arc<Self>) {
        if self.over.set(Over::Closed).is_err() {
            return;
        }
        let ending = async {
            // What waits is sent only if it still may be.
            self.judge_due(Instant::now()).await;
            let mut told = Vec::new();
            for (policy, mode, ended) in self.channels.close_all() {
                if let Some(tx) = self.tx.get(&policy, mode) {
                    let judged = matches!(tx.live().standing(), super::channels::Standing::Judged);
                    tx.end(&ended.key(), !judged);
                    told.push(tx);
                }
            }
            join_all(told.iter().map(|tx| tx.flushed())).await;
        };
        let _ = rt::timeout(END_WAIT, ending).await;
        // Whatever the wait came to, no channel is left and none is made again.
        drop(self.channels.close_all());
        for session in self.sessions.all() {
            self.rx_node().end_session(&session, &EndReason::Left);
        }
        self.route_tick(Instant::now());
        self.rx.close_all();
        let hub = Arc::clone(self);
        // The connection may be kept, and nobody reads it any more. A registration may be under
        // way still, which holds the names.
        rt::spawn(async move {
            for name in hub.registered.lock().await.drain() {
                let _ = hub.conn.unregister_prefix(&name).await;
            }
        });
        self.tasks.stop();
        self.tasks.ended().await;
    }
}

/// Wait for `wake` or a tick of `moved`, at most until `at`. A core that is gone tells nothing more:
/// then it is no longer listened to.
async fn wait_for(
    wake: &Notify,
    moved: &mut watch::Receiver<u64>,
    listening: &mut bool,
    at: Option<Instant>,
) {
    let ticked = pin!(async {
        if !*listening || moved.changed().await.is_err() {
            *listening = false;
            pending::<()>().await;
        }
    });
    let woken = pin!(wake.notified());
    sleep_until(at, select(woken, ticked)).await;
}

/// Wait for `woken`, at most until `at`.
async fn sleep_until(at: Option<Instant>, woken: impl Future) {
    match at {
        Some(at) => {
            let left = at.saturating_duration_since(Instant::now());
            let _ = rt::timeout(left, woken).await;
        }
        None => {
            woken.await;
        }
    }
}

impl RxHost for Hub {
    fn bar(&self, ingress: u64) {
        self.bar.bar(ingress);
    }

    fn ask_again(&self, ask: AskAgain) {
        tracing::debug!(sender = %ask.session.sender(), "the sender is asked again: {}", ask.why);
        let mut asks = self.asks.lock();
        match asks.get_mut(&ask.session.id()) {
            // One ask for all that is wanted.
            Some(owed) => {
                owed.anew |= ask.anew;
                owed.at = owed.at.min(ask.at);
                owed.since = first_seq(owed.since, ask.since);
            }
            None => {
                asks.insert(ask.session.id(), ask);
            }
        }
        drop(asks);
        self.wake.notify_one();
    }

    fn judge(&self) {
        self.wake.notify_one();
    }

    fn lost(&self, session: &RecvSession) {
        let now = Instant::now();
        self.hearing
            .lock()
            .lost(&session.wanted(), session.ran(), now);
        self.wake.notify_one();
    }

    fn look_by(&self, at: Instant) {
        let mut look = self.look.lock();
        *look = first([*look, Some(at)]);
        drop(look);
        self.wake.notify_one();
    }
}

fn first_seq(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    [a, b].into_iter().flatten().min()
}

/// Where a channel's key comes from: the process's table.
struct HubKeys {
    hub: Weak<Hub>,
    policy: PolicyId,
    mode: ChannelMode,
    /// This channel's message to the process's own readers ([`super::local`]).
    local: Local,
}

impl KeySource for HubKeys {
    fn current(&self) -> Option<SendKey> {
        self.hub
            .upgrade()?
            .channels
            .current(&self.policy, self.mode)
    }

    fn exhausted(&self) {
        if let Some(hub) = self.hub.upgrade() {
            hub.channels.close(&self.policy, self.mode);
        }
    }

    fn local(&self) -> &Local {
        &self.local
    }
}

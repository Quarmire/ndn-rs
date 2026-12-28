//! The sender's channel table (docs/specs/channel.md, Sender): one channel per (collection, mode),
//! its random id, its key and key epoch, the receivers it answered, and everyone who was given the
//! key.
//!
//! The table is pure state. Every operation takes the instant it happens at (a monotonic clock
//! the caller reads, so a test moves it by hand) and decides nothing about trust: who may be a
//! receiver is the caller's judgement, made from signed data before the table is touched. A
//! channel takes a new key for one reason: **somebody who was given the current one may no longer
//! listen** ([`Channels::judged`]). A receiver that renews, or whose lease ran out, is still
//! entitled to it. So the channel remembers who was given the key ([`HOLDERS_MAX`] at most, then it
//! changes the key and starts over), also after the receiver itself is gone.
//!
//! A change of key is pulled: nothing is sent to a receiver. One that sees a frame under a key epoch
//! it does not hold asks again, and is given the current key if the sender still answers it.
//!
//! **What was judged, and whether it still holds** ([`LiveState::standing`]): each channel remembers
//! the epoch of its collection it was judged at. The frame layer compares it for every message, and
//! seals none while it differs.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use ndn_packet::Name;
use ndn_policy::{PolicyId, Signer};
use ndn_refusal::Refused;
use parking_lot::Mutex;
use tokio::sync::Notify;

use super::checkpoint::CheckpointKey;
use super::core::Epoch;
use super::key::{ChannelKey, FrameKey};
use super::names;
use super::wire::{ChannelMode, LIFETIME_MAX, LIFETIME_MIN, channel_id};
use crate::rt::Instant;

/// The most channels one process keeps, one a (collection, mode).
pub(crate) const CHANNELS_PER_SENDER: usize = 64;

/// The most receivers one channel keeps.
pub(crate) const RECEIVERS_PER_CHANNEL: usize = 256;

/// The most receivers of one channel one person's devices may hold. A person chooses how many
/// devices ask with her keys, so the channel's places are bounded per person: no member can fill
/// them for the others (the channel keeps 256, so at least eight people can always be receivers).
pub(crate) const RECEIVERS_PER_PERSON: usize = 32;

/// The most holders of one key a channel remembers: it changes the key before it gives it to one
/// more.
pub(crate) const HOLDERS_MAX: usize = 1_024;

/// How long a channel without a receiver is kept: an hour.
pub(crate) const IDLE_MAX: Duration = Duration::from_secs(3600);

/// How long past its lifetime a receiver that did not renew stays a receiver.
pub(crate) const LEASE_GRACE: Duration = Duration::from_secs(5);

/// How often a live channel is announced again.
pub(crate) const ANNOUNCE_EVERY: Duration = Duration::from_secs(30);

/// The asks per second one asker key may make, and its burst.
const ASKS_PER_SEC: f64 = 4.0;
const ASKS_BURST: f64 = 8.0;

/// The most askers a rate limiter keeps a bucket of: those past it that were idle longest go.
const BUCKETS_MAX: usize = 4096;

/// A session's lifetime for an ask of `wanted`: the ask's, at least a minute and at most an hour.
pub(crate) fn lifetime_for(wanted: Duration) -> Duration {
    wanted.clamp(
        Duration::from_secs(LIFETIME_MIN),
        Duration::from_secs(LIFETIME_MAX),
    )
}

/// A receiver the channel answered.
#[derive(Clone, Debug)]
struct Receiver {
    /// The person its key belongs to.
    person: Name,
    /// When it was last given a key, and for how long.
    issued: Instant,
    lifetime: Duration,
}

impl Receiver {
    fn lease_until(&self) -> Instant {
        self.issued + self.lifetime + LEASE_GRACE
    }
}

/// Somebody who was given the key in force.
#[derive(Clone, Debug)]
struct Holder {
    signer: Signer,
    /// When its right ends as far as is known.
    until: Instant,
}

/// Whether what a channel was judged at still holds.
pub(crate) enum Standing {
    /// Nothing moved since this device and the holders were judged.
    Judged,
    /// Something moved: the task was told, and judges.
    Moved,
    /// Nothing moved, and nobody's right was known.
    Undecided(Refused),
}

/// What the frame layer reads on every emission, without the table's lock or a key derivation.
pub(crate) struct LiveState {
    /// How many receivers the channel has now.
    pub(crate) receivers: AtomicUsize,
    /// The key epoch (whole) frames are sealed under now.
    pub(crate) key_epoch: AtomicU32,
    /// The channel ended: it was closed or expired, or this device may no longer send.
    pub(crate) closed: AtomicBool,
    /// The collection's epoch now.
    epoch: Epoch,
    /// The collection's epoch the channel was judged at. Stored after everything the
    /// judgement changed (the key above all).
    judged: AtomicU64,
    undecided: AtomicBool,
    why: Mutex<Option<Refused>>,
    /// The task that judges.
    task: Arc<Notify>,
}

impl LiveState {
    /// Whether a message may be sealed now. Wakes the task when something moved.
    pub(crate) fn standing(&self) -> Standing {
        // The epoch is read last: equal, it is what the judgement read is true for.
        let judged = self.judged.load(Ordering::Acquire);
        if judged != (self.epoch)() {
            self.task.notify_one();
            return Standing::Moved;
        }
        if self.undecided.load(Ordering::Acquire)
            && let Some(why) = self.why.lock().clone()
        {
            return Standing::Undecided(why);
        }
        Standing::Judged
    }

    fn decided(&self, epoch: u64) {
        self.undecided.store(false, Ordering::Release);
        *self.why.lock() = None;
        self.judged.store(epoch, Ordering::Release);
    }

    fn pause(&self, epoch: u64, why: &Refused) {
        *self.why.lock() = Some(why.clone());
        self.undecided.store(true, Ordering::Release);
        self.judged.store(epoch, Ordering::Release);
    }

    /// Whether the channel waits for a judgement at `now`.
    fn is_due(&self) -> bool {
        self.undecided.load(Ordering::Acquire)
            || self.judged.load(Ordering::Acquire) != (self.epoch)()
    }
}

/// One channel: one sender, one collection, one mode, one key at a time.
pub(crate) struct Channel {
    id: u64,
    key: ChannelKey,
    key_epoch: u32,
    ckpt: Arc<CheckpointKey>,
    /// By receiver device.
    receivers: BTreeMap<Name, Receiver>,
    /// Everyone who was given `key`, by the key that signed the ask.
    holders: BTreeMap<Name, Holder>,
    /// When this device's own right to send ends as far as is known.
    until: Instant,
    last_announce: Option<Instant>,
    /// Since when the channel has had no receiver.
    empty_since: Option<Instant>,
    /// What the frame layer reads on every emission.
    live: Arc<LiveState>,
}

/// What a receiver is given.
pub(crate) struct Admitted {
    /// What the frame layer needs of the channel.
    pub(crate) send: SendKey,
    /// The key to wrap.
    pub(crate) key: ChannelKey,
    /// The session's lifetime.
    pub(crate) lifetime: Duration,
    /// Whether the asker's device was never a receiver of the channel before this ask (it takes
    /// a place in the table, which [`RECEIVERS_PER_CHANNEL`] bounds): the sender's welcome
    /// follows on the stream.
    pub(crate) fresh: bool,
    /// The ask says `ASK_NEW` and the device is already listed: a claim the sender cannot check
    /// ("I let this channel go, start me again"). It is given the welcome only when the channel's
    /// replay limiter lets it through, like an `ASK_SINCE`, so no asker makes the stream replay
    /// at its own rate.
    pub(crate) claim: bool,
}

/// Why an asker was not given a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NotAdmitted {
    /// The process keeps [`CHANNELS_PER_SENDER`] channels.
    Channels,
    /// The channel keeps [`RECEIVERS_PER_CHANNEL`] receivers.
    Receivers,
    /// The asker's person has [`RECEIVERS_PER_PERSON`] devices as receivers already.
    Person,
    /// Something moved since the asker, or the holders of the key, were judged: judge again.
    Moved,
    /// There is no such channel, or the channels are closed.
    Closed,
}

/// What the table needs to know of an asker the caller judged.
pub(crate) struct Asker<'a> {
    /// Who signed the ask: one receiver per device.
    pub(crate) signer: &'a Signer,
    /// When the right of its key ends as far as is known.
    pub(crate) until: Instant,
    /// The lifetime the ask wants.
    pub(crate) wanted: Duration,
    /// The ask says the asker holds no session of the channel (`ASK_NEW`): a receiver the sender
    /// remembers, which let the session go and asks again, says it is new again (the sender is not
    /// told when a receiver lets go, unless it was the last one behind the forwarder). It is a
    /// claim, not a fact: [`Admitted::claim`].
    pub(crate) new: bool,
}

/// What a channel gives the frame layer: the id and the key frames are sealed under now.
#[derive(Clone)]
pub(crate) struct SendKey {
    /// The channel id.
    pub(crate) id: u64,
    /// The key epoch; the frame header carries its low 8 bits.
    pub(crate) key_epoch: u32,
    /// The key frames of this channel are sealed under now.
    pub(crate) frame_key: FrameKey,
    /// What the channel's checkpoints are signed with.
    pub(crate) ckpt: Arc<CheckpointKey>,
    /// What the frame layer reads without the table's lock.
    pub(crate) live: Arc<LiveState>,
}

/// What a channel is opened with: the judgement that this device may send.
pub(crate) struct Opening {
    /// The collection's epoch, and the task that judges when it moves.
    pub(crate) epoch: Epoch,
    pub(crate) task: Arc<Notify>,
    /// The epoch this device was judged at, and when its own right ends as far as is known.
    pub(crate) judged: u64,
    pub(crate) until: Instant,
    /// The name this program sends under.
    pub(crate) sender: Name,
}

/// A token bucket: how many tokens it held at `at`.
#[derive(Clone, Copy)]
pub(crate) struct Bucket {
    tokens: f64,
    at: Instant,
}

impl Bucket {
    pub(crate) fn full(burst: f64, now: Instant) -> Bucket {
        Bucket {
            tokens: burst,
            at: now,
        }
    }

    /// What it holds at `now`: refilled at `rate` a second, at most `burst`.
    fn held(&self, rate: f64, burst: f64, now: Instant) -> f64 {
        (self.tokens + now.saturating_duration_since(self.at).as_secs_f64() * rate).min(burst)
    }

    /// One token, if it holds one.
    pub(crate) fn take(&mut self, rate: f64, burst: f64, now: Instant) -> bool {
        self.tokens = self.held(rate, burst, now);
        self.at = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// The token bucket of each asker key.
#[derive(Default)]
struct Buckets {
    by_key: HashMap<Name, Bucket>,
}

impl Buckets {
    /// Whether `key` may ask now: one token of its bucket.
    fn take(&mut self, key: &Name, now: Instant) -> bool {
        if self.by_key.len() >= BUCKETS_MAX && !self.by_key.contains_key(key) {
            // Every bucket that has refilled is the same as none: drop those, then the idlest.
            self.by_key
                .retain(|_, b| b.held(ASKS_PER_SEC, ASKS_BURST, now) < ASKS_BURST);
            if self.by_key.len() >= BUCKETS_MAX {
                let idlest = self.by_key.iter().min_by_key(|(_, b)| b.at);
                if let Some(idlest) = idlest.map(|(k, _)| k.clone()) {
                    self.by_key.remove(&idlest);
                }
            }
        }
        self.by_key
            .entry(key.clone())
            .or_insert_with(|| Bucket::full(ASKS_BURST, now))
            .take(ASKS_PER_SEC, ASKS_BURST, now)
    }
}

#[derive(Default)]
struct Table {
    channels: BTreeMap<PolicyId, BTreeMap<ChannelMode, Channel>>,
    buckets: Buckets,
    /// The channels were ended ([`Channels::close_all`]): none is made again.
    closed: bool,
}

impl Table {
    fn len(&self) -> usize {
        self.channels.values().map(BTreeMap::len).sum()
    }

    fn get_mut(&mut self, policy: &PolicyId, mode: ChannelMode) -> Option<&mut Channel> {
        self.channels.get_mut(policy)?.get_mut(&mode)
    }

    fn remove(&mut self, policy: &PolicyId, mode: ChannelMode) -> Option<Channel> {
        let modes = self.channels.get_mut(policy)?;
        let channel = modes.remove(&mode)?;
        if modes.is_empty() {
            self.channels.remove(policy);
        }
        Some(channel)
    }

    /// The channel of `(policy, mode)`, made if there is none.
    fn open(
        &mut self,
        policy: &PolicyId,
        mode: ChannelMode,
        opening: Opening,
        now: Instant,
    ) -> Result<&mut Channel, NotAdmitted> {
        if self.closed {
            return Err(NotAdmitted::Closed);
        }
        let held = self
            .channels
            .get(policy)
            .is_some_and(|modes| modes.contains_key(&mode));
        if !held && self.len() >= CHANNELS_PER_SENDER {
            return Err(NotAdmitted::Channels);
        }
        Ok(self
            .channels
            .entry(policy.clone())
            .or_default()
            .entry(mode)
            .or_insert_with(|| Channel::new(policy, mode, opening, now)))
    }
}

/// A process's channels as a sender.
#[derive(Default)]
pub(crate) struct Channels {
    table: Mutex<Table>,
}

impl Channel {
    fn new(policy: &PolicyId, mode: ChannelMode, opening: Opening, now: Instant) -> Channel {
        let Opening {
            epoch,
            task,
            judged,
            until,
            sender,
        } = opening;
        let ckpt = CheckpointKey::random();
        Channel {
            id: channel_id(&sender, &names::collection(policy), mode, &ckpt.public()),
            key: ChannelKey::random(),
            key_epoch: 0,
            ckpt: Arc::new(ckpt),
            receivers: BTreeMap::new(),
            holders: BTreeMap::new(),
            until,
            last_announce: None,
            empty_since: Some(now),
            live: Arc::new(LiveState {
                receivers: AtomicUsize::new(0),
                key_epoch: AtomicU32::new(0),
                closed: AtomicBool::new(false),
                epoch,
                judged: AtomicU64::new(judged),
                undecided: AtomicBool::new(false),
                why: Mutex::new(None),
                task,
            }),
        }
    }

    /// A new key: the next key epoch, which nobody was given yet.
    fn rekey(&mut self) {
        self.key = ChannelKey::random();
        self.key_epoch = self.key_epoch.wrapping_add(1);
        self.holders.clear();
        self.live.key_epoch.store(self.key_epoch, Ordering::Release);
    }

    fn send_key(&self) -> SendKey {
        SendKey {
            id: self.id,
            key_epoch: self.key_epoch,
            frame_key: self.key.frame_key(self.id, self.key_epoch),
            ckpt: Arc::clone(&self.ckpt),
            live: Arc::clone(&self.live),
        }
    }

    /// Publish how many receivers there are, and note since when there is none.
    fn sync(&mut self, now: Instant) {
        self.live
            .receivers
            .store(self.receivers.len(), Ordering::Release);
        if self.receivers.is_empty() {
            self.empty_since.get_or_insert(now);
        } else {
            self.empty_since = None;
        }
    }

    /// When a right this channel was judged by ends as far as is known.
    fn check_at(&self) -> Instant {
        self.holders
            .values()
            .map(|h| h.until)
            .fold(self.until, Instant::min)
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        self.live.closed.store(true, Ordering::Release);
    }
}

/// A channel taken out of the table that is not over yet: its key is still the one in force, so
/// the sender can seal the `END` frame under it. Dropping it ends the channel: it is marked
/// closed ([`LiveState::closed`]) and the key is zeroed.
pub(crate) struct Ended(Channel);

impl Ended {
    /// The id and the key in force when the channel was taken out.
    pub(crate) fn key(&self) -> SendKey {
        self.0.send_key()
    }
}

impl Channels {
    /// Whether `key` may ask now: one token of its bucket (4 a second, burst 8). Charged only for
    /// an ask whose signature verified: the key an unverified ask names is whatever its sender
    /// wrote, so a bucket charged before the signature is an asker's for anyone to empty.
    pub(crate) fn throttle(&self, key: &Name, now: Instant) -> bool {
        self.table.lock().buckets.take(key, now)
    }

    /// Whether `key` has used up its bucket now (it holds less than one token). Charges nothing:
    /// the bucket drains only by asks whose signature verified, so no stranger can empty it by
    /// naming the key, and an ask that names a key in this state is the key's own flood or
    /// someone's copy of it: refused before its signature is checked, for it would be refused
    /// after.
    pub(crate) fn over_rate(&self, key: &Name, now: Instant) -> bool {
        self.table
            .lock()
            .buckets
            .by_key
            .get(key)
            .is_some_and(|b| b.held(ASKS_PER_SEC, ASKS_BURST, now) < 1.0)
    }

    /// Whether this process sends in `(policy, mode)`.
    pub(crate) fn sends(&self, policy: &PolicyId, mode: ChannelMode) -> bool {
        self.table.lock().get_mut(policy, mode).is_some()
    }

    /// Give `asker`, whom the caller judged at the epoch `at`, the key of the channel of
    /// `(policy, mode)`; an ask makes none. He is entered as a holder of the key and as a
    /// receiver in one step, and only if nothing moved: the epoch he was judged at, the one the
    /// channel was judged at and the current one are the same ([`NotAdmitted::Moved`]).
    /// Otherwise somebody could be removed, and the holders judged, between his judgement and
    /// this, and nobody would look at him again.
    pub(crate) fn admit(
        &self,
        policy: &PolicyId,
        mode: ChannelMode,
        asker: &Asker<'_>,
        at: u64,
        now: Instant,
    ) -> Result<Admitted, NotAdmitted> {
        let mut table = self.table.lock();
        let channel = table.get_mut(policy, mode).ok_or(NotAdmitted::Closed)?;
        let live = &channel.live;
        if live.judged.load(Ordering::Acquire) != at
            || live.undecided.load(Ordering::Acquire)
            || (live.epoch)() != at
        {
            live.task.notify_one();
            return Err(NotAdmitted::Moved);
        }
        let device = &asker.signer.device;
        let fresh = !channel.receivers.contains_key(device);
        if fresh {
            // A place is taken only by a device the channel does not have. One person's
            // devices are bounded first (she can do something about that), then the channel.
            let hers = channel
                .receivers
                .values()
                .filter(|r| r.person == asker.signer.person)
                .count();
            if hers >= RECEIVERS_PER_PERSON {
                return Err(NotAdmitted::Person);
            }
            if channel.receivers.len() >= RECEIVERS_PER_CHANNEL {
                return Err(NotAdmitted::Receivers);
            }
        }
        if channel.holders.len() >= HOLDERS_MAX && !channel.holders.contains_key(&asker.signer.key)
        {
            channel.rekey();
        }
        channel.holders.insert(
            asker.signer.key.clone(),
            Holder {
                signer: asker.signer.clone(),
                until: asker.until,
            },
        );
        let lifetime = lifetime_for(asker.wanted).min(asker.until.saturating_duration_since(now));
        channel.receivers.insert(
            device.clone(),
            Receiver {
                person: asker.signer.person.clone(),
                issued: now,
                lifetime,
            },
        );
        channel.sync(now);
        Ok(Admitted {
            send: channel.send_key(),
            key: channel.key.clone(),
            lifetime,
            fresh,
            claim: !fresh && asker.new,
        })
    }

    /// The channel of `(policy, mode)`, made if there is none, for this process to send on.
    pub(crate) fn open(
        &self,
        policy: &PolicyId,
        mode: ChannelMode,
        opening: Opening,
        now: Instant,
    ) -> Result<SendKey, NotAdmitted> {
        self.table
            .lock()
            .open(policy, mode, opening, now)
            .map(|channel| channel.send_key())
    }

    /// The id, key epoch and frame key of the channel of `(policy, mode)`, if there is one.
    pub(crate) fn current(&self, policy: &PolicyId, mode: ChannelMode) -> Option<SendKey> {
        self.table
            .lock()
            .get_mut(policy, mode)
            .map(|c| c.send_key())
    }

    /// The modes this process has a channel of `policy` in: what an announce lists.
    pub(crate) fn modes(&self, policy: &PolicyId) -> Vec<ChannelMode> {
        let table = self.table.lock();
        let modes = table.channels.get(policy);
        modes.map_or_else(Vec::new, |modes| modes.keys().copied().collect())
    }

    /// The collections with a channel that waits for a judgement at `now`: something moved since
    /// the last, it decided nothing, or a right it read ended.
    pub(crate) fn to_judge(&self, now: Instant) -> Vec<PolicyId> {
        let table = self.table.lock();
        let due = |c: &Channel| c.live.is_due() || c.check_at() <= now;
        table
            .channels
            .iter()
            .filter(|(_, modes)| modes.values().any(due))
            .map(|(policy, _)| policy.clone())
            .collect()
    }

    /// The channels of `policy` were judged at `epoch`: this device may send until `until`, and
    /// `listens` says of a holder of the key until when it may listen, if it may. Those who may not
    /// are taken out, and a channel one of them held the key of has a new one **before** the
    /// judgement is stored, so no message is sealed under the old key once it is. Returns the
    /// channels that changed their key.
    pub(crate) fn judged(
        &self,
        policy: &PolicyId,
        epoch: u64,
        until: Instant,
        now: Instant,
        listens: impl Fn(&Signer) -> Option<Instant>,
    ) -> Vec<ChannelMode> {
        let mut table = self.table.lock();
        let mut rekeyed = Vec::new();
        for (mode, channel) in table.channels.get_mut(policy).into_iter().flatten() {
            let (mut gone, mut stay) = (Vec::new(), Vec::new());
            for holder in channel.holders.values_mut() {
                match listens(&holder.signer) {
                    Some(until) => {
                        holder.until = until;
                        stay.push(&holder.signer.device);
                    }
                    None => gone.push(holder.signer.device.clone()),
                }
            }
            if !gone.is_empty() {
                // A device may hold the key twice, under an old key of its own and a new one.
                gone.retain(|device| !stay.contains(&device));
                for device in &gone {
                    channel.receivers.remove(device);
                }
                channel.sync(now);
                channel.rekey();
                rekeyed.push(*mode);
            }
            channel.until = until;
            channel.live.decided(epoch);
        }
        rekeyed
    }

    /// Nobody's right in `policy` was known at `epoch`, because of `why`: its channels send no
    /// message until it is.
    pub(crate) fn undecided(&self, policy: &PolicyId, epoch: u64, why: &Refused) {
        let table = self.table.lock();
        for channel in table
            .channels
            .get(policy)
            .into_iter()
            .flat_map(|m| m.values())
        {
            channel.live.pause(epoch, why);
        }
    }

    /// End what ran out at `now`: a receiver whose lease passed (its key stays known: it may still
    /// hold it), and a channel with no receiver for [`IDLE_MAX`]. Returns when something runs out
    /// next.
    pub(crate) fn expire(&self, now: Instant) -> Option<Instant> {
        let mut table = self.table.lock();
        let mut first: Option<Instant> = None;
        let mut next = |at: Instant| first = Some(first.map_or(at, |n| n.min(at)));
        let mut ended = Vec::new();
        for (policy, modes) in &mut table.channels {
            for (mode, channel) in modes {
                channel.receivers.retain(|_, r| r.lease_until() > now);
                channel.sync(now);
                match channel.empty_since {
                    Some(since) if since + IDLE_MAX <= now => {
                        ended.push((policy.clone(), *mode));
                        continue;
                    }
                    Some(since) => next(since + IDLE_MAX),
                    None => {}
                }
                channel
                    .receivers
                    .values()
                    .map(Receiver::lease_until)
                    .for_each(&mut next);
                // While nobody's right is known no time ends anything: the task looks again soon.
                if !channel.live.undecided.load(Ordering::Acquire) {
                    next(channel.check_at());
                }
            }
        }
        for (policy, mode) in &ended {
            table.remove(policy, *mode);
        }
        first
    }

    /// The collections whose channels are due an announce at `now` (never announced, or the last was
    /// [`ANNOUNCE_EVERY`] ago), each marked announced.
    pub(crate) fn announce_due(&self, now: Instant) -> Vec<PolicyId> {
        let mut table = self.table.lock();
        let mut due = Vec::new();
        for (policy, modes) in &mut table.channels {
            let stale = modes.values().any(|c| {
                c.last_announce
                    .is_none_or(|at| now.saturating_duration_since(at) >= ANNOUNCE_EVERY)
            });
            if stale {
                for channel in modes.values_mut() {
                    channel.last_announce = Some(now);
                }
                due.push(policy.clone());
            }
        }
        due
    }

    /// The channels of `policy` are due an announce now.
    pub(crate) fn announce_soon(&self, policy: &PolicyId) {
        let mut table = self.table.lock();
        for channel in table.channels.get_mut(policy).into_iter().flatten() {
            channel.1.last_announce = None;
        }
    }

    /// When the next announce is due, once those due now are out.
    pub(crate) fn next_announce(&self) -> Option<Instant> {
        let table = self.table.lock();
        let channels = table.channels.values().flat_map(BTreeMap::values);
        channels
            .filter_map(|c| c.last_announce)
            .map(|at| at + ANNOUNCE_EVERY)
            .min()
    }

    /// Whether this process has a channel of `policy`.
    pub(crate) fn sends_in(&self, policy: &PolicyId) -> bool {
        self.table.lock().channels.contains_key(policy)
    }

    /// Take the channel of `(policy, mode)` out of the table: every receiver's next ask is
    /// a new channel's. The channel's key stays in force, for the `END` frame to be sealed under,
    /// until the returned [`Ended`] is dropped, which marks the channel closed and zeroes the key.
    /// `None` when there was no such channel.
    pub(crate) fn close(&self, policy: &PolicyId, mode: ChannelMode) -> Option<Ended> {
        self.table.lock().remove(policy, mode).map(Ended)
    }

    /// Take every channel of `policy` out of the table, as [`Self::close`] does one.
    pub(crate) fn close_policy(&self, policy: &PolicyId) -> Vec<(ChannelMode, Ended)> {
        let modes = self.table.lock().channels.remove(policy);
        modes
            .into_iter()
            .flatten()
            .map(|(mode, channel)| (mode, Ended(channel)))
            .collect()
    }

    /// The channels close: take every one out of the table as
    /// [`Self::close`] does one, **in the step that closes the table**: no channel is made after
    /// it ([`NotAdmitted::Closed`]), whoever asks (a receiver that is told an `END` asks again at
    /// once, and the channel that ask made would be one nothing ends).
    pub(crate) fn close_all(&self) -> Vec<(PolicyId, ChannelMode, Ended)> {
        let mut table = self.table.lock();
        table.closed = true;
        std::mem::take(&mut table.channels)
            .into_iter()
            .flat_map(|(policy, modes)| {
                modes
                    .into_iter()
                    .map(move |(mode, channel)| (policy.clone(), mode, Ended(channel)))
            })
            .collect()
    }

    /// How many channels there are.
    #[cfg(test)]
    pub(crate) fn count(&self) -> usize {
        self.table.lock().len()
    }

    /// The devices that receive the channel of `(policy, mode)`.
    #[cfg(test)]
    pub(crate) fn receivers(&self, policy: &PolicyId, mode: ChannelMode) -> Vec<Name> {
        let mut table = self.table.lock();
        let channel = table.get_mut(policy, mode);
        channel.map_or_else(Vec::new, |c| c.receivers.keys().cloned().collect())
    }

    /// How many were given the key in force of the channel of `(policy, mode)`.
    #[cfg(test)]
    pub(crate) fn holder_count(&self, policy: &PolicyId, mode: ChannelMode) -> usize {
        self.table
            .lock()
            .get_mut(policy, mode)
            .map_or(0, |c| c.holders.len())
    }
}

#[cfg(test)]
#[path = "channels_tests.rs"]
mod tests;

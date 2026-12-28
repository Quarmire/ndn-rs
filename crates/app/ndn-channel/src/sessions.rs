//! The receiver's session store (docs/specs/channel.md, Receiver): one [`RecvSession`] per
//! channel, what a sender's signed answer gave this device.
//!
//! A session is **usable** until its lifetime plus a 5 s grace has passed on the monotonic clock,
//! counted from the receipt of the answer. It holds the key of the epoch it was last given and,
//! for [`REKEY_GRACE`] after the answer that gave the next one, the key before it, so frames in
//! flight under the old key are not lost. The first frame that opens under the new key closes the
//! old one sooner: one of the stream for both lanes (the stream is in order, so nothing of the old
//! key follows it), a datagram for datagrams alone (it may have overtaken the stream, which may
//! still carry the old key's last checkpoint).
//!
//! The frame layer asks, per frame, [`RecvSession::is_current`]: whether anything moved since the
//! sender was judged. When it did, the frame is taken and the task is told; the task judges, and
//! ends the session if the sender lost its right.
//!
//! A frame under a key the session does not hold calls [`RecvSessions::may_ask`], which
//! says whether to ask the sender again: at most once a second per **sender**, whatever channel id
//! the frame names (the id is in the clear and nothing authenticates
//! the frame, so it must not buy more asks than the sender's own bucket allows). Such a frame is
//! not authenticated, so it changes nothing of the session.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use ndn_packet::Name;
use ndn_policy::{PolicyId, Signer};
use ndn_refusal::Refused;
use ndn_security::Ed25519PublicKey;
use ndn_transport::SideClass;
use parking_lot::Mutex;

use super::FastMap;
use super::aead::Aead;
use super::core::Epoch;
use super::key::{ChannelKey, FrameKey};
use super::refusal;
use super::wire::{Bind, ChannelMode, SessionRecord};
use crate::rt::Instant;

/// How long the key before the current one is accepted after the answer that gave the new one.
pub(crate) const REKEY_GRACE: Duration = Duration::from_secs(5);

/// How long past its lifetime a session is still used.
pub(crate) const LIFETIME_GRACE: Duration = Duration::from_secs(5);

/// The shortest time between two asks of one sender made because of a frame.
pub(crate) const UNKNOWN_EPOCH_ASK_EVERY: Duration = Duration::from_secs(1);

/// The most sessions of one device in one collection and mode: one for each program of it that
/// sends. The one heard from longest ago gives way to another.
pub(crate) const PER_DEVICE_MAX: usize = 8;

/// The most sessions of one person's devices in one collection and mode; the one heard from longest
/// ago gives way too. Without it one person's devices together take the checks the other senders'
/// checkpoints need.
pub(crate) const PER_PERSON_MAX: usize = 16;

/// How long a session was heard that ran, and did not end as soon as it was given.
const RAN: Duration = Duration::from_secs(30);

/// Why a session ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum EndReason {
    /// The readers are told this.
    Told(Refused),
    /// This process let it go: nobody listens, or it closes. Nobody is told.
    Left,
}

/// A key and what is derived from it once.
struct Held {
    epoch: u32,
    frame: FrameKey,
}

/// The key before the current one.
struct Previous {
    key: Held,
    until: Instant,
    /// A datagram opened under the current key: none is taken under this one.
    datagrams_closed: bool,
}

/// What the sender's last answer set.
#[derive(Clone, Debug)]
pub(crate) struct Terms {
    /// The AEAD of the frames.
    pub(crate) aead: Aead,
    /// The largest frame on a datagram carrier.
    pub(crate) frame_max: u64,
    /// The name ids bound so far.
    pub(crate) table: Vec<Bind>,
    /// The checkpoint period in milliseconds.
    pub(crate) ckpt_ms: u64,
    /// The next sequence the sender will use, when it answered.
    pub(crate) seq: u64,
}

impl Terms {
    fn of(record: &SessionRecord) -> Terms {
        Terms {
            aead: record.aead,
            frame_max: record.frame_max,
            table: record.table.clone(),
            ckpt_ms: record.ckpt_ms,
            seq: record.seq,
        }
    }
}

struct State {
    current: Held,
    previous: Option<Previous>,
    installed: Instant,
    lifetime: Duration,
    /// When it is to be renewed: at three quarters of the lifetime, later if that failed.
    renew: Instant,
    /// When the right of the key that signed the last answer ends as far as is known: it is judged
    /// again then.
    until: Instant,
    terms: Terms,
    /// Who signed the last answer.
    signer: Signer,
    ended: Option<EndReason>,
}

/// One sender's channel as this device holds it.
pub(crate) struct RecvSession {
    id: u64,
    /// The sender: `/<D>/32=chan/<inst>`.
    sender: Name,
    policy: PolicyId,
    mode: ChannelMode,
    /// What the channel's checkpoints verify under: the same for its whole life.
    ckpt_octets: [u8; 32],
    ckpt_key: Ed25519PublicKey,
    state: Mutex<State>,
    made: Instant,
    /// When a frame last opened or an answer came, in milliseconds since `made`.
    heard: AtomicU64,
    epoch: Epoch,
    /// The epoch the sender was last judged at.
    judged: AtomicU64,
    /// Nobody's right in the collection is known now.
    undecided: AtomicBool,
    /// This device could not listen for a while since the last answer: the sender may have let it
    /// go.
    doubted: AtomicBool,
}

impl fmt::Debug for RecvSession {
    /// The channel and its sender: never a key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecvSession")
            .field("id", &self.id)
            .field("sender", &self.sender)
            .field("policy", &self.policy)
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

/// What a session says of a frame's key epoch.
pub(crate) enum KeyFor {
    /// The key frames of it are opened under, its whole epoch (a frame's header carries
    /// only its low octet; a checkpoint's signature covers all 32 bits), and whether a frame that
    /// opens under it closes the key before ([`RecvSession::opened`]).
    Held {
        key: FrameKey,
        epoch: u32,
        closes: bool,
    },
    /// A key this session was not given yet.
    Newer,
    /// A key that is over.
    Over,
    /// The session is not usable.
    Ended,
}

/// How long a session may be silent before an announce of its sender makes this device ask again: a
/// sender that has this device among its listeners says every 5 s that it is there, so one that was
/// silent for three times that may have forgotten it.
const SILENT_MAX: Duration = Duration::from_secs(15);

/// An answer that was judged: its record, the key it unwrapped, who signed it, until when that key
/// is known to stand, and the epoch it was judged at.
#[derive(Clone)]
pub(crate) struct Answered {
    pub(crate) record: SessionRecord,
    pub(crate) policy: PolicyId,
    pub(crate) key: ChannelKey,
    pub(crate) signer: Signer,
    pub(crate) until: Instant,
    pub(crate) epoch: Epoch,
    pub(crate) judged: u64,
}

fn renew_after(now: Instant, lifetime_s: u64) -> Instant {
    now + Duration::from_secs(lifetime_s) * 3 / 4
}

fn newer(epoch: u32, than: u32) -> bool {
    epoch != than && epoch.wrapping_sub(than) < (1 << 31)
}

impl RecvSession {
    /// The session `answer` gives, installed at `now`.
    pub(crate) fn new(answer: Answered, now: Instant) -> Result<RecvSession, Refused> {
        let Answered {
            record,
            policy,
            key,
            signer,
            until,
            epoch,
            judged,
        } = answer;
        let ckpt_key = Ed25519PublicKey::from_bytes(&record.ckpt_key)
            .ok_or_else(|| refusal::senseless("its checkpoint key is no Ed25519 key"))?;
        let frame = key.frame_key(record.id, record.key_epoch);
        Ok(RecvSession {
            id: record.id,
            sender: record.sender.clone(),
            policy,
            mode: record.mode,
            ckpt_octets: record.ckpt_key,
            ckpt_key,
            state: Mutex::new(State {
                current: Held {
                    epoch: record.key_epoch,
                    frame,
                },
                previous: None,
                installed: now,
                lifetime: Duration::from_secs(record.lifetime),
                renew: renew_after(now, record.lifetime),
                until,
                terms: Terms::of(&record),
                signer,
                ended: None,
            }),
            made: now,
            heard: AtomicU64::new(0),
            epoch,
            judged: AtomicU64::new(judged),
            undecided: AtomicBool::new(false),
            doubted: AtomicBool::new(false),
        })
    }

    /// The channel id.
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    /// The sender: one program of its device.
    pub(crate) fn sender(&self) -> &Name {
        &self.sender
    }

    /// Who signed the sender's last answer.
    pub(crate) fn signer(&self) -> Signer {
        self.state.lock().signer.clone()
    }

    /// The collection.
    pub(crate) fn policy(&self) -> &PolicyId {
        &self.policy
    }

    /// The mode.
    pub(crate) fn mode(&self) -> ChannelMode {
        self.mode
    }

    /// What the sender's last answer set.
    pub(crate) fn terms(&self) -> Terms {
        self.state.lock().terms.clone()
    }

    /// The sequence the sender's last answer said its next message takes (`S_SEQ`): where this
    /// receiver's frames begin, and the floor a frame's `seq0` is measured from when the
    /// receiver has seen none above it (the receiver's `too_far` rule).
    pub(crate) fn seq(&self) -> u64 {
        self.state.lock().terms.seq
    }

    /// What the channel's checkpoints verify under.
    pub(crate) fn checkpoint_key(&self) -> &Ed25519PublicKey {
        &self.ckpt_key
    }

    /// The key epoch of the key held now.
    #[cfg(any(test, feature = "test-kit"))]
    pub(crate) fn key_epoch(&self) -> u32 {
        self.state.lock().current.epoch
    }

    /// Why the session ended, if it did.
    pub(crate) fn ended(&self) -> Option<EndReason> {
        self.state.lock().ended.clone()
    }

    /// End the session, once: the first reason stays.
    pub(crate) fn end(&self, why: EndReason) {
        self.state.lock().ended.get_or_insert(why);
    }

    /// When the session is over unless it is renewed.
    pub(crate) fn lapses_at(&self) -> Instant {
        let state = self.state.lock();
        state.installed + state.lifetime + LIFETIME_GRACE
    }

    /// Whether the session may be used at `now`: it has not ended, and its lifetime plus
    /// [`LIFETIME_GRACE`] has not passed since it was received.
    pub(crate) fn usable(&self, now: Instant) -> bool {
        self.ended().is_none() && now < self.lapses_at()
    }

    /// The sender may have let this device go: the session is asked for again.
    pub(crate) fn doubt(&self) {
        self.doubted.store(true, Ordering::Release);
    }

    /// Whether the session is usable at `now` and the sender surely has this device among its
    /// listeners: an announce is no reason to ask for it.
    pub(crate) fn covers(&self, now: Instant) -> bool {
        self.usable(now)
            && !self.doubted.load(Ordering::Acquire)
            && now.saturating_duration_since(self.heard()) < SILENT_MAX
    }

    /// When the session is to be renewed.
    pub(crate) fn renew_at(&self) -> Instant {
        self.state.lock().renew
    }

    /// The session is renewed now, and again at `at` if that comes to nothing.
    pub(crate) fn renew_by(&self, at: Instant) {
        self.state.lock().renew = at;
    }

    /// The key that frames of `class` were sealed under at the key epoch whose low octet is
    /// `low`, at `now`.
    pub(crate) fn key_for(&self, low: u8, class: SideClass, now: Instant) -> KeyFor {
        let state = self.state.lock();
        if state.ended.is_some() || now >= state.installed + state.lifetime + LIFETIME_GRACE {
            return KeyFor::Ended;
        }
        let current = &state.current;
        if current.epoch as u8 == low {
            return KeyFor::Held {
                key: current.frame.clone(),
                epoch: current.epoch,
                closes: state
                    .previous
                    .as_ref()
                    .is_some_and(|p| class == SideClass::Stream || !p.datagrams_closed),
            };
        }
        if let Some(previous) = &state.previous
            && previous.key.epoch as u8 == low
        {
            let open = now < previous.until
                && !(previous.datagrams_closed && class == SideClass::Datagram);
            return if open {
                KeyFor::Held {
                    key: previous.key.frame.clone(),
                    epoch: previous.key.epoch,
                    closes: false,
                }
            } else {
                KeyFor::Over
            };
        }
        // The nearer way round the 256 low octets says which came first.
        if low.wrapping_sub(current.epoch as u8) < 128 {
            KeyFor::Newer
        } else {
            KeyFor::Over
        }
    }

    /// A frame of `class` opened under the key `epoch` at `now`; `closes` as
    /// [`Self::key_for`] said it.
    pub(crate) fn opened(&self, epoch: u32, class: SideClass, closes: bool, now: Instant) {
        self.heard_at(now);
        if !closes {
            return;
        }
        let mut state = self.state.lock();
        if state.current.epoch != epoch {
            return;
        }
        match class {
            SideClass::Stream => state.previous = None,
            SideClass::Datagram => {
                if let Some(previous) = &mut state.previous {
                    previous.datagrams_closed = true;
                }
            }
        }
    }

    fn heard_at(&self, now: Instant) {
        let ms = now.saturating_duration_since(self.made).as_millis() as u64;
        self.heard.store(ms, Ordering::Relaxed);
    }

    /// Whether it was heard for long enough to have run: longer than its sender is asked again for
    /// after it was lost.
    pub(crate) fn ran(&self) -> bool {
        self.heard.load(Ordering::Relaxed) >= RAN.as_millis() as u64
    }

    /// When it was last heard from.
    fn heard(&self) -> Instant {
        self.made + Duration::from_millis(self.heard.load(Ordering::Relaxed))
    }

    /// The session took a new answer of the same channel at `now`: a renewal, or the key after a
    /// change. A key epoch not newer than the one held changes only the lifetime. The key
    /// before stays acceptable until [`REKEY_GRACE`] after this answer.
    pub(crate) fn renewed(&self, answer: Answered, now: Instant) -> Result<(), Refused> {
        if answer.record.ckpt_key != self.ckpt_octets {
            return Err(refusal::senseless(
                "it names another checkpoint key for a channel that has one",
            ));
        }
        self.heard_at(now);
        self.doubted.store(false, Ordering::Release);
        let mut state = self.state.lock();
        if newer(answer.record.key_epoch, state.current.epoch) {
            // Counted from this answer: a frame under a key this device does not hold is not
            // authenticated, so nothing it says is a time to count from.
            let next = Held {
                epoch: answer.record.key_epoch,
                frame: answer.key.frame_key(self.id, answer.record.key_epoch),
            };
            let key = std::mem::replace(&mut state.current, next);
            state.previous = Some(Previous {
                key,
                until: now + REKEY_GRACE,
                datagrams_closed: false,
            });
        }
        state.installed = now;
        state.lifetime = Duration::from_secs(answer.record.lifetime);
        state.renew = renew_after(now, answer.record.lifetime);
        state.until = answer.until;
        state.terms = Terms::of(&answer.record);
        state.signer = answer.signer;
        drop(state);
        self.decided(answer.judged);
        Ok(())
    }

    /// Whether what was judged of the sender still holds as far as the collection's epoch says. The
    /// frame layer asks it per frame.
    pub(crate) fn is_current(&self) -> bool {
        self.judged.load(Ordering::Acquire) == (self.epoch)()
    }

    /// Whether nobody's right in the collection is known: no message is given meanwhile.
    pub(crate) fn is_undecided(&self) -> bool {
        self.undecided.load(Ordering::Acquire)
    }

    /// The sender was judged at `epoch` and may send.
    pub(crate) fn decided(&self, epoch: u64) {
        self.undecided.store(false, Ordering::Release);
        self.judged.store(epoch, Ordering::Release);
    }

    /// Nobody's right was known at `epoch`.
    pub(crate) fn pause(&self, epoch: u64) {
        self.undecided.store(true, Ordering::Release);
        self.judged.store(epoch, Ordering::Release);
    }

    /// When the right of the sender's key is judged again though nothing moved.
    pub(crate) fn until(&self) -> Instant {
        self.state.lock().until
    }

    /// The sender's key stands until `until`.
    pub(crate) fn stands_until(&self, until: Instant) {
        self.state.lock().until = until;
    }
}

/// Why a session was not put into the store: its channel's id is held.
#[derive(Clone, Debug)]
pub(crate) enum Taken {
    /// By a session of the same channel: it takes the answer as a renewal.
    Held(Arc<RecvSession>),
    /// By the channel of another sender, collection or mode, whose this is.
    By(Name),
}

#[derive(Default)]
struct Store {
    by_id: FastMap<u64, Arc<RecvSession>>,
    /// When the sender was last asked again because of a frame: one limit for the sender, not for
    /// each channel id a frame names.
    asked: FastMap<Name, Instant>,
}

/// The sessions this device holds as a receiver.
#[derive(Default)]
pub(crate) struct RecvSessions {
    store: Mutex<Store>,
    /// Moves whenever the set of sessions held does (one is inserted, removed or lapses): what a
    /// receiver cached of a lookup is good while this stands still.
    generation: AtomicU64,
    /// How many times the store was asked for a session by id (a test counts them).
    #[cfg(test)]
    lookups: AtomicU64,
}

impl RecvSessions {
    /// The session of channel `id`.
    pub(crate) fn get(&self, id: u64) -> Option<Arc<RecvSession>> {
        #[cfg(test)]
        self.lookups.fetch_add(1, Ordering::Relaxed);
        self.store.lock().by_id.get(&id).cloned()
    }

    /// The generation of the set of sessions held: read it before a lookup, and what the lookup
    /// found stands while it reads the same.
    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// How many times [`Self::get`] ran (a test asks).
    #[cfg(test)]
    pub(crate) fn lookups(&self) -> u64 {
        self.lookups.load(Ordering::Relaxed)
    }

    /// Every session held.
    pub(crate) fn all(&self) -> Vec<Arc<RecvSession>> {
        let store = self.store.lock();
        let mut all: Vec<_> = store.by_id.values().cloned().collect();
        all.sort_by_key(|s| s.id);
        all
    }

    /// Hold `session`. Returns the sessions that give way, for the caller to end: another of the
    /// same sender, collection and mode (the sender began a new channel), and, when its device
    /// has [`PER_DEVICE_MAX`] others in the collection and mode, or its person [`PER_PERSON_MAX`],
    /// the one of them heard from longest ago.
    ///
    /// A channel id belongs to the (collection, sender, mode) that holds it. It is in the clear in
    /// every frame header, so a session that names an id another channel holds is refused
    /// ([`Taken::By`]) and nothing changes: otherwise a second writer could take the frames of the
    /// first. So is a second one of the channel itself ([`Taken::Held`]).
    pub(crate) fn insert(
        &self,
        session: Arc<RecvSession>,
        device: &Name,
    ) -> Result<Vec<Arc<RecvSession>>, Taken> {
        let mut store = self.store.lock();
        if let Some(holder) = store.by_id.get(&session.id) {
            let same = holder.policy == session.policy
                && holder.sender == session.sender
                && holder.mode == session.mode;
            return Err(if same {
                Taken::Held(Arc::clone(holder))
            } else {
                Taken::By(holder.sender.clone())
            });
        }
        let mut leave = Vec::new();
        let person = session.signer().person;
        let (mut others, mut hers) = (Vec::new(), Vec::new());
        for held in store.by_id.values() {
            if held.policy != session.policy || held.mode != session.mode {
                continue;
            }
            if held.sender == session.sender {
                leave.push(held.id);
                continue;
            }
            let signer = held.signer();
            if signer.person == person {
                hers.push((held.heard(), held.id));
            }
            if signer.device == *device {
                others.push((held.heard(), held.id));
            }
        }
        let gives_way = if others.len() >= PER_DEVICE_MAX {
            others.iter().min()
        } else if hers.len() >= PER_PERSON_MAX {
            hers.iter().min()
        } else {
            None
        };
        leave.extend(gives_way.map(|(_, id)| *id));
        let leave = leave
            .into_iter()
            .filter_map(|id| store.by_id.remove(&id))
            .collect();
        store.by_id.insert(session.id, session);
        self.generation.fetch_add(1, Ordering::Release);
        Ok(leave)
    }

    /// Drop `session`, and no other that took its place under its id.
    pub(crate) fn remove(&self, session: &Arc<RecvSession>) {
        let mut store = self.store.lock();
        if store
            .by_id
            .get(&session.id)
            .is_some_and(|held| Arc::ptr_eq(held, session))
        {
            store.by_id.remove(&session.id);
        }
        drop(store);
        self.generation.fetch_add(1, Ordering::Release);
    }

    /// When the sender of `session` may be asked again because of a frame that came at `now`, at
    /// most once in [`UNKNOWN_EPOCH_ASK_EVERY`]: now, which counts as asked, or later. `owed`: it is
    /// asked then in any case, and that counts.
    pub(crate) fn may_ask(&self, session: &RecvSession, now: Instant, owed: bool) -> Instant {
        let mut store = self.store.lock();
        if let Some(last) = store.asked.get(&session.sender).copied() {
            if last > now {
                return last;
            }
            let next = last + UNKNOWN_EPOCH_ASK_EVERY;
            if next > now {
                if owed {
                    store.asked.insert(session.sender.clone(), next);
                }
                return next;
            }
        }
        store.asked.insert(session.sender.clone(), now);
        // What an old sender left is not kept for ever.
        if store.asked.len() > 1024 {
            store
                .asked
                .retain(|_, at| now.saturating_duration_since(*at) < Duration::from_secs(60));
        }
        now
    }
}

#[cfg(test)]
#[path = "sessions_tests.rs"]
mod tests;

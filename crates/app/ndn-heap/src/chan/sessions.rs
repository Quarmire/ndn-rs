//! The receiver's session store (docs/specs/channel.md, Receiver): one [`RecvSession`] per
//! (space, sender, mode, author slot), what a sender's signed answer gave this device. A sender
//! with several authors (slot 0 its own node, 1 and up its apps) has one session each; a newer
//! session replaces only the one of its own slot.
//!
//! A session is **usable** until its lifetime plus a 5 s grace has passed on the monotonic clock,
//! counted from the receipt of the answer (no wall clock is read: a clock that steps changes
//! nothing). It holds the key of the epoch it was last given and, for [`REKEY_GRACE`] after the
//! answer that gave the next key epoch, the key before it, so frames in flight under the old key
//! are not lost. The frame layer asks, per frame, [`RecvSession::is_current`] (two atomic loads:
//! the trust generation and the space's fold version it was judged under) and, when either moved,
//! [`RecvSession::recheck`], which judges the sender again from what the node holds, offline, and
//! drops the session with its reason if the sender no longer stands.
//!
//! A frame under a key epoch the session does not hold calls [`RecvSessions::unknown_epoch`], which
//! says whether to ask the sender again: at most once a second per **sender**, whatever slot,
//! space or mode the frame's channel id names (the id is in the clear and nothing authenticates
//! the frame, so it must not buy more asks than the sender's own bucket allows). Such a frame is
//! not authenticated, so it changes nothing of the session.
//!
//! A sender has at most [`SLOTS_MAX`] live sessions for a (space, mode), one per slot
//! (docs/specs/channel.md §6): an answer lists the slots the sender has live, and a session of a
//! slot the newest answer does not list ends ([`RecvSessions::end_unlisted`]); a session for a
//! ninth slot is refused ([`NotInstalled::Full`]).

use super::FastMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use ndn_foundation_types::Name;
use ndn_security::Ed25519PublicKey;
use parking_lot::Mutex;

use super::aead::Aead;
use super::key::{ChannelKey, FrameKey};
use super::standing::{Who, gate, standing};
use super::wire::{Bind, CarrierOffer, ChannelMode, SLOTS_MAX, SessionRecord, Window};
use crate::node::NodeInner;
use crate::rt::Instant;
use crate::trust::Judge;
use crate::wire::EpochId;

/// How long the key before the current one is accepted after the answer that gave the new one.
pub(crate) const REKEY_GRACE: Duration = Duration::from_secs(5);

/// How long past its lifetime a session is still used.
pub(crate) const LIFETIME_GRACE: Duration = Duration::from_secs(5);

/// The shortest time between two asks of one sender made because a frame came under a key epoch
/// this device does not hold.
pub(crate) const UNKNOWN_EPOCH_ASK_EVERY: Duration = Duration::from_secs(1);

/// The time between two attempts to renew a session whose renewal failed.
pub(crate) const RENEW_RETRY: Duration = Duration::from_secs(10);

/// How long a session an attached app reads is good for: as good as for ever, since the holder
/// renews it and says (`READ_END`) when it ends, and a reader that went by a clock of its own
/// would end sessions the holder holds (`READ_OPENED` names a lifetime, informational).
#[cfg(feature = "attach")]
pub(crate) const READ_LIFETIME: Duration = Duration::from_secs(10 * 365 * 24 * 3600);

/// Why a session ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EndReason {
    /// The sender (or, when it says so, this device) no longer stands as a member of the space by
    /// the entries held now.
    NotMember {
        /// What the entries say, and what to do.
        why: String,
    },
    /// A newer session of the same sender, mode and author slot took its place (the sender began
    /// a new channel for that author).
    Replaced,
    /// Its lifetime and grace ran out and it was not renewed.
    Lapsed,
    /// This device left the space, or the node stopped.
    Left,
    /// The sender ended the channel (a `CONTROL` frame `END`): nothing more will come under it.
    Closed,
    /// A checkpoint of the channel did not verify under the sender's key: some holder of the
    /// channel key made it (the sender signs with a key no receiver holds), so the frames of this
    /// session are not to be trusted. The session was dropped, evidence kept
    /// ([`crate::host::NodeHandle::channel_evidence`]) and [`crate::Alert::ChannelCheckpoint`] raised.
    /// Ask the sender again for a new session once the face that carried it is dealt with.
    BadCheckpoint {
        /// What was wrong, and what to do.
        why: String,
    },
    /// Frames came and no checkpoint that verifies came for them within 3 s: this receiver cannot
    /// tell the sender's frames from a key holder's, so it ended the session instead of trusting
    /// them. Ask the sender again: the cause is a link that drops the sender's stream (where
    /// checkpoints ride), a sender that stopped signing, or a key holder racing the sender.
    Unverifiable {
        /// What was waited for, and what to do.
        why: String,
    },
}

impl fmt::Display for EndReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EndReason::NotMember { why } => write!(f, "not a member: {why}"),
            EndReason::Replaced => f.write_str("the sender began a new channel"),
            EndReason::Lapsed => f.write_str("its lifetime ran out and it was not renewed"),
            EndReason::Left => f.write_str("this device left the space"),
            EndReason::Closed => f.write_str("the sender ended the channel"),
            EndReason::BadCheckpoint { why } => {
                write!(f, "a checkpoint was not the sender's: {why}")
            }
            EndReason::Unverifiable { why } => write!(f, "frames could not be verified: {why}"),
        }
    }
}

/// Told what happens to one session by whoever holds it for **attached readers** (the holder's
/// reading half, `attach/holder/read.rs`): its key moved, or it ended. Called after the session's
/// lock is let go, from whatever task ended or renewed the session; it must not wait.
#[cfg_attr(not(feature = "attach"), allow(dead_code))]
pub(crate) trait SessionWatch: Send + Sync {
    /// A renewal gave the session a newer key epoch.
    fn rekeyed(&self, key: &ChannelKey, key_epoch: u32);
    /// The session ended (once).
    fn ended(&self, why: &EndReason);
}

/// A key and what is derived from it once.
struct Held {
    epoch: u32,
    /// Kept so the key id and a later derivation need no second unwrap.
    _key: ChannelKey,
    frame: FrameKey,
}

/// What the sender's last answer set.
#[derive(Clone, Debug)]
pub(crate) struct Terms {
    /// The AEAD of the frames.
    pub(crate) aead: Aead,
    /// The largest frame on a datagram carrier.
    pub(crate) frame_max: u64,
    /// The carriers on offer.
    pub(crate) carriers: Vec<CarrierOffer>,
    /// The name ids bound so far.
    pub(crate) table: Vec<Bind>,
    /// The checkpoint period in milliseconds, 0 when the sender sends none.
    pub(crate) ckpt_ms: u64,
    /// `Window` mode: what is replayed.
    #[allow(dead_code)]
    // recorded from the signed session; a later stage's `Window` verbs read it
    pub(crate) window: Option<Window>,
    /// The next sequence the sender will use, when it answered.
    pub(crate) seq: u64,
    /// The audience epoch the sender judged this device by.
    #[allow(dead_code)] // recorded from the signed session; later stages judge by it
    pub(crate) audience: Option<EpochId>,
    /// The slots the sender had live for this (space, mode) when it answered, this session's among
    /// them: the siblings a receiver asks for in turn.
    pub(crate) slots: Vec<u16>,
    /// The commitment of a delegated channel's author (`S_AUTHOR`), when the session carries one:
    /// the channel's frames are sealed by an app attached to the sender, not by the sender's own
    /// node. It names no app.
    pub(crate) author: Option<[u8; 16]>,
}

impl Terms {
    pub(crate) fn of(record: &SessionRecord) -> Terms {
        Terms {
            aead: record.aead,
            frame_max: record.frame_max,
            carriers: record.carriers.clone(),
            table: record.table.clone(),
            ckpt_ms: record.ckpt_ms,
            window: record.window,
            seq: record.seq,
            audience: record.audience_epoch.clone(),
            slots: record.slots.clone(),
            author: record.author,
        }
    }
}

/// The sender's Ed25519 public key as a checkpoint is verified under: the octets the certificate
/// carries and the key decoded from them, once. `key` is `None` for octets that are not a point,
/// which no signature verifies under (every checkpoint then fails, as it did when the octets
/// were decoded for each one).
pub(crate) struct SignerKey {
    octets: [u8; 32],
    key: Option<Ed25519PublicKey>,
}

impl SignerKey {
    fn new(octets: [u8; 32]) -> Self {
        Self {
            octets,
            key: Ed25519PublicKey::from_bytes(&octets),
        }
    }

    /// The decoded key; `None` when the octets are not a point.
    pub(crate) fn key(&self) -> Option<&Ed25519PublicKey> {
        self.key.as_ref()
    }
}

/// The key that signed a sender's session answer, and what this device knows of it: the sender's
/// device key as it found it when the answer was taken, and the key's Ed25519 public key as a
/// certificate it vouches for carries it (an answer's own key is the one that signed it: the
/// digest the validator resolved to a certificate names exactly this key), `None` when no such
/// certificate was found. It is given whole to [`RecvSession::new`] and [`RecvSession::renewed`],
/// so the two are never set apart.
pub(crate) struct Signing {
    pub(crate) key: Name,
    pub(crate) public: Option<[u8; 32]>,
}

/// The decoded key for `public`: the one `held` when it has the same octets (a renewal that finds
/// the same key decodes nothing again), a newly decoded one otherwise, none for none.
fn signer_key_of(
    held: Option<&Arc<SignerKey>>,
    public: Option<[u8; 32]>,
) -> Option<Arc<SignerKey>> {
    match (held, public) {
        (Some(held), Some(octets)) if held.octets == octets => Some(Arc::clone(held)),
        (_, Some(octets)) => Some(Arc::new(SignerKey::new(octets))),
        (_, None) => None,
    }
}

struct State {
    current: Held,
    previous: Option<(Held, Instant)>,
    installed: Instant,
    lifetime: Duration,
    terms: Terms,
    /// The key that signed the sender's last answer.
    sender_key: Name,
    /// That key's Ed25519 public key, as a certificate this device vouches for carries it, decoded
    /// once when it is set: what a checkpoint's signature is verified under. `None` when no such
    /// certificate was found (checkpoints then cannot be verified, which is not forgery).
    signer_public: Option<Arc<SignerKey>>,
    /// When a failed renewal may be tried again.
    retry_at: Option<Instant>,
    ended: Option<EndReason>,
}

/// What a session shows its holder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelInfo {
    /// The channel id.
    pub channel: u64,
    /// The sender's device.
    pub sender: Name,
    /// The space.
    pub space: Name,
    /// The mode.
    pub mode: ChannelMode,
    /// How many times the sender re-keyed the channel (the session holds the latest it gave).
    pub key_epoch: u32,
    /// How long the session lasts from receipt.
    pub lifetime: Duration,
    /// The checkpoint period the sender's last answer announced, or `None` when its channel sends
    /// no checkpoints (its carrier has no stream): such a channel cannot be
    /// [`crate::Trust::Verified`], and what it delivers is authenticated only as a holder of the
    /// channel key's. See [`ChannelInfo::detection_window`].
    pub checkpoint: Option<Duration>,
    /// The author slot of this channel: 0 is the sender's own node (and every sender that predates
    /// slots), 1 and up an app attached to it. The sender chose the number; it names which of its
    /// authors wrote an item, never which app.
    pub slot: u16,
    /// The slots the sender had live for this space and mode when it last answered, this one among
    /// them. A slot listed that this device holds no session of is asked for (see
    /// [`crate::host::NodeHandle::ask_channel_in`]).
    pub slots: Vec<u16>,
    /// The channel's frames are sealed by an app attached to the sender (its session carries
    /// `S_AUTHOR`), not by the sender's own node: what the sender's device vouches for is the
    /// word of the author it delegated the channel to (SHAPES-RING §6.4). A receiver may show it
    /// or refuse it by its own policy; it never says which app.
    pub delegated: bool,
}

impl ChannelInfo {
    /// The stated detection window of this channel for a stream whose one-way delay is `delay`:
    /// `W = P + d + ε` with the sender's period `P` and ε of 1 ms (see
    /// [`crate::ChannelConfig`]). A frame a key holder forged is delivered to a
    /// [`crate::Trust::Prompt`] receiver for at most this long before a signed checkpoint exposes
    /// it. `None` for a channel that sends no checkpoints: nothing ever exposes a forgery there.
    pub fn detection_window(&self, delay: Duration) -> Option<Duration> {
        self.checkpoint
            .map(|period| period + delay + super::config::VERIFY_EPSILON)
    }
}

/// One sender's channel as this device holds it.
pub(crate) struct RecvSession {
    id: u64,
    sender: Name,
    space: Name,
    mode: ChannelMode,
    slot: u16,
    state: Mutex<State>,
    /// What the judges said when the sender was last judged.
    generation: AtomicU64,
    fold_version: AtomicU64,
    /// The judge of this device, which the sender was judged by. `None` for a session an attached
    /// app reads: its holder judged the sender and keeps judging it (a `READ_END` says when it no
    /// longer stands), so there is nothing to ask again here.
    judge: Option<Arc<Judge>>,
    live_fold: Arc<AtomicU64>,
    /// The holder's reading half, when it holds this session for attached readers.
    watch: Mutex<Option<Arc<dyn SessionWatch>>>,
}

impl fmt::Debug for RecvSession {
    /// The channel and its sender: never a key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecvSession")
            .field("id", &self.id)
            .field("sender", &self.sender)
            .field("space", &self.space)
            .field("mode", &self.mode)
            .field("slot", &self.slot)
            .finish_non_exhaustive()
    }
}
fn newer(epoch: u32, than: u32) -> bool {
    epoch != than && epoch.wrapping_sub(than) < (1 << 31)
}

impl RecvSession {
    /// A session installed at `now` from the sender's answer `record`, whose key (already
    /// unwrapped) is `key`, signed by `signing`, judged by `judge` and the fold whose version is
    /// `live_fold` when `judged_at` was read.
    pub(crate) fn new(
        record: &SessionRecord,
        key: ChannelKey,
        signing: Signing,
        judge: Arc<Judge>,
        live_fold: Arc<AtomicU64>,
        judged_at: (u64, u64),
        now: Instant,
    ) -> RecvSession {
        let frame = key.frame_key(record.id, record.key_epoch);
        RecvSession {
            id: record.id,
            sender: record.sender.clone(),
            space: record.space.clone(),
            mode: record.mode,
            slot: record.slot,
            state: Mutex::new(State {
                current: Held {
                    epoch: record.key_epoch,
                    _key: key,
                    frame,
                },
                previous: None,
                installed: now,
                lifetime: Duration::from_secs(record.lifetime),
                terms: Terms::of(record),
                sender_key: signing.key,
                signer_public: signer_key_of(None, signing.public),
                retry_at: None,
                ended: None,
            }),
            generation: AtomicU64::new(judged_at.0),
            fold_version: AtomicU64::new(judged_at.1),
            judge: Some(judge),
            live_fold,
            watch: Mutex::new(None),
        }
    }

    /// A session an attached app reads, installed from the holder's `READ_OPENED`: the key `K`,
    /// the terms the holder holds and the sender's Ed25519 key (`signer`) are the holder's
    /// verdict, so no certificate is walked here and no judge is asked. It lasts until the holder
    /// says it ended ([`READ_LIFETIME`] is as good as for ever: the holder renews it).
    #[cfg(feature = "attach")]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn read(
        id: u64,
        sender: Name,
        space: Name,
        mode: ChannelMode,
        slot: u16,
        key: ChannelKey,
        key_epoch: u32,
        terms: Terms,
        signer: [u8; 32],
        now: Instant,
    ) -> RecvSession {
        let frame = key.frame_key(id, key_epoch);
        RecvSession {
            id,
            space,
            mode,
            slot,
            state: Mutex::new(State {
                current: Held {
                    epoch: key_epoch,
                    _key: key,
                    frame,
                },
                previous: None,
                installed: now,
                lifetime: READ_LIFETIME,
                terms,
                sender_key: sender.clone(),
                signer_public: signer_key_of(None, Some(signer)),
                retry_at: None,
                ended: None,
            }),
            sender,
            generation: AtomicU64::new(0),
            fold_version: AtomicU64::new(0),
            judge: None,
            live_fold: Arc::new(AtomicU64::new(0)),
            watch: Mutex::new(None),
        }
    }

    /// The channel id.
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    /// The sender's device.
    pub(crate) fn sender(&self) -> &Name {
        &self.sender
    }

    /// The key name that signed the session answer: the sender's device key as this device found
    /// it at the last install or renewal. A query's answer is judged by the standing of this key.
    pub(crate) fn sender_key(&self) -> Name {
        self.state.lock().sender_key.clone()
    }

    /// The space.
    pub(crate) fn space(&self) -> &Name {
        &self.space
    }

    /// The mode.
    pub(crate) fn mode(&self) -> ChannelMode {
        self.mode
    }

    /// The author slot of the channel.
    pub(crate) fn slot(&self) -> u16 {
        self.slot
    }

    /// What the sender's last answer set.
    pub(crate) fn terms(&self) -> Terms {
        self.state.lock().terms.clone()
    }

    /// Whether the sender's last answer offers the stream carrier. A session that does not (the
    /// path from the sender has no stream) is given no `HELLO`, so none is waited for.
    pub(crate) fn offers_stream(&self) -> bool {
        self.state
            .lock()
            .terms
            .carriers
            .iter()
            .any(|c| c.kind == super::wire::carrier::STREAM)
    }

    /// The sequence the sender's last answer said its next message takes (`S_SEQ`): where this
    /// receiver's frames begin, and the floor a frame's `seq0` is measured from when the
    /// receiver has seen none above it (the receiver's `too_far` rule).
    pub(crate) fn seq(&self) -> u64 {
        self.state.lock().terms.seq
    }

    /// The frame key of the epoch this session holds now, and that whole epoch: what the
    /// `adversary` feature's holder seals under.
    #[cfg(feature = "adversary")]
    pub(crate) fn current_frame_key(&self) -> Option<(FrameKey, u32)> {
        let state = self.state.lock();
        state
            .ended
            .is_none()
            .then(|| (state.current.frame.clone(), state.current.epoch))
    }

    /// The channel key of the epoch this session holds now, and that epoch: what the holder
    /// gives an attached reader of the session (`READ_OPENED`), and what the `adversary`
    /// feature's holder wraps to a receiver it answers as the sender.
    #[cfg(any(feature = "adversary", feature = "attach"))]
    pub(crate) fn current_key(&self) -> Option<(ChannelKey, u32)> {
        let state = self.state.lock();
        state
            .ended
            .is_none()
            .then(|| (state.current._key.clone(), state.current.epoch))
    }

    /// The sender's checkpoint key, decoded (see [`Self::set_signer_public`]): a checkpoint is
    /// verified under it without decoding the 32 octets again.
    pub(crate) fn signer_key(&self) -> Option<Arc<SignerKey>> {
        self.state.lock().signer_public.clone()
    }

    /// The 32 octets of the Ed25519 public key checkpoints of this channel are verified under.
    #[cfg(any(test, feature = "attach"))]
    pub(crate) fn signer_public(&self) -> Option<[u8; 32]> {
        self.state.lock().signer_public.as_ref().map(|k| k.octets)
    }

    /// The key epoch of the key held now.
    #[cfg(test)]
    pub(crate) fn key_epoch(&self) -> u32 {
        self.state.lock().current.epoch
    }

    /// What the session shows its holder.
    pub(crate) fn info(&self) -> ChannelInfo {
        let state = self.state.lock();
        ChannelInfo {
            channel: self.id,
            sender: self.sender.clone(),
            space: self.space.clone(),
            mode: self.mode,
            slot: self.slot,
            key_epoch: state.current.epoch,
            lifetime: state.lifetime,
            checkpoint: (state.terms.ckpt_ms > 0)
                .then(|| Duration::from_millis(state.terms.ckpt_ms.clamp(1, 2_000))),
            slots: state.terms.slots.clone(),
            delegated: state.terms.author.is_some(),
        }
    }

    /// Why the session ended, if it did.
    pub(crate) fn ended(&self) -> Option<EndReason> {
        self.state.lock().ended.clone()
    }

    /// When the session was installed (the answer was taken, or the last renewal began).
    pub(crate) fn installed(&self) -> Instant {
        self.state.lock().installed
    }

    /// Be told when this session is re-keyed and when it ends: the first watcher stays (a second
    /// call changes nothing). A session that has ended already tells `watch` at once. Returns
    /// whether `watch` was taken.
    #[cfg(feature = "attach")]
    pub(crate) fn watch(&self, watch: Arc<dyn SessionWatch>) -> bool {
        {
            let mut held = self.watch.lock();
            if held.is_some() {
                return false;
            }
            *held = Some(Arc::clone(&watch));
        }
        if let Some(why) = self.ended() {
            watch.ended(&why);
        }
        true
    }

    /// End the session, once: the first reason stays, and the watcher is told it.
    pub(crate) fn end(&self, why: EndReason) {
        {
            let mut state = self.state.lock();
            if state.ended.is_some() {
                return;
            }
            state.ended = Some(why.clone());
        }
        let watch = self.watch.lock().clone();
        if let Some(watch) = watch {
            watch.ended(&why);
        }
    }

    /// Whether the session may be used at `now`: it has not ended, and its lifetime plus
    /// [`LIFETIME_GRACE`] has not passed since it was received.
    pub(crate) fn usable(&self, now: Instant) -> bool {
        let state = self.state.lock();
        state.ended.is_none()
            && now.saturating_duration_since(state.installed)
                < state.lifetime.saturating_add(LIFETIME_GRACE)
    }

    /// Whether the session is due its renewal at `now`: 75 % of its lifetime has passed since it
    /// was received, and a renewal that failed is not waited on.
    pub(crate) fn renewal_due(&self, now: Instant) -> bool {
        let state = self.state.lock();
        state.ended.is_none()
            && now.saturating_duration_since(state.installed)
                >= state.lifetime.saturating_mul(3) / 4
            && state.retry_at.is_none_or(|at| now >= at)
    }

    /// A renewal at `now` failed: it is tried again after [`RENEW_RETRY`].
    pub(crate) fn renewal_failed(&self, now: Instant) {
        self.state.lock().retry_at = Some(now + RENEW_RETRY);
    }

    /// The key frames of this channel were sealed under at the key epoch whose low octet is
    /// `low`, at `now`: the key held now, or the one before it for [`REKEY_GRACE`] after the
    /// receiver first saw the next epoch. `None` when the session is not usable, or the epoch is
    /// not held.
    #[cfg(test)]
    pub(crate) fn frame_key(&self, low: u8, now: Instant) -> Option<FrameKey> {
        self.frame_key_epoch(low, now).map(|(key, _)| key)
    }

    /// [`Self::frame_key`] and the whole key epoch it was derived for (a frame's header carries
    /// only its low octet; a checkpoint's signature covers all 32 bits).
    pub(crate) fn frame_key_epoch(&self, low: u8, now: Instant) -> Option<(FrameKey, u32)> {
        let state = self.state.lock();
        if state.ended.is_some()
            || now.saturating_duration_since(state.installed)
                >= state.lifetime.saturating_add(LIFETIME_GRACE)
        {
            return None;
        }
        if state.current.epoch as u8 == low {
            return Some((state.current.frame.clone(), state.current.epoch));
        }
        match &state.previous {
            Some((held, until)) if held.epoch as u8 == low && now < *until => {
                Some((held.frame.clone(), held.epoch))
            }
            _ => None,
        }
    }

    /// The session took a new answer of the same channel at `now`: a renewal, or a key pulled
    /// after a re-key. A key epoch not newer than the one held changes only the lifetime. The key
    /// before stays acceptable until [`REKEY_GRACE`] after this answer. The answer's sender key
    /// and its checkpoint key (`signing`) are taken **in the same step** as the rest, under the
    /// one lock: a frame never meets the renewal's epoch with the key before it, so a checkpoint
    /// of a sender that rotated its key is never verified under the old one.
    pub(crate) fn renewed(
        &self,
        record: &SessionRecord,
        key: ChannelKey,
        signing: Signing,
        judged_at: (u64, u64),
        now: Instant,
    ) {
        let mut state = self.state.lock();
        let moved = newer(record.key_epoch, state.current.epoch);
        // What an attached reader is told, taken before the key moves into the session.
        let told = (moved && cfg!(feature = "attach")).then(|| key.clone());
        if moved {
            // Counted from this answer: a frame under a key this device does not hold is not
            // authenticated, so nothing it says is a time to count from.
            let frame = key.frame_key(record.id, record.key_epoch);
            let old = std::mem::replace(
                &mut state.current,
                Held {
                    epoch: record.key_epoch,
                    _key: key,
                    frame,
                },
            );
            state.previous = Some((old, now + REKEY_GRACE));
        }
        state.installed = now;
        state.lifetime = Duration::from_secs(record.lifetime);
        state.terms = Terms::of(record);
        state.sender_key = signing.key;
        state.signer_public = signer_key_of(state.signer_public.as_ref(), signing.public);
        state.retry_at = None;
        self.generation.store(judged_at.0, Ordering::SeqCst);
        self.fold_version.store(judged_at.1, Ordering::SeqCst);
        drop(state);
        if let Some(key) = told {
            let watch = self.watch.lock().clone();
            if let Some(watch) = watch {
                watch.rekeyed(&key, record.key_epoch);
            }
        }
    }

    /// The holder gave a session an attached app reads a new key (`READ_REKEY`): the key before
    /// stays acceptable for [`REKEY_GRACE`], as after a renewal. A key epoch not newer than the
    /// one held changes nothing (`false`).
    #[cfg(feature = "attach")]
    pub(crate) fn rekey_read(&self, key: ChannelKey, key_epoch: u32, now: Instant) -> bool {
        let mut state = self.state.lock();
        if state.ended.is_some() || !newer(key_epoch, state.current.epoch) {
            return false;
        }
        let frame = key.frame_key(self.id, key_epoch);
        let old = std::mem::replace(
            &mut state.current,
            Held {
                epoch: key_epoch,
                _key: key,
                frame,
            },
        );
        state.previous = Some((old, now + REKEY_GRACE));
        state.installed = now;
        true
    }

    /// Whether the verdict on the sender still stands as far as two counters say: neither the
    /// trust generation ([`Judge::generation`]) nor the space's fold version has moved since the
    /// sender was judged. The frame layer asks it per frame; when it is false, it calls
    /// [`Self::recheck`] before delivering that frame.
    pub(crate) fn is_current(&self) -> bool {
        self.judge.as_ref().is_none_or(|judge| {
            self.generation.load(Ordering::SeqCst) == judge.generation()
                && self.fold_version.load(Ordering::SeqCst) == self.live_fold.load(Ordering::SeqCst)
        })
    }

    /// Judge the sender again from what this node holds now (offline, synchronous), and take the
    /// verdict as the one both counters stand for. The sender must be a **writer** by the entries
    /// held and this device must still be a member; if not, the session ends with the reason and
    /// is dropped from the store: the frame that asked is not delivered.
    pub(crate) fn recheck(&self, node: &NodeInner) -> Result<(), EndReason> {
        if let Some(why) = self.ended() {
            return Err(why);
        }
        let Some(judge) = &self.judge else {
            return Ok(());
        };
        // Read before judging, so a move during the judgement is judged on the next call.
        let judged_at = (judge.generation(), self.live_fold.load(Ordering::SeqCst));
        let verdict = match node.space_of(&self.space).filter(|s| !s.follower) {
            None => Err(EndReason::Left),
            Some(held) => {
                let log = held.log.lock();
                let sender_key = self.state.lock().sender_key.clone();
                standing(&log, &node.judge, &sender_key, Who::Writer)
                    .map_err(|_| EndReason::NotMember {
                        why: format!(
                            "{} is no writer of {} by the entries held now: ask the owner of \
                             the space whether it still lists that person as a writer",
                            self.sender, self.space
                        ),
                    })
                    .and_then(|_| {
                        gate(&log, &node.judge, Who::Listed, "channels")
                            .map_err(|e| EndReason::NotMember { why: e.to_string() })
                    })
            }
        };
        match verdict {
            Ok(()) => {
                self.generation.store(judged_at.0, Ordering::SeqCst);
                self.fold_version.store(judged_at.1, Ordering::SeqCst);
                Ok(())
            }
            Err(why) => {
                self.end(why.clone());
                node.chan.sessions.remove(self.id);
                Err(why)
            }
        }
    }
}

/// What a frame under an unknown key epoch makes of the receiver ([`RecvSessions::unknown_epoch`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Unknown {
    /// No session holds that channel id: the frame is not this device's.
    NoSession,
    /// The sender was asked again less than a second ago: the frame is dropped.
    Limited,
    /// Ask the sender again for this channel.
    Ask {
        /// The space.
        space: Name,
        /// The sender's device.
        sender: Name,
        /// The mode.
        mode: ChannelMode,
        /// The author slot of the channel.
        slot: u16,
    },
}

/// The channel another sender, space or mode holds: what a session that names an id already held
/// is refused for ([`RecvSessions::insert`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IdHeld {
    /// The space of the channel that holds the id.
    pub(crate) space: Name,
    /// Its sender's device.
    pub(crate) sender: Name,
    /// Its mode.
    pub(crate) mode: ChannelMode,
    /// Its author slot.
    pub(crate) slot: u16,
}

/// Why an ask's session was not installed ([`RecvSessions::insert_asked`]).
pub(crate) enum NotInstalled {
    /// The channel was let go after the ask began.
    Stale,
    /// The id belongs to another channel.
    IdHeld(IdHeld),
    /// The sender already has [`SLOTS_MAX`] live sessions for this space and mode, none of this
    /// slot.
    Full,
}

/// What the asks of one `(space, mode)` in flight share.
#[derive(Default)]
struct Lane {
    /// The value of [`Store::releases`] at the last release of the channel while an ask was in
    /// flight.
    released: u64,
    /// Asks in flight.
    asking: u32,
}

/// An ask of `(space, mode)` in flight ([`RecvSessions::asking`]); its drop ends it.
///
/// **The invariant.** A session is installed from an answer only if the channel was not let go
/// (the last `Items` taking `(space, mode)` dropped: [`RecvSessions::released`]) since the ask
/// began. The ask's `new` flag, its Interest and so the route its answer lays at every forwarder
/// all come after `began`; a release after it gives up the route by an `Unsub` that the answer's
/// route may or may not have beaten, so the answer says nothing of what the receiver holds and
/// is discarded ([`ChanError::Superseded`](super::error::ChanError::Superseded)), whatever the
/// timing of the links. Which asks are stale is decided by one counter under the store's lock,
/// not by clocks.
pub(crate) struct Asking<'a> {
    sessions: &'a RecvSessions,
    key: (Name, ChannelMode),
    began: u64,
    /// When the ask began: what its answer says of the sender's slots is as of then, so a session
    /// installed after it is not judged by it.
    at: Instant,
    new: AtomicBool,
}

impl Asking<'_> {
    /// Whether no other ask of this `(space, mode)` is in flight.
    pub(crate) fn alone(&self) -> bool {
        self.sessions
            .store
            .lock()
            .lanes
            .get(&self.key)
            .is_none_or(|lane| lane.asking <= 1)
    }

    /// The ask is made as a new one (`ASK_NEW`: no session of the channel was held when it was
    /// built). Said once, before the Interest leaves.
    pub(crate) fn made_new(&self, new: bool) {
        self.new.store(new, Ordering::Relaxed);
    }

    /// Whether the ask was made as a new one: the sender welcomes it (it arms its stream's gate
    /// for a `Keep`), whether or not another ask's answer installed the session first.
    pub(crate) fn was_new(&self) -> bool {
        self.new.load(Ordering::Relaxed)
    }
}

impl Drop for Asking<'_> {
    fn drop(&mut self) {
        let mut store = self.sessions.store.lock();
        if let Some(lane) = store.lanes.get_mut(&self.key) {
            lane.asking -= 1;
            if lane.asking == 0 {
                store.lanes.remove(&self.key);
            }
        }
    }
}

#[derive(Default)]
struct Store {
    by_id: FastMap<u64, Arc<RecvSession>>,
    /// When the sender was last asked again for a channel under an unknown key epoch, by sender:
    /// one limit for the sender, not for each channel id a frame names.
    asked_for_epoch: FastMap<Name, Instant>,
    /// Releases so far (a counter, not a clock).
    releases: u64,
    /// The `(space, mode)` that have an ask in flight.
    lanes: FastMap<(Name, ChannelMode), Lane>,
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

    /// The session of `sender` in `mode` over `space` of the lowest slot held, if any is: the slot
    /// an ask that names none is answered with.
    pub(crate) fn find(
        &self,
        space: &Name,
        sender: &Name,
        mode: ChannelMode,
    ) -> Option<Arc<RecvSession>> {
        let store = self.store.lock();
        store
            .by_id
            .values()
            .filter(|s| s.space == *space && s.sender == *sender && s.mode == mode)
            .min_by_key(|s| s.slot)
            .cloned()
    }

    /// The session of `sender` in `mode` over `space` at author `slot`, if one is held.
    pub(crate) fn find_slot(
        &self,
        space: &Name,
        sender: &Name,
        mode: ChannelMode,
        slot: u16,
    ) -> Option<Arc<RecvSession>> {
        let store = self.store.lock();
        store
            .by_id
            .values()
            .find(|s| s.space == *space && s.sender == *sender && s.mode == mode && s.slot == slot)
            .cloned()
    }

    /// Whether this device holds another session of the same space, sender and mode as `of`, at
    /// another slot, that is usable at `now` (not ended, not past its lifetime): the sender's other
    /// authors go on when this one ends.
    pub(crate) fn sibling_live(&self, of: &RecvSession, now: Instant) -> bool {
        let store = self.store.lock();
        store.by_id.values().any(|s| {
            s.slot != of.slot
                && s.space == of.space
                && s.sender == of.sender
                && s.mode == of.mode
                && s.usable(now)
        })
    }

    /// Whether this device holds a live (not ended) session of the slot a sender answers an ask
    /// that names none with: the lowest slot the sessions held for `(space, sender, mode)` list as
    /// live. False when it holds none, or none of that slot.
    pub(crate) fn holds_lowest(&self, space: &Name, sender: &Name, mode: ChannelMode) -> bool {
        let store = self.store.lock();
        let live = || {
            store.by_id.values().filter(|s| {
                s.space == *space && s.sender == *sender && s.mode == mode && s.ended().is_none()
            })
        };
        let lowest = live().flat_map(|s| s.terms().slots).min();
        lowest.is_some_and(|lowest| live().any(|s| s.slot == lowest))
    }

    /// Every session held.
    pub(crate) fn all(&self) -> Vec<Arc<RecvSession>> {
        let store = self.store.lock();
        let mut all: Vec<_> = store.by_id.values().cloned().collect();
        all.sort_by_key(|s| s.id);
        all
    }

    /// Hold `session`, ending (as replaced) any other of the same space, sender, mode **and slot**:
    /// the sender began a new channel for that author. The sessions of its other slots are left as
    /// they are.
    ///
    /// A channel id belongs to the (space, sender, mode, slot) that holds it. It is in the clear in
    /// every frame header, so a session that names an id another channel holds is refused with
    /// [`IdHeld`] and nothing changes: otherwise a second writer could take the frames of the
    /// first.
    #[cfg(any(test, feature = "attach"))]
    pub(crate) fn insert(&self, session: Arc<RecvSession>) -> Result<(), IdHeld> {
        let mut store = self.store.lock();
        self.insert_in(&mut store, session)
    }

    /// [`Self::insert`] of the session an ask installs, refused as [`NotInstalled::Stale`] when
    /// the channel was let go ([`Self::released`]) after the ask began. The check and the
    /// insertion are one step under the store's lock, so a release either comes first (the
    /// session is refused) or after (the release finds the session and lets it go).
    pub(crate) fn insert_asked(
        &self,
        session: Arc<RecvSession>,
        asking: &Asking<'_>,
    ) -> Result<(), NotInstalled> {
        let mut store = self.store.lock();
        let stale = store
            .lanes
            .get(&asking.key)
            .is_some_and(|lane| lane.released > asking.began);
        if stale {
            return Err(NotInstalled::Stale);
        }
        // A sender has at most [`SLOTS_MAX`] live sessions for a (space, mode), one per slot: a
        // session for a slot not held is refused when they are all held already (a replacement of
        // the slot's own is no new place). Counted in the step that installs, so two answers
        // arriving together cannot both take the last place.
        let others = store
            .by_id
            .values()
            .filter(|s| {
                s.ended().is_none()
                    && s.space == session.space
                    && s.sender == session.sender
                    && s.mode == session.mode
                    && s.slot != session.slot
            })
            .count();
        if others >= SLOTS_MAX {
            return Err(NotInstalled::Full);
        }
        self.insert_in(&mut store, session)
            .map_err(NotInstalled::IdHeld)
    }

    /// The sender's newest signed answer for `(space, sender, mode)`, taken from `asking`, lists
    /// `listed` as the slots it has live: end and drop each session of the sender's other slots
    /// that it does not list ([`EndReason::Closed`], as if it had sent `END`: the slot is over at
    /// the sender). A session installed after the ask began is left (the answer is older than it),
    /// and an ended session stays ended. Returns the sessions ended, for the caller to tell their
    /// `Items`.
    pub(crate) fn end_unlisted(
        &self,
        space: &Name,
        sender: &Name,
        mode: ChannelMode,
        listed: &[u16],
        asking: &Asking<'_>,
    ) -> Vec<Arc<RecvSession>> {
        let mut store = self.store.lock();
        let unlisted: Vec<u64> = store
            .by_id
            .values()
            .filter(|s| {
                s.space == *space
                    && s.sender == *sender
                    && s.mode == mode
                    && !listed.contains(&s.slot)
                    && s.installed() <= asking.at
            })
            .map(|s| s.id)
            .collect();
        let ended: Vec<Arc<RecvSession>> = unlisted
            .into_iter()
            .filter_map(|id| store.by_id.remove(&id))
            .collect();
        for session in &ended {
            session.end(EndReason::Closed);
        }
        if !ended.is_empty() {
            self.generation.fetch_add(1, Ordering::Release);
        }
        ended
    }

    /// The last `Items` taking `(space, mode)` was dropped: every ask of it that began before is
    /// stale ([`Asking`]).
    pub(crate) fn released(&self, space: &Name, mode: ChannelMode) {
        let mut store = self.store.lock();
        store.releases += 1;
        let at = store.releases;
        if let Some(lane) = store.lanes.get_mut(&(space.clone(), mode)) {
            lane.released = at;
        }
    }

    /// An ask of `(space, mode)` is about to go out: read before the ask's `new` flag is decided
    /// and before its Interest leaves, and held until its answer was taken or refused.
    pub(crate) fn asking(&self, space: &Name, mode: ChannelMode) -> Asking<'_> {
        let mut store = self.store.lock();
        let began = store.releases;
        let key = (space.clone(), mode);
        store.lanes.entry(key.clone()).or_default().asking += 1;
        Asking {
            sessions: self,
            key,
            began,
            at: Instant::now(),
            new: AtomicBool::new(false),
        }
    }

    fn insert_in(&self, store: &mut Store, session: Arc<RecvSession>) -> Result<(), IdHeld> {
        if let Some(holder) = store.by_id.get(&session.id)
            && (holder.space != session.space
                || holder.sender != session.sender
                || holder.mode != session.mode
                || holder.slot != session.slot)
        {
            return Err(IdHeld {
                space: holder.space.clone(),
                sender: holder.sender.clone(),
                mode: holder.mode,
                slot: holder.slot,
            });
        }
        let replaced: Vec<u64> = store
            .by_id
            .values()
            .filter(|s| {
                s.id != session.id
                    && s.space == session.space
                    && s.sender == session.sender
                    && s.mode == session.mode
                    && s.slot == session.slot
            })
            .map(|s| s.id)
            .collect();
        for id in replaced {
            if let Some(old) = store.by_id.remove(&id) {
                old.end(EndReason::Replaced);
            }
        }
        store.by_id.insert(session.id, session);
        self.generation.fetch_add(1, Ordering::Release);
        Ok(())
    }

    /// Drop the session of channel `id`.
    pub(crate) fn remove(&self, id: u64) {
        self.store.lock().by_id.remove(&id);
        self.generation.fetch_add(1, Ordering::Release);
    }

    /// End and drop each session past its lifetime and grace at `now`; returns their ids.
    pub(crate) fn lapse(&self, now: Instant) -> Vec<u64> {
        let mut store = self.store.lock();
        let mut gone = Vec::new();
        store.by_id.retain(|id, s| {
            let keep = s.ended().is_none() && s.usable(now);
            if !keep {
                s.end(EndReason::Lapsed);
                gone.push(*id);
            }
            keep
        });
        if !gone.is_empty() {
            self.generation.fetch_add(1, Ordering::Release);
        }
        gone
    }

    /// The sessions due their renewal at `now`.
    pub(crate) fn due(&self, now: Instant) -> Vec<Arc<RecvSession>> {
        self.all()
            .into_iter()
            .filter(|s| s.renewal_due(now))
            .collect()
    }

    /// A frame of channel `id` came under a key epoch this device does not hold, at `now`. The
    /// frame is not authenticated (its key is not held), so it changes nothing of the session:
    /// all it can do is make the sender be asked again, at most once a second per sender.
    pub(crate) fn unknown_epoch(&self, id: u64, now: Instant) -> Unknown {
        let mut store = self.store.lock();
        let Some(session) = store.by_id.get(&id).cloned() else {
            return Unknown::NoSession;
        };
        if store
            .asked_for_epoch
            .get(&session.sender)
            .is_some_and(|at| now.saturating_duration_since(*at) < UNKNOWN_EPOCH_ASK_EVERY)
        {
            return Unknown::Limited;
        }
        store.asked_for_epoch.insert(session.sender.clone(), now);
        // What an old sender left is not kept for ever.
        if store.asked_for_epoch.len() > 1024 {
            store
                .asked_for_epoch
                .retain(|_, at| now.saturating_duration_since(*at) < Duration::from_secs(60));
        }
        Unknown::Ask {
            space: session.space.clone(),
            sender: session.sender.clone(),
            mode: session.mode,
            slot: session.slot,
        }
    }
}

#[cfg(test)]
#[path = "sessions_tests.rs"]
mod tests;

//! One space's log: own writes, admission, chain, equivocation, cuts (spec
//! §3, §4, §9).
//!
//! [`Log`] is the sans-IO state of ONE space on one device. The node keeps it
//! behind one `parking_lot::Mutex` per space and never holds that lock across
//! an `.await`. Every method is synchronous and does no network: the node
//! validates first (`trust::Judge`, async) and hands the log the
//! [`Verified`] it got; what the log wants fetched it returns as [`Want`]s.
//!
//! **One write, one batch.** A method that stores writes through the log's
//! [`Batch`], everything it writes (the entry at its own name, its `verified/`
//! marker, `ledger/`, `status/`, `head/`, `heads/`, `supers/`, `structural/`,
//! `epoch/`) and the batch reaches the store as ONE
//! `DataStore::apply` before the method returns. So the log's [`Effects`]
//! carry no store ops: they are already written; the node takes its flush
//! ticket after the call (`Flusher::note_write`) and routes
//! [`Effects::publish`] through the in-order publisher.
//!
//! **What the log holds.** O(devices + ranges + removed devices + heads): per
//! device its person, the held seqs and declared voids as ranges, the highest
//! seq heard, the chain tip; per removed device (and per revoked key a cut names a tip of) the
//! ancestry its cut keeps.
//! No entry and no marker is resident: a marker is read when a decision needs
//! it, so a cold open of 100,000 entries reads one `ledger/` record per
//! device. An entry's state is its `status/` record (absent = applied).
//!
//! 1. **Open** ([`Log::open`]): `reserve/`, `head/`; the own head from the
//!    own device's `ledger/` record ([`Log::stored_head`]: it lists every
//!    stored own entry, decoding or not, and is one read); `structural/`
//!    replay rebuilds the [`Fold`]; `epoch/` keys into [`Keys`]; `heads/`
//!    into the [`Register`]; `ledger/`; the cut of each removed device is
//!    computed again from the `verified/` markers (none is stored).
//! 2. **Own write** ([`Log::put`], [`Log::sign_members`], [`Log::sign_epoch`],
//!    plan "Own put"): the seq is the next above the head, gated by
//!    [`Reservation::sign_gate`] (the node waits for [`Step::Wait`] outside
//!    the lock and calls again); `PREV` is the stored tip, with `PREV_SEQ`
//!    (the signed gap statement, [`Alert::GapSigned`]) when seqs lie between
//!    it and this entry, the zero digest with `PREV_SEQ 0` when nothing is
//!    held; sealed under the epoch in force when the space is not public;
//!    signed; stored and applied; the seq to publish and whether it is
//!    structural come back in [`Effects::publish`]. An Epoch's key is stored
//!    in the batch of its entry.
//! 3. **Admission** ([`Log::admit`], the eight steps of plan 3.5 in order):
//!    name and device; the judged [`Verified`]; the carrier rule (Members and
//!    Epoch only from an owner device); membership of the signer's PERSON
//!    (a writer, or removed and inside the cut); sealed bodies open under the
//!    epoch key, else the entry is held closed; the chain (the entry at
//!    `PREV_SEQ` must have the digest `PREV` names, else both are kept,
//!    [`Alert::Equivocation`], the key suspected); an own-name entry above
//!    `R_durable` is rollback evidence (stored, not applied); apply. An
//!    entry that verifies but does not decode is recorded as refused for what
//!    it carries, so walks through it complete. Every digest is a
//!    signed-region digest: a relay's re-signed copy changes nothing.
//! 4. **Cuts as tips** ([`chain::Kept`], [`chain::Tipped`]): for a removed person, per device,
//!    the seqs reachable from the cut's tip through `verified/` markers
//!    alone. An entry is kept iff its seq is reached AND its signed digest is
//!    the one the chain names; other bytes at a kept seq are refused. Links
//!    not held are [`Want`]s with the exact digest; what is not yet connected
//!    waits ([`Outcome::Waiting`]) and never counts. The same walk binds the
//!    key of a revocation cut that names a tip of this log ([`Verified::tip`], told by the
//!    judge with every entry and by [`Log::cut_tips`] when a context is adopted): the validator
//!    accepts the key's packets below the tip by name, and an entry of the key below the tip is
//!    kept only as a chain ancestor of the tip (a relay's high-S copy is the same signed
//!    object), or when the cut re-admits it by exact name; above the tip the validator decides.
//! 5. **Re-check** ([`Log::admit`] of a Members entry, [`Log::key_arrived`],
//!    [`Log::withdraw`]): the held entries of the persons whose standing
//!    changed are judged again from the store; an applied one now refused
//!    leaves the register (the entries it superseded return) and is reported
//!    as [`Change::Withdrawn`].
//! 6. **Catch-up** ([`Log::held_prefix`], [`Log::missing`], [`Log::high`]):
//!    the holes below the highest seq held are wanted; a counter heard wants
//!    nothing (unsigned), except this device's own within what it reserved;
//!    what is wanted never shrinks except by holding it.
//!
//! The node validates with the judge and calls these; this module is the
//! only writer of everything it keeps.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use bytes::Bytes;
use ndn_foundation_types::Name;
use ndn_packet::Data;
use ndn_security::confidentiality::ContentKey;
use ndn_security::{Signer, public_key_digest};
use ndn_sync::{DataStore, StoreOp};

use crate::error::{Cut, HeapError, NextStep, Refusal};
use crate::fold::{Fold, Readers};
use crate::register::{
    EntryId, Head, HeadsChange, Item, Register, decode_named, decode_refs, encode_named,
    encode_refs,
};
use crate::reserve::{Flusher, Reservation, Ticket};
use crate::revocation::Suspicion;
use crate::seal::{self, Keys};
use crate::store::{self, Batch, Kind, Link, Marker, SUPERS_FORM, named_key, supers_key};
use crate::trust::Verified;
use crate::wire::{
    self, Body, Entry, EntryRef, EpochId, Payload, PutBody, implicit_digest, log_name,
    parse_space_name, signed_digest,
};

mod admit;
mod chain;
mod own;
mod view;

#[cfg(test)]
mod tests;

use chain::{Dev, Kept, Status, Tipped};
pub(crate) use own::pack_ops;
pub(crate) use view::Standing;
use view::View;

// -- Types the node and the API consume -----------------------------------------

/// How a space is run on this device: what [`Log::open`] needs of the node.
pub(crate) struct Params {
    /// The space, `<O>/32=data/…`.
    pub space: Name,
    /// This device.
    pub device: Name,
    /// This device's person: the namespace of the context that vouches for
    /// its key.
    pub person: Name,
    /// Whether this device may act as an owner device where its person is
    /// the space's owner ([`crate::trust::owner_capable`]).
    pub owner_capable: bool,
    /// The device key; it must sign synchronously.
    pub signer: Arc<dyn Signer>,
    /// This device's keys (its recipient key; epoch keys are added as they
    /// are restored, made or granted).
    pub keys: Keys,
    /// The device-wide suspicion map: one for every space's log.
    pub suspicion: Arc<Suspicion>,
    /// `Config.reserve_block`.
    pub block: u64,
}

/// The bytes a [`Want`] pins down.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Pin {
    /// The packet whose signed region has this digest.
    Signed([u8; 32]),
    /// The packet with this implicit digest (SHA-256 of its whole encoding): how an owner names
    /// one entry it re-admits.
    Implicit([u8; 32]),
}

impl Pin {
    /// Whether `wire` is the packet this pins down.
    pub(crate) fn accepts(&self, wire: &Bytes) -> bool {
        match self {
            Pin::Signed(digest) => signed_digest(wire) == *digest,
            Pin::Implicit(digest) => implicit_digest(wire) == *digest,
        }
    }
}

/// An entry the log wants fetched. `first..=last` of `device` when `digest`
/// is `None`; the one entry `first` with exactly these bytes when it is set
/// (a removal cut names it, or the owner re-admits it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Want {
    /// The device whose entries.
    pub device: Name,
    /// The first seq.
    pub first: u64,
    /// The last seq.
    pub last: u64,
    /// The bytes it must have, when a cut names them.
    pub digest: Option<Pin>,
}

/// An own entry to publish.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Publish {
    /// Its seq.
    pub seq: u64,
    /// Members and Epoch entries are published only after a flush covers
    /// them (spec §4).
    pub structural: bool,
}

/// A blob head whose payload the pieces layer assembles: the log has only
/// its size and root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Blob {
    /// The entry that wrote it.
    pub id: EntryId,
    /// Octets of the (sealed, if sealed) payload.
    pub size: u64,
    /// The manifest tree's root digest.
    pub root: [u8; 32],
}

/// What an applied write entry wrote at one path ([`Log::write_at`]): a read of history.
#[derive(Clone, Debug)]
pub(crate) struct WriteAt {
    /// The head it made there (or makes again, if it is no head now).
    pub head: Head,
    /// Its value: the octets (empty for a removal), or a value in pieces to assemble.
    pub value: Result<Bytes, Blob>,
    /// The heads of the path it superseded: its `after` there, as signed.
    pub after: Vec<EntryRef>,
}

/// What a call asks of the node beyond the writes it already made.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Effects {
    /// Public-API changes, in order.
    pub changes: Vec<Change>,
    /// Changes of a path's set of heads, in order, for the feeds that asked for every head
    /// (a superset of the paths `changes` puts or removes).
    pub heads: Vec<HeadsChange>,
    /// Alerts for the host.
    pub alerts: Vec<Alert>,
    /// Entries to fetch.
    pub wants: Vec<Want>,
    /// An own entry to publish.
    pub publish: Option<Publish>,
    /// Blob heads to assemble.
    pub blobs: Vec<Blob>,
    /// The members changed: tell the judge (`Judge::note`) what the space
    /// lists now.
    pub membership: bool,
}

/// What came of one entry offered to [`Log::admit`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// Taken and applied.
    Applied,
    /// Taken and held closed: sealed in an epoch whose key is not held.
    Closed,
    /// Taken, not applied: its writer was removed and the cut's chain is not
    /// whole yet.
    Waiting,
    /// Already held (another copy of the same signed bytes).
    Duplicate,
    /// Evidence, not applied: a second packet at one name.
    Evidence,
    /// It verifies and does not decode: recorded, never fetched again.
    Unreadable,
    /// Refused, with why (and `why.next()` for what to do).
    Refused(Refusal),
}

/// What an own write ([`Log::put`], [`Log::sign_members`],
/// [`Log::sign_epoch`]) came to.
#[derive(Debug)]
pub(crate) enum Step {
    /// An own entry signed, stored and applied; what follows from it
    /// (`publish` is set).
    Done(EntryId, Effects),
    /// The reservation covering the seq is written and not yet durable: wait
    /// for the ticket outside the lock (`Flusher::wait_durable`), then call
    /// again.
    Wait(Ticket),
}

/// A change of a space, as the feeds of `get` are told it.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Change {
    /// A path has a new value.
    Put(Item),
    /// A path was removed (its value is empty).
    Removed(Item),
    /// An applied entry was refused after the fact; what it superseded
    /// returns.
    Withdrawn {
        /// The entry.
        id: EntryId,
        /// Why.
        why: Refusal,
        /// The paths the entry wrote (one for a Put, up to 32 for a Puts entry), when this
        /// device can say: the entry is a write that is open here. Empty for a members or
        /// epoch entry (it writes no path) and for a sealed write whose epoch key is no
        /// longer held (its paths are sealed with it): a feed that cannot tell whether a path
        /// is one it selects is told the withdrawal.
        paths: Vec<Name>,
    },
    /// Something the host should know: the space keeps it (the standing and refused ones) and
    /// tells the state feeds of `get`; no kept feed is told it.
    Alert(Alert),
}

/// What the host should know of a space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Alert {
    /// A device signed two packets at one name.
    Equivocation {
        /// The device.
        device: Name,
        /// The seq.
        seq: u64,
    },
    /// An entry was refused as outside a removal cut.
    OutsideCut {
        /// The entry.
        id: EntryId,
    },
    /// An entry was refused.
    Refused {
        /// The entry.
        id: EntryId,
        /// Why.
        why: Refusal,
        /// What to do.
        next: NextStep,
    },
    /// An entry under this device's own name above its durable reservation:
    /// a key copy or a restored old image.
    RolledBack {
        /// The highest seq this device reserved durably.
        reserved: u64,
        /// The seq seen.
        seen: u64,
    },
    /// The first entry after an unclean start states the gap it skipped.
    GapSigned {
        /// The seq it chains to (0: nothing held).
        after: u64,
        /// Its own seq.
        resumed: u64,
    },
    /// A peer's counter names an own entry no fetched entry backs.
    UnbackedCounter {
        /// The device.
        device: Name,
        /// The counter heard.
        seen: u64,
    },
    /// The store failed to make writes durable.
    StoreFailed {
        /// The disk's reason.
        why: String,
    },
    /// A frame of a channel was shown not to be the channel's sender's: a verified checkpoint of
    /// the sender does not list it (or lists another frame at its sequence), or a second authentic
    /// frame came at a sequence a verified checkpoint already listed. Only a holder of the channel
    /// key can make such a frame (the sender itself, equivocating, or a receiver or member
    /// relaying under the key); `via` is the face that frame came over, the link to look at. The
    /// node asks its [`crate::IngressBar`] to bar that face, and the alert does not say the bar
    /// was applied: with no bar attached nothing is barred (the node logs `NOT barred`), and a
    /// bar of the node's own face, or of a face the forwarder does not hold, is refused (the bar
    /// logs `could NOT be barred` and why). Two authentic frames at a sequence **no** checkpoint
    /// has settled are
    /// a conflict: evidence only, no alert and no bar, since either face may be the honest one;
    /// the next checkpoint that covers the sequence raises this alert for the face of the frame
    /// it contradicts. Evidence is kept ([`crate::host::NodeHandle::channel_evidence`]); the host maps
    /// `via` to a link and a key.
    ChannelForgery {
        /// The sender's device, whose channel it is.
        writer: Name,
        /// The channel id.
        channel: u64,
        /// The author slot of the channel (0 for the sender's own node): the channel id is
        /// unique per slot, and this says which of the sender's authors it is.
        slot: u16,
        /// The channel's key epoch.
        key_epoch: u32,
        /// The first sequence of the frame.
        seq: u64,
        /// The face the frame came over.
        via: ndn_transport::FaceId,
    },
    /// A checkpoint of a channel did not verify under the sender's key, though it opened under
    /// the channel key (a holder made it, or one for another channel, key epoch or range was
    /// sealed again). The session was dropped ([`crate::EndReason::BadCheckpoint`]) and evidence
    /// is kept; the face it came over (`via`) is asked to be barred, with the same outcomes as
    /// for [`Alert::ChannelForgery`] (the alert does not say it was).
    ChannelCheckpoint {
        /// The sender's device, whose channel it is.
        writer: Name,
        /// The channel id.
        channel: u64,
        /// The author slot of the channel (0 for the sender's own node).
        slot: u16,
        /// The channel's key epoch.
        key_epoch: u32,
        /// The face the checkpoint came over.
        via: ndn_transport::FaceId,
    },
}

/// Who a space lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Members {
    /// The owner.
    pub owner: Name,
    /// The writers, the owner first.
    pub writers: Vec<Name>,
    /// The readers.
    pub readers: Readers,
}

// -- The log ---------------------------------------------------------------------

/// What a re-check judges again.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Scope {
    /// Every held entry of these persons' devices.
    Persons(BTreeSet<Name>),
    /// Every held entry of every device (the space's creation decides what
    /// sealed means for all).
    All,
    /// The entries held closed.
    Closed,
    /// The entries of this device waiting for a cut's chain.
    Waiting(Name),
}

/// The membership as it decides admission, to see what a Members entry
/// changed.
#[derive(Clone, Debug, PartialEq)]
struct FoldView {
    /// Each writer (`true`, no tips) and each removed person (`false`, the
    /// tips the removal binds).
    standing: BTreeMap<Name, (bool, Vec<EntryRef>)>,
    create: Option<bool>,
    readers: Readers,
    /// What decides whether the owner's devices owe an Epoch entry.
    in_force: Option<EpochId>,
    complete: bool,
}

/// One space on one device.
pub(crate) struct Log {
    pub(crate) space: Name,
    pub(crate) device: Name,
    pub(crate) person: Name,
    /// Whether this device is an owner device where its person owns the
    /// space ([`crate::trust::owner_capable`]); the node refreshes it when
    /// the context that governs the device changes ([`Log::set_own_capable`]).
    pub(crate) own_capable: bool,
    /// The space was stored under an older owner rule (spec §9.9) and its
    /// entries have not all been judged by the current one: the node
    /// judges them once at start, and the owner devices then sign a fresh
    /// epoch, since a guest or node device of the owner may hold keys.
    pub(crate) rule_stale: bool,
    /// This device's key name and the digest of its public key.
    pub(crate) key: Name,
    key_digest: [u8; 32],
    signer: Arc<dyn Signer>,
    store: Batch,
    pub(crate) fold: Fold,
    pub(crate) register: Register,
    pub(crate) keys: Keys,
    pub(crate) reservation: Arc<Reservation>,
    /// The seq the next own entry takes.
    next_seq: u64,
    /// The highest counter heard of this device's own name: unsigned, so
    /// believed only as far as `reservation.floor_r` ([`Self::high`]).
    own_heard: u64,
    /// The entry the next own entry chains to: the newest own entry applied.
    own_tip: Option<Link>,
    devices: BTreeMap<Name, Dev>,
    /// What each removed device's cut keeps.
    kept: BTreeMap<Name, Kept>,
    /// What the revocation cut of each revoked key that names a tip of a log of this space keeps
    /// of it, by key: what the judge last told the log ([`Log::cut_tips`], [`Verified::tip`]).
    /// Nothing is stored: a restart judges the held entries again, which tells it.
    tipped: BTreeMap<Name, Tipped>,
    suspicion: Arc<Suspicion>,
    /// Entries held closed.
    closed: u64,
    /// The epochs those entries are sealed in, once read ([`Self::closed_epochs`]); cleared
    /// whenever an entry's status moves to or from closed.
    closed_in: parking_lot::Mutex<Option<BTreeSet<EpochId>>>,
    /// Re-checks owed.
    queue: Vec<Scope>,
}

impl Log {
    /// Open the space from the store (see the module docs, item 1).
    pub(crate) fn open(
        params: Params,
        store: Arc<dyn DataStore>,
        flusher: Arc<Flusher>,
    ) -> Result<Log, HeapError> {
        let Params {
            space,
            device,
            person,
            owner_capable,
            signer,
            keys,
            suspicion,
            block,
        } = params;
        let owner = parse_space_name(&space)
            .ok_or_else(|| HeapError::not_a_space(&space))?
            .owner;
        let head = Self::stored_head(&*store, &space, &device)?;
        let reservation = Reservation::open(Arc::clone(&store), flusher, &space, block, head)?;
        let key_digest = signer
            .public_key()
            .map(|k| public_key_digest(&k))
            .ok_or_else(|| {
                HeapError::local(format!(
                    "the device key {} has no public key",
                    signer.key_name()
                ))
            })?;
        let mut log = Log {
            key: signer.key_name().clone(),
            key_digest,
            fold: Fold::new(owner),
            register: Register::new(space.clone()),
            next_seq: reservation.first_seq,
            reservation: Arc::new(reservation),
            own_heard: 0,
            own_tip: None,
            devices: BTreeMap::new(),
            kept: BTreeMap::new(),
            tipped: BTreeMap::new(),
            closed: 0,
            closed_in: parking_lot::Mutex::new(None),
            queue: Vec::new(),
            space,
            device,
            person,
            own_capable: owner_capable,
            rule_stale: false,
            signer,
            store: Batch::new(store),
            suspicion,
            keys,
        };
        log.restore_devices();
        log.replay_structural();
        log.restore_keys();
        log.migrate_supers();
        log.restore_register()?;
        log.sync_kept(&mut Effects::default());
        // The own tip is the newest own entry held.
        let head = log.head();
        log.own_tip = log.view().marker(&log.device, head).map(|m| Link {
            seq: head,
            digest: m.signed_digest,
        });
        Ok(log)
    }

    /// The seen-so-far of every device from `ledger/`: one record each; no
    /// marker but the one at each device's highest seq.
    fn restore_devices(&mut self) {
        for (key, record) in self.store.scan_under(&Kind::LEDGER.listing(&self.space), 0) {
            let Some(device) = Kind::LEDGER.parse_device(&self.space, &key) else {
                continue;
            };
            let Some(dev) = Dev::from_record(&record) else {
                tracing::warn!(%key, "a ledger record that cannot be read is ignored; the entries are held and will be found again");
                continue;
            };
            self.devices.insert(device, dev);
        }
        for (key, value) in self.store.scan_under(&Kind::STATUS.listing(&self.space), 0) {
            let dev = Kind::STATUS
                .parse_seq(&self.space, &key)
                .and_then(|(device, _)| self.devices.get_mut(&device));
            match (value.first(), dev) {
                (Some(1), _) => self.closed += 1,
                (Some(_), Some(dev)) => dev.nonvouching += 1,
                _ => {}
            }
        }
    }

    /// The Members and Epoch entries applied, from `structural/`.
    fn replay_structural(&mut self) {
        for (key, _) in self
            .store
            .scan_under(&Kind::STRUCTURAL.listing(&self.space), 0)
        {
            let Some((device, seq)) = Kind::STRUCTURAL.parse_seq(&self.space, &key) else {
                continue;
            };
            for wire in self.view().wires_at(&device, seq) {
                let Some((entry, digest)) = decode_wire(&wire) else {
                    tracing::warn!(%key, "a structural entry that cannot be read is skipped");
                    continue;
                };
                let id = EntryRef {
                    device: device.clone(),
                    seq,
                    digest,
                };
                match &entry.body {
                    Body::Members(body) => self.fold.apply_members(&id, body),
                    Body::Epoch(body) => {
                        self.fold
                            .apply_epoch(EpochId::from(&id), body, &entry.after)
                    }
                    _ => {}
                }
            }
        }
    }

    /// The epoch keys this device holds, from `epoch/` (each checked against
    /// the Epoch entry naming it).
    fn restore_keys(&mut self) {
        for (key, stored) in self.store.scan_under(&Kind::EPOCH.listing(&self.space), 0) {
            let Some((creator, seq)) = Kind::EPOCH.parse_seq(&self.space, &key) else {
                continue;
            };
            let epoch = EpochId { creator, seq };
            let Some(check) = self.fold.epoch_body(&epoch).map(|b| b.key_check) else {
                continue;
            };
            if !self.keys.restore(&self.space, &epoch, &check, stored) {
                tracing::warn!(%key, "a stored epoch key does not match its Epoch entry and is dropped");
            }
        }
    }

    /// The `supers/` rows of a space stored before Puts entries (no `form/<S>`, or an older
    /// form) rewritten in the current form, in one batch (spec §4.3): each namer of an old row
    /// is filed under the path it writes (a namer that cannot be read, under the target's
    /// path), merged with what the current form holds for it, and each namer's `named/` record
    /// gets its pairs. A namer neither it nor its target can be read of yet (not held, or
    /// sealed under a key not held) stays in its old row, and `form/<S>` is written only once
    /// no old row is left: the open after its entries can be read, or the key that opens them
    /// ([`Self::key_arrived`]), migrates it. Run after the keys are restored, so a sealed namer
    /// opens.
    fn migrate_supers(&mut self) {
        let form = Kind::FORM.of(&self.space);
        if self.store.get(&form).as_deref() == Some(&[SUPERS_FORM][..]) {
            return;
        }
        let rows = self.store.scan_under(&Kind::SUPERS.listing(&self.space), 0);
        let view = View::of(self);
        let mut named: BTreeMap<EntryRef, Vec<(EntryRef, Name)>> = BTreeMap::new();
        let mut filed: BTreeMap<Name, Vec<EntryRef>> = BTreeMap::new();
        let mut ops = Vec::new();
        let mut left_rows = 0usize;
        for (key, value) in rows {
            let Some(x) = store::parse_old_supers(&self.space, &key) else {
                continue;
            };
            let Ok(namers) = decode_refs(&value) else {
                tracing::warn!(%key, "a supers record that cannot be read is dropped; what it named is judged again when its namers are");
                ops.push(StoreOp::Remove(key.clone()));
                continue;
            };
            let at_target = view.paths_written(&x).and_then(|p| p.into_iter().next());
            let (count, mut left) = (namers.len(), Vec::new());
            for n in namers {
                let path = view
                    .paths_written(&n)
                    .and_then(|p| p.into_iter().next())
                    .or_else(|| at_target.clone());
                let Some(path) = path else {
                    left.push(n);
                    continue;
                };
                filed
                    .entry(supers_key(&self.space, &x, &path))
                    .or_default()
                    .push(n.clone());
                named.entry(n).or_default().push((x.clone(), path));
            }
            if left.is_empty() {
                ops.push(StoreOp::Remove(key.clone()));
            } else {
                tracing::info!(%key, kept = left.len(), "a supers row whose namer and target cannot be read yet is kept; it is migrated once they can be");
                left_rows += 1;
                if left.len() < count {
                    ops.push(StoreOp::Insert(key.clone(), encode_refs(&left)));
                }
            }
        }
        for (key, mut namers) in filed {
            if let Some(held) = self.store.get(&key) {
                namers.extend(decode_refs(&held).unwrap_or_default());
            }
            namers.sort();
            namers.dedup();
            ops.push(StoreOp::Insert(key, encode_refs(&namers)));
        }
        for (n, mut pairs) in named {
            let key = named_key(&self.space, &n);
            if let Some(held) = self.store.get(&key) {
                pairs.extend(decode_named(&held).unwrap_or_default());
            }
            pairs.sort();
            pairs.dedup();
            ops.push(StoreOp::Insert(key, encode_named(&pairs)));
        }
        if left_rows == 0 {
            ops.push(StoreOp::Insert(form, Bytes::from_static(&[SUPERS_FORM])));
        }
        if ops.is_empty() {
            return;
        }
        self.store.apply(ops);
        self.store.commit();
    }

    fn restore_register(&mut self) -> Result<(), HeapError> {
        let records = self.store.scan_under(&Kind::HEADS.listing(&self.space), 0);
        let view = View::of(self);
        let restored = Register::restore(self.space.clone(), records, &|r| view.head_of(r))?;
        for lost in &restored.missing {
            tracing::warn!(entry = %lost.name(&self.space), "a head the store names is not held and applied; it returns when the entry does");
        }
        self.register = restored.register;
        Ok(())
    }

    /// The highest own seq the store holds in `space`, from the own
    /// device's `ledger/` record, which lists every own entry stored (it is
    /// written in the batch that stores the entry, whether the entry decodes
    /// or not): one read, where listing the entries would read every own
    /// entry and piece. A record that cannot be read is an error: a device
    /// that cannot tell what it signed could sign a seq a peer saw again.
    fn stored_head(store: &dyn DataStore, space: &Name, device: &Name) -> Result<u64, HeapError> {
        let key = Kind::LEDGER.device(space, device);
        let ledger = store::read(store, key, "ledger record", Dev::from_record)?;
        Ok(ledger.map_or(0, |dev| dev.high()))
    }

    // -- Reads --------------------------------------------------------------------

    fn view(&self) -> View<'_> {
        View::of(self)
    }

    /// Whether this node marks `key` suspected (spec §9.8).
    pub(crate) fn suspected(&self, key: &Name) -> bool {
        self.suspicion.since(key).is_some()
    }

    /// Whether the last run left the space without a clean close.
    pub(crate) fn unclean(&self) -> bool {
        !self.reservation.clean
    }

    /// The highest seq under this device's name in the store, 0 for none.
    pub(crate) fn head(&self) -> u64 {
        self.devices.get(&self.device).map_or(0, Dev::high)
    }

    /// The seq the next own entry takes.
    pub(crate) fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Who the space lists.
    pub(crate) fn members(&self) -> Members {
        Members {
            owner: self.fold.owner().clone(),
            writers: self.fold.writers(),
            readers: self.fold.readers(),
        }
    }

    /// Whether any entry is held closed (its epoch key is not held).
    pub(crate) fn has_closed(&self) -> bool {
        self.closed > 0
    }

    /// The epochs the entries held closed are sealed in: the keys whose arrival opens them.
    /// Read from the held packets of the entries whose status says closed, once, and kept until
    /// an entry's status moves to or from closed: a refused read asks for it every time.
    pub(crate) fn closed_epochs(&self) -> BTreeSet<EpochId> {
        let mut kept = self.closed_in.lock();
        if let Some(epochs) = &*kept {
            return epochs.clone();
        }
        let view = self.view();
        let epochs: BTreeSet<EpochId> = self
            .store
            .scan_under(&Kind::STATUS.listing(&self.space), 0)
            .into_iter()
            .filter(|(_, value)| value.first() == Some(&1))
            .filter_map(|(key, _)| Kind::STATUS.parse_seq(&self.space, &key))
            .filter_map(|(device, seq)| decode_wire(&view.wire_at(&device, seq)?))
            .filter_map(|(entry, _)| match entry.body {
                Body::Sealed(sealed) | Body::SealedPuts(sealed) => Some(sealed.epoch),
                _ => None,
            })
            .collect();
        *kept = Some(epochs.clone());
        epochs
    }

    /// Whether what this device holds closed is a matter of keys it is to be granted, not of an
    /// audience it is outside: its person reads the space, and no epoch the closed entries are
    /// sealed in is known to leave it out. An epoch whose key this device lacks and holds
    /// nothing sealed in is no reason to refuse (nothing it holds waits for that key), and an
    /// epoch whose Epoch entry is not held yet names no audience: the owner's entry that does is
    /// asked for, and until it arrives this device cannot tell it is left out.
    pub(crate) fn awaits_keys(&self) -> bool {
        let (fold, person) = (&self.fold, &self.person);
        fold.is_reader(person)
            && self
                .closed_epochs()
                .iter()
                .filter(|e| self.keys.key(&self.space, e).is_none())
                .all(|e| fold.epoch_body(e).is_none() || fold.audience(e).contains(person))
    }

    /// Whether the space seals (its creation said readers are not everybody).
    pub(crate) fn sealed(&self) -> bool {
        self.fold.create() == Some(false)
    }

    /// The value at `path`. `Err(Sealed)` while any entry is held closed in
    /// a sealed space (a closed entry's path is unknown); a blob head is
    /// `Err(Unavailable)` here: the pieces layer assembles it.
    pub(crate) fn get(&self, path: &Name) -> Result<Option<Item>, HeapError> {
        if self.sealed() && self.has_closed() {
            return Err(HeapError::Sealed {
                space: self.space.clone(),
            });
        }
        let Some(head) = self.register.value(path) else {
            return Ok(None);
        };
        match self.shown(head) {
            Some(Ok(item)) => Ok(Some(item)),
            _ => Err(HeapError::Unavailable {
                name: head.entry.name(&self.space),
            }),
        }
    }

    /// What a head is to the API: an inline value, or a blob head the pieces
    /// layer assembles; `None` when its payload is not held.
    pub(super) fn shown(&self, head: &Head) -> Option<Result<Item, Blob>> {
        Some(match self.view().payload_of(&head.entry, &head.path)? {
            Payload::Inline(bytes) => Ok(head.item(bytes)),
            Payload::Blob { size, root } => Err(Blob {
                id: head.entry.clone(),
                size,
                root,
            }),
        })
    }

    /// The blob heads (the winner of each path whose payload is a value in pieces): what the
    /// pieces layer must assemble.
    pub(crate) fn blob_heads(&self) -> Vec<Blob> {
        let shown = self.register.values().filter_map(|head| self.shown(head));
        shown.filter_map(Result::err).collect()
    }

    /// The winning head of `path` when its payload is a blob (assembled by
    /// the pieces layer); `None` for an inline value, a removal or no head.
    pub(crate) fn blob_head(&self, path: &Name) -> Option<Blob> {
        self.shown(self.register.value(path)?)?.err()
    }

    /// Whether the entry `id` is applied here, folded into the state: held as exactly those
    /// signed bytes (the marker of its verification names the digest), admitted (neither
    /// refused, waiting on a cut, closed for want of its epoch key nor unreadable: it has no
    /// `status/` record, and not withdrawn since), its writer's log chained below it (every seq
    /// under it is held or declared absent by a counting gap statement: an entry held while a
    /// lower seq of its writer is still missing is shown, but not built on) and the space's
    /// creation known (until it is, a plain write is taken provisionally and judged again when
    /// it arrives). One marker and one status read; no entry is decoded.
    pub(crate) fn applied(&self, id: &EntryId) -> bool {
        let view = self.view();
        view.marker(&id.device, id.seq)
            .is_some_and(|marker| marker.signed_digest == id.digest)
            && view.status(&id.device, id.seq).is_none()
            && self.fold.create().is_some()
            && self
                .devices
                .get(&id.device)
                .is_some_and(|dev| dev.held.prefix_with(&dev.voids()) >= id.seq)
    }

    /// The epoch key the applied entry was sealed under: `Some(None)` for a
    /// plain write (public space), `Some(Some(key))` for a sealed one whose
    /// key is held; `None` when the entry is not held, not applied, not a
    /// write, or its key is missing.
    pub(crate) fn entry_key(&self, id: &EntryId) -> Option<Option<ContentKey>> {
        let view = self.view();
        let wire = view.wire_at(&id.device, id.seq)?;
        if signed_digest(&wire) != id.digest || view.status(&id.device, id.seq).is_some() {
            return None;
        }
        match decode_wire(&wire)?.0.body {
            Body::Put(_) | Body::Puts(_) => Some(None),
            Body::Sealed(sealed) | Body::SealedPuts(sealed) => self
                .keys
                .key(&self.space, &sealed.epoch)
                .map(|key| Some(key.clone())),
            Body::Members(_) | Body::Epoch(_) => None,
        }
    }

    /// What the applied write entry `id` wrote at `path`, whether or not it is a head now: the
    /// head it made, its value (inline) or the value in pieces to assemble, and the heads of
    /// `path` it superseded (its `after` there), read from the held entry (spec §10.3
    /// `kept_entry`, `earlier`).
    ///
    /// `Sealed` for an entry held closed or one whose epoch key is not held (its path is
    /// inside the ciphertext); `NotReady` for an id that is not applied here; `BadRequest` for an
    /// applied entry that writes nothing at `path`.
    pub(crate) fn write_at(&self, id: &EntryId, path: &Name) -> Result<WriteAt, HeapError> {
        let name = log_name(&id.device, &self.space, id.seq);
        let mut writes = self.written(id)?;
        let Some(at) = writes.iter().position(|w| w.head.path == *path) else {
            return Err(HeapError::BadRequest {
                why: format!("{name} writes nothing at {path}; name a path it wrote"),
            });
        };
        Ok(writes.swap_remove(at))
    }

    /// What the applied write entry `id` wrote, one [`WriteAt`] per path, in the entry's
    /// order; the refusals of [`Self::write_at`] but the one for a path it did not write.
    pub(crate) fn written(&self, id: &EntryId) -> Result<Vec<WriteAt>, HeapError> {
        let view = self.view();
        let name = log_name(&id.device, &self.space, id.seq);
        if view.status(&id.device, id.seq) == Some(Status::Closed) {
            return Err(HeapError::Sealed {
                space: self.space.clone(),
            });
        }
        let wire = view.wire_at(&id.device, id.seq);
        let decoded = wire.as_ref().and_then(decode_wire);
        let (entry, person) = match (decoded, self.devices.get(&id.device)) {
            (Some((entry, digest)), Some(dev)) if digest == id.digest && self.applied(id) => {
                (entry, dev.person.clone())
            }
            _ => {
                return Err(HeapError::NotReady {
                    name,
                    why: "it is no entry applied here (not held yet, refused, or waiting on \
                          its chain or the space's creation); read it again once it is"
                        .into(),
                });
            }
        };
        let sealed = matches!(entry.body, Body::Sealed(_) | Body::SealedPuts(_));
        let Some(writes) = view.opened_writes(&entry, &name) else {
            if sealed {
                return Err(HeapError::Sealed {
                    space: self.space.clone(),
                });
            }
            return Err(HeapError::BadRequest {
                why: format!("{name} is a Members or Epoch entry: it writes no path"),
            });
        };
        Ok(writes
            .into_iter()
            .map(|wrote| {
                let (head, after) = view::head_for(id, &wrote, person.clone());
                let value = match wrote.payload {
                    Payload::Inline(bytes) => Ok(bytes),
                    Payload::Blob { size, root } => Err(Blob {
                        id: id.clone(),
                        size,
                        root,
                    }),
                };
                WriteAt { head, value, after }
            })
            .collect())
    }

    /// The entry's packet, for serving: held, verified and not refused.
    pub(crate) fn served(&self, device: &Name, seq: u64) -> Option<Bytes> {
        let view = self.view();
        view.marker(device, seq)?;
        match view.status(device, seq) {
            None | Some(Status::Closed) => view.wire_at(device, seq),
            Some(_) => None,
        }
    }

    /// The names of every entry held of the devices of `person`: what a
    /// change of trust re-validates (loaded on demand).
    pub(crate) fn held_names(&self, person: &Name) -> Vec<Name> {
        self.devices
            .iter()
            .filter(|(_, d)| d.person == *person)
            .flat_map(|(device, d)| {
                d.held
                    .seqs()
                    .map(|seq| log_name(device, &self.space, seq))
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// Whether the store held entries of any device when this log was opened
    /// or since: what a rule of the log that changed since the store was
    /// written has something to judge again.
    pub(crate) fn has_history(&self) -> bool {
        !self.devices.is_empty()
    }

    // -- Catch-up -----------------------------------------------------------------

    /// Whether an admitted entry of `device` is held: one applied, or held
    /// closed for want of its epoch key. Refused, unreadable, waiting and
    /// evidence entries do not count: a stranger whose entries were all
    /// refused is not vouched for. From counts, no entry or marker is read.
    pub(crate) fn vouches(&self, device: &Name) -> bool {
        self.devices
            .get(device)
            .is_some_and(|d| d.held.count() > d.nonvouching)
    }

    /// The devices of `person` that are vouched for ([`Self::vouches`]), in name order: the
    /// devices the record knows of that person (what `Targets::Person` asks).
    pub(crate) fn devices_of(&self, person: &Name) -> Vec<Name> {
        let mut found: Vec<Name> = self
            .devices
            .iter()
            .filter(|(_, d)| d.person == *person && d.held.count() > d.nonvouching)
            .map(|(device, _)| device.clone())
            .collect();
        found.sort();
        found
    }

    /// Whether a device other than this one is vouched for: an admitted
    /// entry of it is held. What the group's unsigned vector says of who is
    /// there decides nothing.
    pub(crate) fn has_peers(&self) -> bool {
        self.devices
            .keys()
            .any(|device| *device != self.device && self.vouches(device))
    }

    /// The highest seq of `device` that is asked for without a probe: the
    /// highest seq held of it, and for this device also the counter heard of
    /// it as far as an earlier run could have signed (`R`, read at open). A
    /// counter is unsigned, so it is believed no further; what lies above is
    /// probed once, alone, and becomes a want only when the entry named
    /// there is held and verified.
    pub(crate) fn high(&self, device: &Name) -> u64 {
        let held = self.devices.get(device).map_or(0, Dev::high);
        if *device == self.device {
            held.max(self.own_heard.min(self.reservation.floor_r))
        } else {
            held
        }
    }

    /// A counter heard of this device's own name (peers hold entries this
    /// device lost). Above what it holds it is [`Alert::UnbackedCounter`]:
    /// the head stays where fetched, verified entries put it (D17).
    pub(crate) fn note_own_counter(&mut self, seen: u64) -> Effects {
        self.own_heard = self.own_heard.max(seen);
        self.devices
            .entry(self.device.clone())
            .or_insert_with(|| Dev::new(self.person.clone(), self.own_capable));
        let mut fx = Effects::default();
        if seen > self.head() {
            fx.alerts.push(Alert::UnbackedCounter {
                device: self.device.clone(),
                seen,
            });
        }
        fx
    }

    /// Entries held, of every device (copies of others' and its own).
    pub(crate) fn held_count(&self) -> u64 {
        self.devices.values().map(|d| d.held.count()).sum()
    }

    /// The largest `n` such that every seq of `1..=n` of `device` is held or
    /// declared void.
    pub(crate) fn held_prefix(&self, device: &Name) -> u64 {
        self.devices
            .get(device)
            .map_or(0, |d| d.held.prefix_with(&d.voids()))
    }

    /// The entries a revocation cut keeps (`runs` of `(device, first, last)` seqs, from
    /// [`Judge::cut_runs`](crate::trust::Judge::cut_runs)) that are neither held nor declared
    /// void: wanted as any hole is, whatever counter was heard of the device, since the cut is
    /// signed by the namespace's root and lists exactly what to take. The entries it re-admits
    /// one by one (`exact`, from [`Judge::cut_exact`](crate::trust::Judge::cut_exact)) are wanted
    /// by the bytes it names unless the packet held at the name has those bytes (a held entry
    /// refused for the cut is judged again when the cut arrives, not asked for; the same bytes
    /// kept only as evidence beside others are asked for). The tips a cut names (`tips`, from
    /// [`Judge::cut_tips`](crate::trust::Judge::cut_tips): `(device, seq, signed digest)`) are
    /// wanted by that digest unless an entry with it is held: the tip is the one entry nothing
    /// else names, and the chain below it is wanted from there ([`Self::missing`]).
    pub(crate) fn cut_wants(
        &self,
        runs: &[(Name, u64, u64)],
        exact: &[(Name, u64, [u8; 32])],
        tips: &[(Name, u64, [u8; 32])],
    ) -> Vec<Want> {
        let mut out = Vec::new();
        for (device, first, last) in runs {
            let gaps = match self.devices.get(device) {
                Some(dev) => dev.held.gaps(*last, &dev.voids()),
                None => vec![(1, *last)],
            };
            for (lo, hi) in gaps {
                let lo = lo.max(*first);
                if lo <= hi {
                    out.push(Want {
                        device: device.clone(),
                        first: lo,
                        last: hi,
                        digest: None,
                    });
                }
            }
        }
        let view = self.view();
        for (device, seq, digest) in exact {
            // Only the packet at the name counts: the same bytes kept as evidence (the second
            // packet of a device that signed two) are not the entry, and are taken in its place
            // when the judge accepts them.
            let held = view
                .wire_at(device, *seq)
                .is_some_and(|wire| implicit_digest(&wire) == *digest);
            if !held {
                out.push(Want {
                    device: device.clone(),
                    first: *seq,
                    last: *seq,
                    digest: Some(Pin::Implicit(*digest)),
                });
            }
        }
        for (device, seq, digest) in tips {
            let held = view
                .marker(device, *seq)
                .is_some_and(|m| m.signed_digest == *digest);
            if !held {
                out.push(Want {
                    device: device.clone(),
                    first: *seq,
                    last: *seq,
                    digest: Some(Pin::Signed(*digest)),
                });
            }
        }
        out
    }

    /// Everything wanted: the holes below the highest seq held of each device
    /// it walks ([`Self::high`]), and the exact entries a removal cut or a
    /// revocation cut's tip chain names that are not held. A device is walked once an admitted
    /// entry of it is held (it vouches), or when it is this device or a removed one: a
    /// stranger's refused entry opens no walk below itself. A counter heard
    /// wants nothing here; the fetch probes the entry it names
    /// ([`Self::high`]). The node windows what it asks at a time.
    pub(crate) fn missing(&self) -> Vec<Want> {
        let mut out = Vec::new();
        for (device, dev) in &self.devices {
            let walked = *device == self.device
                || dev.held.count() > dev.nonvouching
                || self.kept.contains_key(device);
            if !walked {
                continue;
            }
            for (first, last) in dev.held.gaps(self.high(device), &dev.voids()) {
                out.push(Want {
                    device: device.clone(),
                    first,
                    last,
                    digest: None,
                });
            }
        }
        for (device, kept) in &self.kept {
            out.extend(frontier_wants(device, kept));
        }
        for tipped in self.tipped.values() {
            out.extend(frontier_wants(&tipped.device, &tipped.kept));
        }
        out
    }

    // -- Keys ---------------------------------------------------------------------

    /// A key for `epoch` arrived (a grant). Held only if it matches the check
    /// of a held owner-signed Epoch entry; the entries held closed under it
    /// open. Whether it was taken.
    pub(crate) fn key_arrived(&mut self, epoch: EpochId, key: ContentKey) -> (bool, Effects) {
        let mut fx = Effects::default();
        if !self.keys.take_named(&self.fold, &self.space, &epoch, key) {
            return (false, fx);
        }
        if let Some(Ok((name, stored))) = self.keys.record(&self.space, &epoch) {
            self.store.insert(name, stored);
        }
        // An old `supers/` row the key opens is in the current form before what it opens is
        // applied.
        self.migrate_supers();
        self.queue.push(Scope::Closed);
        self.settle(&mut fx);
        (true, fx)
    }
}

/// The exact wants of a cut's frontier.
fn frontier_wants(device: &Name, kept: &Kept) -> Vec<Want> {
    kept.frontier
        .iter()
        .map(|f| Want {
            device: device.clone(),
            first: f.seq,
            last: f.seq,
            digest: Some(Pin::Signed(f.digest)),
        })
        .collect()
}

/// An entry and its signed digest from a stored packet.
fn decode_wire(wire: &Bytes) -> Option<(Entry, [u8; 32])> {
    let data = Data::decode(wire.clone()).ok()?;
    let entry = Entry::decode(data.content()?).ok()?;
    Some((entry, signed_digest(wire)))
}

//! What a node keeps of channels whose frames **another process seals** (R9: an app attached to
//! the holder, SHAPES-RING §6; `docs/specs/channel.md` §3.8, §15.3).
//!
//! A delegated channel is an entry of the sender's channel table ([`Channels`](super::channels))
//! like any other: it has an id, an author slot the holder gave, a key and key epoch the holder
//! made, receivers the holder judged, and the holder's trust moves re-key it. What differs is the
//! **sealer**: the frames are written by an app, which holds `K`. The ask code runs unchanged;
//! only three inputs of a session are the app's, fetched at answer time ([`Remote::state`]): the
//! next sequence, the first name binds and the window. [`Remote`] is the seam: the node knows
//! nothing of the connection behind it, and the attach layer (`attach/holder/delegate.rs`)
//! implements it over the app's link.
//!
//! The holder signs for such a channel only the 92-octet message of
//! [`checkpoint::signed_message`](super::checkpoint), through
//! [`NodeInner::chan_sign_message`], and never anything else (`heap.md` §10.2).

// What is here is used by the attach holder (feature `attach`); without it the seam stands
// unused, as `CarrierHost::attach_relay` does for a host that implements none.
#![cfg_attr(not(feature = "attach"), allow(dead_code))]

use std::sync::Arc;
use std::time::Duration;

use zeroize::Zeroizing;

use super::carrier::{CarrierFuture, CarrierHost};
use super::channels::Cap;
use super::checkpoint;
use super::key::ChannelKey;
use super::verbs::EmitError;
use super::wire::{Bind, ChannelMode, Window};
use crate::node::NodeInner;
use crate::rt::Instant;
use crate::space::HeldHeap;
use ndn_foundation_types::Name;

/// What a receiver that was admitted is owed by the sealer: the welcome it queues on the stream
/// (`TxChannel::welcome`'s three cases).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Welcome {
    /// A device that was not a receiver before: `HELLO`, the binds the session did not take, the
    /// standing values and, in `Window` mode, the window's replay.
    Fresh,
    /// A listed device that says it holds no session (`ASK_NEW`): the welcome again.
    Claim,
    /// A receiver that names a sequence to replay from (`Window` mode).
    Since(u64),
}

/// What a session needs of the sealer, at the moment of an answer.
#[derive(Clone, Debug)]
pub(crate) struct RemoteState {
    /// The next sequence the sealer will use (`S_SEQ`).
    pub(crate) seq: u64,
    /// The first name binds (`S_TABLE`).
    pub(crate) table: Vec<Bind>,
    /// `Window` mode: what is replayed (`S_WINDOW`).
    pub(crate) window: Option<Window>,
    /// The largest datagram frame the channel's sessions name (the holder's clamp).
    pub(crate) frame_max: u64,
    /// The checkpoint period the channel's sessions announce, in milliseconds.
    pub(crate) ckpt_ms: u64,
}

/// Why the sealer gave no state: nothing is signed, and the asker is told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StateFailed {
    /// It did not answer in time: the asker is told `Busy`, `RetryLater`.
    Silent,
    /// It is gone (its connection was lost, or the channel was closed): the asker is Nacked.
    Gone,
}

/// Why the node ended a delegated channel itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EndWhy {
    /// The node is closing, or the holder is leaving.
    Closing,
    /// This device's own standing moved: its key is revoked or suspected.
    TrustMoved,
    /// The space's record no longer lists this device as a writer (or the space is closed).
    WriterDropped,
}

/// The sealer behind a delegated channel: one app's slot of one channel. Every method is
/// non-blocking except [`Self::state`], and none holds a lock of the channel table across an
/// await: the table calls [`Self::rekeyed`] under its own lock and the implementation only queues.
pub(crate) trait Remote: Send + Sync {
    /// The 16-octet commitment `S_AUTHOR` carries: the first 16 octets of
    /// `SHA-256("ndn-channel/author/1" || channel id || the app's grant key id)`.
    fn author(&self) -> [u8; 16];

    /// The audience secret of the app's ring: the origin ring a session offers (kind 5) carries it
    /// in the wrap after `K`. Zeroed when dropped.
    fn ring_secret(&self) -> Zeroizing<[u8; 32]>;

    /// Ask the app for what a session needs, and wait for its answer: at most the holder's bound
    /// (250 ms).
    fn state(&self) -> CarrierFuture<'_, Result<RemoteState, StateFailed>>;

    /// A receiver was admitted: the app queues its welcome.
    fn receiver_added(&self, welcome: Welcome);

    /// The channel was re-keyed: the app switches at the next frame it seals.
    fn rekeyed(&self, key: &ChannelKey, key_epoch: u32);

    /// The node ended the channel (it is out of the table and its key is zeroed).
    fn ended(&self, why: EndWhy);
}

/// The sealer of a channel the table is to make, with the id the holder chose for it.
pub(crate) struct Sealer {
    /// The channel id: the holder makes it first, binds the app's ring for that route, and only
    /// then opens the channel, so a refused bind burns no author slot.
    pub(crate) id: u64,
    /// The app's end.
    pub(crate) remote: Arc<dyn Remote>,
}

/// What opening a delegated channel gave: its author slot, its key and key epoch.
pub(crate) struct RemoteOpened {
    /// The author slot, 1 and up.
    pub(crate) slot: u16,
    /// `K`.
    pub(crate) key: ChannelKey,
    /// The key epoch: 0.
    pub(crate) key_epoch: u32,
}

/// Why a delegated channel was not opened.
pub(crate) enum OpenFailed {
    /// The writer gate of `emit`.
    Gate(EmitError),
    /// A cap of the channel table.
    Cap(Cap),
}

impl HeldHeap {
    /// The writer gate of `emit`, asked alone: this device is a writer of the space now, and the
    /// space is ready for live data. `CHAN_OPEN` is judged by it first (SHAPES-RING §6.2).
    pub(crate) fn remote_gate(&self) -> Result<(), EmitError> {
        self.writer_gate(self.node.judge.generation()).map(|_| ())
    }

    /// Whether the space and `mode` have no author slot left for an app (see
    /// [`Channels::authors_full`](super::channels::Channels::authors_full)).
    pub(crate) fn authors_full(&self, mode: ChannelMode) -> bool {
        self.node.chan.channels.authors_full(&self.inner.name, mode)
    }

    /// Open the channel of `mode` in a new author slot for the app behind `seal` (the writer gate
    /// again, so what the channel is judged under is read with the table's lock): its id, key and
    /// slot are the holder's.
    pub(crate) fn open_remote(
        &self,
        mode: ChannelMode,
        seal: Sealer,
    ) -> Result<RemoteOpened, OpenFailed> {
        let generation = self.node.judge.generation();
        let (judged_at, audience, _) = self.writer_gate(generation).map_err(OpenFailed::Gate)?;
        self.node
            .chan
            .channels
            .open_remote(
                &self.inner.name,
                mode,
                seal,
                audience,
                judged_at,
                Instant::now(),
            )
            .map_err(OpenFailed::Cap)
    }
}

impl NodeInner {
    /// Forget the delegated channel of `(space, mode)` in `slot`: it answers no ask again, its
    /// slot is free (the number is not given again) and `K` is zeroed. No `END` is sealed: the
    /// sealer is another process, and a closing or a lost app seals its own (SHAPES-RING §6.8).
    /// Returns whether there was a channel.
    pub(crate) fn chan_remote_close(&self, space: &Name, mode: ChannelMode, slot: u16) -> bool {
        self.chan.channels.close(space, mode, slot).is_some()
    }

    /// The key epoch in force of the channel of `(space, mode)` in `slot`.
    pub(crate) fn chan_epoch_of(&self, space: &Name, mode: ChannelMode, slot: u16) -> Option<u32> {
        self.chan
            .channels
            .current(space, mode, slot)
            .map(|key| key.key_epoch)
    }

    /// The device key's signature of `message`: the one path every checkpoint signature takes
    /// ([`checkpoint::sign_message`]), identical to the node's own. `None`: the key did not sign.
    /// The caller has judged the message (a holder never signs anything else).
    pub(crate) fn chan_sign_message(&self, message: &[u8]) -> Option<[u8; checkpoint::SIG_LEN]> {
        checkpoint::sign_message(&*self.signer, message)
    }

    /// The host that runs this node's rings, if it has one.
    pub(crate) fn chan_ring_host(&self) -> Option<Arc<dyn CarrierHost>> {
        self.chan.rings.host()
    }

    /// The checkpoint period of this node's channels, when its device key signs them (Ed25519):
    /// `None` for a key that does not, which cannot sign for an app either.
    pub(crate) fn chan_checkpoint_period(&self) -> Option<Duration> {
        (self.signer.sig_type() == ndn_packet::SignatureType::SignatureEd25519)
            .then(|| self.config.channel.period())
    }
}

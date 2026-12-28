//! What channel frames are handed to: the **carrier**, a link's way to send a frame as a
//! datagram or on its stream (docs/specs/channel.md, The carrier a face must provide). The one
//! carrier of a process's channels is its connection to the forwarder ([`super::route`]).
//!
//! # What a carrier MUST do
//!
//! * [`Carrier::datagram_max`] is the largest datagram frame the path takes **now** (it follows path
//!   MTU discovery: the sender reads it for every frame). `0` says the carrier has no datagram class.
//! * [`Carrier::try_send_datagram`] never blocks and never waits for room. It takes the frame, or
//!   refuses it: [`CarrierRefused::Full`] when the carrier's headroom rule says the link has enough
//!   queued ahead; [`CarrierRefused::TooLarge`] when the path no longer takes a frame of this size
//!   (it names the size that fits); [`CarrierRefused::Closed`] when the link is gone.
//! * [`Carrier::stream_frame_max`] is the largest frame [`Carrier::send_stream`] takes. The sender
//!   packs a stream frame to the smaller of it and the channel's own limit (1 MiB, the grant of the
//!   faces: `ndn_transport::side_header::STREAM_FRAME_GRANT`), and refuses at `emit` a message
//!   that fits no such frame; a refusal of a frame ends the stream's writing and counts what waited
//!   as lost.
//! * [`Carrier::send_stream`] takes a whole frame onto the ordered, reliable stream, in the order it
//!   is called, and completes when the stream accepted it: it waits for flow control. The sender
//!   never calls it again before the previous call completed, and it **does not drop the future**
//!   of a call in progress (a frame is written whole or not at all, so the future needs no cancel
//!   safety). Every carrier has a stream: a connection without one is refused before a channel is
//!   made.
//! * [`Carrier::on_ready`] is how a datagram that was refused with `Full`, or that waited so that a
//!   loop of emissions leaves in batches, is sent later with no timer: the
//!   sender gives the carrier a closure, and the carrier **calls it once, from its own writer task,
//!   when `try_send_datagram` would take a frame again** (the next time that task runs if it
//!   already would). The closure sends what waits, never blocks, and may call
//!   `try_send_datagram` and `on_ready` itself. The sender asks for it after `Full`, and after an
//!   inline write that follows another within `BURST_GAP` (50 µs): the emissions that follow
//!   queue until the call, so that a loop of them leaves in batches; an isolated message asks for
//!   nothing. A carrier that never calls it therefore
//!   stalls the channel; one that is dropped may drop the closures unrun. The closure may be
//!   called from any thread, and a carrier calls it from its writer task, not from inside
//!   `on_ready` (an emitter that called it there would leave no batch to form).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use parking_lot::RwLock;

/// The future of a [`Carrier::send_stream`].
#[cfg(not(target_arch = "wasm32"))]
pub(crate) type CarrierFuture<'a, T> = futures::future::BoxFuture<'a, T>;
/// The future of a [`Carrier::send_stream`].
#[cfg(target_arch = "wasm32")]
pub(crate) type CarrierFuture<'a, T> = futures::future::LocalBoxFuture<'a, T>;

/// Why a carrier did not take a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CarrierRefused {
    /// The link has enough queued ahead (the headroom rule): try again when [`Carrier::on_ready`]
    /// calls back.
    Full,
    /// The path does not take a frame this size now; a frame of at most `max` octets does.
    TooLarge {
        /// The largest frame the path takes.
        max: usize,
    },
    /// The link is gone: nothing more will be taken.
    Closed,
}

/// A link's way to send a channel frame.
pub(crate) trait Carrier: Send + Sync {
    /// The largest datagram frame the path takes now; 0 if the carrier has no datagram class.
    fn datagram_max(&self) -> usize;

    /// The largest datagram frame the path takes now for the frames of `channel`; 0 if the
    /// carrier has no datagram class. The sender reads it for every frame it builds and every
    /// message it takes, so a limit that moves is followed at once and a frame is never built
    /// over it. A carrier whose path differs by channel (a forwarder's side table: the sinks of
    /// one channel's route are not another's) narrows it; the default is
    /// [`datagram_max`](Self::datagram_max).
    fn datagram_max_for(&self, channel: u64) -> usize {
        let _ = channel;
        self.datagram_max()
    }

    /// The largest frame `send_stream` takes whole; the sender never builds a stream frame over
    /// it.
    fn stream_frame_max(&self) -> usize;

    /// Send `frame` as a datagram now, or say why not. Never blocks.
    fn try_send_datagram(&self, frame: Bytes) -> Result<(), CarrierRefused>;

    /// Send `frame` on the stream; completes when the stream took it.
    fn send_stream(&self, frame: Bytes) -> CarrierFuture<'_, Result<(), CarrierRefused>>;

    /// Call `drain` once, from the carrier's writer task, when a datagram would be taken again.
    fn on_ready(&self, drain: Box<dyn FnOnce() + Send>);

    /// A receiver of `channel` was judged in and its session is being answered: the stream frames
    /// the sender queues for it (`HELLO`, the binds, a replay) follow in the next
    /// moments. A carrier whose path routes frames by a table that the answer itself fills (the
    /// forwarder's side table) holds them until the receiver's route is up; one with a fixed
    /// route does nothing (the default). Never blocks.
    fn receiver_added(&self, channel: u64) {
        let _ = channel;
    }

    /// `channel` ended and nothing of it is sent any more.
    fn forget(&self, channel: u64) {
        let _ = channel;
    }
}

/// Where the frames of a process's channels go.
#[derive(Default)]
pub(crate) struct CarrierSlot {
    carrier: RwLock<Option<Arc<dyn Carrier>>>,
    /// Counts the carriers set on this slot (0: none yet).
    generation: AtomicU64,
}

impl CarrierSlot {
    /// The carrier, if one is attached.
    pub(crate) fn get(&self) -> Option<Arc<dyn Carrier>> {
        self.carrier.read().clone()
    }

    /// Which carrier is attached: 0 for none, then another number for each carrier set (it only
    /// ever compares for equality).
    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub(crate) fn set(&self, carrier: Arc<dyn Carrier>) {
        *self.carrier.write() = Some(carrier);
        self.generation.fetch_add(1, Ordering::AcqRel);
    }
}

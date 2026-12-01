//! What a node's channel frames are handed to: the **carrier**, a link's way to send a frame as a
//! datagram or on its stream (docs/specs/channel.md, The carrier a face must provide).
//!
//! `ndn-heap` cannot depend on the faces (`ndn-face-quic`, `ndn-transport`'s `Face::send_side`), so
//! the host gives the node a [`Carrier`] and the node never sees a link. Until the forwarder's side
//! table routes frames (stage 4) a node has **one fixed route**: [`NodeHandle::attach_carrier`]
//! installs the carrier every channel frame of every channel goes to.
//!
//! # What a carrier MUST do
//!
//! * [`Carrier::datagram_max`] is the largest datagram frame the path takes **now** (it follows path
//!   MTU discovery: the sender reads it for every frame). `0` says the carrier has no datagram class.
//! * [`Carrier::try_send_datagram`] never blocks and never waits for room. It takes the frame, or
//!   refuses it: [`CarrierRefused::Full`] when the carrier's headroom rule says the link has enough
//!   queued ahead (docs/specs/ndn-link.md: the rate-aware headroom, `QUEUE_FLOOR` to `QUEUE_CAP`);
//!   [`CarrierRefused::TooLarge`] when the path no longer takes a frame of this size (it names the
//!   size that fits); [`CarrierRefused::Closed`] when the link is gone.
//! * [`Carrier::stream_frame_max`] is the largest frame [`Carrier::send_stream`] takes. The sender
//!   packs a stream frame to the smaller of it and the channel's own limit (1 MiB, the grant of the
//!   faces: `ndn_transport::side_header::STREAM_FRAME_GRANT`), and refuses at `emit` a message
//!   that fits no such frame; a frame over it is a carrier that broke this contract (a refusal of
//!   it ends the stream's writing and counts what waited as lost). A face that grants its peer
//!   less than the channel's default says so here.
//! * [`Carrier::send_stream`] takes a whole frame onto the ordered, reliable stream, in the order it
//!   is called, and completes when the stream accepted it: it waits for flow control. The sender
//!   never calls it again before the previous call completed, and it **does not drop the future**
//!   of a call in progress (a frame is written whole or not at all, so the future needs no cancel
//!   safety). [`Carrier::has_stream`] says whether the class exists.
//! * [`Carrier::on_ready`] is how a datagram that was refused with `Full`, or that waited so that a
//!   loop of emissions leaves in batches, is sent later with no timer and no task of the node's: the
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

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use ndn_foundation_types::Name;
use parking_lot::RwLock;

use crate::error::NextStep;
use crate::host::NodeHandle;

/// The future of a [`Carrier::send_stream`].
#[cfg(not(target_arch = "wasm32"))]
pub type CarrierFuture<'a, T> = futures::future::BoxFuture<'a, T>;
/// The future of a [`Carrier::send_stream`].
#[cfg(target_arch = "wasm32")]
pub type CarrierFuture<'a, T> = futures::future::LocalBoxFuture<'a, T>;

/// Why a carrier did not take a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CarrierRefused {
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
pub trait Carrier: Send + Sync {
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

    /// Whether the carrier has an ordered, reliable stream.
    fn has_stream(&self) -> bool;

    /// The largest frame `send_stream` takes whole; the sender never builds a stream frame over
    /// it. Meaningful only when `has_stream`.
    fn stream_frame_max(&self) -> usize;

    /// Send `frame` as a datagram now, or say why not. Never blocks.
    fn try_send_datagram(&self, frame: Bytes) -> Result<(), CarrierRefused>;

    /// Send `frame` on the stream; completes when the stream took it.
    fn send_stream(&self, frame: Bytes) -> CarrierFuture<'_, Result<(), CarrierRefused>>;

    /// Call `drain` once, from the carrier's writer task, when a datagram would be taken again.
    fn on_ready(&self, drain: Box<dyn FnOnce() + Send>);

    /// A receiver of `channel` was judged in and its session is being answered: the stream frames
    /// the sender queues for it (`HELLO`, the binds, the standing values) follow in the next
    /// moments. A carrier whose path routes frames by a table that the answer itself fills (the
    /// forwarder's side table) holds them until the receiver's route is up; one with a fixed
    /// route does nothing (the default). Never blocks.
    ///
    /// **A ring's carrier is where the welcome's gate lives** (SHAPES-RING §4.3): the heap calls
    /// this once per welcome it queues, before the first welcome frame is handed to
    /// [`send_stream`](Self::send_stream) and before the session leaves, and the ring carrier
    /// holds the stream frames until either a new audience reader attached to the ring (its
    /// `attaches()` count moved) or the relay slot's `keeps` word advanced, for `ROUTE_WAIT`
    /// (1 s) at most, and drops them as the link carrier does when neither came (no route, no
    /// send). The reader starts at its registration point, so a welcome written before it
    /// attached would be missed.
    fn receiver_added(&self, channel: u64) {
        let _ = channel;
    }

    /// The combining writer is about to hand this carrier the first datagram of a **pass** (up to
    /// `COMBINE_MAX` (4) frames from an emission, or the whole drain from
    /// [`on_ready`](Self::on_ready)): a ring carrier publishes the frames of a pass without
    /// waking its readers and wakes them once at [`batch_done`](Self::batch_done) (SHAPES-RING
    /// §3.2). A publish made outside a pass (no `batch_begin` before it: the stream lane, or a
    /// caller that does not batch) wakes at once, so nothing is left unannounced. Defaulted: a
    /// carrier that does not batch ignores it.
    fn batch_begin(&self) {}

    /// The pass that [`batch_begin`](Self::batch_begin) opened wrote its last frame (the writer
    /// calls it after the datagrams it handed over in the pass, and only if it handed some).
    /// Defaulted.
    fn batch_done(&self) {}
}

/// Where a sender's frames go: the carrier set on the slot, or else the slot it falls back on.
///
/// The node has one slot, its fixed route ([`NodeHandle::attach_carrier`]). A channel has one of
/// its own that falls back on the node's: empty, it is the node's carrier; given a ring
/// ([`RingOffered::carrier`]), the channel's frames go through that instead.
#[derive(Default)]
pub(crate) struct CarrierSlot {
    carrier: RwLock<Option<Arc<dyn Carrier>>>,
    /// Counts the carriers set on this slot (0: none yet).
    generation: AtomicU64,
    /// The slot this one falls back on.
    parent: Option<Arc<CarrierSlot>>,
}

impl CarrierSlot {
    /// A slot that is `parent`'s carrier until it is given one of its own.
    pub(crate) fn child_of(parent: &Arc<CarrierSlot>) -> CarrierSlot {
        CarrierSlot {
            carrier: RwLock::new(None),
            generation: AtomicU64::new(0),
            parent: Some(Arc::clone(parent)),
        }
    }

    /// The carrier, if one is attached.
    pub(crate) fn get(&self) -> Option<Arc<dyn Carrier>> {
        let own = self.carrier.read().clone();
        own.or_else(|| self.parent.as_ref().and_then(|parent| parent.get()))
    }

    /// Which carrier is attached: 0 for none, then another number for each carrier set here or on
    /// the slot it falls back on (the sum of the two counts: each only grows, so the sum is new
    /// whenever either moves, and it only ever compares for equality).
    pub(crate) fn generation(&self) -> u64 {
        let own = self.generation.load(Ordering::Acquire);
        own.wrapping_add(self.parent.as_ref().map_or(0, |p| p.generation()))
    }

    pub(crate) fn set(&self, carrier: Arc<dyn Carrier>) {
        *self.carrier.write() = Some(carrier);
        self.generation.fetch_add(1, Ordering::AcqRel);
    }

    /// Forget the carrier set on this slot (the channel is over and its ring closes with the last
    /// handle): the slot falls back on its parent, if it has one.
    #[cfg_attr(not(feature = "attach"), allow(dead_code))]
    pub(crate) fn clear(&self) {
        *self.carrier.write() = None;
        self.generation.fetch_add(1, Ordering::AcqRel);
    }

    /// Set `carrier` if the slot holds none of its own; `false` if it holds one already.
    pub(crate) fn set_if_empty(&self, carrier: Arc<dyn Carrier>) -> bool {
        let mut own = self.carrier.write();
        if own.is_some() {
            return false;
        }
        *own = Some(carrier);
        self.generation.fetch_add(1, Ordering::AcqRel);
        true
    }
}

impl NodeHandle {
    /// Install the carrier every channel frame of every channel is sent to: the node's fixed route
    /// until the forwarder's side table routes frames. A second call replaces the first.
    pub fn attach_carrier(&self, carrier: Arc<dyn Carrier>) {
        self.inner.chan.tx.carrier.set(carrier);
    }
}

/// The ring a sender offered, as the host reports it.
pub struct RingOffered {
    /// The 32-octet secret that gates the ring's attach: it travels inside the channel's sealed
    /// session record (`S_WRAP`, after the channel key), so only the session's audience can
    /// attach, and nowhere else in the session.
    pub secret: [u8; 32],
    /// The secret of the ring's relay slot: the forwarder that carries the ring's frames onward
    /// attaches with it. The heap never sends it anywhere; the host's own engine binding uses it.
    pub relay_secret: [u8; 32],
    /// The complete carrier of the ring, both classes, which every frame of the channel goes
    /// through (every receiver, local or behind a forwarder) in place of the node's fixed carrier.
    pub carrier: Arc<dyn Carrier>,
}

/// The ring an attached app made for a channel it writes itself
/// ([`CarrierHost::offer_delegated`]): both secrets, which the app sends the holder in `CHAN_OPEN`
/// and nowhere else, and the complete carrier every frame of the channel goes through. Dropping
/// the last handle on the carrier ends both lanes and closes the ring.
pub struct DelegatedOffered {
    /// The 32-octet audience secret: what a reader attaches to the ring with. The holder
    /// receives it in `CHAN_OPEN` (its local readers are given it in `READ_OPENED`, and a
    /// witnessing holder attaches with it).
    pub secret: [u8; 32],
    /// The 32-octet secret of the ring's relay slot: what the holder's host attaches the ring's
    /// relay slot with ([`CarrierHost::attach_relay`]) so the forwarder carries the frames
    /// onward. Sent to the holder in `CHAN_OPEN`, and nowhere else.
    pub relay_secret: [u8; 32],
    /// The complete carrier of the ring, both classes.
    pub carrier: Arc<dyn Carrier>,
}

impl fmt::Debug for DelegatedOffered {
    /// Never the secrets.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DelegatedOffered")
            .field("secret", &"[redacted]")
            .field("relay_secret", &"[redacted]")
            .finish_non_exhaustive()
    }
}

/// A ring a receiver attached to: the reader of both lanes and the ingress its frames are
/// delivered under.
pub struct RingAttached {
    /// Reads both lanes; dropping it leaves the ring.
    pub reader: Box<dyn RingReader>,
    /// The synthetic ingress (one per ring) that [`NodeHandle::deliver_frame`] takes for the
    /// frames read from it.
    pub ingress: u64,
}

impl fmt::Debug for RingOffered {
    /// Never the secrets.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RingOffered")
            .field("secret", &"[redacted]")
            .field("relay_secret", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for RingAttached {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RingAttached")
            .field("ingress", &self.ingress)
            .finish_non_exhaustive()
    }
}

/// A ring bound at the host's forwarder as the relay reader of a ring an attached app made
/// ([`CarrierHost::attach_relay`]). **Dropping it unbinds the ring.** It holds what the host needs
/// to do that (a guard of its own making); the heap never reads inside.
pub struct RelayBound {
    _bound: Box<dyn std::any::Any + Send + Sync>,
}

impl RelayBound {
    /// A binding that is undone when `guard` is dropped.
    pub fn new(guard: impl std::any::Any + Send + Sync) -> RelayBound {
        RelayBound {
            _bound: Box::new(guard),
        }
    }
}

impl fmt::Debug for RelayBound {
    /// Never what the host holds inside.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayBound").finish_non_exhaustive()
    }
}

/// A **relay ring** the host made for a channel the holder's local readers read
/// ([`CarrierHost::offer_relay_ring`]): the audience secret that gates the readers' attach, and a
/// guard. **Dropping it closes the ring and removes the pinned route at the host's forwarder**:
/// the holder keeps one for each channel with a local reader and drops it with the last reader.
pub struct RelayRingOffered {
    /// The 32-octet audience secret of the ring: it travels to the attached reader in `READ_OPENED`
    /// (`H_RING`), and nowhere else.
    pub secret: [u8; 32],
    _ring: Box<dyn std::any::Any + Send + Sync>,
}

impl RelayRingOffered {
    /// A relay ring with audience secret `secret`, closed when `guard` is dropped.
    pub fn new(secret: [u8; 32], guard: impl std::any::Any + Send + Sync) -> RelayRingOffered {
        RelayRingOffered {
            secret,
            _ring: Box::new(guard),
        }
    }
}

impl fmt::Debug for RelayRingOffered {
    /// Never the secret.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayRingOffered")
            .field("secret", &"[redacted]")
            .finish_non_exhaustive()
    }
}

/// What a ring's reader yields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RingItem {
    /// One whole frame.
    Frame(Bytes),
    /// `missed` frames of this lane were lost (a lap, or the reader was demoted); `why` says so.
    /// The next `Frame` follows the gap in order. The node tells every `Items` of the channel
    /// `Lagged`.
    Gap {
        /// The frames of the lane that were lost.
        missed: u64,
        /// The cause, for the log.
        why: String,
    },
    /// The lane ended: the writer left (`clean`: with its end of stream; not clean: it died).
    /// Both lanes end together, and the node asks the sender again.
    End {
        /// The writer wrote its end of stream.
        clean: bool,
    },
}

/// A reader of a ring's two lanes. It takes `&self` so that the node reads the lanes from two
/// tasks at once; the host keeps its own per-lane state behind it.
pub trait RingReader: Send + Sync {
    /// The next frame of the lossy datagram lane; waits. After [`RingItem::End`] it answers `End`.
    fn recv_datagram(&self) -> CarrierFuture<'_, RingItem>;

    /// The next frame of the reliable stream lane; waits. **Taking the next one is the back
    /// pressure**: the node calls it again only after the previous frame was accepted by its
    /// pipeline (`deliver_frame` returned), so a reader that is slow holds the cursor and the
    /// writer waits.
    fn recv_stream(&self) -> CarrierFuture<'_, RingItem>;
}

/// Why a host did not offer or attach a ring.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RingRefused {
    /// No ring of that name is served on this host (the sender is on another host, or has ended):
    /// use the link carriers.
    NotHere,
    /// The ring's owner and the host do not share the ring's secret: the session record the secret
    /// came from is not this ring's.
    Refused,
    /// The ring's owner declined this reader (another user, no free reader slot): the text is the
    /// owner's reason, verbatim.
    Declined(String),
    /// The host cannot run a ring now; the text says why and what to do.
    Unavailable(String),
}

impl RingRefused {
    /// What the caller can do about it: `NotHere` is a sender on another host (use the link
    /// carriers: [`FixRequest`](NextStep::FixRequest)); `Refused` a session that may be old (ask
    /// again: [`RetryLater`](NextStep::RetryLater)); `Declined` is the owner's word
    /// ([`AskOwner`](NextStep::AskOwner) when the text names the owner, the user or a permission,
    /// else [`RetryLater`](NextStep::RetryLater)); `Unavailable` is the host's to fix
    /// ([`FixLocal`](NextStep::FixLocal)).
    pub fn next(&self) -> NextStep {
        match self {
            RingRefused::NotHere => NextStep::FixRequest,
            RingRefused::Refused => NextStep::RetryLater,
            RingRefused::Declined(text) => {
                let text = text.to_ascii_lowercase();
                if ["owner", "uid", "user", "permission", "denied"]
                    .iter()
                    .any(|word| text.contains(word))
                {
                    NextStep::AskOwner
                } else {
                    NextStep::RetryLater
                }
            }
            RingRefused::Unavailable(_) => NextStep::FixLocal,
        }
    }
}

impl fmt::Display for RingRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RingRefused::NotHere => f.write_str(
                "no such ring is served on this host: the sender is on another host, or has ended",
            ),
            RingRefused::Refused => f.write_str(
                "the ring's owner does not share this secret: the session may be old, ask again",
            ),
            // The owner's words and the host's are another program's text, and reach a person:
            // cleaned here, where every consumer takes them from (`text::words`).
            RingRefused::Declined(why) => write!(
                f,
                "the ring's owner declined this reader: {}",
                crate::text::words(why)
            ),
            RingRefused::Unavailable(why) => write!(
                f,
                "this host cannot run a ring now: {}",
                crate::text::words(why)
            ),
        }
    }
}

/// What a host that can run same-host **rings** gives a node, beside its [`Carrier`]s
/// (docs/specs/channel.md, the ring carrier). `ndn-heap` cannot depend on the faces that implement
/// a ring (`ndn-face-shm`'s `RingFace`, in `ndn-ext`), so the host does: the sender asks it to
/// **offer** a ring for a channel and lists it in the session's `S_CARRIER` (kind 5); a receiver on
/// the same host asks it to **attach**, with the secret from the sealed session, and reads both of
/// the ring's lanes itself.
///
/// A ring name is `<sender>/32=chan/32=ring/<channel id, 8 octets>`, unique per channel
/// ([`ring_name`](crate::wire::ring_name)).
pub trait CarrierHost: Send + Sync {
    /// Create the ring pair `ring` (datagram frames up to `frame_max` octets; the host clamps to
    /// its own limit), serve its control socket, bind it at the host's engine for the route `route`
    /// (the channel id, which the session Data's route label carries) if the host has one, and
    /// return the secrets and a complete carrier. Called once per channel, on the first admitted
    /// ask, before the channel's first welcome frame.
    fn offer_ring(
        &self,
        ring: &Name,
        route: u64,
        frame_max: usize,
    ) -> CarrierFuture<'_, Result<RingOffered, RingRefused>>;

    /// Attach to the ring `ring` with `secret` iff it is served on this host
    /// ([`RingRefused::NotHere`] otherwise, at once): a receive-only reader of both lanes the node
    /// reads itself. No face is added to the node's forwarder.
    fn attach_ring(
        &self,
        ring: &Name,
        secret: [u8; 32],
    ) -> CarrierFuture<'_, Result<RingAttached, RingRefused>>;

    /// [`Self::attach_ring`] as **the holder's own witness** of an attached app's ring
    /// (SHAPES-RING §6.5): the holder reads the ring to hash its frames, and is no receiver. A
    /// host whose ring owner counts attaches as receivers that came (the welcome gate, §4.3)
    /// must not count this one: otherwise the first remote receiver's welcome is written before
    /// its route is up, and dropped. The default is `attach_ring` (a host with no such count
    /// need not tell the two apart).
    fn attach_witness(
        &self,
        ring: &Name,
        secret: [u8; 32],
    ) -> CarrierFuture<'_, Result<RingAttached, RingRefused>> {
        self.attach_ring(ring, secret)
    }

    /// Bind the ring `ring`, which an **attached app made** (it is the ring's owner; this host
    /// serves its control socket or an equivalent), at this host's forwarder as the ring's
    /// **relay reader**: attach to the ring's relay slot, proving `secret` (the ring's audience
    /// secret: the owner's handshake runs on it first, whatever role is asked for) and then
    /// `relay_secret` (the app's, never the audience's), and route its frames by `route`, the
    /// channel id, so the forwarder carries the frames of both lanes onward to the receivers on
    /// other devices and fans them to those on this one. Both secrets are what the app sent in
    /// `CHAN_OPEN`. The holder calls it once per delegated channel, at `CHAN_OPEN` (SHAPES-RING
    /// §6.2, §5.2), and keeps the returned [`RelayBound`]: **dropping it unbinds** the ring (the
    /// forwarder's route and the relay slot go, as `ring-detach` does), which the holder does when
    /// the channel is closed, ended or its connection lost.
    ///
    /// A host MUST refuse, as `attach` does: [`RingRefused::NotHere`] when no such ring is served
    /// here, [`RingRefused::Refused`] for a wrong audience secret, [`RingRefused::Declined`] when
    /// the ring's owner declines the relay (another user, a wrong relay secret, the relay slot
    /// taken: the owner's words), [`RingRefused::Unavailable`] when it has no forwarder to bind at
    /// or its ring budget is spent. It never waits past the ring-attach bound of 1 s.
    ///
    /// The default answers `Unavailable`: a host that does not implement it cannot carry the
    /// frames of a ring it did not make itself, so a holder over it refuses `CHAN_OPEN` and says
    /// so (`ndn-ring-host`'s `RingHost` implements it).
    fn attach_relay(
        &self,
        ring: &Name,
        secret: [u8; 32],
        relay_secret: [u8; 32],
        route: u64,
    ) -> CarrierFuture<'_, Result<RelayBound, RingRefused>> {
        let _ = (ring, secret, relay_secret, route);
        Box::pin(async {
            Err(RingRefused::Unavailable(
                "this host cannot bind a ring made by an attached app: its CarrierHost does not \
                 implement attach_relay (attach as the ring's relay reader with the app's relay \
                 secret and route = the channel id, so the forwarder carries the frames onward); \
                 use a host that does (ndn-ring-host's RingHost with delegated rings), or have \
                 the app write with put and emit in its own process instead"
                    .into(),
            ))
        })
    }

    /// Make the ring pair of a channel **an attached app writes itself** (R9, SHAPES-RING §6.2):
    /// the APP's host runs this, in the app's process, before the app asks the holder for a
    /// channel (`CHAN_OPEN`), so the ring is named, and its secrets are made, before the channel
    /// has an id. What the host MUST do:
    ///
    /// * create the ring pair `ring` (datagram frames up to `frame_max` octets, which the host
    ///   clamps to its own limit: [`DelegatedOffered::carrier`] says what it took), with two
    ///   fresh random secrets of 32 octets, the **audience** secret (what a reader attaches
    ///   with: [`CarrierHost::attach_ring`]) and the **relay** secret (what the forwarder that
    ///   carries the ring onward attaches its relay slot with: [`CarrierHost::attach_relay`] on
    ///   the holder's host), and serve the ring's control socket (or its equivalent) so that
    ///   those two attaches find the ring;
    /// * bind **no engine**: the app holds no connection to a forwarder. It does not route the
    ///   ring by any channel id (it has none yet) and leaves the **relay slot free** for the
    ///   holder's `attach_relay`, which binds it at the holder's forwarder with the channel id as
    ///   its route. [`Carrier::receiver_added`] on the returned carrier says which channel
    ///   (`channel`, the id the holder issued) a welcome is queued for: the host's welcome gate
    ///   (SHAPES-RING §4.3) waits for an audience reader to attach or for the relay slot's `keeps`
    ///   word to move, as [`CarrierHost::offer_ring`]'s carrier does;
    /// * return the secrets and a **complete [`Carrier`]**: both classes, every frame of the
    ///   channel goes through it (the datagram class to lane `D`, the stream class to lane `S`);
    /// * end both lanes (`EOS`: a reader sees the ring's end, which the holder's local readers
    ///   tell as `READ_END { SenderGone }`) and close the ring, its socket and its descriptors,
    ///   when the **last handle on the carrier is dropped**: the app drops it when the holder
    ///   ends the channel, when the app closes the channel, and when the holder is lost
    ///   (SHAPES-RING §6.8). Until then the ring is the channel's;
    /// * refuse as [`CarrierHost::offer_ring`] does: [`RingRefused::Unavailable`] when the host
    ///   cannot run a ring (not Linux, no shared memory, its budget of descriptors or capacity
    ///   spent), saying what to change; never wait past 1 s.
    ///
    /// The default answers `Unavailable` and says what to implement: an app over a host that does
    /// not implement it cannot emit through the holder (`Heap::emit` answers `Local`,
    /// `FixLocal`) and writes with `put`, or holds the node in its own process
    /// (`ndn-ring-host`'s `RingHost` implements it).
    fn offer_delegated(
        &self,
        ring: &Name,
        frame_max: usize,
    ) -> CarrierFuture<'_, Result<DelegatedOffered, RingRefused>> {
        let _ = (ring, frame_max);
        Box::pin(async {
            Err(RingRefused::Unavailable(
                "this host cannot make the ring of a channel an attached app writes: its \
                 CarrierHost does not implement offer_delegated (create the ring pair the app \
                 names with an audience secret and a relay secret of 32 random octets each, \
                 serve its control socket, bind no engine and leave the relay slot free for \
                 the holder, and return a carrier whose drop ends both lanes and closes the \
                 ring); use a host that does (ndn-ring-host's RingHost with delegated rings), \
                 or write with put, or hold the node in this process"
                    .into(),
            ))
        })
    }

    /// Make a **relay ring** for the channel `route` of a remote sender, which the holder's local
    /// readers (attached apps) read (SHAPES-RING §6.6, §5.4): a ring pair named `ring` whose
    /// **writer is this host's forwarder**, not the sender, with the audience secret returned.
    /// The host adds the ring's writer face and installs the **pinned route**
    /// (`SideTable::install_pinned(route, source, writer face)`): the frames the forwarder
    /// receives for the channel `route` are fanned into the ring's datagram lane and, through the
    /// source lane's wait for room (`side_room_for`), into its stream lane. `source` is the face
    /// the channel's session Data arrived over, which the host reads from its forwarder's route for
    /// `route`: the holder calls this **after** the session is installed, so the Data has passed
    /// the forwarder and the route is there.
    ///
    /// `frame_max` is the datagram frame the session names. The holder calls it once per channel,
    /// when the first local reader reads it, and keeps the returned [`RelayRingOffered`] for as
    /// long as any local reader does: **dropping it closes the ring and removes the pinned route**.
    /// Readers attach to the ring with [`CarrierHost::attach_ring`]'s contract (the audience
    /// secret, 31 audience slots: a 32nd reader is `Declined`).
    ///
    /// A host MUST refuse as `offer_ring` does: [`RingRefused::Unavailable`] when it has no
    /// forwarder to install the route at, no route for `route` exists, or its ring budget is spent.
    /// It never waits past 1 s.
    ///
    /// The default answers `Unavailable`: a host that does not implement it cannot carry a remote
    /// sender's frames to an attached app, so a holder over it refuses `READ_OPEN` of a remote
    /// sender and says so (`ndn-ring-host`'s `RingHost` implements it).
    fn offer_relay_ring(
        &self,
        ring: &Name,
        route: u64,
        frame_max: usize,
    ) -> CarrierFuture<'_, Result<RelayRingOffered, RingRefused>> {
        let _ = (ring, route, frame_max);
        Box::pin(async {
            Err(RingRefused::Unavailable(
                "this host cannot make a relay ring for an attached app's read of a remote \
                 sender: its CarrierHost does not implement offer_relay_ring (make a ring whose \
                 writer is the host's forwarder, with a random audience secret, and install the \
                 pinned route for the channel id so the forwarder fans the channel's frames \
                 into it; dropping the returned RelayRingOffered must close the ring and remove \
                 the route); use a host that does (ndn-ring-host's RingHost with delegated \
                 rings), or have the app read with get of the holder"
                    .into(),
            ))
        })
    }

    /// Bar the face the frames of the channel `route` arrive over at this host's forwarder, because
    /// an attached reader sent `EVIDENCE` that one of them was not the sender's (SHAPES-RING §6.6:
    /// the holder raises the `Alert` and bars the nearest face; the node has no forwarder API, so
    /// the host does what [`IngressBar::bar`](crate::IngressBar::bar) does for the frames the node
    /// takes itself: `side/quarantine` of the route's source face). Returns once the bar is asked
    /// for. Never waits past 1 s.
    ///
    /// The default answers `Unavailable`, which the holder logs once with these words: a host that
    /// does not implement it leaves the face unbarred (the alert is raised either way).
    fn bar_route(&self, route: u64) -> CarrierFuture<'_, Result<(), RingRefused>> {
        let _ = route;
        Box::pin(async {
            Err(RingRefused::Unavailable(
                "this host cannot bar the face a forged frame came over: its CarrierHost does \
                 not implement bar_route (quarantine the source face of the route for the \
                 channel id at the host's forwarder, as side/quarantine does); the alert was \
                 raised and nothing is barred: bar that link at the forwarder if it should be"
                    .into(),
            ))
        })
    }
}

impl NodeHandle {
    /// Give the node a host that can run rings (SHAPES-RING §4): its asks list the ring carrier
    /// (kind 5) and every channel it sends in a mode other than `Ask` is offered a ring through
    /// `host`, whose carrier then carries every frame of the channel. A second call replaces the
    /// first; channels already made keep the ring they have.
    pub fn attach_ring_host(&self, host: Arc<dyn CarrierHost>) {
        self.inner.chan.rings.attach_host(host);
    }
}

//! The seam: [`AttachLink`], the one thing an attached app and the holder talk through
//! (`SHAPES-ATTACH.md` §3).
//!
//! ndn-heap defines the trait and ndn-agent (the program that owns the socket, the rings and the
//! memfds) implements it. Nothing in this module names a socket, a pid's meaning or a file
//! descriptor: a [`Peer`] says who is on the other side, a [`Blob`] is octets that nobody can
//! change any more, and the link, not the codec, knows whether a record came with a blob.
//!
//! **What each call promises** (the link's obligations; the in-memory loopback of `test_kit`
//! keeps the same promises, and ndn-agent's link is tested against
//! the same list):
//!
//! * [`AttachLink::send`] awaits room in the ring ([`RING_SLOTS`] records, one record per slot,
//!   whatever its size); it is cancel safe (a dropped future wrote nothing, and once there is room
//!   the write has no await, so a record is never half written); a record over [`RECORD_MAX`] is
//!   a protocol violation that closes the link.
//! * [`AttachLink::try_send`] writes one record now or not at all, with no await: a ring with no
//!   free slot gives the record back ([`TrySend::Full`]); a lost link says so
//!   ([`TrySend::Lost`]). It is how a record that is ready goes straight into the link from the
//!   task that made it, when nothing is queued before it (R17).
//! * [`AttachLink::send_with_blob`] sends a record that names a blob and hands the blob over as
//!   one step: the pair is made in one critical section after both have room, so two senders can
//!   never exchange their blobs, and a dropped future leaves no blob without its record. At most
//!   [`BLOB_WINDOW`] blobs are in flight each way: the call waits for the receiver to have taken
//!   one.
//! * [`AttachLink::recv`] is cancel safe (a dropped future loses no record) and returns a blob iff
//!   the sender used `send_with_blob`. Before it returns the blob the link has checked it is
//!   sealed against writing and growing and is no larger than [`PAYLOAD_MAX`]; a blob that fails
//!   a check closes the link ([`LostWhy::Protocol`]). One reader at a time.
//! * [`AttachLink::close`] is idempotent and never blocks; [`AttachLink::closed`] resolves, for
//!   any loss, with the first cause.
//!
//! Deadlines belong to the caller, never to the link: a call that is not answered in time closes
//! the link with [`CloseWhy::Silent`].

use std::fmt;

use bytes::Bytes;

use crate::error::NextStep;

/// The most octets of a blob: the payload one entry carries, 64 MiB (heap.md §10.3). A link
/// checks the size of a blob against it before it maps the blob.
pub const PAYLOAD_MAX: u64 = crate::wire::PAYLOAD_MAX;

/// The most octets of one record: the ring's slot carries 131,088 octets, 16 of them the slot's
/// own header. A longer record is refused by the codec on both sides and by the link.
pub const RECORD_MAX: usize = 131_072;

/// The slots of a link's ring in each direction: a `send` waits while all are taken.
pub const RING_SLOTS: usize = 32;

/// The blobs in flight in each direction: a `send_with_blob` waits while this many are sent and
/// not yet taken by the receiver's `recv`.
pub const BLOB_WINDOW: usize = 8;

/// The future of [`AttachLink::send`] and [`AttachLink::send_with_blob`].
#[cfg(not(target_arch = "wasm32"))]
pub type SendFuture<'a> = futures::future::BoxFuture<'a, Result<(), LinkLost>>;
/// The future of [`AttachLink::send`] and [`AttachLink::send_with_blob`].
#[cfg(target_arch = "wasm32")]
pub type SendFuture<'a> = futures::future::LocalBoxFuture<'a, Result<(), LinkLost>>;

/// The future of [`AttachLink::recv`].
#[cfg(not(target_arch = "wasm32"))]
pub type RecvFuture<'a> = futures::future::BoxFuture<'a, Result<Received, LinkLost>>;
/// The future of [`AttachLink::recv`].
#[cfg(target_arch = "wasm32")]
pub type RecvFuture<'a> = futures::future::LocalBoxFuture<'a, Result<Received, LinkLost>>;

/// The future of [`AttachLink::closed`].
#[cfg(not(target_arch = "wasm32"))]
pub type ClosedFuture<'a> = futures::future::BoxFuture<'a, LinkLost>;
/// The future of [`AttachLink::closed`].
#[cfg(target_arch = "wasm32")]
pub type ClosedFuture<'a> = futures::future::LocalBoxFuture<'a, LinkLost>;

/// One ordered, reliable duplex of records between an attached app and the holder.
///
/// Dyn-compatible: both sides hold an `Arc<dyn AttachLink>`.
pub trait AttachLink: Send + Sync + 'static {
    /// Who is on the other side: what `AttachAuth` judges on the holder's side, the holder as the
    /// app sees it on the app's side. Fixed for the link's life.
    fn peer(&self) -> &Peer;

    /// Write one record (at most [`RECORD_MAX`] octets). Completes when the record is in the
    /// ring. Cancel safe: a dropped future wrote nothing.
    fn send(&self, record: Bytes) -> SendFuture<'_>;

    /// Write one record (at most [`RECORD_MAX`] octets) now, or write nothing: no await, so it is
    /// trivially cancel safe and never half writes. [`TrySend::Full`] gives the record back,
    /// unwritten, when the ring has no free slot; [`TrySend::Lost`] is the link's loss (a record
    /// over [`RECORD_MAX`] closes the link, as with `send`). It keeps the order of every record
    /// written before it by `send`, `send_with_blob` or `try_send`. It never waits for a lock
    /// held across an await.
    fn try_send(&self, record: Bytes) -> Result<(), TrySend>;

    /// Write one record that names a blob (`A_BLOB`) and hand over `blob`, as one step. The link
    /// makes the sealed, immutable blob (one copy at the sender, none at the receiver). Cancel
    /// safe.
    fn send_with_blob(&self, record: Bytes, blob: Bytes) -> SendFuture<'_>;

    /// The next record, with its blob when the sender sent one. Cancel safe; one reader at a
    /// time.
    ///
    /// **What a real link MUST do before it returns a blob** (any failure is
    /// [`LostWhy::Protocol`] and closes the link): take exactly one fd for a record flagged as
    /// carrying a blob and none for one that is not (extra fds are closed, and `MSG_CTRUNC` or
    /// more than `SCM_MAX_FD` fds is a fault); check the fd is a sealable memfd with all four
    /// seals `F_SEAL_WRITE`, `F_SEAL_SHRINK`, `F_SEAL_GROW`, `F_SEAL_SEAL` (not only
    /// `F_SEAL_FUTURE_WRITE`); check `fstat` size is at most [`PAYLOAD_MAX`] **before it maps**;
    /// map it `PROT_READ` only; enforce [`BLOB_WINDOW`] on its own side (not only by the
    /// sender's waiting); validate the slot header's blob flag (the link owns it); refuse a
    /// record over [`RECORD_MAX`] before allocating for it. [`Peer::claimed`] is a label, never
    /// proof. It builds the [`Blob`] with the `unsafe` [`Blob::new`], whose contract is exactly
    /// the seals above.
    fn recv(&self) -> RecvFuture<'_>;

    /// End the link now. Idempotent and never blocks; the peer sees [`LostWhy::PeerClosed`].
    fn close(&self, why: CloseWhy);

    /// Resolves when the link is lost, for any reason, with the first cause; every call resolves
    /// with the same loss.
    fn closed(&self) -> ClosedFuture<'_>;
}

/// A record the link read, with its blob when the sender sent one.
#[derive(Debug)]
pub struct Received {
    /// The record's octets, at most [`RECORD_MAX`].
    pub record: Bytes,
    /// The blob, present iff the sender used `send_with_blob`. The link has checked it.
    pub blob: Option<Blob>,
}

/// Why [`AttachLink::try_send`] wrote nothing.
#[derive(Debug)]
pub enum TrySend {
    /// The ring has no free slot now: the record comes back, unwritten. Queue it, and let the
    /// task that awaits `send` write it.
    Full(Bytes),
    /// The link is lost: nothing more is written.
    Lost(LinkLost),
}

/// Octets that nobody can change any more: the value a record names with `A_BLOB`.
///
/// ndn-heap defines the type because it cannot name a file descriptor or a mapping; the link
/// builds it from what it received (a sealed memfd mapped read-only, whose mapping is the
/// `owner`). It is read in place and turns into [`Bytes`] without a copy.
pub struct Blob {
    bytes: Bytes,
}

impl Blob {
    /// A blob over `owner`'s octets: the owner stays alive while any `Bytes` made of the blob
    /// does.
    ///
    /// # Safety
    ///
    /// The octets of `owner` **must never change while any clone of the blob lives**: the holder
    /// reads a value in place, hashes it and writes its pieces, and relies on reading the same
    /// octets each time. A real link satisfies it only with a mapping of a memfd that is
    /// sealed `F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL` (see
    /// [`AttachLink::recv`]), mapped `PROT_READ`; `F_SEAL_FUTURE_WRITE` alone leaves the
    /// sender's writable mapping working and does **not** satisfy it, and neither does a
    /// mapping of a file or a shared buffer the peer can write. A mapping that can shrink
    /// under the reader is a `SIGBUS`: a sealed one cannot.
    #[allow(unsafe_code)]
    pub unsafe fn new(owner: impl AsRef<[u8]> + Send + 'static) -> Blob {
        Blob {
            bytes: Bytes::from_owner(owner),
        }
    }

    /// The octets.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether the blob has no octets.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The octets, in place.
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    /// The octets as [`Bytes`], without a copy: the blob lives while any clone of it does.
    pub fn into_bytes(self) -> Bytes {
        self.bytes
    }
}

impl fmt::Debug for Blob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Blob({} octets)", self.bytes.len())
    }
}

/// Who is on the other side of a link, as its maker identified it. No pid or uid is a
/// capability here: the connection is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    /// The peer's user id, from the socket's credentials.
    pub uid: u32,
    /// The peer's process id, from the socket's credentials.
    pub pid: u32,
    /// The name the peer claims (`A_APP`); a label on plain Linux, not a proof.
    pub claimed: String,
    /// The Flatpak id of the peer's sandbox when it has one: it comes from the sandbox, not
    /// from the peer.
    pub flatpak: Option<String>,
}

/// Why a link ended, as the one that sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkLost {
    /// Why.
    pub why: LostWhy,
}

/// The cause of a loss.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LostWhy {
    /// The other side closed the link or went away (its socket reached end of file).
    PeerClosed,
    /// The link was closed because the other side did not answer in time.
    Silent,
    /// A record or a blob broke the link's rules; the text says which. The link is closed.
    Protocol(String),
    /// This side closed the link.
    Closed,
}

impl LinkLost {
    /// What to do about it: a silent peer is the local setup's to fix, every other loss is a
    /// reattach.
    pub fn next(&self) -> NextStep {
        match self.why {
            LostWhy::Silent => NextStep::FixLocal,
            LostWhy::PeerClosed | LostWhy::Protocol(_) | LostWhy::Closed => NextStep::RetryLater,
        }
    }
}

impl fmt::Display for LinkLost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.why {
            LostWhy::PeerClosed => f.write_str(
                "the other side of the link closed it or went away; reattach (try again later, \
                 when a holder is reachable)",
            ),
            LostWhy::Silent => f.write_str(
                "the other side of the link did not answer in time and the link was closed; \
                 close the program that hangs, or restart the agent",
            ),
            LostWhy::Protocol(why) => write!(
                f,
                "the link was closed because it broke the protocol ({why}); reattach, and report \
                 it if it happens again"
            ),
            LostWhy::Closed => f.write_str(
                "this side closed the link; reattach if the work is to go on (try again later)",
            ),
        }
    }
}

impl std::error::Error for LinkLost {}

/// Why [`AttachLink::close`] is called.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CloseWhy {
    /// Done: the work is over or the app said `BYE`.
    Normal,
    /// The other side did not answer in time (the holder's one second for an ordinary call, the
    /// stalled app's ten seconds).
    Silent,
    /// The other side broke the protocol: eight malformed records in a row, a flood, a blob
    /// that is not sealed. The text says which.
    Protocol(String),
}

impl CloseWhy {
    /// What the one that closes sees as the loss.
    pub fn lost(self) -> LinkLost {
        LinkLost {
            why: match self {
                CloseWhy::Normal => LostWhy::Closed,
                CloseWhy::Silent => LostWhy::Silent,
                CloseWhy::Protocol(why) => LostWhy::Protocol(why),
            },
        }
    }
}

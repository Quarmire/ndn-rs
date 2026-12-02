//! An in-memory [`AttachLink`] pair with fault injection, for the tests of every stage that talks
//! through the seam (the dispatcher, the attached node): no socket, no memfd, no ndn-agent.
//!
//! The loopback models what the seam promises (`SHAPES-ATTACH.md` §3.2) and no more:
//!
//! * a **32-slot ring** in each direction ([`RING_SLOTS`]): `send` waits while it is full;
//! * **cancel-safe** `send` and `recv`: room is taken with a semaphore (a dropped waiter holds
//!   nothing) and the write that follows has no await;
//! * **[`BLOB_WINDOW`] blobs in flight**: `send_with_blob` waits, before it takes a ring slot,
//!   for the receiver to have taken one; the record and its blob are one slot, so the pair
//!   cannot be torn;
//! * **loss**: a close by either side, or the drop of an end, ends both: the closer sees its
//!   own cause, the other side [`LostWhy::PeerClosed`], after reading what was sent before
//!   (the ring survives its writer); [`AttachLink::closed`] resolves with the first cause;
//! * **the receiver's checks** of a blob (§3.5 steps 1 to 3): a flagged record without a blob, a
//!   blob without a flagged record, a blob that is not sealed and a blob over [`PAYLOAD_MAX`]
//!   each close the link with [`LostWhy::Protocol`]. The size against `A_BLOB` is the codec's
//!   (`wire::open`), as in the real link.
//!
//! **Faults:** [`Loopback::drop_next_sends`] accepts records and loses them,
//! [`Loopback::stall_recv`] stops this end reading (the other end then meets back pressure),
//! [`Loopback::send_hostile`] writes what an honest link refuses to make.

use std::collections::VecDeque;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use bytes::Bytes;
use parking_lot::Mutex;
use tokio::sync::{Notify, Semaphore, SemaphorePermit, TryAcquireError, watch};

use super::link::{
    AttachLink, BLOB_WINDOW, Blob, CloseWhy, ClosedFuture, LinkLost, LostWhy, PAYLOAD_MAX, Peer,
    RECORD_MAX, RING_SLOTS, Received, RecvFuture, SendFuture, TrySend,
};

/// What a hostile writer puts in a slot: what an honest link never makes.
#[derive(Clone, Debug)]
pub enum HostileBlob {
    /// A flagged record whose blob is not sealed against writing and growing.
    Unsealed(Bytes),
    /// A flagged record with no blob at all.
    Missing,
    /// A blob with a record that is not flagged as carrying one.
    Extra(Bytes),
    /// A flagged record whose blob claims more than `PAYLOAD_MAX` octets.
    Oversize,
}

/// The blob as the receiving link finds it: the octets and what `fstat` and `F_GET_SEALS` say.
struct RawBlob {
    bytes: Bytes,
    size: u64,
    sealed: bool,
}

/// One ring slot: the record, the flag in its header and what came with it.
struct Slot {
    record: Bytes,
    flagged: bool,
    blob: Option<RawBlob>,
    /// Whether the slot holds one of the sender's blob-window places.
    windowed: bool,
}

/// One direction of the link.
struct Ring {
    queue: Mutex<VecDeque<Slot>>,
    room: Semaphore,
    window: Semaphore,
    ready: Notify,
}

impl Ring {
    fn new() -> Ring {
        Ring {
            queue: Mutex::new(VecDeque::new()),
            room: Semaphore::new(RING_SLOTS),
            window: Semaphore::new(BLOB_WINDOW),
            ready: Notify::new(),
        }
    }
}

/// What belongs to one end.
struct End {
    lost: watch::Sender<Option<LinkLost>>,
    stalled: AtomicBool,
    drop_next: AtomicUsize,
}

impl End {
    fn new() -> End {
        End {
            lost: watch::Sender::new(None),
            stalled: AtomicBool::new(false),
            drop_next: AtomicUsize::new(0),
        }
    }
}

/// Ring `i` is written by end `i` and read by the other.
struct Shared {
    rings: [Ring; 2],
    ends: [End; 2],
}

/// What a write puts in the slot.
enum Kind {
    Plain,
    Blob(Bytes),
    Hostile(HostileBlob),
}

/// One end of the in-memory link: an [`AttachLink`].
pub struct Loopback {
    shared: Arc<Shared>,
    me: usize,
    peer: Peer,
}

/// A linked pair, each end seeing a stand-in [`Peer`] of the other.
pub fn pair() -> (Loopback, Loopback) {
    let peer = |claimed: &str, pid| Peer {
        uid: 1000,
        pid,
        claimed: claimed.to_owned(),
        flatpak: None,
    };
    pair_with(peer("loopback-b", 2), peer("loopback-a", 1))
}

/// A linked pair: the first end's [`AttachLink::peer`] is `seen_by_a`, the second's `seen_by_b`.
pub fn pair_with(seen_by_a: Peer, seen_by_b: Peer) -> (Loopback, Loopback) {
    let shared = Arc::new(Shared {
        rings: [Ring::new(), Ring::new()],
        ends: [End::new(), End::new()],
    });
    (
        Loopback {
            shared: shared.clone(),
            me: 0,
            peer: seen_by_a,
        },
        Loopback {
            shared,
            me: 1,
            peer: seen_by_b,
        },
    )
}

impl Loopback {
    fn tx(&self) -> &Ring {
        &self.shared.rings[self.me]
    }

    fn rx(&self) -> &Ring {
        &self.shared.rings[1 - self.me]
    }

    fn end(&self) -> &End {
        &self.shared.ends[self.me]
    }

    fn lost_now(&self) -> Option<LinkLost> {
        self.end().lost.borrow().clone()
    }

    /// The loss this end has, or a plain close if the semaphores were closed before the cause
    /// was set (never observed: the cause is set first).
    fn gone(&self) -> LinkLost {
        self.lost_now().unwrap_or(LinkLost {
            why: LostWhy::Closed,
        })
    }

    /// End the link: `mine` is this end's cause unless it was lost already, the other end sees
    /// `PeerClosed`. Returns the cause this end has.
    fn lose(&self, mine: LostWhy) -> LinkLost {
        let set = |end: &End, why: LostWhy| {
            end.lost.send_if_modified(|v| {
                if v.is_some() {
                    return false;
                }
                *v = Some(LinkLost { why });
                true
            });
        };
        set(&self.shared.ends[self.me], mine);
        set(&self.shared.ends[1 - self.me], LostWhy::PeerClosed);
        for ring in &self.shared.rings {
            ring.room.close();
            ring.window.close();
            ring.ready.notify_one();
        }
        self.gone()
    }

    async fn deliver(&self, record: Bytes, kind: Kind) -> Result<(), LinkLost> {
        if let Some(lost) = self.lost_now() {
            return Err(lost);
        }
        if record.len() > RECORD_MAX {
            return Err(self.lose(LostWhy::Protocol(format!(
                "a record of {} octets is over RECORD_MAX ({RECORD_MAX})",
                record.len()
            ))));
        }
        if let Kind::Blob(blob) = &kind
            && blob.len() as u64 > PAYLOAD_MAX
        {
            return Err(self.lose(LostWhy::Protocol(format!(
                "a blob of {} octets is over PAYLOAD_MAX ({PAYLOAD_MAX})",
                blob.len()
            ))));
        }
        let ring = self.tx();
        let windowed = matches!(kind, Kind::Blob(_));
        // Room first for the blob window, then for the ring: a dropped waiter holds neither.
        let window = if windowed {
            Some(ring.window.acquire().await.map_err(|_| self.gone())?)
        } else {
            None
        };
        let room = ring.room.acquire().await.map_err(|_| self.gone())?;
        self.place(record, kind, room, window);
        Ok(())
    }

    /// `try_send`: the checks of `deliver`, and a slot only if one is free now.
    fn try_deliver(&self, record: Bytes) -> Result<(), TrySend> {
        if let Some(lost) = self.lost_now() {
            return Err(TrySend::Lost(lost));
        }
        if record.len() > RECORD_MAX {
            return Err(TrySend::Lost(self.lose(LostWhy::Protocol(format!(
                "a record of {} octets is over RECORD_MAX ({RECORD_MAX})",
                record.len()
            )))));
        }
        let room = match self.tx().room.try_acquire() {
            Ok(room) => room,
            Err(TryAcquireError::NoPermits) => return Err(TrySend::Full(record)),
            Err(TryAcquireError::Closed) => return Err(TrySend::Lost(self.gone())),
        };
        self.place(record, Kind::Plain, room, None);
        Ok(())
    }

    /// Write the slot whose places are taken. No await: the slot is written whole or not at all.
    fn place(
        &self,
        record: Bytes,
        kind: Kind,
        room: SemaphorePermit<'_>,
        window: Option<SemaphorePermit<'_>>,
    ) {
        let ring = self.tx();
        if self.end().drop_next.load(Ordering::Acquire) > 0
            && self
                .end()
                .drop_next
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
                .is_ok()
        {
            // Accepted and lost: the places are returned, as no slot holds them.
            return;
        }
        let slot = match kind {
            Kind::Plain => Slot {
                record,
                flagged: false,
                blob: None,
                windowed: false,
            },
            Kind::Blob(bytes) => Slot {
                record,
                flagged: true,
                blob: Some(RawBlob {
                    size: bytes.len() as u64,
                    bytes,
                    sealed: true,
                }),
                windowed: true,
            },
            Kind::Hostile(HostileBlob::Unsealed(bytes)) => Slot {
                record,
                flagged: true,
                blob: Some(RawBlob {
                    size: bytes.len() as u64,
                    bytes,
                    sealed: false,
                }),
                windowed: false,
            },
            Kind::Hostile(HostileBlob::Missing) => Slot {
                record,
                flagged: true,
                blob: None,
                windowed: false,
            },
            Kind::Hostile(HostileBlob::Extra(bytes)) => Slot {
                record,
                flagged: false,
                blob: Some(RawBlob {
                    size: bytes.len() as u64,
                    bytes,
                    sealed: true,
                }),
                windowed: false,
            },
            Kind::Hostile(HostileBlob::Oversize) => Slot {
                record,
                flagged: true,
                blob: Some(RawBlob {
                    bytes: Bytes::from_static(b"x"),
                    size: PAYLOAD_MAX + 1,
                    sealed: true,
                }),
                windowed: false,
            },
        };
        ring.queue.lock().push_back(slot);
        room.forget();
        if let Some(window) = window {
            window.forget();
        }
        ring.ready.notify_one();
    }

    async fn take(&self) -> Result<Received, LinkLost> {
        let ring = self.rx();
        loop {
            let mut notified = pin!(ring.ready.notified());
            notified.as_mut().enable();
            let lost = self.lost_now();
            // A peer that went away leaves what it sent; this side's own close ends the reading.
            if let Some(own) = lost.as_ref().filter(|l| l.why != LostWhy::PeerClosed) {
                return Err(own.clone());
            }
            if !self.end().stalled.load(Ordering::Acquire) {
                let slot = ring.queue.lock().pop_front();
                if let Some(slot) = slot {
                    ring.room.add_permits(1);
                    if slot.windowed {
                        ring.window.add_permits(1);
                    }
                    return self.check(slot);
                }
                if let Some(lost) = lost {
                    return Err(lost);
                }
            }
            notified.await;
        }
    }

    /// The receiving link's checks of a slot (§3.5 steps 1 to 3, less the size against
    /// `A_BLOB`, which is the codec's).
    /// (see [`blob_of`])
    fn check(&self, slot: Slot) -> Result<Received, LinkLost> {
        let bad = match (slot.flagged, &slot.blob) {
            (true, None) => {
                Some("the record is flagged as carrying a blob and no blob came with it")
            }
            (false, Some(_)) => {
                Some("a blob came with a record that is not flagged as carrying one")
            }
            (true, Some(blob)) if !blob.sealed => Some(
                "the blob is not sealed against writing and growing (F_SEAL_WRITE | F_SEAL_SHRINK \
                 | F_SEAL_GROW | F_SEAL_SEAL)",
            ),
            (true, Some(blob)) if blob.size > PAYLOAD_MAX => {
                Some("the blob claims more octets than PAYLOAD_MAX, checked before any mapping")
            }
            _ => None,
        };
        if let Some(why) = bad {
            return Err(self.lose(LostWhy::Protocol(why.to_owned())));
        }
        Ok(Received {
            record: slot.record,
            blob: slot.blob.map(|blob| blob_of(blob.bytes)),
        })
    }

    /// Make this end's next `n` sends succeed and vanish: the records are accepted and never
    /// arrive.
    pub fn drop_next_sends(&self, n: usize) {
        self.end().drop_next.store(n, Ordering::Release);
    }

    /// Stop (`true`) or resume (`false`) this end's reading: while stalled `recv` waits though
    /// records are queued, and the other end meets the ring's back pressure.
    pub fn stall_recv(&self, stalled: bool) {
        self.end().stalled.store(stalled, Ordering::Release);
        self.rx().ready.notify_one();
    }

    /// Write `record` with what an honest link never makes (see [`HostileBlob`]); the other end's
    /// `recv` finds it out and closes the link.
    pub async fn send_hostile(&self, record: Bytes, blob: HostileBlob) -> Result<(), LinkLost> {
        self.deliver(record, Kind::Hostile(blob)).await
    }
}

impl Drop for Loopback {
    fn drop(&mut self) {
        self.lose(LostWhy::Closed);
    }
}

impl AttachLink for Loopback {
    fn peer(&self) -> &Peer {
        &self.peer
    }

    fn send(&self, record: Bytes) -> SendFuture<'_> {
        Box::pin(self.deliver(record, Kind::Plain))
    }

    fn try_send(&self, record: Bytes) -> Result<(), TrySend> {
        self.try_deliver(record)
    }

    fn send_with_blob(&self, record: Bytes, blob: Bytes) -> SendFuture<'_> {
        Box::pin(self.deliver(record, Kind::Blob(blob)))
    }

    fn recv(&self) -> RecvFuture<'_> {
        Box::pin(self.take())
    }

    fn close(&self, why: CloseWhy) {
        self.lose(why.lost().why);
    }

    fn closed(&self) -> ClosedFuture<'_> {
        Box::pin(async move {
            let mut lost = self.end().lost.subscribe();
            match lost.wait_for(|v| v.is_some()).await {
                Ok(v) => v.clone().unwrap_or(LinkLost {
                    why: LostWhy::Closed,
                }),
                Err(_) => self.gone(),
            }
        })
    }
}

/// A [`Blob`] over memory nobody writes: what the loopback and the tests make where a real link
/// would map a sealed memfd. The one place this module meets the `unsafe` contract of
/// [`Blob::new`].
#[allow(unsafe_code)]
pub fn blob_of(owner: impl AsRef<[u8]> + Send + 'static) -> Blob {
    // SAFETY: the loopback's owners are heap memory (`Bytes`, `Vec`) that its senders gave away
    // and nobody writes: the octets never change.
    unsafe { Blob::new(owner) }
}

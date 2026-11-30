//! A node's rings (docs/specs/channel.md, the ring carrier; SHAPES-RING §4): the host that runs
//! them, the ring a sender offered for each of its channels, and what a receiver holds of the
//! rings it attached to.
//!
//! A node with a [`CarrierHost`] lists kind 5 in its asks and offers a ring for every channel it
//! sends but `Ask` (the host's carrier then carries every frame of the channel, to the receivers
//! on the host and, through the host's forwarder, to the others).
//!
//! # The sender
//!
//! The ring is offered once per channel, by the first ask the channel admits and before the
//! welcome is queued ([`NodeInner::chan_ring`]): its carrier takes the channel's place on the
//! node's fixed route, and its secret goes into the session's sealed wrap for the askers that list
//! kind 5. A host that cannot offer one leaves the channel on the fixed route.
//!
//! # The receiver
//!
//! A session that offers kind 5, on a node with a host, is attached to ([`NodeInner::chan_ring_attach`]):
//! two tasks read the ring's lanes and hand every frame to the node as the ring's ingress. A frame
//! is taken only after the one before was accepted, so a slow `Items` that blocks holds the
//! cursor and the writer waits; a gap the reader reports is told to the `Items`; a frame that
//! names another channel than the session's is malformed and dropped. The route is given up with
//! one `Unsub` and no `Keep` follows: the ring carries every class, so the forwarder's fan-out has
//! nothing left to hand this node. An attach that finds no such ring here (the sender is on
//! another host) is remembered for the session, which is then an ordinary route receiver; an
//! attach that fails otherwise is told as [`LiveEnd::NoPath`] with its cause; a ring that ends
//! makes the node ask the sender again at once.

use std::collections::HashMap;
use std::sync::{Arc, Weak};

use futures::future::{Either, select};
use ndn_foundation_types::Name;
use parking_lot::{Mutex, RwLock};
use tokio::sync::OnceCell;
use tokio_util::sync::{CancellationToken, DropGuard};
use zeroize::{Zeroize, Zeroizing};

use super::carrier::{Carrier, CarrierHost, RingAttached, RingItem, RingReader, RingRefused};
use super::channels::Admitted;
use super::hub::Counter;
use super::sessions::RecvSession;
use super::tx::FRAME_CAP;
use super::wire::{ChanAsk, ChannelMode, RingParams, carrier};
use crate::host::NodeHandle;
use crate::node::NodeInner;
use crate::rt::Instant;
use crate::wire::ring_name;

/// How long a session that found no ring is left on the route before an answer again (a
/// renewal) tries the ring once more. Liveness only: it decides nothing of who may attach.
pub(crate) const ELSEWHERE_FOR: std::time::Duration = std::time::Duration::from_secs(30);

/// How long the node keeps reading the second lane of a ring after the first one ended, before it
/// gives the ring up without it.
pub(crate) const LANE_END_WAIT: std::time::Duration = std::time::Duration::from_secs(3);

/// A ring the host offered for a channel, as the sender keeps it: its secret (zeroed when the
/// channel is dropped) and the carrier that writes to it.
pub(crate) struct Offered {
    secret: Zeroizing<[u8; 32]>,
    /// The ring's carrier: the channel's, in place of the node's fixed one.
    pub(crate) carrier: Arc<dyn Carrier>,
    /// What the session says of it (`S_CARRIER` kind 5).
    pub(crate) params: RingParams,
}

impl Offered {
    /// The secret that gates the ring's attach: sealed into the wrap, never sent otherwise.
    pub(crate) fn secret(&self) -> &[u8; 32] {
        &self.secret
    }
}

/// The ring of one channel: asked of the host once, by the first ask the channel admits. `None`
/// inside: the host offered none, and the channel stays on the fixed route.
pub(crate) type RingCell = OnceCell<Option<Arc<Offered>>>;

/// The identity of a session a ring carries: space, sender, mode, author slot.
type SessionWho = (Name, Name, ChannelMode, u16);

/// What a receiver holds of the ring of one session.
enum Held {
    /// Attached: dropping the guard stops both lane tasks and leaves the ring.
    Attached {
        /// Held for its drop alone.
        _stop: DropGuard,
        /// The session it carries.
        who: SessionWho,
    },
    /// No such ring here, or it ended, or the host cannot run rings now: a route receiver, until
    /// [`ELSEWHERE_FOR`] has passed and an answer comes again.
    Elsewhere { since: Instant },
    /// The attach failed for a reason that is not "elsewhere": the cause, and whether the
    /// `Items` were told.
    Failed { why: String, told: bool },
}

impl Held {
    /// A session left on the route as of now.
    fn elsewhere() -> Held {
        Held::Elsewhere {
            since: Instant::now(),
        }
    }
}

/// What was counted of rings.
#[derive(Default)]
pub(crate) struct RingStats {
    /// Rings the host offered for channels of this node.
    pub(crate) offered: Counter,
    /// Offers the host refused (the channel stays on the fixed route).
    pub(crate) offer_refused: Counter,
    /// Rings this node attached to as a receiver.
    pub(crate) attached: Counter,
    /// Attaches that found no such ring here (the sender is elsewhere).
    pub(crate) elsewhere: Counter,
    /// Attaches that failed otherwise.
    pub(crate) failed: Counter,
    /// Rings that ended under an attached receiver.
    pub(crate) ended: Counter,
    /// Gaps a ring's reader told.
    pub(crate) gaps: Counter,
    /// Frames of another channel than the ring's session, dropped as malformed.
    pub(crate) foreign: Counter,
}

/// What a node keeps of its rings.
#[derive(Default)]
pub(crate) struct Rings {
    host: RwLock<Option<Arc<dyn CarrierHost>>>,
    /// The rings this node attached to, by channel id.
    rx: Mutex<HashMap<u64, Held>>,
    /// One attach at a time: two asks of one channel in flight must find the first one's answer.
    attaching: tokio::sync::Mutex<()>,
    pub(crate) stats: RingStats,
}

impl Rings {
    /// Give the node a host; a second call replaces the first.
    pub(crate) fn attach_host(&self, host: Arc<dyn CarrierHost>) {
        *self.host.write() = Some(host);
    }

    /// The host, if one is attached.
    pub(crate) fn host(&self) -> Option<Arc<dyn CarrierHost>> {
        self.host.read().clone()
    }

    /// The carrier kinds an ask lists: the datagram, the stream and, iff the node has a host that
    /// can run rings and `frames` (the node takes the frames of the session itself: it is not
    /// held for attached readers alone, [`NodeInner::chan_reads_only`]), the ring.
    pub(crate) fn ask_carriers(&self, frames: bool) -> Vec<u8> {
        let mut kinds = vec![carrier::DATAGRAM, carrier::STREAM];
        if frames && self.host.read().is_some() {
            kinds.push(carrier::RING);
        }
        kinds
    }

    /// Whether channel `id` is carried by a ring this node attached to, or was refused one and is
    /// told so: either way no `Keep` is sent for it.
    pub(crate) fn carries(&self, id: u64) -> bool {
        matches!(
            self.rx.lock().get(&id),
            Some(Held::Attached { .. } | Held::Failed { .. })
        )
    }

    /// Forget the rings of the sessions `held` says are gone, but for the attached ones: a
    /// session ends with the sender's `END`, which comes before the ring's end of stream, and
    /// that end is what makes the node ask again. An attached ring is left when its session is
    /// let go ([`Self::forget`]), when its ring ends, or with the node.
    pub(crate) fn retain_sessions(&self, held: impl Fn(u64) -> bool) {
        self.rx
            .lock()
            .retain(|id, ring| matches!(ring, Held::Attached { .. }) || held(*id));
    }

    /// The attaches that failed whose `Items` were not told yet: `(channel id, cause)`.
    pub(crate) fn untold(&self) -> Vec<(u64, String)> {
        self.rx
            .lock()
            .iter()
            .filter_map(|(id, held)| match held {
                Held::Failed { why, told: false } => Some((*id, why.clone())),
                _ => None,
            })
            .collect()
    }

    fn told(&self, id: u64) {
        if let Some(Held::Failed { told, .. }) = self.rx.lock().get_mut(&id) {
            *told = true;
        }
    }

    fn state_is(&self, id: u64) -> Option<bool> {
        let mut rx = self.rx.lock();
        let held = rx.get(&id)?;
        match held {
            Held::Attached { .. } | Held::Failed { .. } => Some(true),
            // An answer again after [`ELSEWHERE_FOR`] (a renewal) tries the ring again: a
            // owner that was stalled for a moment does not leave the receiver on the route
            // for the session's life.
            Held::Elsewhere { since } if since.elapsed() >= ELSEWHERE_FOR => {
                rx.remove(&id);
                None
            }
            Held::Elsewhere { .. } => Some(false),
        }
    }

    fn put(&self, id: u64, held: Held) {
        self.rx.lock().insert(id, held);
    }

    /// The ring of channel `id` ended: it is not tried again for the session. The session's
    /// identity `(space, sender, mode, slot)` if it was attached (the first of its two lanes to
    /// end says so, and the second finds it done): it is asked again even when the session
    /// is gone (the sender's `END` comes before the ring's end of stream).
    fn ended(&self, id: u64) -> Option<SessionWho> {
        match self.rx.lock().insert(id, Held::elsewhere()) {
            Some(Held::Attached { who, .. }) => Some(who),
            _ => None,
        }
    }

    /// Make the `Elsewhere` of channel `id` as old as `by` more (a test stands for the passing of
    /// [`ELSEWHERE_FOR`]).
    #[cfg(test)]
    pub(crate) fn age_elsewhere(&self, id: u64, by: std::time::Duration) {
        if let Some(Held::Elsewhere { since }) = self.rx.lock().get_mut(&id) {
            *since = since.checked_sub(by).unwrap_or(*since);
        }
    }

    /// The session `id` was let go: its ring is left.
    pub(crate) fn forget(&self, id: u64) {
        self.rx.lock().remove(&id);
    }
}

/// What a failed attach says to the receiver: the host's words, and what to do.
fn attach_failed_text(sender: &Name, id: u64, why: &RingRefused) -> String {
    use crate::error::NextStep;
    let step = match why.next() {
        NextStep::AskOwner => {
            "ask the owner of the ring (the sender's user) to let this user read it"
        }
        NextStep::FixLocal => "fix this host's ring support, then ask again",
        NextStep::FixRequest => "use the link carriers",
        _ => "ask again",
    };
    format!(
        "no frame of {sender}'s channel {id:016x} can reach this device over its ring: the \
         session offers a ring on this host and the attach failed ({why}): {step}"
    )
}

impl NodeInner {
    /// The ring of the channel `admitted` names, asked of the host the first time and for the
    /// life of the channel: the secret and carrier of what the host offered, `None` for an `Ask`
    /// channel, a node with no host, or a host that offered none (the channel stays on the fixed
    /// route). Concurrent asks of a new channel wait for the one offer.
    pub(crate) async fn chan_ring(
        &self,
        ask: &ChanAsk,
        admitted: &Admitted,
    ) -> Option<Arc<Offered>> {
        if ask.mode == ChannelMode::Ask {
            return None;
        }
        self.chan_ring_for(admitted.id, admitted.slot, &admitted.ring)
            .await
    }

    /// [`Self::chan_ring`] of channel `id` in `slot` whose ring cell is `cell`: the holder's
    /// reading half asks it for the node's own channel when a local reader needs the origin ring
    /// before any receiver asked.
    pub(crate) async fn chan_ring_for(
        &self,
        id: u64,
        slot: u16,
        cell: &RingCell,
    ) -> Option<Arc<Offered>> {
        let host = self.chan.rings.host()?;
        let rings = &self.chan.rings;
        cell.get_or_init(|| async {
            let name = ring_name(&self.device, id, &[0; 8]);
            match host.offer_ring(&name, id, FRAME_CAP).await {
                Ok(mut offered) => {
                    // The relay slot's secret is the host's to use; nothing here sends it.
                    offered.relay_secret.zeroize();
                    rings.stats.offered.bump();
                    let secret = Zeroizing::new(offered.secret);
                    offered.secret.zeroize();
                    Some(Arc::new(Offered {
                        secret,
                        carrier: offered.carrier,
                        params: RingParams {
                            delegated: slot != 0,
                            ..RingParams::origin()
                        },
                    }))
                }
                Err(why) => {
                    rings.stats.offer_refused.bump();
                    tracing::warn!(
                        channel = id,
                        "the ring host offered no ring for a channel; it stays on the node's \
                         fixed route: {why}"
                    );
                    None
                }
            }
        })
        .await
        .clone()
    }

    /// `session` offers the ring `params` names, and its wrap held `secret`: attach to it if this
    /// node has a host. Returns whether a ring now carries the session (attached, or told it
    /// failed): the caller then sends no `Keep` for it; `false` is an ordinary route receiver.
    pub(crate) async fn chan_ring_attach(
        &self,
        session: &Arc<RecvSession>,
        params: RingParams,
        secret: Zeroizing<[u8; 32]>,
    ) -> bool {
        let rings = &self.chan.rings;
        let Some(host) = rings.host() else {
            return false;
        };
        let id = session.id();
        let _one_at_a_time = rings.attaching.lock().await;
        if let Some(carried) = rings.state_is(id) {
            // An answer again to a session a ring carries (a renewal, an announce-driven ask)
            // laid the route again at every forwarder on its way here: it is given up again.
            if carried {
                self.chan_route_unsub(id);
            }
            return carried;
        }
        let name = ring_name(session.sender(), id, &params.tag);
        match host.attach_ring(&name, *secret).await {
            Ok(attached) => {
                let guard = self.start_ring_readers(id, attached);
                rings.put(
                    id,
                    Held::Attached {
                        _stop: guard,
                        who: (
                            session.space().clone(),
                            session.sender().clone(),
                            session.mode(),
                            session.slot(),
                        ),
                    },
                );
                rings.stats.attached.bump();
                self.chan_route_unsub(id);
                true
            }
            Err(RingRefused::NotHere) => {
                rings.put(id, Held::elsewhere());
                rings.stats.elsewhere.bump();
                false
            }
            // A host that cannot run a ring here (no usable ring directory, a platform with no
            // rings) says nothing of where the sender is: it may well be remote, and the route
            // works. The session is an ordinary route receiver, and the cause is logged once.
            Err(RingRefused::Unavailable(why)) => {
                tracing::warn!(
                    channel = id,
                    "this node's ring host cannot attach to rings now ({why}): the session is \
                     received over the route"
                );
                rings.put(id, Held::elsewhere());
                rings.stats.elsewhere.bump();
                false
            }
            Err(why) => {
                rings.stats.failed.bump();
                let text = attach_failed_text(session.sender(), id, &why);
                tracing::warn!(channel = id, "{text}");
                rings.put(
                    id,
                    Held::Failed {
                        why: text.clone(),
                        told: false,
                    },
                );
                self.chan_route_unsub(id);
                if self
                    .chan
                    .rx
                    .tell_no_path(session.space(), session.mode(), id, text)
                {
                    rings.told(id);
                }
                true
            }
        }
    }

    /// One pass of the maintenance task: the rings of sessions that are gone are left (their lane
    /// tasks stop), and an attach that failed before any `Items` was there to be told is told as
    /// soon as one is. A session that ended (the sender's `END`) keeps its ring until the session
    /// is dropped: the ring's own end of stream follows the `END` and makes the node ask again.
    pub(crate) fn chan_ring_tick(&self) {
        let rings = &self.chan.rings;
        rings.retain_sessions(|id| self.chan.sessions.get(id).is_some());
        for (id, why) in rings.untold() {
            let Some(session) = self.chan.sessions.get(id) else {
                continue;
            };
            if self.chan.rx.wanted(session.space(), session.mode())
                && self
                    .chan
                    .rx
                    .tell_no_path(session.space(), session.mode(), id, why)
            {
                rings.told(id);
            }
        }
    }

    /// Start the two tasks that read `attached`'s lanes for channel `id`; the guard stops them.
    fn start_ring_readers(&self, id: u64, attached: RingAttached) -> DropGuard {
        let stop = CancellationToken::new();
        let ends = Arc::new(std::sync::atomic::AtomicU8::new(0));
        let reader: Arc<dyn RingReader> = Arc::from(attached.reader);
        for stream in [false, true] {
            self.tasks.spawn(read_lane(
                Arc::downgrade(&self.arc()),
                Arc::clone(&reader),
                stream,
                id,
                attached.ingress,
                stop.clone(),
                Arc::clone(&ends),
            ));
        }
        stop.drop_guard()
    }

    /// The ring of channel `id` ended under its reader (`clean`: the writer wrote its end of
    /// stream; else it died). It ends nothing: the session stays, the ring is not tried again
    /// for it, and the sender is asked again at once. The answer is the sender's new channel (a
    /// new id, with a ring of its own or none), or the same channel, which this node then
    /// receives over the route. Both lanes of a ring end together, and the node acts on the
    /// first.
    fn chan_ring_ended(&self, id: u64, clean: bool) {
        let rings = &self.chan.rings;
        // The other lane's task stops with the guard.
        let Some((space, sender, mode, slot)) = rings.ended(id) else {
            return;
        };
        rings.stats.ended.bump();
        tracing::debug!(
            channel = id,
            clean,
            "a ring ended under its reader: asking its sender again"
        );
        let node = self.arc();
        self.tasks.spawn(async move {
            match node.chan_ask_slot(&space, &sender, mode, Some(slot)).await {
                Ok(renewed) => {
                    node.chan_ask_siblings(&space, &sender, mode, &renewed.terms().slots);
                    // Nobody takes it any more: it is let go as an announce's would be.
                    node.chan_release_unwanted(&renewed);
                }
                Err(why) => {
                    tracing::debug!(%space, %sender, ?mode, slot, "asking again after a ring ended failed: {why}");
                }
            }
        });
    }
}

/// One lane of an attached ring, read until the ring ends, the session is gone or `stop` is
/// called. A frame is handed to the node and the next one is taken only once the node accepted
/// it: that is the back pressure.
async fn read_lane(
    node: Weak<NodeInner>,
    reader: Arc<dyn RingReader>,
    stream: bool,
    id: u64,
    ingress: u64,
    stop: CancellationToken,
    ends: Arc<std::sync::atomic::AtomicU8>,
) {
    loop {
        let item = {
            let read = async {
                if stream {
                    reader.recv_stream().await
                } else {
                    reader.recv_datagram().await
                }
            };
            futures::pin_mut!(read);
            let stopped = stop.cancelled();
            futures::pin_mut!(stopped);
            match select(stopped, read).await {
                Either::Left(_) => return,
                Either::Right((item, _)) => item,
            }
        };
        let Some(inner) = node.upgrade() else { return };
        match item {
            RingItem::Frame(frame) => {
                // A ring carries one channel: a frame that names another is malformed.
                if ndn_transport::side_header::SideHeader::parse(&frame)
                    .is_ok_and(|header| header.id() != id)
                {
                    inner.chan.rings.stats.foreign.bump();
                    tracing::warn!(
                        channel = id,
                        "a frame of another channel came over this channel's ring: dropped as malformed"
                    );
                    continue;
                }
                let delivery = NodeHandle { inner }.deliver_frame(frame, ingress).await;
                if matches!(delivery, super::rx::Delivery::Ended(_)) {
                    return;
                }
            }
            RingItem::Gap { missed, why } => {
                inner.chan.rings.stats.gaps.bump();
                tracing::debug!(
                    channel = id,
                    missed,
                    "a ring lane lost frames to this reader: {why}"
                );
                inner.chan.rx.ring_gap(&inner.rx_node(), id, stream, missed);
            }
            RingItem::End { clean } => {
                // The lanes end together, but one may be behind the other: frames the other still
                // holds (the tail of a `Reliable` run, the `END`, the checkpoint that lists it)
                // are read to its own end before the ring is given up. If it does not end within
                // [`LANE_END_WAIT`] the node goes on without it.
                if ends.fetch_add(1, std::sync::atomic::Ordering::AcqRel) >= 1 {
                    inner.chan_ring_ended(id, clean);
                } else {
                    let node = Arc::downgrade(&inner);
                    inner.tasks.spawn(async move {
                        crate::rt::sleep(LANE_END_WAIT).await;
                        if let Some(inner) = node.upgrade() {
                            inner.chan_ring_ended(id, clean);
                        }
                    });
                }
                return;
            }
        }
    }
}

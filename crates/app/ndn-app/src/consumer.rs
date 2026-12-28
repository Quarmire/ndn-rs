#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;

#[cfg(not(target_arch = "wasm32"))]
use ndn_face::local::InProcHandle;
#[cfg(target_arch = "wasm32")]
use ndn_face_local::InProcHandle;
#[cfg(not(target_arch = "wasm32"))]
use ndn_ipc::ForwarderClient;
use ndn_packet::encode::InterestBuilder;
use ndn_packet::lp::{LpPacket, is_lp_packet};
use ndn_packet::{
    Data, Interest, MAX_PERSISTENT_LIFETIME_SECS, Name, PacketError, SubscriptionRequest,
};
use ndn_security::{SafeData, Unverified, Validator};

use crate::AppError;
use crate::rdr::sha256;

/// Verify a fetched `Data` against `validator` (when present) and return its
/// content bytes. With a validator the Data must authenticate (signature checked
/// against the pinned anchor) or this errors; without one, content is taken
/// as-is (integrity only). `None` when the Data carries no Content. The single
/// choke point both the unverified and verified RDR object paths route through.
/// Build and send one segment Interest for `versioned/seg=<seg>` (carrying the
/// forwarding hint, if any) directly on the connection — used by the windowed
/// segment-fetch pipeline. Registered on `replies` first, when the connection
/// correlates replies.
async fn send_segment_interest(
    conn: &dyn Connection,
    replies: Option<&Replies>,
    versioned: &Name,
    seg: u64,
    forwarding_hint: &[Name],
) -> Result<(), AppError> {
    let name = versioned.clone().append_segment(seg);
    if let Some(replies) = replies {
        replies.expect_name(name.clone(), false, false, DEFAULT_INTEREST_LIFETIME);
    }
    let mut b = InterestBuilder::new(name).lifetime(DEFAULT_INTEREST_LIFETIME);
    if !forwarding_hint.is_empty() {
        b = b.forwarding_hint(forwarding_hint.to_vec());
    }
    conn.send(b.build()).await
}

/// Where one fetch reads the replies to its Interests.
enum ReplySource<'a> {
    /// The connection routes each reply to the fetch whose Interest it answers
    /// ([`Connection::replies`]), so fetches sharing it never see each other's.
    Correlated(Replies),
    /// The connection has one receive queue: the fetch reads it and discards
    /// what does not answer its Interest. Correct only for its single reader.
    Shared(&'a dyn Connection),
}

impl<'a> ReplySource<'a> {
    /// The reply source for a fetch of `interest` on `conn`, with `interest`
    /// registered. Call before sending it.
    fn open(conn: &'a dyn Connection, interest: &Interest) -> Self {
        let source = Self::new(conn);
        if let Some(replies) = source.registry() {
            replies.expect(interest);
        }
        source
    }

    /// The reply source on `conn`, with nothing registered yet.
    fn new(conn: &'a dyn Connection) -> Self {
        match conn.replies() {
            Some(replies) => Self::Correlated(replies),
            None => Self::Shared(conn),
        }
    }

    /// Where to register each Interest before sending it; `None` for a
    /// shared queue, which needs no registration.
    fn registry(&self) -> Option<&Replies> {
        match self {
            Self::Correlated(replies) => Some(replies),
            Self::Shared(_) => None,
        }
    }

    /// The reply to the Interest identified by `expected` + `can_be_prefix`:
    /// its Data with LP local fields, or its Nack as [`AppError::Nacked`]
    /// ([`AppError::Refused`] when the forwarder refused the Data).
    /// `meta` reads the shared queue with [`Connection::recv_with_meta`] so an
    /// in-process face's ingress face id is kept.
    async fn answer(
        &mut self,
        expected: &Name,
        can_be_prefix: bool,
        meta: bool,
    ) -> Result<(Data, LpInfo), AppError> {
        match self {
            Self::Correlated(replies) => match replies.recv().await {
                Some(Reply::Data(data, lp)) => Ok((data, lp)),
                Some(Reply::Nack(reason)) => Err(AppError::from_nack(reason)),
                None => Err(AppError::Closed),
            },
            Self::Shared(conn) => loop {
                let received = if meta {
                    conn.recv_with_meta().await
                } else {
                    conn.recv().await.map(|wire| (wire, LpInfo::default()))
                };
                let Some((reply, lp)) = received else {
                    return Err(AppError::Closed);
                };
                match judge_reply(expected, can_be_prefix, reply) {
                    ReplyVerdict::Ours(data) => return Ok((*data, lp)),
                    ReplyVerdict::Nacked(reason) => return Err(AppError::from_nack(reason)),
                    ReplyVerdict::Straggler => continue,
                }
            },
        }
    }

    /// The next reply in a segment pipeline fetching `versioned/<seg>`:
    /// `Some(Data(..))` for a segment Data, `Some(Refused(..))` when this
    /// host's forwarder refused a segment (a final refusal stops the fetch,
    /// one refused for now is retransmitted like a loss), `Some(Other)` for
    /// anything else (another Nack, a straggler) — the pipeline's retransmit
    /// recovers real loss — and `None` once the connection closed.
    async fn next_segment(&mut self, versioned: &Name) -> Option<SegmentReply> {
        match self {
            Self::Correlated(replies) => Some(match replies.recv().await? {
                Reply::Data(data, lp) => SegmentReply::Data(data, lp.congestion_mark.is_some()),
                Reply::Nack(reason) => match reason.and_then(|r| r.refusal()) {
                    Some(refusal) => SegmentReply::Refused(refusal),
                    None => SegmentReply::Other,
                },
            }),
            Self::Shared(conn) => {
                let wire = conn.recv().await?;
                // Peek the NDNLPv2 CongestionMark (early congestion signal)
                // before unwrapping.
                let marked = is_lp_packet(&wire)
                    && LpPacket::decode(wire.clone()).is_ok_and(|lp| lp.congestion_mark.is_some());
                let ours =
                    |name: &Name| name.len() == versioned.len() + 1 && name.has_prefix(versioned);
                Some(match decode_data_lp(wire.clone()) {
                    Ok(d) if ours(&d.name) => SegmentReply::Data(d, marked),
                    // A refusal of one of this pipeline's segment Interests.
                    Err(AppError::Refused { reason })
                        if interest_identity(&wire).is_ok_and(|i| ours(&i.name)) =>
                    {
                        SegmentReply::Refused(reason)
                    }
                    _ => SegmentReply::Other,
                })
            }
        }
    }
}

/// One reply off the face of a segment pipeline ([`ReplySource::next_segment`]).
// Not boxed: `Data` is the common case per segment; boxing would allocate on the hot path.
#[allow(clippy::large_enum_variant)]
enum SegmentReply {
    /// A segment Data, and whether it carried a congestion mark.
    Data(Data, bool),
    /// This host's forwarder refused a segment.
    Refused(ndn_packet::Refusal),
    /// Anything else.
    Other,
}

/// Whether an Interest may follow `named`, the name the answer to `asked`
/// points to (an object's versioned name in its metadata, a job's thunk).
/// Whoever answered chose it, and an Interest for a name under `/localhost`
/// or `/localhop` ([`Name::is_host_scoped`]) goes to this host's management
/// with whatever the consumer's connection may do there. So such a name is
/// followed only within the one that was asked, itself of this host; any
/// other may lead anywhere in the network.
pub fn check_followable(asked: &Name, named: &Name) -> Result<(), AppError> {
    if named.is_host_scoped() && !(asked.is_host_scoped() && named.has_prefix(asked)) {
        return Err(AppError::Protocol(format!(
            "the answer for {asked} points to {named}: a name under /localhost or /localhop is \
             this host's own, and is not followed from another"
        )));
    }
    Ok(())
}

async fn accept_content(
    data: Data,
    validator: Option<Arc<Validator>>,
) -> Result<Option<Bytes>, AppError> {
    match validator {
        Some(v) => {
            let safe = Unverified::new(data)
                .verify(&v)
                .await
                .map_err(|e| AppError::Unverified(e.to_string()))?;
            Ok(safe.data().content().map(|b| Bytes::copy_from_slice(b)))
        }
        None => Ok(data.content().map(|b| Bytes::copy_from_slice(b))),
    }
}
#[cfg(not(target_arch = "wasm32"))]
use crate::connection::IpcConnection;
use crate::connection::{Connection, InProcConnection, LpInfo};
use crate::demux::{Replies, Reply};

pub const DEFAULT_INTEREST_LIFETIME: Duration = Duration::from_millis(4000);

/// Local safety-net timeout for `fetch_*`. Set slightly above the
/// Interest lifetime to absorb forwarding and processing delay.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_millis(4500);

/// How long a fetch waits for a reply past its Interest's lifetime, for the
/// forwarding and processing delay of a reply sent just before it ended
/// (as [`InterestBuilder::build_with_timeout`] adds).
pub const REPLY_SLACK: Duration = Duration::from_millis(500);

/// The ceiling of the first pause before an Interest a forwarder or link Nacked with reason
/// `Congestion` is expressed again ([`Consumer::fetch_reexpressing`]): the Nack says the
/// Interest was dropped for rate, so a token of the limiter's bucket comes back soon (a limit
/// of 100 frames a second gives one every 10 ms). The pause is jittered between half of the
/// ceiling and the ceiling, well under the 250 ms a lost Interest waits.
pub const CONGESTION_PAUSE: Duration = Duration::from_millis(20);

/// The most one pause before expressing a congestion-Nacked Interest again lasts: the
/// ceiling doubles per Nack until it is this.
pub const CONGESTION_PAUSE_MAX: Duration = Duration::from_millis(160);

/// The most times one fetch expresses an Interest again after a `Congestion` Nack. The
/// pauses add up to at most 940 ms (20, 40, 80, then 160 ms five times), so a Nack that never
/// stops costs a fetch at most that, and the fetch then answers with the last Nack.
pub const CONGESTION_RETRIES: u32 = 8;

/// The pause before the `retry`-th (from 0) expression again of an Interest Nacked with
/// `Congestion`: half to all of [`CONGESTION_PAUSE`]·2^`retry`, at most
/// [`CONGESTION_PAUSE_MAX`]. The jitter is taken from the first Interest's nonce (a process
/// and a counter, so it differs between askers and asks) and the retry, never from a clock
/// or a random source: a virtual runtime runs the same.
pub fn congestion_pause(nonce: u32, retry: u32) -> Duration {
    let ceiling = CONGESTION_PAUSE
        .saturating_mul(1 << retry.min(8))
        .min(CONGESTION_PAUSE_MAX);
    let mixed = nonce
        .wrapping_add(retry.wrapping_mul(0x9E37_79B9))
        .wrapping_mul(0x85EB_CA6B);
    let fraction = mixed >> 16;
    ceiling / 2 + (ceiling / 2) * fraction / 0x1_0000
}

/// Per-Interest attempts for whole-object (RDR) fetches. Each metadata-discovery
/// and segment Interest is re-expressed up to this many times with back-off
/// before the fetch fails. Lossy/high-latency faces (connectionless named-radio
/// bearers — Wi-Fi Aware, BLE advertising) drop fragments and have multi-second
/// round-trips; a single one-shot Interest fails far too easily there. On a
/// healthy link the first attempt succeeds, so this costs nothing.
const OBJECT_FETCH_ATTEMPTS: u32 = 4;
/// Initial back-off between object-fetch retries (doubles each attempt).
const OBJECT_FETCH_BACKOFF: Duration = Duration::from_millis(300);

/// Consecutive *no-progress* stalls (each [`SEG_RECV_TIMEOUT`] long) before a
/// windowed fetch gives up. Counts only stalls with zero new segments delivered
/// — any arriving segment resets it — so a large transfer survives per-segment
/// loss (a single stuck segment retransmits each stall but doesn't abort the
/// whole object while others keep flowing), and only genuine silence
/// (~`SEG_MAX_STALLS` × 1.5s) ends it. (Previously a per-segment retransmit cap
/// aborted the whole object when ONE segment hit the cap — fatal for big files
/// over a lossy radio where an 8 KB Data is several NDNLP fragments.)
// Give-up budget = SEG_MAX_STALLS × SEG_RECV_TIMEOUT of *consecutive* no-progress
// time (any arriving segment resets it). Kept at ~18 s of tolerance so a brief
// Wi-Fi hiccup mid-transfer is ridden out, not aborted: when the per-stall
// timeout dropped 1500 ms → 400 ms (faster retransmit), this rose 12 → 45 to hold
// the same wall-clock tolerance (45 × 400 ms ≈ 18 s).
const SEG_MAX_STALLS: u32 = 45;
/// How long to wait for *any* segment Data before retransmitting the in-flight
/// window. Shorter than the Interest lifetime so a dropped segment is re-sent
/// promptly without stalling the whole transfer; on a healthy link Data arrives
/// far sooner, so this never fires spuriously.
// Loss-recovery floor: how long with NO segment arriving before the in-flight
// set is retransmitted. 1500 ms made each loss event cost a full 1.5 s of dead
// air (measured: 31 stalls ≈ 46 s of a 59 s transfer). Wi-Fi RTT (even with the
// producer-side seam round-trip) is tens of ms, so a far tighter floor recovers
// loss promptly; the bounded window keeps any spurious retransmit cheap.
const SEG_RECV_TIMEOUT: Duration = Duration::from_millis(400);

/// The most segments one object fetch takes (at 8 KB each, 128 GB). How many
/// an object has is its publisher's word, and a fetch keeps a flag for each:
/// a larger count is refused before any segment is asked for.
pub const MAX_OBJECT_SEGMENTS: u64 = 1 << 24;

/// The segments of an object in order, as one buffer.
fn joined(segments: std::collections::BTreeMap<u64, Bytes>) -> Bytes {
    let mut out = bytes::BytesMut::with_capacity(segments.values().map(Bytes::len).sum());
    for segment in segments.values() {
        out.extend_from_slice(segment);
    }
    out.freeze()
}

/// Where segment `seg` of an object in `seg_size`-byte segments goes in a file.
#[cfg(unix)]
fn file_offset(seg: u64, seg_size: u64) -> Result<u64, AppError> {
    seg.checked_mul(seg_size).ok_or_else(|| {
        AppError::Protocol(format!(
            "segment {seg} of {seg_size} bytes each lies past the end of any file"
        ))
    })
}

/// Which congestion-control strategy the object-fetch pipeline runs — the shared
/// [`ndn_transport::CongestionController`] variants. Default AIMD.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CongestionStrategy {
    /// AIMD with slow-start (the ndncatchunks `aimd` model).
    #[default]
    Aimd,
    /// CUBIC — more aggressive window growth on high bandwidth-delay paths.
    Cubic,
}

impl CongestionStrategy {
    /// Parse `"aimd"` / `"cubic"` (case-insensitive); `None` if unrecognized.
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "aimd" => Some(Self::Aimd),
            "cubic" => Some(Self::Cubic),
            _ => None,
        }
    }

    fn controller(self) -> ndn_transport::CongestionController {
        // Window sizing for the bulk fetch over the InfraTunnel UDP face. History:
        // unbounded slow-start (ssthresh=f64::MAX) overshot to ~214 segments and
        // burst-lost on 2.4 GHz with a serial per-segment producer (the old
        // RemoteSigner serve), so it was clamped hard to 32. That regime is gone —
        // bulk is now served off-seam from the engine CS (engine-signed, no
        // per-segment round-trip), the UDP socket has a 4 MB SO_RCVBUF, and the
        // path is a real Wi-Fi link. So the small clamp was the throughput ceiling
        // (window/RTT). Open it up: a higher ceiling with a slow-start threshold
        // partway, so AIMD ramps to ~128 quickly then grows gently in congestion
        // avoidance toward the cap and backs off multiplicatively on real loss —
        // adapting to the path instead of a fixed small window. `max_window`
        // (256×8 KB = 2 MB in flight) stays within the engine CS that buffers the
        // relay's ahead-of-demand segments.
        const MAX_WINDOW: f64 = 48.0;
        const SLOW_START_THRESH: f64 = 48.0;
        match self {
            Self::Aimd => ndn_transport::CongestionController::aimd()
                .with_max_window(MAX_WINDOW)
                .with_ssthresh(SLOW_START_THRESH),
            Self::Cubic => ndn_transport::CongestionController::cubic()
                .with_max_window(MAX_WINDOW)
                .with_ssthresh(SLOW_START_THRESH),
        }
    }
}

/// Express Interests and fetch `Data`. Most apps use [`Node`](crate::Node)
/// (`node.fetch` / `node.object`); reach for `Consumer` for a custom connection
/// or congestion strategy.
pub struct Consumer {
    conn: Arc<dyn Connection>,
    cc_strategy: CongestionStrategy,
}

impl Consumer {
    /// Use the `connect` / `from_handle` shortcuts when the connection
    /// shape is fixed; reach for this when wrapping a custom transport.
    pub fn new(conn: Arc<dyn Connection>) -> Self {
        Self {
            conn,
            cc_strategy: CongestionStrategy::default(),
        }
    }

    /// Begin a composable object fetch — the fluent replacement for the
    /// `fetch_object*` family. Chain `.verify()` / `.hint()` / `.progress()` then
    /// a terminal `.fetch()` / `.stream()` / `.to_file()`.
    pub fn object(self, name: impl Into<Name>) -> crate::object::ObjectFetch {
        crate::object::ObjectFetch::new(self, name.into())
    }

    /// Choose the congestion-control strategy for object fetches (default AIMD).
    pub fn with_congestion_strategy(mut self, strategy: CongestionStrategy) -> Self {
        self.cc_strategy = strategy;
        self
    }

    /// Set the congestion-control strategy on an existing consumer.
    pub fn set_congestion_strategy(&mut self, strategy: CongestionStrategy) {
        self.cc_strategy = strategy;
    }

    pub fn congestion_strategy(&self) -> CongestionStrategy {
        self.cc_strategy
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub async fn connect(socket: impl AsRef<Path>) -> Result<Self, AppError> {
        let client = ForwarderClient::connect(socket)
            .await
            .map_err(AppError::Connection)?;
        Ok(Self::new(Arc::new(IpcConnection::new(client))))
    }

    /// In-process handle for an embedded engine.
    pub fn from_handle(handle: InProcHandle) -> Self {
        Self::new(Arc::new(InProcConnection::new(handle)))
    }

    /// The low-level fetch: returns raw, **unverified** `Data`. It is the
    /// primitive the verified surfaces and segment reassembly build on — in
    /// application code reach for those instead:
    /// [`fetch_verified`](Self::fetch_verified) (validates → `SafeData`) when you
    /// have a `Validator`, or [`fetch_unverified`](Self::fetch_unverified) to make
    /// the lack of verification explicit and force a choice. For hop limit, app
    /// parameters, or forwarding hints use [`Self::fetch_with`].
    pub async fn fetch(&mut self, name: impl Into<Name>) -> Result<Data, AppError> {
        let wire = InterestBuilder::new(name)
            .lifetime(DEFAULT_INTEREST_LIFETIME)
            .build();
        self.fetch_wire(wire, DEFAULT_TIMEOUT).await
    }

    /// Sends an LP `NextHopFaceId` header so the forwarder skips FIB
    /// lookup and uses `face_id` directly. Caller keeps `face_id`
    /// valid — an unknown id is dropped. Over an embedded engine's connection
    /// this always holds; a daemon honours it only from a face that management
    /// allowed LocalFields, and else forwards by its routes.
    pub async fn fetch_on(
        &mut self,
        face_id: ndn_transport::FaceId,
        name: impl Into<Name>,
    ) -> Result<Data, AppError> {
        self.conn.may_pin();
        let wire = InterestBuilder::new(name)
            .lifetime(DEFAULT_INTEREST_LIFETIME)
            .pin_face(face_id.0)
            .build();
        self.fetch_wire(wire, DEFAULT_TIMEOUT).await
    }

    /// Full [`InterestBuilder`] control plus face pin; see
    /// [`Self::fetch_on`] for the common case.
    pub async fn fetch_with_on(
        &mut self,
        face_id: ndn_transport::FaceId,
        builder: InterestBuilder,
    ) -> Result<Data, AppError> {
        self.conn.may_pin();
        let (wire, timeout) = builder.pin_face(face_id.0).build_with_timeout();
        self.fetch_wire(wire, timeout).await
    }

    /// Local wait derives from the builder's Interest lifetime + 500 ms.
    pub async fn fetch_with(&mut self, builder: InterestBuilder) -> Result<Data, AppError> {
        let (wire, timeout) = builder.build_with_timeout();
        self.fetch_wire(wire, timeout).await
    }

    /// `timeout` should be at least the Interest lifetime encoded in
    /// `wire`. Returns [`AppError::Nacked`] on a forwarder Nack **for this
    /// Interest**, and [`AppError::Refused`] at once when this host's
    /// forwarder refused the Data that answered it.
    ///
    /// ## Pairing contract (NS-6a)
    ///
    /// The reply is paired to the sent Interest **by name** — exact, `CanBePrefix` descendant,
    /// implicit-digest, or parameters-digest, the Content-Store match rules — never by arrival
    /// order. Nacks are paired the same way, by the name of their enclosed Interest.
    ///
    /// Over a connection that correlates replies ([`Connection::replies`] — a
    /// [`DemuxConnection`](crate::DemuxConnection), which every [`Node`](crate::Node) uses), the
    /// Interest is registered on its own reply stream, so any number of fetches (from any number
    /// of `Consumer`s) can run concurrently on the connection and each receives exactly the reply
    /// that answers it; one Data matching several pending fetches satisfies them all.
    ///
    /// Over a bare connection the fetch reads its single receive queue: one outstanding
    /// Interest per `Consumer` (`&mut self` keeps fetches serial), and anything else landing on
    /// the face while waiting (typically a straggler reply to an earlier fetch that timed out
    /// client-side while its Interest was still pending in the PIT) is **discarded**, not
    /// mis-delivered: a late reply must never become the answer to the next question. (The NS-6
    /// field bug: arrival-order pairing let one reordered reply silently shift every subsequent
    /// fetch by one, and downstream a stale reply acked a fresh seq — a permanent hole.)
    pub async fn fetch_wire(&mut self, wire: Bytes, timeout: Duration) -> Result<Data, AppError> {
        // The sent Interest's matching identity (name + CanBePrefix), decoded up front so a
        // malformed wire fails loudly here instead of mispairing later.
        //
        // **Look inside an LP wrapper first.** `InterestBuilder::pin_face` — what
        // [`fetch_with_on`](Self::fetch_with_on) calls to steer an Interest out one face — encodes
        // NextHopFaceId, an NDNLPv2 field, so the wire it builds is an `LpPacket` (0x64) carrying
        // the Interest as its fragment. Decoding that as a bare Interest fails with
        // `UnknownPacketType(0x64)`, and because this runs *before* `conn.send`, the `?` returned
        // early and **nothing was ever transmitted** — `fetch_with_on` could not work for any
        // caller. Found through NLSR's Hello tests, whose neighbours stayed Inactive because every
        // Hello Interest died on this line.
        //
        // Only the pairing identity is unwrapped; `wire` is sent unchanged, because the LP header
        // is exactly what tells the forwarder which face to use.
        let interest = interest_identity(&wire).map_err(|e| AppError::Protocol(e.to_string()))?;
        let can_be_prefix = interest.selectors().can_be_prefix;
        let mut replies = ReplySource::open(self.conn.as_ref(), &interest);

        self.conn.send(wire).await?;

        crate::rt::timeout(
            timeout,
            replies.answer(&interest.name, can_be_prefix, false),
        )
        .await
        .map_err(|_| AppError::Timeout)?
        .map(|(data, _)| data)
    }

    /// Fetch one packet within `budget`, expressing its Interest again while
    /// it goes unanswered. The Interest `make` builds (the same name and
    /// selectors each time; the builder draws a fresh nonce per build) is
    /// expressed again once each gap of `gaps` passed since the previous
    /// one, as long as at least `min_left` of the budget is left after the
    /// gap — at most once per gap `gaps` yields. Every Interest carries the
    /// budget left as its lifetime and stays pending until the budget ends,
    /// so a late reply to an earlier one answers as well as a reply to the
    /// latest; the fetch waits [`REPLY_SLACK`] past the budget, as
    /// [`Self::fetch_with`] waits past the lifetime. A Nack or a refusal
    /// answers at once, as in [`Self::fetch_wire`] — except a Nack with reason
    /// [`Congestion`](ndn_packet::NackReason::Congestion), which says the Interest was
    /// dropped for rate and nothing more: it is expressed again after a jittered pause
    /// ([`congestion_pause`]: 10 to 20 ms, doubling to at most 160 ms) at most
    /// [`CONGESTION_RETRIES`] times (at most 940 ms of pauses in all) and only while
    /// `min_left` of the budget is left after the pause; when those end, the last
    /// Nack is the answer. Returns the Data and how many Interests were expressed
    /// for it: a round-trip sample is unambiguous only when that is 1.
    ///
    /// A lost Interest or Data then costs one gap, not the lifetime. A
    /// forwarder hands a fresh-nonce Interest from the same face on upstream
    /// once its retransmission-suppression window since its last forward
    /// passed (NFD `RetxSuppressionExponential`: 10 ms, doubling per
    /// forward, at most 250 ms); a shorter gap may be aggregated at the
    /// first hop and cost an Interest for nothing.
    ///
    /// Time is counted in the gaps waited, never read off a clock, so the
    /// fetch behaves the same on every runtime, a virtual one included.
    pub async fn fetch_reexpressing(
        &mut self,
        make: impl FnMut() -> InterestBuilder,
        budget: Duration,
        min_left: Duration,
        gaps: impl IntoIterator<Item = Duration>,
    ) -> Result<(Data, u32), AppError> {
        self.fetch_reexpressing_noting(make, budget, min_left, gaps, || {})
            .await
    }

    /// [`fetch_reexpressing`](Self::fetch_reexpressing), calling `on_congestion` each time an
    /// Interest is Nacked with reason `Congestion` and is about to be expressed again after
    /// its pause: what the caller learns of the path from it (a window to cut) the Nack says
    /// at once, where the count of Interests expressed cannot tell a re-expression the timer
    /// made from one a Nack did. The last Nack, the one a fetch ends with, is its error and
    /// does not call it.
    pub async fn fetch_reexpressing_noting(
        &mut self,
        mut make: impl FnMut() -> InterestBuilder,
        budget: Duration,
        min_left: Duration,
        gaps: impl IntoIterator<Item = Duration>,
        mut on_congestion: impl FnMut(),
    ) -> Result<(Data, u32), AppError> {
        let wire = make().lifetime(budget).build();
        let interest = interest_identity(&wire).map_err(|e| AppError::Protocol(e.to_string()))?;
        let sel = interest.selectors();
        let (can_be_prefix, must_be_fresh) = (sel.can_be_prefix, sel.must_be_fresh);
        let mut replies = ReplySource::open(self.conn.as_ref(), &interest);
        self.conn.send(wire).await?;
        let mut expressed = 1u32;
        let mut spent = Duration::ZERO;
        let mut gaps = gaps.into_iter();
        let nonce = interest.nonce().unwrap_or_default();
        let mut congested = 0u32;
        let mut gap = gaps
            .next()
            .filter(|g| budget.saturating_sub(spent + *g) >= min_left);
        loop {
            let wait = gap.unwrap_or(budget.saturating_sub(spent) + REPLY_SLACK);
            let reply =
                crate::rt::timeout(wait, replies.answer(&interest.name, can_be_prefix, false))
                    .await;
            match (reply, gap) {
                // The Interest was dropped for rate, not answered: ask again after a short
                // pause, as long as the retries and the lifetime allow it. The gap in
                // progress is not used up: the Interest it timed starts afresh.
                (
                    Ok(Err(AppError::Nacked {
                        reason: Some(ndn_packet::NackReason::Congestion),
                    })),
                    _,
                ) if congested < CONGESTION_RETRIES
                    && budget.saturating_sub(spent + congestion_pause(nonce, congested))
                        >= min_left =>
                {
                    on_congestion();
                    let pause = congestion_pause(nonce, congested);
                    crate::rt::sleep(pause).await;
                    spent += pause;
                    congested += 1;
                    gap = gap.filter(|g| budget.saturating_sub(spent + *g) >= min_left);
                    let left = budget - spent;
                    if let Some(registry) = replies.registry() {
                        registry.expect_name(
                            (*interest.name).clone(),
                            can_be_prefix,
                            must_be_fresh,
                            left,
                        );
                    }
                    self.conn.send(make().lifetime(left).build()).await?;
                    expressed += 1;
                }
                (Ok(reply), _) => return reply.map(|(data, _)| (data, expressed)),
                (Err(_), Some(waited)) => {
                    spent += waited;
                    let left = budget - spent;
                    if let Some(registry) = replies.registry() {
                        registry.expect_name(
                            (*interest.name).clone(),
                            can_be_prefix,
                            must_be_fresh,
                            left,
                        );
                    }
                    self.conn.send(make().lifetime(left).build()).await?;
                    expressed += 1;
                    gap = gaps
                        .next()
                        .filter(|g| budget.saturating_sub(spent + *g) >= min_left);
                }
                (Err(_), None) => return Err(AppError::Timeout),
            }
        }
    }

    /// Like [`fetch`](Self::fetch) but also returns the received Data's
    /// NDNLPv2 local fields ([`LpInfo`]) — the `getTag<IncomingFaceIdTag>()`
    /// equivalent. `incoming_face_id` is populated when the consumer face has
    /// LocalFields enabled (or, for an embedded app, always — via the in-proc
    /// source tag-bag).
    pub async fn fetch_with_meta(
        &mut self,
        name: impl Into<Name>,
    ) -> Result<(Data, LpInfo), AppError> {
        let expected = name.into();
        let wire = InterestBuilder::new(expected.clone())
            .lifetime(DEFAULT_INTEREST_LIFETIME)
            .build();
        let mut replies = ReplySource::new(self.conn.as_ref());
        if let Some(registry) = replies.registry() {
            registry.expect_name(expected.clone(), false, false, DEFAULT_INTEREST_LIFETIME);
        }
        self.conn.send(wire).await?;
        // Same pairing as `fetch_wire` (see its contract).
        crate::rt::timeout(DEFAULT_TIMEOUT, replies.answer(&expected, false, true))
            .await
            .map_err(|_| AppError::Timeout)?
    }

    /// Send without awaiting a reply; pairs with [`Self::recv_data`]
    /// for subscription-style flows where one Interest yields many
    /// Data packets. For one-shot fetches use [`Self::fetch_wire`].
    pub async fn send_raw(&self, wire: Bytes) -> Result<(), AppError> {
        self.conn.send(wire).await
    }

    /// Receive the next packet, LP-unwrapped and decoded as `Data`.
    /// Pairs with [`Self::send_raw`].
    pub async fn recv_data(&self) -> Result<Data, AppError> {
        let reply = self.conn.recv().await.ok_or(AppError::Closed)?;
        decode_data_lp(reply)
    }

    /// Receive the next packet as raw wire bytes, without LP-unwrapping or
    /// decoding. Used by [reflexive](crate::reflexive) flows that must tell a
    /// reverse Interest from the forward Data on the same face.
    pub async fn recv_raw(&self) -> Option<Bytes> {
        self.conn.recv().await
    }

    /// Subscribe to `prefix` with a **persistent Interest** — one Interest
    /// satisfied by many Data (`SubscriptionRequest` sub-TLV). Idle-cheap: the
    /// Interest pends in the PIT with no re-expression until its data-count /
    /// lifetime budget is spent, at which point [`Subscription::recv`]
    /// transparently re-expresses. The Zenoh-style streaming-downlink
    /// primitive; pair with a producer that streams Data under `prefix`.
    ///
    /// Borrows the consumer; the app face is dedicated to this stream while the
    /// `Subscription` lives — don't interleave `fetch`/`recv_data` on the same
    /// consumer. Re-subscribing (e.g. after the peer producer was down) reuses
    /// the same face: call `subscribe` again on the same consumer.
    pub async fn subscribe(
        &self,
        prefix: impl Into<Name>,
        opts: SubscribeOptions,
    ) -> Result<Subscription, AppError> {
        let mut sub = Subscription {
            conn: Arc::clone(&self.conn),
            prefix: prefix.into(),
            opts,
            remaining: 0,
            subscription_id: fresh_subscription_id(),
        };
        sub.express().await?;
        Ok(sub)
    }

    /// **The safe fetch.** Fetches and validates against `validator`, returning
    /// [`SafeData`] only for an *authenticated* packet. The recommended default
    /// whenever a trust schema applies.
    ///
    /// A `DigestSha256`-only packet (integrity, not identity) is rejected — a
    /// valid digest is not authentication. To accept integrity-only data on
    /// purpose, use `fetch_unverified(name).await?.verify_allowing_digest(...)`.
    pub async fn fetch_verified(
        &mut self,
        name: impl Into<Name>,
        validator: &Validator,
    ) -> Result<SafeData, AppError> {
        self.fetch_unverified(name)
            .await?
            .verify(validator)
            .await
            .map_err(|e| AppError::Unverified(e.to_string()))
    }

    /// Fetch a Data wrapped in [`Unverified<Data>`], forcing the caller to
    /// explicitly resolve it — `.verify(&validator)` for [`SafeData`] (the safe
    /// path), or `.trust_unchecked()` to accept it without verification on
    /// purpose (loud and greppable). The honest form of a raw [`fetch`](Self::fetch):
    /// you can't accidentally use unauthenticated data.
    pub async fn fetch_unverified(
        &mut self,
        name: impl Into<Name>,
    ) -> Result<Unverified<Data>, AppError> {
        Ok(Unverified::new(self.fetch(name).await?))
    }

    pub async fn get(&mut self, name: impl Into<Name>) -> Result<Bytes, AppError> {
        let data = self.fetch(name).await?;
        data.content()
            .map(|b| Bytes::copy_from_slice(b))
            .ok_or_else(|| AppError::Protocol("Data has no content".into()))
    }

    /// Sequential — a single [`Connection`] cannot correlate
    /// concurrent Interests to responses without PIT tokens. For true
    /// concurrency, use multiple `Consumer` instances and
    /// `tokio::join!`. Result order matches input.
    pub async fn fetch_all(&mut self, names: &[Name]) -> Vec<Result<Data, AppError>> {
        let mut results = Vec::with_capacity(names.len());
        for name in names {
            results.push(self.fetch(name.clone()).await);
        }
        results
    }

    /// Exponential back-off: `base_delay`, `2×base_delay`, … up to
    /// `max_attempts` total tries. A final refusal ([`AppError::Refused`]
    /// with [`Refusal::is_final`](ndn_packet::Refusal::is_final)) ends the
    /// retries at once; one refused for now (`unverifiable`) is retried like
    /// a timeout. To give the forwarder's certificate fetch a chance to
    /// answer in between, the back-off should reach past its back-off
    /// (`ndn_app::CERT_FETCH_TIMEOUT` twice, for the engine-backed fetcher).
    pub async fn fetch_with_retry(
        &mut self,
        name: impl Into<Name>,
        max_attempts: u32,
        base_delay: std::time::Duration,
    ) -> Result<Data, AppError> {
        let name = name.into();
        let mut delay = base_delay;
        let attempts = max_attempts.max(1);
        let mut last_err = AppError::Timeout;
        for attempt in 0..attempts {
            match self.fetch(name.clone()).await {
                Ok(data) => return Ok(data),
                Err(e @ AppError::Refused { reason }) if reason.is_final() => return Err(e),
                Err(e) => {
                    last_err = e;
                    if attempt + 1 < attempts {
                        crate::rt::sleep(delay).await;
                        delay *= 2;
                    }
                }
            }
        }
        Err(last_err)
    }

    /// RDR-style whole-object fetch. Issues `<name>/32=metadata` with
    /// `CanBePrefix` + `MustBeFresh`, decodes the resulting
    /// [`rdr::MetaData`](crate::rdr::MetaData) for the versioned
    /// prefix and `FinalBlockID`, then concatenates segments. Mirrors
    /// ndnd `std/object/client_consume.go:22`; pair with
    /// [`Producer::publish_object`](crate::Producer::publish_object).
    pub async fn fetch_object(&mut self, name: impl Into<Name>) -> Result<Bytes, AppError> {
        self.fetch_object_inner(name.into(), None, &[], |_, _| {})
            .await
    }

    /// Verified whole-object fetch — the **secure** RDR path: like
    /// [`fetch_object`](Self::fetch_object) but the metadata discovery Data AND
    /// every segment are verified against `validator` before their bytes are
    /// accepted, so the entire reassembled object is *authenticated*, not merely
    /// integrity-checked. Prefer [`VerifiedConsumer::fetch_object`] (the
    /// least-resistance safe verb); this exists so the raw consumer can do a
    /// verified object fetch too.
    #[deprecated(
        since = "0.1.0",
        note = "use `consumer.object(name).verify(v).fetch()`"
    )]
    pub async fn fetch_object_verified(
        &mut self,
        name: impl Into<Name>,
        validator: Arc<Validator>,
    ) -> Result<Bytes, AppError> {
        self.fetch_object_inner(name.into(), Some(validator), &[], |_, _| {})
            .await
    }

    /// Verified whole-object fetch steered by an NDNLPv2 **ForwardingHint** —
    /// like [`fetch_object_verified`](Self::fetch_object_verified) but every
    /// Interest (metadata discovery + each segment) carries `forwarding_hint`,
    /// so content named under a non-routable producer prefix is forwarded toward
    /// a routable delegation (e.g. `/ndn/node/<peerId>`) until it reaches the
    /// producer's region, where the hint is stripped and the Interest forwarded
    /// by name. The cross-peer fetch primitive for tap-to-share.
    #[deprecated(
        since = "0.1.0",
        note = "use `consumer.object(name).verify(v).hint([...]).fetch()`"
    )]
    pub async fn fetch_object_verified_hinted(
        &mut self,
        name: impl Into<Name>,
        validator: Arc<Validator>,
        forwarding_hint: &[Name],
    ) -> Result<Bytes, AppError> {
        self.fetch_object_inner(name.into(), Some(validator), forwarding_hint, |_, _| {})
            .await
    }

    /// Whole-object fetch with progress: `on_progress(received, total)` is
    /// called once with `(0, total)` as soon as the segment count is known, then
    /// after each segment lands. Drives a download progress bar.
    #[deprecated(
        since = "0.1.0",
        note = "use `consumer.object(name).verify(v).hint([...]).progress(cb).fetch()`"
    )]
    pub async fn fetch_object_verified_hinted_progress(
        &mut self,
        name: impl Into<Name>,
        validator: Arc<Validator>,
        forwarding_hint: &[Name],
        on_progress: impl FnMut(u64, u64),
    ) -> Result<Bytes, AppError> {
        self.fetch_object_inner(name.into(), Some(validator), forwarding_hint, on_progress)
            .await
    }

    async fn fetch_object_inner(
        &mut self,
        name: Name,
        validator: Option<Arc<Validator>>,
        forwarding_hint: &[Name],
        on_progress: impl FnMut(u64, u64),
    ) -> Result<Bytes, AppError> {
        let meta = self
            .fetch_metadata(&name, validator.clone(), forwarding_hint)
            .await?;
        let last_seg = meta.last_segment().ok_or_else(|| {
            AppError::Protocol("metadata FinalBlockID missing or unparseable".into())
        })?;

        // In-memory reassembly: the sink keeps each segment as it arrives,
        // joined in order once the window completes.
        let mut chunks = std::collections::BTreeMap::new();

        // FLIC manifest path: the (validated) metadata IS the signed manifest
        // root, so segments are served plain and authenticated by hash-match
        // against the listed SHA-256 — not by a per-segment signature. Pass no
        // per-segment validator; the manifest's one signature is the anchor.
        if let Some(hashes) = meta.segment_hashes.clone() {
            if (hashes.len() as u64).checked_sub(1) != Some(last_seg) {
                return Err(AppError::Protocol(format!(
                    "manifest lists {} hashes but the object's last segment is number {last_seg}",
                    hashes.len(),
                )));
            }
            self.fetch_segments_windowed(
                &meta.versioned_name,
                last_seg,
                None,
                forwarding_hint,
                |_| false,
                on_progress,
                |seg, bytes| {
                    let got = sha256(&bytes);
                    if got != hashes[seg as usize] {
                        return Err(AppError::Unverified(format!(
                            "segment {seg} hash does not match manifest"
                        )));
                    }
                    chunks.insert(seg, bytes);
                    Ok(())
                },
            )
            .await?;
            return Ok(joined(chunks));
        }

        self.fetch_segments_windowed(
            &meta.versioned_name,
            last_seg,
            validator,
            forwarding_hint,
            |_| false,
            on_progress,
            |seg, bytes| {
                chunks.insert(seg, bytes);
                Ok(())
            },
        )
        .await?;
        Ok(joined(chunks))
    }

    /// Streaming whole-object fetch: each segment's bytes are handed to
    /// `on_segment(seg_index, bytes)` as they arrive over the
    /// congestion-controlled windowed pipeline, so memory stays flat
    /// regardless of object size — the consumer counterpart to the producer's
    /// [`publish_object_from_file`](crate::Producer::publish_object_from_file).
    /// Cross-platform (no file/unix requirement).
    ///
    /// **Resume:** `already_have(seg)` returning `true` skips that segment (it
    /// is neither re-requested nor delivered to `on_segment`), so a transfer
    /// interrupted after persisting N segments continues from where it stopped
    /// instead of restarting at segment 0. Pass `|_| false` for a fresh fetch.
    ///
    /// `validator` authenticates every segment when present (the verified
    /// streaming path). Returns the object's producer-declared size in bytes
    /// (0 if unadvertised).
    pub async fn fetch_object_streaming(
        &mut self,
        name: impl Into<Name>,
        validator: Option<Arc<Validator>>,
        forwarding_hint: &[Name],
        already_have: impl Fn(u64) -> bool,
        on_progress: impl FnMut(u64, u64),
        on_segment: impl FnMut(u64, Bytes) -> Result<(), AppError>,
    ) -> Result<u64, AppError> {
        let name = name.into();
        let meta = self
            .fetch_metadata(&name, validator.clone(), forwarding_hint)
            .await?;
        let last_seg = meta.last_segment().ok_or_else(|| {
            AppError::Protocol("metadata FinalBlockID missing or unparseable".into())
        })?;
        self.fetch_segments_windowed(
            &meta.versioned_name,
            last_seg,
            validator,
            forwarding_hint,
            already_have,
            on_progress,
            on_segment,
        )
        .await?;
        Ok(meta.size.unwrap_or(0))
    }

    /// Simplest streaming fetch: hand each segment to `on_segment` as it
    /// arrives — no validation, no resume. See
    /// [`fetch_object_streaming`](Self::fetch_object_streaming) for the
    /// verified / resumable form.
    #[deprecated(
        since = "0.1.0",
        note = "use `consumer.object(name).stream(|_| false, on_segment)`"
    )]
    pub async fn fetch_object_into(
        &mut self,
        name: impl Into<Name>,
        on_segment: impl FnMut(u64, Bytes) -> Result<(), AppError>,
    ) -> Result<u64, AppError> {
        self.fetch_object_streaming(name, None, &[], |_| false, |_, _| {}, on_segment)
            .await
    }

    /// Fetch + decode the object's RDR `<name>/32=metadata` (generous lifetime +
    /// retries — the first and most failure-prone round-trip over a lossy radio).
    /// The versioned name it points to is one [`check_followable`] allows.
    async fn fetch_metadata(
        &mut self,
        name: &Name,
        validator: Option<Arc<Validator>>,
        forwarding_hint: &[Name],
    ) -> Result<crate::rdr::MetaData, AppError> {
        let meta_data = self
            .fetch_object_with_retry(|| {
                let mut b = InterestBuilder::new(crate::rdr::metadata_name(name))
                    .can_be_prefix()
                    .must_be_fresh()
                    .lifetime(DEFAULT_INTEREST_LIFETIME);
                if !forwarding_hint.is_empty() {
                    b = b.forwarding_hint(forwarding_hint.to_vec());
                }
                b
            })
            .await?;
        let meta_content = accept_content(meta_data, validator)
            .await?
            .ok_or_else(|| AppError::Protocol("metadata Data has no Content".into()))?;
        let meta = crate::rdr::MetaData::decode(meta_content)?;
        check_followable(name, &meta.versioned_name)?;
        Ok(meta)
    }

    /// Like [`fetch_object_verified_hinted`](Self::fetch_object_verified_hinted)
    /// but **streams** each verified segment to `file` at its byte offset
    /// (positioned writes) as it arrives, so an arbitrarily large object is
    /// received without ever holding it in memory. Returns the total bytes
    /// written. `on_progress(received, total)` drives a download bar.
    #[cfg(unix)]
    #[deprecated(
        since = "0.1.0",
        note = "use `consumer.object(name).verify(v).hint([...]).progress(cb).to_file(&file)`"
    )]
    pub async fn fetch_object_to_file_hinted_progress(
        &mut self,
        name: impl Into<Name>,
        validator: Arc<Validator>,
        forwarding_hint: &[Name],
        file: &std::fs::File,
        on_progress: impl FnMut(u64, u64),
    ) -> Result<u64, AppError> {
        use std::os::unix::fs::FileExt;
        let name = name.into();
        let meta = self
            .fetch_metadata(&name, Some(validator.clone()), forwarding_hint)
            .await?;
        let last_seg = meta.last_segment().ok_or_else(|| {
            AppError::Protocol("metadata FinalBlockID missing or unparseable".into())
        })?;
        let seg_size = meta.segment_size.unwrap_or(8192);
        self.fetch_segments_windowed(
            &meta.versioned_name,
            last_seg,
            Some(validator),
            forwarding_hint,
            |_| false,
            on_progress,
            |seg, bytes| {
                file.write_all_at(&bytes, file_offset(seg, seg_size)?)
                    .map_err(|e| AppError::Protocol(format!("write segment {seg}: {e}")))
            },
        )
        .await?;
        Ok(meta.size.unwrap_or(0))
    }

    /// Fetch segments `0..=last_seg` of `versioned` over a
    /// **congestion-controlled** pipeline driven by the shared
    /// [`ndn_transport::CongestionController`] (AIMD; the same controller
    /// ndn-iperf uses): the in-flight window grows on each acked segment and
    /// shrinks on a congestion signal (a stall/timeout or an NDNLPv2
    /// `CongestionMark`), so it self-tunes to the path instead of a fixed window. Each verified segment is
    /// handed to `sink` (reassemble in memory or stream to disk); out-of-order
    /// arrival is tolerated and a stall retransmits the in-flight set. The loop
    /// itself holds no payloads — only a per-segment `done` bitmap — so a
    /// streaming `sink` keeps memory flat regardless of object size. That
    /// bitmap is as long as the publisher says the object is, so a count past
    /// [`MAX_OBJECT_SEGMENTS`] is refused before it is made; a `sink` keeps
    /// what arrived, and reserves nothing for what is declared.
    #[allow(clippy::too_many_arguments)]
    async fn fetch_segments_windowed(
        &self,
        versioned: &Name,
        last_seg: u64,
        validator: Option<Arc<Validator>>,
        forwarding_hint: &[Name],
        already_have: impl Fn(u64) -> bool,
        mut on_progress: impl FnMut(u64, u64),
        mut sink: impl FnMut(u64, Bytes) -> Result<(), AppError>,
    ) -> Result<(), AppError> {
        use std::collections::{HashMap, HashSet};
        if last_seg >= MAX_OBJECT_SEGMENTS {
            return Err(AppError::Protocol(format!(
                "the publisher of {versioned} declares its last segment to be number {last_seg}: \
                 a fetch takes at most {MAX_OBJECT_SEGMENTS} segments; it is to be published in \
                 larger segments or as several objects"
            )));
        }
        let conn = Arc::clone(&self.conn);
        // Every segment Interest is registered here before it is sent, so a
        // concurrent fetch on the same connection never takes our segments
        // (nor we its).
        let mut source = ReplySource::new(conn.as_ref());
        let total = last_seg + 1;
        // Resume support: segments the caller already has are pre-marked done
        // and never re-fetched, so an interrupted transfer continues instead of
        // restarting at segment 0.
        let mut done: Vec<bool> = (0..total).map(already_have).collect();
        let mut received: u64 = done.iter().filter(|&&d| d).count() as u64;
        on_progress(received, total);
        let mut stalls: u32 = 0; // consecutive no-progress stalls; reset on any new segment
        // A segment refused for now (`unverifiable`) is retransmitted like a
        // loss; if the stall budget runs out while one is, the fetch ends
        // with that refusal rather than a bare timeout. Cleared on progress.
        let mut refused_for_now: Option<ndn_packet::Refusal> = None;
        // Diagnostics: distinguish loss (high retransmits) from a stuck window.
        let mut retransmits: u64 = 0;
        let mut total_stalls: u64 = 0;
        let mut max_window: usize = 0;
        // Per-step wall-clock accumulators. `verify` was the serial bottleneck on
        // this recv loop — Ed25519 verification is CPU-bound and ran inline, so the
        // loop couldn't drain the socket while verifying. We now offload each
        // segment's verify to the runtime (across cores natively / concurrently on
        // wasm) and only `sink` + the `done`/congestion bookkeeping stay on the
        // loop. `recv_wait` is then the path floor; `sink` is the disk write.
        let mut recv_wait = std::time::Duration::ZERO;
        let mut sink_t = std::time::Duration::ZERO;
        let mut max_outstanding: usize = 0;
        let fetch_start = std::time::Instant::now();
        let mut next_send: u64 = 0;
        let mut inflight: HashMap<u64, u32> = HashMap::new(); // seg -> attempts
        let mut verifying: HashSet<u64> = HashSet::new(); // recv'd, verify in flight
        let mut outstanding: usize = 0;
        // Cap the verify backlog (≈ held Data) regardless of how far recv races
        // ahead of verify. In practice never hit — parallel verify outruns the
        // radio — but it bounds memory if the path ever bursts.
        const MAX_OUTSTANDING_VERIFY: usize = 256;
        // Completed verifies report (seg, congestion_marked, verified-content).
        type VerifyDone = (u64, bool, Result<Option<Bytes>, AppError>);
        let (vtx, mut vrx) = tokio::sync::mpsc::unbounded_channel::<VerifyDone>();
        // Self-tuning pipeline depth — the shared congestion controller (also
        // used by ndn-iperf), per the consumer's chosen strategy, so the fetch
        // adapts to the path instead of a fixed window.
        let mut cc = self.cc_strategy.controller();
        let limit = |cc: &ndn_transport::CongestionController| (cc.window() as usize).max(1);

        // Prime the window to the initial cwnd, skipping already-have segments.
        while next_send < total && inflight.len() < limit(&cc) {
            if done[next_send as usize] {
                next_send += 1;
                continue;
            }
            send_segment_interest(
                conn.as_ref(),
                source.registry(),
                versioned,
                next_send,
                forwarding_hint,
            )
            .await?;
            inflight.insert(next_send, 1);
            next_send += 1;
        }

        // Apply one completed verify: write the bytes, mark done, advance the
        // congestion window. A verify *failure* fails the whole fetch — authenticity
        // is not optional. (Macro, not a closure, so it can borrow the loop's locals
        // mutably and `?`-return from the function.)
        macro_rules! apply_verified {
            ($seg:expr, $marked:expr, $res:expr) => {{
                outstanding -= 1;
                verifying.remove(&$seg);
                let bytes = $res?.unwrap_or_default();
                if !done[$seg as usize] {
                    let s0 = std::time::Instant::now();
                    sink($seg, bytes)?;
                    sink_t += s0.elapsed();
                    done[$seg as usize] = true;
                    received += 1;
                    stalls = 0; // progress — reset the no-progress stall budget
                    refused_for_now = None;
                    if $marked {
                        cc.on_congestion_mark();
                    } else {
                        cc.on_data();
                    }
                    on_progress(received, total);
                }
            }};
        }

        while received < total {
            // Apply verifies that finished since the last turn (non-blocking), so
            // `done`/`received` and the window advance promptly.
            while let Ok((seg, marked, res)) = vrx.try_recv() {
                apply_verified!(seg, marked, res);
            }
            if received >= total {
                break;
            }
            // Refill the window. A segment in flight on the wire OR in verify is
            // not re-requested (tracked by `inflight` / `verifying`).
            max_window = max_window.max(limit(&cc));
            while next_send < total && inflight.len() < limit(&cc) {
                if done[next_send as usize] || verifying.contains(&next_send) {
                    next_send += 1;
                    continue;
                }
                send_segment_interest(
                    conn.as_ref(),
                    source.registry(),
                    versioned,
                    next_send,
                    forwarding_hint,
                )
                .await?;
                inflight.insert(next_send, 1);
                next_send += 1;
            }

            let recv_t0 = std::time::Instant::now();
            let recv_res =
                crate::rt::timeout(SEG_RECV_TIMEOUT, source.next_segment(versioned)).await;
            recv_wait += recv_t0.elapsed();
            match recv_res {
                // Non-segment / Nack packets are ignored; the retransmit path
                // recovers any real loss.
                Ok(Some(SegmentReply::Other)) => continue,
                // A final refusal of a segment is refused again if asked
                // again: the object cannot be fetched.
                Ok(Some(SegmentReply::Refused(reason))) if reason.is_final() => {
                    return Err(AppError::Refused { reason });
                }
                // Refused for now: the stall path retransmits it, within the
                // same no-progress budget as a loss.
                Ok(Some(SegmentReply::Refused(reason))) => {
                    refused_for_now = Some(reason);
                    continue;
                }
                Ok(Some(SegmentReply::Data(data, marked))) => {
                    let Some(seg) = data.name.components().last().and_then(|c| c.as_segment())
                    else {
                        continue;
                    };
                    // A fresh, in-range segment is off the wire: take it out of the
                    // in-flight set and hand verification to the runtime so the loop
                    // can keep draining the socket. Duplicates (already done, or a
                    // verify already in flight) are dropped.
                    if seg < total && !done[seg as usize] && !verifying.contains(&seg) {
                        inflight.remove(&seg);
                        // Back-pressure: if the verify backlog is full, block on one
                        // completion before queueing more, bounding held memory.
                        if outstanding >= MAX_OUTSTANDING_VERIFY
                            && let Some((s, m, r)) = vrx.recv().await
                        {
                            apply_verified!(s, m, r);
                        }
                        verifying.insert(seg);
                        outstanding += 1;
                        max_outstanding = max_outstanding.max(outstanding);
                        let v = validator.clone();
                        let tx = vtx.clone();
                        crate::rt::spawn(async move {
                            let res = accept_content(data, v).await;
                            let _ = tx.send((seg, marked, res));
                        });
                    }
                }
                Ok(None) => return Err(AppError::Closed),
                Err(_elapsed) => {
                    // Nothing arrived this interval. If verifies are still in flight,
                    // that's progress, not a stall — wait for the next completion
                    // instead of retransmitting.
                    if outstanding > 0 {
                        if let Some((seg, marked, res)) = vrx.recv().await {
                            apply_verified!(seg, marked, res);
                        }
                        continue;
                    }
                    // Genuine stall = loss: back off, then retransmit everything in
                    // flight (deduped by the forwarder/CS; a late duplicate Data is
                    // dropped above). Give up only after SEG_MAX_STALLS *consecutive*
                    // no-progress stalls — any arriving segment resets `stalls` — so a
                    // big transfer survives per-segment loss and the tail keeps being
                    // retried as long as it makes headway.
                    cc.on_timeout();
                    if inflight.is_empty() {
                        return Err(AppError::Timeout);
                    }
                    stalls += 1;
                    total_stalls += 1;
                    if stalls >= SEG_MAX_STALLS {
                        return Err(refused_for_now
                            .map_or(AppError::Timeout, |reason| AppError::Refused { reason }));
                    }
                    for seg in inflight.keys().copied().collect::<Vec<_>>() {
                        *inflight.get_mut(&seg).expect("seg in inflight") += 1;
                        retransmits += 1;
                        send_segment_interest(
                            conn.as_ref(),
                            source.registry(),
                            versioned,
                            seg,
                            forwarding_hint,
                        )
                        .await?;
                    }
                }
            }
        }
        let elapsed_ms = fetch_start.elapsed().as_millis() as u64;
        tracing::debug!(
            target: "ndn_app::fetch",
            total, retransmits, total_stalls, max_window, max_outstanding,
            elapsed_ms,
            recv_wait_ms = recv_wait.as_millis() as u64,
            sink_ms = sink_t.as_millis() as u64,
            "windowed fetch done (verify off-loop across cores; recv_wait≈path floor)"
        );
        Ok(())
    }

    /// Issue an Interest built by `make` (rebuilt with a fresh nonce each try),
    /// re-expressing on timeout/Nack up to [`OBJECT_FETCH_ATTEMPTS`] times with
    /// exponential back-off. Resilience for the RDR fetch over lossy radios;
    /// a final refusal is not re-expressed, one refused for now
    /// (`unverifiable`) is, like a timeout.
    async fn fetch_object_with_retry(
        &mut self,
        mut make: impl FnMut() -> InterestBuilder,
    ) -> Result<Data, AppError> {
        let mut delay = OBJECT_FETCH_BACKOFF;
        let mut last_err = AppError::Timeout;
        for attempt in 0..OBJECT_FETCH_ATTEMPTS {
            let (wire, timeout) = make().build_with_timeout();
            match self.fetch_wire(wire, timeout).await {
                Ok(data) => return Ok(data),
                Err(e @ AppError::Refused { reason }) if reason.is_final() => return Err(e),
                Err(e) => {
                    last_err = e;
                    if attempt + 1 < OBJECT_FETCH_ATTEMPTS {
                        crate::rt::sleep(delay).await;
                        delay *= 2;
                    }
                }
            }
        }
        Err(last_err)
    }

    /// Companion to `Producer::publish_large`. Segment names are
    /// generic NameComponents holding ASCII-decimal indices
    /// (`/prefix/0`, `/prefix/1`, …); `/prefix/0`'s `FinalBlockId`
    /// fixes the total count.
    pub async fn fetch_segmented(&mut self, prefix: impl Into<Name>) -> Result<Bytes, AppError> {
        let prefix = prefix.into();

        let seg0_name = prefix.clone().append("0");
        let seg0 = self.fetch(seg0_name).await?;

        let last_seg = parse_final_block_id_seg(&seg0).unwrap_or(0);

        let seg0_content = seg0
            .content()
            .map(|b| Bytes::copy_from_slice(b))
            .unwrap_or_default();

        if last_seg == 0 {
            return Ok(seg0_content);
        }

        // Grown with what arrives: `last_seg` is only the publisher's word.
        let mut chunks = vec![seg0_content];
        for i in 1..=last_seg {
            let name = prefix.clone().append(i.to_string());
            let data = self.fetch(name).await?;
            chunks.push(
                data.content()
                    .map(|b| Bytes::copy_from_slice(b))
                    .unwrap_or_default(),
            );
        }

        let total: usize = chunks.iter().map(|c| c.len()).sum();
        let mut out = bytes::BytesMut::with_capacity(total);
        for chunk in chunks {
            out.extend_from_slice(&chunk);
        }
        Ok(out.freeze())
    }

    /// Alias for [`Self::fetch_verified`].
    pub async fn get_verified(
        &mut self,
        name: impl Into<Name>,
        validator: &ndn_security::Validator,
    ) -> Result<ndn_security::SafeData, AppError> {
        self.fetch_verified(name, validator).await
    }

    /// Decide trust **once** and get a consumer whose ordinary verbs are safe:
    /// [`VerifiedConsumer::fetch`] returns [`SafeData`], not raw `Data`. This is
    /// the recommended shape — configure a [`Validator`] up front (e.g.
    /// `keychain.validator()`) and you cannot then accidentally use unverified
    /// data. Drop back to the raw primitives with
    /// [`VerifiedConsumer::unverified`] when you mean to.
    pub fn verifying(self, validator: Validator) -> VerifiedConsumer {
        VerifiedConsumer {
            inner: self,
            validator: Arc::new(validator),
        }
    }
}

/// A `Consumer` that verifies every fetch against a pinned [`Validator`], so
/// the short verbs (`fetch`, `get`) return [`SafeData`] instead of raw `Data`.
/// Build one with [`Consumer::verifying`].
///
/// This is the safe path of least resistance: the obvious call is the verified
/// one. The unverified primitives remain reachable via [`unverified`](Self::unverified)
/// for the cases that genuinely need them (segment reassembly, deliberate
/// integrity-only acceptance).
pub struct VerifiedConsumer {
    inner: Consumer,
    validator: Arc<Validator>,
}

impl VerifiedConsumer {
    /// Fetch and verify against the pinned validator. Verification is not
    /// optional here — you get [`SafeData`] or an error.
    pub async fn fetch(&mut self, name: impl Into<Name>) -> Result<SafeData, AppError> {
        self.inner.fetch_verified(name, &self.validator).await
    }

    /// The pinned validator as a shared handle (cheap to clone).
    pub fn validator_arc(&self) -> Arc<Validator> {
        Arc::clone(&self.validator)
    }

    /// Verified content bytes (the [`fetch`](Self::fetch) payload).
    pub async fn get(&mut self, name: impl Into<Name>) -> Result<Bytes, AppError> {
        let safe = self.fetch(name).await?;
        safe.data()
            .content()
            .map(|b| Bytes::copy_from_slice(b))
            .ok_or_else(|| AppError::Protocol("Data has no content".into()))
    }

    /// Verified whole-object fetch — the secure RDR path. The metadata discovery
    /// Data and every segment are verified against the pinned validator before
    /// reassembly, so you get the object's bytes only if the *whole* object
    /// authenticates. The safe counterpart to [`Consumer::fetch_object`].
    pub async fn fetch_object(&mut self, name: impl Into<Name>) -> Result<Bytes, AppError> {
        #[allow(deprecated)] // the builder consumes Consumer by value; &mut self here
        self.inner
            .fetch_object_verified(name, Arc::clone(&self.validator))
            .await
    }

    /// The validator this consumer verifies against.
    pub fn validator(&self) -> &Validator {
        self.validator.as_ref()
    }

    /// Borrow the underlying raw `Consumer` for the unverified primitives
    /// (`fetch_object`, `fetch_unverified`, …). Reaching for this is the
    /// explicit "I am handling trust myself here" signal.
    pub fn unverified(&mut self) -> &mut Consumer {
        &mut self.inner
    }

    /// Drop the validator and recover the raw `Consumer`.
    pub fn into_inner(self) -> Consumer {
        self.inner
    }
}

/// LP-unwrap a received packet and decode it as `Data`, surfacing a Nack.
/// What one received frame is, relative to the Interest a fetch is waiting on.
enum ReplyVerdict {
    /// The Data that satisfies OUR Interest (name-matched).
    Ours(Box<Data>),
    /// A Nack whose enclosed Interest is OURS.
    Nacked(Option<ndn_packet::NackReason>),
    /// Not ours: a reply/Nack for some earlier, already-abandoned Interest (its client-side
    /// wait expired while the PIT entry lived on), or junk. Discarded — mis-delivering it is
    /// the NS-6 off-by-one.
    Straggler,
}

/// The Interest identity of an outbound wire, whether it is bare or LP-wrapped.
///
/// The mirror of [`judge_reply`]'s LP handling on the send side. A builder that sets any NDNLPv2
/// local field — today `pin_face` (NextHopFaceId), and anything added later — emits an `LpPacket`
/// whose fragment is the Interest, so a bare `Interest::decode` on the built wire is wrong for a
/// growing set of perfectly valid Interests. Unwrapping here keeps that a detail of encoding rather
/// than something every caller of `fetch_wire` has to know.
///
/// An LP frame that carries no fragment is a protocol error for this path: there is no Interest to
/// pair a reply against, so failing here beats sending something that can never be answered.
fn interest_identity(wire: &Bytes) -> Result<Interest, PacketError> {
    if is_lp_packet(wire) {
        let lp = LpPacket::decode(wire.clone())?;
        // 0x64 = LpPacket, per `ndn_packet::lp::is_lp_packet`; there is no exported constant.
        let fragment = lp.fragment.ok_or(PacketError::UnknownPacketType(0x64))?;
        return Interest::decode(fragment);
    }
    Interest::decode(wire.clone())
}

/// Classify one frame off the consumer face against the Interest identified by
/// `expected` (+ `can_be_prefix`). Nacks match by their enclosed Interest's name; an
/// unattributable Nack (no decodable enclosed Interest) is treated as a straggler — failing
/// slow (timeout) beats failing wrong.
fn judge_reply(expected: &Name, can_be_prefix: bool, reply: Bytes) -> ReplyVerdict {
    if is_lp_packet(&reply) {
        let Ok(lp) = LpPacket::decode(reply) else {
            return ReplyVerdict::Straggler;
        };
        if let Some(header) = lp.nack {
            let ours = lp
                .fragment
                .and_then(|f| Interest::decode(f).ok())
                .is_some_and(|i| *i.name == *expected);
            return if ours {
                ReplyVerdict::Nacked(header.reason)
            } else {
                tracing::debug!(%expected, "consumer: discarding straggler Nack");
                ReplyVerdict::Straggler
            };
        }
        let Some(fragment) = lp.fragment else {
            return ReplyVerdict::Straggler; // an idle/ack-only LP frame
        };
        return judge_data(expected, can_be_prefix, fragment);
    }
    judge_data(expected, can_be_prefix, reply)
}

fn judge_data(expected: &Name, can_be_prefix: bool, wire: Bytes) -> ReplyVerdict {
    let Ok(data) = Data::decode(wire) else {
        return ReplyVerdict::Straggler;
    };
    if data_matches(expected, can_be_prefix, &data) {
        ReplyVerdict::Ours(Box::new(data))
    } else {
        tracing::debug!(%expected, got = %data.name, "consumer: discarding straggler reply");
        ReplyVerdict::Straggler
    }
}

/// Does `data` satisfy an Interest for `expected` (+ `can_be_prefix`)? Mirrors the
/// Content-Store match rules (`LruCs::lookup`): a trailing `ImplicitSha256Digest` component
/// must verify against the Data wire; a trailing `ParametersSha256Digest` matches whether the
/// responder echoed it into the Data name or answered the bare name; `CanBePrefix` accepts any
/// descendant (or the name itself); otherwise exact equality.
pub(crate) fn data_matches(expected: &Name, can_be_prefix: bool, data: &Data) -> bool {
    let dname: &Name = &data.name;
    let comps = expected.components();
    let last_typ = comps.last().map(|c| c.typ);
    if last_typ == Some(ndn_packet::tlv_type::IMPLICIT_SHA256) {
        let bare = Name::from_components(comps[..comps.len() - 1].iter().cloned());
        return *dname == bare
            && comps.last().unwrap().value.as_ref() == data.implicit_digest().as_slice();
    }
    if last_typ == Some(ndn_packet::tlv_type::PARAMETERS_SHA256) {
        if dname == expected {
            return true;
        }
        let bare = Name::from_components(comps[..comps.len() - 1].iter().cloned());
        return *dname == bare;
    }
    if can_be_prefix {
        return dname.has_prefix(expected);
    }
    dname == expected
}

pub(crate) fn decode_data_lp(reply: Bytes) -> Result<Data, AppError> {
    if is_lp_packet(&reply)
        && let Ok(lp) = LpPacket::decode(reply.clone())
    {
        if let Some(header) = lp.nack {
            return Err(AppError::from_nack(header.reason));
        }
        if let Some(fragment) = lp.fragment {
            return Data::decode(fragment).map_err(|e| AppError::Protocol(e.to_string()));
        }
    }
    Data::decode(reply).map_err(|e| AppError::Protocol(e.to_string()))
}

/// Options for [`Consumer::subscribe`].
#[derive(Clone, Debug)]
pub struct SubscribeOptions {
    /// Data packets one persistent Interest may satisfy before the consumer
    /// re-expresses (the forwarder reaps the PIT entry once this is hit).
    pub max_data_count: u32,
    /// Persistent PIT lifetime; capped at [`MAX_PERSISTENT_LIFETIME_SECS`].
    pub lifetime: Duration,
    /// If no Data arrives within this window, the subscription re-expresses
    /// itself (fresh signature, same [`SubscriptionId`]). This is the trigger
    /// that recovers an upstream face flap the consumer cannot otherwise see
    /// (F15): the re-express re-establishes the broken upstream leg and splices
    /// the surviving budget. `None` disables it (re-express only on budget
    /// exhaustion).
    ///
    /// [`SubscriptionId`]: ndn_packet::SubscriptionRequest
    pub staleness: Option<Duration>,
}

impl Default for SubscribeOptions {
    fn default() -> Self {
        Self {
            max_data_count: 1024,
            lifetime: Duration::from_secs(600),
            staleness: Some(Duration::from_secs(30)),
        }
    }
}

/// A persistent-Interest subscription: one Interest satisfied by many Data.
/// Created by [`Consumer::subscribe`].
pub struct Subscription {
    conn: Arc<dyn Connection>,
    prefix: Name,
    opts: SubscribeOptions,
    /// Data packets the current persistent Interest may still satisfy.
    remaining: u32,
    /// Stable correlation handle reused on every re-expression so the
    /// forwarder can splice surviving budget after a face flap (F15).
    subscription_id: Bytes,
}

/// Mint a process-unique, stable SubscriptionId (16 bytes: start-timestamp ‖
/// monotonic counter). It is a correlation handle, not a secret — uniqueness,
/// not unpredictability, is what matters, so no CSPRNG dependency is needed.
fn fresh_subscription_id() -> Bytes {
    use portable_atomic::AtomicU64;
    use std::sync::atomic::Ordering;
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let t = web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut id = [0u8; 16];
    id[0..8].copy_from_slice(&t.to_be_bytes());
    id[8..16].copy_from_slice(&n.to_be_bytes());
    Bytes::copy_from_slice(&id)
}

/// Build the persistent Interest wire for `prefix` carrying a
/// `SubscriptionRequest` in ApplicationParameters (CanBePrefix + MustBeFresh).
///
/// **Signed** (`DigestSha256`, with anti-replay `SignatureNonce`/`SignatureTime`):
/// the forwarder only installs *true* persistence (one Interest → many Data) for
/// a validated, signed subscription Interest — an unsigned one degrades to
/// one-shot (`ndn-engine` `check_persistent`). DigestSha256 keys no identity; a
/// trust-schema-bearing deployment can swap in a real signer.
fn build_persistent_interest(
    prefix: &Name,
    opts: &SubscribeOptions,
    subscription_id: &Bytes,
) -> Bytes {
    let secs = (opts.lifetime.as_secs() as u32).min(MAX_PERSISTENT_LIFETIME_SECS);
    let sr = SubscriptionRequest {
        version: 1,
        max_data_count: opts.max_data_count,
        max_lifetime_secs: secs,
        subscription_id: Some(subscription_id.clone()),
    };
    InterestBuilder::new(prefix.clone())
        .can_be_prefix()
        .must_be_fresh()
        .lifetime(opts.lifetime)
        .app_parameters(sr.encode().to_vec())
        .sign_digest_sha256()
}

impl Subscription {
    async fn express(&mut self) -> Result<(), AppError> {
        self.conn
            .send(build_persistent_interest(
                &self.prefix,
                &self.opts,
                &self.subscription_id,
            ))
            .await?;
        self.remaining = self.opts.max_data_count.max(1);
        Ok(())
    }

    /// Next streamed Data. Re-expresses the persistent Interest automatically
    /// once the data-count budget is exhausted, and — when `opts.staleness` is
    /// set — also if no Data arrives within that window, so the subscription
    /// recovers an upstream face flap by re-establishing the broken leg with a
    /// fresh re-express carrying the same SubscriptionId (F15).
    pub async fn recv(&mut self) -> Result<Data, AppError> {
        loop {
            if self.remaining == 0 {
                self.express().await?;
            }
            let reply = match self.opts.staleness {
                Some(window) => match crate::rt::timeout(window, self.conn.recv()).await {
                    Ok(r) => r,
                    // Silence past the staleness window: re-express (fresh
                    // signature, same SubscriptionId) and keep waiting.
                    Err(_elapsed) => {
                        self.express().await?;
                        continue;
                    }
                },
                None => self.conn.recv().await,
            };
            let reply = reply.ok_or(AppError::Closed)?;
            self.remaining = self.remaining.saturating_sub(1);
            return decode_data_lp(reply);
        }
    }

    pub fn prefix(&self) -> &Name {
        &self.prefix
    }
}

/// Decode `FinalBlockId` as a generic NameComponent (TLV type 0x08)
/// holding an ASCII-decimal segment index. Returns `None` on absence
/// or parse failure. Assumes short components (type + length both
/// single-byte).
fn parse_final_block_id_seg(data: &Data) -> Option<usize> {
    let meta = data.meta_info()?;
    let fbi = meta.final_block_id.as_ref()?;

    if fbi.len() < 2 {
        return None;
    }
    let len = fbi[1] as usize;
    let value_start = 2;
    if fbi.len() < value_start + len {
        return None;
    }
    let value = &fbi[value_start..value_start + len];
    std::str::from_utf8(value).ok()?.parse::<usize>().ok()
}

#[cfg(test)]
mod subscription_tests {
    use super::*;
    use ndn_packet::Interest;

    /// A digest-only (no trusted identity) Data verified against a validator
    /// must surface as `AppError::Unverified`, NOT `AppError::Protocol` — the
    /// taxonomy distinction apps branch on (trust event vs malformed bytes).
    #[tokio::test]
    async fn verification_failure_is_unverified_not_protocol() {
        use ndn_packet::encode::DataBuilder;
        use ndn_security::{TrustSchema, Validator};

        let wire = DataBuilder::new("/x/y".parse::<Name>().unwrap(), b"hi").build();
        let data = Data::decode(wire).unwrap();
        let validator = Arc::new(Validator::new(TrustSchema::new()));

        let err = accept_content(data, Some(validator)).await.unwrap_err();
        assert!(
            matches!(err, AppError::Unverified(_)),
            "expected Unverified, got {err:?}"
        );
    }

    /// **A face-pinned Interest must actually reach the wire.** `pin_face` sets NextHopFaceId, an
    /// NDNLPv2 field, so the built wire is an `LpPacket` (0x64) wrapping the Interest. `fetch_wire`
    /// decoded that as a bare Interest *before* `conn.send`, so every `fetch_with_on` call returned
    /// `Protocol("unknown packet type 0x64")` having transmitted **nothing** — the method was inert
    /// for every caller. It surfaced three layers away, as NLSR Hello neighbours stuck `Inactive`.
    ///
    /// This asserts on the seam — that the connection was handed a frame and that a reply pairs —
    /// not on the helper that unwraps the LP. A first draft of this test called `interest_identity`
    /// directly and **passed against the defect**, because the bug is which decode `fetch_wire`
    /// calls, not whether a correct decode exists.
    #[tokio::test]
    async fn fetch_with_on_transmits_a_face_pinned_interest() {
        use crate::Connection;
        use ndn_packet::encode::DataBuilder;
        use std::sync::Mutex as StdMutex;

        /// Records what it was asked to send, and answers with a Data under the sent name.
        struct SpyConn {
            sent: StdMutex<Vec<Bytes>>,
            inbox: StdMutex<Vec<Bytes>>,
        }

        #[async_trait::async_trait]
        impl Connection for SpyConn {
            async fn send(&self, wire: Bytes) -> Result<(), AppError> {
                self.sent.lock().unwrap().push(wire.clone());
                // Reply as a forwarder would: unwrap LP, answer the enclosed Interest.
                let inner = if is_lp_packet(&wire) {
                    LpPacket::decode(wire.clone())
                        .ok()
                        .and_then(|lp| lp.fragment)
                        .unwrap_or(wire)
                } else {
                    wire
                };
                if let Ok(i) = Interest::decode(inner) {
                    let reply = DataBuilder::new((*i.name).clone(), b"INFO").build();
                    self.inbox.lock().unwrap().push(reply);
                }
                Ok(())
            }
            async fn recv(&self) -> Option<Bytes> {
                loop {
                    if let Some(b) = self.inbox.lock().unwrap().pop() {
                        return Some(b);
                    }
                    crate::rt::sleep(Duration::from_millis(1)).await;
                }
            }
            async fn register_prefix(&self, _prefix: &Name) -> Result<(), AppError> {
                Ok(())
            }
        }

        let conn = Arc::new(SpyConn {
            sent: StdMutex::new(Vec::new()),
            inbox: StdMutex::new(Vec::new()),
        });
        let mut consumer = Consumer::new(conn.clone() as Arc<dyn Connection>);
        let name: Name = "/ndn/test/B/nlsr/INFO".parse().unwrap();

        let got = consumer
            .fetch_with_on(
                ndn_transport::FaceId(42),
                InterestBuilder::new(name.clone())
                    .lifetime(Duration::from_secs(1))
                    .must_be_fresh()
                    .can_be_prefix(),
            )
            .await;

        let sent = conn.sent.lock().unwrap().clone();
        assert_eq!(
            sent.len(),
            1,
            "fetch_with_on must transmit; sending nothing at all was the defect (result: {:?})",
            got.as_ref().map(|_| "Ok").map_err(|e| e.to_string())
        );
        assert!(
            is_lp_packet(&sent[0]),
            "and it must go out still LP-wrapped — the header is what pins the face"
        );
        assert_eq!(
            *got.expect("a matching Data must pair back").name,
            name,
            "the reply pairs against the name inside the wrapper"
        );
    }

    /// A forwarder that loses the first `lose` Interests it is handed and
    /// answers each later one with a Data under its name; it records the
    /// nonce and lifetime of every Interest.
    struct LoseFirst {
        lose: usize,
        sent: std::sync::Mutex<Vec<(Option<u32>, Option<Duration>)>>,
        tx: tokio::sync::mpsc::UnboundedSender<Bytes>,
        rx: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<Bytes>>,
    }

    impl LoseFirst {
        fn new(lose: usize) -> Arc<Self> {
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            Arc::new(Self {
                lose,
                sent: std::sync::Mutex::new(Vec::new()),
                tx,
                rx: tokio::sync::Mutex::new(rx),
            })
        }
    }

    #[async_trait::async_trait]
    impl crate::Connection for LoseFirst {
        async fn send(&self, wire: Bytes) -> Result<(), AppError> {
            let interest = Interest::decode(wire).map_err(|e| AppError::Protocol(e.to_string()))?;
            let mut sent = self.sent.lock().unwrap();
            sent.push((interest.nonce(), interest.lifetime()));
            if sent.len() > self.lose {
                let reply = ndn_packet::encode::DataBuilder::new((*interest.name).clone(), b"x");
                let _ = self.tx.send(reply.build());
            }
            Ok(())
        }
        async fn recv(&self) -> Option<Bytes> {
            self.rx.lock().await.recv().await
        }
        async fn register_prefix(&self, _prefix: &Name) -> Result<(), AppError> {
            Ok(())
        }
    }

    /// The gaps of the re-expressing tests: 250 ms, doubling.
    fn doubling() -> impl Iterator<Item = Duration> {
        (0..8).map(|k| Duration::from_millis(250 << k))
    }

    /// A lost Interest costs a re-expressing fetch one gap, not the
    /// lifetime: the fetch is answered by its second Interest, which has a
    /// fresh nonce and the budget left as its lifetime.
    #[tokio::test(start_paused = true)]
    async fn a_lost_interest_costs_one_gap() {
        let conn = LoseFirst::new(1);
        let mut consumer = Consumer::new(crate::DemuxConnection::new(conn.clone()));
        let name: Name = "/a/lost/one".parse().unwrap();
        let start = tokio::time::Instant::now();
        let (data, expressed) = consumer
            .fetch_reexpressing(
                || InterestBuilder::new(name.clone()),
                Duration::from_secs(2),
                Duration::from_millis(250),
                doubling(),
            )
            .await
            .expect("the second Interest is answered");
        assert_eq!(*data.name, name);
        assert_eq!(expressed, 2);
        assert_eq!(start.elapsed(), Duration::from_millis(250), "one gap");
        let sent = conn.sent.lock().unwrap().clone();
        assert_eq!(sent.len(), 2);
        assert_ne!(sent[0].0, sent[1].0, "a fresh nonce");
        assert_eq!(sent[0].1, Some(Duration::from_secs(2)));
        assert_eq!(sent[1].1, Some(Duration::from_millis(1750)));
    }

    /// Unanswered, a re-expressing fetch sends one Interest per gap that
    /// leaves `min_left` of the budget, never more, and times out once the
    /// budget and the reply slack passed.
    #[tokio::test(start_paused = true)]
    async fn an_unanswered_fetch_is_expressed_a_bounded_number_of_times() {
        let conn = LoseFirst::new(usize::MAX);
        let mut consumer = Consumer::new(crate::DemuxConnection::new(conn.clone()));
        let name: Name = "/never/answered".parse().unwrap();
        let start = tokio::time::Instant::now();
        let missed = consumer
            .fetch_reexpressing(
                || InterestBuilder::new(name.clone()),
                Duration::from_secs(2),
                Duration::from_millis(250),
                doubling(),
            )
            .await;
        assert!(matches!(missed, Err(AppError::Timeout)), "{missed:?}");
        assert_eq!(start.elapsed(), Duration::from_secs(2) + REPLY_SLACK);
        // At 0, 250, 750 and 1750 ms; the next gap would leave nothing.
        let lifetimes: Vec<_> = conn
            .sent
            .lock()
            .unwrap()
            .iter()
            .map(|i| i.1.unwrap().as_millis())
            .collect();
        assert_eq!(lifetimes, [2000, 1750, 1250, 250]);
    }

    /// A link that answers each of the first `nacks` Interests it is handed with a Nack of
    /// `reason` and every later one with a Data under its name (with nothing, when
    /// `silent`); it records when (on the paused clock) and with what lifetime each
    /// Interest came.
    struct NacksFirst {
        nacks: usize,
        reason: ndn_packet::NackReason,
        silent: bool,
        sent: std::sync::Mutex<Vec<(tokio::time::Instant, Option<Duration>)>>,
        tx: tokio::sync::mpsc::UnboundedSender<Bytes>,
        rx: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<Bytes>>,
    }

    impl NacksFirst {
        fn new(nacks: usize, reason: ndn_packet::NackReason) -> Arc<Self> {
            Self::answering(nacks, reason, false)
        }

        /// Nacks the first `nacks` Interests, and answers no later one.
        fn then_silent(nacks: usize, reason: ndn_packet::NackReason) -> Arc<Self> {
            Self::answering(nacks, reason, true)
        }

        fn answering(nacks: usize, reason: ndn_packet::NackReason, silent: bool) -> Arc<Self> {
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            Arc::new(Self {
                nacks,
                reason,
                silent,
                sent: std::sync::Mutex::new(Vec::new()),
                tx,
                rx: tokio::sync::Mutex::new(rx),
            })
        }

        /// The gaps between the Interests it was handed.
        fn gaps(&self) -> Vec<Duration> {
            let sent = self.sent.lock().unwrap();
            sent.windows(2).map(|w| w[1].0 - w[0].0).collect()
        }
    }

    #[async_trait::async_trait]
    impl crate::Connection for NacksFirst {
        async fn send(&self, wire: Bytes) -> Result<(), AppError> {
            let interest =
                Interest::decode(wire.clone()).map_err(|e| AppError::Protocol(e.to_string()))?;
            let mut sent = self.sent.lock().unwrap();
            sent.push((tokio::time::Instant::now(), interest.lifetime()));
            let reply = if sent.len() <= self.nacks {
                Some(ndn_packet::lp::encode_lp_nack(self.reason, &wire))
            } else if self.silent {
                None
            } else {
                Some(ndn_packet::encode::DataBuilder::new((*interest.name).clone(), b"x").build())
            };
            if let Some(reply) = reply {
                let _ = self.tx.send(reply);
            }
            Ok(())
        }
        async fn recv(&self) -> Option<Bytes> {
            self.rx.lock().await.recv().await
        }
        async fn register_prefix(&self, _prefix: &Name) -> Result<(), AppError> {
            Ok(())
        }
    }

    async fn fetch_congested(
        conn: &Arc<NacksFirst>,
        budget: Duration,
    ) -> (Result<(Data, u32), AppError>, Duration) {
        let mut consumer = Consumer::new(crate::DemuxConnection::new(conn.clone()));
        let name: Name = "/rate/limited".parse().unwrap();
        let start = tokio::time::Instant::now();
        let got = consumer
            .fetch_reexpressing(
                || InterestBuilder::new(name.clone()),
                budget,
                Duration::from_millis(250),
                doubling(),
            )
            .await;
        (got, start.elapsed())
    }

    /// An Interest dropped for rate and Nacked `Congestion` is asked again soon, not given up
    /// on and not left to the 250 ms a lost one waits: the Data comes after the first K
    /// Nacks, each retry after a pause of half to all of 20 ms doubling, with the lifetime
    /// left as its lifetime.
    #[tokio::test(start_paused = true)]
    async fn a_congestion_nack_is_asked_again_soon() {
        let conn = NacksFirst::new(3, ndn_packet::NackReason::Congestion);
        let (got, took) = fetch_congested(&conn, Duration::from_secs(2)).await;
        let (data, expressed) = got.expect("the fourth Interest is answered");
        assert_eq!(&*data.name, &"/rate/limited".parse::<Name>().unwrap());
        assert_eq!(expressed, 4);
        let gaps = conn.gaps();
        assert_eq!(gaps.len(), 3);
        for (k, gap) in gaps.iter().enumerate() {
            let ceiling = CONGESTION_PAUSE.saturating_mul(1 << k);
            assert!(
                *gap >= ceiling / 2 && *gap <= ceiling,
                "pause {k} was {gap:?}, not within {:?}..={ceiling:?}",
                ceiling / 2
            );
        }
        assert_eq!(took, gaps.iter().sum::<Duration>());
        assert!(took <= Duration::from_millis(140), "{took:?}");
        let lifetimes: Vec<_> = conn
            .sent
            .lock()
            .unwrap()
            .iter()
            .map(|s| s.1.unwrap())
            .collect();
        assert_eq!(lifetimes[0], Duration::from_secs(2));
        for (k, w) in lifetimes.windows(2).enumerate() {
            // Lifetimes are carried in whole milliseconds.
            assert!(
                (w[0] - w[1]).abs_diff(gaps[k]) <= Duration::from_millis(1),
                "the lifetime left shrinks by the pause: {w:?} {:?}",
                gaps[k]
            );
        }
    }

    /// The caller is told of each Nack the fetch asks again after, when it comes (the data
    /// layer cuts a window at it), and of no other: not of the Interests the timer expresses
    /// again, not of the Nack a fetch ends with.
    #[tokio::test(start_paused = true)]
    async fn the_caller_is_told_of_each_congestion_nack_it_is_asked_again_after() {
        let conn = NacksFirst::new(3, ndn_packet::NackReason::Congestion);
        let mut consumer = Consumer::new(crate::DemuxConnection::new(conn.clone()));
        let name: Name = "/rate/limited".parse().unwrap();
        let mut told = 0;
        let got = consumer
            .fetch_reexpressing_noting(
                || InterestBuilder::new(name.clone()),
                Duration::from_secs(2),
                Duration::from_millis(250),
                doubling(),
                || told += 1,
            )
            .await;
        assert!(got.is_ok(), "{got:?}");
        assert_eq!(told, 3, "three Nacks, each asked again after");

        let conn = NacksFirst::new(usize::MAX, ndn_packet::NackReason::Congestion);
        let mut consumer = Consumer::new(crate::DemuxConnection::new(conn.clone()));
        let mut told = 0;
        let got = consumer
            .fetch_reexpressing_noting(
                || InterestBuilder::new(name.clone()),
                Duration::from_secs(2),
                Duration::from_millis(250),
                doubling(),
                || told += 1,
            )
            .await;
        assert!(matches!(got, Err(AppError::Nacked { .. })), "{got:?}");
        assert_eq!(
            told, CONGESTION_RETRIES,
            "the Nack the fetch ends with is its error, not a call"
        );
    }

    /// Every other reason is an answer, as before: one Interest, the Nack returned at once.
    #[tokio::test(start_paused = true)]
    async fn a_nack_that_is_not_congestion_is_final() {
        for reason in [
            ndn_packet::NackReason::NoRoute,
            ndn_packet::NackReason::NotYet,
            ndn_packet::NackReason::Duplicate,
            ndn_packet::NackReason::Other(999),
        ] {
            let conn = NacksFirst::new(usize::MAX, reason);
            let (got, took) = fetch_congested(&conn, Duration::from_secs(2)).await;
            assert!(
                matches!(&got, Err(AppError::Nacked { reason: Some(r) }) if *r == reason),
                "{reason:?}: {got:?}"
            );
            assert_eq!(conn.sent.lock().unwrap().len(), 1, "{reason:?}");
            assert_eq!(took, Duration::ZERO, "{reason:?}");
        }
    }

    /// A Nack that never stops costs a fetch [`CONGESTION_RETRIES`] more Interests and at
    /// most the sum of the pauses' ceilings, 940 ms; then the Nack is the answer.
    #[tokio::test(start_paused = true)]
    async fn a_congestion_nack_that_never_stops_is_asked_again_a_bounded_number_of_times() {
        let conn = NacksFirst::new(usize::MAX, ndn_packet::NackReason::Congestion);
        let (got, took) = fetch_congested(&conn, Duration::from_secs(2)).await;
        assert!(
            matches!(
                got,
                Err(AppError::Nacked {
                    reason: Some(ndn_packet::NackReason::Congestion)
                })
            ),
            "{got:?}"
        );
        assert_eq!(
            conn.sent.lock().unwrap().len(),
            1 + CONGESTION_RETRIES as usize
        );
        assert!(took <= Duration::from_millis(940), "{took:?}");
        assert!(took >= Duration::from_millis(470), "{took:?}");
    }

    /// A pause that would leave less than `min_left` of the budget is not taken: the Nack is
    /// the answer, the lifetime is never overrun.
    #[tokio::test(start_paused = true)]
    async fn a_congestion_retry_never_overruns_the_budget() {
        let conn = NacksFirst::new(usize::MAX, ndn_packet::NackReason::Congestion);
        let (got, took) = fetch_congested(&conn, Duration::from_millis(255)).await;
        assert!(matches!(got, Err(AppError::Nacked { .. })), "{got:?}");
        assert_eq!(conn.sent.lock().unwrap().len(), 1);
        assert_eq!(took, Duration::ZERO);
    }

    /// The most Interests one ask costs (spec §17.1, "A Nack for rate"): the Interests
    /// lost and the Interests Nacked for rate add, and share the lifetime. With the data
    /// layer's 3 re-expressions (gaps 250, 500, 1000 ms of its default 250 ms round-trip
    /// timeout), 8 Congestion retries and a 2 s lifetime of which 250 ms must be left for
    /// each, that is 1 + 8 + 2 = 11, not 1 + 3 + 8 = 12: the retries' pauses (at least
    /// 470 ms) and the first two gaps leave no room for the third. Eight Nacks, then
    /// silence, whatever the jitter of the pauses; the figure the data layer's owed fetch
    /// multiplies by its 3 asks (33, not 27).
    #[tokio::test(start_paused = true)]
    async fn the_most_an_ask_costs_in_two_seconds_is_eleven_interests() {
        let conn = NacksFirst::then_silent(
            CONGESTION_RETRIES as usize,
            ndn_packet::NackReason::Congestion,
        );
        let mut consumer = Consumer::new(crate::DemuxConnection::new(conn.clone()));
        let name: Name = "/rate/limited".parse().unwrap();
        let got = consumer
            .fetch_reexpressing(
                || InterestBuilder::new(name.clone()),
                Duration::from_secs(2),
                Duration::from_millis(250),
                doubling().take(3),
            )
            .await;
        assert!(matches!(got, Err(AppError::Timeout)), "{got:?}");
        assert_eq!(conn.sent.lock().unwrap().len(), 11);
    }

    /// The pause is half to all of its ceiling, the ceiling 20 ms doubling to 160 ms, and
    /// differs between askers (their first nonces).
    #[test]
    fn the_congestion_pause_is_jittered_within_its_ceiling() {
        let mut seen = std::collections::BTreeSet::new();
        for nonce in (0..2000u32).map(|k| (4242 << 16) + k) {
            for retry in 0..12 {
                let ceiling = CONGESTION_PAUSE
                    .saturating_mul(1 << retry.min(8))
                    .min(CONGESTION_PAUSE_MAX);
                let pause = congestion_pause(nonce, retry);
                assert!(
                    pause >= ceiling / 2 && pause <= ceiling,
                    "{nonce} {retry}: {pause:?} not within {:?}..={ceiling:?}",
                    ceiling / 2
                );
                if retry == 0 {
                    seen.insert(pause);
                }
            }
        }
        assert!(seen.len() > 100, "the first pauses differ: {}", seen.len());
    }

    #[test]
    fn persistent_interest_carries_subscription_request() {
        let prefix = ndn_packet::name!("/vpn/downlink");
        let opts = SubscribeOptions {
            max_data_count: 256,
            lifetime: Duration::from_secs(120),
            ..SubscribeOptions::default()
        };
        let id = fresh_subscription_id();
        let wire = build_persistent_interest(&prefix, &opts, &id);
        let interest = Interest::decode(wire).expect("valid interest");

        assert!(interest.name.has_prefix(&prefix));

        let params = interest.app_parameters().expect("has app parameters");
        let sr = SubscriptionRequest::find_in(params).expect("carries SubscriptionRequest");
        assert_eq!(sr.version, 1);
        assert_eq!(sr.max_data_count, 256);
        assert_eq!(sr.max_lifetime_secs, 120);
        assert_eq!(sr.subscription_id.as_ref(), Some(&id), "id rides the wire");
    }

    #[test]
    fn subscription_id_is_stable_across_re_expression() {
        // The same Subscription reuses one id on every express() so the
        // forwarder can correlate a re-attach after a face flap (F15).
        let id = fresh_subscription_id();
        let opts = SubscribeOptions::default();
        let a = build_persistent_interest(&ndn_packet::name!("/s"), &opts, &id);
        let b = build_persistent_interest(&ndn_packet::name!("/s"), &opts, &id);
        let ida =
            SubscriptionRequest::find_in(Interest::decode(a).unwrap().app_parameters().unwrap())
                .unwrap()
                .subscription_id;
        let idb =
            SubscriptionRequest::find_in(Interest::decode(b).unwrap().app_parameters().unwrap())
                .unwrap()
                .subscription_id;
        assert_eq!(ida, idb);
        assert_eq!(ida, Some(id));
    }

    #[test]
    fn fresh_subscription_ids_are_unique() {
        assert_ne!(fresh_subscription_id(), fresh_subscription_id());
    }

    /// A `Connection` that swallows the first subscription Interest (recv hangs)
    /// and only delivers Data once it has seen a *second* send — i.e. after the
    /// subscription re-expresses on staleness.
    struct StaleConn {
        sends: std::sync::atomic::AtomicUsize,
        data: Bytes,
    }

    #[async_trait::async_trait]
    impl Connection for StaleConn {
        async fn send(&self, _wire: Bytes) -> Result<(), AppError> {
            self.sends.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
        async fn recv(&self) -> Option<Bytes> {
            if self.sends.load(std::sync::atomic::Ordering::SeqCst) >= 2 {
                Some(self.data.clone())
            } else {
                // No Data on the first express → forces the staleness timeout.
                std::future::pending().await
            }
        }
        async fn register_prefix(&self, _prefix: &Name) -> Result<(), AppError> {
            Ok(())
        }
    }

    fn make_data_wire() -> Bytes {
        use ndn_tlv::TlvWriter;
        let nc = {
            let mut w = TlvWriter::new();
            w.write_tlv(0x08, b"s");
            w.finish()
        };
        let name = {
            let mut w = TlvWriter::new();
            w.write_tlv(0x07, &nc);
            w.finish()
        };
        let mut w = TlvWriter::new();
        w.write_tlv(0x06, &name);
        w.finish()
    }

    /// F15 B2 trigger: when no Data arrives within the staleness window, the
    /// subscription re-expresses itself (re-establishing a flapped upstream
    /// leg). One re-express is enough here to unblock delivery.
    #[tokio::test]
    async fn recv_reexpresses_on_staleness() {
        let conn = Arc::new(StaleConn {
            sends: std::sync::atomic::AtomicUsize::new(0),
            data: make_data_wire(),
        });
        let mut sub = Subscription {
            conn: conn.clone(),
            prefix: ndn_packet::name!("/s"),
            opts: SubscribeOptions {
                staleness: Some(Duration::from_millis(20)),
                ..SubscribeOptions::default()
            },
            remaining: 0,
            subscription_id: fresh_subscription_id(),
        };
        let data = sub.recv().await.expect("Data delivered after re-express");
        assert!(data.name.to_string().contains('s'));
        assert_eq!(
            conn.sends.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "subscription must re-express exactly once on staleness"
        );
    }

    /// A `Connection` that answers a metadata Interest with an RDR `MetaData`
    /// and each segment Interest with `[seg; 10]`, so a windowed fetch can be
    /// driven without a real engine. Out-of-order tolerance is exercised by the
    /// pipeline issuing many Interests before draining replies.
    struct SegServer {
        versioned: Name,
        last_seg: u64,
        metadata_name: Name,
        q: std::sync::Mutex<std::collections::VecDeque<Bytes>>,
    }

    #[async_trait::async_trait]
    impl Connection for SegServer {
        async fn send(&self, wire: Bytes) -> Result<(), AppError> {
            use ndn_packet::encode::DataBuilder;
            let interest = Interest::decode(wire).map_err(|e| AppError::Protocol(e.to_string()))?;
            let Some(last) = interest.name.components().last().cloned() else {
                return Ok(());
            };
            if last.typ == 0x20 && last.value.as_ref() == b"metadata" {
                let nni = crate::rdr::encode_nni_be(self.last_seg);
                let mut fbi = vec![0x32u8, nni.len() as u8];
                fbi.extend_from_slice(&nni);
                let meta = crate::rdr::MetaData {
                    versioned_name: self.versioned.clone(),
                    final_block_id: Some(Bytes::from(fbi)),
                    segment_size: Some(10),
                    size: Some(self.last_seg.saturating_add(1).saturating_mul(10)),
                    segment_hashes: None,
                };
                let data = DataBuilder::new(self.metadata_name.clone(), &meta.encode()).build();
                self.q.lock().unwrap().push_back(data);
            } else if let Some(seg) = last.as_segment()
                && seg <= self.last_seg
            {
                let data =
                    DataBuilder::new(self.versioned.clone().append_segment(seg), &[seg as u8; 10])
                        .build();
                self.q.lock().unwrap().push_back(data);
            }
            Ok(())
        }
        async fn recv(&self) -> Option<Bytes> {
            loop {
                if let Some(d) = self.q.lock().unwrap().pop_front() {
                    return Some(d);
                }
                tokio::task::yield_now().await;
            }
        }
        async fn register_prefix(&self, _: &Name) -> Result<(), AppError> {
            Ok(())
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn windowed_fetch_streams_to_file_at_offsets() {
        use std::os::unix::fs::FileExt;
        // 50 segments of 10 bytes, segment i = [i; 10]; stream them to a file at
        // offset i*10 and verify the file is byte-correct (no in-memory buffer).
        let object: Name = "/peer/file/f2".parse().unwrap();
        let versioned = object.clone().append_version(9);
        let server = Arc::new(SegServer {
            versioned: versioned.clone(),
            last_seg: 49,
            metadata_name: crate::rdr::metadata_name(&object),
            q: std::sync::Mutex::new(std::collections::VecDeque::new()),
        });
        let consumer = Consumer::new(server);

        let path = std::env::temp_dir().join("ndn_recv_stream_test.bin");
        let out = std::fs::File::create(&path).unwrap();
        consumer
            .fetch_segments_windowed(
                &versioned,
                49,
                None,
                &[],
                |_| false,
                |_, _| {},
                |seg, bytes| {
                    out.write_all_at(&bytes, seg * 10)
                        .map_err(|e| AppError::Protocol(e.to_string()))
                },
            )
            .await
            .expect("streamed fetch");

        let mut buf = vec![0u8; 500];
        std::fs::File::open(&path)
            .unwrap()
            .read_exact_at(&mut buf, 0)
            .unwrap();
        for i in 0..50u64 {
            let s = i as usize * 10;
            assert_eq!(
                &buf[s..s + 10],
                &vec![i as u8; 10][..],
                "segment {i} at offset"
            );
        }
        std::fs::remove_file(&path).ok();
    }

    #[tokio::test]
    async fn windowed_fetch_reassembles_multi_segment_object() {
        let object: Name = "/peer/file/f1".parse().unwrap();
        let versioned = object.clone().append_version(7);
        // 100 segments > FETCH_WINDOW, so the pipeline must slide and refill.
        let server = Arc::new(SegServer {
            versioned,
            last_seg: 99,
            metadata_name: crate::rdr::metadata_name(&object),
            q: std::sync::Mutex::new(std::collections::VecDeque::new()),
        });
        let mut consumer = Consumer::new(server);
        let bytes = consumer.fetch_object(object).await.expect("windowed fetch");
        assert_eq!(bytes.len(), 1000, "100 segments x 10 bytes reassembled");
        for i in 0..100u64 {
            let s = i as usize * 10;
            assert_eq!(
                &bytes[s..s + 10],
                &vec![i as u8; 10][..],
                "segment {i} must land at the right offset (in-order reassembly)"
            );
        }
    }

    /// How many segments an object has is what its publisher declares: a
    /// fetch that made room for them before any arrived would let a hundred
    /// bytes of metadata end the process. A count no fetch takes is refused
    /// before a segment is asked for.
    #[tokio::test]
    async fn a_declared_segment_count_reserves_no_memory() {
        for last_seg in [1u64 << 50, u64::MAX] {
            let object: Name = "/peer/file/huge".parse().unwrap();
            let conn = Arc::new(Recorded {
                server: SegServer {
                    versioned: object.clone().append_version(1),
                    last_seg,
                    metadata_name: crate::rdr::metadata_name(&object),
                    q: Default::default(),
                },
                asked: Default::default(),
            });
            let mut consumer = Consumer::new(conn.clone());
            let whole = consumer.fetch_object(object.clone()).await.map(|_| ());
            let streamed = consumer
                .fetch_object_streaming(
                    object.clone(),
                    None,
                    &[],
                    |_| false,
                    |_, _| {},
                    |_, _| Ok(()),
                )
                .await
                .map(|_| ());
            for got in [whole, streamed] {
                match got {
                    Err(AppError::Protocol(why)) => assert!(why.contains("segments"), "{why}"),
                    other => panic!("{last_seg}: {other:?}"),
                }
            }
            let asked = conn.asked.lock().unwrap();
            assert_eq!(asked.len(), 2, "the metadata twice, no segment: {asked:?}");
        }
    }

    /// A segment's place in a file is computed from what the publisher
    /// declares: one past any file is an error, never another segment's place.
    #[cfg(unix)]
    #[test]
    fn a_segment_past_the_end_of_any_file_is_refused() {
        assert_eq!(file_offset(3, 8192).unwrap(), 24576);
        let why = file_offset(2, u64::MAX).unwrap_err();
        assert!(matches!(why, AppError::Protocol(_)), "{why:?}");
    }

    /// [`SegServer`], keeping the names it is asked for.
    struct Recorded {
        server: SegServer,
        asked: std::sync::Mutex<Vec<Name>>,
    }

    #[async_trait::async_trait]
    impl Connection for Recorded {
        async fn send(&self, wire: Bytes) -> Result<(), AppError> {
            let interest = Interest::decode(wire.clone()).unwrap();
            self.asked.lock().unwrap().push((*interest.name).clone());
            self.server.send(wire).await
        }
        async fn recv(&self) -> Option<Bytes> {
            self.server.recv().await
        }
        async fn register_prefix(&self, prefix: &Name) -> Result<(), AppError> {
            self.server.register_prefix(prefix).await
        }
    }

    /// An object's metadata names where its segments are, as its producer
    /// likes: a name under `/localhost` or `/localhop` would command this
    /// host's management over the consumer's own connection, with whatever
    /// that may do, so it is followed there only within the object asked for.
    #[tokio::test]
    async fn metadata_pointing_under_localhost_is_not_followed() {
        for (object, versioned, followed) in [
            ("/peer/file", "/localhost/nfd/rib/register/x/v=1", false),
            ("/peer/file", "/localhop/nfd/rib/register/x/v=1", false),
            ("/", "/localhost/nfd/status/shutdown/v=1", false),
            (
                "/localhost/com.a/f",
                "/localhost/nfd/status/shutdown/v=1",
                false,
            ),
            ("/localhost/com.a/f", "/localhost/com.a/f/v=1", true),
            ("/peer/file", "/elsewhere/file/v=1", true),
        ] {
            let object: Name = object.parse().unwrap();
            let conn = Arc::new(Recorded {
                server: SegServer {
                    versioned: versioned.parse().unwrap(),
                    last_seg: 1,
                    metadata_name: crate::rdr::metadata_name(&object),
                    q: Default::default(),
                },
                asked: Default::default(),
            });
            let got = Consumer::new(Arc::clone(&conn) as Arc<dyn Connection>)
                .fetch_object(object.clone())
                .await;
            assert_eq!(got.is_ok(), followed, "{object} -> {versioned}: {got:?}");
            if !followed {
                assert_eq!(
                    *conn.asked.lock().unwrap(),
                    [crate::rdr::metadata_name(&object)],
                    "only the metadata is asked for"
                );
                let why = got.unwrap_err().to_string();
                assert!(why.contains(versioned), "{why}");
            }
        }
    }

    #[tokio::test]
    #[allow(deprecated)] // exercises the deprecated fetch_object_into compat path
    async fn fetch_object_into_streams_every_segment() {
        let object: Name = "/peer/file/stream".parse().unwrap();
        let versioned = object.clone().append_version(3);
        let server = Arc::new(SegServer {
            versioned,
            last_seg: 49,
            metadata_name: crate::rdr::metadata_name(&object),
            q: std::sync::Mutex::new(std::collections::VecDeque::new()),
        });
        let mut consumer = Consumer::new(server);

        type Collected = Arc<std::sync::Mutex<Vec<(u64, Vec<u8>)>>>;
        let got: Collected = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = Arc::clone(&got);
        let size = consumer
            .fetch_object_into(object, move |seg, bytes| {
                sink.lock().unwrap().push((seg, bytes.to_vec()));
                Ok(())
            })
            .await
            .expect("streaming fetch");
        assert_eq!(size, 500, "declared size = 50 segments x 10 bytes");

        let mut got = got.lock().unwrap().clone();
        got.sort_by_key(|(s, _)| *s);
        assert_eq!(got.len(), 50);
        for (i, (seg, bytes)) in got.iter().enumerate() {
            assert_eq!(*seg, i as u64);
            assert_eq!(bytes, &vec![i as u8; 10]);
        }
    }

    #[tokio::test]
    async fn fetch_object_streaming_resumes_skipping_have_segments() {
        let object: Name = "/peer/file/resume".parse().unwrap();
        let versioned = object.clone().append_version(5);
        let server = Arc::new(SegServer {
            versioned,
            last_seg: 49,
            metadata_name: crate::rdr::metadata_name(&object),
            q: std::sync::Mutex::new(std::collections::VecDeque::new()),
        });
        let mut consumer = Consumer::new(server);

        // Pretend segments 0..25 were already persisted by an interrupted run.
        let delivered: Arc<std::sync::Mutex<Vec<u64>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = Arc::clone(&delivered);
        consumer
            .fetch_object_streaming(
                object,
                None,
                &[],
                |seg| seg < 25,
                |_, _| {},
                move |seg, _bytes| {
                    sink.lock().unwrap().push(seg);
                    Ok(())
                },
            )
            .await
            .expect("resumed fetch");

        let delivered = delivered.lock().unwrap().clone();
        assert_eq!(delivered.len(), 25, "only the missing tail is fetched");
        assert!(
            delivered.iter().all(|&s| (25..50).contains(&s)),
            "no already-have segment should be re-delivered: {delivered:?}"
        );
    }

    #[test]
    fn lifetime_capped_at_max() {
        let opts = SubscribeOptions {
            max_data_count: 1,
            lifetime: Duration::from_secs(100_000),
            ..SubscribeOptions::default()
        };
        let wire =
            build_persistent_interest(&ndn_packet::name!("/x"), &opts, &fresh_subscription_id());
        let interest = Interest::decode(wire).unwrap();
        let sr = SubscriptionRequest::find_in(interest.app_parameters().unwrap()).unwrap();
        assert_eq!(sr.max_lifetime_secs, MAX_PERSISTENT_LIFETIME_SECS);
    }
}

#[cfg(test)]
mod fetch_pairing_tests {
    //! NS-6a: `fetch_wire` pairs request→response BY NAME, never by arrival order. The field
    //! bug: a late reply to an earlier client-side-timed-out fetch (its Interest still pending
    //! in the PIT) landed as the next `recv()` and was returned as the answer to the NEXT
    //! fetch — shifting every subsequent pairing by one, silently. These tests drive the
    //! straggler cases directly; the end-to-end gate (a real held reply over a real fabric) is
    //! ndn-sim's `tests/field_faults.rs::held_reply_shifts_arrival_order_pairing_by_one`.

    use super::*;
    use ndn_packet::encode::DataBuilder;
    use ndn_packet::lp::encode_lp_nack;
    use std::collections::VecDeque;

    /// A `Connection` that replays a fixed inbound script, then pends forever.
    struct ScriptedConn {
        q: std::sync::Mutex<VecDeque<Bytes>>,
    }

    impl ScriptedConn {
        fn new(frames: impl IntoIterator<Item = Bytes>) -> Arc<Self> {
            Arc::new(Self {
                q: std::sync::Mutex::new(frames.into_iter().collect()),
            })
        }
    }

    #[async_trait::async_trait]
    impl Connection for ScriptedConn {
        async fn send(&self, _wire: Bytes) -> Result<(), AppError> {
            Ok(())
        }
        async fn recv(&self) -> Option<Bytes> {
            let next = self.q.lock().unwrap().pop_front();
            match next {
                Some(f) => Some(f),
                None => std::future::pending().await,
            }
        }
        async fn register_prefix(&self, _prefix: &Name) -> Result<(), AppError> {
            Ok(())
        }
    }

    fn data(name: &str) -> Bytes {
        DataBuilder::new(name.parse::<Name>().unwrap(), name.as_bytes()).build()
    }

    fn interest(name: &str) -> Bytes {
        InterestBuilder::new(name.parse::<Name>().unwrap())
            .lifetime(Duration::from_secs(4))
            .build()
    }

    /// THE STRAGGLER CASE: a late reply to a previous fetch arrives first; the current fetch
    /// must skip it and return its OWN reply. (Pre-fix, this returned /x/1 as /x/2's answer.)
    #[tokio::test]
    async fn straggler_reply_is_discarded_not_mispaired() {
        let conn = ScriptedConn::new([data("/x/1"), data("/x/2")]);
        let mut c = Consumer::new(conn);
        let got = c
            .fetch_wire(interest("/x/2"), Duration::from_secs(1))
            .await
            .expect("the real reply follows the straggler");
        assert_eq!(got.name.to_string(), "/x/2", "never the straggler");
    }

    /// Only a straggler arrives: the fetch must TIME OUT (fail slow), not return the wrong
    /// packet (fail wrong).
    #[tokio::test]
    async fn straggler_only_times_out() {
        let conn = ScriptedConn::new([data("/x/1")]);
        let mut c = Consumer::new(conn);
        let err = c
            .fetch_wire(interest("/x/2"), Duration::from_millis(200))
            .await
            .expect_err("a mismatched reply is not an answer");
        assert!(matches!(err, AppError::Timeout), "got {err:?}");
    }

    /// A Nack for a DEAD Interest (the straggler's) is discarded; the live fetch still gets
    /// its own Data.
    #[tokio::test]
    async fn nack_for_a_dead_interest_is_discarded() {
        let stale_nack = encode_lp_nack(ndn_packet::NackReason::NoRoute, &interest("/x/1"));
        let conn = ScriptedConn::new([stale_nack, data("/x/2")]);
        let mut c = Consumer::new(conn);
        let got = c
            .fetch_wire(interest("/x/2"), Duration::from_secs(1))
            .await
            .expect("the stale Nack must not kill this fetch");
        assert_eq!(got.name.to_string(), "/x/2");
    }

    /// A Nack for THIS Interest still surfaces as `AppError::Nacked`.
    #[tokio::test]
    async fn nack_for_this_interest_surfaces() {
        let nack = encode_lp_nack(ndn_packet::NackReason::NoRoute, &interest("/x/2"));
        let conn = ScriptedConn::new([nack]);
        let mut c = Consumer::new(conn);
        let err = c
            .fetch_wire(interest("/x/2"), Duration::from_secs(1))
            .await
            .expect_err("our own Nack is an answer");
        assert!(matches!(err, AppError::Nacked { .. }), "got {err:?}");
    }

    /// `fetch_with_retry` stops at a final refusal: the Data that would
    /// answer the retry is never asked for.
    #[tokio::test]
    async fn final_refusal_stops_retry() {
        let refused = ndn_packet::NackReason::Refused(ndn_packet::Refusal::Revoked);
        let conn = ScriptedConn::new([encode_lp_nack(refused, &interest("/x/2")), data("/x/2")]);
        let err = Consumer::new(conn)
            .fetch_with_retry(ndn_packet::name!("/x/2"), 3, Duration::from_millis(1))
            .await
            .expect_err("a revocation is final");
        assert!(
            matches!(
                err,
                AppError::Refused {
                    reason: ndn_packet::Refusal::Revoked
                }
            ),
            "got {err:?}"
        );

        let nack = encode_lp_nack(ndn_packet::NackReason::NoRoute, &interest("/x/2"));
        let conn = ScriptedConn::new([nack, data("/x/2")]);
        Consumer::new(conn)
            .fetch_with_retry(ndn_packet::name!("/x/2"), 3, Duration::from_millis(1))
            .await
            .expect("an ordinary Nack is retried");
    }

    /// An `unverifiable` refusal (the signing certificate was not to be had
    /// when the forwarder fetched it) is refused for now: `fetch_with_retry`
    /// asks again, and the Data that answers once the certificate is
    /// reachable is returned; when every attempt is refused, the refusal is
    /// the error.
    #[tokio::test]
    async fn unverifiable_refusal_is_retried() {
        let refused = ndn_packet::NackReason::Refused(ndn_packet::Refusal::Unverifiable);
        let conn = ScriptedConn::new([encode_lp_nack(refused, &interest("/x/2")), data("/x/2")]);
        let got = Consumer::new(conn)
            .fetch_with_retry(ndn_packet::name!("/x/2"), 3, Duration::from_millis(1))
            .await
            .expect("refused for now, then answered");
        assert_eq!(got.name.to_string(), "/x/2");

        let conn = ScriptedConn::new([
            encode_lp_nack(refused, &interest("/x/2")),
            encode_lp_nack(refused, &interest("/x/2")),
        ]);
        let err = Consumer::new(conn)
            .fetch_with_retry(ndn_packet::name!("/x/2"), 2, Duration::from_millis(1))
            .await
            .expect_err("refused on every attempt");
        assert!(
            matches!(
                err,
                AppError::Refused {
                    reason: ndn_packet::Refusal::Unverifiable
                }
            ),
            "got {err:?}"
        );
    }

    /// `CanBePrefix` accepts a descendant (the segmented-publication shape,
    /// `<name>/v=0/seg=0`) — but still discards an unrelated straggler first.
    #[tokio::test]
    async fn can_be_prefix_matches_descendants_only() {
        let conn = ScriptedConn::new([data("/y/9"), data("/x/2/v=0/seg=0")]);
        let mut c = Consumer::new(conn);
        let wire = InterestBuilder::new("/x/2".parse::<Name>().unwrap())
            .lifetime(Duration::from_secs(4))
            .can_be_prefix()
            .build();
        let got = c
            .fetch_wire(wire, Duration::from_secs(1))
            .await
            .expect("descendant satisfies CanBePrefix");
        assert!(got.name.to_string().starts_with("/x/2"), "got {}", got.name);
    }
}

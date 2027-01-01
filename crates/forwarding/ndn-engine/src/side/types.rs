use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use ndn_transport::{FaceId, FaceKind};

#[allow(unused_imports)]
use super::{STREAM_HOLD_MAX, STREAM_LOSSY_BASE, SideTable};

/// The clock a [`SideTable`] reads: monotonic nanoseconds ([`SideTable::new`] builds it from the
/// engine runtime's `Now::now`, not the wall clock).
pub type SideClock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// A route's id: the 8 octets after the marker and the kind of every frame, and
/// the id in a Data's `SideRoute` header. Opaque to the forwarder.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SideId(pub u64);

/// The bounds of the table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SideLimits {
    /// Routes in the table (default 4,096).
    pub routes: usize,
    /// Routes one source face may feed (default 256).
    pub per_source_face: usize,
    /// Sink faces on one route (default 64).
    pub sinks_per_route: usize,
    /// Routes one face may be a sink of (default 1,024).
    pub per_sink_face: usize,
    /// The TTL of a sink installed with a TTL of zero (default 30 s).
    pub ttl_default: Duration,
    /// The longest TTL a header may ask for (default 300 s); longer is clamped.
    pub ttl_max: Duration,
    /// The least time between two `Keep`s one sink passes to its route's source, once the
    /// sink's burst ([`keep_forward_burst`](Self::keep_forward_burst)) is used (default 5 s).
    pub keep_forward_min: Duration,
    /// How many `Keep`s one sink may pass to the source in quick succession (default 8). A
    /// receiver's first `Keep` must reach the sender, which waits for it before it sends its
    /// stream frames; behind a relay, the receivers of one channel share the sender's hop as
    /// one sink, so the second receiver's first `Keep` is no sink's first at that hop. The
    /// burst lets one `Keep` per receiver through at once up to this many; the rate over a
    /// longer time is still one per [`keep_forward_min`](Self::keep_forward_min).
    pub keep_forward_burst: u32,
    /// Breadcrumbs the table holds, for `QUERY` frames in flight (default 16,384).
    pub pit_total: usize,
    /// Breadcrumbs one ingress face may hold (default 256).
    pub pit_per_face: usize,
    /// Breadcrumbs one route may hold (default 1,024).
    pub pit_per_route: usize,
    /// The breadcrumbs of a route held for each of its **live sinks** (default 8): a sink with
    /// fewer than this many on the route is always admitted (while the route is under
    /// [`pit_per_route`](Self::pit_per_route)), and a sink at or over it is admitted only while
    /// the route's room, less what every *other* live sink has not yet used of its share, is
    /// left. So one sink, or a few, cannot take the whole route: each other sink keeps this many
    /// queries in flight whatever they do. `pit_route_reserve × sinks_per_route` should not
    /// exceed `pit_per_route` (8 × 64 = 512 of 1,024 by default); 0 reserves nothing.
    pub pit_route_reserve: usize,
    /// `QUERY` frames per second one sink face may send, the rate at which its allowance refills
    /// (default 512). 0 refuses every `QUERY`.
    pub query_rate: u32,
    /// `QUERY` frames one sink face may send in quick succession (default 128).
    pub query_burst: u32,
    /// `QUERY` frames per second **all** the sinks of one route may send up to its source
    /// together (default 2,048, four faces' worth), a generic cell rate like
    /// [`query_rate`](Self::query_rate): `N` sinks at their own rate would otherwise put `N`
    /// times that into the source's queue. Counted `rate_refused`. 0 refuses every `QUERY`.
    ///
    /// It is shared out by sink as the breadcrumbs are (`pit_route_reserve`): each sink has a
    /// share of `route_query_rate / sinks_per_route` (32 a second by default) and a burst of
    /// `route_query_burst / sinks_per_route` (8, at least 1), which it may always spend, and
    /// once spent it takes from the route's cell with the other sinks, so one sink, or a few,
    /// can use the route's whole rate while the rest are idle but cannot spend a share another
    /// sink has not. A sink's share is fixed by these limits: a sink that joins or leaves
    /// changes no other's. A new sink starts with its burst spent (one `QUERY`, then its rate).
    /// A relay face that carries many askers is one sink, and has one share.
    pub route_query_rate: u32,
    /// `QUERY` frames the sinks of one route may send up in quick succession (default 512).
    pub route_query_burst: u32,
    /// The longest a breadcrumb lives (default 10 s); a `QUERY` asking for more is clamped. Not
    /// [`ttl_max`](Self::ttl_max), which bounds a *sink's* TTL.
    pub pit_ttl_max: Duration,
}

impl Default for SideLimits {
    fn default() -> Self {
        Self {
            routes: 4096,
            per_source_face: 256,
            sinks_per_route: 64,
            per_sink_face: 1024,
            ttl_default: Duration::from_secs(30),
            ttl_max: Duration::from_secs(300),
            keep_forward_min: Duration::from_secs(5),
            keep_forward_burst: 8,
            pit_total: 16_384,
            pit_per_face: 256,
            pit_per_route: 1024,
            pit_route_reserve: 8,
            query_rate: 512,
            query_burst: 128,
            route_query_rate: 2048,
            route_query_burst: 512,
            pit_ttl_max: Duration::from_secs(10),
        }
    }
}

/// A per-face limit on the octets a sink face is handed per second (a token
/// bucket with one second's burst). A frame that finds the bucket empty is
/// dropped and counted `quota`; any size of frame passes while the bucket holds
/// something, so a large frame is not refused for ever at a low rate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SideRate {
    /// Octets per second.
    pub bytes_per_sec: u64,
}

impl SideRate {
    /// 1 MB/s: the default on the radio kinds.
    pub const RADIO_DEFAULT: SideRate = SideRate {
        bytes_per_sec: 1_000_000,
    };
}

/// What the engine builds a [`SideTable`] from (`EngineConfig::side`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SideConfig {
    /// The bounds.
    pub limits: SideLimits,
    /// The rate of a radio face ([`FaceKind::Wfb`], `WifiAware`, `WifiDirect`);
    /// `None` is off. Default 1 MB/s.
    pub radio_rate: Option<SideRate>,
    /// The rate of an Ethernet face (`Ethernet`, `EtherMulticast`); `None` is
    /// off. Default off.
    pub ethernet_rate: Option<SideRate>,
}

impl Default for SideConfig {
    fn default() -> Self {
        Self {
            limits: SideLimits::default(),
            radio_rate: Some(SideRate::RADIO_DEFAULT),
            ethernet_rate: None,
        }
    }
}

impl SideConfig {
    /// The rate a face of `kind` starts with.
    pub fn rate_for(&self, kind: FaceKind) -> Option<SideRate> {
        match kind {
            FaceKind::Wfb | FaceKind::WifiAware | FaceKind::WifiDirect | FaceKind::Ndr => {
                self.radio_rate
            }
            FaceKind::Ethernet | FaceKind::EtherMulticast => self.ethernet_rate,
            _ => None,
        }
    }
}

/// Why [`SideTable::install`] refused. Each says what to look at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SideRefusal {
    /// The table holds its most routes.
    #[error(
        "this forwarder's channel route table is full: end a channel, or raise the route limit (`routes`) in its side configuration"
    )]
    TableFull,
    /// The upstream face already feeds its most routes.
    #[error(
        "too many channel routes already come from this upstream face: end one, or raise `per_source_face`"
    )]
    SourceFull,
    /// The route already fans out to its most faces.
    #[error(
        "this channel route already fans out to the most faces it may: raise `sinks_per_route`, or put the receivers behind a relay"
    )]
    SinkCap,
    /// The receiver's face is already a sink of its most routes.
    #[error(
        "too many channel routes already go to this receiver face: end one, or raise `per_sink_face`"
    )]
    SinkFaceFull,
    /// The route exists with another source.
    #[error(
        "a channel route with this id already comes from another face: the id is in use or the path changed; wait for the old route to lapse"
    )]
    SourceMismatch,
    /// The receiver's face is the face the Data arrived on.
    #[error("the receiver's face is the face the Data arrived on: a route cannot loop back")]
    SinkIsSource,
    /// The upstream face is barred.
    #[error(
        "the upstream face is quarantined for channel frames it forged: wait for the bar to end, or lift it with the `side/quarantine` command"
    )]
    Quarantined,
    /// A face of the route is not on this forwarder.
    #[error("a face of the route is no longer on this forwarder")]
    FaceGone,
    /// A face of the route cannot carry channel frames (a stream socket such as TCP, a bare
    /// IPC socket, a face with no datagram carrier): a route over it could never carry a frame
    /// or a `Keep`.
    #[error(
        "a face of the route cannot carry channel frames (a stream or IPC socket has no datagram carrier for them): the receiver is reached over a link that does, or a relay"
    )]
    NotCarried,
    /// The Data did not come from a face this forwarder sent the Interest out of.
    #[error(
        "the Data did not come from a face its Interest was sent out of: a route is installed only from the face that answered the request"
    )]
    NotAsked,
}

impl SideRefusal {
    /// A short stable name, for logs and management output.
    pub const fn label(self) -> &'static str {
        match self {
            SideRefusal::TableFull => "table_full",
            SideRefusal::SourceFull => "source_full",
            SideRefusal::SinkCap => "sink_cap",
            SideRefusal::SinkFaceFull => "sink_face_full",
            SideRefusal::SourceMismatch => "source_mismatch",
            SideRefusal::SinkIsSource => "sink_is_source",
            SideRefusal::Quarantined => "quarantined",
            SideRefusal::FaceGone => "face_gone",
            SideRefusal::NotCarried => "not_carried",
            SideRefusal::NotAsked => "not_asked",
        }
    }

    pub(super) const COUNT: usize = 10;

    pub(super) const fn index(self) -> usize {
        self as usize
    }
}

/// Why a frame was dropped before any sink saw it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SideDrop {
    /// Not a valid routing header or `UP` record.
    Malformed,
    /// From a barred face.
    Quarantined,
    /// No route has the id.
    Unrouted,
    /// A frame of the id from a face that is not the route's source, or an
    /// `UP` from a face that is not a sink of it.
    WrongSource,
    /// A `QUERY` from a face over its [`query_rate`](SideLimits::query_rate).
    QueryRate,
    /// A `QUERY` whose (route, token) already has a breadcrumb.
    PitDup,
    /// A `QUERY` with the table already at [`pit_total`](SideLimits::pit_total).
    PitFull,
    /// A `QUERY` from a face already at [`pit_per_face`](SideLimits::pit_per_face).
    PitFaceFull,
    /// A `QUERY` on a route already at [`pit_per_route`](SideLimits::pit_per_route).
    PitRouteFull,
    /// An `ANSWER` with no breadcrumb for its (route, token), or whose face is gone.
    Unmatched,
    /// An `ANSWER` whose breadcrumb had expired.
    Late,
    /// The face the frame had to go to could not take it (full, gone or refusing).
    SinkFull,
    /// An `ANSWER` for a face whose [`SideRate`] had no room.
    Quota,
}

/// What [`SideTable::on_frame`] did with a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SideOutcome {
    /// Dropped before any sink.
    Dropped(SideDrop),
    /// Fanned out: `sinks` live sinks, `delivered` took it, `dropped` did not
    /// (full, over rate, not carrying the class, gone).
    Routed {
        sinks: usize,
        delivered: usize,
        dropped: usize,
    },
    /// An `UP` `Keep`: the sink was refreshed; `forwarded` says whether one was
    /// passed to the route's source.
    Kept { forwarded: bool },
    /// An `UP` `Unsub`: the face's sink was removed; the route went with it if
    /// it was the last (`route_removed`), and only then is the `Unsub` passed
    /// to the source (`forwarded`).
    Unsubscribed {
        route_removed: bool,
        forwarded: bool,
    },
    /// A `QUERY`: a breadcrumb was left and the route's source was handed the frame.
    Queried,
    /// An `ANSWER`: its breadcrumb was consumed and the face that asked was handed the frame.
    Answered,
}

/// One sink of a route, for [`RouteInfo`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SinkInfo {
    pub face: FaceId,
    /// Time left until the sink lapses without a `Keep` (zero when overdue).
    pub expires_in: Duration,
}

/// One route, read-only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteInfo {
    /// The route id.
    pub id: u64,
    /// The one face frames of this id may arrive from.
    pub source: FaceId,
    pub sinks: Vec<SinkInfo>,
    /// Frames and octets routed on it since it was made.
    pub frames: u64,
    pub bytes: u64,
    /// Time since it was made.
    pub age: Duration,
}

/// A snapshot of the table's counters: gauges (`routes`, `sinks`) and totals
/// since start.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SideStats {
    pub routes: u64,
    pub sinks: u64,
    /// Frames offered to [`SideTable::on_frame`] and their octets.
    pub frames_in: u64,
    pub bytes_in: u64,
    /// Frames (and octets) handed to sinks: one per sink that took one.
    pub frames_out: u64,
    pub bytes_out: u64,
    /// Drops, by reason.
    pub unrouted: u64,
    pub wrong_source: u64,
    pub malformed: u64,
    /// A sink does not carry the frame's class.
    pub class_unsupported: u64,
    /// A sink over its [`SideRate`].
    pub quota: u64,
    pub quarantined: u64,
    /// A sink's queue or send buffer had no room (also a sink face that was
    /// gone from the face table).
    pub sink_full: u64,
    /// Frames a sender that hands them over itself ([`SideTable::send_local`]) was told `Full`
    /// for because no live sink had room: not lost, the sender keeps them and offers them again,
    /// so not in `sink_full`.
    pub held_back: u64,
    /// Stream frames the link's stream lane had to wait for room for before routing them
    /// ([`SideTable::stream_room`]): not lost, the face stopped taking the stream meanwhile, so
    /// not in `sink_full`.
    pub stream_held: u64,
    /// Stream frames routed after waiting [`STREAM_HOLD_MAX`] for room: a sink that stays full
    /// that long loses the frame (counted `sink_full` as well), as a dead sink would.
    pub stream_stalled: u64,
    /// Sinks demoted by it: each held a stream lane for the bound and is lossy for its penalty
    /// ([`STREAM_LOSSY_BASE`], doubling per repeat), so the lane does not wait for it. The
    /// log names the face.
    pub stream_demoted: u64,
    /// A sink refused for another reason (too large for it, closed, I/O).
    pub sink_error: u64,
    /// `UP` records accepted from a sink, and `Keep`s passed on, `Unsub`s.
    pub keeps: u64,
    pub keeps_forwarded: u64,
    pub unsubs: u64,
    /// Sinks that lapsed for want of a `Keep`.
    pub sinks_lapsed: u64,
    /// Installs refused, by reason.
    pub refused_table_full: u64,
    pub refused_source_full: u64,
    pub refused_sink_cap: u64,
    pub refused_sink_face_full: u64,
    pub refused_source_mismatch: u64,
    pub refused_sink_is_source: u64,
    pub refused_quarantined: u64,
    pub refused_face_gone: u64,
    pub refused_not_carried: u64,
    pub refused_not_asked: u64,
    /// Breadcrumbs held now (a gauge), and the `QUERY`s passed up and `ANSWER`s passed down.
    pub breadcrumbs: u64,
    pub queries: u64,
    pub answers: u64,
    /// `QUERY`s over a face's rate, and the other refusals of the breadcrumb table: a duplicate
    /// (route, token), each bound, an `ANSWER` with no breadcrumb (`unmatched`) or an expired one
    /// (`late`).
    pub query_rate_refused: u64,
    pub pit_dup: u64,
    pub pit_full: u64,
    pub pit_face_full: u64,
    pub pit_route_full: u64,
    pub unmatched: u64,
    pub late: u64,
}

#[derive(Default)]
pub(super) struct Counters {
    pub(super) frames_in: AtomicU64,
    pub(super) bytes_in: AtomicU64,
    pub(super) frames_out: AtomicU64,
    pub(super) bytes_out: AtomicU64,
    pub(super) unrouted: AtomicU64,
    pub(super) wrong_source: AtomicU64,
    pub(super) malformed: AtomicU64,
    pub(super) class_unsupported: AtomicU64,
    pub(super) quota: AtomicU64,
    pub(super) quarantined: AtomicU64,
    pub(super) sink_full: AtomicU64,
    pub(super) held_back: AtomicU64,
    pub(super) stream_held: AtomicU64,
    pub(super) stream_stalled: AtomicU64,
    pub(super) stream_demoted: AtomicU64,
    pub(super) sink_error: AtomicU64,
    pub(super) keeps: AtomicU64,
    pub(super) keeps_forwarded: AtomicU64,
    pub(super) unsubs: AtomicU64,
    pub(super) sinks_lapsed: AtomicU64,
    pub(super) refused: [AtomicU64; SideRefusal::COUNT],
    pub(super) queries: AtomicU64,
    pub(super) answers: AtomicU64,
    pub(super) query_rate_refused: AtomicU64,
    pub(super) pit_dup: AtomicU64,
    pub(super) pit_full: AtomicU64,
    pub(super) pit_face_full: AtomicU64,
    pub(super) pit_route_full: AtomicU64,
    pub(super) unmatched: AtomicU64,
    pub(super) late: AtomicU64,
}

//! [`SideTable`]: the forwarder's generic fan-out table for side frames.
//!
//! A *side frame* (first octet [`SIDE_MARKER`](ndn_transport::SIDE_MARKER), see
//! [`ndn_transport::side`]) is not an NDN packet. The face reader peels it
//! before the NDN pipeline and hands it to [`SideTable::on_frame`], which routes
//! it on the 10 octets of its [`SideHeader`]: the id it carries finds a route, a
//! route has **one source face** and any number of **sink faces**, and the frame
//! goes to every sink, once per face, as a reference-counted clone of the same
//! bytes. The table is a lighter cousin of the PIT and holds nothing but opaque
//! 64-bit ids, [`FaceId`]s, times and counters: it never sees a name, a key, a
//! space, a person or a mode, decrypts and verifies nothing, and reads only the keep-alive
//! `UP` and the token of a `QUERY` or an `ANSWER` (the breadcrumb table, below).
//!
//! # How a route comes to be
//!
//! The interface is an NDNLPv2 header on a Data ([`ndn_packet::lp::SideRoute`],
//! TLV 0x0370: id and TTL). In the Data pipeline, after the PIT matched and after
//! validation, for each in-record face `f` other than the arrival face `a` the
//! engine calls [`SideTable::install_live`]`(id, a, f, ttl)` and sends the Data to
//! `f` with the header again, so the next forwarder does the same. A Data that
//! matched no PIT entry installs nothing, nor does one from a face the Interest
//! was not sent out of ([`SideRefusal::NotAsked`]), nor between faces that cannot
//! carry channel frames or are gone ([`SideRefusal::NotCarried`],
//! [`SideRefusal::FaceGone`]); a refusal is counted, logged with its reason, and
//! that face gets the Data **without** the header (bare TLV on a bare-TLV face; the
//! receiver then sees no frames and reports `NoPath`).
//!
//! # Rules the table keeps
//!
//! - A frame of an id from any face but the route's source is dropped
//!   (`wrong_source`); a face that is not a sink of the route cannot refresh or
//!   remove anything with `UP`.
//! - **Never blocks.** A sink is handed the frame with
//!   [`Face::forward_side_from`](ndn_transport::Face::forward_side_from), which
//!   must not wait. A sink that cannot take it costs that sink the frame and is
//!   counted `sink_full`: relays are lossy under congestion, visibly. **A stream frame is the
//!   exception, at a face that reads its channel stream apart** (see
//!   [`Face::side_stream_lane`](ndn_transport::Face::side_stream_lane): a QUIC link, an app's
//!   socket or shared memory), and from a sender inside this process: that face's stream lane, or
//!   that sender, waits, with
//!   the frame in hand, until every live sink has room for it ([`SideTable::stream_room`])
//!   before it calls `on_frame`, and the face stops taking the stream's octets meanwhile, so
//!   the peer's flow control and first-hop hold-back slow its sender. The rule is **per link
//!   stream** (head-of-line: the frames of one stream stay in order, so a sink without room
//!   holds back every route of that stream), and what one sink may cost the others is bounded
//!   ([`LOCAL_HOLD_MAX`], [`LOCAL_SLOW_MAX`] and those of a link); the NDN packets and
//!   datagram frames of the face are read by another task and never wait for it.
//! - `UP` `Keep` refreshes that sink's expiry (its TTL after the Keep) and forwards one Keep to
//!   the route's source while the sink is within its burst
//!   ([`keep_forward_burst`](SideLimits::keep_forward_burst): a sink's first Keeps go at once,
//!   so the source learns the route to each receiver is up, and a relay's one link toward the
//!   source carries the first Keep of every receiver behind it), then at most one per
//!   [`keep_forward_min`](SideLimits::keep_forward_min): at most one frame per 5 s per sink per
//!   hop keeps a path alive. `Unsub`
//!   removes that face's sink; when none is left the route is removed and the
//!   `Unsub` is forwarded to the source.
//! - **Breadcrumbs (the side PIT).** A `QUERY` ([`ndn_transport::side_header::QueryPrefix`])
//!   from a *live sink* of a route leaves `(route id, token) -> (ingress face, expiry)` and goes
//!   up to the route's source as a datagram, with the sink as ingress; the `ANSWER`
//!   ([`AnswerPrefix`]) from the source *removes* the breadcrumb and goes to that one face only.
//!   Bounds [`pit_total`](SideLimits::pit_total), [`pit_per_face`](SideLimits::pit_per_face),
//!   [`pit_per_route`](SideLimits::pit_per_route) with a share held for each live sink of the
//!   route ([`pit_route_reserve`](SideLimits::pit_route_reserve): no sink takes what the others
//!   are owed), a per-face [`query_rate`](SideLimits::query_rate), a per-route rate up to the
//!   source ([`route_query_rate`](SideLimits::route_query_rate), shared out by sink: each sink
//!   keeps its own share of it whatever the others send) and the source face's own
//!   [`SideRate`] (`quota`); a ttl of 100 ms to
//!   [`pit_ttl_max`](SideLimits::pit_ttl_max). Every refusal drops the frame and counts it
//!   (`pit_dup`, `pit_full`, `unmatched`, `late`, ...): no Nack frame is built. A barred sink's
//!   `QUERY` passes, a barred source's `ANSWER` is dropped. docs/specs/channel.md §14.13.
//! - Bounds ([`SideLimits`]): routes, routes per source face, sinks per route,
//!   routes per sink face. A refusal names which ([`SideRefusal`]).
//! - Time is the engine's **monotonic** clock (nanoseconds since the table was made,
//!   [`SideTable::new`]), read through the table's clock, never the wall clock: a step
//!   of the host's time must not lapse every sink or lift every bar. `sweep(now)`,
//!   `bar(face, now)` and `quarantine_for(face, now, length)` take it explicitly so a
//!   caller or a test can supply it.
//! - A face that goes down takes its routes with it
//!   ([`remove_face`](SideTable::remove_face), called at every site where the
//!   engine drops a face; [`drop_gone_faces`](SideTable::drop_gone_faces) in the
//!   sweep catches any other).
//! - **Quarantine.** A barred face has the frames it **sends** dropped
//!   (`quarantined`) and no route installed from it; the NDN traffic over it is not
//!   the table's and goes on. Its `UP` records (`Keep`, `Unsub`) are its own sinks'
//!   management and still count (a route to a barred face is not cut by the bar; it
//!   lapses only if the face stops sending `Keep`s). [`bar`](SideTable::bar) is 60 s,
//!   doubling for each repeat on the same face up to 1 h, back to 60 s after an hour
//!   clean; a call while a bar is live changes nothing. An explicit length is capped
//!   at 1 h.
//! - **Rate.** [`SideRate`] is a bytes-per-second token bucket on what the table
//!   hands one sink face; over it a frame is dropped and counted `quota`.
//!   Default off on the Ethernet kinds, 1 MB/s on the radio kinds
//!   ([`FaceKind::Wfb`], `WifiAware`, `WifiDirect`), per face via
//!   [`set_rate`](SideTable::set_rate) and per kind in [`SideConfig`].

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::Bytes;
use dashmap::DashMap;
use ndn_runtime::Runtime;
use ndn_transport::side_header::{AnswerPrefix, QueryPrefix, SideHeader, SideKind, UpOp, UpRecord};
use ndn_transport::{FaceId, FaceKind, FaceTable, SideClass, SideRefused};
use tracing::warn;

mod hold;
mod state;
mod types;
pub(crate) use hold::Waits;
pub use hold::{
    LINK_HOLD_MAX, LINK_SLOW_MAX, LOCAL_HOLD_MAX, LOCAL_SLOW_MAX, PACE_FRAMES, PACE_RATE,
};
use state::{Crumb, FaceEntry, Parsed, Pit, Quota, Route, Sink, query_share, route_query_admit};
use types::Counters;
pub use types::*;

fn bump(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

/// The longest a face's stream lane holds one stream frame for room at a sink
/// ([`SideTable::stream_room`]) before routing it anyway: a sink that stays full this long is
/// dead for the stream, and its loss of the frame is counted (`stream_stalled`, `sink_full`),
/// and the sink is **demoted** ([`STREAM_LOSSY_BASE`]). A third of the link's own `STREAM_STALL`
/// (30 s, ndn-link.md §9): a peer whose writes make no progress that long has its link closed,
/// and the lane's wait must end, and the inbox it held full drain again, well before the
/// peer's own timer lapses, or a third party's slow sink would cost an honest sender its link.
/// The engine cannot know a peer's setting of the stall (`LinkHandle::set_stream_stall`); the
/// default is what it keeps under. A resource bound on one frame in hand, never a judgement
/// on data.
pub const STREAM_HOLD_MAX: Duration = Duration::from_secs(10);

/// How long a sink face that held a stream lane for [`STREAM_HOLD_MAX`] is **lossy**: for this
/// long the lane does not wait for it, so it gives the sink the stream frames it has room for and
/// loses the rest visibly (`sink_full`), and the link's stream flows for every other sink.
/// Doubles with each repeat of the same face, to `BAR_MAX` (1 h), and starts again at this after
/// `BAR_CLEAN` (1 h) without one. What bounds one face's hold of a link's stream to
/// `STREAM_HOLD_MAX` once in `STREAM_LOSSY_BASE + STREAM_HOLD_MAX`, rather than for every
/// frame behind it. The same for one that cost the others too much before ([`LOCAL_HOLD_MAX`]).
pub const STREAM_LOSSY_BASE: Duration = Duration::from_secs(60);

/// The first bar of a face, doubling per repeat.
const BAR_BASE: Duration = Duration::from_secs(60);
/// The longest bar.
const BAR_MAX: Duration = Duration::from_secs(3600);
/// A face that stays unbarred this long after a bar ended starts again at
/// [`BAR_BASE`].
const BAR_CLEAN: Duration = Duration::from_secs(3600);

/// Where a table's own clock starts, so that 0 can mean "never" in the stamps it keeps.
pub const CLOCK_ORIGIN: u64 = 1_000_000_000;

fn ns(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

/// The forwarder's fan-out table for side frames; see the [module](self).
pub struct SideTable {
    config: SideConfig,
    clock: SideClock,
    routes: DashMap<u64, Arc<Route>>,
    /// Every change to routes, sinks and their per-face counts is made under
    /// this lock, so the counts and the table never disagree; the data path
    /// reads without it.
    quota: Mutex<Quota>,
    faces: DashMap<FaceId, Arc<FaceEntry>>,
    /// The latest time any face is barred until: the data path skips the bar
    /// lookup while it is in the past.
    latest_bar_end: AtomicU64,
    /// The breadcrumbs of the `QUERY` frames in flight. Taken after, never before, `quota`.
    pit: Mutex<Pit>,
    counters: Counters,
    /// When there is first something to sweep (this table's clock).
    pub(crate) soonest: crate::expiry::Soonest,
    /// What the readers of each route cost its sender, for senders inside this process
    /// ([`send_stream`](Self::send_stream)); only of routes that somebody held up.
    own: Mutex<HashMap<(FaceId, u64), Waits>>,
}

impl SideTable {
    /// A table on the engine's monotonic clock ([`Now::now`](ndn_runtime::Now::now)): its time
    /// is the nanoseconds since the table was made, offset by [`CLOCK_ORIGIN`] so that 0 stays
    /// "never". Not the wall clock: a step of the host's clock (NTP, a VM that resumed) must
    /// neither lapse every sink nor lift every bar.
    pub fn new(config: SideConfig, runtime: Arc<dyn Runtime>) -> Self {
        let start = runtime.now();
        Self::with_clock(
            config,
            Arc::new(move || {
                CLOCK_ORIGIN.saturating_add(ns(runtime.now().saturating_duration_since(start)))
            }),
        )
    }

    /// A table on `clock` (nanoseconds).
    pub fn with_clock(config: SideConfig, clock: SideClock) -> Self {
        Self {
            config,
            clock,
            routes: DashMap::new(),
            quota: Mutex::new(Quota::default()),
            faces: DashMap::new(),
            latest_bar_end: AtomicU64::new(0),
            pit: Mutex::new(Pit::default()),
            counters: Counters::default(),
            soonest: Default::default(),
            own: Mutex::default(),
        }
    }

    /// The table's bounds.
    pub fn limits(&self) -> SideLimits {
        self.config.limits
    }

    /// The TTL a sink installed with `ttl` gets: zero is
    /// [`ttl_default`](SideLimits::ttl_default), anything longer than
    /// [`ttl_max`](SideLimits::ttl_max) is clamped to it.
    pub fn clamp_ttl(&self, ttl: Duration) -> Duration {
        if ttl.is_zero() {
            self.config.limits.ttl_default
        } else {
            ttl.min(self.config.limits.ttl_max)
        }
    }

    /// The table's clock now (ns): what to pass to [`bar`](Self::bar),
    /// [`sweep`](Self::sweep) and [`quarantine_for`](Self::quarantine_for) in a caller
    /// that has no clock of its own.
    pub fn now(&self) -> u64 {
        (self.clock)()
    }

    fn entry(&self, face: FaceId) -> Arc<FaceEntry> {
        if let Some(e) = self.faces.get(&face) {
            return Arc::clone(&e);
        }
        Arc::clone(
            &self
                .faces
                .entry(face)
                .or_insert_with(|| Arc::new(FaceEntry::new())),
        )
    }

    /// Give a face that was just added the rate its kind starts with
    /// ([`SideConfig::rate_for`]).
    pub fn configure_face(&self, face: FaceId, kind: FaceKind) {
        self.set_rate(face, self.config.rate_for(kind));
    }

    /// Set (or, with `None`, clear) the rate limit of sink face `face`.
    pub fn set_rate(&self, face: FaceId, rate: Option<SideRate>) {
        if rate.is_none() && !self.faces.contains_key(&face) {
            return;
        }
        self.entry(face).set_rate(rate, self.now());
    }

    // ---- install ----

    /// Add `sink` to route `id`, creating the route with `source` if it does
    /// not exist; refresh the sink's expiry if it is already one. `ttl` is
    /// clamped to [`SideLimits::ttl_max`]; zero means
    /// [`SideLimits::ttl_default`]. Refused, with the table unchanged, when the
    /// route exists with another source, a bound would be exceeded, the sink is
    /// the source, or the source is barred.
    pub fn install(
        &self,
        id: SideId,
        source: FaceId,
        sink: FaceId,
        ttl: Duration,
    ) -> Result<(), SideRefusal> {
        let result = self.install_inner(id, source, sink, ttl, None);
        if let Err(refusal) = result {
            self.note_refusal(refusal);
        }
        result
    }

    /// [`install`](Self::install) for the forwarder's own data path: `faces` is the engine's
    /// face table, and the route is installed only between two faces that are on it and that
    /// can carry channel frames ([`SideRefusal::FaceGone`], [`SideRefusal::NotCarried`]).
    /// Liveness is read under the table's lock, and the teardown of a face leaves the face table
    /// *before* [`remove_face`](Self::remove_face) takes that lock: an install either sees the
    /// face gone, or its sink is removed by the teardown that follows. No route is left to a
    /// face that went while the install was in flight.
    pub fn install_live(
        &self,
        id: SideId,
        source: FaceId,
        sink: FaceId,
        ttl: Duration,
        faces: &FaceTable,
    ) -> Result<(), SideRefusal> {
        let result = self.install_inner(id, source, sink, ttl, Some(faces));
        if let Err(refusal) = result {
            self.note_refusal(refusal);
        }
        result
    }

    fn check_faces(faces: &FaceTable, source: FaceId, sink: FaceId) -> Result<(), SideRefusal> {
        for face in [source, sink] {
            let Some(f) = faces.get(face) else {
                return Err(SideRefusal::FaceGone);
            };
            if f.side_frame_max() == 0 || !f.side_carries(SideClass::Datagram) {
                return Err(SideRefusal::NotCarried);
            }
        }
        Ok(())
    }

    /// Count an install refusal the caller decided (a face the table cannot
    /// see is gone).
    pub fn note_refusal(&self, refusal: SideRefusal) {
        bump(&self.counters.refused[refusal.index()]);
    }

    fn install_inner(
        &self,
        id: SideId,
        source: FaceId,
        sink: FaceId,
        ttl: Duration,
        live: Option<&FaceTable>,
    ) -> Result<(), SideRefusal> {
        let limits = &self.config.limits;
        if source == sink {
            return Err(SideRefusal::SinkIsSource);
        }
        let now = self.now();
        if self.is_quarantined(source, now) {
            return Err(SideRefusal::Quarantined);
        }
        let ttl_ns = ns(self.clamp_ttl(ttl));

        let mut q = self.quota.lock().unwrap();
        if let Some(faces) = live {
            Self::check_faces(faces, source, sink)?;
        }
        let sink_entry = self.entry(sink);
        let share_tolerance = query_share(limits).1;
        let new_sink = || {
            Arc::new(Sink {
                face: sink,
                entry: Arc::clone(&sink_entry),
                ttl_ns: AtomicU64::new(ttl_ns),
                expires: AtomicU64::new(now.saturating_add(ttl_ns)),
                kept: AtomicU64::new(0),
                // A new sink's share starts with its burst spent: one `QUERY`, then its rate. A
                // sink that leaves and joins again gains no fresh burst by it.
                query_tat: AtomicU64::new(now.saturating_add(share_tolerance)),
            })
        };
        let existing = self.routes.get(&id.0).map(|r| Arc::clone(&r));
        match existing {
            Some(route) => {
                if route.source != source {
                    return Err(SideRefusal::SourceMismatch);
                }
                let sinks = route.sinks.load_full();
                if let Some(s) = sinks.iter().find(|s| s.face == sink) {
                    s.ttl_ns.store(ttl_ns, Ordering::Relaxed);
                    s.refresh(now);
                    // The new lifetime may be the shorter one.
                    self.soonest.note(now.saturating_add(ttl_ns));
                    return Ok(());
                }
                if sinks.len() >= limits.sinks_per_route {
                    return Err(SideRefusal::SinkCap);
                }
                if q.per_sink.get(&sink).copied().unwrap_or(0) >= limits.per_sink_face {
                    return Err(SideRefusal::SinkFaceFull);
                }
                let mut v = Vec::with_capacity(sinks.len() + 1);
                v.extend(sinks.iter().cloned());
                v.push(new_sink());
                route.sinks.store(Arc::new(v));
                *q.per_sink.entry(sink).or_insert(0) += 1;
                q.sinks += 1;
            }
            None => {
                if q.routes >= limits.routes {
                    return Err(SideRefusal::TableFull);
                }
                if q.per_source.get(&source).copied().unwrap_or(0) >= limits.per_source_face {
                    return Err(SideRefusal::SourceFull);
                }
                if q.per_sink.get(&sink).copied().unwrap_or(0) >= limits.per_sink_face {
                    return Err(SideRefusal::SinkFaceFull);
                }
                self.routes.insert(
                    id.0,
                    Arc::new(Route {
                        source,
                        sinks: ArcSwap::from_pointee(vec![new_sink()]),
                        frames: AtomicU64::new(0),
                        bytes: AtomicU64::new(0),
                        created: now,
                        source_entry: self.entry(source),
                        query_tat: AtomicU64::new(0),
                    }),
                );
                *q.per_source.entry(source).or_insert(0) += 1;
                *q.per_sink.entry(sink).or_insert(0) += 1;
                q.routes += 1;
                q.sinks += 1;
            }
        }
        self.soonest.note(now.saturating_add(ttl_ns));
        Ok(())
    }

    // ---- the data path ----

    /// Route one frame that arrived on `from`; `faces` is the engine's face
    /// table. **Never blocks.** `from` is the face the frame came over: the
    /// reader's face, or the app face of a locally originated frame.
    pub fn on_frame(&self, from: FaceId, frame: Bytes, faces: &FaceTable) -> SideOutcome {
        let c = &self.counters;
        bump(&c.frames_in);
        c.bytes_in.fetch_add(frame.len() as u64, Ordering::Relaxed);
        let Ok(header) = SideHeader::parse(&frame) else {
            return self.dropped(SideDrop::Malformed);
        };
        let parsed = match header.kind() {
            SideKind::Up => UpRecord::parse(&frame).map(|r| Parsed::Up(r.op)),
            SideKind::Query => QueryPrefix::parse(&frame).map(Parsed::Query),
            SideKind::Answer => AnswerPrefix::parse(&frame).map(Parsed::Answer),
            _ => Ok(Parsed::Fan),
        };
        let Ok(parsed) = parsed else {
            return self.dropped(SideDrop::Malformed);
        };
        let now = self.now();
        // A bar is on what a face SENDS as a source. Its `UP` records are its own sinks'
        // management (`Keep`, `Unsub`): they pass, bounded as ever, and name no route they
        // are not a sink of (`WrongSource`). Dropping them would let the sinks the face holds
        // lapse within the TTL and end the senders' routes to it: the bar would cut the link
        // in both directions. A `QUERY` is likewise a sink's own request, not a frame it
        // sources, and passes; an `ANSWER` is sourced, and is dropped.
        if !matches!(parsed, Parsed::Up(_) | Parsed::Query(_)) && self.is_quarantined(from, now) {
            return self.dropped(SideDrop::Quarantined);
        }
        let Some(route) = self.routes.get(&header.id()).map(|r| Arc::clone(&r)) else {
            return self.dropped(SideDrop::Unrouted);
        };
        match parsed {
            Parsed::Up(op) => self.on_up(header.id(), &route, op, from, frame, faces, now),
            Parsed::Query(query) => self.on_query(&route, query, from, frame, faces, now),
            Parsed::Answer(answer) => self.on_answer(&route, answer, from, frame, faces, now),
            Parsed::Fan => {
                if route.source != from {
                    return self.dropped(SideDrop::WrongSource);
                }
                route.frames.fetch_add(1, Ordering::Relaxed);
                route.bytes.fetch_add(frame.len() as u64, Ordering::Relaxed);
                self.fan_out(&route, frame, header.class(), from, faces, now)
            }
        }
    }

    /// Route a frame the application of the face `from` hands over itself, and say so when the
    /// frame would be lost to a full sink: **`Err(Full)` with nothing counted but `held_back`**
    /// when `frame` is a data-class frame (`DATA`, `CHECKPOINT`, `CONTROL`, of either class) of
    /// a route whose source is `from`, the route has live sinks, and none of them has room for
    /// this frame now ([`Face::side_room_for`](ndn_transport::Face::side_room_for)). The frame
    /// is the sender's again, to keep and offer when there is room ([`SideTable::room`]);
    /// `on_frame` would have dropped it for each full sink and the sender would never have known.
    /// A stream frame is to wait for every sink instead ([`ForwarderEngine::side_send_stream`](
    /// crate::ForwarderEngine::side_send_stream)): here one that has room is enough.
    /// Any other frame (an `UP`, a `QUERY`, an `ANSWER`, one for no route, from a barred face,
    /// from a face that is not the route's source) is `on_frame`'s, with its counts, and is `Ok`.
    /// A sink that has room in the hint and refuses all the same (another sender filled it
    /// between the look and the send) costs that sink the frame, counted `sink_full`, as on any
    /// hop. **Never blocks.**
    pub fn send_local(
        &self,
        from: FaceId,
        frame: Bytes,
        faces: &FaceTable,
    ) -> Result<SideOutcome, SideRefused> {
        if let Ok(header) = SideHeader::parse(&frame)
            && !matches!(
                header.kind(),
                SideKind::Up | SideKind::Query | SideKind::Answer
            )
            && let Some(route) = self.routes.get(&header.id()).map(|r| Arc::clone(&r))
            && route.source == from
            && !self.is_quarantined(from, self.now())
            && !self.has_room(&route, &frame, header.class(), faces, self.now())
        {
            bump(&self.counters.held_back);
            return Err(SideRefused::Full);
        }
        Ok(self.on_frame(from, frame, faces))
    }

    /// Whether `frame`, a frame of its route, would find room at a sink now: at least one live
    /// sink has it for this frame
    /// ([`Face::side_room_for`](ndn_transport::Face::side_room_for): a face whose queues the frame
    /// does not all go through, a radio that picks phys by frame, answers for the queues of this
    /// frame), or the route has no live sink (there is nothing to wait for: the frame goes
    /// nowhere, as `on_frame` would have it), or `frame` is no side frame or of no route. A hint,
    /// as the faces' answer is: room is not reserved. What a sender that `send_local` told `Full`
    /// for this frame waits on.
    pub fn room(&self, frame: &Bytes, faces: &FaceTable) -> bool {
        let Ok(header) = SideHeader::parse(frame) else {
            return true;
        };
        let Some(route) = self.routes.get(&header.id()).map(|r| Arc::clone(&r)) else {
            return true;
        };
        self.has_room(&route, frame, header.class(), faces, self.now())
    }

    /// Whether `frame`, a stream-class frame that arrived over `from`'s channel stream, may be
    /// routed now without a sink the lane waits for losing it: it is no frame of a route (an
    /// `UP`, a `QUERY`, an `ANSWER`, one for no route, from a face that is not the route's
    /// source, from a barred face), or **every** live sink of its route that is still a face
    /// **and that the lane waits for** has room for it
    /// ([`Face::side_room_for`](ndn_transport::Face::side_room_for)). A sink that held a lane
    /// for [`STREAM_HOLD_MAX`] is lossy for a penalty ([`STREAM_LOSSY_BASE`]) and is not
    /// waited for: it is given the frame if it has room and loses it, counted `sink_full`, if
    /// not. What a face's stream lane waits for before `on_frame`, so that a stream frame is
    /// not dropped for want of room (a gap in `Reliable` and `Window`) at a sink that drains.
    /// A hint, as every room is: a sink that had room at the look and refuses all the same
    /// costs the frame, counted `sink_full`. Never blocks.
    pub fn stream_room(&self, from: FaceId, frame: &Bytes, faces: &FaceTable) -> bool {
        let Some((route, class, now)) = self.stream_route(from, frame) else {
            return true;
        };
        route
            .sinks
            .load()
            .iter()
            .all(|sink| !Self::stream_blocks(sink, frame, class, faces, now))
    }

    /// The route of a stream frame the lane must look at the sinks of, with the frame's class
    /// and the time of the look: `None` for every frame that has no sink to wait for.
    fn stream_route(&self, from: FaceId, frame: &Bytes) -> Option<(Arc<Route>, SideClass, u64)> {
        let header = SideHeader::parse(frame).ok()?;
        if matches!(
            header.kind(),
            SideKind::Up | SideKind::Query | SideKind::Answer
        ) {
            return None;
        }
        let route = self.routes.get(&header.id()).map(|r| Arc::clone(&r))?;
        let now = self.now();
        if route.source != from || self.is_quarantined(from, now) {
            return None;
        }
        Some((route, header.class(), now))
    }

    /// Whether `sink` is one the lane waits for and has no room for `frame` now.
    fn stream_blocks(
        sink: &Sink,
        frame: &Bytes,
        class: SideClass,
        faces: &FaceTable,
        now: u64,
    ) -> bool {
        sink.expires.load(Ordering::Relaxed) > now
            && sink.entry.stream_waited_for(now)
            && faces
                .get(sink.face)
                .is_some_and(|face| !face.side_room_for(frame, class))
    }

    /// A stream frame is about to wait for room ([`stream_room`](Self::stream_room)).
    pub(crate) fn count_stream_held(&self) {
        bump(&self.counters.stream_held);
    }

    /// A stream frame waited [`STREAM_HOLD_MAX`] and is routed with a sink still full: count it,
    /// and make each sink that still has no room for it **lossy** for its penalty, so the
    /// lane never waits for that face again until the penalty ends. The face is named in the
    /// log at `warn`, which is what the operator reads to find the member that holds the
    /// stream (the counters are the table's, not a face's).
    pub(crate) fn stream_stalled(&self, from: FaceId, frame: &Bytes, faces: &FaceTable) {
        bump(&self.counters.stream_stalled);
        let Some((route, class, now)) = self.stream_route(from, frame) else {
            return;
        };
        for sink in route.sinks.load().iter() {
            if Self::stream_blocks(sink, frame, class, faces, now) {
                let penalty = sink.entry.demote_stream(now);
                bump(&self.counters.stream_demoted);
                warn!(
                    target: "ndn_engine::side",
                    source = %from,
                    sink = %sink.face,
                    penalty_s = penalty.as_secs(),
                    "a sink held its source link's channel stream for {} s without taking a frame: \
                     it loses stream frames it has no room for, without the stream waiting for it, \
                     for {} s",
                    STREAM_HOLD_MAX.as_secs(),
                    penalty.as_secs()
                );
            }
        }
    }

    fn has_room(
        &self,
        route: &Route,
        frame: &Bytes,
        class: SideClass,
        faces: &FaceTable,
        now: u64,
    ) -> bool {
        let sinks = route.sinks.load();
        let mut live = false;
        for sink in sinks.iter() {
            if sink.expires.load(Ordering::Relaxed) <= now {
                continue;
            }
            live = true;
            if faces
                .get(sink.face)
                .is_some_and(|f| f.side_room_for(frame, class))
            {
                return true;
            }
        }
        !live
    }

    /// A `QUERY` from `from`, which must be a live sink of `route`: leave a breadcrumb for its
    /// token and hand the frame to the route's source as a datagram, with `from` as its ingress
    /// (the way an `UP` goes up). The refusals, cheapest first: not a sink, over the face's
    /// rate, a token already in flight, then each bound; each drops the frame and counts.
    #[allow(clippy::too_many_arguments)]
    fn on_query(
        &self,
        route: &Arc<Route>,
        query: QueryPrefix,
        from: FaceId,
        frame: Bytes,
        faces: &FaceTable,
        now: u64,
    ) -> SideOutcome {
        let limits = &self.config.limits;
        let sinks = route.sinks.load();
        let Some(sink) = sinks
            .iter()
            .find(|s| s.face == from && s.expires.load(Ordering::Relaxed) > now)
        else {
            return self.dropped(SideDrop::WrongSource);
        };
        if !sink
            .entry
            .admit_query(now, limits.query_rate, limits.query_burst)
        {
            return self.dropped(SideDrop::QueryRate);
        }
        let ttl = Duration::from_millis(u64::from(query.ttl_ticks.clamp(1, 100)) * 100)
            .min(limits.pit_ttl_max);
        let crumb = Crumb {
            face: from,
            expires: now.saturating_add(ns(ttl)),
        };
        let key = (query.id, query.token);
        {
            let mut pit = self.pit.lock().unwrap();
            // A breadcrumb that lapsed and was not swept yet is absent, not a duplicate.
            if pit.crumbs.get(&key).is_some_and(|c| c.expires <= now) {
                pit.remove(key);
            }
            if pit.crumbs.contains_key(&key) {
                drop(pit);
                return self.dropped(SideDrop::PitDup);
            }
            let refused = if pit.crumbs.len() >= limits.pit_total {
                Some(SideDrop::PitFull)
            } else if pit.per_face.get(&from).copied().unwrap_or(0) >= limits.pit_per_face {
                Some(SideDrop::PitFaceFull)
            } else if !pit.route_has_room(key.0, from, &sinks, now, limits) {
                Some(SideDrop::PitRouteFull)
            } else {
                None
            };
            if let Some(why) = refused {
                drop(pit);
                return self.dropped(why);
            }
            pit.insert(key, crumb);
        }
        self.soonest.note(crumb.expires);
        // The breadcrumb is in before the frame goes: an answer may come back before this
        // returns. A forward that fails takes it out again, if it is still ours.
        let len = frame.len() as u64;
        // What goes up is paid for before it goes: the sink's share of the route's rate and the
        // route's cell (`route_query_admit`), and the source face's own rate (as every frame
        // handed to a face is).
        if !route_query_admit(route, sink, now, limits) {
            self.unwind(key, crumb);
            return self.dropped(SideDrop::QueryRate);
        }
        let source_entry = &route.source_entry;
        if source_entry.rate_on.load(Ordering::Relaxed) && !source_entry.admit(now, frame.len()) {
            self.unwind(key, crumb);
            return self.dropped(SideDrop::Quota);
        }
        let Some(source) = faces.get(route.source) else {
            self.unwind(key, crumb);
            return self.dropped(SideDrop::SinkFull);
        };
        match source.forward_side_from(frame, SideClass::Datagram, from) {
            Ok(()) => {
                let c = &self.counters;
                bump(&c.queries);
                bump(&c.frames_out);
                c.bytes_out.fetch_add(len, Ordering::Relaxed);
                route.frames.fetch_add(1, Ordering::Relaxed);
                route.bytes.fetch_add(len, Ordering::Relaxed);
                route.source_entry.last_sent.store(now, Ordering::Relaxed);
                SideOutcome::Queried
            }
            Err(refused) => {
                self.unwind(key, crumb);
                self.refused_by_sink(&refused);
                SideOutcome::Dropped(SideDrop::SinkFull)
            }
        }
    }

    /// Take back the breadcrumb of a `QUERY` that could not be forwarded, unless an answer or a
    /// sweep already took it or another query holds the token now.
    fn unwind(&self, key: (u64, u64), crumb: Crumb) {
        let mut pit = self.pit.lock().unwrap();
        if pit
            .crumbs
            .get(&key)
            .is_some_and(|c| c.face == crumb.face && c.expires == crumb.expires)
        {
            pit.remove(key);
        }
    }

    /// An `ANSWER` from `from`, which must be `route`'s source: consume the breadcrumb of its
    /// token and hand the frame, on the class it came on, to the one face that asked. The
    /// breadcrumb goes at the first lookup whatever follows, so a token answers once.
    #[allow(clippy::too_many_arguments)]
    fn on_answer(
        &self,
        route: &Arc<Route>,
        answer: AnswerPrefix,
        from: FaceId,
        frame: Bytes,
        faces: &FaceTable,
        now: u64,
    ) -> SideOutcome {
        if route.source != from {
            return self.dropped(SideDrop::WrongSource);
        }
        let crumb = self.pit.lock().unwrap().remove((answer.id, answer.token));
        let Some(crumb) = crumb else {
            return self.dropped(SideDrop::Unmatched);
        };
        if crumb.expires <= now {
            return self.dropped(SideDrop::Late);
        }
        let Some(face) = faces.get(crumb.face) else {
            return self.dropped(SideDrop::Unmatched);
        };
        let len = frame.len();
        let entry = self.faces.get(&crumb.face).map(|e| Arc::clone(&e));
        if let Some(e) = &entry
            && e.rate_on.load(Ordering::Relaxed)
            && !e.admit(now, len)
        {
            return self.dropped(SideDrop::Quota);
        }
        match face.forward_side_from(frame, answer.class, from) {
            Ok(()) => {
                let c = &self.counters;
                bump(&c.answers);
                bump(&c.frames_out);
                c.bytes_out.fetch_add(len as u64, Ordering::Relaxed);
                route.frames.fetch_add(1, Ordering::Relaxed);
                route.bytes.fetch_add(len as u64, Ordering::Relaxed);
                if let Some(e) = entry {
                    e.last_sent.store(now, Ordering::Relaxed);
                }
                SideOutcome::Answered
            }
            Err(refused) => {
                self.refused_by_sink(&refused);
                SideOutcome::Dropped(SideDrop::SinkFull)
            }
        }
    }

    fn dropped(&self, why: SideDrop) -> SideOutcome {
        let c = &self.counters;
        bump(match why {
            SideDrop::Malformed => &c.malformed,
            SideDrop::Quarantined => &c.quarantined,
            SideDrop::Unrouted => &c.unrouted,
            SideDrop::WrongSource => &c.wrong_source,
            SideDrop::Quota => &c.quota,
            SideDrop::QueryRate => &c.query_rate_refused,
            SideDrop::PitDup => &c.pit_dup,
            SideDrop::PitFull => &c.pit_full,
            SideDrop::PitFaceFull => &c.pit_face_full,
            SideDrop::PitRouteFull => &c.pit_route_full,
            SideDrop::Unmatched => &c.unmatched,
            SideDrop::Late => &c.late,
            SideDrop::SinkFull => &c.sink_full,
        });
        SideOutcome::Dropped(why)
    }

    fn fan_out(
        &self,
        route: &Route,
        frame: Bytes,
        class: SideClass,
        from: FaceId,
        faces: &FaceTable,
        now: u64,
    ) -> SideOutcome {
        let c = &self.counters;
        let sinks = route.sinks.load();
        let (mut live, mut delivered) = (0, 0);
        for sink in sinks.iter() {
            if sink.expires.load(Ordering::Relaxed) <= now {
                continue; // lapsed; the sweep removes it
            }
            live += 1;
            if sink.entry.rate_on.load(Ordering::Relaxed) && !sink.entry.admit(now, frame.len()) {
                bump(&c.quota);
                continue;
            }
            let Some(face) = faces.get(sink.face) else {
                bump(&c.sink_full);
                continue;
            };
            match face.forward_side_from(frame.clone(), class, from) {
                Ok(()) => {
                    delivered += 1;
                    bump(&c.frames_out);
                    sink.entry.last_sent.store(now, Ordering::Relaxed);
                    c.bytes_out.fetch_add(frame.len() as u64, Ordering::Relaxed);
                }
                Err(refused) => self.refused_by_sink(&refused),
            }
        }
        SideOutcome::Routed {
            sinks: live,
            delivered,
            dropped: live - delivered,
        }
    }

    fn refused_by_sink(&self, refused: &SideRefused) {
        let c = &self.counters;
        bump(match refused {
            SideRefused::Full => &c.sink_full,
            SideRefused::Unsupported | SideRefused::PeerLacksChannels | SideRefused::NotCarried => {
                &c.class_unsupported
            }
            _ => &c.sink_error,
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn on_up(
        &self,
        id: u64,
        route: &Arc<Route>,
        op: UpOp,
        from: FaceId,
        frame: Bytes,
        faces: &FaceTable,
        now: u64,
    ) -> SideOutcome {
        let sinks = route.sinks.load();
        let Some(sink) = sinks.iter().find(|s| s.face == from) else {
            return self.dropped(SideDrop::WrongSource);
        };
        match op {
            UpOp::Keep => {
                bump(&self.counters.keeps);
                sink.refresh(now);
                // A sink passes `keep_forward_burst` Keeps in quick succession and then one per
                // `keep_forward_min` (the generic cell rate algorithm over `kept`).
                let limits = &self.config.limits;
                let every = ns(limits.keep_forward_min);
                let allowance =
                    every.saturating_mul(u64::from(limits.keep_forward_burst.max(1)) - 1);
                let owed_until = sink.kept.load(Ordering::Relaxed);
                let due = owed_until.saturating_sub(now) <= allowance;
                let forwarded = due && self.up_to_source(route, frame, from, faces);
                if forwarded {
                    sink.kept
                        .store(owed_until.max(now).saturating_add(every), Ordering::Relaxed);
                    bump(&self.counters.keeps_forwarded);
                }
                SideOutcome::Kept { forwarded }
            }
            UpOp::Unsub => {
                bump(&self.counters.unsubs);
                let route_removed = {
                    let mut q = self.quota.lock().unwrap();
                    self.retain_sinks(&mut q, id, route, |s| s.face != from).1
                };
                let forwarded = route_removed && self.up_to_source(route, frame, from, faces);
                SideOutcome::Unsubscribed {
                    route_removed,
                    forwarded,
                }
            }
        }
    }

    /// Pass an `UP` record to the route's source, as a datagram, telling it
    /// which face it came over.
    fn up_to_source(&self, route: &Route, frame: Bytes, from: FaceId, faces: &FaceTable) -> bool {
        let Some(source) = faces.get(route.source) else {
            return false;
        };
        match source.forward_side_from(frame, SideClass::Datagram, from) {
            Ok(()) => {
                route
                    .source_entry
                    .last_sent
                    .store(self.now(), Ordering::Relaxed);
                true
            }
            Err(refused) => {
                self.refused_by_sink(&refused);
                false
            }
        }
    }

    // ---- removal ----

    /// Remove the sinks of `route` that fail `keep`; the route goes with its
    /// last sink. Returns the number of sinks removed and whether the route
    /// was removed. The caller holds the quota lock.
    fn retain_sinks(
        &self,
        q: &mut Quota,
        id: u64,
        route: &Arc<Route>,
        keep: impl Fn(&Sink) -> bool,
    ) -> (usize, bool) {
        let current = route.sinks.load_full();
        let kept: Vec<Arc<Sink>> = current.iter().filter(|s| keep(s)).cloned().collect();
        let removed = current.len() - kept.len();
        if removed == 0 {
            return (0, false);
        }
        for s in current.iter().filter(|s| !keep(s)) {
            Quota::dec(&mut q.per_sink, s.face);
        }
        q.sinks -= removed;
        if kept.is_empty() {
            // The route is over. A frame in flight still holds this `Arc` (`on_frame` reads the
            // route before it takes the quota lock), so empty it: the pass that comes with the
            // stale `Arc` then finds no sink to count again, and removal is idempotent.
            route.sinks.store(Arc::new(Vec::new()));
            let gone = self
                .routes
                .remove_if(&id, |_, r| Arc::ptr_eq(r, route))
                .is_some();
            if gone {
                Quota::dec(&mut q.per_source, route.source);
                q.routes -= 1;
            }
            (removed, gone)
        } else {
            route.sinks.store(Arc::new(kept));
            (removed, false)
        }
    }

    /// Remove `route` and every sink of it. The caller holds the quota lock.
    fn remove_route(&self, q: &mut Quota, id: u64, route: &Arc<Route>) {
        self.retain_sinks(q, id, route, |_| false);
    }

    fn snapshot(&self) -> Vec<(u64, Arc<Route>)> {
        self.routes
            .iter()
            .map(|r| (*r.key(), Arc::clone(r.value())))
            .collect()
    }

    /// Drop every route `face` is the source of and every sink on `face`; a
    /// route left without sinks goes. Call when a face goes down, **after** it has
    /// left the face table (see [`install_live`](Self::install_live)). Keeps the
    /// face's bar history (a barred link that is dialed again at the same id
    /// is still barred) and drops its rate.
    pub fn remove_face(&self, face: FaceId) {
        let mut sourceless = HashSet::new();
        {
            let mut q = self.quota.lock().unwrap();
            for (id, route) in self.snapshot() {
                if route.source == face {
                    sourceless.insert(id);
                    self.remove_route(&mut q, id, &route);
                } else {
                    self.retain_sinks(&mut q, id, &route, |s| s.face != face);
                }
            }
        }
        // Its breadcrumbs go with it, and those of the routes it was the source of: no answer
        // can come down a route that has no source.
        self.pit
            .lock()
            .unwrap()
            .retain(|key, c| c.face != face && !sourceless.contains(&key.0));
        if let Some(e) = self.faces.get(&face) {
            e.set_rate(None, 0);
            drop(e);
            // Its state is the sweep's to forget.
            self.soonest.note(self.now());
        }
    }

    /// Drop the sinks that lapsed (no `Keep` within their TTL) as of `now`
    /// (ns), and the routes left without any; also forget bar history that is
    /// an hour old. Returns the number of sinks removed. The engine calls it
    /// when the first sink or breadcrumb lapses and when a face went, at most
    /// once a second; until then what lapsed counts in the caps and is used by
    /// nothing.
    pub fn sweep(&self, now: u64) -> usize {
        // Reset before the scan: what is installed during it lowers it again.
        self.soonest.reset();
        let mut removed = 0;
        {
            let mut q = self.quota.lock().unwrap();
            for (id, route) in self.snapshot() {
                removed += self
                    .retain_sinks(&mut q, id, &route, |s| {
                        s.expires.load(Ordering::Relaxed) > now
                    })
                    .0;
                for sink in route.sinks.load().iter() {
                    self.soonest.left(sink.expires.load(Ordering::Relaxed));
                }
            }
        }
        self.counters
            .sinks_lapsed
            .fetch_add(removed as u64, Ordering::Relaxed);
        let clean = ns(BAR_CLEAN);
        self.faces.retain(|_, e| {
            let strikes = e.strikes.lock().unwrap();
            let recent = strikes.count > 0 && now < strikes.last_end.saturating_add(clean);
            e.rate_on.load(Ordering::Relaxed)
                || e.barred_until.load(Ordering::Relaxed) > now
                || recent
                || {
                    let lossy = e.stream_lossy_until.load(Ordering::Relaxed);
                    lossy != 0 && lossy.saturating_add(clean) > now
                }
                || Arc::strong_count(e) > 1
        });
        let mut pit = self.pit.lock().unwrap();
        pit.retain(|_, c| c.expires > now);
        if let Some(at) = pit.crumbs.values().map(|c| c.expires).min() {
            self.soonest.left(at);
        }
        removed
    }

    /// Drop the routes and sinks whose face is no longer in `faces`: the
    /// sweep's catch for any face that left without a `remove_face`.
    pub fn drop_gone_faces(&self, faces: &FaceTable) {
        let mut sourceless = HashSet::new();
        {
            let mut q = self.quota.lock().unwrap();
            for (id, route) in self.snapshot() {
                if faces.get(route.source).is_none() {
                    sourceless.insert(id);
                    self.remove_route(&mut q, id, &route);
                } else {
                    self.retain_sinks(&mut q, id, &route, |s| faces.get(s.face).is_some());
                }
            }
        }
        self.pit
            .lock()
            .unwrap()
            .retain(|key, c| !sourceless.contains(&key.0) && faces.get(c.face).is_some());
    }

    // ---- quarantine ----

    /// Whether `face` is barred at `now` (ns).
    pub fn is_quarantined(&self, face: FaceId, now: u64) -> bool {
        self.latest_bar_end.load(Ordering::Relaxed) > now
            && self
                .faces
                .get(&face)
                .is_some_and(|e| e.barred_until.load(Ordering::Relaxed) > now)
    }

    /// Bar `face` for `length` from `now` (ns): frames it sends are dropped (`quarantined`) and
    /// no route is installed from it; its `UP` records (its own sinks' `Keep`s and `Unsub`s)
    /// still count. A `length` over the longest bar (1 h) is that: no value makes a bar that
    /// never ends. An existing longer bar is kept. NDN traffic over the face is not affected.
    /// Returns the length applied.
    pub fn quarantine_for(&self, face: FaceId, now: u64, length: Duration) -> Duration {
        let length = length.min(BAR_MAX);
        self.bar_until(&self.entry(face), now.saturating_add(ns(length)));
        length
    }

    fn bar_until(&self, entry: &FaceEntry, until: u64) {
        entry.barred_until.fetch_max(until, Ordering::Relaxed);
        self.latest_bar_end.fetch_max(until, Ordering::Relaxed);
    }

    /// End `face`'s bar now. Its history stays, so the next [`bar`](Self::bar)
    /// still doubles.
    pub fn lift(&self, face: FaceId) {
        if let Some(e) = self.faces.get(&face) {
            e.barred_until.store(0, Ordering::Relaxed);
        }
    }

    /// Bar `face` for the next length of its history: 60 s, doubling for each
    /// repeat on the same face up to 1 h, and back to 60 s once the face has
    /// been clean for an hour since its last bar ended. Returns the length
    /// applied. While a bar is live a call changes nothing, not even the history (one
    /// incident that is reported twice, as a checkpoint lags the frames, is one bar, not two
    /// doublings), and returns what is left of the live bar.
    pub fn bar(&self, face: FaceId, now: u64) -> Duration {
        let entry = self.entry(face);
        let mut strikes = entry.strikes.lock().unwrap();
        let live_until = entry.barred_until.load(Ordering::Relaxed);
        if live_until > now {
            return Duration::from_nanos(live_until - now);
        }
        if strikes.count > 0 && now >= strikes.last_end.saturating_add(ns(BAR_CLEAN)) {
            strikes.count = 0;
        }
        let doubled = BAR_BASE
            .checked_mul(1u32 << strikes.count.min(16))
            .unwrap_or(BAR_MAX);
        let length = doubled.min(BAR_MAX);
        strikes.count = strikes.count.saturating_add(1);
        strikes.last_end = strikes.last_end.max(now.saturating_add(ns(length)));
        self.bar_until(&entry, now.saturating_add(ns(length)));
        length
    }

    // ---- read ----

    /// Live sinks of route `id`; a sender with none sends nothing.
    pub fn sinks(&self, id: SideId) -> usize {
        self.routes.get(&id.0).map_or(0, |r| r.sinks.load().len())
    }

    /// The largest datagram frame route `id`'s sinks take **now**: the smallest
    /// [`side_frame_max`](ndn_transport::Face::side_frame_max) over the sink faces that carry
    /// datagrams, each read live (a link's follows its path MTU search). `None`: the route has
    /// no such sink (or no route), so the table knows no limit. It names the first hop only:
    /// what a relay's own sinks take is that relay's table's to say. A sender asks it for each
    /// frame it builds, so a frame is never built over what a sink takes at that moment; a
    /// limit that falls after, a frame already built is refused by the link (counted
    /// `sink_error`) and lost like any datagram, never cut. A lapsed sink still counts until the
    /// sweep removes it, which only makes the answer smaller.
    pub fn datagram_limit(&self, id: SideId, faces: &FaceTable) -> Option<usize> {
        let route = self.routes.get(&id.0)?;
        Self::sinks_datagram_limit(&route, faces)
    }

    fn sinks_datagram_limit(route: &Route, faces: &FaceTable) -> Option<usize> {
        let sinks = route.sinks.load();
        let mut limit: Option<usize> = None;
        for sink in sinks.iter() {
            let Some(face) = faces.get(sink.face) else {
                continue;
            };
            if !face.side_carries(SideClass::Datagram) {
                continue;
            }
            let max = face.side_frame_max();
            limit = Some(limit.map_or(max, |l| l.min(max)));
        }
        limit
    }

    /// How long ago a side frame last went out over `face` (to it as a sink, or an `UP` record
    /// to it as a source), in ns on the table's clock; `None` if never. The idle reaper counts
    /// it as the face's activity, as it does an NDN packet: frames the face *receives* are
    /// stamped by the reader.
    pub fn idle_ns(&self, face: FaceId) -> Option<u64> {
        let last = self.faces.get(&face)?.last_sent.load(Ordering::Relaxed);
        (last != 0).then(|| self.now().saturating_sub(last))
    }

    /// Routes that have `face` as their source or as a sink.
    pub fn routes_to(&self, face: FaceId) -> usize {
        let q = self.quota.lock().unwrap();
        q.per_source.get(&face).copied().unwrap_or(0) + q.per_sink.get(&face).copied().unwrap_or(0)
    }

    /// Every route, ordered by id. Read-only.
    pub fn list(&self) -> Vec<RouteInfo> {
        let now = self.now();
        let mut out: Vec<RouteInfo> = self
            .snapshot()
            .into_iter()
            .map(|(id, route)| RouteInfo {
                id,
                source: route.source,
                sinks: route
                    .sinks
                    .load()
                    .iter()
                    .map(|s| SinkInfo {
                        face: s.face,
                        expires_in: Duration::from_nanos(
                            s.expires.load(Ordering::Relaxed).saturating_sub(now),
                        ),
                    })
                    .collect(),
                frames: route.frames.load(Ordering::Relaxed),
                bytes: route.bytes.load(Ordering::Relaxed),
                age: Duration::from_nanos(now.saturating_sub(route.created)),
            })
            .collect();
        out.sort_by_key(|r| r.id);
        out
    }

    /// The faces currently barred, with when each bar ends (ns).
    pub fn quarantined(&self) -> Vec<(FaceId, u64)> {
        let now = self.now();
        let mut out: Vec<(FaceId, u64)> = self
            .faces
            .iter()
            .filter_map(|e| {
                let until = e.barred_until.load(Ordering::Relaxed);
                (until > now).then_some((*e.key(), until))
            })
            .collect();
        out.sort_by_key(|(f, _)| f.0);
        out
    }

    /// The counters.
    pub fn stats(&self) -> SideStats {
        let (routes, sinks) = {
            let q = self.quota.lock().unwrap();
            (q.routes as u64, q.sinks as u64)
        };
        let c = &self.counters;
        let get = |a: &AtomicU64| a.load(Ordering::Relaxed);
        let refused = |r: SideRefusal| get(&c.refused[r.index()]);
        SideStats {
            routes,
            sinks,
            frames_in: get(&c.frames_in),
            bytes_in: get(&c.bytes_in),
            frames_out: get(&c.frames_out),
            bytes_out: get(&c.bytes_out),
            unrouted: get(&c.unrouted),
            wrong_source: get(&c.wrong_source),
            malformed: get(&c.malformed),
            class_unsupported: get(&c.class_unsupported),
            quota: get(&c.quota),
            quarantined: get(&c.quarantined),
            sink_full: get(&c.sink_full),
            held_back: get(&c.held_back),
            stream_held: get(&c.stream_held),
            stream_stalled: get(&c.stream_stalled),
            stream_demoted: get(&c.stream_demoted),
            sink_error: get(&c.sink_error),
            keeps: get(&c.keeps),
            keeps_forwarded: get(&c.keeps_forwarded),
            unsubs: get(&c.unsubs),
            sinks_lapsed: get(&c.sinks_lapsed),
            refused_table_full: refused(SideRefusal::TableFull),
            refused_source_full: refused(SideRefusal::SourceFull),
            refused_sink_cap: refused(SideRefusal::SinkCap),
            refused_sink_face_full: refused(SideRefusal::SinkFaceFull),
            refused_source_mismatch: refused(SideRefusal::SourceMismatch),
            refused_sink_is_source: refused(SideRefusal::SinkIsSource),
            refused_quarantined: refused(SideRefusal::Quarantined),
            refused_face_gone: refused(SideRefusal::FaceGone),
            refused_not_carried: refused(SideRefusal::NotCarried),
            refused_not_asked: refused(SideRefusal::NotAsked),
            breadcrumbs: self.pit.lock().unwrap().crumbs.len() as u64,
            queries: get(&c.queries),
            answers: get(&c.answers),
            query_rate_refused: get(&c.query_rate_refused),
            pit_dup: get(&c.pit_dup),
            pit_full: get(&c.pit_full),
            pit_face_full: get(&c.pit_face_full),
            pit_route_full: get(&c.pit_route_full),
            unmatched: get(&c.unmatched),
            late: get(&c.late),
        }
    }
}

/// Looks for room a waiter makes, yielding between them, before it sleeps ([`room_backoff`]):
/// a local sender told `Full` and a stream lane. A link's datagram buffer drains in well under
/// one sleep.
pub const ROOM_YIELDS: u32 = 256;

/// The first sleep between two looks for room at a sink, by a sender held back for want of it
/// ([`SideTable::room`]) or a stream lane without event-driven readiness.
pub const ROOM_RECHECK: Duration = Duration::from_millis(1);
/// The sleep between looks doubles, to 16 times [`ROOM_RECHECK`], after each this many looks
/// that found no room.
pub const ROOM_BACKOFF_EVERY: u32 = 32;

/// The sleep before look number `looks` (from 0) of a wait for room: [`ROOM_RECHECK`] for the
/// first [`ROOM_BACKOFF_EVERY`], then 2, 4, 8 and at most 16 ms, so a sink that stays full is
/// looked at 60 times a second, not 1,000. The one schedule of every wait for room at a sink.
pub fn room_backoff(looks: u32) -> Duration {
    ROOM_RECHECK * (1 << (looks / ROOM_BACKOFF_EVERY).min(4))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table() -> SideTable {
        SideTable::with_clock(SideConfig::default(), Arc::new(|| CLOCK_ORIGIN))
    }

    fn counts(table: &SideTable, face: FaceId) -> (usize, usize, usize) {
        let q = table.quota.lock().unwrap();
        (
            q.routes,
            q.sinks,
            q.per_sink.get(&face).copied().unwrap_or(0),
        )
    }

    /// A frame in flight holds a route's `Arc` without the quota lock (`on_frame` reads the route,
    /// then `on_up` takes the lock to remove a sink). If the route is removed meanwhile (its source
    /// face was cancelled), the pass that holds the stale `Arc` found the route's sinks still in
    /// it and counted them a second time: `q.sinks -= removed` overflowed (a panic in the
    /// forwarder's worker with the quota mutex held, which poisons it), and `per_sink` lost the
    /// count of another route's sink on the same face.
    #[test]
    fn removing_a_route_twice_counts_its_sinks_once() {
        let table = table();
        let (source, other_source, sink) = (FaceId(10), FaceId(11), FaceId(20));
        let ttl = Duration::from_secs(10);
        table.install(SideId(1), source, sink, ttl).unwrap();
        table.install(SideId(1), source, FaceId(21), ttl).unwrap();
        table.install(SideId(2), other_source, sink, ttl).unwrap();
        assert_eq!(counts(&table, sink), (2, 3, 2));

        // The frame in flight: the route as `on_frame` read it.
        let stale = table.routes.get(&1).map(|r| Arc::clone(&r)).unwrap();

        // The route's source face goes: both its sinks are removed and counted.
        table.remove_face(source);
        assert_eq!(
            counts(&table, sink),
            (1, 1, 1),
            "route 2 holds the one sink"
        );

        // The stale pass (an `Unsub` of `sink`, then the whole route) removes nothing.
        {
            let mut q = table.quota.lock().unwrap();
            assert_eq!(
                table.retain_sinks(&mut q, 1, &stale, |s| s.face != sink),
                (0, false),
                "the route is gone: its sinks are not counted again"
            );
            table.remove_route(&mut q, 1, &stale);
        }
        assert_eq!(
            counts(&table, sink),
            (1, 1, 1),
            "route 2's sink is still counted"
        );
        assert_eq!(table.sinks(SideId(2)), 1);
    }

    /// The same pass with nothing else in the table: the count is zero, and subtracting from it
    /// is the overflow that panicked the worker (A6Read's restart rig, once in about 40 runs).
    #[test]
    fn a_stale_pass_over_a_removed_route_does_not_underflow_the_quota() {
        let table = table();
        let ttl = Duration::from_secs(10);
        table
            .install(SideId(1), FaceId(10), FaceId(20), ttl)
            .unwrap();
        let stale = table.routes.get(&1).map(|r| Arc::clone(&r)).unwrap();
        table.remove_face(FaceId(10));
        assert_eq!(counts(&table, FaceId(20)), (0, 0, 0));
        let mut q = table.quota.lock().unwrap();
        assert_eq!(table.retain_sinks(&mut q, 1, &stale, |_| false), (0, false));
        assert_eq!(q.sinks, 0);
    }
}

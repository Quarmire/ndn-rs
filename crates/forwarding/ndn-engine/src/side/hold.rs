//! How long a reader of the ordered stream may hold up the others.
//!
//! Whoever hands on a frame of the ordered stream (the stream lane of the face it came over, or a
//! sender inside this process) waits until every sink of its route has room. While it waits the
//! sender's other listeners hear nothing, its proofs among it, and give it up after 3 s. So each
//! **counts across frames** what each sink cost it, and stops waiting for one that costs too much:
//! that one is lossy for a while ([`STREAM_LOSSY_BASE`](super::STREAM_LOSSY_BASE)), and its reader is
//! told what it missed.
//!
//! There are two accounts for each sink. At each look the time since the last one is added to those
//! of each sink that had no room then.
//!
//! * **It takes nothing**, or nearly: at [`LOCAL_HOLD_MAX`] for a program of this device, at
//!   [`LINK_HOLD_MAX`] for a link. When the frame has gone on, what it waited is given back, up to
//!   [`CREDIT`] or the time the frame takes at [`CREDIT_RATE`]; and the time between two frames that
//!   waited. A link that nobody else waits behind is not given up by this, but at
//!   [`STREAM_HOLD_MAX`](super::STREAM_HOLD_MAX) for one frame.
//! * **It takes just enough**: at [`LOCAL_SLOW_MAX`], and [`LINK_SLOW_MAX`] for a link. Counted only
//!   while somebody else waits behind it. What went on is given back at [`PACE_FRAMES`] a second or
//!   [`PACE_RATE`], whichever is more, and of the time between two frames that waited a tenth. So
//!   nobody makes the others go slower than that for longer, or for more than a tenth of the time.
//!
//! What each counts is its own: whatever a reader takes from others, and whoever sends to it, changes
//! nothing of it.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_runtime::Runtime;
use ndn_transport::face::ScopePolicy;
use ndn_transport::side_header::SideHeader;
use ndn_transport::{FaceId, FaceTable, SideRefused};
use tracing::warn;

use super::{
    FaceEntry, ROOM_YIELDS, Route, STREAM_HOLD_MAX, SideTable, Sink, bump, ns, room_backoff,
};

/// How long a program of this device may hold up a sender's other listeners, in all, before nobody
/// waits for it. Below the 3 s after which a listener gives up a sender whose proofs do not come.
pub const LOCAL_HOLD_MAX: Duration = Duration::from_secs(2);

/// The same for a link. Longer than for a program, so that a forwarder at its other end has given up
/// its own reader before it is given up itself; and below the 3 s.
pub const LINK_HOLD_MAX: Duration = Duration::from_millis(2_250);

/// How long a program of this device may make a sender's other listeners go slower than the pace
/// nobody has to fall below ([`PACE_FRAMES`], [`PACE_RATE`]).
pub const LOCAL_SLOW_MAX: Duration = Duration::from_secs(30);

/// The same for a link; longer for the same reason.
pub const LINK_SLOW_MAX: Duration = Duration::from_secs(40);

/// Frames a second, and octets a second, at which nobody is too slow for the others.
pub const PACE_FRAMES: u32 = 256;
pub const PACE_RATE: u32 = 1 << 20;

/// The most a sink is given back for a frame it takes, however short: with this, one that takes 16
/// a second is not taken for one that takes nothing.
const CREDIT: Duration = LOCAL_HOLD_MAX.checked_div(32).expect("not by zero");

/// Octets a second at which a sink that takes a long frame is not taken for one that takes nothing.
const CREDIT_RATE: u32 = 128 << 10;

/// The most that one look counts: who was not run itself blames nobody for it.
const LOOK_MAX: Duration = Duration::from_millis(250);

/// How often a sender that waits tells its ring ([`SideTable::ring_wait`]): at least once a second,
/// inside the two seconds a ring's writer trusts a declared wait for.
const NOTE_EVERY: Duration = Duration::from_secs(1);

/// The time `octets` take at `rate` a second, in ns.
fn at_rate(octets: u64, rate: u32) -> u64 {
    octets.saturating_mul(1_000_000_000) / u64::from(rate)
}

/// How long one who hands on frames waited for sinks (times in ns, of the table's clock).
#[derive(Default)]
pub(crate) struct Waits {
    sinks: Vec<Waited>,
    /// The last look, or when the last frame that waited went on.
    looked: u64,
    /// What went on since a frame waited last, that one with it.
    frames: u64,
    octets: u64,
    /// Whether routes of the same source have other sinks than those that have no room, and when
    /// that was looked up. Only frames of one face's stream wait behind each other.
    behind: Option<(u64, bool)>,
}

/// How long it waited for one sink.
struct Waited {
    face: FaceId,
    entry: Arc<FaceEntry>,
    /// In all, less what was given back: as one that takes nothing, and as one too slow.
    still: u64,
    slow: u64,
    /// For the frame that waits now.
    frame: u64,
    /// It had no room at the last look, and somebody waited behind it.
    full: bool,
    holds: bool,
}

impl Waits {
    /// A frame of `octets` went on.
    pub(crate) fn passed(&mut self, octets: usize) {
        self.frames += 1;
        self.octets += octets as u64;
    }

    /// The frame that waited, of `octets`, goes on.
    fn over(&mut self, octets: usize) {
        let credit = ns(CREDIT).max(at_rate(octets as u64, CREDIT_RATE));
        for sink in &mut self.sinks {
            sink.still -= std::mem::take(&mut sink.frame).min(credit);
            (sink.full, sink.holds) = (false, false);
        }
    }

    /// Nothing is held against anybody.
    pub(crate) fn is_empty(&self) -> bool {
        self.sinks.is_empty()
    }

    /// Whether everything is given back by `now`, if no frame waits until then.
    pub(crate) fn is_over(&self, now: u64) -> bool {
        now.saturating_sub(self.looked) > 10 * ns(LINK_SLOW_MAX)
    }
}

impl SideTable {
    /// A frame begins to wait for room: [`look`](Self::look) follows.
    fn wait(&self, waits: &mut Waits) {
        let now = self.now();
        let between = now.saturating_sub(waits.looked);
        let (frames, octets) = (
            std::mem::take(&mut waits.frames),
            std::mem::take(&mut waits.octets),
        );
        let paced = at_rate(frames, PACE_FRAMES).max(at_rate(octets, PACE_RATE));
        waits.sinks.retain_mut(|sink| {
            sink.still = sink.still.saturating_sub(between);
            sink.slow = sink.slow.saturating_sub(paced.saturating_add(between / 10));
            sink.still > 0 || sink.slow > 0
        });
        waits.looked = now;
    }

    /// `frame`, which came from `from`, waits: count the time since the last look, and give up each
    /// sink that cost too much. `lane`: frames of other routes of `from` wait behind it.
    fn look(&self, waits: &mut Waits, lane: bool, from: FaceId, frame: &Bytes, faces: &FaceTable) {
        let now = self.now();
        let waited = now.saturating_sub(waits.looked).min(ns(LOOK_MAX));
        waits.looked = now;
        for sink in &mut waits.sinks {
            if std::mem::take(&mut sink.full) {
                sink.still += waited;
                sink.frame += waited;
            }
            if std::mem::take(&mut sink.holds) {
                sink.slow += waited;
            }
        }
        let Some((route, class, _)) = self.stream_route(from, frame) else {
            return;
        };
        let sinks = route.sinks.load();
        let blocks = |s: &Sink| Self::stream_blocks(s, frame, class, faces, now);
        let (full, others): (Vec<&Sink>, Vec<&Sink>) =
            sinks.iter().map(Arc::as_ref).partition(|s| blocks(s));
        let has_room = |s: &&Sink| Self::is_waited_for(s, faces, now);
        let holds =
            others.iter().any(has_room) || (lane && self.is_behind(waits, from, &full, faces, now));
        for one in full {
            let at = waits.sinks.iter().position(|s| s.face == one.face);
            let at = at.unwrap_or_else(|| {
                waits.sinks.push(Waited {
                    face: one.face,
                    entry: Arc::clone(&one.entry),
                    still: 0,
                    slow: 0,
                    frame: 0,
                    full: false,
                    holds: false,
                });
                waits.sinks.len() - 1
            });
            let local = (faces.get(one.face))
                .is_some_and(|f| f.kind().scope_policy() == ScopePolicy::AlwaysLocal);
            let sink = &mut waits.sinks[at];
            let (still, slow) = match local {
                true => (LOCAL_HOLD_MAX, LOCAL_SLOW_MAX),
                false => (LINK_HOLD_MAX, LINK_SLOW_MAX),
            };
            let stands_still = sink.still >= ns(still) && (local || holds);
            if !stands_still && sink.slow < ns(slow) {
                (sink.full, sink.holds) = (true, holds);
                continue;
            }
            let (how, held) = match stands_still {
                true => ("took nothing", still),
                false => ("was slower than anybody has to be", slow),
            };
            (sink.still, sink.slow, sink.frame) = (0, 0, 0);
            let penalty = sink.entry.demote_stream(now);
            bump(&self.counters.stream_demoted);
            warn!(
                target: "ndn_engine::side",
                source = %from,
                sink = %one.face,
                penalty_s = penalty.as_secs(),
                "a sink {how} and held up the stream frames of others for {held:?} in all: it loses \
                 those it has no room for, without anybody waiting for it, for {} s",
                penalty.as_secs()
            );
        }
    }

    /// Whether `sink` is there and waited for.
    fn is_waited_for(sink: &Sink, faces: &FaceTable, now: u64) -> bool {
        sink.expires.load(std::sync::atomic::Ordering::Relaxed) > now
            && sink.entry.stream_waited_for(now)
            && faces.get(sink.face).is_some()
    }

    /// Whether another route of `from` has a sink that is none of `full`: its frames may wait behind
    /// the one that waits. Looked up once in [`LOOK_MAX`].
    fn is_behind(
        &self,
        waits: &mut Waits,
        from: FaceId,
        full: &[&Sink],
        faces: &FaceTable,
        now: u64,
    ) -> bool {
        if let Some((at, behind)) = waits.behind
            && now.saturating_sub(at) < ns(LOOK_MAX)
        {
            return behind;
        }
        let other =
            |s: &Sink| full.iter().all(|f| f.face != s.face) && Self::is_waited_for(s, faces, now);
        let has = |r: &Arc<Route>| r.source == from && r.sinks.load().iter().any(|s| other(s));
        let behind = self.routes.iter().any(|r| has(r.value()));
        waits.behind = Some((now, behind));
        behind
    }

    /// First live, waited-for sink that currently lacks room for `frame`, with its class.
    fn first_blocked_sink(
        &self,
        from: FaceId,
        frame: &Bytes,
        faces: &FaceTable,
    ) -> Option<(Arc<ndn_transport::Face>, ndn_transport::SideClass)> {
        let now = self.now();
        let (route, class, _) = self.stream_route(from, frame)?;
        let sinks = route.sinks.load();
        for sink in sinks.iter() {
            if Self::stream_blocks(sink, frame, class, faces, now)
                && let Some(face) = faces.get(sink.face)
            {
                return Some((face, class));
            }
        }
        None
    }

    /// Wait until every sink of `frame`, of the ordered stream and from `from`, that is waited for
    /// has room for it. It ends: a sink that costs the others too much is waited for no more, and no
    /// frame waits longer than [`STREAM_HOLD_MAX`]. `lane`: see [`look`](Self::look).
    pub(crate) async fn until_room(
        &self,
        waits: &mut Waits,
        lane: bool,
        (from, frame): (FaceId, &Bytes),
        faces: &FaceTable,
        runtime: &dyn Runtime,
    ) {
        // A ring's writer must not take this wait for a stall of its reader: it is told, and told
        // again within every second of it (SHAPES-RING §3.5).
        self.ring_wait(from, faces, true);
        let mut noted = runtime.now();
        let (mut yields, mut sleeps, mut waited) = (0u32, 0u32, Duration::ZERO);
        // If an event wake fires while room is still unavailable (e.g. another sink
        // on a multi-sink route is still full), take one backoff sleep before
        // re-arming event wait so we never spin.
        let mut skip_event_once = false;
        self.wait(waits);
        self.look(waits, lane, from, frame, faces);
        loop {
            let mut woke_by_event = false;
            let skipped_event = std::mem::take(&mut skip_event_once);
            let blocked = (!skipped_event)
                .then(|| self.first_blocked_sink(from, frame, faces))
                .flatten();

            if let Some((sink_face, class)) = blocked {
                let step = room_backoff(sleeps);
                let mut event_ready = std::pin::pin!(sink_face.side_room_ready(class, frame.len()));
                let sleep_fut = runtime.sleep(step);
                tokio::pin!(sleep_fut);
                let event_out = tokio::select! {
                    biased;
                    r = &mut event_ready => Some(r),
                    () = &mut sleep_fut => None,
                };
                match event_out {
                    Some(Some(())) => {
                        woke_by_event = true;
                    }
                    Some(None) => {
                        // Transport has no event-driven readiness for this block:
                        // fall back to the bounded yield + backoff schedule.
                        if yields < ROOM_YIELDS {
                            yields += 1;
                            tokio::task::yield_now().await;
                        } else {
                            sleeps += 1;
                            waited += step;
                            sleep_fut.await;
                        }
                    }
                    None => {
                        sleeps += 1;
                        waited += step;
                    }
                }
            } else if !skipped_event && yields < ROOM_YIELDS {
                yields += 1;
                tokio::task::yield_now().await;
            } else {
                let step = room_backoff(sleeps);
                sleeps += 1;
                waited += step;
                runtime.sleep(step).await;
            }

            let room = self.stream_room(from, frame, faces);
            if room || sleeps > 0 || woke_by_event {
                self.look(waits, lane, from, frame, faces);
            }
            if room {
                break;
            }
            if woke_by_event {
                skip_event_once = true;
            }
            if waited >= STREAM_HOLD_MAX {
                self.stream_stalled(from, frame, faces);
                break;
            }
            if runtime.now().saturating_duration_since(noted) >= NOTE_EVERY {
                self.ring_wait(from, faces, true);
                noted = runtime.now();
            }
        }
        waits.over(frame.len());
        self.ring_wait(from, faces, false);
    }

    /// Hand over `frame`, of the ordered stream, for the application of `from`, which waits here as
    /// a face's stream lane does: no reader that is waited for loses it. Frames of different routes
    /// do not wait for each other; those of one route are to be sent one after the other.
    pub(crate) async fn send_stream(
        &self,
        from: FaceId,
        frame: Bytes,
        faces: &FaceTable,
        runtime: &dyn Runtime,
    ) -> Result<(), SideRefused> {
        let of = (from, SideHeader::parse(&frame).map_or(0, |h| h.id()));
        let mut waits = self.own.lock().unwrap().remove(&of).unwrap_or_default();
        if !self.stream_room(from, &frame, faces) {
            bump(&self.counters.held_back);
            self.until_room(&mut waits, false, (from, &frame), faces, runtime)
                .await;
            if faces.get(from).is_none() {
                return Err(SideRefused::Closed);
            }
            let now = self.now();
            let mut own = self.own.lock().unwrap();
            own.retain(|_, waits| !waits.is_over(now));
        }
        waits.passed(frame.len());
        self.on_frame(from, frame, faces);
        if !waits.is_empty() {
            self.own.lock().unwrap().insert(of, waits);
        }
        Ok(())
    }
}

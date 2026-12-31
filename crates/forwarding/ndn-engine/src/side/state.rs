use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use ndn_transport::FaceId;
use ndn_transport::side_header::{AnswerPrefix, QueryPrefix, UpOp};

#[allow(unused_imports)]
use super::{BAR_CLEAN, BAR_MAX, STREAM_LOSSY_BASE, SideLimits, SideRate, SideTable, ns};

/// Per-face state: the rate bucket and the bar history. Shared with the sinks
/// that name the face, so the hot path takes no lookup for the rate.
pub(super) struct FaceEntry {
    pub(super) rate_on: AtomicBool,
    pub(super) bucket: Mutex<Option<Bucket>>,
    /// The face is barred until this time (ns); 0: never was.
    pub(super) barred_until: AtomicU64,
    pub(super) strikes: Mutex<Strikes>,
    /// The last time a side frame was handed to this face (ns).
    pub(super) last_sent: AtomicU64,
    /// The theoretical arrival time (ns) of this face's `QUERY` allowance: the face may send a
    /// `QUERY` while it is within the burst of it (the generic cell rate algorithm).
    pub(super) query_tat: AtomicU64,
    /// The face is a sink a stream lane does not wait for until this time (ns); 0: never was
    /// ([`STREAM_LOSSY_BASE`]).
    pub(super) stream_lossy_until: AtomicU64,
    /// How many times in a row the face held a stream lane for the bound.
    pub(super) stream_strikes: AtomicU32,
}

pub(super) struct Bucket {
    pub(super) rate: u64,
    pub(super) tokens: i64,
    pub(super) last: u64,
}

#[derive(Default)]
pub(super) struct Strikes {
    pub(super) count: u32,
    /// When the last bar ended.
    pub(super) last_end: u64,
}

impl FaceEntry {
    pub(super) fn new() -> Self {
        Self {
            rate_on: AtomicBool::new(false),
            bucket: Mutex::new(None),
            barred_until: AtomicU64::new(0),
            last_sent: AtomicU64::new(0),
            query_tat: AtomicU64::new(0),
            strikes: Mutex::new(Strikes::default()),
            stream_lossy_until: AtomicU64::new(0),
            stream_strikes: AtomicU32::new(0),
        }
    }

    /// Whether a stream lane waits for this face as a sink at `now`.
    pub(super) fn stream_waited_for(&self, now: u64) -> bool {
        self.stream_lossy_until.load(Ordering::Relaxed) <= now
    }

    /// The face held a stream lane for the bound: it is lossy for the next penalty, which
    /// doubles with each repeat and starts again after [`BAR_CLEAN`] clean. Returns the length.
    pub(super) fn demote_stream(&self, now: u64) -> Duration {
        let until = self.stream_lossy_until.load(Ordering::Relaxed);
        let strikes = if until != 0 && now >= until.saturating_add(ns(BAR_CLEAN)) {
            0
        } else {
            self.stream_strikes.load(Ordering::Relaxed)
        };
        let length = STREAM_LOSSY_BASE
            .checked_mul(1u32 << strikes.min(16))
            .unwrap_or(BAR_MAX)
            .min(BAR_MAX);
        self.stream_strikes
            .store(strikes.saturating_add(1), Ordering::Relaxed);
        self.stream_lossy_until
            .fetch_max(now.saturating_add(ns(length)), Ordering::Relaxed);
        length
    }

    pub(super) fn set_rate(&self, rate: Option<SideRate>, now: u64) {
        let mut bucket = self.bucket.lock().unwrap();
        *bucket = rate.map(|r| Bucket {
            rate: r.bytes_per_sec,
            tokens: i64::try_from(r.bytes_per_sec).unwrap_or(i64::MAX),
            last: now,
        });
        self.rate_on.store(rate.is_some(), Ordering::Relaxed);
    }

    /// Whether a frame of `len` octets may go to the face now; charges it.
    pub(super) fn admit(&self, now: u64, len: usize) -> bool {
        let mut bucket = self.bucket.lock().unwrap();
        let Some(b) = bucket.as_mut() else {
            return true;
        };
        let elapsed = now.saturating_sub(b.last);
        b.last = now;
        let add = (u128::from(elapsed) * u128::from(b.rate) / 1_000_000_000) as i64;
        let burst = i64::try_from(b.rate).unwrap_or(i64::MAX);
        b.tokens = b.tokens.saturating_add(add).min(burst);
        if b.tokens > 0 {
            b.tokens = b
                .tokens
                .saturating_sub(i64::try_from(len).unwrap_or(i64::MAX));
            true
        } else {
            false
        }
    }

    /// Whether this face may send a `QUERY` now, at `rate` a second with `burst` in quick
    /// succession; charges it. A rate of 0 refuses every `QUERY`.
    pub(super) fn admit_query(&self, now: u64, rate: u32, burst: u32) -> bool {
        cell_admit(&self.query_tat, now, rate, burst)
    }
}

pub(super) struct Sink {
    pub(super) face: FaceId,
    pub(super) entry: Arc<FaceEntry>,
    pub(super) ttl_ns: AtomicU64,
    /// Lapses at this time (ns).
    pub(super) expires: AtomicU64,
    /// Until when the `Keep`s this sink passed to the route's source are paid for (ns): each
    /// one adds `keep_forward_min`, and one is passed while what is owed is within the burst
    /// (`keep_forward_burst`). 0 before the first.
    pub(super) kept: AtomicU64,
    /// The theoretical arrival time (ns) of this sink's share of its route's `QUERY` rate
    /// ([`query_share`]); made with the sink and gone with it.
    pub(super) query_tat: AtomicU64,
}

impl Sink {
    pub(super) fn refresh(&self, now: u64) {
        self.expires.store(
            now.saturating_add(self.ttl_ns.load(Ordering::Relaxed)),
            Ordering::Relaxed,
        );
    }
}

pub(super) struct Route {
    pub(super) source: FaceId,
    pub(super) sinks: ArcSwap<Vec<Arc<Sink>>>,
    pub(super) frames: AtomicU64,
    pub(super) bytes: AtomicU64,
    pub(super) created: u64,
    /// The source face's state, stamped when an `UP` record goes to it.
    pub(super) source_entry: Arc<FaceEntry>,
    /// The theoretical arrival time (ns) of the route's `QUERY` allowance, all its sinks together
    /// ([`SideLimits::route_query_rate`]); each sink's share is in the sink.
    pub(super) query_tat: AtomicU64,
}

#[derive(Default)]
pub(super) struct Quota {
    pub(super) per_source: HashMap<FaceId, usize>,
    pub(super) per_sink: HashMap<FaceId, usize>,
    pub(super) routes: usize,
    pub(super) sinks: usize,
}

impl Quota {
    pub(super) fn dec(map: &mut HashMap<FaceId, usize>, face: FaceId) {
        if let Some(n) = map.get_mut(&face) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                map.remove(&face);
            }
        }
    }

    pub(super) fn dec_key(map: &mut HashMap<u64, usize>, key: u64) {
        if let Some(n) = map.get_mut(&key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                map.remove(&key);
            }
        }
    }

    pub(super) fn dec_route_face(map: &mut HashMap<(u64, FaceId), usize>, key: (u64, FaceId)) {
        if let Some(n) = map.get_mut(&key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                map.remove(&key);
            }
        }
    }
}

/// What a frame's routing header says it is, for [`SideTable::on_frame`].
pub(super) enum Parsed {
    /// `DATA`, `CHECKPOINT` or `CONTROL`: fanned out from the route's source.
    Fan,
    /// An `UP` record and its operation.
    Up(UpOp),
    /// A `QUERY` and the prefix a relay reads.
    Query(QueryPrefix),
    /// An `ANSWER` and the prefix a relay reads.
    Answer(AnswerPrefix),
}

/// One breadcrumb: the face a `QUERY` came over, and when it lapses (ns).
#[derive(Clone, Copy)]
pub(super) struct Crumb {
    pub(super) face: FaceId,
    pub(super) expires: u64,
}

/// The breadcrumbs of the queries in flight, keyed by (route id, token), with the counts the
/// bounds read. Every change is made under one lock, so the counts and the map never disagree.
#[derive(Default)]
pub(super) struct Pit {
    pub(super) crumbs: HashMap<(u64, u64), Crumb>,
    pub(super) per_face: HashMap<FaceId, usize>,
    pub(super) per_route: HashMap<u64, usize>,
    /// What each sink face holds on each route: the share the route keeps for it
    /// ([`SideLimits::pit_route_reserve`]) is read from here.
    pub(super) per_route_face: HashMap<(u64, FaceId), usize>,
}

impl Pit {
    pub(super) fn insert(&mut self, key: (u64, u64), crumb: Crumb) {
        *self.per_face.entry(crumb.face).or_insert(0) += 1;
        *self.per_route.entry(key.0).or_insert(0) += 1;
        *self.per_route_face.entry((key.0, crumb.face)).or_insert(0) += 1;
        self.crumbs.insert(key, crumb);
    }

    pub(super) fn remove(&mut self, key: (u64, u64)) -> Option<Crumb> {
        let crumb = self.crumbs.remove(&key)?;
        Quota::dec(&mut self.per_face, crumb.face);
        Quota::dec_key(&mut self.per_route, key.0);
        Quota::dec_route_face(&mut self.per_route_face, (key.0, crumb.face));
        Some(crumb)
    }

    /// Keep the breadcrumbs `keep` accepts; returns how many were removed.
    pub(super) fn retain(&mut self, mut keep: impl FnMut(&(u64, u64), &Crumb) -> bool) -> usize {
        let Pit {
            crumbs,
            per_face,
            per_route,
            per_route_face,
        } = self;
        let before = crumbs.len();
        crumbs.retain(|key, crumb| {
            let kept = keep(key, crumb);
            if !kept {
                Quota::dec(per_face, crumb.face);
                Quota::dec_key(per_route, key.0);
                Quota::dec_route_face(per_route_face, (key.0, crumb.face));
            }
            kept
        });
        before - crumbs.len()
    }

    /// Whether `from`, a live sink of `route` (`sinks` are its sinks), may leave one more
    /// breadcrumb there. The route's bound is never passed. Under its share
    /// ([`SideLimits::pit_route_reserve`]) a sink is admitted; at or over it, only while the room
    /// left in the route, less what every other live sink has not used of its own share, is not
    /// spent: so no sink, and no few sinks, can take what the others are owed.
    pub(super) fn route_has_room(
        &self,
        route: u64,
        from: FaceId,
        sinks: &[Arc<Sink>],
        now: u64,
        limits: &SideLimits,
    ) -> bool {
        let held = self.per_route.get(&route).copied().unwrap_or(0);
        if held >= limits.pit_per_route {
            return false;
        }
        let share = |face: FaceId| {
            self.per_route_face
                .get(&(route, face))
                .copied()
                .unwrap_or(0)
        };
        if share(from) < limits.pit_route_reserve {
            return true;
        }
        let owed: usize = sinks
            .iter()
            .filter(|s| s.face != from && s.expires.load(Ordering::Relaxed) > now)
            .map(|s| limits.pit_route_reserve.saturating_sub(share(s.face)))
            .sum();
        held.saturating_add(owed) < limits.pit_per_route
    }
}

/// The generic cell rate algorithm on the theoretical arrival time `tat` (ns): one cell is
/// admitted while `tat` is within `burst` cells of `now`, and each admitted cell moves it on by
/// `1 / rate` seconds. A rate of 0 admits nothing.
pub(super) fn cell_admit(tat: &AtomicU64, now: u64, rate: u32, burst: u32) -> bool {
    if rate == 0 {
        return false;
    }
    let interval = (1_000_000_000 / u64::from(rate)).max(1);
    let tolerance = interval.saturating_mul(u64::from(burst.max(1)) - 1);
    cell_admit_within(tat, now, interval, tolerance)
}

/// [`cell_admit`] with the interval and the tolerance given in ns.
pub(super) fn cell_admit_within(tat: &AtomicU64, now: u64, interval: u64, tolerance: u64) -> bool {
    tat.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |tat| {
        (tat.saturating_sub(now) <= tolerance).then(|| tat.max(now).saturating_add(interval))
    })
    .is_ok()
}

/// The interval (ns) and the tolerance (ns) of one sink's share of its route's `QUERY` rate: the
/// route's [`route_query_rate`](SideLimits::route_query_rate) and
/// [`route_query_burst`](SideLimits::route_query_burst) divided by
/// [`sinks_per_route`](SideLimits::sinks_per_route), the most sinks a route has, so the shares
/// of every sink a route can hold together are at most its rate. A share is fixed by the limits:
/// no sink that joins or leaves changes another's. At least one `QUERY` is a share's burst. A
/// route rate of 0 has no share (every `QUERY` is refused).
pub(super) fn query_share(limits: &SideLimits) -> (u64, u64) {
    let sinks = limits.sinks_per_route.max(1) as u64;
    let route = (1_000_000_000 / u64::from(limits.route_query_rate.max(1))).max(1);
    let interval = route.saturating_mul(sinks);
    let burst = (u64::from(limits.route_query_burst) / sinks).max(1);
    (interval, interval.saturating_mul(burst - 1))
}

/// Whether `sink`'s `QUERY` may go up its `route` now. A sink first spends its own share of the
/// route's rate ([`query_share`]); when that is spent it takes from what the route's cell has
/// left, so a sink alone, or the few that send, use the shares the other sinks do not: the
/// route's rate in all, as ever. Every `QUERY` that goes up, from a share or from the cell, is
/// charged to the cell, so the route is held to its rate; but a sink within its share is
/// admitted whatever the others have spent of the cell, so no sink, and no few sinks, can use
/// what another is owed. Two atomic updates, no scan of the sinks.
pub(super) fn route_query_admit(route: &Route, sink: &Sink, now: u64, limits: &SideLimits) -> bool {
    if limits.route_query_rate == 0 {
        return false;
    }
    let route_interval = (1_000_000_000 / u64::from(limits.route_query_rate)).max(1);
    let (interval, tolerance) = query_share(limits);
    if cell_admit_within(&sink.query_tat, now, interval, tolerance) {
        // Paid from the share; the route's cell is charged all the same (it may be over its
        // burst by it: the shares together are at most its rate, so it comes back).
        route
            .query_tat
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |tat| {
                Some(tat.max(now).saturating_add(route_interval))
            })
            .ok();
        return true;
    }
    cell_admit(
        &route.query_tat,
        now,
        limits.route_query_rate,
        limits.route_query_burst,
    )
}

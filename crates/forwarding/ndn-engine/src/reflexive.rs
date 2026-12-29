//! Reflexive-forwarding reverse-route table
//! (`draft-oran-icnrg-reflexive-forwarding`).
//!
//! When an Interest carrying a [`reflexive_name`](ndn_packet::Interest::reflexive_name)
//! `R` arrives on face `F`, the forwarder installs a temporary reverse route
//! `R -> F`. A later Interest the producer issues *under* `R` longest-prefix
//! matches that route and is forwarded back along `F` — the exact inverse of
//! the path the original Interest came in on.
//!
//! Tunables (`enabled`, `max_per_face`, `max_lifetime`) are runtime-mutable so
//! the `/localhost/nfd/reflexive` management module can toggle and re-cap the
//! capability live; counters back its status dataset.
//!
//! Witnessed invariants (`testbed/tests/audit/rf*.sh` / the unit tests below):
//!
//! - **W-RF-1 backward-only.** A route can only point at the face the Interest
//!   arrived on; a different face cannot hijack an existing reflexive name.
//! - **W-RF-3 bounded lifetime.** Routes expire no later than `max_lifetime`;
//!   [`sweep`](ReflexiveTable::sweep) drops expired, [`remove`](ReflexiveTable::remove)
//!   frees on satisfy.
//! - **W-RF-4 per-face cap.** Installs beyond `max_per_face` are refused.
//! - **W-RF-6 monotonic face identity.** Routes store a [`FaceId`], never recycled.
//! - **W-RF-8 reserved form, no shadowing.** Only a name of the reserved form
//!   `/rfx/<nonce>` — exactly two components ([`is_reflexive_form`]) — installs a reverse route — never a
//!   name under `/localhost`, `/localhop` or a routable prefix. The FIB and
//!   the RIB hold no entry at or under `/rfx` ([`in_reflexive_namespace`]:
//!   management registration answers with an error, every other RIB or FIB
//!   write drops it), so a reverse route shadows no FIB entry at or below its
//!   name, whichever was installed first; above it only the root default
//!   route `/` can match, and a reverse route takes precedence over it by
//!   design (W-RF-5). A face held to rights
//!   (`Face::restricted`) installs one only where
//!   its rights allow, checked and installed under the RIB's rights gate; a face
//!   no longer in the face table installs none.

use portable_atomic::AtomicU64;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use dashmap::DashMap;

use ndn_packet::Name;
use ndn_store::NameTrie;
use ndn_transport::FaceId;

/// Boot-time defaults for the reflexive-route table. Each field is also
/// runtime-mutable via the management module once the table is live.
#[derive(Clone, Copy, Debug)]
pub struct ReflexiveConfig {
    /// Whether reflexive forwarding is active at start-up.
    pub enabled: bool,
    /// Maximum live reverse routes per incoming face (W-RF-4).
    pub max_per_face: usize,
    /// Upper bound on a route's lifetime regardless of the requesting
    /// Interest's declared lifetime (W-RF-3 ceiling).
    pub max_lifetime: Duration,
}

impl Default for ReflexiveConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_per_face: 256,
            max_lifetime: Duration::from_secs(8),
        }
    }
}

/// Observable state of the reflexive-route table (the `reflexive/info` dataset).
#[derive(Clone, Copy, Debug)]
pub struct ReflexiveStatus {
    pub enabled: bool,
    pub max_per_face: usize,
    pub max_lifetime_ms: u64,
    /// Live (not-yet-expired) reverse routes.
    pub live_routes: usize,
    /// Total routes installed since start.
    pub installs: u64,
    /// Installs refused (disabled, per-face cap, or face collision).
    pub refused: u64,
    /// Routes dropped by expiry sweep.
    pub expired: u64,
    /// Reverse Interests that matched a live route.
    pub lookup_hits: u64,
}

#[derive(Clone, Copy, Debug)]
struct ReflexiveRoute {
    face_id: FaceId,
    expiry_ns: u64,
}

/// Temporary reverse routes keyed by reflexive name, with longest-prefix match.
pub struct ReflexiveTable {
    routes: NameTrie<Arc<ReflexiveRoute>>,
    per_face: DashMap<FaceId, usize>,
    /// Live route count — lets the hot path skip the trie lookup when reflexive
    /// forwarding is unused (the common case).
    live: AtomicUsize,
    enabled: AtomicBool,
    max_per_face: AtomicUsize,
    max_lifetime_ns: AtomicU64,
    installs: AtomicU64,
    refused: AtomicU64,
    expired: AtomicU64,
    lookup_hits: AtomicU64,
    /// When the first route expires (epoch ns), for the sweep.
    pub(crate) soonest: crate::expiry::Soonest,
}

// Time (epoch ns) is supplied by the caller — `ctx.arrival` on the data plane, the sweep
// task's runtime clock in the background — so reverse-route expiry is deterministic under a
// virtual runtime (no ambient wall-clock read here). (ndn-lab slice 0b.)

impl ReflexiveTable {
    pub fn new(config: ReflexiveConfig) -> Self {
        Self {
            routes: NameTrie::new(),
            per_face: DashMap::new(),
            live: AtomicUsize::new(0),
            enabled: AtomicBool::new(config.enabled),
            max_per_face: AtomicUsize::new(config.max_per_face),
            max_lifetime_ns: AtomicU64::new(config.max_lifetime.as_nanos() as u64),
            installs: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            expired: AtomicU64::new(0),
            lookup_hits: AtomicU64::new(0),
            soonest: Default::default(),
        }
    }

    /// Whether any reverse routes are live — a cheap hot-path guard.
    pub fn is_empty(&self) -> bool {
        self.live.load(Ordering::Relaxed) == 0
    }

    /// Whether new reflexive routes are being accepted.
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    /// Enable or disable installing new reverse routes. Disabling is a graceful
    /// drain: existing routes keep being served until they expire (so in-flight
    /// handshakes complete); use [`flush`](Self::flush) for an immediate stop.
    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Relaxed);
    }

    /// Update the per-face route cap (W-RF-4). Existing routes above the new cap
    /// are left to expire; only new installs are bound by it.
    pub fn set_max_per_face(&self, max: usize) {
        self.max_per_face.store(max, Ordering::Relaxed);
    }

    /// Update the route-lifetime ceiling (W-RF-3). Applies to new installs.
    pub fn set_max_lifetime(&self, max: Duration) {
        self.max_lifetime_ns
            .store(max.as_nanos() as u64, Ordering::Relaxed);
    }

    /// Install (or refresh) a reverse route `reflexive_name -> face_id`, living
    /// for `min(lifetime, max_lifetime)`. Returns `false` if reflexive
    /// forwarding is disabled, the per-face cap is hit (W-RF-4), or a different
    /// face already holds this name (W-RF-1 backward-only). Refreshing an
    /// existing route from the same face never counts against the cap. The
    /// check and the insert are one step under the name's trie-leaf lock, so
    /// a racing install, sweep, removal or flush can never miscount.
    pub fn install(
        &self,
        reflexive_name: &Name,
        face_id: FaceId,
        lifetime: Duration,
        now_ns: u64,
    ) -> bool {
        if !self.enabled.load(Ordering::Relaxed) {
            self.refused.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let max_lifetime = Duration::from_nanos(self.max_lifetime_ns.load(Ordering::Relaxed));
        let ttl = lifetime.min(max_lifetime);
        let expiry_ns = now_ns.saturating_add(ttl.as_nanos() as u64);

        let route = Arc::new(ReflexiveRoute { face_id, expiry_ns });
        let installed = self.routes.update(reflexive_name, |slot| match slot {
            Some(existing) if existing.face_id != face_id => false,
            Some(existing) => {
                *existing = route;
                true
            }
            None => {
                let max = self.max_per_face.load(Ordering::Relaxed);
                // A face refused at a zero cap leaves no `per_face` entry.
                if max == 0 {
                    return false;
                }
                let mut count = self.per_face.entry(face_id).or_insert(0);
                if *count >= max {
                    return false;
                }
                *count += 1;
                // Counted before the leaf lock is let go, so no removal can
                // count the route out before it is counted in.
                self.live.fetch_add(1, Ordering::Relaxed);
                self.installs.fetch_add(1, Ordering::Relaxed);
                *slot = Some(route);
                true
            }
        });
        if installed {
            self.soonest.note(expiry_ns);
        } else {
            self.refused.fetch_add(1, Ordering::Relaxed);
        }
        installed
    }

    /// Longest-prefix-match `name` against the live reverse routes. Expired
    /// routes are treated as absent. Served even while disabled (graceful
    /// drain).
    pub fn lookup(&self, name: &Name, now_ns: u64) -> Option<FaceId> {
        let route = self.routes.lpm(name)?;
        if route.expiry_ns <= now_ns {
            return None;
        }
        self.lookup_hits.fetch_add(1, Ordering::Relaxed);
        Some(route.face_id)
    }

    /// Remove the route for `reflexive_name` (e.g. on satisfy). No-op if absent.
    pub fn remove(&self, reflexive_name: &Name) {
        if let Some(route) = self.routes.remove_if(reflexive_name, |_| true) {
            self.decrement(route.face_id);
            self.live.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Drop every route pointing at `face_id` (face teardown). Each route is
    /// counted out only by whoever actually removed it (a sweep may race).
    pub fn remove_face(&self, face_id: FaceId) {
        for (name, route) in self.routes.dump() {
            if route.face_id == face_id
                && self
                    .routes
                    .remove_if(&name, |now| Arc::ptr_eq(now, &route))
                    .is_some()
            {
                self.decrement(face_id);
                self.live.fetch_sub(1, Ordering::Relaxed);
            }
        }
        // Nothing of the face's is left (unless installed meanwhile).
        self.per_face.remove_if(&face_id, |_, c| *c == 0);
    }

    /// Drop expired routes (as of `now_ns`, epoch ns). Returns the number removed.
    pub fn sweep(&self, now: u64) -> usize {
        self.soonest.reset();
        let mut removed = 0;
        for (name, route) in self.routes.dump() {
            if route.expiry_ns > now {
                self.soonest.left(route.expiry_ns);
            } else if self
                .routes
                .remove_if(&name, |current| Arc::ptr_eq(current, &route))
                .is_some()
            {
                self.decrement(route.face_id);
                removed += 1;
            }
        }
        self.live.fetch_sub(removed, Ordering::Relaxed);
        // A face whose routes are all gone keeps no entry (face ids are never
        // reused, so these would otherwise pile up).
        self.per_face.retain(|_, c| *c > 0);
        self.expired.fetch_add(removed as u64, Ordering::Relaxed);
        removed
    }

    /// Immediately drop *all* reverse routes (the management `flush` verb).
    /// Returns the number removed. Abrupt: breaks any in-flight handshakes.
    /// Like [`sweep`](Self::sweep), it counts out only what it removed itself,
    /// so a route installed or swept meanwhile is never miscounted.
    pub fn flush(&self) -> usize {
        let mut removed = 0;
        for (name, _) in self.routes.dump() {
            if let Some(route) = self.routes.remove_if(&name, |_| true) {
                self.decrement(route.face_id);
                self.live.fetch_sub(1, Ordering::Relaxed);
                removed += 1;
            }
        }
        self.per_face.retain(|_, c| *c > 0);
        removed
    }

    /// Snapshot for the management status dataset.
    pub fn status(&self) -> ReflexiveStatus {
        ReflexiveStatus {
            enabled: self.enabled.load(Ordering::Relaxed),
            max_per_face: self.max_per_face.load(Ordering::Relaxed),
            max_lifetime_ms: self.max_lifetime_ns.load(Ordering::Relaxed) / 1_000_000,
            live_routes: self.live.load(Ordering::Relaxed),
            installs: self.installs.load(Ordering::Relaxed),
            refused: self.refused.load(Ordering::Relaxed),
            expired: self.expired.load(Ordering::Relaxed),
            lookup_hits: self.lookup_hits.load(Ordering::Relaxed),
        }
    }

    /// Live route count for `face_id` (test/observability).
    pub fn route_count(&self, face_id: FaceId) -> usize {
        self.per_face.get(&face_id).map(|c| *c).unwrap_or(0)
    }

    fn decrement(&self, face_id: FaceId) {
        if let Some(mut c) = self.per_face.get_mut(&face_id) {
            *c = c.saturating_sub(1);
        }
    }
}

/// Whether `name` has the reserved reflexive form (W-RF-8): a first generic
/// component `rfx` and exactly one component after it (a longer name would
/// sit under another consumer's live `/rfx/<nonce>` and take its reverse
/// Interests by longest match), as
/// `ndn_packet::random_reflexive_name` mints (`/rfx/<16 random octets>`). A
/// name of any other form — under `/localhost`, `/localhop`, or any routable
/// prefix — installs no reverse route, so a reverse route can never take
/// another producer's Interests.
pub fn is_reflexive_form(name: &Name) -> bool {
    name.components().len() == 2 && in_reflexive_namespace(name)
}

/// Whether `name` is `/rfx` or under it: the reflexive namespace, where the
/// FIB holds nothing (W-RF-8), so no reverse route ever shadows a FIB entry.
pub fn in_reflexive_namespace(name: &Name) -> bool {
    name.components().first().is_some_and(|c| {
        c.typ == ndn_packet::tlv_type::NAME_COMPONENT && c.value.as_ref() == b"rfx"
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(max_per_face: usize, max_lifetime: Duration) -> ReflexiveConfig {
        ReflexiveConfig {
            enabled: true,
            max_per_face,
            max_lifetime,
        }
    }

    fn name(s: &str) -> Name {
        s.parse().unwrap()
    }

    /// Sweeping, removing a face and re-installing at once never miscount:
    /// each route is counted out exactly once, so the live count never wraps
    /// and the table reads empty once nothing is left.
    #[test]
    fn racing_removals_count_each_route_once() {
        let t = Arc::new(ReflexiveTable::new(cfg(1_000, Duration::from_secs(4))));
        for round in 0..300u64 {
            for i in 0..20 {
                t.install(
                    &name(&format!("/rfx/{round}/{i}")),
                    FaceId(7),
                    Duration::from_nanos(1),
                    0,
                );
            }
            let (a, b) = (Arc::clone(&t), Arc::clone(&t));
            let sweeper = std::thread::spawn(move || {
                a.sweep(u64::MAX);
            });
            let remover = std::thread::spawn(move || b.remove_face(FaceId(7)));
            sweeper.join().unwrap();
            remover.join().unwrap();
            let live = t.status().live_routes;
            assert_eq!(
                live, 0,
                "round {round}: live count {live} after every route went"
            );
            assert!(t.is_empty(), "round {round}: the table reads empty");
        }
    }

    /// Two faces installing the same new name, a refresh racing a sweep, and
    /// a flush during installs never leave the counts out of step with the
    /// routes actually held: install checks and inserts in one step.
    #[test]
    fn racing_installs_keep_the_counts_true() {
        let t = Arc::new(ReflexiveTable::new(cfg(1_000, Duration::from_secs(4))));
        for round in 0..2_000u64 {
            let rname = name(&format!("/rfx/{round}"));
            let barrier = Arc::new(std::sync::Barrier::new(3));
            let workers: Vec<_> = (1..=3u64)
                .map(|f| {
                    let (t, b, rname) = (Arc::clone(&t), Arc::clone(&barrier), rname.clone());
                    std::thread::spawn(move || {
                        b.wait();
                        match f {
                            3 => {
                                t.sweep(u64::MAX);
                            }
                            _ => {
                                t.install(&rname, FaceId(f), Duration::from_nanos(1), 0);
                            }
                        }
                    })
                })
                .collect();
            for w in workers {
                w.join().unwrap();
            }
            let held = t.routes.dump();
            let live = t.status().live_routes;
            assert_eq!(live, held.len(), "round {round}: live {live} vs held");
            for f in [FaceId(1), FaceId(2)] {
                let mine = held.iter().filter(|(_, r)| r.face_id == f).count();
                assert_eq!(t.route_count(f), mine, "round {round}: face {f:?} count");
            }
            if round % 7 == 0 {
                let flushed = t.flush();
                assert_eq!(
                    flushed,
                    held.len(),
                    "round {round}: flush counts what it removed"
                );
                assert!(t.is_empty());
            }
        }
    }

    #[test]
    fn install_then_lookup_lpm() {
        let t = ReflexiveTable::new(ReflexiveConfig::default());
        assert!(t.install(&name("/rfx/abc"), FaceId(7), Duration::from_secs(4), 0));
        assert_eq!(t.lookup(&name("/rfx/abc"), 0), Some(FaceId(7)));
        assert_eq!(t.lookup(&name("/rfx/abc/params"), 0), Some(FaceId(7)));
        assert_eq!(t.lookup(&name("/rfx/other"), 0), None);
    }

    #[test]
    fn collision_from_different_face_refused() {
        let t = ReflexiveTable::new(ReflexiveConfig::default());
        assert!(t.install(&name("/rfx/x"), FaceId(1), Duration::from_secs(4), 0));
        assert!(!t.install(&name("/rfx/x"), FaceId(2), Duration::from_secs(4), 0));
        assert_eq!(t.lookup(&name("/rfx/x"), 0), Some(FaceId(1)));
    }

    #[test]
    fn expired_route_not_returned_and_swept() {
        let t = ReflexiveTable::new(ReflexiveConfig::default());
        t.install(&name("/rfx/exp"), FaceId(3), Duration::from_nanos(0), 0);
        assert_eq!(t.lookup(&name("/rfx/exp"), 0), None);
        assert_eq!(t.sweep(0), 1);
        assert_eq!(t.route_count(FaceId(3)), 0);
    }

    #[test]
    fn lifetime_capped_by_config() {
        let t = ReflexiveTable::new(cfg(256, Duration::from_nanos(0)));
        t.install(&name("/rfx/y"), FaceId(1), Duration::from_secs(3600), 0);
        assert_eq!(t.lookup(&name("/rfx/y"), 0), None);
    }

    #[test]
    fn per_face_cap_refuses_excess() {
        let t = ReflexiveTable::new(cfg(2, Duration::from_secs(8)));
        assert!(t.install(&name("/rfx/1"), FaceId(9), Duration::from_secs(4), 0));
        assert!(t.install(&name("/rfx/2"), FaceId(9), Duration::from_secs(4), 0));
        assert!(!t.install(&name("/rfx/3"), FaceId(9), Duration::from_secs(4), 0));
        assert_eq!(t.route_count(FaceId(9)), 2);
        assert_eq!(t.lookup(&name("/rfx/3"), 0), None);
    }

    #[test]
    fn remove_frees_cap_slot() {
        let t = ReflexiveTable::new(cfg(1, Duration::from_secs(8)));
        assert!(t.install(&name("/rfx/a"), FaceId(1), Duration::from_secs(4), 0));
        assert!(!t.install(&name("/rfx/b"), FaceId(1), Duration::from_secs(4), 0));
        t.remove(&name("/rfx/a"));
        assert_eq!(t.route_count(FaceId(1)), 0);
        assert!(t.install(&name("/rfx/b"), FaceId(1), Duration::from_secs(4), 0));
    }

    #[test]
    fn remove_face_drops_all_its_routes() {
        let t = ReflexiveTable::new(ReflexiveConfig::default());
        t.install(&name("/rfx/a"), FaceId(1), Duration::from_secs(4), 0);
        t.install(&name("/rfx/b"), FaceId(1), Duration::from_secs(4), 0);
        t.install(&name("/rfx/c"), FaceId(2), Duration::from_secs(4), 0);
        t.remove_face(FaceId(1));
        assert_eq!(t.lookup(&name("/rfx/a"), 0), None);
        assert_eq!(t.lookup(&name("/rfx/b"), 0), None);
        assert_eq!(t.lookup(&name("/rfx/c"), 0), Some(FaceId(2)));
        assert_eq!(t.route_count(FaceId(1)), 0);
    }

    #[test]
    fn is_empty_tracks_live_routes() {
        let t = ReflexiveTable::new(ReflexiveConfig::default());
        assert!(t.is_empty());
        t.install(&name("/rfx/a"), FaceId(1), Duration::from_secs(4), 0);
        t.install(&name("/rfx/b"), FaceId(1), Duration::from_secs(4), 0);
        assert!(!t.is_empty());
        t.install(&name("/rfx/a"), FaceId(1), Duration::from_secs(4), 0);
        t.remove(&name("/rfx/a"));
        assert!(!t.is_empty());
        t.remove(&name("/rfx/b"));
        assert!(t.is_empty());
    }

    #[test]
    fn disabled_refuses_new_but_serves_existing() {
        // Graceful drain: an existing route is still looked up after disable,
        // but new installs are refused.
        let t = ReflexiveTable::new(ReflexiveConfig::default());
        assert!(t.install(&name("/rfx/live"), FaceId(1), Duration::from_secs(4), 0));
        t.set_enabled(false);
        assert!(!t.is_enabled());
        assert!(!t.install(&name("/rfx/new"), FaceId(1), Duration::from_secs(4), 0));
        assert_eq!(t.lookup(&name("/rfx/live"), 0), Some(FaceId(1)));
        t.set_enabled(true);
        assert!(t.install(&name("/rfx/new"), FaceId(1), Duration::from_secs(4), 0));
    }

    #[test]
    fn flush_clears_all_routes_immediately() {
        let t = ReflexiveTable::new(ReflexiveConfig::default());
        t.install(&name("/rfx/a"), FaceId(1), Duration::from_secs(4), 0);
        t.install(&name("/rfx/b"), FaceId(2), Duration::from_secs(4), 0);
        assert_eq!(t.flush(), 2);
        assert!(t.is_empty());
        assert_eq!(t.lookup(&name("/rfx/a"), 0), None);
        assert_eq!(t.route_count(FaceId(1)), 0);
    }

    #[test]
    fn runtime_cap_change_takes_effect() {
        let t = ReflexiveTable::new(cfg(1, Duration::from_secs(8)));
        assert!(t.install(&name("/rfx/1"), FaceId(1), Duration::from_secs(4), 0));
        assert!(!t.install(&name("/rfx/2"), FaceId(1), Duration::from_secs(4), 0));
        t.set_max_per_face(2);
        assert!(t.install(&name("/rfx/2"), FaceId(1), Duration::from_secs(4), 0));
    }

    #[test]
    fn status_reports_counters() {
        let t = ReflexiveTable::new(cfg(1, Duration::from_secs(8)));
        t.install(&name("/rfx/a"), FaceId(1), Duration::from_secs(4), 0);
        t.install(&name("/rfx/b"), FaceId(1), Duration::from_secs(4), 0); // refused (cap)
        t.lookup(&name("/rfx/a"), 0);
        let s = t.status();
        assert!(s.enabled);
        assert_eq!(s.max_per_face, 1);
        assert_eq!(s.live_routes, 1);
        assert_eq!(s.installs, 1);
        assert_eq!(s.refused, 1);
        assert_eq!(s.lookup_hits, 1);
    }
}

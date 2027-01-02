use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::broadcast;
use web_time::Instant;

use dashmap::DashMap;
use ndn_packet::Name;
use ndn_transport::FaceId;

use crate::fib::{Fib, FibNexthop};
use crate::readvertise::{ReadvertiseDestination, should_readvertise};

#[derive(Clone, Debug)]
pub struct RibRoute {
    pub face_id: FaceId,
    /// See `ndn_mgmt_wire::control_parameters::origin` for standard values.
    pub origin: u64,
    pub cost: u32,
    /// See `ndn_mgmt_wire::control_parameters::route_flags`.
    pub flags: u64,
    pub expires_at: Option<Instant>,
}

impl RibRoute {
    pub fn remaining(&self) -> Option<Duration> {
        self.expires_at
            .map(|exp| exp.saturating_duration_since(Instant::now()))
    }
}

/// A face that carries `prefix` now and did not before: what
/// [`Rib::route_events`] tells (generic: it names no protocol).
///
/// Told once the route is in the FIB ([`Rib::apply_to_fib`]), so a packet
/// sent on hearing it finds it. It is told for a route added at `prefix`
/// and for a RIB entry beneath it that now inherits the face from a
/// `CHILD_INHERIT` route at `prefix`, once per (prefix, face); never for a
/// route that was already there (a changed cost, the same route added
/// again), for one removed, or for a face the FIB wrote directly
/// ([`Fib::add_nexthop`], as an application's own registration on an
/// embedded engine does). The origin of the route is not told: an inherited
/// face has none of its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteUp {
    pub prefix: Name,
    pub face: FaceId,
}

/// How many [`RouteUp`]s a subscriber that does not keep up can be behind
/// before it is told it missed some (`broadcast::error::RecvError::Lagged`).
const ROUTE_EVENTS: usize = 256;

/// The Routing Information Base.
///
/// # RIB-to-FIB computation
///
/// For each name prefix the RIB collapses all registered routes to a single
/// `FibEntry` by selecting, **per unique face_id**, the route with the lowest
/// cost (ties broken by lowest origin value). The resulting nexthop set is
/// atomically written to the FIB ([`Fib::update_nexthops`]), replacing the
/// nexthops the RIB wrote there before.
///
/// Nexthops written directly to the FIB (an application's registration on an
/// embedded engine, discovery routes via `EngineDiscoveryContext`) are not
/// tracked in the RIB, and the RIB never removes them: a route installed at
/// the same prefix is merged with them.
///
/// # Readvertise
///
/// A prefix announced with [`Self::readvertise_announce`] stays announced to
/// every registered [`ReadvertiseDestination`] until its last
/// locally-originated route leaves the RIB — whichever way it leaves: an
/// unregistration, its face going down, its expiry, or a flush.
pub struct Rib {
    routes: DashMap<Name, Vec<RibRoute>>,
    /// No route expires before this (`None`: none does). It may be early (the
    /// route it was set for went, or was renewed), never late.
    next_expiry: Mutex<Option<Instant>>,
    /// Told when a route lowers it.
    expiry_moved: tokio::sync::Notify,
    /// The faces [`Self::install`] last wrote into the FIB at each prefix:
    /// what the RIB owns there. A nexthop in the entry that is not one of
    /// these was written to the FIB directly and is never removed by the RIB.
    written: DashMap<Name, Vec<FaceId>>,
    up: broadcast::Sender<RouteUp>,
    readvertise: Mutex<Readvertise>,
    /// Orders a route checked against its face's rights ([`Self::add_checked`])
    /// with a prune of routes beyond rights ([`Self::prune`]): a check and
    /// its addition are never split by a prune.
    rights_gate: std::sync::RwLock<()>,
}

/// The readvertised prefixes and where they are announced (NFD
/// `rib/readvertise`).
#[derive(Default)]
struct Readvertise {
    /// Prefixes currently announced into the routing plane.
    announced: BTreeSet<Name>,
    /// One destination per routing protocol, keyed by its route origin.
    destinations: Vec<(u64, Arc<dyn ReadvertiseDestination>)>,
}

impl Rib {
    pub fn new() -> Self {
        Self {
            routes: DashMap::new(),
            next_expiry: Mutex::new(None),
            expiry_moved: tokio::sync::Notify::new(),
            written: DashMap::new(),
            up: broadcast::channel(ROUTE_EVENTS).0,
            readvertise: Mutex::new(Readvertise::default()),
            rights_gate: std::sync::RwLock::new(()),
        }
    }

    /// The routes that come up from now on, as [`RouteUp`]s (see there).
    /// Any number of subscribers; one that falls 256 events behind
    /// is told it lagged and takes the newest.
    pub fn route_events(&self) -> broadcast::Receiver<RouteUp> {
        self.up.subscribe()
    }

    fn readvertise_state(&self) -> std::sync::MutexGuard<'_, Readvertise> {
        self.readvertise.lock().expect("readvertise lock poisoned")
    }

    /// Install the readvertise destination of the routing protocol running
    /// under `origin` (replacing that protocol's previous one) and announce
    /// every currently readvertised prefix to it, so a protocol started after
    /// the apps registered still learns their prefixes.
    pub fn set_readvertise_destination(&self, origin: u64, dest: Arc<dyn ReadvertiseDestination>) {
        let mut state = self.readvertise_state();
        for prefix in &state.announced {
            dest.advertise(prefix);
        }
        state.destinations.retain(|(o, _)| *o != origin);
        state.destinations.push((origin, dest));
    }

    /// Remove the readvertise destination of the routing protocol running
    /// under `origin` (it stopped). The announced set is kept for the others.
    pub fn clear_readvertise_destination(&self, origin: u64) {
        self.readvertise_state()
            .destinations
            .retain(|(o, _)| *o != origin);
    }

    /// Announce `prefix` into the routing plane if `origin` is a locally-
    /// originated registration (see [`should_readvertise`]) and the RIB holds
    /// such a route for it. A no-op otherwise — routing-learned routes never
    /// readvertise (loop prevention). Call after adding the route; the
    /// prefix is withdrawn on its own once its last local route is gone.
    pub fn readvertise_announce(&self, prefix: &Name, origin: u64) {
        if !should_readvertise(origin) {
            return;
        }
        let mut state = self.readvertise_state();
        // Checked under the lock, as the withdrawal is: a route removed
        // before this point is not announced; one removed after it is
        // withdrawn by the removal.
        if !self.has_local_route(prefix) || !state.announced.insert(prefix.clone()) {
            return;
        }
        for (_, dest) in &state.destinations {
            dest.advertise(prefix);
        }
    }

    /// Whether `prefix` already carries a route for `(face_id, origin)` whose
    /// expiry is strictly beyond `min_deadline` (or non-expiring). Used by
    /// `try_self_learn` to avoid redundant RIB/FIB recomputes on every packet
    /// of a stream carrying a repeated `PrefixAnnouncement`.
    pub(crate) fn has_fresh_route(
        &self,
        prefix: &Name,
        face_id: FaceId,
        origin: u64,
        min_deadline: web_time::Instant,
    ) -> bool {
        self.routes.get(prefix).is_some_and(|rs| {
            rs.iter().any(|r| {
                r.face_id == face_id
                    && r.origin == origin
                    && r.expires_at.is_none_or(|exp| exp > min_deadline)
            })
        })
    }

    fn has_local_route(&self, prefix: &Name) -> bool {
        self.routes
            .get(prefix)
            .is_some_and(|rs| rs.iter().any(|r| should_readvertise(r.origin)))
    }

    /// Withdraw each of `prefixes` that is announced but has no locally-
    /// originated route left (a prefix served by several local faces stays
    /// announced until the last is gone, matching NFD). Every removal path
    /// calls this with the prefixes it touched.
    fn withdraw_unserved(&self, prefixes: &[Name]) {
        if prefixes.is_empty() {
            return;
        }
        let mut state = self.readvertise_state();
        for prefix in prefixes {
            if state.announced.contains(prefix) && !self.has_local_route(prefix) {
                state.announced.remove(prefix);
                for (_, dest) in &state.destinations {
                    dest.withdraw(prefix);
                }
            }
        }
    }

    /// Returns `true` if the FIB should be recomputed for this prefix. A
    /// prefix at or under `/rfx` is refused (`false`, nothing held): the FIB
    /// holds nothing there (W-RF-8, `crate::reflexive`).
    pub fn add(&self, prefix: &Name, route: RibRoute) -> bool {
        if crate::reflexive::in_reflexive_namespace(prefix) {
            return false;
        }
        let expires_at = route.expires_at;
        let changed = self.put(prefix, route);
        // After the route is in: a drain in between has seen it, or is told.
        if let Some(at) = expires_at {
            self.note_expiry(at);
        }
        changed
    }

    /// Lower [`Self::next_expiry`] to `at`, telling the expiry task if it did.
    fn note_expiry(&self, at: Instant) {
        let mut next = self.next_expiry.lock().expect("expiry lock poisoned");
        if next.is_none_or(|next| at < next) {
            *next = Some(at);
            self.expiry_moved.notify_one();
        }
    }

    /// No route expires before this; `None` when none does. The expiry task
    /// sleeps until then: a nexthop in the FIB says no deadline, so its route's
    /// is kept to the moment.
    pub fn next_expiry(&self) -> Option<Instant> {
        *self.next_expiry.lock().expect("expiry lock poisoned")
    }

    /// Resolves once a route lowered [`Self::next_expiry`] since the last time
    /// it did (one waiter: the expiry task).
    pub async fn expiry_moved(&self) {
        self.expiry_moved.notified().await;
    }

    fn put(&self, prefix: &Name, route: RibRoute) -> bool {
        let mut entry = self.routes.entry(prefix.clone()).or_default();
        let routes = entry.value_mut();
        if let Some(existing) = routes
            .iter_mut()
            .find(|r| r.face_id == route.face_id && r.origin == route.origin)
        {
            let changed = existing.cost != route.cost
                || existing.flags != route.flags
                || existing.expires_at != route.expires_at;
            *existing = route;
            changed
        } else {
            routes.push(route);
            true
        }
    }

    /// Add `route` at `prefix` if `allowed(prefix)` says its face may hold
    /// it, asked and acted on with no [`prune`](Self::prune) in between, and
    /// install the prefix's routes into `fib`. `false`: refused (also for a
    /// prefix at or under `/rfx`, see [`add`](Self::add)), nothing changed.
    pub fn add_checked(
        &self,
        prefix: &Name,
        route: RibRoute,
        fib: &Fib,
        allowed: impl FnOnce(&Name) -> bool,
    ) -> bool {
        let _gate = self
            .rights_gate
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if crate::reflexive::in_reflexive_namespace(prefix) || !allowed(prefix) {
            return false;
        }
        self.add(prefix, route);
        self.apply_to_fib(prefix, fib);
        true
    }

    /// Remove every route for which `beyond(prefix, face)` holds, then run
    /// `also` (the engine drops other routes held on rights, e.g. reflexive
    /// ones), all with no [`add_checked`](Self::add_checked) or
    /// [`under_rights_gate`](Self::under_rights_gate) section in between,
    /// and install the changed prefixes into `fib`. Returns how many RIB
    /// routes were removed.
    pub fn prune(
        &self,
        fib: &Fib,
        beyond: impl Fn(&Name, FaceId) -> bool,
        also: impl FnOnce(),
    ) -> usize {
        let _gate = self
            .rights_gate
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut removed = 0;
        for (prefix, routes) in self.dump() {
            let mut changed = false;
            for route in routes {
                if beyond(&prefix, route.face_id)
                    && self.remove(&prefix, route.face_id, route.origin)
                {
                    removed += 1;
                    changed = true;
                }
            }
            if changed {
                self.apply_to_fib(&prefix, fib);
            }
        }
        also();
        removed
    }

    /// Run `f` (a check of a face's rights and the route it rests on, kept
    /// outside the RIB) with no [`prune`](Self::prune) in between.
    pub fn under_rights_gate<R>(&self, f: impl FnOnce() -> R) -> R {
        let _gate = self
            .rights_gate
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f()
    }

    pub fn remove(&self, prefix: &Name, face_id: FaceId, origin: u64) -> bool {
        self.remove_at(prefix, |r| r.face_id == face_id && r.origin == origin)
    }

    pub fn remove_nexthop(&self, prefix: &Name, face_id: FaceId) -> bool {
        self.remove_at(prefix, |r| r.face_id == face_id)
    }

    /// Remove `prefix`'s routes matching `doomed`; `true` if any was removed.
    fn remove_at(&self, prefix: &Name, doomed: impl Fn(&RibRoute) -> bool) -> bool {
        let Some(mut entry) = self.routes.get_mut(prefix) else {
            return false;
        };
        let before = entry.len();
        entry.retain(|r| !doomed(r));
        let changed = entry.len() != before;
        drop(entry);
        // Re-checked under the shard lock: a route added meanwhile keeps it.
        self.routes.remove_if(prefix, |_, routes| routes.is_empty());
        if changed {
            self.withdraw_unserved(std::slice::from_ref(prefix));
        }
        changed
    }

    pub fn flush_origin(&self, origin: u64) -> Vec<Name> {
        self.retain_routes(|r| r.origin != origin)
    }

    pub fn flush_face(&self, face_id: FaceId) -> Vec<Name> {
        self.retain_routes(|r| r.face_id != face_id)
    }

    /// Remove routes expired as of `now` (monotonic, from the runtime — deterministic under
    /// a virtual runtime). (ndn-lab slice 0c.)
    pub fn drain_expired(&self, now: Instant) -> Vec<Name> {
        // Reset before the scan: a route added during it lowers it again.
        *self.next_expiry.lock().expect("expiry lock poisoned") = None;
        let affected = self.retain_routes(|r| r.expires_at.is_none_or(|exp| exp > now));
        let expiring = |routes: &Vec<RibRoute>| routes.iter().filter_map(|r| r.expires_at).min();
        let soonest = self.routes.iter().filter_map(|e| expiring(&e)).min();
        if let Some(at) = soonest {
            // No notice: the task that sleeps until it is the caller.
            let mut next = self.next_expiry.lock().expect("expiry lock poisoned");
            *next = Some(next.map_or(at, |next| next.min(at)));
        }
        affected
    }

    /// Keep only the routes satisfying `keep`; returns the prefixes that lost
    /// a route.
    fn retain_routes(&self, keep: impl Fn(&RibRoute) -> bool) -> Vec<Name> {
        let mut affected = Vec::new();
        self.routes.retain(|name, routes| {
            let before = routes.len();
            routes.retain(&keep);
            if routes.len() != before {
                affected.push(name.clone());
            }
            !routes.is_empty()
        });
        self.withdraw_unserved(&affected);
        affected
    }

    /// Effective FIB nexthops for `prefix`, honouring route flags. A prefix
    /// gets a FIB entry only if it has its own RIB routes; that entry is then
    /// augmented with routes inherited from ancestors carrying
    /// `CHILD_INHERIT` — unless `prefix`, or a nearer ancestor, carries
    /// `CAPTURE`, which blocks inheritance from above it. Per face, an own
    /// route takes precedence over an inherited one. (Pure-inheritance to
    /// unregistered prefixes is handled by FIB longest-prefix match.)
    ///
    /// Nexthops come out in RIB order — own routes as they were added, then
    /// inherited ones nearest ancestor first — and the FIB's stable cost sort
    /// keeps that order among equal costs. It used to come from iterating two
    /// `HashMap`s, whose order is randomised per process: with the fleet's
    /// three `/muas` peers all at cost 10, WHICH peer best-route forwards to
    /// (`nexthops.first()`) changed from one forwarder restart to the next,
    /// and a seeded simulation of the same config was not reproducible.
    fn effective_nexthops(&self, prefix: &Name) -> (Vec<FibNexthop>, bool) {
        // Route-flag bits (`ndn_mgmt_wire::control_parameters::route_flags`):
        // CHILD_INHERIT=1, CAPTURE=2, FANOUT=1<<16 (local-only hint).
        const CHILD_INHERIT: u64 = 1;
        const CAPTURE: u64 = 2;
        const FANOUT: u64 = 1 << 16;

        let Some(own_entry) = self.routes.get(prefix) else {
            return (Vec::new(), false);
        };
        // Best own cost per face (ties → lowest origin), in RIB order, and
        // whether this prefix captures (blocks inheriting from ancestors).
        // Linear scans: a prefix carries a handful of routes.
        let mut own: Vec<(FaceId, u32, u64)> = Vec::new();
        let mut own_captures = false;
        let mut fanout = false;
        for r in own_entry.iter() {
            own_captures |= r.flags & CAPTURE != 0;
            if !prefix.is_empty() {
                fanout |= r.flags & FANOUT != 0;
            }
            match own.iter_mut().find(|(face, _, _)| *face == r.face_id) {
                Some(e) => {
                    if r.cost < e.1 || (r.cost == e.1 && r.origin < e.2) {
                        (e.1, e.2) = (r.cost, r.origin);
                    }
                }
                None => own.push((r.face_id, r.cost, r.origin)),
            }
        }
        drop(own_entry);

        // Inherited: walk strict ancestors nearest→farthest, collecting
        // CHILD_INHERIT routes; stop after a capturing ancestor.
        let mut inherited: Vec<(FaceId, u32)> = Vec::new();
        if !own_captures {
            for n in (0..prefix.len()).rev() {
                let anc = Name::from_components(prefix.components()[..n].iter().cloned());
                let Some(routes) = self.routes.get(&anc) else {
                    continue;
                };
                let mut anc_captures = false;
                for r in routes.iter() {
                    anc_captures |= r.flags & CAPTURE != 0;
                    if r.flags & CHILD_INHERIT != 0 {
                        match inherited.iter_mut().find(|(face, _)| *face == r.face_id) {
                            Some(e) => e.1 = e.1.min(r.cost),
                            None => inherited.push((r.face_id, r.cost)),
                        }
                    }
                }
                if anc_captures {
                    break;
                }
            }
        }

        let mut nexthops: Vec<FibNexthop> = own
            .iter()
            .map(|&(face_id, cost, _)| FibNexthop { face_id, cost })
            .collect();
        nexthops.extend(
            inherited
                .into_iter()
                .filter(|(face, _)| !own.iter().any(|o| o.0 == *face))
                .map(|(face_id, cost)| FibNexthop { face_id, cost }),
        );
        (nexthops, fanout)
    }

    /// Recompute the FIB for `prefix` **and every RIB descendant** — a change
    /// to a `CHILD_INHERIT`/`CAPTURE` route at `prefix` changes what its
    /// more-specific RIB entries inherit.
    ///
    /// Each face a recomputed entry carries that it did not carry before is
    /// told to the subscribers of [`Self::route_events`], after the entry is
    /// in the FIB.
    pub fn apply_to_fib(&self, prefix: &Name, fib: &Fib) {
        self.install(prefix, fib);
        let descendants: Vec<Name> = self
            .routes
            .iter()
            .map(|e| e.key().clone())
            .filter(|k| k != prefix && k.has_prefix(prefix))
            .collect();
        for d in descendants {
            self.install(&d, fib);
        }
    }

    /// Write `prefix`'s computed nexthops to the FIB and tell the faces
    /// that are new there ([`RouteUp`]).
    fn install(&self, prefix: &Name, fib: &Fib) {
        // The faces this RIB wrote at `prefix` last time are its own to
        // replace; any other nexthop in the entry was written straight to
        // the FIB (an application's registration, a discovery route) and
        // stays. The prefix's lock spans reading the RIB's routes and writing
        // the FIB, so two installs of one prefix are ordered and the later
        // one, having read the routes after the earlier one's caller changed
        // them, is the one that stands.
        let mut written = self.written.entry(prefix.clone()).or_default();
        let (nexthops, fanout) = self.effective_nexthops(prefix);
        let rib_fanout = if nexthops.is_empty() && written.is_empty() {
            None
        } else {
            Some(fanout)
        };
        let before = fib.update_nexthops_and_fanout(prefix, rib_fanout, |current| {
            let mut merged = nexthops.clone();
            merged.extend(
                current
                    .iter()
                    .filter(|n| {
                        !written.contains(&n.face_id)
                            && !nexthops.iter().any(|m| m.face_id == n.face_id)
                    })
                    .cloned(),
            );
            merged
        });
        *written = nexthops.iter().map(|n| n.face_id).collect();
        let none_left = written.is_empty();
        drop(written);
        if none_left {
            // Re-checked under the shard lock: an install meanwhile keeps it.
            self.written.remove_if(prefix, |_, w| w.is_empty());
        }
        let came_up: Vec<FaceId> = nexthops
            .iter()
            .map(|n| n.face_id)
            .filter(|face| {
                !before
                    .as_ref()
                    .is_some_and(|e| e.nexthops.iter().any(|n| n.face_id == *face))
            })
            .collect();
        for face in came_up {
            // No subscriber is no one to tell.
            let _ = self.up.send(RouteUp {
                prefix: prefix.clone(),
                face,
            });
        }
    }

    /// Flush RIB routes via `face_id` and recompute affected FIB entries.
    ///
    /// Complementary to `Fib::remove_face` which handles discovery-managed
    /// routes not tracked in the RIB.
    pub fn handle_face_down(&self, face_id: FaceId, fib: &Fib) {
        let affected = self.flush_face(face_id);
        for prefix in &affected {
            self.apply_to_fib(prefix, fib);
        }
    }

    pub fn routes_at(&self, prefix: &Name) -> Vec<RibRoute> {
        self.routes
            .get(prefix)
            .map(|r| r.clone())
            .unwrap_or_default()
    }

    pub fn dump(&self) -> Vec<(Name, Vec<RibRoute>)> {
        self.routes
            .iter()
            .map(|e| (e.key().clone(), e.value().clone()))
            .collect()
    }
}

impl Default for Rib {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use ndn_packet::NameComponent;

    fn name(s: &'static str) -> Name {
        Name::from_components([NameComponent::generic(Bytes::from_static(s.as_bytes()))])
    }

    fn route(face_id: u64, origin: u64, cost: u32) -> RibRoute {
        RibRoute {
            face_id: FaceId(face_id),
            origin,
            cost,
            flags: 0,
            expires_at: None,
        }
    }

    #[test]
    fn add_and_dump() {
        let rib = Rib::new();
        rib.add(&name("ndn"), route(1, 128, 5));
        let entries = rib.dump();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].1.len(), 1);
    }

    #[test]
    fn add_updates_existing() {
        let rib = Rib::new();
        rib.add(&name("ndn"), route(1, 128, 5));
        rib.add(&name("ndn"), route(1, 128, 10));
        let entries = rib.dump();
        assert_eq!(entries[0].1.len(), 1);
        assert_eq!(entries[0].1[0].cost, 10);
    }

    #[test]
    fn multiple_origins_same_face() {
        let rib = Rib::new();
        rib.add(&name("ndn"), route(1, 128, 5)); // NLSR
        rib.add(&name("ndn"), route(1, 255, 100)); // STATIC
        let entries = rib.dump();
        assert_eq!(entries[0].1.len(), 2);
    }

    #[test]
    fn remove_by_face_and_origin() {
        let rib = Rib::new();
        rib.add(&name("ndn"), route(1, 128, 5));
        rib.add(&name("ndn"), route(1, 255, 100));
        rib.remove(&name("ndn"), FaceId(1), 128);
        let entries = rib.dump();
        // Static route remains
        assert_eq!(entries[0].1.len(), 1);
        assert_eq!(entries[0].1[0].origin, 255);
    }

    #[test]
    fn flush_origin_removes_matching() {
        let rib = Rib::new();
        rib.add(&name("a"), route(1, 128, 5));
        rib.add(&name("b"), route(2, 128, 10));
        rib.add(&name("a"), route(1, 255, 100));

        let affected = rib.flush_origin(128);
        assert_eq!(affected.len(), 2);
        // /a still has static route
        let entries = rib.dump();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].1[0].origin, 255);
    }

    #[test]
    fn flush_face_removes_all_for_face() {
        let rib = Rib::new();
        rib.add(&name("a"), route(1, 128, 5));
        rib.add(&name("a"), route(2, 128, 10));
        rib.add(&name("b"), route(1, 128, 3));

        let affected = rib.flush_face(FaceId(1));
        assert_eq!(affected.len(), 2);
        // /a still has face 2
        let entries = rib.dump();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].1[0].face_id, FaceId(2));
    }

    fn nn(s: &str) -> Name {
        s.parse().unwrap()
    }

    fn flagged(face_id: u64, cost: u32, flags: u64) -> RibRoute {
        RibRoute {
            face_id: FaceId(face_id),
            origin: 255,
            cost,
            flags,
            expires_at: None,
        }
    }

    fn faces_at(fib: &Fib, name: &str) -> Vec<u64> {
        let mut v: Vec<u64> = fib
            .lpm(&nn(name))
            .map(|e| e.nexthops.iter().map(|h| h.face_id.0).collect())
            .unwrap_or_default();
        v.sort_unstable();
        v
    }

    /// Equal-cost nexthops keep RIB order (own routes as added, then
    /// inherited), so best-route's choice among equal-cost peers is the same
    /// on every forwarder start and every seeded simulation run. The order
    /// used to come from `HashMap` iteration, randomised per process.
    #[test]
    fn equal_cost_nexthops_keep_rib_order() {
        const CHILD_INHERIT: u64 = 1;
        let rib = Rib::new();
        let fib = Fib::new();
        let peers = [7u64, 2, 9, 4, 1, 8, 3, 6];
        for face in peers {
            rib.add(&nn("/muas"), flagged(face, 10, CHILD_INHERIT));
        }
        rib.add(&nn("/muas/v2/group"), flagged(5, 10, 0));
        rib.apply_to_fib(&nn("/muas"), &fib);

        let order = |name: &str| -> Vec<u64> {
            let entry = fib.lpm(&nn(name)).unwrap();
            entry.nexthops.iter().map(|h| h.face_id.0).collect()
        };
        assert_eq!(order("/muas/node"), peers);
        let mut group = vec![5];
        group.extend(peers);
        assert_eq!(
            order("/muas/v2/group"),
            group,
            "own route first, then the inherited peers in RIB order"
        );
    }

    #[test]
    fn static_config_routes_survive_a_later_app_registration() {
        // Regression: a forwarder that installs its `[[route]]` config entries
        // straight into the FIB loses every one of them the moment an
        // application registers the same prefix, because `apply_to_fib` writes
        // the RIB-computed set with `Fib::set_nexthops`, which REPLACES the
        // entry. On a 3-drone fleet that left /muas with a single nexthop out
        // of three, so per-node service Interests reached only one drone.
        //
        // Config routes must therefore be RIB routes (origin STATIC, as
        // `nfdc route add` uses) so they merge with the app's registration
        // instead of being clobbered by it.
        let rib = Rib::new();
        let fib = Fib::new();
        // three peer faces from config, same prefix
        for face in [1u64, 2, 3] {
            rib.add(
                &nn("/muas"),
                RibRoute {
                    face_id: FaceId(face),
                    origin: 255, // origin::STATIC
                    cost: 100,
                    flags: 0,
                    expires_at: None,
                },
            );
        }
        rib.apply_to_fib(&nn("/muas"), &fib);
        assert_eq!(faces_at(&fib, "/muas"), vec![1, 2, 3]);

        // the local application now registers the SAME prefix (origin APP)
        rib.add(
            &nn("/muas"),
            RibRoute {
                face_id: FaceId(9),
                origin: 0, // origin::APP
                cost: 0,
                flags: 0,
                expires_at: None,
            },
        );
        rib.apply_to_fib(&nn("/muas"), &fib);
        assert_eq!(
            faces_at(&fib, "/muas"),
            vec![1, 2, 3, 9],
            "app registration must MERGE with the static config routes, not replace them"
        );
    }

    #[test]
    fn static_config_routes_must_reach_a_descendant_the_app_registered() {
        // A config route is useless to real traffic unless it CHILD_INHERITs.
        // Applications register descendants (ndn-svs registers the sync group
        // /muas/v2/group); LPM then stops at that descendant, and without
        // CHILD_INHERIT the parent's peer nexthop never reaches it — the
        // Interest is dropped `reason=NoRoute`. Measured in a two-node netns
        // reproducer: SVS sync Interests NoRoute'd on BOTH nodes, so every
        // NDNSF service call (which rides SVS pub/sub) timed out while /muas
        // itself had a perfectly good nexthop. `nfdc route add` defaults to
        // CHILD_INHERIT, which is why NFD was unaffected.
        const CHILD_INHERIT: u64 = 1;
        let rib = Rib::new();
        let fib = Fib::new();
        // config route toward the peer, as ndn-fwd installs from [[route]]
        rib.add(&nn("/muas"), flagged(1, 100, CHILD_INHERIT));
        // the application registers the SVS sync group on its local face
        rib.add(&nn("/muas/v2/group"), flagged(9, 0, 0));
        rib.apply_to_fib(&nn("/muas"), &fib);
        rib.apply_to_fib(&nn("/muas/v2/group"), &fib);

        assert_eq!(
            faces_at(&fib, "/muas/v2/group"),
            vec![1, 9],
            "the sync group must reach the PEER (1) as well as the local app (9)"
        );
    }

    #[test]
    fn child_inherit_propagates_to_descendant_rib_entry() {
        const CHILD_INHERIT: u64 = 1;
        let rib = Rib::new();
        let fib = Fib::new();
        // /a → face1 (CHILD_INHERIT); /a/b → face2 (plain).
        rib.add(&nn("/a"), flagged(1, 10, CHILD_INHERIT));
        rib.add(&nn("/a/b"), flagged(2, 10, 0));
        rib.apply_to_fib(&nn("/a"), &fib);
        rib.apply_to_fib(&nn("/a/b"), &fib);

        assert_eq!(faces_at(&fib, "/a"), vec![1], "/a → its own face");
        // /a/b inherits /a's CHILD_INHERIT route on top of its own.
        assert_eq!(
            faces_at(&fib, "/a/b"),
            vec![1, 2],
            "/a/b must inherit face1 from /a plus its own face2"
        );
    }

    #[test]
    fn capture_blocks_inheritance() {
        const CHILD_INHERIT: u64 = 1;
        const CAPTURE: u64 = 2;
        let rib = Rib::new();
        let fib = Fib::new();
        // /a → face1 (CHILD_INHERIT); /a/b → face2 (CAPTURE).
        rib.add(&nn("/a"), flagged(1, 10, CHILD_INHERIT));
        rib.add(&nn("/a/b"), flagged(2, 10, CAPTURE));
        rib.apply_to_fib(&nn("/a"), &fib);

        assert_eq!(
            faces_at(&fib, "/a/b"),
            vec![2],
            "CAPTURE at /a/b must block inheriting face1 from /a"
        );
    }

    #[test]
    fn plain_ancestor_route_is_not_inherited() {
        let rib = Rib::new();
        let fib = Fib::new();
        // /a → face1 (no CHILD_INHERIT); /a/b → face2.
        rib.add(&nn("/a"), flagged(1, 10, 0));
        rib.add(&nn("/a/b"), flagged(2, 10, 0));
        rib.apply_to_fib(&nn("/a"), &fib);

        assert_eq!(
            faces_at(&fib, "/a/b"),
            vec![2],
            "without CHILD_INHERIT, /a's route is not pushed into /a/b"
        );
    }

    /// Records what a [`ReadvertiseDestination`] was told.
    #[derive(Default)]
    struct Recorder {
        adv: std::sync::Mutex<Vec<Name>>,
        wd: std::sync::Mutex<Vec<Name>>,
    }
    impl ReadvertiseDestination for Recorder {
        fn advertise(&self, p: &Name) {
            self.adv.lock().unwrap().push(p.clone());
        }
        fn withdraw(&self, p: &Name) {
            self.wd.lock().unwrap().push(p.clone());
        }
    }

    fn recording_rib() -> (Rib, Arc<Recorder>) {
        let rib = Rib::new();
        let rec = Arc::new(Recorder::default());
        rib.set_readvertise_destination(128, Arc::clone(&rec) as Arc<dyn ReadvertiseDestination>);
        (rib, rec)
    }

    #[test]
    fn readvertise_announces_local_only_and_withdraws_when_last_route_gone() {
        let (rib, rec) = recording_rib();
        let p = nn("/app/svc");
        // App registration (origin 0) → announced.
        rib.add(&p, route(1, 0, 0));
        rib.readvertise_announce(&p, 0);
        // NLSR-learned (origin 128) → NOT announced (loop prevention).
        rib.add(&nn("/learned"), route(1, 128, 0));
        rib.readvertise_announce(&nn("/learned"), 128);
        assert_eq!(rec.adv.lock().unwrap().clone(), vec![p.clone()]);

        // A second local face for the same prefix; removing the first must
        // NOT withdraw (still served).
        rib.add(&p, route(2, 0, 0));
        rib.remove(&p, FaceId(1), 0);
        assert!(
            rec.wd.lock().unwrap().is_empty(),
            "prefix still served by face 2 — must not withdraw"
        );

        // Remove the last local route → withdraw fires.
        rib.remove(&p, FaceId(2), 0);
        assert_eq!(rec.wd.lock().unwrap().clone(), vec![p]);
    }

    /// A crashed app's prefix must not stay advertised: losing the route to
    /// its face going down, or to its expiry, withdraws it like an
    /// unregistration does.
    #[test]
    fn readvertise_withdraws_on_face_down_and_on_expiry() {
        let (rib, rec) = recording_rib();
        let fib = Fib::new();
        let a = nn("/app/a");
        rib.add(&a, route(1, 0, 0));
        rib.readvertise_announce(&a, 0);
        rib.handle_face_down(FaceId(1), &fib);
        assert_eq!(rec.wd.lock().unwrap().clone(), vec![a.clone()]);

        let b = nn("/app/b");
        let now = Instant::now();
        rib.add(
            &b,
            RibRoute {
                expires_at: Some(now + Duration::from_secs(1)),
                ..route(2, 0, 0)
            },
        );
        rib.readvertise_announce(&b, 0);
        rib.drain_expired(now);
        assert_eq!(rec.wd.lock().unwrap().len(), 1, "not expired yet");
        rib.drain_expired(now + Duration::from_secs(2));
        assert_eq!(rec.wd.lock().unwrap().clone(), vec![a, b]);
    }

    /// A routing protocol that starts after the apps registered still learns
    /// their prefixes; each running protocol has its own destination.
    #[test]
    fn readvertise_replays_to_a_late_destination_and_feeds_every_protocol() {
        let (rib, nlsr) = recording_rib();
        let p = nn("/app/p");
        rib.add(&p, route(1, 0, 0));
        rib.readvertise_announce(&p, 0);

        let dv = Arc::new(Recorder::default());
        rib.set_readvertise_destination(127, Arc::clone(&dv) as Arc<dyn ReadvertiseDestination>);
        assert_eq!(dv.adv.lock().unwrap().clone(), vec![p.clone()]);

        rib.remove_nexthop(&p, FaceId(1));
        assert_eq!(nlsr.wd.lock().unwrap().clone(), vec![p.clone()]);
        assert_eq!(dv.wd.lock().unwrap().clone(), vec![p.clone()]);

        // A stopped protocol's destination hears nothing more.
        rib.clear_readvertise_destination(127);
        rib.add(&p, route(1, 0, 0));
        rib.readvertise_announce(&p, 0);
        assert_eq!(dv.adv.lock().unwrap().len(), 1);
        assert_eq!(nlsr.adv.lock().unwrap().len(), 2);
    }

    #[test]
    fn drain_expired_removes_stale() {
        let rib = Rib::new();
        let past = Instant::now() - Duration::from_secs(1);
        rib.add(
            &name("a"),
            RibRoute {
                face_id: FaceId(1),
                origin: 128,
                cost: 5,
                flags: 0,
                expires_at: Some(past),
            },
        );
        rib.add(&name("b"), route(2, 128, 10)); // permanent

        let affected = rib.drain_expired(Instant::now());
        assert_eq!(affected.len(), 1);
        assert_eq!(rib.dump().len(), 1);
    }

    /// What `rx` holds now, oldest first.
    fn told(rx: &mut broadcast::Receiver<RouteUp>) -> Vec<(String, u64)> {
        let mut out = Vec::new();
        while let Ok(up) = rx.try_recv() {
            out.push((up.prefix.to_string(), up.face.0));
        }
        out
    }

    /// A route added on a face is told once, when it is in the FIB (never
    /// before: a packet sent on hearing it must find it); the same route
    /// again, a changed cost, and a route removed are not told.
    #[test]
    fn a_route_added_on_a_face_is_told_once_and_a_removed_one_is_not() {
        let rib = Rib::new();
        let fib = Fib::new();
        let mut rx = rib.route_events();

        rib.add(&nn("/a/b"), flagged(1, 10, 0));
        assert!(told(&mut rx).is_empty(), "not told before it is in the FIB");
        rib.apply_to_fib(&nn("/a/b"), &fib);
        assert_eq!(told(&mut rx), vec![("/a/b".to_string(), 1)], "told once");
        assert_eq!(faces_at(&fib, "/a/b"), vec![1], "in the FIB when told");

        rib.apply_to_fib(&nn("/a/b"), &fib);
        rib.add(&nn("/a/b"), flagged(1, 20, 0));
        rib.apply_to_fib(&nn("/a/b"), &fib);
        assert!(
            told(&mut rx).is_empty(),
            "the same route again, or at another cost, is not a route that came up"
        );

        rib.add(&nn("/a/b"), flagged(2, 10, 0));
        rib.apply_to_fib(&nn("/a/b"), &fib);
        assert_eq!(
            told(&mut rx),
            vec![("/a/b".to_string(), 2)],
            "a second face: that face alone"
        );

        rib.remove(&nn("/a/b"), FaceId(1), 255);
        rib.apply_to_fib(&nn("/a/b"), &fib);
        assert!(told(&mut rx).is_empty(), "a route removed is not told");
        rib.add(&nn("/a/b"), flagged(1, 10, 0));
        rib.apply_to_fib(&nn("/a/b"), &fib);
        assert_eq!(
            told(&mut rx),
            vec![("/a/b".to_string(), 1)],
            "a face that left and came back comes up again"
        );
    }

    /// A RIB entry beneath a prefix whose `CHILD_INHERIT` route is added
    /// now carries that face too: told for it, at its own prefix.
    #[test]
    fn an_entry_beneath_that_inherits_the_face_is_told_at_its_own_prefix() {
        const CHILD_INHERIT: u64 = 1;
        let rib = Rib::new();
        let fib = Fib::new();
        rib.add(&nn("/a/b"), flagged(2, 10, 0));
        rib.apply_to_fib(&nn("/a/b"), &fib);
        let mut rx = rib.route_events();

        rib.add(&nn("/a"), flagged(1, 10, CHILD_INHERIT));
        rib.apply_to_fib(&nn("/a"), &fib);
        let mut got = told(&mut rx);
        got.sort();
        assert_eq!(
            got,
            vec![("/a".to_string(), 1), ("/a/b".to_string(), 1)],
            "the face is up at /a and, inherited, at /a/b"
        );
    }

    /// A face the FIB was given directly (an application's own registration
    /// on an embedded engine) is no route that came up, and a route the RIB
    /// then holds for a face the FIB already carries is not either.
    #[test]
    fn a_face_written_to_the_fib_directly_is_not_told() {
        let rib = Rib::new();
        let fib = Fib::new();
        let mut rx = rib.route_events();
        fib.add_nexthop(&nn("/a/32=sync"), FaceId(9), 0);
        assert!(told(&mut rx).is_empty());
        rib.add(&nn("/a/32=sync"), flagged(9, 0, 0));
        rib.apply_to_fib(&nn("/a/32=sync"), &fib);
        assert!(told(&mut rx).is_empty(), "face 9 was there already");
    }

    /// A face the FIB was given directly (an application's own registration
    /// on an embedded engine, a discovery route) stays in the entry when the
    /// RIB then installs a route to another face at the same prefix, and
    /// stays when that route leaves: the RIB removes only what it wrote.
    #[test]
    fn a_route_installed_at_a_directly_registered_prefix_keeps_the_registration() {
        let rib = Rib::new();
        let fib = Fib::new();
        let group = nn("/alice/32=sync");
        fib.add_nexthop(&group, FaceId(9), 0);

        rib.add(&group, flagged(5, 0, 0));
        rib.apply_to_fib(&group, &fib);
        assert_eq!(
            faces_at(&fib, "/alice/32=sync"),
            vec![5, 9],
            "the link's route and the application's registration both forward"
        );

        rib.remove(&group, FaceId(5), 255);
        rib.apply_to_fib(&group, &fib);
        assert_eq!(
            faces_at(&fib, "/alice/32=sync"),
            vec![9],
            "the link's route left; the registration stays"
        );
    }

    /// What the RIB wrote it still owns: a route that leaves takes its
    /// face out of the FIB, and an entry nothing owns is removed.
    #[test]
    fn the_rib_still_removes_what_it_wrote() {
        let rib = Rib::new();
        let fib = Fib::new();
        let group = nn("/alice/32=sync");
        rib.add(&group, flagged(5, 0, 0));
        rib.add(&group, flagged(6, 0, 0));
        rib.apply_to_fib(&group, &fib);
        assert_eq!(faces_at(&fib, "/alice/32=sync"), vec![5, 6]);

        rib.remove(&group, FaceId(5), 255);
        rib.apply_to_fib(&group, &fib);
        assert_eq!(faces_at(&fib, "/alice/32=sync"), vec![6]);

        rib.remove(&group, FaceId(6), 255);
        rib.apply_to_fib(&group, &fib);
        assert!(fib.get(&group).is_none(), "no route and no registration");
    }

    /// An `add` and a `remove` of one prefix on two threads, each followed by
    /// its own `apply_to_fib`: once both have returned the FIB equals what
    /// the RIB holds, with no further install. (A set computed before the
    /// prefix's lock and written after another install's would leave the
    /// removed face forwarding, or the added one missing.)
    #[test]
    fn concurrent_installs_of_one_prefix_end_at_the_ribs_state() {
        use std::sync::Barrier;

        let group = nn("/alice/32=sync");
        for round in 0..5_000 {
            let rib = Rib::new();
            let fib = Fib::new();
            rib.add(&group, flagged(2, 0, 0));
            rib.apply_to_fib(&group, &fib);
            let start = Barrier::new(2);
            std::thread::scope(|s| {
                s.spawn(|| {
                    start.wait();
                    rib.add(&group, flagged(1, 0, 0));
                    rib.apply_to_fib(&group, &fib);
                });
                s.spawn(|| {
                    start.wait();
                    rib.remove(&group, FaceId(1), 255);
                    rib.apply_to_fib(&group, &fib);
                });
            });
            let mut held: Vec<u64> = rib.dump()[0].1.iter().map(|r| r.face_id.0).collect();
            held.sort();
            assert_eq!(
                faces_at(&fib, "/alice/32=sync"),
                held,
                "round {round}: the FIB is not the RIB's state"
            );
        }
    }

    #[test]
    fn fanout_flag_propagates_with_child_inherit_stops_at_capture_and_ignores_root() {
        const CHILD_INHERIT: u64 = 1;
        const CAPTURE: u64 = 2;
        const FANOUT: u64 = 1 << 16;

        let rib = Rib::new();
        let fib = Fib::new();

        // Catch-all `/` must NEVER mark FIB fanout true even if FANOUT is set.
        let root = Name::root();
        rib.add(&root, flagged(1, 0, CHILD_INHERIT | FANOUT));
        rib.apply_to_fib(&root, &fib);
        assert!(
            !fib.get(&root).unwrap().fanout,
            "root `/` must never carry fanout=true"
        );

        // Non-root `/chat` with FANOUT | CHILD_INHERIT marks `/chat` itself,
        // but does NOT leak FANOUT into registered children (even without CAPTURE).
        let chat = nn("/chat");
        let room1 = nn("/chat/room1");
        let private = nn("/chat/private");
        rib.add(&chat, flagged(2, 0, CHILD_INHERIT | FANOUT));
        rib.add(&room1, flagged(3, 0, 0));
        rib.add(&private, flagged(4, 0, CAPTURE));
        rib.apply_to_fib(&chat, &fib);
        rib.apply_to_fib(&room1, &fib);
        rib.apply_to_fib(&private, &fib);

        assert!(fib.get(&chat).unwrap().fanout);
        assert_eq!(rib.routes_at(&chat).len(), 1);
        assert!(rib.routes_at(&nn("/missing")).is_empty());
        assert!(
            !fib.get(&room1).unwrap().fanout,
            "registered child must not inherit FANOUT from ancestor"
        );
        assert!(
            !fib.get(&private).unwrap().fanout,
            "CAPTURE child must not inherit FANOUT"
        );

        // Removing the last RIB route clears a stale RIB-installed fanout even
        // when a non-RIB direct FIB nexthop remains on the prefix.
        fib.add_nexthop(&chat, FaceId(99), 5);
        rib.remove(&chat, FaceId(2), 255);
        rib.apply_to_fib(&chat, &fib);
        let chat_after = fib.get(&chat).expect("direct FIB nexthop remains");
        assert!(
            !chat_after.fanout,
            "removing last RIB route must clear stale fanout"
        );
        assert!(chat_after.nexthops.iter().any(|n| n.face_id == FaceId(99)));
        assert!(!fib.get(&room1).unwrap().fanout);
    }
}

use std::sync::Arc;
use std::time::Duration;

use dashmap::DashMap;
use ndn_discovery_core::DiscoveryProtocol;
use ndn_runtime::Runtime;
use tokio_util::sync::CancellationToken;

use ndn_store::{DeadNonceList, Pit};
use ndn_transport::{FaceId, FaceKind, FacePersistency, FaceTable};

use crate::Fib;
use crate::discovery_context::EngineDiscoveryContext;
use crate::engine::FaceState;
use crate::observability::targets as t;
use crate::rib::Rib;
use std::sync::atomic::Ordering;

/// The dead nonce list's purge and the orphaned subscription budgets' reap need no precision:
/// both treat what expired as absent anyway, and the list bounds itself on insert. They run this
/// long after the PIT task found something in them, and not while both are empty.
const HOUSEKEEPING: Duration = Duration::from_secs(30);

/// Side-route sinks, breadcrumbs and reflexive routes count in their caps until they are swept;
/// what lapsed is used by nothing meanwhile. Each sweep reads the whole table, so two are at
/// least this far apart.
const SWEEP_APART: Duration = Duration::from_secs(1);

/// The soonest deadline of a table's entries (ns; `u64::MAX`: none), for the one task that sleeps
/// until it. It may be early (its entry went, or was renewed), never late: an entry is put in
/// before it is noted, a sweep resets before it reads the table, and a notice is kept for a task
/// that is not waiting yet.
#[derive(Debug)]
pub(crate) struct Soonest {
    at: portable_atomic::AtomicU64,
    moved: tokio::sync::Notify,
}

impl Default for Soonest {
    fn default() -> Self {
        Self {
            at: portable_atomic::AtomicU64::new(u64::MAX),
            moved: tokio::sync::Notify::new(),
        }
    }
}

impl Soonest {
    /// An entry with the deadline `at` is in: the task is told if it sleeps past that.
    pub(crate) fn note(&self, at: u64) {
        if self.at.fetch_min(at, Ordering::SeqCst) > at {
            self.moved.notify_one();
        }
    }

    /// The sweep, which is the task, left an entry with the deadline `at`.
    pub(crate) fn left(&self, at: u64) {
        self.at.fetch_min(at, Ordering::SeqCst);
    }

    /// A sweep begins: nothing is known.
    pub(crate) fn reset(&self) {
        self.at.store(u64::MAX, Ordering::SeqCst);
    }

    /// Wake the task for another reason than a deadline.
    pub(crate) fn tell(&self) {
        self.moved.notify_one();
    }

    /// How long until it at `now`, a reading of the same clock; `None`: nothing expires.
    fn wait(&self, now: u64) -> Option<Duration> {
        let at = self.at.load(Ordering::SeqCst);
        (at != u64::MAX).then(|| Duration::from_nanos(at.saturating_sub(now)))
    }

    async fn moved(&self) {
        self.moved.notified().await;
    }
}

/// Sleep for `wait` on `runtime`, or for good.
pub(crate) async fn sleep_or_never(runtime: &dyn Runtime, wait: Option<Duration>) {
    match wait {
        Some(wait) => runtime.sleep(wait).await,
        None => std::future::pending().await,
    }
}

/// Expires PIT entries at their deadlines: the task sleeps until the soonest one the PIT may
/// hold ([`Pit::next_expiry`]), woken earlier when an entry expiring sooner comes in or one is
/// found expired ([`Pit::lapse`]: the wall clock was stepped, the device slept). With nothing
/// pending it does not wake.
#[tracing::instrument(
    level = "info",
    target = "engine",
    name = "expiry",
    skip_all,
    fields(kind = "pit")
)]
pub async fn run_expiry_task(
    pit: Arc<Pit>,
    dead_nonce_list: Option<Arc<DeadNonceList>>,
    face_states: Arc<DashMap<FaceId, FaceState>>,
    cancel: CancellationToken,
    runtime: Arc<dyn Runtime>,
) {
    // Housekeeping goes by the monotonic clock, PIT deadlines by the wall clock they are set in
    // (epoch ns via the runtime seam, so a virtual runtime drives PIT expiry deterministically).
    let mut housekeeping_at = None;
    loop {
        let soonest = pit.next_expiry();
        let to_expiry = (soonest != u64::MAX)
            .then(|| Duration::from_nanos(soonest.saturating_sub(runtime.unix_nanos())));
        let to_housekeeping = housekeeping_at
            .map(|at: ndn_runtime::Instant| at.saturating_duration_since(runtime.now()));
        let wait = to_expiry.into_iter().chain(to_housekeeping).min();
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            // An entry expiring sooner came in: sleep until it instead, once what is due is done.
            // Notices may come faster than a timer ends, so none of them skips it.
            _ = pit.expiry_moved() => {}
            _ = sleep_or_never(&*runtime, wait) => {}
        }
        let now = runtime.unix_nanos();
        if pit.next_expiry() <= now {
            let expired = pit.drain_expired_entries(now);
            if !expired.is_empty() {
                tracing::trace!(target: t::FWD_PIT, count = expired.len(), "PIT entries expired");
            }
            for (_token, entry) in &expired {
                crate::stages::pit::insert_dead_nonces(&dead_nonce_list, entry, now);
                // Credit `NUnsatisfiedInterests` on every in-face whose PIT entry timed out
                // without matching Data.
                for record in &entry.in_records {
                    if let Some(state) = face_states.get(&FaceId(record.face_id)) {
                        state
                            .counters
                            .in_unsatisfied_interests
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
        if housekeeping_at.is_some_and(|at| runtime.now() >= at) {
            pit.reap_orphans(now);
            if let Some(dnl) = dead_nonce_list.as_ref() {
                dnl.purge_expired(now);
            }
            housekeeping_at = None;
        }
        // What is kept there came from a PIT entry, and this task wakes at each entry's deadline
        // though the entry went before it: it always looks here once more after the last came in.
        let keeps =
            pit.orphan_count() > 0 || dead_nonce_list.as_ref().is_some_and(|dnl| !dnl.is_empty());
        if housekeeping_at.is_none() && keeps {
            housekeeping_at = Some(runtime.now() + HOUSEKEEPING);
        }
    }
}

/// Drops the partial groups of fragments that timed out, when the first of them does; `begun` is
/// told when a face begins to hold one. With none held it does not wake.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn run_reassembly_expiry_task(
    reassembly: Arc<DashMap<FaceId, ndn_packet::fragment::ReassemblyBuffer>>,
    begun: Arc<tokio::sync::Notify>,
    cancel: CancellationToken,
    runtime: Arc<dyn Runtime>,
) {
    let mut wait = None;
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            _ = begun.notified(), if wait.is_none() => {}
            _ = sleep_or_never(&*runtime, wait) => {
                for mut buffer in reassembly.iter_mut() {
                    buffer.purge_expired();
                }
            }
        }
        let first = reassembly.iter().filter_map(|b| b.expires_in()).min();
        // A sweep reads every group: groups that end one after another end together.
        wait = first.map(|wait| wait.max(SWEEP_APART));
    }
}

/// Drops the routes whose deadline passed: a RIB route at its deadline, as its nexthop in the FIB
/// says none; reflexive and side routes, which are checked where they are used, soon after theirs.
/// With none that expires it does not wake.
#[tracing::instrument(
    level = "info",
    target = "engine",
    name = "expiry",
    skip_all,
    fields(kind = "rib")
)]
#[allow(clippy::too_many_arguments)]
pub async fn run_rib_expiry_task(
    rib: Arc<Rib>,
    fib: Arc<Fib>,
    reflexive: Arc<crate::reflexive::ReflexiveTable>,
    side: Arc<crate::side::SideTable>,
    face_table: Arc<FaceTable>,
    face_states: Arc<DashMap<FaceId, FaceState>>,
    cancel: CancellationToken,
    runtime: Arc<dyn Runtime>,
) {
    let is_due = |wait: Option<Duration>| wait.is_some_and(|wait| wait.is_zero());
    let mut swept_at: Option<ndn_runtime::Instant> = None;
    loop {
        // The rings of a registrant that left (by any path that did not go through the
        // engine's `remove_face`) go with it: their faces are removed as it would.
        for ring in side.take_orphan_rings() {
            if let Some((_, state)) = face_states.remove(&ring) {
                state.cancel.cancel();
            }
            rib.handle_face_down(ring, &fib);
            fib.remove_face(ring);
            face_table.remove(ring);
            side.remove_face(ring);
        }
        let now = runtime.now();
        let to_route = rib
            .next_expiry()
            .map(|at| at.saturating_duration_since(now));
        let rest = swept_at.map_or(Duration::ZERO, |at| {
            (at + SWEEP_APART).saturating_duration_since(now)
        });
        let to_reflexive = reflexive.soonest.wait(runtime.unix_nanos());
        let to_side = side.soonest.wait(side.now());
        let to_sweep = to_reflexive.into_iter().chain(to_side).min();
        let to_sweep = to_sweep.map(|wait| wait.max(rest));
        if is_due(to_route) {
            let affected = rib.drain_expired(now);
            if !affected.is_empty() {
                tracing::debug!(target: t::ENGINE, count = affected.len(), "RIB entries expired");
                for prefix in &affected {
                    rib.apply_to_fib(prefix, &fib);
                }
            }
        }
        if is_due(to_sweep) {
            swept_at = Some(now);
            // GC expired reflexive reverse-routes (W-RF-3). Lookup already
            // treats expired routes as absent; this just frees memory.
            let swept = reflexive.sweep(runtime.unix_nanos());
            if swept > 0 {
                tracing::debug!(target: t::ENGINE, count = swept, "reflexive routes expired");
            }
            // Channel routes: sinks that got no `Keep` within their TTL
            // lapse (on the table's monotonic clock, not the wall clock), and
            // the routes of faces that left the table go.
            let lapsed = side.sweep(side.now());
            if lapsed > 0 {
                tracing::debug!(target: t::ENGINE, count = lapsed, "side-route sinks lapsed");
            }
            side.drop_gone_faces(&face_table);
        }
        if is_due(to_route) || is_due(to_sweep) {
            continue;
        }
        let wait = to_route.into_iter().chain(to_sweep).min();
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            _ = rib.expiry_moved() => {}
            _ = reflexive.soonest.moved() => {}
            _ = side.soonest.moved() => {}
            _ = sleep_or_never(&*runtime, wait) => {}
        }
    }
}

const IDLE_TIMEOUT_NS: u64 = 5 * 60 * 1_000_000_000;
const IDLE_SWEEP_INTERVAL: Duration = Duration::from_secs(30);

/// Whether an on-demand face of `kind` is removed once idle for
/// [`IDLE_TIMEOUT_NS`]: only connectionless ones (UDP and the like). Local
/// faces use the cancel token; connection-oriented ones (TCP, WebSocket,
/// QUIC) clean up when their connection closes, so a quiet connection — a
/// peer whose sync group another member keeps alive — stays up here. A
/// QUIC link face is persistent and its connection is the link layer's:
/// `ndn-link` closes a link another device dialed once it carried no NDN
/// packet for `[links] quiet_close_secs` with no route to its face and no
/// namespace in transit over it (removing the face here would leave the
/// connection open); a link with routes stays however quiet.
fn idles_out(kind: FaceKind) -> bool {
    !matches!(
        kind,
        FaceKind::App
            | FaceKind::Shm
            | FaceKind::Internal
            | FaceKind::Unix
            | FaceKind::Tcp
            | FaceKind::WebSocket
            | FaceKind::Quic
            | FaceKind::Management,
    )
}

#[tracing::instrument(
    level = "info",
    target = "engine",
    name = "expiry",
    skip_all,
    fields(kind = "idle_face")
)]
#[allow(clippy::too_many_arguments)]
pub async fn run_idle_face_task(
    face_states: Arc<DashMap<FaceId, FaceState>>,
    face_table: Arc<FaceTable>,
    fib: Arc<Fib>,
    rib: Arc<Rib>,
    side: Arc<crate::side::SideTable>,
    cancel: CancellationToken,
    discovery: Arc<dyn DiscoveryProtocol>,
    discovery_ctx: Arc<EngineDiscoveryContext>,
    runtime: Arc<dyn Runtime>,
) {
    loop {
        let sleep = runtime.sleep(IDLE_SWEEP_INTERVAL);
        tokio::select! {
            biased;            _ = cancel.cancelled() => break,
            _ = sleep => {
                let now = runtime.unix_nanos();
                let mut expired = Vec::new();

                for entry in face_states.iter() {
                    if entry.persistency != FacePersistency::OnDemand {
                        continue;
                    }
                    // Idle timeout only applies to connectionless faces.
                    let face_id = *entry.key();
                    if let Some(face) = face_table.get(face_id)
                        && !idles_out(face.kind())
                    {
                        continue;
                    }
                    // A side frame sent over the face counts as activity as
                    // an NDN packet does (the reader stamps what it receives).
                    // The table keeps its own (monotonic) clock: its idle time
                    // is compared, not its stamp.
                    let idle = now
                        .saturating_sub(
                            entry
                                .last_activity
                                .load(std::sync::atomic::Ordering::Relaxed),
                        )
                        .min(side.idle_ns(face_id).unwrap_or(u64::MAX));
                    if idle > IDLE_TIMEOUT_NS {
                        expired.push(face_id);
                    }
                }

                for face_id in expired {
                    discovery.on_face_down(face_id, &*discovery_ctx);
                    if let Some((_, state)) = face_states.remove(&face_id) {
                        state.cancel.cancel();
                    }
                    rib.handle_face_down(face_id, &fib);
                    fib.remove_face(face_id);
                    face_table.remove(face_id);
                    side.remove_face(face_id);
                    tracing::debug!(target: t::FACE_SYSTEM, face=%face_id, "idle on-demand face removed");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A QUIC face is a connection: it closes with its connection, never on the idle timer,
    /// so a peer that only listens (its sync group kept alive by another member) keeps its
    /// face and routes. A UDP face, connectionless, still idles out.
    #[test]
    fn connection_faces_do_not_idle_out() {
        for kind in [FaceKind::Quic, FaceKind::Tcp, FaceKind::WebSocket] {
            assert!(!idles_out(kind), "{kind:?} idled out");
        }
        assert!(idles_out(FaceKind::Udp));
    }

    #[tokio::test]
    async fn expiry_task_cancels_promptly() {
        let pit = Arc::new(Pit::new());
        let cancel = CancellationToken::new();
        let runtime = ndn_runtime::default_runtime();
        let face_states = Arc::new(DashMap::<FaceId, FaceState>::new());
        let task = tokio::spawn(run_expiry_task(
            pit,
            None,
            face_states,
            cancel.clone(),
            runtime,
        ));
        cancel.cancel();
        tokio::time::timeout(Duration::from_millis(200), task)
            .await
            .expect("expiry task did not stop after cancellation")
            .expect("task panicked");
    }

    #[tokio::test]
    async fn expiry_task_runs_without_panic() {
        let pit = Arc::new(Pit::new());
        let cancel = CancellationToken::new();
        let runtime = ndn_runtime::default_runtime();
        let face_states = Arc::new(DashMap::<FaceId, FaceState>::new());
        let task = tokio::spawn(run_expiry_task(
            pit,
            None,
            face_states,
            cancel.clone(),
            runtime,
        ));
        tokio::time::sleep(Duration::from_millis(5)).await;
        cancel.cancel();
        tokio::time::timeout(Duration::from_millis(200), task)
            .await
            .expect("expiry task did not stop after cancellation")
            .expect("task panicked");
    }

    /// Interests come and expire at several thousand a second and each lookup finds one expired: the
    /// task clears them meanwhile, those the lookups took out among them, and counts each.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn steady_lookups_do_not_keep_the_task_from_expiring() {
        use ndn_packet::{Name, Selector};
        use ndn_store::{PitEntry, PitToken};
        use std::sync::atomic::{AtomicBool, AtomicU64};

        const FACE: FaceId = FaceId(7);
        let pit = Arc::new(Pit::new());
        let dead = Arc::new(DeadNonceList::default());
        let cancel = CancellationToken::new();
        let runtime = ndn_runtime::default_runtime();
        let face_states = Arc::new(DashMap::<FaceId, FaceState>::new());
        let (send, _receive) = tokio::sync::mpsc::channel(1);
        let now = runtime.unix_nanos();
        let state = FaceState::new(cancel.clone(), FacePersistency::Permanent, send, now);
        face_states.insert(FACE, state);
        let task = tokio::spawn(run_expiry_task(
            Arc::clone(&pit),
            Some(Arc::clone(&dead)),
            Arc::clone(&face_states),
            cancel.clone(),
            Arc::clone(&runtime),
        ));
        let (made, stop) = (
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicBool::new(false)),
        );
        // Two, so that one that is off its core leaves no gap the task could use.
        let load = [0u32, 1].map(|part| {
            let (pit, runtime) = (Arc::clone(&pit), Arc::clone(&runtime));
            let (made, stop) = (Arc::clone(&made), Arc::clone(&stop));
            std::thread::spawn(move || {
                let mut tokens = std::collections::VecDeque::new();
                for i in (part..).step_by(2) {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let name: Name = format!("/steady/{i}").parse().unwrap();
                    let token = PitToken::from_interest(&name);
                    let now = runtime.unix_nanos();
                    let mut entry = PitEntry::new(Arc::new(name), now, 10);
                    let expires_at = entry.expires_at;
                    entry.add_in_record(FACE.0, i, expires_at, None, Selector::default());
                    pit.insert(token, entry);
                    made.fetch_add(1, Ordering::Relaxed);
                    tokens.push_back((token, expires_at));
                    while tokens.front().is_some_and(|(_, at)| *at <= now) {
                        let (old, _) = tokens.pop_front().unwrap();
                        pit.lapse(&old, now);
                    }
                    // Several thousand a second each, with no pause a timer could end in.
                    while runtime.unix_nanos() < now + 200_000 {
                        pit.lapse(&token, now);
                        std::hint::spin_loop();
                    }
                }
            })
        });
        let counted = || {
            let state = face_states.get(&FACE).unwrap();
            state
                .counters
                .in_unsatisfied_interests
                .load(Ordering::Relaxed)
        };
        let mut most = 0;
        for _ in 0..200 {
            tokio::time::sleep(Duration::from_millis(5)).await;
            most = most.max(made.load(Ordering::Relaxed).saturating_sub(counted()));
        }
        let all = made.load(Ordering::Relaxed);
        assert!(all > 2000, "too little load: {all}");
        assert!(
            most < all / 10,
            "of {all} Interests in a second {most} waited at once to be expired, each due in 10 ms"
        );
        assert!(!dead.is_empty(), "no nonce of theirs is known");
        stop.store(true, Ordering::Relaxed);
        for load in load {
            load.join().unwrap();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(counted(), made.load(Ordering::Relaxed), "one was lost");
        cancel.cancel();
        task.await.unwrap();
    }

    /// The task sleeps until the soonest deadline the PIT holds: an entry inserted while it
    /// sleeps toward a later one (here the housekeeping second) must still expire on time.
    #[tokio::test]
    async fn entry_inserted_while_sleeping_expires_on_time() {
        use ndn_packet::Name;
        use ndn_store::{PitEntry, PitToken};

        let pit = Arc::new(Pit::new());
        let cancel = CancellationToken::new();
        let runtime = ndn_runtime::default_runtime();
        let face_states = Arc::new(DashMap::<FaceId, FaceState>::new());
        let task = tokio::spawn(run_expiry_task(
            Arc::clone(&pit),
            None,
            face_states,
            cancel.clone(),
            Arc::clone(&runtime),
        ));
        tokio::time::sleep(Duration::from_millis(20)).await;
        let later: Name = "/expiry/later".parse().unwrap();
        let soon: Name = "/expiry/soon".parse().unwrap();
        let (later_token, soon_token) = (
            PitToken::from_interest(&later),
            PitToken::from_interest(&soon),
        );
        pit.insert(
            later_token,
            PitEntry::new(Arc::new(later), runtime.unix_nanos(), 4_000),
        );
        pit.insert(
            soon_token,
            PitEntry::new(Arc::new(soon), runtime.unix_nanos(), 30),
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(
            !pit.contains(&soon_token),
            "an entry 30 ms from expiry must be gone 250 ms later"
        );
        assert!(
            pit.contains(&later_token),
            "an entry 4 s from expiry must still be there"
        );
        cancel.cancel();
        tokio::time::timeout(Duration::from_millis(200), task)
            .await
            .expect("expiry task did not stop after cancellation")
            .expect("task panicked");
    }
}

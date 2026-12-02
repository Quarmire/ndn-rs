//! Keeping held trust contexts current: a check on request
//! ([`refresh_contexts`]) and periodically ([`spawn_periodic`]).
//!
//! For each held context the device asks its upstream for the newest
//! version ([`ndn_identity::refresh_context_via_engine`]: RDR metadata, then
//! the signed context Data) and adopts it only if it is newer and signed by
//! an anchor of the version it holds (continuity), then keeps it
//! ([`crate::keep::keep_update`]: stored and published) — so the next
//! device downstream fetches it from this one: updates travel hop by hop
//! through relays that hold the context. When the newest is not signed by
//! an anchor of the held version (a recovery kit installed a new root in a
//! version this device missed), the versions in between are fetched by
//! exact name and followed one by one ([`ndn_cert::follow_versions`]); they
//! are kept too, so the devices behind this one follow the same way. During
//! the fetch the route from the namespace's trust-context prefix to this
//! device's own publisher is withdrawn
//! ([`crate::publish::PublishedContexts::bypass`]) and the metadata this
//! device cached is dropped ([`crate::publish::forget_cached_metadata`]),
//! so the Interests go upstream instead of being answered with the versions
//! held.
//!
//! A device holding the namespace root key (the root device) is where new
//! versions are made, so it does not fetch its own namespace
//! ([`ContextStore::holds_root_key`](crate::ContextStore::holds_root_key)).
//! A failed or refused refresh is logged with its reason and changes
//! nothing: the held version stays in force, and a missed refresh only
//! delays an update.
//!
//! An answer naming a version older than one this device verified over its
//! namespace's sync group ([`crate::sync::ContextSync::verified`]) is
//! reported as [`RefreshState::Behind`], not current.

use std::sync::Arc;
use std::time::Duration;

use ndn_cert::ContextRefresh;
use ndn_cert::report::{
    ContextChange, ContextRefreshInfo, Detail, RefreshState, TrustRefusal, code, detail_code,
};
use ndn_engine::ForwarderEngine;
use ndn_packet::Name;
use ndn_security::SignedTrustContext;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::Participant;
use crate::keep::{keep_update, kept_params};
use crate::words::{detail, refuse};

/// The latest the first periodic check runs after start (or after one
/// period, if shorter) when the routes of the held namespaces never get a
/// face (a namespace reached over routes installed later, or none), so a
/// device that was off catches up without waiting a period.
const FIRST_CHECK_LATEST: Duration = Duration::from_secs(30);

/// How often [`faces_up`] looks at the FIB and the face table.
const FACE_POLL: Duration = Duration::from_millis(50);

/// The namespaces this device fetches: those it holds whose root key it
/// does not hold.
pub fn fetched_namespaces(p: &Participant) -> Vec<Name> {
    p.keyring()
        .contexts()
        .into_iter()
        .filter(|ctx| !p.store().holds_root_key(ctx))
        .map(|ctx| ctx.namespace().clone())
        .collect()
}

/// Wait until the route of every namespace in `namespaces` has a nexthop
/// whose face is up, or `within` passed. At start the FIB may hold routes
/// before the faces they point at are open, and an Interest forwarded to a
/// face not yet up is dropped: a check, or a Sync Interest, sent then would
/// be lost until the next period.
pub async fn faces_up(engine: &ForwarderEngine, namespaces: &[Name], within: Duration) {
    let deadline = tokio::time::Instant::now() + within;
    let has_face = |ns: &Name| {
        engine.fib().lpm(ns).is_some_and(|entry| {
            entry
                .nexthops
                .iter()
                .any(|hop| engine.faces().get(hop.face_id).is_some())
        })
    };
    while !namespaces.iter().all(has_face) && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(FACE_POLL).await;
    }
}

/// Check the held context of `namespace` (every held one when `None`) for a
/// newer version.
pub async fn refresh_contexts(
    p: &Participant,
    namespace: Option<Name>,
) -> Result<Vec<ContextRefreshInfo>, TrustRefusal> {
    let held = p.keyring().contexts();
    let targets = match namespace {
        Some(ns) => vec![
            held.into_iter()
                .find(|c| *c.namespace() == ns)
                .ok_or_else(|| refuse(code::CONTEXT_NOT_HELD, [("namespace", ns.to_string())]))?,
        ],
        None => held,
    };
    // No lock across the fetches (a catch-up walk may take many round
    // trips): `ndn_cert::refresh_context` adopts only if the version it
    // checked against is still held (`Keyring::adopt_update_from`), so a
    // version a revocation or hand-over adopts meanwhile is never skipped.
    let mut results = Vec::with_capacity(targets.len());
    for ctx in targets {
        results.push(refresh_one(p, &ctx).await);
    }
    Ok(results)
}

/// [`refresh_contexts`] of one held context: what became of it, and the
/// version kept when a newer one was adopted.
async fn refresh_one(p: &Participant, held: &SignedTrustContext) -> ContextRefreshInfo {
    let namespace = held.namespace().clone();
    let held_version = p.keyring().version_of(&namespace).unwrap_or(held.version());
    let info = |state, version, revoked: Vec<String>, detail: Detail| ContextRefreshInfo {
        namespace: namespace.to_string(),
        state,
        held_version,
        version,
        revoked,
        detail,
    };
    if p.store().holds_root_key(held) {
        return info(
            RefreshState::Source,
            held_version,
            Vec::new(),
            Detail::new(
                detail_code::REFRESH_SOURCE,
                "this node holds the namespace root key: new versions are made here",
            ),
        );
    }
    if let Some(forked) = confirm_offline_genesis(p, &namespace).await {
        return info(
            RefreshState::Failed,
            p.keyring().version_of(&namespace).unwrap_or(0),
            Vec::new(),
            forked,
        );
    }

    let bypass = p.publisher().map(|publisher| publisher.bypass(&namespace));
    // The question is "what is newest now": not a pointer this device cached.
    crate::publish::forget_cached_metadata(p.engine(), &namespace);
    let result =
        ndn_identity::refresh_context_via_engine(p.engine(), p.keyring(), &namespace).await;
    drop(bypass);

    // A version this device knows exists (a member of its sync group served
    // its signed Data and it passed the continuity rule, see `crate::sync`)
    // and does not hold: an answer naming an older one is stale, not
    // current. A sequence number announced in the group proves nothing and
    // never counts.
    let known_newer = |answered: u64| {
        let held = p.keyring().version_of(&namespace).unwrap_or(held_version);
        p.sync()
            .and_then(|s| s.verified(&namespace))
            .filter(|(verified, _)| *verified > held && *verified > answered)
    };
    let behind = |answered: u64, (verified, by): (u64, Name)| {
        tracing::info!(
            target: "security",
            namespace = %namespace,
            answered,
            verified,
            by = %by,
            "the refresh got an answer older than a version verified over sync"
        );
        info(
            RefreshState::Behind,
            held_version,
            Vec::new(),
            Detail::new(
                detail_code::REFRESH_BEHIND,
                format!(
                    "the answer names v{answered}, but v{verified} exists (its signed Data, \
                     served over the namespace's sync group by {by}, follows from the held \
                     version under the continuity rule) and is not held: a cache may answer \
                     with the previous metadata for up to {} s after a new version, or the \
                     upstream has not refreshed yet; nothing changed — refresh again",
                    crate::publish::METADATA_FRESHNESS.as_secs()
                ),
            )
            .with("answered", answered)
            .with("verified", verified)
            .with("by", &by)
            .with(
                "freshness_secs",
                crate::publish::METADATA_FRESHNESS.as_secs(),
            ),
        )
    };
    match result {
        Ok(ContextRefresh::Current { version }) => {
            if let Some(known) = known_newer(version) {
                return behind(version, known);
            }
            tracing::debug!(target: "security", namespace = %namespace, version, "trust context is current");
            info(
                RefreshState::Current,
                version,
                Vec::new(),
                Detail::new(
                    detail_code::REFRESH_CURRENT,
                    format!("the namespace serves v{version}, the version held"),
                )
                .with("version", version),
            )
        }
        Ok(ContextRefresh::UpstreamOlder { held, offered }) => {
            if let Some(known) = known_newer(offered) {
                return behind(offered, known);
            }
            tracing::info!(
                target: "security",
                namespace = %namespace,
                held,
                offered,
                "upstream serves an older trust context; keeping the held one"
            );
            info(
                RefreshState::UpstreamOlder,
                held,
                Vec::new(),
                Detail::new(
                    detail_code::REFRESH_UPSTREAM_OLDER,
                    format!(
                        "the answer names v{offered}, older than the held v{held}: the forwarder \
                         that answered has not refreshed yet, or a cache answered with the \
                         metadata of an earlier version (it may for up to {} s after a new \
                         one); nothing changed",
                        crate::publish::METADATA_FRESHNESS.as_secs()
                    ),
                )
                .with("offered", offered)
                .with("held", held)
                .with(
                    "freshness_secs",
                    crate::publish::METADATA_FRESHNESS.as_secs(),
                ),
            )
        }
        Ok(ContextRefresh::Updated(update)) => {
            let version = update.context.version();
            let revoked: Vec<String> = update.revoked.iter().map(Name::to_string).collect();
            let kept = keep_update(p, &update, ContextChange::Refresh);
            let walked: Vec<String> = update
                .walked
                .iter()
                .map(|s| s.context.version().to_string())
                .collect();
            let from = update
                .walked
                .last()
                .map_or(update.previous, |s| s.context.version());
            let mut params = kept_params(p, &kept);
            params.extend([
                ("version", version.to_string()),
                ("signer", update.signer.name.to_string()),
                ("from", from.to_string()),
            ]);
            if !walked.is_empty() {
                params.push(("walked", walked.join(",")));
            }
            let detail = detail(detail_code::CONTEXT_UPDATED, params);
            info(RefreshState::Updated, version, revoked, detail)
        }
        Err(e) => {
            tracing::warn!(
                target: "security",
                namespace = %namespace,
                error = %e,
                "trust-context refresh failed"
            );
            let state = match e {
                ndn_cert::RefreshError::NoAnswer { .. } => RefreshState::Unreachable,
                _ => RefreshState::Failed,
            };
            let code = match state {
                RefreshState::Unreachable => detail_code::REFRESH_UNREACHABLE,
                _ => detail_code::REFRESH_FAILED,
            };
            info(
                state,
                held_version,
                Vec::new(),
                Detail::new(code, e.to_string()).with("error", &e),
            )
        }
    }
}

/// The offline genesis of `namespace`, when it is marked so (taken from an
/// introduction's lineage, `keep::adopt_introduced`), confirmed by name before
/// anything else is fetched of it: the version 1 it serves is fetched past
/// this device's own publisher and compared with the one kept.
///
/// - The same: the mark goes, and the refresh goes on. `None`.
/// - Another version 1 the name's key signed: two lines of the namespace
///   exist. It is dropped from this device whole (fail closed: its data stops
///   verifying), and the detail of the refresh names the fork and the next
///   step, `AskOwner`. `Some(detail)`.
/// - No answer, or one that proves nothing: the mark stays and nothing is
///   refused; the refresh goes on. `None`.
async fn confirm_offline_genesis(p: &Participant, namespace: &Name) -> Option<Detail> {
    match p.store().offline_genesis_marks() {
        Ok(marks) if marks.contains(namespace) => {}
        Ok(_) => return None,
        Err(e) => {
            tracing::warn!(
                target: "security",
                namespace = %namespace,
                error = %e,
                "could not read the offline-genesis marks; the genesis is not confirmed now"
            );
            return None;
        }
    }
    let genesis = p
        .store()
        .stored_versions(namespace)
        .ok()
        .and_then(|versions| {
            versions
                .into_iter()
                .filter_map(|stored| stored.read.ok())
                .find(|(ctx, _)| ctx.version() == 1)
                .map(|(_, data)| data)
        });
    let Some(genesis) = genesis else {
        tracing::warn!(
            target: "security",
            namespace = %namespace,
            location = %p.store().location(),
            "the offline genesis of a namespace is marked, and its version 1 is not stored: it \
             cannot be confirmed; the mark stays"
        );
        return None;
    };
    let bypass = p.publisher().map(|publisher| publisher.bypass(namespace));
    crate::publish::forget_cached_metadata(p.engine(), namespace);
    let confirmed = ndn_identity::confirm_genesis_via_engine(p.engine(), &genesis).await;
    drop(bypass);
    match confirmed {
        Ok(()) => {
            if let Err(e) = p.store().clear_offline_genesis(namespace) {
                tracing::warn!(
                    target: "security",
                    namespace = %namespace,
                    error = %e,
                    "the offline genesis was confirmed, and its mark could not be removed: it \
                     is confirmed again at the next refresh"
                );
            } else {
                tracing::info!(
                    target: "security",
                    namespace = %namespace,
                    code = detail_code::GENESIS_CONFIRMED,
                    "the offline genesis is the version 1 the namespace serves"
                );
            }
            None
        }
        Err(e @ ndn_cert::AdoptError::GenesisFork { .. }) => {
            let dropped = match crate::keep::drop_namespace(p, namespace) {
                Ok(forgotten) => match forgotten.leftover {
                    None => "forgotten".to_owned(),
                    Some(left) => format!("forgotten; left in the store: {left}"),
                },
                Err(refused) => format!("not forgotten: {}", refused.reason),
            };
            let refusal = crate::keep::adopt_refusal(&e);
            tracing::warn!(
                target: "security",
                namespace = %namespace,
                dropped = %dropped,
                "two lines of {namespace} exist: the version 1 this device took from an \
                 introduction differs from the one its network serves, both signed by the key \
                 the name hashes. The namespace is dropped from this device and its data no \
                 longer verifies here. Ask its owner, by another channel than the one that \
                 brought it, which line is theirs; adopt it again only after that check"
            );
            Some(
                Detail::new(
                    detail_code::REFRESH_GENESIS_FORK,
                    format!(
                        "two lines of {namespace} exist (a fork): {e}. It was dropped from \
                         this device ({dropped}); ask its owner, by another channel than the \
                         one that brought it, which line is theirs, and adopt it again only \
                         after that check"
                    ),
                )
                .with("namespace", namespace)
                .with("error", &e)
                .with("dropped", &dropped)
                .with("code", &refusal.code),
            )
        }
        Err(e) => {
            tracing::info!(
                target: "security",
                namespace = %namespace,
                error = %e,
                "the offline genesis could not be confirmed now; the mark stays"
            );
            None
        }
    }
}

/// Check every held context every `period` until `cancel`, on a task of
/// `tasks` (cancel, then close and await `tasks`: the task has ended). The
/// first check runs as soon as the routes of the namespaces this device
/// fetches have their faces ([`faces_up`]), so a device that starts, or comes
/// back after being off, catches up at once rather than a period later. A
/// check in flight at the cancel completes (each fetch is bounded by its
/// Interest lifetime) and no new one starts: an adoption is never cut short.
pub fn spawn_periodic(
    p: Arc<Participant>,
    period: Duration,
    cancel: CancellationToken,
    tasks: &TaskTracker,
) {
    tasks.spawn(async move {
        let fetched = fetched_namespaces(&p);
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            _ = faces_up(p.engine(), &fetched, period.min(FIRST_CHECK_LATEST)) => {}
        }
        loop {
            // Each namespace's outcome is logged by `refresh_one`.
            if !p.keyring().is_empty()
                && let Err(e) = refresh_contexts(&p, None).await
            {
                tracing::warn!(target: "security", error = %e.reason, "trust-context refresh failed");
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return,
                _ = tokio::time::sleep(period) => {}
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use ndn_cert::RootStore;
    use ndn_security::FilePib;

    use super::*;
    use crate::ParticipantParts;

    /// A node offline across a recovery catches up through the daemon's
    /// refresh: it holds v2; an upstream node that kept every version serves
    /// v3 (signed by the recovery key) and v4 (the new root's, newest). v4
    /// alone does not follow from v2, so the daemon follows v3 then v4 by
    /// exact name, adopts v4, and keeps both, so the nodes behind it can
    /// follow the same way. The host is told once: v2 → v4 by refresh, and
    /// the root change.
    #[tokio::test]
    async fn a_refresh_follows_a_recovery_and_keeps_every_version_it_walked() {
        use ndn_cert::report::{MembershipChange, TrustEvent};
        use ndn_engine::{EngineBuilder, EngineConfig};
        use ndn_security::{Keyring, SecurityManager};

        let dirs: Vec<_> = (0..4).map(|_| tempfile::tempdir().unwrap()).collect();
        let (root_dev, replacement, upstream, device) = (
            dirs[0].path(),
            dirs[1].path(),
            dirs[2].path(),
            dirs[3].path(),
        );
        let ns: Name = "/home/bob".parse().unwrap();

        let pib = FilePib::create(root_dev, None, ndn_security::keeper::KeyStore::File).unwrap();
        let init = ndn_cert::init_namespace_in_pib(
            &pib,
            &ns,
            "desk",
            false,
            &ndn_cert::NewRootStore::File,
        )
        .await
        .unwrap();
        let root = RootStore::open_for(&pib, &ns)
            .unwrap()
            .unwrap()
            .signer(None)
            .await
            .unwrap();
        let seed = ndn_cert::RecoverySeed::generate().unwrap();
        let kit = ndn_cert::recovery_anchor(Arc::new(seed.signer(&ns)))
            .await
            .unwrap();
        let v2 = ndn_cert::add_recovery_anchor(root.as_ref(), &init.init.context_data, &kit)
            .await
            .unwrap();
        let recovered = ndn_cert::recover_namespace_in_pib(
            &FilePib::create(replacement, None, ndn_security::keeper::KeyStore::File).unwrap(),
            &v2.data,
            &seed.signer(&ns),
            "phone",
            ndn_cert::OldRoot::Destroyed,
            &[],
            &[],
            &ndn_cert::NewRootStore::File,
        )
        .await
        .unwrap();
        for bump in [&v2, &recovered.version.bump, &recovered.root_version] {
            ndn_cert::persist_context(upstream, &bump.context, &bump.data).unwrap();
        }

        let (face, publisher) = crate::publish::prepare(
            &crate::PibContextStore::new(upstream),
            ndn_transport::FaceId(0xFFFF_0005),
        );
        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .security_profile(ndn_security::SecurityProfile::Disabled)
            .security(Arc::new(SecurityManager::new()))
            .face(face)
            .build()
            .await
            .unwrap();
        let _serving = publisher.spawn(
            &engine,
            tokio_util::sync::CancellationToken::new(),
            &tokio_util::task::TaskTracker::new(),
        );
        let keyring = Arc::new(Keyring::new());
        keyring
            .adopt(Arc::new(ndn_cert::open_signed_context(&v2.data).unwrap().0))
            .unwrap();
        let admin = Participant::new(ParticipantParts {
            engine,
            keyring,
            store: Arc::new(crate::PibContextStore::new(device)),
            publisher: None,
            own_certs: None,
            sync: None,
            cas: Vec::new(),
            words: Default::default(),
        });
        let mut events = admin.events();

        let results = refresh_contexts(&admin, Some(ns.clone())).await.unwrap();
        assert_eq!(
            results[0].state,
            RefreshState::Updated,
            "{:?}",
            results[0].detail
        );
        assert_eq!((results[0].held_version, results[0].version), (2, 4));
        assert_eq!(admin.keyring().version_of(&ns), Some(4));
        let (newest, _) = ndn_cert::read_stored_context(device, &ns).unwrap().unwrap();
        assert_eq!(newest.version(), 4);
        let kept: Vec<u64> = ndn_cert::read_stored_versions(device, &ns)
            .unwrap()
            .into_iter()
            .map(|(_, stored)| stored.unwrap().0.version())
            .collect();
        assert_eq!(kept, [3, 4]);
        match events.try_recv().unwrap() {
            TrustEvent::ContextUpdated {
                namespace,
                held_version,
                version,
                how,
                ..
            } => assert_eq!(
                (namespace, held_version, version, how),
                (ns.to_string(), Some(2), 4, ContextChange::Refresh)
            ),
            other => panic!("{other:?}"),
        }
        match events.try_recv().unwrap() {
            TrustEvent::MembershipChanged(m) => assert_eq!(
                (m.namespace, m.change, m.version, m.replaced_version),
                (ns.to_string(), MembershipChange::RootChanged, 4, Some(2))
            ),
            other => panic!("{other:?}"),
        }
        assert!(events.try_recv().is_err());
        shutdown.shutdown().await;
    }

    /// A node that reaches nobody serving its namespace (the recovering
    /// device after the root device is gone) reports `unreachable`, not a
    /// refusal, keeping the held version: `ndn-fwd recover --from-held` may
    /// go on from there, never from a version that answered and was refused.
    #[tokio::test]
    async fn a_refresh_nobody_answers_is_unreachable_not_refused() {
        use ndn_engine::{EngineBuilder, EngineConfig};
        use ndn_security::{Keyring, SecurityManager};

        let (root_dev, device) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let ns: Name = "/home/bob".parse().unwrap();
        let init = ndn_cert::init_namespace_in_pib(
            &FilePib::create(root_dev.path(), None, ndn_security::keeper::KeyStore::File).unwrap(),
            &ns,
            "desk",
            false,
            &ndn_cert::NewRootStore::File,
        )
        .await
        .unwrap();
        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .security_profile(ndn_security::SecurityProfile::Disabled)
            .security(Arc::new(SecurityManager::new()))
            .build()
            .await
            .unwrap();
        let keyring = Arc::new(Keyring::new());
        let held = ndn_cert::open_signed_context(&init.init.context_data)
            .unwrap()
            .0;
        keyring.adopt(Arc::new(held)).unwrap();
        let admin = Participant::new(ParticipantParts {
            engine,
            keyring,
            store: Arc::new(crate::PibContextStore::new(device.path())),
            publisher: None,
            own_certs: None,
            sync: None,
            cas: Vec::new(),
            words: Default::default(),
        });

        let results = refresh_contexts(&admin, Some(ns.clone())).await.unwrap();
        assert_eq!(
            results[0].state,
            RefreshState::Unreachable,
            "{:?}",
            results[0].detail
        );
        assert_eq!((results[0].held_version, results[0].version), (1, 1));
        assert_eq!(admin.keyring().version_of(&ns), Some(1));
        shutdown.shutdown().await;
    }

    /// A node that starts checks its held contexts as soon as the route of
    /// each namespace it fetches has its face, not a period (here an hour)
    /// or 30 s later, and not before: at start `[[route]]` entries are in
    /// the FIB before face setup has opened the faces they name.
    #[tokio::test]
    async fn the_first_periodic_check_runs_once_the_namespace_route_has_its_face() {
        use ndn_engine::{EngineBuilder, EngineConfig};
        use ndn_face::local::InProcFace;
        use ndn_security::{Keyring, SecurityManager};

        let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
        let (root_dev, upstream, device) = (dirs[0].path(), dirs[1].path(), dirs[2].path());
        let ns: Name = "/home/bob".parse().unwrap();
        let pib = FilePib::create(root_dev, None, ndn_security::keeper::KeyStore::File).unwrap();
        let init = ndn_cert::init_namespace_in_pib(
            &pib,
            &ns,
            "desk",
            false,
            &ndn_cert::NewRootStore::File,
        )
        .await
        .unwrap();
        let root = RootStore::open_for(&pib, &ns)
            .unwrap()
            .unwrap()
            .signer(None)
            .await
            .unwrap();
        let seed = ndn_cert::RecoverySeed::generate().unwrap();
        let kit = ndn_cert::recovery_anchor(Arc::new(seed.signer(&ns)))
            .await
            .unwrap();
        let v2 = ndn_cert::add_recovery_anchor(root.as_ref(), &init.init.context_data, &kit)
            .await
            .unwrap();
        ndn_cert::persist_context(upstream, &v2.context, &v2.data).unwrap();

        let (face, publisher) = crate::publish::prepare(
            &crate::PibContextStore::new(upstream),
            ndn_transport::FaceId(0xFFFF_0005),
        );
        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .security_profile(ndn_security::SecurityProfile::Disabled)
            .security(Arc::new(SecurityManager::new()))
            .face(face)
            .build()
            .await
            .unwrap();
        let _serving = publisher.spawn(
            &engine,
            tokio_util::sync::CancellationToken::new(),
            &tokio_util::task::TaskTracker::new(),
        );
        // The namespace's route names a face that is not up yet.
        let late = engine.faces().alloc_id();
        engine.fib().add_nexthop(&ns, late, 10);
        let keyring = Arc::new(Keyring::new());
        let held = ndn_cert::open_signed_context(&init.init.context_data)
            .unwrap()
            .0;
        keyring.adopt(Arc::new(held)).unwrap();
        let admin = Arc::new(Participant::new(ParticipantParts {
            engine: engine.clone(),
            keyring,
            store: Arc::new(crate::PibContextStore::new(device)),
            publisher: None,
            own_certs: None,
            sync: None,
            cas: Vec::new(),
            words: Default::default(),
        }));
        let cancel = CancellationToken::new();
        let tasks = TaskTracker::new();
        spawn_periodic(
            Arc::clone(&admin),
            Duration::from_secs(3600),
            cancel.clone(),
            &tasks,
        );

        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            admin.keyring().version_of(&ns),
            Some(1),
            "checked before the face was up"
        );
        let (face, _handle) = InProcFace::new(late, 16);
        engine.add_face(face, cancel.child_token());
        let adopted = tokio::time::timeout(Duration::from_secs(3), async {
            while admin.keyring().version_of(&ns) != Some(2) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(adopted.is_ok(), "no check once the face was up");
        cancel.cancel();
        shutdown.shutdown().await;
    }

    /// A self-certifying namespace's v1 (its genesis) and v2, and a thief's
    /// own v1 signed with the same (stolen) genesis key.
    struct Lines {
        ns: Name,
        v1: ndn_packet::Data,
        v2: ndn_packet::Data,
        thief_v1: ndn_packet::Data,
    }

    async fn lines() -> Lines {
        use ndn_security::{Ed25519Signer, Signer};
        let seed = [77u8; 32];
        let public = Ed25519Signer::from_seed(&seed, Name::root()).public_key_bytes();
        let ns = ndn_security::self_certifying::self_certifying_name(&public);
        let key: Arc<dyn Signer> = Arc::new(Ed25519Signer::from_seed(
            &seed,
            ns.clone().append("KEY").append("genesis"),
        ));
        let anchor = ndn_cert::recovery_anchor(Arc::clone(&key)).await.unwrap();
        let first = SignedTrustContext::hierarchical(ns.clone()).with_version(1);
        assert!(first.add_anchor(anchor));
        let v1 = first.sign_into_data_async(key.as_ref()).await.unwrap();
        let second = SignedTrustContext::decode_content(v1.content().unwrap(), 2)
            .unwrap()
            .with_ca_endpoint(ns.clone().append("CA"));
        let v2 = second.sign_into_data_async(key.as_ref()).await.unwrap();
        let thief = SignedTrustContext::decode_content(v1.content().unwrap(), 1)
            .unwrap()
            .with_ca_endpoint(ns.clone().append("thief").append("CA"));
        let thief_v1 = thief.sign_into_data_async(key.as_ref()).await.unwrap();
        Lines {
            ns,
            v1,
            v2,
            thief_v1,
        }
    }

    /// A device that took `lines`' namespace from an introduction (v2 with
    /// its lineage v1), on an engine whose network serves `served`.
    async fn introduced(
        lines: &Lines,
        served: &[&ndn_packet::Data],
        upstream: &std::path::Path,
        device: &std::path::Path,
    ) -> (Participant, ndn_engine::ShutdownHandle) {
        use ndn_engine::{EngineBuilder, EngineConfig};
        use ndn_security::{Keyring, SecurityManager};
        for data in served {
            let ctx = ndn_cert::open_signed_context(data).unwrap().0;
            ndn_cert::persist_context(upstream, &ctx, data).unwrap();
        }
        let (face, publisher) = crate::publish::prepare(
            &crate::PibContextStore::new(upstream),
            ndn_transport::FaceId(0xFFFF_0005),
        );
        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .security_profile(ndn_security::SecurityProfile::Disabled)
            .security(Arc::new(SecurityManager::new()))
            .face(face)
            .build()
            .await
            .unwrap();
        std::mem::forget(publisher.spawn(
            &engine,
            tokio_util::sync::CancellationToken::new(),
            &tokio_util::task::TaskTracker::new(),
        ));
        let p = Participant::new(ParticipantParts {
            engine,
            keyring: Arc::new(Keyring::new()),
            store: Arc::new(crate::PibContextStore::new(device)),
            publisher: None,
            own_certs: None,
            sync: None,
            cas: Vec::new(),
            words: Default::default(),
        });
        let link =
            ndn_cert::AnchorLink::from_envelope(&ndn_trust_envelope::TrustEnvelope::Anchor {
                namespace: Some(lines.ns.to_string()),
                fingerprint: None,
                version: Some(2),
                context_data: Some(lines.v2.raw().clone()),
                context_content: None,
            })
            .unwrap();
        let adopted = crate::keep::adopt_introduced(&p, &link, &[lines.v1.raw().clone()])
            .await
            .unwrap();
        assert!(adopted.offline_genesis);
        assert_eq!(
            p.store().offline_genesis_marks().unwrap(),
            std::slice::from_ref(&lines.ns)
        );
        (p, shutdown)
    }

    /// An offline genesis whose network serves the same version 1 is
    /// confirmed at the refresh: its mark goes, and the namespace stays held.
    #[tokio::test]
    async fn a_refresh_confirms_an_offline_genesis_the_network_serves() {
        let lines = lines().await;
        let (upstream, device) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (p, shutdown) = introduced(
            &lines,
            &[&lines.v1, &lines.v2],
            upstream.path(),
            device.path(),
        )
        .await;
        let results = refresh_contexts(&p, Some(lines.ns.clone())).await.unwrap();
        assert_eq!(
            results[0].state,
            RefreshState::Current,
            "{:?}",
            results[0].detail
        );
        assert!(p.store().offline_genesis_marks().unwrap().is_empty());
        assert_eq!(p.keyring().version_of(&lines.ns), Some(2));
        shutdown.shutdown().await;
    }

    /// An offline genesis whose network serves another version 1 is a fork:
    /// the namespace is dropped from the device whole (keyring, store, mark),
    /// and the refresh says so with the next step: ask the owner.
    #[tokio::test]
    async fn a_refresh_that_meets_another_genesis_drops_the_namespace_as_a_fork() {
        let lines = lines().await;
        let (upstream, device) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (p, shutdown) =
            introduced(&lines, &[&lines.thief_v1], upstream.path(), device.path()).await;
        let results = refresh_contexts(&p, Some(lines.ns.clone())).await.unwrap();
        assert_eq!(results[0].state, RefreshState::Failed);
        let detail = &results[0].detail;
        assert_eq!(detail.code, detail_code::REFRESH_GENESIS_FORK, "{detail:?}");
        assert_eq!(
            detail.params.get("code").map(String::as_str),
            Some(code::GENESIS_FORK.code)
        );
        assert_eq!(
            code::GENESIS_FORK.next,
            ndn_cert::report::NextStep::AskOwner
        );
        assert!(detail.text.contains("ask its owner"), "{detail:?}");
        assert!(
            p.keyring().held(&lines.ns).is_none(),
            "the forked namespace is held"
        );
        assert!(p.store().offline_genesis_marks().unwrap().is_empty());
        assert!(p.store().newest_stored(&lines.ns).unwrap().is_none());
        shutdown.shutdown().await;
    }
}

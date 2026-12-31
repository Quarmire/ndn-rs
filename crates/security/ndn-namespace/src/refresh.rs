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
//! are kept too, so the devices behind this one follow the same way. The
//! Interests go upstream, past this device's own publisher and Content
//! Store, which would answer with the versions held
//! ([`ndn_engine::ForwarderEngine::set_asks_past`]); everybody else is
//! answered from both meanwhile.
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

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use ndn_cert::ContextRefresh;
use ndn_cert::report::{
    ContextChange, ContextRefreshInfo, Detail, RefreshState, TrustRefusal, code, detail_code,
};
use ndn_engine::ForwarderEngine;
use ndn_packet::Name;
use ndn_security::SignedTrustContext;
use ndn_transport::FaceId;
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

fn has_active_delegated_admin(ctx: &SignedTrustContext) -> bool {
    ctx.delegated_admins()
        .iter()
        .any(|da| !ctx.is_revoked(&da.name) && !ctx.is_revoked(&da.key_name()))
}

/// The namespaces this device fetches: those whose root key it does not hold,
/// plus any root-held namespace with active delegated admins (which can author
/// offline revocation versions).
pub fn fetched_namespaces(p: &Participant) -> Vec<Name> {
    p.keyring()
        .contexts()
        .into_iter()
        .filter(|ctx| !p.store().holds_root_key(ctx) || has_active_delegated_admin(ctx))
        .map(|ctx| ctx.namespace().clone())
        .collect()
}

/// Wait until the route of every namespace in `namespaces` has an upstream
/// nexthop whose face is up, or `within` passed. At start the FIB may hold
/// routes before the faces they point at are open, and an Interest
/// forwarded to a face not yet up is dropped: a check, or a Sync Interest,
/// sent then would be lost until the next period. This node's own route
/// toward the issuer certificates it keeps
/// ([`crate::publish::HELD_ROUTE_COST`]) reaches no upstream and does not
/// count.
pub async fn faces_up(engine: &ForwarderEngine, namespaces: &[Name], within: Duration) {
    let deadline = tokio::time::Instant::now() + within;
    let has_face = |ns: &Name| {
        engine.fib().lpm(ns).is_some_and(|entry| {
            entry.nexthops.iter().any(|hop| {
                hop.cost < crate::publish::HELD_ROUTE_COST
                    && engine.faces().get(hop.face_id).is_some()
            })
        })
    };
    while !namespaces.iter().all(has_face) && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(FACE_POLL).await;
    }
}

/// Check the held context of `namespace` (every held one when `None`) for a
/// newer version, because somebody asked. A look this device makes by itself
/// gives way ([`refresh_when_free`]).
pub async fn refresh_contexts(
    p: &Participant,
    namespace: Option<Name>,
) -> Result<Vec<ContextRefreshInfo>, TrustRefusal> {
    let _first = p.turns.first().await;
    look(p, namespace, None).await
}

/// [`refresh_contexts`] nobody asked for: it waits while somebody's operation
/// changes or checks a trust context here, and when one comes it ends at once
/// and begins anew after it. Dropping it is safe at any point: a version is
/// adopted, stored and published with no await in between.
pub async fn refresh_when_free(
    p: &Participant,
    namespace: Option<Name>,
) -> Result<Vec<ContextRefreshInfo>, TrustRefusal> {
    p.turns.when_free(|| look(p, namespace.clone(), None)).await
}

/// `over`: only over these links, those of them that are still there.
async fn look(
    p: &Participant,
    namespace: Option<Name>,
    over: Option<&HashSet<FaceId>>,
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
        results.push(refresh_one(p, &ctx, over).await);
    }
    Ok(results)
}

/// The links asked for one namespace in one look, at most.
pub(crate) const LINKS_ASKED: usize = 8;

fn ways(p: &Participant, namespace: &Name) -> Vec<(FaceId, u32)> {
    let own = p.publisher().map(|publisher| publisher.face());
    links_to(p.engine(), own, namespace)
}

/// The faces that lead to others who may have the trust context of
/// `namespace`, and what each costs, the cheapest first: by its own route, or by
/// one for the names of trust contexts alone.
pub(crate) fn links_to(
    engine: &ForwarderEngine,
    own: Option<FaceId>,
    namespace: &Name,
) -> Vec<(FaceId, u32)> {
    let mut hops: Vec<(u32, FaceId)> = [namespace.clone(), ndn_cert::rdr_prefix(namespace)]
        .iter()
        .filter_map(|name| engine.fib().lpm(name))
        .flat_map(|e| {
            e.nexthops
                .iter()
                .map(|h| (h.cost, h.face_id))
                .collect::<Vec<_>>()
        })
        .filter(|(cost, _)| *cost < crate::publish::HELD_ROUTE_COST)
        .filter(|(_, face)| Some(*face) != own && engine.faces().get(*face).is_some())
        .collect();
    hops.sort_unstable_by_key(|(cost, face)| (*cost, face.0));
    let mut seen = HashSet::new();
    (hops.into_iter())
        .map(|(cost, face)| (face, cost))
        .filter(|(face, _)| seen.insert(*face))
        .collect()
}

/// Of what two links came to, what is told: a version taken, then that a newer
/// one is known, then the version held.
fn better(a: ContextRefreshInfo, b: ContextRefreshInfo) -> ContextRefreshInfo {
    let rank = |i: &ContextRefreshInfo| match i.state {
        RefreshState::Updated => 0,
        RefreshState::Behind => 1,
        RefreshState::Source | RefreshState::Current => 2,
        RefreshState::UpstreamOlder => 3,
        RefreshState::Failed => 4,
        RefreshState::Unreachable => 5,
    };
    if a.state == RefreshState::Updated && b.state == RefreshState::Updated {
        // One after the other: the second goes on from the first.
        let revoked = a.revoked.into_iter().chain(b.revoked).collect();
        return ContextRefreshInfo { revoked, ..b };
    }
    match rank(&b) < rank(&a) {
        true => b,
        false => a,
    }
}

/// [`refresh_contexts`] of one held context: what became of it, and the
/// version kept when a newer one was adopted.
///
/// Where several links lead to the namespace, each is asked by itself, and the
/// highest version counts. Which is the newest is signed by nobody, so a
/// removed device could say for all of them that there is nothing newer; and a
/// silent one would end a search by exact name that another would answer.
async fn refresh_one(
    p: &Participant,
    held: &SignedTrustContext,
    over: Option<&HashSet<FaceId>>,
) -> ContextRefreshInfo {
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
    let is_root = p.store().holds_root_key(held);
    if is_root && !has_active_delegated_admin(held) {
        let detail = match probe_kit_line(p, &namespace).await {
            Some(diverged) => diverged,
            None => Detail::new(
                detail_code::REFRESH_SOURCE,
                "this node holds the namespace root key: new versions are made here",
            ),
        };
        return info(RefreshState::Source, held_version, Vec::new(), detail);
    }
    if !is_root {
        confirm_offline(p, &namespace).await;
    }

    let own = p.publisher().map(|publisher| publisher.face());
    let (engine, keyring) = (p.engine(), p.keyring());
    let mut links = ways(p, &namespace);
    if let Some(over) = over {
        links.retain(|(link, _)| over.contains(link));
    } else if links.len() < 2 {
        links.clear();
    }
    let mut told: Option<ContextRefreshInfo> = None;
    let mut failed: Option<String> = None;
    for (link, _) in links.into_iter().take(LINKS_ASKED) {
        let asked =
            ndn_identity::refresh_context_over_link(engine, keyring, &namespace, own, link).await;
        let one = outcome(p, &namespace, held_version, asked);
        tracing::debug!(
            target: "security", %namespace, %link, state = ?one.state, version = one.version,
            "a link was asked for a newer trust context"
        );
        if one.state == RefreshState::Failed {
            failed.get_or_insert_with(|| one.detail.text.clone());
        }
        told = Some(match told {
            Some(before) => better(before, one),
            None => one,
        });
    }
    let told = match told {
        Some(told) => match failed {
            Some(why) if told.state == RefreshState::Updated => {
                let params = told.detail.params.iter();
                let params = params.map(|(k, v)| (k.as_str(), v.clone()));
                let params = params.chain([("other_failed", why)]);
                let detail = detail(detail_code::CONTEXT_UPDATED, params);
                ContextRefreshInfo { detail, ..told }
            }
            _ => told,
        },
        None => {
            let asked =
                ndn_identity::refresh_context_via_engine(engine, keyring, &namespace, own).await;
            outcome(p, &namespace, held_version, asked)
        }
    };
    if is_root && told.state != RefreshState::Updated {
        let detail = match probe_kit_line(p, &namespace).await {
            Some(diverged) => diverged,
            None => Detail::new(
                detail_code::REFRESH_SOURCE,
                "this node holds the namespace root key: new versions are made here",
            ),
        };
        return info(RefreshState::Source, held_version, Vec::new(), detail);
    }
    if told.state == RefreshState::Unreachable {
        tracing::warn!(
            target: "security", %namespace, error = %told.detail.text,
            "trust-context refresh failed"
        );
    }
    told
}

/// What `result`, of asking for a version of `namespace` newer than the held
/// `held_version`, comes to. A version adopted is kept.
fn outcome(
    p: &Participant,
    namespace: &Name,
    held_version: u64,
    result: Result<ContextRefresh, ndn_cert::RefreshError>,
) -> ContextRefreshInfo {
    let info = |state, version, revoked: Vec<String>, detail: Detail| ContextRefreshInfo {
        namespace: namespace.to_string(),
        state,
        held_version,
        version,
        revoked,
        detail,
    };
    // A version this device knows exists (a member of its sync group served
    // its signed Data and it passed the continuity rule, see `crate::sync`)
    // and does not hold: an answer naming an older one is stale, not
    // current. A sequence number announced in the group proves nothing and
    // never counts.
    let known_newer = |answered: u64| {
        let held = p.keyring().version_of(namespace).unwrap_or(held_version);
        p.sync()
            .and_then(|s| s.verified(namespace))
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
            if let Some(refused) = &update.refused {
                params.push(("refused_version", refused.version.to_string()));
                params.push(("refused_reason", refused.reason.clone()));
            }
            let detail = detail(detail_code::CONTEXT_UPDATED, params);
            info(RefreshState::Updated, version, revoked, detail)
        }
        Err(e) => {
            let state = match e {
                ndn_cert::RefreshError::NoAnswer { .. } => RefreshState::Unreachable,
                _ => RefreshState::Failed,
            };
            // That nobody answered is told once every link was asked.
            if state == RefreshState::Failed {
                tracing::warn!(
                    target: "security", %namespace, error = %e, "trust-context refresh failed"
                );
            }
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

/// On the root device of `namespace`, recovered here from a kit's own copy
/// (its kit-alone mark, [`ndn_cert::KitAloneMark`]): whether the network
/// serves another line of it. The newest it serves is reached from the
/// kit's version under the continuity rule, as a holder of that version
/// would (past this device's own publisher and cached metadata), into a
/// keyring of its own — nothing is adopted. One that is not a version this
/// device stores is another line: the host is told
/// ([`TrustEvent::KitLineDiverged`](ndn_cert::report::TrustEvent::KitLineDiverged))
/// and the detail says so, `kit-line-diverged`, whose next step is to
/// recover again. One this device stores, at or past the jump, is this line
/// served by another node: the mark goes. Anything else (nothing answers, a
/// device behind the kit, a walk that does not reach) is no evidence.
async fn probe_kit_line(p: &Participant, namespace: &Name) -> Option<Detail> {
    let mark = match p.store().kit_alone_marks() {
        Ok(marks) => marks.into_iter().find(|m| m.namespace == *namespace)?,
        Err(e) => {
            tracing::warn!(target: "security", %namespace, error = %e, "the kit-alone marks could not be read; the namespace's line is not checked now");
            return None;
        }
    };
    let stored: Vec<ndn_packet::Data> = p
        .store()
        .stored_versions(namespace)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|stored| stored.read.ok().map(|(_, data)| data))
        .collect();
    let version = |d: &ndn_packet::Data| {
        d.name
            .components()
            .last()
            .and_then(ndn_packet::NameComponent::as_version)
    };
    let Some(kit_version) = stored
        .iter()
        .find(|d| version(d) == Some(mark.v_kit))
        .and_then(|d| ndn_cert::open_signed_context(d).ok())
    else {
        tracing::warn!(target: "security", %namespace, v_kit = mark.v_kit, "the kit's version is not stored: the namespace's line is not checked");
        return None;
    };
    // A self-certifying namespace is taken only from its genesis: the
    // stored version 1 (the kit's lineage starts there).
    let from_kit = ndn_security::Keyring::new();
    let kit_version = Arc::new(kit_version.0);
    let adopted = match ndn_security::self_certifying::self_certifying_digest(namespace) {
        Ok(Some(_)) => {
            let genesis = stored.iter().find(|d| version(d) == Some(1))?;
            let genesis = ndn_security::self_certifying::Genesis::open_stored(genesis)
                .await
                .ok()?;
            from_kit.adopt_genesis(&genesis, kit_version)
        }
        _ => from_kit.adopt(kit_version),
    };
    if let Err(refusal) = adopted {
        tracing::warn!(target: "security", %namespace, v_kit = mark.v_kit, error = %refusal, "the kit's version could not be taken as the start of the line check");
        return None;
    }
    let own = p.publisher().map(|publisher| publisher.face());
    let reached =
        ndn_identity::refresh_context_via_engine(p.engine(), &from_kit, namespace, own).await;
    let Ok(ContextRefresh::Updated(update)) = reached else {
        return None;
    };
    let offered = update.context.version();
    if stored.iter().any(|d| d.raw() == update.data.raw()) {
        if offered >= mark.jumped_to {
            match p.store().clear_kit_alone_mark(namespace) {
                Ok(_) => {
                    tracing::info!(target: "security", %namespace, offered, "another node serves the line this device recovered from its kit: the kit-alone mark is cleared")
                }
                Err(e) => {
                    tracing::warn!(target: "security", %namespace, error = %e, "the kit-alone mark could not be cleared; it is checked again at the next refresh")
                }
            }
        }
        return None;
    }
    let diverged = code::KIT_LINE_DIVERGED;
    tracing::warn!(
        target: "security",
        %namespace,
        v_kit = mark.v_kit,
        jumped_to = mark.jumped_to,
        offered,
        "the namespace serves another line than the one this device recovered from its kit"
    );
    p.emit(ndn_cert::report::TrustEvent::KitLineDiverged {
        namespace: namespace.to_string(),
        v_kit: mark.v_kit,
        jumped_to: mark.jumped_to,
        offered,
        code: diverged.code.to_owned(),
    });
    Some(
        Detail::new(
            diverged.code,
            format!(
                "{namespace} serves v{offered}, which follows from the kit's v{} but is not of \
                 the line this device recovered (v{} on): another device of the person holds a \
                 newer line. Recover again from the network, through a device that answered",
                mark.v_kit, mark.jumped_to
            ),
        )
        .with("namespace", namespace)
        .with("v_kit", mark.v_kit)
        .with("jumped_to", mark.jumped_to)
        .with("offered", offered),
    )
}

/// The versions of `namespace` taken offline, when its offline mark says so
/// (taken from an introduction's lineage, `keep::adopt_introduced`),
/// confirmed by name before anything else is fetched of it: every version
/// the mark names is fetched by its exact name past this device's own
/// publisher and Content Store (a copy this node holds proves nothing) and
/// compared with the one taken. The outcome is applied under `context_change`, and only if
/// the mark is still the one confirmed (an adoption or forget meanwhile
/// made it another): compare, then act.
///
/// - All the same: the mark goes.
/// - Another version that follows validly from the same version before (or
///   another version 1 the name's key signed): two lines of the namespace
///   exist. Whoever holds an old root can make one, so what was taken stays in
///   force and nothing of the other counts; the mark stays as contested, and
///   the host is told ([`TrustEvent::OtherLine`](ndn_cert::report::TrustEvent)),
///   again after each start. Only the person's yes to a code
///   ([`crate::another_line`]), or forgetting, ends it.
/// - No answer for some version, or one that proves nothing: the mark stays.
///
/// The refresh goes on in every case.
async fn confirm_offline(p: &Participant, namespace: &Name) {
    let held = || p.keyring().version_of(namespace).unwrap_or(0);
    let mark = match p.store().offline_marks() {
        Ok(marks) => {
            let mut marks = marks.into_iter();
            let Some(mark) = marks.find(|m| m.namespace == *namespace) else {
                return;
            };
            if mark.contested {
                return p.lines.tell(namespace, held(), None);
            }
            mark
        }
        Err(e) => {
            tracing::warn!(
                target: "security",
                namespace = %namespace,
                error = %e,
                "could not read the offline marks; the versions taken offline are not confirmed now"
            );
            return;
        }
    };
    let mut stored: Vec<ndn_packet::Data> = p
        .store()
        .stored_versions(namespace)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|stored| stored.read.ok().map(|(_, data)| data))
        .filter(|data| mark.took(data))
        .collect();
    let mut taken = Vec::with_capacity(mark.taken.len());
    for (version, _) in &mark.taken {
        let at = stored.iter().position(|d| {
            d.name
                .components()
                .last()
                .and_then(ndn_packet::NameComponent::as_version)
                == Some(*version)
        });
        match at {
            Some(i) => taken.push(stored.swap_remove(i)),
            None => {
                tracing::warn!(
                    target: "security",
                    namespace = %namespace,
                    version,
                    location = %p.store().location(),
                    "a version taken offline is not stored as taken: it cannot be confirmed; \
                     the mark stays"
                );
                return;
            }
        }
    }
    let own = p.publisher().map(|publisher| publisher.face());
    let confirmed = ndn_identity::confirm_lineage_via_engine(p.engine(), &taken, own).await;

    let _one_change = p.context_change.lock().await;
    if !p
        .store()
        .offline_marks()
        .is_ok_and(|marks| marks.contains(&mark))
    {
        tracing::info!(
            target: "security",
            namespace = %namespace,
            "the offline mark changed while it was confirmed (an adoption or forget \
             meanwhile); this outcome is not applied"
        );
        return;
    }
    let other = match confirmed {
        Ok(()) => {
            return match p.store().clear_offline_mark(&mark) {
                Err(e) => tracing::warn!(
                    target: "security",
                    namespace = %namespace,
                    error = %e,
                    "the versions taken offline were confirmed, and their mark could not be \
                     removed: they are confirmed again at the next refresh"
                ),
                Ok(_) => tracing::info!(
                    target: "security",
                    namespace = %namespace,
                    code = detail_code::GENESIS_CONFIRMED,
                    "the versions taken offline are the ones the namespace serves"
                ),
            };
        }
        Err(ndn_cert::AdoptError::GenesisFork { .. }) => 1,
        Err(ndn_cert::AdoptError::LineageFork { version, .. }) => version,
        Err(e) => {
            return tracing::info!(
                target: "security",
                namespace = %namespace,
                error = %e,
                "the versions taken offline could not be confirmed now; the mark stays"
            );
        }
    };
    let kept = p.store().mark_offline(&mark.contested());
    tracing::warn!(
        target: "security",
        namespace = %namespace,
        version = other,
        kept = ?kept,
        "two lines of {namespace} exist: another version is served than the one this device \
         took from a code. What it took stays in force. Ask its owner which is theirs; a new \
         code of theirs settles it"
    );
    p.lines.tell(namespace, held(), Some(other));
}

/// Check every held context every `period` until `cancel`, on a task of
/// `tasks` (cancel, then close and await `tasks`: the task has ended). The
/// first check runs as soon as the routes of the namespaces this device
/// fetches have their faces ([`faces_up`]), so a device that starts, or comes
/// back after being off, catches up at once rather than a period later. One
/// namespace is checked between them once its route has a face it hadn't, over
/// that one alone: whom it reaches may hold what nobody before did, as a relay
/// the versions of a recovery. Not twice within `ROUTE_PAUSE` for faces of one
/// address. Each gives way to what somebody asks for here ([`refresh_when_free`]).
/// A check in flight at the cancel ends there; an adoption is never cut short.
pub fn spawn_periodic(
    p: Arc<Participant>,
    period: Duration,
    cancel: CancellationToken,
    tasks: &TaskTracker,
) {
    tasks.spawn(async move {
        let mut changes = p.engine().fib().changes();
        let mut routes = Routes::default();
        let fetched = fetched_namespaces(&p);
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            _ = faces_up(p.engine(), &fetched, period.min(FIRST_CHECK_LATEST)) => {}
        }
        loop {
            // Each namespace's outcome is logged by `refresh_one`.
            if !p.keyring().is_empty() {
                let looked = cancel.run_until_cancelled(refresh_when_free(&p, None));
                match looked.await {
                    None => return,
                    Some(Err(e)) => {
                        tracing::warn!(target: "security", error = %e.reason, "trust-context refresh failed");
                    }
                    Some(Ok(_)) => {}
                }
            }
            let next = tokio::time::Instant::now() + period;
            loop {
                routes.look(&p);
                let due = routes.due().filter(|at| *at < next);
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return,
                    _ = tokio::time::sleep_until(due.unwrap_or(next)) => {}
                    Ok(()) = changes.changed() => continue,
                }
                if due.is_none() {
                    break;
                }
                for (namespace, links) in routes.take_due(&p) {
                    if !(ways(&p, &namespace).iter()).any(|(link, _)| links.contains(link)) {
                        continue;
                    }
                    // One forgotten meanwhile isn't held any more.
                    let looked =
                        (p.turns).when_free(|| look(&p, Some(namespace.clone()), Some(&links)));
                    if cancel.run_until_cancelled(looked).await.is_none() {
                        return;
                    }
                }
            }
        }
    });
}

/// How long after a check for a new face the next such check of the same
/// namespace waits for a face of the same address: whoever dials again and
/// again brings a face each time, and holds up nobody else by it.
const ROUTE_PAUSE: Duration = Duration::from_secs(15);

/// A namespace, and where the other end of a face is.
type Way = (Name, String);

/// The faces each fetched namespace is routed over, as last seen, and which it
/// got since.
#[derive(Default)]
struct Routes {
    seen: HashMap<Name, HashSet<FaceId>>,
    /// To check, and when.
    waiting: HashMap<Way, (tokio::time::Instant, HashSet<FaceId>)>,
    checked: HashMap<Way, tokio::time::Instant>,
}

impl Routes {
    /// Take what the FIB has now. A namespace seen for the first time was just
    /// checked, or adopted.
    fn look(&mut self, p: &Participant) {
        let now = tokio::time::Instant::now();
        let fetched = fetched_namespaces(p);
        self.seen.retain(|ns, _| fetched.contains(ns));
        self.checked.retain(|_, at| *at + ROUTE_PAUSE > now);
        for ns in fetched {
            let faces: HashSet<FaceId> = ways(p, &ns).into_iter().map(|(f, _)| f).collect();
            let Some(had) = self.seen.insert(ns.clone(), faces.clone()) else {
                continue;
            };
            for face in faces.difference(&had) {
                let way = (ns.clone(), address(p, *face));
                let at = self.checked.get(&way).map_or(now, |at| *at + ROUTE_PAUSE);
                let (_, faces) = self.waiting.entry(way).or_insert((at, HashSet::new()));
                faces.insert(*face);
            }
        }
    }

    fn due(&self) -> Option<tokio::time::Instant> {
        self.waiting.values().map(|(at, _)| *at).min()
    }

    /// What is due now, with the faces to ask over, by what the cheapest of them
    /// costs: strangers who came in crowds don't hold up a better way.
    fn take_due(&mut self, p: &Participant) -> Vec<(Name, HashSet<FaceId>)> {
        let now = tokio::time::Instant::now();
        let due = self.waiting.extract_if(|_, (at, _)| *at <= now);
        let mut due: Vec<(u32, Name, HashSet<FaceId>)> = due
            .map(|((ns, of), (_, faces))| {
                self.checked.insert((ns.clone(), of), now);
                let ways = ways(p, &ns);
                let cheapest = ways.iter().find(|(face, _)| faces.contains(face));
                (cheapest.map_or(u32::MAX, |(_, cost)| *cost), ns, faces)
            })
            .collect();
        due.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
        due.into_iter().map(|(_, ns, faces)| (ns, faces)).collect()
    }
}

/// Where the other end of `face` is, without its port; the face itself where it
/// doesn't say.
fn address(p: &Participant, face: FaceId) -> String {
    let uri = p.engine().faces().get(face).and_then(|f| f.remote_uri());
    match uri {
        Some(uri) => (uri.rsplit_once(':')).map_or(uri.clone(), |(host, _)| host.to_string()),
        None => face.to_string(),
    }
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
        let v2 = ndn_cert::add_recovery_anchor(
            root.as_ref(),
            &init.init.context_data,
            &kit,
            None,
            &ndn_cert::KeysToEnd::default(),
            None,
        )
        .await
        .unwrap();
        let recovered = ndn_cert::recover_namespace_in_pib(
            &FilePib::create(replacement, None, ndn_security::keeper::KeyStore::File).unwrap(),
            &v2.data,
            &seed.signer(&ns),
            "phone",
            &[],
            ndn_cert::LostKeys::at(1),
            &ndn_cert::NewRootStore::File,
            None,
            None,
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

    /// While this node reads what trust context somebody else has of a person, a refresh of that
    /// person runs all the same, and so does another refresh begun at the same moment: news of a
    /// removal waits for neither.
    #[tokio::test]
    async fn a_refresh_waits_for_no_reading_and_no_other_refresh() {
        use ndn_engine::{EngineBuilder, EngineConfig};
        use ndn_security::{Keyring, SecurityManager};

        let dirs = [(); 3].map(|()| tempfile::tempdir().unwrap());
        let [root_dev, upstream, device] = [0, 1, 2].map(|i: usize| dirs[i].path());
        let ns: Name = "/home/bob".parse().unwrap();
        let store = ndn_security::keeper::KeyStore::File;
        let pib = FilePib::create(root_dev, None, store).unwrap();
        let file = ndn_cert::NewRootStore::File;
        let init = ndn_cert::init_namespace_in_pib(&pib, &ns, "desk", false, &file)
            .await
            .unwrap();
        let root = RootStore::open_for(&pib, &ns).unwrap().unwrap();
        let root = root.signer(None).await.unwrap();
        let v1 = &init.init.context_data;
        let v2 = SignedTrustContext::decode_content(v1.content().unwrap(), 2)
            .unwrap()
            .with_revocation("/home/bob/member/phone/KEY/k1".parse().unwrap())
            .sign_into_data_async(root.as_ref())
            .await
            .unwrap();
        let newest = ndn_cert::open_signed_context(&v2).unwrap().0;
        ndn_cert::persist_context(upstream, &newest, &v2).unwrap();

        let (face, publisher) = crate::publish::prepare(
            &crate::PibContextStore::new(upstream),
            ndn_transport::FaceId(0xFFFF_0005),
        );
        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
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
        let validator = engine.validator().expect("it judges what it forwards");
        for reading in [true, false] {
            let keyring = Arc::new(Keyring::new());
            keyring
                .adopt(Arc::new(ndn_cert::open_signed_context(v1).unwrap().0))
                .unwrap();
            let node = Participant::new(ParticipantParts {
                engine: engine.clone(),
                keyring,
                store: Arc::new(crate::PibContextStore::new(device)),
                publisher: None,
                own_certs: None,
                sync: None,
                cas: Vec::new(),
                words: Default::default(),
            });
            let _read =
                reading.then(|| validator.expect_any_context(ns.clone(), Duration::from_secs(30)));
            let one = || refresh_contexts(&node, Some(ns.clone()));
            let (a, b) = tokio::join!(one(), one());
            for told in [a, b] {
                let told = &told.unwrap()[0];
                assert_ne!(told.state, RefreshState::Failed, "{:?}", told.detail);
            }
            assert_eq!(node.keyring().version_of(&ns), Some(2), "{reading}");
        }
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
        let v2 = ndn_cert::add_recovery_anchor(
            root.as_ref(),
            &init.init.context_data,
            &kit,
            None,
            &ndn_cert::KeysToEnd::default(),
            None,
        )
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
        let serving = publisher.spawn(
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
        one_more_way(&engine, &ns, (late, 10), Says::Nothing, Vec::new());
        let adopted = tokio::time::timeout(Duration::from_secs(3), async {
            while admin.keyring().version_of(&ns) != Some(2) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(adopted.is_ok(), "no check once the face was up");

        // Another way to the namespace comes: it is asked over it now, not an hour later.
        let revoked: [Name; 1] = ["/home/bob/member/phone/KEY/1".parse().unwrap()];
        let v3 = ndn_cert::bump_context_revoking(root.as_ref(), &v2.data, &revoked, &[], None);
        let v3 = v3.await.unwrap().unwrap();
        serving.publish(&v3.context, &v3.data);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(admin.keyring().version_of(&ns), Some(2));
        let new = |cost| (engine.faces().alloc_id(), cost);
        one_more_way(&engine, &ns, new(20), Says::Newest, vec![copy(&v3.data)]);
        let has = async |version| {
            let adopted = tokio::time::timeout(Duration::from_secs(3), async {
                while admin.keyring().version_of(&ns) != Some(version) {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            });
            assert!(adopted.await.is_ok(), "no check once there was another way");
        };
        has(3).await;
        // Whoever came just before doesn't hold up the next.
        let revoked: [Name; 1] = ["/home/bob/member/tablet/KEY/1".parse().unwrap()];
        let v4 = ndn_cert::bump_context_revoking(root.as_ref(), &v3.data, &revoked, &[], None);
        let v4 = v4.await.unwrap().unwrap();
        one_more_way(&engine, &ns, new(30), Says::Newest, vec![copy(&v4.data)]);
        has(4).await;
        cancel.cancel();
        shutdown.shutdown().await;
    }

    /// What one that has versions says to who asks for the newest's name.
    #[derive(Clone, Copy, PartialEq)]
    enum Says {
        Newest,
        /// Nacks that, as over a link for the news alone.
        Nothing,
        /// And answers no name of a version it hasn't.
        Silent,
        /// Names a version nobody has, and answers for none.
        Lies,
        /// Answers nothing.
        Mute,
    }

    /// One more way to `ns`, to somebody who has `versions`, oldest first. How often he was asked.
    fn one_more_way(
        engine: &ForwarderEngine,
        ns: &Name,
        (id, cost): (FaceId, u32),
        says: Says,
        versions: Vec<ndn_packet::Data>,
    ) -> Arc<std::sync::atomic::AtomicUsize> {
        use ndn_packet::encode::DataBuilder;
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&asked);
        let (face, handle) = ndn_face::local::InProcFace::new(id, 64);
        engine.add_face(face, CancellationToken::new());
        engine.fib().add_nexthop(ns, id, cost);
        let newest = ndn_cert::rdr_metadata_name(ns);
        let named = match says {
            Says::Lies => Some(ndn_cert::rdr_prefix(ns).append_version(99)),
            _ => versions.last().map(|v| (*v.name).clone()),
        };
        let pointer = named.map(|name| {
            let of = newest.clone().append_version(1).append_segment(0);
            DataBuilder::new(of, &name.encode_to_tlv()).sign_digest_sha256()
        });
        let versions = Arc::new(versions);
        let producer = ndn_app::Producer::from_handle(handle, ns.clone());
        tokio::spawn(async move {
            let kept = Arc::new(parking_lot::Mutex::new(Vec::new()));
            let _ = producer
                .serve(move |interest, responder| {
                    count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let answer = match *interest.name == newest {
                        true => {
                            let names = matches!(says, Says::Newest | Says::Lies);
                            pointer.clone().filter(|_| names)
                        }
                        false => (versions.iter())
                            .find(|v| *v.name == *interest.name)
                            .map(|v| v.raw().clone()),
                    };
                    let silent = matches!(says, Says::Mute)
                        || matches!(says, Says::Silent | Says::Lies) && *interest.name != newest;
                    let kept = Arc::clone(&kept);
                    async move {
                        match answer {
                            Some(wire) => {
                                let _ = responder.respond_bytes(wire).await;
                            }
                            None if silent => kept.lock().push(responder),
                            None => {
                                let _ = responder.nack(ndn_packet::NackReason::NoRoute).await;
                            }
                        }
                    }
                })
                .await;
        });
        asked
    }

    /// A stranger on the cheapest way says there is nothing newer, or nothing at all: whoever has
    /// the newest is asked too.
    #[tokio::test]
    async fn each_link_is_asked_by_itself() {
        use ndn_engine::{EngineBuilder, EngineConfig};
        use ndn_security::{Keyring, SecurityManager};

        for (stranger, honest) in [
            (Says::Newest, Says::Newest),
            (Says::Silent, Says::Nothing),
            (Says::Lies, Says::Newest),
        ] {
            let (root_dev, device) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
            let ns: Name = "/home/bob".parse().unwrap();
            let file = ndn_security::keeper::KeyStore::File;
            let pib = FilePib::create(root_dev.path(), None, file).unwrap();
            let kind = ndn_cert::NewRootStore::File;
            let init = ndn_cert::init_namespace_in_pib(&pib, &ns, "desk", false, &kind)
                .await
                .unwrap();
            let root = RootStore::open_for(&pib, &ns).unwrap().unwrap();
            let root = root.signer(None).await.unwrap();
            let v1 = init.init.context_data;
            let revoked: [Name; 1] = ["/home/bob/member/tablet/KEY/1".parse().unwrap()];
            let v2 = ndn_cert::bump_context_revoking(root.as_ref(), &v1, &revoked, &[], None);
            let v2 = v2.await.unwrap().unwrap().data;
            let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
                .security_profile(ndn_security::SecurityProfile::Default)
                .security(Arc::new(SecurityManager::new()))
                .build()
                .await
                .unwrap();
            let new = |cost| (engine.faces().alloc_id(), cost);
            one_more_way(&engine, &ns, new(0), stranger, vec![copy(&v1)]);
            one_more_way(&engine, &ns, new(10), honest, vec![copy(&v1), v2]);
            let keyring = Arc::new(Keyring::new());
            let held = ndn_cert::open_signed_context(&v1).unwrap().0;
            keyring.adopt(Arc::new(held)).unwrap();
            let p = Participant::new(ParticipantParts {
                engine,
                keyring,
                store: Arc::new(crate::PibContextStore::new(device.path())),
                publisher: None,
                own_certs: None,
                sync: None,
                cas: Vec::new(),
                words: Default::default(),
            });
            let began = std::time::Instant::now();
            let told = refresh_contexts(&p, None).await.unwrap().remove(0);
            assert!(began.elapsed() < Duration::from_secs(12), "too long");
            assert_eq!(told.state, RefreshState::Updated, "{:?}", told.detail);
            // That a link failed is told beside it, and only then.
            let failed = told.detail.param("other_failed");
            assert_eq!(failed.is_some(), stranger == Says::Lies, "{failed:?}");
            let said = failed.is_none_or(|why| told.detail.text.contains(why));
            assert!(said && told.detail.text.contains("adopted v2"));
            assert_eq!((told.held_version, told.version), (1, 2));
            assert_eq!(p.keyring().version_of(&ns), Some(2));
            shutdown.shutdown().await;
        }
    }

    /// A stolen kit that was removed: its recovery is refused while anybody linked knows of the
    /// removal, whoever is asked first, and one device that says nothing changes nothing. The
    /// real kit's is taken. What the old root does alone is told once.
    #[tokio::test]
    async fn a_recovery_waits_for_what_the_others_know() {
        use ndn_cert::report::TrustEvent;
        use ndn_engine::{EngineBuilder, EngineConfig};
        use ndn_security::{Ed25519Signer, KeyRole, Keyring, SecurityManager, Signer};

        let ns: Name = "/home/bob".parse().unwrap();
        let key = |seed: u8| {
            let name = format!("/home/bob/KEY/k{seed}").parse().unwrap();
            Ed25519Signer::from_seed(&[seed; 32], name)
        };
        let version = async |v: u64, by: u8, roots: &[u8], kits: &[u8]| {
            let mut ctx = SignedTrustContext::hierarchical(ns.clone()).with_version(v);
            for seed in kits {
                ctx = ctx.with_key_role(KeyRole::RECOVERY_ANCHOR, key(*seed).key_name().clone());
            }
            for seed in roots.iter().chain(kits) {
                let anchor = ndn_cert::recovery_anchor(Arc::new(key(*seed)))
                    .await
                    .unwrap();
                assert!(ctx.add_anchor(anchor));
            }
            ctx.sign_into_data(&key(by)).unwrap()
        };
        let (root, kit, other, thief, new) = (1, 2, 3, 8, 4);
        let v1 = version(1, root, &[root], &[kit, other]).await;
        let removed = version(2, root, &[root], &[other]).await;
        let stolen = version(3, kit, &[root, thief], &[kit]).await;
        let real = version(3, other, &[root, new], &[other]).await;
        let alone = version(3, root, &[root, thief], &[kit, other]).await;
        // She recovered herself, after she removed it.
        let bumped = version(3, root, &[root], &[other]).await;
        let hers = version(4, other, &[root, new], &[other]).await;

        // Who answers with what, the cheapest first, what is held then, and whether it is told.
        type Case<'a> = (Vec<(Says, Vec<&'a ndn_packet::Data>)>, u64, bool);
        let cases: Vec<Case> = vec![
            (
                vec![
                    (Says::Newest, vec![&v1, &stolen]),
                    (Says::Newest, vec![&v1, &removed]),
                ],
                2,
                true,
            ),
            (
                vec![(Says::Newest, vec![&v1, &stolen]), (Says::Lies, vec![&v1])],
                3,
                false,
            ),
            (
                vec![
                    (Says::Newest, vec![&v1, &real]),
                    (Says::Newest, vec![&v1, &removed]),
                ],
                3,
                false,
            ),
            (
                vec![(Says::Newest, vec![&v1, &alone]), (Says::Newest, vec![&v1])],
                1,
                true,
            ),
            // The same over a link for the news alone, which says nothing of the newest.
            (vec![(Says::Nothing, vec![&v1, &alone])], 1, true),
            (
                vec![
                    (Says::Newest, vec![&v1, &stolen]),
                    (Says::Newest, vec![&v1, &removed, &bumped, &hers]),
                ],
                4,
                true,
            ),
            (
                // It doesn't have the version that removed the kit, only the one after.
                vec![
                    (Says::Newest, vec![&v1, &stolen]),
                    (Says::Newest, vec![&v1, &bumped]),
                ],
                3,
                true,
            ),
            (
                vec![
                    (Says::Newest, vec![&v1, &stolen]),
                    (Says::Mute, vec![]),
                    (Says::Newest, vec![&v1, &removed]),
                ],
                2,
                true,
            ),
        ];
        for (at, (links, held, told)) in cases.into_iter().enumerate() {
            let device = tempfile::tempdir().unwrap();
            let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
                .security_profile(ndn_security::SecurityProfile::Default)
                .security(Arc::new(SecurityManager::new()))
                .build()
                .await
                .unwrap();
            for (n, (says, versions)) in links.into_iter().enumerate() {
                let versions = versions.into_iter().map(copy).collect();
                let way = (engine.faces().alloc_id(), n as u32 * 10);
                one_more_way(&engine, &ns, way, says, versions);
            }
            let keyring = Arc::new(Keyring::new());
            let first = ndn_cert::open_signed_context(&v1).unwrap().0;
            keyring.adopt(Arc::new(first)).unwrap();
            let p = Participant::new(ParticipantParts {
                engine,
                keyring,
                store: Arc::new(crate::PibContextStore::new(device.path())),
                publisher: None,
                own_certs: None,
                sync: None,
                cas: Vec::new(),
                words: Default::default(),
            });
            let mut events = p.events();
            // Refused twice, told once.
            for _ in 0..if held == 1 { 2 } else { 1 } {
                refresh_contexts(&p, None).await.unwrap();
            }
            assert_eq!(p.keyring().version_of(&ns), Some(held), "case {at}");
            let mut times = 0;
            while let Ok(event) = events.try_recv() {
                times += usize::from(matches!(event, TrustEvent::OtherLine { .. }));
            }
            assert_eq!(times, usize::from(told), "case {at}");
            shutdown.shutdown().await;
        }
    }

    /// What a code's device has and doesn't follow is told with what ties it to the versions
    /// kept here, and changes nothing; after the person's yes it is held in their place, from its
    /// first version on where the name proves the key, and the old line's next is refused. A
    /// version from before the one held is no other line.
    #[tokio::test]
    async fn another_line_is_taken_only_after_a_yes() {
        use crate::another_line::{Look, look, shown, take};
        use ndn_engine::{EngineBuilder, EngineConfig};
        use ndn_security::self_certifying::self_certifying_name;
        use ndn_security::{Ed25519Signer, Keyring, SecurityManager};

        let proven = self_certifying_name(
            &Ed25519Signer::from_seed(&[1; 32], Name::root()).public_key_bytes(),
        );
        for ns in ["/home/bob".parse::<Name>().unwrap(), proven.clone()] {
            let key = |seed: u8| {
                let name = ns.clone().append("KEY").append(format!("k{seed}"));
                Ed25519Signer::from_seed(&[seed; 32], name)
            };
            let version = async |v: u64, by: u8, roots: &[u8]| {
                let ctx = SignedTrustContext::hierarchical(ns.clone()).with_version(v);
                for seed in roots {
                    let anchor = ndn_cert::recovery_anchor(Arc::new(key(*seed)))
                        .await
                        .unwrap();
                    assert!(ctx.add_anchor(anchor));
                }
                ctx.sign_into_data(&key(by)).unwrap()
            };
            let fingerprint = async |seed: u8| {
                let anchor = ndn_cert::recovery_anchor(Arc::new(key(seed)))
                    .await
                    .unwrap();
                ndn_security::anchor_fingerprint(&anchor)
            };
            let v1 = version(1, 1, &[1]).await;
            let v2 = version(2, 1, &[1]).await;
            let (other2, other3) = (version(2, 1, &[1, 5]).await, version(3, 5, &[5]).await);
            let stranger = version(4, 7, &[7]).await;

            let device = tempfile::tempdir().unwrap();
            let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
                .security_profile(ndn_security::SecurityProfile::Default)
                .security(Arc::new(SecurityManager::new()))
                .build()
                .await
                .unwrap();
            let link = |versions: Vec<&ndn_packet::Data>| {
                let id = engine.faces().alloc_id();
                let versions = versions.into_iter().map(copy).collect();
                one_more_way(&engine, &ns, (id, 10), Says::Newest, versions);
                id
            };
            let behind = link(vec![&v1]);
            let recovered = link(vec![&v1, &other2, &other3]);
            let poses = link(vec![&stranger]);
            // One for the news alone takes no question for the newest.
            let news = engine.faces().alloc_id();
            let versions = vec![copy(&v1), copy(&other2), copy(&other3)];
            let asked = one_more_way(&engine, &ns, (news, 10), Says::Nothing, versions);
            let far = engine.faces().alloc_id();
            let versions = vec![
                copy(&v1),
                version(2, 1, &[1, 6]).await,
                version(66, 6, &[6]).await,
                version(67, 6, &[6]).await,
            ];
            one_more_way(&engine, &ns, (far, 10), Says::Nothing, versions);
            let full = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let store = crate::PibContextStore::new(device.path());
            let p = Participant::new(ParticipantParts {
                engine: engine.clone(),
                keyring: Arc::new(Keyring::new()),
                store: Arc::new(Failing(store, Arc::clone(&full))),
                publisher: None,
                own_certs: None,
                sync: None,
                cas: Vec::new(),
                words: Default::default(),
            });
            let link_to = |newest: &ndn_packet::Data| ndn_cert::AnchorLink {
                namespace: ns.clone(),
                expected_fingerprint: ndn_security::anchor_fingerprint(
                    &ndn_cert::open_signed_context(newest).unwrap().1,
                ),
                min_version: None,
                context_data: Some(copy(newest)),
            };
            let lineage: Vec<bytes::Bytes> = match ns == proven {
                true => vec![v1.raw().clone()],
                false => Vec::new(),
            };
            let held = crate::keep::adopt_introduced(&p, &link_to(&v1), &[]).await;
            held.unwrap();
            crate::keep::adopt_introduced(&p, &link_to(&v2), &lineage)
                .await
                .unwrap();
            assert_eq!(p.keyring().version_of(&ns), Some(2));

            assert!(matches!(
                look(&p, &ns, behind).await.unwrap(),
                Look::Older { version: 1, .. }
            ));
            match look(&p, &ns, poses).await {
                // Its first version, which the name proves, isn't there to lead to it.
                Err(_) => assert_eq!(ns, proven),
                Ok(Look::Another(line)) => {
                    assert!(ns != proven && !line.tied && !line.names_its_key);
                }
                Ok(other) => panic!("{other:?}"),
            }
            let Look::Another(line) = look(&p, &ns, recovered).await.unwrap() else {
                panic!("another line follows");
            };
            assert!(line.tied && line.names_its_key == (ns == proven));
            let says = (line.version, line.known, line.offered);
            assert_eq!(says, (3, fingerprint(1).await, fingerprint(5).await));
            assert_eq!(p.keyring().version_of(&ns), Some(2), "nothing changed");

            let told = look(&p, &ns, news).await.unwrap();
            assert!(matches!(told, Look::Another(l) if l.version == 3 && l.tied));
            // Such a link carries 288 Interests a while, and the question comes again.
            assert!(asked.load(std::sync::atomic::Ordering::SeqCst) < 100);
            // From a kit's own copy a recovery goes on 64 numbers later.
            let told = look(&p, &ns, far).await.unwrap();
            assert!(matches!(told, Look::Another(l) if l.version == 67));

            // The disk is full just then: what was held is held again, and asks again.
            full.store(1, std::sync::atomic::Ordering::SeqCst);
            assert!(take(&p, *line).await.is_err());
            assert_eq!(p.keyring().version_of(&ns), Some(2), "held still");
            assert_eq!(p.store().stored_versions(&ns).unwrap().len(), 2, "and kept");
            let Look::Another(line) = look(&p, &ns, recovered).await.unwrap() else {
                panic!("no question");
            };
            // The same without a link, as a pairing code brings it.
            let given = |all: &[&ndn_packet::Data]| -> Vec<bytes::Bytes> {
                all.iter().map(|d| d.raw().clone()).collect()
            };
            let next = version(3, 1, &[1]).await;
            let told = shown(&p, next, &given(&[&v1, &v2])).await.unwrap();
            assert!(matches!(told, Look::Follows { version: 3, .. }));
            let told = shown(&p, copy(&v1), &[]).await.unwrap();
            assert!(matches!(told, Look::Older { version: 1, .. }));
            let told = shown(&p, copy(&v2), &given(&[&v1])).await.unwrap();
            assert!(matches!(told, Look::Held { version: 2, .. }));
            let told = shown(&p, copy(&other3), &given(&[&v1, &other2]))
                .await
                .unwrap();
            assert!(matches!(told, Look::Another(l) if l.tied && l.version == 3));
            // A first version that the name proves false leads to no question.
            let forged = shown(&p, version(1, 7, &[7]).await, &[]).await;
            assert_eq!(forged.is_err(), ns == proven, "{forged:?}");
            assert_eq!(p.keyring().version_of(&ns), Some(2), "nothing is taken");

            take(&p, *line).await.unwrap();
            assert!(matches!(
                look(&p, &ns, recovered).await.unwrap(),
                Look::Held { version: 3, .. }
            ));
            // Who serves the old one still, and is asked first, takes nothing from here.
            let old = vec![copy(&v1), copy(&v2)];
            let first = (engine.faces().alloc_id(), 1);
            one_more_way(&engine, &ns, first, Says::Newest, old);
            assert!(p.store().offline_marks().unwrap().is_empty());
            refresh_contexts(&p, None).await.unwrap();
            assert_eq!(p.keyring().version_of(&ns), Some(3), "it stands");
            let next = version(4, 1, &[1]).await;
            let held = p.keyring().held(&ns).unwrap();
            assert!(ndn_cert::open_context_update(&held, &next).await.is_err());
            // As after a restart.
            let kept = p.store().stored_versions(&ns).unwrap();
            let kept = kept.into_iter().filter_map(|k| k.read.ok());
            assert!(
                kept.into_iter().all(|(_, d)| d.raw() != v2.raw()),
                "forgotten"
            );
            shutdown.shutdown().await;
        }
    }

    /// A line longer than an introduction carries is taken all the same, by the versions it needs.
    #[tokio::test]
    async fn a_long_line_is_taken_after_a_yes() {
        use crate::another_line::{Look, shown, take};
        use ndn_security::{Ed25519Signer, Signer};
        let lines = lines().await;
        let (upstream, device) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (p, shutdown) = introduced(&lines, &[], upstream.path(), device.path()).await;
        let signer = |seed: u8, id: &str| -> Arc<dyn Signer> {
            let name = lines.ns.clone().append("KEY").append(id);
            Arc::new(Ed25519Signer::from_seed(&[seed; 32], name))
        };
        let (root, new) = (signer(77, "genesis"), signer(78, "new"));
        let version = async |v: u64, roots: &[&Arc<dyn Signer>], by: &Arc<dyn Signer>| {
            let mut ctx = SignedTrustContext::hierarchical(lines.ns.clone()).with_version(v);
            for k in 0..120u8 {
                let ca = lines.ns.clone().append([k; 40]).append("CA");
                ctx = ctx.with_ca_endpoint(ca);
            }
            for key in roots {
                let anchor = ndn_cert::recovery_anchor(Arc::clone(key)).await.unwrap();
                assert!(ctx.add_anchor(anchor));
            }
            ctx.sign_into_data_async(by.as_ref()).await.unwrap()
        };
        let mut before = vec![lines.v1.raw().clone()];
        for v in 2..6 {
            before.push(version(v, &[&root, &new], &root).await.raw().clone());
        }
        let most = ndn_security::self_certifying::LINEAGE_OCTETS_MAX;
        assert!(before.iter().map(bytes::Bytes::len).sum::<usize>() > most);
        let newest = version(6, &[&new], &new).await;
        let told = shown(&p, copy(&newest), &before).await.unwrap();
        let Look::Another(line) = told else {
            panic!("{told:?}");
        };
        take(&p, *line).await.unwrap();
        let held = p.keyring().held(&lines.ns).unwrap();
        assert!(held.version() == 6 && held.starts_history());
        shutdown.shutdown().await;
    }

    /// Several new ways at once are asked by what they cost.
    #[tokio::test]
    async fn the_cheapest_new_way_is_asked_first() {
        use ndn_engine::{EngineBuilder, EngineConfig};
        use ndn_security::{Keyring, SecurityManager};

        let (root_dev, device) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let ns: Name = "/home/bob".parse().unwrap();
        let file = ndn_security::keeper::KeyStore::File;
        let pib = FilePib::create(root_dev.path(), None, file).unwrap();
        let kind = ndn_cert::NewRootStore::File;
        let init = ndn_cert::init_namespace_in_pib(&pib, &ns, "desk", false, &kind).await;
        let v1 = init.unwrap().init.context_data;
        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .security_profile(ndn_security::SecurityProfile::Default)
            .security(Arc::new(SecurityManager::new()))
            .build()
            .await
            .unwrap();
        let keyring = Arc::new(Keyring::new());
        let held = ndn_cert::open_signed_context(&v1).unwrap().0;
        keyring.adopt(Arc::new(held)).unwrap();
        let p = Participant::new(ParticipantParts {
            engine: engine.clone(),
            keyring,
            store: Arc::new(crate::PibContextStore::new(device.path())),
            publisher: None,
            own_certs: None,
            sync: None,
            cas: Vec::new(),
            words: Default::default(),
        });
        let mut routes = Routes::default();
        routes.look(&p);
        let mut by_cost = Vec::new();
        for cost in [70, 20, 50, 10, 60, 30, 80, 40] {
            let id = engine.faces().alloc_id();
            one_more_way(&engine, &ns, (id, cost), Says::Nothing, Vec::new());
            by_cost.push((cost, id));
        }
        by_cost.sort_by_key(|(cost, _)| *cost);
        routes.look(&p);
        let due = routes.take_due(&p);
        let asked: Vec<FaceId> = due.into_iter().flat_map(|(_, faces)| faces).collect();
        let want: Vec<FaceId> = by_cost.into_iter().map(|(_, id)| id).collect();
        assert_eq!(asked, want);
        shutdown.shutdown().await;
    }

    /// A look nobody asked for holds nobody up: nobody answers it for a version, which is when it
    /// has the namespace to itself, and what somebody asks for goes at once. It doesn't begin
    /// again before that is over.
    #[tokio::test]
    async fn a_look_gives_way_to_what_somebody_asks_for() {
        use ndn_engine::{EngineBuilder, EngineConfig};
        use ndn_face::local::InProcFace;
        use ndn_security::{Keyring, SecurityManager};

        let (root_dev, device) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let ns: Name = "/home/bob".parse().unwrap();
        let pib =
            FilePib::create(root_dev.path(), None, ndn_security::keeper::KeyStore::File).unwrap();
        let init = ndn_cert::init_namespace_in_pib(
            &pib,
            &ns,
            "desk",
            false,
            &ndn_cert::NewRootStore::File,
        )
        .await
        .unwrap();
        let root = RootStore::open_for(&pib, &ns).unwrap().unwrap();
        let root = root.signer(None).await.unwrap();
        let revoked: [Name; 1] = ["/home/bob/member/tablet/KEY/1".parse().unwrap()];
        let first = &init.init.context_data;
        let v2 = ndn_cert::bump_context_revoking(root.as_ref(), first, &revoked, &[], None);
        let v2 = v2.await.unwrap().unwrap();

        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .security_profile(ndn_security::SecurityProfile::Default)
            .security(Arc::new(SecurityManager::new()))
            .build()
            .await
            .unwrap();
        // It has no metadata, and says nothing about versions.
        let id = engine.faces().alloc_id();
        let (face, handle) = InProcFace::new(id, 64);
        engine.add_face(face, CancellationToken::new());
        engine.fib().add_nexthop(&ns, id, 0);
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&asked);
        let producer = ndn_app::Producer::from_handle(handle, ns.clone());
        tokio::spawn(async move {
            let kept = Arc::new(parking_lot::Mutex::new(Vec::new()));
            let _ = producer
                .serve(move |interest, responder| {
                    let version = (interest.name.components().last())
                        .is_some_and(|c| c.as_version().is_some());
                    let (count, kept) = (Arc::clone(&count), Arc::clone(&kept));
                    async move {
                        if version {
                            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            kept.lock().push(responder);
                        } else {
                            let _ = responder.nack(ndn_packet::NackReason::NoRoute).await;
                        }
                    }
                })
                .await;
        });
        let keyring = Arc::new(Keyring::new());
        let held = ndn_cert::open_signed_context(first).unwrap().0;
        keyring.adopt(Arc::new(held)).unwrap();
        let p = Arc::new(Participant::new(ParticipantParts {
            engine,
            keyring,
            store: Arc::new(crate::PibContextStore::new(device.path())),
            publisher: None,
            own_certs: None,
            sync: None,
            cas: Vec::new(),
            words: Default::default(),
        }));
        let (cancel, tasks) = (CancellationToken::new(), TaskTracker::new());
        spawn_periodic(
            Arc::clone(&p),
            Duration::from_millis(100),
            cancel.clone(),
            &tasks,
        );
        let asked = || asked.load(std::sync::atomic::Ordering::SeqCst);
        let looks = async |more: usize| {
            let looking = async {
                while asked() < more {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            let within = tokio::time::timeout(Duration::from_secs(5), looking);
            within.await.expect("no look");
        };

        looks(1).await;
        let results = refresh_contexts(&p, Some(ns.clone())).await.unwrap();
        assert_eq!(
            results[0].state,
            RefreshState::Unreachable,
            "{:?}",
            results[0].detail
        );
        looks(asked() + 1).await;
        {
            let _first = p.turns.first().await;
            let before = asked();
            tokio::time::sleep(Duration::from_millis(1500)).await;
            assert_eq!(asked(), before, "a look began meanwhile");
        }
        looks(asked() + 1).await;
        // The wait for the look alone: what is stored after it takes the disk's time.
        let began = std::time::Instant::now();
        drop(p.turns.first().await);
        let waited = began.elapsed();
        assert!(waited < Duration::from_secs(1), "{waited:?}");
        let taken = crate::keep::apply_update(&p, v2.data.raw().clone()).await;
        assert_eq!(taken.unwrap().state, RefreshState::Updated);
        assert_eq!(p.keyring().version_of(&ns), Some(2));
        cancel.cancel();
        tasks.close();
        tasks.wait().await;
        shutdown.shutdown().await;
    }

    /// A self-certifying namespace's v1 (its genesis) and v2, and a thief's
    /// own v1 signed with the same (stolen) genesis key.
    struct Lines {
        ns: Name,
        v1: ndn_packet::Data,
        v2: ndn_packet::Data,
        thief_v1: ndn_packet::Data,
        /// Another v2 the genesis key signed, after the owner's v1: a line
        /// forked at version 2.
        fork_v2: ndn_packet::Data,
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
        let fork = SignedTrustContext::decode_content(v1.content().unwrap(), 2)
            .unwrap()
            .with_ca_endpoint(ns.clone().append("fork").append("CA"));
        let fork_v2 = fork.sign_into_data_async(key.as_ref()).await.unwrap();
        Lines {
            ns,
            v1,
            v2,
            thief_v1,
            fork_v2,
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
        introduced_with(
            lines,
            &lines.v2,
            served,
            upstream,
            Arc::new(crate::PibContextStore::new(device)),
        )
        .await
    }

    /// [`introduced`], presenting `presented` (a v2) with lineage v1, kept
    /// in `store`.
    async fn introduced_with(
        lines: &Lines,
        presented: &ndn_packet::Data,
        served: &[&ndn_packet::Data],
        upstream: &std::path::Path,
        store: Arc<dyn crate::ContextStore>,
    ) -> (Participant, ndn_engine::ShutdownHandle) {
        introduced_at(lines, presented, 2, served, upstream, store).await
    }

    /// [`introduced_with`], presenting `presented` at `version`.
    async fn introduced_at(
        lines: &Lines,
        presented: &ndn_packet::Data,
        version: u64,
        served: &[&ndn_packet::Data],
        upstream: &std::path::Path,
        store: Arc<dyn crate::ContextStore>,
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
            store,
            publisher: None,
            own_certs: None,
            sync: None,
            cas: Vec::new(),
            words: Default::default(),
        });
        let adopted = crate::keep::adopt_introduced(
            &p,
            &link_at(lines, presented, version),
            &[lines.v1.raw().clone()],
        )
        .await
        .unwrap();
        assert!(adopted.offline_genesis);
        assert_eq!(p.store().offline_marks().unwrap().len(), 1);
        (p, shutdown)
    }

    /// The inline link of `presented`, as an introduction's credentials
    /// carry it.
    fn link_of(lines: &Lines, presented: &ndn_packet::Data) -> ndn_cert::AnchorLink {
        link_at(lines, presented, 2)
    }

    /// [`link_of`] at `version`.
    fn link_at(lines: &Lines, presented: &ndn_packet::Data, version: u64) -> ndn_cert::AnchorLink {
        ndn_cert::AnchorLink::from_envelope(&ndn_trust_envelope::TrustEnvelope::Anchor {
            namespace: Some(lines.ns.to_string()),
            fingerprint: None,
            version: Some(version),
            context_data: Some(presented.raw().clone()),
            context_content: None,
        })
        .unwrap()
    }

    /// Nothing upstream serves the namespace, and this node's own Content
    /// Store holds its version 1 (a device fetched it through this node):
    /// that copy is no evidence, so the mark stays.
    #[tokio::test]
    async fn an_offline_genesis_is_not_confirmed_by_this_nodes_own_content_store() {
        let lines = lines().await;
        let (upstream, device) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (p, shutdown) = introduced(&lines, &[], upstream.path(), device.path()).await;
        let name = Arc::new(lines.v1.name.as_ref().clone());
        let fresh = ndn_store::CsMeta {
            stale_at: u64::MAX,
            revocation_epoch: None,
        };
        p.engine()
            .cs()
            .insert_erased(lines.v1.raw().clone(), name, fresh)
            .await;
        refresh_contexts(&p, Some(lines.ns.clone())).await.unwrap();
        assert_eq!(
            p.store().offline_marks().unwrap().len(),
            1,
            "confirmed by this node's own cached copy"
        );
        shutdown.shutdown().await;
    }

    /// A shortest lineage of version 1 alone, presenting version 17 (all
    /// signed by the genesis key), leaves a mark taking {1, 17}: it is kept
    /// and read back, the refresh confirms both versions against a network
    /// serving 1…17, and the mark is cleared.
    #[tokio::test]
    async fn an_offline_lineage_with_gaps_is_marked_confirmed_and_cleared() {
        use ndn_security::{Ed25519Signer, Signer};
        let lines = lines().await;
        let key: Arc<dyn Signer> = Arc::new(Ed25519Signer::from_seed(
            &[77u8; 32],
            lines.ns.clone().append("KEY").append("genesis"),
        ));
        let mut versions = vec![copy(&lines.v1)];
        for version in 2..=17u64 {
            let ctx = SignedTrustContext::decode_content(
                versions.last().unwrap().content().unwrap(),
                version,
            )
            .unwrap()
            .with_ca_endpoint(lines.ns.clone().append("CA").append(format!("v{version}")));
            versions.push(ctx.sign_into_data_async(key.as_ref()).await.unwrap());
        }
        let (upstream, device) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let served: Vec<&ndn_packet::Data> = versions.iter().collect();
        let (p, shutdown) = introduced_at(
            &lines,
            &versions[16],
            17,
            &served,
            upstream.path(),
            Arc::new(crate::PibContextStore::new(device.path())),
        )
        .await;
        let marks = p.store().offline_marks().unwrap();
        let taken: Vec<u64> = marks[0].taken.iter().map(|(v, _)| *v).collect();
        assert_eq!(taken, [1, 17]);
        refresh_contexts(&p, Some(lines.ns.clone())).await.unwrap();
        assert!(
            p.store().offline_marks().unwrap().is_empty(),
            "the confirmed mark was not cleared"
        );
        assert_eq!(p.keyring().version_of(&lines.ns), Some(17));
        shutdown.shutdown().await;
    }

    fn copy(data: &ndn_packet::Data) -> ndn_packet::Data {
        ndn_packet::Data::decode(data.raw().clone()).unwrap()
    }

    /// Somebody with the stolen genesis key serves another line of a person taken in by a
    /// code, one that parts after the first version or at it. The person stays, nothing of the
    /// other line counts, and the device tells of it, again after a start. Forgetting ends it,
    /// and their next code is taken.
    #[tokio::test]
    async fn another_line_served_drops_nobody() {
        let lines = lines().await;
        for (served, parts_at) in [
            (vec![&lines.v1, &lines.fork_v2], 2),
            (vec![&lines.thief_v1], 1),
        ] {
            let (upstream, device) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
            let (p, shutdown) = introduced(&lines, &served, upstream.path(), device.path()).await;
            // The first is told of it at the confirmation, the second reads it off the disk.
            let restarted = Participant::new(ParticipantParts {
                engine: p.engine().clone(),
                keyring: Arc::clone(p.keyring()),
                store: Arc::new(crate::PibContextStore::new(device.path())),
                publisher: None,
                own_certs: None,
                sync: None,
                cas: Vec::new(),
                words: Default::default(),
            });
            for (p, offered) in [(&p, parts_at), (&restarted, 0)] {
                let mut events = p.events();
                for _ in 0..2 {
                    refresh_contexts(p, Some(lines.ns.clone())).await.unwrap();
                }
                let mut told = Vec::new();
                while let Ok(event) = events.try_recv() {
                    told.push(serde_json::to_value(&event).unwrap());
                }
                assert_eq!(told.len(), 1, "{told:?}");
                assert_eq!(told[0]["kind"], "other-line");
                assert_eq!(told[0]["offered"], offered);
                let held = p.keyring().held(&lines.ns).expect("dropped");
                let taken = ndn_cert::open_signed_context(&lines.v2).unwrap().0;
                assert_eq!(held.encode_content(), taken.encode_content());
                let marks = p.store().offline_marks().unwrap();
                assert!(marks.len() == 1 && marks[0].contested, "{marks:?}");
            }
            // A code of theirs that shows what is held ends it; one that shows another doesn't.
            let mark = p.store().offline_marks().unwrap().remove(0);
            for (shows, stays) in [(&lines.fork_v2, true), (&lines.v2, false)] {
                crate::another_line::settle(&p, &link_of(&lines, shows)).await;
                assert_eq!(!p.store().offline_marks().unwrap().is_empty(), stays);
                // What is served after it is told anew.
                let mut events = p.events();
                p.lines.tell(&lines.ns, 2, None);
                assert_eq!(events.try_recv().is_err(), stays);
            }
            p.store().mark_offline(&mark).unwrap();
            crate::keep::forget(&p, &lines.ns, &[]).await.unwrap();
            assert!(p.store().offline_marks().unwrap().is_empty());
            let link = link_of(&lines, &lines.v2);
            crate::keep::adopt_introduced(&p, &link, &[lines.v1.raw().clone()])
                .await
                .unwrap();
            shutdown.shutdown().await;
        }
    }

    /// Who was taken in by the thief's code first is still asked about by hers: her line starts
    /// at another first version, and doesn't follow from the one kept here.
    #[tokio::test]
    async fn a_code_leads_to_the_question_also_from_another_first_version() {
        use crate::another_line::{Look, shown, take};
        let lines = lines().await;
        let (upstream, device) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (p, shutdown) = introduced(&lines, &[], upstream.path(), device.path()).await;
        crate::keep::forget(&p, &lines.ns, &[]).await.unwrap();
        let thief = link_at(&lines, &lines.thief_v1, 1);
        crate::keep::adopt_introduced(&p, &thief, &[])
            .await
            .unwrap();
        // Hers, by a key that only her own first version lists.
        use ndn_security::{Ed25519Signer, Signer};
        let signer = |seed: u8, id: &str| -> Arc<dyn Signer> {
            let name = lines.ns.clone().append("KEY").append(id);
            Arc::new(Ed25519Signer::from_seed(&[seed; 32], name))
        };
        let (root, new) = (signer(77, "genesis"), signer(78, "new"));
        let first = SignedTrustContext::hierarchical(lines.ns.clone()).with_version(1);
        for key in [&root, &new] {
            assert!(first.add_anchor(ndn_cert::recovery_anchor(Arc::clone(key)).await.unwrap()));
        }
        let v1 = first.sign_into_data_async(root.as_ref()).await.unwrap();
        let next = SignedTrustContext::hierarchical(lines.ns.clone()).with_version(2);
        assert!(next.add_anchor(ndn_cert::recovery_anchor(Arc::clone(&new)).await.unwrap()));
        let v2 = next.sign_into_data_async(new.as_ref()).await.unwrap();
        let told = shown(&p, copy(&v2), &[v1.raw().clone()]).await.unwrap();
        let Look::Another(line) = told else {
            panic!("{told:?}");
        };
        assert!(!line.tied && line.names_its_key);
        take(&p, *line).await.unwrap();
        let held = p.keyring().held(&lines.ns).unwrap();
        assert_eq!(held.encode_content(), next.encode_content());
        shutdown.shutdown().await;
    }

    /// A store that can't keep the next so many versions.
    struct Failing(crate::PibContextStore, Arc<std::sync::atomic::AtomicUsize>);

    impl crate::ContextStore for Failing {
        fn location(&self) -> String {
            self.0.location()
        }
        fn persist(
            &self,
            ctx: &SignedTrustContext,
            data: &ndn_packet::Data,
        ) -> Result<String, String> {
            match self.full() {
                true => Err("the disk is full".into()),
                false => self.0.persist(ctx, data),
            }
        }
        fn stored_contexts(&self) -> Result<Vec<crate::StoredContext>, String> {
            self.0.stored_contexts()
        }
        fn stored_versions(&self, namespace: &Name) -> Result<Vec<crate::StoredContext>, String> {
            self.0.stored_versions(namespace)
        }
        fn holds_root_key(&self, ctx: &SignedTrustContext) -> bool {
            self.0.holds_root_key(ctx)
        }
        fn persist_cut_manifest(
            &self,
            namespace: &Name,
            wire: &bytes::Bytes,
        ) -> Result<String, String> {
            self.0.persist_cut_manifest(namespace, wire)
        }
        fn stored_cut_manifests(&self, namespace: &Name) -> Result<Vec<bytes::Bytes>, String> {
            self.0.stored_cut_manifests(namespace)
        }
        fn mark_offline(&self, mark: &ndn_cert::OfflineMark) -> Result<String, String> {
            self.0.mark_offline(mark)
        }
        fn offline_marks(&self) -> Result<Vec<ndn_cert::OfflineMark>, String> {
            self.0.offline_marks()
        }
        fn clear_offline_mark(&self, mark: &ndn_cert::OfflineMark) -> Result<bool, String> {
            self.0.clear_offline_mark(mark)
        }
        fn forget(&self, namespace: &Name) -> Result<Option<String>, String> {
            self.0.forget(namespace)
        }
        fn unfinished_forgets(&self) -> Result<Vec<Name>, String> {
            self.0.unfinished_forgets()
        }
        fn replace(
            &self,
            namespace: &Name,
            versions: &[ndn_packet::Data],
        ) -> Result<Option<String>, String> {
            match self.full() {
                true => Err("the disk is full".into()),
                false => self.0.replace(namespace, versions),
            }
        }
    }

    impl Failing {
        /// Whether what is kept now fails.
        fn full(&self) -> bool {
            use std::sync::atomic::Ordering::SeqCst;
            self.1
                .fetch_update(SeqCst, SeqCst, |n| n.checked_sub(1))
                .is_ok()
        }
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
        assert!(p.store().offline_marks().unwrap().is_empty());
        assert_eq!(p.keyring().version_of(&lines.ns), Some(2));
        shutdown.shutdown().await;
    }
}

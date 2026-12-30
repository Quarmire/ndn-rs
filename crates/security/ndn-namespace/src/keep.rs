//! Keeping the trust-context versions a device holds.
//!
//! Every version a device adopts — by link, by refresh, over its
//! namespace's sync group, or made on the device itself — goes through
//! [`keep`]: the namespace CA running on the device follows it (it stops
//! serving every certificate the version revokes, [`ndn_cert::CaState::follow_context`]),
//! then it is stored ([`ContextStore::persist`](crate::ContextStore::persist)),
//! published by name ([`crate::publish`]) and handed to the namespace's sync
//! group ([`crate::sync`]). A newer version adopted meanwhile by another
//! path wins: the older one is refused (`409`), never stored over it.
//!
//! The versions a refresh walked through to reach the newest
//! (`ndn_cert::ContextUpdate::walked`) are stored and published too
//! ([`keep_update`]), so the devices behind this one follow the namespace
//! the same way, version by version.
//!
//! A version made on the device by a tool that signs offline (a revocation,
//! a recovery kit, a schema update on the root device; a recovery on a
//! replacement) is taken with [`apply_update`] under the same continuity
//! rule as a fetched one.

use std::sync::Arc;

use bytes::Bytes;
use ndn_cert::report::{
    AdoptedContextInfo, ContextChange, ContextRefreshInfo, Detail, RefreshState, TrustRefusal,
    code, detail_code,
};
use ndn_cert::{AdoptError, AnchorLink, CaRevocation, ContextUpdate, LinkAdoption};
use ndn_packet::{Data, Name};
use ndn_security::SignedTrustContext;

use crate::words::{detail, refuse};
use crate::{Participant, hex};

/// The refusal of an adoption that failed with `e`.
pub fn adopt_refusal(e: &AdoptError) -> TrustRefusal {
    // The two that tell what to check on this device's routes, worded by
    // each host ([`crate::HostWords::add_route`], `list_routes`).
    match e {
        AdoptError::Fetch { namespace, source } => {
            return refuse(
                code::CONTEXT_UNREACHABLE,
                [
                    ("namespace", namespace.clone()),
                    ("source", source.to_string()),
                    ("error", e.to_string()),
                ],
            );
        }
        // Adopted by name only: no inline context is the way round.
        AdoptError::GenesisUnreachable { namespace, source } => {
            return refuse(
                code::CONTEXT_UNREACHABLE,
                [
                    ("namespace", namespace.clone()),
                    ("source", source.to_string()),
                    ("self_certifying", "true".to_owned()),
                    ("error", e.to_string()),
                ],
            );
        }
        // Something answered and named its newest: never "nothing answered".
        AdoptError::NewestUnreachable {
            namespace,
            offered,
            source,
        } => {
            return TrustRefusal::new(code::NEWEST_NOT_REACHED, e.to_string())
                .with("namespace", namespace)
                .with("offered", offered)
                .with("source", source)
                .with("error", e);
        }
        AdoptError::WrongContext { namespace, reason } => {
            return refuse(
                code::CONTEXT_REFUSED,
                [
                    ("namespace", namespace.clone()),
                    ("wrong_context", reason.clone()),
                    ("error", e.to_string()),
                ],
            );
        }
        // Its own words: what two lines mean, and to ask the owner.
        AdoptError::GenesisFork { namespace } | AdoptError::LineageFork { namespace, .. } => {
            return TrustRefusal::new(code::GENESIS_FORK, e.to_string())
                .with("namespace", namespace)
                .with("error", e);
        }
        AdoptError::MarkNotStored { namespace, error } => {
            return TrustRefusal::new(code::CONTEXT_NOT_STORED, e.to_string())
                .with("namespace", namespace)
                .with("error", error);
        }
        _ => {}
    }
    let kind = match e {
        AdoptError::BadLink(_)
        | AdoptError::NotAnchor(_)
        | AdoptError::LinkMissing(_)
        | AdoptError::BadNamespace(_)
        | AdoptError::BadData(_)
        | AdoptError::UnsignedLegacyContext => code::LINK_INVALID,
        AdoptError::LineageTooLong { .. } => code::LINEAGE_TOO_LONG,
        AdoptError::LineageGap { .. } => code::LINEAGE_GAP,
        AdoptError::Fetch { .. }
        | AdoptError::GenesisUnreachable { .. }
        | AdoptError::Unconfirmed { .. } => code::CONTEXT_UNREACHABLE,
        AdoptError::InProgress(_) => code::TRUST_CHANGE_IN_PROGRESS,
        _ => code::CONTEXT_REFUSED,
    };
    TrustRefusal::new(kind, e.to_string()).with("error", e)
}

/// What [`keep`] did with a version this device adopted.
pub struct Kept {
    /// Where it is stored, or why storing it failed (it holds for this run,
    /// and is gone after a restart).
    pub stored: Result<String, TrustRefusal>,
    /// What this device's CA of the namespace stopped serving because the
    /// version revokes it; `None` when the device runs no CA of it.
    pub ca: Option<CaRevocation>,
}

/// The params of a detail saying what became of a version adopted
/// (`kept`, [`keep`]'s result): `stored` (where) or `cause` (why it is not
/// kept) with its params, `published`, and the CA's part (`ca_revoked`,
/// `ca_not_persisted`).
pub(crate) fn kept_params(
    p: &Participant,
    kept: &Result<Kept, TrustRefusal>,
) -> Vec<(&'static str, String)> {
    let mut params = vec![("published", p.publisher().is_some().to_string())];
    let not_kept = match kept {
        Ok(kept) => {
            if let Some(ca) = &kept.ca {
                if !ca.revoked.is_empty() {
                    let names: Vec<String> = ca.revoked.iter().map(ToString::to_string).collect();
                    params.push(("ca_revoked", names.join(", ")));
                }
                if let Some(e) = &ca.not_persisted {
                    params.push(("ca_not_persisted", e.to_string()));
                }
            }
            match &kept.stored {
                Ok(stored) => {
                    params.push(("stored", stored.clone()));
                    None
                }
                Err(e) => Some(e),
            }
        }
        Err(e) => Some(e),
    };
    if let Some(e) = not_kept {
        // The cause's params, then its code; this detail's own win.
        for (k, v) in &e.params {
            if let Some(k) = cause_param(k) {
                params.push((k, v.clone()));
            }
        }
        params.push(("cause", e.code.clone()));
    }
    params
}

/// The params a cause of [`kept_params`] may carry (those of
/// `context-not-stored` and `context-superseded`).
fn cause_param(key: &str) -> Option<&'static str> {
    ["namespace", "version", "now", "error", "location"]
        .into_iter()
        .find(|k| *k == key)
}

/// Keep `ctx` (signed Data `data`), already in the keyring, reached `how`:
/// this device's CA of its namespace stops serving every certificate it
/// revokes, the host is told ([`crate::Participant::events`]), and it is
/// stored and published by name as the namespace's newest version (the
/// versions before it stay stored and served). Refused (`409`) when the
/// keyring meanwhile holds a newer version of the namespace: that one is
/// what is kept (and followed). A failure to store it is reported in
/// [`Kept::stored`]: the version holds for this run all the same.
pub fn keep(
    p: &Participant,
    ctx: &SignedTrustContext,
    data: &Data,
    how: ContextChange,
) -> Result<Kept, TrustRefusal> {
    let _keeping = p
        .keeping
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match p.keyring().version_of(ctx.namespace()) {
        None => return Err(forgotten_meanwhile(ctx)),
        Some(held) if held > ctx.version() => {
            return Err(refuse(
                code::CONTEXT_SUPERSEDED,
                [
                    ("namespace", ctx.namespace().to_string()),
                    ("version", ctx.version().to_string()),
                    ("now", held.to_string()),
                ],
            ));
        }
        Some(_) => {}
    }
    let ca = p
        .ca_for(ctx.namespace())
        .and_then(|ca| ca.follow_context(ctx));
    // Stored first, then told: a host that follows the stored versions on
    // the `context-updated` event finds the version on disk when it is told
    // of it. The version holds for this run whether or not it is stored:
    // the host is told of it, and of what it changes about the device's
    // membership, either way.
    let follow = if how == ContextChange::Adopt {
        Follow::ByCaller
    } else {
        Follow::Spawned
    };
    let stored = store_and_publish(p, ctx, data, follow);
    crate::membership::kept(p, ctx, how);
    Ok(Kept { stored, ca })
}

/// Store and publish `ctx` (signed Data `data`), a version this device went
/// through to reach the one its keyring holds
/// (`ndn_cert::ContextUpdate::walked`): kept by its exact name for the
/// devices behind this one, which follow the namespace the same way. The
/// stored and published newest version never moves back to it.
pub fn keep_walked(
    p: &Participant,
    ctx: &SignedTrustContext,
    data: &Data,
) -> Result<String, TrustRefusal> {
    let _keeping = p
        .keeping
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if p.keyring().version_of(ctx.namespace()).is_none() {
        return Err(forgotten_meanwhile(ctx));
    }
    store_and_publish(p, ctx, data, Follow::ByCaller)
}

/// The refusal of keeping `ctx`, whose namespace was forgotten
/// ([`forget`]) since it was adopted.
fn forgotten_meanwhile(ctx: &SignedTrustContext) -> TrustRefusal {
    let namespace = ctx.namespace();
    TrustRefusal::new(
        code::CONTEXT_FORGOTTEN,
        format!(
            "{namespace} was forgotten while its version {} was being kept: it is not stored, \
             and {namespace} is not trusted. Adopt it again to trust it",
            ctx.version()
        ),
    )
    .with("namespace", namespace)
    .with("version", ctx.version())
}

/// Under `keeping`. The first version kept of a namespace with no newest
/// version stored finishes what an earlier forget of it left first, so
/// leftovers of a line forgotten never reattach to this adoption.
fn store_and_publish(
    p: &Participant,
    ctx: &SignedTrustContext,
    data: &Data,
    follow: Follow,
) -> Result<String, TrustRefusal> {
    let not_stored = |e: String| {
        refuse(
            code::CONTEXT_NOT_STORED,
            [
                ("namespace", ctx.namespace().to_string()),
                ("version", ctx.version().to_string()),
                ("error", e),
                ("location", p.store().location()),
            ],
        )
    };
    if matches!(p.store().newest_stored(ctx.namespace()), Ok(None))
        && p.store()
            .unfinished_forgets()
            .map_err(&not_stored)?
            .contains(ctx.namespace())
    {
        match p.store().forget(ctx.namespace()) {
            Ok(None) => {}
            Ok(Some(e)) | Err(e) => {
                return Err(not_stored(format!(
                    "what an earlier forget of {} left could not be removed first: {e}",
                    ctx.namespace()
                )));
            }
        }
    }
    let stored = p.store().persist(ctx, data).map_err(not_stored)?;
    // The root device serves every encryption packet its operations signed
    // for this version (durable, then served) before the version is
    // announced: a node that takes the version finds them all.
    crate::enc_device::publish_outbox(p, ctx);
    if let Some(publisher) = p.publisher() {
        publisher.publish(ctx, data);
    }
    if let Some(sync) = p.sync() {
        sync.kept(ctx, data);
    }
    // The manifests of its cuts: served from the store, the missing ones
    // fetched by full name.
    crate::cut_manifests::keep(p.engine(), &p.store, p.publisher(), ctx);
    // Any other node fetches and keeps the version's encryption packets: on
    // a task, or awaited by the adoption that kept it.
    if follow == Follow::Spawned {
        crate::enc_device::kept(p, ctx.namespace());
    }
    Ok(stored)
}

/// How keeping a version follows its encryption packets on a node other
/// than the root device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Follow {
    /// On a task, logged ([`crate::enc_device::kept`]).
    Spawned,
    /// Not here: an adoption awaits it once kept ([`adopt_link`],
    /// [`adopt_introduced`]); a walked version leaves it to the version it
    /// leads to.
    ByCaller,
}

/// Keep a context adopted into the keyring by link: stored and published,
/// after the versions it was reached through (a self-certifying
/// namespace's genesis and the versions walked from it, which a restart
/// needs). Refused (`409`) when the keyring meanwhile holds a newer version
/// of the namespace: that one is what is kept.
pub fn keep_adopted(
    p: &Participant,
    adopted: &LinkAdoption,
    expected_fingerprint: &[u8; 32],
) -> Result<AdoptedContextInfo, TrustRefusal> {
    let ctx = &adopted.context;
    for step in &adopted.earlier {
        keep_walked(p, &step.context, &step.data)?;
    }
    let stored = keep(p, ctx, &adopted.data, ContextChange::Adopt)?.stored?;
    tracing::info!(
        target: "security",
        namespace = %ctx.namespace(),
        version = ctx.version(),
        fetched = adopted.fetched,
        offline_genesis = adopted.offline_genesis,
        stored = %stored,
        "adopted trust context"
    );
    if adopted.offline_genesis {
        tracing::warn!(
            target: "security",
            namespace = %ctx.namespace(),
            "{}",
            LinkAdoption::OFFLINE_GENESIS_NOTE
        );
    }
    Ok(AdoptedContextInfo {
        namespace: ctx.namespace().to_string(),
        version: ctx.version(),
        expected_fingerprint: hex(expected_fingerprint),
        anchors: ctx.anchors().len(),
        ca_endpoints: ctx.ca_endpoints().len(),
        fetched: adopted.fetched,
        offline_genesis: adopted.offline_genesis,
        stored,
        published: p.publisher().is_some(),
    })
}

/// Adopt the trust context `link` names — inline: verified against the
/// link; fingerprint only: fetched by name through the engine while its
/// validator expects exactly that context; a self-certifying namespace not
/// held, whatever the link carries: adopted by name from its genesis — then
/// keep it: stored and published. Every fetch an adoption makes
/// ([`AnchorLink::fetches`]) goes to the forwarders serving the namespace,
/// not to this device's own publisher, and never takes a pointer this
/// device cached. The namespace's encryption packets are then fetched,
/// validated and kept before it answers ([`crate::enc_device`]).
pub async fn adopt_link(
    p: &Participant,
    link: &AnchorLink,
) -> Result<AdoptedContextInfo, TrustRefusal> {
    adopt_link_following(p, link, Follow::ByCaller).await
}

/// [`adopt_link`] on the way to an enrolment: the encryption packets are
/// followed on a task, so the enrolment (whose SUCCESS carries its grant)
/// never waits for them.
pub(crate) async fn adopt_link_to_enroll(
    p: &Participant,
    link: &AnchorLink,
) -> Result<AdoptedContextInfo, TrustRefusal> {
    adopt_link_following(p, link, Follow::Spawned).await
}

async fn adopt_link_following(
    p: &Participant,
    link: &AnchorLink,
    follow: Follow,
) -> Result<AdoptedContextInfo, TrustRefusal> {
    let _first = p.turns.first().await;
    let _one_change = p.context_change.lock().await;
    let by_name = link.fetches(p.keyring()) && link.is_self_certifying();
    // A fetched context must come from the forwarders serving the
    // namespace, not from this device's own publisher (which holds only the
    // versions this device already has).
    let own = p.publisher().map(|publisher| publisher.face());
    let adopted = ndn_identity::adopt_anchor_link_via_engine(p.engine(), p.keyring(), link, own)
        .await
        .map_err(|e| {
            tracing::warn!(
                target: "security",
                namespace = %link.namespace,
                error = %e,
                "trust context not adopted"
            );
            adopt_refusal(&e)
        })?;
    if by_name {
        // Adopted by name from its network: a mark of an earlier offline
        // adoption of it (a fork recorded included) is answered.
        clear_marks_of(p, &link.namespace);
    }
    let kept = keep_adopted(p, &adopted, &link.expected_fingerprint)?;
    // `context_change` is held through the follow: a forget never lands
    // while it still keeps packets of the namespace.
    match follow {
        // Its encryption packets, fetched over the routes it was adopted
        // over and validated, are kept before the adoption answers: a
        // recovery that adopted the namespace opens what its network serves.
        Follow::ByCaller => crate::enc_device::follow_adopted(p, &link.namespace).await,
        Follow::Spawned => crate::enc_device::kept(p, &link.namespace),
    }
    Ok(kept)
}

/// Remove every offline mark of `namespace` (under `context_change`); what
/// fails is logged (the mark stays, and errs on the side of refusing).
pub(crate) fn clear_marks_of(p: &Participant, namespace: &Name) {
    let marks = match p.store().offline_marks() {
        Ok(marks) => marks,
        Err(e) => {
            tracing::warn!(target: "security", %namespace, error = %e, "offline marks not read; any of the namespace stays");
            return;
        }
    };
    for mark in marks.iter().filter(|m| m.namespace == *namespace) {
        if let Err(e) = p.store().clear_offline_mark(mark) {
            tracing::warn!(target: "security", %namespace, error = %e, "offline mark not removed");
        }
    }
}

/// The refusal of adopting offline a namespace whose fork this device found
/// (`mark`, recorded when it was dropped).
fn forked_refusal(namespace: &Name) -> TrustRefusal {
    TrustRefusal::new(
        code::GENESIS_FORK,
        format!(
            "{namespace} was dropped from this device as a fork: its network serves another \
             line than the one an introduction brought. It is not adopted offline again. Ask \
             its owner, by another channel than the one that brought it, which line is theirs; \
             then adopt it by its link on a node that reaches its devices (adopted by name, \
             which answers the fork record)"
        ),
    )
    .with("namespace", namespace)
}

/// Adopt the namespace an introduction presents — `link`, the inline anchor
/// link of the context its credentials carry, and `lineage`, the versions
/// before it the introduction carried (invite.md §9.3 step 2, §8.2 step 5) —
/// with no network ([`ndn_cert::adopt_introduced`]), then keep it. Called
/// only for what proved a secret's holder presented it: by a host for an
/// introduction (`ndn_invite::Host::adopt`), and by a pairing joiner for the
/// CA-signed record its code named (`pair::join`, the record's
/// `PairLineage`); never for a link from a QR code or URI ([`adopt_link`]).
///
/// The whole adoption runs under `context_change` (one change of trust at
/// a time: a forget, a fork drop or another adoption never lands between
/// its mark and its adoption). A self-certifying namespace not held is
/// refused (`genesis-fork`) when this device recorded a fork of it;
/// otherwise it is taken from the lineage, checked against its name, and
/// its offline mark — the digests of every version taken — is stored
/// durably by `ndn_cert` right before the keyring takes it
/// ([`ContextStore::mark_offline`](crate::ContextStore::mark_offline));
/// nothing is adopted when it cannot be (fail closed). Every start sees the
/// mark until [`crate::refresh`] confirms those versions by name, or drops
/// the namespace as a fork. A mark that ends up guarding nothing (the
/// adoption failed, or moved a held namespace on) is removed, compared
/// first. Any other namespace, or one held, is adopted from the presented
/// context alone, the lineage not read.
pub async fn adopt_introduced(
    p: &Participant,
    link: &AnchorLink,
    lineage: &[Bytes],
) -> Result<AdoptedContextInfo, TrustRefusal> {
    let _first = p.turns.first().await;
    let _one_change = p.context_change.lock().await;
    adopt_introduced_alone(p, link, lineage).await
}

/// [`adopt_introduced`], the caller holding `context_change`.
pub(crate) async fn adopt_introduced_alone(
    p: &Participant,
    link: &AnchorLink,
    lineage: &[Bytes],
) -> Result<AdoptedContextInfo, TrustRefusal> {
    let lineage = lineage
        .iter()
        .map(|wire| Data::decode(wire.clone()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| adopt_refusal(&AdoptError::BadData(e.to_string())))?;
    let not_stored = |e: String| {
        refuse(
            code::CONTEXT_NOT_STORED,
            [
                ("namespace", link.namespace.to_string()),
                ("error", e),
                ("location", p.store().location()),
            ],
        )
    };
    if link.is_self_certifying() && p.keyring().held(&link.namespace).is_none() {
        let marks = p.store().offline_marks().map_err(not_stored)?;
        if marks
            .iter()
            .any(|m| m.namespace == link.namespace && m.forked)
        {
            return Err(forked_refusal(&link.namespace));
        }
    }
    let mut kept = None;
    let adopted = ndn_cert::adopt_introduced(p.keyring(), link, &lineage, |mark| {
        p.store().mark_offline(mark)?;
        kept = Some(mark.clone());
        Ok(())
    })
    .await;
    let unguarded = match &adopted {
        Ok(adopted) => !adopted.offline_genesis,
        Err(_) => true,
    };
    if unguarded
        && let Some(mark) = &kept
        && let Err(e) = p.store().clear_offline_mark(mark)
    {
        tracing::warn!(target: "security", namespace = %link.namespace, error = %e, "an offline mark that guards nothing was not removed");
    }
    let adopted = adopted.map_err(|e| {
        tracing::warn!(
            target: "security",
            namespace = %link.namespace,
            error = %e,
            "introduced trust context not adopted"
        );
        adopt_refusal(&e)
    })?;
    let kept = keep_adopted(p, &adopted, &link.expected_fingerprint)?;
    // Adopted with no network: its encryption packets are followed on a
    // task, whenever the network serves them.
    crate::enc_device::kept(p, &link.namespace);
    Ok(kept)
}

/// Keep `update`, adopted into the keyring by a refresh or from the
/// namespace's sync group (`how`): store and publish every version walked
/// through, then the newest — so this device comes back with it after a
/// restart and the devices behind it can follow the same versions by name. A
/// failure to store one is logged and does not undo the adoption; what
/// became of the newest is returned ([`keep`]).
pub fn keep_update(
    p: &Participant,
    update: &ContextUpdate,
    how: ContextChange,
) -> Result<Kept, TrustRefusal> {
    let namespace = update.context.namespace();
    for step in &update.walked {
        if let Err(e) = keep_walked(p, &step.context, &step.data) {
            tracing::warn!(
                target: "security",
                namespace = %namespace,
                version = step.context.version(),
                error = %e.reason,
                "could not keep a trust-context version walked through"
            );
        }
    }
    let kept = keep(p, &update.context, &update.data, how);
    let walked: Vec<u64> = update.walked.iter().map(|s| s.context.version()).collect();
    let revoked: Vec<String> = update.revoked.iter().map(Name::to_string).collect();
    tracing::info!(
        target: "security",
        namespace = %namespace,
        how = ?how,
        previous = update.previous,
        version = update.context.version(),
        walked = ?walked,
        signer = %update.signer.name,
        revoked = ?revoked,
        stored = matches!(&kept, Ok(Kept { stored: Ok(_), .. })),
        "adopted trust-context update"
    );
    if let Some(refused) = &update.refused {
        refused.warn(namespace);
    }
    kept
}

/// Adopt `wire` (a signed trust-context Data) as the next version of the
/// context this device holds for its namespace — only if it is strictly
/// newer and signed by an anchor of the held version — then keep it
/// ([`keep`]). It is the person's own act on this device, so a root may
/// change the roots here, which a refresh takes from a kit only
/// ([`ndn_cert::open_context_by_hand`]).
///
/// The answer says what became of the version, so the tool that made it
/// may undo its own work only on a refusal: `200` once it is adopted (even
/// if storing it then failed — the detail says so), and `200` for a version
/// this device already took and stores byte for byte, so a tool that got no
/// answer can hand the same version over again and learn the outcome (the
/// second request waits for the first). Any other answer means it was not
/// adopted.
pub async fn apply_update(
    p: &Participant,
    wire: Bytes,
) -> Result<ContextRefreshInfo, TrustRefusal> {
    let invalid =
        |error: String| TrustRefusal::new(code::UPDATE_INVALID, error.clone()).with("error", error);
    let data = Data::decode(wire).map_err(|e| invalid(format!("not a Data packet: {e}")))?;
    let namespace = ndn_security::context_namespace_of(&data.name).ok_or_else(|| {
        invalid(format!(
            "{} is not a trust-context name (<ns>/32=trust-context/v=<N>)",
            data.name
        ))
    })?;
    let _first = p.turns.first().await;
    let _one_change = p.context_change.lock().await;
    let held = p.held_context(&namespace).ok_or_else(|| {
        refuse(
            code::CONTEXT_NOT_HELD,
            [("namespace", namespace.to_string())],
        )
    })?;
    if let Some((version, location)) = stored_copy(p, &held, &data) {
        return Ok(ContextRefreshInfo {
            namespace: namespace.to_string(),
            state: RefreshState::Current,
            held_version: held.version(),
            version,
            revoked: Vec::new(),
            detail: Detail::new(
                detail_code::UPDATE_ALREADY_TAKEN,
                format!(
                    "already took v{version} (holds v{}); stored {location}",
                    held.version(),
                ),
            )
            .with("version", version)
            .with("held", held.version())
            .with("stored", location),
        });
    }
    let refused = |e: String| {
        TrustRefusal::new(
            code::UPDATE_REFUSED,
            format!(
                "refused a trust-context update for {namespace}: {e}; the held version v{} \
                 stays in force",
                held.version()
            ),
        )
        .with("namespace", &namespace)
        .with("held_version", held.version())
        .with("error", e)
    };
    let (ctx, signer, anew) = ndn_cert::open_context_by_hand(&held, &data)
        .await
        .map_err(|e| refused(e.to_string()))?;
    if anew {
        p.store().start_history(&namespace, &data).map_err(|e| {
            refused(format!(
                "it can't be kept that its history starts anew: {e}"
            ))
        })?;
    }
    let context = Arc::new(ctx);
    p.keyring()
        .adopt_update_from(&held, Arc::clone(&context))
        .map_err(|now| {
            let now = now.unwrap_or_default();
            TrustRefusal::new(
                code::CONTEXT_CHANGED_MEANWHILE,
                format!("{namespace} changed meanwhile (now v{now}); make the new version again"),
            )
            .with("namespace", &namespace)
            .with("now", now)
        })?;
    let kept = keep(p, &context, &data, ContextChange::Update);
    let revoked: Vec<String> = context
        .revocations()
        .iter()
        .filter(|r| !held.revocations().contains(r))
        .map(Name::to_string)
        .collect();
    tracing::info!(
        target: "security",
        namespace = %namespace,
        previous = held.version(),
        version = context.version(),
        signer = %signer.name,
        revoked = ?revoked,
        stored = kept.as_ref().is_ok_and(|k| k.stored.is_ok()),
        "adopted trust-context version made on this device"
    );
    kit_refresh_due(p, &held, &context);
    let mut params = kept_params(p, &kept);
    params.extend([
        ("version", context.version().to_string()),
        ("signer", signer.name.to_string()),
        ("held", held.version().to_string()),
    ]);
    Ok(ContextRefreshInfo {
        namespace: namespace.to_string(),
        state: RefreshState::Updated,
        held_version: held.version(),
        version: context.version(),
        revoked,
        detail: detail(detail_code::UPDATE_ADOPTED, params),
    })
}

/// The root device took `next` after `held`: when `next` removes a key (an
/// anchor `held` lists that it does not, or a revocation `held` lacks), a
/// kit file made before it carries a stale copy of the namespace, so the
/// host is told to prompt for refreshing it
/// ([`TrustEvent::KitRefreshDue`](ndn_cert::report::TrustEvent::KitRefreshDue)).
/// Versions that only add keys need none.
fn kit_refresh_due(p: &Participant, held: &SignedTrustContext, next: &SignedTrustContext) {
    if !p.store().holds_root_key(next) {
        return;
    }
    let mut removed: Vec<String> = held
        .anchors()
        .iter()
        .map(|a| a.value().key_name())
        .filter(|key| !next.anchors().iter().any(|a| a.value().key_name() == *key))
        .map(|key| key.to_string())
        .collect();
    removed.extend(
        next.revocations()
            .iter()
            .filter(|r| !held.revocations().contains(r))
            .map(Name::to_string),
    );
    removed.sort();
    removed.dedup();
    if removed.is_empty() {
        return;
    }
    p.emit(ndn_cert::report::TrustEvent::KitRefreshDue {
        namespace: next.namespace().to_string(),
        version: next.version(),
        removed,
    });
}

/// The version `data` carries and where this device stores it, when it is
/// no newer than `held` and stored exactly (a version this device already
/// took).
fn stored_copy(p: &Participant, held: &SignedTrustContext, data: &Data) -> Option<(u64, String)> {
    let version = data
        .name
        .components()
        .last()
        .and_then(ndn_packet::NameComponent::as_version)?;
    if version > held.version() {
        return None;
    }
    p.store()
        .stored_versions(held.namespace())
        .ok()?
        .into_iter()
        .find_map(|stored| {
            let (_, kept) = stored.read.ok()?;
            (kept.raw() == data.raw()).then_some((version, stored.location))
        })
}

/// What [`forget`] undid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forgotten {
    pub namespace: Name,
    /// The version the keyring held; `None`: none was held (a forget
    /// finishing an earlier one, or nothing of the namespace was kept).
    pub version: Option<u64>,
    /// Why something kept beside the newest version is left in the store:
    /// the namespace is not held at the next start all the same, and that
    /// start forgets the rest ([`crate::ContextStore::unfinished_forgets`]).
    pub leftover: Option<String>,
}

/// Stop trusting `namespace` on this device, for good: undo [`keep`] and
/// every adoption. `listed_by`: the spaces this device holds that list the
/// namespace as a member (the host's data layer knows them).
///
/// Refused, changing nothing, for the device's own namespace (it holds the
/// root key or signs the namespace's Data with a certificate in it:
/// `forget-own-namespace`) and while a space lists it
/// (`forget-space-member`, naming the spaces). Otherwise it is forgotten
/// as a namespace dropped as a fork is, under `context_change` (never between an
/// adoption's mark and the adoption); forgetting a namespace not held
/// finishes what an earlier forget left. Its offline mark goes with it,
/// unless it records a fork (that stays: the namespace is still refused
/// offline).
pub async fn forget(
    p: &Participant,
    namespace: &Name,
    listed_by: &[Name],
) -> Result<Forgotten, TrustRefusal> {
    let _first = p.turns.first().await;
    let _one_change = p.context_change.lock().await;
    if let Some(held) = p.held_context(namespace) {
        let relation = crate::membership::relation_now(p, &held);
        if relation != ndn_cert::report::MembershipRelation::Following {
            return Err(TrustRefusal::new(
                code::FORGET_OWN_NAMESPACE,
                format!(
                    "{namespace} is this device's own ({relation}): forgetting it would leave the \
                     device unable to check its own data; nothing was changed. Forget another \
                     trusted prefix, or leave {namespace} first"
                ),
            )
            .with("namespace", namespace)
            .with("relation", relation));
        }
    }
    if !listed_by.is_empty() {
        let spaces = listed_by
            .iter()
            .map(Name::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        return Err(TrustRefusal::new(
            code::FORGET_SPACE_MEMBER,
            format!(
                "{namespace} is still a member of {spaces}: remove it from those spaces first, \
                 then forget it; nothing was changed"
            ),
        )
        .with("namespace", namespace)
        .with("spaces", spaces));
    }
    let forgotten = drop_namespace(p, namespace, Dropped::Forgotten)?;
    match p.store().offline_marks() {
        Ok(marks) => {
            for mark in marks
                .iter()
                .filter(|m| m.namespace == *namespace && !m.forked)
            {
                if let Err(e) = p.store().clear_offline_mark(mark) {
                    tracing::warn!(target: "security", %namespace, error = %e, "the offline mark of a forgotten namespace was not removed; the next start removes it");
                }
            }
        }
        Err(e) => {
            tracing::warn!(target: "security", %namespace, error = %e, "offline marks not read; the next start removes the forgotten namespace's")
        }
    }
    Ok(forgotten)
}

/// Why [`drop_namespace`] drops a namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Dropped {
    /// [`forget`]: refused, changing nothing, when the store cannot forget.
    Forgotten,
    /// Another line is in its place in the store already ([`crate::another_line`]).
    Replaced,
    /// A fork found ([`crate::refresh`]): dropped from this run whatever
    /// the store says (fail closed); its forked mark, kept, drops it again
    /// at the next start when the store still holds it.
    Fork,
}

/// Drop `namespace` from this device: whatever trusted it, for good. The
/// caller holds `context_change`.
///
/// The commit point is the store's newest version going, durably
/// ([`crate::ContextStore::forget`]): for [`Dropped::Forgotten`], refused
/// (`context-not-forgotten`) when it cannot, and then nothing changed; for
/// [`Dropped::Fork`], what the store says is reported in
/// [`Forgotten::leftover`] and the rest goes on. From then on the
/// namespace is not held at the next start, whatever else an interruption
/// leaves (the next [`Participant::new`] forgets that). Then, in this run:
/// the keyring drops it, the publisher serves none of it (nor the Content
/// Store), its trust-context sync group is left and its data-layer sync
/// group no longer carried, and the host is told
/// ([`ndn_cert::report::TrustEvent::ContextForgotten`]). A version of it
/// being kept meanwhile is refused (`context-forgotten`), never stored
/// after it.
pub(crate) fn drop_namespace(
    p: &Participant,
    namespace: &Name,
    why: Dropped,
) -> Result<Forgotten, TrustRefusal> {
    let (version, leftover) = {
        let _keeping = p
            .keeping
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let version = p.keyring().version_of(namespace);
        let forgotten = match why {
            Dropped::Replaced => Ok(None),
            _ => p.store().forget(namespace),
        };
        let leftover = match (forgotten, why) {
            (Ok(leftover), _) => leftover,
            (Err(e), Dropped::Fork) => Some(format!(
                "not removed from {} ({e}): the fork record drops it again at the next start",
                p.store().location()
            )),
            (Err(e), Dropped::Forgotten | Dropped::Replaced) => {
                return Err(TrustRefusal::new(
                    code::CONTEXT_NOT_FORGOTTEN,
                    format!(
                        "could not remove {namespace}'s trust context from {}: {e}; nothing \
                         was changed, and {namespace} is still trusted. Fix the store, then \
                         forget it again",
                        p.store().location()
                    ),
                )
                .with("namespace", namespace)
                .with("error", e)
                .with("location", p.store().location()));
            }
        };
        p.keyring().forget(namespace);
        if let Some(publisher) = p.publisher() {
            publisher.withdraw(namespace);
        }
        (version, leftover)
    };
    p.seen.lock().remove(namespace);
    p.lines.forgotten(namespace);
    if let Some(sync) = p.sync() {
        sync.forgotten(namespace);
    }
    crate::sync_group::forgotten(p.engine(), p.keyring(), &p.carried, namespace);
    tracing::info!(
        target: "security",
        %namespace,
        version = ?version,
        leftover = ?leftover,
        why = ?why,
        "forgot trust context"
    );
    p.emit(ndn_cert::report::TrustEvent::ContextForgotten {
        namespace: namespace.to_string(),
        cause: match why {
            Dropped::Forgotten => "forgotten",
            Dropped::Replaced => "replaced",
            Dropped::Fork => "genesis-fork",
        }
        .to_owned(),
        code: (why == Dropped::Fork).then(|| code::GENESIS_FORK.code.to_owned()),
    });
    Ok(Forgotten {
        namespace: namespace.clone(),
        version,
        leftover,
    })
}

/// Finish forgetting what `store` names as left by a forget interrupted
/// after its commit point ([`crate::ContextStore::unfinished_forgets`]).
/// Nothing of it is held or read: what fails is logged, and tried again at
/// the next start.
pub(crate) fn finish_forgets(store: &dyn crate::ContextStore) {
    let unfinished = match store.unfinished_forgets() {
        Ok(unfinished) => unfinished,
        Err(e) => {
            tracing::warn!(
                target: "security",
                store = %store.location(),
                error = %e,
                "cannot read what earlier forgets left"
            );
            return;
        }
    };
    for namespace in unfinished {
        match store.forget(&namespace) {
            Ok(None) => tracing::info!(
                target: "security",
                %namespace,
                "finished forgetting trust context"
            ),
            Ok(Some(e)) | Err(e) => tracing::warn!(
                target: "security",
                %namespace,
                store = %store.location(),
                error = %e,
                "could not finish forgetting trust context; tried again at the next start"
            ),
        }
    }
}

/// At start, before anything is served: a namespace whose fork is recorded
/// (a forked offline mark) and that `keyring` still holds — its fork drop
/// could not remove it from the store — is dropped again (keyring,
/// publisher, and the store tried once more); an unforked mark of a
/// namespace with no newest version stored guards nothing (an adoption or
/// forget interrupted) and is removed. What fails is logged.
pub(crate) fn settle_marks(
    store: &dyn crate::ContextStore,
    keyring: &ndn_security::Keyring,
    publisher: Option<&crate::publish::PublishedContexts>,
) {
    let marks = match store.offline_marks() {
        Ok(marks) => marks,
        Err(e) => {
            tracing::warn!(target: "security", store = %store.location(), error = %e, "offline marks not read at start: none is confirmed, and an introduced namespace not held is refused offline, until they are");
            return;
        }
    };
    for mark in marks {
        let namespace = &mark.namespace;
        if mark.forked {
            if keyring.held(namespace).is_some() {
                keyring.forget(namespace);
                if let Some(publisher) = publisher {
                    publisher.withdraw(namespace);
                }
                let left = store.forget(namespace);
                tracing::warn!(target: "security", %namespace, store = ?left, "a namespace recorded as a fork was still stored: dropped again");
            }
        } else if matches!(store.newest_stored(namespace), Ok(None))
            && let Err(e) = store.clear_offline_mark(&mark)
        {
            tracing::warn!(target: "security", %namespace, error = %e, "an offline mark guarding nothing was not removed");
        }
    }
}

#[cfg(test)]
mod tests {
    use ndn_engine::{EngineBuilder, EngineConfig};
    use ndn_security::self_certifying::self_certifying_name;
    use ndn_security::{Ed25519Signer, FilePib, Keyring, SecurityManager, Signer};
    use ndn_transport::FaceId;
    use ndn_trust_envelope::TrustEnvelope;

    use super::*;
    use crate::{ParticipantParts, PibContextStore};

    /// A self-certifying namespace's line after a recovery: v1 (its
    /// genesis), v2 adding a recovery anchor, v3 (signed by it) and v4 (the
    /// new root's); and a thief's own version 1, signed with the stolen
    /// genesis key, which nothing of that line follows from.
    async fn recovered_line() -> (Name, Vec<Data>, Data) {
        let seed = [43u8; 32];
        let public = Ed25519Signer::from_seed(&seed, Name::root()).public_key_bytes();
        let ns = self_certifying_name(&public);
        let root: Arc<dyn Signer> = Arc::new(Ed25519Signer::from_seed(
            &seed,
            ns.clone().append("KEY").append("genesis"),
        ));
        let ctx = SignedTrustContext::hierarchical(ns.clone()).with_version(1);
        assert!(ctx.add_anchor(ndn_cert::recovery_anchor(Arc::clone(&root)).await.unwrap()));
        let v1 = ctx.sign_into_data_async(root.as_ref()).await.unwrap();
        let recovery = ndn_cert::RecoverySeed::generate().unwrap();
        let kit = ndn_cert::recovery_anchor(Arc::new(recovery.signer(&ns)))
            .await
            .unwrap();
        let v2 = ndn_cert::add_recovery_anchor(
            root.as_ref(),
            &v1,
            &kit,
            None,
            &ndn_cert::KeysToEnd::default(),
            None,
        )
        .await
        .unwrap()
        .data;
        let dir = tempfile::tempdir().unwrap();
        let recovered = ndn_cert::recover_namespace_in_pib(
            &FilePib::create(dir.path(), None, ndn_security::keeper::KeyStore::File).unwrap(),
            &v2,
            &recovery.signer(&ns),
            "phone",
            ndn_cert::OldRoot::Compromised,
            &[],
            ndn_cert::LostKeys::at(1),
            &ndn_cert::NewRootStore::File,
            None,
            None,
        )
        .await
        .unwrap();
        let thief = SignedTrustContext::decode_content(v1.content().unwrap(), 1)
            .unwrap()
            .with_ca_endpoint(ns.clone().append("thief").append("CA"))
            .sign_into_data_async(root.as_ref())
            .await
            .unwrap();
        (
            ns,
            vec![
                v1,
                v2,
                recovered.version.bump.data,
                recovered.root_version.data,
            ],
            thief,
        )
    }

    fn store(dir: &std::path::Path, versions: &[Data]) {
        for data in versions {
            let (ctx, _) = ndn_cert::open_signed_context(data).unwrap();
            ndn_cert::persist_context(dir, &ctx, data).unwrap();
        }
    }

    /// A link carrying a later version of a self-certifying namespace not
    /// held inline (an introduction's credentials) is adopted by name, and
    /// that fetch, like any by-name fetch of a link, goes to the forwarders
    /// serving the namespace — not to this device's own publisher, which
    /// serves the older versions this device stored — so the version the
    /// link names is reached, not refused as a downgrade.
    #[tokio::test]
    async fn a_link_with_its_context_inline_that_fetches_bypasses_the_own_publisher() {
        let (ns, line, _) = recovered_line().await;
        let (upstream, device) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        store(upstream.path(), &line);
        store(device.path(), &line[..2]);
        let (upstream_face, upstream_publisher) =
            crate::publish::prepare(&PibContextStore::new(upstream.path()), FaceId(0xFFFF_0005));
        let (own_face, own_publisher) =
            crate::publish::prepare(&PibContextStore::new(device.path()), FaceId(0xFFFF_0006));
        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .security_profile(ndn_security::SecurityProfile::Disabled)
            .security(Arc::new(SecurityManager::new()))
            .face(upstream_face)
            .face(own_face)
            .build()
            .await
            .unwrap();
        let _upstream = upstream_publisher.spawn(
            &engine,
            tokio_util::sync::CancellationToken::new(),
            &tokio_util::task::TaskTracker::new(),
        );
        // The upstream is farther than this device's own publisher.
        let prefix = ndn_cert::rdr_prefix(&ns);
        engine.fib().remove_nexthop(&prefix, FaceId(0xFFFF_0005));
        engine.fib().add_nexthop(&prefix, FaceId(0xFFFF_0005), 10);
        let own = own_publisher.spawn(
            &engine,
            tokio_util::sync::CancellationToken::new(),
            &tokio_util::task::TaskTracker::new(),
        );
        let p = Participant::new(ParticipantParts {
            engine,
            keyring: Arc::new(Keyring::new()),
            store: Arc::new(PibContextStore::new(device.path())),
            publisher: Some(own),
            own_certs: None,
            sync: None,
            cas: Vec::new(),
            words: Default::default(),
        });
        let newest = line.last().unwrap();
        let link = AnchorLink::from_envelope(&TrustEnvelope::Anchor {
            namespace: Some(ns.to_string()),
            fingerprint: None,
            version: Some(4),
            context_data: Some(newest.raw().clone()),
            context_content: None,
        })
        .unwrap();
        let adopted = adopt_link(&p, &link).await;
        let adopted = adopted.unwrap_or_else(|e| panic!("{}", e.reason));
        assert_eq!((adopted.version, adopted.fetched), (4, true));
        assert_eq!(p.keyring().version_of(&ns), Some(4));
        shutdown.shutdown().await;
    }

    /// The daemon's `security/context-adopt` (and so an introduction's
    /// host): the thief's version 1 inline, the owner's recovered line
    /// served upstream. The daemon fetches version 1, refuses the link's as
    /// a fork, and holds and stores nothing of the namespace.
    #[tokio::test]
    async fn a_thiefs_inline_genesis_is_refused_as_a_fork_by_the_daemon() {
        let (ns, line, thief) = recovered_line().await;
        let (upstream, device) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        store(upstream.path(), &line);
        let (face, publisher) =
            crate::publish::prepare(&PibContextStore::new(upstream.path()), FaceId(0xFFFF_0005));
        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .security_profile(ndn_security::SecurityProfile::Disabled)
            .security(Arc::new(SecurityManager::new()))
            .face(face)
            .build()
            .await
            .unwrap();
        let _upstream = publisher.spawn(
            &engine,
            tokio_util::sync::CancellationToken::new(),
            &tokio_util::task::TaskTracker::new(),
        );
        let p = Participant::new(ParticipantParts {
            engine,
            keyring: Arc::new(Keyring::new()),
            store: Arc::new(PibContextStore::new(device.path())),
            publisher: None,
            own_certs: None,
            sync: None,
            cas: Vec::new(),
            words: Default::default(),
        });
        let link = AnchorLink::from_envelope(&TrustEnvelope::Anchor {
            namespace: Some(ns.to_string()),
            fingerprint: None,
            version: Some(1),
            context_data: Some(thief.raw().clone()),
            context_content: None,
        })
        .unwrap();
        let refused = adopt_link(&p, &link)
            .await
            .expect_err("the daemon adopted the thief's version 1");
        assert!(refused.reason.contains("fork"), "{}", refused.reason);
        assert!(p.keyring().held(&ns).is_none());
        assert!(
            ndn_cert::read_stored_context(device.path(), &ns)
                .unwrap()
                .is_none()
        );
        shutdown.shutdown().await;
    }

    /// A device of its own: an engine with this device's publisher (from
    /// `device`'s store) and, when given, an upstream one (lower priority),
    /// and a participant whose keyring is what `device` stores.
    async fn device_on(
        device: &std::path::Path,
        upstream: Option<&std::path::Path>,
    ) -> (Participant, ndn_engine::ShutdownHandle) {
        let (own_face, own_publisher) =
            crate::publish::prepare(&PibContextStore::new(device), FaceId(0xFFFF_0006));
        let upstream = upstream
            .map(|dir| crate::publish::prepare(&PibContextStore::new(dir), FaceId(0xFFFF_0005)));
        let mut builder = EngineBuilder::new(EngineConfig::default())
            .security_profile(ndn_security::SecurityProfile::Disabled)
            .security(Arc::new(SecurityManager::new()))
            .face(own_face);
        let upstream = match upstream {
            Some((face, publisher)) => {
                builder = builder.face(face);
                Some(publisher)
            }
            None => None,
        };
        let (engine, shutdown) = builder.build().await.unwrap();
        let tasks = tokio_util::task::TaskTracker::new();
        let cancel = tokio_util::sync::CancellationToken::new();
        if let Some(upstream) = upstream {
            upstream.spawn(&engine, cancel.clone(), &tasks);
        }
        let own = own_publisher.spawn(&engine, cancel, &tasks);
        let keyring = Keyring::new();
        ndn_cert::load_persisted_contexts(device, &keyring).unwrap();
        let p = Participant::new(ParticipantParts {
            engine,
            keyring: Arc::new(keyring),
            store: Arc::new(PibContextStore::new(device)),
            publisher: Some(own),
            own_certs: None,
            sync: None,
            cas: Vec::new(),
            words: Default::default(),
        });
        (p, shutdown)
    }

    /// Adopt `ns` on `p` from the link carrying `newest` inline.
    async fn adopt(p: &Participant, ns: &Name, newest: &Data, version: u64) {
        let link = AnchorLink::from_envelope(&TrustEnvelope::Anchor {
            namespace: Some(ns.to_string()),
            fingerprint: None,
            version: Some(version),
            context_data: Some(newest.raw().clone()),
            context_content: None,
        })
        .unwrap();
        adopt_link(p, &link)
            .await
            .unwrap_or_else(|e| panic!("{}", e.reason));
    }

    /// Whether `p`'s engine answers `name` (from its publisher or its
    /// Content Store) within a second.
    async fn answers(p: &Participant, name: Name) -> bool {
        use ndn_app::EngineAppExt;
        let mut consumer = p
            .engine()
            .app_consumer(tokio_util::sync::CancellationToken::new());
        matches!(
            tokio::time::timeout(std::time::Duration::from_secs(1), consumer.fetch(name)).await,
            Ok(Ok(_))
        )
    }

    /// The strategy set at exactly `ns`'s data-layer sync group.
    fn group_strategy(p: &Participant, ns: &Name) -> Option<String> {
        let group = ndn_security::sync_group(ns);
        p.engine()
            .strategy_table()
            .dump()
            .into_iter()
            .find(|(prefix, _)| *prefix == group)
            .map(|(_, s)| s.name().to_string())
    }

    /// Forget undoes keep: at once (the keyring, the publisher and the
    /// Content Store answer nothing of the namespace, its sync group runs
    /// no more), a second adoption carries it again, and once forgotten for
    /// good the device rebuilt from the same PIB holds and serves nothing
    /// of it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_forgotten_namespace_stays_forgotten_after_a_restart() {
        let (ns, line, _) = recovered_line().await;
        let (upstream, device) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        store(upstream.path(), &line);
        let v4 = ndn_cert::rdr_prefix(&ns).append_version(4);
        let (p, shutdown) = device_on(device.path(), Some(upstream.path())).await;
        adopt(&p, &ns, line.last().unwrap(), 4).await;
        assert!(group_strategy(&p, &ns).is_some());

        let forgotten = forget(&p, &ns, &[])
            .await
            .unwrap_or_else(|e| panic!("{}", e.reason));
        assert_eq!(forgotten.version, Some(4));
        assert!(p.held_context(&ns).is_none());
        assert_eq!(group_strategy(&p, &ns), None);
        // Not the Content Store, nor this device's publisher: asked past the upstream one.
        let context = ndn_cert::rdr_prefix(&ns);
        let cached = p.engine().cs().evict_prefix_erased(&context, None).await;
        assert_eq!(cached, 0, "still cached");
        let cancel = tokio_util::sync::CancellationToken::new();
        let upstream_face = Some(FaceId(0xFFFF_0005));
        let mut other =
            ndn_app::EngineAppExt::consumer_past(p.engine(), upstream_face, cancel.clone());
        assert!(other.fetch(v4.clone()).await.is_err(), "v4 still answered");
        cancel.cancel();

        adopt(&p, &ns, line.last().unwrap(), 4).await;
        assert!(group_strategy(&p, &ns).is_some(), "not carried again");
        forget(&p, &ns, &[])
            .await
            .unwrap_or_else(|e| panic!("{}", e.reason));
        shutdown.shutdown().await;

        let (p, shutdown) = device_on(device.path(), None).await;
        assert!(p.held_context(&ns).is_none());
        assert!(!answers(&p, v4).await, "v4 answered after the restart");
        shutdown.shutdown().await;
    }

    /// The commit point is the newest version's file: a forget interrupted
    /// right after it leaves nothing trusted, and the device rebuilt from
    /// that PIB finishes it (no version of the namespace is left stored).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_forget_interrupted_after_its_commit_point_is_finished_at_the_restart() {
        let (ns, line, _) = recovered_line().await;
        let (upstream, device) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        store(upstream.path(), &line);
        let (p, shutdown) = device_on(device.path(), Some(upstream.path())).await;
        adopt(&p, &ns, line.last().unwrap(), 4).await;
        shutdown.shutdown().await;
        drop(p);
        // The crash: the newest file is gone, nothing else is.
        std::fs::remove_file(ndn_cert::context_file_path(device.path(), &ns)).unwrap();

        let (p, shutdown) = device_on(device.path(), None).await;
        assert!(p.held_context(&ns).is_none());
        assert!(
            !ndn_cert::context_versions_dir(device.path(), &ns).exists(),
            "the versions are left stored"
        );
        assert!(!answers(&p, ndn_cert::rdr_prefix(&ns).append_version(1)).await);
        shutdown.shutdown().await;
    }

    /// A lineage too long or with a gap is refused with a code of its own,
    /// whose next step is to adopt the namespace by its link on a network,
    /// not "fix the request" (the asker cannot shorten its namespace).
    #[test]
    fn a_lineage_refusal_names_its_own_code_and_next_step() {
        let long = adopt_refusal(&AdoptError::LineageTooLong {
            namespace: "/n".into(),
            versions: 99,
            octets: 1,
        });
        assert_eq!(long.code, "lineage-too-long");
        let gap = adopt_refusal(&AdoptError::LineageGap {
            namespace: "/n".into(),
            presented: 3,
            why: "it carries no version 1".into(),
        });
        assert_eq!(gap.code, "lineage-gap");
    }

    /// What a forget left (the versions of a line forgotten, its newest file
    /// gone) never reattaches to a later adoption of the namespace: before
    /// the first version of a namespace not stored is kept, the removal is
    /// finished, so only the versions of the new adoption are stored.
    #[tokio::test(flavor = "multi_thread")]
    async fn leftovers_of_a_forget_do_not_reattach_to_a_later_adoption() {
        let (ns, line, _) = recovered_line().await;
        let (upstream, device) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        store(upstream.path(), &line[..2]);
        store(device.path(), &line);
        // A forget interrupted after its commit point, in this run.
        std::fs::remove_file(ndn_cert::context_file_path(device.path(), &ns)).unwrap();
        let (p, shutdown) = device_on(device.path(), Some(upstream.path())).await;
        // The start finished it; leave the same leftovers again, as an
        // interruption in this run would.
        store(device.path(), &line);
        std::fs::remove_file(ndn_cert::context_file_path(device.path(), &ns)).unwrap();
        adopt(&p, &ns, &line[1], 2).await;
        let stored: Vec<u64> = p
            .store()
            .stored_versions(&ns)
            .unwrap()
            .into_iter()
            .filter_map(|s| s.read.ok().map(|(c, _)| c.version()))
            .collect();
        assert_eq!(stored, vec![1, 2], "a forgotten line's versions reattached");
        shutdown.shutdown().await;
    }

    /// An offline mark goes with the namespace: forgotten with it, and an
    /// unforked mark of a namespace no longer stored (an interrupted forget
    /// or adoption) is gone after the restart. A fork record stays.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_forgotten_namespace_leaves_no_offline_mark_but_its_fork_record() {
        let (ns, line, _) = recovered_line().await;
        let (upstream, device) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        store(upstream.path(), &line);
        let (p, shutdown) = device_on(device.path(), Some(upstream.path())).await;
        adopt(&p, &ns, line.last().unwrap(), 4).await;
        let mark = ndn_cert::OfflineMark::taking(&ns, &line);
        p.store().mark_offline(&mark).unwrap();
        forget(&p, &ns, &[])
            .await
            .unwrap_or_else(|e| panic!("{}", e.reason));
        assert!(p.store().offline_marks().unwrap().is_empty());

        // A mark left alone by a forget interrupted after its commit point.
        p.store().mark_offline(&mark).unwrap();
        shutdown.shutdown().await;
        drop(p);
        let (p, shutdown) = device_on(device.path(), None).await;
        assert!(p.store().offline_marks().unwrap().is_empty());

        // A fork record outlives a forget and a restart.
        p.store().mark_offline(&mark.forked()).unwrap();
        forget(&p, &ns, &[])
            .await
            .unwrap_or_else(|e| panic!("{}", e.reason));
        shutdown.shutdown().await;
        drop(p);
        let (p, shutdown) = device_on(device.path(), None).await;
        assert_eq!(p.store().offline_marks().unwrap(), vec![mark.forked()]);
        shutdown.shutdown().await;
    }

    /// A namespace a held space lists as a member is not forgotten: the
    /// refusal names the spaces, and nothing changes.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_namespace_a_space_lists_is_not_forgotten() {
        let (ns, line, _) = recovered_line().await;
        let (upstream, device) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        store(upstream.path(), &line);
        let (p, shutdown) = device_on(device.path(), Some(upstream.path())).await;
        adopt(&p, &ns, line.last().unwrap(), 4).await;
        let spaces: [Name; 2] = [
            "/alice/32=space/a".parse().unwrap(),
            "/alice/32=space/b".parse().unwrap(),
        ];
        let refused = forget(&p, &ns, &spaces)
            .await
            .expect_err("forgotten while a space lists it");
        assert!(refused.is(code::FORGET_SPACE_MEMBER), "{}", refused.code);
        let named = refused.param("spaces").unwrap_or_default();
        assert!(
            spaces.iter().all(|s| named.contains(&s.to_string())),
            "{named}"
        );
        assert_eq!(p.keyring().version_of(&ns), Some(4));
        assert!(
            ndn_cert::read_stored_context(device.path(), &ns)
                .unwrap()
                .is_some()
        );
        shutdown.shutdown().await;
    }

    /// The device's own namespace (it holds the root key) is not
    /// forgotten, and nothing changes.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_own_namespace_is_not_forgotten() {
        let device = tempfile::tempdir().unwrap();
        let ns: Name = "/home/bob".parse().unwrap();
        let pib =
            FilePib::create(device.path(), None, ndn_security::keeper::KeyStore::File).unwrap();
        ndn_cert::init_namespace_in_pib(&pib, &ns, "desk", false, &ndn_cert::NewRootStore::File)
            .await
            .unwrap();
        let (p, shutdown) = device_on(device.path(), None).await;
        assert!(p.held_context(&ns).is_some());
        let refused = forget(&p, &ns, &[])
            .await
            .expect_err("forgot its own namespace");
        assert!(refused.is(code::FORGET_OWN_NAMESPACE), "{}", refused.code);
        assert!(p.held_context(&ns).is_some());
        assert!(
            ndn_cert::read_stored_context(device.path(), &ns)
                .unwrap()
                .is_some()
        );
        shutdown.shutdown().await;
    }

    /// A forgotten namespace that is in transit here (a relay serves its
    /// devices) keeps its data-layer group carried until its last transit
    /// ends.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_forgotten_namespace_in_transit_stays_carried_until_its_last_transit() {
        let (ns, line, _) = recovered_line().await;
        let (upstream, device) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        store(upstream.path(), &line);
        let (p, shutdown) = device_on(device.path(), Some(upstream.path())).await;
        adopt(&p, &ns, line.last().unwrap(), 4).await;
        let engine = p.engine().clone();
        let transit = engine.transit();
        transit.add(&ns, || crate::sync_group::carry(&engine, &ns));
        forget(&p, &ns, &[])
            .await
            .unwrap_or_else(|e| panic!("{}", e.reason));
        assert!(
            group_strategy(&p, &ns).is_some(),
            "dropped while in transit"
        );
        transit.remove(&ns, || crate::sync_group::release(&engine, &ns));
        assert_eq!(group_strategy(&p, &ns), None);
        shutdown.shutdown().await;
    }
}

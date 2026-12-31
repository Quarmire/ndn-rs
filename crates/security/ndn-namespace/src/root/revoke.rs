//! Revoking a device identity, key or certificate on the root device: a new
//! version of the trust context listing the keys as revoked — and, given
//! one, the revocation cut of one of them beside its revocation.
//!
//! [`plan`] checks, before anything is asked, that this is the root device
//! of the namespace the name is in (of those whose root the PIB holds, the
//! longest covering it; a namespace named must be that one), which keys the
//! name designates (a key or certificate name: its key; a device identity:
//! every key the namespace CA certified for it, read from that CA's store in
//! the PIB), that none is the root's or the CA's, which of them the held
//! version does not revoke yet ([`ndn_cert::plan_revocation`]), and that a
//! cut file given is bounded at or before the time the owner says the key
//! was lost, carries its manifest or its tips (a cut with ranges carries its
//! whole manifest; a cut that names a tip per log needs none), and holds the
//! cut of one of those keys, listing only its device's log, naming its
//! public key ([`ndn_cert::GivenCut`], [`ndn_cert::check_cut`]:
//! `cut-refused`
//! otherwise). [`revoke`] then checks the running device uses the same PIB,
//! stores the cut's manifest packets (a cut of tips has none) beside the
//! contexts (the running device serves them with the version), unlocks that
//! namespace's root to sign version `N+1`
//! ([`ndn_cert::bump_context_revoking`]), drops the
//! signer, and hands the version to the running device
//! ([`super::device::hand_over`]). The other namespaces whose roots the PIB
//! holds are not touched.
//!
//! Without a cut, every packet a revoked key signed is refused once a node
//! holds the version. With one, the packets the cut accepts stay accepted
//! (the log entries the root's data layer first verified before the loss,
//! each by its exact bytes as the manifest lists them, or, below a tip, by
//! name, the data layer binding them to the tip by chain ancestry), and the
//! key's certificates stay served so they can be verified; everything else
//! it signed is refused. The entries the cut's bound left out
//! ([`ndn_cert::CutFile::left_out`]) are refused with the rest; a genuine
//! one is re-admitted later by its full name ([`super::readmit`]).
//!
//! The namespace CA follows the signed version
//! ([`ndn_cert::CaState::follow_context`]) wherever its device holds it:
//! it never certifies or renews a revoked key again, and the device name is
//! free for a new key. Every node's validator refuses a chain through a
//! revoked key once it holds the version (outside the key's cut).

use std::path::Path;

use ndn_cert::report::code;
use ndn_cert::{
    ContextBump, CutFile, GivenCut, KeysToEnd, RevocationPlan, RootDevice, bump_context_ending,
};
use ndn_packet::Name;

use super::collections::Told;
use super::device::{check_device, hand_over, settle};
use super::end_keys::{Ending, ended_param, prepare};
use super::stood::Stood;
use super::{RootError, RunningDevice, SecretSource, VersionChange, open_pib, unlock_root};
use crate::admin::HandedOver;

/// Every check of revoking what `name` designates that needs no key, on the
/// PIB at `pib_dir`. `namespace`, when named, must be the namespace the
/// revocation is made in (`revoke-other-namespace` otherwise). `cut`, when
/// given, must be bounded at or before its loss time, carry its manifest or
/// its tips (a cut with ranges, its whole manifest) and be the revocation
/// cut of one of the keys the version adds, listing only that key's device
/// log and naming its public key
/// (`cut-refused` otherwise); it is signed beside the revocation. `adding`
/// empty: the held version revokes them all already, nothing to sign.
pub fn plan(
    pib_dir: &Path,
    keeper: Option<std::sync::Arc<dyn ndn_security::SecretKeeper>>,
    name: &Name,
    namespace: Option<&Name>,
    cut: Option<GivenCut>,
) -> Result<RevocationPlan, RootError> {
    let pib = open_pib(pib_dir, keeper)?;
    let plan = ndn_cert::plan_revocation(&pib, name, cut)?;
    let held = plan.root.context.namespace();
    if let Some(asked) = namespace
        && asked != held
    {
        return Err(RootError::new(
            code::REVOKE_OTHER_NAMESPACE,
            "the name is in another namespace than the one named; nothing was signed",
        )
        .with("name", name)
        .with("namespace", held)
        .with("requested", asked));
    }
    Ok(plan)
}

/// What a host asks before it revokes with a cut, in plain words.
pub const LOSS_QUESTION: &str = "When did you lose it?";

/// When the owner says a key was lost (the answer to [`LOSS_QUESTION`]),
/// in ms since the Unix epoch, read against `now` (ms since the epoch): a
/// date and time in RFC 3339 (`2026-11-04T10:00:00Z`, with fractional
/// seconds or an offset; a space for `T` and no zone are read as UTC; the
/// seconds may be left out, `2026-11-04 10:00`), a span before now (`2h
/// ago`, `90min ago`, `3days ago`), or `now`. A time after `now` is
/// refused: a loss has happened.
pub fn parse_when(text: &str, now: u64) -> Result<u64, String> {
    let text = text.trim();
    let at = if text.eq_ignore_ascii_case("now") {
        now
    } else if let Some(span) = text.strip_suffix("ago") {
        let span = humantime::parse_duration(span.trim())
            .map_err(|e| format!("{text:?} is not a span of time before now ({e})"))?;
        let ms = u64::try_from(span.as_millis()).unwrap_or(u64::MAX);
        now.checked_sub(ms)
            .ok_or_else(|| format!("{text:?} is before 1970"))?
    } else {
        // `YYYY-MM-DD HH:MM`: to the minute, the seconds left out.
        let to_minute = text.len() == 16 && text.as_bytes()[13] == b':';
        let full = if to_minute {
            std::borrow::Cow::Owned(format!("{text}:00"))
        } else {
            std::borrow::Cow::Borrowed(text)
        };
        let at = humantime::parse_rfc3339_weak(&full).map_err(|e| {
            format!(
                "{text:?} is not a date and time ({e}): give it in RFC 3339 \
                 (2026-11-04T10:00:00Z, or 2026-11-04 10:00), as a span before now (2h ago), \
                 or now"
            )
        })?;
        let since = at
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| format!("{text:?} is before 1970"))?;
        u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
    };
    if at > now {
        return Err(format!(
            "{text:?} is in the future: give the time the device was lost (or `now`)"
        ));
    }
    Ok(at)
}

/// `ms` since the Unix epoch in RFC 3339 with milliseconds
/// (`2026-11-04T10:00:00.000Z`): how a host shows a cut's bound or a loss
/// time, and what [`parse_when`] reads back. Past the last millisecond
/// RFC 3339 can write (9999-12-31T23:59:59.999Z) it is `after 9999-12-31`.
pub fn format_when(ms: u64) -> String {
    /// 10000-01-01T00:00:00Z, the first millisecond RFC 3339 cannot write.
    const YEAR_10000_MS: u64 = 253_402_300_800_000;
    if ms >= YEAR_10000_MS {
        return "after 9999-12-31".to_owned();
    }
    let at = std::time::UNIX_EPOCH + std::time::Duration::from_millis(ms);
    humantime::format_rfc3339_millis(at).to_string()
}

/// A revocation signed and handed over.
#[derive(Debug)]
pub struct Revoked {
    pub namespace: Name,
    /// The version revoked from, and the new one.
    pub held_version: u64,
    pub version: u64,
    /// The root key that signed.
    pub root_key: Name,
    /// The keys the new version revokes that the held one did not.
    pub revoked: Vec<Name>,
    /// The cut file whose cut was signed beside them, if any: its
    /// [`CutFile::left_out`] entries are refused with the rest.
    pub cut: Option<CutFile>,
    /// The keys to end carried into this version, each with its cut.
    pub ended: super::end_keys::Ending,
    /// The person encryption key's rotation this version carries (`None`:
    /// the held version lists no key, or revokes nothing that needs it).
    pub enc: Option<super::enc::EncRotated>,
    /// What the keys had signed for apps before they were lost and goes on
    /// counting ([`super::stood`]).
    pub stood: Stood,
    pub handed_over: HandedOver,
}

/// Store the manifest packets of `cut` beside the contexts of `namespace`
/// in the PIB at `pib_dir`, so the running device (now, or at its next
/// start) serves them with the version (`cut-refused` when one cannot be
/// stored: nothing is signed). A cut file without manifest packets (a cut
/// that names tips, not a manifest) stores none.
pub(crate) fn store_manifest(
    pib_dir: &Path,
    namespace: &Name,
    cut: &CutFile,
) -> Result<(), RootError> {
    for wire in &cut.manifest {
        ndn_cert::persist_cut_manifest_packet(pib_dir, namespace, wire).map_err(|e| {
            RootError::new(
                code::CUT_REFUSED,
                "the cut's manifest packets cannot be stored beside the contexts; nothing was \
                 signed",
            )
            .with("key", cut.cut.key())
            .with("pib", pib_dir.display())
            .caused_by(e)
        })?;
    }
    Ok(())
}

/// Sign and hand over the revocation `planned` (of `name`, on the PIB at
/// `pib_dir`), ending `ending` ([`super::end_keys::plan`]) in the same
/// version. Refusals: `nothing-to-sign` (the held version revokes them
/// all), the running device's (`device-*`, before the root is unlocked),
/// `cut-refused` (its manifest packets, or an ending cut's, cannot be
/// stored; an ending key or cut the held version refuses), the secret's and
/// `root-not-unlocked`, `version-not-taken` (nothing changed) and
/// `hand-over-unknown` (params `keys`, `name`, `ended` when keys were
/// ended, and when the owner gave one `lost`, the loss time signed in RFC 3339:
/// asking again once the device is idle, with exactly that `--lost`,
/// settles it).
pub async fn revoke(
    planned: RevocationPlan,
    name: &Name,
    ending: Ending,
    pib_dir: &Path,
    device: &dyn RunningDevice,
    secrets: &dyn SecretSource,
) -> Result<Revoked, RootError> {
    let RevocationPlan {
        root,
        keys,
        adding,
        cut,
        lost,
    } = planned;
    if adding.is_empty() {
        return Err(nothing_to_revoke(root.context.version()));
    }
    let mut params = vec![("name", name.to_string())];
    if let Some(ms) = lost {
        params.push(("lost", format_when(ms)));
    }
    // The revocation's own cut decides its key; a key it names without
    // one keeps the ending's cut, so what it published honestly stays.
    let ending = ending.without_cut_of(cut.as_ref().map(|c| c.cut.key()));
    let (bump, handed_over, enc, stood) = sign_revoking(
        &root,
        &keys,
        (cut.as_ref(), lost),
        &ending,
        VersionChange::Revoke { name: name.clone() },
        params,
        (pib_dir, device, secrets),
    )
    .await?;
    Ok(Revoked {
        namespace: root.context.namespace().clone(),
        held_version: root.context.version(),
        version: bump.context.version(),
        root_key: root.store.key_name().clone(),
        revoked: bump
            .added
            .into_iter()
            .filter(|k| keys.contains(k))
            .collect(),
        cut,
        ended: ending,
        handed_over,
        enc,
        stood,
    })
}

/// When the key was lost: what the person said, else now. A time to come is refused
/// (`cut-refused`): readers would each take their own clock for it. `given`: the times the cuts
/// carry themselves.
pub(super) fn loss_time(
    lost: Option<u64>,
    given: impl IntoIterator<Item = u64>,
) -> Result<u64, RootError> {
    let now = super::enc::now_ms();
    if let Some(at) = lost.into_iter().chain(given).find(|at| *at > now) {
        return Err(RootError::new(
            code::CUT_REFUSED,
            format!(
                "{} is in the future: give the time the device was lost; nothing was signed",
                format_when(at)
            ),
        )
        .with("lost", format_when(at)));
    }
    Ok(lost.unwrap_or(now))
}

fn nothing_to_revoke(held_version: u64) -> RootError {
    RootError::new(
        code::NOTHING_TO_SIGN,
        "the held trust context revokes every key named already; nothing was signed",
    )
    .with("version", held_version)
}

/// Where a version goes: the PIB, the running device that uses it, and
/// the source of the root's secret.
pub(super) type Target<'a> = (&'a Path, &'a dyn RunningDevice, &'a dyn SecretSource);

/// The one way a version of `root` revokes keys: `keys` (with `cut`, the
/// cut of one of them) and `ending` ([`super::end_keys::prepare`]) in ONE
/// version, each device key's cut saying when it was lost (`lost`, else the
/// moment this began; [`ndn_cert::with_loss_times`]), signed after the running device is checked,
/// every manifest is
/// stored, the person encryption key's rotation is made
/// ([`super::enc::rotation_for`]) and the program that keeps the person's collections has made
/// ready ([`RunningDevice::collections`]) and the list of what stood before is made
/// ([`super::stood`]), by the root unlocked for `change`; the
/// rotation's packets kept for publishing, then handed over
/// (`hand-over-unknown` params: `keys`, the keys of `keys` the version
/// adds, when any, then `params`, then `ended` when keys were ended).
/// [`revoke`] and [`super::end_keys::end`] (no `keys` of its own) sign
/// through it.
pub(super) async fn sign_revoking(
    root: &RootDevice,
    keys: &[Name],
    (cut, lost): (Option<&CutFile>, Option<u64>),
    ending: &Ending,
    change: VersionChange,
    params: Vec<(&'static str, String)>,
    (pib_dir, device, secrets): Target<'_>,
) -> Result<
    (
        ContextBump,
        HandedOver,
        Option<super::enc::EncRotated>,
        Stood,
    ),
    RootError,
> {
    let held_version = root.context.version();
    let lost_at = loss_time(lost, cut.and_then(|c| c.cut.lost_at()))?;
    check_device(device, pib_dir).await?;
    if let Some(cut) = cut {
        store_manifest(pib_dir, root.context.namespace(), cut)?;
    }
    let to_end = prepare(pib_dir, root, ending)?;
    let mut revoking = keys.to_vec();
    revoking.extend(to_end.keys);
    let mut cuts: Vec<_> = cut.iter().map(|c| c.cut.clone()).collect();
    cuts.extend(to_end.cuts);
    let record = super::end_keys::ca_record(pib_dir, root.context.namespace())?;
    let cuts = ndn_cert::with_loss_times(&root.context, &revoking, cuts, lost_at, |key| {
        record.key_digest(key)
    });
    let pib = super::root_pib(pib_dir, root)?;
    let rotation = super::enc::rotation_for(&pib, &root.context, &revoking).await?;
    let new_enc = rotation.as_ref().map(|r| &r.cert);
    let mut to_end = KeysToEnd {
        keys: revoking,
        cuts,
        stood: Default::default(),
        digests: to_end.digests,
    };
    let (revoking, cuts) = (&to_end.keys, &mut to_end.cuts);
    let told = Told::tell(device, &root.context, revoking, cuts, new_enc).await?;
    let next = held_version.saturating_add(1);
    let held = &root.context;
    let list = super::stood::prepare(device, pib_dir, held, next, revoking, cuts, None).await;
    let signer = unlock_root(&root.store, secrets, change, ending).await?;
    let stood = list.keep_for(pib_dir, held.namespace(), &mut to_end);
    let bump = bump_context_ending(
        signer.as_ref(),
        &root.data,
        &to_end,
        rotation.as_ref().map(|r| &r.rotation),
    )
    .await;
    // The root signed its one version: drop it now (a software key is
    // zeroed). The running device gets only the signed version.
    drop(signer);
    let bump = bump?.ok_or_else(|| nothing_to_revoke(held_version))?;
    let enc = match rotation {
        Some(rotation) => Some(super::enc::commit(&pib, rotation).await),
        None => None,
    };
    let own: Vec<String> = (bump.added.iter())
        .filter(|k| keys.contains(k))
        .map(Name::to_string)
        .collect();
    let mut all = Vec::new();
    if !own.is_empty() {
        all.push(("keys", own.join(", ")));
    }
    all.extend(params);
    all.extend(ended_param(ending));
    let handed = hand_over(device, pib_dir, &bump).await;
    told.handed(&handed);
    let handed_over = settle(handed, bump.context.version(), held_version, &all)?;
    Ok((bump, handed_over, enc, stood))
}

//! The person's other devices that a recovery may certify again, so that they need no pairing:
//! those the person says they have in their hand (recovery-kit.md §6.7).
//!
//! Whoever has the lost computer has its root and its CA. He can certify a second "Phone" with
//! any date, link with it, and drop an earlier removal from the version before. So nothing that a
//! certificate or a version says of a device is asked here. What counts is that this device
//! itself verified something the key signed before the computer was lost
//! (`<pib>/suspect/`, trust-context.md §6.7), and that nothing else is known of that device's
//! name: one public key, one key, never revoked in any version kept here nor marked as lost here,
//! and it is not the lost computer's.
//!
//! **A Hub** (role `node`) counts as known too by a version stored here before the loss that
//! advertises it with its key. It is in nobody's hand, and the lost computer often has the login to
//! it, so its key may be copied: one that isn't ticked is revoked by name.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use bytes::Bytes;
use ndn_cert::report::code;
use ndn_cert::roles::{Role, parse_device_key};
use ndn_packet::Name;
use ndn_security::{AdvertisedRelay, Certificate, KeyRole, SignedTrustContext, public_key_digest};

use super::collections::OtherDevice;
use super::device::RunningDevice;
use super::{RootError, open_pib};
use crate::PibSuspectStore;

/// How many Hubs one recovery revokes by name.
const HUBS_NAMED_MAX: usize = 16;

/// A device a recovery may certify again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InHand {
    /// Its key, as it is named now and stays.
    pub key: Name,
    pub public_key: Bytes,
    /// `Role::Node`: a Hub, which nobody has in their hand. Ask whether it is still the person's
    /// and whether nobody with the lost computer could log in to it.
    pub role: Role,
    /// When this device first verified something of it (ms since the Unix epoch).
    pub first_seen_ms: u64,
    /// When it last verified something new of it.
    pub last_seen_ms: u64,
}

/// What this device's own record says of a key.
struct Seen {
    digests: BTreeSet<[u8; 32]>,
    first_ms: u64,
    last_ms: u64,
}

/// The Hubs that `ctx` advertises, by the keys of `certs`: a version names a Hub by its device and
/// its key's digest, and only a certificate tells the key's name.
fn advertised<'a>(
    ctx: &'a SignedTrustContext,
    certs: &'a [Certificate],
) -> impl Iterator<Item = (Name, [u8; 32])> + 'a {
    let ns = ctx.namespace();
    let of = |relay: &'a AdvertisedRelay| Some((&relay.device, relay.key?));
    ctx.relays()
        .iter()
        .filter_map(of)
        .flat_map(move |(at, digest)| {
            // Anybody with the CA may have certified this key under other names too.
            let its = move |key: &Name| {
                let node = parse_device_key(ns, key).is_some_and(|d| d.role == Role::Node);
                node && key.has_prefix(at)
            };
            (certs.iter())
                .filter(move |c| public_key_digest(&c.public_key) == digest)
                .map(Certificate::key_name)
                .filter(its)
                .map(move |key| (key, digest))
        })
}

/// Every certificate known here of a device of `namespace`.
async fn certificates(
    device: &dyn RunningDevice,
    pib_dir: &Path,
    namespace: &Name,
) -> Result<Vec<Certificate>, RootError> {
    let mut certs = super::enc::recorded_certs(pib_dir, namespace);
    certs.extend(device.device_certificates(namespace).await?);
    Ok(certs)
}

/// The Hubs of the namespace of `held`, the version recovered from, whose keys a recovery revokes
/// by name unless they are ticked, [`HUBS_NAMED_MAX`] at most: those this device verified before
/// the loss, then those that a version stored here before it advertises, then those of the later
/// ones and of `held`, as far as a certificate tells the key, and of all these those `to_name`
/// takes. Nothing that can't be
/// read holds a recovery up: their certificates end with their CA anyway.
pub(super) async fn hubs(
    device: &dyn RunningDevice,
    pib_dir: &Path,
    held: &SignedTrustContext,
    lost_at: u64,
    to_name: impl Fn(&Name) -> bool,
) -> Vec<OtherDevice> {
    let ns = held.namespace();
    let certs = certificates(device, pib_dir, ns).await.unwrap_or_else(|e| {
        tracing::warn!(target: "security", namespace = %ns, error = %e.refusal.reason, "the certificates of Hubs can't be read: one that only a version names isn't revoked by name");
        Vec::new()
    });
    let node = |key: &Name| parse_device_key(ns, key).is_some_and(|d| d.role == Role::Node);
    let mut records = PibSuspectStore::new(pib_dir).records();
    records.retain(|(key, rec)| node(key) && rec.at_ms < lost_at);
    records.sort_by_key(|(_, rec)| rec.at_ms);
    let stored = ndn_cert::read_stored_versions(pib_dir, ns).unwrap_or_default();
    let stored = stored.into_iter().filter_map(|(path, read)| {
        let before = super::stood::written_ms(&path).is_some_and(|at| at < lost_at);
        Some((!before, read.ok()?.0))
    });
    let mut stored: Vec<_> = stored.collect();
    stored.sort_by_key(|(since, _)| *since);
    let versions = stored.iter().map(|(_, ctx)| ctx).chain([held]);
    let recorded = records.into_iter().map(|(key, rec)| (key, rec.key_digest));
    // What was known before the loss first: whoever has the lost computer can make as many as he
    // likes, and a version is one packet.
    let mut hubs: Vec<OtherDevice> = Vec::new();
    let mut left = BTreeSet::new();
    for (key, digest) in recorded.chain(versions.flat_map(|ctx| advertised(ctx, &certs))) {
        if !to_name(&key) || hubs.iter().any(|h| h.key == key) {
            continue;
        }
        if hubs.len() == HUBS_NAMED_MAX {
            left.insert(key);
            continue;
        }
        hubs.push(OtherDevice {
            key,
            digest,
            lost_at: Some(lost_at),
        });
    }
    if !left.is_empty() {
        tracing::warn!(target: "security", namespace = %ns, left = left.len(), "more Hubs are known than a version names: these end with their CA alone");
    }
    hubs
}

/// The newest version of `namespace` up to `newest` stored at `pib_dir` before `lost_at` (ms since the
/// Unix epoch), and the keys verified here by then; `None` on a computer that had none.
pub(super) fn before(
    pib_dir: &Path,
    namespace: &Name,
    newest: u64,
    lost_at: u64,
) -> Result<Option<(SignedTrustContext, Vec<Name>)>, RootError> {
    let stored = ndn_cert::read_stored_versions(pib_dir, namespace)?;
    let version = (stored.into_iter())
        .filter(|(path, _)| super::stood::written_ms(path).is_some_and(|at| at < lost_at))
        .filter_map(|(_, read)| Some(read.ok()?.0))
        .filter(|ctx| ctx.version() <= newest)
        .max_by_key(SignedTrustContext::version);
    let mut records = PibSuspectStore::new(pib_dir).records();
    records.retain(|(_, rec)| rec.at_ms < lost_at);
    let keys = records.into_iter().map(|(key, _)| key).collect();
    Ok(version.map(|version| (version, keys)))
}

/// Which public key each of `keys`, of the lost root device, had, as far as a word on it can be
/// gone by: a digest that isn't hers ends a key nobody has, and says no time for hers. First what
/// the kit's own copy says: nobody else writes that. Then what this device verified before
/// `lost_at`, where that was one public key: it may have met only the thief's. Then the oldest
/// version on the line that leads to `held`, unless one stored beside that line says another.
///
/// Of [`LOST_KEYS_MAX`] keys at most, those first that the kit's copy or a version stored before
/// the loss names as the root device's, then those the oldest version names: whoever had the root
/// can name as many as he likes in `held`, in any order and with digests, and a cut with one is
/// never left out for size.
pub(super) async fn root_device_digests(
    pib_dir: &Path,
    held: &SignedTrustContext,
    kit: Option<&ndn_cert::FileKit>,
    lost_at: u64,
    keys: &[Name],
) -> RootDeviceKeys {
    let copy = kit.iter().flat_map(|kit| &kit.public.lineage);
    let copy = copy.filter_map(|data| Some(ndn_cert::open_signed_context(data).ok()?.0));
    let mut copy: Vec<_> = copy.collect();
    copy.sort_by_key(SignedTrustContext::version);
    let records = PibSuspectStore::new(pib_dir).records();
    let stored = ndn_cert::read_stored_versions(pib_dir, held.namespace()).unwrap_or_default();
    let mut from_before: BTreeSet<Name> = BTreeSet::new();
    let mut names = |ctx: &SignedTrustContext| {
        from_before.extend(ctx.keys_with_role(KeyRole::ROOT_DEVICE).cloned());
    };
    copy.iter().for_each(&mut names);
    let stored = stored.into_iter().filter_map(|(path, read)| {
        let (ctx, data) = read.ok()?;
        if super::stood::written_ms(&path).is_some_and(|at| at < lost_at) {
            names(&ctx);
        }
        Some((ctx, data))
    });
    let stored: Vec<_> = stored.collect();
    let first_named = |key: &Name| {
        let mut stored = stored.iter();
        stored.position(|(ctx, _)| ctx.has_key_role(key, KeyRole::ROOT_DEVICE))
    };
    let mut keys: Vec<&Name> = keys.iter().collect();
    keys.sort_by_cached_key(|key| {
        let oldest = first_named(key).unwrap_or(usize::MAX);
        (!from_before.contains(*key), oldest)
    });
    keys.truncate(LOST_KEYS_MAX);
    // Backwards from `held`: each the one the next follows.
    let (mut line, mut beside) = (vec![held], Vec::new());
    let mut after = (stored.iter())
        .find(|(ctx, _)| ctx.version() == held.version())
        .map(|(_, data)| data);
    for (ctx, data) in stored.iter().rev() {
        if ctx.version() >= held.version() {
            continue;
        }
        let follows = match after {
            Some(after) => ndn_cert::open_context_by_hand(ctx, after).await.is_ok(),
            None => false,
        };
        if follows {
            line.push(ctx);
            after = Some(data);
        } else {
            beside.push(ctx);
        }
    }
    let mut known = RootDeviceKeys::default();
    for key in keys {
        let kits = copy.iter().find_map(|ctx| ctx.key_digest(key));
        let seen: BTreeSet<[u8; 32]> = (records.iter())
            .filter(|(k, rec)| k == key && rec.at_ms < lost_at)
            .map(|(_, rec)| rec.key_digest)
            .collect();
        let seen = seen.first().copied().filter(|_| seen.len() == 1);
        if kits.is_some() && seen.is_some() && kits != seen {
            tracing::warn!(target: "security", %key, "the recovery kit says another public key for this key than this device had verified: the kit's counts");
            known.otherwise.push(key.clone());
        }
        let of_line = line.iter().rev().find_map(|ctx| ctx.key_digest(key));
        let agreed = |digest: &[u8; 32]| {
            let mut said = beside.iter().filter_map(|ctx| ctx.key_digest(key));
            said.all(|other| other == *digest)
        };
        if let Some(digest) = kits.or(seen).or(of_line.filter(agreed)) {
            known.digests.push((key.clone(), digest));
        }
    }
    known
}

/// How many keys of the lost root device a recovery looks for the public key of: an honest version
/// names two.
const LOST_KEYS_MAX: usize = 16;

/// [`root_device_digests`] as far as they are known.
#[derive(Default)]
pub(super) struct RootDeviceKeys {
    pub(super) digests: Vec<(Name, [u8; 32])>,
    /// The keys the kit and this device know another public key of.
    pub(super) otherwise: Vec<Name>,
}

/// What the kit's own copy and the versions of `namespace` stored at `pib_dir` before `newest` have.
pub(super) fn earlier(
    pib_dir: &Path,
    namespace: &Name,
    newest: u64,
    kit: Option<&ndn_cert::FileKit>,
) -> ndn_cert::Earlier {
    let copy = kit.and_then(|kit| kit.public.lineage.last());
    let copy = copy.and_then(|data| Some(ndn_cert::open_signed_context(data).ok()?.0));
    // It is the version recovered from, where nothing else answered.
    let copy = copy.filter(|ctx| ctx.version() <= newest);
    let stored = ndn_cert::read_stored_versions(pib_dir, namespace).unwrap_or_default();
    let stored = stored
        .into_iter()
        .filter_map(|(_, read)| Some(read.ok()?.0));
    let mut stored: Vec<_> = stored.filter(|ctx| ctx.version() < newest).collect();
    stored.sort_by_key(SignedTrustContext::version);
    let mut earlier = ndn_cert::Earlier::default();
    if let Some(copy) = &copy {
        let named = copy.key_roles().iter().map(|(_, name)| name.clone());
        earlier.in_kit = copy.revocations().to_vec();
        earlier.in_kit.extend(named);
        let anchors = copy.anchors().iter();
        let anchors = anchors.map(|a| ndn_security::cert_name::key_name_of(a.key()));
        earlier.in_kit.extend(anchors);
    }
    for version in copy.iter().chain(&stored) {
        for relay in version.relays() {
            if !earlier.relays.contains(&relay.device) {
                earlier.relays.push(relay.device.clone());
            }
        }
        for key in version.revocations() {
            if !earlier.revoked.contains(key) {
                earlier.revoked.push(key.clone());
            }
        }
    }
    earlier
}

/// The devices of `namespace` that a recovery on this device (the PIB at `pib_dir`, used by
/// `device`) may certify again when the old root device was lost at `lost_at` (ms since the Unix
/// epoch), in the order of their names. None on a computer that has no record of its own, such as
/// an empty one: what it knows came from whoever answered.
///
/// Tell the person what ticking a wrong one costs: a thief who has it stays in. Tick none
/// beforehand.
pub async fn offered(
    device: &dyn RunningDevice,
    pib_dir: &Path,
    namespace: &Name,
    lost_at: u64,
) -> Result<Vec<InHand>, RootError> {
    let versions = ndn_cert::read_stored_versions(pib_dir, namespace)?;
    let mut contexts = Vec::with_capacity(versions.len());
    for (path, read) in versions {
        // One that can't be read may be the one that removed a device.
        let (ctx, _) = read.map_err(|e| {
            RootError::new(
                code::HELD_CONTEXT_INVALID,
                "a stored version of the trust context can't be read, so which devices were \
                 removed isn't known",
            )
            .with("namespace", namespace)
            .with("path", path.display())
            .with("error", e)
        })?;
        contexts.push((ctx, super::stood::written_ms(&path)));
    }
    if contexts.is_empty() {
        return Ok(Vec::new());
    }
    // A device is told by its label, whatever its role: a second "phone" beside the first is
    // what a thief would make.
    let label = |key: &Name| Some(parse_device_key(namespace, key)?.device.to_lowercase());
    let mut seen: BTreeMap<Name, Seen> = BTreeMap::new();
    let own_record = PibSuspectStore::new(pib_dir);
    for (key, rec) in own_record.records() {
        if label(&key).is_none() {
            continue;
        }
        let of = seen.entry(key).or_insert(Seen {
            digests: BTreeSet::new(),
            first_ms: rec.at_ms,
            last_ms: rec.at_ms,
        });
        of.digests.insert(rec.key_digest);
        of.first_ms = of.first_ms.min(rec.at_ms);
        of.last_ms = of.last_ms.max(rec.at_ms);
    }
    let certs = certificates(device, pib_dir, namespace).await?;
    for (ctx, stored) in &contexts {
        let Some(at) = *stored else {
            continue;
        };
        for (key, digest) in advertised(ctx, &certs) {
            let of = seen.entry(key).or_insert(Seen {
                digests: BTreeSet::new(),
                first_ms: at,
                last_ms: at,
            });
            of.digests.insert(digest);
            of.first_ms = of.first_ms.min(at);
        }
    }
    let mut out_of_it: BTreeSet<String> = BTreeSet::new();
    let own = ndn_cert::own_device_keys(&open_pib(pib_dir, None)?, namespace)?;
    out_of_it.extend(own.iter().filter_map(label));
    for (ctx, _) in &contexts {
        let lost = ctx.keys_with_role(KeyRole::ROOT_DEVICE);
        out_of_it.extend(lost.filter_map(label));
        // A key or a certificate of it, or all of the device.
        for revoked in ctx.revocations() {
            // A thief's: it says nothing of a device.
            if !ndn_cert::revokes_a_key(namespace, revoked) {
                continue;
            }
            let of = |key: &&Name| key.has_prefix(revoked);
            out_of_it.extend(seen.keys().filter(of).filter_map(label));
            out_of_it.extend(label(revoked));
        }
    }
    let marks = own_record.marks().map_err(|e| {
        let why = "which devices are marked as lost can't be read";
        RootError::new(code::PIB_UNREADABLE, why).with("error", e.why)
    })?;
    for mark in marks {
        out_of_it.extend(label(&mark.key));
        let same = |s: &Seen| s.digests.iter().any(|d| mark.public_keys.contains(d));
        let of = seen.iter().filter(|(_, s)| same(s)).map(|(key, _)| key);
        out_of_it.extend(of.filter_map(label));
    }
    let mut keys_of: BTreeMap<String, BTreeSet<(Name, [u8; 32])>> = BTreeMap::new();
    let certified = certs.iter().map(|c| {
        let key = c.key_name();
        (key, public_key_digest(&c.public_key))
    });
    let recorded = (seen.iter()).flat_map(|(k, s)| s.digests.iter().map(|d| (k.clone(), *d)));
    for (key, digest) in certified.chain(recorded) {
        if let Some(of) = label(&key) {
            keys_of.entry(of).or_default().insert((key, digest));
        }
    }

    let mut offered = Vec::new();
    for (key, seen) in seen {
        let Some(role) = parse_device_key(namespace, &key).map(|d| d.role) else {
            continue;
        };
        let of = label(&key).expect("a device's");
        let one = keys_of[&of].len() == 1 && !out_of_it.contains(&of);
        let its = matches!(role, Role::Admin | Role::Member | Role::Node);
        if !one || !its || seen.first_ms >= lost_at {
            continue;
        }
        // Whoever gave it: it is the only one known, and has the digest of what was verified here.
        let Some(cert) = certs.iter().find(|c| c.key_name() == key) else {
            tracing::info!(target: "security", %key, "this device isn't offered to be certified again: its public key isn't here");
            continue;
        };
        offered.push(InHand {
            key,
            public_key: cert.public_key.clone(),
            role,
            first_seen_ms: seen.first_ms,
            last_seen_ms: seen.last_ms,
        });
    }
    Ok(offered)
}

/// Those of `offered` whose keys the person ticked; refused if one of them isn't offered.
pub(super) fn ticked(offered: Vec<InHand>, keys: &[Name]) -> Result<Vec<InHand>, RootError> {
    if let Some(key) = keys.iter().find(|k| !offered.iter().any(|o| o.key == **k)) {
        return Err(RootError::new(
            code::DEVICE_NOT_OFFERED,
            "this device can't be certified again by the recovery: this computer has nothing of \
             its own by which to tell it from one a thief made. Recover without it, then let it \
             in from there",
        )
        .with("key", key));
    }
    let mut offered = offered;
    offered.retain(|o| keys.contains(&o.key));
    Ok(offered)
}

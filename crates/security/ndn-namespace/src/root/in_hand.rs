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

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use bytes::Bytes;
use ndn_cert::report::code;
use ndn_cert::roles::{Role, parse_device_key};
use ndn_packet::Name;
use ndn_security::{KeyRole, public_key_digest};

use super::device::RunningDevice;
use super::{RootError, open_pib};
use crate::PibSuspectStore;

/// A device a recovery may certify again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InHand {
    /// Its key, as it is named now and stays.
    pub key: Name,
    pub public_key: Bytes,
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
        contexts.push(ctx);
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
    let mut out_of_it: BTreeSet<String> = BTreeSet::new();
    let own = ndn_cert::own_device_keys(&open_pib(pib_dir, None)?, namespace)?;
    out_of_it.extend(own.iter().filter_map(label));
    for ctx in &contexts {
        let lost = ctx.keys_with_role(KeyRole::ROOT_DEVICE);
        out_of_it.extend(lost.filter_map(label));
        // A key or a certificate of it, or all of the device.
        for revoked in ctx.revocations() {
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
    let mut certs = super::enc::recorded_certs(pib_dir, namespace);
    certs.extend(device.device_certificates(namespace).await?);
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
        let role = parse_device_key(namespace, &key).map(|d| d.role);
        let of = label(&key).expect("a device's");
        let one = keys_of[&of].len() == 1 && !out_of_it.contains(&of);
        let its = matches!(role, Some(Role::Admin | Role::Member | Role::Node));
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

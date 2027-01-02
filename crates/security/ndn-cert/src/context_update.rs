//! Changing a trust context after it was adopted.
//!
//! - **Bump** ([`bump_context_revoking`], root device only): version `N+1` of
//!   the held context with keys added to its revocation list — and, for one
//!   of them, its revocation cut ([`check_cut`]) — signed by an
//!   anchor key of the held version — the namespace root, unlocked from its
//!   root store ([`crate::root_store`]). Nothing else changes: anchors,
//!   schema, CA endpoints, earlier revocations and their cuts are carried
//!   over verbatim.
//! - **Re-admission** ([`bump_context_readmitting`], root device only):
//!   version `N+1` adding exact packets (full names, ending in their
//!   implicit digest) to the cut of a revoked key ([`readmissions_to_add`]);
//!   everything else carried over verbatim.
//! - **Schema update** ([`bump_context_schema`], root device only): version
//!   `N+1` carrying a new schema (for a namespace made by `ndn-fwd init`, the
//!   current generated one, [`crate::roles::namespace_schema`]) and the
//!   enrollment hint of the policy the namespace's CA enforces, and the link
//!   policy `[ca]` states, else the held one; everything
//!   else is carried over verbatim. This is how a namespace made before a
//!   rule existed gets it (the `#deny` and `#pending` rules of enrollment by
//!   approval), without being initialized again. It is its own operator
//!   action, never a side effect of another bump: a revocation or a recovery
//!   kit must not change what devices may sign, and the operator sees which
//!   rules a schema update adds and removes before the root signs it. A
//!   schema update never narrows what devices may do silently
//!   ([`schema_change`]): every grant of the held schema — an LVS rule's
//!   data pattern with each of its signers, a native rule — must still be
//!   granted, word for word, by the new one, or the update is refused unless
//!   the caller consents to narrowing. Regenerating the generated schema of a
//!   namespace made by an earlier `ndn-fwd init` only adds rules; it narrows
//!   when the held schema is not the generated one — a custom schema signed
//!   in with `ndn-trust-context`, or the key-name schema of the earliest
//!   releases, whose rules read differently even where they grant the same —
//!   and is then refused until the operator has read the rules it drops.
//!   A link policy is held to the same rule: the update is refused unless
//!   the caller consents when a role that could link no longer can, a relay
//!   role is removed, or enrollment links are turned off.
//!   The new version is schema-authoritative, as the generated schema
//!   requires (its cross-identity grants are what the hierarchy floor
//!   forbids).
//! - **Refresh** ([`refresh_context`], every node): ask the namespace for its
//!   newest version by name (RDR metadata, the publication of
//!   `docs/wiki/src/reference/trust-context-publication.md`) and, if it is
//!   newer than the held one, fetch it and adopt it only under the
//!   **continuity rule** ([`open_context_update`]): signed by a key that is an
//!   anchor of the version held now — never merely by an anchor the update
//!   lists itself — and strictly newer. A refused or failed refresh changes
//!   nothing: the held version stays in force.
//! - **Catch-up** ([`follow_versions`]): when the newest version is not
//!   signed by an anchor of the held one — a recovery kit installed a new
//!   root in a version this node missed — the versions in between are
//!   fetched by exact name, oldest first, and each must be signed by an
//!   anchor of the one before it. Every node keeps and serves each version
//!   it held ([`crate::context_store`]), so the chain of signed versions, not
//!   the timing of refreshes, carries a node from any version it held to the
//!   newest. Bounded by [`MAX_CATCH_UP_VERSIONS`], [`MAX_CATCH_UP_MISSES`]
//!   and [`MAX_CATCH_UP_TIME`];
//!   the fetches hold no lock — the newest is adopted only if the version
//!   it was checked against is still held ([`Keyring::adopt_update_from`]).
//!
//! See `docs/wiki/src/reference/revocation.md` and
//! `docs/wiki/src/reference/context-updates.md`.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::ops::RangeInclusive;
use std::sync::Arc;

use bytes::Bytes;
use ndn_packet::{Data, Name, NameComponent, tlv_type};
use ndn_security::self_certifying::{Genesis, GenesisError, self_certifying_digest};
use ndn_security::{
    AdvertisedRelay, Certificate, EnrollmentHint, Keyring, LinkPolicy, LvsModel, OpenContextError,
    RevocationCut, SchemaBlob, SchemaFormat, SchemaRule, ScopedContext, SignedTrustContext,
    SignedTrustContextError, Signer, Validator,
};

use crate::client::CaExchange;
use crate::error::CertError;
use crate::onboarding::{
    AdoptError, CONTEXT_EXPECTATION_TTL, FetchContextError, LinkAdoption, adopt_checked,
    fetch_context_pointer, fetch_versioned_context, rdr_prefix, refused,
};

// ── Bump (root device) ─────────────────────────────────────────────────────

/// The key name `name` designates for revocation: `/<id>/KEY/<k>` for a key
/// name or for any certificate name under it (`/<id>/KEY/<k>/<issuer>/<v>`);
/// `None` when `name` names no key (an identity `/<id>`). Revoking the key
/// name covers every certificate of that key
/// ([`SignedTrustContext::is_revoked`]).
pub fn key_name_of(name: &Name) -> Option<Name> {
    let key = NameComponent::generic(Bytes::from_static(b"KEY"));
    let comps = name.components();
    let at = comps
        .iter()
        .enumerate()
        .rev()
        .find(|(i, c)| **c == key && i + 1 < comps.len())
        .map(|(i, _)| i)?;
    Some(Name::from_components(comps[..at + 2].iter().cloned()))
}

/// The certificates `ctx` lists for other keys under the name of a recovery kit it has, by their
/// names. A kit's name is made of its public key, so whoever had the root put them there: tell the
/// person. Each can sign versions and certify devices like a kit until the next version, which is
/// made without them.
pub fn keys_under_kits_names(ctx: &SignedTrustContext) -> Vec<Name> {
    let ns = ctx.namespace();
    let of_its_key = |cert: &Certificate| crate::recovery_key_name(ns, &cert.public_key);
    let a_kit = |key: &Name| ctx.has_key_role(key, ndn_security::KeyRole::RECOVERY_ANCHOR);
    let kits: Vec<Name> = (ctx.anchors().iter())
        .map(|a| (a.value().key_name(), of_its_key(a.value())))
        .filter(|(key, own)| key == own && a_kit(key))
        .map(|(key, _)| key)
        .collect();
    let mut others: Vec<Name> = (ctx.anchors().iter())
        .filter(|a| a_kit(&a.value().key_name()))
        .filter(|a| {
            let mut above = kits.iter().filter(|kit| a.key().has_prefix(kit));
            above.any(|kit| of_its_key(a.value()) != *kit)
        })
        .map(|a| Name::clone(a.key()))
        .collect();
    others.sort();
    others
}

/// The content of `held`, which verified, as version `version`: what the next version is made
/// from. Without other keys under a kit's name ([`keys_under_kits_names`]) and with prior
/// version co-signatures cleared.
pub(crate) fn next_of(
    held: &Data,
    version: u64,
) -> Result<SignedTrustContext, SignedTrustContextError> {
    let content = held.content().map(|c| c.as_ref()).unwrap_or_default();
    let next = SignedTrustContext::decode_content(content, version)?.clear_cosignatures();
    for name in keys_under_kits_names(&next) {
        tracing::warn!(target: "security", namespace = %next.namespace(), %name, "another key is listed under the name of a recovery kit: whoever had the root put it there, and the next version is made without it");
        next.anchors().remove(&name);
    }
    Ok(next)
}

/// The data-layer log of the device the key `key` (`<device>/KEY/<k>`)
/// belongs to: `<device>/32=log`. Every packet a revocation cut or a
/// re-admission names is under it (log entries `<device>/32=log/<C>/seq=<n>`
/// and snapshots `<device>/32=log/seq=<n>`); every other packet the key
/// signed stays refused once it is revoked.
pub fn device_log_of(key: &Name) -> Name {
    let comps = key.components();
    let device = &comps[..comps.len().saturating_sub(2)];
    Name::from_components(device.iter().cloned())
        .append_component(NameComponent::keyword(Bytes::from_static(b"log")))
}

/// A full name — one whose last component is an implicit SHA-256 digest
/// (32 octets) — as the packet's name and its digest; `None` for any other
/// name.
pub fn split_full_name(name: &Name) -> Option<(Name, [u8; 32])> {
    let (last, packet) = name.components().split_last()?;
    if last.typ != tlv_type::IMPLICIT_SHA256 {
        return None;
    }
    let digest: [u8; 32] = last.value.as_ref().try_into().ok()?;
    Some((Name::from_components(packet.iter().cloned()), digest))
}

/// Why [`bump_context_revoking`], [`bump_context_readmitting`] or
/// [`bump_context_schema`] made no new version.
#[derive(Debug, thiserror::Error)]
pub enum BumpError {
    #[error("the held context is not a valid signed trust context: {0}")]
    Unreadable(#[from] OpenContextError),
    #[error(
        "{key} is not an anchor of the held trust context of {namespace} (v{version}), so it \
         cannot sign its next version: only the namespace root signs it — run this on the \
         root device (where `ndn-fwd init --namespace {namespace}` ran)"
    )]
    NotAnAnchor {
        key: String,
        namespace: String,
        version: u64,
    },
    #[error("{name} is not a key name (<identity>/KEY/<key-id>) under {namespace}")]
    NotAKeyOfNamespace { name: String, namespace: String },
    #[error(
        "refusing to revoke {name}: it covers the namespace root {anchor}, and every key of \
         {namespace} chains to it (replacing the root is root rotation, not a revocation)"
    )]
    CoversRoot {
        name: String,
        anchor: String,
        namespace: String,
    },
    #[error("context version {0} cannot be bumped")]
    VersionExhausted(u64),
    #[error(
        "the revocation cut is for {key}, which this version does not revoke (it revokes {}): a \
         cut is added in the version that revokes its key — pass the cut of one of those keys, \
         or revoke {key} itself with it",
        .revoking.join(", ")
    )]
    CutOtherKey {
        key: String,
        /// The keys the version revokes.
        revoking: Vec<String>,
    },
    #[error(
        "{key} is revoked already in v{version} of {namespace}: a cut is added only in the \
         version that revokes its key, and never changes afterwards (it would accept packets \
         every holder refused). Re-admit single packets of it by their full names \
         (`ndn-fwd readmit {key} <full-name>`) if it has a cut; without one, its device \
         publishes again under a new key"
    )]
    CutAfterRevocation {
        key: String,
        namespace: String,
        version: u64,
    },
    #[error(
        "the revocation cut of {key} names {name}, which is not in the key's device log {log}: \
         a cut accepts only log entries its device published (`<device>/32=log/...`), and by \
         exact full name only the namespace's `32=pol` and `32=acl` versions; make the \
         cut again from what the device holds verified (the data layer's `cut` of the key)"
    )]
    CutOutsideLog {
        key: String,
        name: String,
        log: String,
    },
    #[error(
        "the revocation cut of {key} lists sequence-number ranges but no cut manifest: a range \
         names entries, not their bytes, so a thief could put other bytes at an accepted name. \
         Make the cut again with a current data layer (its `cut` writes the manifest of every \
         entry the ranges accept, with their digests)"
    )]
    CutWithoutManifest { key: String },
    #[error(
        "the revocation cut of {key} carries no key digest (CutKeyDigest): a new cut must name \
         the public key that signed the entries it accepts, so no other key certified under the \
         same name is ever excused by it. Make the cut again with a current data layer"
    )]
    CutWithoutKeyDigest { key: String },
    #[error("two revocation cuts are given for {key}: give one cut per key")]
    DuplicateCut { key: String },
    #[error(
        "v{version} of {namespace} holds a revocation cut for {key}, which no revocation names: \
         an honest root never signs one (a cut comes only with its key's revocation), so it may \
         have been planted. Revoking {key} now would let that cut decide which of its packets \
         stay accepted — give {key}'s cut made from what this device holds verified (`--cut \
         <file>`, the data layer's `cut` of the key)"
    )]
    OrphanCut {
        key: String,
        namespace: String,
        version: u64,
    },
    #[error(
        "the cut file of {key} records no time bound: the device that wrote it did not say \
         which entries it held before the key was lost, so it may accept what a thief wrote. \
         Write the cut again with the loss time (the data layer's `cut {key} <file> \
         --held-before <when>`)"
    )]
    CutUnbounded { key: String },
    #[error(
        "the cut file of {key} keeps entries first verified up to {held_before} ms since the \
         epoch, later than the loss time given ({lost} ms): entries a thief wrote after the loss \
         could be in it. Write the cut again with `--held-before` at or before the loss time"
    )]
    CutAfterLoss {
        key: String,
        held_before: u64,
        lost: u64,
    },
    #[error(
        "the cut file of {key} does not carry its cut manifest ({reason}): the root publishes \
         the manifest with the version, so readers can check the bytes of every entry the cut \
         accepts. Write the cut file again with the data layer's `cut`"
    )]
    CutManifestIncomplete { key: String, reason: String },
    #[error(
        "{key} is not revoked in v{version} of {namespace}, so it has no cut to re-admit packets \
         into: revoke it with a cut first (`ndn-fwd revoke {key} --cut <file>`)"
    )]
    ReadmitNoCut {
        key: String,
        namespace: String,
        version: u64,
    },
    #[error(
        "{key} is revoked without a cut in v{version} of {namespace}: every packet it signed is \
         refused, and a cut is added only with the revocation of its key, so nothing of it can \
         be re-admitted. Its device publishes the data again under a new key"
    )]
    ReadmitRevokedWithoutCut {
        key: String,
        namespace: String,
        version: u64,
    },
    #[error(
        "{name} is not a full name: a re-admission names one exact packet, so the name must end \
         in the packet's implicit SHA-256 digest component (32 octets) — give the full name the \
         refusal of that packet reported"
    )]
    ReadmitNotFullName { key: String, name: String },
    #[error(
        "{name} is not a packet of {key}'s device log {log}: a key's cut re-admits only log \
         entries of its own device (`<device>/32=log/...`); re-admit it with the cut of the key \
         that signed it"
    )]
    ReadmitOutsideLog {
        key: String,
        name: String,
        log: String,
    },
    #[error(
        "refusing to narrow what devices of {namespace} may do: the new schema drops {} rule(s) \
         the held version (v{version}) grants — {}. A device relying on one would be refused \
         once its node holds the new version. If dropping them is intended (a custom schema \
         this replaces, a rule withdrawn on purpose), sign the update with consent to narrow \
         (`ndn-fwd schema update --accept-narrowing`); otherwise keep v{version}",
        .removed.len(),
        .removed.join("; ")
    )]
    Narrowing {
        namespace: String,
        version: u64,
        /// The held schema's rules the new one no longer grants.
        removed: Vec<String>,
    },
    #[error(
        "refusing to narrow which devices of {namespace} may link: the new link policy ({after}) \
         takes away what the held version (v{version}, {before}) allows — {}. A device relying \
         on it would lose its links once its node holds the new version. If that is intended, \
         sign the update with consent to narrow (`ndn-fwd schema update --accept-narrowing`); \
         otherwise set [ca] link_roles / relay_roles / enrollment_links / direct_paths / \
         direct_pairs to the held policy or remove them",
        .narrowed.join("; ")
    )]
    LinkNarrowing {
        namespace: String,
        version: u64,
        before: String,
        after: String,
        /// What devices could do under the held policy and no longer can.
        narrowed: Vec<String>,
    },
    #[error(
        "refusing to narrow the relays {namespace} advertises: the new version drops what the \
         held version (v{version}) advertises — {}. A device using that relay would lose it \
         once it holds the new version. If that is intended, sign the update with consent to \
         narrow (`ndn-fwd schema update --accept-narrowing`); otherwise keep the held relays as \
         [[ca.relay]] entries, or remove every [[ca.relay]] entry to carry them",
        .dropped.join("; ")
    )]
    RelayNarrowing {
        namespace: String,
        version: u64,
        /// The relays of the held version the new one no longer advertises.
        dropped: Vec<String>,
    },
    #[error(
        "v{version} of {namespace} lists a person encryption key (KeyRole 3), and {why}: every \
         version that revokes a device key, the escrow key or the encryption key rotates the \
         encryption key in that same version, so a revoked device cannot open what is sealed \
         afterwards. Make and certify a new key on the root device and pass its rotation \
         (`EncRotation`, retiring the listed key) with this version"
    )]
    EncRotationRequired {
        namespace: String,
        version: u64,
        /// What the version does without the rotation it needs.
        why: String,
    },
    #[error("delegated admin operation refused: {0}")]
    DelegatedAdmin(String),
    #[error("the schema cannot be read: {0}")]
    Schema(String),
    #[error("signing the new version: {0}")]
    Sign(#[from] SignedTrustContextError),
}

/// A new version of a context, signed and ready to adopt, store and publish.
#[derive(Debug)]
pub struct ContextBump {
    pub context: SignedTrustContext,
    /// Its signed Data at `/<ns>/32=trust-context/v=<N+1>`.
    pub data: Data,
    /// The revocation entries this version adds: the keys revoked, or the
    /// keys another root operation ended in it ([`KeysToEnd`]).
    pub added: Vec<Name>,
}

/// Keys to end carried into the one version another root operation signs
/// (a re-admission, a schema or DataRequiresCut change, a recovery anchor
/// added or removed): each key revoked as [`bump_context_revoking`] revokes
/// it, with `cuts` beside them ([`check_cuts`]). Without keys nothing is
/// ended.
#[derive(Debug, Clone, Default)]
pub struct KeysToEnd {
    pub keys: Vec<Name>,
    pub cuts: Vec<RevocationCut>,
    /// The list of what stood before that the version names.
    pub stood: StoodList,
    /// The root device's keys and the digests of their public keys, which the
    /// version says ([`crate::root_device_digests`]). No version is signed
    /// for them alone, but by [`bump_context_naming_keys`].
    pub digests: Vec<(Name, [u8; 32])>,
}

/// The list of what stood before that a new version names
/// ([`ndn_security::stood`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum StoodList {
    /// The one of the version before; after a recovery, none.
    #[default]
    Carried,
    Named(Name),
    /// None any more.
    Gone,
}

impl StoodList {
    pub(crate) fn apply(
        &self,
        next: SignedTrustContext,
    ) -> Result<SignedTrustContext, SignedTrustContextError> {
        match self {
            Self::Carried => Ok(next),
            Self::Named(list) => next.with_stood_before(Some(list.clone())),
            Self::Gone => next.with_stood_before(None),
        }
    }
}

/// The keys of `revoke` a version after `ctx` adds to its revocations
/// ([`revocations_to_add`]), `cuts` checked against them ([`check_cuts`]).
fn revocations_with_cuts(
    ctx: &SignedTrustContext,
    revoke: &[Name],
    cuts: &[RevocationCut],
) -> Result<Vec<Name>, BumpError> {
    let added = revocations_to_add(ctx, revoke)?;
    check_cuts(ctx, &added, cuts)?;
    Ok(added)
}

/// The person encryption key a version lists in place of the one before
/// (trust-context.md §3.3.14, KeyRole 3): `new_key` (`<ns>/32=enc/KEY/<id>`,
/// made and certified by the root device) replaces the code-3 entry;
/// `retire` is the key the version before lists (`None` only when it lists
/// none: the first key, at `schema update`); `revoke` also puts `retire` in
/// the Revocation, without a cut (a device revoke, a recovery,
/// the escrow kit's end), else it is only retired.
/// `grant_set` is the new key's first grant set
/// (`<ns>/32=enc/32=grant/<kid of new_key>/32=set/v=<N>`), which the root
/// device signs at that version right after the version: the version names
/// it ([`KeyRole::GRANT_SET`](ndn_security::KeyRole::GRANT_SET)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncRotation {
    pub new_key: Name,
    pub retire: Option<Name>,
    pub revoke: bool,
    pub grant_set: Name,
}

/// `next` naming `set` as the grant set current at its signing
/// ([`KeyRole::GRANT_SET`](ndn_security::KeyRole::GRANT_SET)), in place of
/// any it named: refused (why) unless `set` is a grant set
/// `<ns>/32=enc/32=grant/<kid>/32=set/v=<N>` of the person key `next`
/// lists.
pub(crate) fn with_grant_set(
    next: SignedTrustContext,
    set: &Name,
) -> Result<SignedTrustContext, String> {
    use ndn_security::KeyRole;
    let ns = next.namespace().clone();
    let Some(key) = next.keys_with_role(KeyRole::PERSON_ENCRYPTION).next() else {
        return Err(format!(
            "{ns}'s version lists no person encryption key, so it names no grant set ({set})"
        ));
    };
    let of_key = crate::enc_material(&ns, set) == Some(crate::EncMaterial::GrantSet)
        && set.components().get(ns.len() + 2) == key.components().last();
    if !of_key {
        return Err(format!(
            "{set} is not a grant set {ns}/32=enc/32=grant/<kid>/32=set/v=<N> of the listed key \
             {key}"
        ));
    }
    Ok(next
        .without_key_roles(|role, _| role == KeyRole::GRANT_SET)
        .with_key_role(KeyRole::GRANT_SET, set.clone()))
}

/// `next` (the version after `ctx`) revoking `added` with `cuts` beside
/// them, orphan cuts of `ctx` ([`orphan_cuts`]) dropped when it revokes any,
/// and the person encryption key rotated by `enc`
/// ([`with_enc_rotation`]): the one way a version revokes keys, for
/// [`bump_context_revoking`] and for the keys to end every other root
/// operation carries ([`KeysToEnd`]).
pub(crate) fn with_revocations(
    ctx: &SignedTrustContext,
    next: SignedTrustContext,
    added: &[Name],
    cuts: &[RevocationCut],
    enc: Option<&EncRotation>,
) -> Result<SignedTrustContext, BumpError> {
    let mut next = next;
    if !added.is_empty() {
        let orphans = orphan_cuts(ctx);
        next = next.without_revocation_cuts(|c| orphans.contains(c.key()));
    }
    for name in added {
        next = next.with_revocation(name.clone());
    }
    for cut in cuts {
        next = next.with_revocation_cut(cut.clone());
    }
    with_enc_rotation(ctx, next, enc, false)
}

/// `next` with the person encryption key rotated by `enc`, enforcing
/// rule 5 of stage 1d from the two versions alone: when `ctx` lists a
/// code-3 key and `next` newly revokes a device key
/// (`<ns>/<role>/<device>/KEY/<k>`), the code-4 escrow key or the code-3
/// key, a rotation with `revoke` is required; a recovery version
/// (`recovery`) always rotates, revoking the old key. A
/// code-4 key `next` revokes loses its entry (escrow ends with its key). A
/// rotation must retire exactly the listed key and name a fresh
/// `<ns>/32=enc/KEY/<id>`.
pub(crate) fn with_enc_rotation(
    ctx: &SignedTrustContext,
    next: SignedTrustContext,
    enc: Option<&EncRotation>,
    recovery: bool,
) -> Result<SignedTrustContext, BumpError> {
    use ndn_security::KeyRole;
    let namespace = ctx.namespace();
    let listed: Vec<&Name> = ctx.keys_with_role(KeyRole::PERSON_ENCRYPTION).collect();
    let escrow: Vec<&Name> = ctx.keys_with_role(KeyRole::ESCROW).collect();
    let forcing: Vec<String> = next
        .revocations()
        .iter()
        .filter(|k| !ctx.is_revoked(k))
        .filter(|k| {
            crate::roles::parse_device_key(namespace, k).is_some()
                || listed.contains(k)
                || escrow.contains(k)
        })
        .map(Name::to_string)
        .collect();
    let mut next = next;
    if escrow.iter().any(|k| next.is_revoked(k)) {
        let ended: Vec<Name> = escrow
            .iter()
            .filter(|k| next.is_revoked(k))
            .map(|k| (*k).clone())
            .collect();
        next = next.without_key_roles(|role, key| role == KeyRole::ESCROW && ended.contains(key));
    }
    let refuse = |why: String| BumpError::EncRotationRequired {
        namespace: namespace.to_string(),
        version: ctx.version(),
        why,
    };
    let Some(rotation) = enc else {
        if listed.is_empty() {
            return Ok(next);
        }
        if recovery {
            return Err(refuse(
                "this recovery version does not rotate it (a recovery always revokes the \
                 old key)"
                    .into(),
            ));
        }
        if forcing.is_empty() {
            return Ok(next);
        }
        return Err(refuse(format!(
            "this version revokes {} without rotating it",
            forcing.join(", ")
        )));
    };
    if !listed.is_empty() && !rotation.revoke && (recovery || !forcing.is_empty()) {
        let what = match recovery {
            true => "this recovery".to_string(),
            false => format!("this version revokes {} and", forcing.join(", ")),
        };
        return Err(refuse(format!(
            "{what} must revoke the old key too (revoke = true), not retire it"
        )));
    }
    if listed.len() > 1 || rotation.retire.as_ref() != listed.first().copied() {
        return Err(refuse(format!(
            "the rotation retires {}, but the version before lists {}",
            rotation
                .retire
                .as_ref()
                .map_or("no key".to_string(), Name::to_string),
            if listed.is_empty() {
                "none".to_string()
            } else {
                listed
                    .iter()
                    .map(|k| k.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        )));
    }
    let new_key = &rotation.new_key;
    if !ndn_security::is_enc_key_name(namespace, new_key)
        || listed.contains(&new_key)
        || ctx.is_revoked(new_key)
    {
        return Err(refuse(format!(
            "the rotation's new key {new_key} is not a fresh {namespace}/32=enc/KEY/<id> name"
        )));
    }
    next = next
        .without_key_roles(|role, _| role == KeyRole::PERSON_ENCRYPTION)
        .with_key_role(KeyRole::PERSON_ENCRYPTION, new_key.clone());
    if rotation.revoke
        && let Some(old) = &rotation.retire
        && !next.is_revoked(old)
    {
        next = next.with_revocation(old.clone());
    }
    with_grant_set(next, &rotation.grant_set).map_err(refuse)
}

impl KeysToEnd {
    /// The keys a version after `ctx` ends: checked as
    /// [`bump_context_revoking`] checks its keys and cuts, before anything
    /// is signed.
    pub(crate) fn to_add(&self, ctx: &SignedTrustContext) -> Result<Vec<Name>, BumpError> {
        revocations_with_cuts(ctx, &self.keys, &self.cuts)
    }

    /// `next` ending `added` ([`Self::to_add`]) and rotating the person
    /// encryption key by `enc` ([`with_revocations`]).
    pub(crate) fn apply(
        &self,
        ctx: &SignedTrustContext,
        next: SignedTrustContext,
        added: &[Name],
        enc: Option<&EncRotation>,
    ) -> Result<SignedTrustContext, BumpError> {
        let cuts: &[RevocationCut] = if added.is_empty() { &[] } else { &self.cuts };
        let next = with_revocations(ctx, next, added, cuts, enc)?;
        let next = self.stood.apply(next)?;
        Ok(with_digests(next, &self.digests))
    }
}

fn with_digests(next: SignedTrustContext, digests: &[(Name, [u8; 32])]) -> SignedTrustContext {
    (digests.iter()).fold(next, |next, (key, digest)| {
        next.with_key_digest(key, *digest)
    })
}

/// Version `N+1` of the held context `held` that says the digests `digests`
/// of the root device's public keys ([`crate::root_device_digests`]) and is
/// otherwise the same, signed by `signer`, an anchor key of `held`; `None`
/// when `held` says them all.
pub async fn bump_context_naming_keys(
    signer: &dyn Signer,
    held: &Data,
    digests: &[(Name, [u8; 32])],
) -> Result<Option<ContextBump>, BumpError> {
    let (ctx, _signed_by) = SignedTrustContext::open_signed(held).await?;
    ensure_anchor(signer, &ctx)?;
    if (digests.iter()).all(|(key, digest)| ctx.key_digest(key) == Some(*digest)) {
        return Ok(None);
    }
    let next = with_digests(next_of(held, next_version(&ctx)?)?, digests);
    let data = next.sign_into_data_async(signer).await?;
    Ok(Some(ContextBump {
        context: next,
        data,
        added: Vec::new(),
    }))
}
/// The entries of `revoke` that a version after `ctx` would add to its
/// revocations — the ones `ctx` does not revoke already, each once; empty when
/// it revokes all of them. Refused when an entry is not a key name
/// ([`key_name_of`]) under the namespace — the escrow key the context lists
/// (KeyRole 4, `<ns>/32=enc/ESCROW/<id>`) excepted, so the escrow kit's end
/// revokes it — or is the key of one of its anchors.
/// Needs no key: a caller checks a revocation with it before unlocking the
/// root that signs it ([`bump_context_revoking`] applies the same checks).
pub fn revocations_to_add(
    ctx: &SignedTrustContext,
    revoke: &[Name],
) -> Result<Vec<Name>, BumpError> {
    let namespace = ctx.namespace();
    let mut added = Vec::new();
    for name in revoke {
        let escrow = ctx
            .keys_with_role(ndn_security::KeyRole::ESCROW)
            .any(|k| k == name);
        if !escrow && (!name.has_prefix(namespace) || key_name_of(name).as_ref() != Some(name)) {
            return Err(BumpError::NotAKeyOfNamespace {
                name: name.to_string(),
                namespace: namespace.to_string(),
            });
        }
        if let Some(anchor) = ctx.anchors().iter().find(|a| a.key().has_prefix(name)) {
            return Err(BumpError::CoversRoot {
                name: name.to_string(),
                anchor: anchor.key().to_string(),
                namespace: namespace.to_string(),
            });
        }
        if !ctx.is_revoked(name) && !added.contains(name) {
            added.push(name.clone());
        }
    }
    Ok(added)
}

/// Check the revocation cut `cut` against a version after `ctx` that adds
/// `adding` to its revocations ([`revocations_to_add`]): its key must be
/// one of `adding` (a cut comes with the revocation of exactly its key,
/// never after it), every name it lists (range prefixes, exact names, the
/// log prefix of each tip) must be in that key's device log
/// ([`device_log_of`]), it must name the public key that signed what it
/// accepts (CutKeyDigest), and a cut with ranges must carry its manifest
/// (CutManifest: the digest of every entry the ranges accept). A cut of
/// tips alone needs no manifest: a tip names the signed-region digest of
/// one entry per log, and the ends bind what lies below it by chain
/// ancestry. A cut that names nothing ([`RevocationCut::names_nothing`])
/// needs neither: it accepts nothing. Needs no key: a caller checks a cut with it before unlocking
/// the root ([`bump_context_revoking`] applies the same checks).
pub fn check_cut(
    ctx: &SignedTrustContext,
    adding: &[Name],
    cut: &RevocationCut,
) -> Result<(), BumpError> {
    let key = cut.key();
    if !adding.contains(key) {
        if ctx.is_revoked(key) {
            return Err(BumpError::CutAfterRevocation {
                key: key.to_string(),
                namespace: ctx.namespace().to_string(),
                version: ctx.version(),
            });
        }
        return Err(BumpError::CutOtherKey {
            key: key.to_string(),
            revoking: adding.iter().map(Name::to_string).collect(),
        });
    }
    check_cut_names(ctx.namespace(), cut)?;
    if cut.key_digest().is_none() && !cut.names_nothing() {
        return Err(BumpError::CutWithoutKeyDigest {
            key: key.to_string(),
        });
    }
    if !cut.ranges().is_empty() && cut.manifest().is_none() {
        return Err(BumpError::CutWithoutManifest {
            key: key.to_string(),
        });
    }
    Ok(())
}

/// The cuts of a version after `ctx` that adds `adding` to its revocations: `cuts`, saying of
/// every device key ([`crate::roles::parse_device_key`]) it newly revokes when it was lost
/// ([`RevocationCut::lost_at`]). A cut that says so already keeps its time, another gets
/// `lost_at`; a key without a cut gets one that names nothing, so accepts nothing, with the
/// digest of its public key where `digest_of` knows it. Every reader's data layer counts the
/// suspicion of the key's data from that time.
pub fn with_loss_times(
    ctx: &SignedTrustContext,
    adding: &[Name],
    mut cuts: Vec<RevocationCut>,
    lost_at: u64,
    digest_of: impl Fn(&Name) -> Option<[u8; 32]>,
) -> Vec<RevocationCut> {
    for key in adding {
        if ctx.is_revoked(key) || crate::roles::parse_device_key(ctx.namespace(), key).is_none() {
            continue;
        }
        let at = match cuts.iter().position(|c| c.key() == key) {
            Some(at) => at,
            None => {
                let mut cut = RevocationCut::new(key.clone());
                if let Some(digest) = digest_of(key) {
                    cut.set_key_digest(digest);
                }
                cuts.push(cut);
                cuts.len() - 1
            }
        };
        if cuts[at].lost_at().is_none() {
            cuts[at].set_lost_at(lost_at);
        }
    }
    cuts
}

/// Refuse `cut` unless every name it lists (range prefixes, exact names,
/// tip prefixes) is in its key's device log ([`device_log_of`]). An exact
/// name may also be a `pol` version of `namespace` (`<namespace>/32=pol/…`):
/// the policy owner's revoke flow lists its checkpoint versions there
/// (SHAPES-DATA-CORE §13.3 D3.9 step 4). Those are signed by unrevoked
/// keys, so the listing re-admits nothing the revoked key signed;
/// `ndn-policy` reads it as the hold's manifest. An exact name may also be
/// an `acl` version of `namespace` (`<namespace>/32=acl/…`, §13.4 RK6):
/// the owner's re-key lists the reader-list versions the revoked key signed
/// before the bound, by full name only (never a range or a tip), so they
/// still cross forwarders as content (D4.7). It puts none of them in force:
/// ndn-policy's K4 keeps a list version of a revoked key out of force, and
/// `recorded_kind` limits the listing to versions recorded before the bound.
pub(crate) fn check_cut_names(namespace: &Name, cut: &RevocationCut) -> Result<(), BumpError> {
    let key = cut.key();
    let log = device_log_of(key);
    let keyword = |kw: &'static [u8]| {
        namespace
            .clone()
            .append_component(NameComponent::keyword(Bytes::from_static(kw)))
    };
    let (pol, acl) = (keyword(b"pol"), keyword(b"acl"));
    let outside = |name: &Name| BumpError::CutOutsideLog {
        key: key.to_string(),
        name: name.to_string(),
        log: log.to_string(),
    };
    let prefixes = cut
        .ranges()
        .iter()
        .map(|r| &r.prefix)
        .chain(cut.tips().iter().map(|t| &t.prefix));
    for name in prefixes {
        if !name.has_prefix(&log) {
            return Err(outside(name));
        }
    }
    for name in cut.exact() {
        if !name.has_prefix(&log) && !name.has_prefix(&pol) && !name.has_prefix(&acl) {
            return Err(outside(name));
        }
    }
    Ok(())
}

/// The keys of the cuts `ctx` holds that no revocation of it names
/// (orphan cuts). An honest root never signs one — a cut is added only in
/// the version that revokes its key — so one may have been planted (by
/// whoever held a compromised root) to take effect the day its key is
/// revoked. Versions made from `ctx` do not carry them.
pub fn orphan_cuts(ctx: &SignedTrustContext) -> Vec<Name> {
    ctx.revocation_cuts()
        .iter()
        .filter(|c| !ctx.revocations().contains(c.key()))
        .map(|c| c.key().clone())
        .collect()
}

/// Check the cuts `cuts` of a version after `ctx` that adds `adding` to
/// its revocations: each as [`check_cut`] does, at most one per key; and a
/// key of `adding` that `ctx` holds an orphan cut for ([`orphan_cuts`])
/// must be given its cut here (the orphan is never what decides).
pub fn check_cuts(
    ctx: &SignedTrustContext,
    adding: &[Name],
    cuts: &[RevocationCut],
) -> Result<(), BumpError> {
    for (i, cut) in cuts.iter().enumerate() {
        if cuts[..i].iter().any(|c| c.key() == cut.key()) {
            return Err(BumpError::DuplicateCut {
                key: cut.key().to_string(),
            });
        }
        check_cut(ctx, adding, cut)?;
    }
    let orphans = orphan_cuts(ctx);
    if let Some(key) = adding
        .iter()
        .find(|k| orphans.contains(k) && !cuts.iter().any(|c| c.key() == *k))
    {
        return Err(BumpError::OrphanCut {
            key: key.to_string(),
            namespace: ctx.namespace().to_string(),
            version: ctx.version(),
        });
    }
    Ok(())
}

/// Version `N+1` of the held context `held` (its signed Data, version `N`)
/// with the key names `revoke` added to its revocations, and `cuts` beside
/// them ([`check_cuts`]: each the cut of one of the keys this version
/// adds), signed by `signer`
/// — the key of an anchor of `held` (the namespace root from its root store,
/// or any other anchor the held version lists), through its async signing
/// path, so hardware and custodian signers work. Every other field — the
/// cuts of earlier revocations too — is carried over verbatim, except
/// orphan cuts ([`orphan_cuts`]), which are dropped. The entries
/// are checked as [`revocations_to_add`] does;
/// ones already revoked are not repeated, and `Ok(None)` when all of them are
/// (no new version is needed, nothing is signed; a cut is then refused, as
/// its key is revoked already). `enc` rotates the person encryption key in
/// the same version ([`EncRotation`]); with a code-3 entry in `held`, a
/// version revoking a device, escrow or encryption key without one is
/// refused [`BumpError::EncRotationRequired`] — as by every other builder
/// that revokes or ends keys. Pure: nothing is adopted, stored or
/// published.
pub async fn bump_context_revoking(
    signer: &dyn Signer,
    held: &Data,
    revoke: &[Name],
    cuts: &[RevocationCut],
    enc: Option<&EncRotation>,
) -> Result<Option<ContextBump>, BumpError> {
    let ending = KeysToEnd {
        keys: revoke.to_vec(),
        cuts: cuts.to_vec(),
        ..KeysToEnd::default()
    };
    bump_context_ending(signer, held, &ending, enc).await
}

/// [`bump_context_revoking`] of the keys of `ending`, naming its list of what
/// stood before ([`KeysToEnd::stood`]) too: a version is signed when it adds
/// a key or names another list than `held`.
pub async fn bump_context_ending(
    signer: &dyn Signer,
    held: &Data,
    ending: &KeysToEnd,
    enc: Option<&EncRotation>,
) -> Result<Option<ContextBump>, BumpError> {
    let (ctx, _signed_by) = SignedTrustContext::open_signed(held).await?;
    let role = ensure_anchor_or_delegated_admin(signer, &ctx)?;

    let added = ending.to_add(&ctx)?;
    let relisted = match &ending.stood {
        StoodList::Carried => false,
        StoodList::Named(list) => ctx.stood_before() != Some(list),
        StoodList::Gone => ctx.stood_before().is_some(),
    };
    if added.is_empty() && !relisted {
        return Ok(None);
    }

    let next = next_of(held, next_version(&ctx)?)?;
    let next = match role {
        UpdateSignerRole::Anchor => ending.apply(&ctx, next, &added, enc)?,
        UpdateSignerRole::DelegatedAdmin => {
            if enc.is_some() {
                return Err(BumpError::DelegatedAdmin(
                    "a delegated admin cannot rotate the person encryption key; pass enc = None \
                     for emergency signing-key revocation"
                        .into(),
                ));
            }
            if relisted {
                return Err(BumpError::DelegatedAdmin(
                    "a delegated admin cannot modify the stood-before list".into(),
                ));
            }
            if !ending.digests.is_empty() {
                return Err(BumpError::DelegatedAdmin(
                    "a delegated admin cannot modify key digests".into(),
                ));
            }
            let mut next = next;
            if !added.is_empty() {
                let orphans = orphan_cuts(&ctx);
                next = next.without_revocation_cuts(|c| orphans.contains(c.key()));
            }
            for name in &added {
                next = next.with_revocation(name.clone());
            }
            for cut in &ending.cuts {
                next = next.with_revocation_cut(cut.clone());
            }
            if let Some(field) = ctx.delegated_admin_diff_forbidden(&next) {
                return Err(BumpError::DelegatedAdmin(format!(
                    "delegated admin cannot modify {field}"
                )));
            }
            next
        }
    };
    let data = next.sign_into_data_async(signer).await?;
    Ok(Some(ContextBump {
        context: next,
        data,
        added,
    }))
}

/// Version `N+1` of `held` adding `add` and removing `remove` from its
/// delegated admins (`tlv::DELEGATED_ADMIN`), signed by `signer` — which MUST
/// be an anchor of `held` (delegated admins can never promote or demote).
/// Returns `Ok(None)` when the resulting delegated-admin set is unchanged.
pub async fn bump_context_delegated_admins(
    signer: &dyn Signer,
    held: &Data,
    add: &[Certificate],
    remove: &[Name],
) -> Result<Option<ContextBump>, BumpError> {
    bump_context_delegated_admins_revoking(signer, held, add, remove, &[]).await
}

/// Build version `N+1` of `held` adding `add` and removing `remove` scoped
/// peer anchor endorsements (`tlv::PEER_ENDORSEMENT`), signed by `signer` —
/// which MUST be an anchor of `held` (delegated admins can never endorse peer
/// anchors). Returns `Ok(None)` when the resulting endorsement list is
/// unchanged.
pub async fn bump_context_endorsements(
    signer: &dyn Signer,
    held: &Data,
    add: &[ndn_security::PeerEndorsement],
    remove: &[Name],
) -> Result<Option<ContextBump>, BumpError> {
    let (ctx, _signed_by) = SignedTrustContext::open_signed(held).await?;
    ensure_anchor(signer, &ctx)?;

    let mut next = next_of(held, next_version(&ctx)?)?;
    for name in remove {
        next = next.without_peer_endorsement(name);
    }
    for e in add {
        if e.namespace.is_empty()
            || e.namespace.is_host_scoped()
            || e.namespace == *ctx.namespace()
            || ctx.namespace().has_prefix(&e.namespace)
        {
            return Err(BumpError::DelegatedAdmin(format!(
                "invalid peer endorsement target {}",
                e.namespace
            )));
        }
        next = next.with_peer_endorsement(e.clone());
    }
    if next.peer_endorsements().len() > ndn_security::MAX_PEER_ENDORSEMENTS {
        return Err(BumpError::DelegatedAdmin(format!(
            "cannot list more than {} peer endorsements",
            ndn_security::MAX_PEER_ENDORSEMENTS
        )));
    }
    if ctx.peer_endorsements() == next.peer_endorsements() {
        return Ok(None);
    }
    let data = next.sign_into_data_async(signer).await?;
    Ok(Some(ContextBump {
        context: next,
        data,
        added: Vec::new(),
    }))
}

/// Like [`bump_context_delegated_admins`], and atomically revokes `revoke`
/// (e.g., a demoted device's delegated CA key `<ns>/CA/KEY/ca-<device>`) in the
/// same root-signed version `N+1`.
pub async fn bump_context_delegated_admins_revoking(
    signer: &dyn Signer,
    held: &Data,
    add: &[Certificate],
    remove: &[Name],
    revoke: &[Name],
) -> Result<Option<ContextBump>, BumpError> {
    let (ctx, _signed_by) = SignedTrustContext::open_signed(held).await?;
    ensure_anchor(signer, &ctx)?;

    let added_revocations = revocations_to_add(&ctx, revoke)?;
    let mut next = next_of(held, next_version(&ctx)?)?;
    for name in remove {
        next = next.without_delegated_admin(name);
    }
    for cert in add {
        if !cert.name.has_prefix(ctx.namespace()) {
            return Err(BumpError::NotAKeyOfNamespace {
                name: cert.name.to_string(),
                namespace: ctx.namespace().to_string(),
            });
        }
        if cert.data_wire().is_none() {
            return Err(BumpError::DelegatedAdmin(format!(
                "delegated admin certificate {} has no wire encoding",
                cert.name
            )));
        }
        if ctx.is_revoked(&cert.name) || ctx.is_revoked(&cert.key_name()) {
            return Err(BumpError::DelegatedAdmin(format!(
                "cannot delegate to revoked certificate {}",
                cert.name
            )));
        }
        next = next.with_delegated_admin(cert.clone());
    }
    if next.delegated_admins().len() > ndn_security::MAX_DELEGATED_ADMINS {
        return Err(BumpError::DelegatedAdmin(format!(
            "cannot list more than {} delegated admins",
            ndn_security::MAX_DELEGATED_ADMINS
        )));
    }
    if !added_revocations.is_empty() {
        next = with_revocations(&ctx, next, &added_revocations, &[], None)?;
    }
    let same_da = ctx.delegated_admins().len() == next.delegated_admins().len()
        && ctx
            .delegated_admins()
            .iter()
            .zip(next.delegated_admins().iter())
            .all(|(a, b)| a.name == b.name && a.data_wire() == b.data_wire());
    if same_da && added_revocations.is_empty() {
        return Ok(None);
    }
    let data = next.sign_into_data_async(signer).await?;
    Ok(Some(ContextBump {
        context: next,
        data,
        added: added_revocations,
    }))
}

/// The cut of `key` in `ctx` and the names of `names` a version after `ctx`
/// would add to it as exact entries: those no range decides and no exact
/// entry lists already, each once — a name below a tip too (the tip accepts
/// it by name; an exact entry also exempts it from the chain-ancestry test
/// of the data layer); empty when there are none. Refused when `key` is not
/// a key name under the namespace, has no cut (not revoked, or revoked
/// without one), or a name is not a full name (ending in its implicit
/// digest) in the key's device log ([`device_log_of`]).
fn readmission(
    ctx: &SignedTrustContext,
    key: &Name,
    names: &[Name],
) -> Result<(RevocationCut, Vec<Name>), BumpError> {
    let namespace = ctx.namespace();
    if !key.has_prefix(namespace) || key_name_of(key).as_ref() != Some(key) {
        return Err(BumpError::NotAKeyOfNamespace {
            name: key.to_string(),
            namespace: namespace.to_string(),
        });
    }
    // An orphan cut (one no revocation names) is no cut: it is never
    // re-admitted into, so it cannot decide what an unrevoked key signed.
    let revoked = ctx.is_revoked(key);
    let cut = ctx.revocation_cut(key).filter(|_| revoked);
    let Some(cut) = cut else {
        let (key, namespace, version) = (key.to_string(), namespace.to_string(), ctx.version());
        return Err(if revoked {
            BumpError::ReadmitRevokedWithoutCut {
                key,
                namespace,
                version,
            }
        } else {
            BumpError::ReadmitNoCut {
                key,
                namespace,
                version,
            }
        });
    };
    let log = device_log_of(key);
    let mut added: Vec<Name> = Vec::new();
    for name in names {
        let Some((packet, digest)) = split_full_name(name) else {
            return Err(BumpError::ReadmitNotFullName {
                key: key.to_string(),
                name: name.to_string(),
            });
        };
        // The packet's name (without its digest) is an entry below the log.
        if !packet.has_prefix(&log) || packet.len() <= log.len() {
            return Err(BumpError::ReadmitOutsideLog {
                key: key.to_string(),
                name: name.to_string(),
                log: log.to_string(),
            });
        }
        // A name inside a range is decided by the range (with a manifest:
        // only the bytes it lists), never by a re-admission of other bytes.
        // A name at or below a tip is accepted by name by the tip, but the
        // ends keep below a tip only the chain ancestors of the tip, and an
        // exact entry exempts a packet from that test: so it is added unless
        // an exact entry lists it already.
        let in_range = cut.range_seq(&packet).is_some();
        if !in_range && !cut.accepts_exactly(&packet, &digest) && !added.contains(name) {
            added.push(name.clone());
        }
    }
    Ok((cut.clone(), added))
}

/// The full names of `names` a version after `ctx` would add to the cut of
/// the revoked key `key` as exact entries (re-admission) — those no range
/// decides and no exact entry lists already, each once (a name below a tip
/// too: the tip accepts it by name, but only an exact entry exempts it from
/// the data layer's chain-ancestry test); empty when there are none.
/// Refused when `key` is not a key name under the namespace, has no cut
/// (not revoked: revoke it with a cut first; revoked without one: nothing
/// of it can be re-admitted), or a name is not a full name (ending in its
/// 32-octet implicit digest) of the key's device log ([`device_log_of`]).
/// Needs no key ([`bump_context_readmitting`] applies the same checks).
pub fn readmissions_to_add(
    ctx: &SignedTrustContext,
    key: &Name,
    names: &[Name],
) -> Result<Vec<Name>, BumpError> {
    readmission(ctx, key, names).map(|(_, added)| added)
}

/// Version `N+1` of the held context `held` with the full names `names`
/// added to the cut of the revoked key `key` as exact entries
/// (re-admission: each accepts one packet, by name and digest; never a
/// range), signed by `signer`, an anchor key of `held`. Checked as
/// [`readmissions_to_add`] does; `Ok(None)` when there is nothing to add
/// (nothing is signed, nothing ended). The same version ends `ending`
/// ([`KeysToEnd`]; its keys listed in [`ContextBump::added`]). Every other
/// field — the cut's ranges and tips, earlier exact entries, the other
/// cuts — is carried over verbatim.
/// Pure: nothing is adopted, stored or published.
pub async fn bump_context_readmitting(
    signer: &dyn Signer,
    held: &Data,
    key: &Name,
    names: &[Name],
    ending: &KeysToEnd,
    enc: Option<&EncRotation>,
) -> Result<Option<ContextBump>, BumpError> {
    let (ctx, _signed_by) = SignedTrustContext::open_signed(held).await?;
    ensure_anchor(signer, &ctx)?;
    let (mut cut, added) = readmission(&ctx, key, names)?;
    if added.is_empty() {
        return Ok(None);
    }
    for name in added {
        cut.readmit(name.clone())
            .map_err(|_| BumpError::ReadmitNotFullName {
                key: key.to_string(),
                name: name.to_string(),
            })?;
    }
    let ended = ending.to_add(&ctx)?;

    let next = next_of(held, next_version(&ctx)?)?.with_revocation_cut(cut);
    let next = ending.apply(&ctx, next, &ended, enc)?;
    let data = next.sign_into_data_async(signer).await?;
    Ok(Some(ContextBump {
        context: next,
        data,
        added: ended,
    }))
}

/// Version `N+1` of the held context `held` listing exactly `roles` in
/// DataRequiresCut (0x0434; empty: none), signed by `signer`, an anchor key
/// of `held`. Data a key of a listed role signs is accepted only while a
/// certificate of the key is valid by the reader's clock, or once the key
/// is revoked with a cut that accepts it. `Ok(None)` when `held` lists
/// exactly these roles already (nothing is signed, nothing ended). The
/// same version ends `ending` ([`KeysToEnd`]; its keys listed in
/// [`ContextBump::added`]). Every other field is
/// carried over verbatim. Pure: nothing is adopted, stored or published.
pub async fn bump_context_data_requires_cut(
    signer: &dyn Signer,
    held: &Data,
    roles: &[crate::roles::Role],
    ending: &KeysToEnd,
    enc: Option<&EncRotation>,
) -> Result<Option<ContextBump>, BumpError> {
    let (ctx, _signed_by) = SignedTrustContext::open_signed(held).await?;
    ensure_anchor(signer, &ctx)?;
    let mut wanted: Vec<String> = roles.iter().map(|r| r.as_str().to_string()).collect();
    wanted.sort();
    wanted.dedup();
    if ctx.data_requires_cut() == wanted.as_slice() {
        return Ok(None);
    }
    let ended = ending.to_add(&ctx)?;
    let mut next = next_of(held, next_version(&ctx)?)?;
    for role in ctx.data_requires_cut() {
        next = next.without_data_requires_cut(role);
    }
    for role in wanted {
        next = next.with_data_requires_cut(role);
    }
    let next = ending.apply(&ctx, next, &ended, enc)?;
    let data = next.sign_into_data_async(signer).await?;
    Ok(Some(ContextBump {
        context: next,
        data,
        added: ended,
    }))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UpdateSignerRole {
    Anchor,
    DelegatedAdmin,
}

/// Refuse `signer` unless it is the key of an anchor of `ctx`: only those
/// sign its next version (the continuity rule every node applies).
fn ensure_anchor(signer: &dyn Signer, ctx: &SignedTrustContext) -> Result<(), BumpError> {
    let is_anchor = signer.public_key().is_some_and(|pk| {
        ctx.anchors()
            .iter()
            .any(|a| crate::root_store::same_public_key(&a.value().public_key, &pk))
    });
    if is_anchor {
        return Ok(());
    }
    Err(BumpError::NotAnAnchor {
        key: signer.key_name().to_string(),
        namespace: ctx.namespace().to_string(),
        version: ctx.version(),
    })
}

/// Refuse `signer` unless it is an anchor or a non-revoked delegated admin of `ctx`.
fn ensure_anchor_or_delegated_admin(
    signer: &dyn Signer,
    ctx: &SignedTrustContext,
) -> Result<UpdateSignerRole, BumpError> {
    if ensure_anchor(signer, ctx).is_ok() {
        return Ok(UpdateSignerRole::Anchor);
    }
    let is_da = signer.public_key().is_some_and(|pk| {
        ctx.delegated_admins().iter().any(|da| {
            !ctx.is_revoked(&da.name)
                && !ctx.is_revoked(&da.key_name())
                && crate::root_store::same_public_key(&da.public_key, &pk)
        })
    });
    if is_da {
        return Ok(UpdateSignerRole::DelegatedAdmin);
    }
    Err(BumpError::NotAnAnchor {
        key: signer.key_name().to_string(),
        namespace: ctx.namespace().to_string(),
        version: ctx.version(),
    })
}

fn next_version(ctx: &SignedTrustContext) -> Result<u64, BumpError> {
    ctx.version()
        .checked_add(1)
        .ok_or(BumpError::VersionExhausted(ctx.version()))
}

// ── Schema update (root device) ────────────────────────────────────────────

/// What a schema update changes, decided before the root is unlocked
/// ([`schema_change`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaChange {
    /// Rules the new schema grants that the held one does not.
    pub added: Vec<String>,
    /// Rules the held schema grants that the new one does not: what devices
    /// would lose. Non-empty only with consent to narrowing.
    pub removed: Vec<String>,
    /// The held version's enrollment hint.
    pub hint_before: Option<EnrollmentHint>,
    /// The enrollment hint the new version carries.
    pub hint: EnrollmentHint,
    /// The held version is not schema-authoritative; the new one is.
    pub becomes_authoritative: bool,
    /// The held version's link policy (stated, else the default).
    pub link_before: LinkPolicy,
    /// The link policy the new version carries.
    pub link: LinkPolicy,
    /// What devices could do under `link_before` and no longer can under
    /// `link`. Non-empty only with consent to narrowing.
    pub link_narrowed: Vec<String>,
    /// The relays the held version advertises.
    pub relays_before: Vec<AdvertisedRelay>,
    /// The relays the new version advertises.
    pub relays: Vec<AdvertisedRelay>,
    /// The relays of `relays_before` the new version drops
    /// ([`relay_narrowing`]). Non-empty only with consent to narrowing.
    pub relays_dropped: Vec<String>,
}

impl SchemaChange {
    /// Whether the new version carries another enrollment hint.
    pub fn changes_hint(&self) -> bool {
        self.hint_before.as_ref() != Some(&self.hint)
    }

    /// Whether the new version carries another link policy.
    pub fn changes_link(&self) -> bool {
        self.link_before != self.link
    }

    /// Whether the new version advertises other relays.
    pub fn changes_relays(&self) -> bool {
        !same_relays(&self.relays_before, &self.relays)
    }

    /// Nothing to sign: the held version carries these rules, this hint,
    /// this link policy, these relays and the authoritative flag already.
    pub fn is_empty(&self) -> bool {
        self.added.is_empty()
            && self.removed.is_empty()
            && !self.changes_hint()
            && !self.changes_link()
            && !self.changes_relays()
            && !self.becomes_authoritative
    }
}

/// What devices may do under `before` and no longer under `after`: a role
/// that could link and no longer can (every role → a list counts), a relay
/// role removed, enrollment links or direct paths turned off, a pair of
/// roles that may no longer make direct paths. Empty: `after` only widens.
pub fn link_narrowing(before: &LinkPolicy, after: &LinkPolicy) -> Vec<String> {
    let mut narrowed = Vec::new();
    if before.roles.is_empty() && !after.roles.is_empty() {
        narrowed.push(format!(
            "every role could link, now only {}",
            after.roles.join(", ")
        ));
    }
    for role in before.roles.iter().filter(|r| !after.allows_link(r)) {
        narrowed.push(format!("{role} devices may no longer link"));
    }
    for role in before
        .relay_roles
        .iter()
        .filter(|r| !after.relay_roles.contains(r))
    {
        narrowed.push(format!("{role} devices may no longer relay"));
    }
    if before.enrollment_links && !after.enrollment_links {
        narrowed.push("relays no longer admit enrollment links".to_string());
    }
    if before.direct_paths && !after.direct_paths {
        narrowed.push("linked devices may no longer try direct paths".to_string());
    } else if before.direct_paths {
        for (a, b) in before
            .canonical_direct_pairs()
            .iter()
            .filter(|(a, b)| !after.allows_direct_path(a, b))
        {
            narrowed.push(if a == b {
                format!("two {a} devices may no longer make a direct path with each other")
            } else {
                format!("{a} and {b} devices may no longer make direct paths with each other")
            });
        }
    }
    narrowed
}

/// The relays of `before` that `after` no longer advertises: one whose
/// device `after` does not list, or lists only with another expected
/// fingerprint. Empty: `after` only adds relays or moves them to other
/// endpoints or preferences.
pub fn relay_narrowing(before: &[AdvertisedRelay], after: &[AdvertisedRelay]) -> Vec<String> {
    before
        .iter()
        .filter(|b| {
            !after
                .iter()
                .any(|a| a.device == b.device && (a.key.is_none() || a.key == b.key))
        })
        .map(|b| {
            if after.iter().any(|a| a.device == b.device) {
                format!(
                    "{} is advertised with another expected fingerprint",
                    b.device
                )
            } else {
                format!("{} is no longer advertised as a relay", b.device)
            }
        })
        .collect()
}

/// Whether two relay lists advertise the same relays, in any order.
pub(crate) fn same_relays(a: &[AdvertisedRelay], b: &[AdvertisedRelay]) -> bool {
    a.len() == b.len() && a.iter().all(|r| b.contains(r)) && b.iter().all(|r| a.contains(r))
}

/// A schema update signed by [`bump_context_schema`].
#[derive(Debug)]
pub struct SchemaBump {
    pub bump: ContextBump,
    pub change: SchemaChange,
}

/// One grant of a schema.
struct Grant {
    /// What it is compared by.
    key: String,
    /// The key of the grant that differs only by letting every capture be
    /// any component: whoever has that one has this one.
    wider: String,
    /// The rule as shown.
    shown: String,
}

impl Grant {
    fn new(key: String, shown: String) -> Self {
        Self {
            wider: key.clone(),
            key,
            shown,
        }
    }

    /// An LVS rule's data pattern with one of its signers. A temporary
    /// pattern is compared without its name, and so is a capture that ties
    /// nothing in this grant: the name grants and withholds nothing.
    fn lvs(data: &str, signer: &str, shown: String) -> Self {
        let steps = || data.split('/').chain(signer.split('/'));
        // A constraint (`&{…}`) may read a capture, which then stays one.
        let constrained = steps().any(|s| s.contains('&'));
        let key = |ties: &dyn Fn(&str) -> bool| {
            let pattern = |p: &str| {
                p.split('/')
                    .map(|s| match s.as_bytes().first() {
                        Some(b'_') if !s.contains('&') => "_",
                        Some(b'<') if !constrained && !ties(s) => "_",
                        _ => s,
                    })
                    .collect::<Vec<_>>()
                    .join("/")
            };
            format!("lvs {} <= {}", pattern(data), pattern(signer))
        };
        Self {
            key: key(&|capture| steps().filter(|s| *s == capture).count() > 1),
            wider: key(&|_| false),
            shown,
        }
    }
}

/// Every grant of a schema: an LVS rule's data pattern with each of its
/// signers (`#rule: <pattern> <= #signer`, compared by both patterns, not by
/// rule names or node ids), and each native rule (`<data> => <key>`,
/// compared in its canonical form).
fn schema_grants(blobs: &[SchemaBlob]) -> Result<Vec<Grant>, BumpError> {
    let mut grants = Vec::new();
    for (i, blob) in blobs.iter().enumerate() {
        match blob.format {
            SchemaFormat::Lvs => {
                let model = LvsModel::decode(&blob.body)
                    .map_err(|e| BumpError::Schema(format!("schema blob {i} (LVS binary): {e}")))?;
                for node in &model.nodes {
                    if node.sign_constraints.is_empty() {
                        continue;
                    }
                    let Some(pattern) = model.node_pattern(node.id) else {
                        continue;
                    };
                    let label = model.node_label(node.id);
                    for signer in &node.sign_constraints {
                        let signer_label = model.node_label(*signer);
                        let signer_pattern = model
                            .node_pattern(*signer)
                            .unwrap_or_else(|| signer_label.clone());
                        grants.push(Grant::lvs(
                            &pattern,
                            &signer_pattern,
                            format!("{label}: {pattern} <= {signer_label}"),
                        ));
                    }
                }
            }
            SchemaFormat::NativeText => {
                let text = std::str::from_utf8(&blob.body).map_err(|_| {
                    BumpError::Schema(format!("schema blob {i} (native rules) is not UTF-8"))
                })?;
                for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
                    let rule = SchemaRule::parse(line)
                        .map_err(|e| {
                            BumpError::Schema(format!("schema blob {i}: rule {line:?}: {e}"))
                        })?
                        .to_string();
                    grants.push(Grant::new(format!("native {rule}"), rule));
                }
            }
            // Kept verbatim, not understood here: dropping it is a narrowing
            // for the nodes that do understand it.
            SchemaFormat::Unknown(code) => {
                let body: String = blob.body.iter().map(|b| format!("{b:02x}")).collect();
                grants.push(Grant::new(
                    format!("format {code} {body}"),
                    format!(
                        "schema blob {i} in format {code} ({} bytes, not understood here)",
                        blob.body.len()
                    ),
                ));
            }
        }
    }
    Ok(grants)
}

/// The rules of `next` that `held` does not give, each once, in `next`'s
/// order.
fn grants_missing(next: &[Grant], held: &[Grant]) -> Vec<String> {
    let held: HashSet<&str> = held.iter().map(|g| g.key.as_str()).collect();
    let mut seen = HashSet::new();
    next.iter()
        .filter(|g| !held.contains(g.key.as_str()) && !held.contains(g.wider.as_str()))
        .filter(|g| seen.insert(g.key.as_str()))
        .map(|g| g.shown.clone())
        .collect()
}

/// What a version after `ctx` carrying `schema`, `hint`, the link policy
/// `link` and the relays `relays` (`None`: the held ones, carried verbatim)
/// would change: the rules it adds and removes, and whether the hint, the
/// link policy, the relays or the authoritative flag change
/// ([`SchemaChange::is_empty`]: nothing to sign). Refused unless
/// `accept_narrowing` when a rule of `ctx` is missing from `schema`
/// ([`BumpError::Narrowing`], listing the rules devices would lose), `link`
/// takes away what the held policy allows ([`BumpError::LinkNarrowing`],
/// [`link_narrowing`]) or `relays` drops a held relay
/// ([`BumpError::RelayNarrowing`], [`relay_narrowing`]). Needs no key: a
/// caller checks a schema update with it before unlocking the root that
/// signs it ([`bump_context_schema`] applies the same checks).
pub fn schema_change(
    ctx: &SignedTrustContext,
    schema: &[SchemaBlob],
    hint: &EnrollmentHint,
    link: Option<&LinkPolicy>,
    relays: Option<&[AdvertisedRelay]>,
    accept_narrowing: bool,
) -> Result<SchemaChange, BumpError> {
    let held = schema_grants(&ctx.published_schemas())?;
    let next = schema_grants(schema)?;
    let removed = grants_missing(&held, &next);
    if !removed.is_empty() && !accept_narrowing {
        return Err(BumpError::Narrowing {
            namespace: ctx.namespace().to_string(),
            version: ctx.version(),
            removed,
        });
    }
    let link_before = ctx.link_policy();
    let link = link.cloned().unwrap_or_else(|| link_before.clone());
    let link_narrowed = link_narrowing(&link_before, &link);
    if !link_narrowed.is_empty() && !accept_narrowing {
        return Err(BumpError::LinkNarrowing {
            namespace: ctx.namespace().to_string(),
            version: ctx.version(),
            before: link_before.describe(),
            after: link.describe(),
            narrowed: link_narrowed,
        });
    }
    let relays_before = ctx.relays().to_vec();
    let relays = relays.map_or_else(|| relays_before.clone(), <[AdvertisedRelay]>::to_vec);
    let relays_dropped = relay_narrowing(&relays_before, &relays);
    if !relays_dropped.is_empty() && !accept_narrowing {
        return Err(BumpError::RelayNarrowing {
            namespace: ctx.namespace().to_string(),
            version: ctx.version(),
            dropped: relays_dropped,
        });
    }
    Ok(SchemaChange {
        added: grants_missing(&next, &held),
        removed,
        hint_before: ctx.enrollment_hint().cloned(),
        hint: hint.clone(),
        becomes_authoritative: !ctx.schema_is_authoritative(),
        link_before,
        link,
        link_narrowed,
        relays_before,
        relays,
        relays_dropped,
    })
}

/// Version `N+1` of the held context `held` (its signed Data, version `N`)
/// carrying the schema blobs `schema` (their OR is the schema: at most one
/// LVS binary, plus native rules — as
/// [`NamespaceSchema::blobs`](crate::roles::NamespaceSchema::blobs) gives)
/// and the enrollment hint `hint`, schema-authoritative, signed by `signer`
/// — the key of an anchor of `held`, as for [`bump_context_revoking`].
/// It states the link policy `link` and advertises the relays `relays`
/// when they differ from the held ones; otherwise (and with `None`) the
/// held ones are carried over verbatim, like anchors, CA endpoints,
/// revocations and key roles. Checked as [`schema_change`] checks (a
/// narrowing of the schema, the link policy or the relays refused unless
/// `accept_narrowing`); `Ok(None)` when `held` carries these rules, this
/// hint, this link policy and these relays already (nothing is signed,
/// nothing ended). The same version ends `ending` ([`KeysToEnd`]; its keys
/// listed in [`ContextBump::added`]).
/// Pure: nothing is adopted, stored or published.
#[allow(
    clippy::too_many_arguments,
    reason = "each is one independent input of the version, as its plan gives it"
)]
pub async fn bump_context_schema(
    signer: &dyn Signer,
    held: &Data,
    schema: &[SchemaBlob],
    hint: &EnrollmentHint,
    link: Option<&LinkPolicy>,
    relays: Option<&[AdvertisedRelay]>,
    accept_narrowing: bool,
    ending: &KeysToEnd,
    enc: Option<&EncRotation>,
) -> Result<Option<SchemaBump>, BumpError> {
    let (ctx, _signed_by) = SignedTrustContext::open_signed(held).await?;
    ensure_anchor(signer, &ctx)?;
    let change = schema_change(&ctx, schema, hint, link, relays, accept_narrowing)?;
    if change.is_empty() {
        return Ok(None);
    }
    let ended = ending.to_add(&ctx)?;

    let mut next = next_of(held, next_version(&ctx)?)?
        .with_schema_blobs(schema.to_vec())
        .map_err(|e| BumpError::Schema(e.to_string()))?
        .with_enrollment_hint(hint.clone())
        .schema_authoritative();
    if change.changes_link() {
        next = next.with_link_policy(change.link.clone());
    }
    if change.changes_relays() {
        next = next.with_relays(change.relays.clone());
    }
    let next = ending.apply(&ctx, next, &ended, enc)?;
    let data = next.sign_into_data_async(signer).await?;
    Ok(Some(SchemaBump {
        bump: ContextBump {
            context: next,
            data,
            added: ended,
        },
        change,
    }))
}

// ── Refresh (every node) ───────────────────────────────────────────────────

/// How many versions a refresh follows one by one ([`follow_versions`]) at
/// most, when the newest is not signed by an anchor of the held version. A
/// version is one operator action on the root device (a revocation, a
/// recovery kit added or revoked, a recovery), so this covers a node that
/// was offline across years of a namespace's changes, at one Interest per
/// version and within a management command's wait; a node further behind
/// adopts the namespace again from a current anchor link, which costs one
/// fetch. A self-certifying namespace has no such shortcut — it is adopted
/// again only from its genesis, a longer walk still — so its walks are not
/// bounded by position, only by [`MAX_CATCH_UP_MISSES`] and
/// [`MAX_CATCH_UP_TIME`].
pub const MAX_CATCH_UP_VERSIONS: u64 = 128;

/// How many positions a walk ([`follow_versions`]) fetches one by one at
/// most and cannot use — nothing fetched there, or a version not newer than
/// the one reached — before it passes over the rest at once and fetches
/// only its last position. An ordinary walk spans at most
/// [`MAX_CATCH_UP_VERSIONS`] positions, so this bounds only a
/// self-certifying one: its newest version's number is not authenticated,
/// and positions that fail at once (a Nack, an old version) would otherwise
/// cost one Interest each for [`MAX_CATCH_UP_TIME`]. A walk costs the
/// versions it reaches — each signed by an anchor of the one before, so as
/// many as the namespace's owner made — plus this many misses at most,
/// whatever number the pointer names: a line of any length after a
/// recovery is still followed, and a by-name or sync-triggered walk costs
/// an announcement's sender at most this many Interests.
pub const MAX_CATCH_UP_MISSES: u64 = MAX_CATCH_UP_VERSIONS;

/// How long a refresh's walk ([`follow_versions`]) fetches versions at
/// most: a walk whose upstream answers the newest version's name but lets
/// every version time out would otherwise take one Interest lifetime per
/// position. Positions not fetched by then count as unreachable — the walk
/// stops with nothing adopted, and the next refresh starts again from the
/// version held. It fits, with the newest version's two fetches, within
/// the wait of a management command that runs a refresh.
pub const MAX_CATCH_UP_TIME: std::time::Duration = std::time::Duration::from_secs(40);

/// Why a fetched update was not adopted.
#[derive(Debug, thiserror::Error)]
pub enum UpdateRefusal {
    #[error("{0}")]
    Unauthentic(#[from] OpenContextError),
    #[error("it is a context for {found}, not {expected}")]
    OtherNamespace { expected: String, found: String },
    #[error("it is version {offered}, not newer than the held version {held}")]
    NotNewer { offered: u64, held: u64 },
    #[error(
        "it is signed by {signer}, which is not an anchor of the held version v{held} (an \
         update must be signed by the root this node already trusts)"
    )]
    NotSignedByHeldAnchor { signer: String, held: u64 },
    #[error(
        "it is signed by delegated admin {signer}, which is not permitted to modify {field} \
         of the held version v{held} (delegated admins may only add non-anchor revocations)"
    )]
    DelegatedAdminForbidden {
        signer: String,
        field: &'static str,
        held: u64,
    },
    #[error(
        "only {verified} of the {required} distinct held anchors required by v{held} signed \
         this update"
    )]
    QuorumNotMet {
        required: u8,
        verified: usize,
        held: u64,
    },
    #[error(
        "it adds or ends a root of the held version v{held}, and {signer}, which signed it, is no \
         recovery kit that counts here: whoever has the root alone can't replace it. If it is the \
         person's own recovery, this device can't tell which kit is theirs: pair it again"
    )]
    RootsWithoutKit { signer: String, held: u64 },
    #[error(
        "it changes the roots of the held version v{held}, signed by the recovery kit {signer}, \
         which v{removed_in} that another device has doesn't list any more"
    )]
    KitRemoved {
        signer: String,
        held: u64,
        removed_in: u64,
    },
    #[error("this node's forwarder dropped it: {0}")]
    DroppedByForwarder(String),
    /// The newest version does not follow from the held one directly, and
    /// the versions in between did not carry this node to it.
    #[error(
        "v{offered} does not follow from the held version v{held} directly, and following the \
         versions in between failed: {stop}"
    )]
    CatchUp {
        held: u64,
        offered: u64,
        stop: CatchUpStop,
    },
}

impl UpdateRefusal {
    /// Whether it was refused by the rule for roots, by itself or on the way.
    fn by_roots(&self) -> bool {
        match self {
            Self::RootsWithoutKit { .. } | Self::KitRemoved { .. } => true,
            Self::CatchUp {
                stop: CatchUpStop::Refused { refusal, .. },
                ..
            } => refusal.by_roots(),
            Self::CatchUp {
                stop:
                    CatchUpStop::Missing {
                        by_roots, refusal, ..
                    },
                ..
            } => *by_roots || refusal.by_roots(),
            _ => false,
        }
    }
}

/// Tell the host of `keyring` that `offered` isn't taken in the place of `held`
/// ([`ndn_security::LineWatch::did_not_follow`]), if `refusal` says that it doesn't
/// follow.
pub fn tell_refused(
    keyring: &Keyring,
    held: &Arc<SignedTrustContext>,
    offered: Option<&Data>,
    refusal: &UpdateRefusal,
) {
    let by_roots = refusal.by_roots();
    if (by_roots || offered.is_some())
        && let Some(watch) = keyring.line_watch()
    {
        watch.did_not_follow(held, offered, by_roots);
    }
}

/// Before `newest`, reached from `held` through `walked`, is taken from a link:
/// if there is a recovery in it, the others linked for the namespace are asked
/// for what they have. A version of theirs with the held roots, before any
/// recovery of theirs, that no longer lists the kit that signed this one refuses
/// it: the kit was stolen and removed, and only the news of that is missing here.
pub async fn check_recoveries(
    keyring: &Keyring,
    held: &Arc<SignedTrustContext>,
    walked: &[ContextStep],
    newest: &ContextStep,
) -> Result<(), UpdateRefusal> {
    let mut before = held.as_ref();
    let mut signers = Vec::new();
    for step in walked.iter().chain([newest]) {
        if before.changes_roots(&step.context) {
            signers.push(&step.signer);
        }
        before = &step.context;
    }
    if signers.is_empty() {
        return Ok(());
    }
    let Some(watch) = keyring.line_watch() else {
        return Ok(());
    };
    for theirs in watch.known_to_others(held).await {
        if theirs.version() <= held.version() || held.changes_roots(&theirs) {
            continue;
        }
        // Only a kit of the held version: one the recoveries brought is unknown to them.
        let removed = |by: &&&Certificate| {
            held.lists_kit(&by.public_key) && !theirs.lists_kit(&by.public_key)
        };
        if let Some(by) = signers.iter().find(removed) {
            return Err(UpdateRefusal::KitRemoved {
                signer: by.name.to_string(),
                held: held.version(),
                removed_in: theirs.version(),
            });
        }
    }
    Ok(())
}

/// `v<first>` or `v<first>..=v<last>`.
fn versions(first: &u64, last: &u64) -> String {
    if first == last {
        format!("v{first}")
    } else {
        format!("v{first}..=v{last}")
    }
}

/// Why [`follow_versions`] did not reach the newest version. Nothing is
/// adopted in any case.
#[derive(Debug, thiserror::Error)]
pub enum CatchUpStop {
    #[error(
        "that is {gap} versions, more than the {max} a refresh follows one by one; adopt the \
         namespace again from a current anchor link"
    )]
    TooFar { gap: u64, max: u64 },
    #[error(
        "v{version} was refused: {refusal}. Whatever served it does not serve this namespace's \
         versions; if the namespace changed its root, adopt it again from a current anchor link"
    )]
    Refused {
        version: u64,
        refusal: Box<UpdateRefusal>,
    },
    #[error(
        "{} could not be used ({reason}), and v{version} does not follow without them \
         ({refusal}); retry once a node that kept the namespace's own is reachable (every node \
         serves the versions it held), or adopt the namespace again from a current anchor link",
        versions(.first, .last)
    )]
    Missing {
        first: u64,
        last: u64,
        reason: String,
        /// The rule for roots refused one of them: a recovery that the version
        /// reached can't take. The one after it is signed by a root nobody here
        /// knows, so its own refusal doesn't say that.
        by_roots: bool,
        version: u64,
        refusal: Box<UpdateRefusal>,
    },
    #[error("v{version} could not be fetched ({reason}); retry once it is reachable")]
    Unreachable { version: u64, reason: String },
}

/// One version a walk went through ([`follow_versions`]).
#[derive(Debug)]
pub struct ContextStep {
    pub context: Arc<SignedTrustContext>,
    /// The signed Data exactly as received (what to persist and publish).
    pub data: Data,
    /// The anchor of the version before it that signed it.
    pub signer: Certificate,
}

/// A version refused on the way of a walk that reached the newest
/// ([`follow_versions`]). Signed by a root that the namespace replaced, it says
/// that somebody uses that root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedVersion {
    pub version: u64,
    pub reason: String,
}

impl RefusedVersion {
    /// Log it, once the newest version of `namespace` is taken.
    pub fn warn(&self, namespace: &Name) {
        tracing::warn!(
            target: "security",
            %namespace,
            version = self.version,
            reason = %self.reason,
            "a trust-context version was refused on the way to the newest: somebody signs versions \
             of this namespace with a key that is not its root, or not any more"
        );
    }
}

/// What [`follow_versions`] went through.
#[derive(Debug, Default)]
pub struct Walk {
    /// Every version reached, oldest first, the newest last.
    pub steps: Vec<ContextStep>,
    /// The first version refused and passed over.
    pub refused: Option<RefusedVersion>,
}

/// Why a [`VersionSource`] returned no Data for a position.
#[derive(Debug)]
pub enum Unfetched {
    /// Nothing usable arrived (no route, no answer, a reply under another
    /// name, not a Data packet): why.
    Missing(String),
    /// Nothing is had for this position nor for any after it before `next`:
    /// a walk past its time ([`MAX_CATCH_UP_TIME`]) fetches nothing more,
    /// and a store knows which versions it keeps. The walk passes over them
    /// all at once, so an empty range costs nothing however long it is.
    MissingUntil { next: u64, reason: String },
    /// Something arrived, and this node's forwarder dropped it: why.
    Dropped(String),
}

/// Where [`follow_versions`] gets the signed context Data of each position
/// of a walk: a version fetched by its exact name (a refresh), or a sync
/// group's sequence number, which is the version its publisher republished
/// (`ndn_identity::context_sync`).
pub trait VersionSource {
    /// The signed context Data at `position`, fetched as an update of
    /// `from` — the version the walk has reached, which a validating
    /// forwarder is told to expect an update of.
    fn fetch(
        &mut self,
        position: u64,
        from: &SignedTrustContext,
    ) -> impl Future<Output = Result<Data, Unfetched>> + Send;
}

/// Why [`refresh_context`] could not check for, or adopt, an update. The held
/// version stays in force in every case.
#[derive(Debug, thiserror::Error)]
pub enum RefreshError {
    #[error("no trust context is held for {0}; adopt it first")]
    NotHeld(String),
    /// Nothing answered the Interest for the newest version's name (no
    /// route, no reply, a Nack): the namespace could not be asked at all.
    /// Unlike [`Self::Fetch`], nothing announced a version either.
    #[error(
        "nothing answered for the newest trust context of {namespace} ({source}); the held \
         version v{held} stays in force"
    )]
    NoAnswer {
        namespace: String,
        held: u64,
        #[source]
        source: FetchContextError,
    },
    #[error(
        "could not check {namespace} for a newer trust context ({source}); the held version \
         v{held} stays in force"
    )]
    Fetch {
        namespace: String,
        held: u64,
        #[source]
        source: FetchContextError,
    },
    #[error(
        "refused a trust-context update for {namespace}: {refusal}; the held version v{held} \
         stays in force"
    )]
    Refused {
        namespace: String,
        held: u64,
        #[source]
        refusal: UpdateRefusal,
    },
}

/// What [`refresh_context`] found.
// Boxing would change the public API; these are cold control-plane results.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum ContextRefresh {
    /// The namespace serves the version held.
    Current { version: u64 },
    /// What answered serves an older version than held (e.g. a relay that
    /// has not refreshed yet); nothing changed.
    UpstreamOlder { held: u64, offered: u64 },
    /// A newer version was adopted into the keyring.
    Updated(ContextUpdate),
}

/// A newer context adopted by [`refresh_context`]. Persisting and publishing
/// it — and the versions in `walked` — are the caller's.
#[derive(Debug)]
pub struct ContextUpdate {
    /// The version held before.
    pub previous: u64,
    pub context: Arc<SignedTrustContext>,
    /// The signed Data exactly as received (what to persist and publish).
    pub data: Data,
    /// The anchor that signed it: of the held version, or — after a walk —
    /// of the last version in `walked`.
    pub signer: Certificate,
    /// Revocation entries this version adds to the held one.
    pub revoked: Vec<Name>,
    /// The versions between `previous` and `context` this node followed one
    /// by one, oldest first, because the newest is not signed by an anchor
    /// of the held version ([`follow_versions`]); empty when it is. Keep and
    /// serve them too, so the nodes behind this one can follow the same way.
    pub walked: Vec<ContextStep>,
    /// The first version refused on that way, for the person to be told.
    pub refused: Option<RefusedVersion>,
}

/// Open `data` as an update of the held context `held`: a self-consistent
/// signed context whose signing anchor is valid now
/// ([`SignedTrustContext::open_received`]) of the same namespace, strictly
/// newer, and signed by a key that is an anchor of `held` — the continuity
/// rule: an update is authorized by the version it replaces. A new version
/// may list other anchors (a root rotation is signed by the old root), but
/// those are trusted only once it is adopted. The held anchor is matched by
/// public key only, not by its certificate's validity, so a root whose held
/// certificate expired still signs a version re-issuing it.
///
/// A version that adds or ends a root must be signed by a recovery kit that
/// counts at `held` ([`SignedTrustContext::kits`]), and the version returned
/// says which count at it.
pub async fn open_context_update(
    held: &SignedTrustContext,
    data: &Data,
) -> Result<(SignedTrustContext, Certificate), UpdateRefusal> {
    let (next, signer, role) = open_signed_update_with_role(held, data).await?;
    if role == UpdateSignerRole::DelegatedAdmin {
        next.set_kits(held.kits_after(&next, None));
        return Ok((next, signer));
    }
    let required = held.anchor_quorum();
    if required > 1 {
        let verified = verify_anchor_quorum(held, &next, &signer).await;
        if verified < usize::from(required) {
            return Err(UpdateRefusal::QuorumNotMet {
                required,
                verified,
                held: held.version(),
            });
        }
    }
    // Personal single-root namespaces require a counting recovery kit to rotate
    // roots. Organizational M-of-N namespaces without recovery kits rotate
    // anchors via their verified M-of-N steward quorum above.
    let org_quorum_rotation = required > 1 && held.kits_listed() == 0;
    if held.changes_roots(&next) && !org_quorum_rotation && !held.kits().counts(&signer.public_key)
    {
        return Err(UpdateRefusal::RootsWithoutKit {
            signer: signer.name.to_string(),
            held: held.version(),
        });
    }
    next.set_kits(held.kits_after(&next, Some(&signer.public_key)));
    Ok((next, signer))
}

/// Count distinct non-revoked held anchors (matched strictly by public key)
/// that signed `next`: `1` for the already-verified primary `signer`, plus
/// each valid [`ndn_security::CoSignature`] in `next.cosignatures()`.
async fn verify_anchor_quorum(
    held: &SignedTrustContext,
    next: &SignedTrustContext,
    primary_signer: &Certificate,
) -> usize {
    use ndn_packet::SignatureType;
    let mut seen: HashSet<[u8; 32]> = HashSet::new();
    seen.insert(ndn_security::public_key_digest(&primary_signer.public_key));

    let payload = next.cosign_payload();
    for cosig in next.cosignatures() {
        if !matches!(
            cosig.sig_type,
            SignatureType::SignatureEd25519
                | SignatureType::SignatureSha256WithEcdsa
                | SignatureType::SignatureSha256WithRsa
        ) {
            continue;
        }
        let Some(held_anchor) = held.anchor_for(&cosig.signer) else {
            continue;
        };
        if held.is_revoked(&held_anchor.name)
            || held.is_revoked(&held_anchor.key_name())
            || !held_anchor.is_valid_now()
        {
            continue;
        }
        let pk_digest = ndn_security::public_key_digest(&held_anchor.public_key);
        if seen.contains(&pk_digest) {
            continue;
        }
        if matches!(
            ndn_security::verify_by_sig_type(
                cosig.sig_type,
                &payload,
                &cosig.signature,
                &held_anchor.public_key,
            )
            .await,
            Ok(ndn_security::VerifyOutcome::Valid)
        ) {
            seen.insert(pk_digest);
        }
    }
    seen.len()
}

/// [`open_context_update`] for a version the person hands over on this very
/// device, with the root or a kit in hand: any anchor of `held` may change the
/// roots. Whether the rule would have refused it is told: the history starts
/// anew with it then, with every kit it lists, and
/// [`start_history`](crate::context_store::start_history) must say so on disk
/// before it is adopted. One the rule takes starts nothing anew, or a kit that a
/// thief slipped in earlier would count from then on.
pub async fn open_context_by_hand(
    held: &SignedTrustContext,
    data: &Data,
) -> Result<(SignedTrustContext, Certificate, bool), UpdateRefusal> {
    match open_context_update(held, data).await {
        Ok((next, signer)) => Ok((next, signer, false)),
        Err(UpdateRefusal::RootsWithoutKit { .. }) => {
            let (next, signer) = open_signed_update(held, data).await?;
            next.start_history();
            Ok((next, signer, true))
        }
        Err(refusal) => Err(refusal),
    }
}

/// What a walk from one version to a later one goes by.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Follow {
    /// From a held version: [`open_context_update`].
    Rule,
    /// From the genesis of a namespace not held: by the signatures alone, since
    /// whoever has a stolen root can make a whole line that keeps the rule. The
    /// history starts with the version adopted.
    Signatures,
}

impl Follow {
    pub(crate) async fn open(
        self,
        from: &SignedTrustContext,
        data: &Data,
    ) -> Result<(SignedTrustContext, Certificate), UpdateRefusal> {
        match self {
            Follow::Rule => open_context_update(from, data).await,
            Follow::Signatures => open_signed_update(from, data).await,
        }
    }

    /// Whether what a later version than the next came to must be seen with
    /// those in between: one of them may have brought the key that signed it,
    /// or the kit it lists.
    pub(crate) fn asks_between(
        self,
        from: &SignedTrustContext,
        next: u64,
        opened: Result<&SignedTrustContext, &UpdateRefusal>,
    ) -> bool {
        next > from.version() + 1
            && match opened {
                Ok(next) => self == Follow::Rule && from.adds_kit(next),
                Err(refusal) => matches!(
                    refusal,
                    UpdateRefusal::NotSignedByHeldAnchor { .. }
                        | UpdateRefusal::RootsWithoutKit { .. }
                        | UpdateRefusal::DroppedByForwarder(_)
                ),
            }
    }
}

/// Whether version `next` of a held namespace must be seen with those between
/// it and `held` ([`follow_versions`]), as [`open_context_update`] came to
/// `opened`: one of them may have brought the key that signed it, or a kit it
/// lists, which counts by how it came.
pub fn asks_between(
    held: &SignedTrustContext,
    next: u64,
    opened: Result<&SignedTrustContext, &UpdateRefusal>,
) -> bool {
    Follow::Rule.asks_between(held, next, opened)
}

/// A newer version of `held`'s namespace signed by an anchor of `held` or a
/// non-revoked delegated admin of `held` (subject to strict revocation-only
/// least privilege).
async fn open_signed_update(
    held: &SignedTrustContext,
    data: &Data,
) -> Result<(SignedTrustContext, Certificate), UpdateRefusal> {
    let (ctx, signer, _) = open_signed_update_with_role(held, data).await?;
    Ok((ctx, signer))
}

async fn open_signed_update_with_role(
    held: &SignedTrustContext,
    data: &Data,
) -> Result<(SignedTrustContext, Certificate, UpdateSignerRole), UpdateRefusal> {
    let (ctx, signer) = SignedTrustContext::open_received(data).await?;
    if ctx.namespace() != held.namespace() {
        return Err(UpdateRefusal::OtherNamespace {
            expected: held.namespace().to_string(),
            found: ctx.namespace().to_string(),
        });
    }
    if ctx.version() <= held.version() {
        return Err(UpdateRefusal::NotNewer {
            offered: ctx.version(),
            held: held.version(),
        });
    }
    // `open_signed` verified the signature under `signer`'s key; check held
    // anchors first (full authority), else non-revoked held delegated admins
    // (strictly revocation-only, never touching anchors/schema/relays/roles).
    if let Some(held_anchor) = held
        .anchors()
        .iter()
        .find(|a| crate::root_store::same_public_key(&a.value().public_key, &signer.public_key))
        .map(|a| a.value().clone())
    {
        return Ok((ctx, held_anchor, UpdateSignerRole::Anchor));
    }
    if let Some(held_da) = held
        .delegated_admins()
        .iter()
        .find(|da| {
            !held.is_revoked(&da.name)
                && !held.is_revoked(&da.key_name())
                && crate::root_store::same_public_key(&da.public_key, &signer.public_key)
        })
        .cloned()
    {
        if let Some(field) = held.delegated_admin_diff_forbidden(&ctx) {
            return Err(UpdateRefusal::DelegatedAdminForbidden {
                signer: held_da.name.to_string(),
                field,
                held: held.version(),
            });
        }
        return Ok((ctx, held_da, UpdateSignerRole::DelegatedAdmin));
    }
    Err(UpdateRefusal::NotSignedByHeldAnchor {
        signer: signer.name.to_string(),
        held: held.version(),
    })
}

/// Why [`fetch_update`] returned no Data.
enum UpdateFetchError {
    Fetch(FetchContextError),
    /// Something answered, and this node's forwarder dropped it: why.
    Dropped(String),
}

impl From<UpdateFetchError> for Unfetched {
    fn from(e: UpdateFetchError) -> Self {
        match e {
            UpdateFetchError::Fetch(source) => Unfetched::Missing(source.to_string()),
            UpdateFetchError::Dropped(reason) => Unfetched::Dropped(reason),
        }
    }
}

/// Fetch the context named `versioned` as an update of `from`. Through a
/// validating forwarder (`forwarder`), it is told to expect an update signed
/// by an anchor of `from` ([`Validator::expect_context_update`]), so it
/// admits it even if it does not hold the context itself, and a refused one
/// is reported with why — at once: the forwarder answers the refused Data's
/// Interest with a refusal Nack ([`CertError::Refused`]) rather than letting
/// it time out.
///
/// A version it refuses may come all the same, let in for somebody who reads
/// another line under the same name: one answer goes to all who asked for it.
/// Then it is asked for once more, else a stranger's answer to that reading
/// would end the refresh.
async fn fetch_update<E>(
    exchange: &mut E,
    forwarder: Option<&Validator>,
    from: &SignedTrustContext,
    versioned: &Name,
) -> Result<Data, UpdateFetchError>
where
    E: CaExchange + ?Sized,
{
    let mut again = true;
    let (fetched, outcome) = loop {
        let expectation = forwarder.map(|v| v.expect_context_update(from, CONTEXT_EXPECTATION_TTL));
        let fetched = fetch_versioned_context(exchange, versioned).await;
        let outcome = expectation.map(|e| e.finish()).unwrap_or_default();
        let anothers = match (&fetched, &outcome.admitted) {
            (Ok(data), Some(admitted)) => admitted.wire != *data.raw(),
            (Ok(_), None) => true,
            (Err(_), _) => false,
        };
        if !(again && anothers && outcome.refused.is_some()) {
            break (fetched, outcome);
        }
        again = false;
    };
    fetched.map_err(|source| match (outcome.refused, source) {
        (Some(reason), _) => UpdateFetchError::Dropped(reason),
        // A final refusal is about what the version is; one for now
        // (`unverifiable`) is a fetch to try again, like no answer.
        (
            None,
            FetchContextError::Transport {
                source: CertError::Refused { reason, .. },
                ..
            },
        ) if reason.is_final() => UpdateFetchError::Dropped(format!("refused it ({reason})")),
        (None, source) => UpdateFetchError::Fetch(source),
    })
}

/// A refresh's [`VersionSource`]: each version fetched by its exact name,
/// `<ns>/32=trust-context/v=<N>`, from wherever the namespace is served.
struct ByName<'a, E: ?Sized> {
    exchange: &'a mut E,
    forwarder: Option<&'a Validator>,
    namespace: &'a Name,
    /// The newest version, already fetched once (and not following from the
    /// held version directly), so the walk does not fetch it again.
    newest: Option<(u64, Data)>,
    /// The version the walk went on from last.
    reached: u64,
    /// How long nothing that follows may be brought.
    patience: std::time::Duration,
    /// Nothing is fetched after this: `patience` since the last version that
    /// followed, and never after `end` ([`MAX_CATCH_UP_TIME`]).
    deadline: tokio::time::Instant,
    end: tokio::time::Instant,
}

impl<'a, E: ?Sized> ByName<'a, E> {
    fn new(
        exchange: &'a mut E,
        forwarder: Option<&'a Validator>,
        from: &'a SignedTrustContext,
        patience: std::time::Duration,
    ) -> Self {
        let now = tokio::time::Instant::now();
        let end = now + MAX_CATCH_UP_TIME;
        Self {
            exchange,
            forwarder,
            namespace: from.namespace(),
            newest: None,
            reached: from.version(),
            patience,
            deadline: end.min(now + patience),
            end,
        }
    }

    fn over(&self) -> String {
        format!(
            "the walk fetches for {} s at most, and for {} s that bring no version that follows",
            MAX_CATCH_UP_TIME.as_secs(),
            self.patience.as_secs()
        )
    }
}

impl<E> VersionSource for ByName<'_, E>
where
    E: CaExchange + Send + ?Sized,
{
    async fn fetch(&mut self, position: u64, from: &SignedTrustContext) -> Result<Data, Unfetched> {
        if let Some((_, data)) = self.newest.take_if(|(version, _)| *version == position) {
            return Ok(data);
        }
        if from.version() > self.reached {
            self.reached = from.version();
            self.deadline = self.end.min(tokio::time::Instant::now() + self.patience);
        }
        let versioned = rdr_prefix(self.namespace).append_version(position);
        let fetched = fetch_update(&mut *self.exchange, self.forwarder, from, &versioned);
        match tokio::time::timeout_at(self.deadline, fetched).await {
            Ok(fetched) => Ok(fetched?),
            Err(_) => Err(Unfetched::MissingUntil {
                next: u64::MAX,
                reason: self.over(),
            }),
        }
    }
}

/// Where the gap ends that a walk came to: the last of `positions` but their
/// end that follows from `from`, the version reached, looked for from that end
/// back to the first that isn't had. `None`: none does. What was fetched on the
/// way goes into `near`, for the walk to use. A recovery on an empty computer
/// numbers on by some sixty; asked for one after the other, each number that
/// isn't there would be waited for wherever several could have it.
async fn gap_ends<S>(
    follow: Follow,
    from: &SignedTrustContext,
    positions: RangeInclusive<u64>,
    source: &mut S,
    near: &mut HashMap<u64, Result<Data, Unfetched>>,
) -> Result<Option<u64>, CatchUpStop>
where
    S: VersionSource + ?Sized,
{
    let (first, last) = (*positions.start(), *positions.end());
    let earliest = first.max(last.saturating_sub(MAX_CATCH_UP_VERSIONS));
    for position in (earliest..last).rev() {
        match source.fetch(position, from).await {
            Ok(data) => {
                let opened = follow.open(from, &data).await;
                let follows =
                    opened.is_ok_and(|(next, _)| !follow.asks_between(from, position, Ok(&next)));
                near.insert(position, Ok(data));
                if follows {
                    return Ok(Some(position));
                }
            }
            Err(missing @ Unfetched::Missing(_)) => {
                near.insert(position, Err(missing));
                return Ok(None);
            }
            // A forwarder drops what doesn't follow from `from`: it is asked for
            // again when the walk has come to the one before.
            Err(Unfetched::Dropped(_)) => {}
            // Past its time a source gives nothing more, wherever it is asked.
            Err(Unfetched::MissingUntil { .. }) => return Ok(None),
        }
    }
    Ok(None)
}

/// Follow `held`'s namespace from `held` through `positions`, in order —
/// the versions this node is missing, oldest first — adopting nothing:
/// each version must be signed by an anchor of the version before it (the
/// continuity rule, [`open_context_update`]), the first by an anchor of
/// `held`. So a node holding `N` follows `N+1`, signed by a recovery key
/// that is an anchor of `N`, and then `N+2`, signed by the new root that
/// `N+1` installed, though `N+2` alone is not signed by any anchor of `N`.
///
/// - A position whose Data cannot be fetched is passed over — a version the
///   upstream never held, or a sequence number that carries none — as long
///   as a later one follows from the version reached; otherwise the walk
///   ends at that later one, naming the versions it missed.
/// - A Data that arrives and is refused (forged, foreign, or not signed by
///   an anchor of the version reached) is passed over in the same way, except
///   the last: nothing it says counts. After a first recovery whoever has the
///   old root can still sign versions, and numbers one that a second recovery
///   passes; a device that took the first must get past them.
/// - A position carrying a version not newer than the one reached is passed
///   over, except the last.
/// - The last position must be fetched and must follow.
///
/// At the first position that isn't had or is refused, the walk looks once from
/// the last one back for where the gap ends (`gap_ends`), and goes on there if
/// it finds it. The version it finds may come after a recovery and be signed by
/// the root that one replaced: if the last is refused then, the walk goes back
/// and takes the positions in between in order.
///
/// At most [`MAX_CATCH_UP_VERSIONS`] positions are walked; a longer range
/// is refused before anything is fetched — except for a self-certifying
/// namespace, whose walk is the only way to its newest version (a walk
/// from its genesis is longer still). A walk fetches at most
/// [`MAX_CATCH_UP_MISSES`] positions it passes over (nothing fetched, or a
/// version refused or not newer), then passes over the rest at once to the last
/// position; the source bounds its fetching in time too
/// ([`MAX_CATCH_UP_TIME`]). Returns every version reached,
/// oldest first: the last is the one at the last position (empty only for
/// an empty range). A walk that stops returns why, and the caller adopts
/// nothing: a node changes its held version only to the newest, so a
/// stopped walk changes nothing.
pub async fn follow_versions<S>(
    held: &SignedTrustContext,
    positions: RangeInclusive<u64>,
    source: &mut S,
) -> Result<Walk, CatchUpStop>
where
    S: VersionSource + ?Sized,
{
    walk_versions(Follow::Rule, held, positions, source).await
}

/// [`follow_versions`] by the signatures alone: for versions somebody this node
/// trusts took by the rule already (its agent), to see what was in them. Never to
/// adopt one.
pub async fn read_versions<S>(
    held: &SignedTrustContext,
    positions: RangeInclusive<u64>,
    source: &mut S,
) -> Result<Walk, CatchUpStop>
where
    S: VersionSource + ?Sized,
{
    walk_versions(Follow::Signatures, held, positions, source).await
}

/// Positions passed over: the first, the last, and why.
type Passed = (u64, u64, String);

/// [`follow_versions`], going by `follow`.
pub(crate) async fn walk_versions<S>(
    follow: Follow,
    held: &SignedTrustContext,
    positions: RangeInclusive<u64>,
    source: &mut S,
) -> Result<Walk, CatchUpStop>
where
    S: VersionSource + ?Sized,
{
    let (first, last) = (*positions.start(), *positions.end());
    if first > last {
        return Ok(Walk::default());
    }
    let gap = last - first + 1;
    let by_genesis = matches!(self_certifying_digest(held.namespace()), Ok(Some(_)));
    if gap > MAX_CATCH_UP_VERSIONS && !by_genesis {
        return Err(CatchUpStop::TooFar {
            gap,
            max: MAX_CATCH_UP_VERSIONS,
        });
    }
    let mut steps: Vec<ContextStep> = Vec::new();
    // Fetched already, on the way back to where a gap ends.
    let mut near: HashMap<u64, Result<Data, Unfetched>> = HashMap::new();
    let mut looked = false;
    // Before it went on where a gap ends: the versions reached, the misses, the
    // position passed over last and why, and `by_roots`.
    let mut jumped: Option<(usize, u64, Passed, bool)> = None;
    let mut first_refused: Option<RefusedVersion> = None;
    // Positions passed over since the last version reached.
    let mut passed: Option<Passed> = None;
    // The first refusal among them.
    let mut refused: Option<String> = None;
    // Whether the rule for roots refused one of them.
    let mut by_roots = false;
    // Positions fetched and passed over (nothing fetched, refused, or not newer).
    let mut misses: u64 = 0;
    let mut position = first;
    loop {
        if misses >= MAX_CATCH_UP_MISSES && position < last {
            // Only the last position is fetched now; it must follow.
            let reason = format!(
                "the walk fetches at most {MAX_CATCH_UP_MISSES} versions it cannot use (not \
                 served, refused, or not newer than the version reached) before going to v{last}"
            );
            let reason = match &refused {
                Some(refused) => format!("{refused}; {reason}"),
                None => reason,
            };
            let first = passed.map_or(position, |(first, _, _)| first);
            passed = Some((first, last - 1, reason));
            position = last;
        }
        let from: &SignedTrustContext = steps.last().map_or(held, |s| s.context.as_ref());
        let fetched = match near.remove(&position) {
            Some(fetched) => fetched,
            None => source.fetch(position, from).await,
        };
        // Refused, or why nothing was had.
        let unusable = match fetched {
            Ok(data) => match follow.open(from, &data).await {
                Ok((context, signer)) => {
                    steps.push(ContextStep {
                        context: Arc::new(context),
                        data,
                        signer,
                    });
                    (passed, refused, by_roots) = (None, None, false);
                    if position == last {
                        break;
                    }
                    position += 1;
                    continue;
                }
                Err(UpdateRefusal::NotNewer { .. }) if position < last => {
                    misses += 1;
                    position += 1;
                    continue;
                }
                Err(refusal) => Ok(refusal),
            },
            Err(Unfetched::Dropped(reason)) => Ok(UpdateRefusal::DroppedByForwarder(reason)),
            Err(Unfetched::Missing(reason)) if position < last => Err(reason),
            // Passed over up to `next`, never past the last position, which
            // must be fetched.
            Err(Unfetched::MissingUntil { next, reason }) if position < last => {
                let through = next.clamp(position + 1, last) - 1;
                passed = Some(match passed {
                    Some((first, _, _)) => (first, through, reason),
                    None => (position, through, reason),
                });
                position = through + 1;
                continue;
            }
            Err(Unfetched::Missing(reason) | Unfetched::MissingUntil { reason, .. }) => {
                return Err(CatchUpStop::Unreachable {
                    version: position,
                    reason,
                });
            }
        };
        let refusal = match unusable {
            Ok(refusal) if position == last => {
                if let Some((reached, missed, before, roots)) = jumped.take() {
                    by_roots = roots;
                    steps.truncate(reached);
                    misses = missed;
                    position = before.1 + 1;
                    refused = None;
                    passed = Some(before);
                    continue;
                }
                refusal
            }
            passed_over => {
                if let Ok(refusal) = &passed_over {
                    first_refused.get_or_insert_with(|| RefusedVersion {
                        version: position,
                        reason: refusal.to_string(),
                    });
                }
                misses += 1;
                let mut end = None;
                if !std::mem::replace(&mut looked, true) {
                    end = gap_ends(follow, from, position + 1..=last, source, &mut near).await?;
                    misses += u64::from(end.is_none());
                }
                let next = end.unwrap_or(position + 1);
                // A refusal is told rather than what else wasn't had.
                let told = match passed_over {
                    Ok(refusal) => {
                        by_roots |= refusal.by_roots();
                        let told = format!("v{position} was refused: {refusal}");
                        refused.get_or_insert(told).clone()
                    }
                    Err(reason) => refused.clone().unwrap_or(reason),
                };
                let first = passed.map_or(position, |(first, _, _)| first);
                if next > position + 1 {
                    let before = (first, position, told.clone());
                    jumped = Some((steps.len(), misses, before, by_roots));
                }
                passed = Some((first, next - 1, told));
                position = next;
                continue;
            }
        };
        return Err(match passed {
            Some((first, last, reason)) => CatchUpStop::Missing {
                first,
                last,
                reason,
                by_roots,
                version: position,
                refusal: Box::new(refusal),
            },
            None => CatchUpStop::Refused {
                version: position,
                refusal: Box::new(refusal),
            },
        });
    }
    Ok(Walk {
        steps,
        refused: first_refused,
    })
}

/// Check the namespace `namespace` for a newer version of the context held
/// in `keyring`, and adopt it if it passes [`open_context_update`]:
///
/// 1. Metadata Interest `/<ns>/32=trust-context/32=metadata` (MustBeFresh)
///    through `exchange` → the newest version's name. Not newer than held:
///    nothing else is fetched. Nobody answers: the versions after the held
///    one are looked for by exact name, one after the other, and the last
///    that follows is adopted.
/// 2. Fetch that version. When the Interests go through a validating
///    forwarder, pass its `forwarder` validator: it is told to expect an
///    update signed by an anchor of the held version
///    ([`Validator::expect_context_update`]), so it admits it even if it does
///    not hold the context itself, and a refused one is reported with why.
/// 3. Continuity and version ([`open_context_update`]). When it is not
///    signed by an anchor of the held version (or the forwarder dropped it)
///    and there are versions in between, follow them by exact name, oldest
///    first, each under the continuity rule from the one before
///    ([`follow_versions`], the forwarder expecting each in turn).
/// 4. Adopt the newest with [`Keyring::adopt_update_from`]: only if the
///    keyring still holds the version it was checked against (nothing
///    changed the namespace during the fetches, which hold no lock) and it
///    is strictly newer. The versions walked through are returned for the
///    caller to keep and serve; they are not adopted one by one.
///
/// A refused or failed refresh — the newest not reached — leaves the held
/// version in force.
pub async fn refresh_context<E>(
    keyring: &Keyring,
    forwarder: Option<&Validator>,
    exchange: &mut E,
    namespace: &Name,
) -> Result<ContextRefresh, RefreshError>
where
    E: CaExchange + Send + ?Sized,
{
    let (newest, patience) = (NEWEST_WAITS, MAX_CATCH_UP_TIME);
    refresh_context_within(keyring, forwarder, exchange, namespace, newest, patience).await
}

/// [`refresh_context`] where the one asked is one of several: the newest
/// version's name is waited for `newest` at most, and what comes after it for
/// `patience` at most since the last version that followed.
pub async fn refresh_context_within<E>(
    keyring: &Keyring,
    forwarder: Option<&Validator>,
    exchange: &mut E,
    namespace: &Name,
    newest: std::time::Duration,
    patience: std::time::Duration,
) -> Result<ContextRefresh, RefreshError>
where
    E: CaExchange + Send + ?Sized,
{
    // Another adoption that came first is no failure: what is still newer than
    // what it brought is fetched from there. Each time round a newer version is
    // held than before.
    loop {
        let once = refresh_once(keyring, forwarder, exchange, namespace, newest, patience);
        if let Some(refreshed) = once.await? {
            return Ok(refreshed);
        }
    }
}

/// [`refresh_context_within`], once from the version held now. `None`: another
/// one is held meanwhile, still older than the newest fetched.
async fn refresh_once<E>(
    keyring: &Keyring,
    forwarder: Option<&Validator>,
    exchange: &mut E,
    namespace: &Name,
    newest: std::time::Duration,
    patience: std::time::Duration,
) -> Result<Option<ContextRefresh>, RefreshError>
where
    E: CaExchange + Send + ?Sized,
{
    let held = keyring
        .contexts()
        .into_iter()
        .find(|c| c.namespace() == namespace)
        .ok_or_else(|| RefreshError::NotHeld(namespace.to_string()))?;
    let fetch_failed = |source| RefreshError::Fetch {
        namespace: namespace.to_string(),
        held: held.version(),
        source,
    };
    let refused = |refusal| RefreshError::Refused {
        namespace: namespace.to_string(),
        held: held.version(),
        refusal,
    };

    let asked = fetch_context_pointer(exchange, namespace);
    let pointer = match tokio::time::timeout(newest, asked).await {
        Ok(pointer) => pointer,
        Err(_) => Err(FetchContextError::Transport {
            name: crate::onboarding::rdr_metadata_name(namespace).to_string(),
            source: CertError::Transport(format!(
                "nobody answered within {} s",
                newest.as_secs_f32()
            )),
        }),
    };
    let pointer = match pointer {
        Ok(pointer) => pointer,
        Err(source @ FetchContextError::Transport { .. }) => {
            let mut versions = ByName::new(exchange, forwarder, &held, patience);
            let (mut found, first_refused) = seek_upward(&held, &mut versions).await?;
            let Some(newest) = found.pop() else {
                if let Some((version, refusal)) = first_refused {
                    let refusal = UpdateRefusal::CatchUp {
                        held: held.version(),
                        offered: version,
                        stop: CatchUpStop::Refused {
                            version,
                            refusal: Box::new(refusal),
                        },
                    };
                    tell_refused(keyring, &held, None, &refusal);
                    return Err(refused(refusal));
                }
                return Err(RefreshError::NoAnswer {
                    namespace: namespace.to_string(),
                    held: held.version(),
                    source,
                });
            };
            let walk = Walk {
                steps: found,
                refused: first_refused.map(|(version, refusal)| RefusedVersion {
                    version,
                    reason: refusal.to_string(),
                }),
            };
            return adopt_reached(keyring, &held, newest, walk).await;
        }
        Err(source) => return Err(fetch_failed(source)),
    };
    // `fetch_context_pointer` confines the pointer to `<ns>/32=trust-context/v=<N>`.
    let offered = pointer
        .components()
        .last()
        .and_then(NameComponent::as_version)
        .unwrap_or_default();
    if offered == held.version() {
        return Ok(Some(ContextRefresh::Current { version: offered }));
    }
    if offered < held.version() {
        return Ok(Some(ContextRefresh::UpstreamOlder {
            held: held.version(),
            offered,
        }));
    }

    let mut versions = ByName::new(exchange, forwarder, &held, patience);
    let reached = reach_newest(Follow::Rule, &mut versions, &held, offered, &pointer).await;
    let (newest, walk) = reached.map_err(|unreached| match unreached {
        Unreached::Refused(refusal) => {
            let offered = versions.newest.as_ref().map(|(_, data)| data);
            tell_refused(keyring, &held, offered, &refusal);
            refused(refusal)
        }
        Unreached::Fetch(source) => fetch_failed(source),
    })?;

    adopt_reached(keyring, &held, newest, walk).await
}

/// Adopt `newest`, reached from the held version `held` through `walk`, unless a
/// recovery in it is refused ([`check_recoveries`]). Where another adoption came
/// first: what `newest` is beside the version held now, `None` when it is newer.
async fn adopt_reached(
    keyring: &Keyring,
    held: &Arc<SignedTrustContext>,
    newest: ContextStep,
    walk: Walk,
) -> Result<Option<ContextRefresh>, RefreshError> {
    let namespace = held.namespace();
    if let Err(refusal) = check_recoveries(keyring, held, &walk.steps, &newest).await {
        tell_refused(keyring, held, Some(&newest.data), &refusal);
        return Err(RefreshError::Refused {
            namespace: namespace.to_string(),
            held: held.version(),
            refusal,
        });
    }
    let ContextStep {
        context,
        data,
        signer,
    } = newest;
    let offered = context.version();
    match keyring.adopt_update_from(held, Arc::clone(&context)) {
        Ok(()) => {}
        Err(None) => return Err(RefreshError::NotHeld(namespace.to_string())),
        Err(Some(now)) => {
            return Ok(match now.cmp(&offered) {
                Ordering::Less => None,
                Ordering::Equal => Some(ContextRefresh::Current { version: now }),
                Ordering::Greater => Some(ContextRefresh::UpstreamOlder { held: now, offered }),
            });
        }
    }
    let revoked = context
        .revocations()
        .iter()
        .filter(|r| !held.revocations().contains(r))
        .cloned()
        .collect();
    Ok(Some(ContextRefresh::Updated(ContextUpdate {
        previous: held.version(),
        context,
        data,
        signer,
        revoked,
        walked: walk.steps,
        refused: walk.refused,
    })))
}

/// The last version that follows from `held` with the same roots, of those that
/// `exchange` has; `None`: not one. That is its newest, if that follows from
/// `held` at once, whatever it lacks in between. Else they are asked for by name
/// one after the other, up to the first recovery or the first one missing. Ends
/// after `within`. Adopts nothing.
pub async fn last_of_these_roots<E>(
    forwarder: Option<&Validator>,
    exchange: &mut E,
    held: &SignedTrustContext,
    within: std::time::Duration,
) -> Option<Arc<SignedTrustContext>>
where
    E: CaExchange + Send + ?Sized,
{
    let until = tokio::time::Instant::now() + within;
    let newest = crate::onboarding::fetch_context(exchange, held.namespace());
    if let Ok(newest) = tokio::time::timeout_at(until, newest).await.ok()?
        && let Ok((next, _)) = open_context_update(held, &newest).await
        && !held.changes_roots(&next)
    {
        return Some(Arc::new(next));
    }
    let mut versions = ByName::new(exchange, forwarder, held, within);
    let mut last: Option<Arc<SignedTrustContext>> = None;
    loop {
        let from = last.as_deref().unwrap_or(held);
        let asked = versions.fetch(from.version() + 1, from);
        let Ok(Ok(data)) = tokio::time::timeout_at(until, asked).await else {
            return last;
        };
        match open_context_update(from, &data).await {
            Ok((next, _)) if !held.changes_roots(&next) => last = Some(Arc::new(next)),
            _ => return last,
        }
    }
}

/// What somebody has of a namespace's trust contexts, read to be judged.
#[derive(Debug)]
pub struct OfferedLine {
    pub newest: ContextStep,
    /// By the signatures alone it follows from a version kept here, or is one.
    pub tied: bool,
    /// It is newer than the version held here, and follows from it by the rule for
    /// roots: a refresh takes it.
    pub follows: bool,
    /// Of a self-certifying namespace the versions from its first on that lead to the
    /// newest by the signatures, that one not among them: with it the line is adopted
    /// where nothing is held ([`crate::adopt_introduced`]).
    pub lineage: Vec<bytes::Bytes>,
}

/// How long reading a line may take beside its newest version.
const LINE_READ: std::time::Duration = std::time::Duration::from_secs(10);

/// Up to how far behind the last one found a later version is looked for, when nothing says
/// which is the newest: at each number close by, then at every other one. A recovery from a
/// kit's own copy goes on 64 numbers later, and takes two versions.
const EACH_UP_TO: u64 = 8;
const LATER_UP_TO: u64 = 74;

/// Versions by exact name, whoever signed them, each asked for once.
struct AnyByName<'a, E: ?Sized> {
    exchange: &'a mut E,
    forwarder: Option<&'a Validator>,
    namespace: &'a Name,
    had: std::collections::HashMap<u64, Option<Data>>,
    until: tokio::time::Instant,
}

impl<E> AnyByName<'_, E>
where
    E: CaExchange + Send + ?Sized,
{
    async fn get(&mut self, name: &Name) -> Result<Data, FetchContextError> {
        // Without it a validating forwarder drops what no root held here signed.
        let expected = self.forwarder.map(|v| {
            let namespace = self.namespace.clone();
            v.expect_any_context(namespace, crate::onboarding::CONTEXT_EXPECTATION_TTL)
        });
        let got = fetch_versioned_context(&mut *self.exchange, name).await;
        drop(expected);
        got
    }
}

impl<E> AnyByName<'_, E>
where
    E: CaExchange + Send + ?Sized,
{
    /// The newest version there, looked for by exact name from `held` on, which may be
    /// missing itself, up to [`LATER_UP_TO`]; else the last one before it. A link for the
    /// news alone carries so many Interests a while, and more than one look is to fit.
    async fn newest_by_name(&mut self, held: &SignedTrustContext) -> Option<Data> {
        let mut newest = None;
        let (mut from, mut on) = (held.version(), 0);
        while on <= LATER_UP_TO {
            match self.fetch(from + on, held).await {
                Ok(data) => {
                    newest = Some(data);
                    (from, on) = (from + on, 0);
                }
                Err(Unfetched::Missing(_)) => {}
                // A later one may be there: which is the last isn't known.
                Err(_) => return None,
            }
            on += if on < EACH_UP_TO { 1 } else { 2 };
        }
        for before in (1..held.version()).rev() {
            if newest.is_some() {
                break;
            }
            match self.fetch(before, held).await {
                Ok(data) => newest = Some(data),
                Err(Unfetched::Missing(_)) => {}
                Err(_) => break,
            }
        }
        newest
    }
}

impl<E> VersionSource for AnyByName<'_, E>
where
    E: CaExchange + Send + ?Sized,
{
    async fn fetch(&mut self, at: u64, _: &SignedTrustContext) -> Result<Data, Unfetched> {
        if !self.had.contains_key(&at) {
            let name = rdr_prefix(self.namespace).append_version(at);
            let until = self.until;
            let got = tokio::time::timeout_at(until, self.get(&name)).await;
            let got = got.map_err(|_| Unfetched::MissingUntil {
                next: u64::MAX,
                reason: "it took too long".into(),
            })?;
            // There, and refused on this node, as a copy forged on the way is: not "not there".
            if let Err(FetchContextError::Transport {
                source: CertError::Refused { .. },
                ..
            }) = &got
            {
                return Err(Unfetched::MissingUntil {
                    next: u64::MAX,
                    reason: "it was dropped here; ask again".into(),
                });
            }
            self.had.insert(at, got.ok());
        }
        let had = self.had[&at].as_ref();
        had.map(|data| Data::decode(data.raw().clone()).expect("decoded before"))
            .ok_or_else(|| Unfetched::Missing("not there".into()))
    }
}

/// The newest trust context of the namespace of `held` that `exchange` gives, whoever
/// signed it, and how it hangs together with that and with `kept`, the versions kept here,
/// oldest first. Adopts nothing.
pub async fn read_line<E>(
    forwarder: Option<&Validator>,
    exchange: &mut E,
    held: &SignedTrustContext,
    kept: &[(SignedTrustContext, Data)],
) -> Result<OfferedLine, FetchContextError>
where
    E: CaExchange + Send + ?Sized,
{
    let namespace = held.namespace();
    let pointer = fetch_context_pointer(&mut *exchange, namespace).await;
    let mut source = AnyByName {
        exchange,
        forwarder,
        namespace,
        had: std::collections::HashMap::new(),
        until: tokio::time::Instant::now() + LINE_READ,
    };
    let data = match pointer {
        Ok(pointer) => source.get(&pointer).await?,
        // A link for a namespace's news alone takes nobody's word for which is the newest.
        Err(e) => source.newest_by_name(held).await.ok_or(e)?,
    };
    let again = Data::decode(data.raw().clone()).expect("decoded before");
    if let Some(version) = version_of(&data) {
        source.had.insert(version, Some(again));
    }
    judge_line(held, kept, data, &mut source).await
}

/// How `data`, whoever signed it, hangs together with `held` and with `kept`, the versions
/// of its namespace kept here, oldest first; `source` gives those between, `data` among
/// them. Adopts nothing.
pub async fn judge_line<S>(
    held: &SignedTrustContext,
    kept: &[(SignedTrustContext, Data)],
    data: Data,
    source: &mut S,
) -> Result<OfferedLine, FetchContextError>
where
    S: VersionSource + ?Sized,
{
    let namespace = held.namespace();
    let began = tokio::time::Instant::now();
    let unfit = |why: String| FetchContextError::Transport {
        name: data.name.to_string(),
        source: CertError::Transport(why),
    };
    let (context, signer) = SignedTrustContext::open_received(&data)
        .await
        .map_err(|e| unfit(e.to_string()))?;
    if context.namespace() != namespace {
        return Err(unfit(format!("it isn't {namespace}'s")));
    }
    let last = context.version();
    let again = |data: &Data| Data::decode(data.raw().clone()).expect("decoded before");

    let mut lineage = Vec::new();
    if matches!(self_certifying_digest(namespace), Ok(Some(_))) {
        // Its own first version, which the name proves false or not. The one kept here may be
        // of a thief's line, which this one doesn't follow from.
        let first = match last {
            1 => again(&data),
            _ => match source.fetch(1, &context).await {
                Ok(first) => first,
                Err(e) => match kept.iter().find(|(ctx, _)| ctx.version() == 1) {
                    Some((_, first)) => again(first),
                    None => return Err(unfit(format!("its first version didn't come: {e:?}"))),
                },
            },
        };
        let genesis = Genesis::open_received(&first)
            .await
            .map_err(|e| unfit(e.to_string()))?;
        if last > 1 {
            let walk = read_versions(genesis.context(), 2..=last, source).await;
            let walk = walk.map_err(|e| unfit(e.to_string()))?;
            let steps = walk.steps.iter().filter(|s| s.context.version() < last);
            lineage.push(first.raw().clone());
            lineage.extend(steps.map(|s| s.data.raw().clone()));
        }
    }
    let mut tied = false;
    for (from, wire) in kept.iter().rev() {
        tied = wire.raw() == data.raw()
            || (from.version() < last
                && read_versions(from, from.version() + 1..=last, source)
                    .await
                    .is_ok());
        if tied || began.elapsed() >= LINE_READ {
            break;
        }
    }
    let follows = last > held.version()
        && (open_context_update(held, &data).await.is_ok()
            || follow_versions(held, held.version() + 1..=last, source)
                .await
                .is_ok());
    Ok(OfferedLine {
        newest: ContextStep {
            context: Arc::new(context),
            data,
            signer,
        },
        tied,
        follows,
        lineage,
    })
}

/// How long the newest version's name is waited for. With [`SEEK_WAITS`], what
/// a look costs where nobody answers.
const NEWEST_WAITS: std::time::Duration = std::time::Duration::from_millis(10_500);

/// How long a version looked for by name is waited for: longer than a
/// forwarder that has the namespace takes to give it, or to say that it hasn't
/// that one. Nobody answers then.
const SEEK_WAITS: std::time::Duration = std::time::Duration::from_secs(3);

/// The versions that follow from `held`, looked for by exact name one after
/// the other from the one after it, oldest first: where nothing says which is
/// the newest. A link that carries a namespace's news takes nobody's word for
/// that (ndn-link.md §8.11), and whoever has versions refuses one it hasn't
/// at once. So where nobody answers for anything, one name is asked for. It ends
/// at a name nobody answers for within [`SEEK_WAITS`], after
/// [`MAX_CATCH_UP_MISSES`] that aren't there or don't follow, and when the
/// time of `versions` is over. Adopts nothing. With the first version refused
/// and why.
#[allow(clippy::type_complexity)]
async fn seek_upward<E>(
    held: &SignedTrustContext,
    versions: &mut ByName<'_, E>,
) -> Result<(Vec<ContextStep>, Option<(u64, UpdateRefusal)>), RefreshError>
where
    E: CaExchange + Send + ?Sized,
{
    let mut found: Vec<ContextStep> = Vec::new();
    let mut refused = None;
    let (mut position, mut misses) = (held.version() + 1, 0);
    while misses < MAX_CATCH_UP_MISSES {
        let from = found.last().map_or(held, |s| s.context.as_ref());
        let asked = tokio::time::timeout(SEEK_WAITS, versions.fetch(position, from));
        let refusal = match asked.await {
            Ok(Ok(data)) => match open_context_update(from, &data).await {
                Ok((context, signer)) => {
                    found.push(ContextStep {
                        context: Arc::new(context),
                        data,
                        signer,
                    });
                    position += 1;
                    continue;
                }
                Err(refusal) => Some(refusal),
            },
            Err(_) | Ok(Err(Unfetched::MissingUntil { .. })) => break,
            Ok(Err(Unfetched::Dropped(reason))) => Some(UpdateRefusal::DroppedByForwarder(reason)),
            Ok(Err(Unfetched::Missing(_))) => None,
        };
        if let Some(refusal) = refusal {
            refused.get_or_insert((position, refusal));
        }
        misses += 1;
        position += 1;
    }
    Ok((found, refused))
}

/// Why [`reach_newest`] did not reach the newest version.
enum Unreached {
    Refused(UpdateRefusal),
    Fetch(FetchContextError),
}

/// From `from`, the newest version `offered`, named `pointer`: fetched as
/// an update of `from` and taken when it follows ([`Follow::open`]); else,
/// or when it lists a kit that `from` doesn't, reached by walking the versions
/// in between, if any lie there ([`walk_versions`]). Adopts nothing. The newest,
/// and the versions walked to it, oldest first.
async fn reach_newest<E>(
    follow: Follow,
    versions: &mut ByName<'_, E>,
    from: &SignedTrustContext,
    offered: u64,
    pointer: &Name,
) -> Result<(ContextStep, Walk), Unreached>
where
    E: CaExchange + Send + ?Sized,
{
    let fetched = fetch_update(&mut *versions.exchange, versions.forwarder, from, pointer);
    let fetched = tokio::time::timeout_at(versions.deadline, fetched).await;
    let direct = match fetched.unwrap_or_else(|_| {
        Err(UpdateFetchError::Fetch(FetchContextError::Transport {
            name: pointer.to_string(),
            source: CertError::Transport(versions.over()),
        }))
    }) {
        Ok(data) => {
            let opened = follow.open(from, &data).await;
            let kept = Data::decode(data.raw().clone()).expect("decoded before");
            versions.newest = Some((offered, kept));
            opened.map(|(context, signer)| ContextStep {
                context: Arc::new(context),
                data,
                signer,
            })
        }
        Err(UpdateFetchError::Dropped(reason)) => Err(UpdateRefusal::DroppedByForwarder(reason)),
        Err(UpdateFetchError::Fetch(source)) => return Err(Unreached::Fetch(source)),
    };
    let opened = direct.as_ref().map(|step| step.context.as_ref());
    if follow.asks_between(from, offered, opened) {
        let between = from.version() + 1..=offered;
        match walk_versions(follow, from, between, versions).await {
            Ok(mut walk) => {
                let newest =
                    (walk.steps.pop()).expect("a walk that succeeds ends at its last position");
                return Ok((newest, walk));
            }
            Err(stop) if direct.is_err() => {
                return Err(Unreached::Refused(UpdateRefusal::CatchUp {
                    held: from.version(),
                    offered,
                    stop,
                }));
            }
            // It follows all the same; its new kits don't count.
            Err(_) => {}
        }
    }
    match direct {
        Ok(newest) => Ok((newest, Walk::default())),
        Err(refusal) => Err(Unreached::Refused(refusal)),
    }
}

/// [`adopt_by_name`] of a namespace held already (`held`): it moves on only
/// as a refresh moves it ([`refresh_context`]) — the newest version fetched
/// as an update of the held one, a validating `forwarder` told to expect a
/// version signed by an anchor of the held version
/// ([`Validator::expect_context_update`]), never one signed by the key the
/// name hashes — and reached directly or by walking from the held version.
/// So after a recovery, a version the (perhaps stolen) genesis key signs is
/// neither admitted by the forwarder nor adopted, and a holder behind
/// reaches the recovered line's newest. Already at the newest, that
/// version's Data is fetched the same way and must be the held version.
/// A newest version older than `min_version`, or than the held one, is
/// refused before anything is fetched or adopted. Returns the versions
/// walked through as [`LinkAdoption::earlier`], to keep and serve.
async fn adopt_held_by_name<E>(
    keyring: &Keyring,
    forwarder: Option<&Validator>,
    exchange: &mut E,
    held: Arc<SignedTrustContext>,
    min_version: Option<u64>,
) -> Result<LinkAdoption, AdoptError>
where
    E: CaExchange + Send + ?Sized,
{
    let namespace = held.namespace();
    let fetch_failed = |source| AdoptError::Fetch {
        namespace: namespace.to_string(),
        source,
    };
    let pointer = fetch_context_pointer(&mut *exchange, namespace)
        .await
        .map_err(fetch_failed)?;
    // `fetch_context_pointer` confines the pointer to `<ns>/32=trust-context/v=<N>`.
    let offered = pointer
        .components()
        .last()
        .and_then(NameComponent::as_version)
        .unwrap_or_default();
    if let Some(required) = min_version.filter(|&required| offered < required) {
        return Err(AdoptError::Downgrade { offered, required });
    }
    if offered < held.version() {
        return Err(AdoptError::Rollback {
            offered,
            held: held.version(),
        });
    }
    if offered == held.version() {
        let data = fetch_update(&mut *exchange, forwarder, &held, &pointer)
            .await
            .map_err(|e| match e {
                UpdateFetchError::Fetch(source) => fetch_failed(source),
                UpdateFetchError::Dropped(reason) => AdoptError::WrongContext {
                    namespace: namespace.to_string(),
                    reason,
                },
            })?;
        let (context, _) = SignedTrustContext::open_received(&data).await?;
        // The held version as is, else refused (a fork).
        let context = adopt_checked(keyring, Arc::new(context), Some(&data)).await?;
        return Ok(LinkAdoption {
            context,
            data,
            fetched: true,
            earlier: Vec::new(),
            offline_genesis: false,
        });
    }
    let mut versions = ByName::new(exchange, forwarder, &held, MAX_CATCH_UP_TIME);
    let not_continuous = |refusal| AdoptError::NotContinuous {
        namespace: namespace.to_string(),
        held: held.version(),
        offered,
        refusal: Box::new(refusal),
    };
    let (newest, walk) = reach_newest(Follow::Rule, &mut versions, &held, offered, &pointer)
        .await
        .map_err(|unreached| match unreached {
            Unreached::Refused(refusal) => not_continuous(refusal),
            Unreached::Fetch(source) => fetch_failed(source),
        })?;
    check_recoveries(keyring, &held, &walk.steps, &newest)
        .await
        .map_err(not_continuous)?;
    if let Some(refused) = &walk.refused {
        refused.warn(namespace);
    }
    if keyring
        .adopt_update_from(&held, Arc::clone(&newest.context))
        .is_err()
    {
        // Changed meanwhile: it moves on only by continuity from what is
        // held now.
        adopt_checked(keyring, Arc::clone(&newest.context), Some(&newest.data)).await?;
    }
    Ok(LinkAdoption {
        context: newest.context,
        data: newest.data,
        fetched: true,
        earlier: walk.steps,
        offline_genesis: false,
    })
}

/// The version a context Data's name carries (`…/v=<N>`), if any.
pub(crate) fn version_of(data: &Data) -> Option<u64> {
    data.name.components().last()?.as_version()
}

/// Adopt the self-certifying namespace `namespace`
/// (`/user/<0xA1: SHA-256 of an Ed25519 key>`) by its name alone — the
/// name is the expected fingerprint of its genesis root, so nothing else is
/// needed (`docs/specs/trust-context.md` §4.5):
///
/// 1. Version 1, `<ns>/32=trust-context/v=1`, and the newest version's
///    name (RDR metadata) are fetched through `exchange`; a validating
///    `forwarder` is told to expect a context of `namespace` signed by the
///    key the name hashes ([`Validator::expect_context`]).
/// 2. Version 1 must be its genesis ([`Genesis::open_received`]): signed
///    with Ed25519 by an anchor of its own whose raw public key's SHA-256 is
///    the name's last component. A forged genesis is refused here.
/// 3. The newest, not older than `min_version`, is reached from the
///    genesis by the continuity rule — directly, or by walking the versions
///    in between ([`follow_versions`]) — so a recovery, or a root moved to
///    another key type, keeps the name.
/// 4. It is adopted with the genesis ([`Keyring::adopt_genesis`]).
///
/// A namespace held already moves on only as a refresh moves it, from the
/// held version (see `adopt_held_by_name`), never from its genesis key.
/// The adoption returns the genesis and the versions walked
/// ([`LinkAdoption::earlier`]): keep them with the newest
/// ([`crate::persist_adoption`]), since a restart takes the namespace again
/// only from its genesis.
pub async fn adopt_by_name<E>(
    keyring: &Keyring,
    forwarder: Option<&Validator>,
    exchange: &mut E,
    namespace: &Name,
    min_version: Option<u64>,
) -> Result<LinkAdoption, AdoptError>
where
    E: CaExchange + Send + ?Sized,
{
    adopt_by_name_checking(keyring, forwarder, exchange, namespace, min_version, None).await
}

/// Adopt the self-certifying namespace `namespace` by its name alone, as
/// [`adopt_by_name`] does, for one scope of its holder's alone
/// (`docs/specs/heap.md` §9.4): into no keyring a node judges by, but
/// as a [`ScopedContext`] that its holder judges that scope's data by
/// ([`Keyring::with_scoped_view`]), so no other path ever sees it.
///
/// Not held (`held` is `None`): version 1 is fetched and checked as the
/// genesis the name hashes, and the newest is reached from it. Held as
/// `held`: a refresh from that version, by the continuity rule — never a
/// fresh check from the genesis key, so a thief's branch after a recovery
/// is refused as [`adopt_by_name`] refuses it for a held namespace. The
/// fetches, the walk and its bounds ([`MAX_CATCH_UP_MISSES`],
/// [`MAX_CATCH_UP_TIME`]), a validating `forwarder`'s expectation and the
/// refusals are [`adopt_by_name`]'s. The result carries the newest
/// version's signed Data ([`ScopedContext::data`]), for the holder to keep
/// and adopt from again after a restart, as `held`.
pub async fn adopt_scoped<E>(
    forwarder: Option<&Validator>,
    exchange: &mut E,
    namespace: &Name,
    held: Option<&ScopedContext>,
) -> Result<ScopedContext, AdoptError>
where
    E: CaExchange + Send + ?Sized,
{
    let scratch = Keyring::new();
    if let Some(held) = held {
        if held.namespace() != namespace {
            return Err(AdoptError::NamespaceMismatch {
                expected: namespace.to_string(),
                found: held.namespace().to_string(),
            });
        }
        if let Err(refusal) = scratch.adopt_genesis(held.genesis(), Arc::clone(held.context())) {
            refused(refusal, held.context().version())?;
        }
    }
    let adoption = adopt_by_name(&scratch, forwarder, exchange, namespace, None).await?;
    let reached = |refusal| match refused(refusal, adoption.context.version()) {
        Ok(_) => AdoptError::GenesisRequired {
            namespace: namespace.to_string(),
            version: adoption.context.version(),
        },
        Err(e) => e,
    };
    let scoped = match held {
        Some(held) => {
            let newest = scratch
                .held(namespace)
                .unwrap_or_else(|| Arc::clone(held.context()));
            held.moved_on(newest).map_err(reached)?
        }
        None => {
            let first = adoption
                .earlier
                .first()
                .map_or(&adoption.data, |step| &step.data);
            let genesis = Genesis::open_received(first).await?;
            ScopedContext::new(genesis, Arc::clone(&adoption.context)).map_err(reached)?
        }
    };
    // The newest version's signed Data, for its holder to keep.
    if scoped.context().version() == adoption.context.version() {
        return scoped.with_data(&adoption.data).map_err(reached);
    }
    Ok(scoped)
}

/// [`adopt_by_name`] of a namespace a link names, `inline_genesis` the
/// version 1 the link carries inline, if it does. Not held, that version 1
/// is checked as the namespace's genesis, then compared with the one
/// fetched: a different one is refused as a fork
/// ([`AdoptError::GenesisFork`]) — two versions 1 signed by the key the
/// name hashes — and nothing is adopted. It is never adopted in place of
/// the fetched one: a thief holding a stolen genesis key can sign a version
/// 1 of his own, and only the network shows which line the owner's devices
/// serve.
pub(crate) async fn adopt_by_name_checking<E>(
    keyring: &Keyring,
    forwarder: Option<&Validator>,
    exchange: &mut E,
    namespace: &Name,
    min_version: Option<u64>,
    inline_genesis: Option<&Data>,
) -> Result<LinkAdoption, AdoptError>
where
    E: CaExchange + Send + ?Sized,
{
    let digest =
        self_certifying_digest(namespace)?.ok_or_else(|| GenesisError::NotSelfCertifying {
            namespace: namespace.to_string(),
        })?;
    if let Some(held) = keyring.held(namespace) {
        return adopt_held_by_name(keyring, forwarder, exchange, held, min_version).await;
    }

    // A link's own version 1: a genesis of this namespace, or no use at all.
    let inline_genesis = match inline_genesis {
        Some(data) => {
            let inline = Genesis::open_received(data).await?;
            if inline.namespace() != namespace {
                return Err(AdoptError::NamespaceMismatch {
                    expected: namespace.to_string(),
                    found: inline.namespace().to_string(),
                });
            }
            Some(inline)
        }
        None => None,
    };

    let expectation =
        forwarder.map(|v| v.expect_context(namespace.clone(), digest, CONTEXT_EXPECTATION_TTL));
    let fetched = async {
        let genesis =
            fetch_versioned_context(&mut *exchange, &rdr_prefix(namespace).append_version(1))
                .await?;
        let pointer = fetch_context_pointer(&mut *exchange, namespace).await?;
        Ok::<_, FetchContextError>((genesis, pointer))
    }
    .await;
    let outcome = expectation.map(|e| e.finish()).unwrap_or_default();
    let (genesis, pointer) = fetched.map_err(|source| match outcome.refused {
        Some(reason) => AdoptError::WrongContext {
            namespace: namespace.to_string(),
            reason,
        },
        None => AdoptError::GenesisUnreachable {
            namespace: namespace.to_string(),
            source: Box::new(source),
        },
    })?;
    let genesis = Genesis::open_received(&genesis).await?;
    if let Some(inline) = &inline_genesis
        && inline.data().content() != genesis.data().content()
    {
        return Err(AdoptError::GenesisFork {
            namespace: namespace.to_string(),
        });
    }
    // `fetch_context_pointer` confines the pointer to `<ns>/32=trust-context/v=<N>`.
    let offered = pointer
        .components()
        .last()
        .and_then(NameComponent::as_version)
        .unwrap_or_default();
    if let Some(required) = min_version.filter(|&required| offered < required) {
        return Err(AdoptError::Downgrade { offered, required });
    }
    let first = ContextStep {
        context: Arc::clone(genesis.context()),
        data: Data::decode(genesis.data().raw().clone())
            .map_err(|e| AdoptError::BadData(e.to_string()))?,
        signer: genesis.root().clone(),
    };
    let (newest, earlier) = if offered <= 1 {
        (first, Vec::new())
    } else {
        let from = genesis.context();
        let mut versions = ByName::new(exchange, forwarder, from, MAX_CATCH_UP_TIME);
        let reached = reach_newest(Follow::Signatures, &mut versions, from, offered, &pointer);
        let (newest, walk) = reached.await.map_err(|unreached| match unreached {
            Unreached::Refused(refusal) => AdoptError::NotReached {
                namespace: namespace.to_string(),
                version: offered,
                refusal: Box::new(refusal),
            },
            // Version 1 and the pointer answered: not "nothing
            // answered" — a recovery must not take it for that.
            Unreached::Fetch(source) => AdoptError::NewestUnreachable {
                namespace: namespace.to_string(),
                offered,
                source: Box::new(source),
            },
        })?;
        if let Some(refused) = &walk.refused {
            refused.warn(namespace);
        }
        (newest, std::iter::once(first).chain(walk.steps).collect())
    };
    if let Err(refusal) = keyring.adopt_genesis(&genesis, Arc::clone(&newest.context)) {
        // Taken meanwhile by another adoption: this one moves it on only
        // by continuity from what is held.
        refused(refusal, newest.context.version())?;
        adopt_checked(keyring, Arc::clone(&newest.context), Some(&newest.data)).await?;
    }
    Ok(LinkAdoption {
        context: newest.context,
        data: newest.data,
        fetched: true,
        earlier,
        offline_genesis: false,
    })
}

/// Confirm by name every version of a self-certifying namespace taken
/// offline from an introduction's lineage ([`crate::adopt_introduced`]):
/// `taken` is what this node took, version 1 first, strictly increasing,
/// with versions between possibly absent (the versions its
/// [`crate::OfflineMark`] names); versions out of order or repeated are
/// refused ([`AdoptError::BadData`]). Each is fetched by its exact name
/// through `exchange` — version 1 with a validating `forwarder` told to
/// expect a context signed by the key the name hashes, each later one told
/// to expect an update signed by an anchor of the version taken before it —
/// and compared with the one taken. Only the taken versions are fetched,
/// not the versions between them.
///
/// - Every one the same: `Ok`, and the mark may go.
/// - Another version 1 the key the name hashes signed
///   ([`AdoptError::GenesisFork`]), or another version at a taken number
///   that follows validly from the version taken before it
///   ([`AdoptError::LineageFork`]): two lines exist. Whoever holds an old root
///   can make the other, so the caller drops nobody and tells the person.
/// - Nothing answered for some version, or a reply that is not a valid
///   version there ([`AdoptError::GenesisUnreachable`],
///   [`AdoptError::WrongContext`], [`AdoptError::Unconfirmed`]): no
///   evidence either way; the mark stays and nothing is refused. A taken
///   version the network does not serve (yet) leaves the adoption
///   unconfirmed. So does a version past the network's newest signed by a
///   key the owner later removed as an anchor (trust-context.md §4.5.3): it
///   is proven a fork only once a version at a taken number conflicts.
///
/// Where the reply comes from is the caller's: it must not be this node's
/// own publisher or Content Store (an echo of what it took proves nothing).
pub async fn confirm_lineage<E>(
    forwarder: Option<&Validator>,
    exchange: &mut E,
    taken: &[Data],
) -> Result<(), AdoptError>
where
    E: CaExchange + Send + ?Sized,
{
    let (genesis, after) = taken
        .split_first()
        .ok_or_else(|| AdoptError::BadData("no version taken to confirm".into()))?;
    let held = Genesis::open_received(genesis).await?;
    let namespace = held.namespace().clone();
    let digest =
        self_certifying_digest(&namespace)?.ok_or_else(|| GenesisError::NotSelfCertifying {
            namespace: namespace.to_string(),
        })?;
    let expectation =
        forwarder.map(|v| v.expect_context(namespace.clone(), digest, CONTEXT_EXPECTATION_TTL));
    let fetched =
        fetch_versioned_context(&mut *exchange, &rdr_prefix(&namespace).append_version(1)).await;
    let outcome = expectation.map(|e| e.finish()).unwrap_or_default();
    let fetched = fetched.map_err(|source| match outcome.refused {
        Some(reason) => AdoptError::WrongContext {
            namespace: namespace.to_string(),
            reason,
        },
        None => AdoptError::GenesisUnreachable {
            namespace: namespace.to_string(),
            source: Box::new(source),
        },
    })?;
    // Only a version 1 the name's key signed is evidence: anything else that
    // answers is someone else's reply, not a second line.
    let served = Genesis::open_received(&fetched)
        .await
        .map_err(|e| AdoptError::WrongContext {
            namespace: namespace.to_string(),
            reason: e.to_string(),
        })?;
    if served.namespace() != &namespace {
        return Err(AdoptError::WrongContext {
            namespace: namespace.to_string(),
            reason: format!("the reply is the genesis of {}", served.namespace()),
        });
    }
    if served.data().content() != held.data().content() {
        return Err(AdoptError::GenesisFork {
            namespace: namespace.to_string(),
        });
    }
    let mut from = Arc::clone(held.context());
    for mine in after {
        let version = match version_of(mine) {
            Some(v) if v > from.version() => v,
            _ => {
                return Err(AdoptError::BadData(format!(
                    "{} is taken after version {}: the versions taken must be strictly \
                     increasing; adopt {namespace} by name over a network",
                    mine.name,
                    from.version()
                )));
            }
        };
        let unconfirmed = |why: String| AdoptError::Unconfirmed {
            namespace: namespace.to_string(),
            version,
            why,
        };
        let (taken_ctx, _) = (Follow::Signatures.open(&from, mine))
            .await
            .map_err(|e| unconfirmed(format!("the version taken does not follow: {e}")))?;
        let name = rdr_prefix(&namespace).append_version(version);
        let fetched = fetch_update(&mut *exchange, forwarder, &from, &name)
            .await
            .map_err(|e| {
                unconfirmed(match e {
                    UpdateFetchError::Fetch(source) => format!("nothing answered: {source}"),
                    UpdateFetchError::Dropped(reason) => {
                        format!("this node's forwarder refused the reply: {reason}")
                    }
                })
            })?;
        if fetched.content() != mine.content() {
            // Evidence only when the other version follows validly from
            // the same version before it.
            return Err(match Follow::Signatures.open(&from, &fetched).await {
                Ok((other, _)) if other.version() == version => AdoptError::LineageFork {
                    namespace: namespace.to_string(),
                    version,
                },
                Ok((other, _)) => unconfirmed(format!("the reply is version {}", other.version())),
                Err(e) => unconfirmed(format!("the reply does not follow: {e}")),
            });
        }
        from = Arc::new(taken_ctx);
    }
    Ok(())
}

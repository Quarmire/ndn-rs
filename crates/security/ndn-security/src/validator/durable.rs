//! The durable rule's judgement of a Data packet's own signer, shared by the
//! chain walk ([`Validator::validate_durable`](super::Validator::validate_durable))
//! and the forwarder's cache re-check ([`chain_clear`]), so the two never
//! disagree about a revoked key's cut, its key binding, its manifest, or a
//! lapsed key whose role needs a cut.

use std::sync::Arc;

use ndn_packet::{Data, KeyLocator, Name, SignatureType};

use crate::TrustError;
use crate::cert_cache::{CertCache, Certificate};
use crate::cert_name::{is_cert_name, is_reserved_non_cert, key_name_of};
use crate::cut_manifest::{CutManifests, ManifestLookup};
use crate::trust_context::{
    Certifies, RevocationCut, SignedTrustContext, public_key_digest, signed_region_digest,
};
use crate::verifier::{VerifyOutcome, verify_public_key_signature};

/// How far up a chain [`chain_clear`] follows; a longer chain is not known
/// clear.
const MAX_CHAIN: usize = 8;

/// Which rule a Data walk judges by.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rule {
    /// Every certificate valid now ([`Validator::validate_chain`](super::Validator::validate_chain)).
    Live,
    /// Live validation for signed routing/control Data objects (e.g.
    /// `PrefixAnnouncement`): enforces live cert validity & hard revocation AND
    /// applies command-level `SuspectMarks` (`Gated::Interest`) so a suspected
    /// key's previously-seen announcement cannot install routes or pollute
    /// durable data-cut records.
    LiveCommand,
    /// The durable rule ([`Validator::validate_durable`](super::Validator::validate_durable)).
    Durable,
    /// The durable rule without the revocation of the packet's own signer
    /// and without the suspect gate ([`Validator::authenticate_durable`](super::Validator::authenticate_durable)).
    Authentic,
}

/// The durable rule on the packet's own signer, once the certificate (or
/// anchor) whose public key verified the packet is known.
pub(crate) enum SignerRule {
    /// Nothing refuses it.
    Clear,
    /// Refused: the packet is authentic (its signature verified), and the
    /// context refuses it.
    Refused(TrustError),
    /// A cut-manifest packet on the entry's path is not held: the verdict
    /// waits for it (its full name).
    Missing(Name),
}

/// Whether `cut` accepts `packet`, verified under `public_key`.
enum Admit {
    Yes,
    No,
    Missing(Name),
}

fn cut_admits(
    cut: &RevocationCut,
    manifests: &CutManifests,
    packet: &Data,
    public_key: &[u8],
) -> Admit {
    // Bound to one public key: another key certified under the key's name
    // (mis-issued, or re-certified after a compromise) earns nothing.
    if cut
        .key_digest()
        .is_some_and(|d| public_key_digest(public_key) != *d)
    {
        return Admit::No;
    }
    let digest = packet.implicit_digest();
    if cut.accepts_exactly(&packet.name, &digest) {
        return Admit::Yes;
    }
    // A tip: below its number by name, at it only the signed object it
    // names (another signature value over the same signed region is that
    // object), above it nothing (ranges and manifest, if the cut has them,
    // decide). What lies below a tip is bound by the ends, through the
    // chain ancestry of the tip, never here: this check holds one packet.
    if let Some((tip, seq)) = cut.tip_seq(&packet.name) {
        match seq.cmp(&tip.seq) {
            std::cmp::Ordering::Less => return Admit::Yes,
            std::cmp::Ordering::Equal => {
                return if signed_region_digest(packet) == tip.digest {
                    Admit::Yes
                } else {
                    Admit::No
                };
            }
            std::cmp::Ordering::Greater => {}
        }
    }
    let Some((range, seq)) = cut.range_seq(&packet.name) else {
        return Admit::No;
    };
    let Some(root) = cut.manifest() else {
        // A cut without a manifest (an older cut) accepts by name.
        return Admit::Yes;
    };
    match manifests.lookup(root, &range.prefix, seq) {
        ManifestLookup::Listed(listed) if listed == digest => Admit::Yes,
        ManifestLookup::Listed(_) | ManifestLookup::NotListed => Admit::No,
        ManifestLookup::Missing(name) => Admit::Missing(name),
    }
}

/// The durable rule on `packet`'s own signer under `ctx`: `locator` is its
/// KeyLocator (a key or certificate name), `verifying` the certificate (or
/// anchor) whose public key verified the packet's signature.
///
/// - Revoked (the locator or the verifying certificate): without a cut,
///   refused; with one, the cut decides alone ([`RevocationCut`]: its key
///   digest must match `verifying`'s public key, an exact entry or a range
///   accepts it, with a manifest the manifest lists its bytes, and a tip
///   accepts by name below its number and the tip entry itself by its
///   signed-region digest — what lies below a tip is bound by the data
///   layer's chain ancestry of the tip, which one packet cannot show here).
/// - Not revoked, of a device role listed in DataRequiresCut: accepted only
///   while a certificate of the key with `verifying`'s public key is valid
///   at `now` (the reader's clock, which can only refuse): `verifying`
///   itself, or one the cache holds vouched for — an unverified one only
///   when `unverified` is set (a walk that reaches for no anchor, which
///   trusts a certificate as resolved). An unverified copy anyone could
///   have served, with a later validity, never renews a lapsed key for a
///   walk that must reach an anchor (trust-context.md §6.5).
/// - Otherwise clear: no validity period counts.
///
/// `revocation`: whether the signer's revocation is judged here; without
/// it (an authentication that leaves revocation to its caller) only the
/// DataRequiresCut rule applies, and not to a key revoked with a cut of this
/// public key: there too the cut decides alone, whatever the clock says.
#[allow(clippy::too_many_arguments)]
pub(crate) fn signer_rule(
    ctx: &SignedTrustContext,
    certs: &CertCache,
    packet: &Data,
    locator: &Name,
    verifying: &Certificate,
    now: u64,
    unverified: bool,
    revocation: bool,
) -> SignerRule {
    let key = key_name_of(locator);
    let revoked = [locator, verifying.name.as_ref()]
        .into_iter()
        .find(|n| ctx.is_revoked(n));
    let cut_of_this = || {
        ctx.revocation_cut(&key).is_some_and(|cut| {
            cut.key_digest()
                .is_none_or(|d| *d == crate::public_key_digest(&verifying.public_key))
        })
    };
    if !revocation && revoked.is_some() && cut_of_this() {
        return SignerRule::Clear;
    }
    if let Some(revoked) = revoked.filter(|_| revocation) {
        let refused = |why| {
            SignerRule::Refused(TrustError::Revoked {
                name: revoked.to_string(),
                why,
            })
        };
        let Some(cut) = ctx.revocation_cut(&key) else {
            return refused(TrustError::REVOKED);
        };
        return match cut_admits(cut, certs.cut_manifests(), packet, &verifying.public_key) {
            Admit::Yes => SignerRule::Clear,
            Admit::No => refused(TrustError::REVOKED_OUTSIDE_CUT),
            Admit::Missing(name) => SignerRule::Missing(name),
        };
    }
    if ctx.requires_cut_for(&key)
        && let Some(not_after) = lapsed_at(certs, &key, verifying, now, unverified)
    {
        return SignerRule::Refused(TrustError::Lapsed {
            name: key.to_string(),
            not_after: not_after / NS_PER_MS,
            now: now / NS_PER_MS,
        });
    }
    SignerRule::Clear
}

const NS_PER_MS: u64 = 1_000_000;

/// `None` when a certificate of `key` with `verifying`'s public key is valid
/// at `now`: `verifying`, or one cached vouched for (or unverified, with
/// `unverified`). Otherwise the latest NotAfter (ns) of those certificates,
/// which tells an expired key (it is before `now`) from one not valid yet.
fn lapsed_at(
    certs: &CertCache,
    key: &Name,
    verifying: &Certificate,
    now: u64,
    unverified: bool,
) -> Option<u64> {
    if verifying.is_valid_at(now) {
        return None;
    }
    let (vouched, fetched) = certs.all_by_kind(key);
    let held = vouched
        .iter()
        .chain(unverified.then_some(&fetched).into_iter().flatten())
        .filter(|c| c.public_key == verifying.public_key);
    let mut latest = verifying.valid_until;
    for c in held {
        if c.is_valid_at(now) {
            return None;
        }
        latest = latest.max(c.valid_until);
    }
    Some(latest)
}

/// A certificate [`rank_verifying`] ranked.
pub(crate) struct Ranked {
    pub(crate) cert: Certificate,
    pub(crate) vouched: bool,
    chain: Chain,
}

impl Ranked {
    /// Its chain was followed, and leads to no anchor: it is worth nothing.
    pub(crate) fn leads_nowhere(&self) -> bool {
        self.chain <= Chain::Blocked
    }
}

/// Of `certs` (certificates of one key, each with whether it is vouched
/// for), those whose public key verifies `sig_value` over `region`, the one
/// to take first. Empty when `certs` is; an error when none verifies.
///
/// Which one, among several of the verifying public key (re-certified
/// under another issuer): newest NotBefore is a preference, never the
/// verdict. One `ctx` does not revoke by name first, then by its issuer
/// chain ([`Chain`]: clear, then not known, then leading to no anchor,
/// then self-signed or with no issuer), then one vouched for, then the
/// newest (NotBefore, then name). So a certificate under a revoked issuer
/// — the old CA of a compromised recovery, even with a NotBefore its thief
/// set in the future — never hides the re-certification under the new CA,
/// nor does one whose issuer may not certify the key. It is a ranking only:
/// the walk judges the one it takes by every rule.
/// Each held certificate is ranked once; chains are followed only when
/// several verify. `sigs`: the validator's memo of certificate signatures
/// that verified, when there is one. `known`: the [`public_key_digest`] of a
/// key this very signature verified under before; it isn't verified again.
/// `live`: the instant (ns) an issuer's certificate and an anchor must be
/// valid at, for a live walk.
#[allow(clippy::too_many_arguments)]
pub(crate) fn rank_verifying(
    ctx: &SignedTrustContext,
    cache: &CertCache,
    sigs: Option<&super::SigMemo>,
    certs: Vec<(Certificate, bool)>,
    region: &[u8],
    sig_value: &[u8],
    sig_type: SignatureType,
    known: Option<&[u8; 32]>,
    live: Option<u64>,
) -> Result<Vec<Ranked>, TrustError> {
    if certs.is_empty() {
        return Ok(Vec::new());
    }
    let mut failure = TrustError::InvalidSignature;
    let mut tried: Vec<&bytes::Bytes> = Vec::new();
    let mut key = None;
    for (cert, _) in &certs {
        // Certificates of one key usually certify one public key.
        if tried.contains(&&cert.public_key) {
            continue;
        }
        tried.push(&cert.public_key);
        if known.is_some_and(|d| public_key_digest(&cert.public_key) == *d) {
            key = Some(cert.public_key.clone());
            break;
        }
        match verify_public_key_signature(sig_type, region, sig_value, &cert.public_key) {
            Ok(VerifyOutcome::Valid) => {
                key = Some(cert.public_key.clone());
                break;
            }
            Ok(VerifyOutcome::Invalid) => {}
            Err(e) => failure = e,
        }
    }
    let Some(key) = key else {
        return Err(failure);
    };
    let mut ranked: Vec<Ranked> = certs
        .into_iter()
        .filter(|(c, _)| c.public_key == key)
        .map(|(cert, vouched)| Ranked {
            cert,
            vouched,
            chain: Chain::Unknown,
        })
        .collect();
    if ranked.len() > 1 {
        let mut memo = ChainMemo::new();
        for r in &mut ranked {
            r.chain = issuer_chain(ctx, cache, sigs, live, &r.cert, &mut memo, 0);
        }
        let rank = |r: &Ranked| {
            let kept = !ctx.is_revoked(&r.cert.name);
            (kept, r.chain, r.vouched, r.cert.valid_from)
        };
        ranked.sort_by(|a, b| {
            let by_name = b.cert.name.as_ref().cmp(a.cert.name.as_ref());
            rank(b).cmp(&rank(a)).then(by_name)
        });
    }
    Ok(ranked)
}

/// Where a certificate's issuer chain leads, as far as the cache holds it:
/// the rank [`rank_verifying`] gives it, worst first. Only a ranking: the
/// walk still judges the certificate it takes.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Chain {
    /// Self-signed, or no issuer named: nothing vouches for it but itself,
    /// which anyone can mint.
    Unanchored,
    /// Every way up passes a revoked issuer or certificate, an issuer that
    /// may not certify what it signed, a certificate that does not verify, a
    /// self-signed top, or a loop.
    Blocked,
    /// Not known: an issuer not held, or longer than [`MAX_CHAIN`].
    Unknown,
    /// Reaches an anchor of the context through no revoked issuer.
    Clear,
}

/// Finished [`issuer_chain`] results by certificate name within one
/// ranking, with the depth each was reached at: one reached again no
/// shallower is not followed again (each held certificate is followed at
/// most once per depth, at most [`MAX_CHAIN`] times).
type ChainMemo = std::collections::HashMap<Arc<Name>, (Chain, usize)>;

/// [`Chain`] of `cert`'s issuer chain in `ctx`, reached `depth` hops up.
/// `cert`'s own revocation is not judged here (the walk judges it).
fn issuer_chain(
    ctx: &SignedTrustContext,
    cache: &CertCache,
    sigs: Option<&super::SigMemo>,
    live: Option<u64>,
    cert: &Certificate,
    memo: &mut ChainMemo,
    depth: usize,
) -> Chain {
    if let Some(&(chain, at)) = memo.get(&cert.name)
        && at <= depth
    {
        return chain;
    }
    let Some(issuer) = cert
        .issuer
        .as_ref()
        .filter(|issuer| key_name_of(issuer) != cert.key_name())
    else {
        return Chain::Unanchored;
    };
    if ctx.is_revoked(issuer) {
        return Chain::Blocked;
    }
    if depth >= MAX_CHAIN {
        return Chain::Unknown;
    }
    let (Some(region), Some(sig_value)) = (&cert.signed_region, &cert.sig_value) else {
        return Chain::Blocked;
    };
    let in_time = |c: &Certificate| live.is_none_or(|now| c.is_valid_at(now));
    // The walk's own rule for a certificate hop.
    let may = |up: &Certificate| ctx.certifies(&cert.name, issuer, &up.name) == Certifies::Yes;
    let verifies = |key: &[u8]| match sigs {
        Some(sigs) => sigs.verifies(cert.sig_type, region, sig_value, key),
        None => matches!(
            verify_public_key_signature(cert.sig_type, region, sig_value, key),
            Ok(VerifyOutcome::Valid)
        ),
    };
    if let Some(anchor) = ctx.anchor_for(issuer) {
        return if in_time(&anchor) && may(&anchor) && verifies(&anchor.public_key) {
            Chain::Clear
        } else {
            Chain::Blocked
        };
    }
    let mut ups = cache.all(issuer);
    ups.retain(in_time);
    if ups.is_empty() {
        // Not worth waiting for one that may not certify this key anyway.
        return match ctx.certifies(&cert.name, issuer, issuer) {
            Certifies::NotAnIssuer => Chain::Blocked,
            _ => Chain::Unknown,
        };
    }
    // Blocked while followed: a loop back to it leads nowhere.
    memo.insert(Arc::clone(&cert.name), (Chain::Blocked, depth));
    // `cert`'s signature is checked once per public key of the issuer, and
    // only under a certificate not revoked.
    let mut checked: Vec<(bytes::Bytes, bool)> = Vec::new();
    let mut best = Chain::Blocked;
    for up in &ups {
        if ctx.is_revoked(&up.name) || !may(up) {
            continue;
        }
        let verified = match checked.iter().find(|(key, _)| *key == up.public_key) {
            Some(&(_, verified)) => verified,
            None => {
                let verified = verifies(&up.public_key);
                checked.push((up.public_key.clone(), verified));
                verified
            }
        };
        if !verified {
            continue;
        }
        // A self-signed top short of an anchor vouches for nothing.
        let above = issuer_chain(ctx, cache, sigs, live, up, memo, depth + 1).max(Chain::Blocked);
        best = best.max(above);
        if best == Chain::Clear {
            break;
        }
    }
    memo.insert(Arc::clone(&cert.name), (best, depth));
    best
}

/// Whether `ctx` refuses nothing of `data`, as far as `certs` can tell: the
/// forwarder's Content Store re-check after a revoking update.
///
/// The chain is followed from the KeyLocator through `certs`, each hop
/// resolved to the cached certificate (of any validity) whose public key
/// verifies that hop's signature, the newest first — never merely the newest
/// certificate of the name, which may certify another public key. Known
/// clear when it reaches an anchor of `ctx`, or a certificate with no other
/// issuer above it, without passing a revoked issuer or certificate, and
/// the packet's own signer passes the durable rule the validator applies
/// (cut with its key digest and manifest, DataRequiresCut, renewed only by
/// a certificate vouched for). A packet that
/// is a certificate `ctx` revokes is not clear, unless its key is revoked
/// with a cut (in-cut Data needs it to verify). Known clear, too, is what
/// the context's list of what stood before has ([`crate::stood`]). Not known clear: a chain
/// `certs` cannot follow that far (a certificate not cached, none of them
/// verifying, a manifest packet not held, more than 8 hops).
pub fn chain_clear(ctx: &SignedTrustContext, certs: &CertCache, data: &Data) -> bool {
    if ctx.revocations().is_empty() && ctx.data_requires_cut().is_empty() {
        return true;
    }
    if matches!(
        crate::stood::ask(ctx, certs.stood(), data),
        crate::stood::Stood::By(_)
    ) {
        return true;
    }
    if ctx.is_revoked(&data.name) {
        let cut_key_certificate = is_cert_name(&data.name)
            && !is_reserved_non_cert(&data.name)
            && ctx.revocation_cut(&key_name_of(&data.name)).is_some();
        if !cut_key_certificate {
            return false;
        }
    }
    let Some(sig_info) = data.sig_info() else {
        return true;
    };
    let mut key: Arc<Name> = match sig_info.key_locator.as_ref() {
        Some(KeyLocator::Name(name)) => Arc::new(Name::clone(name)),
        Some(KeyLocator::KeyDigest(digest)) => match certs.get_by_key_digest(digest) {
            Some(cert) => Arc::new(cert.key_name()),
            None => return false,
        },
        // No signing key (DigestSha256, or unsigned): nothing to revoke.
        None => return true,
    };
    let now = super::now_ns();
    let mut region = bytes::Bytes::copy_from_slice(data.signed_region());
    let mut sig_value = bytes::Bytes::copy_from_slice(data.sig_value());
    let mut sig_type = sig_info.sig_type;
    for depth in 0..MAX_CHAIN {
        // The packet's own signer is judged by `signer_rule` once its
        // verifying certificate is known; a revoked key without a cut is
        // refused before. Issuers are refused by their revocation alone.
        if ctx.is_revoked(&key) && (depth > 0 || ctx.revocation_cut(&key_name_of(&key)).is_none()) {
            return false;
        }
        let anchor = ctx.anchor_for(&key);
        let verifying = match &anchor {
            Some(anchor) => {
                match verify_public_key_signature(sig_type, &region, &sig_value, &anchor.public_key)
                {
                    Ok(VerifyOutcome::Valid) => anchor.clone(),
                    _ => return false,
                }
            }
            None => match rank_verifying(
                ctx,
                certs,
                None,
                certs.all_with_kind(&key),
                &region,
                &sig_value,
                sig_type,
                None,
                None,
            )
            .map(|ranked| ranked.into_iter().next())
            {
                Ok(Some(first)) => first.cert,
                _ => return false,
            },
        };
        if depth == 0 {
            if !matches!(
                signer_rule(ctx, certs, data, &key, &verifying, now, false, true),
                SignerRule::Clear
            ) {
                return false;
            }
        } else if ctx.is_revoked(&verifying.name) {
            return false;
        }
        if anchor.is_some() {
            return true;
        }
        // Self-signed, or no issuer named: nothing above it to revoke.
        let Some(issuer) = verifying
            .issuer
            .as_ref()
            .filter(|issuer| key_name_of(issuer) != verifying.key_name())
        else {
            return true;
        };
        // An issuer named, but nothing to verify it with.
        let (Some(sr), Some(sv)) = (&verifying.signed_region, &verifying.sig_value) else {
            return false;
        };
        key = Arc::clone(issuer);
        region = sr.clone();
        sig_value = sv.clone();
        sig_type = verifying.sig_type;
    }
    false
}

/// What [`Validator::authenticate_durable`](super::Validator::authenticate_durable)
/// came to.
#[derive(Debug)]
pub struct Authentication {
    pub result: super::ValidationResult,
    /// With `Pending`, the certificate (or cut-manifest packet) to fetch.
    pub missing: Option<Arc<Name>>,
    /// Whether what was held decides the result: every certificate it used is
    /// an anchor's, one vouched for, or one that issuers allowed to certify it
    /// signed, up to such a one; or it was refused before any certificate was
    /// looked at. `false` with a certificate not held, and with one anybody
    /// could have served: such a certificate can cause any error, so a refusal
    /// then says nothing of the packet, and the KeyLocator's certificate is to
    /// be fetched (again).
    pub decided: bool,
    /// The key name and [`public_key_digest`] that verified the packet's own
    /// signature, also when the result refuses it. With
    /// [`TrustError::Lapsed`], which is reported only once chain, schema and
    /// issuers held, it is the key whose certificate ended (or is not valid
    /// yet).
    pub signer: Option<(Name, [u8; 32])>,
}

impl super::Validator {
    /// Whether `cert` is authentic: its signature verifies under an anchor of
    /// `ctx`, under a certificate vouched for, or under a held certificate that
    /// is authentic in turn, each issuer being one `ctx` lets certify it: any
    /// person's vouched device can sign a certificate for any key. Authentic is
    /// not accepted: no schema, revocation or validity is judged.
    pub(super) fn is_authentic(&self, ctx: &SignedTrustContext, cert: &Certificate) -> bool {
        self.climbs(ctx, cert, 0, &mut Vec::new())
    }

    /// Whether what is held shows `cert` to be genuine: signed, up to an anchor
    /// of the context governing its name or to a certificate vouched for, by
    /// issuers that context lets certify it. Not whether it is accepted: it may
    /// have ended, or an issuer be revoked. A certificate anyone served is
    /// worth keeping, and giving to others, only when it is.
    pub fn is_genuine(&self, cert: &Certificate) -> bool {
        self.is_authentic(&self.keyring.context_for(&cert.name), cert)
    }

    /// [`Self::is_authentic`], `depth` hops above the first certificate, each
    /// certificate followed once (`seen`). No further than the walk follows
    /// ([`max_chain`](Self::with_keyring)): it refuses every packet under a longer chain.
    fn climbs(
        &self,
        ctx: &SignedTrustContext,
        cert: &Certificate,
        depth: usize,
        seen: &mut Vec<Arc<Name>>,
    ) -> bool {
        let (Some(issuer), Some(region), Some(sig)) =
            (&cert.issuer, &cert.signed_region, &cert.sig_value)
        else {
            return false;
        };
        // The walk looks for the issuer one hop on.
        if depth + 1 >= self.max_chain || key_name_of(issuer) == cert.key_name() {
            return false;
        }
        // The walk's own rule for a certificate hop, so that what is authentic here is never
        // refused there for its issuer.
        let by = |up: &Certificate| {
            ctx.certifies(&cert.name, issuer, &up.name) == Certifies::Yes
                && self
                    .verified_sigs
                    .verifies(cert.sig_type, region, sig, &up.public_key)
        };
        if let Some(anchor) = ctx.anchor_for(issuer) {
            return by(&anchor);
        }
        if seen.contains(&cert.name) {
            return false;
        }
        seen.push(Arc::clone(&cert.name));
        self.cert_cache
            .all_with_kind(issuer)
            .iter()
            .any(|(up, vouched)| {
                by(up)
                    && if *vouched {
                        self.ends(ctx, up, depth + 1)
                    } else {
                        self.climbs(ctx, up, depth + 1, seen)
                    }
            })
    }

    /// Whether the walk, `depth` hops up at `cert`, reaches the end of what is
    /// held above it: an anchor, or an issuer not held, for which it waits.
    fn ends(&self, ctx: &SignedTrustContext, cert: &Certificate, depth: usize) -> bool {
        let mut issuer = cert.issuer.clone();
        for _ in depth + 1..self.max_chain {
            let Some(i) = issuer.filter(|i| ctx.anchor_for(i).is_none()) else {
                return true;
            };
            let Some((up, _)) = self.cert_cache.resolve(&i) else {
                return true;
            };
            issuer = up.issuer;
        }
        false
    }

    /// Authenticate Data by the durable rule for a layer that judges
    /// revocation itself (a policy layer's step 2, SHAPES-DATA-CORE §13.3):
    /// the walk of [`Self::validate_durable`] — signature, chain to the
    /// anchors of the context governing the name, schema and hierarchy,
    /// certificate authorization, revoked issuers, no ValidityPeriod but a
    /// DataRequiresCut role's — **without** the revocation of the packet's
    /// own signer (with or without a cut) and **without** the suspect gate,
    /// so a key revoked or marked since still authenticates what it signed;
    /// the caller asks its revocation sources. Nothing is recorded.
    ///
    /// Never fetches. A `Valid` result carries the signer's key name and its
    /// [`public_key_digest`] ([`SafeData::signer`](crate::SafeData::signer),
    /// [`SafeData::signer_key_digest`](crate::SafeData::signer_key_digest)).
    ///
    /// Its result is a verdict only when what was held decides it
    /// ([`Authentication::decided`]). An unverified certificate the walk took
    /// and refused stays held while it is authentic, so the same packet gets
    /// the same answer the next time.
    pub async fn authenticate_durable(&self, data: &Data) -> Authentication {
        self.authenticate_known(data, None).await
    }

    /// [`Self::authenticate_durable`] of a packet whose own signature the caller
    /// verified before, under the public key with [`public_key_digest`] `key`:
    /// signed octets under one key verify for good, so only that check is left
    /// out. Everything else is judged anew: the certificate, its chain, the
    /// schema, the issuers' revocation, a lapse.
    ///
    /// The caller answers for `data` being, octet for octet, the packet it
    /// verified (by its implicit digest).
    pub async fn authenticate_durable_again(&self, data: &Data, key: [u8; 32]) -> Authentication {
        self.authenticate_known(data, Some(key)).await
    }

    async fn authenticate_known(&self, data: &Data, known: Option<[u8; 32]>) -> Authentication {
        let mut report = super::chain::Report::default();
        report.known = known;
        let (result, missing) = self
            .validate_reported(data, false, Rule::Authentic, &mut report)
            .await;
        self.bump_for_result(&result);
        if !report.taken.is_empty() {
            let ctx = self.keyring.context_for(&data.name);
            // From the top: one below is authentic only while those above are held.
            for cert in report.taken.into_iter().rev() {
                if self.cert_cache.all(&cert.name).is_empty() && self.is_authentic(&ctx, &cert) {
                    self.cert_cache.insert_unverified(cert);
                }
            }
        }
        Authentication {
            decided: !report.walked || report.authentic,
            result,
            missing,
            signer: report.signer,
        }
    }
}

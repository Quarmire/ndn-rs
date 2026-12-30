//! Who is asking, and who answers: the credentials the two sides show, opened and judged
//! without taking anything of them in until the host adopts the person; and which names no
//! joiner or inviter may bring.

use std::sync::Arc;

use bytes::Bytes;
use ndn_cert::AnchorLink;
use ndn_packet::encode::DataBuilder;
use ndn_packet::tlv_type::VERSION_DIGEST;
use ndn_packet::{Data, Name, NameComponent};
use ndn_refusal::Refused;
use ndn_security::cert_name::key_name_of;
use ndn_security::safe_data::TrustPath;
use ndn_security::self_certifying::self_certifying_digest;
use ndn_security::{
    CertCache, Certificate, Keyring, SignedTrustContext, ValidationResult, Validator,
    anchor_fingerprint, public_key_digest,
};

use crate::wire::{CHAIN_MAX, binding, proof_name};
use crate::{Adoption, Parts, refusal, rt};

/// A key that signed something, by its name and its public key's digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SignedBy {
    pub(crate) key: Name,
    pub(crate) digest: [u8; 32],
    /// The certificate it was found by; an anchor has none.
    pub(crate) cert: Option<Name>,
}

impl SignedBy {
    /// The device of the key: its name before `KEY`.
    pub(crate) fn device(&self) -> Option<Name> {
        device_of(&self.key)
    }
}

/// The device of the key name `<D>/KEY/<id>`.
fn device_of(key: &Name) -> Option<Name> {
    let c = key.components();
    let at = c.len().checked_sub(2)?;
    (at > 0 && c[at] == NameComponent::generic(Bytes::from_static(b"KEY")))
        .then(|| Name::from_components(c[..at].iter().cloned()))
}

/// Whether `ns` is a self-certifying person, whose name proves its first key.
fn self_certifying(ns: &Name) -> bool {
    matches!(self_certifying_digest(ns), Ok(Some(_)))
}

/// Whether `ctx` lets `key`, certified by `cert`, sign versions of its person: an admin or
/// member device's, never a guest's or a node's.
pub(crate) fn signs_versions(ctx: &SignedTrustContext, key: &Name, cert: Option<&Name>) -> bool {
    // Any version: the schema judges the shape, not the ids.
    let version = (ctx.namespace().clone())
        .append_component(NameComponent::keyword(Bytes::from_static(b"obj")))
        .append([0u8; 16])
        .append_component(NameComponent::new(VERSION_DIGEST, vec![0; 32].into()));
    ctx.authorizes_hop(&version, key, cert)
}

/// Credentials opened: a trust context whose signature holds under its own anchor, valid now,
/// and the certificates that came with it.
pub(crate) struct Opened {
    pub(crate) ctx: Arc<SignedTrustContext>,
    /// The anchor that signed the context.
    anchor: Certificate,
    /// The context, and the certificates of the device's chain.
    packets: Vec<Bytes>,
    lineage: Vec<Bytes>,
    certs: Arc<CertCache>,
    /// Holds this context alone.
    alone: Validator,
}

impl Opened {
    /// Open `packets` (a context, then certificates) and `lineage`; `None` when they are not
    /// that, or a person whose name proves nothing shows a lineage.
    pub(crate) async fn open(packets: &[Bytes], lineage: &[Bytes]) -> Option<Opened> {
        let (first, rest) = packets.split_first()?;
        let data = Data::decode(first.clone()).ok()?;
        let (ctx, anchor) = SignedTrustContext::open_received(&data).await.ok()?;
        if rest.len() > CHAIN_MAX || !(lineage.is_empty() || self_certifying(ctx.namespace())) {
            return None;
        }
        let ctx = Arc::new(ctx);
        let certs = Arc::new(CertCache::new());
        for p in rest {
            certs.insert(Certificate::decode(&Data::decode(p.clone()).ok()?).ok()?);
        }
        let keyring = Arc::new(Keyring::of_claim(Arc::clone(&ctx)).ok()?);
        Some(Opened {
            alone: judge_by(keyring, &certs),
            ctx,
            anchor,
            packets: packets.to_vec(),
            lineage: lineage.to_vec(),
            certs,
        })
    }

    pub(crate) fn person(&self) -> &Name {
        self.ctx.namespace()
    }

    /// SHA-256 of the public key of the anchor that signed the context.
    pub(crate) fn fingerprint(&self) -> [u8; 32] {
        anchor_fingerprint(&self.anchor)
    }

    /// Who signed `data`, if its signature holds under a key these certificates chain to this
    /// context's anchor, and its schema lets that key sign it.
    pub(crate) async fn signer(&self, data: &Data) -> Option<SignedBy> {
        self.signer_by(&self.alone, data).await
    }

    /// Whether these credentials show a key of `device` that chains to this context's anchor, or
    /// is one: whether anything `device` signs can hold under them.
    pub(crate) async fn certifies(&self, device: &Name) -> bool {
        let of_it = |key: &Name| device_of(key).as_ref() == Some(device);
        if (self.ctx.anchors().iter()).any(|a| of_it(&key_name_of(&a.value().name))) {
            return true;
        }
        for p in &self.packets[1..] {
            let Ok(data) = Data::decode(p.clone()) else {
                continue;
            };
            let valid = self.certs.get_valid(&data.name).is_some();
            if valid && of_it(&key_name_of(&data.name)) && self.signer(&data).await.is_some() {
                return true;
            }
        }
        false
    }

    /// The same by what `keyring` holds of the person: its anchors, schema and revocations. A
    /// key the held version revokes, shown with an older context, signs nothing.
    pub(crate) async fn signer_held(
        &self,
        keyring: &Arc<Keyring>,
        data: &Data,
    ) -> Option<SignedBy> {
        self.signer_by(&judge_by(Arc::clone(keyring), &self.certs), data)
            .await
    }

    async fn signer_by(&self, by: &Validator, data: &Data) -> Option<SignedBy> {
        let ValidationResult::Valid(safe) = by.validate_chain(data).await else {
            return None;
        };
        if matches!(safe.trust_path(), TrustPath::DigestSha256) {
            return None;
        }
        // The key that verified it, and no other that was shown by the same name.
        let (key, digest) = (safe.signer()?.clone(), safe.signer_key_digest()?);
        let locator = data.sig_info()?.key_locator_name()?;
        let cert = self.certs.get_valid(&locator);
        let cert = cert.filter(|c| public_key_digest(&c.public_key) == digest);
        Some(SignedBy {
            key,
            digest,
            cert: cert.map(|c| (*c.name).clone()),
        })
    }

    /// The asker who made `proof` for an ask to `device` by the code of `token`, showing
    /// these packets and `enc` (its encryption key's certificate).
    pub(crate) async fn asker(
        &self,
        proof: &Bytes,
        device: &Name,
        token: &[u8; 16],
        enc: &Bytes,
    ) -> Option<SignedBy> {
        let proof = Data::decode(proof.clone()).ok()?;
        let by = self.signer(&proof).await?;
        let asker = by.device()?;
        let mut shown = self.packets.clone();
        shown.push(enc.clone());
        let bound = binding(device, token, &shown, &self.lineage);
        (asker.has_prefix(self.person()) && *proof.name == proof_name(&asker, &bound)).then_some(by)
    }

    /// Whether `key` may sign its person's versions by `ctx`, this one or the one held.
    pub(crate) fn may_sign(&self, ctx: &SignedTrustContext, by: &SignedBy) -> bool {
        signs_versions(ctx, &by.key, by.cert.as_ref())
    }

    /// Why `enc` is no certificate of the person's current encryption key by this context.
    pub(crate) async fn check_enc(&self, enc: &Bytes, now_ms: u64) -> Result<(), String> {
        check_enc(&self.ctx, &self.alone, enc, now_ms).await
    }

    /// The same by the context `held` of `keyring`.
    pub(crate) async fn check_enc_held(
        &self,
        keyring: &Arc<Keyring>,
        held: &SignedTrustContext,
        enc: &Bytes,
        now_ms: u64,
    ) -> Result<(), String> {
        let by = judge_by(Arc::clone(keyring), &self.certs);
        check_enc(held, &by, enc, now_ms).await
    }

    /// Give `cache` the certificates from `by` up to this context's anchor, each checked by the
    /// next, and no other that was shown: not one a key made for itself either, which its own
    /// chain verifies. All are the person's own, and are kept as fetched ones are: they replace
    /// none that is vouched for.
    pub(crate) async fn keep_chain(&self, by: &SignedBy, cache: &CertCache) {
        let mut at = by.clone();
        for _ in 0..CHAIN_MAX {
            let mut issuer = None;
            for cert in self.certs.all(&at.key) {
                let its_own = public_key_digest(&cert.public_key) == at.digest
                    && cert.name.has_prefix(self.person())
                    && cert.is_valid_now();
                let by_another = (cert.issuer.as_deref()).is_some_and(|i| key_name_of(i) != at.key);
                let wire = cert.data_wire().and_then(|w| Data::decode(w).ok());
                if let Some(wire) = wire.filter(|_| its_own && by_another)
                    && let Some(by) = self.signer(&wire).await
                {
                    cache.insert_unverified(cert);
                    issuer = Some(by);
                    break;
                }
            }
            let Some(issuer) = issuer else {
                return;
            };
            at = issuer;
        }
    }

    /// Whether every anchor of this context is one of `held`'s, by its public key.
    pub(crate) fn anchored_in(&self, held: &SignedTrustContext) -> bool {
        self.ctx
            .anchors()
            .iter()
            .all(|a| (held.anchors().iter()).any(|h| h.value().public_key == a.value().public_key))
    }

    /// What the host is asked to adopt.
    pub(crate) fn adoption(&self) -> Option<Adoption> {
        let data = |p: &Bytes| Data::decode(p.clone()).ok();
        Some(Adoption {
            link: AnchorLink {
                namespace: self.person().clone(),
                expected_fingerprint: self.fingerprint(),
                min_version: Some(self.ctx.version()),
                context_data: Some(data(self.packets.first()?)?),
            },
            lineage: self.lineage.iter().map(data).collect::<Option<_>>()?,
            typed: false,
        })
    }
}

/// A validator over `keyring` that knows no certificate but `certs`, and fetches none.
fn judge_by(keyring: Arc<Keyring>, certs: &Arc<CertCache>) -> Validator {
    Validator::with_keyring(keyring, Arc::clone(certs), None, CHAIN_MAX + 1)
        .refuse_without_anchors()
}

async fn check_enc(
    ctx: &SignedTrustContext,
    by: &Validator,
    enc: &Bytes,
    now_ms: u64,
) -> Result<(), String> {
    let cert = Data::decode(enc.clone()).map_err(|e| e.to_string())?;
    let key = ndn_security::resolve(ctx, &cert, by, now_ms).await;
    key.map(|_| ()).map_err(|e| e.why)
}

/// Why `a`'s lineage does not reach its context, for a self-certifying person `keyring` does
/// not hold.
pub(crate) async fn unreached(keyring: &Keyring, a: &Adoption) -> Option<String> {
    let reached = ndn_cert::lineage_reaches(keyring, &a.link, &a.lineage).await;
    reached.err().map(|e| e.to_string())
}

/// What this device shows of itself.
pub(crate) struct Shown {
    /// The context, and the certificates of this device's key.
    pub(crate) packets: Vec<Bytes>,
    pub(crate) lineage: Vec<Bytes>,
    pub(crate) opened: Opened,
    /// This device's key.
    pub(crate) me: SignedBy,
}

impl Shown {
    /// This device's credentials, as the other side will judge them: they open, their lineage
    /// reaches them, and what this device signs at `<device>/32=ask/…` holds under them.
    /// `FixLocal` 161 when they don't.
    pub(crate) async fn new(parts: &Parts) -> Result<Shown, Refused> {
        let a = parts.host.anchor().ok_or_else(|| {
            refusal::setup("its person's signed trust context isn't held; enroll the device first")
        })?;
        let me = key_name_of(parts.signer.key());
        let mut packets = vec![a.context];
        packets.extend(chain_of(parts, &me)?);
        let person = parts.objects.writer();
        let lineage = if self_certifying(person) {
            a.lineage
        } else {
            Vec::new()
        };
        let opened = (Opened::open(&packets, &lineage).await)
            .filter(|o| o.person() == person)
            .ok_or_else(|| {
                refusal::setup(format_args!(
                    "what is held as {person}'s trust context isn't one signed and valid now; \
                     refresh it"
                ))
            })?;
        let adoption = opened.adoption();
        let adoption = adoption.ok_or_else(|| refusal::setup("its lineage isn't whole"))?;
        if let Some(why) = unreached(&Keyring::new(), &adoption).await {
            return Err(refusal::setup(format_args!(
                "the history held of {person} doesn't prove its trust context ({why}); refresh it"
            )));
        }
        let probe = DataBuilder::new(proof_name(&parts.device, &[0; 32]), &[]);
        let probe = parts.signer.sign(probe);
        let probe =
            rt::within(rt::ANSWERS_WITHIN, "the keeper of this device's key", probe).await?;
        let probe = Data::decode(probe).map_err(refusal::setup)?;
        let me = (opened.signer(&probe).await)
            .filter(|by| by.device().as_ref() == Some(&parts.device))
            .ok_or_else(|| {
                refusal::setup(format_args!(
                    "{person}'s trust context doesn't certify the key {me}; renew its certificate"
                ))
            })?;
        Ok(Shown {
            packets,
            lineage,
            opened,
            me,
        })
    }
}

/// The certificates of this device from `key` up to an anchor of its person.
fn chain_of(parts: &Parts, key: &Name) -> Result<Vec<Bytes>, Refused> {
    let ctx = parts.validator.keyring().context_for(&parts.device);
    let mut out = Vec::new();
    let mut at = key.clone();
    while ctx.anchor_for(&at).is_none() {
        if out.len() == CHAIN_MAX {
            return Err(refusal::setup(format_args!(
                "more than {CHAIN_MAX} certificates lie between {key} and its person's anchor"
            )));
        }
        let cert = parts.validator.cert_cache().get_valid(&at);
        let found = cert.and_then(|c| Some((c.data_wire()?, key_name_of(c.issuer.as_deref()?))));
        let (wire, issuer) = found.ok_or_else(|| {
            refusal::setup(format_args!(
                "no valid certificate of {at} is held; renew this device's certificate"
            ))
        })?;
        out.push(wire);
        at = issuer;
    }
    Ok(out)
}

/// Names of this host alone, which no person has.
const RESERVED: [&str; 2] = ["localhost", "localhop"];
/// Names many people's lie under, which no one person has.
const SHARED: [&str; 16] = [
    "user", "com", "org", "net", "edu", "gov", "mil", "int", "info", "biz", "arpa", "ndn",
    "example", "test", "local", "invalid",
];

/// Why the person `ns`, whose context the anchor of `fingerprint` signed, may not be taken in:
/// it is no one person's name, or it lies above, below or in the place of one this device
/// trusts, for whom it would then speak. Completes "`ns` …".
pub(crate) fn overlaps(parts: &Parts, ns: &Name, fingerprint: &[u8; 32]) -> Option<String> {
    if another_key(parts, ns, fingerprint) {
        return Some("is trusted here under another key".into());
    }
    in_the_way(parts, ns)
}

/// Whether `ns` itself is trusted here, and by none of its roots the one of `fingerprint`.
pub(crate) fn another_key(parts: &Parts, ns: &Name, fingerprint: &[u8; 32]) -> bool {
    let same = |a: &Certificate| anchor_fingerprint(a) == *fingerprint;
    let trusted = parts.validator.keyring().held(ns);
    trusted.is_some_and(|c| !c.anchors().iter().any(|a| same(a.value())))
}

/// Whether a path to all of `ns` may be laid over another's link: it is one person's name, who
/// is held here or named by their own key, and speaks for nobody else.
pub(crate) fn routable(parts: &Parts, ns: &Name) -> bool {
    (parts.validator.keyring().held(ns).is_some()
        || self_certifying_digest(ns).is_ok_and(|d| d.is_some()))
        && in_the_way(parts, ns).is_none()
}

/// [`overlaps`], whatever key `ns` has.
fn in_the_way(parts: &Parts, ns: &Name) -> Option<String> {
    let named = |of: &[&str]| {
        (ns.components().first()).is_some_and(|c| of.iter().any(|x| c.value[..] == *x.as_bytes()))
    };
    if ns.is_empty() {
        return Some("is the root, over every name".into());
    }
    if named(&RESERVED) || (ns.len() == 1 && named(&SHARED)) {
        return Some("is a name no one person has".into());
    }
    let own = parts.objects.writer();
    if ns.has_prefix(own) || own.has_prefix(ns) {
        return Some(format!("overlaps {own}, the person of this device"));
    }
    for ctx in parts.validator.keyring().contexts() {
        let held = ctx.namespace();
        if held != ns && (ns.has_prefix(held) || held.has_prefix(ns)) {
            return Some(format!("overlaps {held}, which this device trusts"));
        }
    }
    None
}

//! The person encryption key (`docs/specs/trust-context.md` §3.3.14,
//! SHAPES-DATA-CORE §13.1d): one X25519 key per person, named
//! `<ns>/32=enc/KEY/<id>`, certified by the person's CA and listed in the
//! person's trust context as [`KeyRole::PERSON_ENCRYPTION`].
//!
//! - [`resolve`] is the one way to find a person's key: listing, name, key
//!   type, revocation, expiry, then the certificate chain.
//! - [`EncKeys`] holds this device's private halves (person and delivery
//!   keys) in the PIB's secret store and never returns one: grants are
//!   sealed and opened, and [`EncKeys::agree`] answers, inside it. The
//!   escrow secret is derived from a recovery seed per call and never kept.
//! - [`EncGrant`] is the content of a grant Data
//!   `<ns>/32=enc/32=grant/<kid>/<r>` ([`ENC_GRANT`]).
//!
//! Refusals are [`Refused`] whose `why` starts with the code
//! (`enc-no-key: …`); the reasons are listed in `docs/specs/next-step.md` §6.

use std::sync::Arc;

use bytes::Bytes;
use curve25519_dalek::montgomery::MontgomeryPoint;
use hkdf::Hkdf;
use ndn_packet::{Data, Name, NameComponent};
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_tlv::{TlvReader, TlvWriter};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::cert_name::{KEY_COMPONENT, NDNCERT_ISSUER, new_key_name};
use crate::confidentiality::{
    ContentKey, RecipientKey, Sealed, unwrap_ck, wrap_ck_to, wrap_secret_to, x25519_kek,
};
use crate::pib::{FilePib, PibError};
use crate::trust_context::tlv::{ENC_GRANT, ENC_OLDER, ENC_WRAP};
use crate::{Certificate, KeyRole, SignedTrustContext, TrustError, ValidationResult, Validator};

/// The HKDF info prefix of [`EncKeys::agree`], prepended there and nowhere
/// else; no other HKDF label in ndn-rs begins with it.
pub const AGREE_LABEL: &[u8] = b"ndn-agree-v1/";

/// The HKDF info of the escrow key derived from a recovery seed.
pub const ESCROW_LABEL: &[u8] = b"ndn/enc-escrow";

pub use crate::spki::X25519_SPKI_LEN;

/// Length of an [`ENC_WRAP`] value: ephemeral (32) ‖ nonce (12) ‖ tag (16) ‖
/// ciphertext (32).
const WRAP_LEN: usize = 92;
/// Longest salt [`EncKeys::agree`] takes.
const AGREE_SALT_MAX: usize = 64;
/// Longest info [`EncKeys::agree`] takes.
const AGREE_INFO_MAX: usize = 256;

const ENC: &[u8] = b"enc";
const GRANT: &[u8] = b"grant";
const ESCROW: &str = "ESCROW";

// ── refusals ────────────────────────────────────────────────────────────

type Code = (&'static str, NextStep, u8);

const ENC_NO_KEY: Code = ("enc-no-key", NextStep::AskOwner, 1);
const ENC_AMBIGUOUS: Code = ("enc-ambiguous", NextStep::AskOwner, 2);
const ENC_MISNAMED: Code = ("enc-misnamed", NextStep::AskOwner, 3);
const ENC_WRONG_KEY_TYPE: Code = ("enc-wrong-key-type", NextStep::AskOwner, 4);
const ENC_UNCHAINED: Code = ("enc-unchained", NextStep::AskOwner, 5);
const ENC_REVOKED: Code = ("enc-revoked", NextStep::AskOwner, 6);
const ENC_EXPIRED: Code = ("enc-expired", NextStep::RetryLater, 1);
const ENC_GRANT_MISSING: Code = ("enc-grant-missing", NextStep::RetryLater, 2);
const ENC_GRANT_BAD: Code = ("enc-grant-bad", NextStep::FixRequest, 8);
const AGREE_BAD_POINT: Code = ("agree-bad-point", NextStep::FixRequest, 9);
const AGREE_BAD_INPUT: Code = ("agree-bad-input", NextStep::FixRequest, 10);
const AGREE_UNKNOWN_KEY: Code = ("agree-unknown-key", NextStep::FixRequest, 11);
const ENC_KEY_HELD: Code = ("enc-key-held", NextStep::FixRequest, 12);
const AGREE_NO_KEY: Code = ("agree-no-key", NextStep::AskOwner, 7);
const AGREE_KEY_NOT_HELD: Code = ("agree-key-not-held", NextStep::UseOtherDevice, 1);
const ENC_STORE_FAILED: Code = ("enc-store-failed", NextStep::FixLocal, 5);
const UNWRAP_NOT_A_READER: Code = ("unwrap-not-a-reader", NextStep::AskOwner, 8);
const UNWRAP_BAD_POINT: Code = ("unwrap-bad-point", NextStep::FixRequest, 14);
const UNWRAP_TAMPERED: Code = ("unwrap-tampered", NextStep::FixRequest, 15);

/// Domain label of the reader tag (SHAPES-DATA-CORE §13.4 D4.5). Crate-private, as
/// `X25519_KEK_LABEL`: nothing derives under it but [`reader_tag_for`] and [`EncKeys::unwrap`].
pub(crate) const TAG_LABEL: &[u8] = b"ndn-access/reader-tag/1";
/// The most earlier keys one packet gives ([`EncKeys::older`]): it then fits one Data packet.
pub const OLDER_KEYS_MAX: usize = 190;
/// An earlier key in it: the octets of its `<id>`, and its secret.
const OLDER_KEY_LEN: usize = 8 + 32;
/// Length of a reader tag `B`.
pub const READER_TAG_LEN: usize = 16;
/// Length of a key packet's `WRAPPED`: ephemeral (32) ‖ nonce (12) ‖ tag (16) ‖ wrapped CK (32).
pub const WRAPPED_LEN: usize = WRAP_LEN;

fn refuse((code, class, n): Code, why: impl std::fmt::Display) -> Refused {
    Refused {
        reason: Reason::new(class, n),
        why: format!("{code}: {why}"),
        retry_after_ms: None,
    }
}

fn store_failed(e: PibError) -> Refused {
    refuse(
        ENC_STORE_FAILED,
        format_args!("the PIB's secret store failed: {e}"),
    )
}

// ── names ───────────────────────────────────────────────────────────────

/// SHA-256 of a raw X25519 public key, first 8 octets.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct KeyId(pub [u8; 8]);

impl KeyId {
    /// The id of the raw X25519 `public` key.
    pub fn of(public: &[u8; 32]) -> Self {
        let d = Sha256::digest(public);
        let mut id = [0u8; 8];
        id.copy_from_slice(&d[..8]);
        Self(id)
    }
}

fn enc_component() -> NameComponent {
    NameComponent::keyword(Bytes::from_static(ENC))
}

fn is_key_id(c: &NameComponent) -> bool {
    c.typ == ndn_packet::tlv_type::NAME_COMPONENT
        && c.value.len() == 16
        && c.value
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

fn is_generic(c: &NameComponent, value: &str) -> bool {
    c.typ == ndn_packet::tlv_type::NAME_COMPONENT && c.value.as_ref() == value.as_bytes()
}

/// `key` is `<prefix>/32=enc/<kind>/<id>`; the prefix, if so.
fn enc_prefix<'a>(key: &'a Name, kind: &str) -> Option<&'a [NameComponent]> {
    let c = key.components();
    let len = c.len();
    (len >= 3
        && c[len - 3] == enc_component()
        && is_generic(&c[len - 2], kind)
        && is_key_id(&c[len - 1]))
    .then(|| &c[..len - 3])
}

/// A fresh person encryption key name `<ns>/32=enc/KEY/<id>`, the id 16
/// lowercase hex of 8 random octets.
pub fn enc_key_name(ns: &Name) -> Result<Name, TrustError> {
    new_key_name(&ns.clone().append_component(enc_component()))
}

/// Whether `key` is a person encryption key name of `ns`:
/// `<ns>/32=enc/KEY/<id>`. Escrow keys: [`is_escrow_key_name`].
pub fn is_enc_key_name(ns: &Name, key: &Name) -> bool {
    enc_prefix(key, KEY_COMPONENT).is_some_and(|p| p == ns.components())
}

/// Where another secret handed in for the person key `key` is kept, by the SHA-256 of its public
/// key: `<key>/<64 hex>`.
fn beside(key: &Name, public: &[u8; 32]) -> Name {
    let hex: String = (Sha256::digest(public).iter())
        .map(|b| format!("{b:02x}"))
        .collect();
    key.clone().append(hex.as_str())
}

/// The octets of the `<id>` of a person encryption key's name.
fn key_id_of(key: &Name) -> Option<[u8; 8]> {
    enc_prefix(key, KEY_COMPONENT)?;
    let hex = std::str::from_utf8(&key.components().last()?.value).ok()?;
    let mut out = [0; 8];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// Whether `key` is an escrow key name of `ns`: `<ns>/32=enc/ESCROW/<id>`.
pub fn is_escrow_key_name(ns: &Name, key: &Name) -> bool {
    enc_prefix(key, ESCROW).is_some_and(|p| p == ns.components())
}

/// The escrow key of a recovery kit whose key is `kit_public` (raw Ed25519,
/// or its SPKI): `<ns>/32=enc/ESCROW/<16 hex of KeyId of it>`, so a kit
/// revoke or a recovery tells the escrow kit from the context alone.
pub fn escrow_key_name(ns: &Name, kit_public: &[u8]) -> Option<Name> {
    let raw: [u8; 32] = match kit_public.try_into() {
        Ok(raw) => raw,
        Err(_) => crate::spki::unwrap_ed25519(kit_public)?,
    };
    let hex: String = KeyId::of(&raw)
        .0
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Some(
        ns.clone()
            .append_component(enc_component())
            .append(ESCROW)
            .append(hex.as_str()),
    )
}

/// The grant name shape for `key`: `<ns>/32=enc/32=grant/<kid>/<r>`, `<r>`
/// 16 octets, `<kid>` the key's id.
fn is_grant_name_of(grant: &Name, key: &Name) -> bool {
    let Some(ns) = enc_prefix(key, KEY_COMPONENT) else {
        return false;
    };
    let g = grant.components();
    g.len() == ns.len() + 4
        && g[..ns.len()] == *ns
        && g[ns.len()] == enc_component()
        && g[ns.len() + 1] == NameComponent::keyword(Bytes::from_static(GRANT))
        && g[ns.len() + 2] == key.components()[key.len() - 1]
        && g[ns.len() + 3].typ == ndn_packet::tlv_type::NAME_COMPONENT
        && g[ns.len() + 3].value.len() == 16
}

// ── listing ─────────────────────────────────────────────────────────────

/// What a trust context lists for the person's encryption: the code-3 key
/// and the code-4 escrow key, if one is listed and well named.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncListing {
    pub key: Name,
    pub escrow: Option<Name>,
}

impl SignedTrustContext {
    /// The person encryption key this context lists (KeyRole 3) and its
    /// escrow key (KeyRole 4). Zero code-3 entries refuse `enc-no-key`, two
    /// or more `enc-ambiguous`, one not named `<ns>/32=enc/KEY/<id>`
    /// `enc-misnamed`. More than one code-4 entry, or one misnamed, drops
    /// the escrow only. Reads the context; fetches nothing.
    pub fn person_enc_listing(&self) -> Result<EncListing, Refused> {
        let ns = self.namespace();
        let mut keys = self.keys_with_role(KeyRole::PERSON_ENCRYPTION);
        let key = match (keys.next(), keys.next()) {
            (None, _) => {
                return Err(refuse(
                    ENC_NO_KEY,
                    format_args!(
                        "the trust context of {ns} lists no person encryption key (KeyRole 3); \
                         the person's root device lists one at its next schema update"
                    ),
                ));
            }
            (Some(_), Some(_)) => {
                return Err(refuse(
                    ENC_AMBIGUOUS,
                    format_args!(
                        "the trust context of {ns} lists more than one person encryption key \
                         (KeyRole 3); the person's root device must publish a version listing one"
                    ),
                ));
            }
            (Some(k), None) => k.clone(),
        };
        if !is_enc_key_name(ns, &key) {
            return Err(refuse(
                ENC_MISNAMED,
                format_args!(
                    "the person encryption key {key} listed by the trust context of {ns} is not \
                     named {ns}/32=enc/KEY/<id>"
                ),
            ));
        }
        let mut escrows = self.keys_with_role(KeyRole::ESCROW);
        let escrow = match (escrows.next(), escrows.next()) {
            (Some(e), None) if is_escrow_key_name(ns, e) => Some(e.clone()),
            (None, _) => None,
            _ => {
                tracing::warn!(
                    target: "ndn::security",
                    namespace = %ns,
                    "enc-misnamed: the trust context lists more than one escrow key (KeyRole 4) \
                     or one not named <ns>/32=enc/ESCROW/<id>; escrow is ignored"
                );
                None
            }
        };
        Ok(EncListing { key, escrow })
    }

    /// The recovery anchor (KeyRole code 1) this context lists whose escrow key
    /// ([`escrow_key_name`]) is its code-4 key, if any.
    pub fn escrow_kit(&self) -> Option<Name> {
        let escrow = self.keys_with_role(KeyRole::ESCROW).next()?;
        self.keys_with_role(KeyRole::RECOVERY_ANCHOR)
            .find(|kit| {
                let its = |cert: &Certificate| {
                    cert.key_name() == **kit
                        && escrow_key_name(self.namespace(), &cert.public_key).as_ref()
                            == Some(escrow)
                };
                self.anchors().iter().any(|a| its(a.value()))
            })
            .cloned()
    }
}

// ── resolve ─────────────────────────────────────────────────────────────

/// A person encryption key [`resolve`] accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersonEncKey {
    /// `<ns>/32=enc/KEY/<id>`.
    pub key: Name,
    /// The certificate's name, `<key>/NDNCERT/v=<N>`.
    pub cert: Name,
    /// The raw X25519 public key.
    pub public: [u8; 32],
    pub id: KeyId,
    /// The certificate's NotAfter, ms since the Unix epoch.
    pub not_after_ms: u64,
}

/// The one resolver: listing → name → X25519 → not revoked → not expired →
/// chain; the first failure wins. `cert` is what the caller fetched by the
/// listed name; `validator` must hold `ctx` as the context governing
/// `<ns>` (adopted, or a scoped view over it). The chain walk may fetch the
/// CA certificate through the validator's fetcher; nothing else is fetched.
pub async fn resolve(
    ctx: &SignedTrustContext,
    cert: &Data,
    validator: &Validator,
    now_ms: u64,
) -> Result<PersonEncKey, Refused> {
    // (a) the listing.
    let listing = ctx.person_enc_listing()?;
    let key = listing.key;
    // (b) the certificate's name.
    let name: &Name = &cert.name;
    let c = name.components();
    let named = c.len() == key.len() + 2
        && name.has_prefix(&key)
        && is_generic(&c[key.len()], NDNCERT_ISSUER)
        && c[key.len() + 1].as_version().is_some();
    if !named {
        return Err(refuse(
            ENC_MISNAMED,
            format_args!(
                "{name} is not a certificate of the listed person encryption key {key} \
                 ({key}/NDNCERT/v=<N>); fetch the certificate by the listed name"
            ),
        ));
    }
    // (c) X25519.
    let public = cert
        .content()
        .and_then(|c| crate::spki::unwrap_x25519(c))
        .ok_or_else(|| {
            refuse(
                ENC_WRONG_KEY_TYPE,
                format_args!(
                    "the certificate {name} does not carry an X25519 key (SPKI, OID \
                     1.3.101.110); the person's root device must certify an X25519 key"
                ),
            )
        })?;
    // (d) revocation.
    if ctx.is_revoked(&key) || ctx.is_revoked(name) {
        return Err(refuse(
            ENC_REVOKED,
            format_args!(
                "the person encryption key {key} or its certificate is revoked by the trust \
                 context of {}; the person's root device must list a new key",
                ctx.namespace()
            ),
        ));
    }
    // (e) expiry.
    let parsed = Certificate::decode(cert).map_err(|e| {
        refuse(
            ENC_UNCHAINED,
            format_args!("the certificate {name} cannot be read: {e}"),
        )
    })?;
    let not_after_ms = parsed.valid_until / 1_000_000;
    if now_ms > not_after_ms {
        return Err(refuse(
            ENC_EXPIRED,
            format_args!(
                "the certificate {name} expired at {not_after_ms} ms; the person's root device \
                 must be online to renew it"
            ),
        ));
    }
    // (f) the chain.
    match validator.validate_chain(cert).await {
        ValidationResult::Valid(_) => {}
        ValidationResult::Invalid(e) => {
            return Err(refuse(
                ENC_UNCHAINED,
                format_args!(
                    "the certificate {name} does not chain to an anchor of the trust context of \
                     {}: {e}",
                    ctx.namespace()
                ),
            ));
        }
        ValidationResult::Pending => {
            return Err(refuse(
                ENC_UNCHAINED,
                format_args!(
                    "the certificate {name} does not chain to an anchor of the trust context of \
                     {}: its issuer's certificate could not be had; fetch it and try again",
                    ctx.namespace()
                ),
            ));
        }
    }
    Ok(PersonEncKey {
        key,
        cert: name.clone(),
        public,
        id: KeyId::of(&public),
        not_after_ms,
    })
}

// ── history ─────────────────────────────────────────────────────────────

/// The code-3 history of the held context versions, current first;
/// `current` is `None` when the newest version lists no key, lists one
/// badly, or revokes it. `namespace` is the person's namespace, the one of
/// the newest version held (`None` when none is): [`EncKeys::agree`] tells
/// a key provably not the person's by it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EncHistory {
    pub namespace: Option<Name>,
    pub current: Option<Name>,
    pub known: Vec<Name>,
}

impl EncHistory {
    /// From the context versions held for one namespace, in any order;
    /// versions of another namespace than the newest one are ignored.
    pub fn from_contexts(held: &[SignedTrustContext]) -> Self {
        let mut by_version: Vec<&SignedTrustContext> = held.iter().collect();
        by_version.sort_by_key(|c| std::cmp::Reverse(c.version()));
        let namespace = by_version.first().map(|c| c.namespace().clone());
        by_version.retain(|c| Some(c.namespace()) == namespace.as_ref());
        let current = by_version.first().and_then(|c| {
            let key = c.person_enc_listing().ok()?.key;
            (!c.is_revoked(&key)).then_some(key)
        });
        let mut known: Vec<Name> = Vec::new();
        for c in &by_version {
            for k in c.keys_with_role(KeyRole::PERSON_ENCRYPTION) {
                if is_enc_key_name(c.namespace(), k) && !known.contains(k) {
                    known.push(k.clone());
                }
            }
        }
        Self {
            namespace,
            current,
            known,
        }
    }
}

// ── grants ──────────────────────────────────────────────────────────────

/// The content of a grant Data: the key granted and its secret wrapped to a
/// delivery or escrow key ([`ENC_GRANT`] = `Name` ‖ [`ENC_WRAP`]).
///
/// Sealing and opening are crate-private: no public function hands out the
/// secret a grant carries.
///
/// ```compile_fail
/// fn open(g: &ndn_security::EncGrant, r: &ndn_security::RecipientKey, n: &ndn_packet::Name) {
///     let _ = g.open(r, n);
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncGrant {
    pub key: Name,
    pub wrap: [u8; WRAP_LEN],
}

impl EncGrant {
    pub fn encode(&self) -> Bytes {
        let mut w = TlvWriter::new();
        w.write_nested(ENC_GRANT, |w| {
            w.write_raw(&self.key.encode_to_tlv());
            w.write_tlv(ENC_WRAP, &self.wrap);
        });
        w.finish()
    }

    /// Exactly one [`ENC_GRANT`] holding a `<ns>/32=enc/KEY/<id>` Name and a
    /// 92-octet [`ENC_WRAP`]; anything else refuses `enc-grant-bad`.
    pub fn decode(content: &[u8]) -> Result<Self, Refused> {
        let bad = |what: &str| {
            refuse(
                ENC_GRANT_BAD,
                format_args!("the grant is malformed: {what}; the root device must issue it again"),
            )
        };
        let mut r = TlvReader::new(Bytes::copy_from_slice(content));
        let (typ, value) = r.read_tlv().map_err(|_| bad("no ENC_GRANT"))?;
        if typ != ENC_GRANT || !r.is_empty() {
            return Err(bad("not one ENC_GRANT"));
        }
        let mut r = TlvReader::new(value);
        let (typ, name) = r.read_tlv().map_err(|_| bad("no Name"))?;
        if typ != ndn_packet::tlv_type::NAME {
            return Err(bad("no Name"));
        }
        let key = Name::decode(name).map_err(|_| bad("a bad Name"))?;
        if enc_prefix(&key, KEY_COMPONENT).is_none() {
            return Err(bad("the key granted is not named <ns>/32=enc/KEY/<id>"));
        }
        let (typ, wrap) = r.read_tlv().map_err(|_| bad("no ENC_WRAP"))?;
        if typ != ENC_WRAP || !r.is_empty() {
            return Err(bad("not one ENC_WRAP after the Name"));
        }
        let wrap: [u8; WRAP_LEN] = wrap
            .as_ref()
            .try_into()
            .map_err(|_| bad("ENC_WRAP is not 92 octets"))?;
        Ok(Self { key, wrap })
    }

    /// Wrap `secret` (the private half of `key`) to the X25519 public key
    /// `to`, bound to `grant_name` (its Name TLV is the AAD).
    pub(crate) fn seal(
        key: &Name,
        secret: &[u8; 32],
        to: &[u8; 32],
        grant_name: &Name,
    ) -> Result<Self, Refused> {
        let (eph, sealed) =
            wrap_secret_to(to, secret, &grant_name.encode_to_tlv()).map_err(|e| {
                refuse(
                    ENC_GRANT_BAD,
                    format_args!("cannot wrap {key} to that delivery or escrow key: {e}"),
                )
            })?;
        let sealed = sealed.to_bytes();
        let mut wrap = [0u8; WRAP_LEN];
        if sealed.len() != WRAP_LEN - 32 {
            return Err(refuse(ENC_GRANT_BAD, "a wrapped secret is not 60 octets"));
        }
        wrap[..32].copy_from_slice(&eph);
        wrap[32..].copy_from_slice(&sealed);
        Ok(Self {
            key: key.clone(),
            wrap,
        })
    }

    /// The secret this grant wraps to `recipient`, if it was sealed under
    /// `grant_name`; `enc-grant-missing` when it does not open.
    pub(crate) fn open(
        &self,
        recipient: &RecipientKey,
        grant_name: &Name,
    ) -> Result<Zeroizing<[u8; 32]>, Refused> {
        let missing = || {
            refuse(
                ENC_GRANT_MISSING,
                format_args!(
                    "the grant {grant_name} for {} does not open with this key; the root \
                     device grants the key again at its next start",
                    self.key
                ),
            )
        };
        let eph: [u8; 32] = self.wrap[..32].try_into().expect("92 octets");
        let sealed = Sealed::from_bytes(&self.wrap[32..]).map_err(|_| missing())?;
        let plain = recipient
            .unwrap_secret(&eph, &sealed, &grant_name.encode_to_tlv())
            .map_err(|_| missing())?;
        let secret: [u8; 32] = plain.as_slice().try_into().map_err(|_| {
            refuse(
                ENC_GRANT_BAD,
                format_args!("the grant {grant_name} does not wrap a 32-octet secret"),
            )
        })?;
        Ok(Zeroizing::new(secret))
    }
}

// ── escrow seed ─────────────────────────────────────────────────────────

/// A recovery kit's 32-octet seed, borrowed (`ndn-cert`'s `RecoverySeed`).
pub struct RecoverySeedRef<'a>(pub &'a [u8; 32]);

impl RecoverySeedRef<'_> {
    /// The escrow key's X25519 public key.
    pub fn escrow_public(&self) -> [u8; 32] {
        RecipientKey::from_bytes(*self.escrow_secret()).public()
    }

    /// HKDF-SHA256(ikm = seed, salt = none, info = [`ESCROW_LABEL`]), clamped.
    fn escrow_secret(&self) -> Zeroizing<[u8; 32]> {
        let mut okm = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(None, self.0)
            .expand(ESCROW_LABEL, okm.as_mut())
            .expect("32 octets is a valid HKDF-SHA256 output length");
        okm[0] &= 248;
        okm[31] &= 127;
        okm[31] |= 64;
        okm
    }
}

// ── EncKeys ─────────────────────────────────────────────────────────────

/// Which held key [`EncKeys::agree`] uses.
#[derive(Clone, Copy, Debug)]
pub enum AgreeKey<'a> {
    /// The key the newest context lists ([`EncHistory::current`]).
    Current,
    /// A person key of [`EncHistory::namespace`] held here, by name
    /// (retired and revoked allowed).
    Named(&'a Name),
    /// A person key of [`EncHistory::namespace`] held here, by id.
    Id(KeyId),
}

/// The private halves this device holds (person and delivery keys; never the
/// escrow key, which [`EncKeys::open_escrowed`] derives per call),
/// kept by name in the PIB's secret store: sealed by the keychain when the
/// PIB's new keys go there, else owner-only files; `protect_all` moves them.
/// No method returns one.
///
/// Nothing in a key's name says which bits are the true ones, so what another device gives under
/// the name of a person key held with other bits is kept beside it: none held is ever lost by it.
/// The one held under the name itself is granted and used for [`AgreeKey::Named`];
/// [`Self::unwrap`] and [`AgreeKey::Id`] find each of them.
pub struct EncKeys {
    pib: Arc<FilePib>,
}

impl EncKeys {
    pub fn open(pib: Arc<FilePib>) -> Self {
        Self { pib }
    }

    fn secret(&self, name: &Name) -> Result<Option<RecipientKey>, Refused> {
        let Some(s) = self.pib.secret(name).map_err(store_failed)? else {
            return Ok(None);
        };
        let arr: [u8; 32] = s.as_slice().try_into().map_err(|_| {
            refuse(
                ENC_STORE_FAILED,
                format_args!(
                    "the secret kept under {name} is not a 32-octet X25519 secret; remove it \
                     from the PIB"
                ),
            )
        })?;
        Ok(Some(RecipientKey::from_bytes(arr)))
    }

    /// Keep `secret` under `name` unless something is kept there already:
    /// the check and the store are one critical section of the PIB
    /// ([`FilePib::store_new_secret`]), so concurrent keepers of one key
    /// store it once and the others find it.
    fn keep_new(&self, name: &Name, secret: &RecipientKey) -> Result<(), Refused> {
        match self
            .pib
            .store_new_secret(name, secret.expose())
            .map_err(store_failed)?
        {
            None => Ok(()),
            Some(held) if held.as_slice() == secret.expose() => Ok(()),
            Some(_) => Err(refuse(
                ENC_KEY_HELD,
                format_args!("{name} is held already and is never replaced; name a new key"),
            )),
        }
    }

    /// Keep `secret` for the person key `key`, beside others held for it; whether it is new here.
    fn keep_also(&self, key: &Name, secret: &RecipientKey) -> Result<bool, Refused> {
        let keep = |name: &Name| {
            self.pib
                .store_new_secret(name, secret.expose())
                .map_err(store_failed)
        };
        match keep(key)? {
            None => Ok(true),
            Some(held) if held.as_slice() == secret.expose() => Ok(false),
            Some(_) => Ok(keep(&beside(key, &secret.public()))?.is_none()),
        }
    }

    /// Hold `secret` under the name of `key` itself, and what was held there beside it. Each is
    /// beside before the name changes hands, so none is lost to a crash or to another who does
    /// this at the same time.
    fn put_first(&self, key: &Name, secret: &RecipientKey) -> Result<(), Refused> {
        let held = self.secret(key)?;
        for one in held.iter().chain([secret]) {
            self.pib
                .store_new_secret(&beside(key, &one.public()), one.expose())
                .map_err(store_failed)?;
        }
        self.pib
            .store_secret(key, secret.expose())
            .map_err(store_failed)
    }

    /// Every secret held for a person key of `ns`, by key; the one under its own name first.
    fn secrets_of(&self, ns: &Name) -> Result<Vec<(Name, RecipientKey)>, Refused> {
        let mut names = self.pib.list_secrets().map_err(store_failed)?;
        names.sort();
        let mut out: Vec<(Name, RecipientKey)> = Vec::new();
        for name in names {
            let c = name.components();
            let key = match is_enc_key_name(ns, &name) {
                true => name.clone(),
                false => Name::from_components(c[..c.len().saturating_sub(1)].iter().cloned()),
            };
            if !is_enc_key_name(ns, &key) {
                continue;
            }
            if let Some(secret) = self.secret(&name)?
                && !(out.iter()).any(|(k, s)| *k == key && s.expose() == secret.expose())
            {
                out.push((key, secret));
            }
        }
        Ok(out)
    }

    /// Every person key of `ns` held, with the id of its bits: one name comes several times when
    /// devices gave different bits for it, those under the name itself first.
    pub fn person_keys(&self, ns: &Name) -> Result<Vec<(Name, KeyId)>, Refused> {
        let all = self.secrets_of(ns)?.into_iter();
        Ok(all.map(|(k, s)| (k, KeyId::of(&s.public()))).collect())
    }

    /// A new person encryption key `<ns>/32=enc/KEY/<id>`, kept before `Ok`;
    /// answers its public key.
    pub fn generate(&self, key: &Name) -> Result<[u8; 32], Refused> {
        if enc_prefix(key, KEY_COMPONENT).is_none() {
            return Err(refuse(
                ENC_MISNAMED,
                format_args!("{key} is not a person encryption key name (<ns>/32=enc/KEY/<id>)"),
            ));
        }
        if self.secret(key)?.is_some() {
            return Err(refuse(
                ENC_KEY_HELD,
                format_args!("{key} is held already and is never replaced; name a new key"),
            ));
        }
        let secret = RecipientKey::generate();
        self.keep_new(key, &secret)?;
        Ok(secret.public())
    }

    /// Open the escrow `grants` with the escrow key `escrow_key`
    /// (`<ns>/32=enc/ESCROW/<id>`) of a recovery kit's `seed`, and keep each
    /// person key opened, durable before `Ok`; answers the names kept. The
    /// escrow secret is derived for this call only and never stored, so a
    /// later compromise of this device does not open future grants to
    /// escrow. A grant (verified by the caller under rule G) that is not one
    /// of the key it is given for, or does not open with the escrow key, is
    /// skipped, and so is one of the current key with other bits than its
    /// certificate's. Whatever else opens for one key is held side by side,
    /// the bits its certificate says under the name itself.
    pub fn open_escrowed(
        &self,
        seed: &RecoverySeedRef<'_>,
        escrow_key: &Name,
        grants: &[EscrowGrant],
    ) -> Result<Vec<Name>, Refused> {
        let mut kept = Vec::new();
        for (key, secret, certified) in Self::escrow_secrets(seed, escrow_key, grants)? {
            self.keep_also(&key, &secret)?;
            if certified
                && (self.secret(&key)?).is_none_or(|first| first.public() != secret.public())
            {
                self.put_first(&key, &secret)?;
            }
            if !kept.contains(&key) {
                kept.push(key);
            }
        }
        Ok(kept)
    }

    /// What [`Self::open_escrowed`] would keep from `grants`, keeping
    /// nothing (each secret opened is dropped at once): the person key, the
    /// id of its bits, and whether its certificate says them. A recovery
    /// checks with it, before it signs anything, that escrow opens what it
    /// must.
    pub fn escrow_opens(
        seed: &RecoverySeedRef<'_>,
        escrow_key: &Name,
        grants: &[EscrowGrant],
    ) -> Result<Vec<(Name, KeyId, bool)>, Refused> {
        let opened = Self::escrow_secrets(seed, escrow_key, grants)?.into_iter();
        Ok(opened
            .map(|(key, secret, certified)| (key, KeyId::of(&secret.public()), certified))
            .collect())
    }

    /// Each of `grants` that opens with the escrow key of `seed`, as its
    /// person key, the secret it wraps, and whether its certificate says so.
    fn escrow_secrets(
        seed: &RecoverySeedRef<'_>,
        escrow_key: &Name,
        grants: &[EscrowGrant],
    ) -> Result<Vec<(Name, RecipientKey, bool)>, Refused> {
        let Some(ns) = enc_prefix(escrow_key, ESCROW) else {
            return Err(refuse(
                ENC_MISNAMED,
                format_args!("{escrow_key} is not an escrow key name (<ns>/32=enc/ESCROW/<id>)"),
            ));
        };
        let recipient = RecipientKey::from_bytes(*seed.escrow_secret());
        let mut opened = Vec::new();
        for EscrowGrant {
            grant,
            key,
            public,
            earlier,
        } in grants
        {
            if enc_prefix(key, KEY_COMPONENT) != Some(ns) {
                tracing::debug!(target: "ndn::security", %key, escrow = %escrow_key, "escrow grant of another namespace skipped");
                continue;
            }
            match open_named(grant, key, || Ok(recipient.clone())) {
                Ok(secret) => {
                    let certified = *public == Some(secret.public());
                    if certified || *earlier {
                        opened.push((key.clone(), secret, certified));
                    } else {
                        tracing::warn!(target: "ndn::security", grant = %grant.name, "an escrow grant of the current key with other bits than its certificate's is skipped");
                    }
                }
                Err(why) => {
                    tracing::debug!(target: "ndn::security", grant = %grant.name, why = %why.why, "escrow grant skipped");
                }
            }
        }
        Ok(opened)
    }

    /// A new delivery key `<device>/32=enc/<id>` for the device identity
    /// `device`, kept before `Ok`; answers its name and public key.
    pub fn make_delivery(&self, device: &Name) -> Result<(Name, [u8; 32]), Refused> {
        let mut id = [0u8; 8];
        getrandom::getrandom(&mut id).map_err(|e| {
            refuse(
                ENC_STORE_FAILED,
                format_args!("the system random generator failed: {e}"),
            )
        })?;
        let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
        let name = device
            .clone()
            .append_component(enc_component())
            .append(hex.as_str());
        let secret = RecipientKey::generate();
        self.keep_new(&name, &secret)?;
        Ok((name, secret.public()))
    }

    /// Seal the held `key` to `to` (a delivery or escrow public key) as the
    /// grant `grant_name` (`<ns>/32=enc/32=grant/<kid>/<r>`).
    pub fn grant(&self, key: &Name, to: &[u8; 32], grant_name: &Name) -> Result<EncGrant, Refused> {
        self.grant_secret(key, self.secret(key)?, to, grant_name)
    }

    /// [`Self::grant`] of the secret with the id `bits` among those held for
    /// `key` ([`Self::person_keys`]).
    pub fn grant_bits(
        &self,
        key: &Name,
        bits: KeyId,
        to: &[u8; 32],
        grant_name: &Name,
    ) -> Result<EncGrant, Refused> {
        let ns = enc_prefix(key, KEY_COMPONENT).map(|c| Name::from_components(c.iter().cloned()));
        let held = ns.map(|ns| self.secrets_of(&ns)).transpose()?;
        let mut held = held.into_iter().flatten();
        let secret = held.find(|(k, s)| k == key && KeyId::of(&s.public()) == bits);
        self.grant_secret(key, secret.map(|(_, s)| s), to, grant_name)
    }

    fn grant_secret(
        &self,
        key: &Name,
        secret: Option<RecipientKey>,
        to: &[u8; 32],
        grant_name: &Name,
    ) -> Result<EncGrant, Refused> {
        if !is_grant_name_of(grant_name, key) {
            return Err(refuse(
                ENC_MISNAMED,
                format_args!(
                    "{grant_name} is not a grant name of {key} (<ns>/32=enc/32=grant/<kid>/<r>, \
                     <r> 16 octets)"
                ),
            ));
        }
        let Some(secret) = secret else {
            return Err(refuse(
                AGREE_KEY_NOT_HELD,
                format_args!("{key} is not held on this device, so it cannot grant it"),
            ));
        };
        EncGrant::seal(key, secret.expose(), to, grant_name)
    }

    /// The content of the Data `packet` that gives `keys`, of [`Self::person_keys`] of `ns` (at
    /// most [`OLDER_KEYS_MAX`]), to the delivery key `to`, under an ephemeral key of its own.
    pub fn older(
        &self,
        ns: &Name,
        keys: &[(Name, KeyId)],
        to: &[u8; 32],
        packet: &Name,
    ) -> Result<Bytes, Refused> {
        let bad = |why: &str| refuse(ENC_GRANT_BAD, format_args!("{packet}: {why}"));
        if keys.len() > OLDER_KEYS_MAX {
            return Err(bad("more keys than one packet gives"));
        }
        let mut plain = Zeroizing::new(Vec::with_capacity(keys.len() * OLDER_KEY_LEN));
        let held = self.secrets_of(ns)?;
        for (key, bits) in keys {
            let id = key_id_of(key).ok_or_else(|| bad("not a person encryption key's name"))?;
            let is_it =
                |(k, s): &&(Name, RecipientKey)| k == key && KeyId::of(&s.public()) == *bits;
            let Some((_, secret)) = held.iter().find(is_it) else {
                return Err(refuse(
                    AGREE_KEY_NOT_HELD,
                    format_args!("{key} is not held on this device, so it cannot give it"),
                ));
            };
            plain.extend_from_slice(&id);
            plain.extend_from_slice(secret.expose());
        }
        let (eph, sealed) = wrap_secret_to(to, &plain, &packet.encode_to_tlv())
            .map_err(|e| bad(&format!("cannot seal it to that delivery key: {e}")))?;
        let mut content = eph.to_vec();
        content.extend_from_slice(&sealed.to_bytes());
        let mut w = TlvWriter::new();
        w.write_tlv(ENC_OLDER, &content);
        Ok(w.finish())
    }

    /// Keep the earlier keys of `ns` that the verified Data `packet` gives to the held delivery
    /// key `via`: each that isn't held yet and of which `may(name, public)` is true. Under the
    /// name of one held with other bits it is kept beside it; one that is `certified(name,
    /// public)` takes the name when what has it isn't. Every key it gives that is held here
    /// then, the id of its bits, and whether it was kept now.
    pub fn apply_older(
        &self,
        packet: &Data,
        ns: &Name,
        via: &Name,
        may: impl Fn(&Name, &[u8; 32]) -> bool,
        certified: impl Fn(&Name, &[u8; 32]) -> bool,
    ) -> Result<Vec<(Name, KeyId, bool)>, Refused> {
        let bad = |why: &str| refuse(ENC_GRANT_BAD, format_args!("{}: {why}", packet.name));
        let mut r = TlvReader::new(packet.content().cloned().unwrap_or_default());
        let (typ, content) = (r.read_tlv()).map_err(|_| bad("it holds no older keys"))?;
        if typ != ENC_OLDER || content.len() < 60 {
            return Err(bad("it holds no older keys"));
        }
        let Some(own) = self.secret(via)? else {
            return Err(refuse(
                ENC_GRANT_MISSING,
                format_args!("{via} is not held on this device, so nothing sealed to it opens"),
            ));
        };
        let eph: [u8; 32] = content[..32].try_into().expect("32 octets");
        let sealed = Sealed::from_bytes(&content[32..]).map_err(|_| bad("it is damaged"))?;
        let plain = own
            .unwrap_secret(&eph, &sealed, &packet.name.encode_to_tlv())
            .map_err(|_| bad("it is not sealed to this device"))?;
        if !plain.len().is_multiple_of(OLDER_KEY_LEN) {
            return Err(bad("it is damaged"));
        }
        let mut held = self.secrets_of(ns)?;
        let mut out = Vec::with_capacity(plain.len() / OLDER_KEY_LEN);
        for one in plain.chunks_exact(OLDER_KEY_LEN) {
            let (id, secret) = one.split_at(8);
            let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
            let name = ns
                .clone()
                .append_component(enc_component())
                .append(KEY_COMPONENT)
                .append(hex);
            let secret = RecipientKey::from_bytes(secret.try_into().expect("32 octets"));
            let public = secret.public();
            let have = held.iter().any(|(k, s)| *k == name && s.public() == public);
            if !have && !may(&name, &public) {
                continue;
            }
            let new = !have && self.keep_also(&name, &secret)?;
            if certified(&name, &public)
                && let Some(first) = self.secret(&name)?
                && !certified(&name, &first.public())
            {
                self.put_first(&name, &secret)?;
            }
            out.push((name.clone(), KeyId::of(&public), new));
            if new {
                held.push((name, secret));
            }
        }
        Ok(out)
    }

    /// Open the verified grant Data `grant` with the held delivery key
    /// `via`, check the secret against `cert`, and keep it under
    /// `cert.key`; answers that name. Escrow grants: [`open_escrowed`](Self::open_escrowed).
    pub fn apply_grant(
        &self,
        grant: &Data,
        cert: &PersonEncKey,
        via: &Name,
    ) -> Result<Name, Refused> {
        let secret = open_checked(grant, cert, || {
            self.secret(via)?.ok_or_else(|| {
                refuse(
                    ENC_GRANT_MISSING,
                    format_args!("{via} is not held on this device, so no grant to it opens"),
                )
            })
        })?;
        self.keep_new(&cert.key, &secret)?;
        Ok(cert.key.clone())
    }

    /// The names and ids of the person and delivery keys held, each name once
    /// ([`Self::person_keys`]: whatever is held for one).
    pub fn held(&self) -> Result<Vec<(Name, KeyId)>, Refused> {
        let mut out = Vec::new();
        for name in self.pib.list_secrets().map_err(store_failed)? {
            let c = name.components();
            if !c.contains(&enc_component()) || (c.len() >= 4 && c[c.len() - 4] == enc_component())
            {
                continue;
            }
            if let Some(s) = self.secret(&name)? {
                out.push((name, KeyId::of(&s.public())));
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    /// X25519 of the chosen held key with `ephemeral`, then
    /// HKDF-SHA256(ikm = shared secret, `salt`, info = [`AGREE_LABEL`] ‖
    /// `info`); answers the public key used and the 32 octets. The shared
    /// secret is never answered.
    ///
    /// A named key uses the secret held under that name. Where the caller
    /// knows which bits were sealed to, it names the key by its id, which
    /// finds every secret held for it.
    pub fn agree(
        &self,
        which: AgreeKey<'_>,
        history: &EncHistory,
        ephemeral: &[u8; 32],
        salt: &[u8],
        info: &[u8],
    ) -> Result<([u8; 32], Zeroizing<[u8; 32]>), Refused> {
        if salt.len() > AGREE_SALT_MAX || info.len() > AGREE_INFO_MAX {
            return Err(refuse(
                AGREE_BAD_INPUT,
                format_args!(
                    "salt is {} octets (at most {AGREE_SALT_MAX}) and info {} (at most \
                     {AGREE_INFO_MAX})",
                    salt.len(),
                    info.len()
                ),
            ));
        }
        let bad_point = || {
            refuse(
                AGREE_BAD_POINT,
                "the ephemeral key is non-canonical or of low order; send a fresh X25519 public key",
            )
        };
        if ephemeral[31] & 0x80 != 0 || !is_canonical_u(ephemeral) {
            return Err(bad_point());
        }
        let (name, key) = self.agree_key(which, history)?;
        let shared = Zeroizing::new(MontgomeryPoint(*ephemeral).mul_clamped(*key.expose()).0);
        if *shared == [0u8; 32] {
            return Err(bad_point());
        }
        let mut out = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(Some(salt), shared.as_ref())
            .expand_multi_info(&[AGREE_LABEL, info], out.as_mut())
            .expect("32 octets is a valid HKDF-SHA256 output length");
        tracing::debug!(target: "ndn::security", key = %name, "agree");
        Ok((key.public(), out))
    }

    fn agree_key(
        &self,
        which: AgreeKey<'_>,
        history: &EncHistory,
    ) -> Result<(Name, RecipientKey), Refused> {
        let not_held = |what: String| {
            refuse(
                AGREE_KEY_NOT_HELD,
                format_args!(
                    "{what} is not held on this device; another device of yours may hold it, \
                     so ask there"
                ),
            )
        };
        let unknown = |k: &Name| match &history.namespace {
            Some(ns) => refuse(
                AGREE_UNKNOWN_KEY,
                format_args!(
                    "{k} is not a person encryption key of {ns} ({ns}/32=enc/KEY/<id>); name \
                     one, or none for the current key"
                ),
            ),
            None => refuse(
                AGREE_UNKNOWN_KEY,
                format_args!(
                    "{k} is not a person encryption key (<ns>/32=enc/KEY/<id>); name one, or \
                     none for the current key"
                ),
            ),
        };
        // Only person keys of the history's namespace: a history naming a
        // delivery or escrow key, or a key of another namespace (it is built
        // by the caller), never reaches that private half.
        if let Some(k) = history.current.iter().chain(&history.known).find(|k| {
            !history
                .namespace
                .as_ref()
                .is_some_and(|ns| is_enc_key_name(ns, k))
        }) {
            return Err(refuse(
                AGREE_UNKNOWN_KEY,
                format_args!(
                    "{k}, named by the key history, is not a person encryption key of its \
                     namespace (<ns>/32=enc/KEY/<id>); build the history with \
                     EncHistory::from_contexts"
                ),
            ));
        }
        match which {
            AgreeKey::Current => {
                let no_key = |why: &str| {
                    refuse(
                        AGREE_NO_KEY,
                        format_args!(
                            "no current person encryption key: {why}; ask the person's root \
                             device to list one and grant it here"
                        ),
                    )
                };
                let Some(k) = &history.current else {
                    return Err(no_key("none listed, or the listed key is revoked"));
                };
                match self.secret(k)? {
                    Some(s) => Ok((k.clone(), s)),
                    None => Err(no_key(&format!("{k} is not held on this device"))),
                }
            }
            // Only a name that cannot be a person key of this namespace is
            // provably not the person's: any well-formed one may be a key
            // this device never saw listed (it joined after a rotation).
            // A key of the namespace held here is used even when no held
            // version lists it (a version listing a retired key may not be
            // kept): it was stored from a grant or escrow that held, or
            // generated here by the root device.
            AgreeKey::Named(k) => {
                let Some(ns) = &history.namespace else {
                    return match enc_prefix(k, KEY_COMPONENT) {
                        Some(_) => Err(not_held(k.to_string())),
                        None => Err(unknown(k)),
                    };
                };
                if !is_enc_key_name(ns, k) {
                    return Err(unknown(k));
                }
                match self.secret(k)? {
                    Some(s) => Ok((k.clone(), s)),
                    None => Err(not_held(k.to_string())),
                }
            }
            // An id is never provably not the person's: a key never
            // received here has no public key to take an id from.
            AgreeKey::Id(id) => {
                if let Some(ns) = &history.namespace {
                    let mut held = self.secrets_of(ns)?.into_iter();
                    if let Some(it) = held.find(|(_, s)| KeyId::of(&s.public()) == id) {
                        return Ok(it);
                    }
                }
                let hex: String = id.0.iter().map(|b| format!("{b:02x}")).collect();
                Err(not_held(format!("the person key with id {hex}")))
            }
        }
    }
}

/// A grant sealed to an escrow key, for [`EncKeys::open_escrowed`].
#[derive(Debug)]
pub struct EscrowGrant {
    pub grant: Data,
    /// The person key it is a grant of.
    pub key: Name,
    /// The public key that key's resolved certificate says, if one is at hand.
    pub public: Option<[u8; 32]>,
    /// It is no current key: devices may have given several secrets for it,
    /// and only trying them tells which is the true one.
    pub earlier: bool,
}

/// [`open_named`] for `cert.key`, and the secret's public key is the
/// certificate's.
fn open_checked(
    grant: &Data,
    cert: &PersonEncKey,
    recipient: impl FnOnce() -> Result<RecipientKey, Refused>,
) -> Result<RecipientKey, Refused> {
    let secret = open_named(grant, &cert.key, recipient)?;
    if secret.public() != cert.public {
        return Err(refuse(
            ENC_GRANT_BAD,
            format_args!(
                "the grant {} wraps a secret whose public key is not the certificate's \
                 ({}); the root device must issue it again",
                grant.name, cert.cert
            ),
        ));
    }
    Ok(secret)
}

/// The secret the grant Data `grant` wraps for the person key `key`, opened
/// with the key `recipient` answers, once `grant` is shown to be a grant of
/// that key.
fn open_named(
    grant: &Data,
    key: &Name,
    recipient: impl FnOnce() -> Result<RecipientKey, Refused>,
) -> Result<RecipientKey, Refused> {
    let content = grant.content().map(|c| c.as_ref()).unwrap_or_default();
    let decoded = EncGrant::decode(content)?;
    let name: &Name = &grant.name;
    if decoded.key != *key || !is_grant_name_of(name, key) {
        return Err(refuse(
            ENC_GRANT_BAD,
            format_args!(
                "the grant {name} for {} is not a grant of {key}",
                decoded.key
            ),
        ));
    }
    Ok(RecipientKey::from_bytes(
        *decoded.open(&recipient()?, name)?,
    ))
}

// ── key packets (§13.4: the reader tag, WRAPPED, U4–U6) ─────────────────

/// Whether `p` is an X25519 public key a peer may send: bit 255 clear, u-coordinate canonical
/// (below 2²⁵⁵ − 19) and not of low order. The one test of a received point: the tag, the
/// key-packet wrap and unwrap apply it (their agreement with a clamped secret is all-zero
/// exactly on a low-order point, so they test that result instead of multiplying twice), and
/// decoders of a published point call it.
pub fn x25519_point_ok(p: &[u8; 32]) -> bool {
    // A clamped scalar is a multiple of the cofactor 8, so the product is the
    // identity (u = 0) exactly when `p` has order dividing 8.
    point_shape_ok(p) && MontgomeryPoint(*p).mul_clamped([0x55; 32]).0 != [0u8; 32]
}

/// Bit 255 clear and canonical: [`x25519_point_ok`] without the order test.
fn point_shape_ok(p: &[u8; 32]) -> bool {
    p[31] & 0x80 == 0 && is_canonical_u(p)
}

fn bad_point(what: impl std::fmt::Display) -> Refused {
    refuse(
        UNWRAP_BAD_POINT,
        format_args!("{what} is non-canonical or of low order; a forged key"),
    )
}

/// HKDF-SHA256(ikm = `shared`, salt = none, info = [`TAG_LABEL`] ‖ `t_pub` ‖ `reader`)[..16];
/// `None` on an all-zero agreement (a low-order point).
fn tag_of(
    shared: &MontgomeryPoint,
    t_pub: &[u8; 32],
    reader: &[u8; 32],
) -> Option<[u8; READER_TAG_LEN]> {
    let shared = Zeroizing::new(shared.to_bytes());
    if *shared == [0u8; 32] {
        return None;
    }
    let mut out = [0u8; READER_TAG_LEN];
    Hkdf::<Sha256>::new(None, shared.as_ref())
        .expand_multi_info(&[TAG_LABEL, t_pub, reader], &mut out)
        .expect("16 octets is a valid HKDF-SHA256 output length");
    Some(out)
}

/// D4.5, owner side: the tag of reader key `reader` under the tag-key secret `t`.
/// `FixRequest` 14 (`unwrap-bad-point`) if `reader` is non-canonical or of low order.
///
/// The reader side is crate-private ([`EncKeys::unwrap`] computes it from a held private
/// half); no public function takes `t_pub` and a public key, so nobody can test a tag
/// against a guessed reader:
///
/// ```compile_fail
/// let _ = ndn_security::reader_tag(&[9u8; 32], &[9u8; 32]);
/// ```
pub fn reader_tag_for(t: &[u8; 32], reader: &[u8; 32]) -> Result<[u8; READER_TAG_LEN], Refused> {
    if !point_shape_ok(reader) {
        return Err(bad_point("the reader key"));
    }
    let t = RecipientKey::from_bytes(*t);
    tag_of(
        &MontgomeryPoint(*reader).mul_clamped(*t.expose()),
        &t.public(),
        reader,
    )
    .ok_or_else(|| bad_point("the reader key"))
}

/// A key packet's `WRAPPED`: `ck` wrapped to the reader key `reader` (`wrap_ck_to`, KEK label
/// `X25519_KEK_LABEL`) binding `aad` (D4.4: the key packet's object prefix Name TLV), as
/// ephemeral ‖ nonce ‖ tag ‖ wrapped CK. `FixRequest` 14 if `reader` is non-canonical or of
/// low order.
pub fn wrap_key_packet(
    reader: &[u8; 32],
    ck: &ContentKey,
    aad: &[u8],
) -> Result<[u8; WRAPPED_LEN], Refused> {
    if !point_shape_ok(reader) {
        return Err(bad_point("the reader key"));
    }
    let (eph, sealed) = wrap_ck_to(reader, ck, aad).map_err(|_| bad_point("the reader key"))?;
    let mut out = [0u8; WRAPPED_LEN];
    out[..32].copy_from_slice(&eph);
    out[32..].copy_from_slice(&sealed.to_bytes());
    Ok(out)
}

/// `B` of a key packet Name `/<O>/32=key/<lid>/<A vd>/<B>/162=<vd>`, and the Name's object
/// prefix (without `162=<vd>`); `None` for another shape.
fn key_packet_parts(name: &Name) -> Option<(&[u8; READER_TAG_LEN], Name)> {
    let c = name.components();
    let n = c.len();
    if n < 6 {
        return None;
    }
    let shaped = c[n - 1].typ == 162
        && c[n - 5].typ == ndn_packet::tlv_type::KEYWORD
        && c[n - 5].value.as_ref() == b"key"
        && [(n - 4, 16), (n - 3, 32), (n - 2, READER_TAG_LEN)]
            .iter()
            .all(|&(i, len)| {
                c[i].typ == ndn_packet::tlv_type::NAME_COMPONENT && c[i].value.len() == len
            });
    if !shaped {
        return None;
    }
    let b = c[n - 2].value.as_ref().try_into().ok()?;
    Some((b, Name::from_components(c[..n - 1].iter().cloned())))
}

impl EncKeys {
    /// U4–U6 on a key packet whose Name and value the caller decoded and judged: the tag and the
    /// AAD are built here from `name`; only person keys of `history.namespace` are tried, never
    /// delivery or escrow keys. `own` is the newest held own context (the role and revocation of
    /// the device key `device`). Answers the key used and the content key.
    pub fn unwrap(
        &self,
        history: &EncHistory,
        own: &SignedTrustContext,
        device: &Name,
        name: &Name,
        t_pub: &[u8; 32],
        wrapped: &[u8; WRAPPED_LEN],
    ) -> Result<(Name, ContentKey), Refused> {
        let Some((b, prefix)) = key_packet_parts(name) else {
            return Err(refuse(
                UNWRAP_TAMPERED,
                format_args!(
                    "{name} is not a key packet Name (/<O>/32=key/<lid>/<A vd>/<B>/162=<vd>); a \
                     relabelled or damaged key packet"
                ),
            ));
        };
        if !point_shape_ok(t_pub) {
            return Err(bad_point("the list version's tag key"));
        }
        // U4: candidates in order, person keys of the namespace only.
        let mut found = None;
        for (k, secret) in self.candidates(history)? {
            let shared = MontgomeryPoint(*t_pub).mul_clamped(*secret.expose());
            let Some(tag) = tag_of(&shared, t_pub, &secret.public()) else {
                return Err(bad_point("the list version's tag key"));
            };
            if tag == *b {
                found = Some((k, secret));
                break;
            }
        }
        let Some((key, secret)) = found else {
            return Err(self.no_candidate(own, device, name)?);
        };
        // U5, U6.
        let eph: [u8; 32] = wrapped[..32].try_into().expect("92 octets");
        let bad_eph = || bad_point(format_args!("the ephemeral key of {name}"));
        if !point_shape_ok(&eph) {
            return Err(bad_eph());
        }
        let shared = MontgomeryPoint(eph).mul_clamped(*secret.expose());
        let kek = x25519_kek(&shared, &eph, &secret.public()).map_err(|_| bad_eph())?;
        let sealed = Sealed::from_bytes(&wrapped[32..]).expect("60 octets");
        let ck = unwrap_ck(&kek, &sealed, &prefix.encode_to_tlv()).map_err(|_| {
            refuse(
                UNWRAP_TAMPERED,
                format_args!(
                    "the key packet {name} does not open with {key}; a relabelled or damaged key \
                     packet"
                ),
            )
        })?;
        tracing::debug!(target: "ndn::security", key = %key, "unwrap");
        Ok((key, ck))
    }

    /// U4's candidates, in order: `history.current`, `history.known`, then any other held key
    /// `<history.namespace>/32=enc/KEY/<id>`, each with every secret held for it; never a
    /// delivery or escrow key.
    fn candidates(&self, history: &EncHistory) -> Result<Vec<(Name, RecipientKey)>, Refused> {
        let Some(ns) = &history.namespace else {
            return Ok(Vec::new());
        };
        let mut all = self.secrets_of(ns)?;
        let listed: Vec<&Name> = history.current.iter().chain(&history.known).collect();
        let place = |key: &Name| listed.iter().position(|k| *k == key);
        all.sort_by_key(|(key, _)| place(key).unwrap_or(usize::MAX));
        Ok(all)
    }

    /// The reader tags (D4.5) of U4's held candidates under the list version's tag key
    /// `t_pub`, in U4's order: where this person's key packets under that version would lie
    /// (`/<O>/32=key/<lid>/<A vd>/<B>`). Only this person's private keys are used, so it tests
    /// no other person. `FixRequest` 14 for a non-canonical or low-order `t_pub`.
    pub fn reader_tags(
        &self,
        history: &EncHistory,
        t_pub: &[u8; 32],
    ) -> Result<Vec<[u8; READER_TAG_LEN]>, Refused> {
        if !point_shape_ok(t_pub) {
            return Err(bad_point("the list version's tag key"));
        }
        let mut out = Vec::new();
        for (_, secret) in self.candidates(history)? {
            let shared = MontgomeryPoint(*t_pub).mul_clamped(*secret.expose());
            out.push(
                tag_of(&shared, t_pub, &secret.public())
                    .ok_or_else(|| bad_point("the list version's tag key"))?,
            );
        }
        Ok(out)
    }

    /// U4's refusal when no candidate's tag matches.
    fn no_candidate(
        &self,
        own: &SignedTrustContext,
        device: &Name,
        name: &Name,
    ) -> Result<Refused, Refused> {
        let not_a_reader = || {
            refuse(
                UNWRAP_NOT_A_READER,
                format_args!(
                    "no person key held here is a reader of {name}; ask the list's owner to add you"
                ),
            )
        };
        if own.is_revoked(device) {
            return Ok(not_a_reader());
        }
        match own.role_of(device) {
            Some(b"admin" | b"member") => {
                for k in own.keys_with_role(KeyRole::PERSON_ENCRYPTION) {
                    if is_enc_key_name(own.namespace(), k) && self.secret(k)?.is_none() {
                        return Ok(refuse(
                            ENC_GRANT_MISSING,
                            format_args!(
                                "{k} is listed but not yet held on this device; the root device \
                                 grants it at its next catch-up, then try again"
                            ),
                        ));
                    }
                }
                Ok(not_a_reader())
            }
            Some(b"guest" | b"node") => Ok(refuse(
                AGREE_KEY_NOT_HELD,
                format_args!(
                    "a guest or node device holds no person key, so it cannot open {name}; open \
                     it on one of your admin or member devices"
                ),
            )),
            _ => Ok(not_a_reader()),
        }
    }
}

/// Whether the little-endian u-coordinate (bit 255 clear) is below
/// p = 2²⁵⁵ − 19.
fn is_canonical_u(u: &[u8; 32]) -> bool {
    // u ≥ p only for 0x7f ff … ff then a low octet ≥ 0xed.
    !(u[31] == 0x7f && u[1..31].iter().all(|&b| b == 0xff) && u[0] >= 0xed)
}

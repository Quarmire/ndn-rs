use thiserror::Error;

#[derive(Debug, Error)]
pub enum TrustError {
    #[error("signature verification failed")]
    InvalidSignature,
    #[error("invalid key encoding")]
    InvalidKey,
    /// The packet `name` is no certificate: its ContentType is not KEY, so
    /// its signer never said it certifies the key it holds.
    #[error(
        "{name} is no certificate: its ContentType is {content_type}, not KEY (2); have its \
         issuer sign it as a certificate"
    )]
    NotACertificate { name: String, content_type: u64 },
    #[error("certificate not found: {name}")]
    CertNotFound { name: String },
    #[error("certificate chain too deep (limit: {limit})")]
    ChainTooDeep { limit: usize },
    #[error("certificate chain cycle detected at: {name}")]
    ChainCycle { name: String },
    #[error("name does not match trust schema")]
    SchemaMismatch,
    /// A certificate hop the governing trust context refuses: `issuer` may
    /// not certify `cert`; `why` says which rule refused it and what to do.
    #[error("certificate {cert} is not authorized by its issuer {issuer}: {why}")]
    CertNotAuthorized {
        cert: String,
        issuer: String,
        why: String,
    },
    /// The chain ends at a self-signed certificate that is no trust anchor of
    /// the trust context governing the packet: nothing vouches for it.
    #[error(
        "certificate chain ends at self-signed certificate {cert}, which is not a trust anchor \
         of the trust context for {namespace}: adopt the trust context of the namespace that \
         issued it (`ndn-fwd adopt <anchor link>`), or add {cert} as a trust anchor"
    )]
    UntrustedSelfSigned { cert: String, namespace: String },
    /// The trust context governing the packet holds no trust anchor, so no
    /// signer can be trusted: the validator refuses at once
    /// ([`Validator::refuse_without_anchors`](crate::Validator::refuse_without_anchors),
    /// security profile `default` without a security manager).
    #[error(
        "no trust anchor is configured for {namespace}, so no signer can be trusted (security \
         profile \"default\" without a security manager fails closed): configure trust anchors \
         (a security manager / [security] identity whose PIB holds them, or `ndn-fwd adopt \
         <anchor link>`), or choose profile \"accept-signed\" (signature only) or \"disabled\" \
         explicitly"
    )]
    NoTrustAnchors { namespace: String },
    #[error("key store error: {0}")]
    KeyStore(String),
    /// A key or secret its key store did not open or make, kept typed so
    /// the caller maps it to its refusal code, retry and next step
    /// (`ndn_cert::report::key_store_refusal`). Boxed: inline, it would grow
    /// every `TrustError` and each error type that carries one.
    #[error(transparent)]
    KeyStoreRefused(Box<crate::keeper::KeyStoreRefusal>),
    /// No identity this device holds may sign `name`. `why` names the
    /// trusted prefix and what to do: the device only follows the prefix
    /// covering `name` (verify only; enroll in it to publish), or no identity
    /// of the device covers `name` at all. Never answered with another
    /// prefix's key or a default key instead.
    #[error("cannot sign {name}: {why}")]
    NoSigningIdentity { name: String, why: String },
    #[error("unsupported signature type: {name} (code {code})")]
    UnsupportedSignatureType { code: u64, name: String },
    /// A signature type that no public key verifies, where a signer's public
    /// key (a certificate's or trust anchor's) was to verify it: a digest
    /// (DigestSha256, DigestBlake3) names no signer and anyone can compute
    /// it; a symmetric MAC (HmacWithSha256, BLAKE3-keyed) verifies only under
    /// a shared secret, and a public key is no secret — anyone holding it
    /// could compute the MAC.
    #[error(
        "{sig_type} is not a public-key signature, so the signer's public key cannot verify it: \
         {why}"
    )]
    NotPublicKeySignature { sig_type: String, why: &'static str },
    /// The key given to verify a signature is an X25519 key (an SPKI with
    /// OID 1.3.101.110, such as a person encryption key's certificate): it
    /// agrees keys and never signs, so nothing it is said to have signed is
    /// accepted, whatever the signature type.
    #[error(
        "the key is an X25519 encryption key (OID 1.3.101.110), which never signs: a packet or \
         certificate naming it as its signer is refused; sign with a signing key"
    )]
    NotASigningKey,
    /// The trust context refuses what `name` (a key or certificate name)
    /// signed: `why` says which rule (a revocation without a cut, or outside
    /// the key's cut — see the `REVOKED*` constants) and what to do. A lapsed
    /// key is [`TrustError::Lapsed`].
    #[error("refused by the trust context: {name} {why}")]
    Revoked { name: String, why: &'static str },
    /// The key `name` signed it, its device role is listed in the trust
    /// context's `DataRequiresCut` (no Revocation covers the key), and no
    /// certificate of the key that verifies the packet is valid by this
    /// node's clock. `not_after` is the latest NotAfter of those
    /// certificates and `now` the clock that judged, both in ms since the
    /// Unix epoch. Only the reader's clock refuses it, so a clock that runs
    /// ahead lapses a key too early ([`TrustError::lapse_text`]).
    #[error("refused by the trust context: {name} lapsed: {}", TrustError::lapse_text(*not_after, *now))]
    Lapsed {
        name: String,
        not_after: u64,
        now: u64,
    },
    /// The key `key` is marked suspected (lost or stolen) on this device
    /// since `since_ms` (ms since the Unix epoch, local time) and `why` says
    /// how it bears on the packet ([`crate::SuspectMarks`]).
    #[error(
        "refused: key {key} is suspected (marked lost) since {since_ms} ms after the Unix epoch \
         and {why}; if the device is found, unsuspect the key, or else revoke it with a cut \
         that re-admits what it signed before it was lost"
    )]
    Suspected {
        key: String,
        since_ms: u64,
        why: &'static str,
    },
    /// A trust context arrived for a namespace the validator expects one for
    /// (an adoption in progress) and failed the expectation.
    #[error("trust context for {namespace} refused while adopting it: {reason}")]
    ExpectedContextRefused { namespace: String, reason: String },
    /// The packet `name` lies in a person's self-certifying namespace
    /// (`/user/<0xA1: …>`) that this node does not hold: such names are
    /// judged only by their own trust context, never by the trust anchors
    /// held for other names nor by a held `/user` or `/` context, so every
    /// packet in it is refused — signed or not — until it is adopted.
    #[error(
        "{name} is in the self-certifying namespace {namespace}, which this node does not hold: \
         a person's names are judged only by their own trust context, never by the trust \
         anchors this node holds for other names; adopt {namespace} by name first (its anchor \
         link: `ndn-fwd adopt <anchor link>`, which fetches and checks its genesis)"
    )]
    PersonalNamespaceNotHeld { name: String, namespace: String },
}

impl TrustError {
    /// [`TrustError::Revoked`] `why`: a Revocation entry covers the name
    /// and no cut excuses the packet.
    pub const REVOKED: &'static str = "is revoked in the trust context; whatever it signed is \
                                       refused (the owner may revoke it with a cut to keep what \
                                       it signed before it was lost)";
    /// [`TrustError::Revoked`] `why`: the key is revoked with a cut that
    /// does not accept this packet (outside its ranges, not listed by its
    /// manifest, not exactly re-admitted, or verified under another public
    /// key than the cut's).
    pub const REVOKED_OUTSIDE_CUT: &'static str = "is revoked with a cut that does not accept this packet; the owner can re-admit it by \
         its full name (`ndn-fwd readmit`)";
    /// What a [`TrustError::Lapsed`] key or reader is told, for the
    /// certificate's last NotAfter and the clock's reading (both ms since
    /// the Unix epoch, shown as UTC date-times, as the CA's own errors show
    /// them): the certificate expired by this node's clock, or has not
    /// started by it (a clock behind the CA's). Either way the clock may be
    /// the cause, so it is named first; the owner's remedy is to end the key
    /// (its cut keeps what it signed before NotAfter) and the device enrols
    /// again.
    pub fn lapse_text(not_after: u64, now: u64) -> String {
        let iso = |ms: u64| {
            let basic = crate::iso8601::format_iso_basic(ms.saturating_mul(1_000_000));
            format!("{}Z", String::from_utf8_lossy(&basic))
        };
        if now > not_after {
            format!(
                "certificate expired at {} by this device's clock (now {}): check the clock, or \
                 ask the owner to end the key or re-enrol the device",
                iso(not_after),
                iso(now)
            )
        } else {
            format!(
                "certificate is not valid yet by this device's clock (now {}; it is valid until \
                 {}): check the clock",
                iso(now),
                iso(not_after)
            )
        }
    }
}

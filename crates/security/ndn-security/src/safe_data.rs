use ndn_packet::Data;

/// The trust path used to validate a `SafeData`.
#[derive(Clone, Debug)]
pub enum TrustPath {
    /// Validated via full certificate chain.
    CertChain(Vec<ndn_packet::Name>),
    /// Trusted because it arrived on a local face with known process credentials.
    LocalFace { uid: u32 },
    /// Validated by verifying `SHA-256(signed_region) == sig_value`.
    /// No key or trust anchor involved — self-contained integrity check only.
    DigestSha256,
    /// A trust context Data (`<ns>/32=trust-context/v=<N>`) admitted while
    /// the validator expected one for `<ns>`: it verifies under one of its own
    /// anchors, `anchor`, whose key fingerprint equals the expected
    /// fingerprint from an out-of-band link (see
    /// [`Validator::expect_context`](crate::Validator::expect_context)).
    ExpectedContext { anchor: ndn_packet::Name },
    /// A trust context Data that only somebody reading let in, whoever signed
    /// it ([`Validator::expect_any_context`](crate::Validator::expect_any_context)):
    /// it verifies under one of its own anchors, `anchor`, which nobody
    /// expected. It goes to who asked for it and is not cached.
    ReadContext { anchor: ndn_packet::Name },
    /// Its key is revoked, and the trust context lists it among what that key
    /// signed before it was lost ([`crate::stood`]): the list and the packet's
    /// own signature vouch for it, no certificate.
    StoodBefore {
        /// The revoked key.
        key: ndn_packet::Name,
    },
}

/// A Data packet whose signature has been verified.
///
/// Only constructible by `Validator::validate()` or the local-trust fast
/// path (`SafeData::from_local_trusted`); the `pub(crate)` constructor
/// prevents application code from bypassing verification.
///
/// Application callbacks receive `SafeData`, not `Data`, so the compiler
/// enforces that unverified data cannot flow where verified data is
/// required. The forwarding pipeline propagates the trust verdict via
/// `PacketContext::verified` to the CS admission gate.
#[derive(Debug)]
pub struct SafeData {
    pub(crate) inner: Data,
    pub(crate) trust_path: TrustPath,
    pub(crate) verified_at: u64,
    pub(crate) signer_key: Option<[u8; 32]>,
    /// The key name of the certificate or anchor whose public key verified
    /// the Data (not its KeyLocator).
    pub(crate) signer: Option<ndn_packet::Name>,
}

impl SafeData {
    /// Construct from a Data packet that arrived on a trusted local face,
    /// bypassing crypto verification.
    #[cfg(test)]
    pub(crate) fn from_local_trusted(data: Data, uid: u32) -> Self {
        Self {
            inner: data,
            trust_path: TrustPath::LocalFace { uid },
            verified_at: now_ns(),
            signer_key: None,
            signer: None,
        }
    }

    pub fn data(&self) -> &Data {
        &self.inner
    }

    pub fn trust_path(&self) -> &TrustPath {
        &self.trust_path
    }

    /// Whether validation established who produced the Data — every trust
    /// path but [`TrustPath::DigestSha256`], which proves integrity only:
    /// anyone can compute a digest, and [`TrustPath::ReadContext`], which
    /// anyone can sign. A consumer acting on the producer's
    /// identity or authority (a grant, a certificate, a reply it trusts)
    /// MUST require this.
    pub fn is_authenticated(&self) -> bool {
        !matches!(
            self.trust_path,
            TrustPath::DigestSha256 | TrustPath::ReadContext { .. }
        )
    }

    pub fn verified_at(&self) -> u64 {
        self.verified_at
    }

    /// The [`public_key_digest`](crate::public_key_digest) of the key that
    /// verified the Data's signature: the certificate (or trust anchor) the
    /// chain walk resolved the signer to, not merely the key's name, which
    /// two certificates of different keys may share. `None` where no key
    /// verified it: a `DigestSha256` packet, a local-face packet, an
    /// adopted trust context.
    pub fn signer_key_digest(&self) -> Option<[u8; 32]> {
        self.signer_key
    }

    /// The key name of the certificate (or trust anchor) whose public key
    /// verified the Data: the key [`signer_key_digest`](Self::signer_key_digest)
    /// is of, whatever form its KeyLocator named it in (a certificate name,
    /// a key digest). `None` where no key verified it.
    pub fn signer(&self) -> Option<&ndn_packet::Name> {
        self.signer.as_ref()
    }
}

#[cfg(test)]
fn now_ns() -> u64 {
    use web_time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_data() -> Data {
        use ndn_tlv::TlvWriter;
        let nc = {
            let mut w = TlvWriter::new();
            w.write_tlv(0x08, b"test");
            w.finish()
        };
        let name_tlv = {
            let mut w = TlvWriter::new();
            w.write_tlv(0x07, &nc);
            w.finish()
        };
        let data_bytes = {
            let mut w = TlvWriter::new();
            w.write_tlv(0x06, &name_tlv);
            w.finish()
        };
        Data::decode(data_bytes).unwrap()
    }

    #[test]
    fn from_local_trusted_sets_uid() {
        let data = minimal_data();
        let safe = SafeData::from_local_trusted(data, 1000);
        assert!(matches!(
            safe.trust_path(),
            TrustPath::LocalFace { uid: 1000 }
        ));
    }

    #[test]
    fn from_local_trusted_verified_at_is_nonzero() {
        let data = minimal_data();
        let safe = SafeData::from_local_trusted(data, 0);
        assert!(safe.verified_at() > 0);
    }

    #[test]
    fn data_accessor_returns_inner() {
        let data = minimal_data();
        let name_before = data.name.clone();
        let safe = SafeData::from_local_trusted(data, 0);
        assert_eq!(safe.data().name, name_before);
    }
}

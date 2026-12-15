//! The endpoints a node-role pairing joiner takes links at, signed by the key its request
//! certifies (`docs/specs/pairing.md` §4): carried in the `device-approval` CHALLENGE as
//! [`PARAM`], verified by the CA against the request's public key and recorded with the request
//! ([`crate::approval::ApprovalRecord::endpoints`]). The signature says which key claims the
//! list; it proves no reachability.
//!
//! The value is the TLV `NodeEndpoints` 0x0858 (even: non-critical; ndn-namespace's pairing block
//! 0x0840–0x085F), base64url without padding. Its fields are this module's block 0x0654–0x065F
//! (`docs/specs/README.md`): odd numbers critical, even skippable. A field twice, a missing
//! field, octets after, no endpoint or more than [`MAX`], or an endpoint [`check`] refuses, are
//! refused. No wildcard is ever signed: the links resolve a wildcard bind to the host's addresses
//! first.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use base64::Engine as _;
use bytes::Bytes;
use ndn_packet::{Name, SignatureType};
use ndn_security::{Signer, VerifyOutcome, verify_public_key_signature};
use ndn_tlv::{TlvReader, TlvWriter};

use crate::report::{RefusalCode, code};

/// The CHALLENGE parameter that carries a node's signed endpoints.
pub const PARAM: &str = "node-endpoints";
/// The most endpoints one join carries.
pub const MAX: usize = 8;
/// The longest [`PARAM`] value read; a longer one is refused before it is decoded.
pub const MAX_PARAM_LEN: usize = 2048;
/// The longest signature value read.
pub const MAX_SIG_LEN: usize = 512;
/// What the signature covers before the key name: no other signature in the system begins so
/// (an NDN signed region begins with a Name, type 0x07).
const DOMAIN: &[u8] = b"ndn-pair-node-endpoints\0";
/// The signature types a request key signs with: what the CA tries, in order.
const SIG_TYPES: [SignatureType; 2] = [
    SignatureType::SignatureEd25519,
    SignatureType::SignatureSha256WithEcdsa,
];

/// The TLV-TYPEs.
pub mod tlv {
    /// The signed endpoints (ndn-namespace's pairing block; even: non-critical).
    pub const NODE_ENDPOINTS: u64 = 0x0858;
    /// One endpoint: the IPv4 or IPv6 address's octets (4 or 16), then the port (2,
    /// big-endian). Critical.
    pub const NODE_ENDPOINT: u64 = 0x0655;
    /// The signature value, by the request key, over the domain, the request key's Name TLV and
    /// the `NodeEndpoint` TLVs as sent. Critical.
    pub const NODE_ENDPOINTS_SIG: u64 = 0x0657;
}

/// Whether `endpoints` may be advertised as where a node takes links: at least one, at most
/// [`MAX`], none repeated, each a concrete unicast address in its canonical form (not a wildcard
/// `0.0.0.0`/`::`, not multicast or broadcast, not an IPv4-mapped IPv6 address) on a port other
/// than 0. `Err`: why, and what to do instead.
pub fn check(endpoints: &[SocketAddr]) -> Result<(), String> {
    if endpoints.is_empty() {
        return Err("no endpoint is given: a node that takes no links advertises none".into());
    }
    if endpoints.len() > MAX {
        return Err(format!(
            "{} endpoints are given, at most {MAX} are advertised: bind the link socket to fewer \
             addresses (or to one)",
            endpoints.len()
        ));
    }
    for (i, e) in endpoints.iter().enumerate() {
        let ip = e.ip();
        if ip.to_canonical() != ip {
            return Err(format!(
                "{e} is an IPv4 address written as IPv6: advertise it as {}:{}",
                ip.to_canonical(),
                e.port()
            ));
        }
        if ip.is_unspecified() {
            return Err(format!(
                "{e} is a wildcard address, which no other device can dial: advertise the \
                 addresses this node takes links at (its interfaces' addresses on port {}), or \
                 bind the link socket to one",
                e.port()
            ));
        }
        if e.port() == 0 {
            return Err(format!(
                "{e} has port 0, which no other device can dial: advertise the port the link \
                 socket is bound to"
            ));
        }
        let group = match ip {
            IpAddr::V4(v4) => v4.is_multicast() || v4.is_broadcast(),
            IpAddr::V6(v6) => v6.is_multicast(),
        };
        if group {
            return Err(format!(
                "{e} is a multicast or broadcast address, not one this node takes links at: \
                 advertise its unicast addresses"
            ));
        }
        if endpoints[..i].contains(e) {
            return Err(format!("{e} is given twice: advertise each endpoint once"));
        }
    }
    Ok(())
}

/// The CHALLENGE failure parameter that carries a [`Refused`]'s stable code.
pub const REFUSAL_PARAM: &str = "refusal";

/// Why the CA refused a node's endpoints, each its own refusal code and next step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// The value does not read, is not signed by the request key, or lists an endpoint
    /// [`check`] refuses: `pair-endpoint-invalid` (fix where the link socket listens).
    Invalid,
    /// The request key is not a node's: `pair-endpoint-not-a-node` (pair by a node code).
    NotANode,
    /// This CA is no namespace's CA: `pair-endpoint-no-namespace` (pair with the namespace's
    /// own CA).
    NoNamespace,
}

impl Cause {
    const ALL: [Cause; 3] = [Self::Invalid, Self::NotANode, Self::NoNamespace];

    /// The refusal code this cause is reported under.
    pub fn code(self) -> RefusalCode {
        match self {
            Self::Invalid => code::PAIR_ENDPOINT_INVALID,
            Self::NotANode => code::PAIR_ENDPOINT_NOT_A_NODE,
            Self::NoNamespace => code::PAIR_ENDPOINT_NO_NAMESPACE,
        }
    }
}

/// The CA's refusal of a [`PARAM`] value: nothing was opened and no invite was used. Carried
/// as a CHALLENGE failure whose [`REFUSAL_PARAM`] names its code ([`Refused::parameters`]), so
/// the requester never reads it from free text an admin could also write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub cause: Cause,
    pub why: String,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}

impl Refused {
    /// The failure parameters that carry this refusal.
    pub fn parameters(&self) -> serde_json::Map<String, serde_json::Value> {
        let mut out = serde_json::Map::new();
        out.insert(REFUSAL_PARAM.into(), self.cause.code().code.into());
        out
    }

    /// The refusal a CHALLENGE failure's `parameters` carry, if they carry one; `why` is the
    /// failure's text.
    pub fn from_parameters(
        parameters: &serde_json::Map<String, serde_json::Value>,
        why: String,
    ) -> Option<Self> {
        let named = parameters.get(REFUSAL_PARAM)?.as_str()?;
        let cause = Cause::ALL.into_iter().find(|c| c.code().code == named)?;
        Some(Self { cause, why })
    }
}

fn endpoint_octets(e: SocketAddr) -> Vec<u8> {
    let mut out = match e.ip() {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    };
    out.extend_from_slice(&e.port().to_be_bytes());
    out
}

fn read_endpoint(v: &[u8]) -> Result<SocketAddr, String> {
    let (ip, port): (IpAddr, &[u8]) = match v.len() {
        6 => {
            let o: [u8; 4] = v[..4].try_into().expect("4 octets");
            (IpAddr::V4(Ipv4Addr::from(o)), &v[4..])
        }
        18 => {
            let o: [u8; 16] = v[..16].try_into().expect("16 octets");
            (IpAddr::V6(Ipv6Addr::from(o)), &v[16..])
        }
        n => {
            return Err(format!(
                "a NodeEndpoint is {n} octets, not 6 (IPv4 and port) or 18 (IPv6 and port)"
            ));
        }
    };
    Ok(SocketAddr::new(ip, u16::from_be_bytes([port[0], port[1]])))
}

/// What the signature covers.
fn region(key_name: &Name, endpoint_tlvs: &[u8]) -> Vec<u8> {
    let key = key_name.encode_to_tlv();
    let mut region = Vec::with_capacity(DOMAIN.len() + key.len() + endpoint_tlvs.len());
    region.extend_from_slice(DOMAIN);
    region.extend_from_slice(&key);
    region.extend_from_slice(endpoint_tlvs);
    region
}

/// Sign `endpoints` ([`check`]ed first) with `signer`, the key the request certifies (Ed25519
/// or ECDSA P-256): the [`PARAM`] value.
pub async fn sign(signer: &dyn Signer, endpoints: &[SocketAddr]) -> Result<String, String> {
    check(endpoints)?;
    if !SIG_TYPES.contains(&signer.sig_type()) {
        return Err(format!(
            "the request key {} signs with {:?}, not Ed25519 or ECDSA: its endpoints cannot be \
             signed",
            signer.key_name(),
            signer.sig_type()
        ));
    }
    let mut eps = TlvWriter::new();
    for e in endpoints {
        eps.write_tlv(tlv::NODE_ENDPOINT, &endpoint_octets(*e));
    }
    let eps = eps.finish();
    let sig = signer
        .sign(&region(signer.key_name(), &eps))
        .await
        .map_err(|e| format!("the endpoints could not be signed by the request's key: {e}"))?;
    let mut w = TlvWriter::new();
    w.write_nested(tlv::NODE_ENDPOINTS, |inner| {
        inner.write_raw(&eps);
        inner.write_tlv(tlv::NODE_ENDPOINTS_SIG, &sig);
    });
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(w.finish()))
}

/// Read a [`PARAM`] value and verify it is signed by `public_key`, the key of the request named
/// `key_name`: the endpoints, or why they are refused.
pub fn verify(param: &str, key_name: &Name, public_key: &[u8]) -> Result<Vec<SocketAddr>, String> {
    if param.len() > MAX_PARAM_LEN {
        return Err(format!(
            "the {PARAM} parameter is {} characters, longer than {MAX_PARAM_LEN}",
            param.len()
        ));
    }
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(param)
        .map_err(|_| format!("the {PARAM} parameter is not base64url without padding"))?;
    let mut outer = TlvReader::new(Bytes::from(bytes));
    let (typ, body) = outer
        .read_tlv()
        .map_err(|e| format!("the {PARAM} parameter does not read as TLV: {e}"))?;
    if typ != tlv::NODE_ENDPOINTS {
        return Err(format!(
            "the {PARAM} parameter is TLV-TYPE {typ:#x}, not NodeEndpoints {:#x}",
            tlv::NODE_ENDPOINTS
        ));
    }
    if !outer.is_empty() {
        return Err(format!(
            "the {PARAM} parameter has octets after NodeEndpoints"
        ));
    }
    let mut endpoints = Vec::new();
    let mut signed = TlvWriter::new();
    let mut sig = None;
    let mut r = TlvReader::new(body);
    while !r.is_empty() {
        let (t, v) = r
            .read_tlv()
            .map_err(|e| format!("NodeEndpoints does not read as TLV: {e}"))?;
        match t {
            tlv::NODE_ENDPOINT => {
                if endpoints.len() == MAX {
                    return Err(format!("NodeEndpoints carries more than {MAX} endpoints"));
                }
                endpoints.push(read_endpoint(&v)?);
                signed.write_tlv(tlv::NODE_ENDPOINT, &v);
            }
            tlv::NODE_ENDPOINTS_SIG if sig.is_none() => {
                if v.is_empty() || v.len() > MAX_SIG_LEN {
                    return Err(format!(
                        "NodeEndpointsSig is {} octets, not 1 to {MAX_SIG_LEN}",
                        v.len()
                    ));
                }
                sig = Some(v);
            }
            tlv::NODE_ENDPOINTS_SIG => {
                return Err("NodeEndpoints carries NodeEndpointsSig twice".into());
            }
            t if t & 1 == 1 => {
                return Err(format!(
                    "NodeEndpoints carries the critical field {t:#x}, which this reader does not \
                     know"
                ));
            }
            _ => {}
        }
    }
    let Some(sig) = sig else {
        return Err("NodeEndpoints carries no NodeEndpointsSig".into());
    };
    check(&endpoints)?;
    let region = region(key_name, &signed.finish());
    let valid = SIG_TYPES.into_iter().any(|t| {
        matches!(
            verify_public_key_signature(t, &region, &sig, public_key),
            Ok(VerifyOutcome::Valid)
        )
    });
    if valid {
        Ok(endpoints)
    } else {
        Err(format!(
            "the endpoints are not signed by the key {key_name} the request certifies"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ndn_security::Ed25519Signer;

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    fn key(name: &str) -> Ed25519Signer {
        Ed25519Signer::from_seed(&[7; 32], n(name))
    }

    fn a(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn b64(bytes: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }

    fn unb64(s: &str) -> Vec<u8> {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(s)
            .unwrap()
    }

    const KEY: &str = "/home/node/hub/KEY/k1";

    #[tokio::test]
    async fn signed_endpoints_read_back_under_the_request_key() {
        let signer = key(KEY);
        let eps = vec![a("192.168.1.20:6363"), a("[2001:db8::1]:6363")];
        let param = sign(&signer, &eps).await.unwrap();
        let pk = signer.public_key().unwrap();
        assert_eq!(verify(&param, &n(KEY), &pk).unwrap(), eps);
        // Bound to the key's name: another request's key name does not verify.
        assert!(verify(&param, &n("/home/node/other/KEY/k1"), &pk).is_err());
        // Another key does not verify.
        let other = Ed25519Signer::from_seed(&[8; 32], n(KEY));
        assert!(verify(&param, &n(KEY), &other.public_key().unwrap()).is_err());
    }

    #[test]
    fn wildcards_port_zero_multicast_mapped_repeats_and_too_many_are_refused() {
        assert!(check(&[a("10.0.0.2:6363"), a("127.0.0.1:6363")]).is_ok());
        for bad in [
            vec![],
            vec![a("0.0.0.0:6363")],
            vec![a("[::]:6363")],
            vec![a("10.0.0.2:0")],
            vec![a("224.0.0.1:6363")],
            vec![a("[ff02::1]:6363")],
            vec![a("255.255.255.255:6363")],
            vec![a("[::ffff:10.0.0.2]:6363")],
            vec![a("10.0.0.2:6363"), a("10.0.0.2:6363")],
            (1..=9).map(|i| a(&format!("10.0.0.{i}:6363"))).collect(),
        ] {
            let why = check(&bad).expect_err(&format!("{bad:?} refused"));
            assert!(!why.is_empty());
        }
        let why = check(&[a("0.0.0.0:7000")]).unwrap_err();
        assert!(
            why.contains("0.0.0.0:7000") && why.contains("wildcard"),
            "{why}"
        );
    }

    #[tokio::test]
    async fn a_wildcard_is_never_signed() {
        assert!(sign(&key(KEY), &[a("0.0.0.0:7000")]).await.is_err());
    }

    #[test]
    fn a_refusal_travels_by_its_code_and_only_by_it() {
        for cause in [Cause::Invalid, Cause::NotANode, Cause::NoNamespace] {
            let refused = Refused {
                cause,
                why: "why".into(),
            };
            assert_eq!(
                Refused::from_parameters(&refused.parameters(), "why".into()),
                Some(refused)
            );
        }
        assert_eq!(
            Refused::from_parameters(&serde_json::Map::new(), "x".into()),
            None
        );
        let mut other = serde_json::Map::new();
        other.insert(REFUSAL_PARAM.into(), "request-denied".into());
        assert_eq!(Refused::from_parameters(&other, "x".into()), None);
    }

    /// A `NodeEndpoints` value signed by `signer` over `endpoints`, with `extra` appended inside.
    fn forged(
        signer: &Ed25519Signer,
        endpoints: &[SocketAddr],
        extra: Option<(u64, &[u8])>,
    ) -> String {
        let mut eps = TlvWriter::new();
        for e in endpoints {
            eps.write_tlv(tlv::NODE_ENDPOINT, &endpoint_octets(*e));
        }
        let eps = eps.finish();
        let sig = signer.sign_sync(&region(&n(KEY), &eps)).unwrap();
        let mut w = TlvWriter::new();
        w.write_nested(tlv::NODE_ENDPOINTS, |inner| {
            inner.write_raw(&eps);
            inner.write_tlv(tlv::NODE_ENDPOINTS_SIG, &sig);
            if let Some((t, v)) = extra {
                inner.write_tlv(t, v);
            }
        });
        b64(&w.finish())
    }

    #[test]
    fn the_reader_skips_even_refuses_odd_trailing_and_unchecked() {
        let signer = key(KEY);
        let pk = signer.public_key().unwrap();
        let ok = [a("10.0.0.2:6363")];
        assert_eq!(
            verify(&forged(&signer, &ok, None), &n(KEY), &pk).unwrap(),
            ok
        );
        assert_eq!(
            verify(&forged(&signer, &ok, Some((0x065E, b"x"))), &n(KEY), &pk).unwrap(),
            ok
        );
        assert!(verify(&forged(&signer, &ok, Some((0x065F, b"x"))), &n(KEY), &pk).is_err());
        // A signed wildcard is refused all the same.
        let wild = [a("0.0.0.0:6363")];
        assert!(verify(&forged(&signer, &wild, None), &n(KEY), &pk).is_err());
        // Octets after the record.
        let mut trailing = unb64(&forged(&signer, &ok, None));
        trailing.push(0);
        assert!(verify(&b64(&trailing), &n(KEY), &pk).is_err());
        // Not base64, too long, another record type.
        assert!(verify("!!", &n(KEY), &pk).is_err());
        assert!(verify(&"A".repeat(MAX_PARAM_LEN + 1), &n(KEY), &pk).is_err());
        let mut other = TlvWriter::new();
        other.write_tlv(0x0856, &[]);
        assert!(verify(&b64(&other.finish()), &n(KEY), &pk).is_err());
    }
}

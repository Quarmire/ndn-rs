//! The inviter's link hint (spec §19.2): the key of its device and the addresses
//! where to try it directly, as the intro envelope's `LinkHint` and a hint record
//! carry them (TLV-TYPEs 0x05B0 and 0x05B2, the hint block of ndn-invite's wire).
//!
//! The private TLV helpers below are copies of ndn-invite's (`wire.rs`), over a
//! `String` error; ndn-invite keeps its own for its other TLVs.

use std::net::{IpAddr, SocketAddr};

use bytes::Bytes;
use ndn_tlv::{TlvReader, TlvWriter};

/// The link hint's TLV-TYPE numbers.
pub mod tlv {
    /// 32 octets: SHA-256 of the inviter device's public key as a certificate
    /// carries it (an Ed25519 key's 32 octets): the key the link handshake must
    /// prove. In the value of the intro envelope's `LinkHint` (0x0478).
    pub const LINK_KEY: u64 = 0x05B0;
    /// One direct-path candidate address, repeatable: one octet of kind (0 host,
    /// 1 reflexive, 2 advertised, 3 mapped), the IP address (4 octets for IPv4,
    /// 16 for IPv6), the UDP port (2 octets, big-endian).
    pub const LINK_CANDIDATE: u64 = 0x05B2;
}

/// The most direct-path candidate addresses a code carries, and a join dials: a
/// hint is a few addresses of one device, and a code stays within one QR (spec
/// §19.2).
pub const LINK_HINT_CANDIDATES_MAX: usize = 8;

/// How the inviter's device knows a candidate address of its own: the kinds of
/// ndn-link (`ndn_link::CandidateKind`; ndn-link.md), by the same codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HintKind {
    /// An address of one of its interfaces, on its link socket's port.
    Host,
    /// The address a linked device sees it at: beyond the NATs on that path.
    Reflexive,
    /// An address configured to reach its link socket (a port forward).
    Advertised,
    /// An address a port-mapping protocol mapped to its link socket.
    Mapped,
}

impl HintKind {
    /// The kind's octet on the wire.
    pub fn code(self) -> u8 {
        match self {
            HintKind::Host => 0,
            HintKind::Reflexive => 1,
            HintKind::Advertised => 2,
            HintKind::Mapped => 3,
        }
    }

    /// The kind a code names; `None` for one this version does not know.
    pub fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            0 => HintKind::Host,
            1 => HintKind::Reflexive,
            2 => HintKind::Advertised,
            3 => HintKind::Mapped,
            _ => return None,
        })
    }
}

/// One address where a device may be tried directly, over UDP.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HintCandidate {
    /// How the device knows it.
    pub kind: HintKind,
    /// The address and port.
    pub addr: SocketAddr,
}

impl HintCandidate {
    /// Whether a device can sensibly be dialled at this address: not the
    /// unspecified, a multicast or the broadcast address, not port 0, and, unless
    /// `include_local`, not a loopback or link-local one. A code from a stranger is
    /// not made to send datagrams to those.
    pub fn dialable(&self, include_local: bool) -> bool {
        let ip = self.addr.ip().to_canonical();
        self.addr.port() != 0
            && !ip.is_unspecified()
            && !ip.is_multicast()
            && !matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
            && (include_local || !is_local(ip))
    }
}

/// Whether `ip` is a loopback or link-local address (the ones ndn-link's candidate
/// gathering leaves out).
fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// The inviter's link hint (spec §19.2): the key of its device and where to try it
/// directly. The key is what the dial's handshake proves; the addresses only say
/// where to try (spec §19.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkHint {
    /// SHA-256 of the device's public key as a certificate carries it: the key the
    /// link must prove (the fingerprint of ndn-link's `KeyFingerprint`).
    pub key: [u8; 32],
    /// Where to try, most promising first, at most [`LINK_HINT_CANDIDATES_MAX`].
    pub candidates: Vec<HintCandidate>,
}

impl LinkHint {
    /// The hint's TLVs (the value of the intro envelope's `LinkHint`): the key,
    /// then each of the first [`LINK_HINT_CANDIDATES_MAX`] candidates once, in
    /// order. The inviter's own gathering chose which addresses to offer, so
    /// loopback and link-local ones it was given are written as they are.
    pub fn encode(&self) -> Bytes {
        self.encode_first(self.candidates.len())
    }

    /// [`encode`](Self::encode) with at most `keep` candidates: what a code that
    /// must stay within one QR carries.
    pub fn encode_first(&self, keep: usize) -> Bytes {
        let mut w = TlvWriter::new();
        write_link_hint(&mut w, &self.key, &self.candidates, keep);
        w.finish()
    }

    /// Read the value of an intro envelope's `LinkHint`: one key and its
    /// candidates — the first [`LINK_HINT_CANDIDATES_MAX`] distinct ones that name
    /// an address this device may dial and a kind this version knows; the others
    /// are passed over. Loopback and link-local addresses are passed over unless
    /// `include_local` (ndn-invite's `IntroPolicy::local_candidates`): a stranger's
    /// code does not make this device send datagrams to itself or its link. An
    /// error says what is wrong: a join carries on without the hint (it only helps
    /// to reach).
    pub fn decode(value: &[u8], include_local: bool) -> Result<Self, String> {
        let mut key = None;
        let mut candidates: Vec<HintCandidate> = Vec::new();
        each(Bytes::copy_from_slice(value), |t, v| {
            match t {
                tlv::LINK_KEY => {
                    if key.is_some() {
                        return Err(bad("a link hint names two keys"));
                    }
                    key = Some(read_digest(&v)?);
                }
                tlv::LINK_CANDIDATE => {
                    if let Some(c) = read_candidate(&v)?
                        && c.dialable(include_local)
                        && candidates.len() < LINK_HINT_CANDIDATES_MAX
                        && !candidates.contains(&c)
                    {
                        candidates.push(c);
                    }
                }
                _ => return Ok(false),
            }
            Ok(true)
        })?;
        Ok(LinkHint {
            key: key.ok_or("a link hint names no key")?,
            candidates,
        })
    }
}

/// Why bytes do not decode: what is wrong, as ndn-invite's `WireError` carries it.
fn bad(what: impl Into<String>) -> String {
    what.into()
}

fn read_digest(v: &[u8]) -> Result<[u8; 32], String> {
    <[u8; 32]>::try_from(v).map_err(|_| bad("a digest is 32 octets"))
}

/// Iterate the TLVs of `value`, handing each to `f`, which returns whether it
/// knew the type; skip unknown even types and refuse unknown odd (critical) ones.
fn each(value: Bytes, mut f: impl FnMut(u64, Bytes) -> Result<bool, String>) -> Result<(), String> {
    let mut r = TlvReader::new(value);
    while !r.is_empty() {
        let (typ, v) = r.read_tlv().map_err(|e| bad(format!("bad TLV: {e:?}")))?;
        if !f(typ, v)? && typ % 2 == 1 {
            return Err(bad(format!("unknown critical TLV-TYPE {typ:#x}")));
        }
    }
    Ok(())
}

/// A link hint's TLVs into `w`: `key`, then each of the first `keep` (at most
/// [`LINK_HINT_CANDIDATES_MAX`]) dialable distinct `candidates` once, in order.
/// The inviter's own gathering chose which addresses to offer, so loopback and
/// link-local ones are written as they are. A hint record writes its hint with
/// this, between its own TLVs.
pub fn write_link_hint(
    w: &mut TlvWriter,
    key: &[u8; 32],
    candidates: &[HintCandidate],
    keep: usize,
) {
    w.write_tlv(tlv::LINK_KEY, key);
    let mut seen: Vec<&HintCandidate> = Vec::new();
    for c in candidates {
        if seen.len() == keep.min(LINK_HINT_CANDIDATES_MAX) {
            break;
        }
        if !c.dialable(true) || seen.contains(&c) {
            continue;
        }
        seen.push(c);
        let mut value = [0u8; 19];
        value[0] = c.kind.code();
        let len = match c.addr.ip() {
            IpAddr::V4(ip) => {
                value[1..5].copy_from_slice(&ip.octets());
                7
            }
            IpAddr::V6(ip) => {
                value[1..17].copy_from_slice(&ip.octets());
                19
            }
        };
        value[len - 2..len].copy_from_slice(&c.addr.port().to_be_bytes());
        w.write_tlv(tlv::LINK_CANDIDATE, &value[..len]);
    }
}

/// One `LinkCandidate`'s value: the candidate it names, `None` for a kind this
/// version does not know, an error for a length that is no address.
pub fn read_candidate(v: &[u8]) -> Result<Option<HintCandidate>, String> {
    let ip_len = match v.len() {
        7 => 4,
        19 => 16,
        n => {
            return Err(bad(format!(
                "a link candidate is 7 or 19 octets (kind, address, port), not {n}"
            )));
        }
    };
    let Some(kind) = HintKind::from_code(v[0]) else {
        return Ok(None);
    };
    let ip = if ip_len == 4 {
        IpAddr::from(<[u8; 4]>::try_from(&v[1..5]).expect("4 octets"))
    } else {
        IpAddr::from(<[u8; 16]>::try_from(&v[1..17]).expect("16 octets"))
    };
    let port = u16::from_be_bytes([v[1 + ip_len], v[2 + ip_len]]);
    Ok(Some(HintCandidate {
        kind,
        addr: SocketAddr::new(ip, port),
    }))
}

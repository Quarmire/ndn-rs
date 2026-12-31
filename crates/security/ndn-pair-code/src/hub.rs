//! The code of a server that waits to become somebody's Hub (`docs/specs/hub-code.md`): made and
//! shown on the server, pasted on the device that runs the person's CA, which dials the server.
//!
//! ```text
//! hub-code = "ndn-hub:" base64url( fields checksum )      ; no padding; white space is no part of it
//! fields   = LinkKey LinkCandidate* HubHost* HubSecret     ; at least one candidate or host
//! checksum = SHA-256("ndn-hub/1 code" fields)[0..4]
//! ```
//!
//! It is copied, never typed, and carries nothing of the person. Its secret proves each side to
//! the other once, for one connection ([`HubProof`]); it is never sent.

use std::net::SocketAddr;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use hmac::{Hmac, KeyInit, Mac};
use ndn_tlv::{TlvReader, TlvWriter};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::link_hint::{
    HintCandidate, HintKind, LINK_HINT_CANDIDATES_MAX, read_candidate, tlv, write_link_hint,
};
use crate::proofs::SECRET_LEN;

/// What a hub code's text begins with: no device name and no word does.
const PREFIX: &str = "ndn-hub:";
/// The server's secret: 16 octets, critical.
const HUB_SECRET: u64 = 0x0855;
/// A name in the place of an address: the port (2 octets, big-endian), then the name; critical.
const HUB_HOST: u64 = 0x0857;
const CHECKSUM_LEN: usize = 4;
const CHECKSUM_LABEL: &[u8] = b"ndn-hub/1 code";
const KEY_LABEL: &[u8] = b"ndn-hub/1 proof key";
const PROOF_LABEL: &[u8] = b"ndn-hub/1 proof";
/// The longest text read: eight names of the longest kind, and the rest.
const TEXT_MAX: usize = 4096;
/// The longest host name (RFC 1035 §2.3.4, as text).
const HOST_MAX: usize = 253;

/// A hub code's secret, overwritten when it goes. Its [`Debug`] never shows it.
#[derive(Clone)]
pub struct HubSecret(Zeroizing<[u8; SECRET_LEN]>);

impl HubSecret {
    /// The secret of a code: random, and drawn for it alone.
    pub fn new(secret: [u8; SECRET_LEN]) -> Self {
        Self(Zeroizing::new(secret))
    }
}

impl std::ops::Deref for HubSecret {
    type Target = [u8; SECRET_LEN];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::fmt::Debug for HubSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<secret>")
    }
}

/// Where the waiting server may be dialled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HubContact {
    /// An address and port.
    Address(SocketAddr),
    /// A name the dialling device looks up, and a port. Who answers the look-up falsely only
    /// stops the dial: the key in the code decides.
    Host(String, u16),
}

impl std::fmt::Display for HubContact {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HubContact::Address(at) => at.fmt(f),
            HubContact::Host(name, port) => write!(f, "{name}:{port}"),
        }
    }
}

impl std::str::FromStr for HubContact {
    type Err = HubCodeError;

    /// `192.0.2.7:4433`, `[2001:db8::7]:4433` or `hub.example.org:4433`.
    fn from_str(text: &str) -> Result<Self, HubCodeError> {
        let at = match text.parse::<SocketAddr>() {
            Ok(at) => HubContact::Address(at),
            Err(_) => {
                let (name, port) = text.rsplit_once(':').ok_or(HubCodeError::Contact)?;
                let port = port.parse().map_err(|_| HubCodeError::Contact)?;
                HubContact::Host(name.to_ascii_lowercase(), port)
            }
        };
        at.check(true).then_some(at).ok_or(HubCodeError::Contact)
    }
}

impl HubContact {
    /// Whether a device may dial it: an address as a code's candidate is judged
    /// ([`HintCandidate::dialable`]), a name if it is a host name and no address.
    fn check(&self, include_local: bool) -> bool {
        match self {
            HubContact::Address(addr) => candidate(*addr).dialable(include_local),
            HubContact::Host(name, port) => {
                let label = |l: &str| {
                    (1..=63).contains(&l.len())
                        && !l.starts_with('-')
                        && !l.ends_with('-')
                        && (l.bytes()).all(|b| b.is_ascii_alphanumeric() || b == b'-')
                };
                // The last label of a name isn't a number (RFC 1123 §2.1): that is an address
                // written another way.
                let last = name.rsplit('.').next().unwrap_or_default();
                *port != 0
                    && name.len() <= HOST_MAX
                    && name.split('.').all(label)
                    && !last.bytes().all(|b| b.is_ascii_digit())
                    && !last.starts_with("0x")
            }
        }
    }
}

fn candidate(addr: SocketAddr) -> HintCandidate {
    HintCandidate {
        kind: HintKind::Advertised,
        addr,
    }
}

/// A waiting server's code.
#[derive(Clone, PartialEq, Eq)]
pub struct HubCode {
    /// SHA-256 of the server's link key: the only one the dial accepts.
    pub key: [u8; 32],
    /// Where to dial, in order: addresses, then names; 1 to [`LINK_HINT_CANDIDATES_MAX`].
    pub contacts: Vec<HubContact>,
    /// Drawn for this code alone. [`Debug`] never shows it.
    pub secret: [u8; SECRET_LEN],
}

impl std::fmt::Debug for HubCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HubCode")
            .field("contacts", &self.contacts)
            .field("secret", &"<secret>")
            .finish_non_exhaustive()
    }
}

/// Why a hub code can't be read or written. None repeats what was pasted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HubCodeError {
    /// The text isn't one.
    #[error("this is no code of a server: it begins with `ndn-hub:`")]
    Kind,
    /// Cut off, changed, or with something after it.
    #[error("the server's code was cut off or changed on the way: copy it again, whole")]
    Damaged,
    /// It has a part this version doesn't know and mustn't pass over.
    #[error("the server's code was made by a newer version: update this device first")]
    Newer,
    /// No address or name in it that this device may dial, or too many.
    #[error(
        "the server's code names no address this device can dial: make it again with the \
         server's public address"
    )]
    Contact,
}

fn checksum(fields: &[u8]) -> [u8; CHECKSUM_LEN] {
    let digest = Sha256::new()
        .chain_update(CHECKSUM_LABEL)
        .chain_update(fields)
        .finalize();
    digest[..CHECKSUM_LEN].try_into().expect("four octets")
}

impl HubCode {
    /// Whether `text` means to be one, whatever its state: what sends it here and not to the
    /// readers of pairing codes and invitations.
    pub fn is_one(text: &str) -> bool {
        let text = text.trim_start();
        (text.get(..PREFIX.len())).is_some_and(|p| p.eq_ignore_ascii_case(PREFIX))
    }

    /// The code's one line.
    pub fn encode(&self) -> Result<Zeroizing<String>, HubCodeError> {
        let count = self.contacts.len();
        if count == 0
            || count > LINK_HINT_CANDIDATES_MAX
            || !self.contacts.iter().all(|c| c.check(true))
        {
            return Err(HubCodeError::Contact);
        }
        let mut addresses = Vec::new();
        let mut hosts = Vec::new();
        for contact in &self.contacts {
            match contact {
                HubContact::Address(addr) => addresses.push(candidate(*addr)),
                HubContact::Host(name, port) => hosts.push((name, port)),
            }
        }
        let mut w = TlvWriter::new();
        write_link_hint(&mut w, &self.key, &addresses, addresses.len());
        for (name, port) in hosts {
            let mut value = port.to_be_bytes().to_vec();
            value.extend_from_slice(name.as_bytes());
            w.write_tlv(HUB_HOST, &value);
        }
        w.write_tlv(HUB_SECRET, &self.secret);
        let mut fields = Zeroizing::new(w.finish().to_vec());
        let sum = checksum(&fields);
        fields.extend_from_slice(&sum);
        let mut text = Zeroizing::new(String::with_capacity(
            PREFIX.len() + fields.len() * 4 / 3 + 3,
        ));
        text.push_str(PREFIX);
        URL_SAFE_NO_PAD.encode_string(&fields[..], &mut text);
        Ok(text)
    }

    /// Read one. White space, which a terminal puts where it breaks the line, is passed over.
    /// Loopback and link-local addresses are left out unless `include_local`.
    pub fn parse(text: &str, include_local: bool) -> Result<Self, HubCodeError> {
        use HubCodeError::{Contact, Damaged, Kind, Newer};
        if !Self::is_one(text) {
            return Err(Kind);
        }
        if text.len() > TEXT_MAX {
            return Err(Damaged);
        }
        let packed: Zeroizing<String> =
            Zeroizing::new(text.chars().filter(|c| !c.is_whitespace()).collect());
        let body = packed.get(PREFIX.len()..).ok_or(Damaged)?;
        let octets = Zeroizing::new(URL_SAFE_NO_PAD.decode(body).map_err(|_| Damaged)?);
        let at = octets.len().checked_sub(CHECKSUM_LEN).ok_or(Damaged)?;
        let (fields, sum) = octets.split_at(at);
        if checksum(fields) != sum {
            return Err(Damaged);
        }

        let (mut key, mut secret, mut contacts) = (None, None, Vec::new());
        let mut r = TlvReader::new(Bytes::copy_from_slice(fields));
        while !r.is_empty() {
            let (typ, v) = r.read_tlv().map_err(|_| Damaged)?;
            match typ {
                tlv::LINK_KEY if key.is_none() => {
                    key = Some(<[u8; 32]>::try_from(&v[..]).map_err(|_| Damaged)?);
                }
                HUB_SECRET if secret.is_none() => {
                    secret = Some(<[u8; SECRET_LEN]>::try_from(&v[..]).map_err(|_| Damaged)?);
                }
                tlv::LINK_CANDIDATE => {
                    let c = read_candidate(&v).map_err(|_| Damaged)?;
                    contacts.extend(c.map(|c| HubContact::Address(c.addr)));
                }
                HUB_HOST => {
                    let (port, name) = v.split_at_checked(2).ok_or(Damaged)?;
                    let name = std::str::from_utf8(name).map_err(|_| Damaged)?;
                    let port = u16::from_be_bytes([port[0], port[1]]);
                    contacts.push(HubContact::Host(name.to_owned(), port));
                }
                tlv::LINK_KEY | HUB_SECRET => return Err(Damaged),
                t if t % 2 == 1 => return Err(Newer),
                _ => {}
            }
        }
        contacts.retain(|c| c.check(include_local));
        contacts.truncate(LINK_HINT_CANDIDATES_MAX);
        if contacts.is_empty() {
            return Err(Contact);
        }
        Ok(HubCode {
            key: key.ok_or(Damaged)?,
            contacts,
            secret: secret.ok_or(Damaged)?,
        })
    }
}

/// Which side of the connection makes a proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum HubSide {
    /// The device that has the code and dials.
    Dials = 1,
    /// The server that made it and waits.
    Waits = 2,
}

/// What both sides know of one connection, and what each proves by it that it has the code's
/// secret. A proof is good for this connection and this side alone.
pub struct HubProof {
    mac: Hmac<Sha256>,
}

impl HubProof {
    /// `dials` and `waits`: SHA-256 of each side's link key, as the handshake proved it;
    /// `channel`: the TLS exporter's value of this connection, under a label of its own.
    pub fn new(
        secret: &[u8; SECRET_LEN],
        dials: &[u8; 32],
        waits: &[u8; 32],
        channel: &[u8; 32],
    ) -> Self {
        let keyed = |key: &[u8]| {
            Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts a key of any length")
        };
        let mut derive = keyed(secret);
        derive.update(KEY_LABEL);
        let key = Zeroizing::new(<[u8; 32]>::from(derive.finalize().into_bytes()));
        let mut mac = keyed(&key[..]);
        for part in [PROOF_LABEL, dials, waits, channel] {
            mac.update(part);
        }
        HubProof { mac }
    }

    fn of(&self, side: HubSide) -> Hmac<Sha256> {
        let mut mac = self.mac.clone();
        mac.update(&[side as u8]);
        mac
    }

    /// The proof `side` sends.
    pub fn made_by(&self, side: HubSide) -> [u8; 32] {
        self.of(side).finalize().into_bytes().into()
    }

    /// Whether `proof` is `side`'s, compared in constant time.
    pub fn is_by(&self, side: HubSide, proof: &[u8]) -> bool {
        self.of(side).verify_slice(proof).is_ok()
    }
}

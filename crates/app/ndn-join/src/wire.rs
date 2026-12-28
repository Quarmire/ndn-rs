//! The wire of an ask and its answer (`0x0890–0x089F`; `docs/specs/join.md`, Names and wire).
//!
//! Fields come in the order given, each once. Odd types are critical, even ones reserved for
//! additive fields: an unknown even field is passed over, an unknown odd one is
//! [`Fault::Unknown`]. Everything else that breaks the shape is [`Fault::Broken`].

use bytes::Bytes;
use ndn_packet::{Data, Name, NameComponent, tlv_type};
use ndn_refusal::Reason;
use ndn_security::self_certifying::{LINEAGE_OCTETS_MAX, LINEAGE_VERSIONS_MAX};
use ndn_tlv::{TlvReader, TlvWriter};
use sha2::{Digest, Sha256};

use crate::Role;

/// `JOIN_ASK`: an ask's whole parameters.
pub const JOIN_ASK: u64 = 0x0891;
/// `J_TOKEN`: which code the ask is for (16 octets).
pub const J_TOKEN: u64 = 0x0893;
/// `J_SEALED`: nonce (12) ‖ tag (16) ‖ ciphertext.
pub const J_SEALED: u64 = 0x0895;
/// `JOIN_ANSWER`: an answer's whole Content.
pub const JOIN_ANSWER: u64 = 0x0897;
/// `J_CREDENTIALS`: whole Data packets.
pub const J_CREDENTIALS: u64 = 0x0899;
/// `J_LINEAGE`: whole Data packets, oldest first.
pub const J_LINEAGE: u64 = 0x089B;
/// `J_PROOF`: one Data packet, the asker's proof.
pub const J_PROOF: u64 = 0x089D;
/// `J_RESULT`: a reason, and for 0 the role and the admitting version.
pub const J_RESULT: u64 = 0x089F;

/// The most octets of an ask (the Interest) or an answer (the Data): what the path between an
/// app and its forwarder carries in one packet.
pub const PACKET_MAX: usize = 65_536;
/// The most certificates between a device's key and its person's anchor.
pub const CHAIN_MAX: usize = 8;
/// A nonce and a tag.
const SEALED_MIN: usize = 28;

/// Why octets are no ask or answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The shape is broken.
    Broken(&'static str),
    /// A critical field this software does not know.
    Unknown(u64),
}

/// `value`'s fields of the types `order`, which come in that order and at most once.
pub(crate) fn fields<const N: usize>(
    value: Bytes,
    order: [u64; N],
) -> Result<[Option<Bytes>; N], Fault> {
    let mut out = [const { None }; N];
    let mut next = 0;
    let mut r = TlvReader::new(value);
    while !r.is_empty() {
        let (t, v) = r.read_tlv().map_err(|_| Fault::Broken("no TLV"))?;
        match order.iter().position(|o| *o == t) {
            Some(at) if at >= next => {
                out[at] = Some(v);
                next = at + 1;
            }
            Some(_) => return Err(Fault::Broken("fields out of order or repeated")),
            None if t & 1 == 0 => {}
            None => return Err(Fault::Unknown(t)),
        }
    }
    Ok(out)
}

/// The value of the one TLV of type `typ` that `octets` is.
fn only(octets: &Bytes, typ: u64) -> Result<Bytes, Fault> {
    let mut r = TlvReader::new(octets.clone());
    match r.read_tlv() {
        Ok((t, v)) if t == typ && r.is_empty() => Ok(v),
        _ => Err(Fault::Broken("not exactly the one TLV it should be")),
    }
}

/// The whole Data packets `value` is a row of.
fn packets(value: &Bytes) -> Result<Vec<Bytes>, Fault> {
    let mut out = Vec::new();
    let mut r = TlvReader::new(value.clone());
    while !r.is_empty() {
        let at = r.position();
        let read = r.read_tlv();
        let packet = value.slice(at..r.position());
        if !matches!(read, Ok((tlv_type::DATA, _))) || Data::decode(packet.clone()).is_err() {
            return Err(Fault::Broken("not whole Data packets"));
        }
        out.push(packet);
    }
    Ok(out)
}

fn write_packets(w: &mut TlvWriter, typ: u64, of: &[Bytes]) {
    w.write_nested(typ, |w| of.iter().for_each(|p| w.write_raw(p)));
}

/// `J_CREDENTIALS`: from `least` to `most` packets.
fn read_credentials(v: Option<Bytes>, least: usize, most: usize) -> Result<Vec<Bytes>, Fault> {
    let of = packets(&v.ok_or(Fault::Broken("no credentials"))?)?;
    if !(least..=most).contains(&of.len()) {
        return Err(Fault::Broken("too few or too many credentials"));
    }
    Ok(of)
}

/// `J_LINEAGE`, empty when absent.
fn read_lineage(v: Option<Bytes>) -> Result<Vec<Bytes>, Fault> {
    let Some(v) = v else {
        return Ok(Vec::new());
    };
    let of = packets(&v)?;
    if of.is_empty() || of.len() > LINEAGE_VERSIONS_MAX || v.len() > LINEAGE_OCTETS_MAX {
        return Err(Fault::Broken("a lineage of no version, or too long"));
    }
    Ok(of)
}

fn sealed(v: Option<Bytes>) -> Result<Bytes, Fault> {
    v.filter(|v| v.len() >= SEALED_MIN)
        .ok_or(Fault::Broken("nothing sealed"))
}

/// An ask's parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ask {
    pub token: [u8; 16],
    pub sealed: Bytes,
}

impl Ask {
    /// The parameters' value.
    pub fn encode(&self) -> Bytes {
        let mut w = TlvWriter::new();
        w.write_nested(JOIN_ASK, |w| {
            w.write_tlv(J_TOKEN, &self.token);
            w.write_tlv(J_SEALED, &self.sealed);
        });
        w.finish()
    }

    pub fn decode(params: &Bytes) -> Result<Ask, Fault> {
        let [token, body] = fields(only(params, JOIN_ASK)?, [J_TOKEN, J_SEALED])?;
        Ok(Ask {
            token: (token.as_deref())
                .and_then(|t| t.try_into().ok())
                .ok_or(Fault::Broken("no token of 16 octets"))?,
            sealed: sealed(body)?,
        })
    }
}

/// What an ask carries sealed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AskBody {
    /// The person's trust context, the certificates of the device's key up to its anchor, and
    /// last the certificate of the person's encryption key.
    pub credentials: Vec<Bytes>,
    /// Of a self-certifying person alone.
    pub lineage: Vec<Bytes>,
    pub proof: Bytes,
}

impl AskBody {
    pub fn encode(&self) -> Bytes {
        let mut w = TlvWriter::new();
        write_shown(&mut w, &self.credentials, &self.lineage);
        w.write_tlv(J_PROOF, &self.proof);
        w.finish()
    }

    pub fn decode(plain: Bytes) -> Result<AskBody, Fault> {
        let [credentials, lineage, proof] = fields(plain, [J_CREDENTIALS, J_LINEAGE, J_PROOF])?;
        let proof = packets(&proof.ok_or(Fault::Broken("no proof"))?)?;
        let [proof] = <[Bytes; 1]>::try_from(proof).map_err(|_| Fault::Broken("not one proof"))?;
        Ok(AskBody {
            credentials: read_credentials(credentials, 2, CHAIN_MAX + 2)?,
            lineage: read_lineage(lineage)?,
            proof,
        })
    }
}

/// `J_CREDENTIALS`, and `J_LINEAGE` if there is any.
fn write_shown(w: &mut TlvWriter, credentials: &[Bytes], lineage: &[Bytes]) {
    write_packets(w, J_CREDENTIALS, credentials);
    if !lineage.is_empty() {
        write_packets(w, J_LINEAGE, lineage);
    }
}

/// What the asker's proof is of: an ask to `device` for the code of `token`, showing these
/// credentials and this lineage.
pub fn binding(
    device: &Name,
    token: &[u8; 16],
    credentials: &[Bytes],
    lineage: &[Bytes],
) -> [u8; 32] {
    let mut shown = TlvWriter::new();
    write_shown(&mut shown, credentials, lineage);
    let mut h = Sha256::new();
    h.update(b"ndn-join ask\0");
    h.update(device.encode_to_tlv());
    h.update(token);
    h.update(shown.finish());
    h.finalize().into()
}

/// The name of the asker's proof: `/<J>/32=ask/<binding>`.
pub fn proof_name(asker: &Name, binding: &[u8; 32]) -> Name {
    asker
        .clone()
        .append_component(NameComponent::keyword(Bytes::from_static(b"ask")))
        .append(binding)
}

/// An answer's Content around `sealed`.
pub fn encode_answer(sealed: &[u8]) -> Bytes {
    let mut w = TlvWriter::new();
    w.write_nested(JOIN_ANSWER, |w| w.write_tlv(J_SEALED, sealed));
    w.finish()
}

/// What an answer's Content holds sealed.
pub fn decode_answer(content: &Bytes) -> Result<Bytes, Fault> {
    let [body] = fields(only(content, JOIN_ANSWER)?, [J_SEALED])?;
    sealed(body)
}

/// What an answer carries sealed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// The person is let in.
    In {
        role: Role,
        /// The policy version that let them in.
        version: Name,
        credentials: Vec<Bytes>,
        lineage: Vec<Bytes>,
    },
    /// They are not, and why.
    No(Reason),
}

impl Answer {
    pub fn encode(&self) -> Bytes {
        let mut w = TlvWriter::new();
        match self {
            Answer::No(reason) => w.write_tlv(J_RESULT, &reason.to_wire().to_be_bytes()),
            Answer::In {
                role,
                version,
                credentials,
                lineage,
            } => {
                w.write_nested(J_RESULT, |w| {
                    w.write_raw(&[0, 0, *role as u8]);
                    w.write_raw(&version.encode_to_tlv());
                });
                write_shown(&mut w, credentials, lineage);
            }
        }
        w.finish()
    }

    pub fn decode(plain: Bytes) -> Result<Answer, Fault> {
        let [result, credentials, lineage] = fields(plain, [J_RESULT, J_CREDENTIALS, J_LINEAGE])?;
        let result = result.ok_or(Fault::Broken("no result"))?;
        let (reason, rest) = (result.split_first_chunk::<2>())
            .ok_or(Fault::Broken("a result of less than a reason"))?;
        let reason = u16::from_be_bytes(*reason);
        if reason != 0 {
            if !rest.is_empty() || credentials.is_some() || lineage.is_some() {
                return Err(Fault::Broken("a refusal that says more"));
            }
            return Ok(Answer::No(Reason::from_wire(reason)));
        }
        let role = match rest.first() {
            Some(1) => Role::Read,
            Some(2) => Role::Write,
            _ => return Err(Fault::Broken("no role")),
        };
        let version = only(&result.slice(3..), tlv_type::NAME)?;
        Ok(Answer::In {
            role,
            version: Name::decode(version).map_err(|_| Fault::Broken("no version's name"))?,
            credentials: read_credentials(credentials, 1, CHAIN_MAX + 1)?,
            lineage: read_lineage(lineage)?,
        })
    }
}

//! The records of the channel setup: the ask a
//! receiver sends in its ApplicationParameters, the session a sender answers with, the refusal it
//! answers with instead, and the announce that goes into a collection's sync group.
//!
//! TLV-TYPEs are the block 0x0660–0x06BF of `docs/specs/channel.md`. Odd is critical: a decoder
//! refuses a type it does not
//! know. Even is skippable and reserved for additive fields. Numbers are
//! NonNegativeIntegers. A record is at most [`ASK_MAX`] (the ask), [`SESSION_MAX`] (the session)
//! or [`ANNOUNCE_MAX`] (the announce) octets.
//!
//! The collection is named by its policy's prefix (`/<O>/32=pol/<pid…>`).

use bytes::Bytes;
use ndn_packet::Name;
use ndn_tlv::{TlvReader, TlvWriter};
use sha2::{Digest, Sha256};

use super::aead::Aead;

/// `{ ASK_SPACE, ASK_MODE, ASK_RECIPIENT, ASK_CARRIERS, ASK_LIFETIME, ASK_SINCE?, ASK_NEW?,
/// ASKER_CERT* }`: the ApplicationParameters of an ask.
pub(crate) const CHAN_ASK: u64 = 0x0661;
/// Name: the collection.
pub(crate) const ASK_SPACE: u64 = 0x0663;
/// 1 `Latest`, 2 `Reliable`, 3 `Window`.
pub(crate) const ASK_MODE: u64 = 0x0667;
/// 32 octets: the asker's X25519 recipient key.
pub(crate) const ASK_RECIPIENT: u64 = 0x0669;
/// The carriers the asker can use: a list of kind octets.
pub(crate) const ASK_CARRIERS: u64 = 0x066B;
/// NonNegativeInteger: seconds the asker wants.
pub(crate) const ASK_LIFETIME: u64 = 0x066D;
/// `Window` only: the first sequence the asker still needs replayed.
pub(crate) const ASK_SINCE: u64 = 0x0671;
/// Empty: the asker holds no session of the channel it asks for (see [`ChanAsk::new`]).
pub(crate) const ASK_NEW: u64 = 0x0672;
/// Repeatable: a certificate Data of the asker's chain.
pub(crate) const ASKER_CERT: u64 = 0x063D;
/// The Content of the answering Data.
pub(crate) const CHAN_SESSION: u64 = 0x0673;
/// 8 octets: the channel id ([`channel_id`]).
pub(crate) const S_ID: u64 = 0x0675;
/// Name: the sender, `/<D>/32=chan/<inst>`.
pub(crate) const S_SENDER: u64 = 0x0677;
/// Name: the collection.
pub(crate) const S_SPACE: u64 = 0x0679;
/// As [`ASK_MODE`].
pub(crate) const S_MODE: u64 = 0x067B;
/// NonNegativeInteger: counts re-keys; the frame header carries its low 8 bits.
pub(crate) const S_KEY_EPOCH: u64 = 0x067D;
/// 8 octets: the first 8 of HKDF-SHA256(K, `ndn-channel/id/1`).
pub(crate) const S_KEY_ID: u64 = 0x067F;
/// 32 octets ephemeral X25519 key, then the sealed key (`nonce ‖ tag ‖ ciphertext`).
pub(crate) const S_WRAP: u64 = 0x0681;
/// 1 AES-256-GCM, 2 ChaCha20-Poly1305.
pub(crate) const S_AEAD: u64 = 0x0683;
/// 32 octets: the Ed25519 public key the channel signs its checkpoints with.
pub(crate) const S_CKPT_KEY: u64 = 0x06B7;
/// Repeatable: a kind octet, then its parameters.
pub(crate) const S_CARRIER: u64 = 0x0685;
/// `{ S_BIND* }`: at most 64 binds and 4 KiB.
pub(crate) const S_TABLE: u64 = 0x0687;
/// `{ B_ID, B_NAME }`.
pub(crate) const S_BIND: u64 = 0x0689;
/// NonNegativeInteger: checkpoint period in ms, 1 to 2,000.
pub(crate) const S_CKPT_MS: u64 = 0x068B;
/// `{ W_MESSAGES, W_BYTES, W_MS }`: `Window` mode.
pub(crate) const S_WINDOW: u64 = 0x068D;
/// NonNegativeInteger: seconds, from receipt, on the receiver's monotonic clock.
pub(crate) const S_LIFETIME: u64 = 0x068F;
/// NonNegativeInteger: the largest frame the sender will send on a datagram carrier.
pub(crate) const S_FRAME_MAX: u64 = 0x0693;
/// NonNegativeInteger: the next sequence the sender will use.
pub(crate) const S_SEQ: u64 = 0x0695;
/// Repeatable, at most 4 and 6,144 octets in all: a certificate Data of the sender's chain.
pub(crate) const S_CERT: u64 = 0x0697;
/// The Content of an answering Data that refuses: `{ R_CODE, R_TEXT, R_RETRY }`.
pub(crate) const CHAN_REFUSAL: u64 = 0x0699;
/// NonNegativeInteger: a [`RefusalCode`].
pub(crate) const R_CODE: u64 = 0x069B;
/// UTF-8, at most 256 octets: why, and what to do.
pub(crate) const R_TEXT: u64 = 0x069D;
/// NonNegativeInteger: milliseconds before asking again is of use.
pub(crate) const R_RETRY: u64 = 0x069F;
/// `{ S_SENDER, ASK_MODE+ }`, or empty: the ApplicationParameters of an announce.
pub(crate) const CHAN_ANNOUNCE: u64 = 0x06A1;
/// NonNegativeInteger: a name id.
pub(crate) const B_ID: u64 = 0x06A3;
/// Name: what the id names.
pub(crate) const B_NAME: u64 = 0x06A5;
/// NonNegativeInteger: messages a window replays.
pub(crate) const W_MESSAGES: u64 = 0x06A7;
/// NonNegativeInteger: octets a window replays.
pub(crate) const W_BYTES: u64 = 0x06A9;
/// NonNegativeInteger: milliseconds a window replays.
pub(crate) const W_MS: u64 = 0x06AB;

/// The most octets of an ask's ApplicationParameters.
pub(crate) const ASK_MAX: usize = 8 * 1024;
/// The most octets of a session's Content.
pub(crate) const SESSION_MAX: usize = 8000;
/// The most octets of an announce's ApplicationParameters.
pub(crate) const ANNOUNCE_MAX: usize = 1024;
/// The most seconds a session may be asked to last, and the most one names.
pub(crate) const LIFETIME_MAX: u64 = 3_600;
/// The fewest seconds a session lasts, so no asker makes a sender sign more often than every half
/// minute for it.
pub(crate) const LIFETIME_MIN: u64 = 60;
/// The longest checkpoint period a session names, in milliseconds.
pub(crate) const CKPT_MS_MAX: u64 = 2_000;
/// The most binds a session carries.
pub(crate) const TABLE_BINDS_MAX: usize = 64;
/// The most octets of the binds a session carries.
pub(crate) const TABLE_OCTETS_MAX: usize = 4 * 1024;
/// The most octets of a refusal's text.
pub(crate) const TEXT_MAX: usize = 256;
/// The most carrier kinds an ask lists.
const CARRIERS_MAX: usize = 16;
/// The most certificates an ask or a session carries, and their octets in all and each.
pub(crate) const CHAIN_MAX: usize = 4;
pub(crate) const CHAIN_OCTETS_MAX: usize = 6_144;
pub(crate) const CERT_MAX: usize = 4_096;

/// The carrier kinds ([`ASK_CARRIERS`], [`S_CARRIER`]).
pub(crate) mod carrier {
    /// A datagram of the link's connection.
    pub(crate) const DATAGRAM: u8 = 1;
    /// The link's unidirectional stream.
    pub(crate) const STREAM: u8 = 2;
}

/// How a channel treats a message the carrier cannot take now (`docs/specs/channel.md`, Modes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum ChannelMode {
    /// Newest per name; drop the oldest; never blocks.
    Latest,
    /// Ordered; blocks the sender.
    Reliable,
    /// Reliable, plus a replayable history.
    Window,
}

impl ChannelMode {
    /// The mode's code on the wire.
    pub(crate) fn code(self) -> u64 {
        match self {
            ChannelMode::Latest => 1,
            ChannelMode::Reliable => 2,
            ChannelMode::Window => 3,
        }
    }

    /// The mode a code names.
    pub(crate) fn from_code(code: u64) -> Result<ChannelMode, WireError> {
        match code {
            1 => Ok(ChannelMode::Latest),
            2 => Ok(ChannelMode::Reliable),
            3 => Ok(ChannelMode::Window),
            _ => Err(WireError::Malformed(
                "a channel mode is 1 (Latest), 2 (Reliable) or 3 (Window)",
            )),
        }
    }
}

/// Why a sender refuses an ask it judged (the `R_CODE` field of a `CHAN_REFUSAL`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RefusalCode {
    /// The sender is busy: ask again after the refusal's `retry_ms`.
    Busy,
    /// The asker's path has no ordered stream.
    NoStream,
    /// A cap of the sender is reached (channels, receivers).
    TooMany,
}

impl RefusalCode {
    pub(crate) fn code(self) -> u64 {
        match self {
            RefusalCode::Busy => 2,
            RefusalCode::NoStream => 3,
            RefusalCode::TooMany => 5,
        }
    }

    fn from_code(code: u64) -> Result<RefusalCode, WireError> {
        match code {
            2 => Ok(RefusalCode::Busy),
            3 => Ok(RefusalCode::NoStream),
            5 => Ok(RefusalCode::TooMany),
            _ => Err(WireError::Malformed(
                "a refusal code is 2 (Busy), 3 (NoStream) or 5 (TooMany)",
            )),
        }
    }
}

// -- Primitives ------------------------------------------------------------------------------

/// Why octets are not a record of the setup (or a record cannot be written).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum WireError {
    /// An odd (critical) TLV-TYPE this version does not know.
    #[error("the record carries the critical field {0:#06x}, which this software does not know")]
    UnknownCritical(u64),
    /// A record or a field over its size.
    #[error("{what} is {size} octets, over the {max}-octet limit")]
    TooLarge {
        /// What is too large.
        what: &'static str,
        /// Its size in octets.
        size: usize,
        /// The most allowed.
        max: usize,
    },
    /// A list over its number of items.
    #[error("{what} lists {count} items, over the limit of {max}")]
    TooMany {
        /// What lists too many.
        what: &'static str,
        /// How many it lists.
        count: usize,
        /// The most allowed.
        max: usize,
    },
    /// The octets are not well-formed TLV.
    #[error("the octets are not well-formed TLV ({0})")]
    Tlv(String),
    /// A required field is absent.
    #[error("{0} is missing")]
    Missing(&'static str),
    /// A field that may appear once appears again.
    #[error("{0} appears twice")]
    Duplicate(&'static str),
    /// A field whose value breaks the format.
    #[error("{0}")]
    Malformed(&'static str),
}

/// Read the TLVs of a record: each arm names a TLV-TYPE and stores what it
/// reads (through `v`, the value), and a type no arm names is [`each`]'s to
/// skip (even) or refuse (odd).
macro_rules! fields {
    ($value:expr, |$v:ident| { $($typ:pat => $arm:expr),+ $(,)? }) => {
        each($value, |t, $v| {
            match t {
                $($typ => { $arm; })+
                _ => return Ok(false),
            }
            Ok(true)
        })?
    };
}

fn malformed_tlv(e: ndn_tlv::TlvError) -> WireError {
    WireError::Tlv(format!("{e:?}"))
}

/// Iterate the TLVs of `value`, handing each to `f`, which returns whether it
/// knew the type. An unknown even type is skipped, an unknown odd (critical)
/// one refuses.
fn each(
    value: Bytes,
    mut f: impl FnMut(u64, Bytes) -> Result<bool, WireError>,
) -> Result<(), WireError> {
    let mut r = TlvReader::new(value);
    while !r.is_empty() {
        let (typ, v) = r.read_tlv().map_err(malformed_tlv)?;
        if !f(typ, v)? && typ % 2 == 1 {
            return Err(WireError::UnknownCritical(typ));
        }
    }
    Ok(())
}

/// Read exactly one TLV of type `typ` from `content` and return its value.
fn only(content: Bytes, typ: u64, what: &'static str) -> Result<Bytes, WireError> {
    let mut r = TlvReader::new(content);
    let (t, v) = r.read_tlv().map_err(malformed_tlv)?;
    if t != typ {
        return Err(if t % 2 == 1 {
            WireError::UnknownCritical(t)
        } else {
            WireError::Malformed(what)
        });
    }
    if !r.is_empty() {
        return Err(WireError::Malformed(what));
    }
    Ok(v)
}

/// A field that may appear once: store it, refuse a second.
fn once<T>(slot: &mut Option<T>, value: T, what: &'static str) -> Result<(), WireError> {
    if slot.replace(value).is_some() {
        return Err(WireError::Duplicate(what));
    }
    Ok(())
}

/// Write a NonNegativeInteger TLV.
fn write_nni(w: &mut TlvWriter, typ: u64, v: u64) {
    let b = v.to_be_bytes();
    let s = match v {
        0..=0xFF => &b[7..],
        0x100..=0xFFFF => &b[6..],
        0x1_0000..=0xFFFF_FFFF => &b[4..],
        _ => &b[..],
    };
    w.write_tlv(typ, s);
}

/// Read a NonNegativeInteger value.
fn read_nni(v: &[u8]) -> Result<u64, WireError> {
    if !matches!(v.len(), 1 | 2 | 4 | 8) {
        return Err(WireError::Malformed(
            "a NonNegativeInteger is 1, 2, 4 or 8 octets",
        ));
    }
    Ok(v.iter().fold(0, |n, &b| n << 8 | u64::from(b)))
}

/// Read the value of a Name.
fn read_name(value: Bytes) -> Result<Name, WireError> {
    Name::decode(value)
        .map_err(|_| WireError::Malformed("a name is a run of well-formed components"))
}

/// Read a fixed-size octet string.
fn read_array<const N: usize>(v: &[u8], what: &'static str) -> Result<[u8; N], WireError> {
    <[u8; N]>::try_from(v).map_err(|_| WireError::Malformed(what))
}

/// A TLV of type `typ` whose value is the components of `name` (a `Name` value).
fn write_name_as(w: &mut TlvWriter, typ: u64, name: &Name) {
    w.write_nested(typ, |w| {
        for c in name.components() {
            w.write_tlv(c.typ, &c.value);
        }
    });
}

/// What `slot` holds, or the refusal that names the missing field.
fn need<T>(slot: Option<T>, what: &'static str) -> Result<T, WireError> {
    slot.ok_or(WireError::Missing(what))
}

fn within(size: usize, max: usize, what: &'static str) -> Result<(), WireError> {
    if size > max {
        return Err(WireError::TooLarge { what, size, max });
    }
    Ok(())
}

/// A lifetime in seconds, an ask's or a session's: one outside [`LIFETIME_MIN`] to
/// [`LIFETIME_MAX`] is refused (the receiver counts it on its clock: an unbounded one is
/// arithmetic that overflows).
fn read_lifetime(v: &[u8]) -> Result<u64, WireError> {
    let seconds = read_nni(v)?;
    if !(LIFETIME_MIN..=LIFETIME_MAX).contains(&seconds) {
        return Err(WireError::Malformed("a lifetime is 60 to 3,600 seconds"));
    }
    Ok(seconds)
}

/// Take certificate `cert` into `chain` under the limits of a chain.
fn take_cert(
    chain: &mut Vec<Bytes>,
    octets: &mut usize,
    cert: Bytes,
    what: &'static str,
) -> Result<(), WireError> {
    *octets += cert.len();
    if chain.len() == CHAIN_MAX || *octets > CHAIN_OCTETS_MAX || cert.len() > CERT_MAX {
        return Err(WireError::TooLarge {
            what,
            size: *octets,
            max: CHAIN_OCTETS_MAX,
        });
    }
    chain.push(cert);
    Ok(())
}

// -- The ask -----------------------------------------------------------------------------------

/// What a receiver asks a sender for: the ApplicationParameters of
/// `/<D>/32=chan/<inst>/<digest>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ChanAsk {
    /// The collection.
    pub policy: Name,
    /// The mode.
    pub mode: ChannelMode,
    /// The asker's X25519 recipient key: the key the session's `K` is wrapped to.
    pub recipient: [u8; 32],
    /// The carrier kinds the asker can use; the stream is always among them.
    pub carriers: Vec<u8>,
    /// Seconds the asker wants.
    pub lifetime: u64,
    /// `Window` only: the first sequence still needed.
    pub since: Option<u64>,
    /// The asker holds no session of this channel (a first ask, or it let the session go): it is
    /// new to the sender's `HELLO`, names and replay, whatever the sender remembers of its
    /// device. A receiver that holds its session asks without it (a renewal).
    pub new: bool,
    /// The certificates of the asker's signer chain, leaf first, each a whole Data.
    pub chain: Vec<Bytes>,
}

impl ChanAsk {
    /// The `CHAN_ASK` TLV; refused if it is over [`ASK_MAX`] octets or carries more
    /// certificates than a chain has.
    pub(crate) fn encode(&self) -> Result<Bytes, WireError> {
        let (mut chain, mut octets) = (Vec::new(), 0);
        for cert in &self.chain {
            take_cert(
                &mut chain,
                &mut octets,
                cert.clone(),
                "the certificates an ask carries",
            )?;
        }
        let mut w = TlvWriter::new();
        w.write_nested(CHAN_ASK, |w| {
            write_name_as(w, ASK_SPACE, &self.policy);
            write_nni(w, ASK_MODE, self.mode.code());
            w.write_tlv(ASK_RECIPIENT, &self.recipient);
            w.write_tlv(ASK_CARRIERS, &self.carriers);
            write_nni(w, ASK_LIFETIME, self.lifetime);
            if let Some(since) = self.since {
                write_nni(w, ASK_SINCE, since);
            }
            if self.new {
                w.write_tlv(ASK_NEW, &[]);
            }
            for cert in &self.chain {
                w.write_tlv(ASKER_CERT, cert);
            }
        });
        let wire = w.finish();
        within(wire.len(), ASK_MAX, "a channel ask")?;
        Ok(wire)
    }

    /// Decode a `CHAN_ASK` TLV of at most [`ASK_MAX`] octets. The parse stops at the first
    /// certificate over the chain's limits.
    pub(crate) fn decode(content: Bytes) -> Result<ChanAsk, WireError> {
        within(content.len(), ASK_MAX, "a channel ask")?;
        let value = only(content, CHAN_ASK, "an ask is one CHAN_ASK TLV")?;
        let (mut policy, mut mode, mut recipient) = (None, None, None);
        let (mut carriers, mut lifetime, mut since, mut new) = (None, None, None, None);
        let (mut chain, mut octets) = (Vec::new(), 0);
        fields!(value, |v| {
            ASK_SPACE => once(&mut policy, read_name(v)?, "an ask's collection")?,
            ASK_MODE => once(&mut mode, ChannelMode::from_code(read_nni(&v)?)?, "an ask's mode")?,
            ASK_RECIPIENT => once(
                &mut recipient,
                read_array::<32>(&v, "an ask's recipient key is 32 octets")?,
                "an ask's recipient key",
            )?,
            ASK_CARRIERS => {
                if v.len() > CARRIERS_MAX {
                    return Err(WireError::TooMany {
                        what: "an ask's carriers",
                        count: v.len(),
                        max: CARRIERS_MAX,
                    });
                }
                if !v.contains(&carrier::STREAM) {
                    return Err(WireError::Malformed(
                        "an ask's carriers name 2 (the stream): checkpoints ride it",
                    ));
                }
                once(&mut carriers, v.to_vec(), "an ask's carriers")?
            },
            ASK_LIFETIME => once(&mut lifetime, read_lifetime(&v)?, "an ask's lifetime")?,
            ASK_SINCE => once(&mut since, read_nni(&v)?, "an ask's since")?,
            ASK_NEW => {
                if !v.is_empty() {
                    return Err(WireError::Malformed("an ask's no-session flag has no value"));
                }
                once(&mut new, true, "an ask's no-session flag")?;
            },
            ASKER_CERT => take_cert(&mut chain, &mut octets, v, "the certificates an ask carries")?,
        });
        Ok(ChanAsk {
            policy: need(policy, "an ask's collection")?,
            mode: need(mode, "an ask's mode")?,
            recipient: need(recipient, "an ask's recipient key")?,
            carriers: need(carriers, "an ask's carriers")?,
            lifetime: need(lifetime, "an ask's lifetime")?,
            since,
            new: new.is_some(),
            chain,
        })
    }
}

// -- The session -----------------------------------------------------------------------------

/// One name id a session binds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Bind {
    /// The id.
    pub id: u64,
    /// The name it stands for.
    pub name: Name,
}

/// What a `Window` channel replays to a late joiner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Window {
    /// Messages.
    pub messages: u64,
    /// Octets.
    pub bytes: u64,
    /// Milliseconds.
    pub ms: u64,
}

/// What a sender answers an ask with: the Content of the session Data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SessionRecord {
    /// The channel id.
    pub id: u64,
    /// The sender: `/<D>/32=chan/<inst>`.
    pub sender: Name,
    /// The collection.
    pub policy: Name,
    /// The mode.
    pub mode: ChannelMode,
    /// How many times the channel was re-keyed.
    pub key_epoch: u32,
    /// The key's id.
    pub key_id: [u8; 8],
    /// The ephemeral X25519 key (32 octets), then the sealed key.
    pub wrap: Bytes,
    /// The AEAD of the frames.
    pub aead: Aead,
    /// The Ed25519 public key the channel's checkpoints verify under.
    pub ckpt_key: [u8; 32],
    /// The kinds of the carriers on offer.
    pub carriers: Vec<u8>,
    /// The name ids bound so far.
    pub table: Vec<Bind>,
    /// The checkpoint period in milliseconds.
    pub ckpt_ms: u64,
    /// `Window` mode: what is replayed.
    pub window: Option<Window>,
    /// Seconds, from receipt.
    pub lifetime: u64,
    /// The largest frame on a datagram carrier.
    pub frame_max: u64,
    /// The next sequence the sender will use.
    pub seq: u64,
    /// The certificates of the sender's chain, leaf first, each a whole Data.
    pub certs: Vec<Bytes>,
}

/// The id of the channel on which `sender` emits in the collection `policy` in `mode` and whose
/// checkpoints are signed with `ckpt_key`: the first 8 octets of a hash of all four. So nobody can
/// give a channel of his own the id of another sender's, which everyone reads in the frames, and
/// keep that one from being heard.
pub(crate) fn channel_id(
    sender: &Name,
    policy: &Name,
    mode: ChannelMode,
    ckpt_key: &[u8; 32],
) -> u64 {
    let mut hash = Sha256::new();
    hash.update(b"ndn-channel/channel/1");
    hash.update(sender.encode_to_tlv());
    hash.update(policy.encode_to_tlv());
    hash.update([mode.code() as u8]);
    hash.update(ckpt_key);
    let hash: [u8; 32] = hash.finalize().into();
    let mut id = [0; 8];
    id.copy_from_slice(&hash[..8]);
    u64::from_be_bytes(id)
}

impl SessionRecord {
    /// The `CHAN_SESSION` TLV; refused if it is over [`SESSION_MAX`] octets.
    pub(crate) fn encode(&self) -> Result<Bytes, WireError> {
        let (mut chain, mut octets) = (Vec::new(), 0);
        for cert in &self.certs {
            take_cert(
                &mut chain,
                &mut octets,
                cert.clone(),
                "the certificates a session carries",
            )?;
        }
        if self.table.len() > TABLE_BINDS_MAX {
            return Err(WireError::TooMany {
                what: "a session's name table",
                count: self.table.len(),
                max: TABLE_BINDS_MAX,
            });
        }
        let mut w = TlvWriter::new();
        w.write_nested(CHAN_SESSION, |w| {
            w.write_tlv(S_ID, &self.id.to_be_bytes());
            write_name_as(w, S_SENDER, &self.sender);
            write_name_as(w, S_SPACE, &self.policy);
            write_nni(w, S_MODE, self.mode.code());
            write_nni(w, S_KEY_EPOCH, u64::from(self.key_epoch));
            w.write_tlv(S_KEY_ID, &self.key_id);
            w.write_tlv(S_WRAP, &self.wrap);
            write_nni(w, S_AEAD, u64::from(self.aead.code()));
            w.write_tlv(S_CKPT_KEY, &self.ckpt_key);
            for kind in &self.carriers {
                w.write_tlv(S_CARRIER, &[*kind]);
            }
            if !self.table.is_empty() {
                w.write_nested(S_TABLE, |w| {
                    for bind in &self.table {
                        w.write_nested(S_BIND, |w| {
                            write_nni(w, B_ID, bind.id);
                            write_name_as(w, B_NAME, &bind.name);
                        });
                    }
                });
            }
            write_nni(w, S_CKPT_MS, self.ckpt_ms);
            if let Some(window) = &self.window {
                w.write_nested(S_WINDOW, |w| {
                    write_nni(w, W_MESSAGES, window.messages);
                    write_nni(w, W_BYTES, window.bytes);
                    write_nni(w, W_MS, window.ms);
                });
            }
            write_nni(w, S_LIFETIME, self.lifetime);
            write_nni(w, S_FRAME_MAX, self.frame_max);
            write_nni(w, S_SEQ, self.seq);
            for cert in &self.certs {
                w.write_tlv(S_CERT, cert);
            }
        });
        let wire = w.finish();
        within(wire.len(), SESSION_MAX, "a channel session")?;
        Ok(wire)
    }

    /// Decode a `CHAN_SESSION` TLV of at most [`SESSION_MAX`] octets.
    pub(crate) fn decode(content: Bytes) -> Result<SessionRecord, WireError> {
        within(content.len(), SESSION_MAX, "a channel session")?;
        let value = only(content, CHAN_SESSION, "a session is one CHAN_SESSION TLV")?;
        let (mut id, mut sender, mut policy, mut mode) = (None, None, None, None);
        let (mut key_epoch, mut key_id, mut wrap, mut aead) = (None, None, None, None);
        let (mut ckpt_key, mut carriers) = (None, Vec::new());
        let (mut table, mut ckpt_ms, mut window) = (None, None, None);
        let (mut lifetime, mut frame_max, mut seq) = (None, None, None);
        let (mut certs, mut octets) = (Vec::new(), 0);
        fields!(value, |v| {
            S_ID => once(&mut id, u64::from_be_bytes(read_array::<8>(&v, "a channel id is 8 octets")?), "a session's id")?,
            S_SENDER => once(&mut sender, read_name(v)?, "a session's sender")?,
            S_SPACE => once(&mut policy, read_name(v)?, "a session's collection")?,
            S_MODE => once(&mut mode, ChannelMode::from_code(read_nni(&v)?)?, "a session's mode")?,
            S_KEY_EPOCH => once(
                &mut key_epoch,
                u32::try_from(read_nni(&v)?)
                    .map_err(|_| WireError::Malformed("a key epoch is a 32-bit number"))?,
                "a session's key epoch",
            )?,
            S_KEY_ID => once(&mut key_id, read_array::<8>(&v, "a key id is 8 octets")?, "a session's key id")?,
            S_WRAP => once(&mut wrap, v, "a session's wrapped key")?,
            S_AEAD => once(
                &mut aead,
                u8::try_from(read_nni(&v)?)
                    .ok()
                    .and_then(Aead::from_code)
                    .ok_or(WireError::Malformed(
                        "a session's AEAD is 1 (AES-256-GCM) or 2 (ChaCha20-Poly1305)",
                    ))?,
                "a session's AEAD",
            )?,
            S_CKPT_KEY => once(
                &mut ckpt_key,
                read_array::<32>(&v, "a session's checkpoint key is 32 octets")?,
                "a session's checkpoint key",
            )?,
            S_CARRIER => {
                let Some(kind) = v.first() else {
                    return Err(WireError::Malformed("a carrier names its kind in its first octet"));
                };
                carriers.push(*kind)
            },
            S_TABLE => {
                within(v.len(), TABLE_OCTETS_MAX, "a session's name table")?;
                once(&mut table, read_table(v)?, "a session's name table")?
            },
            S_CKPT_MS => {
                let ms = read_nni(&v)?;
                if !(1..=CKPT_MS_MAX).contains(&ms) {
                    return Err(WireError::Malformed(
                        "a session's checkpoint period is 1 to 2,000 ms",
                    ));
                }
                once(&mut ckpt_ms, ms, "a session's checkpoint period")?
            },
            S_WINDOW => once(&mut window, read_window(v)?, "a session's window")?,
            S_LIFETIME => once(&mut lifetime, read_lifetime(&v)?, "a session's lifetime")?,
            S_FRAME_MAX => once(&mut frame_max, read_nni(&v)?, "a session's frame limit")?,
            S_SEQ => once(&mut seq, read_nni(&v)?, "a session's sequence")?,
            S_CERT => take_cert(&mut certs, &mut octets, v, "the certificates a session carries")?,
        });
        if carriers.is_empty() {
            return Err(WireError::Missing("a session's carriers"));
        }
        let record = SessionRecord {
            id: need(id, "a session's id")?,
            sender: need(sender, "a session's sender")?,
            policy: need(policy, "a session's collection")?,
            mode: need(mode, "a session's mode")?,
            key_epoch: need(key_epoch, "a session's key epoch")?,
            key_id: need(key_id, "a session's key id")?,
            wrap: need(wrap, "a session's wrapped key")?,
            aead: need(aead, "a session's AEAD")?,
            ckpt_key: need(ckpt_key, "a session's checkpoint key")?,
            carriers,
            table: table.unwrap_or_default(),
            ckpt_ms: need(ckpt_ms, "a session's checkpoint period")?,
            window,
            lifetime: need(lifetime, "a session's lifetime")?,
            frame_max: need(frame_max, "a session's frame limit")?,
            seq: need(seq, "a session's sequence")?,
            certs,
        };
        let SessionRecord {
            sender,
            policy,
            mode,
            ckpt_key,
            ..
        } = &record;
        if record.id != channel_id(sender, policy, *mode, ckpt_key) {
            return Err(WireError::Malformed(
                "a session's id is not that of its sender, collection, mode and checkpoint key",
            ));
        }
        Ok(record)
    }
}

fn read_table(value: Bytes) -> Result<Vec<Bind>, WireError> {
    let mut binds = Vec::new();
    each(value, |t, v| {
        if t != S_BIND {
            return Ok(false);
        }
        if binds.len() == TABLE_BINDS_MAX {
            return Err(WireError::TooMany {
                what: "a session's name table",
                count: binds.len() + 1,
                max: TABLE_BINDS_MAX,
            });
        }
        let (mut id, mut name) = (None, None);
        fields!(v, |b| {
            B_ID => once(&mut id, read_nni(&b)?, "a bind's id")?,
            B_NAME => once(&mut name, read_name(b)?, "a bind's name")?,
        });
        binds.push(Bind {
            id: need(id, "a bind's id")?,
            name: need(name, "a bind's name")?,
        });
        Ok(true)
    })?;
    Ok(binds)
}

fn read_window(value: Bytes) -> Result<Window, WireError> {
    let (mut messages, mut bytes, mut ms) = (None, None, None);
    fields!(value, |v| {
        W_MESSAGES => once(&mut messages, read_nni(&v)?, "a window's messages")?,
        W_BYTES => once(&mut bytes, read_nni(&v)?, "a window's octets")?,
        W_MS => once(&mut ms, read_nni(&v)?, "a window's milliseconds")?,
    });
    Ok(Window {
        messages: need(messages, "a window's messages")?,
        bytes: need(bytes, "a window's octets")?,
        ms: need(ms, "a window's milliseconds")?,
    })
}

// -- The refusal ---------------------------------------------------------------------------------

/// A signed refusal: what a sender answers a judged ask with when it declines for a reason of
/// its own policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RefusalRecord {
    /// Why, as a code.
    pub code: RefusalCode,
    /// Why, and what to do, in a sentence.
    pub text: String,
    /// Milliseconds before asking again is of use; 0 for never mind.
    pub retry_ms: u64,
}

impl RefusalRecord {
    /// The `CHAN_REFUSAL` TLV; the text is cut to [`TEXT_MAX`] octets at a character boundary.
    pub(crate) fn encode(&self) -> Bytes {
        let mut end = self.text.len().min(TEXT_MAX);
        while !self.text.is_char_boundary(end) {
            end -= 1;
        }
        let mut w = TlvWriter::new();
        w.write_nested(CHAN_REFUSAL, |w| {
            write_nni(w, R_CODE, self.code.code());
            w.write_tlv(R_TEXT, &self.text.as_bytes()[..end]);
            write_nni(w, R_RETRY, self.retry_ms);
        });
        w.finish()
    }

    /// Decode a `CHAN_REFUSAL` TLV.
    pub(crate) fn decode(content: Bytes) -> Result<RefusalRecord, WireError> {
        let value = only(content, CHAN_REFUSAL, "a refusal is one CHAN_REFUSAL TLV")?;
        let (mut code, mut text, mut retry) = (None, None, None);
        fields!(value, |v| {
            R_CODE => once(&mut code, RefusalCode::from_code(read_nni(&v)?)?, "a refusal's code")?,
            R_TEXT => {
                within(v.len(), TEXT_MAX, "a refusal's text")?;
                let s = String::from_utf8(v.to_vec())
                    .map_err(|_| WireError::Malformed("a refusal's text is UTF-8"))?;
                once(&mut text, s, "a refusal's text")?
            },
            R_RETRY => once(&mut retry, read_nni(&v)?, "a refusal's retry")?,
        });
        Ok(RefusalRecord {
            code: need(code, "a refusal's code")?,
            text: need(text, "a refusal's text")?,
            retry_ms: need(retry, "a refusal's retry")?,
        })
    }
}

/// The Content of a Data that answers an ask: a session or a refusal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    /// A session.
    Session(Box<SessionRecord>),
    /// A refusal.
    Refusal(RefusalRecord),
}

impl Answer {
    /// Decode the Content of an answering Data by the type of its one TLV.
    pub(crate) fn decode(content: Bytes) -> Result<Answer, WireError> {
        let mut r = TlvReader::new(content.clone());
        let (typ, _) = r.read_tlv().map_err(malformed_tlv)?;
        match typ {
            CHAN_SESSION => Ok(Answer::Session(Box::new(SessionRecord::decode(content)?))),
            CHAN_REFUSAL => Ok(Answer::Refusal(RefusalRecord::decode(content)?)),
            t if t % 2 == 1 => Err(WireError::UnknownCritical(t)),
            _ => Err(WireError::Malformed(
                "an answer to a channel ask is a CHAN_SESSION or a CHAN_REFUSAL",
            )),
        }
    }
}

// -- The announce -----------------------------------------------------------------------------

/// What goes into a collection's sync group. It is unsigned and decides nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Announce {
    /// "Who sends here?": nothing at all.
    Who,
    /// A sender and the modes it has channels in.
    Sender {
        /// `/<D>/32=chan/<inst>`.
        sender: Name,
        /// The modes, each once, at least one.
        modes: Vec<ChannelMode>,
    },
}

impl Announce {
    /// The `CHAN_ANNOUNCE` TLV: the sender, then each mode; or empty.
    pub(crate) fn encode(&self) -> Bytes {
        let mut w = TlvWriter::new();
        w.write_nested(CHAN_ANNOUNCE, |w| {
            if let Announce::Sender { sender, modes } = self {
                write_name_as(w, S_SENDER, sender);
                for mode in modes {
                    write_nni(w, ASK_MODE, mode.code());
                }
            }
        });
        w.finish()
    }

    /// Decode a `CHAN_ANNOUNCE` TLV of at most [`ANNOUNCE_MAX`] octets.
    pub(crate) fn decode(content: Bytes) -> Result<Announce, WireError> {
        within(content.len(), ANNOUNCE_MAX, "an announce")?;
        let value = only(
            content,
            CHAN_ANNOUNCE,
            "an announce is one CHAN_ANNOUNCE TLV",
        )?;
        let (mut sender, mut modes) = (None, Vec::new());
        fields!(value, |v| {
            S_SENDER => once(&mut sender, read_name(v)?, "an announce's sender")?,
            ASK_MODE => {
                let mode = ChannelMode::from_code(read_nni(&v)?)?;
                if modes.contains(&mode) {
                    return Err(WireError::Duplicate("an announce's mode"));
                }
                modes.push(mode)
            },
        });
        match (sender, modes.is_empty()) {
            (None, true) => Ok(Announce::Who),
            (Some(sender), false) => Ok(Announce::Sender { sender, modes }),
            (Some(_), true) => Err(WireError::Missing("an announce's modes")),
            (None, false) => Err(WireError::Missing("an announce's sender")),
        }
    }
}

#[cfg(test)]
#[path = "wire_tests.rs"]
pub(crate) mod tests;

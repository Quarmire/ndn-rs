//! The pairing records (SHAPES-R2R3 §2.3, §4): the Content of the CA's Data
//! `/<ns>/CA/32=hint/<T>`, signed by the CA key ([`sign_record`]).
//!
//! ```text
//! PairHint = PAIR_HINT { PairUntil PairRole PairMode [PairDevice] PairContext PairCaCert [LinkHint]
//!                        [PairLineage] }
//! PairGone = PAIR_GONE { PairGoneReason PairContext PairCaCert }
//! ```
//!
//! The TLV-TYPEs are ndn-namespace's block 0x0840–0x085F (`docs/specs/README.md`). Odd numbers
//! are critical, even ones skippable: a reader refuses a record carrying an odd field it does not
//! know and passes over an even one; a field twice, a missing required field, a value out of its
//! table, a record of another type or octets after the record are refused. What a reader writes
//! back for what it read is the canonical form: the fields in the order above, an unknown even
//! field dropped.

use std::time::Duration;

use bytes::Bytes;
use ndn_cert::Role;
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Data, Name, NameComponent, decode_nni};
use ndn_pair_code::LinkHint;
use ndn_security::{Signer, TrustError};
use ndn_tlv::{TlvReader, TlvWriter};

/// TLV-TYPE numbers.
pub mod tlv {
    /// A code's record while it is open.
    pub const PAIR_HINT: u64 = 0x0841;
    /// A code's record once it is spent: used, withdrawn or expired.
    pub const PAIR_GONE: u64 = 0x0843;
    /// The code's expiry `U`, Unix seconds (NonNegativeInteger).
    pub const PAIR_UNTIL: u64 = 0x0845;
    /// The role the code enrols: 1 member, 2 guest, 3 node.
    pub const PAIR_ROLE: u64 = 0x0847;
    /// What the joiner runs: 1 token, 2 token then approval.
    pub const PAIR_MODE: u64 = 0x0849;
    /// The namespace's newest trust-context Data, byte for byte.
    pub const PAIR_CONTEXT: u64 = 0x084B;
    /// The CA's certificate Data.
    pub const PAIR_CA_CERT: u64 = 0x084D;
    /// Why the code is spent: 1 used, 2 withdrawn, 3 expired.
    pub const PAIR_GONE_REASON: u64 = 0x084F;
    /// The suggested device name: a NameComponent's value (even: skippable).
    pub const PAIR_DEVICE: u64 = 0x0850;
    /// The CA device's own link hint: the value of invite.md's `LinkHint` 0x0478 (`LinkKey`
    /// 0x05B0, `LinkCandidate` 0x05B2) (even: skippable).
    pub const LINK_HINT: u64 = 0x0852;
    /// The shortest lineage of a self-certifying namespace up to `PairContext`
    /// (`ndn_cert::shortest_lineage`): trust-context Data, whole, oldest first, version 1
    /// first; absent for a namespace of another kind, or at version 1 (even: skippable).
    pub const PAIR_LINEAGE: u64 = 0x0854;
}

/// Why a record was refused, in words for a log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairWireError(pub String);

impl std::fmt::Display for PairWireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "not a pairing record: {}", self.0)
    }
}

impl std::error::Error for PairWireError {}

fn bad(what: impl Into<String>) -> PairWireError {
    PairWireError(what.into())
}

/// The role a code enrols. A code never offers admin: it has no number here. A node code is
/// made only where the context confirms node like every code (pairing.md §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PairRole {
    /// One of the person's own devices.
    Member,
    /// A friend's device, short-lived.
    Guest,
    /// The person's own always-on box, which relays for their devices once approved.
    Node,
}

impl PairRole {
    /// Its number on the wire.
    pub fn code(self) -> u64 {
        match self {
            PairRole::Member => 1,
            PairRole::Guest => 2,
            PairRole::Node => 3,
        }
    }

    /// The role a number names; `None` for any other.
    pub fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(PairRole::Member),
            2 => Some(PairRole::Guest),
            3 => Some(PairRole::Node),
            _ => None,
        }
    }

    /// The namespace role it is.
    pub fn role(self) -> Role {
        match self {
            PairRole::Member => Role::Member,
            PairRole::Guest => Role::Guest,
            PairRole::Node => Role::Node,
        }
    }

    /// The pairing role of a namespace role; `None` for `Admin` (approval invite only) and
    /// `Service` (headless single-use token or PION IoT enrollment, never 6-digit human pairing).
    pub fn from_role(role: Role) -> Option<Self> {
        match role {
            Role::Member => Some(PairRole::Member),
            Role::Guest => Some(PairRole::Guest),
            Role::Node => Some(PairRole::Node),
            Role::Admin | Role::Service => None,
        }
    }
}

/// What the joiner runs with the enrolment token (SHAPES-R2R3 §2.4). The CA writes what the
/// namespace's trust context asks (`EnrollmentHint`); every pairing is `TokenThenApproval` when
/// it puts `member` in the approval roles with requires-invite (§7 Q1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PairMode {
    /// NEW, then CHALLENGE `token` with `K`.
    Token,
    /// A `device-approval` request that redeems `K` when opened; the person compares the
    /// verification code and approves at the CA's device.
    TokenThenApproval,
}

impl PairMode {
    /// Its number on the wire.
    pub fn code(self) -> u64 {
        match self {
            PairMode::Token => 1,
            PairMode::TokenThenApproval => 2,
        }
    }

    /// The mode a number names; `None` for any other.
    pub fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(PairMode::Token),
            2 => Some(PairMode::TokenThenApproval),
            _ => None,
        }
    }

    /// Its name as the CA's invite record keeps it (`ndn_cert::InvitePairing::mode`).
    pub fn as_str(self) -> &'static str {
        match self {
            PairMode::Token => "token",
            PairMode::TokenThenApproval => "token-then-approval",
        }
    }

    /// The mode a stored name names; `None` for any other.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "token" => Some(PairMode::Token),
            "token-then-approval" => Some(PairMode::TokenThenApproval),
            _ => None,
        }
    }
}

/// Why a code is spent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PairGoneReason {
    /// Its token was redeemed.
    Used,
    /// Withdrawn on the CA's device.
    Withdrawn,
    /// Its expiry `U` passed.
    Expired,
}

impl PairGoneReason {
    /// Its number on the wire.
    pub fn code(self) -> u64 {
        match self {
            PairGoneReason::Used => 1,
            PairGoneReason::Withdrawn => 2,
            PairGoneReason::Expired => 3,
        }
    }

    /// The reason a number names; `None` for any other.
    pub fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(PairGoneReason::Used),
            2 => Some(PairGoneReason::Withdrawn),
            3 => Some(PairGoneReason::Expired),
            _ => None,
        }
    }
}

/// An open code's record: what the joiner verifies and adopts before it enrols (SHAPES-R2R3
/// §2.3). It carries no token: `K` is derived from the code on both sides.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairHint {
    /// The code's expiry `U`, Unix seconds; the same `U` ends the enrolment token.
    pub until: u64,
    /// The role the code enrols.
    pub role: PairRole,
    /// What the joiner runs.
    pub mode: PairMode,
    /// The device name the CA's person suggested, a generic component (`phone`).
    pub device: Option<NameComponent>,
    /// The namespace's newest trust-context Data, byte for byte.
    pub context: Bytes,
    /// The CA's certificate Data.
    pub ca_cert: Bytes,
    /// The CA device's own candidates for a later direct path, and the key a first contact at
    /// its own address is judged by (a code made on its own network).
    pub link: Option<LinkHint>,
    /// The shortest lineage of a self-certifying namespace up to `context` (trust-context
    /// Data, whole, oldest first, version 1 first): what checks `context` against the
    /// namespace's name with no network (`ndn_cert::adopt_introduced`). Empty for a namespace
    /// of another kind, or at version 1.
    pub lineage: Vec<Bytes>,
}

/// A spent code's record, signed as the hint is. It carries the same context a hint would, so
/// the joiner judges its CA certificate against the code's anchor (checks 2–4 in full) before it
/// reports the reason as a fact the CA signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairGone {
    /// Why it is spent.
    pub reason: PairGoneReason,
    /// The namespace's newest trust-context Data, byte for byte.
    pub context: Bytes,
    /// The CA's certificate Data.
    pub ca_cert: Bytes,
}

/// A pairing record: the Content of `/<ns>/CA/32=hint/<T>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PairRecord {
    /// The code is open.
    Hint(PairHint),
    /// The code is spent.
    Gone(PairGone),
}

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

fn read_nni(v: &[u8], what: &str) -> Result<u64, PairWireError> {
    decode_nni(v).map_err(|_| bad(format!("{what} is not a NonNegativeInteger")))
}

/// A field that holds one Data, whole.
fn read_data(v: Bytes, what: &str) -> Result<Bytes, PairWireError> {
    Data::decode(v.clone()).map_err(|e| bad(format!("{what} is not a Data: {e}")))?;
    Ok(v)
}

/// `PairLineage`'s value: one or more Data, whole.
fn read_lineage(v: Bytes) -> Result<Vec<Bytes>, PairWireError> {
    if v.is_empty() {
        return Err(bad("PairLineage is empty"));
    }
    let mut r = TlvReader::new(v.clone());
    let mut lineage = Vec::new();
    while !r.is_empty() {
        let start = r.position();
        r.read_tlv()
            .map_err(|e| bad(format!("PairLineage: bad TLV: {e:?}")))?;
        lineage.push(read_data(v.slice(start..r.position()), "PairLineage")?);
    }
    Ok(lineage)
}

/// Keep `value` in `slot`, refusing a second one.
fn once<T>(slot: &mut Option<T>, value: T, what: &str) -> Result<(), PairWireError> {
    if slot.replace(value).is_some() {
        return Err(bad(format!("{what} appears twice")));
    }
    Ok(())
}

/// Hand each TLV of `value` to `f`, which says whether it knew the type; pass over an unknown
/// even type and refuse an unknown odd one.
fn each(
    value: Bytes,
    mut f: impl FnMut(u64, Bytes) -> Result<bool, PairWireError>,
) -> Result<(), PairWireError> {
    let mut r = TlvReader::new(value);
    while !r.is_empty() {
        let (typ, v) = r.read_tlv().map_err(|e| bad(format!("bad TLV: {e:?}")))?;
        if !f(typ, v)? && typ % 2 == 1 {
            return Err(bad(format!("unknown critical field {typ:#06x}")));
        }
    }
    Ok(())
}

impl PairRecord {
    /// Its TLV-TYPE: [`tlv::PAIR_HINT`] or [`tlv::PAIR_GONE`].
    pub fn record_type(&self) -> u64 {
        match self {
            PairRecord::Hint(_) => tlv::PAIR_HINT,
            PairRecord::Gone(_) => tlv::PAIR_GONE,
        }
    }

    /// Its TLV, in the canonical form.
    pub fn encode(&self) -> Bytes {
        let mut w = TlvWriter::new();
        match self {
            PairRecord::Hint(h) => w.write_nested(tlv::PAIR_HINT, |w| {
                write_nni(w, tlv::PAIR_UNTIL, h.until);
                write_nni(w, tlv::PAIR_ROLE, h.role.code());
                write_nni(w, tlv::PAIR_MODE, h.mode.code());
                if let Some(device) = &h.device {
                    w.write_tlv(tlv::PAIR_DEVICE, &device.value);
                }
                w.write_tlv(tlv::PAIR_CONTEXT, &h.context);
                w.write_tlv(tlv::PAIR_CA_CERT, &h.ca_cert);
                if let Some(link) = &h.link {
                    w.write_tlv(tlv::LINK_HINT, &link.encode());
                }
                if !h.lineage.is_empty() {
                    w.write_tlv(tlv::PAIR_LINEAGE, &h.lineage.concat());
                }
            }),
            PairRecord::Gone(g) => w.write_nested(tlv::PAIR_GONE, |w| {
                write_nni(w, tlv::PAIR_GONE_REASON, g.reason.code());
                w.write_tlv(tlv::PAIR_CONTEXT, &g.context);
                w.write_tlv(tlv::PAIR_CA_CERT, &g.ca_cert);
            }),
        }
        w.finish()
    }

    /// Read a record that fills `content` exactly. A `LinkHint` that does not read is passed
    /// over (it only helps reach; ndn-invite reads it with loopback and link-local candidates
    /// kept, the joiner's policy judges them).
    pub fn decode(content: Bytes) -> Result<Self, PairWireError> {
        let mut r = TlvReader::new(content);
        let (typ, value) = r.read_tlv().map_err(|e| bad(format!("bad TLV: {e:?}")))?;
        if !r.is_empty() {
            return Err(bad("octets follow the record"));
        }
        match typ {
            tlv::PAIR_HINT => {
                let (mut until, mut role, mut mode, mut device) = (None, None, None, None);
                let (mut context, mut ca_cert, mut link, mut lineage) = (None, None, None, None);
                each(value, |t, v| {
                    match t {
                        tlv::PAIR_UNTIL => {
                            once(&mut until, read_nni(&v, "PairUntil")?, "PairUntil")?
                        }
                        tlv::PAIR_ROLE => {
                            let r = PairRole::from_code(read_nni(&v, "PairRole")?).ok_or_else(
                                || bad("PairRole is not member (1), guest (2) or node (3)"),
                            )?;
                            once(&mut role, r, "PairRole")?;
                        }
                        tlv::PAIR_MODE => {
                            let m = PairMode::from_code(read_nni(&v, "PairMode")?).ok_or_else(
                                || bad("PairMode is neither token (1) nor token then approval (2)"),
                            )?;
                            once(&mut mode, m, "PairMode")?;
                        }
                        tlv::PAIR_DEVICE => {
                            if v.is_empty() {
                                return Err(bad("PairDevice is empty"));
                            }
                            once(&mut device, NameComponent::generic(v), "PairDevice")?;
                        }
                        tlv::PAIR_CONTEXT => {
                            once(&mut context, read_data(v, "PairContext")?, "PairContext")?
                        }
                        tlv::PAIR_CA_CERT => {
                            once(&mut ca_cert, read_data(v, "PairCaCert")?, "PairCaCert")?
                        }
                        tlv::LINK_HINT => {
                            once(&mut link, LinkHint::decode(&v, true).ok(), "LinkHint")?
                        }
                        tlv::PAIR_LINEAGE => once(&mut lineage, read_lineage(v)?, "PairLineage")?,
                        _ => return Ok(false),
                    }
                    Ok(true)
                })?;
                Ok(PairRecord::Hint(PairHint {
                    until: until.ok_or_else(|| bad("a PairHint names its expiry"))?,
                    role: role.ok_or_else(|| bad("a PairHint names its role"))?,
                    mode: mode.ok_or_else(|| bad("a PairHint names its mode"))?,
                    device,
                    context: context.ok_or_else(|| bad("a PairHint carries the trust context"))?,
                    ca_cert: ca_cert.ok_or_else(|| bad("a PairHint carries the CA certificate"))?,
                    link: link.flatten(),
                    lineage: lineage.unwrap_or_default(),
                }))
            }
            tlv::PAIR_GONE => {
                let (mut reason, mut context, mut ca_cert) = (None, None, None);
                each(value, |t, v| {
                    match t {
                        tlv::PAIR_GONE_REASON => {
                            let g = PairGoneReason::from_code(read_nni(&v, "PairGoneReason")?)
                                .ok_or_else(|| {
                                    bad("PairGoneReason is not used (1), withdrawn (2) or expired (3)")
                                })?;
                            once(&mut reason, g, "PairGoneReason")?;
                        }
                        tlv::PAIR_CONTEXT => {
                            once(&mut context, read_data(v, "PairContext")?, "PairContext")?
                        }
                        tlv::PAIR_CA_CERT => {
                            once(&mut ca_cert, read_data(v, "PairCaCert")?, "PairCaCert")?
                        }
                        _ => return Ok(false),
                    }
                    Ok(true)
                })?;
                Ok(PairRecord::Gone(PairGone {
                    reason: reason.ok_or_else(|| bad("a PairGone names its reason"))?,
                    context: context.ok_or_else(|| bad("a PairGone carries the trust context"))?,
                    ca_cert: ca_cert.ok_or_else(|| bad("a PairGone carries the CA certificate"))?,
                }))
            }
            other => Err(bad(format!(
                "{other:#06x} is neither a PairHint nor a PairGone"
            ))),
        }
    }
}

/// The CA's signed Data `name` holding `record`: FreshnessPeriod 0 (a cache never answers for
/// the CA), signed by `signer`, the CA key, its KeyLocator the certificate's name when the
/// signer has one, else the key's.
pub async fn sign_record(
    name: Name,
    record: &PairRecord,
    signer: &dyn Signer,
) -> Result<Bytes, TrustError> {
    let key_locator = signer.cert_name().unwrap_or(signer.key_name()).clone();
    DataBuilder::new(name, &record.encode())
        .freshness(Duration::ZERO)
        .sign_fallible(signer.sig_type(), Some(&key_locator), |region| {
            let region = region.to_vec();
            async move { signer.sign(&region).await }
        })
        .await
}

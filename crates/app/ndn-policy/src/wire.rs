//! The `POLICY` wire (0x08AF, 0x08B1–0x08BF; `docs/specs/policy.md`, Wire): a `pol`
//! version's whole value. Fields in the table's order (not type-number order): `P_SCOPE`,
//! `P_WRITER`, `P_ACL`, `P_REMOVE` (each with its `CUT`s), `P_READMIT`, `P_KEEP`,
//! `P_CHECKPOINT`. Unknown even fields are skipped and kept; unknown odd ones and roles are
//! `Upgrade` 32; anything else broken is `FixRequest` 36, and a readmit naming no entry of
//! its version `FixRequest` 41.

use bytes::Bytes;
use ndn_object::VersionName;
use ndn_packet::{Name, NameComponent, tlv_type};
use ndn_refusal::Refused;
use ndn_signer::StreamKey;
use ndn_tlv::writer::tlv_size;
use ndn_tlv::{TlvReader, TlvWriter};

use crate::refusal::{malformed, readmit_unnamed, upgrade};

/// `P_CHECKPOINT`: revoked key digest 32 ‖ `bound` u64 (ms).
pub const P_CHECKPOINT: u64 = 0x08AF;
/// `POLICY`: a `pol` version's whole value.
pub const POLICY: u64 = 0x08B1;
/// `P_SCOPE`: an oid prefix (Name TLV-VALUE), or empty for every oid.
pub const P_SCOPE: u64 = 0x08B3;
/// `P_WRITER`: person Name TLV ‖ role u8 (2).
pub const P_WRITER: u64 = 0x08B5;
/// `P_ACL`: an `acl` version Name (TLV-VALUE).
pub const P_ACL: u64 = 0x08B7;
/// `P_REMOVE`: person Name TLV ‖ rid 16 ‖ 0–64 `CUT`.
pub const P_REMOVE: u64 = 0x08B9;
/// `P_READMIT`: person Name TLV ‖ rid 16 ‖ 0–256 `FROM` (digest 32 ‖ lane u16 ‖ wseq u64).
pub const P_READMIT: u64 = 0x08BB;
/// `P_KEEP`: k u8 ‖ proof validity s u32 ‖ flags u8.
pub const P_KEEP: u64 = 0x08BD;
/// `CUT`: key digest 32 ‖ lane u16 ‖ runs u16 × (from ‖ to) ‖ tips u16 × (wseq ‖ digest ‖ Name).
pub const CUT: u64 = 0x08BF;

/// The most octets of a `POLICY` TLV-VALUE.
pub const POLICY_MAX: usize = 1 << 20;
/// The most octets of a `POLICY` TLV-VALUE without its `P_CHECKPOINT` fields.
pub const POLICY_CORE_MAX: usize = POLICY_MAX - 1024;
/// Bounds per version.
pub const SCOPES_MAX: usize = 64;
pub const WRITERS_MAX: usize = 1024;
pub const REMOVES_MAX: usize = 256;
pub const READMITS_MAX: usize = 256;
pub const CUTS_MAX: usize = 64;
pub const FROM_MAX: usize = 256;
pub const CHECKPOINTS_MAX: usize = 16;
pub const RUNS_MAX: usize = 1024;
pub const TIPS_MAX: usize = 256;
/// The only role a `P_WRITER` carries.
pub const ROLE_WRITER: u8 = 2;

/// A policy: (owner `O`, `pid` = `ObjectRoot` ‖ readable components). Every `pol` version
/// under `/<O>/32=pol/<pid>` belongs to it (D3.3).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PolicyId {
    pub owner: Name,
    pub pid: Name,
}

impl PolicyId {
    /// The policy a `pol` version belongs to.
    pub fn of(v: &VersionName) -> PolicyId {
        PolicyId {
            owner: v.writer(),
            pid: v.pid(),
        }
    }

    /// `/<O>/32=pol/<pid>`: the name of what it governs, a collection's.
    pub fn prefix(&self) -> Name {
        let word = NameComponent::keyword(Bytes::from_static(b"pol"));
        let c = self.owner.components().iter().cloned();
        let c = c.chain([word]).chain(self.pid.components().iter().cloned());
        Name::from_components(c)
    }

    /// The policy whose [`prefix`](Self::prefix) is `name`.
    pub fn of_prefix(name: &Name) -> Option<PolicyId> {
        let word = NameComponent::keyword(Bytes::from_static(b"pol"));
        let c = name.components();
        let at = c.iter().position(|x| *x == word)?;
        let part = |of: &[NameComponent]| {
            (!of.is_empty()).then(|| Name::from_components(of.iter().cloned()))
        };
        Some(PolicyId {
            owner: part(&c[..at])?,
            pid: part(&c[at + 1..])?,
        })
    }
}

/// A cut tip: the version at `wseq` of the cut's stream, by Name and signed-region digest.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Tip {
    pub wseq: u64,
    pub name: Name,
    pub signed_digest: [u8; 32],
}

/// What one stream keeps (C1): positions in `runs` reached from a tip.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Cut {
    pub stream: StreamKey,
    pub runs: Vec<(u64, u64)>,
    pub tips: Vec<Tip>,
}

/// A removal entry: the person, the removal's id, and what of theirs stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Removal {
    pub person: Name,
    pub rid: [u8; 16],
    pub cuts: Vec<Cut>,
}

/// A stream position from which a readmit lifts its entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FromPos {
    pub key_digest: [u8; 32],
    pub lane: u16,
    pub wseq: u64,
}

/// A re-admission: lifts the entry (person, rid) of its own version from `from` (S3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Readmit {
    pub person: Name,
    pub rid: [u8; 16],
    pub from: Vec<FromPos>,
}

/// `P_KEEP` (decoded now; used at stage 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Keep {
    pub k: u8,
    pub validity_s: u32,
    pub disposable: bool,
}

/// One revoked key a checkpoint restates for (D3.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Checkpoint {
    pub key_digest: [u8; 32],
    pub bound_ms: u64,
}

/// An unknown even field, kept after the known fields of slot `after` (0 `P_SCOPE` … 6
/// `P_CHECKPOINT`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unknown {
    pub after: u8,
    pub typ: u64,
    pub value: Bytes,
}

/// A decoded `POLICY`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicyBody {
    pub scope: Vec<Name>,
    pub writers: Vec<Name>,
    pub acl: Option<Name>,
    pub removes: Vec<Removal>,
    pub readmits: Vec<Readmit>,
    pub keep: Option<Keep>,
    pub checkpoints: Vec<Checkpoint>,
    pub unknown: Vec<Unknown>,
}

/// Whether `n` is a list-version Name of `owner`: `/<owner>/32=acl/<lid>/162=<vd>`, no
/// readable component (D4.2; `P_ACL` at admission and J1 step 2).
pub(crate) fn list_of(n: &Name, owner: &Name) -> bool {
    VersionName::parse(n.clone())
        .is_ok_and(|a| a.keyword() == b"acl" && a.readable().is_empty() && a.writer() == *owner)
}

fn name_value(n: &Name) -> Vec<u8> {
    let mut w = TlvWriter::new();
    for c in n.components() {
        w.write_tlv(c.typ, &c.value);
    }
    w.finish().to_vec()
}

fn tlv_err(e: impl std::fmt::Debug) -> Refused {
    malformed(format_args!("the POLICY is not well-formed TLV ({e:?})"))
}

fn read_name_tlv(r: &mut TlvReader, what: &str) -> Result<Name, Refused> {
    let (t, v) = r.read_tlv().map_err(tlv_err)?;
    if t != tlv_type::NAME {
        return Err(malformed(format_args!("{what} does not begin with a Name")));
    }
    Name::decode(v).map_err(|_| malformed(format_args!("{what} is not a Name")))
}

fn take<const N: usize>(r: &mut TlvReader, what: &str) -> Result<[u8; N], Refused> {
    let b = r
        .read_bytes(N)
        .map_err(|_| malformed(format_args!("{what} is cut short")))?;
    let mut a = [0u8; N];
    a.copy_from_slice(&b);
    Ok(a)
}

fn u16_of(r: &mut TlvReader, what: &str) -> Result<u16, Refused> {
    Ok(u16::from_be_bytes(take::<2>(r, what)?))
}

fn u64_of(r: &mut TlvReader, what: &str) -> Result<u64, Refused> {
    Ok(u64::from_be_bytes(take::<8>(r, what)?))
}

impl Cut {
    fn encode_value(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(38 + self.runs.len() * 16 + self.tips.len() * 80);
        v.extend_from_slice(&self.stream.key_digest);
        v.extend_from_slice(&self.stream.lane.to_be_bytes());
        v.extend_from_slice(&(self.runs.len() as u16).to_be_bytes());
        for (a, b) in &self.runs {
            v.extend_from_slice(&a.to_be_bytes());
            v.extend_from_slice(&b.to_be_bytes());
        }
        v.extend_from_slice(&(self.tips.len() as u16).to_be_bytes());
        for t in &self.tips {
            v.extend_from_slice(&t.wseq.to_be_bytes());
            v.extend_from_slice(&t.signed_digest);
            v.extend_from_slice(&t.name.encode_to_tlv());
        }
        v
    }

    /// The octets this cut takes as a `CUT` TLV.
    pub fn wire_len(&self) -> usize {
        let v = 38
            + self.runs.len() * 16
            + self
                .tips
                .iter()
                .map(|t| 40 + t.name.encode_to_tlv().len())
                .sum::<usize>();
        tlv_size(CUT, v)
    }

    fn decode_value(v: Bytes, pid: &Name) -> Result<Cut, Refused> {
        let mut r = TlvReader::new(v);
        let key_digest = take::<32>(&mut r, "CUT")?;
        let lane = u16_of(&mut r, "CUT")?;
        let nruns = usize::from(u16_of(&mut r, "CUT")?);
        if nruns > RUNS_MAX {
            return Err(malformed(format_args!(
                "a CUT has {nruns} runs, over {RUNS_MAX}"
            )));
        }
        let mut runs = Vec::with_capacity(nruns);
        for _ in 0..nruns {
            let a = u64_of(&mut r, "CUT run")?;
            let b = u64_of(&mut r, "CUT run")?;
            if a < 1 || a > b || runs.last().is_some_and(|&(_, pb)| a <= pb) {
                return Err(malformed(
                    "a CUT's runs are not 1 ≤ from ≤ to, ascending and disjoint",
                ));
            }
            runs.push((a, b));
        }
        let ntips = usize::from(u16_of(&mut r, "CUT")?);
        if ntips > TIPS_MAX {
            return Err(malformed(format_args!(
                "a CUT has {ntips} tips, over {TIPS_MAX}"
            )));
        }
        let mut tips = Vec::with_capacity(ntips);
        for _ in 0..ntips {
            let wseq = u64_of(&mut r, "CUT tip")?;
            let signed_digest = take::<32>(&mut r, "CUT tip")?;
            let name = read_name_tlv(&mut r, "a CUT tip")?;
            if !runs.iter().any(|&(a, b)| (a..=b).contains(&wseq)) {
                return Err(malformed(format_args!(
                    "a CUT tip at {wseq} lies in no run"
                )));
            }
            tips.push(Tip {
                wseq,
                name,
                signed_digest,
            });
        }
        if !r.is_empty() {
            return Err(malformed("a CUT has trailing octets"));
        }
        Ok(Cut {
            stream: StreamKey {
                key_digest,
                pid: pid.clone(),
                lane,
            },
            runs,
            tips,
        })
    }
}

impl Removal {
    fn encode_value(&self) -> Vec<u8> {
        let mut w = TlvWriter::new();
        w.write_raw(&self.person.encode_to_tlv());
        w.write_raw(&self.rid);
        for c in &self.cuts {
            w.write_tlv(CUT, &c.encode_value());
        }
        w.finish().to_vec()
    }

    /// The octets this entry takes as a `P_REMOVE` TLV.
    pub fn wire_len(&self) -> usize {
        tlv_size(P_REMOVE, self.encode_value().len())
    }
}

impl Readmit {
    fn encode_value(&self) -> Vec<u8> {
        let mut v = self.person.encode_to_tlv().to_vec();
        v.extend_from_slice(&self.rid);
        for f in &self.from {
            v.extend_from_slice(&f.key_digest);
            v.extend_from_slice(&f.lane.to_be_bytes());
            v.extend_from_slice(&f.wseq.to_be_bytes());
        }
        v
    }
}

/// The slot of a known field (the table's order).
fn slot(t: u64) -> Option<u8> {
    Some(match t {
        P_SCOPE => 0,
        P_WRITER => 1,
        P_ACL => 2,
        P_REMOVE => 3,
        P_READMIT => 4,
        P_KEEP => 5,
        P_CHECKPOINT => 6,
        _ => return None,
    })
}

impl PolicyBody {
    /// The `POLICY` TLV, fields as given (`decode` says whether it is well-formed).
    pub fn encode(&self) -> Bytes {
        let mut w = TlvWriter::new();
        w.write_nested(POLICY, |w| {
            let unknown = |w: &mut TlvWriter, s: u8| {
                for u in self.unknown.iter().filter(|u| u.after == s) {
                    w.write_tlv(u.typ, &u.value);
                }
            };
            for s in &self.scope {
                w.write_tlv(P_SCOPE, &name_value(s));
            }
            unknown(w, 0);
            for p in &self.writers {
                let mut v = p.encode_to_tlv().to_vec();
                v.push(ROLE_WRITER);
                w.write_tlv(P_WRITER, &v);
            }
            unknown(w, 1);
            if let Some(a) = &self.acl {
                w.write_tlv(P_ACL, &name_value(a));
            }
            unknown(w, 2);
            for e in &self.removes {
                w.write_tlv(P_REMOVE, &e.encode_value());
            }
            unknown(w, 3);
            for e in &self.readmits {
                w.write_tlv(P_READMIT, &e.encode_value());
            }
            unknown(w, 4);
            if let Some(k) = &self.keep {
                let mut v = [0u8; 6];
                v[0] = k.k;
                v[1..5].copy_from_slice(&k.validity_s.to_be_bytes());
                v[5] = u8::from(k.disposable);
                w.write_tlv(P_KEEP, &v);
            }
            unknown(w, 5);
            for c in &self.checkpoints {
                let mut v = [0u8; 40];
                v[..32].copy_from_slice(&c.key_digest);
                v[32..].copy_from_slice(&c.bound_ms.to_be_bytes());
                w.write_tlv(P_CHECKPOINT, &v);
            }
            unknown(w, 6);
        });
        w.finish()
    }

    /// The `POLICY` TLV-VALUE length without the `P_CHECKPOINT` fields: the wire limit
    /// (A4) is [`POLICY_CORE_MAX`] on it.
    pub fn core_len(&self) -> usize {
        let wire = self.encode();
        let mut r = TlvReader::new(wire);
        let value = r.read_tlv().map(|(_, v)| v.len()).unwrap_or(usize::MAX);
        value - self.checkpoints.len() * tlv_size(P_CHECKPOINT, 40)
    }

    /// Decode and check a `POLICY` of the policy `p` (the wire table's rules).
    pub fn decode(wire: &Bytes, p: &PolicyId) -> Result<PolicyBody, Refused> {
        let mut outer = TlvReader::new(wire.clone());
        let (t, v) = outer.read_tlv().map_err(tlv_err)?;
        if t != POLICY || !outer.is_empty() {
            return Err(malformed("the value is not exactly one POLICY"));
        }
        if v.len() > POLICY_MAX {
            return Err(malformed(format_args!(
                "the POLICY is {} octets, over 1 MiB",
                v.len()
            )));
        }
        let total = v.len();
        let mut checkpoint_octets = 0usize;
        let mut b = PolicyBody::default();
        let mut r = TlvReader::new(v);
        let mut stage = 0u8;
        while !r.is_empty() {
            let (t, v) = r.read_tlv().map_err(tlv_err)?;
            let Some(s) = slot(t) else {
                if t % 2 == 1 {
                    return Err(upgrade(format_args!(
                        "the POLICY has the unknown critical field {t:#x}"
                    )));
                }
                b.unknown.push(Unknown {
                    after: stage,
                    typ: t,
                    value: v,
                });
                continue;
            };
            if s < stage {
                return Err(malformed(format_args!(
                    "field {t:#x} is out of the table's order"
                )));
            }
            stage = s;
            match t {
                P_SCOPE => {
                    let n = Name::decode(v).map_err(|_| malformed("a P_SCOPE is not a Name"))?;
                    let c = n.components();
                    if !c.is_empty()
                        && (c[0].typ != tlv_type::NAME_COMPONENT
                            || c[0].value.len() != 16
                            || c.iter().any(|c| c.typ != tlv_type::NAME_COMPONENT))
                    {
                        return Err(malformed(
                            "a P_SCOPE is not an oid prefix (a 16-octet root, then readable \
                             components)",
                        ));
                    }
                    b.scope.push(n);
                }
                P_WRITER => {
                    let mut r = TlvReader::new(v);
                    let who = read_name_tlv(&mut r, "a P_WRITER")?;
                    let [role] = take::<1>(&mut r, "a P_WRITER")?;
                    if !r.is_empty() {
                        return Err(malformed("a P_WRITER has trailing octets"));
                    }
                    if role != ROLE_WRITER {
                        return Err(upgrade(format_args!(
                            "a P_WRITER has the unknown role {role}"
                        )));
                    }
                    b.writers.push(who);
                }
                P_ACL => {
                    if b.acl.is_some() {
                        return Err(malformed("the POLICY has two P_ACL"));
                    }
                    let n = Name::decode(v).map_err(|_| malformed("P_ACL is not a Name"))?;
                    if !list_of(&n, &p.owner) {
                        return Err(malformed(format_args!(
                            "P_ACL {n} is not a list version /<O>/32=acl/<lid>/162=<vd> of the \
                             policy's owner {}",
                            p.owner
                        )));
                    }
                    b.acl = Some(n);
                }
                P_REMOVE => {
                    let mut r = TlvReader::new(v);
                    let person = read_name_tlv(&mut r, "a P_REMOVE")?;
                    let rid = take::<16>(&mut r, "a P_REMOVE")?;
                    let mut cuts = Vec::new();
                    while !r.is_empty() {
                        let (t, v) = r.read_tlv().map_err(tlv_err)?;
                        if t != CUT {
                            return Err(malformed(format_args!(
                                "a P_REMOVE holds the field {t:#x}, not a CUT"
                            )));
                        }
                        cuts.push(Cut::decode_value(v, &p.pid)?);
                        if cuts.len() > CUTS_MAX {
                            return Err(malformed(format_args!(
                                "a P_REMOVE has over {CUTS_MAX} cuts"
                            )));
                        }
                    }
                    b.removes.push(Removal { person, rid, cuts });
                }
                P_READMIT => {
                    let mut r = TlvReader::new(v);
                    let person = read_name_tlv(&mut r, "a P_READMIT")?;
                    let rid = take::<16>(&mut r, "a P_READMIT")?;
                    if !r.remaining().is_multiple_of(42) || r.remaining() / 42 > FROM_MAX {
                        return Err(malformed(format_args!(
                            "a P_READMIT's FROM list is not 0–{FROM_MAX} × 42 octets"
                        )));
                    }
                    let mut from = Vec::new();
                    while !r.is_empty() {
                        from.push(FromPos {
                            key_digest: take::<32>(&mut r, "FROM")?,
                            lane: u16_of(&mut r, "FROM")?,
                            wseq: u64_of(&mut r, "FROM")?,
                        });
                    }
                    b.readmits.push(Readmit { person, rid, from });
                }
                P_KEEP => {
                    if b.keep.is_some() || v.len() != 6 {
                        return Err(malformed("P_KEEP is not one field of 6 octets"));
                    }
                    let k = v[0];
                    if !(1..=8).contains(&k) || v[5] & !1 != 0 {
                        return Err(malformed(
                            "P_KEEP's k is outside 1–8 or a flag other than bit 0 is set",
                        ));
                    }
                    b.keep = Some(Keep {
                        k,
                        validity_s: u32::from_be_bytes([v[1], v[2], v[3], v[4]]),
                        disposable: v[5] & 1 == 1,
                    });
                }
                _ => {
                    if v.len() != 40 {
                        return Err(malformed("a P_CHECKPOINT is not 40 octets"));
                    }
                    checkpoint_octets += tlv_size(P_CHECKPOINT, 40);
                    let mut key_digest = [0u8; 32];
                    key_digest.copy_from_slice(&v[..32]);
                    b.checkpoints.push(Checkpoint {
                        key_digest,
                        bound_ms: u64::from_be_bytes(v[32..].try_into().unwrap_or_default()),
                    });
                }
            }
        }
        if total - checkpoint_octets > POLICY_CORE_MAX {
            return Err(malformed(format_args!(
                "the POLICY is {} octets without its P_CHECKPOINT fields, over 1 MiB − 1,024",
                total - checkpoint_octets
            )));
        }
        b.check(p)?;
        Ok(b)
    }

    /// The counts, orders and owner rules of the wire table.
    fn check(&self, p: &PolicyId) -> Result<(), Refused> {
        let counts = [
            (self.scope.len(), 1, SCOPES_MAX, "P_SCOPE"),
            (self.writers.len(), 0, WRITERS_MAX, "P_WRITER"),
            (self.removes.len(), 0, REMOVES_MAX, "P_REMOVE"),
            (self.readmits.len(), 0, READMITS_MAX, "P_READMIT"),
            (self.checkpoints.len(), 0, CHECKPOINTS_MAX, "P_CHECKPOINT"),
        ];
        for (n, lo, hi, what) in counts {
            if !(lo..=hi).contains(&n) {
                return Err(malformed(format_args!(
                    "{n} {what} fields, outside {lo}–{hi}"
                )));
            }
        }
        if !self.writers.windows(2).all(|w| w[0] < w[1]) {
            return Err(malformed(
                "P_WRITER is not sorted by person without duplicates",
            ));
        }
        let entry = |e: &Removal| (e.person.clone(), e.rid);
        if !self.removes.windows(2).all(|w| entry(&w[0]) < entry(&w[1])) {
            return Err(malformed(
                "P_REMOVE is not sorted by (person, rid) without duplicates",
            ));
        }
        let readmit = |e: &Readmit| (e.person.clone(), e.rid);
        if !self
            .readmits
            .windows(2)
            .all(|w| readmit(&w[0]) < readmit(&w[1]))
        {
            return Err(malformed(
                "P_READMIT is not sorted by (person, rid) without duplicates",
            ));
        }
        if !self
            .checkpoints
            .windows(2)
            .all(|w| w[0].key_digest < w[1].key_digest)
        {
            return Err(malformed(
                "P_CHECKPOINT is not sorted by key without duplicates",
            ));
        }
        if self.writers.contains(&p.owner) || self.removes.iter().any(|e| e.person == p.owner) {
            return Err(malformed(format_args!(
                "the owner {} is listed in P_WRITER or P_REMOVE",
                p.owner
            )));
        }
        for r in &self.readmits {
            if !self
                .removes
                .iter()
                .any(|e| e.person == r.person && e.rid == r.rid)
            {
                return Err(readmit_unnamed(&r.person));
            }
        }
        for w in &self.writers {
            if self
                .removes
                .iter()
                .any(|e| &e.person == w && !self.lifts(e))
            {
                return Err(malformed(format_args!(
                    "the writer {w} has a removal entry this version does not lift"
                )));
            }
        }
        Ok(())
    }

    /// This version's readmit of `e`, if it carries one.
    pub fn readmit_of(&self, e: &Removal) -> Option<&Readmit> {
        self.readmits
            .iter()
            .find(|r| r.person == e.person && r.rid == e.rid)
    }

    /// Whether this version carries a readmit of `e`.
    pub fn lifts(&self, e: &Removal) -> bool {
        self.readmit_of(e).is_some()
    }
}

//! M3's wire (`0x08A1–0x08AD`) and Names (`docs/specs/access.md`, Names and Wire).
//!
//! Odd types are critical, even ones reserved for additive skippable fields: an unknown even
//! field is skipped and kept, an unknown odd one is `Upgrade` 64. Every other fault
//! (order, a count, a length, trailing bytes, `O` listed, unsorted or duplicate readers, a
//! tag key that is not `t`'s public half) is `FixRequest` 66.

use bytes::Bytes;
use ndn_object::{ObjectRoot, VersionName};
use ndn_packet::tlv_type::VERSION_DIGEST;
use ndn_packet::{Name, NameComponent, tlv_type};
use ndn_policy::PolicyId;
use ndn_refusal::Refused;
use ndn_security::RecipientKey;
use ndn_signer::OpenedKey;
use ndn_tlv::{TlvReader, TlvWriter};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::refusal::{malformed, not_key_packet, upgrade};

/// `ACL`: a list version's whole value.
pub const ACL: u64 = 0x08A1;
/// `A_READER`: one reader, only inside `A_READERS`' plaintext.
pub const A_READER: u64 = 0x08A3;
/// `A_FROM`: 1 octet, what the owner offered the reader when added.
pub const A_FROM: u64 = 0x08A5;
/// `A_TAG_KEY`: the version's tag-key public half (32 octets).
pub const A_TAG_KEY: u64 = 0x08A7;
/// `WRAPPED`: ephemeral (32) ‖ nonce (12) ‖ tag (16) ‖ wrapped CK (32).
pub const WRAPPED: u64 = 0x08A9;
/// `HELD`: a hold-proof answer's 32 octets.
pub const HELD: u64 = 0x08AB;
/// `A_READERS`: the reader list sealed under the version's CK.
pub const A_READERS: u64 = 0x08AD;

/// The largest `ACL` value (1 MiB).
pub const ACL_MAX: usize = 1 << 20;
/// The most readers of one list version.
pub const READERS_MAX: usize = 1024;
/// `WRAPPED`'s length.
pub const WRAPPED_LEN: usize = 92;
/// A hold ask's nonce length.
pub const NONCE_LEN: usize = 16;

const KW_ACL: &[u8] = b"acl";
const KW_KEY: &[u8] = b"key";
const KW_HELD: &[u8] = b"held";
const AEAD_NONCE: usize = 12;
const AEAD_TAG: usize = 16;

fn kw(w: &'static [u8]) -> NameComponent {
    NameComponent::keyword(Bytes::from_static(w))
}

fn tlv_err(what: &str) -> impl Fn(ndn_tlv::TlvError) -> Refused + '_ {
    move |e| malformed(format_args!("{what} is not well-formed TLV ({e:?})"))
}

fn is_kw(c: &NameComponent, w: &[u8]) -> bool {
    c.typ == tlv_type::KEYWORD && c.value.as_ref() == w
}

fn name_tlv(n: &Name) -> Bytes {
    n.encode_to_tlv()
}

fn read_name(r: &mut TlvReader, what: &str) -> Result<Name, Refused> {
    let (t, v) = r.read_tlv().map_err(tlv_err(what))?;
    if t != tlv_type::NAME {
        return Err(malformed(format_args!("{what} is not a Name")));
    }
    Name::decode(v).map_err(|_| malformed(format_args!("{what} is not a Name")))
}

/// Whether `t` is even: an additive, skippable field.
fn even(t: u64) -> bool {
    t & 1 == 0
}

// -- A_FROM ---------------------------------------------------------------------------------

/// What the owner offered a reader when added (§6 item 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum From {
    /// Values sealed from now on.
    Now = 0,
    /// Also the lists named by held heads' `ACL_REF` (L4).
    Current = 1,
    /// Every earlier version of the list (L4).
    History = 2,
}

impl From {
    fn of(b: u8) -> Result<From, Refused> {
        match b {
            0 => Ok(From::Now),
            1 => Ok(From::Current),
            2 => Ok(From::History),
            b => Err(malformed(format_args!("A_FROM {b} is not 0, 1 or 2"))),
        }
    }
}

// -- A_READER -------------------------------------------------------------------------------

/// One entry of `A_READERS`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReaderEntry {
    /// The person namespace.
    pub person: Name,
    /// The person-encryption key Name this version's packet for them is wrapped to; empty
    /// while pending (L3).
    pub key: Name,
    pub from: From,
    /// Unknown even fields after `A_FROM`, kept.
    pub unknown: Vec<(u64, Bytes)>,
}

impl ReaderEntry {
    fn encode(&self, w: &mut TlvWriter) {
        let mut v = TlvWriter::new();
        v.write_raw(&name_tlv(&self.person));
        v.write_raw(&name_tlv(&self.key));
        v.write_tlv(A_FROM, &[self.from as u8]);
        for (t, b) in &self.unknown {
            v.write_tlv(*t, b);
        }
        w.write_tlv(A_READER, &v.finish());
    }

    fn decode(v: Bytes) -> Result<ReaderEntry, Refused> {
        let mut r = TlvReader::new(v);
        let person = read_name(&mut r, "an A_READER's person")?;
        let key = read_name(&mut r, "an A_READER's key Name")?;
        let (t, f) = r.read_tlv().map_err(tlv_err("A_FROM"))?;
        if t != A_FROM || f.len() != 1 {
            return Err(malformed(
                "an A_READER's third field is not a 1-octet A_FROM",
            ));
        }
        let from = From::of(f[0])?;
        let mut unknown = Vec::new();
        while !r.is_empty() {
            let (t, b) = r.read_tlv().map_err(tlv_err("an A_READER"))?;
            if !even(t) {
                return Err(upgrade(t));
            }
            unknown.push((t, b));
        }
        if person.is_empty() {
            return Err(malformed("an A_READER names no person"));
        }
        Ok(ReaderEntry {
            person,
            key,
            from,
            unknown,
        })
    }
}

// -- A_READERS plaintext ----------------------------------------------------------------------

/// `A_READERS`' plaintext: the tag-key secret `t`, the key Name `O`'s own packet is wrapped
/// to, then the readers sorted by person Name.
#[derive(Clone)]
pub struct ReaderList {
    /// The tag-key secret (zeroized on drop).
    pub t: RecipientKey,
    /// `O`'s key Name its own packet is wrapped to.
    pub own_key: Name,
    pub readers: Vec<ReaderEntry>,
}

impl std::fmt::Debug for ReaderList {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReaderList")
            .field("own_key", &self.own_key)
            .field("readers", &self.readers)
            .finish_non_exhaustive()
    }
}

impl PartialEq for ReaderList {
    fn eq(&self, o: &Self) -> bool {
        self.t.expose() == o.t.expose() && self.own_key == o.own_key && self.readers == o.readers
    }
}

impl Eq for ReaderList {}

impl ReaderList {
    /// The plaintext octets, in zeroizing storage (V3): `t` is written straight into it.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, Refused> {
        self.check(None)?;
        let mut w = TlvWriter::new();
        w.write_raw(&name_tlv(&self.own_key));
        for e in &self.readers {
            e.encode(&mut w);
        }
        let rest = w.finish();
        let mut out = Zeroizing::new(Vec::with_capacity(32 + rest.len()));
        out.extend_from_slice(self.t.expose());
        out.extend_from_slice(&rest);
        Ok(out)
    }

    /// Decode the plaintext of the list version of `owner` whose `A_TAG_KEY` is `t_pub`.
    pub fn decode(plain: &[u8], owner: &Name, t_pub: &[u8; 32]) -> Result<ReaderList, Refused> {
        if plain.len() < 32 {
            return Err(malformed(
                "A_READERS' plaintext is shorter than its tag-key secret",
            ));
        }
        let mut t = Zeroizing::new([0u8; 32]);
        t.copy_from_slice(&plain[..32]);
        let t = RecipientKey::from_bytes(*t);
        let mut r = TlvReader::new(Bytes::copy_from_slice(&plain[32..]));
        let own_key = read_name(&mut r, "A_READERS' own key Name")?;
        let mut readers = Vec::new();
        while !r.is_empty() {
            let (typ, v) = r.read_tlv().map_err(tlv_err("A_READERS"))?;
            if typ != A_READER {
                if even(typ) {
                    return Err(malformed(format_args!(
                        "A_READERS carries the field 0x{typ:04X} among its readers"
                    )));
                }
                return Err(upgrade(typ));
            }
            readers.push(ReaderEntry::decode(v)?);
        }
        let out = ReaderList {
            t,
            own_key,
            readers,
        };
        out.check(Some(owner))?;
        if out.t.public() != *t_pub {
            return Err(malformed(
                "A_READERS' tag-key secret is not the secret of the version's A_TAG_KEY",
            ));
        }
        Ok(out)
    }

    fn check(&self, owner: Option<&Name>) -> Result<(), Refused> {
        if self.readers.len() > READERS_MAX {
            return Err(malformed(format_args!(
                "{} readers is over the {READERS_MAX} a list version may list",
                self.readers.len()
            )));
        }
        for w in self.readers.windows(2) {
            if w[0].person >= w[1].person {
                return Err(malformed(
                    "A_READERS' readers are not sorted by person Name, or one is listed twice",
                ));
            }
        }
        if let Some(o) = owner
            && self.readers.iter().any(|e| e.person == *o)
        {
            return Err(malformed(
                "the list's owner is among its readers; the owner reads through its own packet",
            ));
        }
        Ok(())
    }
}

// -- ACL --------------------------------------------------------------------------------------

/// A list version's value: `A_TAG_KEY`, then `A_READERS` (nonce ‖ tag ‖ ciphertext).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Acl {
    pub tag_key: [u8; 32],
    pub readers: Bytes,
    /// Unknown even fields and the slot they follow (0 `A_TAG_KEY`, 1 `A_READERS`), kept.
    pub unknown: Vec<(u8, u64, Bytes)>,
}

impl Acl {
    /// Seal `readers` under `ck` for the list version whose object prefix is `prefix`.
    pub fn seal(ck: &OpenedKey, prefix: &Name, readers: &ReaderList) -> Result<Acl, Refused> {
        let plain = readers.encode()?;
        Ok(Acl {
            tag_key: readers.t.public(),
            readers: ck.seal(&plain, &name_tlv(prefix)),
            unknown: Vec::new(),
        })
    }

    /// `A_READERS`' plaintext, opened with `ck` into zeroizing storage; the AAD is the list
    /// version's object prefix Name TLV.
    pub(crate) fn open_plain(
        &self,
        ck: &OpenedKey,
        list: &ListName,
    ) -> Result<Zeroizing<Vec<u8>>, Refused> {
        ck.open(&self.readers, &name_tlv(&list.prefix()))
            .map(Zeroizing::new)
            .map_err(|_| malformed("A_READERS does not open under the version's content key"))
    }

    /// Open `A_READERS` with `ck` (into zeroizing storage) and decode it.
    pub fn open(&self, ck: &OpenedKey, list: &ListName) -> Result<ReaderList, Refused> {
        ReaderList::decode(&self.open_plain(ck, list)?, &list.owner, &self.tag_key)
    }

    /// The `ACL` TLV.
    pub fn encode(&self) -> Bytes {
        let mut v = TlvWriter::new();
        v.write_tlv(A_TAG_KEY, &self.tag_key);
        for (_, t, b) in self.unknown.iter().filter(|u| u.0 == 0) {
            v.write_tlv(*t, b);
        }
        v.write_tlv(A_READERS, &self.readers);
        for (_, t, b) in self.unknown.iter().filter(|u| u.0 == 1) {
            v.write_tlv(*t, b);
        }
        let mut w = TlvWriter::new();
        w.write_tlv(ACL, &v.finish());
        w.finish()
    }

    /// Decode a list version's value: exactly one `ACL` of ≤ 1 MiB.
    pub fn decode(value: &Bytes) -> Result<Acl, Refused> {
        if value.len() > ACL_MAX + 8 {
            return Err(malformed("the list version's value is over 1 MiB"));
        }
        let mut outer = TlvReader::new(value.clone());
        let (t, v) = outer.read_tlv().map_err(tlv_err("the ACL"))?;
        if t != ACL {
            return Err(malformed("the list version's value is not an ACL"));
        }
        if !outer.is_empty() {
            return Err(malformed("bytes trail the ACL"));
        }
        if v.len() > ACL_MAX {
            return Err(malformed("the ACL is over 1 MiB"));
        }
        let mut r = TlvReader::new(v);
        let mut tag_key = None;
        let mut readers = None;
        let mut unknown = Vec::new();
        while !r.is_empty() {
            let (t, b) = r.read_tlv().map_err(tlv_err("the ACL"))?;
            match t {
                A_TAG_KEY if tag_key.is_none() && readers.is_none() => {
                    let k: [u8; 32] = b
                        .as_ref()
                        .try_into()
                        .map_err(|_| malformed("A_TAG_KEY is not exactly 32 octets"))?;
                    if !ndn_security::x25519_point_ok(&k) {
                        return Err(malformed(
                            "A_TAG_KEY is non-canonical or of low order, so its tags would be \
                             computable by anyone",
                        ));
                    }
                    tag_key = Some(k);
                }
                A_READERS if tag_key.is_some() && readers.is_none() => {
                    if b.len() < AEAD_NONCE + AEAD_TAG {
                        return Err(malformed("A_READERS is shorter than a nonce and a tag"));
                    }
                    readers = Some(b);
                }
                A_TAG_KEY | A_READERS => {
                    return Err(malformed("the ACL's fields are out of order or repeated"));
                }
                t if even(t) => {
                    let slot = if readers.is_some() {
                        1
                    } else if tag_key.is_some() {
                        0
                    } else {
                        return Err(malformed("the ACL does not begin with A_TAG_KEY"));
                    };
                    unknown.push((slot, t, b));
                }
                t => return Err(upgrade(t)),
            }
        }
        match (tag_key, readers) {
            (Some(tag_key), Some(readers)) => Ok(Acl {
                tag_key,
                readers,
                unknown,
            }),
            _ => Err(malformed("the ACL lacks A_TAG_KEY or A_READERS")),
        }
    }
}

// -- WRAPPED and HELD --------------------------------------------------------------------------

/// A `WRAPPED` TLV around exactly 92 octets.
pub fn encode_wrapped(w: &[u8; WRAPPED_LEN]) -> Bytes {
    let mut t = TlvWriter::new();
    t.write_tlv(WRAPPED, w);
    t.finish()
}

/// A key packet's `O_INLINE` value: exactly one `WRAPPED` of 92 octets.
pub fn decode_wrapped(value: &[u8]) -> Result<[u8; WRAPPED_LEN], Refused> {
    exactly_one(value, WRAPPED, "WRAPPED")
}

/// A `HELD` TLV.
pub fn encode_held(h: &[u8; 32]) -> Bytes {
    let mut t = TlvWriter::new();
    t.write_tlv(HELD, h);
    t.finish()
}

/// An answer's Content: exactly one `HELD` of 32 octets.
pub fn decode_held(value: &[u8]) -> Result<[u8; 32], Refused> {
    exactly_one(value, HELD, "HELD")
}

fn exactly_one<const N: usize>(value: &[u8], typ: u64, what: &str) -> Result<[u8; N], Refused> {
    let mut r = TlvReader::new(Bytes::copy_from_slice(value));
    let (t, b) = r.read_tlv().map_err(tlv_err(what))?;
    if t != typ {
        return Err(malformed(format_args!("the value is not one {what}")));
    }
    if !r.is_empty() {
        return Err(malformed(format_args!("bytes trail the {what}")));
    }
    b.as_ref()
        .try_into()
        .map_err(|_| malformed(format_args!("{what} is not exactly {N} octets")))
}

// -- Names ----------------------------------------------------------------------------------

/// D4.2: a policy's list root, `ObjectRoot::derived(O, pid Name TLV ‖ 32=acl TLV)`.
pub fn lid_of(p: &PolicyId) -> ObjectRoot {
    let mut id = name_tlv(&p.pid).to_vec();
    let mut w = TlvWriter::new();
    w.write_tlv(tlv_type::KEYWORD, KW_ACL);
    id.extend_from_slice(&w.finish());
    ObjectRoot::derived(&p.owner, &id)
}

fn root_component(r: &ObjectRoot) -> NameComponent {
    NameComponent::generic(Bytes::copy_from_slice(&r.0))
}

/// `/<O>/32=acl/<lid>`: every version of a list lies under it.
pub fn list_prefix(owner: &Name, lid: &ObjectRoot) -> Name {
    owner
        .clone()
        .append_component(kw(KW_ACL))
        .append_component(root_component(lid))
}

/// `/<O>/32=key/<lid>`: every key packet of a list lies under it.
pub fn key_list_prefix(owner: &Name, lid: &ObjectRoot) -> Name {
    owner
        .clone()
        .append_component(kw(KW_KEY))
        .append_component(root_component(lid))
}

/// A list version Name `/<O>/32=acl/<lid>/162=<vd>` (no readable component).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ListName {
    pub owner: Name,
    pub lid: ObjectRoot,
    pub vd: [u8; 32],
}

impl ListName {
    /// Parse a list version Name; anything else is `FixRequest` 66.
    pub fn parse(n: &Name) -> Result<ListName, Refused> {
        let v = VersionName::parse(n.clone())
            .map_err(|_| malformed(format_args!("{n} is not a list version Name")))?;
        if v.keyword() != KW_ACL || !v.readable().is_empty() {
            return Err(malformed(format_args!(
                "{n} is not a list version Name /<O>/32=acl/<lid>/162=<vd>"
            )));
        }
        Ok(ListName {
            owner: v.writer(),
            lid: v.root(),
            vd: v.digest(),
        })
    }

    /// `/<O>/32=acl/<lid>`.
    pub fn prefix(&self) -> Name {
        list_prefix(&self.owner, &self.lid)
    }

    /// The full Name.
    pub fn name(&self) -> Name {
        self.prefix().append_component(NameComponent::new(
            VERSION_DIGEST,
            Bytes::copy_from_slice(&self.vd),
        ))
    }

    /// `/<O>/32=key/<lid>/<A vd>`: the key packets made with this version.
    pub fn keys_prefix(&self) -> Name {
        key_list_prefix(&self.owner, &self.lid)
            .append_component(NameComponent::generic(Bytes::copy_from_slice(&self.vd)))
    }

    /// `/<O>/32=key/<lid>/<A vd>/<B>`: the object prefix of the packet with tag `b`.
    pub fn key_prefix(&self, b: &[u8; 16]) -> Name {
        self.keys_prefix()
            .append_component(NameComponent::generic(Bytes::copy_from_slice(b)))
    }
}

/// A key packet Name `/<O>/32=key/<lid>/<A vd>/<B>/162=<vd>`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyName {
    /// The list version `A`.
    pub list: ListName,
    /// The reader tag.
    pub tag: [u8; 16],
    pub vd: [u8; 32],
}

impl KeyName {
    /// Parse a key packet Name; anything else is `FixRequest` 64 (U0).
    pub fn parse(n: &Name) -> Result<KeyName, Refused> {
        let v = VersionName::parse(n.clone())
            .map_err(|_| not_key_packet(format_args!("{n} is not a version Name")))?;
        let r = v.readable();
        if v.keyword() != KW_KEY || r.len() != 2 || r[0].value.len() != 32 || r[1].value.len() != 16
        {
            return Err(not_key_packet(format_args!(
                "{n} is not /<O>/32=key/<lid>/<A vd 32>/<B 16>/162=<vd>"
            )));
        }
        let mut avd = [0u8; 32];
        avd.copy_from_slice(&r[0].value);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&r[1].value);
        Ok(KeyName {
            list: ListName {
                owner: v.writer(),
                lid: v.root(),
                vd: avd,
            },
            tag,
            vd: v.digest(),
        })
    }

    /// The object prefix `/<O>/32=key/<lid>/<A vd>/<B>`: the packet's AAD (D4.4).
    pub fn prefix(&self) -> Name {
        self.list.key_prefix(&self.tag)
    }

    /// The full Name.
    pub fn name(&self) -> Name {
        self.prefix().append_component(NameComponent::new(
            VERSION_DIGEST,
            Bytes::copy_from_slice(&self.vd),
        ))
    }
}

/// A hold-proof ask `/<H>/32=held/<components of V>/<nonce>` (signed-Interest components
/// follow and are not part of it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AskName {
    pub holder: Name,
    pub version: VersionName,
    pub nonce: [u8; NONCE_LEN],
}

impl AskName {
    /// The ask's Name before the signed-Interest components.
    pub fn name(&self) -> Name {
        let mut n = self.holder.clone().append_component(kw(KW_HELD));
        for c in self.version.name().components() {
            n = n.append_component(c.clone());
        }
        n.append_component(NameComponent::generic(Bytes::copy_from_slice(&self.nonce)))
    }

    /// Parse an ask's Name; components after the nonce must be signed-Interest ones
    /// (`ParametersSha256Digest`). Anything else is `FixRequest` 66.
    pub fn parse(n: &Name) -> Result<AskName, Refused> {
        let c = n.components();
        let bad = || malformed(format_args!("{n} is not a hold-proof ask"));
        let at = c.iter().position(|x| is_kw(x, KW_HELD)).ok_or_else(bad)?;
        if at == 0 {
            return Err(bad());
        }
        let end = c[at + 1..]
            .iter()
            .position(|x| x.typ == VERSION_DIGEST)
            .map(|i| at + 1 + i)
            .ok_or_else(bad)?;
        let version = VersionName::parse(Name::from_components(c[at + 1..=end].iter().cloned()))
            .map_err(|_| bad())?;
        let nonce = c.get(end + 1).ok_or_else(bad)?;
        if nonce.typ != tlv_type::NAME_COMPONENT || nonce.value.len() != NONCE_LEN {
            return Err(bad());
        }
        if c[end + 2..]
            .iter()
            .any(|x| x.typ != tlv_type::PARAMETERS_SHA256)
        {
            return Err(bad());
        }
        let mut b = [0u8; NONCE_LEN];
        b.copy_from_slice(&nonce.value);
        Ok(AskName {
            holder: Name::from_components(c[..at].iter().cloned()),
            version,
            nonce: b,
        })
    }
}

/// HP3: `HELD` = SHA-256("ndn-access/held/1" ‖ nonce ‖ i u64 BE ‖ chunk i), `chunks` =
/// ⌈size / 4,096⌉, `i` = u64 BE of SHA-256(nonce)[..8] mod `chunks`. `chunk(i)` reads
/// chunk `i`'s payload octets.
pub fn held_answer(
    nonce: &[u8; NONCE_LEN],
    size: u64,
    chunk: impl FnOnce(u64) -> Result<Bytes, Refused>,
) -> Result<[u8; 32], Refused> {
    const CHUNK: u64 = 4096;
    let chunks = size.div_ceil(CHUNK).max(1);
    let d: [u8; 32] = Sha256::digest(nonce).into();
    let mut i8 = [0u8; 8];
    i8.copy_from_slice(&d[..8]);
    let i = u64::from_be_bytes(i8) % chunks;
    let octets = chunk(i)?;
    let mut h = Sha256::new();
    h.update(b"ndn-access/held/1");
    h.update(nonce);
    h.update(i.to_be_bytes());
    h.update(&octets);
    Ok(h.finalize().into())
}

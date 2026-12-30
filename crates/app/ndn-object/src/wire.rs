//! The `OBJECT` envelope, version Names and object roots (`docs/specs/object.md`, Wire).
//!
//! The TLV primitives (`write_nni`, `read_nni`, the even-skip/odd-refuse rule) are copied from
//! heap's `wire/prim.rs`; the names follow object.md.

use bytes::Bytes;
use ndn_packet::tlv_type::{self, VERSION_DIGEST};
use ndn_packet::{Name, NameComponent};
use ndn_refusal::Refused;
use ndn_tlv::{TlvReader, TlvWriter};
use sha2::{Digest, Sha256};

use crate::refusal;

/// `OBJECT`: a version Data's whole Content.
pub const OBJECT: u64 = 0x0865;
/// `O_KIND`: NonNegativeInteger.
pub const O_KIND: u64 = 0x0867;
/// `O_PARENT`: a version Name's TLV-VALUE, 0 to 8 times.
pub const O_PARENT: u64 = 0x0869;
/// `O_POLICY`: the governing `pol` version Name's TLV-VALUE.
pub const O_POLICY: u64 = 0x086B;
/// `O_WSEQ`: signer key digest (32) ‖ lane u16 BE ‖ seq u64 BE, exactly 42 octets.
pub const O_WSEQ: u64 = 0x086D;
/// `O_WPREV`: the previous version Name of the stream.
pub const O_WPREV: u64 = 0x086F;
/// `O_INLINE`: the value, 0 to 1,024 octets.
pub const O_INLINE: u64 = 0x0871;
/// `O_BLOB`: size u64 BE ‖ payload SHA-256 ‖ manifest root implicit digest.
pub const O_BLOB: u64 = 0x0873;
/// `O_SEALED`: the ACL version `Name` TLV, then one `O_INLINE` or `O_BLOB` of ciphertext.
pub const O_SEALED: u64 = 0x0875;
/// `O_PATH`: a sealed version's path, sealed under the same list version, after `O_SEALED`.
pub const O_PATH: u64 = 0x0876;
/// `O_BATCH`: registered for the agent face's `put_many` (stage 7); never encoded here.
pub const O_BATCH: u64 = 0x0877;

/// The most octets carried inline.
pub const INLINE_MAX: usize = 1024;
/// The most octets of one value (64 MiB).
pub const VALUE_MAX: u64 = 64 << 20;
/// The longest Name of a version made here, as a Name TLV: with its digest it fits in one of
/// `ndn-notice`'s packets, whoever announces it.
pub const VERSION_NAME_MAX: usize = 4_096;
/// The most parents of one version.
pub const PARENTS_MAX: usize = 8;

/// Kind of a policy version.
pub const KIND_POL: u64 = 1;
/// Kind of an ACL version.
pub const KIND_ACL: u64 = 2;
/// Kind of a key version.
pub const KIND_KEY: u64 = 3;
/// Kind of a capability version.
pub const KIND_CAP: u64 = 4;
/// The first data kind (keyword `obj`).
pub const KIND_DATA_MIN: u64 = 16;
/// A data kind: the version's value is that of its first parent, said again by who signed this.
pub const KIND_SAID_AGAIN: u64 = 17;
/// `O_KIND` where a device of the owner's says it can be reached (data-service.md §7g): sealed as
/// a value is, and nobody's thing. It lies at no path, and nothing lists or counts it.
pub const KIND_ADDRESS: u64 = 18;

/// Whether a version of this kind is something a person or a program wrote.
pub fn is_value(kind: u64) -> bool {
    kind >= KIND_DATA_MIN && kind != KIND_ADDRESS
}

pub(crate) const OBJ: &[u8] = b"obj";
pub(crate) const POL: &[u8] = b"pol";
pub(crate) const ACL: &[u8] = b"acl";
pub(crate) const KEY: &[u8] = b"key";
pub(crate) const CAP: &[u8] = b"cap";
const KEYWORDS: [&[u8]; 5] = [OBJ, POL, ACL, KEY, CAP];

/// A keyword component.
pub(crate) fn kw(word: &'static [u8]) -> NameComponent {
    NameComponent::keyword(Bytes::from_static(word))
}

/// The keyword a kind is named under; a reserved kind is `Upgrade` 1.
pub(crate) fn keyword_of(kind: u64) -> Result<&'static [u8], Refused> {
    match kind {
        KIND_POL => Ok(POL),
        KIND_ACL => Ok(ACL),
        KIND_KEY => Ok(KEY),
        KIND_CAP => Ok(CAP),
        k if k >= KIND_DATA_MIN => Ok(OBJ),
        k => Err(refusal::upgrade(format!("O_KIND {k} is reserved"))),
    }
}

/// SHA-256 of `wire`: a Data's implicit digest.
pub(crate) fn sha256(wire: &[u8]) -> [u8; 32] {
    Sha256::digest(wire).into()
}

/// The `VersionDigest` of a version whose object prefix is `prefix` and whose Content
/// TLV-VALUE is `content`.
pub fn version_digest(prefix: &Name, content: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(prefix.encode_to_tlv());
    h.update(content);
    h.finalize().into()
}

// -- Roots and names -----------------------------------------------------------------------

/// The 16-octet root component of an object id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectRoot(pub [u8; 16]);

impl ObjectRoot {
    /// A fresh random root. A failed system random source is `FixLocal` 1.
    pub fn random() -> Result<ObjectRoot, Refused> {
        let mut b = [0u8; 16];
        getrandom::getrandom(&mut b).map_err(|e| {
            refusal::local(format_args!(
                "the system random source failed ({e}); repair the platform's entropy source"
            ))
        })?;
        Ok(ObjectRoot(b))
    }

    /// SHA-256(`creator` Name TLV ‖ `id`), first 16 octets.
    pub fn derived(creator: &Name, id: &[u8]) -> ObjectRoot {
        let mut h = Sha256::new();
        h.update(creator.encode_to_tlv());
        h.update(id);
        let d: [u8; 32] = h.finalize().into();
        let mut b = [0u8; 16];
        b.copy_from_slice(&d[..16]);
        ObjectRoot(b)
    }

    fn component(&self) -> NameComponent {
        NameComponent::generic(Bytes::copy_from_slice(&self.0))
    }
}

/// What the id of a collection for few ends with, behind its root: for its owner alone, and for
/// whoever they let in.
pub const PRIVATE: &[u8] = b"private";
pub const SHARED: &[u8] = b"shared";

/// Whether the policy id `pid` says that what is kept under it is sealed: a root, then
/// [`PRIVATE`] or [`SHARED`]. So it is known from the first rules on, which can't name a list of
/// readers yet, and to whoever has nothing but the name.
pub fn is_for_few(pid: &Name) -> bool {
    match pid.components() {
        [root, word] => {
            let generic = [root, word]
                .iter()
                .all(|c| c.typ == tlv_type::NAME_COMPONENT);
            generic && root.value.len() == 16 && [PRIVATE, SHARED].contains(&&word.value[..])
        }
        _ => false,
    }
}

/// An object id: its root and readable components.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Oid {
    pub root: ObjectRoot,
    pub readable: Vec<NameComponent>,
}

impl Oid {
    /// The object id as a Name: `ObjectRoot` ‖ readable components (a policy's `pid`).
    pub fn pid(&self) -> Name {
        Name::from_components(std::iter::once(self.root.component()).chain(self.readable.clone()))
    }
}

/// A version Name: `/<W>/32=<kw>/<root>/<readable…>/162=<vd>`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VersionName {
    name: Name,
    /// Index of the keyword component.
    kw_at: usize,
}

impl VersionName {
    /// Parse a version Name; anything else is `FixRequest` 5.
    pub fn parse(name: Name) -> Result<VersionName, Refused> {
        let comps = name.components();
        let bad =
            |why: &str| refusal::malformed(format_args!("{name} is not a version Name: {why}"));
        let Some(last) = comps.last() else {
            return Err(bad("it is empty"));
        };
        if last.typ != VERSION_DIGEST || last.value.len() != 32 {
            return Err(bad(
                "its last component is not a 32-octet VersionDigest (162)",
            ));
        }
        let Some(kw_at) = comps
            .iter()
            .position(|c| c.typ == tlv_type::KEYWORD && KEYWORDS.contains(&c.value.as_ref()))
        else {
            return Err(bad("it has no obj, pol, acl, key or cap keyword"));
        };
        if kw_at == 0 {
            return Err(bad("it names no writer before its keyword"));
        }
        let root = comps.get(kw_at + 1);
        if kw_at + 2 >= comps.len()
            || !root.is_some_and(|r| r.typ == tlv_type::NAME_COMPONENT && r.value.len() == 16)
        {
            return Err(bad("its keyword is not followed by one 16-octet root"));
        }
        if comps[kw_at + 2..comps.len() - 1]
            .iter()
            .any(|c| c.typ != tlv_type::NAME_COMPONENT)
        {
            return Err(bad("a readable component is not Generic"));
        }
        Ok(VersionName { name, kw_at })
    }

    /// The Name.
    pub fn name(&self) -> &Name {
        &self.name
    }

    /// `W`: every component before the keyword.
    pub fn writer(&self) -> Name {
        Name::from_components(self.name.components()[..self.kw_at].iter().cloned())
    }

    /// The keyword: `obj`, `pol`, `acl`, `key` or `cap`.
    pub fn keyword(&self) -> &[u8] {
        &self.name.components()[self.kw_at].value
    }

    /// The object root.
    pub fn root(&self) -> ObjectRoot {
        let mut b = [0u8; 16];
        b.copy_from_slice(&self.name.components()[self.kw_at + 1].value);
        ObjectRoot(b)
    }

    /// The readable components of the object id.
    pub fn readable(&self) -> &[NameComponent] {
        let comps = self.name.components();
        &comps[self.kw_at + 2..comps.len() - 1]
    }

    /// The object prefix: the Name without its `VersionDigest`.
    pub fn object_prefix(&self) -> Name {
        let comps = self.name.components();
        Name::from_components(comps[..comps.len() - 1].iter().cloned())
    }

    /// The object id as a Name: root ‖ readable components (for a `pol` version, its `pid`).
    pub fn pid(&self) -> Name {
        let comps = self.name.components();
        Name::from_components(comps[self.kw_at + 1..comps.len() - 1].iter().cloned())
    }

    /// The `VersionDigest`.
    pub fn digest(&self) -> [u8; 32] {
        let mut d = [0u8; 32];
        d.copy_from_slice(&self.name.components()[self.name.len() - 1].value);
        d
    }
}

/// The object prefix `/<W>/32=<kw>/<root>/<readable…>`.
pub(crate) fn object_prefix(writer: &Name, keyword: &'static [u8], oid: &Oid) -> Name {
    let mut n = writer.clone().append_component(kw(keyword));
    n = n.append_component(oid.root.component());
    for c in &oid.readable {
        n = n.append_component(c.clone());
    }
    n
}

/// `prefix` with the `VersionDigest` of `content` appended.
pub(crate) fn version_name(prefix: Name, content: &[u8]) -> Name {
    let vd = version_digest(&prefix, content);
    prefix.append_component(NameComponent::new(
        VERSION_DIGEST,
        Bytes::copy_from_slice(&vd),
    ))
}

// -- The envelope --------------------------------------------------------------------------

/// A value carried in pieces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Blob {
    pub size: u64,
    /// SHA-256 of the payload.
    pub payload: [u8; 32],
    /// Implicit digest of the manifest root piece.
    pub root: [u8; 32],
}

/// The octets of a value, inline or in pieces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Body {
    Inline(Bytes),
    Blob(Blob),
}

/// What a version carries: a plain value, or a sealed one with its ACL version and, sealed under
/// the same one, its path (`O_PATH`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Carried {
    Plain(Body),
    Sealed {
        acl: Name,
        body: Body,
        path: Option<Bytes>,
    },
}

impl Carried {
    pub(crate) fn body(&self) -> &Body {
        match self {
            Carried::Plain(b) | Carried::Sealed { body: b, .. } => b,
        }
    }
}

/// A decoded `OBJECT`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Object {
    pub kind: u64,
    pub parents: Vec<Name>,
    pub policy: Option<Name>,
    /// SHA-256 of the signing key (the `O_SIGNER` binding inside `O_WSEQ`).
    pub signer: [u8; 32],
    pub lane: u16,
    pub seq: u64,
    pub wprev: Option<Name>,
    pub value: Carried,
}

/// Write a NonNegativeInteger TLV (heap `wire/prim.rs`).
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

/// Read a NonNegativeInteger value (heap `wire/prim.rs`).
fn read_nni(v: &[u8]) -> Option<u64> {
    matches!(v.len(), 1 | 2 | 4 | 8).then(|| v.iter().fold(0, |n, &b| n << 8 | u64::from(b)))
}

fn write_body(w: &mut TlvWriter, body: &Body) {
    match body {
        Body::Inline(v) => w.write_tlv(O_INLINE, v),
        Body::Blob(b) => {
            let mut v = [0u8; 72];
            v[..8].copy_from_slice(&b.size.to_be_bytes());
            v[8..40].copy_from_slice(&b.payload);
            v[40..].copy_from_slice(&b.root);
            w.write_tlv(O_BLOB, &v);
        }
    }
}

/// The `OBJECT` TLV of `o`: a version's whole Content.
pub(crate) fn encode_object(o: &Object) -> Bytes {
    let mut w = TlvWriter::new();
    w.write_nested(OBJECT, |w| {
        write_nni(w, O_KIND, o.kind);
        for p in &o.parents {
            w.write_tlv(O_PARENT, &name_value(p));
        }
        if let Some(p) = &o.policy {
            w.write_tlv(O_POLICY, &name_value(p));
        }
        let mut ws = [0u8; 42];
        ws[..32].copy_from_slice(&o.signer);
        ws[32..34].copy_from_slice(&o.lane.to_be_bytes());
        ws[34..].copy_from_slice(&o.seq.to_be_bytes());
        w.write_tlv(O_WSEQ, &ws);
        if let Some(p) = &o.wprev {
            w.write_tlv(O_WPREV, &name_value(p));
        }
        match &o.value {
            Carried::Plain(b) => write_body(w, b),
            Carried::Sealed { acl, body, path } => {
                w.write_nested(O_SEALED, |w| {
                    w.write_tlv(tlv_type::NAME, &name_value(acl));
                    write_body(w, body);
                });
                if let Some(p) = path {
                    w.write_tlv(O_PATH, p);
                }
            }
        }
    });
    w.finish()
}

/// A sealed path is nonce (12) ‖ tag (16) ‖ 32 to 288 octets in steps of 32.
pub(crate) fn check_path(path: &[u8]) -> Result<(), Refused> {
    let n = path.len();
    if (60..=316).contains(&n) && (n - 28).is_multiple_of(32) {
        return Ok(());
    }
    Err(refusal::malformed(format_args!(
        "O_PATH has {n} octets, which no sealed path has"
    )))
}

/// The TLV-VALUE of a Name TLV.
fn name_value(n: &Name) -> Vec<u8> {
    let mut w = TlvWriter::new();
    for c in n.components() {
        w.write_tlv(c.typ, &c.value);
    }
    w.finish().to_vec()
}

fn tlv_err(e: impl std::fmt::Debug) -> Refused {
    refusal::malformed(format_args!("the OBJECT is not well-formed TLV ({e:?})"))
}

fn read_name(v: Bytes, what: &str) -> Result<Name, Refused> {
    Name::decode(v).map_err(|_| refusal::malformed(format_args!("{what} is not a Name")))
}

fn unknown(typ: u64, inside: &str) -> Refused {
    if typ % 2 == 1 {
        refusal::upgrade(format!("{inside} has the unknown critical field {typ:#x}"))
    } else {
        refusal::malformed(format_args!(
            "{inside} has the unknown field {typ:#x} where none may stand"
        ))
    }
}

fn read_body(typ: u64, v: Bytes) -> Result<Body, Refused> {
    match typ {
        O_INLINE if v.len() > INLINE_MAX => Err(refusal::malformed(format_args!(
            "O_INLINE carries {} octets, over {INLINE_MAX}",
            v.len()
        ))),
        O_INLINE => Ok(Body::Inline(v)),
        _ => {
            if v.len() != 72 {
                return Err(refusal::malformed("O_BLOB is not 72 octets"));
            }
            let size = u64::from_be_bytes(v[..8].try_into().unwrap_or_default());
            if !(INLINE_MAX as u64 + 1..=VALUE_MAX).contains(&size) {
                return Err(refusal::malformed(format_args!(
                    "O_BLOB says {size} octets, outside 1,025 to 64 MiB"
                )));
            }
            let mut payload = [0u8; 32];
            payload.copy_from_slice(&v[8..40]);
            let mut root = [0u8; 32];
            root.copy_from_slice(&v[40..]);
            Ok(Body::Blob(Blob {
                size,
                payload,
                root,
            }))
        }
    }
}

fn read_sealed(v: Bytes) -> Result<Carried, Refused> {
    let mut r = TlvReader::new(v);
    let (t, acl) = r.read_tlv().map_err(tlv_err)?;
    if t != tlv_type::NAME {
        return Err(refusal::malformed(
            "O_SEALED does not begin with the ACL Name",
        ));
    }
    let acl = read_name(acl, "O_SEALED's ACL")?;
    if r.is_empty() {
        return Err(refusal::malformed("O_SEALED carries no ciphertext"));
    }
    let (t, v) = r.read_tlv().map_err(tlv_err)?;
    let body = match t {
        O_INLINE | O_BLOB => read_body(t, v)?,
        t => return Err(unknown(t, "O_SEALED")),
    };
    if !r.is_empty() {
        return Err(refusal::malformed(
            "O_SEALED holds more than its ACL and one value",
        ));
    }
    // Its path, if any, stands after it.
    let path = None;
    Ok(Carried::Sealed { acl, body, path })
}

/// Decode a version's Content: exactly one `OBJECT`, fields in order, unknown even fields
/// skipped, unknown odd ones `Upgrade` 1, anything else malformed (`FixRequest` 5). `O_PATH`
/// stands only after `O_SEALED`.
pub(crate) fn decode_object(content: &Bytes) -> Result<Object, Refused> {
    let mut outer = TlvReader::new(content.clone());
    let (t, v) = outer.read_tlv().map_err(tlv_err)?;
    if t != OBJECT || !outer.is_empty() {
        return Err(refusal::malformed("the Content is not exactly one OBJECT"));
    }
    let mut r = TlvReader::new(v);
    let (mut kind, mut policy, mut wseq, mut wprev, mut value) = (None, None, None, None, None);
    let mut parents = Vec::new();
    // Stages in field order: KIND 0, PARENT 1, POLICY 2, WSEQ 3, WPREV 4, the value 5, PATH 6.
    let mut stage = 0u8;
    let mut path = None;
    while !r.is_empty() {
        let (t, v) = r.read_tlv().map_err(tlv_err)?;
        let at = match t {
            O_KIND => 0,
            O_PARENT => 1,
            O_POLICY => 2,
            O_WSEQ => 3,
            O_WPREV => 4,
            O_INLINE | O_BLOB | O_SEALED => 5,
            O_PATH => 6,
            t if t % 2 == 0 => continue,
            t => return Err(unknown(t, "OBJECT")),
        };
        if at < stage {
            return Err(refusal::malformed(format_args!(
                "OBJECT field {t:#x} is out of order"
            )));
        }
        stage = at;
        let twice = || refusal::malformed(format_args!("OBJECT field {t:#x} appears twice"));
        match t {
            O_KIND => {
                let k = read_nni(&v)
                    .ok_or_else(|| refusal::malformed("O_KIND is not a NonNegativeInteger"))?;
                if kind.replace(k).is_some() {
                    return Err(twice());
                }
            }
            O_PARENT => {
                if parents.len() == PARENTS_MAX {
                    return Err(refusal::malformed("OBJECT has more than 8 O_PARENT"));
                }
                parents.push(read_name(v, "O_PARENT")?);
            }
            O_POLICY => {
                if policy.replace(read_name(v, "O_POLICY")?).is_some() {
                    return Err(twice());
                }
            }
            O_WSEQ => {
                if v.len() != 42 {
                    return Err(refusal::malformed("O_WSEQ is not 42 octets"));
                }
                let mut signer = [0u8; 32];
                signer.copy_from_slice(&v[..32]);
                let lane = u16::from_be_bytes([v[32], v[33]]);
                let seq = u64::from_be_bytes(v[34..].try_into().unwrap_or_default());
                if !(1..=1 << 63).contains(&seq) {
                    return Err(refusal::malformed("O_WSEQ's seq is outside 1 to 2^63"));
                }
                if wseq.replace((signer, lane, seq)).is_some() {
                    return Err(twice());
                }
            }
            O_WPREV => {
                if wprev.replace(read_name(v, "O_WPREV")?).is_some() {
                    return Err(twice());
                }
            }
            O_SEALED => {
                if value.replace(read_sealed(v)?).is_some() {
                    return Err(twice());
                }
            }
            O_PATH => {
                check_path(&v)?;
                if path.replace(v).is_some() {
                    return Err(twice());
                }
            }
            _ => {
                if value.replace(Carried::Plain(read_body(t, v)?)).is_some() {
                    return Err(twice());
                }
            }
        }
    }
    let missing = |what: &str| refusal::malformed(format_args!("OBJECT has no {what}"));
    let kind = kind.ok_or_else(|| missing("O_KIND"))?;
    keyword_of(kind)?;
    let (signer, lane, seq) = wseq.ok_or_else(|| missing("O_WSEQ"))?;
    let mut value = value.ok_or_else(|| missing("value"))?;
    match &mut value {
        Carried::Sealed { path: at, .. } => *at = path,
        Carried::Plain(_) if path.is_some() => {
            return Err(refusal::malformed(
                "a version that is not sealed carries an O_PATH; its path is its name",
            ));
        }
        Carried::Plain(_) => {}
    }
    match (&policy, kind) {
        (None, k) if k != KIND_POL => {
            return Err(missing("O_POLICY (only a pol version names none)"));
        }
        (Some(_), KIND_POL) => {
            return Err(refusal::malformed(
                "a pol version carries an O_POLICY; a pol version is its own policy",
            ));
        }
        _ => {}
    }
    Ok(Object {
        kind,
        parents,
        policy,
        signer,
        lane,
        seq,
        wprev,
        value,
    })
}

/// The rules between a version's Name and its `OBJECT`: keyword and kind agree (`BadKind`),
/// a sealed version has no readable component (`FixRequest` 6), parents are versions of the
/// same keyword and object id (and, for `pol`, the same writer), the policy a `pol` version
/// and `WPREV` a version (`FixRequest` 5).
pub(crate) fn check_object(v: &VersionName, o: &Object) -> Result<(), Refused> {
    if keyword_of(o.kind)? != v.keyword() {
        return Err(refusal::bad_kind(v.keyword(), o.kind));
    }
    if matches!(o.value, Carried::Sealed { .. }) && !v.readable().is_empty() {
        return Err(refusal::sealed_id(&format!(
            "{} is sealed and has a readable component",
            v.name()
        )));
    }
    for p in &o.parents {
        check_parent(v, &VersionName::parse(p.clone())?)?;
    }
    if let Some(p) = &o.policy
        && VersionName::parse(p.clone())?.keyword() != POL
    {
        return Err(refusal::malformed(format_args!(
            "O_POLICY {p} is not a pol version"
        )));
    }
    if let Some(p) = &o.wprev {
        VersionName::parse(p.clone())?;
    }
    Ok(())
}

/// A parent `p` of `v` has `v`'s keyword and object id (root ‖ readable), and for a `pol`
/// version also `v`'s writer, so no version makes a device fetch another's Names
/// (`FixRequest` 5).
pub(crate) fn check_parent(v: &VersionName, p: &VersionName) -> Result<(), Refused> {
    let bad = |why: &str| {
        refusal::malformed(format_args!(
            "parent {} {why} than {}; name only earlier versions of the same object",
            p.name(),
            v.name()
        ))
    };
    if p.keyword() != v.keyword() {
        return Err(bad("has another keyword"));
    }
    if p.root() != v.root() || p.readable() != v.readable() {
        return Err(bad("is of another object"));
    }
    if v.keyword() == POL && p.writer() != v.writer() {
        return Err(bad("is a pol version of another writer"));
    }
    Ok(())
}

/// A version as a judge reads it: its Name and every `OBJECT` field; the value only when it
/// is plain and inline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub name: VersionName,
    pub kind: u64,
    pub parents: Vec<Name>,
    pub policy: Option<Name>,
    /// The signer key digest of `O_WSEQ`.
    pub signer: [u8; 32],
    pub lane: u16,
    pub seq: u64,
    pub wprev: Option<Name>,
    pub inline: Option<Bytes>,
    /// The `ACL_REF` of a sealed version; `None` for a plain one.
    pub acl: Option<Name>,
    /// The payload's size and SHA-256 when the value is in pieces (`O_BLOB`, plain or
    /// sealed); `None` for an inline value.
    pub blob: Option<(u64, [u8; 32])>,
    /// `O_PATH` of a sealed version: its path, sealed; opened by who opens the value.
    pub path: Option<Bytes>,
}

/// The Data, Name and `OBJECT` of a version copy: admissible, decoded, its `VersionDigest`
/// and the Name–`OBJECT` rules checked (no signature, no authority).
pub(crate) fn read_version(
    wire: &Bytes,
) -> Result<(ndn_packet::Data, VersionName, Object), Refused> {
    let data = crate::store::admissible(wire)?;
    let v = VersionName::parse((*data.name).clone())?;
    let empty = Bytes::new();
    let content = data.content().unwrap_or(&empty);
    let o = decode_object(content)?;
    if version_digest(&v.object_prefix(), content) != v.digest() {
        return Err(refusal::bad_digest(v.name()));
    }
    check_object(&v, &o)?;
    Ok((data, v, o))
}

/// Read a version copy as [`Objects::admit`](crate::Objects::admit) does before storing it.
pub fn envelope(wire: &Bytes) -> Result<Envelope, Refused> {
    let (_, name, o) = read_version(wire)?;
    let blob = match o.value.body() {
        Body::Blob(b) => Some((b.size, b.payload)),
        Body::Inline(_) => None,
    };
    let (inline, acl, path) = match o.value {
        Carried::Plain(Body::Inline(b)) => (Some(b), None, None),
        Carried::Plain(Body::Blob(_)) => (None, None, None),
        Carried::Sealed { acl, path, .. } => (None, Some(acl), path),
    };
    Ok(Envelope {
        name,
        kind: o.kind,
        parents: o.parents,
        policy: o.policy,
        signer: o.signer,
        lane: o.lane,
        seq: o.seq,
        wprev: o.wprev,
        inline,
        acl,
        blob,
        path,
    })
}

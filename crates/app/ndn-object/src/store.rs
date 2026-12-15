//! M1a: any signed Data by full name, byte for byte (`docs/specs/object.md`, Store).
//!
//! A Data sits at its full name (Name ‖ ImplicitSha256). Everything else sits under
//! `/localhost/ndn-object/<kind>/…`, a prefix nothing serves (key layout after heap's
//! `store.rs`: one kind component, then the keyed name as one component holding its Name TLV,
//! so one kind's scan never lists another name's records).

use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;
use ndn_packet::meta_info::ContentType;
use ndn_packet::{Data, Name, NameComponent, tlv_type};
use ndn_refusal::Refused;
use ndn_sync::{DataStore, StoreOp};
use parking_lot::Mutex;

use crate::pieces::{Shape, piece_name, pieces_base};
use crate::refusal;
use crate::wire::{Body, VERSION_DIGEST, VersionName, decode_object, sha256, version_digest};

/// The most copies kept at one version Name.
pub const VERSION_COPIES_MAX: usize = 4;

/// What an insert came to. Digests are implicit digests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Inserted {
    /// A copy not held before (or a forgotten copy held again).
    New,
    /// The same bytes are held: nothing written.
    Same,
    /// Another copy at a version Name: kept as evidence while fewer than four are held.
    Equivocation { first: [u8; 32] },
}

/// What a forget removes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Forget {
    /// A version's pieces; the envelope stays and is served.
    Value,
    /// The copy and its pieces.
    Whole,
}

/// What the store keeps by itself.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeepPolicy {
    /// Everything, until forgotten by hand.
    Everything,
}

const LOCAL: [&[u8]; 2] = [b"localhost", b"ndn-object"];

/// `/localhost/ndn-object/<kind>/<parts…>`.
pub(crate) fn key(kind: &'static str, parts: impl IntoIterator<Item = NameComponent>) -> Name {
    let mut n = Name::root();
    for c in LOCAL {
        n = n.append(c);
    }
    let mut n = n.append(kind);
    for p in parts {
        n = n.append_component(p);
    }
    n
}

/// `name` as one component: its Name TLV.
pub(crate) fn tlv_component(name: &Name) -> NameComponent {
    NameComponent::generic(name.encode_to_tlv())
}

fn at_key(name: &Name) -> Name {
    key("at", [tlv_component(name)])
}

fn forgot_key(full: &Name) -> Name {
    key("forgot", [tlv_component(full)])
}

/// Whether `name` is under `/localhost`.
pub(crate) fn is_local(name: &Name) -> bool {
    name.components()
        .first()
        .is_some_and(|c| c.typ == tlv_type::NAME_COMPONENT && c.value.as_ref() == b"localhost")
}

fn full_name(name: &Name, digest: &[u8; 32]) -> Name {
    name.clone().append_implicit_digest(*digest)
}

/// The name and implicit digest of an admissible Data (rule 1).
pub(crate) fn admissible(wire: &Bytes) -> Result<Data, Refused> {
    let mut whole = ndn_tlv::TlvReader::new(wire.clone());
    if whole.read_tlv().is_err() || !whole.is_empty() {
        return Err(refusal::not_data(
            "the bytes are not exactly one TLV (bytes follow the packet)",
        ));
    }
    let data = Data::decode(wire.clone())
        .map_err(|e| refusal::not_data(&format!("the bytes are not a Data packet ({e})")))?;
    if data
        .name
        .components()
        .last()
        .is_some_and(|c| c.typ == tlv_type::IMPLICIT_SHA256)
    {
        return Err(refusal::not_data(
            "the Data's Name ends in an implicit digest, which only a full name carries",
        ));
    }
    if data.sig_info().is_none() || data.sig_value().is_empty() {
        return Err(refusal::not_data(
            "the Data has no SignatureInfo or SignatureValue",
        ));
    }
    if data
        .meta_info()
        .is_some_and(|m| m.content_type == ContentType::Nack)
    {
        return Err(refusal::not_data("the Data is an application Nack"));
    }
    if is_local(&data.name) {
        return Err(refusal::localhost(&data.name));
    }
    Ok(data)
}

/// The record at `key` decoded by `decode`; `Ok(None)` when absent, `FixLocal` 1 when it
/// cannot be read (never taken for absent).
pub(crate) fn read<T>(
    ds: &dyn DataStore,
    key: &Name,
    what: &str,
    decode: impl FnOnce(&Bytes) -> Option<T>,
) -> Result<Option<T>, Refused> {
    let Some(v) = ds.get(key) else {
        return Ok(None);
    };
    decode(&v)
        .map(Some)
        .ok_or_else(|| refusal::corrupt(key, what))
}

fn read_at(ds: &dyn DataStore, name: &Name) -> Result<Vec<[u8; 32]>, Refused> {
    let list = read(ds, &at_key(name), "copy list", |v| {
        (!v.is_empty() && v.len() % 32 == 0).then(|| {
            v.chunks_exact(32)
                .map(|c| {
                    let mut d = [0u8; 32];
                    d.copy_from_slice(c);
                    d
                })
                .collect::<Vec<_>>()
        })
    })?;
    Ok(list.unwrap_or_default())
}

fn read_forgot(ds: &dyn DataStore, full: &Name) -> Result<Option<Forget>, Refused> {
    read(ds, &forgot_key(full), "forget record", |v| {
        match v.as_ref() {
            [1] => Some(Forget::Value),
            [2] => Some(Forget::Whole),
            _ => None,
        }
    })
}

fn forgot_value(how: Forget) -> Bytes {
    Bytes::from_static(match how {
        Forget::Value => &[1],
        Forget::Whole => &[2],
    })
}

/// A list of digests as read from the store, and as the batch leaves it.
type Digests = (Vec<[u8; 32]>, Vec<[u8; 32]>);

/// The writes of one `apply`, in rule-6 order: data (pieces before envelopes, as the caller
/// offers them), then index records, then the caller's own records.
#[derive(Default)]
struct Plan {
    data: Vec<StoreOp>,
    records: Vec<StoreOp>,
    /// Per Name: its copy list.
    at: BTreeMap<Name, Digests>,
    /// Per object prefix: the `VersionDigest`s of its version Names.
    vers: BTreeMap<Name, Digests>,
}

impl Plan {
    /// The copy list of `name` as the batch leaves it.
    fn list<'a>(
        &'a mut self,
        ds: &dyn DataStore,
        name: &Name,
    ) -> Result<&'a mut Vec<[u8; 32]>, Refused> {
        if !self.at.contains_key(name) {
            let list = read_at(ds, name)?;
            self.at.insert(name.clone(), (list.clone(), list));
        }
        Ok(&mut self.at.get_mut(name).unwrap_or_else(|| unreachable!()).1)
    }

    /// Note the first copy at the version Name `name`, so `forget` finds the object's
    /// versions by key, never by a scan of its pieces.
    fn note_version(&mut self, ds: &dyn DataStore, name: &Name) -> Result<(), Refused> {
        let comps = name.components();
        let prefix = Name::from_components(comps[..comps.len() - 1].iter().cloned());
        let mut vd = [0u8; 32];
        if let Some(c) = comps.last().filter(|c| c.value.len() == 32) {
            vd.copy_from_slice(&c.value);
        }
        if !self.vers.contains_key(&prefix) {
            let list = read_digests(ds, &vers_key(&prefix), "version index")?;
            self.vers.insert(prefix.clone(), (list.clone(), list));
        }
        let list = &mut self
            .vers
            .get_mut(&prefix)
            .unwrap_or_else(|| unreachable!())
            .1;
        if !list.contains(&vd) {
            list.push(vd);
        }
        Ok(())
    }
}

fn vers_key(prefix: &Name) -> Name {
    key("vers", [tlv_component(prefix)])
}

/// A list of 32-octet digests at `key` (empty when absent).
fn read_digests(ds: &dyn DataStore, key: &Name, what: &str) -> Result<Vec<[u8; 32]>, Refused> {
    let list = read(ds, key, what, |v| {
        (!v.is_empty() && v.len() % 32 == 0).then(|| {
            v.chunks_exact(32)
                .map(|c| {
                    let mut d = [0u8; 32];
                    d.copy_from_slice(c);
                    d
                })
                .collect::<Vec<_>>()
        })
    })?;
    Ok(list.unwrap_or_default())
}

struct Shared {
    ds: Arc<dyn DataStore>,
    keep: Mutex<KeepPolicy>,
    /// Held from reading the index through `apply`, so two writers never lose a copy.
    write: Mutex<()>,
}

/// The M1a store over one [`DataStore`]. Cloning shares it.
#[derive(Clone)]
pub struct Store {
    inner: Arc<Shared>,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store").finish_non_exhaustive()
    }
}

impl Store {
    /// Open the store over `inner`; an unreadable retention record is `FixLocal` 1.
    pub fn open(inner: Arc<dyn DataStore>) -> Result<Self, Refused> {
        let keep = read(&*inner, &key("keep", []), "retention record", |v| {
            (v.as_ref() == [0]).then_some(KeepPolicy::Everything)
        })?
        .unwrap_or(KeepPolicy::Everything);
        Ok(Store {
            inner: Arc::new(Shared {
                ds: inner,
                keep: Mutex::new(keep),
                write: Mutex::new(()),
            }),
        })
    }

    pub(crate) fn ds(&self) -> &Arc<dyn DataStore> {
        &self.inner.ds
    }

    /// Store one Data (rules 1–3).
    pub fn insert(&self, wire: Bytes) -> Result<Inserted, Refused> {
        Ok(self.commit(vec![wire], Vec::new(), Vec::new())?[0])
    }

    /// Store several Data in ONE `DataStore::apply`; one refused refuses all.
    pub fn insert_many(&self, wires: Vec<Bytes>) -> Result<Vec<Inserted>, Refused> {
        self.commit(wires, Vec::new(), Vec::new())
    }

    /// Insert `wires`, then `own` (this writer's own versions, each made the first copy at
    /// its Name), then write `extra`, in one `apply` (nothing when nothing changes).
    pub(crate) fn commit(
        &self,
        wires: Vec<Bytes>,
        own: Vec<Bytes>,
        extra: Vec<StoreOp>,
    ) -> Result<Vec<Inserted>, Refused> {
        let ds = &*self.inner.ds;
        let _w = self.inner.write.lock();
        let mut plan = Plan::default();
        let mut out = Vec::with_capacity(wires.len() + own.len());
        for wire in wires {
            out.push(Self::plan_insert(ds, &mut plan, wire, false)?);
        }
        for wire in own {
            out.push(Self::plan_insert(ds, &mut plan, wire, true)?);
        }
        let mut ops = plan.data;
        for (name, (read, list)) in plan.at {
            if list != read {
                ops.push(StoreOp::Insert(at_key(&name), Bytes::from(list.concat())));
            }
        }
        for (prefix, (read, list)) in plan.vers {
            if list != read {
                ops.push(StoreOp::Insert(
                    vers_key(&prefix),
                    Bytes::from(list.concat()),
                ));
            }
        }
        ops.extend(plan.records);
        ops.extend(extra);
        if !ops.is_empty() {
            ds.apply(ops);
        }
        Ok(out)
    }

    /// Plan one insert. An `own` version is made the first copy at its Name: a copy someone
    /// else placed there first (a forgery: only this writer signs its versions) is moved
    /// behind it, and the last copy is dropped when that passes the bound.
    fn plan_insert(
        ds: &dyn DataStore,
        plan: &mut Plan,
        wire: Bytes,
        own: bool,
    ) -> Result<Inserted, Refused> {
        let data = admissible(&wire)?;
        let name = (*data.name).clone();
        let digest = sha256(&wire);
        let full = full_name(&name, &digest);
        let is_version = name
            .components()
            .last()
            .is_some_and(|c| c.typ == VERSION_DIGEST);
        let list = plan.list(ds, &name)?;
        if own {
            list.retain(|d| *d != digest);
            list.insert(0, digest);
            let dropped = (list.len() > VERSION_COPIES_MAX)
                .then(|| list.pop())
                .flatten();
            plan.data.push(StoreOp::Insert(full, wire));
            if let Some(d) = dropped {
                plan.data.push(StoreOp::Remove(full_name(&name, &d)));
            }
            if is_version {
                plan.note_version(ds, &name)?;
            }
            return Ok(Inserted::New);
        }
        if list.contains(&digest) {
            // The same bytes again: nothing, unless the held copy was forgotten (the record
            // goes) or is missing or damaged (the proven bytes are written back).
            let forgot = read_forgot(ds, &full)?;
            let intact = ds.get(&full).is_some_and(|w| sha256(&w) == digest);
            if intact && forgot.is_none() {
                return Ok(Inserted::Same);
            }
            if forgot.is_some() {
                plan.records.push(StoreOp::Remove(forgot_key(&full)));
            }
            if !intact {
                plan.data.push(StoreOp::Insert(full, wire));
            }
            return Ok(Inserted::New);
        }
        if is_version && let Some(&first) = list.first() {
            if list.len() < VERSION_COPIES_MAX {
                list.push(digest);
                plan.data.push(StoreOp::Insert(full, wire));
            }
            return Ok(Inserted::Equivocation { first });
        }
        list.push(digest);
        plan.data.push(StoreOp::Insert(full, wire));
        if is_version {
            plan.note_version(ds, &name)?;
        }
        Ok(Inserted::New)
    }

    /// The full name `name` stands for: itself when it ends in an implicit digest, else its
    /// first-arrived copy; `None` when no copy is listed.
    fn resolve(&self, name: &Name) -> Result<Option<Name>, Refused> {
        if is_local(name) {
            return Err(refusal::localhost(name));
        }
        if name
            .components()
            .last()
            .is_some_and(|c| c.typ == tlv_type::IMPLICIT_SHA256)
        {
            return Ok(Some(name.clone()));
        }
        Ok(read_at(&*self.inner.ds, name)?
            .first()
            .map(|d| full_name(name, d)))
    }

    /// Exactly the octets at a full name, or the first copy at a bare name (rule 4).
    pub fn fetch(&self, name: &Name) -> Result<Option<Bytes>, Refused> {
        let Some(full) = self.resolve(name)? else {
            return Ok(None);
        };
        let ds = &*self.inner.ds;
        if read_forgot(ds, &full)? == Some(Forget::Whole) {
            return Err(refusal::forgotten(name));
        }
        match ds.get(&full) {
            Some(w) => Ok(Some(w)),
            None if &full != name => Err(refusal::corrupt(
                &at_key(name),
                "copy list naming a copy not held",
            )),
            None => Ok(None),
        }
    }

    /// Every digest the copy list of `name` names, forgotten or not, in arrival order.
    pub(crate) fn listed(&self, name: &Name) -> Result<Vec<[u8; 32]>, Refused> {
        read_at(&*self.inner.ds, name)
    }

    /// The digests held at `name`, in arrival order. A damaged list is `FixLocal` 1.
    pub fn copies(&self, name: &Name) -> Result<Vec<[u8; 32]>, Refused> {
        let ds = &*self.inner.ds;
        Ok(read_at(ds, name)?
            .into_iter()
            .filter(|d| ds.contains(&full_name(name, d)))
            .collect())
    }

    /// Forget one copy (a bare name: its first) by hand (rule 5), in one `apply`.
    pub fn forget(&self, name: &Name, how: Forget) -> Result<(), Refused> {
        let ds = &*self.inner.ds;
        let _w = self.inner.write.lock();
        let Some(full) = self.resolve(name)? else {
            return Ok(());
        };
        let Some(wire) = ds.get(&full) else {
            return Ok(());
        };
        let mut records = Vec::new();
        let mut removes = Vec::new();
        let blob = envelope_blob(&wire);
        if let Some((prefix, payload, size)) = &blob
            && !Self::shared_payload(ds, prefix, payload, name_of(&full))?
        {
            let base = pieces_base(prefix, payload);
            for kind in Shape::of(*size).kinds() {
                let pname = piece_name(&base, kind);
                for d in read_at(ds, &pname)? {
                    let pfull = full_name(&pname, &d);
                    if ds.contains(&pfull) {
                        records.push(StoreOp::Insert(
                            forgot_key(&pfull),
                            forgot_value(Forget::Whole),
                        ));
                        removes.push(StoreOp::Remove(pfull));
                    }
                }
            }
        }
        match how {
            Forget::Value if blob.is_none() => return Ok(()),
            Forget::Value => {}
            Forget::Whole => removes.push(StoreOp::Remove(full.clone())),
        }
        records.push(StoreOp::Insert(forgot_key(&full), forgot_value(how)));
        records.extend(removes);
        ds.apply(records);
        Ok(())
    }

    /// Whether another version under `prefix` (not the one at `version`) has a held, not
    /// forgotten copy whose `VersionDigest` checks and that names `payload`. The versions
    /// come from the version index, by key.
    fn shared_payload(
        ds: &dyn DataStore,
        prefix: &Name,
        payload: &[u8; 32],
        version: Name,
    ) -> Result<bool, Refused> {
        for vd in read_digests(ds, &vers_key(prefix), "version index")? {
            let name = prefix.clone().append_component(NameComponent::new(
                VERSION_DIGEST,
                Bytes::copy_from_slice(&vd),
            ));
            if name == version {
                continue;
            }
            for d in read_at(ds, &name)? {
                let full = full_name(&name, &d);
                if read_forgot(ds, &full)?.is_some() {
                    continue;
                }
                let shares = ds
                    .get(&full)
                    .and_then(|w| envelope_blob(&w))
                    .is_some_and(|(_, p, _)| &p == payload);
                if shares {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// What the store keeps by itself.
    pub fn retention(&self) -> KeepPolicy {
        *self.inner.keep.lock()
    }

    /// Set what the store keeps by itself (a durable record).
    pub fn set_retention(&self, p: KeepPolicy) -> Result<(), Refused> {
        let code = match p {
            KeepPolicy::Everything => 0u8,
        };
        self.inner
            .ds
            .insert(key("keep", []), Bytes::copy_from_slice(&[code]));
        *self.inner.keep.lock() = p;
        Ok(())
    }

    /// The full names held under `prefix`, ascending, none under `/localhost`.
    pub fn held(&self, prefix: &Name) -> Vec<Name> {
        self.inner
            .ds
            .scan_under(prefix, 0)
            .into_iter()
            .map(|(n, _)| n)
            .filter(|n| {
                !is_local(n)
                    && n.components()
                        .last()
                        .is_some_and(|c| c.typ == tlv_type::IMPLICIT_SHA256)
            })
            .collect()
    }

    /// How the copy at `full` was forgotten, if it was.
    pub(crate) fn forgotten(&self, full: &Name) -> Result<Option<Forget>, Refused> {
        read_forgot(&*self.inner.ds, full)
    }

    /// Remove the forget record of `full` (its value was fetched again whole).
    pub(crate) fn unforget(&self, full: &Name) {
        self.inner.ds.remove(&forgot_key(full));
    }

    /// The durability barrier (blocking); a failure is `FixLocal` 1.
    pub fn sync(&self) -> Result<(), Refused> {
        self.inner.ds.sync().map_err(|e| {
            refusal::local(format_args!(
                "the store failed to make its writes durable ({e}); repair the storage and reopen"
            ))
        })
    }
}

/// The Name of the full name `full` (without its implicit digest).
fn name_of(full: &Name) -> Name {
    let comps = full.components();
    Name::from_components(comps[..comps.len() - 1].iter().cloned())
}

/// The object prefix, payload digest and size of an envelope carrying its value in pieces,
/// only when its `VersionDigest` checks (a copy that fails it names nothing).
fn envelope_blob(wire: &Bytes) -> Option<(Name, [u8; 32], u64)> {
    let data = Data::decode(wire.clone()).ok()?;
    let v = VersionName::parse((*data.name).clone()).ok()?;
    let content = data.content()?;
    if version_digest(&v.object_prefix(), content) != v.digest() {
        return None;
    }
    let o = decode_object(content).ok()?;
    match o.value.body() {
        Body::Blob(b) => Some((v.object_prefix(), b.payload, b.size)),
        Body::Inline(_) => None,
    }
}

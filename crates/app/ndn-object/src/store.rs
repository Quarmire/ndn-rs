//! M1a: any signed Data by full name, byte for byte (`docs/specs/object.md`, Store).
//!
//! A Data sits at its full name (Name ‖ ImplicitSha256). Everything else sits under
//! `/localhost/ndn-object/<kind>/…`, a prefix nothing serves (key layout after heap's
//! `store.rs`: one kind component, then the keyed name as one component holding its Name TLV,
//! so one kind's scan never lists another name's records).

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, OnceLock};

use bytes::Bytes;
use ndn_packet::meta_info::ContentType;
use ndn_packet::tlv_type::VERSION_DIGEST;
use ndn_packet::{Data, Name, NameComponent, tlv_type};
use ndn_refusal::Refused;
use ndn_sync::{DataStore, StoreOp};
use parking_lot::Mutex;
use tokio::sync::watch;

use crate::pieces::{Piece, Shape, piece_name, pieces_base};
use crate::refusal;
use crate::wire::{Body, VersionName, decode_object, sha256, version_digest};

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
    /// Everything, until forgotten by hand; permits forgetting values no head carries
    /// (`ndn-access`'s retention). The store forgets nothing by itself under it.
    Heads,
}

/// A copy forgotten here, and the nodes that said they hold it (empty when forgotten by
/// hand): `fetch` answers `RetryLater` 1 for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Forgotten {
    /// The full name.
    pub name: Name,
    pub holders: Vec<Name>,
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
    read_list(ds, &at_key(name))
}

/// The copy list at the `at/` key `key`.
fn read_list(ds: &dyn DataStore, key: &Name) -> Result<Vec<[u8; 32]>, Refused> {
    let list = read(ds, key, "copy list", |v| {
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

/// A forget record: how, then the holders' Name TLVs.
fn read_forgot(ds: &dyn DataStore, full: &Name) -> Result<Option<(Forget, Vec<Name>)>, Refused> {
    read(ds, &forgot_key(full), "forget record", |v| {
        let how = match v.first()? {
            1 => Forget::Value,
            2 => Forget::Whole,
            _ => return None,
        };
        let mut r = ndn_tlv::TlvReader::new(v.slice(1..));
        let mut holders = Vec::new();
        while !r.is_empty() {
            let (t, body) = r.read_tlv().ok()?;
            if t != tlv_type::NAME {
                return None;
            }
            holders.push(Name::decode(body).ok()?);
        }
        Some((how, holders))
    })
}

fn forgot_value(how: Forget, holders: &[Name]) -> Bytes {
    let mut v = vec![match how {
        Forget::Value => 1u8,
        Forget::Whole => 2,
    }];
    for h in holders {
        v.extend_from_slice(&h.encode_to_tlv());
    }
    Bytes::from(v)
}

/// A list of digests as read from the store, and as the batch leaves it.
type Digests = (Vec<[u8; 32]>, Vec<[u8; 32]>);

/// A copy displaced from a Name by this writer's own version: (Name, own digest, displaced).
pub(crate) type Displaced = (Name, [u8; 32], [u8; 32]);

/// The writes of one `apply`, in rule-6 order: data (pieces before envelopes, as the caller
/// offers them), then index records, then the caller's own records.
#[derive(Default)]
struct Plan {
    data: Vec<StoreOp>,
    records: Vec<StoreOp>,
    /// Per Name: its `at/` key (built once) and its copy list.
    at: BTreeMap<Name, (Name, Digests)>,
    displaced: Vec<Displaced>,
    /// Versions stored for the first time at their Name and digest, in order.
    admitted: Vec<Name>,
    /// What of the batch goes among the store's unsynced versions.
    unsynced: Vec<Name>,
}

impl Plan {
    /// The copy list of `name` as the batch leaves it.
    fn list<'a>(
        &'a mut self,
        ds: &dyn DataStore,
        name: &Name,
    ) -> Result<&'a mut Vec<[u8; 32]>, Refused> {
        if !self.at.contains_key(name) {
            let key = at_key(name);
            let list = read_list(ds, &key)?;
            self.at.insert(name.clone(), (key, (list.clone(), list)));
        }
        Ok(&mut self.at.get_mut(name).unwrap_or_else(|| unreachable!()).1.1)
    }
}

/// Whether the copy of `name` with implicit digest `d` (in the batch's `data` or the store)
/// is a Data whose `VersionDigest` checks.
fn copy_checks(ds: &dyn DataStore, data: &[StoreOp], name: &Name, d: &[u8; 32]) -> bool {
    let full = full_name(name, d);
    let planned = data.iter().rev().find_map(|op| match op {
        StoreOp::Insert(n, w) if *n == full => Some(w.clone()),
        _ => None,
    });
    planned
        .or_else(|| ds.get(&full))
        .is_some_and(|w| vd_checks(&w))
}

/// Whether `wire` is a version Data whose `VersionDigest` checks.
fn vd_checks(wire: &Bytes) -> bool {
    let Ok(data) = Data::decode(wire.clone()) else {
        return false;
    };
    let Ok(v) = VersionName::parse((*data.name).clone()) else {
        return false;
    };
    data.content()
        .is_some_and(|c| version_digest(&v.object_prefix(), c) == v.digest())
}

struct Shared {
    ds: Arc<dyn DataStore>,
    keep: Mutex<KeepPolicy>,
    /// Held from reading the index through `apply`, so two writers never lose a copy.
    write: Mutex<()>,
    /// The next admission sequence number (`adm/`, durable in `adm-next`).
    adm: Mutex<u64>,
    /// That number again, for those who wait for the next admission.
    admitted: watch::Sender<u64>,
    /// This writer's own versions and everybody's policy versions stored since the last sync: a
    /// power loss takes them back.
    unsynced: Mutex<HashSet<Name>>,
    /// One sync at a time: the disk tells of an error once, to whichever sync comes first.
    syncing: Mutex<()>,
    /// Why a sync failed. What was written before it may be lost whatever a later one says, so
    /// none is made any more.
    failed: OnceLock<String>,
}

/// Whether `name` is a policy version's: what decides who may write and read.
fn is_policy(name: &Name) -> bool {
    VersionName::parse(name.clone()).is_ok_and(|v| v.keyword() == b"pol")
}

/// `adm/<seq u64>`: the version Name stored at admission sequence `seq`.
fn adm_key(seq: u64) -> Name {
    key(
        "adm",
        [NameComponent::generic(Bytes::copy_from_slice(
            &seq.to_be_bytes(),
        ))],
    )
}

fn adm_next_key() -> Name {
    key("adm-next", [])
}

/// A copy and its forget record as `fetch` reads them.
enum Read {
    /// The copy, not forgotten whole.
    Copy(Bytes),
    /// No copy, forgotten whole: the holders.
    Forgotten(Vec<Name>),
    /// They disagree (a copy listed but not read, or a record without its removal), or
    /// neither is there; `record`: a forget record was read.
    Disagree { record: bool },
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
    /// Open the store over `inner`; an unreadable retention or sequence record is `FixLocal` 1.
    pub fn open(inner: Arc<dyn DataStore>) -> Result<Self, Refused> {
        let keep = read(&*inner, &key("keep", []), "retention record", |v| {
            match v.as_ref() {
                [0] => Some(KeepPolicy::Everything),
                [1] => Some(KeepPolicy::Heads),
                _ => None,
            }
        })?
        .unwrap_or(KeepPolicy::Everything);
        let adm = read(&*inner, &adm_next_key(), "admission sequence record", |v| {
            <[u8; 8]>::try_from(v.as_ref()).ok().map(u64::from_be_bytes)
        })?
        .unwrap_or(0);
        Ok(Store {
            inner: Arc::new(Shared {
                ds: inner,
                keep: Mutex::new(keep),
                write: Mutex::new(()),
                adm: Mutex::new(adm),
                admitted: watch::Sender::new(adm),
                unsynced: Mutex::default(),
                syncing: Mutex::default(),
                failed: OnceLock::new(),
            }),
        })
    }

    /// The next admission sequence number, and a signal of each admission.
    pub fn admissions(&self) -> watch::Receiver<u64> {
        self.inner.admitted.subscribe()
    }

    /// [`sync`](Self::sync) on the blocking pool, unless the store has nothing to flush.
    pub async fn barrier(&self) -> Result<(), Refused> {
        crate::ledger::sync(self).await
    }

    /// The version Names stored at admission sequence `seq` and after, and the next number.
    pub(crate) fn admitted_since(&self, seq: u64) -> (Vec<Name>, u64) {
        let next = *self.inner.adm.lock();
        let ds = &*self.inner.ds;
        let names = (seq..next)
            .filter_map(|i| ds.get(&adm_key(i)))
            .filter_map(|v| Name::decode(v).ok())
            .collect();
        (names, next)
    }

    pub(crate) fn ds(&self) -> &Arc<dyn DataStore> {
        &self.inner.ds
    }

    /// Store one Data (rules 1–3).
    pub fn insert(&self, wire: Bytes) -> Result<Inserted, Refused> {
        Ok(self
            .commit(Vec::new(), vec![wire], Vec::new(), Vec::new())?
            .0[0])
    }

    /// Store several Data in ONE `DataStore::apply`; one refused refuses all.
    pub fn insert_many(&self, wires: Vec<Bytes>) -> Result<Vec<Inserted>, Refused> {
        Ok(self.commit(Vec::new(), wires, Vec::new(), Vec::new())?.0)
    }

    /// Insert `pieces` (built or proven here, so neither parsed nor hashed again), `wires`,
    /// then `own` (this writer's own versions, each made the first copy at its Name), then
    /// write `extra`, in one `apply` (nothing when nothing changes). Returns what each of
    /// `wires` and `own` came to and every copy an own version displaced.
    pub(crate) fn commit(
        &self,
        pieces: Vec<Piece>,
        wires: Vec<Bytes>,
        own: Vec<Bytes>,
        extra: Vec<StoreOp>,
    ) -> Result<(Vec<Inserted>, Vec<Displaced>), Refused> {
        let ds = &*self.inner.ds;
        let _w = self.inner.write.lock();
        let mut plan = Plan::default();
        for p in pieces {
            Self::plan_known(ds, &mut plan, p.name, p.digest, p.wire, false)?;
        }
        let mut out = Vec::with_capacity(wires.len() + own.len());
        for wire in wires {
            out.push(Self::plan_insert(ds, &mut plan, wire, false)?);
        }
        for wire in own {
            out.push(Self::plan_insert(ds, &mut plan, wire, true)?);
        }
        // The admission sequence: every version newly stored here, in order. Before the versions:
        // a number whose version isn't there is passed over, while a version held without one
        // would never be told of.
        let mut ops = Vec::with_capacity(plan.data.len() + 2 * plan.admitted.len() + 2);
        let mut adm = self.inner.adm.lock();
        let mut next = *adm;
        for name in plan.admitted {
            let value = name.encode_to_tlv();
            let mut r = ndn_tlv::TlvReader::new(value.clone());
            let inner = r.read_tlv().map(|(_, v)| v).unwrap_or(value);
            ops.push(StoreOp::Insert(adm_key(next), inner));
            next += 1;
        }
        if next != *adm {
            ops.push(StoreOp::Insert(
                adm_next_key(),
                Bytes::copy_from_slice(&next.to_be_bytes()),
            ));
        }
        ops.extend(plan.data);
        for (key, (read, list)) in plan.at.into_values() {
            if list != read {
                ops.push(StoreOp::Insert(key, Bytes::from(list.concat())));
            }
        }
        ops.extend(plan.records);
        ops.extend(extra);
        if !plan.unsynced.is_empty() {
            self.inner.unsynced.lock().extend(plan.unsynced);
        }
        if !ops.is_empty() {
            ds.apply(ops);
        }
        if next != *adm {
            *adm = next;
            self.inner.admitted.send_replace(next);
        }
        Ok((out, plan.displaced))
    }

    fn plan_insert(
        ds: &dyn DataStore,
        plan: &mut Plan,
        wire: Bytes,
        own: bool,
    ) -> Result<Inserted, Refused> {
        let data = admissible(&wire)?;
        let name = (*data.name).clone();
        let digest = sha256(&wire);
        Self::plan_known(ds, plan, name, digest, wire, own)
    }

    /// Plan one insert of an admissible Data whose Name and implicit digest are known. An
    /// `own` version is made the first copy at its Name: a copy someone else placed there
    /// first (a forgery: only this writer signs its versions) is moved behind it, and the
    /// last copy is dropped when that passes the bound.
    fn plan_known(
        ds: &dyn DataStore,
        plan: &mut Plan,
        name: Name,
        digest: [u8; 32],
        wire: Bytes,
        own: bool,
    ) -> Result<Inserted, Refused> {
        let full = full_name(&name, &digest);
        let is_version = name
            .components()
            .last()
            .is_some_and(|c| c.typ == VERSION_DIGEST);
        let list = plan.list(ds, &name)?;
        if own {
            let earlier: Vec<[u8; 32]> = list.iter().copied().filter(|d| *d != digest).collect();
            let held = list.len() != earlier.len();
            list.retain(|d| *d != digest);
            list.insert(0, digest);
            let dropped = (list.len() > VERSION_COPIES_MAX)
                .then(|| list.pop())
                .flatten();
            plan.data.push(StoreOp::Insert(full, wire));
            if !held && is_version {
                plan.admitted.push(name.clone());
            }
            if let Some(d) = dropped {
                plan.data.push(StoreOp::Remove(full_name(&name, &d)));
            }
            for d in earlier {
                plan.displaced.push((name.clone(), digest, d));
            }
            plan.unsynced.push(name);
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
            if is_version && is_policy(&name) {
                plan.unsynced.push(name);
            }
            return Ok(Inserted::New);
        }
        if is_version && let Some(&first) = list.first() {
            if list.len() >= VERSION_COPIES_MAX && vd_checks(&wire) {
                // A copy whose VersionDigest fails takes no slot: the newest such one makes
                // room for a copy whose digest checks.
                let snapshot = list.clone();
                let bad = snapshot
                    .iter()
                    .rposition(|d| !copy_checks(ds, &plan.data, &name, d));
                if let Some(i) = bad {
                    let list = plan.list(ds, &name)?;
                    let d = list.remove(i);
                    plan.data.push(StoreOp::Remove(full_name(&name, &d)));
                }
            }
            let list = plan.list(ds, &name)?;
            if list.len() < VERSION_COPIES_MAX {
                list.push(digest);
                plan.data.push(StoreOp::Insert(full, wire));
                if is_policy(&name) {
                    plan.unsynced.push(name);
                }
            }
            return Ok(Inserted::Equivocation { first });
        }
        list.push(digest);
        plan.data.push(StoreOp::Insert(full, wire));
        if is_version {
            if is_policy(&name) {
                plan.unsynced.push(name.clone());
            }
            plan.admitted.push(name);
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

    /// Exactly the octets at a full name, or the first copy at a bare name (rule 4). Reads
    /// the copy, then the forget record; when they disagree (a copy listed but not read, or
    /// a record without its removal) a `forget` or a re-arrival ran between the reads, so
    /// both are read again under the write lock `insert` and `forget` take.
    pub fn fetch(&self, name: &Name) -> Result<Option<Bytes>, Refused> {
        let Some(full) = self.resolve(name)? else {
            return Ok(None);
        };
        let unlocked = self.read_copy(&full)?;
        let (full, read) = match unlocked {
            Read::Disagree { .. } => {
                let _w = self.inner.write.lock();
                let Some(full) = self.resolve(name)? else {
                    return Ok(None);
                };
                let read = self.read_copy(&full)?;
                (full, read)
            }
            read => (full, read),
        };
        match read {
            Read::Copy(w) => Ok(Some(w)),
            Read::Forgotten(holders) => Err(refusal::forgotten(name, &holders)),
            Read::Disagree { record: true } => Err(refusal::corrupt(
                &forgot_key(&full),
                "forget record that disagrees with the copy",
            )),
            Read::Disagree { record: false } if &full != name => Err(refusal::corrupt(
                &at_key(name),
                "copy list naming a copy not held",
            )),
            Read::Disagree { record: false } => Ok(None),
        }
    }

    /// The copy at `full`, then its forget record.
    fn read_copy(&self, full: &Name) -> Result<Read, Refused> {
        let ds = &*self.inner.ds;
        let copy = ds.get(full);
        Ok(match (copy, read_forgot(ds, full)?) {
            (Some(w), None | Some((Forget::Value, _))) => Read::Copy(w),
            (None, Some((Forget::Whole, holders))) => Read::Forgotten(holders),
            (_, record) => Read::Disagree {
                record: record.is_some(),
            },
        })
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
        self.forget_recorded(name, how, &[])
    }

    /// Forget the value of one copy as [`forget`](Self::forget) with [`Forget::Value`],
    /// recording `holders` (the nodes that said they hold it), which `fetch`'s `Forgotten`
    /// and [`forgotten`](Self::forgotten) name.
    pub fn forget_value_held_by(&self, name: &Name, holders: &[Name]) -> Result<(), Refused> {
        self.forget_recorded(name, Forget::Value, holders)
    }

    fn forget_recorded(&self, name: &Name, how: Forget, holders: &[Name]) -> Result<(), Refused> {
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
        // The pieces go whatever else names the payload: they are content-addressed and
        // fetched again by digest, so a sibling sharing them reads as not whole until then.
        if let Some((prefix, payload, size)) = &blob {
            let base = pieces_base(prefix, payload);
            for kind in Shape::of(*size).kinds() {
                let pname = piece_name(&base, kind);
                for d in read_at(ds, &pname)? {
                    let pfull = full_name(&pname, &d);
                    if ds.contains(&pfull) {
                        records.push(StoreOp::Insert(
                            forgot_key(&pfull),
                            forgot_value(Forget::Whole, holders),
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
        records.push(StoreOp::Insert(
            forgot_key(&full),
            forgot_value(how, holders),
        ));
        records.extend(removes);
        ds.apply(records);
        Ok(())
    }

    /// What the store keeps by itself.
    pub fn retention(&self) -> KeepPolicy {
        *self.inner.keep.lock()
    }

    /// Set what the store keeps by itself (a durable record).
    pub fn set_retention(&self, p: KeepPolicy) -> Result<(), Refused> {
        let code = match p {
            KeepPolicy::Everything => 0u8,
            KeepPolicy::Heads => 1,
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

    /// The forget record of the copy at full name `full`, if it was forgotten.
    pub fn forgotten(&self, full: &Name) -> Result<Option<Forgotten>, Refused> {
        Ok(
            read_forgot(&*self.inner.ds, full)?.map(|(_, holders)| Forgotten {
                name: full.clone(),
                holders,
            }),
        )
    }

    /// Whether a writer holds the write lock (the or3 hook runs nothing under it).
    #[cfg(test)]
    pub(crate) fn writing(&self) -> bool {
        self.inner.write.is_locked()
    }

    /// Remove the forget record of `full` (its value was fetched again whole).
    pub(crate) fn unforget(&self, full: &Name) {
        self.inner.ds.remove(&forgot_key(full));
    }

    /// Under the write lock: when the record at `key` is exactly `from` (`None`: absent),
    /// write `to` and say so (a one-time claim on a record).
    pub(crate) fn swap_record(&self, key: &Name, from: Option<&[u8]>, to: &'static [u8]) -> bool {
        let _w = self.inner.write.lock();
        let ds = &*self.inner.ds;
        if ds.get(key).as_deref() == from {
            ds.insert(key.clone(), Bytes::from_static(to));
            return true;
        }
        false
    }

    /// The durability barrier (blocking); a failure is `FixLocal` 1, and so is every later call
    /// until the store is opened again.
    pub fn sync(&self) -> Result<(), Refused> {
        let _one = self.inner.syncing.lock();
        self.check_failed()?;
        // Under the write lock, so that what is noted here is written.
        let covered = {
            let _w = self.inner.write.lock();
            self.inner.unsynced.lock().clone()
        };
        self.inner
            .ds
            .sync()
            .map_err(|e| self.sync_failed(&e.to_string()))?;
        if !covered.is_empty() {
            self.inner.unsynced.lock().retain(|n| !covered.contains(n));
        }
        Ok(())
    }

    /// A sync failed, for `why`: no later one is made.
    pub(crate) fn sync_failed(&self, why: &str) -> Refused {
        let _ = self.inner.failed.set(why.to_owned());
        refusal::local(format_args!(
            "the store failed to make its writes durable ({why}); repair the storage and reopen \
             the store"
        ))
    }

    /// `FixLocal` 1 once a sync failed.
    pub(crate) fn check_failed(&self) -> Result<(), Refused> {
        match self.inner.failed.get() {
            Some(why) => Err(refusal::local(format_args!(
                "an earlier sync failed ({why}), so what was written may be lost and nothing is \
                 signed or made durable; repair the storage and reopen the store"
            ))),
            None => Ok(()),
        }
    }

    /// Whether `name` (with or without an implicit digest) is a version of this writer's own, or
    /// a policy version of anybody's, that a power loss would take back: whoever goes by it,
    /// tells of it or gives it away awaits [`barrier`](Self::barrier) first.
    pub fn is_unsynced(&self, name: &Name) -> bool {
        let own = self.inner.unsynced.lock();
        !own.is_empty()
            && match name.components().split_last() {
                Some((c, rest)) if c.typ == tlv_type::IMPLICIT_SHA256 => {
                    own.contains(&Name::from_components(rest.iter().cloned()))
                }
                _ => own.contains(name),
            }
    }

    /// `name`, a version of this writer's own, was stored by another way than `put`.
    pub(crate) fn note_unsynced(&self, name: &Name) {
        self.inner.unsynced.lock().insert(name.clone());
    }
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

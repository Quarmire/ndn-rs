//! The newest-wins register (spec §10).
//!
//! A *head* is an applied write **at a path**, `(entry, path)`: a Put entry
//! writes one path, a Puts entry up to 32. Per path, the heads are the applied
//! writes there that no other applied write at that path names in its `after`;
//! the value is the head with the highest signed-region digest (ties: the full
//! digest, then device, then seq, so the order is total); an empty inline
//! payload is a removal. The state is a function of the set of applied
//! entries: it does not depend on the order they arrived in, and withdrawing an
//! entry (all its writes together) leaves what never having applied it would.
//!
//! Memory is O(heads): per head a reference, the writer's person, whether it
//! removes, and the payload's size. A value is never held; the log reads it
//! from the store by the head's entry name when `get` needs it.
//!
//! The register is sans-IO and reads no store. It is handed an already
//! accepted entry's facts and returns the writes the log makes in the
//! entry's batch (`heads/<S>/<sha256 of the path TLV>`,
//! `supers/<S>/<device>/<seq 8>/<digest>/<sha256 of the path TLV>` and
//! `named/<S>/<device>/<seq 8>/<digest>` records) together with the changes
//! of what each path's winner is. What it must ask the store it asks through
//! closures:
//!
//! - `namers(key)`: the entries that name `x` (its signed-region digest
//!   included) in the `after` of their write at `path`, read from the
//!   `supers/` record at `key`, the [`supers_key`] of `x` at `path`
//!   ([`decode_refs`]). That record lists
//!   *applied* namers only, and lists namers of entries not held yet: an
//!   entry whose write at a path names one that arrives later makes it no
//!   head there. A ref across paths (a target that is known and writes
//!   nothing at the namer's path) supersedes nothing and is not recorded.
//! - `named(key)`: every `(x, path)` whose `supers/` record lists `id`, read
//!   from `id`'s own `named/` record at `key`, its [`named_key`]
//!   ([`decode_named`]): what a withdrawal of
//!   `id` undoes, known without opening `id` (a sealed entry whose key is gone
//!   is withdrawn all the same).
//! - `load(x)`: the heads the applied entry `x` makes, one per path it writes,
//!   `None` when `x` is not held or not applied. Used to tell which paths `x`
//!   writes, when a withdrawal gives the entries a refused one superseded
//!   their place back, and by [`restore`].
//!
//! [`restore`]: Register::restore

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use bytes::Bytes;
use ndn_foundation_types::Name;
use ndn_sync::StoreOp;
use ndn_tlv::TlvWriter;
use smallvec::SmallVec;

use crate::HEADS_MAX;
use crate::chan::FastMap;
use crate::store::{
    Corrupt, heads_key, named_key, path_digest, path_tlv, supers_key, supers_key_at,
};
use crate::wire::{
    AFTER_MAX, EntryRef, WireError, each, fields, once, read_name, read_ref, tlv, write_path,
    write_ref,
};

#[cfg(test)]
mod tests;

/// Which entry wrote a value: the [`EntryRef`] under the name readers know it
/// by (`put`'s result, `Item::id`).
pub use crate::wire::EntryRef as EntryId;

/// A path's value as `get` hands it out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    /// The path, relative to the space.
    pub path: Name,
    /// The value; empty for a removal.
    pub bytes: Bytes,
    /// The writer's person: the namespace of the trust context that validated
    /// the writing device's key.
    pub by: Name,
    /// The device that signed the entry.
    pub writer: Name,
    /// The entry that wrote it.
    pub id: EntryId,
    /// When the value was current, for a read of a past state; `None` for the
    /// present.
    pub as_of: Option<Duration>,
    /// How many heads the path had when this was read, this one among them (0 for a removal
    /// the register holds no head of any more). **More than 1 says writers wrote concurrently**:
    /// this value is the winner (the head of highest signed-region digest), not a merge, and
    /// the others are read with `Heap::kept_all` or `get` with `Heads::All`.
    pub heads: usize,
}

/// A head: an applied entry nothing applied supersedes. A reference and
/// what is said of it; never the value (see the module docs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Head {
    /// The entry; the log reads its payload from the store by this name.
    pub entry: EntryRef,
    /// The path it wrote, relative to the space.
    pub path: Name,
    /// The writer's person.
    pub person: Name,
    /// Whether the entry removes the path.
    pub removal: bool,
    /// Octets of the payload.
    pub size: u64,
}

impl Head {
    /// What the order of heads is: the highest signed-region digest, then
    /// device, then seq. Total over distinct entries.
    fn rank(&self) -> (&[u8; 32], &Name, u64) {
        (&self.entry.digest, &self.entry.device, self.entry.seq)
    }

    /// The item this head makes, once the log has read `bytes` (empty for a
    /// removal), when its path has `heads` heads.
    pub(crate) fn item(&self, bytes: Bytes, heads: usize) -> Item {
        Item {
            path: self.path.clone(),
            bytes,
            by: self.person.clone(),
            writer: self.entry.device.clone(),
            id: self.entry.clone(),
            as_of: None,
            heads,
        }
    }
}

/// A change of which head decides a path. `was` and `now` are the winning
/// heads, removals included: `now` a removal is a `Removed`, `now` of `None`
/// means the path has no head left, `was` of `None` that it had none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ValueChange {
    /// The winner before.
    pub was: Option<Head>,
    /// The winner after.
    pub now: Option<Head>,
}

/// A change of which entries are the heads of a path, whether or not the winner moved: a head
/// that does not win arrives, a head is superseded, a withdrawn entry gives its place back.
/// Only [`Effects::heads`] says it; a feed that asked for every head (`GetOptions::heads`)
/// reads it, and the winner-only ones are told what they always were ([`ValueChange`]). It holds
/// the [`HEADS_MAX`] heads of highest rank and how many there are in all, not every head: a
/// writer can make as many heads of one path as it signs entries, and what a change costs, and
/// a queue of them, must not grow with that.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HeadsChange {
    /// The path.
    pub path: Name,
    /// The [`HEADS_MAX`] of highest rank of the entries that were its heads before the call,
    /// in rank order (the winner first).
    pub before: Vec<EntryRef>,
    /// The [`HEADS_MAX`] of highest rank of its heads after the call, in rank order (the
    /// winner first); empty when it has none.
    pub after: Vec<Head>,
    /// How many heads the path has after the call: more than `after` holds when the path has
    /// more than [`HEADS_MAX`].
    pub total: usize,
}

/// What [`Register::apply`] and [`Register::withdraw`] ask of the log.
#[derive(Debug, Default)]
pub(crate) struct Effects {
    /// Store writes (inserts and removals of `heads/` and `supers/` records):
    /// the log puts them in the entry's batch.
    pub writes: Vec<StoreOp>,
    /// The paths whose winner changed. One entry can change several paths:
    /// an `after` may name an entry of another path.
    pub changes: Vec<ValueChange>,
    /// The paths whose set of heads changed, in path order: a superset of the paths of
    /// `changes`.
    pub heads: Vec<HeadsChange>,
}

/// A register read back from its persisted `heads/` records.
#[derive(Debug)]
pub(crate) struct Restored {
    /// The register.
    pub register: Register,
    /// Persisted heads whose entry `load` did not answer (not held, or not
    /// applied): the store and the log disagree. They are not in the
    /// register; the log decides how to repair.
    pub missing: Vec<EntryRef>,
}

/// The heads of every path of one space.
#[derive(Debug)]
pub(crate) struct Register {
    space: Name,
    /// Each path's heads, the winner first.
    paths: BTreeMap<Name, Vec<Head>>,
    /// Which paths each entry is a head at: one for a Put entry, held inline.
    at: FastMap<EntryRef, SmallVec<[Name; 1]>>,
}

/// The heads of each path a call touches as they were before it: the [`HEADS_MAX`] of highest
/// rank, and how many there were in all.
type Touched = BTreeMap<Name, (Vec<Head>, usize)>;

/// The [`HEADS_MAX`] heads of highest rank of `heads` (rank order, the winner first): all a
/// feed of every head tells of a path, and so all that a change of heads and a queued event
/// hold of it, whatever the number of heads the path has.
pub(crate) fn highest(heads: &[Head]) -> &[Head] {
    &heads[..heads.len().min(HEADS_MAX)]
}

/// The entries that name an entry in the `after` of their write at a path (read from the
/// store), by the [`supers_key`] of the two.
type Namers<'a> = &'a dyn Fn(&Name) -> Vec<EntryRef>;

/// The `(target, path)` pairs of a `named/` record.
type Pairs = Vec<(EntryRef, Name)>;

/// Every `(target, path)` whose `supers/` record lists an entry (its `named/` record), by
/// the entry's [`named_key`].
type Named<'a> = &'a dyn Fn(&Name) -> Pairs;

/// What the log knows of an applied entry: the heads it makes, one per path it writes,
/// `None` when it is not held or not applied (derived from the entry, a sealed one after
/// opening it, and the validation context of its key).
type Load<'a> = &'a dyn Fn(&EntryRef) -> Option<Vec<Head>>;

/// One write of an entry: the head it makes at its path and the refs it supersedes there.
pub(crate) type Write = (Head, Vec<EntryRef>);

impl Register {
    /// An empty register of `space`.
    pub(crate) fn new(space: Name) -> Register {
        Register {
            space,
            paths: BTreeMap::new(),
            at: FastMap::default(),
        }
    }

    /// Apply an accepted entry `id`: each of `writes` is the head it makes at
    /// one path (all distinct) and the refs it supersedes there. Idempotent: an
    /// entry applied again changes and writes nothing.
    ///
    /// A ref supersedes only the entry it names by digest and only at the
    /// path of the write that carries it: one whose target is known and writes
    /// nothing there is ignored, and one naming other bytes at a name hides
    /// nothing (its record is keyed by that digest).
    ///
    /// `namers` and `named` answer from the store *including this entry's batch
    /// so far*.
    pub(crate) fn apply(
        &mut self,
        id: &EntryRef,
        writes: &[Write],
        namers: Namers,
        named: Named,
        load: Load,
    ) -> Effects {
        let mut touched = Touched::new();
        let mut out = Vec::new();
        // `id`'s own `named/` record, read only once a write names something: a write that
        // supersedes nothing (a first value at its path) adds no pair and reads nothing.
        let mut recorded: Option<(Name, Pairs, usize)> = None;
        for (head, after) in writes {
            let path = &head.path;
            // The path is hashed once for every `supers/` key of this write.
            let at = path_digest(path);
            for x in distinct(after, id) {
                // A ref to an entry that is known (a head, or held applied) and writes nothing
                // at `path` supersedes nothing.
                if !self.is_head(&x, path)
                    && load(&x).is_some_and(|hs| !hs.iter().any(|h| h.path == *path))
                {
                    continue;
                }
                let key = supers_key_at(&self.space, &x, at.clone());
                let mut namers_x = namers(&key);
                if !namers_x.contains(id) {
                    namers_x.push(id.clone());
                    namers_x.sort();
                    out.push(StoreOp::Insert(key, encode_refs(&namers_x)));
                }
                let (_, recorded, _) = recorded.get_or_insert_with(|| {
                    let key = named_key(&self.space, id);
                    let held = named(&key);
                    let len = held.len();
                    (key, held, len)
                });
                let pair = (x.clone(), path.clone());
                if !recorded.contains(&pair) {
                    recorded.push(pair);
                }
                self.take_head(&mut touched, &x, path);
            }
            // A write some applied write at its path already names, one that arrived first,
            // is not a head.
            if !self.is_head(id, path) && namers(&supers_key_at(&self.space, id, at)).is_empty() {
                self.add_head(&mut touched, head.clone());
            }
        }
        if let Some((key, mut recorded, held)) = recorded
            && recorded.len() != held
        {
            recorded.sort();
            out.push(StoreOp::Insert(key, encode_named(&recorded)));
        }
        self.finish(touched, out)
    }

    /// An applied entry `id` is refused and no longer applied: call this after
    /// the log has marked it so. Every write of it leaves together: at each path
    /// it named an entry, that entry's place is taken back where no other applied
    /// write at the path names it; those the log holds and applied come back as
    /// heads (`load`), those it does not hold come back when they arrive. What
    /// to undo is read from `id`'s own record (`named`), never from `id` itself.
    pub(crate) fn withdraw(
        &mut self,
        id: &EntryRef,
        namers: Namers,
        named: Named,
        load: Load,
    ) -> Effects {
        let mut touched = Touched::new();
        let mut out = Vec::new();
        for path in self.at.get(id).cloned().unwrap_or_default() {
            self.take_head(&mut touched, id, &path);
        }
        let named_at = named_key(&self.space, id);
        let recorded = named(&named_at);
        for (x, path) in &recorded {
            let key = supers_key(&self.space, x, path);
            let all = namers(&key);
            let rest: Vec<EntryRef> = all.iter().filter(|r| *r != id).cloned().collect();
            if rest.len() != all.len() {
                out.push(if rest.is_empty() {
                    StoreOp::Remove(key)
                } else {
                    StoreOp::Insert(key, encode_refs(&rest))
                });
            }
            if rest.is_empty()
                && !self.is_head(x, path)
                && let Some(head) = load(x).and_then(|hs| hs.into_iter().find(|h| h.path == *path))
            {
                self.add_head(&mut touched, head);
            }
        }
        if !recorded.is_empty() {
            out.push(StoreOp::Remove(named_at));
        }
        self.finish(touched, out)
    }

    /// Each applied entry of `targets` is a head at a path it writes exactly when no
    /// `supers/` record of it at that path lists a namer (`namers`, read from the store), as
    /// its apply decides: a migration that rewrote those records (spec §4.3) brings the heads
    /// to agree. Entries not applied (`load`) are left as they are.
    pub(crate) fn recheck(
        &mut self,
        targets: &BTreeSet<EntryRef>,
        namers: Namers,
        load: Load,
    ) -> Effects {
        let mut touched = Touched::new();
        for x in targets {
            for head in load(x).unwrap_or_default() {
                let named = !namers(&supers_key(&self.space, x, &head.path)).is_empty();
                match (named, self.is_head(x, &head.path)) {
                    (true, true) => self.take_head(&mut touched, x, &head.path),
                    (false, false) => self.add_head(&mut touched, head),
                    _ => {}
                }
            }
        }
        self.finish(touched, Vec::new())
    }

    /// The register as persisted: `records` are the `heads/<S>/…` rows of
    /// the space (`scan_under(Kind::HEADS.listing(S))`), `load` as for
    /// [`withdraw`](Self::withdraw). A record that is not what
    /// [`apply`](Self::apply) writes is [`Corrupt`], never skipped.
    pub(crate) fn restore(
        space: Name,
        records: impl IntoIterator<Item = (Name, Bytes)>,
        load: Load,
    ) -> Result<Restored, Corrupt> {
        let mut register = Register::new(space);
        let mut missing = Vec::new();
        for (key, value) in records {
            let corrupt = || Corrupt {
                key: key.clone(),
                what: "heads record",
            };
            let (path, refs) = decode_heads_record(&value).map_err(|_| corrupt())?;
            if refs.is_empty() || key != heads_key(&register.space, &path_tlv(&path)) {
                return Err(corrupt());
            }
            for entry in refs {
                let Some(heads) = load(&entry) else {
                    missing.push(entry);
                    continue;
                };
                match heads.into_iter().find(|h| h.path == path) {
                    Some(head) if !register.is_head(&entry, &path) => register.insert(head),
                    _ => return Err(corrupt()),
                }
            }
        }
        Ok(Restored { register, missing })
    }

    /// The head that decides `path`, a removal included.
    pub(crate) fn winner(&self, path: &Name) -> Option<&Head> {
        self.paths.get(path)?.first()
    }

    /// The value of `path`: its winner unless that is a removal. What `get`
    /// reads (the log fetches the bytes by the head's entry).
    pub(crate) fn value(&self, path: &Name) -> Option<&Head> {
        self.winner(path).filter(|h| !h.removal)
    }

    /// The heads of `path`, the winner first.
    pub(crate) fn heads_of(&self, path: &Name) -> &[Head] {
        self.paths.get(path).map_or(&[], Vec::as_slice)
    }

    /// A head that `entry` is now, at one of its paths (the one of a Put entry, whose single
    /// path it writes; a Puts entry may be a head of several).
    pub(crate) fn head(&self, entry: &EntryRef) -> Option<&Head> {
        let path = self.at.get(entry)?.first()?;
        self.heads_of(path).iter().find(|h| h.entry == *entry)
    }

    /// Every path that has a value, as its winner, in path order: the first
    /// listing of a `get`.
    pub(crate) fn values(&self) -> impl Iterator<Item = &Head> {
        let winners = self.paths.values().filter_map(|heads| heads.first());
        winners.filter(|h| !h.removal)
    }

    /// Every path that has heads, with them, the winner first.
    pub(crate) fn paths_with_heads(&self) -> impl Iterator<Item = (&Name, &[Head])> {
        self.paths.iter().map(|(p, hs)| (p, hs.as_slice()))
    }

    /// The first path with heads under `prefix` after `after` in name order (the first under
    /// it for `None`), with them: a walk of the paths that resumes where it stopped. Names
    /// order component by component, so the paths under a prefix are one run of the map.
    pub(crate) fn path_after(
        &self,
        prefix: &Name,
        after: Option<&Name>,
    ) -> Option<(&Name, &[Head])> {
        use std::ops::Bound::{Excluded, Included, Unbounded};
        let lo = after.map_or(Included(prefix), Excluded);
        let (path, heads) = self.paths.range::<Name, _>((lo, Unbounded)).next()?;
        path.has_prefix(prefix).then_some((path, heads.as_slice()))
    }

    /// How many heads the register holds in all, one per `(entry, path)`: what its memory
    /// is proportional to.
    #[cfg(test)]
    pub(crate) fn head_count(&self) -> usize {
        self.at.values().map(|paths| paths.len()).sum()
    }

    /// The `after` of a Put at `path` made now: its current heads, the
    /// [`AFTER_MAX`] with the highest digests when there are more (the rest
    /// remain heads until a later write names them).
    pub(crate) fn after_for_put(&self, path: &Name) -> Vec<EntryRef> {
        self.heads_of(path)
            .iter()
            .take(AFTER_MAX)
            .map(|h| h.entry.clone())
            .collect()
    }

    /// Whether `entry` is a head at `path`.
    fn is_head(&self, entry: &EntryRef, path: &Name) -> bool {
        self.at.get(entry).is_some_and(|paths| paths.contains(path))
    }

    /// Put `head` at its path in rank order.
    fn insert(&mut self, head: Head) {
        self.at
            .entry(head.entry.clone())
            .or_default()
            .push(head.path.clone());
        let heads = self.paths.entry(head.path.clone()).or_default();
        let at = heads.partition_point(|h| h.rank() > head.rank());
        heads.insert(at, head);
    }

    /// Remember the heads of `path` as they are now, once per call.
    fn note(&self, touched: &mut Touched, path: &Name) {
        touched.entry(path.clone()).or_insert_with(|| {
            let heads = self.heads_of(path);
            (highest(heads).to_vec(), heads.len())
        });
    }

    fn add_head(&mut self, touched: &mut Touched, head: Head) {
        self.note(touched, &head.path);
        self.insert(head);
    }

    /// Remove `entry` from the heads of `path` if it is one there.
    fn take_head(&mut self, touched: &mut Touched, entry: &EntryRef, path: &Name) {
        if !self.is_head(entry, path) {
            return;
        }
        self.note(touched, path);
        if let Some(paths) = self.at.get_mut(entry) {
            paths.retain(|p| p != path);
            if paths.is_empty() {
                self.at.remove(entry);
            }
        }
        if let Some(heads) = self.paths.get_mut(path) {
            heads.retain(|h| h.entry != *entry);
            if heads.is_empty() {
                self.paths.remove(path);
            }
        }
    }

    /// The `heads/` record of every touched path, the winners that moved and the paths whose
    /// heads changed.
    fn finish(&self, touched: Touched, mut writes: Vec<StoreOp>) -> Effects {
        let (mut changes, mut moved) = (Vec::new(), Vec::new());
        for (path, (before, was_total)) in touched {
            let path_tlv = path_tlv(&path);
            let key = heads_key(&self.space, &path_tlv);
            let heads = self.heads_of(&path);
            writes.push(if heads.is_empty() {
                StoreOp::Remove(key)
            } else {
                StoreOp::Insert(key, heads_record(&path_tlv, heads))
            });
            let (was, now) = (before.first().cloned(), self.winner(&path).cloned());
            if was.as_ref().map(|h| &h.entry) != now.as_ref().map(|h| &h.entry) {
                changes.push(ValueChange { was, now });
            }
            let top = highest(heads);
            if was_total != heads.len()
                || before
                    .iter()
                    .map(|h| &h.entry)
                    .ne(top.iter().map(|h| &h.entry))
            {
                moved.push(HeadsChange {
                    path,
                    before: before.into_iter().map(|h| h.entry).collect(),
                    after: top.to_vec(),
                    total: heads.len(),
                });
            }
        }
        Effects {
            writes,
            changes,
            heads: moved,
        }
    }
}

/// `after` without repeats and without `id` itself.
fn distinct(after: &[EntryRef], id: &EntryRef) -> Vec<EntryRef> {
    let mut out: Vec<EntryRef> = after.iter().filter(|r| *r != id).cloned().collect();
    out.sort();
    out.dedup();
    out
}

// -- Records ---------------------------------------------------------------------

/// A `heads/` record: the path TLV, then one `ENTRY_REF` per head.
fn heads_record(path_tlv: &[u8], heads: &[Head]) -> Bytes {
    let mut out = path_tlv.to_vec();
    out.extend_from_slice(&encode_refs(heads.iter().map(|h| &h.entry)));
    Bytes::from(out)
}

/// The path and heads a `heads/` record says; `None` when it is not one.
fn decode_heads_record(value: &Bytes) -> Result<(Name, Vec<EntryRef>), WireError> {
    let (mut path, mut refs) = (None, Vec::new());
    fields!(value.clone(), |v| {
        tlv::PATH => once(&mut path, read_name(v)?, "a path")?,
        tlv::ENTRY_REF => refs.push(read_ref(v)?),
    });
    Ok((path.ok_or(WireError::Missing("a path"))?, refs))
}

/// A `supers/` record: one `ENTRY_REF` per applied entry that names the key's
/// entry in its `after`.
pub(crate) fn encode_refs<'a>(refs: impl IntoIterator<Item = &'a EntryRef>) -> Bytes {
    let mut w = TlvWriter::new();
    for r in refs {
        write_ref(&mut w, r);
    }
    w.finish()
}

/// The entries a `supers/` record lists; `None` when it is not one.
pub(crate) fn decode_refs(record: &[u8]) -> Result<Vec<EntryRef>, WireError> {
    let mut refs = Vec::new();
    fields!(Bytes::copy_from_slice(record), |v| { tlv::ENTRY_REF => refs.push(read_ref(v)?) });
    Ok(refs)
}

/// A `named/` record: for each `(x, path)` whose `supers/` record lists the key's entry,
/// the `ENTRY_REF` of `x` and then the `PATH` TLV, in order.
pub(crate) fn encode_named(pairs: &[(EntryRef, Name)]) -> Bytes {
    let mut w = TlvWriter::new();
    for (x, path) in pairs {
        write_ref(&mut w, x);
        write_path(&mut w, path);
    }
    w.finish()
}

/// The `(x, path)` pairs a `named/` record lists: each `ENTRY_REF` followed by its `PATH`.
pub(crate) fn decode_named(record: &[u8]) -> Result<Vec<(EntryRef, Name)>, WireError> {
    let mut pairs = Vec::new();
    let mut pending: Option<EntryRef> = None;
    each(Bytes::copy_from_slice(record), |t, v| {
        match (t, pending.take()) {
            (tlv::ENTRY_REF, None) => pending = Some(read_ref(v)?),
            (tlv::PATH, Some(x)) => pairs.push((x, read_name(v)?)),
            _ => {
                return Err(WireError::Malformed(
                    "a named record is pairs of an ENTRY_REF and a PATH",
                ));
            }
        }
        Ok(true)
    })?;
    if pending.is_some() {
        return Err(WireError::Malformed(
            "a named record ends with an ENTRY_REF and no PATH",
        ));
    }
    Ok(pairs)
}

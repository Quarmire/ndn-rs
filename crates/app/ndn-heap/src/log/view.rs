//! Reads of what the log holds: markers, statuses, packets and what an
//! applied entry wrote. Borrows the log's parts rather than the log, so the
//! register can be changed while a closure reads through it.

use std::collections::BTreeMap;

use bytes::Bytes;
use ndn_foundation_types::Name;
use ndn_sync::DataStore;

use super::chain::{Dev, Status};
use super::{Log, decode_wire};
use crate::error::Refusal;
use crate::register::{Head, Write, decode_named, decode_refs};
use crate::seal::{self, Keys};
use crate::store::{Kind, Marker};
use crate::wire::{self, Body, Entry, EntryRef, Payload, log_name, signed_digest};

/// One write of an entry at one path: what a Put entry writes, or one put of a Puts entry.
#[derive(Clone, Debug)]
pub(super) struct Wrote {
    /// The path, relative to the space.
    pub path: Name,
    /// The value: inline, or (a Put entry's only) in pieces.
    pub payload: Payload,
    /// The heads of `path` it supersedes.
    pub after: Vec<EntryRef>,
}

pub(super) struct View<'a> {
    pub store: &'a dyn DataStore,
    pub space: &'a Name,
    pub keys: &'a Keys,
    pub devices: &'a BTreeMap<Name, Dev>,
}

impl<'a> View<'a> {
    pub(super) fn of(log: &'a Log) -> View<'a> {
        View {
            store: &log.store,
            space: &log.space,
            keys: &log.keys,
            devices: &log.devices,
        }
    }

    pub(super) fn marker(&self, device: &Name, seq: u64) -> Option<Marker> {
        Marker::read(self.store, device, self.space, seq)
    }

    pub(super) fn status(&self, device: &Name, seq: u64) -> Option<Status> {
        Status::decode(
            &self.store.get(&Kind::STATUS.seq(self.space, device, seq))?,
            device,
        )
    }

    /// The packet at the entry's name: the first one taken.
    pub(super) fn wire_at(&self, device: &Name, seq: u64) -> Option<Bytes> {
        self.store.get(&log_name(device, self.space, seq))
    }

    /// Every packet kept at the entry's name: the first, and the second one
    /// a device signed there (evidence).
    pub(super) fn wires_at(&self, device: &Name, seq: u64) -> Vec<Bytes> {
        let name = log_name(device, self.space, seq);
        self.store
            .get(&name)
            .into_iter()
            .chain(self.store.get(&Kind::EQUIVOCAL.of(&name)))
            .collect()
    }

    /// The entries that name `x`, digest included, in the `after` of their write at `path`
    /// (applied ones), by the [`supers_key`](crate::store::supers_key) of the two: a ref to
    /// other bytes at `x`'s name is another record.
    pub(super) fn namers(&self, key: &Name) -> Vec<EntryRef> {
        self.store
            .get(key)
            .and_then(|record| decode_refs(&record).ok())
            .unwrap_or_default()
    }

    /// Every `(target, path)` whose `supers/` record lists the applied entry whose
    /// [`named_key`](crate::store::named_key) is `key`.
    pub(super) fn named(&self, key: &Name) -> Vec<(EntryRef, Name)> {
        self.store
            .get(key)
            .and_then(|record| decode_named(&record).ok())
            .unwrap_or_default()
    }

    /// The writes an entry makes, one per path, a sealed one opened under the key held;
    /// `None` if it is not a write or cannot be opened.
    pub(super) fn opened_writes(&self, entry: &Entry, name: &Name) -> Option<Vec<Wrote>> {
        let one = |put: wire::PutBody| {
            vec![Wrote {
                path: put.path,
                payload: put.payload,
                after: entry.after.clone(),
            }]
        };
        let many = |puts: wire::PutsBody| {
            puts.puts
                .into_iter()
                .map(|p| Wrote {
                    path: p.path,
                    payload: Payload::Inline(p.value),
                    after: p.after,
                })
                .collect()
        };
        match &entry.body {
            Body::Put(put) => Some(one(put.clone())),
            Body::Puts(puts) => Some(many(puts.clone())),
            Body::Sealed(sealed) => {
                let key = self.keys.key(self.space, &sealed.epoch)?;
                let plain = seal::open_payload(key, name, &sealed.sealed)?;
                wire::decode_sealed_plain(&plain).ok().map(one)
            }
            Body::SealedPuts(sealed) => {
                let key = self.keys.key(self.space, &sealed.epoch)?;
                let plain = seal::open_payload(key, name, &sealed.sealed)?;
                wire::decode_sealed_puts(&plain).ok().map(many)
            }
            Body::Members(_) | Body::Epoch(_) => None,
        }
    }

    /// The writes the entry `r` carries, opened if sealed and under the key
    /// held; `None` when its packet is not held as those bytes, or is no
    /// write, or cannot be opened.
    fn writes_of(&self, r: &EntryRef) -> Option<Vec<Wrote>> {
        let (entry, digest) = decode_wire(&self.wire_at(&r.device, r.seq)?)?;
        if digest != r.digest {
            return None;
        }
        self.opened_writes(&entry, &log_name(&r.device, self.space, r.seq))
    }

    /// The paths the entry `r` writes, whether or not it is a head now; `None` when it is no
    /// write (a Members or Epoch entry) or is not held as those bytes or cannot be opened.
    pub(super) fn paths_written(&self, r: &EntryRef) -> Option<Vec<Name>> {
        Some(self.writes_of(r)?.into_iter().map(|w| w.path).collect())
    }

    /// The writes of the applied entry `r`, opened; `None` when it is not held, not applied,
    /// or not a write.
    pub(super) fn applied_writes(&self, r: &EntryRef) -> Option<Vec<Wrote>> {
        if self.status(&r.device, r.seq).is_some() {
            return None;
        }
        self.writes_of(r)
    }

    /// The heads the applied entry `r` makes, one per path; `None` when it is not held, not
    /// applied, or not a write. The register asks for them when an entry it superseded
    /// returns.
    pub(super) fn head_of(&self, r: &EntryRef) -> Option<Vec<Head>> {
        let writes = self.applied_writes(r)?;
        let person = &self.devices.get(&r.device)?.person;
        Some(
            writes
                .iter()
                .map(|w| head_for(r, w, person.clone()).0)
                .collect(),
        )
    }

    /// The payload the applied entry `r` wrote at `path`.
    pub(super) fn payload_of(&self, r: &EntryRef, path: &Name) -> Option<Payload> {
        let writes = self.writes_of(r)?;
        writes
            .into_iter()
            .find(|w| w.path == *path)
            .map(|w| w.payload)
    }
}

/// The head the write `w` of the entry `r`, by `person`, makes, with the refs it supersedes.
pub(super) fn head_for(r: &EntryRef, w: &Wrote, person: Name) -> Write {
    let (removal, size) = match &w.payload {
        Payload::Inline(bytes) => (bytes.is_empty(), bytes.len() as u64),
        Payload::Blob { size, .. } => (false, *size),
    };
    let head = Head {
        entry: r.clone(),
        path: w.path.clone(),
        person,
        removal,
        size,
    };
    (head, w.after.clone())
}

// -- What a revocation cut reads ---------------------------------------------------

/// Where one held entry stands, as a revocation cut sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Standing {
    /// Applied, or held closed: a cut may keep it.
    Live,
    /// Verified and does not decode: a cut leaves it out and lists it.
    Unreadable,
    /// Refused as outside a cut while its writer's person still writes: only
    /// the revocation of its key does that.
    Revoked,
    /// Any other refusal, or waiting on a removal cut: not the key's work a
    /// cut vouches for.
    Gone,
}

/// One entry held of a device: what a cut reads of it.
#[derive(Clone, Debug)]
pub(crate) struct HeldEntry {
    /// Its seq.
    pub seq: u64,
    /// Where it stands.
    pub standing: Standing,
    /// What was kept when it was verified; `None` if the record is gone or
    /// cannot be read.
    pub marker: Option<Marker>,
    /// The packet at its name, only if it is the one the marker verified.
    pub wire: Option<Bytes>,
}

impl Log {
    /// Call `f` for every entry held of `device` in this space, by seq, one
    /// at a time (a packet is read only for the entry at hand).
    pub(crate) fn each_held(&self, device: &Name, mut f: impl FnMut(HeldEntry)) {
        let Some(dev) = self.devices.get(device) else {
            return;
        };
        let view = self.view();
        let writes = self.fold.is_writer(&dev.person);
        for seq in dev.held.seqs() {
            let standing = match view.status(device, seq) {
                None | Some(Status::Closed) => Standing::Live,
                Some(Status::Unreadable) => Standing::Unreadable,
                Some(Status::Refused(Refusal::OutsideCut(_))) if writes => Standing::Revoked,
                Some(_) => Standing::Gone,
            };
            let marker = view.marker(device, seq);
            let wire = view
                .wire_at(device, seq)
                .filter(|w| marker.is_some_and(|m| signed_digest(w) == m.signed_digest));
            f(HeldEntry {
                seq,
                standing,
                marker,
                wire,
            });
        }
    }

    /// The names of the entries held of `person`'s devices that are refused for what a later
    /// cut or trust context can change (outside a cut, or not trusted): the ones a re-admission
    /// may let in.
    pub(crate) fn refused_names(&self, person: &Name) -> Vec<Name> {
        let view = self.view();
        let mut out = Vec::new();
        for (device, dev) in self.devices.iter().filter(|(_, d)| d.person == *person) {
            for seq in dev.held.seqs() {
                if view
                    .status(device, seq)
                    .as_ref()
                    .is_some_and(Status::awaits_trust)
                {
                    out.push(log_name(device, &self.space, seq));
                }
            }
        }
        out
    }
}

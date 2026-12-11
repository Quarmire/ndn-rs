//! This device's own entries: a put, a Members entry, an Epoch entry, and
//! the cut a removal lists (plan 3.5 "Own put").

use ndn_foundation_types::Name;
use ndn_security::confidentiality::ContentKey;
use ndn_sync::StoreOp;

use super::admit::{Fresh, link_of};
use super::chain::Status;
use super::*;
use crate::wire::{
    AFTER_MAX, Body, Entry, EntryRef, MembersBody, Op, Prev, PutAt, PutsBody, Role, SealedBody,
    SignError, WireError,
};

impl Log {
    /// Sign, store and apply an own write of `payload` at `path`. `extra` are
    /// store writes that belong to the same batch (the pieces of a blob).
    /// An empty inline payload removes the path.
    ///
    /// `merged` names the heads the write supersedes: `None` is every head this log holds
    /// now, as many as an entry names ([`Register::after_for_put`]); `Some(ids)` is exactly
    /// `ids` (which [`Log::merged_after`] checks under this same lock), so a head that
    /// arrived after the caller read the heads is still a head.
    ///
    /// [`HeapError::NotReady`] while the space's creation (or the epoch's
    /// key, in a sealed space) has not been seen, [`HeapError::NotAllowed`]
    /// when this device's person is not a writer.
    pub(crate) fn put(
        &mut self,
        path: &Name,
        payload: Payload,
        extra: Vec<StoreOp>,
        merged: Option<&[EntryRef]>,
        now: u64,
    ) -> Result<Step, HeapError> {
        let epoch = self.judge_own()?;
        if let Some(ticket) = self.gate()? {
            return Ok(Step::Wait(ticket));
        }
        let after = match merged {
            None => self.register.after_for_put(path),
            Some(ids) => self.merged_after(path, ids)?,
        };
        let put = PutBody {
            path: path.clone(),
            payload,
        };
        let body = match epoch {
            None => Body::Put(put),
            Some(epoch) => {
                let name = log_name(&self.device, &self.space, self.next_seq);
                let key = self
                    .keys
                    .key(&self.space, &epoch)
                    .expect("judge_own found the key of the epoch in force");
                let plain = wire::encode_sealed_plain(&put).map_err(|e| wire_error(path, e))?;
                Body::Sealed(SealedBody {
                    sealed: seal::seal_payload(key, &name, &plain),
                    epoch,
                })
            }
        };
        self.sign_next(Some(path), body, after, extra, now)
    }

    /// Sign, store and apply an own Puts entry: each of `puts` is a path, its value (inline,
    /// empty for a removal) and the heads it merged (`None`: the heads of the path held now,
    /// as [`Log::put`]; `Some(ids)`: exactly `ids`, checked as [`Log::merged_after`] checks
    /// them). One entry names at most `PUT_REFS_MAX` (64) heads in all: what the `Some` puts
    /// name is taken first, and what is left is spread over the `None` puts by rank, the
    /// winner of each path first, then the second head of each, and so on; a head it leaves
    /// out stays a head, as for a plain Put with more heads than it can name. The entry is
    /// refused before anything is signed when the format cannot carry it
    /// ([`HeapError::TooLarge`] past `ENTRY_MAX` or, sealed, `SEALED_MAX`: split the puts over
    /// several calls).
    pub(crate) fn put_many(
        &mut self,
        puts: &[(Name, Bytes, Option<Vec<EntryRef>>)],
        now: u64,
    ) -> Result<Step, HeapError> {
        let epoch = self.judge_own()?;
        if let Some(ticket) = self.gate()? {
            return Ok(Step::Wait(ticket));
        }
        let mut afters: Vec<Vec<EntryRef>> = Vec::with_capacity(puts.len());
        for (path, _, merged) in puts {
            afters.push(match merged {
                None => Vec::new(),
                Some(ids) => self.merged_after(path, ids)?,
            });
        }
        let named: usize = afters.iter().map(Vec::len).sum();
        let mut left = wire::PUT_REFS_MAX.saturating_sub(named);
        let heads: Vec<Option<Vec<EntryRef>>> = puts
            .iter()
            .map(|(path, _, merged)| merged.is_none().then(|| self.register.after_for_put(path)))
            .collect();
        for rank in 0..AFTER_MAX {
            for (after, heads) in afters.iter_mut().zip(&heads) {
                if left == 0 {
                    break;
                }
                if let Some(head) = heads.as_ref().and_then(|h| h.get(rank)) {
                    after.push(head.clone());
                    left -= 1;
                }
            }
        }
        let mut body = PutsBody {
            puts: Vec::with_capacity(puts.len()),
        };
        for ((path, bytes, _), after) in puts.iter().zip(afters) {
            body.puts.push(PutAt {
                path: path.clone(),
                value: bytes.clone(),
                after,
            });
        }
        let space = self.space.clone();
        let body = match epoch {
            None => Body::Puts(body),
            Some(epoch) => {
                let name = log_name(&self.device, &self.space, self.next_seq);
                let key = self
                    .keys
                    .key(&self.space, &epoch)
                    .expect("judge_own found the key of the epoch in force");
                let plain = wire::encode_sealed_puts(&body).map_err(|e| wire_error(&space, e))?;
                Body::SealedPuts(SealedBody {
                    sealed: seal::seal_payload(key, &name, &plain),
                    epoch,
                })
            }
        };
        self.sign_next(None, body, vec![], vec![], now)
    }

    /// The `after` of a write that merged exactly `ids` at `path`: sorted and without repeats,
    /// and refused (before anything is signed) when it names more than an entry can, or an
    /// entry that is not applied here as a write at `path` (an entry of another path or a
    /// Members or Epoch entry is refused, head or not). An entry applied at `path` that is no
    /// head any more is accepted: whatever superseded it stays a head.
    fn merged_after(&self, path: &Name, ids: &[EntryRef]) -> Result<Vec<EntryRef>, HeapError> {
        let mut after = ids.to_vec();
        after.sort();
        after.dedup();
        if after.len() > AFTER_MAX {
            return Err(HeapError::BadRequest {
                why: format!(
                    "{} distinct heads are more than the {AFTER_MAX} an entry can name; merge \
                     in rounds: put the merge of at most {AFTER_MAX} of them, then of the rest \
                     and that merge (`Merged::open` lists what is left)",
                    after.len()
                ),
            });
        }
        for id in &after {
            let name = id.name(&self.space);
            if !self.applied(id) {
                return Err(HeapError::NotReady {
                    name,
                    why: "it is not an applied entry of this space here (not held yet, refused, \
                          held closed or outside a cut), so it cannot be named as merged; read \
                          the heads again with `kept_all`, or try again once it is applied"
                        .into(),
                });
            }
            match self.view().paths_written(id) {
                Some(at) if at.contains(path) => {}
                Some(at) => {
                    let at = at
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ");
                    return Err(HeapError::BadRequest {
                        why: format!(
                            "{name} is an entry at {at}, not at {path}, so it cannot be named \
                             as merged here; merge only the heads of {path} (`kept_all` lists \
                             them)"
                        ),
                    });
                }
                None => {
                    return Err(HeapError::BadRequest {
                        why: format!(
                            "{name} writes no path (a Members or Epoch entry), so it cannot be \
                             named as merged at {path}; merge only the heads of {path} \
                             (`kept_all` lists them)"
                        ),
                    });
                }
            }
        }
        Ok(after)
    }

    /// Sign a Members entry (the space's creation, additions, removals). Only
    /// a device of the owner's namespace may.
    pub(crate) fn sign_members(&mut self, body: MembersBody, now: u64) -> Result<Step, HeapError> {
        self.owner_only()?;
        if let Some(ticket) = self.gate()? {
            return Ok(Step::Wait(ticket));
        }
        self.sign_next(None, Body::Members(body), vec![], vec![], now)
    }

    /// Sign an Epoch entry for `audience`: a fresh key, stored (wrapped to
    /// this device's seal key) in the batch of the entry that carries its
    /// check. Only a device of the owner's namespace may.
    pub(crate) fn sign_epoch(&mut self, audience: Vec<Name>, now: u64) -> Result<Step, HeapError> {
        self.owner_only()?;
        if let Some(ticket) = self.gate()? {
            return Ok(Step::Wait(ticket));
        }
        let epoch = EpochId {
            creator: self.device.clone(),
            seq: self.next_seq,
        };
        let key = ContentKey::generate();
        let key_check = seal::key_check(&key, &self.space, &epoch);
        self.keys.hold(&self.space, epoch.clone(), key);
        let (at, stored) = self
            .keys
            .record(&self.space, &epoch)
            .expect("the key was just held")
            .map_err(HeapError::local)?;
        let body = Body::Epoch(wire::EpochBody {
            key_check,
            audience,
        });
        let after = self.epoch_tips();
        self.sign_next(None, body, after, vec![StoreOp::Insert(at, stored)], now)
    }

    /// The Epoch entries no held epoch replaces: what a new Epoch entry
    /// replaces, so that it is the one in force whatever the order of their
    /// creators' names. The greatest [`AFTER_MAX`] when there are more.
    fn epoch_tips(&self) -> Vec<EntryRef> {
        let mut refs = Vec::new();
        for id in self.fold.epoch_tips().into_iter().rev().take(AFTER_MAX) {
            let named = self.fold.epoch_body(&id);
            let digest = self
                .view()
                .wires_at(&id.creator, id.seq)
                .iter()
                .filter_map(decode_wire)
                .find(|(entry, _)| matches!(&entry.body, Body::Epoch(b) if Some(b) == named))
                .map(|(_, digest)| digest);
            if let Some(digest) = digest {
                refs.push(EntryRef {
                    device: id.creator,
                    seq: id.seq,
                    digest,
                });
            }
        }
        refs
    }

    /// Whether this device is an owner device: its name is under the space's
    /// owner's, its key is vouched for as the owner's person, and its role is
    /// `admin` or `member` ([`crate::trust::owner_capable`]): the rule
    /// admission applies to Members and Epoch entries, so a guest or node
    /// device of the owner is none. The refusal says what to do.
    pub(crate) fn owner_only(&self) -> Result<(), HeapError> {
        if wire::owns(&self.space, &self.key)
            && self.person == *self.fold.owner()
            && self.own_capable
        {
            Ok(())
        } else {
            Err(HeapError::NotOwner {
                space: self.space.clone(),
            })
        }
    }

    /// Whether this device keeps the record of the devices it grants epoch keys to (spec §6.5:
    /// a reader's lapse owes a new epoch): it is an owner device of a sealed space.
    pub(crate) fn tracks_grantees(&self) -> bool {
        self.sealed() && self.fold.create() == Some(false) && self.owner_only().is_ok()
    }

    /// The judge says `device` stands as an owner device (`capable`) or does
    /// not: [`crate::trust::owner_capable`], read again (the context that
    /// governs its key was replaced, or the rule changed). What it signed is
    /// judged again by the new standing, as when a new entry of it tells.
    pub(crate) fn restand(&mut self, device: &Name, capable: bool) -> Effects {
        let mut fx = Effects::default();
        if *device == self.device {
            self.own_capable = capable;
        }
        let Some(dev) = self.devices.get_mut(device) else {
            return fx;
        };
        if dev.owner_capable == capable {
            return fx;
        }
        dev.owner_capable = capable;
        let person = dev.person.clone();
        self.write_ledger(device);
        self.queue.push(Scope::Persons(BTreeSet::from([person])));
        self.settle(&mut fx);
        fx
    }

    /// Whether the owner's logs are whole below what this device holds of them: no seq of another
    /// owner device lies missing under one it holds. A members or epoch entry is signed only by
    /// an owner device, so until the holes are filled the fold may lack who the space lists (a
    /// writer, or a reader, the entry in the hole adds): a device the fold refuses cannot tell
    /// that it may not write, and says to ask again ([`HeapError::NotReady`]), not that it may
    /// not. A device the fold allows writes: an entry in a hole that removes it binds what it
    /// signs after the cut it names, as any removal that has not reached a device yet does (o1),
    /// and a put never waits on other devices (p1). A gap an entry declared is no hole; this
    /// device's own log is not asked (its lost entries are fetched back from peers and its
    /// structural entries replay from the store).
    pub(crate) fn owner_whole(&self) -> Result<(), HeapError> {
        let owner = self.fold.owner();
        let hole = self.devices.iter().find(|(device, dev)| {
            **device != self.device
                && dev.person == *owner
                && dev.owner_capable
                && dev.held.prefix_with(&dev.voids()) < dev.high()
        });
        match hole {
            None => Ok(()),
            Some((device, _)) => Err(HeapError::NotReady {
                name: self.space.clone(),
                why: format!(
                    "this device does not hold every entry of the owner's device {device} below the newest it holds, so it cannot tell who the space lists yet"
                ),
            }),
        }
    }

    /// Whether this device may write now, and the epoch to seal in (none in a
    /// public space).
    pub(crate) fn judge_own(&self) -> Result<Option<EpochId>, HeapError> {
        let not_ready = |why: &str| HeapError::NotReady {
            name: self.space.clone(),
            why: why.into(),
        };
        let Some(public) = self.fold.create() else {
            return Err(not_ready(
                "this device has not seen the space's creation, so it cannot tell whether it may write",
            ));
        };
        if self.person == *self.fold.owner() && !self.own_capable {
            return Err(HeapError::NotAllowed {
                space: self.space.clone(),
                refused: crate::error::Access::Write,
                why: "this device belongs to the owner's namespace but is no owner device (its \
                      role is not `admin` or `member`: a `guest` or `node` device, or one with \
                      no role, writes nothing as the owner); write from an `admin` or `member` \
                      device of the owner"
                    .into(),
            });
        }
        if !self.fold.is_writer(&self.person) {
            self.owner_whole()?;
            return Err(HeapError::NotAllowed {
                space: self.space.clone(),
                refused: crate::error::Access::Write,
                why: "this device's person is not a writer of the space; ask the owner to \
                      add it as a writer"
                    .into(),
            });
        }
        if public {
            return Ok(None);
        }
        let epoch = self.fold.in_force().ok_or_else(|| {
            not_ready("no epoch of the space is in force yet, so nothing can be sealed")
        })?;
        if self.keys.key(&self.space, &epoch).is_none() {
            return Err(not_ready(&format!(
                "the key of the epoch in force (made by {} at its seq {}) has not arrived yet; \
                 it is asked for: put again once it is here",
                epoch.creator, epoch.seq
            )));
        }
        Ok(Some(epoch))
    }

    /// `Ok(None)`: the next seq may be signed now; `Some(ticket)`: wait for it.
    fn gate(&self) -> Result<Option<Ticket>, HeapError> {
        if self.next_seq <= self.head() {
            return Err(HeapError::local(format!(
                "this device holds an entry of its own at seq {}, the last seq there is, so it \
                 can sign no more in this space; use another device or another space",
                self.head()
            )));
        }
        Ok(self.reservation.sign_gate(self.next_seq)?)
    }

    /// The link the next own entry states: the stored tip, dense or with the
    /// signed gap statement; the zero digest when nothing is held.
    fn own_prev(&self, seq: u64) -> Option<Prev> {
        let tip = self.own_tip.unwrap_or_default();
        (seq > 1).then_some(Prev {
            digest: tip.digest,
            seq: (tip.seq.checked_add(1) != Some(seq)).then_some(tip.seq),
        })
    }

    /// Sign the next own entry with `body`, store it and everything that goes
    /// with it in one batch, apply it.
    fn sign_next(
        &mut self,
        subject: Option<&Name>,
        body: Body,
        after: Vec<EntryRef>,
        extra: Vec<StoreOp>,
        now: u64,
    ) -> Result<Step, HeapError> {
        let seq = self.next_seq;
        let entry = Entry {
            prev: self.own_prev(seq),
            after,
            body,
        };
        let subject = subject.unwrap_or(&self.space);
        let name = log_name(&self.device, &self.space, seq);
        let packet = wire::sign_entry(&*self.signer, &name, &entry).map_err(|e| match e {
            SignError::Wire(e) => wire_error(subject, e),
            signer @ SignError::Signer { .. } => HeapError::local(signer),
        })?;
        let id = EntryRef {
            device: self.device.clone(),
            seq,
            digest: signed_digest(&packet),
        };
        let structural = matches!(entry.body, Body::Members(_) | Body::Epoch(_));
        let mut fx = Effects::default();
        if let Some(after) = entry.prev.and_then(|p| p.seq) {
            fx.alerts.push(Alert::GapSigned {
                after,
                resumed: seq,
            });
        }
        let link = link_of(&entry.prev, seq).unwrap_or_default();
        self.store.apply(extra);
        let person = self.person.clone();
        let fresh = Fresh {
            id: &id,
            wire: &packet,
            person: &person,
            owner_capable: self.own_capable,
            key_digest: self.key_digest,
            link,
            verdict: Ok(&entry),
        };
        self.store_fresh(fresh, now, &mut fx);
        self.next_seq = seq.saturating_add(1);
        fx.publish = Some(Publish { seq, structural });
        self.settle(&mut fx);
        Ok(Step::Done(id, fx))
    }

    /// What a removal of `person` binds: per device of the person this device
    /// knows, the highest entry it holds that passed admission (applied, or
    /// closed for want of its epoch's key) and its signed digest. A refused
    /// fork above it is no tip: the honest history below would wait for it
    /// for good. What it never held is outside the cut. The node decides how
    /// long it looked for more before asking (`Config.first_look`).
    pub(crate) fn removal_tips(&self, person: &Name) -> Vec<EntryRef> {
        let view = self.view();
        self.devices
            .iter()
            .filter(|(_, d)| d.person == *person)
            .filter_map(|(device, d)| {
                let mut at = d.held.max();
                while let Some(seq) = at {
                    if matches!(view.status(device, seq), None | Some(Status::Closed)) {
                        return Some(EntryRef {
                            device: device.clone(),
                            seq,
                            digest: view.marker(device, seq)?.signed_digest,
                        });
                    }
                    at = d.held.below(seq);
                }
                None
            })
            .collect()
    }

    /// The operations that remove `person` from every role: a `Remove` of
    /// each Add of the person that stands. Only a writer Add's Remove binds
    /// [`Log::removal_tips`] (the fold reads no tips of a reader's); they
    /// are spread over as many Removes of the Add as an entry holds, which
    /// the fold unites.
    pub(crate) fn remove_ops(&self, person: &Name) -> Vec<Op> {
        let tips = self.removal_tips(person);
        self.fold
            .standing_adds(person)
            .into_iter()
            .flat_map(|(id, role)| {
                remove_with_tips(id, if role == Role::Writer { &tips } else { &[] })
            })
            .collect()
    }
}

/// Whether a Members entry with `ops` can be signed: what the format and the
/// packet allow, with the longest chain link an entry states.
fn fits(ops: &[Op]) -> bool {
    Entry {
        prev: Some(Prev {
            digest: [1; 32],
            seq: Some(u64::MAX),
        }),
        after: Vec::new(),
        body: Body::Members(MembersBody {
            create: None,
            ops: ops.to_vec(),
        }),
    }
    .encode()
    .is_ok()
}

/// `items`, in order, as the fewest runs that each satisfy `fits` (a run of
/// one always stands).
fn pack<T>(items: impl IntoIterator<Item = T>, fits: impl Fn(&[T]) -> bool) -> Vec<Vec<T>> {
    let mut out = Vec::new();
    let mut run: Vec<T> = Vec::new();
    for item in items {
        run.push(item);
        if run.len() > 1 && !fits(&run) {
            let last = run.pop().expect("just pushed");
            out.push(std::mem::replace(&mut run, vec![last]));
        }
    }
    out.extend(Some(run).filter(|run| !run.is_empty()));
    out
}

/// `Remove`s of `id` that together bind `tips`, each of which fits an entry
/// (one with no tips when there are none).
fn remove_with_tips(id: [u8; 16], tips: &[EntryRef]) -> Vec<Op> {
    let fits_one = |run: &[EntryRef]| {
        fits(&[Op::Remove {
            id,
            tips: run.to_vec(),
        }])
    };
    let mut runs = pack(tips.iter().cloned(), fits_one);
    runs.resize_with(runs.len().max(1), Vec::new);
    runs.into_iter()
        .map(|tips| Op::Remove { id, tips })
        .collect()
}

/// `ops` as the bodies of as few Members entries as the entry limits allow:
/// no more operations than one carries, and no more octets than a packet.
pub(crate) fn pack_ops(ops: Vec<Op>) -> Vec<Vec<Op>> {
    pack(ops, fits)
}

/// A wire limit as the API says it.
fn wire_error(subject: &Name, e: WireError) -> HeapError {
    match e {
        WireError::TooLarge { max, .. } => HeapError::TooLarge {
            name: subject.clone(),
            limit: max as u64,
        },
        other => HeapError::BadRequest {
            why: other.to_string(),
        },
    }
}

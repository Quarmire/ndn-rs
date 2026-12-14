//! `AttachedSpace`: the backend of a [`Heap`](crate::Heap) whose space the holder of another
//! process has (`SHAPES-ATTACH.md` §4.2, §4.10).
//!
//! * **Reads that need no round trip** (`members`, `ready`, `epoch`, `holds_epoch_key`,
//!   `owner_device`, `started_unclean`, `rolled_back`, `rollbacks`) answer from the state mirror
//!   ([`Mirror`]): the last `SPACE_STATE` the holder pushed.
//! * **Calls** (`put`, `put_merged`, `put_many`, `kept`, `kept_all`, `change`,
//!   `verify_answer_proof`) cross as `PUT`, `PUT_MANY`, `KEPT`, `CHANGE`, `VERIFY` and rebuild
//!   the exact error variant the holder refused
//!   with. A write the mirror's right shows is refused (a read-only grant) is refused here, with
//!   the holder's own words, and nothing is sent. A value over 64 MiB is `TooLarge` before any
//!   octet is copied; one over 112 KiB goes by `send_with_blob`.
//! * **`get`** and **`serve`** are `feed` and `serve`; **`emit`** runs in the app, through the
//!   delegated channels of `channel` (the holder signs the checkpoints, no frame crosses it).
//! * **`RELEASE`** is sent when the last handle on the space's cell in this process is gone
//!   (the `Heap`s, their `Items` and `Serving`s hold the cell).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use ndn_foundation_types::Name;
use parking_lot::Mutex;

use super::auth::{OfferRequest, Right, refusal_words};
use super::channel::Emitters;
use super::mirror::{Applied, Mirror};
use super::node::{Answer, Bound, Expect, Failed, Lane, Shared};
use super::serve;
use super::wire::{self, INLINE_MAX, PROOF_MAX, Record, Value};
use crate::chan::items::Items;
use crate::chan::tx::{Refused, TxChannel};
use crate::chan::verbs::{EmitError, EmitOptions, GetOptions, Live, Select, StateNotices};
use crate::error::{Access, HeapError};
use crate::log::Members;
use crate::query::{Handler, ProofError, SERVE_PREFIXES_MAX, ServeError, Serving, VerifiedAnswer};
use crate::register::{EntryId, Item};
use crate::space::{
    Forget, Forgotten, MERGED_MAX, MembersChange, Merged, PutOne, PutOptions, SpaceCell,
    check_forget, check_puts,
};
use crate::wire::{EpochId, PAYLOAD_MAX, check_path};

/// What the handles on one attached space share.
pub(crate) struct SpaceShared {
    node: Arc<Shared>,
    name: Name,
    mirror: Arc<Mirror>,
    applied: Arc<Applied>,
    /// The holder answered the `OPEN` (or `CREATE`, `JOIN`): `RELEASE` is owed when the space
    /// is let go.
    open: AtomicBool,
    /// The prefixes this space serves through this app, registered or being registered.
    serving: Mutex<BTreeSet<Name>>,
    /// The new holder's grant no longer names the space: every call says so.
    denied: Mutex<Option<HeapError>>,
    /// The space was carried over a demotion: its handles exist, no holder has opened it yet.
    carried: AtomicBool,
    /// The channels of the app's emissions in this space, one for each mode.
    emitters: Emitters,
}

impl Drop for SpaceShared {
    fn drop(&mut self) {
        if self.open.load(Ordering::Acquire) {
            self.node.release(&self.name);
        }
        // The channels this app writes in the space are closed at the holder.
        self.emitters.close_all();
        self.node.forget_cell(&self.name);
    }
}

/// The attached backend of a cell: cheap to clone, one `SpaceShared` behind it.
#[derive(Clone)]
pub(crate) struct AttachedSpace {
    shared: Arc<SpaceShared>,
}

impl AttachedSpace {
    /// A space of `node` that the holder has not said anything of yet.
    pub(crate) fn new(node: &Arc<Shared>, name: Name) -> AttachedSpace {
        AttachedSpace {
            shared: Arc::new(SpaceShared {
                node: Arc::clone(node),
                name,
                mirror: Arc::new(Mirror::new()),
                applied: Arc::new(Applied::new()),
                open: AtomicBool::new(false),
                serving: Mutex::new(BTreeSet::new()),
                denied: Mutex::new(None),
                carried: AtomicBool::new(false),
                emitters: Emitters::default(),
            }),
        }
    }

    pub(crate) fn name(&self) -> &Name {
        &self.shared.name
    }

    pub(crate) fn mirror(&self) -> &Arc<Mirror> {
        &self.shared.mirror
    }

    pub(crate) fn node(&self) -> &Arc<Shared> {
        &self.shared.node
    }

    pub(crate) fn applied_set(&self) -> &Arc<Applied> {
        &self.shared.applied
    }

    /// Whether the holder answered the open.
    pub(crate) fn is_open(&self) -> bool {
        self.shared.open.load(Ordering::Acquire)
    }

    /// Whether this space belongs to `node`.
    pub(crate) fn on(&self, node: &Arc<Shared>) -> bool {
        Arc::ptr_eq(&self.shared.node, node)
    }

    /// The holder answered the open: the space is open, if it pushed its state first.
    pub(crate) fn opened(&self) -> Result<(), String> {
        if !self.shared.mirror.known() {
            return Err(format!(
                "the holder opened {} and pushed no state of it before it answered",
                self.shared.name
            ));
        }
        self.shared.open.store(true, Ordering::Release);
        Ok(())
    }

    /// The space of a process that handed its node over ([`Node::demote`](crate::Node::demote)):
    /// the handles on `name` exist already and the holder is yet to be reached, so the space is
    /// carried (live, not open at a holder) and its mirror shows `body`, the state the held space
    /// had. The next `rebind` opens it on the new link.
    pub(crate) fn carried(
        node: &Arc<Shared>,
        name: Name,
        body: wire::SpaceStateBody,
    ) -> AttachedSpace {
        let space = AttachedSpace::new(node, name);
        space.shared.mirror.apply(body);
        space.shared.carried.store(true, Ordering::Release);
        space
    }

    /// Whether the space has handles that a `rebind` opens again: it is open at a holder, or it
    /// was carried over a demotion and is waiting for one.
    pub(crate) fn is_live(&self) -> bool {
        self.is_open() || self.shared.carried.load(Ordering::Acquire)
    }

    /// The new holder answered the `OPEN` of a carried space: it is open there now.
    pub(crate) fn settle_carried(&self) {
        if self.shared.carried.swap(false, Ordering::AcqRel) {
            self.shared.open.store(true, Ordering::Release);
        }
    }

    // -- What the mirror answers -----------------------------------------------------------------

    pub(crate) fn members(&self) -> Members {
        self.shared.mirror.now().members.clone()
    }

    pub(crate) fn members_known(&self) -> bool {
        self.shared.mirror.now().members_known
    }

    pub(crate) fn owner_device(&self) -> Result<(), HeapError> {
        match &self.shared.mirror.now().owner_device {
            Ok(()) => Ok(()),
            Err(_) => Err(HeapError::NotOwner {
                space: self.shared.name.clone(),
            }),
        }
    }

    pub(crate) fn started_unclean(&self) -> bool {
        self.shared.mirror.now().started_unclean
    }

    pub(crate) fn rolled_back(&self) -> bool {
        self.shared.mirror.now().rolled_back
    }

    pub(crate) fn rollbacks(&self) -> u64 {
        self.shared.mirror.now().rollbacks
    }

    pub(crate) fn epoch(&self) -> Option<(EpochId, bool)> {
        self.shared.mirror.now().epoch.clone()
    }

    pub(crate) fn holds_epoch_key(&self) -> bool {
        self.shared.mirror.now().holds_epoch_key
    }

    pub(crate) fn ready(&self) -> bool {
        self.shared.mirror.now().ready
    }

    pub(crate) fn applied(&self, id: &EntryId) -> bool {
        self.shared.applied.contains(id)
    }

    // -- What the grant allows -------------------------------------------------------------------

    /// What a new holder's grant did to this space: it no longer names it (a `rebind` found the
    /// holder refusing the `OPEN`), so every call refuses in the holder's words and sends nothing.
    pub(crate) fn denied(&self) -> Option<HeapError> {
        self.shared.denied.lock().clone()
    }

    /// Set or clear the denial (a `rebind`).
    pub(crate) fn set_denied(&self, denied: Option<HeapError>) {
        *self.shared.denied.lock() = denied;
    }

    /// `Err` when the grant no longer names the space.
    fn allowed(&self) -> Result<(), HeapError> {
        self.denied().map_or(Ok(()), Err)
    }

    /// The right the app has on the space, as the holder last pushed it. It **only ever narrows
    /// what the app does locally** (a refusal made here, with the holder's words, before anything
    /// is sent): the holder judges every record against the grant it holds, so a holder that
    /// pushes a wider right than the grant gives (a bug, or a hostile holder) gains the app
    /// nothing it could not already ask the holder for, and one that pushes a narrower right
    /// only makes the app refuse more than it must.
    fn right(&self) -> Right {
        self.shared.mirror.now().right
    }

    /// The refusal of the grant for `needs`, in the holder's words, when the mirror's right is
    /// below it; nothing is sent.
    fn need(&self, needs: Right) -> Result<(), HeapError> {
        self.allowed()?;
        let has = self.right();
        if has.allows(needs) {
            return Ok(());
        }
        Err(HeapError::NotAllowed {
            space: self.shared.name.clone(),
            refused: needs.into(),
            why: refusal_words(
                &self.shared.node.config.app,
                &self.shared.name,
                Some(has),
                needs,
            ),
        })
    }

    // -- Calls -----------------------------------------------------------------------------------

    pub(crate) async fn put(
        &self,
        path: &Name,
        bytes: Bytes,
        opts: PutOptions,
    ) -> Result<EntryId, HeapError> {
        Ok(self.write(path, bytes, opts, None).await?.0)
    }

    pub(crate) async fn put_merged(
        &self,
        path: &Name,
        bytes: Bytes,
        merged: &[EntryId],
        opts: PutOptions,
    ) -> Result<Merged, HeapError> {
        let (id, open) = self.write(path, bytes, opts, Some(merged)).await?;
        Ok(Merged { id, open })
    }

    /// `PUT_MANY`: refused here as the held `put_many` refuses before signing (the same
    /// [`check_puts`]), then the holder's `put_many`, answered `DONE` with the one entry.
    pub(crate) async fn put_many(&self, puts: &[PutOne]) -> Result<EntryId, HeapError> {
        self.need(Right::Write)?;
        check_puts(puts)?;
        let puts: Vec<PutOne> = puts
            .iter()
            .map(|p| PutOne {
                merged: p.merged.as_ref().map(|ids| {
                    ids.iter()
                        .cloned()
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect()
                }),
                ..p.clone()
            })
            .collect();
        let space = self.shared.name.clone();
        // Flushed at the holder as a held `put_many` is: never bounded by the one-second rule.
        let answer = self
            .shared
            .node
            .call(
                |req| {
                    Record::PutMany(wire::PutMany {
                        req,
                        space: space.clone(),
                        puts: puts.clone(),
                    })
                },
                None,
                Expect::Done,
                Lane::Bulk,
                Bound::Unbounded,
            )
            .await
            .map_err(|f| f.heap(&space, Access::Write))?;
        let Answer::Done(done) = answer else {
            return Err(self.confused("PUT_MANY"));
        };
        let Some(id) = done.entry else {
            return Err(self.protocol("DONE answered a PUT_MANY with no entry"));
        };
        self.shared.applied.note(&id);
        Ok(id)
    }

    async fn write(
        &self,
        path: &Name,
        bytes: Bytes,
        opts: PutOptions,
        merged: Option<&[EntryId]>,
    ) -> Result<(EntryId, Vec<EntryId>), HeapError> {
        self.need(Right::Write)?;
        check_path(path).map_err(|e| HeapError::BadName {
            name: path.clone(),
            why: e.to_string(),
        })?;
        // Before any octet is copied, and before the holder is asked.
        if bytes.len() as u64 > PAYLOAD_MAX {
            return Err(HeapError::TooLarge {
                name: path.clone(),
                limit: PAYLOAD_MAX,
            });
        }
        let merged = match merged {
            None => None,
            Some(ids) => {
                let distinct: BTreeSet<EntryId> = ids.iter().cloned().collect();
                if distinct.len() > MERGED_MAX {
                    return Err(HeapError::BadRequest {
                        why: format!(
                            "a merge names at most {MERGED_MAX} heads and this names {}: merge \
                             {MERGED_MAX} of them, then the heads left and that merge",
                            distinct.len()
                        ),
                    });
                }
                Some(distinct.into_iter().collect::<Vec<_>>())
            }
        };
        let (value, blob) = if bytes.len() > INLINE_MAX {
            (Value::Blob(bytes.len() as u64), Some(bytes))
        } else {
            (Value::Inline(bytes), None)
        };
        // Only a put that asks for no flush is bounded by the one-second rule. `None` is resolved
        // at the holder (it alone sees whether a peer is known, and a space with none flushes)
        // and `Some(true)` flushes: a slow disk is the disk's, never a reason to close the link.
        let bound = if opts.durable == Some(false) {
            Bound::Ordinary
        } else {
            Bound::Unbounded
        };
        let space = self.shared.name.clone();
        let answer = self
            .shared
            .node
            .call(
                |req| {
                    Record::Put(wire::Put {
                        req,
                        space: space.clone(),
                        path: path.clone(),
                        value,
                        durable: opts.durable,
                        merged,
                        pieces: opts.pieces,
                    })
                },
                blob,
                Expect::Done,
                Lane::Bulk,
                bound,
            )
            .await
            .map_err(|f| f.heap(&space, Access::Write))?;
        let Answer::Done(done) = answer else {
            return Err(self.confused("PUT"));
        };
        let Some(id) = done.entry else {
            return Err(self.protocol("DONE answered a PUT with no entry"));
        };
        self.shared.applied.note(&id);
        Ok((id, done.open.unwrap_or_default()))
    }

    pub(crate) async fn kept(&self, path: &Name) -> Result<Option<Item>, HeapError> {
        Ok(self.read(path, false).await?.into_iter().next())
    }

    pub(crate) async fn kept_all(&self, path: &Name) -> Result<Vec<Item>, HeapError> {
        self.read(path, true).await
    }

    /// `KEPT_ENTRY`, answered `KEPT_IS` with exactly one item: the held `kept_entry`.
    pub(crate) async fn kept_entry(&self, id: &EntryId, path: &Name) -> Result<Item, HeapError> {
        self.allowed()?;
        self.history_path(path)?;
        let space = self.shared.name.clone();
        let answer = self
            .shared
            .node
            .call(
                |req| {
                    Record::KeptEntry(wire::KeptEntry {
                        req,
                        space: space.clone(),
                        path: path.clone(),
                        id: id.clone(),
                    })
                },
                None,
                Expect::Kept,
                Lane::Urgent,
                Bound::Ordinary,
            )
            .await
            .map_err(|f| f.heap_read(&space))?;
        let Answer::Kept(mut items) = answer else {
            return Err(self.confused("KEPT_ENTRY"));
        };
        if items.len() != 1 {
            return Err(self.protocol("KEPT_IS answered a KEPT_ENTRY with other than one item"));
        }
        let (item, blob) = items.remove(0);
        let bytes = match (item.value, blob) {
            (Value::Inline(bytes), _) => bytes,
            (Value::Blob(_), Some(blob)) => blob.into_bytes(),
            (Value::Blob(_), None) => {
                return Err(self.protocol("KEPT_IS names a blob and none came with it"));
            }
        };
        self.shared.applied.note(&item.id);
        Ok(Item {
            path: item.path,
            bytes,
            by: item.by,
            writer: item.writer,
            id: item.id,
            as_of: None,
            heads: item.heads,
        })
    }

    /// `EARLIER`, answered `DONE` whose body lists the refs: the held `earlier`.
    pub(crate) async fn earlier(
        &self,
        id: &EntryId,
        path: &Name,
    ) -> Result<Vec<EntryId>, HeapError> {
        self.allowed()?;
        self.history_path(path)?;
        let space = self.shared.name.clone();
        let answer = self
            .shared
            .node
            .call(
                |req| {
                    Record::Earlier(wire::Earlier {
                        req,
                        space: space.clone(),
                        path: path.clone(),
                        id: id.clone(),
                    })
                },
                None,
                Expect::Done,
                Lane::Urgent,
                Bound::Ordinary,
            )
            .await
            .map_err(|f| f.heap_read(&space))?;
        let Answer::Done(done) = answer else {
            return Err(self.confused("EARLIER"));
        };
        match done.open {
            Some(refs) if done.entry.is_none() => Ok(refs),
            _ => Err(self.protocol("DONE answered an EARLIER without the list of refs alone")),
        }
    }

    /// `FORGET`, answered `FORGOTTEN`: the held `forget` at the holder. Its bounds are refused
    /// before anything is sent, as held.
    pub(crate) async fn forget(
        &self,
        which: Forget,
        allow_last_copy: bool,
    ) -> Result<Forgotten, HeapError> {
        self.need(Right::Write)?;
        check_forget(&which)?;
        let space = self.shared.name.clone();
        let answer = self
            .shared
            .node
            .call(
                |req| {
                    Record::Forget(wire::Forget {
                        req,
                        space: space.clone(),
                        which: which.clone(),
                        allow_last_copy,
                    })
                },
                None,
                Expect::Forgotten,
                Lane::Urgent,
                Bound::Ordinary,
            )
            .await
            .map_err(|f| f.heap(&space, Access::Write))?;
        let Answer::Forgotten(forgotten) = answer else {
            return Err(self.confused("FORGET"));
        };
        Ok(forgotten)
    }

    /// A path the codec refuses names no write: `BadName` before anything is sent, as held.
    fn history_path(&self, path: &Name) -> Result<(), HeapError> {
        check_path(path).map_err(|e| HeapError::BadName {
            name: path.clone(),
            why: e.to_string(),
        })
    }

    async fn read(&self, path: &Name, all: bool) -> Result<Vec<Item>, HeapError> {
        self.allowed()?;
        // A path the codec refuses holds no value: a held `kept` answers none for it too.
        if check_path(path).is_err() {
            return Ok(Vec::new());
        }
        let space = self.shared.name.clone();
        let answer = self
            .shared
            .node
            .call(
                |req| {
                    Record::Kept(wire::Kept {
                        req,
                        space: space.clone(),
                        path: path.clone(),
                        all,
                    })
                },
                None,
                Expect::Kept,
                Lane::Urgent,
                Bound::Ordinary,
            )
            .await
            .map_err(|f| f.heap_read(&space))?;
        let Answer::Kept(items) = answer else {
            return Err(self.confused("KEPT"));
        };
        let mut out = Vec::with_capacity(items.len());
        for (item, blob) in items {
            let bytes = match (item.value, blob) {
                (Value::Inline(bytes), _) => bytes,
                (Value::Blob(_), Some(blob)) => blob.into_bytes(),
                (Value::Blob(_), None) => {
                    return Err(self.protocol("KEPT_IS names a blob and none came with it"));
                }
            };
            self.shared.applied.note(&item.id);
            out.push(Item {
                path: item.path,
                bytes,
                by: item.by,
                writer: item.writer,
                id: item.id,
                as_of: None,
                heads: item.heads,
            });
        }
        Ok(out)
    }

    pub(crate) async fn change(&self, c: MembersChange) -> Result<EntryId, HeapError> {
        self.need(Right::Own)?;
        let space = self.shared.name.clone();
        let answer = self
            .shared
            .node
            .call(
                |req| {
                    Record::Change(wire::Change {
                        req,
                        space: space.clone(),
                        change: c,
                    })
                },
                None,
                Expect::Done,
                Lane::Urgent,
                Bound::Ordinary,
            )
            .await
            .map_err(|f| f.heap(&space, Access::Own))?;
        let Answer::Done(done) = answer else {
            return Err(self.confused("CHANGE"));
        };
        let Some(id) = done.entry else {
            return Err(self.protocol("DONE answered a CHANGE with no entry"));
        };
        self.shared.applied.note(&id);
        Ok(id)
    }

    /// An invitation code: the app must own the space.
    pub(crate) async fn invite(&self, offer: OfferRequest) -> Result<String, HeapError> {
        self.need(Right::Own)?;
        let space = self.shared.name.clone();
        let answer = self
            .shared
            .node
            .call(
                |req| {
                    Record::Invite(wire::Invite {
                        req,
                        space: space.clone(),
                        offer,
                    })
                },
                None,
                Expect::CodeIs,
                Lane::Urgent,
                Bound::Ordinary,
            )
            .await
            .map_err(|f| f.heap(&space, Access::Own))?;
        match answer {
            Answer::CodeIs(code) => Ok(code),
            _ => Err(self.confused("INVITE")),
        }
    }

    pub(crate) async fn verify_answer_proof(
        &self,
        proof: &[u8],
    ) -> Result<VerifiedAnswer, ProofError> {
        if let Some(HeapError::NotAllowed { why, .. }) = self.denied() {
            return Err(ProofError::NotJudged { why });
        }
        if proof.len() > PROOF_MAX {
            return Err(ProofError::Malformed {
                why: format!(
                    "the proof is {} octets, over the {PROOF_MAX} an attached heap sends: a proof \
                     is the bundle Answered::proof holds, and is smaller",
                    proof.len()
                ),
            });
        }
        let space = self.shared.name.clone();
        let proof = Bytes::copy_from_slice(proof);
        let answer = self
            .shared
            .node
            .call(
                |req| {
                    Record::Verify(wire::Verify {
                        req,
                        space: space.clone(),
                        proof,
                    })
                },
                None,
                Expect::Verified,
                Lane::Bulk,
                Bound::Ordinary,
            )
            .await
            .map_err(Failed::proof)?;
        match answer {
            Answer::Verified(verified) => Ok(*verified),
            _ => Err(ProofError::NotJudged {
                why: "the holder answered VERIFY with a record that does not answer it".into(),
            }),
        }
    }

    /// `emit` runs in the app (`SHAPES-ATTACH.md` §4.6): the channel of the emission's mode is
    /// opened with the holder by the first emission (one open at a time, shared by concurrent
    /// first emissions), and the existing frame layer seals under the key the holder issued and
    /// writes the app's own ring. Between holders, and while the holder is being reattached, the
    /// call is refused `NotReady` as every call is.
    pub(crate) async fn emit(
        &self,
        path: &Name,
        mut bytes: Bytes,
        opts: EmitOptions,
    ) -> Result<(), EmitError> {
        let space = &self.shared.name;
        if self.shared.node.down() {
            let why = match self.shared.node.down_failure() {
                Failed::Down(why) => why.to_owned(),
                Failed::Hung(text) => return Err(EmitError::Local { reason: text }),
                _ => super::node::REATTACHING.to_owned(),
            };
            return Err(EmitError::NotReady {
                space: space.clone(),
                why,
            });
        }
        TxChannel::validate(&opts)?;
        // What the mirror shows is refused here with the holder's own words, and nothing is sent.
        if let Err(HeapError::NotAllowed { why, .. }) = self.need(Right::Write) {
            return Err(EmitError::NotWriter {
                space: space.clone(),
                why,
            });
        }
        let mode = opts.mode.channel();
        for _ in 0..2 {
            let channel = self
                .shared
                .emitters
                .channel(&self.shared.node, space, mode)
                .await?;
            match channel.emit(path, &mut bytes, &opts).await {
                Ok(()) => return Ok(()),
                Err(Refused::Error(e)) => return Err(e),
                // The channel ended (the holder ended it, its sequence ran out): the next opens.
                Err(Refused::Gone) => self.shared.emitters.forget(&channel),
            }
        }
        Err(EmitError::NotReady {
            space: space.clone(),
            why: "the channel ended while this emission was made".into(),
        })
    }

    // -- Streams and servings ----------------------------------------------------------------

    pub(crate) fn get(
        &self,
        cell: &Arc<SpaceCell>,
        what: Select,
        opts: GetOptions,
    ) -> Result<Items, HeapError> {
        self.allowed()?;
        // An attached heap tells no alerts: a state feed that asks only for them asks for nothing.
        let state = StateNotices {
            members: opts.state.members,
            alerts: false,
        };
        if !opts.kept && opts.ask.is_none() && !state.members && opts.live != Live::Emitted {
            return Err(HeapError::BadRequest {
                why: "`kept: false` with `Live::Off`, no `ask` and no `state` asks for nothing \
                      (an attached heap tells no alerts): ask for kept values (`kept: true`), \
                      for emissions (`live: Live::Emitted`), for a query (`ask`) or for notices \
                      of the state (`state`)"
                    .into(),
            });
        }
        super::feed::get(self, cell, what, opts, state)
    }

    pub(crate) async fn serve(
        &self,
        cell: &Arc<SpaceCell>,
        prefix: Name,
        handler: impl Handler,
    ) -> Result<Serving, ServeError> {
        let space = self.shared.name.clone();
        // What the mirror already shows: the grant, the standing, the record.
        let state = self.shared.mirror.now();
        if let Err(HeapError::NotAllowed { why, .. }) = self.need(Right::Write) {
            return Err(ServeError::NotWriter { space, why });
        }
        if !state.members_known {
            return Err(ServeError::NotReady {
                space,
                why: "the space's creation record is not held yet (the holder has not seen it)"
                    .into(),
            });
        }
        if !state.writer {
            return Err(ServeError::NotWriter {
                space,
                why: "this device is no writer of it by the entries held; ask the owner to add \
                      this device's person to the space"
                    .into(),
            });
        }
        let mut registration = serve::register(self, cell, prefix.clone(), handler)?;
        registration.await_registered().await?;
        Ok(Serving::attached(
            self.shared.name.clone(),
            prefix,
            registration,
        ))
    }

    /// Reserve `prefix` among the prefixes this space serves through this app: the refusals of
    /// the holder's own table that the app can already see.
    pub(crate) fn reserve(&self, prefix: &Name) -> Result<(), ServeError> {
        let mut own = self.shared.serving.lock();
        if own.contains(prefix) {
            return Err(ServeError::Overlap {
                existing: prefix.clone(),
            });
        }
        if own.len() >= SERVE_PREFIXES_MAX {
            return Err(ServeError::TooMany {
                max: SERVE_PREFIXES_MAX,
            });
        }
        own.insert(prefix.clone());
        Ok(())
    }

    /// `prefix` is served no more through this app.
    pub(crate) fn unreserve(&self, prefix: &Name) {
        self.shared.serving.lock().remove(prefix);
    }

    fn confused(&self, what: &str) -> HeapError {
        self.shared.node_fault(format!(
            "the holder answered {what} with a record that does not answer it"
        ))
    }

    fn protocol(&self, why: &str) -> HeapError {
        self.shared.node_fault(why.to_owned())
    }
}

impl SpaceShared {
    /// The holder broke the protocol: the link is closed, and the call says so.
    fn node_fault(&self, why: String) -> HeapError {
        self.node.protocol_fault(&why);
        HeapError::Local {
            reason: format!("{why}; the link was closed: report it"),
        }
    }
}

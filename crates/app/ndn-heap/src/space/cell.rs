//! [`Heap`]: the handle an application keeps on a space, and the cell behind it.
//!
//! ```text
//! Heap ──► Arc<SpaceCell> ── backend: ArcSwap<Backend>
//!                              ├─ Held(HeldHeap)           the space of a node this process holds
//!                              └─ Attached(AttachedSpace)  the space as the holder of another
//!                                                          process has it (feature `attach`)
//! ```
//!
//! A [`Heap`] does not hold its space; it holds a [`SpaceCell`], and the cell holds what answers
//! for the space. The cell exists so that the backend can be **replaced under live handles**: the
//! `Space`, `Items` and `Serving` an application made must keep working when the process that
//! held the node goes and this one takes its place (`SHAPES-ATTACH.md` §4.1, §6.5). A held
//! backend is a [`HeldHeap`]; an attached one reaches the holder through a link
//! (`attach::space`), and the swap that promotes it is a `store` on the cell, with no change to
//! the handle or to its methods.
//!
//! **Why `arc-swap`.** The pointer is read on every call and written almost never (a takeover, once
//! per space). `arc-swap` is already a dependency of the workspace (`ndn-engine`, `ndn-security`)
//! and its `load` is a wait-free read that touches no lock word, where a `RwLock<Arc<Backend>>`
//! would write a shared reader count on every call (a cache line the handles of one space share).
//! A call that awaits owns an `Arc<Backend>` (`load_full`) for as long as it runs, so a swap never
//! pulls a backend from under a call in flight: that call finishes on the backend it began on.
//!
//! Every method of [`Heap`] is the method of the same name on the backend, in an exhaustive
//! `match`: a variant added to [`Backend`] does not compile until every method says what it does.

use std::sync::Arc;

use arc_swap::ArcSwap;
use bytes::Bytes;
use ndn_foundation_types::Name;

use super::{Forget, Forgotten, HeldHeap, MembersChange, Merged, PutOne, PutOptions};
#[cfg(feature = "attach")]
use crate::attach::space::AttachedSpace;
use crate::chan::items::Items;
use crate::chan::verbs::{EmitError, EmitOptions, GetOptions, Select};
use crate::error::HeapError;
use crate::log::Members;
use crate::query::{Handler, ProofError, ServeError, Serving, VerifiedAnswer};
use crate::register::{EntryId, Item};
use crate::wire::EpochId;

#[cfg(test)]
#[path = "cell_tests.rs"]
mod tests;

/// What answers for a space.
pub(crate) enum Backend {
    /// The space of a node this process holds.
    Held(HeldHeap),
    /// The space as the holder of another process has it: the state it pushes, and the calls it
    /// answers.
    #[cfg(feature = "attach")]
    Attached(AttachedSpace),
}

/// The cell a [`Heap`] holds: the space's name, which no backend changes, and the backend.
pub(crate) struct SpaceCell {
    name: Name,
    backend: ArcSwap<Backend>,
    /// How many times the backend was replaced by the other kind (a promotion, a demotion):
    /// what an `Items` that follows the cell compares with the one it last followed, so a poll
    /// of a cell that never moved costs one atomic load.
    #[cfg(feature = "attach")]
    epoch: std::sync::atomic::AtomicU64,
}

impl SpaceCell {
    fn new(held: HeldHeap) -> SpaceCell {
        SpaceCell {
            name: held.name().clone(),
            backend: ArcSwap::from_pointee(Backend::Held(held)),
            #[cfg(feature = "attach")]
            epoch: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// The cell of `held`'s space on its node: the one a handle made on it earlier if it is
    /// alive and still reaches this very space, else a new one that the node remembers (weakly:
    /// a handle owns its cell), so that a demotion finds every cell the process made.
    #[cfg(feature = "attach")]
    pub(crate) fn for_held(held: HeldHeap) -> Arc<SpaceCell> {
        let node = Arc::clone(&held.node);
        let mut cells = node.cells.lock();
        if let Some(cell) = cells.get(held.name()).and_then(std::sync::Weak::upgrade)
            && matches!(&**cell.backend.load(), Backend::Held(h) if Arc::ptr_eq(&h.inner, &held.inner))
        {
            return cell;
        }
        if cells.len() >= 32 {
            cells.retain(|_, cell| cell.strong_count() > 0);
        }
        let cell = Arc::new(SpaceCell::new(held));
        cells.insert(cell.name.clone(), Arc::downgrade(&cell));
        cell
    }

    /// A cell around the attached space `space`.
    #[cfg(feature = "attach")]
    pub(crate) fn of_attached(space: AttachedSpace) -> Arc<SpaceCell> {
        Arc::new(SpaceCell {
            name: space.name().clone(),
            backend: ArcSwap::from_pointee(Backend::Attached(space)),
            epoch: std::sync::atomic::AtomicU64::new(0),
        })
    }

    /// The attached space this cell reaches now, if it is one.
    #[cfg(feature = "attach")]
    pub(crate) fn attached(&self) -> Option<AttachedSpace> {
        match &**self.backend.load() {
            Backend::Attached(space) => Some(space.clone()),
            Backend::Held(_) => None,
        }
    }

    /// The held space this cell reaches now, if it is one: after a promotion every cell is.
    #[cfg(feature = "attach")]
    pub(crate) fn held_now(&self) -> Option<HeldHeap> {
        match &**self.backend.load() {
            Backend::Held(held) => Some(held.clone()),
            Backend::Attached(_) => None,
        }
    }

    /// What answers for the space now.
    #[cfg(feature = "attach")]
    pub(crate) fn backend_now(&self) -> Arc<Backend> {
        self.backend.load_full()
    }

    /// How many times the backend was replaced by the other kind.
    #[cfg(feature = "attach")]
    pub(crate) fn epoch(&self) -> u64 {
        self.epoch.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Replace the backend by the held space `held`, in one step: a call that began on the
    /// attached backend finishes on it, every call after this one runs on `held`.
    #[cfg(feature = "attach")]
    pub(crate) fn promote(&self, held: HeldHeap) {
        self.backend.store(Arc::new(Backend::Held(held)));
        self.epoch.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    }

    /// Replace the backend by the attached space `space`, in one step (a demotion: this process
    /// hands its node over): a call that began on the held backend finishes on it, every call
    /// after this one runs on `space`. Returns the backend that was replaced: the calls in
    /// flight on it each hold a reference, so it is alone when they have all ended.
    #[cfg(feature = "attach")]
    pub(crate) fn demote(&self, space: AttachedSpace) -> Arc<Backend> {
        let was = self.backend.swap(Arc::new(Backend::Attached(space)));
        self.epoch.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        was
    }
}

/// A space of a node: what a host reads, writes and serves. Cloning is cheap (a pointer): every
/// clone is the same space, and every clone follows the cell when its backend is replaced.
///
/// Each method is the held space's ([`HeldHeap`]'s, where the full text of its contract is); the
/// surface of a node's holder that this handle has not ([`HeldHeap::removed_by`]) is reached with
/// [`NodeHandle::open_held`](crate::host::NodeHandle::open_held).
///
/// **An attached `Heap`** (feature `attach`, made by `AttachedNode`) is the same type with the
/// same methods, for a process that does not hold the node: its calls cross a link to the
/// process that does. What differs, stated here and not hidden:
///
/// * Reads that need no round trip answer from a **state mirror** the holder pushes
///   ([`Self::members`], [`Self::ready`], [`Self::epoch`] and the others); the holder pushes it
///   before it answers a call that changed it, so `change(..).await` then `members()` shows the
///   change.
/// * [`Self::kept`] and [`Self::kept_all`] are a round trip to the holder, not a local read.
/// * [`Self::applied`] answers for the entries **this handle was told were applied** (an answer
///   of its own `put`, an item its `get` gave, a head it read), at most the latest 8,192 per
///   space; it is `false` for an entry applied that this handle never heard of, and for one
///   older than the latest 8,192 it heard of.
/// * [`Self::emit`] opens a delegated channel with the holder at its first emission and seals in
///   the app (`SHAPES-ATTACH.md` §4.6); [`Self::get`] delivers the app's own emissions, and its
///   kept part, its answers and its state notices work.
/// * A call that the holder does not answer in one second ends the link and answers
///   [`HeapError::Local`]; a call in flight when the link is lost answers
///   [`HeapError::NotReady`] (the write may or may not have been applied: read it with
///   [`Self::kept`] before writing again; a read in flight says it changed nothing), and the
///   calls after it answer [`HeapError::NotReady`] until the holder is reached again
///   (`AttachedNode::rebind`) or this process becomes the holder (`AttachedNode::promote`).
///
/// **A `Heap` kept across a promotion** is the same `Heap`: when the process that attached
/// becomes the holder (`AttachedNode::promote`), the cell behind every handle it holds takes
/// the held space in one step, so each call after it is a held call and each call before it was
/// an attached one, never a mixture. Its clones, its [`Items`] and its [`Serving`]s are the
/// same objects: an `Items` gives what the old holder told it, then [`crate::GetNotice::HolderChanged`],
/// then what the register of this process says it did not tell (no entry again, a removal for a
/// path told that has nothing now, and never an older entry after a newer one); a `Serving`
/// answers the queries that come to this node under the same handler, and ends with the exact
/// [`ServeError`] when the node already serves an overlapping prefix (`Serving::ended`). What
/// does not carry over: a call in flight at the loss (it answered `NotReady`), the query of a
/// `get` with `ask` (it ended with the holder-lost reason), and what [`Self::applied`] was told
/// by the old holder (the held space answers it from its own log).
#[derive(Clone)]
pub struct Heap {
    cell: Arc<SpaceCell>,
}

impl std::fmt::Debug for Heap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Heap")
            .field("name", &self.cell.name)
            .finish()
    }
}

impl Heap {
    /// A handle on the space `held`, in a cell of its own.
    pub(crate) fn of(held: HeldHeap) -> Heap {
        #[cfg(feature = "attach")]
        {
            Heap {
                cell: SpaceCell::for_held(held),
            }
        }
        #[cfg(not(feature = "attach"))]
        {
            Heap {
                cell: Arc::new(SpaceCell::new(held)),
            }
        }
    }

    /// A handle on the space of `cell`.
    #[cfg(feature = "attach")]
    pub(crate) fn of_cell(cell: Arc<SpaceCell>) -> Heap {
        Heap { cell }
    }

    /// The cell behind this handle.
    #[cfg(feature = "attach")]
    pub(crate) fn cell(&self) -> &Arc<SpaceCell> {
        &self.cell
    }

    /// The held space this handle reaches now: what a test of the holder's state looks at.
    #[cfg(test)]
    pub(crate) fn held(&self) -> HeldHeap {
        match &**self.cell.backend.load() {
            Backend::Held(held) => held.clone(),
            #[cfg(feature = "attach")]
            Backend::Attached(_) => panic!("this Heap is attached: it holds no space of its own"),
        }
    }

    /// The space's name, `<owner>/32=data/…`.
    pub fn name(&self) -> &Name {
        &self.cell.name
    }

    /// Write `bytes` at `path` (relative to the space); empty bytes remove the path. Returns when
    /// the entry is signed, stored and applied, and with `opts.durable` after the flush that
    /// covers it. Never waits for a peer. See [`HeldHeap::put`].
    pub async fn put(
        &self,
        path: &Name,
        bytes: Bytes,
        opts: PutOptions,
    ) -> Result<EntryId, HeapError> {
        let backend = self.cell.backend.load_full();
        match &*backend {
            Backend::Held(held) => held.put(path, bytes, opts).await,
            #[cfg(feature = "attach")]
            Backend::Attached(space) => space.put(path, bytes, opts).await,
        }
    }

    /// Write `bytes` at `path` as the merge of exactly the heads `merged`, for a library that
    /// merges concurrent writes itself. See [`HeldHeap::put_merged`], which states the library's
    /// contract.
    pub async fn put_merged(
        &self,
        path: &Name,
        bytes: Bytes,
        merged: &[EntryId],
        opts: PutOptions,
    ) -> Result<Merged, HeapError> {
        let backend = self.cell.backend.load_full();
        match &*backend {
            Backend::Held(held) => held.put_merged(path, bytes, merged, opts).await,
            #[cfg(feature = "attach")]
            Backend::Attached(space) => space.put_merged(path, bytes, merged, opts).await,
        }
    }

    /// Write 2 to [`PUTS_MAX`](crate::PUTS_MAX) distinct paths as one Puts entry, applied,
    /// withdrawn and refused whole. See [`HeldHeap::put_many`].
    pub async fn put_many(&self, puts: &[PutOne]) -> Result<EntryId, HeapError> {
        let backend = self.cell.backend.load_full();
        match &*backend {
            Backend::Held(held) => held.put_many(puts).await,
            #[cfg(feature = "attach")]
            Backend::Attached(space) => space.put_many(puts).await,
        }
    }

    /// The value at `path`, from what this node holds: it never waits for the network. `None`
    /// when the path has no value (or was removed). See [`HeldHeap::kept`].
    pub async fn kept(&self, path: &Name) -> Result<Option<Item>, HeapError> {
        let backend = self.cell.backend.load_full();
        match &*backend {
            Backend::Held(held) => held.kept(path).await,
            #[cfg(feature = "attach")]
            Backend::Attached(space) => space.kept(path).await,
        }
    }

    /// Every head of `path` now, the winner first. See [`HeldHeap::kept_all`].
    pub async fn kept_all(&self, path: &Name) -> Result<Vec<Item>, HeapError> {
        let backend = self.cell.backend.load_full();
        match &*backend {
            Backend::Held(held) => held.kept_all(path).await,
            #[cfg(feature = "attach")]
            Backend::Attached(space) => space.kept_all(path).await,
        }
    }

    /// The value the applied write entry `id` wrote at `path`, head or not (history). See
    /// [`HeldHeap::kept_entry`].
    pub async fn kept_entry(&self, id: &EntryId, path: &Name) -> Result<Item, HeapError> {
        let backend = self.cell.backend.load_full();
        match &*backend {
            Backend::Held(held) => held.kept_entry(id, path).await,
            #[cfg(feature = "attach")]
            Backend::Attached(space) => space.kept_entry(id, path).await,
        }
    }

    /// The heads of `path` the entry `id` superseded: one step back. See
    /// [`HeldHeap::earlier`].
    pub async fn earlier(&self, id: &EntryId, path: &Name) -> Result<Vec<EntryId>, HeapError> {
        let backend = self.cell.backend.load_full();
        match &*backend {
            Backend::Held(held) => held.earlier(id, path).await,
            #[cfg(feature = "attach")]
            Backend::Attached(space) => space.earlier(id, path).await,
        }
    }

    /// Forget the pieces of superseded values (spec §8.8). See [`HeldHeap::forget`].
    pub async fn forget(
        &self,
        which: Forget,
        allow_last_copy: bool,
    ) -> Result<Forgotten, HeapError> {
        let backend = self.cell.backend.load_full();
        match &*backend {
            Backend::Held(held) => held.forget(which, allow_last_copy).await,
            #[cfg(feature = "attach")]
            Backend::Attached(space) => space.forget(which, allow_last_copy).await,
        }
    }

    /// Who the space lists, the owner first.
    pub fn members(&self) -> Members {
        match &**self.cell.backend.load() {
            Backend::Held(held) => held.members(),
            #[cfg(feature = "attach")]
            Backend::Attached(space) => space.members(),
        }
    }

    /// Whether this node has seen the space's creation: until then [`Self::members`] lists only
    /// the owner.
    pub fn members_known(&self) -> bool {
        match &**self.cell.backend.load() {
            Backend::Held(held) => held.members_known(),
            #[cfg(feature = "attach")]
            Backend::Attached(space) => space.members_known(),
        }
    }

    /// Whether this device is an owner device of the space, the standing [`Self::change`] needs.
    /// See [`HeldHeap::owner_device`].
    pub fn owner_device(&self) -> Result<(), HeapError> {
        match &**self.cell.backend.load() {
            Backend::Held(held) => held.owner_device(),
            #[cfg(feature = "attach")]
            Backend::Attached(space) => space.owner_device(),
        }
    }

    /// Whether the run before this node opened the space left it without a clean close. See
    /// [`HeldHeap::started_unclean`].
    pub fn started_unclean(&self) -> bool {
        match &**self.cell.backend.load() {
            Backend::Held(held) => held.started_unclean(),
            #[cfg(feature = "attach")]
            Backend::Attached(space) => space.started_unclean(),
        }
    }

    /// Whether this node raised [`Alert::RolledBack`](crate::Alert::RolledBack) for the space and
    /// keeps it standing. See [`HeldHeap::rolled_back`].
    pub fn rolled_back(&self) -> bool {
        match &**self.cell.backend.load() {
            Backend::Held(held) => held.rolled_back(),
            #[cfg(feature = "attach")]
            Backend::Attached(space) => space.rolled_back(),
        }
    }

    /// How many times this node has raised a rollback alert for the space since it was opened.
    /// See [`HeldHeap::rollbacks`].
    pub fn rollbacks(&self) -> u64 {
        match &**self.cell.backend.load() {
            Backend::Held(held) => held.rollbacks(),
            #[cfg(feature = "attach")]
            Backend::Attached(space) => space.rollbacks(),
        }
    }

    /// The epoch writers seal in and whether it is for exactly the readers; `None` for a public
    /// space, or while no epoch is in force.
    pub fn epoch(&self) -> Option<(EpochId, bool)> {
        match &**self.cell.backend.load() {
            Backend::Held(held) => held.epoch(),
            #[cfg(feature = "attach")]
            Backend::Attached(space) => space.epoch(),
        }
    }

    /// Whether a put of this node seals now instead of answering
    /// [`HeapError::NotReady`] while the key of the epoch in force is asked for.
    pub fn holds_epoch_key(&self) -> bool {
        match &**self.cell.backend.load() {
            Backend::Held(held) => held.holds_epoch_key(),
            #[cfg(feature = "attach")]
            Backend::Attached(space) => space.holds_epoch_key(),
        }
    }

    /// Whether this node has applied the entry `id`: this handle's knowledge, from what the
    /// node holds. See [`HeldHeap::applied`]. **Attached:** `true` for an entry this handle was
    /// told is applied (the answer of a `put` or `change` it made, an item its `get` gave, a
    /// head a `kept` read), among the latest 8,192 it was told of per space; `false` for any
    /// other, including an entry that is applied and that this handle never heard of.
    pub fn applied(&self, id: &EntryId) -> bool {
        match &**self.cell.backend.load() {
            Backend::Held(held) => held.applied(id),
            #[cfg(feature = "attach")]
            Backend::Attached(space) => space.applied(id),
        }
    }

    /// Whether the first catch-up is done: the space's creation is seen and everything heard of
    /// is held.
    pub fn ready(&self) -> bool {
        match &**self.cell.backend.load() {
            Backend::Held(held) => held.ready(),
            #[cfg(feature = "attach")]
            Backend::Attached(space) => space.ready(),
        }
    }

    /// Change who the space lists. Only an owner device signs members. See [`HeldHeap::change`].
    pub async fn change(&self, c: MembersChange) -> Result<EntryId, HeapError> {
        let backend = self.cell.backend.load_full();
        match &*backend {
            Backend::Held(held) => held.change(c).await,
            #[cfg(feature = "attach")]
            Backend::Attached(space) => space.change(c).await,
        }
    }

    /// Send `bytes` to the receivers of this space's live channel of `opts.mode`, as the emission
    /// of `path`: ephemeral, never an entry. See [`HeldHeap::emit`]. **Attached:** the emission is
    /// sealed in the app under a key the holder issued, written to the app's own ring, and the
    /// holder signs the checkpoints (`SHAPES-ATTACH.md` §4.6); a holder's refusal is an
    /// [`EmitError`] and between holders the call is `NotReady`.
    pub async fn emit(
        &self,
        path: &Name,
        mut bytes: Bytes,
        opts: EmitOptions,
    ) -> Result<(), EmitError> {
        // The emission that waits for nothing (nearly every one) runs on one snapshot of the
        // backend, with no reference counted on it; the call that must wait takes a reference,
        // as it holds the backend across an await.
        if let Backend::Held(held) = &**self.cell.backend.load()
            && let Some(done) = held.emit_now(path, &mut bytes, &opts)
        {
            return done;
        }
        let backend = self.cell.backend.load_full();
        match &*backend {
            Backend::Held(held) => held.emit_waiting(path, bytes, opts).await,
            #[cfg(feature = "attach")]
            Backend::Attached(space) => space.emit(path, bytes, opts).await,
        }
    }

    /// What this space holds and what its channels deliver, as one stream. See
    /// [`HeldHeap::get`].
    ///
    /// **Attached:** the same `Items`, fed by the holder. The kept listing, the changes and the
    /// notices of the kept part are the held ones (the holder runs the held `get` and streams
    /// it, the app keeps what it told and never tells it twice); a slow reader is never told it
    /// lagged: the app-side queue overflows, drops what it cannot hold and reads the kept values
    /// again from the holder, giving what it did not give and a removal for a path it gave that
    /// has no value now. A [`GetOptions::ask`] runs at the holder, its answers arrive as
    /// [`Kind::Answered`](crate::Kind::Answered) items. [`GetOptions::state`] is told from the
    /// state the holder pushes: `Members`, `Epoch`, `Ready` and `EpochKey` at start and at each
    /// change, and **never** `Alert` (an attached heap has no alerts; the person's panel has
    /// them). **Emissions:** `live: Live::Emitted` (the default) delivers the emissions of this
    /// app's own channels, in process and `verified` (`SHAPES-ATTACH.md` §4.6); what the holder
    /// reads for the app from siblings and remote senders arrives with the reading half. A
    /// refusal the holder makes of the stream (a grant that does not name the space)
    /// comes in the stream, as [`GetNotice::KeptEnded`](crate::GetNotice::KeptEnded) for the
    /// kept part and as a failed query for the answers: `get` itself is synchronous and learns
    /// nothing from the holder.
    pub fn get(&self, what: Select, opts: GetOptions) -> Result<Items, HeapError> {
        match &**self.cell.backend.load() {
            Backend::Held(held) => {
                let items = held.get(what, opts)?;
                // The `Items` follows its cell: when the backend is replaced (a demotion) its
                // feeds go on from the new one.
                #[cfg(feature = "attach")]
                let items = items.bound_to(&self.cell);
                Ok(items)
            }
            #[cfg(feature = "attach")]
            Backend::Attached(space) => space.get(&self.cell, what, opts),
        }
    }

    /// Serve `prefix` (relative to the space) with `handler` until the [`Serving`] drops. A held
    /// space answers at once; see [`HeldHeap::serve`]. **Attached:** the call waits for the
    /// holder's first answer (`Overlap` with another app's prefix, `TooMany`, `NotWriter` come
    /// from the holder) and the handler is called, over the link, for each question the holder
    /// forwards: a query of at most 2,048 octets, an answer of at most 65,536.
    pub async fn serve(&self, prefix: Name, handler: impl Handler) -> Result<Serving, ServeError> {
        let backend = self.cell.backend.load_full();
        match &*backend {
            Backend::Held(held) => {
                // A serving made through a handle can be carried to another holder (a
                // demotion): its lease is what finds it, and the handle's cell what it is
                // carried through.
                #[cfg(feature = "attach")]
                {
                    held.serve_carried(&self.cell, prefix, handler)
                }
                #[cfg(not(feature = "attach"))]
                {
                    held.serve(prefix, handler).await
                }
            }
            #[cfg(feature = "attach")]
            Backend::Attached(space) => space.serve(&self.cell, prefix, handler).await,
        }
    }

    /// Verify the proof of a query's answer from this space's record and nothing else. See
    /// [`HeldHeap::verify_answer_proof`].
    pub async fn verify_answer_proof(&self, proof: &[u8]) -> Result<VerifiedAnswer, ProofError> {
        let backend = self.cell.backend.load_full();
        match &*backend {
            Backend::Held(held) => held.verify_answer_proof(proof).await,
            #[cfg(feature = "attach")]
            Backend::Attached(space) => space.verify_answer_proof(proof).await,
        }
    }
}

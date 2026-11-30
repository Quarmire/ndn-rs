//! [`Heap`]: the handle an application keeps on a space, and the cell behind it.
//!
//! ```text
//! Heap ──► Arc<SpaceCell> ── backend: ArcSwap<Backend>
//!                              └─ Held(HeldHeap)     the space of a node this process holds
//! ```
//!
//! A [`Heap`] does not hold its space; it holds a [`SpaceCell`], and the cell holds what answers
//! for the space. The cell exists so that the backend can be **replaced under live handles**: the
//! `Space`, `Items` and `Serving` an application made must keep working when the process that
//! held the node goes and this one takes its place (`SHAPES-ATTACH.md` §4.1, §6.5). Today the
//! only backend is a [`HeldHeap`]; a backend that reaches a holder in another process, and the
//! swap that promotes it, are added as variants of [`Backend`] and a `store` on the cell, with no
//! change to the handle or to its methods.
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

use super::{HeldHeap, MembersChange, Merged, PutOptions};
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
}

/// The cell a [`Heap`] holds: the space's name, which no backend changes, and the backend.
pub(crate) struct SpaceCell {
    name: Name,
    backend: ArcSwap<Backend>,
}

impl SpaceCell {
    fn new(held: HeldHeap) -> SpaceCell {
        SpaceCell {
            name: held.name().clone(),
            backend: ArcSwap::from_pointee(Backend::Held(held)),
        }
    }
}

/// A space of a node: what a host reads, writes and serves. Cloning is cheap (a pointer): every
/// clone is the same space, and every clone follows the cell when its backend is replaced.
///
/// Each method is the held space's ([`HeldHeap`]'s, where the full text of its contract is); the
/// surface of a node's holder that this handle has not ([`HeldHeap::removed_by`]) is reached with
/// [`NodeHandle::open_held`](crate::host::NodeHandle::open_held).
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
        Heap {
            cell: Arc::new(SpaceCell::new(held)),
        }
    }

    /// The held space this handle reaches now: what a test of the holder's state looks at.
    #[cfg(test)]
    pub(crate) fn held(&self) -> HeldHeap {
        match &**self.cell.backend.load() {
            Backend::Held(held) => held.clone(),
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
        }
    }

    /// The value at `path`, from what this node holds: it never waits for the network. `None`
    /// when the path has no value (or was removed). See [`HeldHeap::kept`].
    pub async fn kept(&self, path: &Name) -> Result<Option<Item>, HeapError> {
        let backend = self.cell.backend.load_full();
        match &*backend {
            Backend::Held(held) => held.kept(path).await,
        }
    }

    /// Every head of `path` now, the winner first. See [`HeldHeap::kept_all`].
    pub async fn kept_all(&self, path: &Name) -> Result<Vec<Item>, HeapError> {
        let backend = self.cell.backend.load_full();
        match &*backend {
            Backend::Held(held) => held.kept_all(path).await,
        }
    }

    /// Who the space lists, the owner first.
    pub fn members(&self) -> Members {
        match &**self.cell.backend.load() {
            Backend::Held(held) => held.members(),
        }
    }

    /// Whether this node has seen the space's creation: until then [`Self::members`] lists only
    /// the owner.
    pub fn members_known(&self) -> bool {
        match &**self.cell.backend.load() {
            Backend::Held(held) => held.members_known(),
        }
    }

    /// Whether this device is an owner device of the space, the standing [`Self::change`] needs.
    /// See [`HeldHeap::owner_device`].
    pub fn owner_device(&self) -> Result<(), HeapError> {
        match &**self.cell.backend.load() {
            Backend::Held(held) => held.owner_device(),
        }
    }

    /// Whether the run before this node opened the space left it without a clean close. See
    /// [`HeldHeap::started_unclean`].
    pub fn started_unclean(&self) -> bool {
        match &**self.cell.backend.load() {
            Backend::Held(held) => held.started_unclean(),
        }
    }

    /// Whether this node raised [`Alert::RolledBack`](crate::Alert::RolledBack) for the space and
    /// keeps it standing. See [`HeldHeap::rolled_back`].
    pub fn rolled_back(&self) -> bool {
        match &**self.cell.backend.load() {
            Backend::Held(held) => held.rolled_back(),
        }
    }

    /// How many times this node has raised a rollback alert for the space since it was opened.
    /// See [`HeldHeap::rollbacks`].
    pub fn rollbacks(&self) -> u64 {
        match &**self.cell.backend.load() {
            Backend::Held(held) => held.rollbacks(),
        }
    }

    /// The epoch writers seal in and whether it is for exactly the readers; `None` for a public
    /// space, or while no epoch is in force.
    pub fn epoch(&self) -> Option<(EpochId, bool)> {
        match &**self.cell.backend.load() {
            Backend::Held(held) => held.epoch(),
        }
    }

    /// Whether a put of this node seals now instead of answering
    /// [`HeapError::NotReady`] while the key of the epoch in force is asked for.
    pub fn holds_epoch_key(&self) -> bool {
        match &**self.cell.backend.load() {
            Backend::Held(held) => held.holds_epoch_key(),
        }
    }

    /// Whether this node has applied the entry `id`: this handle's knowledge, from what the
    /// node holds. See [`HeldHeap::applied`].
    pub fn applied(&self, id: &EntryId) -> bool {
        match &**self.cell.backend.load() {
            Backend::Held(held) => held.applied(id),
        }
    }

    /// Whether the first catch-up is done: the space's creation is seen and everything heard of
    /// is held.
    pub fn ready(&self) -> bool {
        match &**self.cell.backend.load() {
            Backend::Held(held) => held.ready(),
        }
    }

    /// Change who the space lists. Only an owner device signs members. See [`HeldHeap::change`].
    pub async fn change(&self, c: MembersChange) -> Result<EntryId, HeapError> {
        let backend = self.cell.backend.load_full();
        match &*backend {
            Backend::Held(held) => held.change(c).await,
        }
    }

    /// Send `bytes` to the receivers of this space's live channel of `opts.mode`, as the emission
    /// of `path`: ephemeral, never an entry. See [`HeldHeap::emit`].
    pub async fn emit(
        &self,
        path: &Name,
        bytes: Bytes,
        opts: EmitOptions,
    ) -> Result<(), EmitError> {
        let backend = self.cell.backend.load_full();
        match &*backend {
            Backend::Held(held) => held.emit(path, bytes, opts).await,
        }
    }

    /// What this space holds and what its channels deliver, as one stream. See
    /// [`HeldHeap::get`].
    pub fn get(&self, what: Select, opts: GetOptions) -> Result<Items, HeapError> {
        match &**self.cell.backend.load() {
            Backend::Held(held) => held.get(what, opts),
        }
    }

    /// Serve `prefix` (relative to the space) with `handler` until the [`Serving`] drops. A held
    /// space answers at once; see [`HeldHeap::serve`].
    pub async fn serve(&self, prefix: Name, handler: impl Handler) -> Result<Serving, ServeError> {
        let backend = self.cell.backend.load_full();
        match &*backend {
            Backend::Held(held) => held.serve(prefix, handler).await,
        }
    }

    /// Verify the proof of a query's answer from this space's record and nothing else. See
    /// [`HeldHeap::verify_answer_proof`].
    pub async fn verify_answer_proof(&self, proof: &[u8]) -> Result<VerifiedAnswer, ProofError> {
        let backend = self.cell.backend.load_full();
        match &*backend {
            Backend::Held(held) => held.verify_answer_proof(proof).await,
        }
    }
}

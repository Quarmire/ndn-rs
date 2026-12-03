//! `AttachedNode::promote`: this process became the holder (`SHAPES-ATTACH.md` §6.5, with the
//! owner's ruling §11 item 2: takeover promotes live handles in place).
//!
//! The editor that held the node closes and the preview that was attached takes over: its
//! `Space`s, `Items` and `Serving`s are live and keep working. Promotion is **exactly once and
//! exclusive**, and **all or nothing**:
//!
//! 1. under the node's transition lock (one `rebind` or `promote` at a time), the node must be
//!    `Lost`: while the link is live, or the holder said it is leaving, the holder is still
//!    there and the process does not become one;
//! 2. every live space is opened at the `Node` (`Node::open`, which may fail: then nothing has
//!    changed);
//! 3. in one step, the node becomes `Promoted`, **each cell's backend is swapped to the held
//!    space** (one atomic store per cell: a call began on one backend and finishes on it, every
//!    call after the store runs on the other, none sees a mixture), each serving is registered
//!    at the node under the same handler, the readers of the kept and state feeds are woken, and
//!    the node's link and tasks end.
//!
//! What a feed does when it is polled next is in `Items`' `follow_promotion`: a remote kept
//! feed gives what the old holder had told it, then goes on from the register of the node with
//! the same memory of what it told (`KeptFeed::follow`), so an entry is not told twice, a path
//! told that has nothing now gets a removal, and
//! [`GetNotice::HolderChanged`](crate::GetNotice::HolderChanged) comes before the first thing
//! it gives from the register; a state feed is told by the space (`StateFeed::follow`).
//!
//! No call is blocked across a promotion: while the node is not live every call answers
//! `NotReady` at once (there is no hidden wait to resume), and a call made after the swap is a
//! held call.

use std::sync::Arc;

use ndn_foundation_types::Name;

use super::link::CloseWhy;
use super::node::{AttachedNode, Pending, Phase, Shared};
use crate::error::HeapError;
use crate::node::{Node, NodeInner};
use crate::query::ServeError;
use crate::space::{HeldHeap, SpaceCell};

impl Shared {
    /// `Err` unless the node is `Lost`: only then may this process become the holder.
    fn check_promotable(&self) -> Result<(), HeapError> {
        match self.table.lock().phase {
            Phase::Lost => Ok(()),
            Phase::Promoted(_) => Err(HeapError::BadRequest {
                why: "this node was promoted already: this process holds the node, and a \
                      promotion happens once"
                    .into(),
            }),
            Phase::Live | Phase::Leaving | Phase::Staging => Err(HeapError::NotReady {
                name: Name::root(),
                why: "the holder is still there: its link is live (or the holder said it is \
                      leaving and its link is not lost yet), so this process does not become \
                      the holder; promote after `lost()` resolves, or rebind to the holder"
                    .into(),
            }),
        }
    }

    /// Commit a promotion: `opened` are the live cells with the held space of each, opened at
    /// the node `node` already. One step; `Err` (and nothing changed) when the node is no
    /// longer `Lost`.
    pub(crate) fn install_promotion(
        &self,
        node: &Arc<NodeInner>,
        opened: &[(Name, Arc<SpaceCell>, HeldHeap)],
    ) -> Result<(), HeapError> {
        let map = {
            let mut table = self.table.lock();
            if !matches!(table.phase, Phase::Lost) {
                drop(table);
                return self.check_promotable().and(Err(HeapError::Local {
                    reason: "the node changed while it was being promoted: try again".into(),
                }));
            }
            table.phase = Phase::Promoted(Arc::downgrade(node));
            table.handover = false;
            std::mem::take(&mut table.map)
        };
        // The channels the old holder issued end: the next `emit` is sealed by the node's own
        // slot-0 channel (SHAPES-ATTACH §6.5).
        self.chan.end_all(super::channel::Ended::Lost);
        // What the old holder named for the app's `get`s is not read any more, and their sinks
        // join the node's receiver now (an `Items` finishes the move as it is next polled).
        self.reader.clear(self);
        self.chan.rx().move_carried_to(&node.chan.rx);
        // The mirrors, before the cells let them go.
        let mirrors: Vec<_> = opened
            .iter()
            .filter_map(|(_, cell, _)| cell.attached())
            .map(|space| Arc::clone(space.mirror()))
            .collect();
        // Every cell takes the held space in one store; a handle's calls from here are held.
        for (_, cell, held) in opened {
            cell.promote(held.clone());
        }
        for pending in map.into_values() {
            match pending {
                // The serving goes on at the node, under the same handler, or ends with the
                // exact refusal.
                Pending::Serve(route) => match opened.iter().find(|(n, ..)| n == route.space()) {
                    Some((_, _, held)) => route.adopt(held),
                    None => route.end(ServeError::NotReady {
                        space: route.space().clone(),
                        why: "this process has no handle on the space any more".into(),
                    }),
                },
                // The reader finds the cell held when it is polled, gives what it had, and goes
                // on from the register.
                Pending::Kept(route) => route.queue_and_spec().0.wake(),
                Pending::Call(_) | Pending::Answers(_) | Pending::Read(_) => {}
            }
        }
        // The servings a demotion left, registered at the node under the same handler.
        let leases = self
            .handed
            .lock()
            .as_mut()
            .map(|handover| std::mem::take(&mut handover.leases))
            .unwrap_or_default();
        {
            for lease in leases.iter().filter_map(std::sync::Weak::upgrade) {
                let (space, _) = lease.names();
                match opened.iter().find(|(name, ..)| name == space) {
                    Some((_, _, held)) => lease.adopt(held),
                    None => lease.end(ServeError::NotReady {
                        space: space.clone(),
                        why: "this process has no handle on the space any more".into(),
                    }),
                }
            }
        }
        for mirror in mirrors {
            mirror.wake_feeds();
        }
        // The feeds of the node that was handed over find their cell's backend changed.
        if let Some(handover) = &*self.handed.lock() {
            handover.wake();
        }
        // The link and its tasks end.
        let conn = self.conn.load_full();
        conn.outbox.close();
        conn.link.close(CloseWhy::Normal);
        Ok(())
    }
}

impl AttachedNode {
    /// This process became the holder: `node` is the node it started (and the socket is
    /// bound). Every space this node has open is opened at `node`, and the cell behind each
    /// handle takes the held space, so the [`Heap`](crate::Heap)s, their clones, their
    /// [`Items`](crate::Items) and their [`Serving`](crate::Serving)s **keep working in place**:
    ///
    /// * a `put` through an old `Heap` lands in `node`'s store;
    /// * an `Items` gives what the old holder had told it, then
    ///   [`GetNotice::HolderChanged`](crate::GetNotice::HolderChanged), then what `node`'s
    ///   register says it did not tell: no entry told twice, a removal for a path told that has
    ///   nothing now, with `Heads::All` `HeadsEnded` for heads that are not heads, and never an
    ///   older entry after a newer one; a state feed is told by the space;
    /// * a `Serving` is registered at `node` under the same handler; when `node` already serves
    ///   an overlapping prefix the serving ends with the exact [`ServeError`]
    ///   ([`Serving::ended`](crate::Serving::ended));
    /// * handles opened through this node after the promotion ([`Self::open`], [`Self::space`],
    ///   [`Self::spaces`]) are held-backed. `create`, `join` and `invite` are the holder's
    ///   policy and are refused here ([`HeapError::BadRequest`]): make them through the program
    ///   that holds the node;
    /// * what does not carry over: a call in flight at the loss (it answered `NotReady`), a
    ///   query of a `get` with `ask` (it ended with the holder-lost reason), and what `applied`
    ///   was told by the old holder (the held space answers from its own log).
    ///
    /// **It happens once, and one caller wins.** Two calls at once: one is promoted, the other
    /// is refused ([`HeapError::BadRequest`], "promoted already"); a call on a promoted node is
    /// refused the same way. **While the link is live, or the holder said it is leaving and its
    /// link is not lost, the holder is still there** and the call is refused
    /// ([`HeapError::NotReady`], "the holder is still there": the process becomes the holder
    /// only after the link is lost; promote after [`Self::lost`] resolves). It is all or
    /// nothing: a space `node` cannot open fails the call with that refusal and nothing has
    /// changed; the node stays `Lost`, and a later `promote` or `rebind` may be tried.
    ///
    /// The attached node's tasks end and its link is closed. It keeps no hold on `node` (a weak
    /// one: `Node::close` returns once the program drops its own handles); after `node` stops,
    /// `open` answers [`HeapError::Local`]. [`Self::lost`] keeps answering the loss that led here.
    ///
    /// **Security: the caller must gate this on actually holding the node.** The `Lost` phase
    /// this call waits for is **app-induced** (an app can close its own link, or let a call
    /// hit the one-second rule), and it does not prove that the old holder is dead: a process
    /// that promotes on it alone holds a node it does not hold. ndn-agent promotes only after it
    /// has taken the node's lock. **A promoted handle's rights are the held heap's**: the grant
    /// the handle was made under (a read-only grant, an app's space list) is gone, and the
    /// process now has every right of the node it holds, on every space it opens; nothing here
    /// carries the old ceiling over.
    ///
    /// # Errors
    ///
    /// As above; what `Node::open` refuses a live space with.
    pub async fn promote(&self, node: &Node) -> Result<(), HeapError> {
        let shared = &self.shared;
        let _one = shared.transition.lock().await;
        if node
            .inner
            .demotion
            .load(std::sync::atomic::Ordering::Acquire)
            != 0
        {
            return Err(HeapError::BadRequest {
                why: "that node was demoted (this process, or another handle, handed it over): it \
                      is stopped and holds nothing; promote over a node started after the \
                      handover"
                    .into(),
            });
        }
        shared.check_promotable()?;
        let handle = node.handle();
        let mut opened = Vec::new();
        for (name, cell) in shared.open_cells() {
            let held = handle.open_held(&name).await?;
            opened.push((name, cell, held));
        }
        shared.install_promotion(&node.inner, &opened)
    }
}

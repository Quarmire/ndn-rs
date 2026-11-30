//! `Heap::serve`: register a handler for a prefix of the space, until the [`Serving`] drops.

use std::sync::Arc;
use std::time::Duration;

use ndn_foundation_types::Name;

use super::types::{Handler, ServeError};
use crate::chan::standing::{Who, gate};
use crate::error::HeapError;
use crate::node::NodeInner;
use crate::rt::{self, Instant};
use crate::space::HeldHeap;

/// A served prefix: the handler answers the queries under it until this is dropped.
///
/// Dropping it unregisters the prefix at once: a query that arrives after is answered
/// `NotServed`, and a handler already running is not told (its answer is still sent unless the
/// asker's deadline passed). The announce that lists the prefix stops with the next one.
#[must_use = "a Serving unregisters its prefix when dropped"]
pub struct Serving {
    space: Name,
    prefix: Name,
    inner: Inner,
}

/// Where a serving's prefix is registered.
enum Inner {
    /// In the table of a node this process holds.
    Held { node: Arc<NodeInner>, token: u64 },
    /// At the holder, through the link: `UNSERVE` is sent when the registration drops. After
    /// `AttachedNode::promote` the registration is at the node this process holds, and dropping
    /// the serving removes it there.
    #[cfg(feature = "attach")]
    Attached {
        registration: crate::attach::serve::Registration,
    },
    /// In the table of a node this process holds, made through a handle: the lease says where
    /// the prefix is registered, here or (after a demotion) at the holder this process attached
    /// to.
    #[cfg(feature = "attach")]
    Leased {
        lease: Arc<crate::attach::serve::Lease>,
    },
}

impl Serving {
    /// The prefix served, relative to the space.
    pub fn prefix(&self) -> &Name {
        &self.prefix
    }

    /// Why this serving ended before it was dropped, if it did: a held serving never ends, and an
    /// attached one ends when the holder withdraws the grant or refuses the prefix again after a
    /// reattach, or when this process is promoted to hold the node and the prefix overlaps one
    /// the node already serves (the exact [`ServeError`] the registration there refused with).
    /// An ended serving answers no question; drop it, and serve again when the cause is fixed.
    #[cfg(feature = "attach")]
    #[must_use]
    pub fn ended(&self) -> Option<ServeError> {
        match &self.inner {
            Inner::Held { .. } => None,
            Inner::Leased { lease } => lease.ended(),
            Inner::Attached { registration } => registration.ended(),
        }
    }
}

impl std::fmt::Debug for Serving {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Serving")
            .field("space", &self.space)
            .field("prefix", &self.prefix)
            .finish_non_exhaustive()
    }
}

impl Drop for Serving {
    fn drop(&mut self) {
        // An attached serving sends `UNSERVE` as its registration drops.
        match &self.inner {
            Inner::Held { node, token } => {
                node.query.table.remove(&self.space, *token);
                // The announce that lists this prefix is sent again without it.
                node.query_announce(&self.space);
            }
            #[cfg(feature = "attach")]
            Inner::Leased { lease } => lease.release(),
            #[cfg(feature = "attach")]
            Inner::Attached { .. } => {}
        }
    }
}

#[cfg(feature = "attach")]
impl Serving {
    /// The serving of an attached space: the prefix stays registered at the holder until the
    /// registration drops.
    pub(crate) fn attached(
        space: Name,
        prefix: Name,
        registration: crate::attach::serve::Registration,
    ) -> Serving {
        Serving {
            space,
            prefix,
            inner: Inner::Attached { registration },
        }
    }
}

#[cfg(feature = "attach")]
impl HeldHeap {
    /// [`Self::serve`] for a serving made through a handle: its prefix is registered at this
    /// node and leased ([`Lease`](crate::attach::serve::Lease)), so that `Node::demote` can
    /// carry the serving, handler and all, to the holder this process attaches to. `cell` is the
    /// handle's cell.
    pub(crate) fn serve_carried(
        &self,
        cell: &Arc<crate::space::SpaceCell>,
        prefix: Name,
        handler: impl Handler,
    ) -> Result<Serving, ServeError> {
        let handler: Arc<dyn Handler> = Arc::new(handler);
        let token = self.register_serving(&prefix, Arc::clone(&handler))?;
        let lease = crate::attach::serve::Lease::at(
            self.inner.name.clone(),
            prefix.clone(),
            handler,
            Arc::clone(cell),
            Arc::clone(&self.node),
            token,
        );
        self.node.add_lease(&lease);
        Ok(Serving {
            space: self.inner.name.clone(),
            prefix,
            inner: Inner::Leased { lease },
        })
    }
}

impl HeldHeap {
    /// Serve `prefix` (relative to the space) with `handler`: a member that asks with
    /// `GetOptions::ask` is answered by it. The handler runs once per query that reaches it,
    /// with the asker's person and device **as the space judged them**, and its [`Reply`] goes
    /// to that asker once, in a Data signed by this device. The longest served prefix of the
    /// asked path answers; nested prefixes are allowed. Dropping the [`Serving`] stops it.
    ///
    /// Serving is **not** storing: nothing a handler answers is kept, cached or made an entry,
    /// and a second `get` runs the handler again (docs/specs/query.md).
    ///
    /// **It is `async` because an attached heap's answer comes from the holder**
    /// ([`Heap::serve`](crate::Heap::serve) waits for the holder's first answer, a refusal
    /// included); a held heap answers at once: the future completes at its first poll, with no
    /// I/O.
    ///
    /// **Quiet period.** The first `serve` of a node starts a quiet period of 120 s (plus how far
    /// an asker's clock is behind this node's): a signed query made before it ends is refused
    /// with a plain Nack, and before the first `serve` every signed query is. A restart empties
    /// the replay set, and only the clock can tell a copy of a query the last run answered from
    /// a new one; the asker sees the refusal and should ask again later.
    ///
    /// # Errors
    ///
    /// Each [`ServeError`] says why and, by [`ServeError::next`], what to do: `NotWriter` (a
    /// reader's or a follower's device never serves: ask the owner), `NotReady` (the record is
    /// not held yet: retry), `Overlap`, `TooMany`, `BadPrefix` (fix the request).
    ///
    /// [`Reply`]: super::Reply
    pub async fn serve(&self, prefix: Name, handler: impl Handler) -> Result<Serving, ServeError> {
        let token = self.register_serving(&prefix, Arc::new(handler))?;
        Ok(Serving {
            space: self.inner.name.clone(),
            prefix,
            inner: Inner::Held {
                node: Arc::clone(&self.node),
                token,
            },
        })
    }

    /// The judgement, the replay floor and the table of [`Self::serve`]: register `handler` for
    /// `prefix` and announce it. What a [`Serving`] of an attached space that this process now
    /// holds is registered with (`AttachedNode::promote`) goes through the same refusals.
    pub(crate) fn register_serving(
        &self,
        prefix: &Name,
        handler: Arc<dyn Handler>,
    ) -> Result<u64, ServeError> {
        let space = self.inner.name.clone();
        if self.inner.follower {
            return Err(ServeError::NotWriter {
                space,
                why: "this device only follows the space: open it as a member".into(),
            });
        }
        {
            let log = self.inner.log.lock();
            gate(&log, &self.node.judge, Who::Writer, "serving").map_err(|e| match e {
                HeapError::NotReady { why, .. } => ServeError::NotReady {
                    space: space.clone(),
                    why,
                },
                HeapError::NotAllowed { why, .. } => ServeError::NotWriter {
                    space: space.clone(),
                    why,
                },
                other => ServeError::NotReady {
                    space: space.clone(),
                    why: other.to_string(),
                },
            })?;
        }
        // The replay floor is armed **before** the prefix is in the table: a handler is never
        // reachable while there is no floor. The first call of a node arms it; a call refused
        // below leaves it armed, which is sound: the floor only has to be 120 s past a moment
        // that is after this process started, and this call is.
        self.node.query.arm_replay_floor(self.node.now());
        let token = self.node.query.table.add(&space, prefix.clone(), handler)?;
        self.node.query_announce(&space);
        Ok(token)
    }
}

/// The most often a space's set of served prefixes is announced after a change: a loop of `serve`
/// and drop costs the peers a announce each second, not one for each turn (the announce reads
/// the table when it is sent, so one announce covers every change before it).
const ANNOUNCE_GAP: Duration = Duration::from_secs(1);

/// Where a space's announces stand: when the last was (or is due), and whether one is waiting.
#[derive(Default)]
pub(crate) struct AnnounceGate {
    at: Option<Instant>,
    waiting: bool,
    /// Announces started for the space (what a test counts).
    pub(crate) runs: u64,
}

impl NodeInner {
    /// The set of prefixes `space` serves changed: announce it now, or at the end of the
    /// second the last announce began (the maintenance task announces it every 30 s besides).
    pub(crate) fn query_announce(&self, space: &Name) {
        let now = Instant::now();
        let wait = {
            let mut gates = self.query.announce_gate.lock();
            let gate = gates.entry(space.clone()).or_default();
            if gate.waiting {
                // The announce that waits will read the table after this change.
                return;
            }
            let due = gate.at.map_or(now, |at| (at + ANNOUNCE_GAP).max(now));
            gate.runs += 1;
            gate.at = Some(due);
            gate.waiting = due > now;
            due.saturating_duration_since(now)
        };
        let node = self.arc();
        let space = space.clone();
        self.tasks.spawn(async move {
            if !wait.is_zero() {
                rt::sleep(wait).await;
                if let Some(gate) = node.query.announce_gate.lock().get_mut(&space) {
                    gate.waiting = false;
                }
            }
            node.chan_announce(&space).await;
        });
    }
}

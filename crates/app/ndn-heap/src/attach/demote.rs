//! `Node::demote`: this process held the node and becomes an attached process of another holder
//! **without its handles ending** (`SHAPES-ATTACH.md` §6.7: R10, the mirror of
//! [`AttachedNode::promote`](super::node::AttachedNode::promote)).
//!
//! The agent program starts while an app holds the person's node: the app gives the node up and
//! reattaches as an ordinary app, and its open [`Heap`](crate::Heap)s, [`Items`](crate::Items) and
//! [`Serving`](crate::Serving)s go on working. Two parts, the second being the `rebind` that
//! every reattach is:
//!
//! ```text
//!   Node::demote(config)                              AttachedNode::rebind(link)
//!   ───────────────────                               ──────────────────────────
//!   1. under the transition guard: once,              every live space OPENed on the link
//!      refused while an attached app is still         (the state replaces the mirror);
//!      connected or a serving cannot move             then, in one step:
//!   2. every cell: held ──► attached, `Lost`,           each servng registered by SERVE,
//!      state mirror filled from the held space          its cell open at the holder,
//!   3. calls in flight on the held space finish         the node `Live`;
//!   4. live sinks are told their live part ended      later, as each `Items` is polled:
//!   5. the node is closed: flushed, channels END,       its kept feed reopens as a WATCH with
//!      the store let go                                 the same memory, HolderChanged first
//! ```
//!
//! **Between the two** the process answers `NotReady` ("the holder is being handed over
//! (retry)") to every call: the cells are attached, the node is `Lost` (it has no link yet), and
//! nothing waits. A failure of part 2 (a dead link, a refusal of an `OPEN`) leaves the process as
//! it was after part 1, with every feed, serving and mirror untouched, and `rebind` can be tried
//! again with another link, or [`promote`](super::node::AttachedNode::promote) over a node this
//! process starts again: the cells carry both directions.
//!
//! **The caller's side of the contract.** ndn-heap cannot see the connections of the attached apps
//! the dispatcher serves: the program that holds them tells each `HOLDER_LEAVING`, lets the
//! dispatcher's runs end, and only then demotes. The demotion refuses (`NotReady`) while any run
//! is alive on this node, and says how many. After part 1 the program releases the person's lock,
//! the other process takes the node, and this process connects to it and calls `rebind`.
//!
//! **What the demotion lets go of.** The node is closed as [`Node::close`](crate::Node::close)
//! closes it (publishers drained, a flush covering every acknowledged `put`, each space's clean
//! close, the channels this device sends on ended with their `END` frames, every task ended), and
//! then **its store is released**: handles keep the stopped node in memory, and a directory store
//! is a file lock that the process that takes over must be able to take. The store the caller
//! passed to `Node::start` is the caller's to drop.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};
use std::time::Duration;

use ndn_foundation_types::Name;

use super::auth::Right;
use super::holder::state_body;
use super::node::{AttachedConfig, AttachedNode};
use super::serve::Lease;
use super::space::AttachedSpace;
use crate::chan::items::Sink;
use crate::chan::verbs::LiveEnd;
use crate::error::HeapError;
use crate::host::NodeHandle;
use crate::node::{Node, NodeInner};
use crate::space::{Backend, SpaceCell, SpaceInner};

/// How long the demotion waits for the calls in flight on the held spaces: a call that is still
/// running past it is refused by the closing node with its own words.
const DRAIN: Duration = Duration::from_secs(2);

/// What a demotion leaves for the `rebind`s (or the `promote`) that follow: the held spaces whose
/// feeds and the carried sinks whose readers wait for a holder, and the servings to register
/// there.
pub(crate) struct Handover {
    /// The spaces of the node that was closed, weakly: woken at every rebind and promotion, so a
    /// parked feed finds its cell's backend changed, however many links were lost meanwhile.
    pub(crate) spaces: Vec<Weak<SpaceInner>>,
    /// The emission sinks of the `get`s made through a handle (taken out of the stopped node,
    /// in no receiver until their `Items` polls), weakly: their readers are woken with the feeds.
    pub(crate) sinks: Vec<Weak<Sink>>,
    /// The prefixes handles served, as they stood at the demotion (weak: a serving owns its lease,
    /// and a serving dropped meanwhile is registered nowhere). Taken by the first commit.
    pub(crate) leases: Vec<Weak<Lease>>,
}

impl Handover {
    /// Wake every feed of the spaces and every carried sink's reader: each polls again and goes
    /// on from the holder it finds.
    pub(crate) fn wake(&self) {
        for space in self.spaces.iter().filter_map(Weak::upgrade) {
            space.wake_feeds();
        }
        for sink in self.sinks.iter().filter_map(Weak::upgrade) {
            sink.wake_reader();
        }
    }
}

/// The guard of one demotion: it puts the node's state back if the demotion is refused or
/// dropped before it has changed anything.
struct Under<'a> {
    node: &'a NodeInner,
    armed: bool,
}

impl Drop for Under<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.node.demotion.store(0, Ordering::Release);
        }
    }
}

/// Armed in the handover's task: if the task ends without finishing (a panic, or a runtime that
/// shut down), the demotion is **failed for good** (`demotion` 3), not under way for ever. The
/// node is then half handed over (its cells are swapped, its channels may be open); nothing
/// here undoes that. The node is stopped at once (no space of it is served, its store is let
/// go), every later call that would serve it returns [`HeapError::HalfHandedOver`]
/// ([`NodeInner::half_handed_over`]), and so does every call of a handle whose cell was swapped
/// (the attached node's table is marked).
struct Failing {
    node: Arc<NodeInner>,
    shared: Arc<super::node::Shared>,
    armed: bool,
}

impl Drop for Failing {
    fn drop(&mut self) {
        if self.armed {
            self.node.demotion.store(3, Ordering::Release);
            self.shared.table.lock().half_handed = true;
            self.node.shutdown();
            self.node.gate.release();
        }
    }
}

impl NodeInner {
    /// A dispatcher run began serving an attached app on this node.
    pub(crate) fn link_begins(&self) {
        self.links.fetch_add(1, Ordering::AcqRel);
    }

    /// Whether this node's demotion has begun (part 1: under way or done): the node opens no
    /// channel and reaches no app from then on.
    pub(crate) fn is_demoting(&self) -> bool {
        self.demotion.load(Ordering::Acquire) != 0
    }

    /// [`HeapError::HalfHandedOver`] once a demotion of this node failed partway: the node is
    /// stopped and can never be served again (`demote`, `open` and `create` are refused with
    /// it; an attached app is told to reattach to the next holder instead).
    pub(crate) fn half_handed_over(&self) -> Result<(), HeapError> {
        if self.demotion.load(Ordering::Acquire) == 3 {
            return Err(failed_inside());
        }
        Ok(())
    }

    /// A dispatcher run ended.
    pub(crate) fn link_ends(&self) {
        self.links.fetch_sub(1, Ordering::AcqRel);
    }

    /// How many dispatcher runs serve an attached app on this node now.
    pub(crate) fn links(&self) -> usize {
        self.links.load(Ordering::Acquire)
    }

    /// The prefix a handle serves is leased: remember the lease, weakly (the serving owns it).
    pub(crate) fn add_lease(&self, lease: &Arc<Lease>) {
        let mut leases = self.leases.lock();
        if leases.len() >= 32 {
            leases.retain(|lease| lease.strong_count() > 0);
        }
        leases.push(Arc::downgrade(lease));
    }

    /// The leases of the servings alive that are registered at this node.
    fn live_leases(self: &Arc<Self>) -> Vec<Arc<Lease>> {
        let mut leases = self.leases.lock();
        leases.retain(|lease| lease.strong_count() > 0);
        leases
            .iter()
            .filter_map(std::sync::Weak::upgrade)
            .filter(|lease| lease.is_at(self))
            .collect()
    }

    /// The `(space, prefix)` this node serves that no lease carries: prefixes registered on a
    /// held space directly (`HeldHeap::serve`: a dispatcher's proxy, a host's own) or by a
    /// handle that was attached before this process was promoted. They cannot move.
    fn uncarried(&self, leases: &[Arc<Lease>]) -> Vec<(Name, Name)> {
        let mut out = Vec::new();
        for space in self.query.table.spaces() {
            for prefix in self.query.table.prefixes(&space) {
                let carried = leases
                    .iter()
                    .any(|lease| lease.names() == (&space, &prefix));
                if !carried {
                    out.push((space.clone(), prefix));
                }
            }
        }
        out.sort();
        out
    }

    /// The cells of the handles this process made on this node that are alive and held.
    fn held_cells(&self) -> Vec<(Name, Arc<SpaceCell>)> {
        let mut cells: Vec<(Name, Arc<SpaceCell>)> = self
            .cells
            .lock()
            .iter()
            .filter_map(|(name, cell)| Some((name.clone(), cell.upgrade()?)))
            .collect();
        cells.sort_by(|a, b| a.0.cmp(&b.0));
        cells
    }
}

/// A dispatcher run that serves an attached app on a node, for as long as it lives: what
/// [`Node::demote`] looks at to refuse while an attached app is still connected.
pub(crate) struct LinkGuard(Arc<NodeInner>);

impl Drop for LinkGuard {
    fn drop(&mut self) {
        self.0.link_ends();
    }
}

impl NodeHandle {
    /// A dispatcher run begins serving an attached app on this node.
    pub(crate) fn link_guard(&self) -> LinkGuard {
        self.inner.link_begins();
        LinkGuard(Arc::clone(&self.inner))
    }
}

/// The words a live get is told when it was made on the held space itself and cannot follow it.
const LIVE_ENDED: &str = "this process handed the node over to another holder, and this get was \
    made on the node's space itself (`NodeHandle::open_held`), not through a `Heap` handle, so it \
    cannot go on at the new holder: the live part of this get is over, and its kept values go \
    on; read emissions again with a new `get` of the handle";

impl Node {
    /// **Demote, part 1:** this process holds the node and will become an attached process of
    /// another holder, **without its handles ending**: its [`Heap`](crate::Heap)s, their
    /// [`Items`](crate::Items) and [`Serving`](crate::Serving)s go on working across it. Returns
    /// the [`AttachedNode`] of the process, `Lost` and waiting for its holder: call
    /// [`AttachedNode::rebind`] with a link to the holder (part 2) once it is there, or
    /// [`AttachedNode::promote`] over a node this process starts again if it does not come.
    ///
    /// **What it does**, under a guard that lets one demotion through and refuses a second
    /// (`BadRequest`, "demoted already" or "under way"):
    ///
    /// 1. every cell behind a handle this process made on the node is swapped, in one store each,
    ///    from the held space to an attached one whose state mirror shows what the held space
    ///    said (so `members()`, `ready()` and the other reads that need no call keep answering);
    ///    from the swap every **new call answers [`HeapError::NotReady`]** ("the holder is being
    ///    handed over (retry)", `RetryLater`), `serve` and `get` and `emit` included, with no
    ///    hidden wait; a call that began before the swap **finishes on the held space** (the
    ///    demotion waits for them, up to 2 s);
    /// 2. the live part of every `get` (its emission sink) is told it ended
    ///    ([`GetNotice::LiveEnded`](crate::GetNotice::LiveEnded), `NoPath`, with words that say
    ///    why): an attached process is not delivered emissions yet, and a sink must not go
    ///    silent;
    /// 3. the node is closed as [`Node::close`] closes it: no put accepted after, a flush that
    ///    covers every put acknowledged before (**so the process that takes the node over finds
    ///    each of them**), each space's clean close, the node's own channels (slot 0, and the
    ///    delegated ones) ended with their `END` frames, every task ended; then the store is
    ///    released ([`NodeHandle`] clones and [`Node`] itself keep the stopped node, not its
    ///    store).
    ///
    /// **What the handles do afterwards.** A `Heap` is the same `Heap`. An `Items` gives what it
    /// had read, then, once `rebind` has reached the holder,
    /// [`GetNotice::HolderChanged`](crate::GetNotice::HolderChanged), then what the new holder says it did not tell: its kept
    /// feed reopens as a `WATCH` with the **same memory** of what it told (no entry told twice, a
    /// removal for a path told that is gone, `HeadsEnded` for the heads of `Heads::All` that
    /// are no longer heads); what it had queued and not read is not given from the old
    /// register: the listing says the latest value of each path, and the withdrawals it had
    /// queued are told as [`GetNotice::WithdrawalsMissed`](crate::GetNotice::WithdrawalsMissed);
    /// its state feed is told by the new holder's pushes; the query of a `get` with `ask` that
    /// ran here ended (the words say so; ask again). A `Serving` is registered at the holder
    /// under the same handler by `SERVE`, and ends with the exact refusal if the holder refuses
    /// it ([`Serving::ended`](crate::Serving::ended)).
    ///
    /// **Between parts 1 and 2** every call answers `NotReady`; the window is the time the
    /// program takes to release the person's lock, let the other process start and connect.
    /// A second process that takes the node and is promoted over (`promote`) in that window
    /// takes this process's handles: its `rebind` is then refused.
    ///
    /// **The caller must have ended the attached apps' connections first** (`HOLDER_LEAVING`,
    /// then the dispatcher's runs): while one is still served the demotion is refused with
    /// [`HeapError::NotReady`] and nothing is changed. It is refused with
    /// [`HeapError::BadRequest`] while a prefix is served that cannot move: one registered on a
    /// held space directly (`HeldHeap::serve`), or by a handle that was attached before this
    /// process was promoted (drop those `Serving`s and serve again through the handle).
    ///
    /// **What does not carry over:** emissions (the live part of a `get` is told it ended; what
    /// `emit` does after is the attached side's, and is `NotReady` until a holder is reached);
    /// the queries a `get` with `ask` had in flight; the calls of other tasks that were refused
    /// during the window. A put acknowledged before the demotion is process-durable at least
    /// (heap.md §4.1) and, because the close flushes, durable.
    ///
    /// # Errors
    ///
    /// [`HeapError::BadRequest`] for a second or a racing demotion, and for a serving that cannot
    /// move; [`HeapError::NotReady`] while an attached app's connection is served;
    /// [`HeapError::Local`] for a node that was stopped. Each of these leaves the node as it was.
    /// **The exception:** [`HeapError::HalfHandedOver`] when the handover failed partway (its
    /// task panicked, or the runtime shut down under it). The node is then half handed over:
    /// it is stopped and can never be served again, and this call, every later `demote`,
    /// `open` and `create`, and every call of a handle whose cell was swapped return it. Close
    /// the holding and open the node again from its store.
    pub async fn demote(&self, config: AttachedConfig) -> Result<AttachedNode, HeapError> {
        let inner = &self.inner;
        inner.half_handed_over()?;
        // A served connection refuses before anything is claimed: a refused attempt never shows
        // the node as demoting, so no request of an app is refused for it, not even for a
        // moment. It is asked again below, once the claim stops a new connection from
        // beginning.
        let links = inner.links();
        if links > 0 {
            return Err(links_served(links));
        }
        match inner
            .demotion
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => {}
            Err(1) => {
                return Err(HeapError::BadRequest {
                    why: "a demotion of this node is under way: wait for it (it happens once)"
                        .into(),
                });
            }
            Err(3) => return Err(failed_inside()),
            Err(_) => {
                // A demotion whose caller went away has finished and kept its attached node.
                return Self::collect(inner);
            }
        }
        let mut under = Under {
            node: inner,
            armed: true,
        };
        if inner.is_stopped() {
            return Err(HeapError::Local {
                reason: "this node was stopped already: there is nothing to hand over".into(),
            });
        }
        let links = inner.links();
        if links > 0 {
            return Err(links_served(links));
        }
        let leases = inner.live_leases();
        let stray = inner.uncarried(&leases);
        if !stray.is_empty() {
            let list: Vec<String> = stray
                .iter()
                .map(|(space, prefix)| format!("{prefix} of {space}"))
                .collect();
            return Err(HeapError::BadRequest {
                why: format!(
                    "this node serves {}, registered where no handle can carry it to another \
                     holder (on a held space directly, or by a handle that was attached before \
                     this process was promoted): drop those servings, serve through a handle, \
                     and demote again",
                    list.join(", ")
                ),
            });
        }

        // Nothing can fail from here: the demotion is done. No channel is made from here
        // (`Channels::stop_making`): one made before is ended with the rest below, one asked for
        // after (a delegated open, an ask, an emission) is refused, so none survives the close
        // of the node or is signed for after its end.
        under.armed = false;
        inner.chan.channels.stop_making();
        let attached = AttachedNode::handed_over(config);
        let shared = Arc::clone(&attached.shared);
        let mut spaces: BTreeMap<Name, (AttachedSpace, Arc<SpaceInner>)> = BTreeMap::new();
        let mut retired: Vec<Arc<Backend>> = Vec::new();
        for (name, cell) in inner.held_cells() {
            let Some(held) = cell.held_now() else {
                continue;
            };
            let (space, _) = spaces.entry(name.clone()).or_insert_with(|| {
                (
                    AttachedSpace::carried(&shared, name.clone(), state_body(&held, Right::Own)),
                    Arc::clone(&held.inner),
                )
            });
            shared.insert_cell(&name, &cell);
            // One store: a call that began before it finishes on the held space, every call
            // after it is refused by the attached one.
            retired.push(cell.demote(space.clone()));
        }

        // The rest awaits (the drain, the flush, the channels' ends). It runs as a task of its
        // own: the cells are swapped, and a caller that drops this future must not leave the
        // node half handed over (`demotion` at 1 for good, the attached node lost). The task
        // finishes whatever becomes of this future and keeps the attached node for the caller
        // that asks again. If the task itself fails (a panic), the demotion is failed for good
        // (`Failing`), and this caller and every later one are told so.
        let finish = tokio::spawn({
            let node = Arc::clone(inner);
            async move {
                let mut failing = Failing {
                    node: Arc::clone(&node),
                    shared: Arc::clone(&shared),
                    armed: true,
                };
                hand_over(node, attached, shared, spaces, retired, leases).await;
                failing.armed = false;
            }
        });
        if finish.await.is_err() {
            return Err(failed_inside());
        }
        Self::collect(inner)
    }

    /// The attached node a finished demotion kept, once: `Err` when there is none.
    fn collect(inner: &Arc<NodeInner>) -> Result<AttachedNode, HeapError> {
        inner
            .demoted
            .lock()
            .take()
            .ok_or_else(|| HeapError::BadRequest {
                why: "this node was demoted already: this process is attached now (rebind its \
                      attached node), and a demotion happens once"
                    .into(),
            })
    }
}

/// A demotion refused for the dispatcher's runs that still serve an attached app.
fn links_served(links: usize) -> HeapError {
    HeapError::NotReady {
        name: Name::root(),
        why: format!(
            "{links} attached app connection(s) are still served on this node: tell each \
             app `HOLDER_LEAVING` and let the dispatcher's runs end, then demote"
        ),
    }
}

/// What a demotion says once its handover failed partway: the node is half handed over.
pub(crate) fn failed_inside() -> HeapError {
    HeapError::HalfHandedOver {
        reason: "the demotion of this node failed partway (see the log): its handles were \
                 moved off it and nothing moves them back"
            .into(),
    }
}

/// Demote, part 1's second half: the calls in flight finish, the live sinks are told, the node
/// closes and lets go of its store. The attached node is kept in `inner.demoted` for the caller.
async fn hand_over(
    inner: Arc<NodeInner>,
    attached: AttachedNode,
    shared: Arc<super::node::Shared>,
    spaces: BTreeMap<Name, (AttachedSpace, Arc<SpaceInner>)>,
    retired: Vec<Arc<Backend>>,
    leases: Vec<Arc<Lease>>,
) {
    #[cfg(test)]
    if inner.fail_handover.load(Ordering::Acquire) {
        panic!("a handover that fails inside: a test made it");
    }
    // The calls in flight each hold the backend they began on: it is alone when they end.
    let drained = async {
        while retired.iter().any(|backend| Arc::strong_count(backend) > 1) {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    };
    if tokio::time::timeout(DRAIN, drained).await.is_err() {
        tracing::warn!("a call was still in flight on a demoted space after {DRAIN:?}");
    }
    drop(retired);

    // The live part of every `get` made through a handle goes on: its sink leaves this node
    // before the node closes the sinks, and its `Items` moves it to the new holder's node
    // as it is next polled (a listener there asks the holder again once `rebind` has
    // reached it). The live part of any other `get` is told it ended.
    let sinks = inner.chan.rx.take_carried();
    // Each goes into the attached node's receiver at once, fenced: a promotion moves it to the
    // node it is promoted over before its `Items` is polled, so no emission there is missed.
    for sink in &sinks {
        sink.holder_changed();
        shared.chan.add_sink(Arc::clone(sink));
    }
    inner.chan.rx.tell_live_ended(&LiveEnd::NoPath {
        why: LIVE_ENDED.into(),
    });

    // The close flushes (every acknowledged put is in the store), ends the channels this
    // device sends on, and stops every task; then the store is let go.
    inner.close_clean().await;
    inner.gate.release();

    let handover = Handover {
        spaces: spaces
            .into_values()
            .map(|(_, held)| Arc::downgrade(&held))
            .collect(),
        sinks: sinks.iter().map(Arc::downgrade).collect(),
        leases: leases.iter().map(Arc::downgrade).collect(),
    };
    // The feeds that waited on the node find their cell's backend changed.
    handover.wake();
    *shared.handed.lock() = Some(handover);
    *inner.demoted.lock() = Some(attached);
    inner.demotion.store(2, Ordering::Release);
}

//! `AttachedNode::rebind`: the node reaches a new holder (`SHAPES-ATTACH.md` §6.1 to §6.3, with the
//! owner's rulings of §11 applied).
//!
//! ```text
//!        HOLDER_LEAVING            link lost
//!   Live ───────────────► Leaving ───────────► Lost ──rebind(link)──► Staging ──► Live
//!     └────────────────────────────────────────►┘          (dead link or refusal: back to Lost)
//! ```
//!
//! While `Leaving` or `Lost` no call starts: each answers `NotReady` ("the holder is being
//! reattached (retry)") at once, with no hidden wait, and kept streams and servings keep their
//! queues and handlers in the request table.
//!
//! **A rebind is all or nothing.** It first **stages**: it opens each live space again on the new
//! link (`OPEN`: the holder pushes the state, then answers `SPACE_IS`; the first push replaces
//! the mirror), with the node's own calls only, while every handle's call still answers
//! `NotReady`. Only when every space answered does it **commit**, in one step under the table's
//! lock with nothing awaited: each kept stream is reopened (`WATCH` again, `HolderChanged` told
//! before its first reopened item), each serving is registered again, and the node is `Live`. A
//! link that is lost, a holder that refuses with anything but "the grant does not name this
//! space", or a rebind that is dropped part way, closes the new link and leaves the node as it
//! was: `Lost`, with its streams, servings and mirrors untouched, ready for the next link.
//!
//! **What does not come back.** A call in flight at the loss answered `NotReady` and is never
//! sent again; a query of a `get` with `ask` ended with the holder-lost reason and is not asked
//! again; a question the old link brought and a handler was still answering is lost (its answer
//! is for a holder that is gone, and the asker saw silence).

use std::sync::Arc;

use ndn_foundation_types::Name;

use super::link::{AttachLink, CloseWhy, LinkLost, LostWhy};
use super::node::{
    Answer, AttachedNode, Bound, Caller, Conn, Expect, Failed, Lane, Pending, Phase, Shared,
};
use super::outbox::Outbox;
use super::wire::{Open, Record};
use crate::error::{Access, HeapError};
use crate::query::ServeError;
use crate::space::SpaceCell;

/// The text of a rebind whose new link was lost before it was done.
const REBIND_LOST: &str = "the new holder went away while the node was being reattached, so \
    nothing was changed: rebind to a link that holds";

/// A rebind under way: the new link is `Staging`. Dropped before it is finished (an error, or the
/// future of `rebind` dropped), it closes the link and puts the node back to `Lost`.
struct Staging {
    shared: Arc<Shared>,
    epoch: u64,
    link: Arc<dyn AttachLink>,
    armed: bool,
}

impl Drop for Staging {
    fn drop(&mut self) {
        if self.armed {
            self.link.close(CloseWhy::Normal);
            self.shared.lose_if(
                Some(self.epoch),
                LinkLost {
                    why: LostWhy::Closed,
                },
            );
        }
    }
}

impl Shared {
    /// Install `link` as the node's connection, in `Staging`. Refused when the node is live or
    /// promoted. A leaving holder's link is let go first.
    fn begin_rebind(self: &Arc<Self>, link: Arc<dyn AttachLink>) -> Result<Staging, HeapError> {
        let leaving = matches!(self.table.lock().phase, Phase::Leaving);
        if leaving {
            self.lose_if(
                None,
                LinkLost {
                    why: LostWhy::PeerClosed,
                },
            );
        }
        let mut table = self.table.lock();
        match &table.phase {
            Phase::Lost => {}
            Phase::Promoted(_) => {
                return Err(HeapError::BadRequest {
                    why: "this process holds the node (the node was promoted): there is no \
                          holder to rebind to"
                        .into(),
                });
            }
            Phase::Live => {
                return Err(HeapError::BadRequest {
                    why: "this node's link is live: the holder has not been lost and has not \
                          said it is leaving, so there is nothing to rebind; rebind after \
                          `lost()` resolves, or when the holder says it is leaving"
                        .into(),
                });
            }
            Phase::Leaving | Phase::Staging => {
                return Err(HeapError::BadRequest {
                    why: "a rebind is already under way on this node: wait for it".into(),
                });
            }
        }
        let epoch = table.epoch + 1;
        let conn = Arc::new(Conn {
            epoch,
            link: Arc::clone(&link),
            outbox: Arc::new(Outbox::new(Arc::clone(&link))),
        });
        table.epoch = epoch;
        table.phase = Phase::Staging;
        table.hung = None;
        self.conn.store(Arc::clone(&conn));
        drop(table);
        conn.start(self);
        Ok(Staging {
            shared: Arc::clone(self),
            epoch,
            link,
            armed: true,
        })
    }

    /// The cells this node opened that are open and still held by a handle, in name order.
    pub(crate) fn open_cells(&self) -> Vec<(Name, Arc<SpaceCell>)> {
        let mut cells: Vec<(Name, Arc<SpaceCell>)> = self
            .registry
            .lock()
            .iter()
            .filter_map(|(name, cell)| Some((name.clone(), cell.upgrade()?)))
            .filter(|(_, cell)| cell.attached().is_some_and(|space| space.is_live()))
            .collect();
        cells.sort_by(|a, b| a.0.cmp(&b.0));
        cells
    }

    /// Commit a staged rebind: every space answered, so the streams are reopened, the servings are
    /// registered again, the mirrors say what the grant allows, and the node is `Live`. One step
    /// under the table's lock, with nothing awaited; `Err` (and nothing changed) when the new
    /// link was lost since.
    fn commit_rebind(
        &self,
        epoch: u64,
        cells: &[(Name, Arc<SpaceCell>)],
        denied: &[(Name, HeapError)],
    ) -> Result<(), HeapError> {
        let denial = |space: &Name| {
            denied
                .iter()
                .find(|(name, _)| name == space)
                .map(|(_, e)| e)
        };
        let mut table = self.table.lock();
        if !matches!(table.phase, Phase::Staging) || table.epoch != epoch {
            return Err(HeapError::NotReady {
                name: Name::root(),
                why: REBIND_LOST.into(),
            });
        }
        for (name, cell) in cells {
            let Some(space) = cell.attached() else {
                continue;
            };
            match denial(name) {
                Some(e) => space.set_denied(Some(e.clone())),
                None => {
                    space.set_denied(None);
                    // What the old holder told is not what the new one has told.
                    space.applied_set().clear();
                }
            }
            // A space carried over a demotion is open at this holder now.
            space.settle_carried();
        }
        let mut kept = Vec::new();
        let mut serves = Vec::new();
        for pending in table.map.values() {
            match pending {
                Pending::Kept(route) => kept.push(route.clone()),
                Pending::Serve(route) => serves.push(route.clone()),
                // A read is asked of the new holder again as its `Items` is next polled.
                Pending::Call(_) | Pending::Answers(_) | Pending::Read(_) => {}
            }
        }
        for route in kept {
            let (queue, spec) = route.queue_and_spec();
            match denial(&spec.space) {
                Some(e) => {
                    route.ended_by(denied_words(e));
                    table.map.remove(&queue.req());
                }
                None => self.restart_route(&mut table, &queue, &spec, true, false),
            }
        }
        for route in serves {
            match denial(route.space()) {
                Some(e) => route.end(ServeError::NotWriter {
                    space: route.space().clone(),
                    why: denied_words(e),
                }),
                None => route.rebind(self),
            }
        }
        // A demotion left servings to register at this holder (each under the handler its
        // serving was made with, once) and feeds that wait for it (woken at every commit: a feed
        // that polled while a later link was lost again parked once more). The holder does not
        // name a space for this app: its servings end like those a rebind found refused.
        let leases = self
            .handed
            .lock()
            .as_mut()
            .map(|handover| std::mem::take(&mut handover.leases))
            .unwrap_or_default();
        {
            for lease in leases.iter().filter_map(std::sync::Weak::upgrade) {
                let (space, _) = lease.names();
                let attached = cells
                    .iter()
                    .find(|(name, _)| name == space)
                    .and_then(|(_, cell)| cell.attached());
                match (denial(space), attached) {
                    (Some(e), _) => lease.end(ServeError::NotWriter {
                        space: space.clone(),
                        why: denied_words(e),
                    }),
                    (None, Some(attached)) => lease.carry(self, &mut table, &attached),
                    (None, None) => lease.end(ServeError::NotReady {
                        space: space.clone(),
                        why: "this process has no handle on the space any more".into(),
                    }),
                }
            }
        }
        self.pending.lock().clear();
        // Armed again before the node is live, so a loss that follows is told after it.
        self.lost.send_replace(None);
        table.handover = false;
        // A channel of the old holder (one it left with no `CHAN_END`) is over: the next `emit`
        // opens a new one at this holder (SHAPES-ATTACH §6.2).
        self.chan.end_all(super::channel::Ended::Lost);
        table.phase = Phase::Live;
        drop(table);
        // The feeds that waited for a holder poll again and find this one.
        if let Some(handover) = &*self.handed.lock() {
            handover.wake();
        }
        Ok(())
    }
}

/// The words of a refusal the holder made, for a stream or a serving that ends with them.
fn denied_words(e: &HeapError) -> String {
    match e {
        HeapError::NotAllowed { why, .. } => why.clone(),
        other => other.to_string(),
    }
}

impl AttachedNode {
    /// Reach a new holder over `link`, which is welcomed already: the node becomes live again.
    /// Call it after [`Self::lost`] resolved, or when the holder said it is leaving (its link is
    /// let go).
    ///
    /// **What it does** (all or nothing): every space the node has open is opened again on the
    /// new link, in name order (the holder pushes the state before it answers, and the first push
    /// replaces the mirror, so `members()` and the rest show the new holder's state); then, in one
    /// step, each kept stream of a `get` is reopened (the same selector; the listing is filtered by
    /// what the `Items` already gave, so no entry is given twice, a path given with no value now
    /// gets a removal, and with `Heads::All` a head told that the new listing does not tell is
    /// retired with `HeadsEnded`; [`GetNotice::HolderChanged`](crate::GetNotice::HolderChanged)
    /// is told before the first reopened item and never travels on the wire), each [`Serving`]
    /// is registered again under the same handler (a query in flight is lost: its asker saw
    /// silence), and `lost()` waits for the new link.
    ///
    /// **A space the new holder's grant no longer names** (its `OPEN` is refused as not
    /// allowed) ends the kept feeds of that space with the holder's words, ends its servings,
    /// and refuses its calls as [`HeapError::NotAllowed`]; the other spaces go on.
    ///
    /// **What does not come back:** a call in flight at the loss answered `NotReady` and is not
    /// sent again, and a query of a `get` with `ask` ended with the holder-lost reason (ask again
    /// with a new `get`). What `applied` was told by the old holder is forgotten: it answers
    /// `false` until the new holder tells the handle again.
    ///
    /// **Security: `rebind` binds no holder identity.** Whatever answers on `link` becomes the
    /// holder: every mirror is replaced by what it pushes, and writes go to it. A different
    /// person's holder, reached by the same rendezvous, is accepted as readily as the old one.
    /// The check belongs to the program that makes the link (ndn-agent): it compares the
    /// `A_PERSON` and `A_DEVICE` of the new `WELCOME` with those of the previous one and does
    /// not call `rebind` on a mismatch. This library has not seen `WELCOME` and cannot.
    ///
    /// # Errors
    ///
    /// [`HeapError::BadRequest`] while the node's link is live, and after a
    /// [`promote`](Self::promote). [`HeapError::NotReady`] when the new link is lost before the
    /// rebind is done (retry with another link); any other refusal of an `OPEN`, rebuilt as the
    /// variant the holder sent. On every error the new link is closed and the node is as it was
    /// (`Lost`, its streams, servings and mirrors untouched), so the next link can be tried. A
    /// rebind whose future is dropped part way does the same.
    ///
    /// [`Serving`]: crate::Serving
    pub async fn rebind(&self, link: Arc<dyn AttachLink>) -> Result<(), HeapError> {
        let shared = &self.shared;
        let _one = shared.transition.lock().await;
        let mut staging = shared.begin_rebind(link)?;
        let cells = shared.open_cells();
        let mut denied: Vec<(Name, HeapError)> = Vec::new();
        for (space, _) in &cells {
            let answer = shared
                .call_as(
                    Caller::Rebind,
                    |req| {
                        Record::Open(Open {
                            req,
                            space: space.clone(),
                        })
                    },
                    None,
                    Expect::SpaceIs,
                    Lane::Urgent,
                    Bound::Ordinary,
                )
                .await;
            match answer {
                Ok(Answer::SpaceIs(named)) if &named == space => {}
                Ok(_) => {
                    shared.fault(format!("the new holder answered OPEN of {space} wrongly"));
                    return Err(self.confused("OPEN"));
                }
                Err(Failed::Lost | Failed::Down(_)) => {
                    return Err(HeapError::NotReady {
                        name: space.clone(),
                        why: REBIND_LOST.into(),
                    });
                }
                Err(failed @ Failed::Refused(_)) => match failed.heap(space, Access::Read) {
                    refusal @ HeapError::NotAllowed { .. } => denied.push((space.clone(), refusal)),
                    other => return Err(other),
                },
                Err(other) => return Err(other.heap(space, Access::Read)),
            }
        }
        shared.commit_rebind(staging.epoch, &cells, &denied)?;
        staging.armed = false;
        Ok(())
    }
}

//! `serve` of an attached `Heap` (`SHAPES-ATTACH.md` §4.5): `SERVE`, `QUESTION`, `REPLY`,
//! `UNSERVE`.
//!
//! The app registers the handler in its own table (the route of the `SERVE`'s request id), sends
//! `SERVE` and **waits for the holder's first answer**: `DONE` is "registered", a `REFUSED` is the
//! exact [`ServeError`] (`Overlap` with another app's prefix, `TooMany`, `NotWriter`). Each
//! `QUESTION` of the holder runs the handler on a task of its own, within the asker's deadline,
//! and goes back as a `REPLY`: an answer (at most 65,536 octets), the app's refusal, or nothing
//! (`Reply::Pass`, which the asker counts as silent). Dropping the [`Serving`](crate::Serving)
//! sends `UNSERVE`; a `REFUSED` of a serve already registered (the grant was withdrawn) ends it:
//! no question is answered after.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use ndn_foundation_types::Name;
use parking_lot::Mutex;
use tokio::sync::oneshot;

use super::error_map::Failure;
use super::node::{Failed, Pending, QUESTIONS_PER_SERVE, QuestionSlot, Shared};
use super::space::AttachedSpace;
use super::wire::{self, ANSWER_MAX, Question, Record, Serve};
use crate::node::NodeInner;
use crate::query::{Asker, Handler, Query, Reply as AppReply, SERVE_PREFIX_MAX, ServeError};
use crate::rt::Instant;
use crate::space::{HeldHeap, SpaceCell};

/// What a serving shares with the reader task, its question tasks and its registration.
pub(crate) struct ServeState {
    handler: Arc<dyn Handler>,
    /// The `SERVE`'s request id (it stays the same across holders: a new link has its own ids).
    req: u64,
    space: Name,
    prefix: Name,
    /// The holder's first answer, until it comes.
    first: Mutex<Option<oneshot::Sender<Result<(), Failed>>>>,
    /// The serve ended (the grant was withdrawn, a holder refused it again, or it could not be
    /// registered at the node of a process that was promoted): no question is answered.
    ended: AtomicBool,
    /// Why it ended, in the words of the [`ServeError`] a `serve` would have returned.
    why: Mutex<Option<ServeError>>,
    /// `UNSERVE` is owed: a holder may hold the prefix.
    armed: AtomicBool,
    /// Questions this serving's handler is answering now.
    outstanding: AtomicUsize,
    /// Where the prefix is registered once this process holds the node.
    place: Mutex<Place>,
}

/// The longest a question's handler is given, whatever deadline the holder says.
const QUESTION_DEADLINE_MAX_MS: u32 = 10_000;

/// A question's places among its serving's and its node's, given back when it is answered.
struct Slots {
    state: Arc<ServeState>,
    _node: QuestionSlot,
}

impl Drop for Slots {
    fn drop(&mut self) {
        self.state.outstanding.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Where the prefix of a serving is registered.
enum Place {
    /// At a holder, through the link, or nowhere yet.
    Holder,
    /// At the node this process holds, under `token`.
    Node { node: Arc<NodeInner>, token: u64 },
    /// The serving was dropped: nothing is registered for it any more, and nothing may be.
    Closed,
}

/// What the request table holds for a `SERVE`.
#[derive(Clone)]
pub(crate) struct ServeRoute {
    state: Arc<ServeState>,
}

impl ServeRoute {
    /// `DONE`: the holder registered the prefix.
    pub(crate) fn registered(&self) {
        if let Some(first) = self.state.first.lock().take() {
            let _ = first.send(Ok(()));
        }
    }

    /// `REFUSED`: the first answer, or the end of a serve that was registered (the grant was
    /// withdrawn, or a new holder refused the prefix).
    pub(crate) fn refused(&self, failure: Failure) {
        match self.state.first.lock().take() {
            Some(first) => {
                let _ = first.send(Err(Failed::Refused(failure)));
            }
            None => self.end(Failed::Refused(failure).serve(&self.state.space)),
        }
    }

    /// The link was lost: a serve not yet answered ends as lost; one that was registered is
    /// registered again by [`Self::rebind`].
    pub(crate) fn lost(&self) {
        if let Some(first) = self.state.first.lock().take() {
            self.state.armed.store(false, Ordering::Release);
            let _ = first.send(Err(Failed::Lost));
        }
    }

    /// The serving ends: no question is answered after, and `why` is what it says to whoever
    /// asks.
    pub(crate) fn end(&self, why: ServeError) {
        *self.state.why.lock() = Some(why);
        self.state.ended.store(true, Ordering::Release);
        self.state.armed.store(false, Ordering::Release);
    }

    /// The space of the serving.
    pub(crate) fn space(&self) -> &Name {
        &self.state.space
    }

    /// A new holder is reached: register the prefix there again, under the same request id (a
    /// link has ids of its own). A serving that is not registered, or has ended, is left.
    pub(crate) fn rebind(&self, shared: &Shared) {
        let state = &self.state;
        if !state.armed.load(Ordering::Acquire) || state.ended.load(Ordering::Acquire) {
            return;
        }
        shared.send_control(Record::Serve(Serve {
            req: state.req,
            space: state.space.clone(),
            prefix: state.prefix.clone(),
        }));
    }

    /// This process holds the node now: register the prefix at it under the same handler.
    /// `Overlap` with a prefix the node already holds (or any refusal a `serve` there would
    /// make) ends the serving with that error.
    pub(crate) fn adopt(&self, held: &HeldHeap) {
        let state = &self.state;
        let mut place = state.place.lock();
        if !matches!(*place, Place::Holder) || state.ended.load(Ordering::Acquire) {
            return;
        }
        match held.register_serving(&state.prefix, Arc::clone(&state.handler)) {
            Ok(token) => {
                *place = Place::Node {
                    node: Arc::clone(&held.node),
                    token,
                };
                state.armed.store(false, Ordering::Release);
            }
            Err(why) => {
                drop(place);
                self.end(why);
            }
        }
    }

    /// A `QUESTION`: run the handler under the asker's deadline and send its `REPLY`.
    pub(crate) fn question(&self, shared: &Arc<Shared>, q: Question) {
        if self.state.ended.load(Ordering::Acquire) {
            return;
        }
        // The app's own bounds, whatever the holder sends: a serving answers 8 questions at once
        // and the node 32; one over them is dropped and counted, and its asker counts this server
        // silent. A deadline over 10 s is 10 s: no handler is kept for days on a holder's word.
        let taken = self
            .state
            .outstanding
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < QUESTIONS_PER_SERVE).then_some(n + 1)
            });
        if taken.is_err() {
            shared.count_question_dropped();
            return;
        }
        let Some(node_slot) = shared.take_question() else {
            self.state.outstanding.fetch_sub(1, Ordering::AcqRel);
            return;
        };
        let slots = Slots {
            state: Arc::clone(&self.state),
            _node: node_slot,
        };
        let state = Arc::clone(&self.state);
        let shared = Arc::clone(shared);
        // The link this question came on: its answer is for that holder alone.
        let epoch = shared.conn.load().epoch;
        tokio::spawn(async move {
            let _slots = slots;
            let asked = q.deadline_ms.min(QUESTION_DEADLINE_MAX_MS);
            let budget = Duration::from_millis(u64::from(asked));
            let query = Query {
                id: q.id,
                path: q.path,
                bytes: q.query,
                asker: Asker {
                    person: q.by,
                    device: q.writer,
                },
                via: q.via,
                deadline: Instant::now() + budget,
            };
            let reply = tokio::time::timeout(budget, state.handler.answer(query)).await;
            let answer = match reply {
                Ok(AppReply::Answer(bytes)) if bytes.len() > ANSWER_MAX => {
                    tracing::warn!(
                        "a handler answered {} octets, over the {ANSWER_MAX} an attached heap \
                         sends: the asker counts this server silent",
                        bytes.len()
                    );
                    AppReply::Pass
                }
                Ok(answer) => answer,
                // The asker's deadline passed: nothing is sent that it would still read.
                Err(_) => AppReply::Pass,
            };
            if state.ended.load(Ordering::Acquire) || shared.conn.load().epoch != epoch {
                return;
            }
            shared.send_control(Record::Reply(wire::Reply {
                req: q.req,
                ticket: q.ticket,
                answer,
            }));
        });
    }
}

/// A prefix this app serves at the holder: `UNSERVE` and the end of the route when it drops.
pub(crate) struct Registration {
    space: AttachedSpace,
    prefix: Name,
    state: Arc<ServeState>,
    first: Option<oneshot::Receiver<Result<(), Failed>>>,
    _cell: Arc<SpaceCell>,
}

impl Registration {
    /// Wait for the holder's first answer: the prefix is registered, or the holder's refusal.
    pub(crate) async fn await_registered(&mut self) -> Result<(), ServeError> {
        let Some(first) = self.first.take() else {
            return Ok(());
        };
        let failed = match first.await {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(failed)) => failed,
            Err(_) => Failed::Lost,
        };
        // A refused serve holds nothing at the holder.
        self.state.armed.store(false, Ordering::Release);
        Err(failed.serve(self.space.name()))
    }

    /// Why the serving ended, if it did (see [`Serving::ended`](crate::Serving::ended)).
    pub(crate) fn ended(&self) -> Option<ServeError> {
        self.state.why.lock().clone()
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        let node = self.space.node();
        node.unregister(self.state.req);
        let place = std::mem::replace(&mut *self.state.place.lock(), Place::Closed);
        match place {
            Place::Node { node, token } => {
                node.query.table.remove(&self.state.space, token);
                node.query_announce(&self.state.space);
            }
            Place::Holder | Place::Closed => {
                if self.state.armed.swap(false, Ordering::AcqRel) {
                    node.send_control(Record::Unserve(wire::Unserve {
                        req: self.state.req,
                    }));
                }
            }
        }
        self.space.unreserve(&self.prefix);
    }
}

/// Register `prefix` with `handler` and send `SERVE`: what the app can already refuse is refused
/// here (`BadPrefix`, `Overlap` with its own prefix, `TooMany`), the rest is the holder's answer,
/// which the registration waits for.
pub(crate) fn register(
    space: &AttachedSpace,
    cell: &Arc<SpaceCell>,
    prefix: Name,
    handler: impl Handler,
) -> Result<Registration, ServeError> {
    let size: usize = prefix.components().iter().map(|c| c.value.len()).sum();
    if size > SERVE_PREFIX_MAX {
        return Err(ServeError::BadPrefix {
            size,
            max: SERVE_PREFIX_MAX,
        });
    }
    space.reserve(&prefix)?;
    let node = space.node();
    let (tx, rx) = oneshot::channel();
    let req = node.alloc_req();
    let state = Arc::new(ServeState {
        handler: Arc::new(handler),
        req,
        space: space.name().clone(),
        prefix: prefix.clone(),
        first: Mutex::new(Some(tx)),
        ended: AtomicBool::new(false),
        why: Mutex::new(None),
        armed: AtomicBool::new(false),
        outstanding: AtomicUsize::new(0),
        place: Mutex::new(Place::Holder),
    });
    let registration = Registration {
        space: space.clone(),
        prefix: prefix.clone(),
        state: Arc::clone(&state),
        first: Some(rx),
        _cell: Arc::clone(cell),
    };
    if !node.register(
        req,
        Pending::Serve(ServeRoute {
            state: Arc::clone(&state),
        }),
    ) {
        return Err(node.down_failure().serve(space.name()));
    }
    state.armed.store(true, Ordering::Release);
    let record = Record::Serve(Serve {
        req,
        space: space.name().clone(),
        prefix,
    });
    node.send_request(&record)
        .map_err(|failed| failed.serve(space.name()))?;
    Ok(registration)
}

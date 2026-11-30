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
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use ndn_foundation_types::Name;
use parking_lot::Mutex;
use tokio::sync::oneshot;

use super::error_map::Failure;
use super::node::{Failed, Pending, Shared};
use super::space::AttachedSpace;
use super::wire::{self, ANSWER_MAX, Question, Record, Serve};
use crate::query::{Asker, Handler, Query, Reply as AppReply, SERVE_PREFIX_MAX, ServeError};
use crate::rt::Instant;
use crate::space::SpaceCell;

/// What a serving shares with the reader task and its question tasks.
pub(crate) struct ServeState {
    handler: Arc<dyn Handler>,
    /// The holder's first answer, until it comes.
    first: Mutex<Option<oneshot::Sender<Result<(), Failed>>>>,
    /// The holder ended the serve (the grant was withdrawn): no question is answered.
    ended: AtomicBool,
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

    /// `REFUSED`: the first answer, or the end of a serve that was registered.
    pub(crate) fn refused(&self, failure: Failure) {
        match self.state.first.lock().take() {
            Some(first) => {
                let _ = first.send(Err(Failed::Refused(failure)));
            }
            None => self.state.ended.store(true, Ordering::Release),
        }
    }

    /// The link was lost before the holder answered.
    pub(crate) fn lost(&self) {
        if let Some(first) = self.state.first.lock().take() {
            let _ = first.send(Err(Failed::Lost));
        }
    }

    /// A `QUESTION`: run the handler under the asker's deadline and send its `REPLY`.
    pub(crate) fn question(&self, shared: &Arc<Shared>, q: Question) {
        if self.state.ended.load(Ordering::Acquire) {
            return;
        }
        let state = Arc::clone(&self.state);
        let shared = Arc::clone(shared);
        tokio::spawn(async move {
            let budget = Duration::from_millis(u64::from(q.deadline_ms));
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
            if state.ended.load(Ordering::Acquire) {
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
    req: u64,
    first: Option<oneshot::Receiver<Result<(), Failed>>>,
    /// `UNSERVE` is owed: the holder may hold the prefix.
    armed: bool,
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
        self.armed = false;
        Err(failed.serve(self.space.name()))
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        let node = self.space.node();
        node.unregister(self.req);
        if self.armed {
            node.send_control(Record::Unserve(wire::Unserve { req: self.req }));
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
    let state = Arc::new(ServeState {
        handler: Arc::new(handler),
        first: Mutex::new(Some(tx)),
        ended: AtomicBool::new(false),
    });
    let req = node.alloc_req();
    let registration = Registration {
        space: space.clone(),
        prefix: prefix.clone(),
        req,
        first: Some(rx),
        armed: false,
        _cell: Arc::clone(cell),
    };
    if !node.register(req, Pending::Serve(ServeRoute { state })) {
        return Err(Failed::Down.serve(space.name()));
    }
    let mut registration = registration;
    registration.armed = true;
    let record = Record::Serve(Serve {
        req,
        space: space.name().clone(),
        prefix,
    });
    node.send_request(&record)
        .map_err(|failed| failed.serve(space.name()))?;
    Ok(registration)
}

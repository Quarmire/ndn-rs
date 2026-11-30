//! `SERVE`, `QUESTION`, `REPLY`, `UNSERVE` (`SHAPES-ATTACH.md` §4.5).
//!
//! `SERVE` registers a **proxy handler** under the held `serve`. When a query reaches it the
//! proxy allocates a ticket, queues a `QUESTION` for the app and waits for the `REPLY`, until the
//! asker's deadline less 20 ms; a slow app is silent (`Reply::Pass`), which the asker counts. The
//! proxy signs nothing the app did not choose: what it answers is the octets of the app's
//! `REPLY`, which the held `serve` path signs or seals under the device key as it does for any
//! handler, and it needs a write right because the device speaks.
//!
//! **A reply is accepted only for a question the holder asked on this connection, once.** Tickets
//! belong to the connection; a ticket that is unknown, late, repeated or another serve's is
//! dropped and counted, and a reply for a `SERVE` the connection never made is counted toward
//! the bound that closes the link.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::Weak;
use std::time::Duration;

use futures::FutureExt;
use futures::future::BoxFuture;
use ndn_foundation_types::Name;
use tokio::sync::oneshot;
use tokio::time::Instant;

use super::conn::{Conn, Flow, InFlight};
use super::judge::Pass;
use super::queues::Out;
use crate::attach::wire::{Done, QUERY_BYTES_MAX, Question, Record, Refused, Reply, Serve};
use crate::query::{Handler, HandlerFuture, Query, Reply as AppReply, ServeError, Serving};

/// A prefix this connection serves: dropping it frees the prefix at once.
pub(super) struct ServeEntry {
    pub(super) space: Name,
    pub(super) outstanding: usize,
    _serving: Serving,
    counters: Arc<super::stats::Counters>,
}

impl Drop for ServeEntry {
    fn drop(&mut self) {
        self.counters.sub(&self.counters.serves, 1);
    }
}

/// A question the app has not answered.
pub(super) struct Ticket {
    /// The `SERVE` it belongs to.
    pub(super) req: u64,
    tx: oneshot::Sender<AppReply>,
}

/// The handler registered under the held `serve`: it asks the app.
struct Proxy {
    conn: Weak<Conn>,
    req: u64,
}

impl Handler for Proxy {
    fn answer(&self, query: Query) -> HandlerFuture {
        let (conn, req) = (self.conn.clone(), self.req);
        Box::pin(async move {
            match conn.upgrade() {
                Some(conn) => conn.ask_app(req, query).await,
                None => AppReply::Pass,
            }
        })
    }
}

/// Removes a question's ticket when the handler's future ends or is dropped.
struct TicketGuard {
    conn: Arc<Conn>,
    ticket: u64,
}

impl Drop for TicketGuard {
    fn drop(&mut self) {
        self.conn.take_ticket(self.ticket);
    }
}

impl Conn {
    pub(super) fn verb_serve(
        self: Arc<Self>,
        r: Serve,
        pass: Pass,
        flight: InFlight,
    ) -> BoxFuture<'static, ()> {
        async move {
            let _flight = flight;
            let limit = self.shared.limits.serves_per_connection;
            if self.st.lock().serves.len() >= limit {
                let c = self.counters();
                c.add(&c.refused_too_many);
                return self.refuse(Refused::from_serve(
                    r.req,
                    &ServeError::TooMany { max: limit },
                ));
            }
            let heap = match self.reach(&pass) {
                Ok(heap) => heap,
                Err(e) => return self.refuse_heap(r.req, &e),
            };
            let proxy = Proxy {
                conn: Arc::downgrade(&self),
                req: r.req,
            };
            let serving = match heap.serve(r.prefix.clone(), proxy).await {
                Ok(serving) => serving,
                Err(e) => return self.refuse(Refused::from_serve(r.req, &e)),
            };
            {
                let mut st = self.st.lock();
                if st.closing {
                    return;
                }
                self.counters().add(&self.counters().serves);
                st.serves.insert(
                    r.req,
                    ServeEntry {
                        space: r.space.clone(),
                        outstanding: 0,
                        _serving: serving,
                        counters: Arc::clone(&self.shared.counters),
                    },
                );
            }
            self.reply(Record::Done(Done {
                req: r.req,
                entry: None,
                open: None,
            }));
        }
        .boxed()
    }

    pub(super) fn verb_unserve(self: &Arc<Self>, req: u64) {
        let entry = {
            let mut st = self.st.lock();
            let entry = st.serves.remove(&req);
            if entry.is_some() {
                let dead: Vec<u64> = st
                    .tickets
                    .iter()
                    .filter(|(_, t)| t.req == req)
                    .map(|(ticket, _)| *ticket)
                    .collect();
                for ticket in dead {
                    st.tickets.remove(&ticket);
                    self.counters().sub(&self.counters().questions, 1);
                }
            }
            entry
        };
        // The prefix is free as the entry drops; the questions not yet sent are not sent.
        drop(entry);
        self.out.drop_tagged(req);
    }

    /// A `REPLY`: for a question asked on this connection, once.
    pub(super) fn verb_reply(self: &Arc<Self>, r: Reply, unknown: &mut VecDeque<Instant>) -> Flow {
        let accepted = {
            let mut st = self.st.lock();
            if !st.serves.contains_key(&r.req) {
                drop(st);
                return self.unknown_reply(unknown);
            }
            match st.tickets.get(&r.ticket) {
                Some(ticket) if ticket.req == r.req => {
                    let ticket = st
                        .tickets
                        .remove(&r.ticket)
                        .expect("the ticket was just read");
                    if let Some(serve) = st.serves.get_mut(&r.req) {
                        serve.outstanding = serve.outstanding.saturating_sub(1);
                    }
                    self.counters().sub(&self.counters().questions, 1);
                    Some(ticket)
                }
                _ => None,
            }
        };
        match accepted {
            Some(ticket) => {
                // The asker may have gone: the handler's future is gone with its receiver.
                let _ = ticket.tx.send(r.answer);
            }
            None => self.counters().add(&self.counters().reply_dropped),
        }
        Flow::Go
    }

    /// Take a ticket out of the table, once: whoever does it frees what it held.
    fn take_ticket(&self, ticket: u64) -> Option<Ticket> {
        let mut st = self.st.lock();
        let taken = st.tickets.remove(&ticket)?;
        if let Some(serve) = st.serves.get_mut(&taken.req) {
            serve.outstanding = serve.outstanding.saturating_sub(1);
        }
        self.counters().sub(&self.counters().questions, 1);
        Some(taken)
    }

    /// The proxy's answer: ask the app and wait for it, within the asker's deadline.
    async fn ask_app(self: Arc<Self>, serve: u64, query: Query) -> AppReply {
        let limits = &self.shared.limits;
        let counters = self.counters();
        let budget = query.remaining().saturating_sub(Duration::from_millis(20));
        if budget.is_zero() {
            return AppReply::Pass;
        }
        if query.bytes.len() > QUERY_BYTES_MAX {
            counters.add(&counters.question_dropped);
            return AppReply::Pass;
        }
        let (tx, rx) = oneshot::channel();
        let ticket = {
            let mut st = self.st.lock();
            let over_serve = st
                .serves
                .get(&serve)
                .is_none_or(|s| s.outstanding >= limits.questions_per_serve);
            if st.closing || st.tickets.len() >= limits.questions_per_connection || over_serve {
                drop(st);
                counters.add(&counters.question_dropped);
                return AppReply::Pass;
            }
            let ticket = st.next_ticket;
            st.next_ticket += 1;
            st.tickets.insert(ticket, Ticket { req: serve, tx });
            if let Some(entry) = st.serves.get_mut(&serve) {
                entry.outstanding += 1;
            }
            counters.add(&counters.questions);
            ticket
        };
        let _guard = TicketGuard {
            conn: Arc::clone(&self),
            ticket,
        };
        let deadline = Instant::now() + budget;
        let remaining = deadline.saturating_duration_since(Instant::now());
        let question = Record::Question(Question {
            req: serve,
            ticket,
            path: query.path.clone(),
            query: query.bytes.clone(),
            by: query.asker.person.clone(),
            writer: query.asker.device.clone(),
            id: query.id,
            via: query.via,
            deadline_ms: u32::try_from(remaining.as_millis()).unwrap_or(u32::MAX),
        });
        let octets = match question.encode() {
            Ok(octets) => octets,
            Err(e) => {
                tracing::warn!("a question could not be encoded: {e}");
                return AppReply::Pass;
            }
        };
        // In the queue only while the serve stands: a serve ended by a withdrawn grant asks
        // nothing more, and the push is the one step that checks it.
        let standing = || {
            let st = self.st.lock();
            !st.closing && st.serves.contains_key(&serve)
        };
        let out = Out {
            record: octets,
            blob: None,
            tag: serve,
            hold: None,
        };
        match tokio::time::timeout(remaining, self.out.push_fit(None, out, &standing)).await {
            Ok(true) => {}
            _ => return AppReply::Pass,
        }
        match tokio::time::timeout(remaining, rx).await {
            Ok(Ok(reply)) => reply,
            // Silent: the deadline passed, or the serve ended.
            _ => AppReply::Pass,
        }
    }
}

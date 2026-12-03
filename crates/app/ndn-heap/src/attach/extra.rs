//! Another block's records on the attach link (R19): a program that puts its own records on the
//! same connection as ndn-heap's (ndn-agent's person records, `0x0800-0x083F`) hands them to an
//! [`ExtraRecords`] handler, on the holder (`Dispatcher::run`) and on the attached node
//! (`AttachedConfig::extra`), so that neither side demultiplexes in `AttachLink::recv`.
//!
//! * **ndn-heap's block is never another's.** [`ExtraBlock::new`] asks the handler about every
//!   type of [`HEAP_BLOCK`] and refuses one that claims any; a record of ndn-heap's block always
//!   goes to the judge (holder) or the dispatch (node), whatever the handler says; a reply must be
//!   a type the handler claims, never one of ndn-heap's.
//! * **A record reaches the handler on the reader task, in ring order**, after the connection's
//!   record rate (holder), with the [`Peer`] of the connection it came on: a handler that
//!   serves many connections tells one app from another by it. [`ExtraRecords::record`] must
//!   not block: work that waits is the handler's own task's.
//! * **A record is in flight until its [`ReplyTo`] drops** (holder): it counts against the
//!   connection's `requests_in_flight`, the one bound ndn-heap's own requests are held to.
//!   Over it, or over the connection's record rate, the record is not handed:
//!   [`ExtraRecords::busy`] gets it, to refuse in the block's own words with the delay after
//!   which to ask again; the holder never writes its own `REFUSED` for it. A follower lets go
//!   of its place with [`ReplyTo::release`] and keeps [`Notices`], at most
//!   `notices_per_connection` of them. The holder bounds both, so a handler keeps no bound of
//!   its own.
//! * **A reply is the connection's** ([`ReplyTo::urgent`]): it goes in that connection's urgent
//!   queue (ahead of the bulk, with its bound and, on the holder, the `app_stall` rule), or
//!   straight into the link when nothing is queued before it. Once the connection is over a
//!   reply is refused ([`HeapError::NotReady`]) and what was queued and not sent is dropped with
//!   the connection; a `ReplyTo` keeps no connection alive.

use std::ops::RangeInclusive;
use std::sync::{Arc, Weak};
use std::time::Duration;

use bytes::Bytes;
use ndn_foundation_types::Name;

use super::link::{Peer, RECORD_MAX};
use crate::error::HeapError;

/// ndn-heap's own block of record and field numbers (heap.md §16): no [`ExtraBlock`] may claim
/// any of it.
pub const HEAP_BLOCK: RangeInclusive<u64> = 0x0700..=0x07FF;

/// The handler of a block of records that ndn-heap does not serve.
pub trait ExtraRecords: Send + Sync + 'static {
    /// Whether records of type `ty` are this handler's. Asked for every type of [`HEAP_BLOCK`]
    /// when the block is made (any `true` there refuses it), and for each record outside it.
    fn handles(&self, ty: u64) -> bool;

    /// One record of a type this handler claims, whole (one TLV, at most `RECORD_MAX` octets),
    /// in ring order, on the connection's reader task: do not block here. `from` is the peer
    /// of the connection it came on. Answer through `reply`, now or later; the record is in
    /// flight on the holder until `reply` drops.
    fn record(&self, record: Bytes, from: &Peer, reply: ReplyTo);

    /// A record the holder did not hand to [`Self::record`]: the connection is over its record
    /// rate, or has `requests_in_flight` requests and records in flight already. Refuse it
    /// through `reply` in the block's own words (only the block knows its refusal; the holder
    /// writes none), saying to ask again after `retry`. Do not block here; `reply` counts
    /// against no bound. Never called on the attached node.
    fn busy(&self, record: Bytes, from: &Peer, retry: Duration, reply: ReplyTo);
}

/// An [`ExtraRecords`] handler checked against ndn-heap's block: what `Dispatcher::run` and
/// `AttachedConfig::extra` take.
#[derive(Clone)]
pub struct ExtraBlock {
    handler: Arc<dyn ExtraRecords>,
}

impl ExtraBlock {
    /// The block `handler` serves.
    ///
    /// # Errors
    ///
    /// [`HeapError::BadRequest`] when `handler` claims a type of [`HEAP_BLOCK`]: those records
    /// are judged by the holder and read by the attached node, never handed to another handler.
    pub fn new(handler: Arc<dyn ExtraRecords>) -> Result<ExtraBlock, HeapError> {
        if let Some(ty) = HEAP_BLOCK.clone().find(|ty| handler.handles(*ty)) {
            return Err(HeapError::BadRequest {
                why: format!(
                    "the extra block claims the record type {ty:#06x}, which is in ndn-heap's own \
                     block 0x0700-0x07FF (its records are judged by the holder and never handed \
                     to another handler): make `handles` answer false for every type in it"
                ),
            });
        }
        Ok(ExtraBlock { handler })
    }

    /// Whether a record of type `ty` is the block's: never a type of ndn-heap's.
    pub(crate) fn claims(&self, ty: u64) -> bool {
        !HEAP_BLOCK.contains(&ty) && self.handler.handles(ty)
    }

    /// The block's record, if `record` is one: its type, read without decoding it.
    pub(crate) fn owns(&self, record: &Bytes) -> bool {
        whole_type(record).is_some_and(|ty| self.claims(ty))
    }

    /// Hand `record` (one the block [`owns`](Self::owns)) from `from` to the handler, with the
    /// connection its replies go to. `charged`: the connection counted the record in flight
    /// (the holder's), and the reply's drop releases it ([`Urgent::release`]).
    pub(crate) fn hand(&self, record: Bytes, from: &Peer, to: Weak<dyn Urgent>, charged: bool) {
        let reply = ReplyTo {
            block: self.clone(),
            to,
            charged,
        };
        self.handler.record(record, from, reply);
    }

    /// Give `record` (one the block owns) from `from` to the handler to refuse: the connection
    /// is over its bound of requests in flight, and the peer asks again after `retry`.
    pub(crate) fn busy(&self, record: Bytes, from: &Peer, retry: Duration, to: Weak<dyn Urgent>) {
        let reply = ReplyTo {
            block: self.clone(),
            to,
            charged: false,
        };
        self.handler.busy(record, from, retry, reply);
    }
}

impl std::fmt::Debug for ExtraBlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ExtraBlock")
    }
}

/// Where the replies to one record go: the connection it came on. On the holder the record is
/// in flight until this drops.
pub struct ReplyTo {
    block: ExtraBlock,
    to: Weak<dyn Urgent>,
    /// The connection counts the record in flight until this drops.
    charged: bool,
}

impl Drop for ReplyTo {
    fn drop(&mut self) {
        if self.charged
            && let Some(to) = self.to.upgrade()
        {
            to.release();
        }
    }
}

impl ReplyTo {
    /// Send `record` to the peer, urgent: straight into the link when nothing is queued before
    /// it, else in the connection's urgent queue, ahead of the bulk. On the holder an urgent
    /// queue over its bound closes the link (an app that sends and reads nothing), and an app
    /// that reads nothing for `app_stall` is closed.
    ///
    /// # Errors
    ///
    /// * [`HeapError::BadRequest`]: `record` is not one whole TLV of a type the block claims (a
    ///   type of ndn-heap's never is), or is over `RECORD_MAX`. Nothing is sent.
    /// * [`HeapError::NotReady`]: the connection is over (or its urgent queue was over its bound
    ///   and the link is being closed); nothing is sent, and the peer asks again on its next
    ///   connection.
    pub fn urgent(&self, record: Bytes) -> Result<(), HeapError> {
        if record.len() > RECORD_MAX {
            return Err(HeapError::BadRequest {
                why: format!(
                    "a reply of {} octets is over the {RECORD_MAX} a record carries: send less in \
                     one record",
                    record.len()
                ),
            });
        }
        match whole_type(&record) {
            Some(ty) if self.block.claims(ty) => {}
            Some(ty) => {
                return Err(HeapError::BadRequest {
                    why: format!(
                        "a reply of type {ty:#06x} is not the extra block's (the types of \
                         ndn-heap's block 0x0700-0x07FF are the holder's alone): reply with a \
                         type the block's `handles` claims"
                    ),
                });
            }
            None => {
                return Err(HeapError::BadRequest {
                    why: "a reply is one whole TLV record, and this is not: encode it as one"
                        .into(),
                });
            }
        }
        match self.to.upgrade() {
            Some(to) => to.urgent(record),
            None => Err(connection_over()),
        }
    }

    /// Let go of the record's place in flight and keep a handle that sends notices to the
    /// connection (a follower's: a watch whose notices last as long as the connection).
    /// [`Notices::urgent`] takes the same urgent queue, its bound and the `app_stall` rule; the
    /// teardown of the connection ends it as it ends a `ReplyTo`.
    ///
    /// # Errors
    ///
    /// `Err(self)`, unchanged and still in flight, when the connection holds
    /// `notices_per_connection` notices already (holder): answer the record through it in the
    /// block's own words, as [`ExtraRecords::busy`] does. A dropped [`Notices`] frees a place.
    pub fn release(mut self) -> Result<Notices, ReplyTo> {
        let to = self.to.upgrade();
        let counted = match &to {
            Some(to) if !to.take_notices() => return Err(self),
            Some(_) => true,
            // The connection is over: the notices are refused as they are sent.
            None => false,
        };
        if std::mem::take(&mut self.charged)
            && let Some(to) = to
        {
            to.release();
        }
        Ok(Notices {
            reply: self,
            counted,
        })
    }
}

/// A [`ReplyTo`] let go of ([`ReplyTo::release`]): it sends urgent notices to the connection the
/// record came on and counts against no bound of requests in flight, only against
/// `notices_per_connection` until it drops.
pub struct Notices {
    /// Never charged.
    reply: ReplyTo,
    /// The connection counts it among its notices until it drops.
    counted: bool,
}

impl Drop for Notices {
    fn drop(&mut self) {
        if self.counted
            && let Some(to) = self.reply.to.upgrade()
        {
            to.drop_notices();
        }
    }
}

impl Notices {
    /// Send `record` to the peer as [`ReplyTo::urgent`] does, with the same checks, urgent
    /// queue, bound, stall rule and errors.
    ///
    /// # Errors
    ///
    /// As [`ReplyTo::urgent`].
    pub fn urgent(&self, record: Bytes) -> Result<(), HeapError> {
        self.reply.urgent(record)
    }
}

impl std::fmt::Debug for Notices {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Notices")
    }
}

impl std::fmt::Debug for ReplyTo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ReplyTo")
    }
}

/// A connection's urgent output, as a reply of an extra block reaches it.
pub(crate) trait Urgent: Send + Sync {
    /// Send `record` (checked already) urgent; [`connection_over`] once the connection is.
    fn urgent(&self, record: Bytes) -> Result<(), HeapError>;

    /// The reply of a record this connection counted in flight dropped: count it no more. Only
    /// the holder counts (`hand` with `charged`); the attached node never does.
    fn release(&self);

    /// Count one more [`Notices`] of this connection: `false` when it holds
    /// `notices_per_connection` already (the holder; the attached node counts none).
    fn take_notices(&self) -> bool;

    /// A [`Notices`] counted by [`Self::take_notices`] dropped: count it no more.
    fn drop_notices(&self);
}

/// The refusal of a reply whose connection is over.
pub(crate) fn connection_over() -> HeapError {
    HeapError::NotReady {
        name: Name::root(),
        why: "the connection the record came on is over, and the replies to it are dropped with \
              it; the peer asks again once it is attached again"
            .into(),
    }
}

/// The type of `record` when it is one whole TLV.
fn whole_type(record: &Bytes) -> Option<u64> {
    let mut r = ndn_tlv::TlvReader::new(record.clone());
    let (ty, _) = r.read_tlv().ok()?;
    r.is_empty().then_some(ty)
}

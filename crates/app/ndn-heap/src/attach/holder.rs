//! The holder's dispatcher: what the program that holds the node runs for each attached app
//! (`SHAPES-ATTACH.md` §5).
//!
//! ```text
//! Dispatcher::run(link, extra) ── reader ─┬─ judge(record, grant) ── handler ─┬─ HolderSpaces / the held HeldHeap
//!                                │        │                                  └─ replies ─┐
//!                                │        └─ another block's record ─► ExtraRecords ─ replies ─┴─► urgent queue ─┐
//!                                │             (an urgent record with both queues empty goes straight into the link)
//!                                ├─ streams (WATCH) ─ pull only while the bulk queue has room ─► bulk ──────────┴─► writer ─► link
//!                                └─ state hub (one get per open space) ─► SPACE_STATE, one per window
//! ```
//!
//! The connection code of the program (`HELLO`, `WELCOME`, `HOLDER_LEAVING`) is not here: it
//! calls [`Dispatcher::run`] once the app is welcomed, and `run` serves the link from its next
//! record until it is lost. Many connections run on one dispatcher, each on the task that
//! called `run`, and share only the holder-wide limits and the state hub.
//!
//! * **Another block's records** (R19, [`super::extra`]): with an [`ExtraBlock`] a record of
//!   a type it claims (never one of ndn-heap's `0x0700-0x07FF`) goes to its handler, after the
//!   record rate and before the codec, so it is neither judged nor counted malformed; its
//!   replies take the connection's urgent queue, its bound, the `app_stall` rule and the
//!   teardown.
//!
//! * **Judged before any heap method** (`judge`): the grant is read for every record and a
//!   record is judged before a handler exists. A space the grant does not name is answered as
//!   one that does not exist.
//! * **Never blocked by an app** (`queues`): one writer task per connection, two bounded
//!   queues; no request task awaits `send`; a stream pulls only while the bulk queue has room;
//!   an app that makes no progress for [`DispatcherLimits::app_stall`] is closed.
//! * **R9** (delegated channels and the reads of them, `0x0701-0x0777`) is served when
//!   [`DispatcherLimits::delegate`] enables it: the app's writing (`delegate`: `CHAN_OPEN`,
//!   `CKPT_SIGN`, `CHAN_STATE`, `CHAN_CLOSE`, and the holder's `CHAN_OPENED`, `CHAN_STATE_ASK`,
//!   `CKPT_SIGNED`, `CKPT_REFUSED`, `RECEIVER_ADDED`, `REKEY` and `CHAN_END`) and its reading
//!   (`read`: `READ_OPEN`, `READ_CLOSE`, `EVIDENCE`, and the holder's `READ_OPENED`, `READ_REKEY`
//!   and `READ_END`). Every R9 record while it is not enabled is refused with the words that say
//!   so, and counted.

mod conn;
mod delegate;
mod gate;
#[cfg(test)]
mod gate_tests;
pub(crate) mod judge;
mod queues;
mod read;
#[cfg(test)]
mod reply_tests;
mod serve;
mod sign;
mod stats;
mod verbs;
mod watch;
mod witness;

#[cfg(test)]
pub(crate) use self::delegate::{ChannelEnd, ChannelEvents, ChannelFacts};
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use parking_lot::Mutex;
use tokio::sync::Notify;
use tokio::time::Instant;

use self::conn::Conn;
pub(crate) use self::conn::state_body;
pub(crate) use self::stats::Counters;
pub use self::stats::DispatcherStats;
use super::auth::{AttachAuth, HolderSpaces};
use super::extra::ExtraBlock;
use super::limits::{Bucket, DispatcherLimits};
use super::link::{AttachLink, LinkLost};
use super::state_hub::StateHub;

/// What every connection of a holder shares.
pub(crate) struct Shared {
    pub(crate) spaces: Arc<dyn HolderSpaces>,
    pub(crate) auth: Arc<dyn AttachAuth>,
    pub(crate) limits: DispatcherLimits,
    pub(crate) counters: Arc<Counters>,
    pub(crate) hub: StateHub,
    /// The holder-wide `put` bucket.
    pub(crate) put_bucket: Mutex<Bucket>,
    /// The holder-wide bucket of `put` octets.
    pub(crate) put_bytes_bucket: Mutex<Bucket>,
    /// The holder-wide bucket of `CREATE` and `JOIN`.
    pub(crate) create_bucket: Mutex<Bucket>,
    /// Woken when blob octets are given back: what a stream waiting for budget waits on.
    pub(crate) budget_freed: Notify,
    /// The holder's pull gate (see `gate`).
    pub(crate) pull: Arc<gate::PullGate>,
    /// R9, delegated channels: present when [`DispatcherLimits::delegate`] enables them.
    pub(crate) delegate: Option<delegate::Delegate>,
    /// The serial the next connection takes: a delegated channel is issued to one connection.
    pub(crate) next_serial: AtomicU64,
    /// R9's reading half: present with `delegate`.
    pub(crate) reading: Option<Arc<read::Reading>>,
}

/// The dispatcher of a holder: it serves the connections of attached apps.
pub struct Dispatcher {
    shared: Arc<Shared>,
}

impl Dispatcher {
    /// A dispatcher that makes and joins spaces through `spaces`, asks `auth` about every
    /// record, and bounds every app by `limits`.
    pub fn new(
        spaces: Arc<dyn HolderSpaces>,
        auth: Arc<dyn AttachAuth>,
        limits: DispatcherLimits,
    ) -> Dispatcher {
        let counters = Arc::new(Counters::default());
        let shared = Arc::new_cyclic(|me| Shared {
            delegate: limits.delegate.clone().map(delegate::Delegate::new),
            reading: limits
                .delegate
                .is_some()
                .then(|| read::Reading::new(me.clone())),
            next_serial: AtomicU64::new(1),
            spaces,
            auth,
            hub: StateHub::new(Arc::clone(&counters)),
            put_bucket: Mutex::new(Bucket::new(limits.put_rate_holder, Instant::now())),
            put_bytes_bucket: Mutex::new(Bucket::octets(limits.put_bytes_holder, Instant::now())),
            create_bucket: Mutex::new(Bucket::new(limits.create_rate_holder, Instant::now())),
            budget_freed: Notify::new(),
            pull: gate::PullGate::new(limits.pull_permits_per_holder),
            counters,
            limits,
        });
        // The reading half hears of every app's slot that opens and ends.
        if let (Some(delegate), Some(reading)) = (&shared.delegate, &shared.reading) {
            delegate.watch(Arc::clone(reading) as Arc<dyn delegate::ChannelEvents>);
        }
        Dispatcher { shared }
    }

    /// Serve one connection, from the first record after `WELCOME` until the link is lost.
    /// Returns the loss, after the teardown of §5.4: the streams and serves are ended, the
    /// prefixes free, the interests and the budgets given back (a `put` already read runs to
    /// completion, waited for up to [`DispatcherLimits::drain`]).
    ///
    /// Never panics on what an app sends, and never blocks another connection.
    ///
    /// `extra`: the block of records this connection carries besides ndn-heap's, served by its
    /// handler ([`super::extra`]); `None` refuses every record outside ndn-heap's block as the
    /// codec does (an odd type is unknown critical, an even one is skipped).
    pub async fn run(&self, link: Arc<dyn AttachLink>, extra: Option<ExtraBlock>) -> LinkLost {
        let conn = Conn::new(Arc::clone(&self.shared), link, extra);
        // If this future is dropped before the teardown, the part of it that needs no await runs.
        let _abandon = Abandon(Arc::clone(&conn));
        let lost = conn.serve_link().await;
        conn.teardown(&lost).await;
        lost
    }

    /// The counters and gauges, as one snapshot.
    pub fn stats(&self) -> DispatcherStats {
        self.shared.counters.snapshot()
    }

    /// The limits this dispatcher runs with.
    pub fn limits(&self) -> &DispatcherLimits {
        &self.shared.limits
    }
}

/// Ends a connection whose `run` was dropped.
struct Abandon(Arc<Conn>);

impl Drop for Abandon {
    fn drop(&mut self) {
        self.0.abandon();
    }
}

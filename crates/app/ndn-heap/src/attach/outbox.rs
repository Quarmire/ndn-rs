//! The app's output (`SHAPES-ATTACH.md` §3.3): two queues and one writer task.
//!
//! * **Urgent**: requests and the small records of control (`OPEN`, `KEPT`, `WATCH`, `UNWATCH`,
//!   `RELEASE`, `UNSERVE`, ...) and the app's `REPLY` to a `QUESTION` (sent with
//!   `Shared::send_control`: at most 65,536 octets, and the number of questions in flight is
//!   bounded at 8 a serving and 32 a node). A push is synchronous and never waits, so a handle
//!   that is dropped can send its `RELEASE` from `Drop`. What it holds is bounded by what the app
//!   has in flight (a call holds one record until it is answered).
//! * **Bulk**: what can be large and is sent by a call that can wait for room (`PUT`, `VERIFY`).
//!   A push waits for room, up to [`BULK_MAX`] octets (a record, and its blob, counts whole; one
//!   record is always taken when the queue is empty, so a value of 64 MiB is not refused by the
//!   bound).
//!
//! The writer sends the urgent queue first. **No call awaits `send`**: only the writer task does,
//! so a ring that is full costs the writer a wait and the callers the one-second rule, never a
//! task that the reader of the link depends on.
//!
//! **The direct write** (R17): a record without a blob (urgent or bulk) pushed while both queues
//! are empty and the writer is not sending goes straight into the link ([`AttachLink::try_send`], no await) from
//! the calling task, under the queues' lock, which the writer also takes to pop: the order is the
//! queues' whichever way a record goes. A call registers its request before it pushes, so an
//! answer read at once finds it.

use std::collections::VecDeque;
use std::pin::pin;
use std::sync::Arc;

use bytes::Bytes;
use parking_lot::Mutex;
use tokio::sync::Notify;

use super::link::{AttachLink, TrySend};

/// The most octets the bulk queue holds before a push waits (a single record may pass it).
pub(super) const BULK_MAX: usize = 8 * 1024 * 1024;

/// One record to send, with its blob when it names one.
pub(super) struct Out {
    pub(super) record: Bytes,
    pub(super) blob: Option<Bytes>,
}

impl Out {
    fn weight(&self) -> usize {
        self.record.len() + self.blob.as_ref().map_or(0, Bytes::len)
    }
}

#[derive(Default)]
struct Queues {
    urgent: VecDeque<Out>,
    bulk: VecDeque<Out>,
    bulk_bytes: usize,
    closed: bool,
    /// The writer has popped a record and not yet asked for the next: it may be sending it.
    sending: bool,
}

/// The queues of one link, and the wakes of its writer and of the callers waiting for room.
pub(crate) struct Outbox {
    st: Mutex<Queues>,
    /// The writer waits here for something to send.
    wake: Notify,
    /// A caller waits here for room in the bulk queue.
    room: Notify,
    /// The link, for the direct write.
    link: Arc<dyn AttachLink>,
}

impl Outbox {
    pub(super) fn new(link: Arc<dyn AttachLink>) -> Outbox {
        Outbox {
            st: Mutex::new(Queues::default()),
            wake: Notify::new(),
            room: Notify::new(),
            link,
        }
    }

    /// The direct write, under the queues' lock `st`: `out` straight into the link when nothing
    /// is queued, the writer is not sending and `out` has no blob. `Ok(true)`: written;
    /// `Ok(false)`: the link is lost; `Err(out)`: queue it.
    fn try_direct(&self, st: &Queues, mut out: Out) -> Result<bool, Out> {
        if out.blob.is_some() || st.sending || !st.urgent.is_empty() || !st.bulk.is_empty() {
            return Err(out);
        }
        match self.link.try_send(std::mem::take(&mut out.record)) {
            Ok(()) => Ok(true),
            Err(TrySend::Full(record)) => {
                out.record = record;
                Err(out)
            }
            Err(TrySend::Lost(_)) => Ok(false),
        }
    }

    /// Send `out` urgent: straight into the link when nothing is queued and the writer is not
    /// sending, else queued ahead of the bulk records. `false` when the link is over.
    pub(super) fn push_urgent(&self, out: Out) -> bool {
        {
            let mut st = self.st.lock();
            if st.closed {
                return false;
            }
            match self.try_direct(&st, out) {
                Ok(written) => return written,
                Err(out) => st.urgent.push_back(out),
            }
        }
        self.wake.notify_one();
        true
    }

    /// Send `out` behind the bulk records: straight into the link as [`Self::push_urgent`],
    /// else queued, waiting for room. `false` when the link is over.
    pub(super) async fn push_bulk(&self, out: Out) -> bool {
        let weight = out.weight();
        let mut out = Some(out);
        loop {
            let mut notified = pin!(self.room.notified());
            notified.as_mut().enable();
            {
                let mut st = self.st.lock();
                if st.closed {
                    return false;
                }
                if st.bulk_bytes == 0 || st.bulk_bytes + weight <= BULK_MAX {
                    let queued = match self.try_direct(&st, out.take().expect("pushed once")) {
                        Ok(written) => return written,
                        Err(queued) => queued,
                    };
                    st.bulk_bytes += weight;
                    st.bulk.push_back(queued);
                    drop(st);
                    self.wake.notify_one();
                    return true;
                }
            }
            notified.await;
        }
    }

    /// The next record to send, the urgent ones first; `None` once the link is over. The writer
    /// calls it once it has sent the record before, so the direct write waits meanwhile.
    pub(super) async fn next(&self) -> Option<Out> {
        loop {
            let mut notified = pin!(self.wake.notified());
            notified.as_mut().enable();
            {
                let mut st = self.st.lock();
                if st.closed {
                    return None;
                }
                if let Some(out) = st.urgent.pop_front() {
                    st.sending = true;
                    return Some(out);
                }
                if let Some(out) = st.bulk.pop_front() {
                    st.bulk_bytes -= out.weight();
                    st.sending = true;
                    drop(st);
                    self.room.notify_waiters();
                    return Some(out);
                }
                st.sending = false;
            }
            notified.await;
        }
    }

    /// The link is over: nothing more is queued, what waits is dropped, and every waiter ends.
    pub(super) fn close(&self) {
        {
            let mut st = self.st.lock();
            st.closed = true;
            st.urgent.clear();
            st.bulk.clear();
            st.bulk_bytes = 0;
        }
        self.wake.notify_one();
        self.room.notify_waiters();
    }
}

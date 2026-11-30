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

use std::collections::VecDeque;
use std::pin::pin;

use bytes::Bytes;
use parking_lot::Mutex;
use tokio::sync::Notify;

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
}

/// The queues of one link, and the wakes of its writer and of the callers waiting for room.
pub(crate) struct Outbox {
    st: Mutex<Queues>,
    /// The writer waits here for something to send.
    wake: Notify,
    /// A caller waits here for room in the bulk queue.
    room: Notify,
}

impl Outbox {
    pub(super) fn new() -> Outbox {
        Outbox {
            st: Mutex::new(Queues::default()),
            wake: Notify::new(),
            room: Notify::new(),
        }
    }

    /// Queue `out` ahead of the bulk records. `false` when the link is over.
    pub(super) fn push_urgent(&self, out: Out) -> bool {
        {
            let mut st = self.st.lock();
            if st.closed {
                return false;
            }
            st.urgent.push_back(out);
        }
        self.wake.notify_one();
        true
    }

    /// Queue `out` behind the bulk records, waiting for room. `false` when the link is over.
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
                    st.bulk_bytes += weight;
                    st.bulk.push_back(out.take().expect("pushed once"));
                    drop(st);
                    self.wake.notify_one();
                    return true;
                }
            }
            notified.await;
        }
    }

    /// The next record to send, the urgent ones first; `None` once the link is over.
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
                    return Some(out);
                }
                if let Some(out) = st.bulk.pop_front() {
                    st.bulk_bytes -= out.weight();
                    drop(st);
                    self.room.notify_waiters();
                    return Some(out);
                }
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

//! The connection's output (`SHAPES-ATTACH.md` §5.3): two bounded queues and one writer task.
//!
//! * **Urgent** (1 MiB): replies, refusals, `GRANT_CHANGED`, `SPACE_STATE`. A push is
//!   synchronous and never waits; over its bound the link is closed, since an app that sends
//!   requests and reads no answer is hostile.
//! * **Bulk** (8 MiB): `ITEM`, `QUESTION`, `NOTICE` and the large replies. A stream pulls its
//!   next item only while the queue has room ([`Outbox::wait_room`]), so a stream the app does
//!   not read costs the holder a bounded queue and the stream's own bounded `Items`.
//!
//! The writer sends the urgent queue first. **No request task awaits `send`**: only the writer
//! does, under the `app_stall` bound. The ring is FIFO, so an urgent record waits behind at most
//! the records already in it.
//!
//! **The direct write** (R17): a record without a blob pushed while both queues are empty and
//! the writer is not sending goes straight into the link ([`AttachLink::try_send`], no await)
//! from the task that pushed it (an answer, urgent or bulk, an `ITEM`), under the queues' lock,
//! which the writer also takes to pop. So the order is the queues' order whichever way a record
//! goes, and a record that does not fit in the ring is queued as before.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use tokio::sync::Notify;
use tokio::task::AbortHandle;

use super::super::link::{AttachLink, TrySend};
use super::stats::Counters;

/// One record to send, with its blob when it names one.
pub(super) struct Out {
    pub(super) record: Bytes,
    pub(super) blob: Option<Bytes>,
    /// The stream or serve (its `H_REQ`) a bulk record belongs to; 0 for none. A withdrawn
    /// grant drops what a stream had queued and not yet sent.
    pub(super) tag: u64,
    /// What is held until the writer has sent the record, or the queue is dropped: the octets
    /// of a value the holder read for the app, counted against the budgets meanwhile.
    #[allow(
        dead_code,
        reason = "held for its Drop: the reservation is given back with the record"
    )]
    pub(super) hold: Option<Box<dyn Send + Sync>>,
}

impl Out {
    pub(super) fn new(record: Bytes) -> Out {
        Out {
            record,
            blob: None,
            tag: 0,
            hold: None,
        }
    }

    fn weight(&self) -> usize {
        self.record.len() + self.blob.as_ref().map_or(0, Bytes::len)
    }
}

/// Whether a stream is over: set under the queue's lock, so that nothing the stream pushes can
/// follow the record that ended it.
#[derive(Default)]
pub(super) struct StreamCtl {
    ended: AtomicBool,
}

impl StreamCtl {
    pub(super) fn ended(&self) -> bool {
        self.ended.load(Ordering::Acquire)
    }
}

struct Queues {
    urgent: VecDeque<Out>,
    bulk: VecDeque<Out>,
    urgent_bytes: usize,
    bulk_bytes: usize,
    closed: bool,
    /// The writer has popped a record and not yet asked for the next: it may be sending it.
    sending: bool,
}

/// Why [`Outbox::push_urgent`] did not take a record.
pub(super) enum NotQueued {
    /// The queues are closed: the connection is over.
    Closed,
    /// The urgent queue is over its bound, holding this many octets.
    Over(usize),
}

pub(super) struct Outbox {
    queues: Mutex<Queues>,
    wake: Notify,
    room: Notify,
    urgent_bound: usize,
    bulk_bound: usize,
    counters: Arc<Counters>,
    /// The link, for the direct write.
    link: Arc<dyn AttachLink>,
}

impl Outbox {
    pub(super) fn new(
        urgent_bound: usize,
        bulk_bound: usize,
        counters: Arc<Counters>,
        link: Arc<dyn AttachLink>,
    ) -> Outbox {
        Outbox {
            queues: Mutex::new(Queues {
                urgent: VecDeque::new(),
                bulk: VecDeque::new(),
                urgent_bytes: 0,
                bulk_bytes: 0,
                closed: false,
                sending: false,
            }),
            wake: Notify::new(),
            room: Notify::new(),
            urgent_bound,
            bulk_bound,
            counters,
            link,
        }
    }

    /// The direct write, under the queues' lock `q`: `out` straight into the link when nothing
    /// is queued, the writer is not sending and `out` has no blob. `Err(out)`: queue it (the
    /// ring is full, or something goes before it). A lost link takes the record too: the reader
    /// sees the loss and tears the connection down.
    fn try_direct(&self, q: &Queues, mut out: Out) -> Result<(), Out> {
        if out.blob.is_some() || q.sending || !q.urgent.is_empty() || !q.bulk.is_empty() {
            return Err(out);
        }
        match self.link.try_send(std::mem::take(&mut out.record)) {
            Ok(()) => {
                self.counters.add(&self.counters.records_sent_direct);
                Ok(())
            }
            Err(TrySend::Full(record)) => {
                out.record = record;
                Err(out)
            }
            Err(TrySend::Lost(_)) => Ok(()),
        }
    }

    /// Send `out` urgent: straight into the link when nothing is queued and the writer is not
    /// sending, else queued ahead of the bulk. [`NotQueued::Closed`] when the queues are closed
    /// (the connection is over and the record is dropped); [`NotQueued::Over`] with the octets
    /// already queued when the queue is over its bound: the record is not queued and the caller
    /// closes the link.
    pub(super) fn push_urgent(&self, out: Out) -> Result<(), NotQueued> {
        {
            let mut q = self.queues.lock();
            if q.closed {
                return Err(NotQueued::Closed);
            }
            let Err(out) = self.try_direct(&q, out) else {
                return Ok(());
            };
            if q.urgent_bytes > self.urgent_bound {
                return Err(NotQueued::Over(q.urgent_bytes));
            }
            q.urgent_bytes += out.weight();
            self.counters
                .urgent_high_water
                .fetch_max(q.urgent_bytes as u64, Ordering::AcqRel);
            q.urgent.push_back(out);
        }
        self.wake.notify_one();
        Ok(())
    }

    /// Queue `out` in the bulk for a stream, unless the stream is over. `false`: it is.
    pub(super) fn push_stream(&self, ctl: &StreamCtl, out: Out) -> bool {
        {
            let mut q = self.queues.lock();
            if q.closed || ctl.ended() {
                return false;
            }
            let Err(out) = self.try_direct(&q, out) else {
                return true;
            };
            q.bulk_bytes += out.weight();
            self.counters
                .bulk_high_water
                .fetch_max(q.bulk_bytes as u64, Ordering::AcqRel);
            q.bulk.push_back(out);
        }
        self.wake.notify_one();
        true
    }

    /// End a stream where it is: nothing it queued and has not sent is sent, and `tail` (its
    /// ending: the notice and `DONE`) goes in the urgent queue, ahead of anything later. `false`
    /// when the stream was over already.
    pub(super) fn end_stream_now(&self, ctl: &StreamCtl, tag: u64, tail: Vec<Out>) -> bool {
        let freed = {
            let mut q = self.queues.lock();
            if ctl.ended.swap(true, Ordering::AcqRel) {
                return false;
            }
            let before = q.bulk_bytes;
            let mut kept = VecDeque::with_capacity(q.bulk.len());
            let mut bytes = 0;
            for out in q.bulk.drain(..) {
                if out.tag == tag && tag != 0 {
                    continue;
                }
                bytes += out.weight();
                kept.push_back(out);
            }
            q.bulk = kept;
            q.bulk_bytes = bytes;
            if !q.closed {
                for out in tail {
                    q.urgent_bytes += out.weight();
                    q.urgent.push_back(out);
                }
            }
            before != bytes
        };
        if freed {
            self.room.notify_waiters();
        }
        self.wake.notify_one();
        true
    }

    /// End a stream after what it queued: `tail` follows it in the bulk, in order.
    pub(super) fn end_stream_after(&self, ctl: &StreamCtl, tail: Vec<Out>) -> bool {
        {
            let mut q = self.queues.lock();
            if ctl.ended.swap(true, Ordering::AcqRel) {
                return false;
            }
            if !q.closed {
                for out in tail {
                    q.bulk_bytes += out.weight();
                    q.bulk.push_back(out);
                }
            }
        }
        self.wake.notify_one();
        true
    }

    /// Mark a stream over without a record (the app asked: `UNWATCH`), and drop what it queued.
    pub(super) fn drop_stream(&self, ctl: &StreamCtl, tag: u64) {
        self.end_stream_now(ctl, tag, Vec::new());
    }

    /// Drop what a serve queued (`QUESTION`s) and not yet sent.
    pub(super) fn drop_tagged(&self, tag: u64) {
        let freed = {
            let mut q = self.queues.lock();
            let before = q.bulk_bytes;
            let mut bytes = 0;
            q.bulk.retain(|out| {
                let keep = out.tag != tag;
                if keep {
                    bytes += out.weight();
                }
                keep
            });
            q.bulk_bytes = bytes;
            before != bytes
        };
        if freed {
            self.room.notify_waiters();
        }
    }

    /// Resolves when the bulk queue is under its bound.
    pub(super) async fn wait_room(&self) {
        loop {
            let notified = self.room.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.queues.lock().bulk_bytes < self.bulk_bound {
                return;
            }
            notified.await;
        }
    }

    /// Queue `out` in the bulk **as a reservation**: it waits until it fits (the queue is empty,
    /// or holds at most the bound less its own weight) and takes its place in the same step, so
    /// that no number of waiters can pass the bound together. A record heavier than the bound
    /// goes in when the queue is empty. `check` is asked in that step, last: `false` drops the
    /// record. `false`: the record was not queued (closed, stream over, or `check` said no).
    pub(super) async fn push_fit(
        &self,
        ctl: Option<&StreamCtl>,
        out: Out,
        check: &(dyn Fn() -> bool + Sync),
    ) -> bool {
        let weight = out.weight();
        loop {
            let notified = self.room.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut q = self.queues.lock();
                if q.closed || ctl.is_some_and(StreamCtl::ended) || !check() {
                    return false;
                }
                if q.bulk_bytes == 0 || q.bulk_bytes + weight <= self.bulk_bound {
                    let Err(out) = self.try_direct(&q, out) else {
                        return true;
                    };
                    q.bulk_bytes += weight;
                    self.counters
                        .bulk_high_water
                        .fetch_max(q.bulk_bytes as u64, Ordering::AcqRel);
                    q.bulk.push_back(out);
                    drop(q);
                    self.wake.notify_one();
                    return true;
                }
            }
            notified.await;
        }
    }

    /// The next record to send, urgent first; waits for one. `None` once closed and empty. The
    /// writer calls it once it has sent the record before, so the direct write waits meanwhile.
    pub(super) async fn next(&self) -> Option<Out> {
        loop {
            let notified = self.wake.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut q = self.queues.lock();
                if let Some(out) = q.urgent.pop_front() {
                    q.urgent_bytes -= out.weight();
                    q.sending = true;
                    self.counters.add(&self.counters.records_sent_queued);
                    return Some(out);
                }
                if let Some(out) = q.bulk.pop_front() {
                    q.bulk_bytes -= out.weight();
                    q.sending = true;
                    self.counters.add(&self.counters.records_sent_queued);
                    let room = q.bulk_bytes < self.bulk_bound;
                    drop(q);
                    if room {
                        self.room.notify_waiters();
                    }
                    return Some(out);
                }
                q.sending = false;
                if q.closed {
                    return None;
                }
            }
            notified.await;
        }
    }

    /// Stop queueing and let the writer end; what is queued is dropped.
    pub(super) fn close(&self) {
        {
            let mut q = self.queues.lock();
            q.closed = true;
            q.urgent.clear();
            q.bulk.clear();
            q.urgent_bytes = 0;
            q.bulk_bytes = 0;
        }
        self.wake.notify_one();
        self.room.notify_waiters();
    }
}

/// The tasks of one connection that its loss aborts: the writer, the state pusher, the request
/// tasks, the streams. A task removes itself when it ends.
pub(super) struct Tasks {
    inner: Mutex<TaskSet>,
    next: AtomicU64,
    counters: Arc<Counters>,
}

struct TaskSet {
    closed: bool,
    live: HashMap<u64, AbortHandle>,
}

impl Tasks {
    pub(super) fn new(counters: Arc<Counters>) -> Arc<Tasks> {
        Arc::new(Tasks {
            inner: Mutex::new(TaskSet {
                closed: false,
                live: HashMap::new(),
            }),
            next: AtomicU64::new(1),
            counters,
        })
    }

    /// Run `task`; its handle, or `None` when the connection is ended and nothing starts.
    pub(super) fn spawn(
        self: &Arc<Tasks>,
        task: impl Future<Output = ()> + Send + 'static,
    ) -> Option<AbortHandle> {
        let mut set = self.inner.lock();
        if set.closed {
            return None;
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        self.counters.add(&self.counters.tasks);
        // Whichever way the task ends (it finishes, or it is aborted and dropped), the guard
        // removes its entry: an aborted stream leaves nothing in the table.
        let guard = TaskGuard {
            tasks: Arc::clone(self),
            id,
        };
        // The lock is held across the spawn: the guard's removal waits for the insertion.
        let handle = tokio::spawn(async move {
            let _guard = guard;
            task.await;
        })
        .abort_handle();
        set.live.insert(id, handle.clone());
        Some(handle)
    }

    /// End every task and start none.
    pub(super) fn close(&self) {
        let handles: Vec<AbortHandle> = {
            let mut set = self.inner.lock();
            set.closed = true;
            set.live.drain().map(|(_, handle)| handle).collect()
        };
        // Aborted with the lock released: a dropped task's guard takes it.
        for handle in handles {
            handle.abort();
        }
    }
}

/// Removes a task's entry when its future is dropped.
struct TaskGuard {
    tasks: Arc<Tasks>,
    id: u64,
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        self.tasks.inner.lock().live.remove(&self.id);
        self.tasks.counters.sub(&self.tasks.counters.tasks, 1);
    }
}

/// The `put`s a connection had read: each runs to completion whatever happens to the link, and
/// the teardown waits for them, up to the drain bound.
#[derive(Default)]
pub(super) struct Puts {
    live: AtomicUsize,
    idle: Notify,
}

impl Puts {
    /// Run `put` detached from the connection.
    pub(super) fn spawn(self: &Arc<Puts>, put: impl Future<Output = ()> + Send + 'static) {
        self.live.fetch_add(1, Ordering::AcqRel);
        let puts = Arc::clone(self);
        tokio::spawn(async move {
            put.await;
            if puts.live.fetch_sub(1, Ordering::AcqRel) == 1 {
                puts.idle.notify_waiters();
            }
        });
    }

    /// Wait until no put runs, or `bound` passes.
    pub(super) async fn drain(&self, bound: Duration) {
        let _ = tokio::time::timeout(bound, async {
            loop {
                let notified = self.idle.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.live.load(Ordering::Acquire) == 0 {
                    return;
                }
                notified.await;
            }
        })
        .await;
    }
}

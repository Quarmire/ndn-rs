//! The counter and the wake behind [`Heap::state_changed`](super::Heap::state_changed).
//!
//! A version, a flag for the end of the space, and a [`Notify`] that is touched **only while
//! someone waits**: a bump with no waiter is one atomic add and one atomic load (a
//! `tokio::sync::watch` costs a lock for each of its eight internal notifiers on every send,
//! also with no receiver, and a bump is made for every entry a space takes).
//!
//! Nothing is lost between a waiter's check and its sleep, by the order of the four
//! sequentially consistent operations: the bumper adds to the version and then reads the number
//! of waiters; the waiter adds itself to that number and then reads the version. Either the
//! bumper sees the waiter (and wakes it), or the waiter's read comes after the add and sees the
//! new version. A wake that finds the waiter between its check and its sleep is kept by
//! [`Notify::notified`], which is created before the check.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use tokio::sync::Notify;

#[derive(Default)]
pub(super) struct Wake {
    version: AtomicU64,
    closed: AtomicBool,
    waiting: AtomicUsize,
    notify: Notify,
}

/// A waiter counted in [`Wake::waiting`] for as long as it lives: dropped with the future that
/// made it, so a cancelled wait leaves nothing behind.
struct Waiting<'a>(&'a AtomicUsize);

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Wake {
    /// The version now.
    pub(super) fn version(&self) -> u64 {
        self.version.load(Ordering::SeqCst)
    }

    /// Move the version and wake the waiters, if there are any.
    pub(super) fn bump(&self) {
        self.version.fetch_add(1, Ordering::SeqCst);
        self.wake();
    }

    /// The space is over: every wait, now and later, answers `None`.
    pub(super) fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.wake();
    }

    fn wake(&self) {
        if self.waiting.load(Ordering::SeqCst) > 0 {
            self.notify.notify_waiters();
        }
    }

    /// Wait until the version is not `seen`: the version then, at once when it already is not,
    /// or `None` when the space is over. Cancel-safe.
    pub(super) async fn changed(&self, seen: u64) -> Option<u64> {
        self.waiting.fetch_add(1, Ordering::SeqCst);
        let _counted = Waiting(&self.waiting);
        loop {
            let notified = self.notify.notified();
            if self.closed.load(Ordering::SeqCst) {
                return None;
            }
            let version = self.version.load(Ordering::SeqCst);
            if version != seen {
                return Some(version);
            }
            notified.await;
        }
    }
}

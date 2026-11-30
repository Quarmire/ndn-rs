//! The pull gate (`SHAPES-ATTACH.md` §5.3, H-1): a `WATCH` stream may poll its `Items` only while
//! it holds a permit, and holds it from the poll until the item's octets are **reserved**
//! against the connection's and the holder's budgets (or the item is dropped).
//!
//! The held `get` reads a value as it hands the item out, so what a stream has read and not yet
//! reserved is memory no budget counts. The gate bounds it: one permit for each connection and
//! `pull_permits_per_holder` for the holder, so at most that many items are read and unreserved
//! at any time, whatever the number of streams.
//!
//! A permit is taken only for the poll: a poll that finds nothing gives it back without waking
//! anyone (nothing was freed), and the stream stays registered with its `Items` for the wake. A
//! permit that held an item wakes the streams that waited for one when it is dropped, which
//! happens on every path: reserved, refused, the stream ended, aborted, or the connection lost.

use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use parking_lot::Mutex;

use super::stats::Counters;

/// A counted set of permits, with the wakers of the polls that found none.
pub(crate) struct PullGate {
    limit: usize,
    state: Mutex<State>,
}

struct State {
    taken: usize,
    wakers: Vec<Waker>,
}

impl PullGate {
    pub(super) fn new(limit: usize) -> Arc<PullGate> {
        Arc::new(PullGate {
            limit: limit.max(1),
            state: Mutex::new(State {
                taken: 0,
                wakers: Vec::new(),
            }),
        })
    }

    fn try_take(&self) -> bool {
        let mut state = self.state.lock();
        if state.taken < self.limit {
            state.taken += 1;
            true
        } else {
            false
        }
    }

    fn register(&self, waker: &Waker) {
        let mut state = self.state.lock();
        if !state.wakers.iter().any(|w| w.will_wake(waker)) {
            state.wakers.push(waker.clone());
        }
    }

    /// Give a permit back; wake the polls that waited for one when `wake`.
    fn release(&self, wake: bool) {
        let wakers = {
            let mut state = self.state.lock();
            state.taken -= 1;
            if wake {
                std::mem::take(&mut state.wakers)
            } else {
                Vec::new()
            }
        };
        for waker in wakers {
            waker.wake();
        }
    }
}

/// A permit of both gates: the connection's and the holder's. Dropping it gives both back.
pub(super) struct Permit {
    conn: Arc<PullGate>,
    holder: Arc<PullGate>,
    counters: Arc<Counters>,
    /// The poll gave an item: its octets are unreserved until the permit is dropped.
    item: bool,
}

impl Drop for Permit {
    fn drop(&mut self) {
        if self.item {
            self.counters.sub(&self.counters.pulled, 1);
        }
        self.conn.release(self.item);
        self.holder.release(self.item);
    }
}

/// Poll with a permit: `poll` runs only while both gates give one. `Pending` from `poll` gives the
/// permit back at once (the poll registered the task's waker with whatever it polls); `Ready`
/// returns the value and the permit, which the caller drops when the value is reserved.
pub(super) async fn pull<T>(
    conn: &Arc<PullGate>,
    holder: &Arc<PullGate>,
    counters: &Arc<Counters>,
    mut poll: impl FnMut(&mut Context<'_>) -> Poll<T>,
) -> (T, Permit) {
    futures::future::poll_fn(|cx| {
        for attempt in 0..2 {
            if conn.try_take() {
                if holder.try_take() {
                    let mut permit = Permit {
                        conn: Arc::clone(conn),
                        holder: Arc::clone(holder),
                        counters: Arc::clone(counters),
                        item: false,
                    };
                    if let Poll::Ready(value) = poll(cx) {
                        permit.item = true;
                        counters.add(&counters.pulled);
                        counters.pulled_high_water.fetch_max(
                            counters.pulled.load(std::sync::atomic::Ordering::Acquire),
                            std::sync::atomic::Ordering::AcqRel,
                        );
                        return Poll::Ready((value, permit));
                    }
                    // Nothing read: the permit goes back without waking anyone.
                    drop(permit);
                } else {
                    conn.release(false);
                }
            }
            if attempt == 0 {
                // Woken when a permit that held an item is given back, then try again.
                conn.register(cx.waker());
                holder.register(cx.waker());
            }
        }
        Poll::Pending
    })
    .await
}

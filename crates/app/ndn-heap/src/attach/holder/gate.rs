//! The pull gate (`SHAPES-ATTACH.md` §5.3, H-1): a `WATCH` stream may poll its `Items` only while
//! it holds a permit, and holds it from the poll until the item's octets are **reserved**
//! against the connection's and the holder's budgets (or the item is dropped).
//!
//! The held `get` reads a value as it hands the item out, so what a stream has read and not yet
//! reserved is memory no budget counts. The gate bounds it: one permit for each connection and
//! `pull_permits_per_holder` for the holder, so at most that many items are read and unreserved
//! at any time, whatever the number of streams.
//!
//! A permit is taken only for the poll: a poll that finds nothing gives it back without waking the
//! streams that found nothing too (nothing was freed), and the stream stays registered with its
//! `Items` for the wake. A stream that was **refused** a permit while another poll held it is
//! woken by that permit's release whatever it held: it never polled its `Items`, so no `Items`
//! holds its waker. A permit that held an item wakes the streams that waited for one when it is
//! dropped, which happens on every path: reserved, refused, the stream ended, aborted, or the
//! connection lost.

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
    /// Polls that found nothing (they wait on their source and registered here to be woken when
    /// an item is reserved or dropped).
    wakers: Vec<Waker>,
    /// Polls that were refused a permit: they never reached their source, so nothing but this
    /// gate can wake them, whatever the permit that refused them held.
    refused: Vec<Waker>,
}

impl PullGate {
    pub(super) fn new(limit: usize) -> Arc<PullGate> {
        Arc::new(PullGate {
            limit: limit.max(1),
            state: Mutex::new(State {
                taken: 0,
                wakers: Vec::new(),
                refused: Vec::new(),
            }),
        })
    }

    /// A permit, or `false` and `waker` is woken at the next release of one.
    fn try_take(&self, waker: &Waker) -> bool {
        let mut state = self.state.lock();
        if state.taken < self.limit {
            state.taken += 1;
            true
        } else {
            if !state.refused.iter().any(|w| w.will_wake(waker)) {
                state.refused.push(waker.clone());
            }
            false
        }
    }

    fn register(&self, waker: &Waker) {
        let mut state = self.state.lock();
        if !state.wakers.iter().any(|w| w.will_wake(waker)) {
            state.wakers.push(waker.clone());
        }
    }

    /// Give a permit back. The polls it refused are woken, whatever it held (they could not poll
    /// their sources while it was out); the polls that found nothing are woken when `wake`
    /// (the permit held an item, so something was freed for them).
    fn release(&self, wake: bool) {
        let (refused, idle) = {
            let mut state = self.state.lock();
            state.taken -= 1;
            let refused = std::mem::take(&mut state.refused);
            let idle = if wake {
                std::mem::take(&mut state.wakers)
            } else {
                Vec::new()
            };
            (refused, idle)
        };
        for waker in refused.into_iter().chain(idle) {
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
            // A gate that refuses keeps the waker, so a release after this point wakes it; the
            // second attempt covers a release between the refusal and the keeping.
            if conn.try_take(cx.waker()) {
                if holder.try_take(cx.waker()) {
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
                    // Nothing read: the permit goes back without waking a poll that found
                    // nothing too.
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

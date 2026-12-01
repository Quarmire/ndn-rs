//! Runtime glue: the same spawn/sleep/timeout `ndn-app` uses, and a monotonic
//! clock in the same domain as its timers (tokio's natively, so a paused or
//! virtual runtime measures ages in its own time; `performance.now()` on
//! wasm32); and [`Tasks`], the tasks of one part of a node, which end when it
//! stops and which it can wait for.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};

use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

#[cfg(not(target_arch = "wasm32"))]
pub(crate) use tokio::time::Instant;
#[cfg(target_arch = "wasm32")]
pub(crate) use web_time::Instant;

pub(crate) use ndn_app::rt::{sleep, spawn, timeout};

/// The most the coarse clock's tick can be: 10 ms is Linux's slowest (`CONFIG_HZ=100`). Where the
/// kernel's tick is longer, there is no safe reading to take and [`coarse_now`] is
/// [`Instant::now`].
#[cfg(target_os = "linux")]
const COARSE_TICK_MAX: std::time::Duration = std::time::Duration::from_millis(10);

/// How far [`coarse_now`] may be behind [`Instant::now`] at the same moment: two ticks. A reading
/// is never ahead of the precise clock, so what a coarse stamp is compared with is never made
/// older than it is by more than this; a bound that a coarse stamp is measured against widens by
/// this much (the table's idle time, `chan::table`), a bound the other way needs nothing.
pub(crate) const COARSE_LAG: std::time::Duration = std::time::Duration::from_millis(20);

/// The reading of the clock for a use that is liveness or cost and never a bound that a stamp is
/// held to: `CLOCK_MONOTONIC_COARSE`, a quarter of the cost of [`Instant::now`] (about 5 ns
/// against 28 on the profiled host: one vDSO read and no TSC conversion), in the same domain as
/// [`Instant`], **never ahead of it and at most [`COARSE_LAG`] behind**. It is the precise
/// clock under test (a paused or virtual runtime has its own time, which only
/// [`Instant::now`] reads) and off Linux. A test that pauses tokio's clock outside this crate
/// must not emit through it with the coarse clock in use.
#[cfg(all(target_os = "linux", not(test)))]
pub(crate) fn coarse_now() -> Instant {
    coarse::now()
}

/// See the Linux build: the precise clock.
#[cfg(not(all(target_os = "linux", not(test))))]
pub(crate) fn coarse_now() -> Instant {
    Instant::now()
}

/// The coarse clock as an [`Instant`]: a precise reading and a coarse one taken together
/// (`base`, `c0`), then `base + (coarse now - c0)`.
///
/// **Never ahead of the precise clock.** The coarse reading `c` is the time of the kernel's last
/// timekeeping update, at most one tick before the moment it is read, and the precise reading `p`
/// is taken after it. If a second coarse reading is still `c`, no update fell between them, so
/// `p - c` is under one tick. The reading is stored as `base = p - COARSE_TICK_MAX`, which is at
/// or before the true time of `c`; later, the coarse clock is behind by its own tick at most, so
/// `base + (c(t) - c0)` is `t - COARSE_TICK_MAX + (p - c) - lag(t)`, under `t`, and over
/// `t - 2 COARSE_TICK_MAX`.
#[cfg(target_os = "linux")]
pub(crate) mod coarse {
    use std::sync::LazyLock;
    use std::time::Duration;

    use super::{COARSE_TICK_MAX, Instant};

    struct Base {
        instant: Instant,
        c0: u64,
    }

    fn ns() -> u64 {
        let t = rustix::time::clock_gettime(rustix::time::ClockId::MonotonicCoarse);
        (t.tv_sec as u64) * 1_000_000_000 + t.tv_nsec as u64
    }

    fn calibrate() -> Base {
        loop {
            let c0 = ns();
            let p = Instant::now();
            if ns() == c0 {
                let instant = p.checked_sub(COARSE_TICK_MAX).unwrap_or(p);
                return Base { instant, c0 };
            }
        }
    }

    /// The coarse reading, as an [`Instant`] at most [`super::COARSE_LAG`] behind the precise clock
    /// and never ahead of it.
    pub(crate) fn now() -> Instant {
        static BASE: LazyLock<Base> = LazyLock::new(calibrate);
        let base = &*BASE;
        base.instant + Duration::from_nanos(ns().saturating_sub(base.c0))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::rt::COARSE_LAG;

        /// Each sample is read between two precise readings, so a preemption between the reads
        /// can only make the coarse one later than the first and cannot fool either bound.
        #[test]
        fn the_coarse_reading_is_never_ahead_of_the_precise_clock_and_within_the_lag_behind_it() {
            let mut last = now();
            for i in 0..1500 {
                let before = Instant::now();
                let coarse = now();
                let after = Instant::now();
                assert!(coarse <= after, "sample {i}: the coarse clock was ahead");
                assert!(
                    before <= coarse + COARSE_LAG,
                    "sample {i}: the coarse clock was more than {COARSE_LAG:?} behind"
                );
                assert!(coarse >= last, "sample {i}: the coarse clock went back");
                last = coarse;
                std::thread::sleep(std::time::Duration::from_micros(700));
            }
        }

        #[test]
        fn the_coarse_reading_advances_with_time() {
            let start = now();
            std::thread::sleep(std::time::Duration::from_millis(60));
            let moved = now().saturating_duration_since(start);
            assert!(
                moved >= std::time::Duration::from_millis(40) && moved < Duration::from_secs(2),
                "the coarse clock moved {moved:?} in 60 ms"
            );
        }
    }
}

/// Let the executor run its other ready tasks before this one goes on.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use tokio::task::yield_now;

/// Let the executor run its other ready tasks before this one goes on (this target's `tokio` has
/// no task functions: the task wakes itself and returns once).
#[cfg(target_arch = "wasm32")]
pub(crate) async fn yield_now() {
    let mut yielded = false;
    std::future::poll_fn(|cx| {
        if yielded {
            return Poll::Ready(());
        }
        yielded = true;
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await;
}

/// The tasks one part of a node runs (the network half, the judge, the flusher, the node's
/// own). [`Self::stop`] ends every one of them at its next poll, and drops what it held;
/// [`Self::ended`] returns once each has been dropped, so whatever they held (the node, the
/// store) is released by then. A task is counted when it is spawned, not when it first runs.
pub(crate) struct Tasks {
    live: AtomicUsize,
    gone: Notify,
    stop: CancellationToken,
}

/// One running task: counted until it is dropped.
struct Live(Arc<Tasks>);

impl Live {
    fn enter(tasks: &Arc<Tasks>) -> Live {
        tasks.live.fetch_add(1, Ordering::AcqRel);
        Live(Arc::clone(tasks))
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        if self.0.live.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.gone.notify_waiters();
        }
    }
}

/// A task and its count. The future is dropped before the count is, whichever way the task
/// ends (finished, stopped, or dropped without being polled).
struct Counted<F> {
    task: Pin<Box<F>>,
    _live: Live,
}

impl<F: Future<Output = ()>> Future for Counted<F> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        self.get_mut().task.as_mut().poll(cx)
    }
}

impl Tasks {
    pub(crate) fn new() -> Arc<Tasks> {
        Arc::new(Tasks {
            live: AtomicUsize::new(0),
            gone: Notify::new(),
            stop: CancellationToken::new(),
        })
    }

    /// `task` as one of these tasks, counted from now: it runs until it ends or
    /// [`Self::stop`]. Spawn the result, or run it where a runtime of another crate runs it.
    pub(crate) fn track<F: Future<Output = ()>>(
        self: &Arc<Self>,
        task: F,
    ) -> impl Future<Output = ()> + use<F> {
        let (live, stop) = (Live::enter(self), self.stop.clone());
        Counted {
            task: Box::pin(async move {
                let _ = stop.run_until_cancelled(task).await;
            }),
            _live: live,
        }
    }

    /// Spawn `task` as one of these tasks.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn spawn<F: Future<Output = ()> + Send + 'static>(self: &Arc<Self>, task: F) {
        spawn(self.track(task));
    }

    /// Spawn `task` as one of these tasks.
    #[cfg(target_arch = "wasm32")]
    pub(crate) fn spawn<F: Future<Output = ()> + 'static>(self: &Arc<Self>, task: F) {
        spawn(self.track(task));
    }

    /// End every task, now and at the next poll of each.
    pub(crate) fn stop(&self) {
        self.stop.cancel();
    }

    /// Wait until no task is left: each ended and was dropped. Call it after [`Self::stop`]
    /// (or when every task ends of itself).
    pub(crate) async fn ended(&self) {
        loop {
            let gone = self.gone.notified();
            if self.live.load(Ordering::Acquire) == 0 {
                return;
            }
            gone.await;
        }
    }
}

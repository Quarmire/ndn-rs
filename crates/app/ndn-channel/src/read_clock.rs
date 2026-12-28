//! The clock of what a listener waits for from its senders: the proof of what they sent, the greeting
//! that says a path works. One task reads the frames of every channel, and while a frame waits for
//! room in somebody's queue it reads none ([`ReadClock::runs`]), so none of that can come from any
//! sender. So the clock stands still for as long as a frame waits, and goes on from there.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use tokio::sync::Notify;

use super::rx::RxHost;
use crate::rt::Instant;

struct Stops {
    /// How many frames wait now, and since when one did.
    waiting: usize,
    since: Instant,
    /// How long it stood still, in all.
    stopped: Duration,
}

/// See the module.
pub(crate) struct ReadClock {
    stops: Mutex<Stops>,
    /// Whether it stands still now.
    still: AtomicBool,
    /// Told when it goes on.
    goes_on: Notify,
}

impl Default for ReadClock {
    fn default() -> Self {
        ReadClock {
            stops: Mutex::new(Stops {
                waiting: 0,
                since: Instant::now(),
                stopped: Duration::ZERO,
            }),
            still: AtomicBool::new(false),
            goes_on: Notify::new(),
        }
    }
}

impl ReadClock {
    /// What this clock shows at `now`.
    pub(crate) fn at(&self, now: Instant) -> Instant {
        let stops = self.stops.lock();
        let ran = if stops.waiting > 0 {
            now.min(stops.since)
        } else {
            now
        };
        ran.checked_sub(stops.stopped).unwrap_or(ran)
    }

    /// When it will show `at`; `None` while it stands still.
    pub(crate) fn shows(&self, at: Instant) -> Option<Instant> {
        let stops = self.stops.lock();
        (stops.waiting == 0).then(|| at + stops.stopped)
    }

    /// Wait until it runs.
    pub(crate) async fn runs(&self) {
        while self.still.load(Ordering::Acquire) {
            let goes_on = self.goes_on.notified();
            if self.still.load(Ordering::Acquire) {
                goes_on.await;
            }
        }
    }

    /// It stands still for as long as what this returns is held. Nothing was due meanwhile: `host`
    /// is told to look when it goes on.
    pub(crate) fn stop<'a>(&'a self, host: &'a dyn RxHost) -> Stopped<'a> {
        let mut stops = self.stops.lock();
        if stops.waiting == 0 {
            stops.since = Instant::now();
            self.still.store(true, Ordering::Release);
        }
        stops.waiting += 1;
        Stopped { clock: self, host }
    }
}

/// A frame waits for room.
pub(crate) struct Stopped<'a> {
    clock: &'a ReadClock,
    host: &'a dyn RxHost,
}

impl Drop for Stopped<'_> {
    fn drop(&mut self) {
        let mut stops = self.clock.stops.lock();
        stops.waiting -= 1;
        if stops.waiting > 0 {
            return;
        }
        let now = Instant::now();
        let stood = now.saturating_duration_since(stops.since);
        stops.stopped += stood;
        self.clock.still.store(false, Ordering::Release);
        drop(stops);
        self.clock.goes_on.notify_waiters();
        self.host.look_by(now);
    }
}

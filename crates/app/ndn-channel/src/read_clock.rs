//! The clock of what a listener waits for from its senders: the proof of what they sent, the greeting
//! that says a path works. One task reads the frames of every channel, and while it waits for room in
//! somebody's queue none of that can reach it, from any sender. So the clock stands still for as long
//! as a frame waits, and goes on from there.

use std::time::Duration;

use parking_lot::Mutex;

use crate::rt::Instant;

struct Stops {
    /// How many frames wait now, and since when one did.
    waiting: usize,
    since: Instant,
    /// How long it stood still, in all.
    stopped: Duration,
}

/// See the module.
pub(crate) struct ReadClock(Mutex<Stops>);

impl Default for ReadClock {
    fn default() -> Self {
        ReadClock(Mutex::new(Stops {
            waiting: 0,
            since: Instant::now(),
            stopped: Duration::ZERO,
        }))
    }
}

impl ReadClock {
    /// What this clock shows at `now`.
    pub(crate) fn at(&self, now: Instant) -> Instant {
        let stops = self.0.lock();
        let ran = if stops.waiting > 0 {
            now.min(stops.since)
        } else {
            now
        };
        ran.checked_sub(stops.stopped).unwrap_or(ran)
    }

    /// When it will show `at`; `None` while it stands still.
    pub(crate) fn shows(&self, at: Instant) -> Option<Instant> {
        let stops = self.0.lock();
        (stops.waiting == 0).then(|| at + stops.stopped)
    }

    /// It stands still for as long as what this returns is held.
    pub(crate) fn stop(&self) -> Stopped<'_> {
        let mut stops = self.0.lock();
        if stops.waiting == 0 {
            stops.since = Instant::now();
        }
        stops.waiting += 1;
        Stopped(self)
    }
}

/// A frame waits for room.
pub(crate) struct Stopped<'a>(&'a ReadClock);

impl Drop for Stopped<'_> {
    fn drop(&mut self) {
        let mut stops = self.0.0.lock();
        stops.waiting -= 1;
        if stops.waiting == 0 {
            let stood = stops.since.elapsed();
            stops.stopped += stood;
        }
    }
}

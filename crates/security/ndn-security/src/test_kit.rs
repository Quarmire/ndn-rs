//! For the tests of whoever judges by a [`Validator`](crate::Validator): the time by which
//! certificates begin and end, set by the test.

use std::cell::Cell;

thread_local! {
    static NOW_NS: Cell<Option<u64>> = const { Cell::new(None) };
}

/// While it lives, validators and certificate caches used on this thread go by this clock
/// instead of the system's.
#[must_use]
pub struct Clock(());

impl Clock {
    /// It stands at `ms` since the Unix epoch.
    pub fn at(ms: u64) -> Clock {
        let clock = Clock(());
        clock.set(ms);
        clock
    }

    pub fn set(&self, ms: u64) {
        NOW_NS.set(Some(ms * 1_000_000));
    }
}

impl Drop for Clock {
    fn drop(&mut self) {
        NOW_NS.set(None);
    }
}

pub(crate) fn now_ns() -> Option<u64> {
    NOW_NS.get()
}

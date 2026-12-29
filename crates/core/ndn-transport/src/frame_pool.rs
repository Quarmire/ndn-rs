//! A bounded pool of the large buffers channel frames are built and read in.
//!
//! A channel frame is up to a megabyte, and a busy channel makes one every few
//! microseconds: one buffer to build it in on the sending side, one to read it
//! into on the receiving side, one to open it in. Left to the allocator, each is
//! a fresh allocation freed a few milliseconds later, and a general purpose
//! allocator hands such a block back to the kernel when it is freed (glibc trims
//! it, or unmaps it): the next frame faults every page in again. At 8 KiB
//! messages that is a million page faults and six seconds of system time in a
//! five second run, and no setting of ours changes it: the allocator is the
//! host's.
//!
//! The pool keeps the freed buffers of frames instead, to build the next frame in.
//! It is a cache of memory the process already held, with three bounds:
//!
//! - **It holds at most `budget` octets** of idle buffers. A buffer returned past
//!   that pushes out the longest idle, so a pool that filled up with sizes that are
//!   no longer asked for gives them up. The budget is the owner's (a link's, a node's)
//!   and is added to what the owner already bounds: a peer cannot make it larger, it
//!   can only make it be used.
//! - **It shrinks when idle.** A buffer not taken for between one and two
//!   [`SWEEP_EVERY`] is freed ([`FramePool::sweep`], also run by every
//!   [`take`](FramePool::take)); the owner calls `sweep` from the timer it has,
//!   so a pool of an idle link is empty within two seconds. When the owner ends (a link that
//!   closed), [`FramePool::close`] frees what is idle and makes every buffer that returns
//!   afterwards be freed: nothing sweeps the pool of an owner that ended.
//! - **It never serves a buffer much larger than asked.** A buffer is taken only
//!   when it is at most twice (and 64 octets) the request, so a frame never keeps
//!   alive more than twice its own octets, and a fresh buffer is at most a quarter over.
//!   (A ring that counts the octets of the frames it holds counts them, not the buffers.)
//!
//! A buffer under [`POOLED_MIN`] is not pooled: the allocator serves those from
//! its own bins and does not give them back. A [`PoolBuf`] returns its buffer when
//! it is dropped, and so does the [`Bytes`] it is frozen into once the last
//! handle (the frame in a ring, a carrier's queue, a slice of it) is gone: nothing
//! has to call back.

use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use web_time::Instant;

/// Buffers of fewer octets than this are not pooled.
pub const POOLED_MIN: usize = 32 * 1024;

/// How long a buffer may sit unused: it is freed by the second sweep this far apart
/// after it was returned.
pub const SWEEP_EVERY: Duration = Duration::from_secs(1);

/// Counters of a pool, for a test and a status report.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PoolStats {
    /// Buffers of [`POOLED_MIN`] octets or more asked for.
    pub taken: u64,
    /// Of those, served from the pool: no allocation.
    pub reused: u64,
    /// Buffers returned to the pool.
    pub returned: u64,
    /// Buffers freed instead of kept: over the budget, or idle.
    pub freed: u64,
    /// Octets of idle buffers now.
    pub idle_bytes: usize,
    /// Idle buffers now.
    pub idle: usize,
}

struct Idle {
    buf: Vec<u8>,
    generation: u64,
}

struct State {
    idle: Vec<Idle>,
    bytes: usize,
    generation: u64,
    next_sweep: Option<Instant>,
    /// [`FramePool::close`] was called: nothing is kept any more.
    closed: bool,
}

struct Shared {
    budget: usize,
    state: Mutex<State>,
    taken: AtomicU64,
    reused: AtomicU64,
    returned: AtomicU64,
    freed: AtomicU64,
    /// Told when the first idle buffer is kept.
    holds: tokio::sync::Notify,
}

impl Shared {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes out what has sat idle since the last sweep, for the caller to free once it has let go
    /// of the lock; at most once a [`SWEEP_EVERY`].
    fn sweep_locked(&self, st: &mut State, now: Instant) -> Vec<Idle> {
        if st.next_sweep.is_some_and(|at| now < at) {
            return Vec::new();
        }
        st.next_sweep = Some(now + SWEEP_EVERY);
        let generation = st.generation;
        let (keep, gone): (Vec<Idle>, Vec<Idle>) = std::mem::take(&mut st.idle)
            .into_iter()
            .partition(|idle| idle.generation >= generation);
        st.idle = keep;
        st.generation += 1;
        st.bytes = st.idle.iter().map(|idle| idle.buf.capacity()).sum();
        self.freed.fetch_add(gone.len() as u64, Ordering::Relaxed);
        gone
    }

    fn put(&self, mut buf: Vec<u8>) {
        buf.clear();
        let capacity = buf.capacity();
        if capacity < POOLED_MIN || capacity > self.budget {
            self.freed.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let mut evicted = Vec::new();
        let kept = {
            let mut st = self.lock();
            if st.closed {
                false
            } else {
                // Past the budget the longest idle go: what a frame of this size wants is more
                // likely a buffer of this size than one of the sizes that were asked for before.
                while st.bytes + capacity > self.budget {
                    let oldest = st.idle.remove(0);
                    st.bytes -= oldest.buf.capacity();
                    evicted.push(oldest);
                }
                st.bytes += capacity;
                let generation = st.generation;
                st.idle.push(Idle { buf, generation });
                if st.idle.len() == 1 {
                    // Under the lock, and kept for a sweeper that is not waiting yet.
                    self.holds.notify_one();
                }
                true
            }
        };
        if kept {
            self.returned.fetch_add(1, Ordering::Relaxed);
        } else {
            // A closed pool keeps nothing: the buffer is freed when this function ends, with no
            // lock held.
            self.freed.fetch_add(1, Ordering::Relaxed);
        }
        self.freed
            .fetch_add(evicted.len() as u64, Ordering::Relaxed);
        // Freed with no lock held.
        drop(evicted);
    }
}

/// A bounded pool of large buffers; cloning shares it.
#[derive(Clone)]
pub struct FramePool(Arc<Shared>);

impl std::fmt::Debug for FramePool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FramePool")
            .field("budget", &self.0.budget)
            .field("stats", &self.stats())
            .finish()
    }
}

impl FramePool {
    /// A pool that keeps at most `budget` octets of idle buffers. A budget of 0 keeps none:
    /// every buffer is allocated and freed as the allocator does.
    pub fn new(budget: usize) -> Self {
        Self(Arc::new(Shared {
            budget,
            state: Mutex::new(State {
                idle: Vec::new(),
                bytes: 0,
                generation: 0,
                next_sweep: None,
                closed: false,
            }),
            taken: AtomicU64::new(0),
            reused: AtomicU64::new(0),
            returned: AtomicU64::new(0),
            freed: AtomicU64::new(0),
            holds: tokio::sync::Notify::new(),
        }))
    }

    /// Resolves once the pool holds an idle buffer, at once if it does: what the
    /// timer that calls [`sweep`](Self::sweep) waits for, so that it does not run
    /// for an empty pool (one waiter).
    pub async fn holds_idle(&self) {
        while self.0.lock().idle.is_empty() {
            self.0.holds.notified().await;
        }
    }

    /// The octets of idle buffers this pool keeps at most.
    pub fn budget(&self) -> usize {
        self.0.budget
    }

    /// An empty buffer with room for `capacity` octets: from the pool when it holds one of
    /// that size, a fresh allocation otherwise. It goes back to the pool when dropped (or
    /// when the [`Bytes`] it is frozen into is).
    pub fn take(&self, capacity: usize) -> PoolBuf {
        if capacity < POOLED_MIN {
            return PoolBuf {
                buf: Vec::with_capacity(capacity),
                home: None,
            };
        }
        self.0.taken.fetch_add(1, Ordering::Relaxed);
        // What a sweep takes out is freed after the guard is let go (both returns drop it first).
        let mut st = self.0.lock();
        let gone = self.0.sweep_locked(&mut st, Instant::now());
        let most = capacity.saturating_mul(2).saturating_add(64);
        let best = st
            .idle
            .iter()
            .enumerate()
            .filter(|(_, idle)| (capacity..=most).contains(&idle.buf.capacity()))
            .min_by_key(|(_, idle)| idle.buf.capacity())
            .map(|(at, _)| at);
        if let Some(at) = best {
            // `remove`, not `swap_remove`: the idle buffers stay in the order they were returned.
            let idle = st.idle.remove(at);
            st.bytes -= idle.buf.capacity();
            drop(st);
            self.0.reused.fetch_add(1, Ordering::Relaxed);
            return PoolBuf {
                buf: idle.buf,
                home: Some(Arc::clone(&self.0)),
            };
        }
        drop(st);
        drop(gone);
        PoolBuf {
            buf: Vec::with_capacity(class(capacity)),
            home: Some(Arc::clone(&self.0)),
        }
    }

    /// Frees the buffers idle since the last sweep (at most one sweep a [`SWEEP_EVERY`]; a
    /// call between two does nothing). The owner calls it from its timer so that a pool no
    /// frame uses empties; returns the buffers freed.
    pub fn sweep(&self) -> usize {
        let gone = {
            let mut st = self.0.lock();
            self.0.sweep_locked(&mut st, Instant::now())
        };
        gone.len()
    }

    /// What the pool holds and has done.
    pub fn stats(&self) -> PoolStats {
        let st = self.0.lock();
        PoolStats {
            taken: self.0.taken.load(Ordering::Relaxed),
            reused: self.0.reused.load(Ordering::Relaxed),
            returned: self.0.returned.load(Ordering::Relaxed),
            freed: self.0.freed.load(Ordering::Relaxed),
            idle_bytes: st.bytes,
            idle: st.idle.len(),
        }
    }

    /// Ends the pool's keeping: frees every idle buffer now, and a buffer returned from now on
    /// is freed instead of kept (a [`take`](Self::take) still serves one, freshly allocated). The
    /// owner calls it when what the pool serves has ended (a link that closed): buffers still out
    /// in frames somebody holds come back after that, and nothing would sweep them. Clones share
    /// the pool, so it closes for all of them; it cannot be reopened.
    pub fn close(&self) {
        let gone = {
            let mut st = self.0.lock();
            st.closed = true;
            st.bytes = 0;
            std::mem::take(&mut st.idle)
        };
        self.0.freed.fetch_add(gone.len() as u64, Ordering::Relaxed);
        // Freed with no lock held.
        drop(gone);
    }

    /// Whether [`close`](Self::close) was called.
    pub fn is_closed(&self) -> bool {
        self.0.lock().closed
    }
}

/// The capacity a fresh buffer of at least `capacity` octets is allocated with: up to the
/// next quarter step of the power of two it is over, so that buffers of nearby sizes (a frame
/// is as long as what was queued) are one size and reuse each other, and none is over a
/// quarter larger than asked.
fn class(capacity: usize) -> usize {
    let step = 1usize << ((capacity - 1).ilog2() - 2);
    capacity.div_ceil(step) * step
}

/// A buffer taken from a [`FramePool`]: a `Vec<u8>` that goes back to the pool when it is dropped.
pub struct PoolBuf {
    buf: Vec<u8>,
    home: Option<Arc<Shared>>,
}

impl PoolBuf {
    /// An empty buffer of `capacity` octets that belongs to no pool: it is freed when dropped.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
            home: None,
        }
    }

    /// The octets as a [`Bytes`]; the buffer returns to its pool when the last handle of
    /// the `Bytes` (or slice of it) is dropped.
    pub fn freeze(mut self) -> Bytes {
        if self.home.is_none() {
            return Bytes::from(std::mem::take(&mut self.buf));
        }
        Bytes::from_owner(self)
    }

    /// Whether the buffer came from a pool (and goes back to it): its capacity is at most twice
    /// what was asked, where an ordinary allocation's is what was asked.
    pub fn is_pooled(&self) -> bool {
        self.home.is_some()
    }
}

impl Deref for PoolBuf {
    type Target = Vec<u8>;

    fn deref(&self) -> &Vec<u8> {
        &self.buf
    }
}

impl DerefMut for PoolBuf {
    fn deref_mut(&mut self) -> &mut Vec<u8> {
        &mut self.buf
    }
}

impl AsRef<[u8]> for PoolBuf {
    fn as_ref(&self) -> &[u8] {
        &self.buf
    }
}

impl std::fmt::Debug for PoolBuf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PoolBuf")
            .field("len", &self.buf.len())
            .field("capacity", &self.buf.capacity())
            .field("pooled", &self.home.is_some())
            .finish()
    }
}

impl Drop for PoolBuf {
    fn drop(&mut self) {
        if let Some(home) = self.home.take() {
            home.put(std::mem::take(&mut self.buf));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_class_is_at_most_a_quarter_over_what_was_asked() {
        for capacity in [
            POOLED_MIN,
            40_000,
            65_536,
            65_537,
            450_000,
            1 << 20,
            (1 << 20) + 1,
        ] {
            let class = class(capacity);
            assert!(class >= capacity, "{capacity}");
            assert!(class - capacity <= capacity / 4, "{capacity} -> {class}");
        }
    }

    #[test]
    fn a_frozen_buffer_returns_when_the_last_slice_of_it_is_dropped_and_is_served_again() {
        let pool = FramePool::new(4 << 20);
        let mut buf = pool.take(100_000);
        buf.extend_from_slice(&[7u8; 100_000]);
        let frame = buf.freeze();
        let slice = frame.slice(10..20);
        drop(frame);
        assert_eq!(pool.stats().idle, 0, "a slice of it is alive");
        drop(slice);
        assert_eq!(pool.stats().idle, 1);
        let again = pool.take(100_000);
        assert!(again.is_empty(), "a reused buffer comes back empty");
        let stats = pool.stats();
        assert_eq!((stats.taken, stats.reused, stats.idle), (2, 1, 0));
    }

    #[test]
    fn the_pool_keeps_no_more_than_its_budget_and_frees_the_rest() {
        let pool = FramePool::new(300_000);
        let held: Vec<PoolBuf> = (0..4).map(|_| pool.take(100_000)).collect();
        drop(held);
        let stats = pool.stats();
        assert_eq!(stats.idle, 2, "{stats:?}");
        assert!(stats.idle_bytes <= 300_000, "{stats:?}");
        assert_eq!(stats.freed, 2);
        assert_eq!(FramePool::new(0).take(100_000).len(), 0);
    }

    #[test]
    fn a_buffer_much_larger_than_asked_is_not_served() {
        let pool = FramePool::new(4 << 20);
        drop(pool.take(400_000));
        assert_eq!(pool.stats().idle, 1);
        let small = pool.take(100_000);
        assert!(small.capacity() < 150_000);
        assert_eq!(pool.stats().reused, 0);
        assert_eq!(pool.stats().idle, 1);
    }

    #[test]
    fn a_small_buffer_is_not_pooled() {
        let pool = FramePool::new(4 << 20);
        let mut buf = pool.take(POOLED_MIN - 1);
        buf.push(1);
        drop(buf);
        assert_eq!(pool.stats(), PoolStats::default());
    }

    #[test]
    fn an_idle_pool_is_empty_within_two_sweeps() {
        let pool = FramePool::new(4 << 20);
        drop(pool.take(100_000));
        assert_eq!(pool.stats().idle, 1);
        // A buffer returned since the last sweep survives the next (it may have been returned an
        // instant before) and is freed by the one after: idle for between one and two periods.
        std::thread::sleep(SWEEP_EVERY + Duration::from_millis(50));
        assert_eq!(pool.sweep(), 0);
        assert_eq!(pool.stats().idle, 1);
        std::thread::sleep(SWEEP_EVERY + Duration::from_millis(50));
        assert_eq!(pool.sweep(), 1);
        assert_eq!(pool.stats().idle_bytes, 0);
    }

    #[test]
    fn a_buffer_up_to_twice_the_size_asked_is_served_and_the_smallest_that_fits_is_taken() {
        let pool = FramePool::new(4 << 20);
        let held = [pool.take(200_000), pool.take(130_000), pool.take(400_000)];
        let capacities: Vec<usize> = held.iter().map(|b| b.capacity()).collect();
        drop(held);
        let got = pool.take(100_000);
        assert!(got.capacity() >= 130_000 && got.capacity() <= capacities[1].max(130_000));
        assert_eq!(
            got.capacity(),
            capacities[1],
            "the smallest of those that fit"
        );
        assert_eq!(pool.stats().reused, 1);
        let too_big = pool.take(60_000);
        assert_eq!(
            pool.stats().reused,
            1,
            "{capacities:?} is over twice 60,000"
        );
        drop((got, too_big));
    }

    #[test]
    fn past_its_budget_the_pool_gives_up_the_longest_idle_and_keeps_the_size_just_returned() {
        let pool = FramePool::new(1 << 20);
        // Fill with buffers of one size, then return one of another: the oldest make room.
        let small: Vec<PoolBuf> = (0..8).map(|_| pool.take(100_000)).collect();
        drop(small);
        let before = pool.stats();
        assert!(before.idle_bytes <= 1 << 20, "{before:?}");
        let large = pool.take(900_000);
        let large_capacity = large.capacity();
        drop(large);
        let after = pool.stats();
        assert!(after.idle_bytes <= 1 << 20, "{after:?}");
        let again = pool.take(900_000);
        assert_eq!(again.capacity(), large_capacity);
        assert_eq!(
            pool.stats().reused,
            1,
            "the large buffer was kept: {after:?}"
        );
    }

    #[test]
    fn a_closed_pool_frees_what_it_holds_and_what_returns_later() {
        let pool = FramePool::new(4 << 20);
        let late = pool.take(100_000).freeze();
        drop(pool.take(100_000));
        assert_eq!(pool.stats().idle, 1);
        assert!(!pool.is_closed());
        pool.close();
        assert!(pool.is_closed());
        let stats = pool.stats();
        assert_eq!((stats.idle, stats.idle_bytes), (0, 0), "{stats:?}");
        assert_eq!(stats.freed, 1, "the idle buffer was freed, not kept");
        // A handle that was out when the pool closed returns afterwards: freed, not kept.
        drop(late);
        let stats = pool.stats();
        assert_eq!((stats.idle, stats.idle_bytes), (0, 0), "{stats:?}");
        assert_eq!(stats.freed, 2, "{stats:?}");
        // A closed pool still serves a buffer (a fresh allocation, freed when dropped).
        let again = pool.take(100_000);
        assert!(again.capacity() >= 100_000);
        drop(again);
        assert_eq!(pool.stats().idle, 0);
        // Closing twice changes nothing.
        pool.close();
    }
}

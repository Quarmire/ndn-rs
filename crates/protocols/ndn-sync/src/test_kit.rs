//! For the tests of whoever keeps something in a [`DataStore`]: a disk that loses what was not
//! synced, and a process that dies at any of its writes.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use bytes::Bytes;
use ndn_packet::Name;

use crate::{DataStore, StoreOp};

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A disk: what was written to it by the process that may write now.
#[derive(Default)]
pub struct Disk {
    st: Mutex<DiskState>,
}

#[derive(Default)]
struct DiskState {
    now: BTreeMap<Name, Bytes>,
    /// What each write since the last sync replaced: the next process finds them undone.
    unsynced: Vec<(Name, Option<Bytes>)>,
    /// The process that may write.
    run: u64,
}

/// One process: how many more writes, to whichever of its disks, it makes before it dies, and
/// how many writes and syncs it made.
#[derive(Default)]
pub struct Life {
    left: Mutex<Option<u64>>,
    writes: AtomicU64,
    syncs: AtomicU64,
    asked: AtomicU64,
    fail_sync: Mutex<bool>,
}

impl Life {
    /// It dies after `n` more writes.
    pub fn die_after(&self, n: u64) {
        *lock(&self.left) = Some(n);
    }

    pub fn is_dead(&self) -> bool {
        *lock(&self.left) == Some(0)
    }

    pub fn writes(&self) -> u64 {
        self.writes.load(Ordering::SeqCst)
    }

    /// The syncs that had something to make durable, as only those cost anything.
    pub fn syncs(&self) -> u64 {
        self.syncs.load(Ordering::SeqCst)
    }

    /// How often a sync was asked for, whether it had something to make durable or not.
    pub fn syncs_asked(&self) -> u64 {
        self.asked.load(Ordering::SeqCst)
    }

    /// While `on`, every sync fails.
    pub fn fail_sync(&self, on: bool) {
        *lock(&self.fail_sync) = on;
    }
}

struct Mounted {
    disk: Arc<Disk>,
    life: Arc<Life>,
    run: u64,
    slow: bool,
}

impl Disk {
    /// The disk as the new process `life` sees it: without what was not synced, and writes of
    /// earlier processes no longer reach it. `slow`: its syncs take a while, on another thread.
    pub fn mount(self: &Arc<Disk>, life: &Arc<Life>, slow: bool) -> Arc<dyn DataStore> {
        {
            let mut st = lock(&self.st);
            let undone = std::mem::take(&mut st.unsynced);
            for (name, was) in undone.into_iter().rev() {
                match was {
                    Some(v) => st.now.insert(name, v),
                    None => st.now.remove(&name),
                };
            }
        }
        self.mount_after_kill(life, slow)
    }

    /// As [`mount`](Self::mount), when only the last process ended and the machine went on: what
    /// was not synced is still there, and still lost with the power.
    pub fn mount_after_kill(self: &Arc<Disk>, life: &Arc<Life>, slow: bool) -> Arc<dyn DataStore> {
        let mut st = lock(&self.st);
        st.run += 1;
        Arc::new(Mounted {
            disk: Arc::clone(self),
            life: Arc::clone(life),
            run: st.run,
            slow,
        })
    }

    /// What stands under `prefix`, synced or not.
    pub fn under(&self, prefix: &Name) -> Vec<(Name, Bytes)> {
        (lock(&self.st).now.range(prefix.clone()..))
            .take_while(|(n, _)| n.has_prefix(prefix))
            .map(|(n, v)| (n.clone(), v.clone()))
            .collect()
    }

    /// The names written since the last sync: what stands at them is lost with the power.
    pub fn unsynced(&self) -> Vec<Name> {
        let st = lock(&self.st);
        st.unsynced.iter().map(|(n, _)| n.clone()).collect()
    }
}

impl Mounted {
    /// One batch, whole or not at all.
    fn write(&self, ops: Vec<StoreOp>) {
        let mut st = lock(&self.disk.st);
        let mut left = lock(&self.life.left);
        if st.run != self.run || *left == Some(0) {
            return;
        }
        if let Some(l) = &mut *left {
            *l -= 1;
        }
        self.life.writes.fetch_add(1, Ordering::SeqCst);
        for op in ops {
            let (n, was) = match op {
                StoreOp::Insert(n, v) => (n.clone(), st.now.insert(n, v)),
                StoreOp::Remove(n) => (n.clone(), st.now.remove(&n)),
            };
            st.unsynced.push((n, was));
        }
    }
}

impl DataStore for Mounted {
    fn insert(&self, name: Name, wire: Bytes) {
        self.write(vec![StoreOp::Insert(name, wire)]);
    }
    fn apply(&self, ops: Vec<StoreOp>) {
        self.write(ops);
    }
    fn get(&self, name: &Name) -> Option<Bytes> {
        lock(&self.disk.st).now.get(name).cloned()
    }
    fn scan_under(&self, prefix: &Name, limit: usize) -> Vec<(Name, Bytes)> {
        let mut v = self.disk.under(prefix);
        if limit > 0 {
            v.truncate(limit);
        }
        v
    }
    fn remove(&self, name: &Name) {
        self.write(vec![StoreOp::Remove(name.clone())]);
    }
    fn sync(&self) -> std::io::Result<()> {
        self.life.asked.fetch_add(1, Ordering::SeqCst);
        if *lock(&self.life.fail_sync) {
            return Err(std::io::Error::other("the disk is gone"));
        }
        let mut st = lock(&self.disk.st);
        if st.run == self.run && !self.life.is_dead() && !st.unsynced.is_empty() {
            self.life.syncs.fetch_add(1, Ordering::SeqCst);
            st.unsynced.clear();
        }
        Ok(())
    }
    fn sync_is_immediate(&self) -> bool {
        !self.slow
    }
}

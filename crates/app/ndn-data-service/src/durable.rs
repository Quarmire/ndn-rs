//! When the store fails to reach the disk, the service ends: after that the store refuses every
//! sync, and nobody can tell what it holds in memory and what is on the disk. The next service
//! reads it from there.

use std::sync::Arc;

use bytes::Bytes;
use ndn_packet::Name;
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_sync::{DataStore, StoreOp};
use tokio_util::sync::CancellationToken;

use crate::refusal;
use crate::service::{Ended, Parts};

/// Of which part of the service's a refusal says that the store failed: its own, and the objects'.
const FAILED: [Reason; 2] = [
    Reason::new(NextStep::FixLocal, 194),
    Reason::new(NextStep::FixLocal, 1),
];

/// A store that says when a sync of it failed, whoever asked for it.
struct Watched {
    inner: Arc<dyn DataStore>,
    failed: CancellationToken,
}

impl DataStore for Watched {
    fn insert(&self, name: Name, wire: Bytes) {
        self.inner.insert(name, wire);
    }
    fn get(&self, name: &Name) -> Option<Bytes> {
        self.inner.get(name)
    }
    fn contains(&self, name: &Name) -> bool {
        self.inner.contains(name)
    }
    fn find_under(&self, prefix: &Name) -> Option<Bytes> {
        self.inner.find_under(prefix)
    }
    fn scan_under(&self, prefix: &Name, limit: usize) -> Vec<(Name, Bytes)> {
        self.inner.scan_under(prefix, limit)
    }
    fn remove(&self, name: &Name) {
        self.inner.remove(name);
    }
    fn apply(&self, ops: Vec<StoreOp>) {
        self.inner.apply(ops);
    }
    fn sync(&self) -> std::io::Result<()> {
        let done = self.inner.sync();
        if let Err(e) = &done
            && !self.failed.is_cancelled()
        {
            tracing::error!(%e, "the store cannot be written to the disk; the service ends");
            self.failed.cancel();
        }
        done
    }
    fn sync_is_immediate(&self) -> bool {
        self.inner.sync_is_immediate()
    }
}

/// `store`, and what is cancelled once a sync of it failed.
pub(crate) fn watched(store: Arc<dyn DataStore>) -> (Arc<dyn DataStore>, CancellationToken) {
    let failed = CancellationToken::new();
    let store = Watched {
        inner: store,
        failed: failed.clone(),
    };
    (Arc::new(store), failed)
}

impl Parts {
    /// End once the store failed.
    pub(crate) async fn watch_store(self: Arc<Self>) {
        let parts = Arc::downgrade(&self);
        let (failed, stop) = (self.store_failed.clone(), self.stopping());
        drop(self);
        tokio::select! {
            // It may fail while the service ends anyway.
            biased;
            () = failed.cancelled() => {}
            () = stop.cancelled() => return,
        }
        if let Some(me) = parts.upgrade() {
            let _ = me.end(Ended::Closed).await;
        }
    }

    /// Why the store failed, once it did, in the person's words.
    pub(crate) fn store_failure(&self) -> Option<Refused> {
        let failed = self.store_failed.is_cancelled();
        failed.then(|| refusal::not_on_disk(self.disk.is_full()))
    }

    /// `e`, or what it comes from if the store failed: one part says so in its own words.
    pub(crate) fn as_told(&self, e: Refused) -> Refused {
        match self.store_failure() {
            Some(why) if FAILED.contains(&e.reason) => why,
            _ => e,
        }
    }
}

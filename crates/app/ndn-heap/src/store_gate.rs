//! The store a node holds, behind a gate that can be let go (feature `attach`).
//!
//! A node that **hands over** to another process ([`Node::demote`](crate::Node::demote)) keeps its
//! handles, feeds and servings alive in the process, and every one of them holds the node (a
//! `Heap`'s feed reaches its space through it). Whatever holds the node holds its store, and a
//! directory store (fjall) is a file lock: the process that takes the node over cannot open the
//! directory while this one holds it. So the node reaches its store through this gate and the
//! demotion **releases** it: the handles keep their (stopped) node in memory, and the store is
//! let go. The caller's own handle on the store, the one it passed to
//! [`Node::start`](crate::Node::start), is the caller's to drop.
//!
//! Every [`DataStore`] call is a forward to the store the gate holds, behind one `arc-swap` read.
//! After the release a read finds nothing and a write is refused loudly in the log (nothing in a
//! stopped node writes: the demotion closed it first).

use std::sync::Arc;

use arc_swap::ArcSwapOption;
use bytes::Bytes;
use ndn_foundation_types::Name;
use ndn_sync::{DataStore, StoreOp};

/// A store that can be let go.
pub(crate) struct StoreGate {
    inner: ArcSwapOption<Arc<dyn DataStore>>,
}

impl StoreGate {
    /// `store` behind a gate: the store to hand the node (it is the gate itself), and the gate.
    pub(crate) fn wrap(store: Arc<dyn DataStore>) -> (Arc<dyn DataStore>, Arc<StoreGate>) {
        let gate = Arc::new(StoreGate {
            inner: ArcSwapOption::from_pointee(store),
        });
        (Arc::clone(&gate) as Arc<dyn DataStore>, gate)
    }

    /// Let go of the store: this gate holds none from now on.
    pub(crate) fn release(&self) {
        self.inner.store(None);
    }

    /// The write that reached a released gate: nothing is stored, and the log says so.
    fn refused(what: &str) {
        tracing::error!(
            "a {what} reached a node's store after the node handed over: nothing was stored (a \
             handle that outlives the demotion was used as a held one)"
        );
    }
}

impl DataStore for StoreGate {
    fn insert(&self, name: Name, wire: Bytes) {
        match &*self.inner.load() {
            Some(store) => store.insert(name, wire),
            None => Self::refused("write"),
        }
    }

    fn get(&self, name: &Name) -> Option<Bytes> {
        self.inner.load().as_ref()?.get(name)
    }

    fn contains(&self, name: &Name) -> bool {
        self.inner
            .load()
            .as_ref()
            .is_some_and(|store| store.contains(name))
    }

    fn find_under(&self, prefix: &Name) -> Option<Bytes> {
        self.inner.load().as_ref()?.find_under(prefix)
    }

    fn scan_under(&self, prefix: &Name, limit: usize) -> Vec<(Name, Bytes)> {
        match &*self.inner.load() {
            Some(store) => store.scan_under(prefix, limit),
            None => Vec::new(),
        }
    }

    fn remove(&self, name: &Name) {
        match &*self.inner.load() {
            Some(store) => store.remove(name),
            None => Self::refused("removal"),
        }
    }

    fn apply(&self, ops: Vec<StoreOp>) {
        match &*self.inner.load() {
            Some(store) => store.apply(ops),
            None => Self::refused("batch"),
        }
    }

    fn sync(&self) -> std::io::Result<()> {
        match &*self.inner.load() {
            Some(store) => store.sync(),
            None => Err(std::io::Error::other(
                "the node's store was released: the node handed over",
            )),
        }
    }

    fn sync_is_immediate(&self) -> bool {
        self.inner
            .load()
            .as_ref()
            .is_some_and(|store| store.sync_is_immediate())
    }
}

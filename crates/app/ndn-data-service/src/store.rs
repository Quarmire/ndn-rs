//! The one store on disk, and what the service itself keeps in it under
//! `/localhost/ndn-data`. The objects, the policies and the notices keep theirs under names of
//! their own.

use std::fs::File;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_packet::Name;
use ndn_refusal::Refused;
use ndn_security::secure_fs;
use ndn_sync::{BackendStore, DataStore, StoreOp};
use tokio::time::Instant;

use crate::refusal;

/// How long whoever had the store before may take to let go of it: a killed program's lock ends
/// a moment after the program.
const LETS_GO_WITHIN: Duration = Duration::from_secs(5);
const LOOKED_EVERY: Duration = Duration::from_millis(50);

/// `/localhost/ndn-data/<kind>`.
pub(crate) fn record(kind: &str) -> Name {
    Name::root()
        .append("localhost")
        .append("ndn-data")
        .append(kind)
}

/// A store and the lock of its directory, held for as long as anybody holds the store.
struct Locked {
    inner: Arc<dyn DataStore>,
    _lock: File,
}

impl DataStore for Locked {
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
        self.inner.sync()
    }
    fn sync_is_immediate(&self) -> bool {
        self.inner.sync_is_immediate()
    }
}

/// The store itself: fjall in `store/`. On Android SQLite in one file: fjall locks its directory
/// with std's `File::try_lock`, which always answers `Unsupported` there.
fn on_disk(dir: &Path) -> std::io::Result<Arc<dyn DataStore>> {
    #[cfg(not(target_os = "android"))]
    let store = BackendStore::open_fjall(dir.join("store"))?;
    #[cfg(target_os = "android")]
    let store = BackendStore::open_sqlite(dir.join("store.sqlite"))?;
    Ok(Arc::new(store))
}

/// Open the store in `dir`, made when it isn't there. `FixLocal` 192 if another program keeps it
/// for [`LETS_GO_WITHIN`].
pub(crate) async fn open(dir: &Path) -> Result<Arc<dyn DataStore>, Refused> {
    let failed = |what: &str, e: std::io::Error| {
        refusal::store_failed(format_args!("{what} {}", dir.display()), e)
    };
    secure_fs::create_private_dir_all(dir).map_err(|e| failed("cannot make the directory", e))?;
    let lock = File::create(dir.join("lock")).map_err(|e| failed("cannot lock", e))?;
    let until = Instant::now() + LETS_GO_WITHIN;
    while !secure_fs::try_lock_file(&lock).map_err(|e| failed("cannot lock", e))? {
        if Instant::now() >= until {
            return Err(refusal::store_taken(dir));
        }
        tokio::time::sleep(LOOKED_EVERY).await;
    }
    let inner = on_disk(dir).map_err(|e| failed("cannot open the store in", e))?;
    Ok(Arc::new(Locked { inner, _lock: lock }))
}

/// Make what was written so far durable.
pub(crate) async fn sync(store: &Arc<dyn DataStore>) -> Result<(), Refused> {
    let done = if store.sync_is_immediate() {
        store.sync()
    } else {
        let store = Arc::clone(store);
        let on_disk = tokio::task::spawn_blocking(move || store.sync());
        on_disk
            .await
            .unwrap_or_else(|e| Err(std::io::Error::other(e)))
    };
    done.map_err(|e| refusal::store_failed("the store cannot be written to the disk", e))
}

//! One feed of changes. The notices' queue can be emptied by one reader only; here each reader
//! has a queue of its own, and every change goes to all of them.

use std::sync::{Arc, Weak};

use bytes::Bytes;
use ndn_channel::{Core, CoreFuture, Epoch, Found, LocalCore, Parties, Standing};
use ndn_data_client::Queue;
use ndn_notice::Changed;
use ndn_object::VersionName;
use ndn_packet::Name;
use ndn_policy::{PolicyId, Signer};
use ndn_refusal::Refused;
use parking_lot::Mutex;
use tokio::sync::watch;

use crate::unasked::Unasked;

/// A reader's own queue of changes. At first everything has changed.
pub struct Changes {
    queue: Arc<Mutex<Queue>>,
    ticks: watch::Receiver<u64>,
}

impl Changes {
    /// What changed since the last call.
    pub fn take(&self) -> Changed {
        self.queue.lock().take()
    }

    /// Ticks after a change is in the queue, and when a policy moved.
    pub fn ticks(&self) -> watch::Receiver<u64> {
        self.ticks.clone()
    }
}

/// Gives each change to every reader.
pub(crate) struct Feed {
    core: Arc<LocalCore>,
    unasked: Unasked,
    readers: Mutex<Vec<Weak<Mutex<Queue>>>>,
    ticks: watch::Sender<u64>,
}

impl Feed {
    pub(crate) fn new(core: Arc<LocalCore>, unasked: Unasked) -> Arc<Feed> {
        Arc::new(Feed {
            core,
            unasked,
            readers: Mutex::default(),
            ticks: watch::Sender::new(0),
        })
    }

    pub(crate) fn local(&self) -> &Arc<LocalCore> {
        &self.core
    }

    pub(crate) fn changes(&self) -> Changes {
        let queue = Arc::<Mutex<Queue>>::default();
        self.readers.lock().push(Arc::downgrade(&queue));
        Changes {
            queue,
            ticks: self.ticks(),
        }
    }

    /// Ticks after each turn.
    pub(crate) fn ticks(&self) -> watch::Receiver<u64> {
        self.ticks.subscribe()
    }

    /// The data core with a queue of its own.
    pub(crate) fn core(&self) -> Arc<FeedCore> {
        Arc::new(FeedCore {
            core: Arc::clone(&self.core),
            unasked: self.unasked.clone(),
            changes: self.changes(),
        })
    }

    /// Give on what changed, then tick.
    pub(crate) fn turn(&self) {
        let changed = self.core.take_changed();
        if changed != Changed::These(Vec::new()) {
            self.readers.lock().retain(|r| {
                let Some(queue) = r.upgrade() else {
                    return false;
                };
                queue.lock().add(&changed);
                true
            });
        }
        self.ticks.send_modify(|n| *n += 1);
    }

    /// Give on what changes, for ever.
    pub(crate) async fn run(self: Arc<Self>) {
        let mut moved = self.core.moved();
        loop {
            moved.borrow_and_update();
            self.turn();
            if moved.changed().await.is_err() {
                return;
            }
        }
    }
}

/// The data core for one [`Channels`](ndn_channel::Channels): [`LocalCore`] but for the queue
/// of changes, which is its own.
pub struct FeedCore {
    core: Arc<LocalCore>,
    unasked: Unasked,
    changes: Changes,
}

impl Core for FeedCore {
    fn epoch_of(&self, p: &PolicyId) -> Epoch {
        self.core.epoch_of(p)
    }
    fn moved(&self) -> watch::Receiver<u64> {
        self.changes.ticks()
    }
    fn parties<'a>(&'a self, p: &'a PolicyId) -> CoreFuture<'a, Result<(Parties, u64), Refused>> {
        self.core.parties(p)
    }
    fn me(&self) -> Result<Signer, Refused> {
        self.core.me()
    }
    fn stands(&self, s: &Signer) -> Result<u64, Refused> {
        self.core.stands(s)
    }
    fn authenticate<'a>(
        &'a self,
        wire: &'a Bytes,
        carried: &'a [Bytes],
    ) -> CoreFuture<'a, Result<Signer, Refused>> {
        self.core.authenticate(wire, carried)
    }
    fn chain(&self) -> Vec<Bytes> {
        self.core.chain()
    }
    fn may_read<'a>(&'a self, p: &'a PolicyId) -> CoreFuture<'a, Result<(), Refused>> {
        self.core.may_read(p)
    }
    fn take_changed(&self) -> Changed {
        self.changes.take()
    }
    fn objects<'a>(
        &'a self,
        p: &'a PolicyId,
        of: Option<&'a [Name]>,
    ) -> CoreFuture<'a, Result<Option<Found>, Refused>> {
        self.core.objects(p, of)
    }
    fn together<'a>(
        &'a self,
        p: &'a PolicyId,
        oids: &'a [Name],
    ) -> CoreFuture<'a, Result<Option<Standing>, Refused>> {
        self.core.together(p, oids)
    }
    fn value<'a>(
        &'a self,
        p: &'a PolicyId,
        v: &'a VersionName,
        fetch: bool,
    ) -> CoreFuture<'a, Result<Bytes, Refused>> {
        Box::pin(async move {
            let value = self.core.value(p, v, fetch).await?;
            self.unasked.read(p, v);
            Ok(value)
        })
    }
}

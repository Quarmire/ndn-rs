//! What the dispatcher's tests are made of: a fake [`AttachAuth`] with a mutable grant table and
//! a log of what was asked, a fake [`HolderSpaces`] over a real [`Node`], an app that speaks the
//! records over a loopback link, and the rig that joins them.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use ndn_foundation_types::Name;
use parking_lot::Mutex;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;

use super::auth::{AppGrant, AttachAuth, AuthError, HolderSpaces, KnownBy, OfferRequest, Right};
use super::extra::ExtraBlock;
use super::holder::Dispatcher;
use super::limits::DispatcherLimits;
use super::link::{AttachLink, LinkLost, Peer};
use super::test_kit::{Loopback, pair_with};
use super::wire::{self, Opened, Record};
use crate::error::{HeapError, IntroRefused};
use crate::host::NodeHandle;
use crate::node::Node;
use crate::node::tests::{Dev, boot, cfg, public, solo, space};
use crate::space::{Heap, HeldHeap};
use crate::test_kit::n;

/// How long a test waits for a record before it fails.
pub(crate) const PATIENCE: Duration = Duration::from_secs(20);

/// The peer an app of this name is on a link.
pub(crate) fn peer_of(app: &str) -> Peer {
    Peer {
        uid: 1000,
        pid: 4242,
        claimed: app.to_owned(),
        flatpak: None,
    }
}

/// A grant of `app` over `spaces`, as of `generation`.
pub(crate) fn grant_of(app: &str, spaces: &[(Name, Right)], generation: u64) -> AppGrant {
    AppGrant {
        app: app.to_owned(),
        known_by: KnownBy::Claimed,
        spaces: spaces.to_vec(),
        prefixes: vec![],
        witness: false,
        generation,
    }
}

// -- The grant table ---------------------------------------------------------------------------

/// A grant table the test edits, and the log of what the dispatcher asked of it.
pub(crate) struct Auth {
    table: Mutex<HashMap<String, Vec<(Name, Right)>>>,
    /// The rights on name prefixes of each app ([`Auth::set_prefixes`]).
    prefixes: Mutex<HashMap<String, Vec<(Name, Right)>>>,
    snapshots: Mutex<HashMap<String, Arc<AppGrant>>>,
    generation: watch::Sender<u64>,
    /// Every `asked(peer, space, right)`, in order.
    pub(crate) asked: Mutex<Vec<(String, Name, Right)>>,
    /// Every `own(peer, space)` that was recorded.
    pub(crate) owned: Mutex<Vec<(String, Name)>>,
    /// What the next `own` answers, when it is not `Ok`.
    pub(crate) own_fails: Mutex<Option<AuthError>>,
    /// How many times `grant` was read.
    pub(crate) grant_reads: AtomicUsize,
    /// What `may_make` answers, when it is not `Ok`.
    pub(crate) make_fails: Mutex<Option<AuthError>>,
    frozen: Mutex<Option<Arc<AppGrant>>>,
    /// The apps whose grant says `witness` (set before `set`).
    pub(crate) witnessed: Mutex<std::collections::HashSet<String>>,
}

impl Auth {
    pub(crate) fn new() -> Arc<Auth> {
        Arc::new(Auth {
            table: Mutex::new(HashMap::new()),
            snapshots: Mutex::new(HashMap::new()),
            prefixes: Mutex::new(HashMap::new()),
            generation: watch::Sender::new(1),
            asked: Mutex::new(Vec::new()),
            owned: Mutex::new(Vec::new()),
            own_fails: Mutex::new(None),
            grant_reads: AtomicUsize::new(0),
            make_fails: Mutex::new(None),
            frozen: Mutex::new(None),
            witnessed: Mutex::new(std::collections::HashSet::new()),
        })
    }

    /// Let `app` do `spaces`: the whole table moves to a new generation.
    pub(crate) fn set(&self, app: &str, spaces: &[(Name, Right)]) {
        let mut table = self.table.lock();
        table.insert(app.to_owned(), spaces.to_vec());
        let generation = *self.generation.borrow() + 1;
        let mut snaps = self.snapshots.lock();
        snaps.clear();
        for (app, spaces) in table.iter() {
            let mut grant = grant_of(app, spaces, generation);
            grant.witness = self.witnessed.lock().contains(app);
            grant.prefixes = self.prefixes.lock().get(app).cloned().unwrap_or_default();
            snaps.insert(app.clone(), Arc::new(grant));
        }
        drop(snaps);
        drop(table);
        self.generation.send_replace(generation);
    }

    /// Give `app` the rights on name prefixes `prefixes`, then [`set`](Self::set) its spaces.
    pub(crate) fn set_prefixes(
        &self,
        app: &str,
        prefixes: &[(Name, Right)],
        spaces: &[(Name, Right)],
    ) {
        self.prefixes
            .lock()
            .insert(app.to_owned(), prefixes.to_vec());
        self.set(app, spaces);
    }

    /// The grant table's snapshot of `app` now.
    pub(crate) fn snapshot_of(&self, app: &str) -> Arc<AppGrant> {
        self.snapshots
            .lock()
            .get(app)
            .cloned()
            .expect("the app has a grant")
    }

    /// Answer every `grant` with `grant` (an older read that raced), or with the table again.
    pub(crate) fn freeze(&self, grant: Option<Arc<AppGrant>>) {
        *self.frozen.lock() = grant;
    }

    pub(crate) fn asked_of(&self, app: &str) -> Vec<(Name, Right)> {
        self.asked
            .lock()
            .iter()
            .filter(|(a, ..)| a == app)
            .map(|(_, s, r)| (s.clone(), *r))
            .collect()
    }
}

impl AttachAuth for Auth {
    fn grant(&self, peer: &Peer) -> Arc<AppGrant> {
        self.grant_reads.fetch_add(1, Ordering::SeqCst);
        if let Some(frozen) = self.frozen.lock().clone() {
            return frozen;
        }
        let generation = *self.generation.borrow();
        let mut snaps = self.snapshots.lock();
        snaps
            .entry(peer.claimed.clone())
            .or_insert_with(|| Arc::new(grant_of(&peer.claimed, &[], generation)))
            .clone()
    }

    fn may_make(&self, _peer: &Peer) -> Result<(), AuthError> {
        match self.make_fails.lock().clone() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    fn own(&self, peer: &Peer, space: &Name) -> Result<(), AuthError> {
        if let Some(e) = self.own_fails.lock().take() {
            return Err(e);
        }
        self.owned
            .lock()
            .push((peer.claimed.clone(), space.clone()));
        let mut spaces = self
            .table
            .lock()
            .get(&peer.claimed)
            .cloned()
            .unwrap_or_default();
        spaces.retain(|(s, _)| s != space);
        spaces.push((space.clone(), Right::Own));
        self.set(&peer.claimed, &spaces);
        Ok(())
    }

    fn asked(&self, peer: &Peer, space: &Name, right: Right) {
        self.asked
            .lock()
            .push((peer.claimed.clone(), space.clone(), right));
    }

    fn changes(&self) -> watch::Receiver<u64> {
        self.generation.subscribe()
    }
}

// -- The spaces --------------------------------------------------------------------------------

/// A [`HolderSpaces`] over a real node that counts its calls, and can hold `create` back.
pub(crate) struct Spaces {
    handle: NodeHandle,
    /// The node that makes spaces (`create`), when the test owns one.
    maker: Option<Arc<Node>>,
    /// Calls of `node()`: every way the dispatcher reaches a space goes through it.
    pub(crate) node_calls: AtomicUsize,
    pub(crate) creates: AtomicUsize,
    pub(crate) joins: AtomicUsize,
    pub(crate) invites: AtomicUsize,
    /// `create` takes a permit before it makes the space, when set.
    pub(crate) gate: Mutex<Option<Arc<Semaphore>>>,
    made: AtomicU64,
    /// Codes `join` accepts, and the space each opens. A join uses its code up.
    pub(crate) codes: Mutex<HashMap<String, Name>>,
    /// Codes a join used up: a join with one is refused as `IntroRefused::Used`.
    pub(crate) used: Mutex<HashSet<String>>,
    /// Every offer `invite` was given.
    pub(crate) offers: Mutex<Vec<OfferRequest>>,
    /// `create` fails with `HeapError::Local` with this text, when set.
    pub(crate) local_text: Mutex<Option<String>>,
}

impl Spaces {
    pub(crate) fn new(handle: NodeHandle, maker: Option<Arc<Node>>) -> Arc<Spaces> {
        Arc::new(Spaces {
            handle,
            maker,
            node_calls: AtomicUsize::new(0),
            creates: AtomicUsize::new(0),
            joins: AtomicUsize::new(0),
            invites: AtomicUsize::new(0),
            gate: Mutex::new(None),
            made: AtomicU64::new(0),
            codes: Mutex::new(HashMap::new()),
            used: Mutex::new(HashSet::new()),
            offers: Mutex::new(Vec::new()),
            local_text: Mutex::new(None),
        })
    }

    /// Every call that reached the node or made, joined or invited.
    pub(crate) fn calls(&self) -> usize {
        self.node_calls.load(Ordering::SeqCst)
            + self.creates.load(Ordering::SeqCst)
            + self.joins.load(Ordering::SeqCst)
            + self.invites.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl HolderSpaces for Spaces {
    fn node(&self) -> NodeHandle {
        self.node_calls.fetch_add(1, Ordering::SeqCst);
        self.handle.clone()
    }

    async fn create(&self, _sharing: u8) -> Result<HeldHeap, HeapError> {
        self.creates.fetch_add(1, Ordering::SeqCst);
        let gate = self.gate.lock().clone();
        if let Some(gate) = gate {
            gate.acquire().await.expect("the gate stays open").forget();
        }
        if let Some(reason) = self.local_text.lock().clone() {
            return Err(HeapError::Local { reason });
        }
        let Some(maker) = &self.maker else {
            return Err(HeapError::Local {
                reason: "this test's holder makes no spaces".into(),
            });
        };
        let k = self.made.fetch_add(1, Ordering::SeqCst);
        let name = n(&format!("/alice/32=data/made{k}"));
        maker.create(&name, public()).await.map(|heap| heap.held())
    }

    async fn invite(&self, space: &HeldHeap, offer: OfferRequest) -> Result<String, HeapError> {
        self.invites.fetch_add(1, Ordering::SeqCst);
        self.offers.lock().push(offer);
        let code = format!("code-for-{}", space.name());
        self.codes.lock().insert(code.clone(), space.name().clone());
        Ok(code)
    }

    async fn join(&self, code: &str) -> Result<HeldHeap, HeapError> {
        self.joins.fetch_add(1, Ordering::SeqCst);
        let space = self.codes.lock().remove(code);
        match space {
            Some(space) => {
                self.used.lock().insert(code.to_owned());
                self.handle.open_held(&space).await
            }
            None if self.used.lock().contains(code) => Err(HeapError::Introduction {
                code: IntroRefused::Used,
                why: "the offer was used by someone else: ask the inviter for a new code".into(),
            }),
            None => Err(HeapError::BadRequest {
                why: format!("{code} is no invitation here: ask for a new one"),
            }),
        }
    }
}

// -- The app -----------------------------------------------------------------------------------

/// The app's end of a link: it sends records and reads what the holder says.
pub(crate) struct App {
    pub(crate) link: Loopback,
    inbox: tokio::sync::Mutex<VecDeque<Opened>>,
    next: AtomicU64,
}

impl App {
    pub(crate) fn new(link: Loopback) -> App {
        App {
            link,
            inbox: tokio::sync::Mutex::new(VecDeque::new()),
            next: AtomicU64::new(1),
        }
    }

    /// A request id not used before on this link.
    pub(crate) fn req(&self) -> u64 {
        self.next.fetch_add(1, Ordering::SeqCst)
    }

    pub(crate) async fn send(&self, record: Record) {
        let octets = record.encode().expect("a record the test builds encodes");
        self.link.send(octets).await.expect("the link is up");
    }

    pub(crate) async fn send_with_blob(&self, record: Record, blob: Bytes) {
        let octets = record.encode().expect("a record the test builds encodes");
        self.link
            .send_with_blob(octets, blob)
            .await
            .expect("the link is up");
    }

    /// The next record the holder sent, with its blob.
    pub(crate) async fn recv_opened(&self) -> Opened {
        if let Some(opened) = self.inbox.lock().await.pop_front() {
            return opened;
        }
        self.read().await
    }

    async fn read(&self) -> Opened {
        loop {
            let received = tokio::time::timeout(PATIENCE, self.link.recv())
                .await
                .expect("the holder says something in time")
                .expect("the link is up");
            if let Some(opened) = wire::open(received).expect("the holder speaks the codec") {
                return opened;
            }
        }
    }

    pub(crate) async fn recv(&self) -> Record {
        self.recv_opened().await.record
    }

    /// The next record that answers `req`; the others wait for [`Self::recv`]. A `QUESTION` or a
    /// `CHAN_STATE_ASK` is the holder's own request: its id is from the holder's side of the
    /// numbering, so it never answers one of the app's, whatever its number.
    pub(crate) async fn answer_of(&self, req: u64) -> Opened {
        let answers = |o: &Opened| {
            !matches!(o.record, Record::Question(_) | Record::ChanStateAsk(_))
                && o.record.req() == Some(req)
        };
        loop {
            {
                let mut inbox = self.inbox.lock().await;
                if let Some(at) = inbox.iter().position(answers) {
                    return inbox.remove(at).expect("the position is in the inbox");
                }
            }
            let opened = self.read().await;
            self.inbox.lock().await.push_back(opened);
        }
    }

    /// Records the holder sent that are there now (a short wait for the last to arrive).
    pub(crate) async fn pending(&self) -> Vec<Opened> {
        let mut out: Vec<Opened> = self.inbox.lock().await.drain(..).collect();
        while let Ok(received) =
            tokio::time::timeout(Duration::from_millis(100), self.link.recv()).await
        {
            let received = received.expect("the link is up");
            if let Some(opened) = wire::open(received).expect("the holder speaks the codec") {
                out.push(opened);
            }
        }
        out
    }

    /// Send `record` (it names its request) and return the record that answers it.
    pub(crate) async fn call(&self, record: Record) -> Record {
        let req = record.req().expect("a request names its id");
        self.send(record).await;
        self.answer_of(req).await.record
    }
}

// -- The rig -----------------------------------------------------------------------------------

/// One connection of an app: its end of the link and the task that runs the dispatcher on it.
pub(crate) struct Attached {
    pub(crate) app: App,
    pub(crate) run: Option<JoinHandle<LinkLost>>,
}

impl Attached {
    /// The loss `run` ended with.
    pub(crate) async fn lost(&mut self) -> LinkLost {
        let run = self.run.take().expect("run is awaited once");
        tokio::time::timeout(PATIENCE, run)
            .await
            .expect("the dispatcher ends the connection in time")
            .expect("the dispatcher does not panic")
    }

    pub(crate) fn finished(&self) -> bool {
        self.run.as_ref().is_none_or(JoinHandle::is_finished)
    }
}

/// A holder over a real node: a dispatcher, the grant table and the fake spaces.
pub(crate) struct Rig {
    pub(crate) dispatcher: Arc<Dispatcher>,
    pub(crate) auth: Arc<Auth>,
    pub(crate) spaces: Arc<Spaces>,
}

impl Rig {
    /// A holder over `handle`, `maker` making the spaces a `create` asks for, and `limits`.
    pub(crate) fn over(
        handle: NodeHandle,
        maker: Option<Arc<Node>>,
        limits: DispatcherLimits,
    ) -> Rig {
        let auth = Auth::new();
        let spaces = Spaces::new(handle, maker);
        let dispatcher = Arc::new(Dispatcher::new(
            Arc::clone(&spaces) as Arc<dyn HolderSpaces>,
            Arc::clone(&auth) as Arc<dyn AttachAuth>,
            limits,
        ));
        Rig {
            dispatcher,
            auth,
            spaces,
        }
    }

    /// `app` connects: the dispatcher runs on the holder's end of a new link.
    pub(crate) fn attach(&self, app: &str) -> Attached {
        self.attach_with(app, None)
    }

    /// `app` connects, and the dispatcher serves the records of `extra` on its link.
    pub(crate) fn attach_with(&self, app: &str, extra: Option<ExtraBlock>) -> Attached {
        let host = peer_of("the-holder");
        let (holder_end, app_end) = pair_with(peer_of(app), host);
        let dispatcher = Arc::clone(&self.dispatcher);
        let link: Arc<dyn AttachLink> = Arc::new(holder_end);
        let run = tokio::spawn(async move { dispatcher.run(link, extra).await });
        Attached {
            app: App::new(app_end),
            run: Some(run),
        }
    }
}

/// A solo node (the device `/alice/laptop`) with the public space [`space`] made, and a holder
/// over it with `limits`.
pub(crate) struct Bed {
    pub(crate) dev: Dev,
    pub(crate) node: Arc<Node>,
    pub(crate) heap: Heap,
    pub(crate) rig: Rig,
}

impl Bed {
    pub(crate) async fn with(limits: DispatcherLimits) -> Bed {
        Bed::on(solo().await, limits).await
    }

    pub(crate) async fn on(dev: Dev, limits: DispatcherLimits) -> Bed {
        let (node, _) = boot(&dev, cfg()).await;
        let node = Arc::new(node);
        let heap = node.create(&space(), public()).await.unwrap();
        let rig = Rig::over(node.handle(), Some(Arc::clone(&node)), limits);
        Bed {
            dev,
            node,
            heap,
            rig,
        }
    }

    pub(crate) async fn new() -> Bed {
        Bed::with(DispatcherLimits::default()).await
    }
}

// -- Waiting -----------------------------------------------------------------------------------

/// Poll `f` until it holds, or fail with `what`.
pub(crate) async fn eventually(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..400 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("not within 10 s: {what}");
}

/// Wait until `prefix` can be served at `heap`: a prefix freed by the app's `UNSERVE` is free as
/// soon as the holder has read the record.
pub(crate) async fn prefix_frees_up(heap: &Heap, prefix: &str) {
    for _ in 0..400 {
        if heap
            .serve(n(prefix), |_q: crate::query::Query| async {
                crate::query::Reply::Pass
            })
            .await
            .is_ok()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("not within 10 s: {prefix} is free");
}

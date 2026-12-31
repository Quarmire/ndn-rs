//! The node: one device's layer (spec §10).
//!
//! [`Node::start`] makes a device's heap layer: its identity checks, the
//! flusher, the judge, the network half ([`Net`]), and every space the store
//! holds, restored. [`NodeInner`] is what the network half asks questions of
//! (`take`, `missing`, `served`, …) and what a [`Heap`] reaches its device through; each space is a
//! [`SpaceInner`] (one log behind one lock, its publisher, its watchers).
//!
//! **Start**, in this order, so nothing the store holds is published before
//! it is durable and nothing is judged by an older rule than the contexts
//! held now: the identity checks; every held space (`space/<S>`) opened
//! ([`Log::open`]); the judge told what each lists and restored; the held
//! entries of persons whose context revokes something judged again by the
//! durable rule (a key revoked while the device was off); one flush for all
//! spaces; then the serving registration and the sync groups, each joined at
//! its head, with the recovery of own entries a crash may have left with
//! peers.
//!
//! **Close.** [`Node::close`] refuses new puts, drains each publisher,
//! flushes, writes `reserve/<S> = (head, clean)` for every space, flushes, and
//! stops. [`Node::shutdown`], which `Drop` calls, stops at once and leaves
//! the reservation above the head: the next start is unclean and says so in
//! a signed gap statement.

use std::collections::BTreeMap;
#[cfg(feature = "attach")]
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(feature = "attach")]
use std::sync::atomic::{AtomicU8, AtomicUsize};
use std::sync::{Arc, Weak};
use std::time::Duration;

use bytes::Bytes;
use ndn_app::{Connection, ServeGuard};
use ndn_foundation_types::Name;
use ndn_packet::Data;
use ndn_security::confidentiality::RecipientKey;
use ndn_security::{SecurityManager, Signer, Validator};
use ndn_sync::{DataStore, StoreOp, SvsConfig};
use parking_lot::{Mutex, RwLock};

use crate::chan::hub::{Chan, ChanPort};
use crate::error::{HeapError, Refusal, Timestamp};
use crate::fold::Readers;
use crate::host::NodeHandle;
use crate::log::{Alert, Blob, Change, Log, Outcome, Params, Want};
use crate::reserve::{Flusher, Publisher};
use crate::revocation::{self, CutBound, CutProposal, Suspicion};
use crate::rt::{self, Tasks};
use crate::seal::{self, GrantRefusal, Keys};
use crate::serve;
use crate::space::{
    Follower, GRANTEES_PER_PERSON, Heap, HeldHeap, Share, SpaceInner, check_audience,
};
use crate::store::{Kind, OWNER_RULE};
use crate::sync::{HostRef, Net, NetEnd, Taken};
use crate::trust::{Adopter, Adoption, Judge, Judged, TipCut, Verified};
use crate::wire::{
    EpochId, GrantAsk, device_of, is_device_name, is_namespace, log_name, parse_log_name,
    parse_seal_key_name, parse_seal_prefix, parse_space_name,
};

#[cfg(test)]
#[path = "node_tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[path = "close_tests.rs"]
mod close_tests;

#[cfg(test)]
#[path = "mesh_tests.rs"]
mod mesh_tests;

// -- What a host gives -------------------------------------------------------------

/// The device's wall clock, for the times it writes.
pub type Clock = Arc<dyn Fn() -> Timestamp + Send + Sync>;

/// The two faces a node runs on: one for Interest and Data, one for the sync
/// group's Sync Interests. They MUST be two connections (two faces on the forwarder, two
/// sockets to a daemon): each is read by its own task, and one connection read by two
/// tasks hands every packet to one of them, so the node's session Interests and Data reach
/// the sync driver and the other way round. The spaces may still sync over one, while a
/// channel's session is never set up (`get` waits for ever); `ndn-heap` opens two
/// (`Node::connect` and `ForwarderClient::connect`).
pub struct Transport {
    /// The connection fetches and serving use.
    pub node: ndn_app::Node,
    /// The connection the sync groups use.
    pub sync: Arc<dyn Connection>,
}

/// What tunes a node.
#[derive(Clone)]
pub struct Config {
    /// State Vector Sync settings for every group the node joins.
    pub svs: SvsConfig,
    /// The device's wall clock.
    pub clock: Clock,
    /// Interest lifetime of every fetch.
    pub lifetime: Duration,
    /// How long a removal looks for entries of the removed person's devices
    /// that were heard of and are not held yet, so that its cut binds them.
    pub first_look: Duration,
    /// How often an owner device looks at the devices it granted epoch keys to, for one
    /// whose certificate lapsed by this node's clock (spec §6.5), and at once when it starts.
    /// A lapse moves no counter, so only looking finds it.
    pub lapse_sweep: Duration,
    /// The most asks of one device the node has in flight at once, whatever space or value
    /// they are for: a device's window starts at 16, follows what it answers and is at most
    /// this and half of [`Self::in_flight`].
    pub window: usize,
    /// How many asks the whole node has in flight at once, by kind: the wanted entries and
    /// pieces take at most three quarters, probes of a counter at most an eighth, and a
    /// grant pull or seal key what is left; at least [`Self::window`].
    pub in_flight: usize,
    /// How long a restarting device waits for the first group vector before
    /// it fetches its own entries from its peers.
    pub settle: Duration,
    /// How many seqs one durable reservation covers.
    pub reserve_block: u64,
    /// How many changes a watcher may leave unread before it is told it
    /// lagged; at least 1.
    pub watch_queue: usize,
    /// How many bytes of values a feed of every head (`GetOptions::heads`) holds read ahead
    /// when the heads of a path change: it reads the heads in rank order until the next would
    /// pass this (the first is always read) and reads on as its reader takes them, so a path
    /// with many large heads is never held whole at once.
    pub heads_read: u64,
    /// Devices the host names as places that keep copies of the space's entries and pieces (a
    /// repo follower, a NAS), asked for held copies (`<H>/32=held/…`) after the heard
    /// members that vouch, within the same eight asks in all (spec §7.4); and for the
    /// certificates an entry's judgement waits for (§9.1). A holder buys availability only:
    /// what it gives is verified as if the writer had, a certificate is held unverified until
    /// a walk vouches for it, it raises no head, and it is never asked for a key. This device
    /// is skipped. Empty by default.
    pub holders: Vec<Name>,
    /// What the host does so that persons a space lists can be judged
    /// (adopting their trust contexts for the data layer alone).
    pub adopter: Option<Arc<dyn Adopter>>,
    /// What tunes the node's channels: the checkpoint period and the window it states.
    pub channel: crate::chan::config::ChannelConfig,
}

impl Config {
    /// Defaults: SVS's reference timing, the system clock, 4 s Interests, a
    /// 4 s first look, windows of at most 128 asks per device and 256 asks in
    /// flight per node, a 1 s settle, reservations of 1,024 seqs, 4,096
    /// changes a watcher may leave unread, no adopter.
    pub fn new() -> Config {
        Config {
            svs: SvsConfig::default(),
            clock: Arc::new(|| {
                let since = web_time::SystemTime::now()
                    .duration_since(web_time::UNIX_EPOCH)
                    .unwrap_or_default();
                Timestamp(since.as_millis() as u64)
            }),
            lifetime: Duration::from_secs(4),
            first_look: Duration::from_secs(4),
            lapse_sweep: Duration::from_secs(60),
            window: 128,
            in_flight: 256,
            settle: Duration::from_secs(1),
            reserve_block: 1024,
            watch_queue: 4096,
            heads_read: crate::wire::PAYLOAD_MAX,
            holders: Vec::new(),
            adopter: None,
            channel: crate::chan::config::ChannelConfig::default(),
        }
    }
}

impl Default for Config {
    fn default() -> Config {
        Config::new()
    }
}

// -- The node ----------------------------------------------------------------------

/// A device's heap layer.
///
/// It dereferences to its [`NodeHandle`], the surface `ndn-invite` uses
/// (see [`crate::host`]); the handle is the same node, cheap to
/// clone, and does not stop it when dropped.
pub struct Node {
    pub(crate) inner: Arc<NodeInner>,
    host: NodeHandle,
}

/// What a node is made of; shared by its handles, its tasks and its network
/// half.
pub(crate) struct NodeInner {
    me: Weak<NodeInner>,
    pub(crate) device: Name,
    pub(crate) ns: Name,
    pub(crate) signer: Arc<dyn Signer>,
    /// The key store the device was started with.
    pub(crate) keys: Arc<SecurityManager>,
    /// The connection fetches and serving go over.
    pub(crate) conn: Arc<dyn Connection>,
    recipient: RecipientKey,
    pub(crate) judge: Arc<Judge>,
    pub(crate) store: Arc<dyn DataStore>,
    /// The keys marked suspected, for every space's log.
    pub(crate) suspicion: Arc<Suspicion>,
    pub(crate) flusher: Arc<Flusher>,
    pub(crate) config: Config,
    /// The network half; `None` once stopped (the cycle through its host
    /// ends there).
    net: RwLock<Option<Arc<Net>>>,
    pub(crate) spaces: RwLock<BTreeMap<Name, Arc<SpaceInner>>>,
    /// Creating, opening, following and leaving one at a time.
    opening: tokio::sync::Mutex<()>,
    seal_packet: Bytes,
    pub(crate) signatures: AtomicU64,
    stopped: AtomicBool,
    serving: Mutex<Option<ServeGuard>>,
    /// The tasks of the node itself: adoption, lapse and store-failure watching, one per
    /// Interest answered, a space's recovery of its own entries, and each space's publisher.
    /// The network half's are its own ([`NodeInner::net_end`]), the judge's and the flusher's
    /// theirs.
    pub(crate) tasks: Arc<Tasks>,
    /// What waits for the network half to have ended: taken by [`NodeInner::ended`].
    net_end: Mutex<Option<NetEnd>>,
    /// What the node keeps of channels: its channels as a sender, its sessions as a receiver
    /// ([`crate::chan`]).
    pub(crate) chan: Chan,
    /// What the node keeps of queries: the prefixes it serves and the state of both halves of
    /// the signed path ([`crate::query`]).
    pub(crate) query: crate::query::QueryNode,
    /// The cell of each space a [`Heap`] handle was made on, by name (weak: a handle owns its
    /// cell): what a demotion swaps to the holder it hands over to (feature `attach`).
    #[cfg(feature = "attach")]
    pub(crate) cells: Mutex<HashMap<Name, Weak<crate::space::SpaceCell>>>,
    /// The prefixes handles of this node serve, each with where it is registered: what a
    /// demotion registers at the holder it hands over to (feature `attach`).
    #[cfg(feature = "attach")]
    pub(crate) leases: Mutex<Vec<Weak<crate::attach::serve::Lease>>>,
    /// The store's gate: released when the node hands over (feature `attach`).
    #[cfg(feature = "attach")]
    pub(crate) gate: Arc<crate::store_gate::StoreGate>,
    /// Where a demotion stands: 0 none, 1 under way, 2 done, 3 failed inside for good (the
    /// handover task panicked: the node is half handed over, the process restarts) (feature
    /// `attach`).
    #[cfg(feature = "attach")]
    pub(crate) demotion: AtomicU8,
    /// A test makes the handover's task panic.
    #[cfg(all(test, feature = "attach"))]
    pub(crate) fail_handover: std::sync::atomic::AtomicBool,
    /// The attached node a finished demotion keeps for the caller that asks again, when the
    /// caller that began it went away (feature `attach`).
    #[cfg(feature = "attach")]
    pub(crate) demoted: Mutex<Option<crate::attach::node::AttachedNode>>,
    /// Attached apps' connections a dispatcher is serving on this node now (feature `attach`).
    #[cfg(feature = "attach")]
    pub(crate) links: AtomicUsize,
}

/// What the store says of a space opened before: a member (1) or a carrier
/// (2).
const MEMBER: u8 = 1;
const CARRIER: u8 = 2;

/// What the judge says now of entries it was asked about again.
#[derive(Default)]
struct Rejudged {
    /// Entries it refuses: device, seq, why.
    refused: Vec<(Name, u64, Refusal)>,
    /// Each device it accepts entries of, and whether it stands as an owner
    /// device ([`crate::trust::owner_capable`]).
    standing: BTreeMap<Name, bool>,
    /// Each key it accepts entries of, and the tip its revocation's cut names for the space
    /// (`None`: it names none, or the key is not revoked): the log judges what it holds of the
    /// key by it.
    tips: BTreeMap<Name, Option<TipCut>>,
}

impl Node {
    /// Start the heap layer of `device` (e.g. `/alice/laptop`): sign with the
    /// key `keys` holds for it, keep its X25519 recipient secret with `keys`
    /// too (made on the first start), verify with `validator`, keep what it
    /// holds in `store` and pick up what an earlier run stored there, serve
    /// `device`'s prefix, and rejoin every space it held. Its namespace is that
    /// of the trust context governing its name in `validator`'s keyring; a
    /// device no held context covers does not start.
    pub async fn start(
        transport: Transport,
        device: Name,
        keys: Arc<SecurityManager>,
        validator: Arc<Validator>,
        store: Arc<dyn DataStore>,
        config: Config,
    ) -> Result<Node, HeapError> {
        let identity = keys
            .signing_identity_for(&device)
            .map_err(|e| HeapError::local(format!("no key to sign as {device}: {e}")))?;
        if device_of(&identity.key).as_ref() != Some(&device) {
            return Err(HeapError::local(format!(
                "the key that signs for {device} is {}, which is not {device}'s own key; give \
                 the device a key named {device}/KEY/<id>",
                identity.key
            )));
        }
        if !is_device_name(&device) {
            return Err(HeapError::local(format!(
                "{device} has a keyword or digest component; a device name is plain components \
                 (<namespace>/<role>/<device>), so the layer's names after it (32=log, 32=seal) \
                 say where it ends"
            )));
        }
        let ns = validator.keyring().context_for(&device).namespace().clone();
        if ns.is_empty() {
            return Err(HeapError::local(format!(
                "no trust context covers {device}: the validator holds none whose namespace is \
                 a prefix of it, so nothing says which namespace the device writes for; adopt \
                 its namespace's trust context (enroll the device) and start it again"
            )));
        }
        if !is_namespace(&ns) {
            return Err(HeapError::local(format!(
                "{device} lies in the trust context of {ns}, whose namespace has a keyword, \
                 digest or sequence-number component, which a space name \
                 <namespace>/32=data/<name> cannot carry; enroll the device in a namespace of \
                 plain components"
            )));
        }
        let recipient = seal::recipient_key(&keys, &device).map_err(HeapError::local)?;
        let seal_packet = seal::seal_key_packet(&device, &recipient.public(), &*identity.signer)
            .map_err(HeapError::local)?;
        // The node reaches its store through a gate, so that a demotion can let the store go
        // while the handles that outlive it keep the (stopped) node.
        #[cfg(feature = "attach")]
        let (store, gate) = crate::store_gate::StoreGate::wrap(store);

        let flusher = Flusher::spawn(Arc::clone(&store));
        let (judge, adoptions) = Judge::new(
            Arc::clone(&validator),
            Arc::clone(&store),
            config.adopter.clone(),
        );
        let conn = transport.node.connection();
        let suspicion = Suspicion::open(Arc::clone(&store));
        judge.watch_suspicion(&suspicion);
        let inner = Arc::new_cyclic(|me| NodeInner {
            me: me.clone(),
            device: device.clone(),
            ns,
            signer: identity.signer,
            keys,
            conn: Arc::clone(&conn),
            recipient,
            judge,
            suspicion,
            store,
            flusher,
            config,
            net: RwLock::new(None),
            spaces: RwLock::new(BTreeMap::new()),
            opening: tokio::sync::Mutex::new(()),
            seal_packet,
            signatures: AtomicU64::new(0),
            stopped: AtomicBool::new(false),
            serving: Mutex::new(None),
            tasks: Tasks::new(),
            net_end: Mutex::new(None),
            chan: Chan::new(),
            query: Default::default(),
            #[cfg(feature = "attach")]
            gate,
            #[cfg(feature = "attach")]
            cells: Mutex::new(HashMap::new()),
            #[cfg(feature = "attach")]
            leases: Mutex::new(Vec::new()),
            #[cfg(feature = "attach")]
            demotion: AtomicU8::new(0),
            #[cfg(all(test, feature = "attach"))]
            fail_handover: std::sync::atomic::AtomicBool::new(false),
            #[cfg(feature = "attach")]
            demoted: Mutex::new(None),
            #[cfg(feature = "attach")]
            links: AtomicUsize::new(0),
        });
        let node = Node {
            inner: Arc::clone(&inner),
            host: NodeHandle::of(Arc::clone(&inner)),
        };
        let net = Net::start(
            Arc::clone(&inner) as HostRef,
            inner.config.clone(),
            conn,
            transport.sync,
        );
        // The network half asks the node, once it is whole, for the answers to channel asks.
        let _ = net
            .shared
            .chan
            .set(Arc::downgrade(&inner) as Weak<dyn ChanPort>);
        *inner.net_end.lock() = Some(net.end());
        *inner.net.write() = Some(net);
        // From here a failure drops `node`, which stops what was started.
        let held = inner.restore().await?;
        inner
            .tasks
            .spawn(NodeInner::adoption_task(Arc::downgrade(&inner), adoptions));
        inner
            .tasks
            .spawn(NodeInner::lapse_task(Arc::downgrade(&inner)));
        inner
            .tasks
            .spawn(NodeInner::chan_task(Arc::downgrade(&inner)));
        inner.tasks.spawn(NodeInner::failure_task(
            Arc::downgrade(&inner),
            Arc::clone(&inner.flusher),
        ));
        // An Interest is answered as one of the node's tasks, counted when it arrives: the
        // node is reached from inside the task, which a stopped node never starts, so no
        // answer holds the node once `close` has seen the tasks end.
        let (serving, tasks) = (Arc::downgrade(&inner), Arc::clone(&inner.tasks));
        let guard = transport
            .node
            .serve(device.clone(), move |interest, responder| {
                let serving = serving.clone();
                tasks.track(async move {
                    let net = serving.upgrade().and_then(|inner| inner.net());
                    if let Some(net) = net {
                        serve::answer(net, interest, responder).await;
                    }
                })
            })
            .await
            .map_err(|e| HeapError::local(format!("cannot serve {device}: {e}")))?;
        *inner.serving.lock() = Some(guard);
        for joined in futures::future::join_all(
            held.into_iter()
                .map(|(log, follower)| inner.join(log, follower)),
        )
        .await
        {
            joined?;
        }
        Ok(node)
    }

    /// Make the space `space` (`<O>/32=data/…`, `O` this device's namespace):
    /// sign its creation, the initial additions and, unless the space is
    /// public, its first epoch. Returns after the flush that covers them.
    /// Another namespace's device is [`HeapError::NotOwner`], next step
    /// `UseOwnerDevice`.
    pub async fn create(&self, space: &Name, share: Share) -> Result<Heap, HeapError> {
        let inner = &self.inner;
        let _opening = inner.opening.lock().await;
        if parse_space_name(space).is_some_and(|parsed| parsed.owner != inner.ns) {
            return Err(HeapError::NotOwner {
                space: space.clone(),
            });
        }
        if inner.spaces.read().contains_key(space) {
            return Err(HeapError::BadRequest {
                why: format!("{space} is open here already: create makes a space once"),
            });
        }
        if let Readers::Persons(readers) = &share.readers {
            let listed: std::collections::BTreeSet<&Name> =
                readers.iter().chain(std::iter::once(&inner.ns)).collect();
            check_audience(listed.len())?;
        }
        let attached = inner.hold(space, false).await?;
        let held = HeldHeap::new(Arc::clone(&attached), Arc::clone(inner));
        match attached.sign_creation(inner, &share).await {
            Ok(()) => Ok(Heap::of(held)),
            Err(e) => {
                inner.leave_locked(space).await;
                Err(e)
            }
        }
    }

    /// Join a space made elsewhere. Idempotent; a node's start opens every
    /// space it held.
    pub async fn open(&self, space: &Name) -> Result<Heap, HeapError> {
        self.inner.open_space(space).await.map(Heap::of)
    }

    /// The space `space`, if this node has it open as a member.
    pub fn space(&self, space: &Name) -> Option<Heap> {
        self.inner.member_space(space).map(Heap::of)
    }

    /// The spaces this node has open as a member, by name.
    pub fn spaces(&self) -> Vec<Name> {
        self.inner.member_spaces()
    }

    /// Carry `space`: join it, verify and store what it holds and serve it,
    /// publishing no vector entry and needing no read key.
    pub async fn follow(&self, space: &Name) -> Result<Follower, HeapError> {
        let inner = &self.inner;
        let _opening = inner.opening.lock().await;
        Ok(Follower {
            space: inner.hold(space, true).await?,
            node: Arc::clone(inner),
        })
    }

    /// Wait for a flush covering everything written so far; the store's
    /// failure once it failed.
    pub async fn flush(&self) -> Result<(), HeapError> {
        Ok(self.inner.flusher.flush().await?)
    }

    /// Stop cleanly: refuse new puts, drain the publishers, flush, record
    /// each space's head as a clean close, flush, end the live channels the
    /// node sends on (each tells its receivers with an `END` frame on its
    /// stream, best effort, for at most half a second), stop. The next start
    /// has no hole and says nothing.
    ///
    /// It returns when every task of the node has ended (the recovery of a
    /// space's own entries, the fetches, the announcements, the answers, the
    /// adoptions, the flusher), each dropped, and with them the node's hold on
    /// its store: a store that is a directory (fjall) opens again at once, in
    /// this process, with no wait. What a caller still holds of the node (a
    /// [`Heap`], a [`Follower`], a [`NodeHandle`] it kept) keeps the node and so
    /// the store: drop them first.
    pub async fn close(self) {
        self.inner.close_clean().await;
    }

    /// Stop at once, without waiting: every task is told to end and does at
    /// its next poll, and [`Self::close`] is what returns once they have.
    /// Whatever the flusher had not made durable is not; the
    /// reservation stays above the head, so the next start is unclean (a
    /// hole and a gap statement).
    pub fn shutdown(&self) {
        self.inner.shutdown();
    }

    /// The device's name.
    pub fn name(&self) -> &Name {
        &self.inner.device
    }

    /// The device's namespace: that of the trust context governing its name,
    /// whose spaces it owns and whose sync groups it joins.
    pub fn namespace(&self) -> &Name {
        &self.inner.ns
    }

    /// The key this device signs with.
    pub fn writer(&self) -> &Name {
        self.inner.signer.key_name()
    }

    /// Signatures this node has made (entries and grants).
    pub fn signatures(&self) -> u64 {
        self.inner.signatures.load(Ordering::Relaxed)
    }

    /// Entries this node holds, copies of others' and its own, in every
    /// space.
    pub fn held(&self) -> u64 {
        self.inner
            .with_logs(|logs| logs.iter().map(|log| log.held_count()).sum())
    }

    /// The cut this node can vouch for if `key` is revoked now (spec §9),
    /// over every space it holds.
    pub fn revocation_cut(&self, key: &Name, bound: &CutBound) -> Result<CutProposal, HeapError> {
        self.inner.with_logs(|logs| {
            revocation::revocation_cut(logs, &self.inner.judge, &self.inner.suspicion, key, bound)
        })
    }

    /// Mark `key` suspected since `since`: no new entry of it is taken, no epoch key is
    /// granted to it, and an owner device of a sealed space it reads owes the space a new
    /// epoch (spec §9.8). Refused past `SUSPECTS_PER_PERSON` (16) marked keys of the key's
    /// person, this node's own marks of equivocating keys and the host's alike: lift some
    /// first ([`Self::unsuspect`]). Refused for a key no person's context governs (its
    /// person would be `/`, the ambient context's namespace): adopt the person's trust
    /// context first. Marking a marked key again only moves its `since`.
    pub fn suspect(&self, key: &Name, since: Timestamp) -> Result<(), HeapError> {
        let key = revocation::key_of(key)?;
        let device = device_of(&key).expect("key_of names a device's key");
        let person = self.inner.person_of(&device);
        if person.is_empty() {
            return Err(HeapError::BadRequest {
                why: format!(
                    "{key} is governed by no person's trust context here (only the ambient \
                     one), so its mark has no person to count against: adopt the trust context \
                     of the person whose device it is, then suspect the key"
                ),
            });
        }
        self.inner.suspicion.mark(&key, &person, since)?;
        for space in self.inner.sorted() {
            space.settle(&self.inner);
        }
        Ok(())
    }

    /// Lift the mark of `key`. Whether there was one.
    pub fn unsuspect(&self, key: &Name) -> bool {
        self.inner.suspicion.lift(key)
    }

    /// Since when `key` is marked suspected here.
    pub fn suspected(&self, key: &Name) -> Option<Timestamp> {
        self.inner.suspicion.since(key)
    }

    /// The entries `key` signed that this node holds refused because its
    /// revocation does not accept them, each by its full name.
    pub fn refused_by_revocation(&self, key: &Name) -> Vec<Name> {
        self.inner
            .with_logs(|logs| revocation::refused_by_revocation(logs, key))
    }

    /// A handle to this node that a task or an [`Extension`](crate::host::Extension)
    /// can keep: the same surface as the node's own host methods
    /// ([`crate::host`]), cheap to clone, and not stopping the node when
    /// dropped. Once the node stops it answers [`HeapError::Local`].
    pub fn handle(&self) -> NodeHandle {
        self.host.clone()
    }
}

impl std::ops::Deref for Node {
    type Target = NodeHandle;

    fn deref(&self) -> &NodeHandle {
        &self.host
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.inner.shutdown();
    }
}

// -- Inside ------------------------------------------------------------------------

impl NodeInner {
    pub(crate) fn arc(&self) -> Arc<NodeInner> {
        self.me
            .upgrade()
            .expect("the node is alive while it is used")
    }

    pub(crate) fn device(&self) -> &Name {
        &self.device
    }

    pub(crate) fn now(&self) -> u64 {
        (self.config.clock)().0
    }

    pub(crate) fn net(&self) -> Option<Arc<Net>> {
        self.net.read().clone()
    }

    /// This device's X25519 recipient key.
    pub(crate) fn recipient(&self) -> &RecipientKey {
        &self.recipient
    }

    /// [`NodeHandle::open_held`].
    pub(crate) async fn open_space(self: &Arc<Self>, space: &Name) -> Result<HeldHeap, HeapError> {
        let _opening = self.opening.lock().await;
        Ok(HeldHeap::new(
            self.hold(space, false).await?,
            Arc::clone(self),
        ))
    }

    /// [`NodeHandle::space_held`].
    pub(crate) fn member_space(self: &Arc<Self>, space: &Name) -> Option<HeldHeap> {
        let held = self.spaces.read().get(space).cloned()?;
        (!held.follower).then(|| HeldHeap::new(held, Arc::clone(self)))
    }

    /// [`Node::spaces`].
    pub(crate) fn member_spaces(&self) -> Vec<Name> {
        let spaces = self.sorted();
        let members = spaces.iter().filter(|s| !s.follower);
        members.map(|s| s.name.clone()).collect()
    }

    pub(crate) fn nudge(&self, space: &Name) {
        if let Some(net) = self.net() {
            net.nudge(space);
        }
    }

    pub(crate) fn space_of(&self, space: &Name) -> Option<Arc<SpaceInner>> {
        self.spaces.read().get(space).cloned()
    }

    /// Every open space, by name: the order logs are locked in together.
    fn sorted(&self) -> Vec<Arc<SpaceInner>> {
        self.spaces.read().values().cloned().collect()
    }

    fn with_logs<R>(&self, f: impl FnOnce(&[&Log]) -> R) -> R {
        let spaces = self.sorted();
        let guards: Vec<_> = spaces.iter().map(|s| s.log.lock()).collect();
        let logs: Vec<&Log> = guards.iter().map(|g| &**g).collect();
        f(&logs)
    }

    /// The person of a device: the namespace of the context that governs it.
    pub(crate) fn person_of(&self, device: &Name) -> Name {
        let keyring = self.judge.validator.keyring();
        keyring
            .unheld_personal_namespace(device)
            .unwrap_or_else(|| keyring.context_for(device).namespace().clone())
    }

    /// [`Node::close`]'s body, for a caller that holds the node by its `Arc` (a demotion closes the
    /// node and goes on): refuse new puts, drain the publishers, flush, write each space's clean
    /// close, flush, end the channels the node sends on, stop, and wait for every task.
    pub(crate) async fn close_clean(self: &Arc<Self>) {
        let inner = self;
        let spaces: Vec<Arc<SpaceInner>> = inner.spaces.read().values().cloned().collect();
        for space in &spaces {
            space.closing.store(true, Ordering::Relaxed);
        }
        futures::future::join_all(spaces.iter().map(|s| s.publisher.drain())).await;
        if let Err(e) = inner.flusher.flush().await {
            tracing::warn!("the store did not make everything durable before close: {e}");
        }
        // A space that started unclean and has signed nothing since still has
        // seqs above its head an earlier run may have shown: its reservation
        // stays above them (the next start is unclean again), or a clean
        // record would let the next entry reuse one.
        let closing = spaces.iter().filter_map(|space| {
            let log = space.log.lock();
            let head = log.head();
            (log.next_seq() == head + 1).then(|| {
                let reservation = Arc::clone(&log.reservation);
                async move { reservation.close_clean(head).await }
            })
        });
        for result in futures::future::join_all(closing).await {
            if let Err(e) = result {
                tracing::warn!("a space was not closed cleanly: {e}");
            }
        }
        // The channels this device sends on end with an `END` each, written before the tasks
        // that write them are stopped (best effort, bounded: a stuck stream does not hold close).
        inner.chan_end_all().await;
        inner.shutdown();
        inner.ended().await;
    }

    /// Whether the node was stopped (`close`, `shutdown`, a drop, a demotion).
    #[cfg(feature = "attach")]
    pub(crate) fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    pub(crate) fn shutdown(&self) {
        if self.stopped.swap(true, Ordering::SeqCst) {
            return;
        }
        self.tasks.stop();
        self.chan_stop();
        self.judge.stop();
        self.flusher.stop();
        if let Some(net) = self.net.write().take() {
            net.shutdown();
        }
        self.serving.lock().take();
        let spaces: Vec<_> = std::mem::take(&mut *self.spaces.write())
            .into_values()
            .collect();
        for space in spaces {
            // An admission under way ends before the node is stopped.
            drop(space.log.lock());
            space.close_watchers();
        }
    }

    /// Wait until every task of the node has ended, once [`Self::shutdown`] has been called: the
    /// network half's (and the sync driver), the node's own, the judge's and the flusher's.
    /// Each is dropped by then, so none holds the node or its store.
    async fn ended(&self) {
        let net = self.net_end.lock().take();
        if let Some(net) = net {
            net.ended().await;
        }
        self.tasks.ended().await;
        self.judge.ended().await;
        self.flusher.ended().await;
    }

    // -- Opening ----------------------------------------------------------------

    /// The log of `space` from the store, with the judge told what it lists.
    /// A space the store holds entries of, written before the current owner
    /// rule (the one recorded at `rule/<S>`), is marked stale: [`Self::migrate`]
    /// judges it again once.
    fn open_log(&self, space: &Name) -> Result<Log, HeapError> {
        let mut log = Log::open(
            Params {
                space: space.clone(),
                device: self.device.clone(),
                person: self.ns.clone(),
                owner_capable: self.judge.owner_capable(self.signer.key_name(), space),
                suspicion: Arc::clone(&self.suspicion),
                signer: Arc::clone(&self.signer),
                keys: Keys::new(self.recipient.clone()),
                block: self.config.reserve_block,
            },
            Arc::clone(&self.store),
            Arc::clone(&self.flusher),
        )?;
        if self.store.get(&Kind::RULE.of(space)).as_deref() != Some(&[OWNER_RULE][..]) {
            if log.has_history() {
                log.rule_stale = true;
            } else {
                self.record_rule(space);
            }
        }
        self.judge.note(space, &SpaceInner::listing(&log));
        Ok(log)
    }

    /// The space is judged by the current owner rule: say so in the store.
    pub(crate) fn record_rule(&self, space: &Name) {
        self.store
            .insert(Kind::RULE.of(space), Bytes::copy_from_slice(&[OWNER_RULE]));
        self.flusher.note_write();
    }

    /// A space stored under an older owner rule (spec §9.9) is judged once by
    /// the current one: every entry held of the owner's devices is judged
    /// again, which withdraws what a guest or node device of the owner signed
    /// (its Members and Epoch entries leave the fold, its writes the register)
    /// and records each device's standing. An owner device of a sealed space
    /// then signs a fresh epoch before the rule is recorded (the stale
    /// device may hold keys: [`SpaceInner::settle`]); any other records it at
    /// once.
    async fn migrate(&self, log: &mut Log, follower: bool) {
        if !log.rule_stale {
            return;
        }
        let owner = log.fold.owner().clone();
        let names = log.held_names(&owner);
        let judged = self.rejudged(&log.space, names).await;
        self.apply_rejudged(log, judged);
        if follower || !log.sealed() || log.owner_only().is_err() {
            log.rule_stale = false;
            self.record_rule(&log.space);
        }
    }

    /// `space` as a member or a carrier, with `opening` held: the one held
    /// already, or one opened, recorded in the store (a restart restores it)
    /// and joined.
    async fn hold(
        self: &Arc<Self>,
        space: &Name,
        follower: bool,
    ) -> Result<Arc<SpaceInner>, HeapError> {
        // A node a failed demotion left half handed over is never served again.
        #[cfg(feature = "attach")]
        self.half_handed_over()?;
        if let Some(held) = self.space_of(space) {
            let why = if held.follower == follower {
                return Ok(held);
            } else if follower {
                format!("{space} is open here as a member: a member carries it already")
            } else {
                format!(
                    "{space} is followed here as a carrier, which reads and writes nothing; \
                     close the follower before opening the space"
                )
            };
            return Err(HeapError::BadRequest { why });
        }
        if self.stopped.load(Ordering::Relaxed) {
            return Err(HeapError::local("the node is stopped"));
        }
        let mut log = self.open_log(space)?;
        self.migrate(&mut log, follower).await;
        self.store.insert(
            Kind::SPACE.of(space),
            Bytes::copy_from_slice(&[if follower { CARRIER } else { MEMBER }]),
        );
        self.flusher.note_write();
        self.join(log, follower).await
    }

    /// Join the group of an opened space at its head and take it into the
    /// node; with peers known, wait for them to show what they hold of this
    /// device before anything is signed.
    async fn join(
        self: &Arc<Self>,
        log: Log,
        follower: bool,
    ) -> Result<Arc<SpaceInner>, HeapError> {
        let unclean = log.unclean();
        let net = self
            .net()
            .ok_or_else(|| HeapError::local("the node is stopped"))?;
        let space = log.space.clone();
        let counter = if follower { 0 } else { log.head() };
        let group = net.join(&space, counter).await?;
        let publisher = Publisher::spawn(&self.tasks, Arc::clone(&self.flusher), group.sink());
        let inner = Arc::new(SpaceInner::new(
            log,
            publisher,
            Arc::clone(&group),
            follower,
        ));
        self.spaces.write().insert(space, Arc::clone(&inner));
        self.chan.wake();
        if !follower {
            // Peers known (an admitted entry of another device is held): wait
            // for their vector, and for the entries it shows of this device,
            // before the first publication. Clean or not: an old image closed
            // cleanly looks complete, and the peers hold what it signed since.
            // The wait ends on the first vector and on the own entries
            // fetched (or asked for in vain); `settle` is only the longest it
            // waits for a vector, liveness and not a rule. Otherwise nothing
            // is waited for; what peers heard later hold of this device's is
            // still fetched and handed to the log.
            let peers = inner.log.lock().has_peers();
            if peers {
                // The fetching goes on in the group when the wait ends: a
                // start never waits for a network without bound.
                let bound = self.config.settle + self.config.lifetime * 3;
                let _ = rt::timeout(bound, group.recover(self.config.settle)).await;
            } else if unclean {
                let group = Arc::clone(&group);
                let settle = self.config.settle;
                self.tasks.spawn(async move {
                    group.recover(settle).await;
                });
            }
        }
        inner.seed_owed(self);
        inner.settle(self);
        Ok(inner)
    }

    /// Every space the store holds: opened, judged, flushed. Joined by the
    /// caller once the node serves.
    async fn restore(self: &Arc<Self>) -> Result<Vec<(Log, bool)>, HeapError> {
        let mut held = Vec::new();
        for (space, mode) in Kind::SPACE.named(&*self.store) {
            if parse_space_name(&space).is_none() {
                tracing::warn!(%space, "a record of a space that is no space name is ignored");
                continue;
            }
            held.push((self.open_log(&space)?, mode.first() == Some(&CARRIER)));
        }
        self.judge.restore().await;
        // A key revoked while the device was off: what it signed is judged
        // again by the contexts held now.
        let revoking: Vec<Name> = self
            .judge
            .validator
            .keyring()
            .contexts()
            .iter()
            .filter(|ctx| !ctx.revocations().is_empty())
            .map(|ctx| ctx.namespace().clone())
            .collect();
        for (log, follower) in &mut held {
            let names: Vec<Name> = revoking
                .iter()
                .flat_map(|person| log.held_names(person))
                .collect();
            let judged = self.rejudged(&log.space, names).await;
            self.apply_rejudged(log, judged);
            self.migrate(log, *follower).await;
        }
        // What the store holds may be only in the operating system's
        // buffers: it is durable before any of it is published.
        self.flusher.flush().await.map_err(|e| {
            HeapError::local(format!(
                "the store did not make what it holds durable ({e}); {} publishes only what is \
                 on disk, so it does not start: check the disk or filesystem the store is on, \
                 and start it again",
                self.device
            ))
        })?;
        Ok(held)
    }

    /// Stop carrying or holding `space`: left, forgotten, and not restored.
    pub(crate) async fn leave(&self, space: &Name) {
        let _opening = self.opening.lock().await;
        self.leave_locked(space).await;
    }

    async fn leave_locked(&self, space: &Name) {
        let held = self.spaces.write().remove(space);
        if let Some(net) = self.net() {
            net.leave(space).await;
        }
        self.store.remove(&Kind::SPACE.of(space));
        self.flusher.note_write();
        if let Some(held) = held {
            held.closing.store(true, Ordering::Relaxed);
            held.close_watchers();
        }
    }

    // -- What the judge says later ----------------------------------------------

    /// What the judge says now of the entries named, by the durable rule: the
    /// refusals (device, seq, why), and for each device it accepts entries
    /// of, whether it stands as an owner device. Entries it cannot decide yet,
    /// and a lapse (this node's clock alone says it), are left as they are.
    async fn rejudged(&self, space: &Name, names: Vec<Name>) -> Rejudged {
        let mut out = Rejudged::default();
        for name in names {
            let Some(log_name) = parse_log_name(&name) else {
                continue;
            };
            let Some(wire) = self.store.get(&name) else {
                continue;
            };
            let Ok(data) = Data::decode(wire) else {
                continue;
            };
            match self.judge.validate(&data, space).await {
                Judged::Refused(why) if !matches!(why, Refusal::Lapsed { .. }) => {
                    out.refused.push((log_name.device, log_name.seq, why));
                }
                Judged::Valid(v) => {
                    out.standing.insert(log_name.device, v.owner_capable);
                    out.tips.insert(v.key, v.tip);
                }
                _ => {}
            }
        }
        out
    }

    /// Apply what [`Self::rejudged`] says to a log not yet joined (at start).
    fn apply_rejudged(&self, log: &mut Log, judged: Rejudged) {
        let fx = log.cut_tips(judged.tips.into_iter().collect());
        if fx.membership {
            self.judge.note(&log.space, &SpaceInner::listing(log));
        }
        for (device, seq, why) in judged.refused {
            let fx = log.withdraw(&device, seq, why);
            if fx.membership {
                self.judge.note(&log.space, &SpaceInner::listing(log));
            }
        }
        for (device, capable) in judged.standing {
            let fx = log.restand(&device, capable);
            if fx.membership {
                self.judge.note(&log.space, &SpaceInner::listing(log));
            }
        }
    }

    /// The second packets kept at the names given (evidence of a device that signed two) that
    /// the judge accepts: the bytes, the packet and who signed it.
    async fn accepted_seconds(
        &self,
        space: &Name,
        names: Vec<Name>,
    ) -> Vec<(Bytes, Data, Verified)> {
        let mut out = Vec::new();
        for name in names {
            let Some(wire) = self.store.get(&Kind::EQUIVOCAL.of(&name)) else {
                continue;
            };
            let Ok(data) = Data::decode(wire.clone()) else {
                continue;
            };
            if let Judged::Valid(v) = self.judge.validate(&data, space).await {
                out.push((wire, data, v));
            }
        }
        out
    }

    /// The entries named that the judge now accepts: device and seq.
    async fn accepted(&self, space: &Name, names: Vec<Name>) -> Vec<(Name, u64)> {
        let mut out = Vec::new();
        for name in names {
            let Some(log_name) = parse_log_name(&name) else {
                continue;
            };
            let Some(wire) = self.store.get(&name) else {
                continue;
            };
            let Ok(data) = Data::decode(wire) else {
                continue;
            };
            if matches!(self.judge.validate(&data, space).await, Judged::Valid(_)) {
                out.push((log_name.device, log_name.seq));
            }
        }
        out
    }

    /// Judge the held entries of `persons` again in `spaces`, withdraw what is
    /// refused now, and read the standing of each device again (an owner
    /// device, or not: spec §9.9), this device's own included.
    async fn rejudge(self: &Arc<Self>, spaces: Vec<Name>, persons: &[Name]) {
        for space in spaces {
            let Some(held) = self.space_of(&space) else {
                continue;
            };
            let routed = {
                let mut log = held.log.lock();
                let capable = self.judge.owner_capable(self.signer.key_name(), &space);
                let fx = log.restand(&self.device, capable);
                held.route(self, &log, fx, true)
            };
            held.finish(self, routed);
            let names: Vec<Name> = {
                let log = held.log.lock();
                persons.iter().flat_map(|p| log.held_names(p)).collect()
            };
            let judged = self.rejudged(&space, names).await;
            // The tips the cuts name, before what is refused: the held entries off a tip's chain
            // are withdrawn as the chain says.
            if !judged.tips.is_empty() {
                let routed = {
                    let mut log = held.log.lock();
                    let fx = log.cut_tips(judged.tips.into_iter().collect());
                    held.route(self, &log, fx, true)
                };
                held.finish(self, routed);
            }
            for (device, seq, why) in judged.refused {
                let routed = {
                    let mut log = held.log.lock();
                    let fx = log.withdraw(&device, seq, why);
                    held.route(self, &log, fx, true)
                };
                held.finish(self, routed);
            }
            for (device, capable) in judged.standing {
                let routed = {
                    let mut log = held.log.lock();
                    let fx = log.restand(&device, capable);
                    held.route(self, &log, fx, true)
                };
                held.finish(self, routed);
            }
            // What a re-admission lets in again: the entries held refused by a cut that the
            // judge now accepts (the owner named their bytes), taken back as when another copy
            // of them verifies.
            let refused: Vec<Name> = {
                let log = held.log.lock();
                persons.iter().flat_map(|p| log.refused_names(p)).collect()
            };
            for (device, seq) in self.accepted(&space, refused).await {
                let routed = {
                    let mut log = held.log.lock();
                    let fx = log.reinstate(&device, seq);
                    held.route(self, &log, fx, true)
                };
                held.finish(self, routed);
            }
            // What is refused still may have a second packet kept at its name (the judge refuses
            // the packet that was heard first, a thief's, and accepts the one heard second): that
            // one takes the name.
            let refused: Vec<Name> = {
                let log = held.log.lock();
                persons.iter().flat_map(|p| log.refused_names(p)).collect()
            };
            for (wire, data, verified) in self.accepted_seconds(&space, refused).await {
                let routed = {
                    let mut log = held.log.lock();
                    let (_, fx) = log.promote(&wire, &data, &verified, self.now());
                    held.route(self, &log, fx, true)
                };
                held.finish(self, routed);
            }
            held.settle(self);
        }
    }

    async fn on_adoption(self: &Arc<Self>, event: Adoption) {
        match event {
            Adoption::Context(ctx) => {
                self.suspicion
                    .lift_revoked(revocation::revoked_by(&self.judge));
                let spaces = self.spaces.read().keys().cloned().collect();
                self.rejudge(spaces, std::slice::from_ref(ctx.namespace()))
                    .await;
            }
            Adoption::Person {
                person,
                spaces,
                refuses,
            } => {
                let persons = if refuses {
                    std::slice::from_ref(&person)
                } else {
                    &[]
                };
                self.rejudge(spaces, persons).await;
            }
        }
    }

    async fn adoption_task(
        node: Weak<NodeInner>,
        mut events: tokio::sync::mpsc::UnboundedReceiver<Adoption>,
    ) {
        while let Some(event) = events.recv().await {
            let Some(inner) = node.upgrade() else { break };
            if inner.stopped.load(Ordering::Relaxed) {
                break;
            }
            // A trust context adopted may revoke a key a channel's receiver or sender stands
            // by: the channels judge again at once.
            inner.chan.wake();
            inner.on_adoption(event).await;
        }
    }

    /// Every `Config.lapse_sweep`, and at once: each space this node holds looks for grantees
    /// whose certificates lapsed ([`SpaceInner::sweep_lapsed`]) and owes the epoch they owe.
    async fn lapse_task(node: Weak<NodeInner>) {
        let mut pause = Duration::ZERO;
        loop {
            rt::sleep(pause).await;
            let Some(inner) = node.upgrade() else { return };
            if inner.stopped.load(Ordering::Relaxed) {
                return;
            }
            pause = inner.config.lapse_sweep;
            for space in inner.sorted() {
                space.sweep_lapsed(&inner).await;
                space.settle(&inner);
            }
        }
    }

    async fn failure_task(node: Weak<NodeInner>, flusher: Arc<Flusher>) {
        let Some(why) = flusher.failed().await else {
            return;
        };
        let Some(inner) = node.upgrade() else { return };
        for space in inner.sorted() {
            space.tell(Change::Alert(Alert::StoreFailed {
                why: why.to_string(),
            }));
        }
    }

    // -- What the network half asks -------------------------------------------------

    pub(crate) async fn take(&self, space: &Name, wire: Bytes, probe: bool) -> Taken {
        let refused = |why| Taken::Decided {
            outcome: Outcome::Refused(why),
            blobs: Vec::new(),
        };
        let Some(held) = self.space_of(space) else {
            return refused(Refusal::NotMember);
        };
        let Ok(data) = Data::decode(wire.clone()) else {
            return refused(Refusal::BadSignature);
        };
        let mut tries = 0;
        let verified = loop {
            let generation = self.judge.generation();
            match self.judge.validate(&data, space).await {
                Judged::Valid(_) if self.judge.generation() != generation && tries < 3 => {
                    tries += 1;
                }
                Judged::Valid(v) => break v,
                Judged::Refused(why) => {
                    held.alert_refused_packet(&data, &why);
                    return refused(why);
                }
                Judged::Pending(waiting) => return Taken::Pending(waiting),
            }
        };
        tracing::trace!(target: crate::sync::TIMELINE, "judged");
        let (outcome, blobs, routed) = {
            let mut log = held.log.lock();
            // Judging is async: the node may have stopped meanwhile, and what
            // a stopped node writes is unknown to the log that opens the
            // store next (a restart over the same store).
            if self.stopped.load(Ordering::SeqCst) {
                return Taken::Pending(crate::trust::Waiting::Chain);
            }
            let (outcome, fx) = log.admit(&wire, &data, &verified, self.now(), probe);
            let wrote = !matches!(outcome, Outcome::Duplicate);
            let blobs = fx.blobs.clone();
            (outcome, blobs, held.route(self, &log, fx, wrote))
        };
        tracing::trace!(target: crate::sync::TIMELINE, "admitted");
        held.finish(&self.arc(), routed);
        tracing::trace!(target: crate::sync::TIMELINE, "routed");
        if let Outcome::Refused(why) = &outcome {
            held.alert_refused_packet(&data, why);
        }
        if matches!(
            outcome,
            Outcome::Applied | Outcome::Closed | Outcome::Waiting
        ) {
            // A device an admitted entry vouches for is told its counter.
            self.nudge(space);
        }
        Taken::Decided { outcome, blobs }
    }

    pub(crate) fn missing(&self, space: &Name) -> Vec<Want> {
        self.space_of(space).map_or_else(Vec::new, |s| {
            let log = s.log.lock();
            let mut wants = log.missing();
            wants.extend(log.cut_wants(
                &self.judge.cut_runs(space),
                &self.judge.cut_exact(space),
                &self.judge.cut_tips(space),
            ));
            wants
        })
    }

    pub(crate) fn high(&self, space: &Name, device: &Name) -> u64 {
        self.space_of(space)
            .map_or(0, |s| s.log.lock().high(device))
    }

    pub(crate) fn head(&self, space: &Name) -> u64 {
        self.space_of(space).map_or(0, |s| s.log.lock().head())
    }

    pub(crate) fn note_own_counter(&self, space: &Name, seen: u64) {
        let Some(held) = self.space_of(space) else {
            return;
        };
        let routed = {
            let mut log = held.log.lock();
            let fx = log.note_own_counter(seen);
            held.route(self, &log, fx, false)
        };
        held.finish(&self.arc(), routed);
    }

    pub(crate) fn vouched(&self, space: &Name, device: &Name) -> bool {
        self.space_of(space)
            .is_some_and(|s| s.log.lock().vouches(device))
    }

    pub(crate) fn standing(&self, space: &Name, device: &Name) -> Option<bool> {
        let held = self.space_of(space)?;
        let log = held.log.lock();
        log.vouches(device).then(|| log.held_prefix(device) > 0)
    }

    pub(crate) fn served(&self, space: &Name, device: &Name, seq: u64) -> Option<Bytes> {
        let held = self.space_of(space)?;
        // Whether an own entry may be served is decided under the log's lock:
        // a Members or Epoch entry is recorded as held back by the signing
        // call that stores it, still under that lock, so no Interest can find
        // it stored and not yet held back.
        let log = held.log.lock();
        if *device == self.device && !held.publisher.servable(seq) {
            return None;
        }
        log.served(device, seq)
    }

    pub(crate) fn served_piece(
        &self,
        space: &Name,
        device: &Name,
        seq: u64,
        piece: &Name,
    ) -> Option<Bytes> {
        if !piece.has_prefix(&log_name(device, space, seq)) {
            return None;
        }
        self.served(space, device, seq)?;
        self.store.get(piece)
    }

    /// This device's own seal key packet, for its keyed name `<D>/32=seal/<public key>` or its
    /// keyless one `<D>/32=seal`: an asker that knows the device and not yet its key sends an
    /// Interest for the keyless name with CanBePrefix and takes the packet it is answered with
    /// (a signed Data, so the key is the device's word and not the answerer's). Any other device's
    /// name, and any other key, is answered with nothing.
    pub(crate) fn seal_key_packet(&self, name: &Name) -> Option<Bytes> {
        let own = match parse_seal_key_name(name) {
            Some((device, public)) => device == self.device && public == self.recipient.public(),
            None => parse_seal_prefix(name).is_some_and(|device| device == self.device),
        };
        own.then(|| self.seal_packet.clone())
    }

    pub(crate) fn blobs(&self, space: &Name) -> Vec<Blob> {
        self.space_of(space)
            .map_or_else(Vec::new, |s| s.unassembled())
    }

    /// Whether the gathering of `id`'s pieces takes another turn ([`SpaceInner::still_owed`]).
    pub(crate) fn still_owed(&self, space: &Name, id: &crate::register::EntryId) -> bool {
        self.space_of(space).is_some_and(|s| s.still_owed(id))
    }

    pub(crate) fn held_piece(&self, space: &Name, name: &Name) -> Option<Bytes> {
        self.space_of(space)?;
        self.store.get(name)
    }

    pub(crate) fn keep_pieces(&self, space: &Name, mut ops: Vec<StoreOp>) {
        let Some(held) = self.space_of(space) else {
            return;
        };
        held.drop_forgotten(&*self.store, &mut ops);
        if !ops.is_empty() {
            self.store.apply(ops);
            self.flusher.note_write();
        }
    }

    /// Whether `blob` was recorded whole ([`SpaceInner::assembled`]).
    pub(crate) fn assembled(&self, space: &Name, blob: &Blob) -> bool {
        self.space_of(space)
            .is_some_and(|held| held.assembled(&self.arc(), blob))
    }

    pub(crate) fn owed_keys(&self, space: &Name) -> Vec<EpochId> {
        let Some(held) = self.space_of(space).filter(|s| !s.follower) else {
            return Vec::new();
        };
        let log = held.log.lock();
        if !log.sealed() {
            return Vec::new();
        }
        let fold = &log.fold;
        let in_force = fold.in_force();
        fold.epochs()
            .into_iter()
            .filter(|e| fold.audience(e).contains(&log.person))
            .filter(|e| log.keys.key(space, e).is_none())
            .filter(|e| log.has_closed() || in_force.as_ref() == Some(e))
            .collect()
    }

    pub(crate) fn seal_public(&self) -> [u8; 32] {
        self.recipient.public()
    }

    pub(crate) async fn validate_device_packet(
        &self,
        space: &Name,
        data: &Data,
        device: &Name,
    ) -> Judged {
        self.judge.validate_device_packet(data, device, space).await
    }

    /// [`Self::validate_device_packet`] for the packet of a grant ask: nothing is fetched, and
    /// `chain`, the certificates the ask carries, is held only for the judging
    /// ([`Judge::validate_asker_packet`]).
    pub(crate) async fn validate_asker_packet(
        &self,
        space: &Name,
        data: &Data,
        device: &Name,
        chain: &[Bytes],
    ) -> Judged {
        self.judge
            .validate_asker_packet(data, device, space, chain)
            .await
    }

    /// The certificates of this device's signing key and its issuers, leaf first, as far as
    /// this node's validator holds them: what a grant ask carries ([`Judge::chain_of`]).
    pub(crate) fn signer_chain(&self) -> Vec<Bytes> {
        self.judge.chain_of(self.signer.key_name())
    }

    /// The certificate packet this node answers under `name` for a held copy or for its own
    /// key: one its validator vouches for ([`Judge::held_certificate`]), or one of this
    /// device's own chain ([`Judge::own_certificate`]).
    pub(crate) fn held_certificate(&self, name: &Name) -> Option<Bytes> {
        self.judge
            .held_certificate(name)
            .or_else(|| self.judge.own_certificate(self.signer.key_name(), name))
    }

    /// The certificate the judgement of `wire` waits for and the cache lacks
    /// ([`Judge::missing_certificate`]).
    pub(crate) async fn missing_certificate(&self, space: &Name, wire: &Bytes) -> Option<Name> {
        let data = Data::decode(wire.clone()).ok()?;
        self.judge.missing_certificate(&data, space).await
    }

    /// Hold `cert`, given for the `missing` certificate of `wire`'s judgement, as an unverified
    /// one ([`Judge::take_certificate`]).
    pub(crate) fn take_certificate(
        &self,
        space: &Name,
        wire: &Bytes,
        missing: &Name,
        cert: Bytes,
    ) -> bool {
        let Ok(data) = Data::decode(wire.clone()) else {
            return false;
        };
        self.judge.take_certificate(&data, space, missing, cert)
    }

    pub(crate) fn key_arrived(
        &self,
        space: &Name,
        epoch: &EpochId,
        name: &Name,
        content: Bytes,
    ) -> bool {
        let Some(held) = self.space_of(space) else {
            return false;
        };
        let (taken, routed) = {
            let mut log = held.log.lock();
            let Some(key) = seal::unwrap_key(&log.keys.recipient, name, content) else {
                return false;
            };
            let (taken, fx) = log.key_arrived(epoch.clone(), key);
            (taken, held.route(self, &log, fx, taken))
        };
        held.finish(&self.arc(), routed);
        taken
    }

    pub(crate) fn generation(&self) -> u64 {
        self.judge.generation()
    }

    /// Whether this device may give `asker` (of `asker_key` once its packet is judged) the key
    /// of `epoch` of `space`: [`seal::may_grant`], and one more condition of the node's: where the
    /// asker's namespace declares the role layout (its certificate can lapse), only an owner
    /// device of the sealed space gives a key, so that every key given is tracked by a device
    /// that owes the epoch when it lapses ([`Self::note_grantee`], spec §6.5, stage-7 L7).
    pub(crate) fn may_grant(
        &self,
        space: &Name,
        epoch: &EpochId,
        asker: &Name,
        asker_key: Option<&Name>,
    ) -> Result<(), GrantRefusal> {
        let held = self.space_of(space).ok_or(GrantRefusal::EpochNotNamed)?;
        let person = self.person_of(asker);
        let log = held.log.lock();
        let revoked = asker_key.is_some_and(|k| self.judge.key_revoked(k, space));
        let suspected = asker_key.is_some_and(|k| self.suspicion.since(k).is_some());
        let capable = self.judge.owner_capable(asker_key.unwrap_or(asker), space);
        seal::may_grant(
            &log.fold, &log.keys, space, epoch, &person, capable, revoked, suspected,
        )?;
        let asker_device = asker_key.unwrap_or(asker);
        if log.sealed()
            && (held.follower || !log.tracks_grantees())
            && self.judge.role_layout(asker_device, space)
        {
            return Err(GrantRefusal::GranterNotOwnerDevice);
        }
        // Under the lock: the entry is held back there, in the same stretch
        // that stores it, so no grant can slip in between.
        if epoch.creator == self.device && !held.publisher.servable(epoch.seq) {
            return Err(GrantRefusal::EpochNotNamed);
        }
        Ok(())
    }

    /// Record that this owner device is about to grant an epoch key of `space` to the device
    /// whose key `key` signed the seal key packet of `ask`, so that a lapse of that key owes the
    /// space a new epoch ([`SpaceInner::sweep_lapsed`], spec §6.5). The record is the ask
    /// itself: the packet and the certificate chain it carried, which the sweep judges it
    /// by after a restart, when nothing else holds another person's certificates. Only an
    /// owner device of a sealed space it writes keeps one; for any other it records nothing and
    /// says yes. It is kept **before** the key is given, under the person the key is of, at
    /// most [`GRANTEES_PER_PERSON`] devices of one person a space, so no reader can fill the
    /// room of the others; a grant that would pass that is refused with what to do (the key is
    /// never given untracked). A key already recorded is found by one `get`, and written
    /// again only if the ask differs.
    pub(crate) fn note_grantee(
        &self,
        space: &Name,
        key: &Name,
        ask: &GrantAsk,
    ) -> Result<(), String> {
        let Some(held) = self.space_of(space) else {
            return Ok(());
        };
        if held.follower || !held.log.lock().tracks_grantees() {
            return Ok(());
        }
        let Some(device) = device_of(key) else {
            return Err(format!(
                "{key} is no device's key (<device>/KEY/<id>), so no grant is kept of it: the \
                 asker's device must sign its seal key packet with a key of its own"
            ));
        };
        let person = self.person_of(&device);
        let at = Kind::GRANTED.pair(space, &person, key);
        let record = ask.encode();
        match self.store.get(&at) {
            Some(kept) if kept == record => return Ok(()),
            Some(_) => {}
            None => {
                let kept = self
                    .store
                    .scan_under(&Kind::GRANTED.person(space, &person), GRANTEES_PER_PERSON);
                if kept.len() >= GRANTEES_PER_PERSON {
                    return Err(format!(
                        "this device keeps {GRANTEES_PER_PERSON} devices of {person} it granted keys \
                         of the space to, so that a lapse of one owes a new epoch, and that is as \
                         many as it keeps of one person: the record of a device ends when the \
                         epoch its lapse owes is signed, when {person} no longer reads the space, \
                         or when its key is revoked; ask another device of the space, or ask \
                         again after one of those"
                    ));
                }
            }
        }
        self.store.insert(at, record);
        Ok(())
    }

    pub(crate) fn grant_packet(
        &self,
        space: &Name,
        epoch: &EpochId,
        asker: &Name,
        asker_key: &Name,
        to: &[u8; 32],
        name: &Name,
    ) -> Option<Bytes> {
        self.may_grant(space, epoch, asker, Some(asker_key)).ok()?;
        let held = self.space_of(space)?;
        let key = held.log.lock().keys.key(space, epoch)?.clone();
        let packet = seal::grant_packet(to, &key, name, &*self.signer).ok()?;
        self.signatures.fetch_add(1, Ordering::Relaxed);
        Some(packet)
    }
}

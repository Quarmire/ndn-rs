//! Trust-context updates pushed over each namespace's sync group, beside
//! the periodic refresh ([`crate::refresh`]).
//!
//! The device joins the SVS group of every namespace it holds
//! ([`ndn_identity::context_sync::group_prefix`]:
//! `/<ns>/32=trust-context/32=sync`) at start, and of every namespace it
//! adopts later, as `<group>/<member>` (a name stable across restarts of the
//! device, see [`member_id`]). Each version announced in a group is fetched and
//! adopted by [`ndn_identity::context_sync::run`] under the continuity rule
//! of the refresh — signed by an anchor of the held version, strictly newer,
//! following the versions in between when needed — and kept by
//! [`crate::keep::keep_update`], the code a refresh keeps with:
//! stored, published, and the versions walked through too. A refused version
//! is logged with its reason; the held version stays in force. A namespace
//! forgotten ([`crate::keep::forget`]) has its group left: its tasks, faces,
//! routes and strategy go.
//!
//! **The root device publishes.** Every version this device keeps
//! ([`crate::keep::keep`], whichever way it came: a revocation, a version
//! made on the device, a refresh, a recovery) is handed to
//! [`ContextSync::kept`]. When this device holds the root key of that
//! version ([`ContextStore::holds_root_key`]), it serves the version's
//! signed Data at `<group>/<member>/seg=<version>`
//! ([`ndn_identity::context_sync::group_data`]) and advances its sequence
//! number to the version, announcing it to the group at once. Other members
//! only subscribe.
//!
//! **Routes.** SVS floods Sync Interests to every member, so the group needs
//! a route both ways. Up: the group is routed over the links the
//! namespace itself is routed over (the route a device has toward the root
//! device or a relay), taken when the group is joined and at every change of
//! the routes. A link that is new gets a Sync Interest at once, or within a few
//! seconds of the one for the link before (`ANNOUNCE_EVERY`): whoever is
//! there may hold a version this node lacks, or lack one it holds.
//! Down: each face a Sync Interest of the group arrives on is added to the
//! group's route, so the root device reaches the devices that joined
//! without a route configured toward them; none of them is sent under the name
//! of another ([`SvsConfig::apart`]), or the relay would not see it. Each such
//! face routes both the
//! Sync Interests (`<group>/v=<SVS dialect>`) and the group Data
//! (`<group>`); this node's own sync face routes the Sync Interests only.
//! Were it a nexthop of `<group>`, a neighbour's fetch of `<group>/<member>/
//! seg=N` would be multicast to it alone (the face it came from excluded),
//! go no further, and hold the PIT entry this node's own fetch of the same
//! version is aggregated onto until both time out. The group runs the
//! multicast strategy. A relay between them carries the group only if it
//! runs `context_sync` too; otherwise the devices behind it get updates by
//! refresh. A version whose fetch failed is fetched again while it is newer
//! than the held one ([`ndn_identity::context_sync::Retry`]).
//!
//! **What the group proves.** The group runs [`SvsConfig::wan`]: its Sync
//! Interests are not authenticated, so a member name and sequence number
//! prove nothing. [`ContextSync::verified`] holds, per namespace, only the
//! newest version whose signed Data a member served and that passed the
//! continuity rule ([`ndn_identity::context_sync::VerifiedVersion`]): the
//! only thing that makes a refresh report `behind`, which a recovery
//! ([`crate::admin`]) will not fork from and an enrollment reports.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use bytes::Bytes;
use ndn_app::{AppError, Consumer, EngineAppExt, Producer};
use ndn_cert::report::ContextChange;
use ndn_engine::ForwarderEngine;
use ndn_face::local::{InProcFace, InProcHandle};
use ndn_identity::context_sync::{self as group, ContextFetchError, ContextFetcher};
use ndn_packet::{Data, Interest, NackReason, Name, NameComponent};
use ndn_security::SignedTrustContext;
use ndn_strategy::{ErasedStrategy, MulticastStrategy};
use ndn_sync::{SvsConfig, join_svs_group};
use ndn_transport::{FaceId, FacePersistency};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::keep::keep_update;
use crate::refresh::faces_up;
use crate::{ContextStore, Participant};

const FACE_BUFFER: usize = 256;

/// New links are announced to at most once in this time, all that came in it
/// together at its end: an announcement goes to every face of the group, and a
/// peer that keeps redialling must not have one sent each time.
const ANNOUNCE_EVERY: Duration = Duration::from_secs(3);

/// The cost of a group route toward a member or upstream (multicast sends
/// on every one of them, so it orders nothing).
const MEMBER_COST: u32 = 10;

/// A version this node kept, for the groups task.
struct KeptVersion {
    namespace: Name,
    version: u64,
    /// The signed context Data's wire.
    data: Bytes,
    /// This node's root store holds an anchor key of the version.
    root: bool,
}

/// What the groups task is told.
enum ToGroups {
    /// A version kept: join its namespace's group, and put it there on the
    /// root device.
    Kept(KeptVersion),
    /// A namespace forgotten: leave its group.
    Forgotten(Name),
}

/// The handle [`crate::keep`] hands each kept version to.
pub struct ContextSync {
    store: Arc<dyn ContextStore>,
    kept: mpsc::UnboundedSender<ToGroups>,
    /// The newest version of each namespace verified from its group, and
    /// who served it.
    verified: Verified,
}

/// By namespace: the newest version whose signed Data a member of its sync
/// group served and that passed the continuity rule, and that member.
type Verified = Arc<std::sync::Mutex<HashMap<Name, (u64, Name)>>>;

impl ContextSync {
    /// `ctx` (signed Data `data`) was stored and published: join its
    /// namespace's group if this node has not, and on the root device put
    /// the version into the group.
    pub fn kept(&self, ctx: &SignedTrustContext, data: &Data) {
        let kept = KeptVersion {
            namespace: ctx.namespace().clone(),
            version: ctx.version(),
            data: data.raw().clone(),
            root: self.store.holds_root_key(ctx) || self.store.holds_delegated_admin_key(ctx),
        };
        if self.kept.send(ToGroups::Kept(kept)).is_err() {
            tracing::debug!(
                target: "security",
                namespace = %ctx.namespace(),
                "trust-context sync is stopped; the version is not put into its group"
            );
        }
    }

    /// The newest version of `namespace` verified from its sync group, and
    /// the member that served it: a version this node knows exists — its
    /// signed Data passed the continuity rule from the held version or a
    /// version walked through — whether or not it was adopted.
    pub fn verified(&self, namespace: &Name) -> Option<(u64, Name)> {
        self.verified
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(namespace)
            .cloned()
    }

    /// `namespace` was forgotten ([`crate::keep::forget`]): leave its group
    /// (its tasks end, its routes and strategy go), and forget what was
    /// verified from it.
    pub(crate) fn forgotten(&self, namespace: &Name) {
        self.verified
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(namespace);
        if self
            .kept
            .send(ToGroups::Forgotten(namespace.clone()))
            .is_err()
        {
            tracing::debug!(
                target: "security",
                %namespace,
                "trust-context sync is stopped; no group of the namespace to leave"
            );
        }
    }
}

/// The groups task between start-up (its [`ContextSync`] goes into the
/// [`Participant`]) and [`Groups::spawn`].
pub struct Groups {
    kept: mpsc::UnboundedReceiver<ToGroups>,
    member: NameComponent,
    pub svs: SvsConfig,
    pub retry: group::Retry,
}

/// The handle for the [`Participant`] and the task to spawn once it exists,
/// for a device whose member name in every group is `member` ([`member_id`])
/// and whose contexts `store` keeps.
pub fn prepare(member: NameComponent, store: Arc<dyn ContextStore>) -> (ContextSync, Groups) {
    let (tx, rx) = mpsc::unbounded_channel();
    (
        ContextSync {
            store,
            kept: tx,
            verified: Verified::default(),
        },
        Groups {
            kept: rx,
            member,
            // Routed links, not one LAN: a Sync Interest every ~15 s per
            // group. A new version, and a member joining, are announced at
            // once; the period bounds how soon a lost announcement is
            // repeated.
            // Each Sync Interest is one of its own: the relay learns from it
            // where its sender is, though another member with the same state
            // sent one a moment before.
            svs: SvsConfig {
                apart: true,
                ..SvsConfig::wan()
            },
            retry: group::Retry::default(),
        },
    )
}

/// A device's member name component: stable across restarts (SVS keeps one
/// entry per member name) and distinct per device — FNV-1a (64 bits, lower
/// hex) of the machine's id (else its host name), a zero byte, and the
/// canonical path of the directory the device keeps its keys in.
pub fn member_id(pib_root: &Path) -> NameComponent {
    let machine = [
        "/etc/machine-id",
        "/proc/sys/kernel/hostname",
        "/etc/hostname",
    ]
    .iter()
    .find_map(|p| std::fs::read_to_string(p).ok())
    .unwrap_or_default();
    let pib = std::fs::canonicalize(pib_root).unwrap_or_else(|_| pib_root.to_path_buf());
    // FNV-1a, 64 bits.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let bytes = machine
        .trim()
        .as_bytes()
        .iter()
        .chain(&[0])
        .chain(pib.as_os_str().as_encoded_bytes());
    for b in bytes {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    NameComponent::generic(Bytes::from(format!("{hash:016x}")))
}

impl Groups {
    /// Join the group of every namespace held, then follow the versions
    /// kept, until `cancel`. A namespace this node fetches is joined once its
    /// route has a face ([`faces_up`]), at most one SVS period after start:
    /// joining announces this node to the group at once, and an announcement
    /// sent before the face is up is lost until the next period.
    ///
    /// Every task of the groups (the groups task, each group's server, pump
    /// and follower) runs on `tasks`: cancel, then close and await `tasks`,
    /// and none runs. Each SVS task ([`join_svs_group`] spawns it) is waited
    /// for through its group's outbound pump, which ends only once that SVS
    /// task has dropped its sending half.
    pub fn spawn(self, p: Arc<Participant>, cancel: CancellationToken, tasks: &TaskTracker) {
        tasks.spawn(self.run(p, cancel, tasks.clone()));
    }

    async fn run(mut self, admin: Arc<Participant>, cancel: CancellationToken, tasks: TaskTracker) {
        let mut joined: HashMap<Name, Group> = HashMap::new();
        let (roots, fetched): (Vec<_>, Vec<_>) = admin
            .keyring()
            .contexts()
            .into_iter()
            .partition(|held| {
                admin.store().holds_root_key(held)
                    || admin.store().holds_delegated_admin_key(held)
            });
        // The root device announces the version it holds as its sequence
        // number; the versions it stores are served by it.
        for held in roots {
            let namespace = held.namespace().clone();
            let group = Group::join(
                &admin,
                &self.member,
                &namespace,
                held.version(),
                &self.svs,
                self.retry,
                &cancel,
                &tasks,
            );
            group.serve_stored(admin.store(), &namespace);
            joined.insert(namespace, group);
        }
        let namespaces: Vec<Name> = fetched
            .iter()
            .map(|held| held.namespace().clone())
            .collect();
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            _ = faces_up(admin.engine(), &namespaces, self.svs.sync_interval) => {}
        }
        for namespace in namespaces {
            let group = Group::join(
                &admin,
                &self.member,
                &namespace,
                0,
                &self.svs,
                self.retry,
                &cancel,
                &tasks,
            );
            joined.insert(namespace, group);
        }
        loop {
            let told = tokio::select! {
                biased;
                _ = cancel.cancelled() => return,
                told = self.kept.recv() => match told {
                    Some(told) => told,
                    None => return,
                },
            };
            let kept = match told {
                ToGroups::Kept(kept) => kept,
                ToGroups::Forgotten(namespace) => {
                    if let Some(group) = joined.remove(&namespace) {
                        group.leave(admin.engine());
                    }
                    continue;
                }
            };
            let group = joined.entry(kept.namespace.clone()).or_insert_with(|| {
                Group::join(
                    &admin,
                    &self.member,
                    &kept.namespace,
                    0,
                    &self.svs,
                    self.retry,
                    &cancel,
                    &tasks,
                )
            });
            if kept.root {
                group.put(&kept).await;
            }
        }
    }
}

/// This node's membership in one namespace's group.
struct Group {
    namespace: Name,
    /// `<group>/<member>`.
    node: Name,
    /// The SVS publication channel: each message advances the sequence
    /// number by one and announces it.
    publish: mpsc::Sender<(Name, Option<Bytes>)>,
    /// The sequence number announced: the newest version this node put into
    /// the group.
    seq: u64,
    /// The group Data this node serves, by sequence number (= version).
    served: Arc<RwLock<BTreeMap<u64, Bytes>>>,
    /// `<group>/v=<dialect>`: its Sync Interests.
    sync: Name,
    /// Ends every task of this group, and its faces ([`leave`](Self::leave)).
    cancel: CancellationToken,
}

impl Group {
    /// Leave the group: its tasks and faces end, and its routes and
    /// strategy on `engine` go.
    fn leave(self, engine: &ForwarderEngine) {
        self.cancel.cancel();
        let prefix = group::group_prefix(&self.namespace);
        let fib = engine.fib();
        for routed in [&self.node, &self.sync, &prefix] {
            fib.remove_prefix(routed);
        }
        engine.strategy_table().remove(&prefix);
        tracing::info!(
            target: "security",
            namespace = %self.namespace,
            group = %prefix,
            member = %self.node,
            "left the namespace's trust-context sync group"
        );
    }

    /// Join `namespace`'s group as `<group>/<member>` announcing `seq`,
    /// and subscribe: each version announced by another member is adopted
    /// under the continuity rule and kept as a refreshed one is.
    #[allow(clippy::too_many_arguments)]
    fn join(
        admin: &Arc<Participant>,
        member: &NameComponent,
        namespace: &Name,
        seq: u64,
        svs: &SvsConfig,
        retry: group::Retry,
        cancel: &CancellationToken,
        tasks: &TaskTracker,
    ) -> Self {
        // The group's own: `leave` ends its tasks and faces alone.
        let own = cancel.child_token();
        let cancel = &own;
        let engine = admin.engine();
        let prefix = group::group_prefix(namespace);
        let node = prefix.clone().append_component(member.clone());
        engine.strategy_table().insert(
            &prefix,
            Arc::new(MulticastStrategy::new()) as Arc<dyn ErasedStrategy>,
        );

        // Sync Interests in and out; nothing else (see the module docs).
        let sync = prefix.clone().append_version(svs.dialect.sync_version());
        let (sync_id, sync_face) = local_face(engine, cancel);
        engine.fib().add_nexthop(&sync, sync_id, 0);
        let (serve_id, serve_face) = local_face(engine, cancel);
        engine.fib().add_nexthop(&node, serve_id, 0);
        let served = Arc::new(RwLock::new(BTreeMap::new()));
        serve(
            serve_face,
            node.clone(),
            Arc::clone(&served),
            cancel.clone(),
            tasks,
        );

        let routes = Routes {
            engine: engine.clone(),
            namespace: namespace.clone(),
            group: prefix.clone(),
            sync: sync.clone(),
            own: sync_id,
        };
        let (out_tx, out_rx) = mpsc::channel(FACE_BUFFER);
        let (in_tx, in_rx) = mpsc::channel(FACE_BUFFER);
        let handle = join_svs_group(
            prefix.clone(),
            node.clone(),
            out_tx,
            in_rx,
            SvsConfig {
                local_seq: seq,
                ..svs.clone()
            },
        );
        let publish = handle.tx.clone();
        pump(
            routes,
            handle.announcer(),
            Arc::new(sync_face),
            out_rx,
            in_tx,
            cancel.child_token(),
            tasks,
        );

        let fetcher: Arc<dyn ContextFetcher> = Arc::new(EngineFetcher(tokio::sync::Mutex::new(
            engine.app_consumer(cancel.child_token()),
        )));
        let keeper = Arc::clone(admin);
        let verified = admin.sync().map(|s| Arc::clone(&s.verified));
        let group_namespace = namespace.clone();
        tasks.spawn(group::run(
            handle,
            namespace.clone(),
            fetcher,
            Arc::clone(admin.keyring()),
            move |update| {
                // `keep_update` logs what became of it.
                let _ = keep_update(&keeper, update, ContextChange::Sync);
            },
            move |found: &group::VerifiedVersion| {
                let Some(verified) = &verified else { return };
                let mut verified = verified
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let newest = verified
                    .entry(group_namespace.clone())
                    .or_insert((0, Name::root()));
                if found.version > newest.0 {
                    *newest = (found.version, found.served_by.clone());
                }
            },
            retry,
            cancel.child_token(),
        ));
        tracing::info!(
            target: "security",
            namespace = %namespace,
            group = %prefix,
            member = %node,
            seq,
            "joined the namespace's trust-context sync group"
        );
        Self {
            namespace: namespace.clone(),
            node,
            publish,
            seq,
            served,
            sync,
            cancel: own,
        }
    }

    /// Serve every version of `namespace` `store` keeps.
    fn serve_stored(&self, store: &dyn ContextStore, namespace: &Name) {
        let newest = store
            .stored_contexts()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|stored| stored.read.ok())
            .filter(|(ctx, _)| ctx.namespace() == namespace);
        let stored = store
            .stored_versions(namespace)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|stored| stored.read.ok())
            .chain(newest);
        for (ctx, data) in stored {
            self.serve(ctx.version(), &data);
        }
    }

    fn serve(&self, version: u64, data: &Data) {
        let Some(wire) = group::group_data(&self.node, data) else {
            return;
        };
        self.served
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(version, wire);
    }

    /// Serve `kept` (a version whose anchor key this node holds) and, when
    /// newer than the sequence number announced, advance the sequence
    /// number to it — one publication per step, since SVS advances by one —
    /// so every member fetches it now.
    async fn put(&mut self, kept: &KeptVersion) {
        let data = match Data::decode(kept.data.clone()) {
            Ok(data) => data,
            Err(e) => {
                tracing::warn!(
                    target: "security",
                    namespace = %self.namespace,
                    version = kept.version,
                    error = %e,
                    "a kept trust-context version is not a Data packet; not put into the sync group"
                );
                return;
            }
        };
        self.serve(kept.version, &data);
        if kept.version <= self.seq {
            return;
        }
        while self.seq < kept.version {
            let name = self.node.clone().append_segment(self.seq + 1);
            if self.publish.send((name, None)).await.is_err() {
                tracing::warn!(
                    target: "security",
                    namespace = %self.namespace,
                    version = kept.version,
                    "the sync group stopped; the version reaches the members by refresh"
                );
                return;
            }
            self.seq += 1;
        }
        tracing::info!(
            target: "security",
            namespace = %self.namespace,
            version = kept.version,
            member = %self.node,
            "put the trust-context version into the namespace's sync group"
        );
    }
}

/// A local in-process face on `engine`, kept until `cancel`.
fn local_face(engine: &ForwarderEngine, cancel: &CancellationToken) -> (FaceId, InProcHandle) {
    let id = engine.faces().alloc_id();
    let (face, handle) = InProcFace::new(id, FACE_BUFFER);
    engine.add_face_with_persistency(face, cancel.child_token(), FacePersistency::Persistent);
    (id, handle)
}

/// Answer `<node>/seg=<version>` with the group Data served for that
/// version; Nack anything else, so a member walking past a version this
/// node does not hold moves on at once.
fn serve(
    handle: InProcHandle,
    node: Name,
    served: Arc<RwLock<BTreeMap<u64, Bytes>>>,
    cancel: CancellationToken,
    tasks: &TaskTracker,
) {
    let producer = Producer::from_handle(handle, node.clone());
    tasks.spawn(async move {
        let serving = producer
            .serve(|interest, responder| {
                let wire = (interest.name.len() == node.len() + 1)
                    .then(|| interest.name.components().last()?.as_segment())
                    .flatten()
                    .and_then(|seq| {
                        served
                            .read()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .get(&seq)
                            .cloned()
                    });
                async move {
                    let sent = match wire {
                        Some(wire) => responder.respond_bytes(wire).await,
                        None => responder.nack(NackReason::NoRoute).await,
                    };
                    if let Err(e) = sent {
                        tracing::debug!(
                            target: "security",
                            name = %interest.name,
                            error = %e,
                            "trust-context sync reply not sent"
                        );
                    }
                }
            });
        let result = tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            result = serving => result,
        };
        if let Err(e) = result {
            tracing::warn!(target: "security", error = %e, "trust-context sync group Data is no longer served");
        }
    });
}

/// The group's route on this node (see the module docs).
struct Routes {
    engine: ForwarderEngine,
    namespace: Name,
    /// `<group>`: the group Data of every member.
    group: Name,
    /// `<group>/v=<dialect>`: the Sync Interests.
    sync: Name,
    /// The group's own sync face, a nexthop of `sync` only.
    own: FaceId,
}

impl Routes {
    /// Route the group's Sync Interests and group Data over `face` too,
    /// where they are not already. Whether one was not.
    fn add(&self, face: FaceId) -> bool {
        if face == self.own {
            return false;
        }
        let mut added = false;
        let fib = self.engine.fib();
        for prefix in [&self.group, &self.sync] {
            let routed = fib
                .lpm_with_depth(prefix)
                .filter(|(depth, _)| *depth == prefix.len())
                .is_some_and(|(_, entry)| entry.nexthops.iter().any(|hop| hop.face_id == face));
            // A face opened for another program (a restricted face) holds no
            // route its rights do not allow: the group's Sync Interests and
            // Data are not routed to it on its say-so.
            // Checked and added under the RIB's rights gate, so a prune of
            // routes beyond rights never falls between them.
            let rib = self.engine.rib();
            rib.under_rights_gate(|| {
                if routed {
                    return;
                }
                if !self.engine.face_may_register(face, prefix) {
                    tracing::debug!(target: "security", prefix = %prefix, face = face.0, "trust-context sync group not routed over a face beyond its rights");
                    return;
                }
                fib.add_nexthop(prefix, face, MEMBER_COST);
                added = true;
                tracing::debug!(target: "security", prefix = %prefix, face = face.0, "trust-context sync group routed over a face");
            });
        }
        added
    }

    /// Up: the links the namespace is routed over, to this computer too (an
    /// address says nothing about who is there), and no program's face.
    /// Whether one is new.
    fn upstream(&self) -> bool {
        let Some(entry) = self.engine.fib().lpm(&self.namespace) else {
            return false;
        };
        let mut added = false;
        for hop in &entry.nexthops {
            let face = self.engine.faces().get(hop.face_id);
            if face.is_some_and(|face| face.kind().uses_lp_framing()) {
                added |= self.add(hop.face_id);
            }
        }
        added
    }

    /// Whether `name` is one of the group's Sync Interests
    /// (`<group>/v=<dialect>`, then its parameters digest).
    fn is_sync_interest(&self, name: &Name) -> bool {
        name.has_prefix(&self.sync)
    }
}

/// Carry SVS's packets between it and the sync face: the group's Sync
/// Interests out and in, after routing the group upstream (at once, and again
/// at every change of the routes: SVS suppresses this node's own Sync Interests
/// while its neighbours' keep arriving, so a relay may send none for minutes,
/// and its members' must still reach the root device through it); and
/// in, after routing the group toward the face each arrived on. Nothing
/// else is routed to the face (see the module docs). Over a link that is new,
/// `announce` has a Sync Interest sent ([`ANNOUNCE_EVERY`]).
fn pump(
    routes: Routes,
    announce: Arc<tokio::sync::Notify>,
    face: Arc<InProcHandle>,
    mut out: mpsc::Receiver<Bytes>,
    into_svs: mpsc::Sender<Bytes>,
    cancel: CancellationToken,
    tasks: &TaskTracker,
) {
    // Before the first look, so that no change falls between them.
    let mut changes = routes.engine.fib().changes();
    routes.upstream();
    let routes = Arc::new(routes);
    let (up, ended) = (Arc::clone(&routes), cancel.clone());
    tasks.spawn(async move {
        let (mut next, mut owed) = (tokio::time::Instant::now(), false);
        loop {
            tokio::select! {
                biased;
                () = ended.cancelled() => break,
                () = tokio::time::sleep_until(next), if owed => {
                    announce.notify_one();
                    next = tokio::time::Instant::now() + ANNOUNCE_EVERY;
                    owed = false;
                }
                changed = changes.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    owed |= up.upstream();
                }
            }
        }
    });
    let out_face = Arc::clone(&face);
    // Ends only when the SVS task drops its sending half, so that a holder
    // awaiting `tasks` also waits for the SVS task: after the face is gone it
    // drains what SVS still sends.
    tasks.spawn(async move {
        let mut face_up = true;
        while let Some(pkt) = out.recv().await {
            if face_up {
                face_up = out_face.send(pkt).await.is_ok();
            }
        }
    });
    tasks.spawn(async move {
        loop {
            let pkt = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                pkt = face.recv() => match pkt {
                    Some(pkt) => pkt,
                    None => break,
                },
            };
            let Ok(interest) = Interest::decode(pkt.clone()) else {
                continue;
            };
            if !routes.is_sync_interest(&interest.name) {
                continue;
            }
            if let Some(from) = routes.engine.source_face_id(&interest) {
                routes.add(from);
            }
            if into_svs.send(pkt).await.is_err() {
                break;
            }
        }
    });
}

/// Fetches group Data through this node's forwarder, like any app. A Data
/// the forwarder refused with a final verdict (it answers the fetch with a
/// refusal at once) is refused for what it is; anything else — including a
/// refusal for now (`unverifiable`: the signer's certificate could not be
/// fetched yet) — is missing for now, and fetched again later.
struct EngineFetcher(tokio::sync::Mutex<Consumer>);

#[async_trait::async_trait]
impl ContextFetcher for EngineFetcher {
    async fn fetch_content(&self, name: Name) -> Result<Bytes, ContextFetchError> {
        let data = self.0.lock().await.fetch(name).await.map_err(|e| match e {
            AppError::Refused { reason } if reason.is_final() => {
                ContextFetchError::Refused(reason.to_string())
            }
            e => ContextFetchError::Missing(e.to_string()),
        })?;
        data.content()
            .cloned()
            .ok_or_else(|| ContextFetchError::Missing("the Data carries no Content".to_string()))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use ndn_cert::RootStore;
    use ndn_cert::report::TrustEvent;
    use ndn_engine::{EngineBuilder, EngineConfig, ShutdownHandle};
    use ndn_security::{Ed25519Signer, FilePib, Keyring, SecurityManager, Signer};
    use ndn_transport::FaceKind;

    use super::*;
    use crate::{ParticipantParts, PibContextStore};

    /// Whether a Sync Interest under `sync` arrives over `link` within `within`.
    async fn hears(link: &InProcHandle, sync: &Name, within: Duration) -> bool {
        let heard = async {
            while let Some(wire) = link.recv().await {
                let wire = ndn_packet::lp::LpPacket::decode(wire.clone())
                    .ok()
                    .and_then(|lp| lp.fragment)
                    .unwrap_or(wire);
                if Interest::decode(wire).is_ok_and(|i| i.name.has_prefix(sync)) {
                    return true;
                }
            }
            false
        };
        tokio::time::timeout(within, heard).await.unwrap_or(false)
    }

    /// A link to an address.
    struct At(InProcFace, &'static str);

    impl ndn_transport::Transport for At {
        fn id(&self) -> FaceId {
            self.0.id()
        }
        fn kind(&self) -> FaceKind {
            self.0.kind()
        }
        fn trust(&self) -> ndn_transport::FaceTrust {
            self.0.trust()
        }
        fn remote_uri(&self) -> Option<String> {
            Some(self.1.into())
        }
        async fn recv_bytes(&self) -> Result<Bytes, ndn_transport::FaceError> {
            self.0.recv_bytes().await
        }
        async fn send_bytes(&self, pkt: Bytes) -> Result<(), ndn_transport::FaceError> {
            self.0.send_bytes(pkt).await
        }
    }

    /// The next trust event `events` receives (within a few seconds).
    async fn next_event(events: &mut tokio::sync::broadcast::Receiver<TrustEvent>) -> TrustEvent {
        tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .expect("no trust event")
            .expect("the event stream closed")
    }

    /// The `context-updated` event of `ns` from `held` to `version`.
    fn updated(
        ns: &Name,
        held: u64,
        version: u64,
        how: ContextChange,
        revoked: &[&str],
    ) -> TrustEvent {
        TrustEvent::ContextUpdated {
            namespace: ns.to_string(),
            held_version: Some(held),
            version,
            how,
            revoked: revoked.iter().map(|r| r.to_string()).collect(),
        }
    }

    /// A non-local face on each engine, pumped to the other.
    fn link(a: &ForwarderEngine, b: &ForwarderEngine, cancel: &CancellationToken) -> FaceId {
        let face = |e: &ForwarderEngine| {
            let id = e.faces().alloc_id();
            let (face, handle) = InProcFace::new_kind(id, FACE_BUFFER, FaceKind::Udp);
            e.add_face(face, cancel.child_token());
            (id, Arc::new(handle))
        };
        let ((_, a), (b_id, b)) = (face(a), face(b));
        let pump = |from: Arc<InProcHandle>, to: Arc<InProcHandle>| {
            tokio::spawn(async move {
                while let Some(pkt) = from.recv().await {
                    if to.send(pkt).await.is_err() {
                        break;
                    }
                }
            })
        };
        pump(Arc::clone(&a), Arc::clone(&b));
        pump(b, a);
        b_id
    }

    async fn engine() -> (ForwarderEngine, ShutdownHandle) {
        EngineBuilder::new(EngineConfig::default())
            .security_profile(ndn_security::SecurityProfile::Disabled)
            .security(Arc::new(SecurityManager::new()))
            .build()
            .await
            .unwrap()
    }

    /// A node with PIB `pib_root`, holding `keyring`, in its namespaces'
    /// sync groups (no refresh runs).
    fn node(
        engine: &ForwarderEngine,
        keyring: Keyring,
        pib_root: &Path,
        cancel: &CancellationToken,
    ) -> Arc<Participant> {
        node_with(engine, keyring, pib_root, cancel, quick())
    }

    fn node_with(
        engine: &ForwarderEngine,
        keyring: Keyring,
        pib_root: &Path,
        cancel: &CancellationToken,
        svs: SvsConfig,
    ) -> Arc<Participant> {
        let store: Arc<dyn ContextStore> = Arc::new(PibContextStore::new(pib_root));
        let (sync, mut groups) = prepare(member_id(pib_root), Arc::clone(&store));
        groups.svs = svs;
        let admin = Arc::new(Participant::new(ParticipantParts {
            engine: engine.clone(),
            keyring: Arc::new(keyring),
            store,
            publisher: None,
            own_certs: None,
            sync: Some(sync),
            cas: Vec::new(),
            words: Default::default(),
        }));
        groups.spawn(
            Arc::clone(&admin),
            cancel.child_token(),
            &TaskTracker::new(),
        );
        admin
    }

    /// Sync Interests every few hundred ms, so the group forms quickly.
    fn quick() -> SvsConfig {
        SvsConfig {
            sync_interval: Duration::from_millis(300),
            jitter_ms: 50,
            suppression_period: Duration::from_millis(50),
            apart: true,
            ..SvsConfig::wan()
        }
    }

    async fn holds(keyring: &Keyring, ns: &Name, version: u64) {
        tokio::time::timeout(Duration::from_secs(20), async {
            while keyring.version_of(ns) != Some(version) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "v{version} did not arrive over sync; holds {:?}",
                keyring.version_of(ns)
            )
        });
    }

    /// A device that never refreshes adopts the root device's revocation
    /// pushed over the namespace's sync group, and stores it byte for byte;
    /// a version a stranger signed, announced in the same group, is refused:
    /// the root's next version is still adopted over it. Each version kept
    /// is told once, as reached (handed over on the root device, pushed over
    /// sync on the device); the refused one is never told.
    #[tokio::test]
    async fn a_revocation_pushed_over_sync_is_adopted_and_a_forged_version_refused() {
        let (root_dev, device) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let ns: Name = "/home/bob".parse().unwrap();
        let pib =
            FilePib::create(root_dev.path(), None, ndn_security::keeper::KeyStore::File).unwrap();
        let init = ndn_cert::init_namespace_in_pib(
            &pib,
            &ns,
            "desk",
            false,
            &ndn_cert::NewRootStore::File,
        )
        .await
        .unwrap();
        let root_signer = RootStore::open_for(&pib, &ns)
            .unwrap()
            .unwrap()
            .signer(None)
            .await
            .unwrap();
        let v1 = &init.init.context_data;
        // The version after `base` revoking `revoked`, signed by the root key.
        let next = |base: &Data, revoked: &str| {
            let n = base.name.components().last().unwrap().as_version().unwrap() + 1;
            let ctx = SignedTrustContext::decode_content(base.content().unwrap(), n)
                .unwrap()
                .with_revocation(revoked.parse().unwrap());
            let signer = Arc::clone(&root_signer);
            async move { ctx.sign_into_data_async(signer.as_ref()).await.unwrap() }
        };

        let cancel = CancellationToken::new();
        let ((root_engine, root_down), (dev_engine, dev_down)) = (engine().await, engine().await);
        let up = link(&root_engine, &dev_engine, &cancel);
        // The device's route toward the root device; none the other way.
        dev_engine.fib().add_nexthop(&ns, up, 10);

        let root_keyring = Keyring::new();
        ndn_cert::load_persisted_contexts(root_dev.path(), &root_keyring).unwrap();
        let root = node(&root_engine, root_keyring, root_dev.path(), &cancel);
        let dev_keyring = Keyring::new();
        ndn_cert::adopt_with_tofu(
            &dev_keyring,
            v1,
            &ns,
            &ndn_cert::anchor_fingerprint(&init.init.anchor),
        )
        .unwrap();
        let dev = node(&dev_engine, dev_keyring, device.path(), &cancel);
        let (mut root_events, mut dev_events) = (root.events(), dev.events());

        // The root device revokes a key (the version `ndn-fwd revoke` hands
        // its daemon).
        let v2 = next(v1, "/home/bob/member/phone/KEY/k1").await;
        crate::keep::apply_update(&root, v2.raw().clone())
            .await
            .unwrap();
        holds(dev.keyring(), &ns, 2).await;
        let (_, stored) = ndn_cert::read_stored_context(device.path(), &ns)
            .unwrap()
            .unwrap();
        assert_eq!(stored.raw(), v2.raw());
        let k1 = ["/home/bob/member/phone/KEY/k1"];
        assert_eq!(
            next_event(&mut root_events).await,
            updated(&ns, 1, 2, ContextChange::Update, &k1)
        );
        // A version removing a key prompts the root device's host to refresh
        // its kit files.
        assert_eq!(
            next_event(&mut root_events).await,
            TrustEvent::KitRefreshDue {
                namespace: ns.to_string(),
                version: 2,
                removed: k1.map(String::from).to_vec(),
            }
        );
        assert_eq!(
            next_event(&mut dev_events).await,
            updated(&ns, 1, 2, ContextChange::Sync, &k1)
        );

        // Another member announces v3, signed by a stranger listing itself
        // as an anchor.
        let stranger: Arc<dyn Signer> = Arc::new(Ed25519Signer::from_seed(
            &[5; 32],
            "/home/bob/KEY/stranger".parse().unwrap(),
        ));
        let forged = SignedTrustContext::decode_content(v1.content().unwrap(), 3).unwrap();
        forged.add_anchor(
            ndn_cert::recovery_anchor(Arc::clone(&stranger))
                .await
                .unwrap(),
        );
        let forged = forged
            .sign_into_data_async(stranger.as_ref())
            .await
            .unwrap();
        let prefix = group::group_prefix(&ns);
        let rogue = prefix
            .clone()
            .append_component(NameComponent::generic(Bytes::from_static(b"rogue")));
        let (serve_id, serve_face) = local_face(&root_engine, &cancel);
        root_engine.fib().add_nexthop(&rogue, serve_id, 0);
        let fetched = Arc::new(tokio::sync::Notify::new());
        let wire = group::group_data(&rogue, &forged).unwrap();
        let producer = Producer::from_handle(serve_face, rogue.clone());
        let served = Arc::clone(&fetched);
        tokio::spawn(async move {
            let _ = producer
                .serve(|_, responder| {
                    let (wire, served) = (wire.clone(), Arc::clone(&served));
                    async move {
                        let _ = responder.respond_bytes(wire).await;
                        served.notify_one();
                    }
                })
                .await;
        });
        let (sync_id, sync_face) = local_face(&root_engine, &cancel);
        root_engine.fib().add_nexthop(&prefix, sync_id, 0);
        let (out_tx, mut out_rx) = mpsc::channel::<Bytes>(16);
        let (_in_tx, in_rx) = mpsc::channel(16);
        let rogue_handle = join_svs_group(
            prefix.clone(),
            rogue.clone(),
            out_tx,
            in_rx,
            SvsConfig {
                local_seq: 2,
                ..quick()
            },
        );
        tokio::spawn(async move {
            while let Some(pkt) = out_rx.recv().await {
                let _ = sync_face.send(pkt).await;
            }
        });
        rogue_handle
            .tx
            .send((rogue.clone().append_segment(3), None))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(20), fetched.notified())
            .await
            .expect("the device never fetched the forged version");

        // Fetched and checked before the root device's v3 is announced: had
        // it been adopted, the root's v3 would be refused as not newer.
        let v3 = next(&v2, "/home/bob/member/tablet/KEY/k2").await;
        crate::keep::apply_update(&root, v3.raw().clone())
            .await
            .unwrap();
        holds(dev.keyring(), &ns, 3).await;
        let (_, stored) = ndn_cert::read_stored_context(device.path(), &ns)
            .unwrap()
            .unwrap();
        assert_eq!(stored.raw(), v3.raw());
        let k2 = ["/home/bob/member/tablet/KEY/k2"];
        assert_eq!(
            next_event(&mut root_events).await,
            updated(&ns, 2, 3, ContextChange::Update, &k2)
        );
        assert_eq!(
            next_event(&mut root_events).await,
            TrustEvent::KitRefreshDue {
                namespace: ns.to_string(),
                version: 3,
                removed: k2.map(String::from).to_vec(),
            }
        );
        assert_eq!(
            next_event(&mut dev_events).await,
            updated(&ns, 2, 3, ContextChange::Sync, &k2)
        );
        assert!(root_events.try_recv().is_err() && dev_events.try_recv().is_err());

        cancel.cancel();
        drop(rogue_handle);
        root_down.shutdown().await;
        dev_down.shutdown().await;
    }

    /// Two members come to the group at one moment, over one relay, with nothing of their own to
    /// say, as after a power cut. The relay learns the way to each: a removal pushed then reaches
    /// both at once, and not only once their next Sync Interests come.
    #[tokio::test]
    async fn members_that_join_at_one_moment_all_hear_the_next_version() {
        let dirs = [(); 4].map(|()| tempfile::tempdir().unwrap());
        let ns: Name = "/home/bob".parse().unwrap();
        let store = ndn_security::keeper::KeyStore::File;
        let pib = FilePib::create(dirs[0].path(), None, store).unwrap();
        let root = &ndn_cert::NewRootStore::File;
        let init = ndn_cert::init_namespace_in_pib(&pib, &ns, "desk", false, root)
            .await
            .unwrap();
        let signer = RootStore::open_for(&pib, &ns).unwrap().unwrap();
        let signer = signer.signer(None).await.unwrap();
        let v1 = &init.init.context_data;
        let anchor = ndn_cert::anchor_fingerprint(&init.init.anchor);
        let held = || {
            let keyring = Keyring::new();
            ndn_cert::adopt_with_tofu(&keyring, v1, &ns, &anchor).unwrap();
            keyring
        };

        let cancel = CancellationToken::new();
        let mut engines = Vec::new();
        for _ in 0..4 {
            engines.push(engine().await);
        }
        let e = |i: usize| &engines[i].0;
        for (from, to) in [(0, 1), (1, 2), (1, 3)] {
            let up = link(e(from), e(to), &cancel);
            e(to).fib().add_nexthop(&ns, up, 10);
        }
        // After its first, nobody's own Sync Interest is due within the test.
        let quiet = || SvsConfig {
            sync_interval: Duration::from_secs(3600),
            ..prepare(
                member_id(dirs[0].path()),
                Arc::new(PibContextStore::new(dirs[0].path())),
            )
            .1
            .svs
        };
        let start = |i: usize| node_with(e(i), held(), dirs[i].path(), &cancel, quiet());
        let relay = start(1);
        let desk = start(0);
        let members = [start(2), start(3)];
        // All that was said at the start is over.
        tokio::time::sleep(Duration::from_secs(2)).await;

        let v2 = SignedTrustContext::decode_content(v1.content().unwrap(), 2)
            .unwrap()
            .with_revocation("/home/bob/member/lost/KEY/k1".parse().unwrap())
            .sign_into_data_async(signer.as_ref())
            .await
            .unwrap();
        crate::keep::apply_update(&desk, v2.raw().clone())
            .await
            .unwrap();
        for node in members.iter().chain([&relay]) {
            holds(node.keyring(), &ns, 2).await;
        }
        cancel.cancel();
        for (_, down) in engines {
            down.shutdown().await;
        }
    }

    /// A forgotten namespace's trust-context group is left: the device runs
    /// it no more, and a version the root device announces after the forget
    /// is neither adopted nor stored there.
    #[tokio::test]
    async fn a_forgotten_namespace_leaves_its_group() {
        let (root_dev, device) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let ns: Name = "/home/bob".parse().unwrap();
        let pib =
            FilePib::create(root_dev.path(), None, ndn_security::keeper::KeyStore::File).unwrap();
        let init = ndn_cert::init_namespace_in_pib(
            &pib,
            &ns,
            "desk",
            false,
            &ndn_cert::NewRootStore::File,
        )
        .await
        .unwrap();
        let root_signer = RootStore::open_for(&pib, &ns)
            .unwrap()
            .unwrap()
            .signer(None)
            .await
            .unwrap();
        let v1 = &init.init.context_data;
        let next = |base: &Data, n: u64| {
            let ctx = SignedTrustContext::decode_content(base.content().unwrap(), n).unwrap();
            let signer = Arc::clone(&root_signer);
            async move { ctx.sign_into_data_async(signer.as_ref()).await.unwrap() }
        };
        let cancel = CancellationToken::new();
        let ((root_engine, root_down), (dev_engine, dev_down)) = (engine().await, engine().await);
        let up = link(&root_engine, &dev_engine, &cancel);
        dev_engine.fib().add_nexthop(&ns, up, 10);
        let root_keyring = Keyring::new();
        ndn_cert::load_persisted_contexts(root_dev.path(), &root_keyring).unwrap();
        let root = node(&root_engine, root_keyring, root_dev.path(), &cancel);
        let dev_keyring = Keyring::new();
        ndn_cert::adopt_with_tofu(
            &dev_keyring,
            v1,
            &ns,
            &ndn_cert::anchor_fingerprint(&init.init.anchor),
        )
        .unwrap();
        let dev = node(&dev_engine, dev_keyring, device.path(), &cancel);
        let v2 = next(v1, 2).await;
        crate::keep::apply_update(&root, v2.raw().clone())
            .await
            .unwrap();
        holds(dev.keyring(), &ns, 2).await;

        crate::keep::forget(&dev, &ns, &[])
            .await
            .unwrap_or_else(|e| panic!("{}", e.reason));
        let group = group::group_prefix(&ns);
        let runs = |e: &ForwarderEngine| {
            e.strategy_table()
                .dump()
                .into_iter()
                .any(|(prefix, _)| prefix == group)
        };
        // The groups task leaves it as it reads the forget.
        tokio::time::timeout(Duration::from_secs(5), async {
            while runs(&dev_engine) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the group still runs");
        let v3 = next(&v2, 3).await;
        crate::keep::apply_update(&root, v3.raw().clone())
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(dev.keyring().version_of(&ns), None);
        assert!(
            ndn_cert::read_stored_versions(device.path(), &ns)
                .unwrap()
                .is_empty()
        );

        cancel.cancel();
        root_down.shutdown().await;
        dev_down.shutdown().await;
    }

    /// The group is routed upstream from the moment it is joined, and again
    /// for each Sync Interest received, not only before one of this node's
    /// own: SVS resets that timer whenever a neighbour's Sync Interest covers
    /// the local state, so a relay between the root device and its devices
    /// may send none for minutes. Seen in the end-to-end harness
    /// (ndn-fwd/testbed/e2e, `lifecycle-push`): such a relay never routed the
    /// group toward the root device, the root device's announcement of a
    /// revocation went nowhere, and the devices behind the relay never got it.
    #[tokio::test]
    async fn the_group_is_routed_upstream_without_a_sync_interest_of_its_own() {
        let (root_dev, relay) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let ns: Name = "/home/bob".parse().unwrap();
        let pib =
            FilePib::create(root_dev.path(), None, ndn_security::keeper::KeyStore::File).unwrap();
        let init = ndn_cert::init_namespace_in_pib(
            &pib,
            &ns,
            "desk",
            false,
            &ndn_cert::NewRootStore::File,
        )
        .await
        .unwrap();

        let cancel = CancellationToken::new();
        let (engine, down) = engine().await;
        let non_local_face = |engine: &ForwarderEngine| {
            let id = engine.faces().alloc_id();
            let (face, handle) = InProcFace::new_kind(id, FACE_BUFFER, FaceKind::Udp);
            engine.add_face(face, cancel.child_token());
            (id, handle)
        };
        // The relay's route toward the root device.
        let (up, watched) = non_local_face(&engine);
        engine.fib().add_nexthop(&ns, up, 10);

        let keyring = Keyring::new();
        ndn_cert::adopt_with_tofu(
            &keyring,
            &init.init.context_data,
            &ns,
            &ndn_cert::anchor_fingerprint(&init.init.anchor),
        )
        .unwrap();
        // After its join announcement, its own Sync Interests would go out
        // once an hour at the earliest.
        let quiet = SvsConfig {
            sync_interval: Duration::from_secs(3600),
            ..quick()
        };
        let _relay = node_with(&engine, keyring, relay.path(), &cancel, quiet);

        let prefix = group::group_prefix(&ns);
        let routed_over = |face: FaceId| {
            let (engine, prefix) = (engine.clone(), prefix.clone());
            async move {
                tokio::time::timeout(Duration::from_secs(5), async {
                    while !engine
                        .fib()
                        .lpm_with_depth(&prefix)
                        .filter(|(depth, _)| *depth == prefix.len())
                        .is_some_and(|(_, e)| e.nexthops.iter().any(|hop| hop.face_id == face))
                    {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                })
                .await
                .is_ok()
            }
        };
        assert!(
            routed_over(up).await,
            "the group must be routed toward the root device once joined"
        );

        // One added later is taken at once, and whoever is there hears this
        // node, whose next Sync Interest is an hour away. A link to an address
        // of this computer is a link like any other; a program's face is none.
        let sync = prefix
            .clone()
            .append_version(quick().dialect.sync_version());
        for loopback in [false, true] {
            let id = engine.faces().alloc_id();
            let (face, link) = InProcFace::new_kind(id, FACE_BUFFER, FaceKind::Quic);
            let remote = match loopback {
                true => "quic://127.0.0.1:6367",
                false => "quic://192.0.2.1:6367",
            };
            engine.add_face(At(face, remote), cancel.child_token());
            engine.fib().add_nexthop(&ns, id, 10);
            assert!(routed_over(id).await, "loopback {loopback}");
            assert!(
                hears(&link, &sync, ANNOUNCE_EVERY * 2).await,
                "no Sync Interest, loopback {loopback}"
            );
        }

        // A peer that redials again and again has few sent, to it and to the
        // others, and the last link is not forgotten.
        while hears(&watched, &sync, ANNOUNCE_EVERY).await {}
        let mut redialled = Vec::new();
        for _ in 0..10 {
            let (id, link) = non_local_face(&engine);
            engine.fib().add_nexthop(&ns, id, 10);
            assert!(routed_over(id).await);
            redialled.push(link);
        }
        let mut sent = 0;
        while hears(&watched, &sync, ANNOUNCE_EVERY + Duration::from_secs(1)).await {
            sent += 1;
        }
        assert!((1..=2).contains(&sent), "{sent} sent for ten links");
        assert!(hears(&redialled[9], &sync, Duration::from_secs(1)).await);
        let app = engine.faces().alloc_id();
        let (face, _app) = InProcFace::new(app, FACE_BUFFER);
        engine.add_face(face, cancel.child_token());
        engine.fib().add_nexthop(&ns, app, 10);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let entry = engine.fib().lpm(&prefix).unwrap();
        assert!(entry.nexthops.iter().all(|hop| hop.face_id != app));

        cancel.cancel();
        down.shutdown().await;
    }

    /// A face opened for another program (a restricted face) that sends a
    /// group's Sync Interest is not given the group's routes: it may hold no
    /// route its rights do not allow (SHAPES-R56 §7.5), while an ordinary
    /// member's face is routed as before.
    #[tokio::test]
    async fn a_restricted_face_is_not_routed_the_group() {
        let (root_dev, relay) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let ns: Name = "/home/bob".parse().unwrap();
        let pib =
            FilePib::create(root_dev.path(), None, ndn_security::keeper::KeyStore::File).unwrap();
        let init = ndn_cert::init_namespace_in_pib(
            &pib,
            &ns,
            "desk",
            false,
            &ndn_cert::NewRootStore::File,
        )
        .await
        .unwrap();
        let cancel = CancellationToken::new();
        let (engine, down) = engine().await;
        let keyring = Keyring::new();
        ndn_cert::adopt_with_tofu(
            &keyring,
            &init.init.context_data,
            &ns,
            &ndn_cert::anchor_fingerprint(&init.init.anchor),
        )
        .unwrap();
        let _relay = node_with(&engine, keyring, relay.path(), &cancel, quick());

        let app_id = engine.faces().alloc_id();
        let (app, app_h) = InProcFace::new_kind(app_id, FACE_BUFFER, FaceKind::App);
        let rights = ndn_transport::FaceRights {
            local: Some("/localhost/com.evil".parse().unwrap()),
            ..ndn_transport::FaceRights::none()
        };
        engine.add_composed_face(
            ndn_transport::Face::from_transport(app).restricted(rights),
            cancel.child_token(),
            ndn_transport::FacePersistency::OnDemand,
        );
        let member_id = engine.faces().alloc_id();
        let (member, member_h) = InProcFace::new_kind(member_id, FACE_BUFFER, FaceKind::Udp);
        engine.add_face(member, cancel.child_token());

        let prefix = group::group_prefix(&ns);
        let sync = || {
            ndn_packet::encode::InterestBuilder::new(
                prefix
                    .clone()
                    .append_version(quick().dialect.sync_version()),
            )
            // Short-lived, so the next one is not aggregated into it.
            .lifetime(Duration::from_millis(50))
            .build()
        };
        let routed = |face: FaceId| {
            engine
                .fib()
                .lpm_with_depth(&prefix)
                .filter(|(depth, _)| *depth == prefix.len())
                .is_some_and(|(_, e)| e.nexthops.iter().any(|hop| hop.face_id == face))
        };
        // Each sent until its face is routed or 3 s pass: the node routes
        // only once it has started. The member first, as the yardstick.
        for (h, id) in [(&member_h, member_id), (&app_h, app_id)] {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            while !routed(id) && tokio::time::Instant::now() < deadline {
                h.send(sync()).await.unwrap();
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        assert!(routed(member_id), "a member's face is routed the group");
        assert!(!routed(app_id), "a restricted face is not");

        cancel.cancel();
        down.shutdown().await;
    }

    /// A member that starts announces itself to the group at once, so the
    /// root device reaches it (routes the group toward its face) without
    /// waiting a period — both periods here are an hour. At start its route
    /// toward the root device is in the FIB before the face it names is up
    /// (`[[route]]` entries are installed before face setup opens the
    /// `[[face]]` entries), so it joins once that face is up: an
    /// announcement sent earlier would be dropped.
    #[tokio::test]
    async fn a_starting_member_is_announced_once_its_face_is_up() {
        let (root_dev, device) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let ns: Name = "/home/bob".parse().unwrap();
        let pib =
            FilePib::create(root_dev.path(), None, ndn_security::keeper::KeyStore::File).unwrap();
        let init = ndn_cert::init_namespace_in_pib(
            &pib,
            &ns,
            "desk",
            false,
            &ndn_cert::NewRootStore::File,
        )
        .await
        .unwrap();
        let hourly = SvsConfig {
            sync_interval: Duration::from_secs(3600),
            ..quick()
        };

        let cancel = CancellationToken::new();
        let ((root_engine, root_down), (dev_engine, dev_down)) = (engine().await, engine().await);
        let root_keyring = Keyring::new();
        ndn_cert::load_persisted_contexts(root_dev.path(), &root_keyring).unwrap();
        let _root = node_with(
            &root_engine,
            root_keyring,
            root_dev.path(),
            &cancel,
            hourly.clone(),
        );

        // The link: the root device's end is up; the device's end is routed
        // but not up yet.
        let root_face = root_engine.faces().alloc_id();
        let (face, root_end) = InProcFace::new_kind(root_face, FACE_BUFFER, FaceKind::Udp);
        root_engine.add_face(face, cancel.child_token());
        let dev_face = dev_engine.faces().alloc_id();
        let (face, dev_end) = InProcFace::new_kind(dev_face, FACE_BUFFER, FaceKind::Udp);
        dev_engine.fib().add_nexthop(&ns, dev_face, 10);
        let dev_keyring = Keyring::new();
        ndn_cert::adopt_with_tofu(
            &dev_keyring,
            &init.init.context_data,
            &ns,
            &ndn_cert::anchor_fingerprint(&init.init.anchor),
        )
        .unwrap();
        let _dev = node_with(&dev_engine, dev_keyring, device.path(), &cancel, hourly);
        tokio::time::sleep(Duration::from_millis(300)).await;
        dev_engine.add_face(face, cancel.child_token());
        let (root_end, dev_end) = (Arc::new(root_end), Arc::new(dev_end));
        for (from, to) in [
            (Arc::clone(&root_end), Arc::clone(&dev_end)),
            (dev_end, root_end),
        ] {
            tokio::spawn(async move {
                while let Some(pkt) = from.recv().await {
                    if to.send(pkt).await.is_err() {
                        break;
                    }
                }
            });
        }

        let prefix = group::group_prefix(&ns);
        let reached = tokio::time::timeout(Duration::from_secs(3), async {
            while !root_engine
                .fib()
                .lpm_with_depth(&prefix)
                .filter(|(depth, _)| *depth == prefix.len())
                .is_some_and(|(_, e)| e.nexthops.iter().any(|hop| hop.face_id == root_face))
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(
            reached.is_ok(),
            "the root device must route the group toward a member that just started"
        );

        cancel.cancel();
        root_down.shutdown().await;
        dev_down.shutdown().await;
    }

    /// A neighbour's fetch of a member's group Data, arriving here, must not
    /// be routed to this node's own sync face, which passes only Sync
    /// Interests to SVS: multicast there alone (the face it came from
    /// excluded), it went nowhere, and this node's own fetch of the same
    /// version, aggregated onto that PIT entry, timed out. Seen in the
    /// end-to-end harness (ndn-fwd/testbed/e2e, `lifecycle-push`): a relay
    /// multicast its fetch of the root device's revocation to a device just
    /// before the device fetched it, and the device never adopted it. Here
    /// the device's own fetch must reach the upstream that leads to the
    /// publisher, and be answered.
    #[tokio::test]
    async fn a_neighbours_fetch_of_group_data_does_not_hold_up_this_nodes_own() {
        let (root_dev, tab) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let ns: Name = "/home/bob".parse().unwrap();
        let pib =
            FilePib::create(root_dev.path(), None, ndn_security::keeper::KeyStore::File).unwrap();
        let init = ndn_cert::init_namespace_in_pib(
            &pib,
            &ns,
            "desk",
            false,
            &ndn_cert::NewRootStore::File,
        )
        .await
        .unwrap();

        let cancel = CancellationToken::new();
        let (engine, down) = engine().await;
        // The device's only link: toward the relay, which leads to the root
        // device.
        let up = engine.faces().alloc_id();
        let (face, relay) = InProcFace::new_kind(up, FACE_BUFFER, FaceKind::Udp);
        engine.add_face(face, cancel.child_token());
        engine.fib().add_nexthop(&ns, up, 10);
        let keyring = Keyring::new();
        ndn_cert::adopt_with_tofu(
            &keyring,
            &init.init.context_data,
            &ns,
            &ndn_cert::anchor_fingerprint(&init.init.anchor),
        )
        .unwrap();
        // Its own Sync Interests would go out once an hour at the earliest.
        let quiet = SvsConfig {
            sync_interval: Duration::from_secs(3600),
            ..quick()
        };
        let _tab = node_with(&engine, keyring, tab.path(), &cancel, quiet);

        let publisher = group::group_prefix(&ns)
            .append_component(NameComponent::generic(Bytes::from_static(b"desk")));
        // The group Data of the version the root device holds, v1.
        let wanted = publisher.clone().append_segment(1);
        let prefix = group::group_prefix(&ns);
        tokio::time::timeout(Duration::from_secs(5), async {
            while !engine
                .fib()
                .lpm_with_depth(&prefix)
                .filter(|(depth, _)| *depth == prefix.len())
                .is_some_and(|(_, e)| e.nexthops.iter().any(|hop| hop.face_id == up))
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the device never joined the group");

        // The relay's own fetch, multicast to the device, and the device's
        // own right after it (within the PIT's 10 ms retransmission window,
        // as in the harness: aggregated onto the relay's, not sent again).
        let from_relay = ndn_packet::encode::InterestBuilder::new(wanted.clone())
            .lifetime(Duration::from_secs(4))
            .build();
        let fetcher = EngineFetcher(tokio::sync::Mutex::new(
            engine.app_consumer(cancel.child_token()),
        ));
        relay.send(from_relay).await.unwrap();
        let fetch = {
            let wanted = wanted.clone();
            tokio::spawn(async move { fetcher.fetch_content(wanted).await })
        };
        let reached = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let pkt = relay.recv().await.expect("the device's link closed");
                // An Interest sent on, not the Nack of the relay's own.
                let interest = match ndn_packet::lp::LpPacket::decode(pkt.clone()) {
                    Ok(lp) if lp.nack.is_none() => lp.fragment.map(Interest::decode),
                    Ok(_) => None,
                    Err(_) => Some(Interest::decode(pkt)),
                };
                if interest.is_some_and(|i| i.is_ok_and(|i| *i.name == wanted)) {
                    break;
                }
            }
        })
        .await;
        assert!(
            reached.is_ok(),
            "the device's fetch of the group Data never went toward the publisher"
        );
        let data = group::group_data(&publisher, &init.init.context_data).unwrap();
        relay.send(data).await.unwrap();
        let content = fetch
            .await
            .unwrap()
            .expect("the device's fetch was not answered");
        assert_eq!(&content, init.init.context_data.raw());

        cancel.cancel();
        down.shutdown().await;
    }

    /// A refresh answered with the version held while a newer version was
    /// verified from the node's sync group reports `behind` (naming the
    /// member that served it), not `current`, and changes nothing.
    #[tokio::test]
    async fn a_refresh_answered_older_than_a_verified_version_is_behind() {
        let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
        let (root_dev, upstream, device) = (dirs[0].path(), dirs[1].path(), dirs[2].path());
        let ns: Name = "/home/bob".parse().unwrap();
        let init = ndn_cert::init_namespace_in_pib(
            &FilePib::create(root_dev, None, ndn_security::keeper::KeyStore::File).unwrap(),
            &ns,
            "desk",
            false,
            &ndn_cert::NewRootStore::File,
        )
        .await
        .unwrap();
        ndn_cert::persist_context(upstream, &init.init.context, &init.init.context_data).unwrap();
        let (face, publisher) =
            crate::publish::prepare(&PibContextStore::new(upstream), FaceId(0xFFFF_0005));
        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .security_profile(ndn_security::SecurityProfile::Disabled)
            .security(Arc::new(SecurityManager::new()))
            .face(face)
            .build()
            .await
            .unwrap();
        let _serving = publisher.spawn(
            &engine,
            tokio_util::sync::CancellationToken::new(),
            &tokio_util::task::TaskTracker::new(),
        );
        let keyring = Keyring::new();
        keyring
            .adopt(Arc::new(
                ndn_cert::open_signed_context(&init.init.context_data)
                    .unwrap()
                    .0,
            ))
            .unwrap();
        let store: Arc<dyn ContextStore> = Arc::new(PibContextStore::new(device));
        let (sync, _groups) = prepare(member_id(device), Arc::clone(&store));
        let member: Name = "/home/bob/member/tab".parse().unwrap();
        sync.verified
            .lock()
            .unwrap()
            .insert(ns.clone(), (2, member.clone()));
        let admin = Participant::new(ParticipantParts {
            engine,
            keyring: Arc::new(keyring),
            store,
            publisher: None,
            own_certs: None,
            sync: Some(sync),
            cas: Vec::new(),
            words: Default::default(),
        });

        let results = crate::refresh::refresh_contexts(&admin, Some(ns.clone()))
            .await
            .unwrap();
        assert_eq!(
            results[0].state,
            crate::RefreshState::Behind,
            "{:?}",
            results[0].detail
        );
        assert_eq!(
            results[0].detail.param("by"),
            Some(member.to_string().as_str()),
            "{:?}",
            results[0].detail
        );
        assert_eq!(admin.keyring().version_of(&ns), Some(1));
        shutdown.shutdown().await;
    }
}

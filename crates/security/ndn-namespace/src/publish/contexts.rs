//! Publication of the node's stored trust contexts by name, following the RDR
//! convention, so a device holding only an anchor fingerprint can fetch a
//! context (`ndn_cert::fetch_context`) and adopt it with its expected
//! fingerprint (`ndn_cert::adopt_with_tofu`), and a node holding an older
//! version can follow the namespace version by version
//! (`ndn_cert::follow_versions`).
//!
//! For every namespace the [`ContextStore`] keeps (on a forwarder,
//! `<pib>/contexts/`: the root device's own, the adopted ones, and every
//! version the node held beside the newest, `ndn_cert::context_store`),
//! re-verified on read — a version that fails is not published:
//!
//! - `/<ns>/32=trust-context/v=<N>` (exact) → the stored signed Data of
//!   version `N`, byte-identical, for every version held; it is never
//!   re-signed, so its signature is what the fetcher checks.
//! - `/<ns>/32=trust-context/32=metadata` → RDR metadata Data
//!   `/<ns>/32=trust-context/32=metadata/v=<N>/seg=0` whose Content is the
//!   newest versioned Name alone, FreshnessPeriod [`METADATA_FRESHNESS`],
//!   DigestSha256 (see [`metadata_data`] for why it is not signed).
//! - anything else under the prefix → Nack(NoRoute), so a fetch of a version
//!   this node does not hold fails at once instead of timing out.
//!
//! One in-process face carries all of it, with one FIB entry
//! `/<ns>/32=trust-context` per namespace — more specific than a CA's
//! entry `/<ns>`, so longest-prefix match routes here. The store is read at
//! startup; a version the running device adopts, takes from a tool on the
//! root device or fetches as an update (with the versions it walked
//! through) is added with [`PublishedContexts::publish`] by
//! [`crate::keep`] and served at once — which is how an
//! update travels on to the nodes downstream of this one. The metadata names
//! the newest version held; an older one added later is served by name only.
//!
//! The same face serves, under `/<ns>/32=enc` (a second FIB entry per
//! namespace), the person encryption packets the node keeps for it
//! ([`super::enc`]): read from the store at startup, added with
//! [`PublishedContexts::publish_enc`]. Under `/<ns>` itself (a third FIB
//! entry, at [`HELD_ROUTE_COST`], behind every upstream route) it answers
//! the issuer certificates kept on those packets' chains
//! ([`super::enc::HeldIssuers`]: only the newest copy valid now) and Nacks
//! anything else at once.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use bytes::Bytes;
use ndn_app::Producer;
use ndn_app::rdr::MetaData;
use ndn_engine::ForwarderEngine;
use ndn_face::local::{InProcFace, InProcHandle};
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Data, NackReason, Name};
use ndn_security::SignedTrustContext;
use ndn_transport::FaceId;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::ContextStore;

/// RDR metadata names "the newest version now"; a short freshness makes a
/// MustBeFresh discovery Interest reach the publisher again soon after an
/// update instead of being answered from caches. Matches
/// `ndn_app::rdr` (the same 1 s for objects it publishes).
pub const METADATA_FRESHNESS: Duration = Duration::from_secs(1);

/// The cost of the route `<ns>` toward the publisher, which answers the
/// issuer certificates this node keeps for the namespace: above every
/// upstream path (ndn-link's joined routes cost 1010), so the owner of a
/// key is asked first and the held copy answers only on a Nack or with no
/// upstream route at all.
pub const HELD_ROUTE_COST: u32 = 10_000;

/// One published namespace: the names it answers and the wires it answers
/// with.
#[derive(Debug, Clone)]
struct Published {
    prefix: Name,
    metadata_name: Name,
    /// The newest version held: what the metadata names.
    newest: u64,
    /// The RDR metadata Data pointing at the newest version.
    metadata: Bytes,
    /// Every version held, by version: the stored signed Data, verbatim.
    versions: BTreeMap<u64, Bytes>,
    /// The cut manifest packets of the namespace's cuts, by full name
    /// (name + implicit digest), verbatim.
    manifests: HashMap<Name, Bytes>,
    /// `<ns>/32=enc`, and the person encryption packets kept for the
    /// namespace ([`super::enc`]).
    enc_prefix: Name,
    enc: super::enc::EncSet,
    /// `<ns>`, and the issuer certificates kept on the chains of its
    /// encryption packets.
    namespace: Name,
    issuers: super::enc::HeldIssuers,
}

impl Published {
    fn new(ctx: &SignedTrustContext, data: &Data) -> Self {
        Self {
            prefix: ndn_cert::rdr_prefix(ctx.namespace()),
            metadata_name: ndn_cert::rdr_metadata_name(ctx.namespace()),
            newest: ctx.version(),
            metadata: metadata_data(ctx.namespace(), &ctx.rdr_name(), ctx.version()),
            versions: BTreeMap::from([(ctx.version(), data.raw().clone())]),
            manifests: HashMap::new(),
            enc_prefix: super::enc::prefix(ctx.namespace()),
            enc: super::enc::EncSet::default(),
            namespace: ctx.namespace().clone(),
            issuers: super::enc::HeldIssuers::default(),
        }
    }

    /// Serve version `ctx` (signed Data `data`) too; the metadata names it
    /// when it is the newest held.
    fn add(&mut self, ctx: &SignedTrustContext, data: &Data) {
        self.versions.insert(ctx.version(), data.raw().clone());
        if ctx.version() >= self.newest {
            self.newest = ctx.version();
            self.metadata = metadata_data(ctx.namespace(), &ctx.rdr_name(), ctx.version());
        }
    }

    /// Serve the cut manifest packet `wire` too, by its name and by its
    /// full name; one under another prefix than the namespace's
    /// trust-context prefix, or not a Data packet, is not served.
    fn add_manifest(&mut self, wire: &Bytes) -> bool {
        let Ok(data) = Data::decode(wire.clone()) else {
            return false;
        };
        if !data.name.has_prefix(&self.prefix) {
            return false;
        }
        let full = (*data.name)
            .clone()
            .append_implicit_digest(data.implicit_digest());
        self.manifests.insert(full, wire.clone());
        true
    }

    /// `<ns>/32=trust-context/v=<newest>`.
    fn newest_name(&self) -> Name {
        self.prefix.clone().append_version(self.newest)
    }
}

/// The published set: swapped whole on change, so the serve loop reads a
/// consistent snapshot without holding a lock across a reply.
type Snapshot = Arc<Vec<Published>>;

/// The publisher between engine build (its face is attached) and spawn (its
/// FIB entries are installed and the serve loop starts).
pub struct ContextPublisher {
    face_id: FaceId,
    handle: InProcHandle,
    contexts: Vec<Published>,
}

/// Read `store` — each namespace's newest version and every version kept
/// beside it — and build the replies. Returns the face (`face_id`) to
/// attach to the engine. The face exists even when
/// nothing is stored yet, so a context adopted at runtime can be published
/// (an unreadable store is logged, like the keyring load beside it).
pub fn prepare(store: &dyn ContextStore, face_id: FaceId) -> (InProcFace, ContextPublisher) {
    let stored = match store.stored_contexts() {
        Ok(stored) => stored,
        Err(e) => {
            tracing::warn!(target: "security", error = %e, "cannot read trust contexts to publish");
            Vec::new()
        }
    };
    let not_published = |path: &str, e: &dyn std::fmt::Display| {
        tracing::warn!(
            target: "security",
            path = %path,
            error = %e,
            "not publishing stored trust context"
        )
    };
    let mut contexts = Vec::with_capacity(stored.len());
    for stored in stored {
        let (ctx, data) = match stored.read {
            Ok(read) => read,
            Err(e) => {
                not_published(&stored.location, &e);
                continue;
            }
        };
        let mut published = Published::new(&ctx, &data);
        match store.stored_versions(ctx.namespace()) {
            Ok(versions) => {
                for version in versions {
                    match version.read {
                        Ok((ctx, data)) => published.add(&ctx, &data),
                        Err(e) => not_published(&version.location, &e),
                    }
                }
            }
            Err(e) => not_published(&store.location(), &e),
        }
        match store.stored_cut_manifests(ctx.namespace()) {
            Ok(packets) => {
                for wire in &packets {
                    published.add_manifest(wire);
                }
            }
            Err(e) => not_published(&store.location(), &e),
        }
        // What a root operation signed while this device was stopped is
        // served from the first moment, with the version listing it: moved
        // out of the outbox before the stored packets are read.
        if let Err(e) = store.take_enc_outbox(ctx.namespace()) {
            not_published(&store.location(), &e);
        }
        match store.stored_enc_packets(ctx.namespace()) {
            Ok(packets) => {
                for wire in &packets {
                    // Kept once validated; one resting on a key the held
                    // version revokes is served no more (the follower
                    // drops it from the store).
                    if Data::decode(wire.clone())
                        .is_ok_and(|data| super::enc::revoked_by(&ctx, &data))
                    {
                        continue;
                    }
                    if !published.enc.add(ctx.namespace(), wire) {
                        published.issuers.add(wire);
                    }
                }
            }
            Err(e) => not_published(&store.location(), &e),
        }
        contexts.push(published);
    }
    if contexts.is_empty() {
        tracing::info!(
            target: "security",
            store = %store.location(),
            "no stored trust context to publish yet"
        );
    }
    let (face, handle) = InProcFace::new(face_id, 64);
    (
        face,
        ContextPublisher {
            face_id,
            handle,
            contexts,
        },
    )
}

/// The RDR metadata Data for the context `versioned` of `namespace`:
/// `<ns>/32=trust-context/32=metadata/v=<version>/seg=0`, Content = the
/// versioned Name only (no segment fields: the context is one Data).
///
/// Signed with DigestSha256, not the node key. The metadata is an
/// unauthenticated pointer by design: an adopter holds only the anchor
/// fingerprint and cannot check a node signature, and `fetch_context` confines
/// the pointer to `<ns>/32=trust-context/v=<N>` before the pinned context
/// signature decides trust. A node-key signature would also be *rejected*:
/// every forwarder that holds this namespace's context validates Data arriving
/// on a non-local face against the generated schema, which has no rule for the
/// metadata name (`ndn-fwd schema explain` → deny), so a key-signed metadata
/// Data is dropped one hop away; DigestSha256 is accepted as integrity-only.
fn metadata_data(namespace: &Name, versioned: &Name, version: u64) -> Bytes {
    let content = MetaData {
        versioned_name: versioned.clone(),
        ..MetaData::default()
    }
    .encode();
    let name = ndn_cert::rdr_metadata_name(namespace)
        .append_version(version)
        .append_segment(0);
    DataBuilder::new(name, &content)
        .freshness(METADATA_FRESHNESS)
        .build()
}

/// What to answer an Interest named `name` (`can_be_prefix` as it says)
/// with: a stored wire, or `None` for a Nack.
fn answer<'a>(contexts: &'a [Published], name: &Name, can_be_prefix: bool) -> Option<&'a Bytes> {
    contexts.iter().find_map(|c| {
        if *name == c.metadata_name {
            return Some(&c.metadata);
        }
        if name.has_prefix(&c.enc_prefix) {
            return c.enc.answer(name, can_be_prefix);
        }
        if !name.has_prefix(&c.prefix) {
            return name
                .has_prefix(&c.namespace)
                .then(|| c.issuers.answer(name, can_be_prefix))
                .flatten();
        }
        // A cut manifest packet, by full name, or by name.
        if let Some(wire) = c.manifests.get(name) {
            return Some(wire);
        }
        if let Some((_, wire)) = c
            .manifests
            .iter()
            .find(|(full, _)| full.len() == name.len() + 1 && full.has_prefix(name))
        {
            return Some(wire);
        }
        // Exactly `<ns>/32=trust-context/v=<N>`, the version in canonical
        // (shortest) form: the stored Data's name, never a different
        // encoding of the same number.
        if name.len() != c.prefix.len() + 1 {
            return None;
        }
        let last = name.components().last()?;
        let version = last.as_version()?;
        if *last != ndn_packet::NameComponent::version(version) {
            return None;
        }
        c.versions.get(&version)
    })
}

/// `current` with version `ctx` (signed Data `data`) added to its
/// namespace's entry, or as a new entry for a namespace not published yet.
fn with_version(current: &[Published], ctx: &SignedTrustContext, data: &Data) -> Vec<Published> {
    let prefix = ndn_cert::rdr_prefix(ctx.namespace());
    let mut next = current.to_vec();
    match next.iter_mut().find(|c| c.prefix == prefix) {
        Some(entry) => entry.add(ctx, data),
        None => next.push(Published::new(ctx, data)),
    }
    next
}

impl ContextPublisher {
    /// Install one FIB entry per published context and start serving, on a
    /// task of `tasks` that ends at `cancel` (cancel, then close and await
    /// `tasks`: it has ended). Returns the handle that publishes contexts
    /// adopted later.
    pub fn spawn(
        self,
        engine: &ForwarderEngine,
        cancel: CancellationToken,
        tasks: &TaskTracker,
    ) -> PublishedContexts {
        for c in &self.contexts {
            log_published(engine, c, self.face_id);
        }
        let bypassed: Arc<Mutex<HashMap<Name, usize>>> = Arc::new(Mutex::new(HashMap::new()));
        let published = PublishedContexts {
            engine: engine.clone(),
            face_id: self.face_id,
            list: Arc::new(RwLock::new(Arc::new(self.contexts))),
            bypassed: Arc::clone(&bypassed),
            changed: tokio::sync::watch::Sender::new(()),
        };
        let list = Arc::clone(&published.list);
        // The held routes follow the FIB: on every change each one (the
        // namespace's, and its encryption packets' unless bypassed) joins an
        // entry at its prefix, stands where nothing covers it, or leaves
        // when left alone under a shorter route ([`route_held`]).
        let (watched, watcher_list, mut changes, held_face, watcher_bypassed) = (
            engine.clone(),
            Arc::clone(&list),
            engine.fib().changes(),
            self.face_id,
            Arc::clone(&bypassed),
        );
        let watcher_cancel = cancel.clone();
        tasks.spawn(async move {
            loop {
                let held: Vec<(Name, Name)> = watcher_list
                    .read()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .iter()
                    .map(|c| (c.namespace.clone(), c.enc_prefix.clone()))
                    .collect();
                for (ns, enc) in &held {
                    route_held(&watched, ns, held_face);
                    let skipped = watcher_bypassed
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .contains_key(enc);
                    if !skipped {
                        route_held(&watched, enc, held_face);
                    }
                }
                tokio::select! {
                    biased;
                    _ = watcher_cancel.cancelled() => return,
                    changed = changes.changed() => if changed.is_err() { return },
                }
            }
        });
        let (engine, face_id) = (engine.clone(), self.face_id);
        let producer = Producer::from_handle(self.handle, Name::root());
        tasks.spawn(async move {
            let serving = producer.serve(|interest, responder| {
                let snapshot: Snapshot =
                    Arc::clone(&list.read().unwrap_or_else(|poisoned| poisoned.into_inner()));
                let engine = engine.clone();
                let bypassed = Arc::clone(&bypassed);
                async move {
                    let name = &interest.name;
                    // Reached through a held route: it is checked against
                    // the FIB as it is first (a change not yet seen by the
                    // watcher above).
                    if let Some(c) = snapshot.iter().find(|c| {
                        name.has_prefix(&c.namespace)
                            && !name.has_prefix(&c.prefix)
                            && !name.has_prefix(&c.enc_prefix)
                    }) {
                        route_held(&engine, &c.namespace, face_id);
                    }
                    // Versions are answered only while their own route
                    // toward this publisher stands, and encryption packets
                    // only while no fetch bypasses them: one withdrawn (a
                    // bypass, a fetch that must reach the network) is never
                    // answered through the held route.
                    let unrouted = snapshot.iter().any(|c| {
                        (name.has_prefix(&c.prefix)
                            && !engine.fib().get(&c.prefix).is_some_and(|e| {
                                e.nexthops.iter().any(|hop| hop.face_id == face_id)
                            }))
                            || (name.has_prefix(&c.enc_prefix)
                                && bypassed
                                    .lock()
                                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                                    .contains_key(&c.enc_prefix))
                    });
                    let reply = if unrouted {
                        None
                    } else {
                        answer(&snapshot, name, interest.selectors().can_be_prefix)
                    };
                    let sent = match reply {
                        Some(wire) => responder.respond_bytes(wire.clone()).await,
                        None => responder.nack(NackReason::NoRoute).await,
                    };
                    if let Err(e) = sent {
                        tracing::debug!(
                            target: "security",
                            name = %interest.name,
                            error = %e,
                            "trust-context reply not sent"
                        );
                    }
                }
            });
            let served = tokio::select! {
                biased;
                _ = cancel.cancelled() => return,
                served = serving => served,
            };
            if let Err(e) = served {
                tracing::error!(target: "security", error = %e, "trust-context publisher exited");
            }
        });
        published
    }
}

fn log_published(engine: &ForwarderEngine, c: &Published, face_id: FaceId) {
    engine.fib().add_nexthop(&c.prefix, face_id, 0);
    route_held(engine, &c.enc_prefix, face_id);
    route_held(engine, &c.namespace, face_id);
    tracing::info!(
        target: "security",
        prefix = %c.prefix,
        context = %c.newest_name(),
        versions = c.versions.len(),
        face = face_id.0,
        "publishing trust context (RDR)"
    );
}

/// Route `namespace` toward the publisher's held issuers at
/// [`HELD_ROUTE_COST`] only where that adds a fallback and shadows nothing:
/// beside an entry at `namespace` itself (the upstream route there, in the
/// same entry), or when no route covers `namespace` at all. A new entry at
/// `namespace` under a shorter route (`/`, a hub's default) would win every
/// Interest under `namespace` by longest-prefix match and Nack it here; a
/// held route found left alone under one leaves ([`shadowing`]).
/// Writes only when the route must change, so the FIB watcher that runs it
/// on every change settles.
fn route_held(engine: &ForwarderEngine, namespace: &Name, face_id: FaceId) {
    let fib = engine.fib();
    let entry = fib.get(namespace);
    let held = entry
        .as_ref()
        .is_some_and(|e| e.nexthops.iter().any(|hop| hop.face_id == face_id));
    if shadowing(engine, namespace, face_id) {
        fib.remove_nexthop(namespace, face_id);
    } else if !held && (entry.is_some() || fib.lpm(namespace).is_none()) {
        fib.add_nexthop(namespace, face_id, HELD_ROUTE_COST);
    }
}

/// Whether the held route of `namespace` (this publisher's `face_id`) is
/// left alone in its entry while a shorter route covers `namespace`: it
/// would then win every Interest under `namespace` by longest-prefix match
/// (its upstream route there was removed after it joined, or the covering
/// route came after it). Checked on every FIB change, on every
/// publication and on every Interest the held route brings.
fn shadowing(engine: &ForwarderEngine, namespace: &Name, face_id: FaceId) -> bool {
    let fib = engine.fib();
    let alone = fib
        .get(namespace)
        .is_some_and(|e| e.nexthops.iter().all(|hop| hop.face_id == face_id));
    alone
        && !namespace.is_empty()
        && fib
            .lpm(&Name::from_components(
                namespace.components()[..namespace.len() - 1]
                    .iter()
                    .cloned(),
            ))
            .is_some()
}

/// The running publisher's set of contexts, shared with the adoption backend.
#[derive(Clone)]
pub struct PublishedContexts {
    engine: ForwarderEngine,
    face_id: FaceId,
    list: Arc<RwLock<Snapshot>>,
    /// `/<ns>/32=trust-context` prefixes whose FIB entry toward this
    /// publisher is withdrawn, with how many adoption fetches need it so.
    bypassed: Arc<Mutex<HashMap<Name, usize>>>,
    /// Told when the newest version of a namespace changes.
    changed: tokio::sync::watch::Sender<()>,
}

impl PublishedContexts {
    /// Wakes each time the newest published version of a namespace changes;
    /// a version is published once it is stored.
    pub(crate) fn changes(&self) -> tokio::sync::watch::Receiver<()> {
        self.changed.subscribe()
    }

    /// The newest version of `namespace` published.
    pub(crate) fn newest(&self, namespace: &Name) -> Option<u64> {
        let list = self
            .list
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        list.iter()
            .find(|c| c.namespace == *namespace)
            .map(|c| c.newest)
    }

    /// Serve version `ctx` (signed Data `data`) from now on, beside the
    /// versions of its namespace served already; the metadata names it when
    /// it is the newest.
    ///
    /// When the newest version changes, the metadata this node answered
    /// before (`<ns>/32=trust-context/32=metadata/...`) is evicted from the
    /// node's own Content Store before this returns: the new set is swapped
    /// in first, then the store is purged, so no Interest after `publish`
    /// is answered with a pointer to the superseded version (without this, a
    /// cached pointer satisfies MustBeFresh for up to [`METADATA_FRESHNESS`]
    /// and a downstream refresh reports `upstream-older`/`behind`). The
    /// versioned contexts themselves are immutable and stay cached.
    pub fn publish(&self, ctx: &SignedTrustContext, data: &Data) {
        let prefix = ndn_cert::rdr_prefix(ctx.namespace());
        let bypassed = self.lock_bypassed();
        for prefix in [prefix.clone(), super::enc::prefix(ctx.namespace())] {
            if !bypassed.contains_key(&prefix) {
                // Else routed toward the publisher again when the fetch ends.
                self.route(&prefix);
            }
        }
        route_held(&self.engine, ctx.namespace(), self.face_id);
        tracing::info!(
            target: "security",
            context = %ctx.rdr_name(),
            face = self.face_id.0,
            "publishing trust context (RDR)"
        );
        let newest_changed = {
            // Swapped under `bypassed` so a bypass ending meanwhile sees the
            // namespace and routes it back here.
            let mut list = self
                .list
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let before = list.iter().find(|c| c.prefix == prefix).map(|c| c.newest);
            *list = Arc::new(with_version(&list, ctx, data));
            // A namespace new to the publisher may still have a pointer
            // cached from the fetch that brought it here.
            before.is_none_or(|newest| ctx.version() > newest)
        };
        drop(bypassed);
        if newest_changed {
            forget_cached_metadata(&self.engine, ctx.namespace());
            self.changed.send_replace(());
        }
    }

    /// Serve the cut manifest packets `packets` (Data wires) of
    /// `namespace`, by name and by full name, beside its versions. Nothing
    /// is served for a namespace this publisher does not publish (its
    /// packets are served once a version of it is, from the store).
    /// Returns how many packets are newly served.
    pub fn publish_cut_manifests(&self, namespace: &Name, packets: &[Bytes]) -> usize {
        let prefix = ndn_cert::rdr_prefix(namespace);
        let mut list = self
            .list
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut next = list.to_vec();
        let Some(entry) = next.iter_mut().find(|c| c.prefix == prefix) else {
            return 0;
        };
        let before = entry.manifests.len();
        for wire in packets {
            entry.add_manifest(wire);
        }
        let added = entry.manifests.len() - before;
        *list = Arc::new(next);
        added
    }

    /// Serve the person encryption packets `packets` (Data wires) of
    /// `namespace` under `<ns>/32=enc` (the publisher's `admits` decides which
    /// are kept), beside its versions. Nothing is served for a namespace
    /// this publisher does not publish. Returns how many are newly served.
    pub fn publish_enc(&self, namespace: &Name, packets: &[Bytes]) -> usize {
        let prefix = ndn_cert::rdr_prefix(namespace);
        let mut list = self
            .list
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut next = list.to_vec();
        let Some(entry) = next.iter_mut().find(|c| c.prefix == prefix) else {
            return 0;
        };
        let added = packets
            .iter()
            .filter(|wire| entry.enc.add(namespace, wire))
            .count();
        *list = Arc::new(next);
        added
    }

    /// Serve the issuer certificates `certs` (Data wires, validated on the
    /// chain of an encryption packet kept) of `namespace` under `<ns>`,
    /// each in place of an older copy of its key, behind every upstream
    /// route ([`HELD_ROUTE_COST`]). Returns how many are newly served.
    pub fn publish_issuers(&self, namespace: &Name, certs: &[Bytes]) -> usize {
        let prefix = ndn_cert::rdr_prefix(namespace);
        let mut list = self
            .list
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut next = list.to_vec();
        let Some(entry) = next.iter_mut().find(|c| c.prefix == prefix) else {
            return 0;
        };
        let added = certs.iter().filter(|wire| entry.issuers.add(wire)).count();
        *list = Arc::new(next);
        route_held(&self.engine, namespace, self.face_id);
        added
    }

    /// Serve the encryption packets and issuer certificates named `names`
    /// of `namespace` no more (they rest on a key a version revokes).
    pub fn withdraw_enc(&self, namespace: &Name, names: &[Name]) {
        let prefix = ndn_cert::rdr_prefix(namespace);
        let mut list = self
            .list
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut next = list.to_vec();
        let Some(entry) = next.iter_mut().find(|c| c.prefix == prefix) else {
            return;
        };
        for name in names {
            entry.enc.remove(name);
            entry.issuers.remove(name);
        }
        *list = Arc::new(next);
    }

    /// Serve nothing of `namespace` from now on (it was forgotten): its
    /// versions, metadata and cut manifest packets leave the published set
    /// and its FIB entry toward this publisher is removed, then everything
    /// under its trust-context prefix is evicted from this node's own
    /// Content Store before this returns, so no Interest after `withdraw`
    /// is answered with any of it here. Returns whether it was published.
    pub fn withdraw(&self, namespace: &Name) -> bool {
        let prefix = ndn_cert::rdr_prefix(namespace);
        let withdrawn = {
            // Under `bypassed`, so a bypass ending meanwhile finds the
            // namespace gone and does not route it back here.
            let _bypassed = self.lock_bypassed();
            let mut list = self
                .list
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let before = list.len();
            let next: Vec<Published> = list
                .iter()
                .filter(|c| c.prefix != prefix)
                .cloned()
                .collect();
            let withdrawn = next.len() != before;
            *list = Arc::new(next);
            self.engine.fib().remove_nexthop(&prefix, self.face_id);
            self.engine
                .fib()
                .remove_nexthop(&super::enc::prefix(namespace), self.face_id);
            self.engine.fib().remove_nexthop(namespace, self.face_id);
            withdrawn
        };
        let evicted = evict_now(self.engine.cs().as_ref(), &prefix);
        tracing::info!(
            target: "security",
            prefix = %prefix,
            withdrawn,
            evicted,
            "no longer publishing trust context (RDR)"
        );
        withdrawn
    }

    /// While the returned guard lives, Interests under `namespace`'s
    /// trust-context prefix are not routed to this publisher, so an adoption
    /// or refresh fetch reaches the forwarders that serve the namespace
    /// instead of being answered with the version this node already holds
    /// (which would make a newer version impossible to fetch).
    pub fn bypass(&self, namespace: &Name) -> PublisherBypass {
        self.bypass_prefix(ndn_cert::rdr_prefix(namespace))
    }

    /// As [`bypass`](Self::bypass), for the namespace's person encryption
    /// packets (`<ns>/32=enc`): while the guard lives, a fetch of them
    /// reaches the nodes that serve the namespace, never the copies this
    /// node keeps.
    pub fn bypass_enc(&self, namespace: &Name) -> PublisherBypass {
        self.bypass_prefix(super::enc::prefix(namespace))
    }

    fn bypass_prefix(&self, prefix: Name) -> PublisherBypass {
        let mut bypassed = self.lock_bypassed();
        let count = bypassed.entry(prefix.clone()).or_insert(0);
        if *count == 0 {
            self.engine.fib().remove_nexthop(&prefix, self.face_id);
        }
        *count += 1;
        PublisherBypass {
            published: self.clone(),
            prefix,
        }
    }

    fn lock_bypassed(&self) -> std::sync::MutexGuard<'_, HashMap<Name, usize>> {
        self.bypassed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Route `prefix` toward this publisher: a trust-context prefix at cost
    /// 0 (its versions answer first), an encryption prefix as a held route
    /// behind every upstream path ([`route_held`]): a packet this node does
    /// not keep is fetched from the nodes that publish it.
    fn route(&self, prefix: &Name) {
        let enc = prefix
            .components()
            .last()
            .is_some_and(|c| *c == ndn_packet::NameComponent::keyword(Bytes::from_static(b"enc")));
        if enc {
            route_held(&self.engine, prefix, self.face_id);
        } else {
            self.engine.fib().add_nexthop(prefix, self.face_id, 0);
        }
    }
}

/// Evict `namespace`'s trust-context metadata
/// (`<ns>/32=trust-context/32=metadata/...`) from this node's own Content
/// Store, returning once it is gone. Done when this node publishes a newer
/// version (its old pointer is superseded) and before it asks the network
/// for the newest version (refresh, adoption by fetch): a pointer it cached
/// from an earlier fetch satisfies MustBeFresh for up to
/// [`METADATA_FRESHNESS`] and would otherwise answer the question locally
/// with a version it already holds.
pub fn forget_cached_metadata(engine: &ForwarderEngine, namespace: &Name) {
    let metadata = ndn_cert::rdr_metadata_name(namespace);
    let evicted = evict_now(engine.cs().as_ref(), &metadata);
    tracing::debug!(
        target: "security",
        metadata = %metadata,
        evicted,
        "trust-context metadata dropped from the content store"
    );
}

/// Evict everything under `namespace`'s trust-context prefix
/// (`<ns>/32=trust-context`: metadata and every version) from this node's
/// own Content Store, returning once it is gone. Done, under the
/// publisher's bypass, before a confirmation by name of versions taken
/// offline: a copy this node published or cached is no evidence of what
/// the namespace's network serves.
pub fn forget_cached_contexts(engine: &ForwarderEngine, namespace: &Name) {
    let prefix = ndn_cert::rdr_prefix(namespace);
    let evicted = evict_now(engine.cs().as_ref(), &prefix);
    tracing::debug!(
        target: "security",
        prefix = %prefix,
        evicted,
        "trust-context versions dropped from the content store"
    );
}

/// Evict everything under `prefix` from `cs` and return once it is gone.
/// Every in-tree store (LRU, sharded, sqlite, fjall) does its work under a
/// synchronous lock and completes on the first poll; a store that does
/// suspend is driven to completion on this thread (inside `block_in_place`
/// on a multi-thread runtime), so the caller never returns before the
/// eviction.
fn evict_now(cs: &dyn ndn_store::ErasedContentStore, prefix: &Name) -> usize {
    use std::task::{Context, Poll, Wake, Waker};
    struct Unpark(std::thread::Thread);
    impl Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let mut eviction = cs.evict_prefix_erased(prefix, None);
    let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    if let Poll::Ready(evicted) = eviction.as_mut().poll(&mut cx) {
        return evicted;
    }
    let mut drive = || loop {
        match eviction.as_mut().poll(&mut cx) {
            Poll::Ready(evicted) => return evicted,
            Poll::Pending => std::thread::park(),
        }
    };
    match tokio::runtime::Handle::try_current() {
        Ok(rt) if rt.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(drive)
        }
        _ => drive(),
    }
}

/// See [`PublishedContexts::bypass`]; routes the prefix back to the
/// publisher on drop (if it still publishes it and no other fetch runs).
pub struct PublisherBypass {
    published: PublishedContexts,
    prefix: Name,
}

impl Drop for PublisherBypass {
    fn drop(&mut self) {
        let p = &self.published;
        let mut bypassed = p.lock_bypassed();
        let Some(count) = bypassed.get_mut(&self.prefix) else {
            return;
        };
        *count -= 1;
        if *count > 0 {
            return;
        }
        bypassed.remove(&self.prefix);
        let list = p
            .list
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if list
            .iter()
            .any(|c| c.prefix == self.prefix || c.enc_prefix == self.prefix)
        {
            p.route(&self.prefix);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::{Participant, ParticipantParts, PibContextStore};
    use ndn_packet::Data;

    const FACE: FaceId = FaceId(0xFFFF_0005);

    fn published(dir: &Path) -> Vec<Published> {
        prepare(&PibContextStore::new(dir), FACE).1.contexts
    }

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    /// What an exact (not CanBePrefix) Interest for `name` is answered with.
    fn answer<'a>(contexts: &'a [Published], name: &Name) -> Option<&'a Bytes> {
        super::answer(contexts, name, false)
    }

    fn stored(dir: &Path, ns: &str) -> ndn_cert::NamespaceInit {
        let root_dev =
            ndn_cert::init_namespace(&ndn_security::SecurityManager::new(), &n(ns)).unwrap();
        ndn_cert::persist_context(dir, &root_dev.context, &root_dev.context_data).unwrap();
        root_dev
    }

    #[test]
    fn serves_stored_context_verbatim_and_metadata_naming_it() {
        let dir = tempfile::tempdir().unwrap();
        let bob = stored(dir.path(), "/home/bob");
        let alice = stored(dir.path(), "/home/alice");
        let contexts = published(dir.path());

        for root_dev in [&bob, &alice] {
            let ns = root_dev.context.namespace();
            let versioned = root_dev.context.rdr_name();
            // Exact versioned name → the stored signed Data, byte-identical.
            assert_eq!(
                answer(&contexts, &versioned),
                Some(root_dev.context_data.raw())
            );
            // Metadata → RDR Name-only content pointing at exactly that name,
            // under this namespace (what `fetch_context` accepts).
            let wire =
                answer(&contexts, &ndn_cert::rdr_metadata_name(ns)).expect("metadata served");
            let meta = Data::decode(wire.clone()).unwrap();
            assert!(meta.name.has_prefix(&ndn_cert::rdr_metadata_name(ns)));
            let content = meta.content().unwrap();
            assert_eq!(*content, versioned.encode_to_tlv());
            assert_eq!(ndn_cert::context_pointer(ns, content).unwrap(), versioned);
            assert_eq!(
                meta.meta_info().and_then(|m| m.freshness_period),
                Some(METADATA_FRESHNESS)
            );
        }
        // Another version, the bare prefix, or anything else → Nack.
        for other in [
            "/home/bob/32=trust-context/v=2",
            "/home/bob/32=trust-context",
            "/home/bob/32=trust-context/32=metadata/v=1/seg=0",
            "/home/eve/32=trust-context/32=metadata",
        ] {
            assert_eq!(answer(&contexts, &n(other)), None, "{other}");
        }
    }

    /// A version component in a non-canonical width (`v=1` as `00 01`) names
    /// no stored Data: answering it would return a Data whose name differs
    /// from the Interest's.
    #[test]
    fn a_non_canonical_version_is_not_answered() {
        let dir = tempfile::tempdir().unwrap();
        let bob = stored(dir.path(), "/home/bob");
        let contexts = published(dir.path());
        let canonical = bob.context.rdr_name();
        assert_eq!(answer(&contexts, &canonical), Some(bob.context_data.raw()));
        let prefix = ndn_cert::rdr_prefix(bob.context.namespace());
        let padded = prefix.append_component(ndn_packet::NameComponent::new(
            ndn_packet::tlv_type::VERSION,
            Bytes::from_static(&[0, 1]),
        ));
        assert_eq!(padded.components().last().unwrap().as_version(), Some(1));
        assert_eq!(answer(&contexts, &padded), None);
    }

    #[test]
    fn damaged_store_file_is_not_published() {
        let dir = tempfile::tempdir().unwrap();
        stored(dir.path(), "/home/bob");
        let path = ndn_cert::context_file_path(dir.path(), &n("/home/bob"));
        std::fs::write(&path, b"not a Data packet").unwrap();
        assert!(published(dir.path()).is_empty());
    }

    #[test]
    fn empty_store_publishes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        assert!(published(dir.path()).is_empty());
    }

    /// Every version a node held is served by its exact name — from the
    /// store at start and as versions are added at runtime — so nodes behind
    /// it can follow the namespace version by version; the metadata names
    /// the newest, and adding an older version (one walked through) never
    /// moves it back. Each namespace keeps its own entry.
    #[test]
    fn every_version_held_is_served_and_the_metadata_names_the_newest() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = ndn_security::SecurityManager::new();
        let bob = ndn_cert::init_namespace(&mgr, &n("/home/bob")).unwrap();
        let signer = mgr.get_signer_sync(&bob.anchor_key).unwrap();
        let content = bob.context.encode_content();
        let version = |v: u64| {
            let ctx = SignedTrustContext::decode_content(&content, v).unwrap();
            let data = ctx.sign_into_data(signer.as_ref()).unwrap();
            (ctx, data)
        };
        let newest_named = |contexts: &[Published]| {
            let wire = answer(contexts, &ndn_cert::rdr_metadata_name(&n("/home/bob"))).unwrap();
            let meta = Data::decode(wire.clone()).unwrap();
            ndn_cert::context_pointer(&n("/home/bob"), meta.content().unwrap()).unwrap()
        };
        let (v1, v2, v3) = (version(1), version(2), version(3));
        for (ctx, data) in [&v1, &v2] {
            ndn_cert::persist_context(dir.path(), ctx, data).unwrap();
        }

        let start = published(dir.path());
        for (ctx, data) in [&v1, &v2] {
            assert_eq!(answer(&start, &ctx.rdr_name()), Some(data.raw()));
        }
        assert_eq!(newest_named(&start), v2.0.rdr_name());

        let added = with_version(&start, &v3.0, &v3.1);
        assert_eq!(answer(&added, &v3.0.rdr_name()), Some(v3.1.raw()));
        assert_eq!(newest_named(&added), v3.0.rdr_name());
        let again = with_version(&added, &v1.0, &v1.1);
        assert_eq!(
            newest_named(&again),
            v3.0.rdr_name(),
            "an older version never moves it back"
        );
        for (ctx, data) in [&v1, &v2, &v3] {
            assert_eq!(answer(&again, &ctx.rdr_name()), Some(data.raw()));
        }

        let alice =
            ndn_cert::init_namespace(&ndn_security::SecurityManager::new(), &n("/home/alice"))
                .unwrap();
        let both = with_version(&again, &alice.context, &alice.context_data);
        assert_eq!(both.len(), 2);
        assert_eq!(
            answer(&both, &alice.context.rdr_name()),
            Some(alice.context_data.raw())
        );
        assert_eq!(newest_named(&both), v3.0.rdr_name());
    }

    /// While the node adopts a namespace by fetching, Interests for its
    /// trust context go where the namespace is served (here: the `/home/bob`
    /// route), not to this node's own publisher holding an older version;
    /// afterwards the publisher serves again.
    #[tokio::test]
    async fn adoption_fetches_bypass_the_local_publisher() {
        let dir = tempfile::tempdir().unwrap();
        stored(dir.path(), "/home/bob");
        let (face, publisher) = prepare(&PibContextStore::new(dir.path()), FACE);
        let publisher_face = publisher.face_id;
        let (engine, shutdown) =
            ndn_engine::EngineBuilder::new(ndn_engine::EngineConfig::default())
                .face(face)
                .build()
                .await
                .unwrap();
        let published = publisher.spawn(
            &engine,
            tokio_util::sync::CancellationToken::new(),
            &tokio_util::task::TaskTracker::new(),
        );
        let upstream = FaceId(4242);
        engine.fib().add_nexthop(&n("/home/bob"), upstream, 0);
        let metadata = ndn_cert::rdr_metadata_name(&n("/home/bob"));
        let next_face = |e: &ForwarderEngine| e.fib().lpm(&metadata).unwrap().nexthops[0].face_id;
        assert_eq!(next_face(&engine), publisher_face);

        let first = published.bypass(&n("/home/bob"));
        let second = published.bypass(&n("/home/bob"));
        assert_eq!(next_face(&engine), upstream);
        drop(first);
        assert_eq!(next_face(&engine), upstream, "another fetch still runs");
        drop(second);
        assert_eq!(next_face(&engine), publisher_face);
        shutdown.shutdown().await;
    }

    /// The held route left alone at `/home/bob` (its upstream route there
    /// removed after it joined) leaves on that FIB change, so the shorter
    /// route `/` still carries an Interest under `/home/bob`. With nothing
    /// covering `/home/bob` it stands again (the escrow case), and leaves
    /// again when a covering route appears.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_held_route_left_alone_never_shadows_a_shorter_route() {
        use ndn_app::EngineAppExt as _;
        let dir = tempfile::tempdir().unwrap();
        stored(dir.path(), "/home/bob");
        let (face, publisher) = prepare(&PibContextStore::new(dir.path()), FACE);
        let (engine, shutdown) =
            ndn_engine::EngineBuilder::new(ndn_engine::EngineConfig::default())
                .face(face)
                .build()
                .await
                .unwrap();
        engine.cs().set_admit(false);
        engine.cs().set_serve(false);
        // A producer behind `/` answering everything.
        let hub = engine.faces().alloc_id();
        let (hub_face, hub_handle) = ndn_face::local::InProcFace::new(hub, 16);
        engine.add_face(hub_face, tokio_util::sync::CancellationToken::new());
        engine.fib().add_nexthop(&Name::root(), hub, 0);
        let producer = Producer::from_handle(hub_handle, Name::root());
        tokio::spawn(async move {
            let _ = producer
                .serve(|interest, responder| async move {
                    let wire = DataBuilder::new((*interest.name).clone(), b"hub").build();
                    let _ = responder.respond_bytes(wire).await;
                })
                .await;
        });
        let upstream = FaceId(4242);
        engine.fib().add_nexthop(&n("/home/bob"), upstream, 0);
        let _published = publisher.spawn(
            &engine,
            tokio_util::sync::CancellationToken::new(),
            &tokio_util::task::TaskTracker::new(),
        );
        let fib = engine.fib();
        let held = |fib: &ndn_engine::Fib| {
            fib.get(&n("/home/bob"))
                .is_some_and(|e| e.nexthops.iter().any(|h| h.face_id == FACE))
        };
        let settle = |want: bool| {
            let fib = Arc::clone(&fib);
            async move {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                while held(&fib) != want {
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "held route != {want}"
                    );
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
        };
        assert!(held(&fib), "joined beside the upstream route");
        fib.remove_nexthop(&n("/home/bob"), upstream);
        settle(false).await;

        let cancel = tokio_util::sync::CancellationToken::new();
        let _face = cancel.clone().drop_guard();
        let mut consumer = engine.app_consumer(cancel);
        let data = consumer
            .fetch_with(
                ndn_packet::encode::InterestBuilder::new(n("/home/bob/folder/page"))
                    .lifetime(Duration::from_secs(2)),
            )
            .await
            .expect("the shorter route carries it");
        assert_eq!(data.content().map(|c| c.to_vec()), Some(b"hub".to_vec()));
        assert!(fib.get(&n("/home/bob")).is_none(), "the held nexthop left");

        fib.remove_nexthop(&Name::root(), hub);
        settle(true).await;
        fib.add_nexthop(&Name::root(), hub, 0);
        settle(false).await;
        shutdown.shutdown().await;
    }

    /// The held-issuer route never shadows a shorter route: with only `/`
    /// covering `/home/bob`, an Interest under `/home/bob` still goes to
    /// that route's upstream (no `/home/bob` entry is made); with no route
    /// covering it, or an entry at `/home/bob` itself, the held face joins.
    #[tokio::test]
    async fn the_held_route_never_shadows_a_shorter_route() {
        let dir = tempfile::tempdir().unwrap();
        stored(dir.path(), "/home/bob");
        let (face, publisher) = prepare(&PibContextStore::new(dir.path()), FACE);
        let (engine, shutdown) =
            ndn_engine::EngineBuilder::new(ndn_engine::EngineConfig::default())
                .face(face)
                .build()
                .await
                .unwrap();
        let upstream = FaceId(4242);
        engine.fib().add_nexthop(&Name::root(), upstream, 0);
        let published = publisher.spawn(
            &engine,
            tokio_util::sync::CancellationToken::new(),
            &tokio_util::task::TaskTracker::new(),
        );
        published.publish_issuers(&n("/home/bob"), &[]);
        let data = n("/home/bob/folder/page");
        let hops = engine.fib().lpm(&data).unwrap().nexthops.clone();
        assert!(
            hops.iter().all(|h| h.face_id == upstream),
            "shadowed: {hops:?}"
        );

        engine.fib().add_nexthop(&n("/home/bob"), upstream, 0);
        published.publish_issuers(&n("/home/bob"), &[]);
        let hops = engine.fib().lpm(&data).unwrap().nexthops.clone();
        assert!(
            hops.iter()
                .any(|h| h.face_id == FACE && h.cost == HELD_ROUTE_COST)
        );
        shutdown.shutdown().await;
    }

    /// The encryption packets this node keeps answer behind every upstream
    /// path, as the held issuers do: an Interest under `<ns>/32=enc` for a
    /// packet it does not keep reaches the upstream that routes `<ns>/32=enc`
    /// (a relay's link to the root device) or `<ns>` (a device's link to its
    /// relay), never a Nack from this publisher.
    #[tokio::test(flavor = "multi_thread")]
    async fn encryption_packets_not_kept_are_fetched_upstream() {
        use ndn_app::EngineAppExt as _;
        let dir = tempfile::tempdir().unwrap();
        stored(dir.path(), "/home/bob");
        let (face, publisher) = prepare(&PibContextStore::new(dir.path()), FACE);
        let (engine, shutdown) =
            ndn_engine::EngineBuilder::new(ndn_engine::EngineConfig::default())
                .face(face)
                .build()
                .await
                .unwrap();
        engine.cs().set_admit(false);
        engine.cs().set_serve(false);
        let hub = engine.faces().alloc_id();
        let (hub_face, hub_handle) = ndn_face::local::InProcFace::new(hub, 16);
        engine.add_face(hub_face, tokio_util::sync::CancellationToken::new());
        let producer = Producer::from_handle(hub_handle, Name::root());
        tokio::spawn(async move {
            let _ = producer
                .serve(|interest, responder| async move {
                    let wire = DataBuilder::new((*interest.name).clone(), b"up").build();
                    let _ = responder.respond_bytes(wire).await;
                })
                .await;
        });
        let _published = publisher.spawn(
            &engine,
            tokio_util::sync::CancellationToken::new(),
            &tokio_util::task::TaskTracker::new(),
        );
        let cancel = tokio_util::sync::CancellationToken::new();
        let _face = cancel.clone().drop_guard();
        let mut consumer = engine.app_consumer(cancel);
        let enc = super::super::enc::prefix(&n("/home/bob"));
        for upstream in [enc.clone(), n("/home/bob")] {
            engine.fib().add_nexthop(&upstream, hub, 0);
            // The held routes follow the FIB on a watcher: wait until the
            // name's longest match reaches the upstream.
            let name = enc.clone().append("KEY").append("0011223344556677");
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while !engine
                .fib()
                .lpm(&name)
                .is_some_and(|e| e.nexthops.iter().any(|h| h.face_id == hub))
            {
                assert!(tokio::time::Instant::now() < deadline, "not settled");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let data = consumer
                .fetch_with(
                    ndn_packet::encode::InterestBuilder::new(
                        enc.clone().append("KEY").append("0011223344556677"),
                    )
                    .lifetime(Duration::from_secs(2)),
                )
                .await
                .unwrap_or_else(|e| panic!("upstream at {upstream}: {e}"));
            assert_eq!(data.content().map(|c| c.to_vec()), Some(b"up".to_vec()));
            engine.fib().remove_nexthop(&upstream, hub);
        }
        shutdown.shutdown().await;
    }

    /// A newer version purges the superseded metadata pointer from the
    /// node's own Content Store before `publish` returns, so the next
    /// discovery Interest reaches the publisher; the immutable versioned
    /// contexts stay cached, and adding an older version purges nothing.
    #[tokio::test]
    async fn a_newer_version_purges_the_cached_metadata_before_publish_returns() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = ndn_security::SecurityManager::new();
        let bob = ndn_cert::init_namespace(&mgr, &n("/home/bob")).unwrap();
        let signer = mgr.get_signer_sync(&bob.anchor_key).unwrap();
        let content = bob.context.encode_content();
        let version = |v: u64| {
            let ctx = SignedTrustContext::decode_content(&content, v).unwrap();
            let data = ctx.sign_into_data(signer.as_ref()).unwrap();
            (ctx, data)
        };
        let (v1, v2) = (version(1), version(2));
        ndn_cert::persist_context(dir.path(), &v1.0, &v1.1).unwrap();
        let (face, publisher) = prepare(&PibContextStore::new(dir.path()), FACE);
        let (engine, shutdown) =
            ndn_engine::EngineBuilder::new(ndn_engine::EngineConfig::default())
                .face(face)
                .build()
                .await
                .unwrap();
        let published = publisher.spawn(
            &engine,
            tokio_util::sync::CancellationToken::new(),
            &tokio_util::task::TaskTracker::new(),
        );
        let cs = engine.cs();
        let cache = |wire: Bytes| {
            let name = Arc::new(Name::clone(&Data::decode(wire.clone()).unwrap().name));
            let meta = ndn_store::CsMeta {
                stale_at: u64::MAX,
                revocation_epoch: None,
            };
            let cs = Arc::clone(&cs);
            async move { cs.insert_erased(wire, name, meta).await }
        };
        let ns = n("/home/bob");
        cache(metadata_data(&ns, &v1.0.rdr_name(), 1)).await;
        cache(v1.1.raw().clone()).await;
        assert_eq!(cs.len(), 2);

        published.publish(&v2.0, &v2.1);
        assert_eq!(cs.len(), 1, "the v1 pointer is gone, the v1 context stays");

        cache(metadata_data(&ns, &v2.0.rdr_name(), 2)).await;
        published.publish(&v1.0, &v1.1);
        assert_eq!(
            cs.len(),
            2,
            "an older version leaves the newest pointer cached"
        );
        shutdown.shutdown().await;
    }

    /// A refresh asks the network, not this node's Content Store: a pointer
    /// to the held version cached from an earlier fetch (still fresh) is
    /// dropped first, so the newer version upstream is found at once.
    #[tokio::test]
    async fn a_refresh_is_not_answered_by_this_nodes_cached_metadata() {
        let (upstream, device) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let mgr = ndn_security::SecurityManager::new();
        let bob = ndn_cert::init_namespace(&mgr, &n("/home/bob")).unwrap();
        let signer = mgr.get_signer_sync(&bob.anchor_key).unwrap();
        let content = bob.context.encode_content();
        let version = |v: u64| {
            let ctx = SignedTrustContext::decode_content(&content, v).unwrap();
            let data = ctx.sign_into_data(signer.as_ref()).unwrap();
            (ctx, data)
        };
        let (v1, v2) = (version(1), version(2));
        ndn_cert::persist_context(upstream.path(), &v2.0, &v2.1).unwrap();
        let (face, publisher) = prepare(&PibContextStore::new(upstream.path()), FACE);
        let (engine, shutdown) =
            ndn_engine::EngineBuilder::new(ndn_engine::EngineConfig::default())
                .security_profile(ndn_security::SecurityProfile::Disabled)
                .security(Arc::new(ndn_security::SecurityManager::new()))
                .face(face)
                .build()
                .await
                .unwrap();
        let _serving = publisher.spawn(
            &engine,
            tokio_util::sync::CancellationToken::new(),
            &tokio_util::task::TaskTracker::new(),
        );
        let ns = n("/home/bob");
        let stale = metadata_data(&ns, &v1.0.rdr_name(), 1);
        let name = Arc::new(Name::clone(&Data::decode(stale.clone()).unwrap().name));
        let fresh = ndn_store::CsMeta {
            stale_at: u64::MAX,
            revocation_epoch: None,
        };
        engine.cs().insert_erased(stale, name, fresh).await;
        let keyring = Arc::new(ndn_security::Keyring::new());
        keyring.adopt(Arc::new(version(1).0)).unwrap();
        let device = Participant::new(ParticipantParts {
            engine,
            keyring,
            store: Arc::new(PibContextStore::new(device.path())),
            publisher: None,
            own_certs: None,
            sync: None,
            cas: Vec::new(),
            words: Default::default(),
        });

        let results = crate::refresh::refresh_contexts(&device, Some(ns.clone()))
            .await
            .unwrap();
        assert_eq!(
            results[0].state,
            crate::RefreshState::Updated,
            "{:?}",
            results[0].detail
        );
        assert_eq!(device.keyring().version_of(&ns), Some(2));
        shutdown.shutdown().await;
    }
}

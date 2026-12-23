use std::sync::{Arc, OnceLock};

use anyhow::Result;
use ndn_discovery_core::{DiscoveryProtocol, NeighborTable, NoDiscovery};
use ndn_runtime::{Runtime, default_runtime};
use tokio_util::sync::CancellationToken;
use tracing::Instrument as _;

use ndn_packet::Name;
use ndn_security::{
    ReplayGuard, SchemaRule, SecurityManager, SecurityProfile, TrustSchema, Validator,
};
use ndn_store::{
    CsAdmissionPolicy, CsObserver, DeadNonceList, ErasedContentStore, LruCs, ObservableCs, Pit,
    StrategyTable,
};
use ndn_strategy::{BestRouteStrategy, MeasurementsTable, SignalsTable};
use ndn_transport::{FaceTable, Transport};

use crate::observability::targets as t;
use crate::{
    Fib, ForwarderEngine,
    discovery_context::EngineDiscoveryContext,
    dispatcher::PacketDispatcher,
    engine::{EngineInner, ShutdownHandle, TaskTracker},
    enricher::ContextEnricher,
    rib::Rib,
    routing::{RoutingManager, RoutingProtocol},
    stages::{
        CsInsertStage, CsLookupStage, ErasedStrategy, PitCheckStage, PitMatchStage, StrategyStage,
        TlvDecodeStage, ValidationStage,
    },
};

/// Tunable parameters for a [`ForwarderEngine`], consumed by [`EngineBuilder`].
///
/// Covers pipeline back-pressure (`pipeline_channel_cap`), Content Store size
/// (`cs_capacity_bytes`), the pipeline worker count, and related policy. Prefer
/// starting from [`EngineBuilder`] and overriding individual fields, so newly
/// added fields keep their defaults rather than needing every caller updated.
pub struct EngineConfig {
    pub pipeline_channel_cap: usize,
    pub cs_capacity_bytes: usize,
    /// Cache Data that no validator ever checked (see
    /// `CsInsertStage::admit_unverified`). Default `false` keeps the
    /// fail-secure invariant; set it only where trust is enforced above the
    /// forwarder.
    pub cs_admit_unverified: bool,
    /// Number of parallel pipeline processing threads.
    ///
    /// - `0` (default): auto-detect from available CPU parallelism.
    /// - `1`: single-threaded — all pipeline processing runs inline in the
    ///   pipeline runner task (lowest latency, no task spawn overhead).
    /// - `N > 1`: spawn per-packet tokio tasks so up to N pipeline passes
    ///   run in parallel across cores (highest throughput with fragmented
    ///   UDP traffic).
    pub pipeline_threads: usize,
    /// Pre-PIT replay-guard config. Default is "guard on, non-monotonic" —
    /// the safe choice for general-purpose forwarders where signed-Interest
    /// re-attaches after clock skew, device sleep, or process restart are
    /// legitimate.
    pub replay_guard: ReplayGuardConfig,
    /// Reflexive-forwarding defaults (enabled / per-face cap / lifetime). The
    /// values are runtime-mutable afterwards via the `reflexive` mgmt module.
    pub reflexive: crate::reflexive::ReflexiveConfig,
    /// Producer-region prefixes for NDNLPv2 ForwardingHint handling
    /// (NFD NetworkRegionTable). An Interest whose forwarding hint reaches one
    /// of these regions (a delegation is the region or an ancestor of it) has
    /// its hint stripped; otherwise it is forwarded toward the hint's
    /// delegation name. Empty (default) = no local producer region. A node's
    /// own names are not regions: see `NetworkRegionTable::add_own_name`.
    pub network_region: Vec<ndn_packet::Name>,
    /// Whether to opportunistically cache **unsolicited** Data (Data with no
    /// matching PIT entry, e.g. overheard on a broadcast/ad-hoc medium).
    /// Default `DropAll` (NFD parity); `AdmitNetwork` is the choice for a
    /// broadcast bearer. Admitted Data is cached only, never forwarded, and
    /// still must pass validation before entering the CS.
    pub unsolicited_data: crate::unsolicited::UnsolicitedDataPolicy,
    /// Which data-plane runtime to run. Default `Shared` (one pipeline over a
    /// single PIT). `Partitioned` selects the decode-in-RX + per-worker model
    /// and requires the `partitioned-fwd` feature (otherwise it falls back to
    /// `Shared` with a warning). See `crate::dispatcher::DataPlane`.
    pub data_plane: crate::dispatcher::DataPlane,
    /// Require cryptographic Data validation even on program faces
    /// ([`ndn_transport::FaceTrust::Program`]: in-process app faces, shared
    /// memory, Unix sockets of the daemon's user, root or a `[security]
    /// program_groups` member), which otherwise skip it.
    /// Every other face — TCP, UDP, WebTransport, QUIC, even to a loopback
    /// address — is always validated, whatever this says. Default `false`. Set
    /// `true` on a multi-tenant host so a local app cannot poison the CS or spoof
    /// another namespace; applied to every program face as it is added.
    pub require_local_validation: bool,
    /// The fan-out table for side (channel) frames: its bounds and the
    /// per-face rate defaults by face kind. See [`crate::side`].
    pub side: crate::side::SideConfig,
}

pub use crate::replay_guard_config::ReplayGuardConfig;

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            pipeline_channel_cap: 4096,
            cs_capacity_bytes: 64 * 1024 * 1024,
            cs_admit_unverified: false,
            pipeline_threads: 0,
            replay_guard: ReplayGuardConfig::default(),
            reflexive: crate::reflexive::ReflexiveConfig::default(),
            require_local_validation: false,
            network_region: Vec::new(),
            unsolicited_data: crate::unsolicited::UnsolicitedDataPolicy::default(),
            data_plane: crate::dispatcher::DataPlane::default(),
            side: crate::side::SideConfig::default(),
        }
    }
}

/// Staged constructor for a [`ForwarderEngine`].
///
/// Register faces, strategies, and the Content Store backend, then call
/// [`build`](Self::build), which returns the running `ForwarderEngine` paired
/// with its [`ShutdownHandle`]. Face constructors are deferred until the shared
/// [`FaceTable`] exists, so faces and tables get wired up in the right order.
pub struct EngineBuilder {
    config: EngineConfig,
    face_table: Arc<FaceTable>,
    faces: Vec<Box<dyn FnOnce(Arc<FaceTable>) + Send>>,
    strategy: Option<Arc<dyn ErasedStrategy>>,
    security: Option<Arc<SecurityManager>>,
    enrichers: Vec<Arc<dyn ContextEnricher>>,
    signal_sources: Vec<Box<dyn ndn_signals_core::SignalSource<ndn_transport::FaceId>>>,
    /// Shared cross-layer signal store, created eagerly so faces can publish
    /// into it (via `with_signal_sink`) before `build()`. See [`Self::signals`].
    signals: Arc<SignalsTable>,
    cs: Option<Arc<dyn ErasedContentStore>>,
    admission: Option<Arc<dyn CsAdmissionPolicy>>,
    cs_observer: Option<Arc<dyn CsObserver>>,
    security_profile: SecurityProfile,
    discovery: Option<Arc<dyn DiscoveryProtocol>>,
    routing_protocols: Vec<Arc<dyn RoutingProtocol>>,
    schema_rules: Vec<SchemaRule>,
    /// When `Some`, overrides `config.replay_guard` at `build()` time.
    /// `Some(None)` explicitly disables the guard; `Some(Some(g))` shares
    /// `g` across engines.
    replay_guard_override: Option<Option<Arc<ReplayGuard>>>,
    runtime: Arc<dyn Runtime>,
    rate_limit_hook: Option<crate::rate_limit_hook::SharedRateLimitHook>,
    /// When set, build the G1 congestion-feedback bridge (marks → `LinkSignals.congestion`).
    congestion_feedback: Option<ndn_strategy::CongestionConfig>,
    /// When true (or observers present), install the G3 PathControl handler.
    path_control: bool,
    path_control_observers: Vec<Arc<dyn crate::path_control::PathControlObserver>>,
    /// Custom PathControl authorizer; defaults to a `ValidatorAuthorizer` over the
    /// engine validator (MAP-Me prefix trust). A node serving pipes too supplies an
    /// authorizer that routes by op (signature for Redirect, pipe-key for Teardown).
    path_authorizer: Option<Arc<dyn crate::path_control::PathAuthorizer>>,
    /// Opt-in data-plane name-activity observer (e.g. ndn-pipes' relay PUI monitor).
    name_activity: Option<Arc<dyn crate::activity::NameActivityObserver>>,
    /// G4 egress QoS (opt-in): classifier + the per-face scheduler factory.
    egress_classifier: Option<Arc<dyn crate::egress::EgressClassifier>>,
    egress_factory: Option<crate::egress::EgressSchedulerFactory>,
    /// G9 traceroute hop responder (opt-in).
    traceroute_responder: Option<Arc<crate::traceroute::TracerouteResponder>>,
    /// Registered [`FaceFactory`](ndn_transport::FaceFactory)s, keyed at
    /// lookup time by [`FaceKind`](ndn_transport::FaceKind). Lets a
    /// connectivity resolver build faces from `(kind, params)` data via
    /// [`ForwarderEngine::add_face_of_kind`]. Last registration for a kind wins.
    face_factories: Vec<Arc<dyn ndn_transport::FaceFactory>>,
}

impl EngineBuilder {
    pub fn new(config: EngineConfig) -> Self {
        Self {
            config,
            face_table: Arc::new(FaceTable::new()),
            faces: Vec::new(),
            strategy: None,
            security: None,
            enrichers: Vec::new(),
            signal_sources: Vec::new(),
            signals: Arc::new(SignalsTable::new()),
            cs: None,
            admission: None,
            cs_observer: None,
            security_profile: SecurityProfile::Default,
            discovery: None,
            routing_protocols: Vec::new(),
            schema_rules: Vec::new(),
            replay_guard_override: None,
            runtime: default_runtime(),
            rate_limit_hook: None,
            congestion_feedback: None,
            name_activity: None,
            egress_classifier: None,
            egress_factory: None,
            traceroute_responder: None,
            path_control: false,
            path_control_observers: Vec::new(),
            path_authorizer: None,
            face_factories: Vec::new(),
        }
    }

    /// Register a [`FaceFactory`](ndn_transport::FaceFactory) so faces of its
    /// [`FaceKind`](ndn_transport::FaceKind) can later be built from a data
    /// record — a config row, a discovered-neighbor entry — via
    /// [`ForwarderEngine::add_face_of_kind`], with no per-kind code at the call
    /// site. The last factory registered for a given kind wins.
    pub fn face_factory(mut self, factory: Arc<dyn ndn_transport::FaceFactory>) -> Self {
        self.face_factories.push(factory);
        self
    }

    /// Enable the **G3 PathControl handler**: a `PathControl` Interest is processed
    /// in-transit (MAP-Me producer-mobility redirect + pipe lifecycle) instead of
    /// normal forwarding. Off by default (zero data-path cost). The engine's
    /// [`validator`](Self::validator) authorizes the FIB mutation — configure one for
    /// production (an unvalidated handler trusts any signer, a prefix-hijack risk).
    pub fn with_producer_mobility(mut self) -> Self {
        self.path_control = true;
        self
    }

    /// Register a [`PathControlObserver`](crate::path_control::PathControlObserver) for
    /// pipe/session-lifecycle ops (`Teardown`/`Refresh`); implies the handler is enabled.
    pub fn path_control_observer(
        mut self,
        observer: Arc<dyn crate::path_control::PathControlObserver>,
    ) -> Self {
        self.path_control = true;
        self.path_control_observers.push(observer);
        self
    }

    /// Override the PathControl authorizer (default: a `ValidatorAuthorizer` over the
    /// engine validator). Supply a composite to serve both MAP-Me (signature) and pipe
    /// (membership) trust roots on one node. Implies the handler is enabled.
    pub fn path_authorizer(
        mut self,
        authorizer: Arc<dyn crate::path_control::PathAuthorizer>,
    ) -> Self {
        self.path_control = true;
        self.path_authorizer = Some(authorizer);
        self
    }

    /// Enable the **G1 congestion-feedback loop**: returning Data that carry an
    /// NDNLPv2 congestion mark are decayed into per-face
    /// [`LinkSignals::congestion`](ndn_strategy::LinkSignals), which the
    /// `congestion-aware` strategy reads to steer Interests off a congesting upstream.
    /// Off by default (zero data-path cost). Pair with egress marking on the relevant
    /// faces (`FaceOption::CongestionMarking(true)`) and the `congestion-aware`
    /// strategy on the namespace to close the loop.
    pub fn with_congestion_feedback(mut self) -> Self {
        self.congestion_feedback = Some(ndn_strategy::CongestionConfig::default());
        self
    }

    /// As [`with_congestion_feedback`](Self::with_congestion_feedback) with explicit
    /// classification/decay tuning.
    pub fn with_congestion_feedback_config(mut self, cfg: ndn_strategy::CongestionConfig) -> Self {
        self.congestion_feedback = Some(cfg);
        self
    }

    /// Register a [`NameActivityObserver`](crate::activity::NameActivityObserver): every
    /// interest's name is offered to it (before CS/PIT), so soft state that must follow
    /// real data-plane traffic can renew. Off by default (zero data-path cost). Used by
    /// ndn-pipes to feed its relay PUI inactivity monitor, so an actively-fetched pipe is
    /// not torn down while its namespace is still in use.
    pub fn with_name_activity_observer(
        mut self,
        observer: Arc<dyn crate::activity::NameActivityObserver>,
    ) -> Self {
        self.name_activity = Some(observer);
        self
    }

    /// Enable G4 egress QoS: classify outbound packets with `classifier` and give every
    /// face a strict-priority [`PriorityScheduler`](crate::egress::PriorityScheduler) of
    /// `capacity` packets, so higher-priority classes transmit first. Off by default
    /// (FIFO per face, zero added cost). Orthogonal to G1 congestion feedback (order vs
    /// rate/path). For starvation-free fairness instead, see
    /// [`with_drr_egress`](Self::with_drr_egress).
    pub fn with_priority_egress(
        mut self,
        classifier: Arc<dyn crate::egress::EgressClassifier>,
        capacity: usize,
    ) -> Self {
        let capacity = capacity.max(1);
        self.egress_classifier = Some(classifier);
        self.egress_factory = Some(Arc::new(move || {
            Arc::new(crate::egress::PriorityScheduler::new(capacity))
                as Arc<dyn crate::egress::EgressScheduler>
        }));
        self
    }

    /// Enable G4 egress QoS with a **Deficit Round Robin** scheduler per face
    /// ([`DeficitRoundRobinScheduler`](crate::egress::DeficitRoundRobinScheduler)):
    /// starvation-free, byte-fair scheduling across classes (`quantum` bytes per class per
    /// round, `capacity` packets total). Use this instead of
    /// [`with_priority_egress`](Self::with_priority_egress) when low-priority classes must
    /// keep making progress under sustained high-priority load. `quantum` should be ≥ one
    /// MTU. Off by default.
    pub fn with_drr_egress(
        mut self,
        classifier: Arc<dyn crate::egress::EgressClassifier>,
        quantum: u64,
        capacity: usize,
    ) -> Self {
        let capacity = capacity.max(1);
        self.egress_classifier = Some(classifier);
        self.egress_factory = Some(Arc::new(move || {
            Arc::new(crate::egress::DeficitRoundRobinScheduler::new(
                quantum, capacity,
            )) as Arc<dyn crate::egress::EgressScheduler>
        }));
        self
    }

    /// Enable the G9 traceroute hop responder: a marked trace probe whose `HopLimit`
    /// expires at this node is answered with `node_name` (so `ndn-traceroute --identify`
    /// can name each hop) instead of being dropped silently. Off by default. The identity
    /// is advisory (digest-signed), like IP traceroute.
    pub fn with_traceroute_responder(mut self, node_name: ndn_packet::Name) -> Self {
        self.traceroute_responder = Some(Arc::new(crate::traceroute::TracerouteResponder::new(
            node_name,
        )));
        self
    }

    /// Install a rate-limit hook consulted after `TlvDecodeStage` (inbound)
    /// and before face dispatch (outbound).
    pub fn with_rate_limit_hook(
        mut self,
        hook: Option<crate::rate_limit_hook::SharedRateLimitHook>,
    ) -> Self {
        self.rate_limit_hook = hook;
        self
    }

    /// Share a pre-built `ReplayGuard`, overriding `config.replay_guard`.
    /// Passing `None` disables the guard (test-only; the per-PIT integrity
    /// floor depends on it in production).
    pub fn with_replay_guard(mut self, guard: Option<Arc<ReplayGuard>>) -> Self {
        self.replay_guard_override = Some(guard);
        self
    }

    /// Test-only escape hatch that disables the replay guard.
    pub fn replay_guard_disabled(self) -> Self {
        self.with_replay_guard(None)
    }

    pub fn runtime(mut self, rt: Arc<dyn Runtime>) -> Self {
        self.runtime = rt;
        self
    }

    /// Pre-allocate a `FaceId` before `build()` so it can be passed to
    /// discovery protocols or other components at construction time.
    pub fn alloc_face_id(&self) -> ndn_transport::FaceId {
        self.face_table.alloc_id()
    }

    /// Add a face built from a [`Transport`] impl, using the default
    /// [`LinkService`](ndn_transport::LinkService) for the transport's
    /// `FaceKind` (Passthrough for local, LpLinkService for non-local).
    pub fn face<T: Transport>(mut self, transport: T) -> Self {
        self.faces.push(Box::new(move |table| {
            table.insert(transport);
        }));
        self
    }

    /// Add a pre-composed [`ndn_transport::Face`]. Use this when you
    /// want to choose a non-default `LinkService`.
    pub fn face_composed(mut self, face: ndn_transport::Face) -> Self {
        self.faces.push(Box::new(move |table| {
            table.insert_face(face);
        }));
        self
    }

    pub fn strategy<S: ErasedStrategy>(mut self, s: S) -> Self {
        self.strategy = Some(Arc::new(s));
        self
    }

    /// Share `mgr` with the engine. The engine holds this same `Arc`, so
    /// the caller's signers, cert cache, and keyring stay live and
    /// identical — nothing is copied or dropped on the way in.
    pub fn security(mut self, mgr: Arc<SecurityManager>) -> Self {
        self.security = Some(mgr);
        self
    }

    pub fn content_store(mut self, cs: Arc<dyn ErasedContentStore>) -> Self {
        self.cs = Some(cs);
        self
    }

    /// Set the unsolicited-Data caching policy (default `DropAll`). Convenience
    /// over building an [`EngineConfig`] by hand.
    pub fn unsolicited_data_policy(
        mut self,
        policy: crate::unsolicited::UnsolicitedDataPolicy,
    ) -> Self {
        self.config.unsolicited_data = policy;
        self
    }

    /// Which Data the CS admits. Default [`ndn_store::AdmitAllPolicy`]
    /// (NFD's default): every Data, stale ones answering only Interests
    /// without `MustBeFresh`.
    pub fn admission_policy(mut self, policy: Arc<dyn CsAdmissionPolicy>) -> Self {
        self.admission = Some(policy);
        self
    }

    pub fn cs_observer(mut self, obs: Arc<dyn CsObserver>) -> Self {
        self.cs_observer = Some(obs);
        self
    }

    pub fn security_profile(mut self, p: SecurityProfile) -> Self {
        self.security_profile = p;
        self
    }

    /// Add a static trust schema rule, applied after the profile's default rules.
    pub fn schema_rule(mut self, rule: SchemaRule) -> Self {
        self.schema_rules.push(rule);
        self
    }

    pub fn validator(mut self, v: Arc<Validator>) -> Self {
        self.security_profile = SecurityProfile::Custom(v);
        self
    }

    /// Register the discovery protocol slot. Called by an
    /// [`crate::InstallableProtocol::install`] implementation; the
    /// host does not call this directly.
    pub fn register_discovery(&mut self, d: Arc<dyn DiscoveryProtocol>) {
        self.discovery = Some(d);
    }

    /// Append a routing protocol to the engine's routing manager.
    /// Called by an [`crate::InstallableProtocol::install`]
    /// implementation; the host does not call this directly.
    pub fn register_routing_protocol(&mut self, proto: Arc<dyn RoutingProtocol>) {
        self.routing_protocols.push(proto);
    }

    /// `&mut self` variant of [`Self::schema_rule`] for use inside
    /// [`crate::InstallableProtocol::install`].
    pub fn add_schema_rule(&mut self, rule: SchemaRule) {
        self.schema_rules.push(rule);
    }

    /// `&mut self` variant of [`Self::face`] for use inside
    /// [`crate::InstallableProtocol::install`].
    pub fn add_face<T: Transport>(&mut self, transport: T) {
        self.faces.push(Box::new(move |table| {
            table.insert(transport);
        }));
    }

    /// `&mut self` variant of [`Self::face_composed`] for use inside
    /// [`crate::InstallableProtocol::install`].
    pub fn add_face_composed(&mut self, face: ndn_transport::Face) {
        self.faces.push(Box::new(move |table| {
            table.insert_face(face);
        }));
    }

    /// Install an [`crate::InstallableProtocol`]. The protocol allocates
    /// its faces, registers itself on the engine's slots, and queues
    /// post-build work in `post_build`.
    pub fn install<P: crate::InstallableProtocol>(
        mut self,
        protocol: Arc<P>,
        post_build: &mut crate::PostBuildQueue,
    ) -> Self {
        protocol.install(&mut self, post_build);
        self
    }

    pub fn context_enricher(mut self, e: Arc<dyn ContextEnricher>) -> Self {
        self.enrichers.push(e);
        self
    }

    /// Register a cross-layer [`SignalSource`](ndn_signals_core::SignalSource)
    /// (radio metrics, GPS, …). The engine spawns a background task that polls
    /// every registered source on its cadence and pushes readings into the
    /// shared `SignalsTable`, which strategies read via `StrategyContext::signals`.
    pub fn signal_source(
        mut self,
        source: Box<dyn ndn_signals_core::SignalSource<ndn_transport::FaceId>>,
    ) -> Self {
        self.signal_sources.push(source);
        self
    }

    /// The shared cross-layer [`SignalsTable`] this engine will use, available
    /// **before** `build()` so a face can publish into it. Hand it to a
    /// signal-aware face (e.g. `MonitorWifiFace::with_signal_sink`) so the
    /// face's per-frame radio readings (RSSI, rate) flow to the same store the
    /// strategy reads via `StrategyContext::signals`. The returned `Arc` is the
    /// exact store the built engine uses — no copy, no second table.
    pub fn signals(&self) -> Arc<SignalsTable> {
        Arc::clone(&self.signals)
    }

    pub async fn build(mut self) -> Result<(ForwarderEngine, ShutdownHandle)> {
        let fib = Arc::new(Fib::new());
        let rib = Arc::new(Rib::new());
        let pit = Arc::new(Pit::new());
        let dead_nonce_list = Arc::new(DeadNonceList::new());
        let base_cs: Arc<dyn ErasedContentStore> = self
            .cs
            .unwrap_or_else(|| Arc::new(LruCs::new(self.config.cs_capacity_bytes)));
        let cs: Arc<dyn ErasedContentStore> = if let Some(obs) = self.cs_observer {
            Arc::new(ObservableCs::new(base_cs, Some(obs)))
        } else {
            base_cs
        };
        let face_table = self.face_table;
        let measurements = Arc::new(MeasurementsTable::new());
        let signals = self.signals;

        for add_face in self.faces {
            add_face(Arc::clone(&face_table));
        }

        let cancel = CancellationToken::new();
        let runtime = self.runtime;
        let mut tasks = TaskTracker::new(Arc::clone(&runtime));

        let reflexive = Arc::new(crate::reflexive::ReflexiveTable::new(self.config.reflexive));
        let transit = Arc::new(crate::transit::TransitPrefixes::default());
        let side = Arc::new(crate::side::SideTable::new(
            self.config.side,
            Arc::clone(&runtime),
        ));

        // Must outlive the expiry task, which credits `NUnsatisfiedInterests`
        // on the in-faces of timed-out PIT entries.
        let face_states: Arc<dashmap::DashMap<ndn_transport::FaceId, crate::engine::FaceState>> =
            Arc::new(dashmap::DashMap::new());

        {
            let pit_clone = Arc::clone(&pit);
            let dead_nonce_list_clone = Some(Arc::clone(&dead_nonce_list));
            let face_states_clone = Arc::clone(&face_states);
            let cancel_clone = cancel.clone();
            let runtime_clone = Arc::clone(&runtime);
            tasks.spawn(async move {
                crate::expiry::run_expiry_task(
                    pit_clone,
                    dead_nonce_list_clone,
                    face_states_clone,
                    cancel_clone,
                    runtime_clone,
                )
                .await;
            });
        }

        {
            let rib_clone = Arc::clone(&rib);
            let fib_clone = Arc::clone(&fib);
            let reflexive_clone = Arc::clone(&reflexive);
            let side_clone = Arc::clone(&side);
            let face_table_clone = Arc::clone(&face_table);
            let face_states_for_expiry = Arc::clone(&face_states);
            let cancel_clone = cancel.clone();
            let runtime_clone = Arc::clone(&runtime);
            tasks.spawn(async move {
                crate::expiry::run_rib_expiry_task(
                    rib_clone,
                    fib_clone,
                    reflexive_clone,
                    side_clone,
                    face_table_clone,
                    face_states_for_expiry,
                    cancel_clone,
                    runtime_clone,
                )
                .await;
            });
        }

        // A ring route's datagram hold is cleared the moment a sink has room again.
        tasks.spawn(crate::side::run_hold_waker(
            Arc::clone(&side),
            Arc::clone(&face_table),
            cancel.clone(),
            Arc::clone(&runtime),
        ));

        // G1: build the congestion-feedback bridge (opt-in). The source is driven by
        // the signal driver below; the feedback handle is given to the dispatcher.
        let congestion_fb = if let Some(cfg) = self.congestion_feedback {
            let (fb, source) = ndn_strategy::congestion_feedback(cfg);
            self.signal_sources.push(Box::new(source));
            Some(Arc::new(fb))
        } else {
            None
        };

        if !self.signal_sources.is_empty() {
            let sources = std::mem::take(&mut self.signal_sources);
            let signals_clone = Arc::clone(&signals);
            let cancel_clone = cancel.clone();
            let runtime_clone = Arc::clone(&runtime);
            tasks.spawn(async move {
                crate::signals_driver::run_signal_sources(
                    sources,
                    signals_clone,
                    cancel_clone,
                    runtime_clone,
                )
                .await;
            });
        }

        let default_strategy: Arc<dyn ErasedStrategy> = self
            .strategy
            .unwrap_or_else(|| Arc::new(BestRouteStrategy::new()));
        let strategy_table = Arc::new(StrategyTable::<dyn ErasedStrategy>::new());
        strategy_table.insert(&Name::root(), Arc::clone(&default_strategy));

        let validator = resolve_security_profile(self.security_profile, &self.security);

        if let Some(v) = &validator {
            for rule in self.schema_rules {
                v.add_schema_rule(rule);
            }
        }

        let engine_validator = validator.clone();
        // Cached Data a newly revoked key signed is evicted when the revoking
        // context version is adopted. This only reclaims space early: the
        // CS lookup stage re-checks entries stamped before the update anyway.
        if let Some(v) = &engine_validator {
            crate::revocation_purge::install(v, &cs, Arc::clone(&runtime));
        }

        // Persistent-attach (subscription Interest) validation is separate from
        // data-path validation. A forwarder whose data validation is `Disabled`
        // (it relays signed Data without holding every producer's cert) must
        // still validate the signed *subscription* Interest to install
        // persistence (one-Interest-many-Data) — otherwise streaming
        // subscriptions degrade to one-shot. So `PitCheckStage` gets its own
        // validator that defaults to accept-all when no data-path validator is
        // configured. The subscription is signed and bounded by per-`InRecord`
        // credit, lifetime/reap, and the replay guard, so accept-all here does
        // not weaken the data trust decision (which the end consumer still makes).
        let persistent_validator = validator
            .clone()
            .unwrap_or_else(|| Arc::new(Validator::new(TrustSchema::accept_all())));

        let replay_guard: Option<Arc<ReplayGuard>> = match self.replay_guard_override {
            Some(explicit) => explicit,
            None => {
                let rg = self.config.replay_guard;
                if rg.enabled {
                    Some(Arc::new(ReplayGuard::new(
                        rg.per_key_capacity,
                        rg.monotonic,
                    )))
                } else {
                    None
                }
            }
        };

        let discovery: Arc<dyn DiscoveryProtocol> =
            self.discovery.unwrap_or_else(|| Arc::new(NoDiscovery));
        let neighbors = NeighborTable::new();

        // Shared between the strategy stage (reads it for ForwardingHint
        // stripping) and `EngineInner` (so a node can add its own producer
        // region at runtime — see `ForwarderEngine::network_region`).
        let network_region = Arc::new(crate::stages::strategy::NetworkRegionTable::new(
            self.config.network_region.clone(),
        ));

        let routing = Arc::new(RoutingManager::new(
            Arc::clone(&rib),
            Arc::clone(&fib),
            Arc::clone(&face_table),
            Arc::clone(&neighbors),
            cancel.clone(),
        ));

        // Shared with the dispatcher's TlvDecodeStage so `faces/list` can read
        // per-face reassembly counters and the sweeper can expire stale groups.
        let reassembly: Arc<
            dashmap::DashMap<ndn_transport::FaceId, ndn_packet::fragment::ReassemblyBuffer>,
        > = Arc::new(dashmap::DashMap::new());

        let inner = Arc::new(EngineInner {
            start_timestamp_ms: crate::engine::unix_time_ms(),
            reassembly: Arc::clone(&reassembly),
            fib: Arc::clone(&fib),
            rib: Arc::clone(&rib),
            routing: Arc::clone(&routing),
            pit: Arc::clone(&pit),
            dead_nonce_list: Arc::clone(&dead_nonce_list),
            cs: Arc::clone(&cs),
            face_table: Arc::clone(&face_table),
            measurements: Arc::clone(&measurements),
            signals: Arc::clone(&signals),
            strategy_table: Arc::clone(&strategy_table),
            security: self.security,
            validator: engine_validator.clone(),
            replay_guard: replay_guard.clone(),
            pipeline_tx: OnceLock::new(),
            require_local_validation: self.config.require_local_validation,
            egress_factory: self.egress_factory,
            face_states: Arc::clone(&face_states),
            discovery: Arc::clone(&discovery),
            neighbors: Arc::clone(&neighbors),
            reflexive: Arc::clone(&reflexive),
            transit: Arc::clone(&transit),
            side: Arc::clone(&side),
            discovery_ctx: OnceLock::new(),
            runtime: Arc::clone(&runtime),
            face_lifecycle_sink: OnceLock::new(),
            network_region: Arc::clone(&network_region),
            face_factories: std::mem::take(&mut self.face_factories),
        });

        let discovery_ctx = EngineDiscoveryContext::new(
            Arc::downgrade(&inner),
            Arc::clone(&neighbors),
            cancel.child_token(),
        );
        let _ = inner.discovery_ctx.set(Arc::clone(&discovery_ctx));

        // G3: the PathControl handler (opt-in). Authorization defaults to a
        // ValidatorAuthorizer over the engine validator (MAP-Me prefix trust); a
        // custom authorizer (e.g. a composite that also gates pipe Teardown by pipe
        // membership) overrides it. Observers receive pipe-lifecycle ops.
        let path_control = if self.path_control {
            let authorizer = self.path_authorizer.take().or_else(|| {
                engine_validator.clone().map(|v| {
                    Arc::new(crate::path_control::ValidatorAuthorizer(v))
                        as Arc<dyn crate::path_control::PathAuthorizer>
                })
            });
            match authorizer {
                Some(authorizer) => Some(Arc::new(crate::path_control::PathControlHandler::new(
                    Arc::clone(&fib),
                    authorizer,
                    std::mem::take(&mut self.path_control_observers),
                ))),
                // Fail closed: PathControl was requested but there is neither a custom
                // authorizer nor an engine validator to derive one from. Do NOT install a
                // no-auth handler (that would accept unauthenticated FIB rewrites);
                // PathControl Interests then fall through to normal forwarding. For a
                // deliberately open relay, build a PathControlHandler::new_unauthenticated
                // and install it explicitly.
                None => {
                    tracing::warn!(
                        target: t::SECURITY,
                        "PathControl requested but no authorizer or engine validator is \
                         configured; not installing the handler (fail-closed). Supply a \
                         PathAuthorizer/validator, or new_unauthenticated() for a trusted relay."
                    );
                    None
                }
            }
        } else {
            None
        };

        let dispatcher = PacketDispatcher {
            face_table: Arc::clone(&face_table),
            face_states: Arc::clone(&face_states),
            rib: Arc::clone(&rib),
            runtime: Arc::clone(&runtime),
            decode: TlvDecodeStage::with_reassembly(
                Arc::clone(&face_table),
                Arc::clone(&face_states),
                Arc::clone(&reassembly),
            )
            // Partial groups age on the runtime clock, like the sweeper that
            // expires them (which already sleeps on the runtime).
            .with_reassembly_clock({
                let runtime = Arc::clone(&runtime);
                Arc::new(move || runtime.now())
            }),
            cs_lookup: CsLookupStage {
                cs: Arc::clone(&cs),
                validator: engine_validator.clone(),
            },
            pit_check: PitCheckStage {
                pit: Arc::clone(&pit),
                face_table: Arc::clone(&face_table),
                dead_nonce_list: Some(Arc::clone(&dead_nonce_list)),
                validator: Some(persistent_validator),
                replay_guard: replay_guard.clone(),
            },
            strategy: StrategyStage {
                strategy_table: Arc::clone(&strategy_table),
                default_strategy: Arc::clone(&default_strategy),
                fib: Arc::clone(&fib),
                measurements: Arc::clone(&measurements),
                signals: Arc::clone(&signals),
                pit: Arc::clone(&pit),
                face_table: Arc::clone(&face_table),
                enrichers: self.enrichers,
                runtime: Arc::clone(&runtime),
                network_region: Arc::clone(&network_region),
            },
            pit_match: PitMatchStage {
                pit: Arc::clone(&pit),
                dead_nonce_list: Some(Arc::clone(&dead_nonce_list)),
            },
            // The engine fetches the certificates its own Data path needs, for
            // every profile that validates: before this, `default` got a no-op
            // fetcher and `accept-signed` none, so forwarded Data whose signer's
            // cert was not already cached was parked and dropped when the
            // pending timeout expired (docs/nfd-divergence-findings.md, Round 17).
            validation: ValidationStage::new(
                validator,
                crate::stages::validation::PendingQueueConfig::default(),
                Arc::clone(&runtime),
            )
            .with_transit(Arc::clone(&transit)),
            cs_insert: CsInsertStage {
                cs: Arc::clone(&cs),
                admission: self
                    .admission
                    .unwrap_or_else(|| Arc::new(ndn_store::AdmitAllPolicy)),
                admit_unverified: self.config.cs_admit_unverified,
            },
            unsolicited_policy: self.config.unsolicited_data,
            channel_cap: self.config.pipeline_channel_cap,
            pipeline_threads: resolve_pipeline_threads(self.config.pipeline_threads),
            discovery: Arc::clone(&discovery),
            discovery_ctx: Arc::clone(&discovery_ctx),
            reflexive: Arc::clone(&reflexive),
            side: Arc::clone(&side),
            rate_limit: self.rate_limit_hook.clone(),
            congestion_feedback: congestion_fb,
            name_activity: self.name_activity,
            name_classifier: self.egress_classifier,
            traceroute_responder: self.traceroute_responder,
            path_control,
            data_plane: self.config.data_plane,
        };

        let pipeline_tx = dispatcher.spawn(cancel.clone(), &mut tasks);

        let _ = inner.pipeline_tx.set(pipeline_tx);

        // Reassembly sweeper.
        //
        // `ReassemblyBuffer::process` only purges when a face's table is FULL
        // (`MAX_PENDING_PACKETS` = 1024), so without this the timeout is
        // effectively inert: groups abandoned because a fragment was lost sit
        // until the table fills, and `timed_out` / `fragments_wasted` read zero
        // no matter how much traffic is actually being abandoned. Sweeping on
        // the timeout interval bounds the dwell and makes the counters mean
        // what they say.
        {
            let reassembly_clone = Arc::clone(&reassembly);
            let cancel_clone = cancel.clone();
            let runtime_clone = Arc::clone(&runtime);
            let sweep = ndn_packet::fragment::DEFAULT_REASSEMBLY_TIMEOUT;
            tasks.spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = cancel_clone.cancelled() => break,
                        _ = runtime_clone.sleep(sweep) => {}
                    }
                    for mut entry in reassembly_clone.iter_mut() {
                        entry.purge_expired();
                    }
                }
            });
        }

        {
            let face_states_clone = Arc::clone(&face_states);
            let face_table_clone = Arc::clone(&face_table);
            let fib_clone = Arc::clone(&fib);
            let rib_clone = Arc::clone(&rib);
            let side_clone = Arc::clone(&side);
            let cancel_clone = cancel.clone();
            let d = Arc::clone(&discovery);
            let ctx = Arc::clone(&discovery_ctx);
            let runtime_clone = Arc::clone(&runtime);
            tasks.spawn(async move {
                crate::expiry::run_idle_face_task(
                    face_states_clone,
                    face_table_clone,
                    fib_clone,
                    rib_clone,
                    side_clone,
                    cancel_clone,
                    d,
                    ctx,
                    runtime_clone,
                )
                .await;
            });
        }

        {
            let d = Arc::clone(&discovery);
            let ctx = Arc::clone(&discovery_ctx);
            let cancel_clone = cancel.clone();
            let tick_dur = discovery.tick_interval();
            let runtime_for_tick = Arc::clone(&runtime);
            tasks.spawn(
                async move {
                    loop {
                        let sleep = runtime_for_tick.sleep(tick_dur);
                        tokio::select! {
                            biased;
                            _ = cancel_clone.cancelled() => break,
                            _ = sleep => {
                                // Monotonic instant via the runtime seam (a virtual runtime
                                // drives discovery's interval timing deterministically).
                                d.on_tick(runtime_for_tick.now(), &*ctx);
                            }
                        }
                    }
                }
                .instrument(tracing::info_span!(target: t::ENGINE, "engine_task")),
            );
        }

        for face_id in face_table.face_ids() {
            discovery.on_face_up(face_id, &*discovery_ctx);
        }

        for proto in self.routing_protocols {
            routing.enable(proto).await;
        }

        let engine = ForwarderEngine { inner };
        let handle = ShutdownHandle {
            cancel,
            tracker: tasks,
        };
        Ok((engine, handle))
    }
}

/// Build the engine's data-path validator for `profile`.
///
/// No [`CertFetcher`](ndn_security::CertFetcher) is attached here: a real one
/// fetches over this engine, which does not exist yet. Attach it after
/// `build()` with `ndn_app::install_engine_cert_fetcher` (or
/// [`Validator::set_cert_fetcher`] on [`ForwarderEngine::validator`]); until
/// then a Data whose signing cert is not cached waits in the pending queue and
/// is dropped at its deadline.
fn resolve_security_profile(
    profile: SecurityProfile,
    security: &Option<Arc<SecurityManager>>,
) -> Option<Arc<Validator>> {
    match (profile, security) {
        (SecurityProfile::Disabled, _) => None,

        (SecurityProfile::Custom(v), _) => Some(v),

        // No SecurityManager: `Default` has no trust anchors, so it fails
        // closed. Every Data from a validated face (any face that is not a
        // program face, a loopback TCP/UDP face included) that names a signer is
        // refused at once, a final `untrusted-root` (program faces are exempt
        // from validation as always; DigestSha256 Data still checks its
        // digest). Anchors added to this validator later are honoured.
        (SecurityProfile::Default, None) => {
            tracing::warn!(target: t::SECURITY,
                "Security profile \"default\" without a SecurityManager: no trust anchors are \
                 configured, so every signed Data arriving on a validated face (a network face, \
                 a loopback one included, or another user's Unix socket) is REFUSED (untrusted-root); program faces (in-process, \
                 shared memory, Unix sockets of the daemon's user, root or a program_groups member) are unaffected. Configure a security manager \
                 (a [security] identity whose PIB holds trust anchors, or adopt a trust \
                 context), or choose profile \"accept-signed\" (signature only) or \
                 \"disabled\" explicitly."
            );
            Some(Arc::new(
                Validator::new(TrustSchema::hierarchical()).refuse_without_anchors(),
            ))
        }

        (SecurityProfile::AcceptSigned, None) => Some(Arc::new(
            Validator::new(TrustSchema::accept_all()).accept_signed(),
        )),

        (SecurityProfile::AcceptSigned, Some(mgr)) => {
            // Share the manager's keyring: its ambient context already
            // holds the loaded anchors; just set the operative schema. The
            // chain depth is the default's: a person's names (`/user/<h>`),
            // and every scoped view made from this validator, walk to the
            // anchors under this posture too (trust-context.md §4.5.6–7).
            mgr.keyring()
                .ambient()
                .set_schema(TrustSchema::accept_all());
            Some(Arc::new(
                Validator::with_keyring(Arc::clone(mgr.keyring()), mgr.cert_cache_arc(), None, 5)
                    .accept_signed(),
            ))
        }

        (SecurityProfile::Default, Some(mgr)) => {
            // Share the manager's keyring (its ambient context holds the
            // loaded anchors) and cert cache (holds issued certs), so the
            // validator sees CA-issued material without copying. Set the
            // operative schema on the shared ambient context.
            mgr.keyring()
                .ambient()
                .set_schema(TrustSchema::hierarchical());
            Some(Arc::new(Validator::with_keyring(
                Arc::clone(mgr.keyring()),
                mgr.cert_cache_arc(),
                None,
                5,
            )))
        }
    }
}

/// Resolve `pipeline_threads` config: 0 → auto-detect, otherwise clamp to ≥ 1.
fn resolve_pipeline_threads(configured: usize) -> usize {
    if configured == 0 {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    } else {
        configured
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// A face that captures every packet the engine sends to it.
    struct CaptureFace {
        id: ndn_transport::FaceId,
        tx: tokio::sync::mpsc::UnboundedSender<bytes::Bytes>,
    }
    impl ndn_transport::Transport for CaptureFace {
        fn id(&self) -> ndn_transport::FaceId {
            self.id
        }
        fn kind(&self) -> ndn_transport::FaceKind {
            ndn_transport::FaceKind::App
        }
        async fn send_bytes(&self, pkt: bytes::Bytes) -> Result<(), ndn_transport::FaceError> {
            let _ = self.tx.send(pkt);
            Ok(())
        }
        async fn recv_bytes(&self) -> Result<bytes::Bytes, ndn_transport::FaceError> {
            std::future::pending::<Result<bytes::Bytes, ndn_transport::FaceError>>().await
        }
    }

    /// Register a capture face; returns its id and a receiver of every packet
    /// the engine sends to it.
    fn add_capture(
        engine: &ForwarderEngine,
    ) -> (
        ndn_transport::FaceId,
        tokio::sync::mpsc::UnboundedReceiver<bytes::Bytes>,
    ) {
        let id = engine.faces().alloc_id();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        engine.add_face(
            CaptureFace { id, tx },
            tokio_util::sync::CancellationToken::new(),
        );
        (id, rx)
    }

    /// Inject `wire` as if it arrived on `face`.
    async fn inject(engine: &ForwarderEngine, wire: bytes::Bytes, face: ndn_transport::FaceId) {
        engine
            .inject_packet(wire, face, 0, ndn_discovery_core::InboundMeta::none())
            .await
            .expect("inject");
    }

    /// True iff a bare Interest named `expect` is delivered on `rx` within
    /// `window` (LP-wrapped Nacks and other frames are skipped).
    async fn received_interest(
        rx: &mut tokio::sync::mpsc::UnboundedReceiver<bytes::Bytes>,
        expect: &str,
        window: Duration,
    ) -> bool {
        let scan = async {
            while let Some(pkt) = rx.recv().await {
                if let Ok(i) = ndn_packet::Interest::decode(pkt)
                    && i.name.to_string() == expect
                {
                    return true;
                }
            }
            false
        };
        tokio::time::timeout(window, scan).await.unwrap_or(false)
    }

    #[tokio::test]
    async fn build_returns_usable_engine() {
        let (engine, handle) = EngineBuilder::new(EngineConfig::default())
            .build()
            .await
            .unwrap();
        let _ = engine.fib();
        let _ = engine.pit();
        let _ = engine.faces();
        let _ = engine.cs();
        handle.shutdown().await;
    }

    /// The manager handed to `security` is the one the engine serves, signer
    /// included — even while other `Arc`s to it are alive (as a keychain's
    /// are), where a by-value API forced an unwrap that lost the signer.
    #[tokio::test]
    async fn security_manager_signer_survives_builder_wiring() {
        let kc = ndn_security::KeyChain::ephemeral("/test/engine/node").unwrap();
        let mgr = kc.manager_arc();
        let (engine, handle) = EngineBuilder::new(EngineConfig::default())
            .security(Arc::clone(&mgr))
            .build()
            .await
            .unwrap();
        let wired = engine.security().expect("engine keeps the manager");
        assert!(Arc::ptr_eq(&wired, &mgr));
        let signer = wired
            .get_signer_sync(kc.key_name())
            .expect("signer survives");
        assert_eq!(signer.public_key(), kc.signer().unwrap().public_key());
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn signals_table_shared_between_builder_and_engine() {
        use ndn_strategy::{LinkSignals, SignalStore, SignalView};

        let builder = EngineBuilder::new(EngineConfig::default());
        // A signal-aware face grabs the store *before* build and publishes into
        // it (here we stand in for the face's per-frame RSSI/rate push).
        let signals = builder.signals();
        signals.set_link(
            ndn_transport::FaceId(42),
            LinkSignals {
                rssi_dbm: Some(-58),
                observed_tput_bps: Some(39_000_000),
                updated_ms: 1,
                ..Default::default()
            },
        );

        let (engine, handle) = builder.build().await.unwrap();
        // The strategy-facing store the engine built is the *same* table, so the
        // pre-build reading is what a strategy sees via StrategyContext::signals.
        assert!(
            Arc::ptr_eq(&signals, &engine.signals()),
            "builder.signals() must be the engine's live table"
        );
        let got = engine
            .signals()
            .link(ndn_transport::FaceId(42))
            .expect("pre-build reading must be visible post-build");
        assert_eq!(got.rssi_dbm, Some(-58));
        assert_eq!(got.observed_tput_bps, Some(39_000_000));
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn default_build_has_replay_guard_active() {
        let (engine, handle) = EngineBuilder::new(EngineConfig::default())
            .build()
            .await
            .unwrap();
        assert!(
            engine.replay_guard().is_some(),
            "production-default build must populate PitCheckStage.replay_guard \
             (PIT substrate doctrine); got None"
        );
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn replay_guard_disabled_escape_hatch_works() {
        let (engine, handle) = EngineBuilder::new(EngineConfig::default())
            .replay_guard_disabled()
            .build()
            .await
            .unwrap();
        assert!(
            engine.replay_guard().is_none(),
            "replay_guard_disabled() must produce engine with no guard"
        );
        handle.shutdown().await;
    }

    #[test]
    fn replay_guard_config_defaults_documented() {
        let d = ReplayGuardConfig::default();
        assert!(d.enabled, "default must enable the guard");
        assert_eq!(d.per_key_capacity, 64);
        assert!(!d.monotonic, "default monotonic must be false");

        let off = ReplayGuardConfig::disabled();
        assert!(!off.enabled);

        let mono = ReplayGuardConfig::monotonic();
        assert!(mono.enabled && mono.monotonic);
        assert_eq!(mono.per_key_capacity, 64);
    }

    #[tokio::test]
    async fn engine_clone_shares_same_tables() {
        let (engine, handle) = EngineBuilder::new(EngineConfig::default())
            .build()
            .await
            .unwrap();
        let clone = engine.clone();
        assert!(Arc::ptr_eq(&engine.fib(), &clone.fib()));
        handle.shutdown().await;
    }

    // RF §2b witness: an Interest carrying a REFLEXIVE_NAME installs a reverse
    // route pointing at the ingress face.
    #[tokio::test]
    async fn reflexive_route_installed_on_ingress() {
        use ndn_packet::encode::InterestBuilder;
        // A real face: a reflexive route is installed only for a face that
        // is there (an absent one may hold no route).
        let (face, _h) = ndn_face_local::InProcFace::new(ndn_transport::FaceId(42), 8);
        let (engine, handle) = EngineBuilder::new(EngineConfig::default())
            .face(face)
            .build()
            .await
            .unwrap();

        let rname: ndn_packet::Name = "/rfx/ingress-test".parse().unwrap();
        let wire = InterestBuilder::new(ndn_packet::name!("/some/compute/job"))
            .reflexive_name(rname.clone())
            .lifetime(Duration::from_secs(4))
            .build();

        engine
            .inject_packet(
                wire,
                ndn_transport::FaceId(42),
                0,
                ndn_discovery_core::InboundMeta::none(),
            )
            .await
            .expect("inject");

        let mut found = None;
        for _ in 0..100 {
            if let Some(f) = engine.reflexive().lookup(&rname, 0) {
                found = Some(f);
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert_eq!(
            found,
            Some(ndn_transport::FaceId(42)),
            "reflexive route must point at the Interest's ingress face",
        );

        handle.shutdown().await;
    }

    // RF §3 witness: a reverse Interest (name under an installed reflexive
    // route) is forwarded to the route's face — the exact face the original
    // Interest arrived on — not via FIB.
    #[tokio::test]
    async fn reflexive_reverse_routing_forwards_to_install_face() {
        use ndn_packet::encode::InterestBuilder;

        let (engine, handle) = EngineBuilder::new(EngineConfig::default())
            .build()
            .await
            .unwrap();
        let (consumer_id, mut rx) = add_capture(&engine);

        // I1 from the consumer face installs the reverse route R → consumer_id.
        let rname: ndn_packet::Name = "/rfx/reverse-test".parse().unwrap();
        let i1 = InterestBuilder::new(ndn_packet::name!("/svc/compute"))
            .reflexive_name(rname.clone())
            .lifetime(Duration::from_secs(4))
            .build();
        inject(&engine, i1, consumer_id).await;
        for _ in 0..100 {
            if engine.reflexive().lookup(&rname, 0).is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert_eq!(engine.reflexive().lookup(&rname, 0), Some(consumer_id));

        // I2 named under R, from a different face, must be reverse-routed to the
        // consumer face.
        let i2 = InterestBuilder::new(ndn_packet::name!("/rfx/reverse-test/params"))
            .lifetime(Duration::from_secs(2))
            .build();
        inject(&engine, i2, ndn_transport::FaceId(777)).await;

        assert!(
            received_interest(&mut rx, "/rfx/reverse-test/params", Duration::from_secs(2)).await,
            "reverse Interest must be forwarded to the route's install face",
        );

        handle.shutdown().await;
    }

    // RF §4 / W-RF-5 witness: a reverse-style Interest with NO matching reflexive
    // route is not reverse-routed (scope confinement) — reflexive names never
    // appear in the FIB, so it NoRoutes instead of leaking to the install face.
    #[tokio::test]
    async fn reflexive_no_route_is_not_reverse_routed() {
        use ndn_packet::encode::InterestBuilder;

        let (engine, handle) = EngineBuilder::new(EngineConfig::default())
            .build()
            .await
            .unwrap();
        let (consumer_id, mut rx) = add_capture(&engine);

        // Install a route for R via an I1 from the consumer face.
        let rname: ndn_packet::Name = "/rfx/installed".parse().unwrap();
        let i1 = InterestBuilder::new(ndn_packet::name!("/svc/x"))
            .reflexive_name(rname.clone())
            .lifetime(Duration::from_secs(4))
            .build();
        inject(&engine, i1, consumer_id).await;
        for _ in 0..100 {
            if engine.reflexive().lookup(&rname, 0).is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }

        // A reverse Interest under a DIFFERENT reflexive name (no route) must not
        // reach the install face.
        let other = InterestBuilder::new(ndn_packet::name!("/rfx/not-installed/params"))
            .lifetime(Duration::from_secs(2))
            .build();
        inject(&engine, other, ndn_transport::FaceId(778)).await;

        assert!(
            !received_interest(
                &mut rx,
                "/rfx/not-installed/params",
                Duration::from_millis(500)
            )
            .await,
            "an Interest under an unrouted reflexive name must not be reverse-routed",
        );

        handle.shutdown().await;
    }

    // RF §4 / W-RF-7 witness: a reflexive route grants reachability only for its
    // own name — it must not widen FIB reachability, so an unrelated normal name
    // is not delivered to the install face.
    #[tokio::test]
    async fn reflexive_route_does_not_widen_reachability() {
        use ndn_packet::encode::InterestBuilder;

        let (engine, handle) = EngineBuilder::new(EngineConfig::default())
            .build()
            .await
            .unwrap();
        let (consumer_id, mut rx) = add_capture(&engine);

        let rname: ndn_packet::Name = "/rfx/priv-test".parse().unwrap();
        let i1 = InterestBuilder::new(ndn_packet::name!("/svc/y"))
            .reflexive_name(rname.clone())
            .lifetime(Duration::from_secs(4))
            .build();
        inject(&engine, i1, consumer_id).await;
        for _ in 0..100 {
            if engine.reflexive().lookup(&rname, 0).is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }

        // An unrelated, non-reflexive name must not be delivered to the install
        // face via the reflexive route (no FIB widening / privilege escalation).
        let unrelated = InterestBuilder::new(ndn_packet::name!("/some/unrelated/data"))
            .lifetime(Duration::from_secs(2))
            .build();
        inject(&engine, unrelated, ndn_transport::FaceId(779)).await;

        assert!(
            !received_interest(&mut rx, "/some/unrelated/data", Duration::from_millis(500)).await,
            "a reflexive route must not make its face reachable for other names",
        );

        handle.shutdown().await;
    }

    #[tokio::test]
    async fn shutdown_completes_promptly() {
        let (_engine, handle) = EngineBuilder::new(EngineConfig::default())
            .build()
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_millis(500), handle.shutdown())
            .await
            .expect("shutdown did not complete within 500 ms");
    }
}

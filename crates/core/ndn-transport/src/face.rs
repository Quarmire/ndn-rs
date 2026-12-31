use bytes::Bytes;
use std::sync::Arc;
use thiserror::Error;

use crate::link_service::{LinkService, default_link_service_for_kind};
use crate::side::{SideClass, SideFeedback, SideRefused};
use crate::transport::{ErasedTransport, PeerCredentials, Transport};

/// Format an IP-based FaceUri with the spec-correct family suffix:
/// `<scheme>4://` for IPv4, `<scheme>6://` for IPv6. NFD rejects the
/// family-less variants (`udp://`, `tcp://`).
pub fn ip_face_uri(scheme_base: &str, addr: std::net::SocketAddr) -> String {
    let suffix = if addr.is_ipv4() { '4' } else { '6' };
    format!("{scheme_base}{suffix}://{addr}")
}

/// Link-layer source address returned by multicast/broadcast faces.
#[derive(Clone, Debug)]
pub enum FaceAddr {
    Udp(std::net::SocketAddr),
    Ether([u8; 6]),
}

/// Opaque face identifier.
///
/// Monotonically allocated by [`crate::FaceTable::alloc_id`]; never recycled.
/// `u64` is wide enough that the counter cannot wrap in a realistic daemon
/// lifetime, closing the ABA hazard for stamped face-ids (e.g. NDNLPv2
/// `IncomingFaceId`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FaceId(pub u64);

impl FaceId {
    pub const INVALID: FaceId = FaceId(u64::MAX);

    /// Reserved id reported as NDNLPv2 `IncomingFaceId` on Data answered from
    /// the Content Store rather than a real ingress face. Mirrors NFD's
    /// `face::FACEID_CONTENT_STORE` (`NFD/daemon/face/face-common.hpp`), which
    /// `onContentStoreHit` stamps so a `LocalFields` consumer can tell a cache
    /// hit from a producer reply.
    pub const CONTENT_STORE: FaceId = FaceId(254);
}

impl core::fmt::Display for FaceId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "face#{}", self.0)
    }
}

/// Classifies a face by its transport type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
pub enum FaceKind {
    Udp,
    Tcp,
    Unix,
    Ethernet,
    EtherMulticast,
    App,
    Shm,
    Serial,
    Bluetooth,
    Wfb,
    /// Wi-Fi Aware (NAN) connectionless coordination bearer — AP-less,
    /// association-less follow-up messages. `link_type() == AdHoc`.
    WifiAware,
    /// Wi-Fi Direct (Wi-Fi P2P) link. Once the P2P group is formed it is just
    /// a multi-access IP subnet (the group owner runs DHCP on `192.168.49.0/24`),
    /// so the face is an ordinary [`UdpFace`](crate) (unicast bulk) or
    /// `MulticastUdpFace` (one-to-many) over that interface — the host-centric
    /// group-owner election stays *below* this Face. Named distinctly so a
    /// cost-aware strategy can prefer this dedicated high-rate 5 GHz peer link
    /// over the connectionless radios. `link_type()` is `MultiAccess`
    /// (multicast face) or `PointToPoint` (unicast bulk face).
    WifiDirect,
    /// Transitional same-network bulk link: a direct unicast [`UdpFace`](crate)
    /// to a peer's AP-assigned address, used when both devices sit on the same
    /// Wi-Fi infrastructure and the connectionless radios are too small for bulk.
    /// Deliberately NOT one of the node's "blessed" native faces — it rebuilds an
    /// addressed path the way host-centric networking does, so it is honestly
    /// named, off by default, and logged as a fallback. A stepping stone until
    /// named-data wireless infrastructure (e.g. V-MAC) matures. `link_type()` is
    /// `PointToPoint`.
    InfraTunnel,
    Compute,
    Internal,
    Multicast,
    WebSocket,
    /// WebTransport face (HTTP/3 + QUIC datagrams). Oversized packets are
    /// NDNLPv2-fragmented to `maxDatagramSize` (interoperates with NDNts).
    /// Listens for browsers and dials peer forwarders.
    WebTransport,
    /// Raw QUIC face — forwarder-to-forwarder backbone link (TLS 1.3,
    /// connection migration, 0-RTT). One reliable bidirectional stream of
    /// length-delimited NDN TLV; no HTTP/3 layer (unlike WebTransport, it
    /// does not reach browsers).
    Quic,
    /// WebRTC datachannel (peer-to-peer SCTP/DTLS); browser-as-peer transport.
    /// Local-scope by classification (signaling typically loopback), trust
    /// boundary matches `WebTransport`.
    WebRtc,
    /// Management socket face (Unix domain). Filesystem permissions on the
    /// socket (`0600`, router user) gate operator-level access without
    /// requiring signed Interests.
    Management,
}

impl FaceKind {
    /// The locality policy for this kind (see [`resolve_scope`]).
    pub fn scope_policy(&self) -> ScopePolicy {
        match self {
            FaceKind::Unix
            | FaceKind::App
            | FaceKind::Shm
            | FaceKind::Internal
            | FaceKind::Compute
            | FaceKind::Management => ScopePolicy::AlwaysLocal,
            FaceKind::Ethernet
            | FaceKind::EtherMulticast
            | FaceKind::Serial
            | FaceKind::Bluetooth
            | FaceKind::Wfb
            | FaceKind::WifiAware
            | FaceKind::WifiDirect
            | FaceKind::Multicast => ScopePolicy::AlwaysNonLocal,
            FaceKind::Udp
            | FaceKind::Tcp
            | FaceKind::WebSocket
            | FaceKind::WebTransport
            | FaceKind::WebRtc
            | FaceKind::InfraTunnel
            | FaceKind::Quic => ScopePolicy::ByRemoteAddress,
        }
    }

    /// Whether this kind frames packets with NDNLPv2 on the wire (the LP
    /// link-service) versus passing bare TLV (in-process / IPC kinds). This is
    /// the *transport-type* axis, independent of `FaceScope`: a loopback UDP
    /// face is `Local` scope but still LP-framed.
    pub fn uses_lp_framing(&self) -> bool {
        match self {
            FaceKind::Unix
            | FaceKind::App
            | FaceKind::Shm
            | FaceKind::Internal
            | FaceKind::Compute
            | FaceKind::Management => false,
            FaceKind::Udp
            | FaceKind::Tcp
            | FaceKind::Ethernet
            | FaceKind::EtherMulticast
            | FaceKind::Serial
            | FaceKind::Bluetooth
            | FaceKind::Wfb
            | FaceKind::WifiAware
            | FaceKind::WifiDirect
            | FaceKind::Multicast
            | FaceKind::WebSocket
            | FaceKind::WebTransport
            | FaceKind::WebRtc
            | FaceKind::InfraTunnel
            | FaceKind::Quic => true,
        }
    }

    pub fn is_management(&self) -> bool {
        matches!(self, FaceKind::Management)
    }

    /// Whether this face is a unicast UDP-backed datagram face that should apply
    /// the UDP fragmentation MTU and lossy-link reliability profile when
    /// reliability is enabled.
    pub fn uses_udp_datagram_reliability(&self) -> bool {
        matches!(self, Self::Udp | Self::WifiDirect | Self::InfraTunnel)
    }
}

impl core::fmt::Display for FaceKind {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
            Self::Unix => "unix",
            Self::Ethernet => "ethernet",
            Self::EtherMulticast => "ether-multicast",
            Self::App => "app",
            Self::Shm => "shm",
            Self::Serial => "serial",
            Self::Bluetooth => "bluetooth",
            Self::Wfb => "wfb",
            Self::WifiAware => "wifi-aware",
            Self::WifiDirect => "wifi-direct",
            Self::InfraTunnel => "infra-tunnel",
            Self::Compute => "compute",
            Self::Internal => "internal",
            Self::Multicast => "multicast",
            Self::WebSocket => "web-socket",
            Self::WebTransport => "web-transport",
            Self::WebRtc => "web-rtc",
            Self::Quic => "quic",
            Self::Management => "management",
        })
    }
}

impl core::str::FromStr for FaceKind {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "udp" => Ok(Self::Udp),
            "tcp" => Ok(Self::Tcp),
            "unix" => Ok(Self::Unix),
            "ethernet" => Ok(Self::Ethernet),
            "ether-multicast" => Ok(Self::EtherMulticast),
            "app" => Ok(Self::App),
            "shm" => Ok(Self::Shm),
            "serial" => Ok(Self::Serial),
            "bluetooth" => Ok(Self::Bluetooth),
            "wfb" => Ok(Self::Wfb),
            "wifi-aware" => Ok(Self::WifiAware),
            "wifi-direct" => Ok(Self::WifiDirect),
            "infra-tunnel" => Ok(Self::InfraTunnel),
            "compute" => Ok(Self::Compute),
            "internal" => Ok(Self::Internal),
            "multicast" => Ok(Self::Multicast),
            "web-socket" => Ok(Self::WebSocket),
            "web-transport" => Ok(Self::WebTransport),
            "web-rtc" => Ok(Self::WebRtc),
            "quic" => Ok(Self::Quic),
            "management" => Ok(Self::Management),
            _ => Err(()),
        }
    }
}

/// Whether a face is local (same-host) or non-local (network): the *scope*
/// of a face. Scope is NFD's notion and governs **reach** only: `/localhost`
/// prefixes never cross a non-local face, `/localhop` Interests egress to a
/// non-local face only when they arrived on a local one, `/ndn/local` stays on
/// the link, and a refusal is reported only to local downstreams. A TCP, UDP
/// or WebTransport face to a loopback address is `Local` in scope.
///
/// Scope says nothing about whom to *believe*. That is a face's
/// [`FaceTrust`], which governs Data validation and caching.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaceScope {
    Local,
    NonLocal,
}

/// Whether the forwarder believes the Data a face delivers without checking
/// it: the *trust* of a face, separate from its [`FaceScope`].
///
/// Only a **program face** is trusted: the peer is a program on this host that
/// the operating system, or the process itself, vouches for *and* the node
/// trusts as its own — an in-process app face, a shared-memory face, a Unix
/// socket whose peer the kernel identified as the daemon's user, root, or a
/// member of a `[security] program_groups` group. Its Data is not validated
/// and may enter the content store. Every other face is validated, however
/// near its peer is: a TCP, UDP, WebSocket, WebTransport or QUIC face to
/// `127.0.0.1` is reached by *any* process of *any* user on the host, and so
/// is the Unix socket (it is world-connectable, so another user's program can
/// open it); what arrives on those is no more believable than what arrives
/// from the network, and a forged Data that such a face's cache admitted would
/// be served to every later consumer of the name (history/data-layer-remainder.md §18.1,
/// trust-context.md §6.6). A face the forwarder opens for a requester
/// (a shared-memory face provisioned by a command) has no more trust than the
/// requester's own face.
///
/// The face's constructor sets it ([`Transport::trust`]), from what it
/// knows of how it was opened, never from the peer's address. The default is
/// [`FaceTrust::Validated`]: a transport that says nothing is validated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FaceTrust {
    /// A program face: its Data is not validated (the fast path), unless the
    /// forwarder is configured to validate program faces too (the engine's
    /// `require_local_validation`, or `set_require_data_validation` per face).
    Program,
    /// Everything else: its Data goes through the validation stage, and only
    /// Data that passed it is cached.
    Validated,
}

/// Which names a face may register routes for on itself, asked at each
/// registration (so a change of what it allows takes effect at once). The
/// forwarder knows nothing of why: the implementation is its owner's (a
/// phone's grants to an app, say), who may recover its own type from a
/// face's rights by upcasting to [`Any`](std::any::Any).
///
/// # The host's rule
///
/// [`allows`](Self::allows) is called with the forwarder's RIB rights lock
/// held: shared while a route is checked and added (a registration, a
/// reflexive or self-learned route), exclusive while
/// `ForwarderEngine::prune_routes_beyond_rights` runs (once per route) and
/// while a restricted face is added (`add_composed_face`,
/// `add_face_inheriting`, `mount_restricted_app_face_from_fd`: once per
/// route already toward its id). So it must answer from the host's own state
/// without blocking long, and must never, on the same thread, call
/// `prune_routes_beyond_rights`, add a restricted face, or anything that
/// registers a route: the lock is not re-entrant, and a waiting prune blocks
/// new readers. Narrow the grants first, release the host's own grant lock,
/// and only then call `prune_routes_beyond_rights` or add a restricted face;
/// holding that lock across either deadlocks against their calls to `allows`.
/// Nor may `allows` wait on another thread that prunes or registers (a
/// waiting writer blocks new readers, so that deadlocks too). It also runs on
/// the forwarder's async worker threads, so it must never `block_on` or take
/// a blocking lock another task holds across an await; and an async host
/// calls the (synchronous) prune through `spawn_blocking`.
pub trait FaceRegister: std::any::Any + Send + Sync {
    /// Whether the face may register `name` (beyond its local namespace).
    fn allows(&self, name: &ndn_packet::Name) -> bool;
}

/// What a face opened for another program may do on the forwarder beyond
/// carrying packets. A face that carries rights ([`Face::restricted`]) is
/// unidentified (no peer credentials) and never a program face, whatever
/// its transport; a face without rights is governed by its credentials and
/// command signatures as before.
#[derive(Clone)]
pub struct FaceRights {
    /// May send management commands beyond registering its own names.
    pub manage: bool,
    /// May read this forwarder's management: its public datasets
    /// (`faces/list`, `rib/list`, `security/identity-list`, …), its
    /// notification streams and its spans. They tell every face's address and
    /// every program's prefixes, so an app that is only to carry packets and
    /// register its own names has it `false`. What management serves to
    /// operators or signers only (`security/memberships`, `ca/…`) is a
    /// command, for `manage` to allow.
    pub reads: bool,
    /// The names it may register on itself, besides `local`.
    pub register: Arc<dyn FaceRegister>,
    /// Its local namespace (`/localhost/<program>`): always registrable, and
    /// the Data it answers under it is taken unvalidated, delivered only to
    /// faces reading that namespace ([`Face::reading_local`]), and neither
    /// cached nor forwarded to any other face.
    pub local: Option<ndn_packet::Name>,
}

/// A [`FaceRegister`] that allows no name.
struct RegistersNothing;

impl FaceRegister for RegistersNothing {
    fn allows(&self, _name: &ndn_packet::Name) -> bool {
        false
    }
}

impl FaceRights {
    /// The rights of a face opened for another app: it registers what
    /// `register` allows and names under `local`, and neither manages nor
    /// reads this forwarder.
    pub fn app(register: Arc<dyn FaceRegister>, local: Option<ndn_packet::Name>) -> Self {
        Self {
            manage: false,
            reads: false,
            register,
            local,
        }
    }

    /// No right at all: the face carries packets and nothing else. For a face
    /// of the host's own that sends Interests others chose the names of.
    pub fn none() -> Self {
        Self::app(Arc::new(RegistersNothing), None)
    }

    /// Whether the face may register `name` on itself now.
    pub fn may_register(&self, name: &ndn_packet::Name) -> bool {
        self.is_local(name) || self.register.allows(name)
    }

    /// Whether `name` lies in the face's local namespace.
    pub fn is_local(&self, name: &ndn_packet::Name) -> bool {
        self.local.as_ref().is_some_and(|l| name.has_prefix(l))
    }
}

impl std::fmt::Debug for FaceRights {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FaceRights")
            .field("manage", &self.manage)
            .field("reads", &self.reads)
            .field("local", &self.local)
            .finish_non_exhaustive()
    }
}

/// How a [`FaceKind`]'s `FaceScope` is determined. NFD keeps locality
/// (a property of the *remote endpoint*) separate from LP framing (a property
/// of the *transport type*); this enum is the locality axis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScopePolicy {
    /// Always `FaceScope::Local` — same-host IPC (Unix, Shm, App, …).
    AlwaysLocal,
    /// Always `FaceScope::NonLocal` — L2 links / multicast with no IP
    /// loopback notion (Ethernet, multicast, serial, Bluetooth, WiFi-direct).
    AlwaysNonLocal,
    /// Local iff the remote address is loopback; else NonLocal. IP / overlay
    /// transports (UDP, TCP, WebSocket, WebTransport, WebRTC).
    ByRemoteAddress,
}

/// Resolve a face's `FaceScope` from its kind and remote FaceUri.
///
/// For [`ScopePolicy::ByRemoteAddress`] kinds the remote host decides: a
/// loopback (or `localhost`) remote is `FaceScope::Local`, anything else —
/// including an unknown/absent remote — is `FaceScope::NonLocal` (the safe
/// default: never grant `/localhost` reach to an unidentified peer).
pub fn resolve_scope(kind: FaceKind, remote_uri: Option<&str>) -> FaceScope {
    match kind.scope_policy() {
        ScopePolicy::AlwaysLocal => FaceScope::Local,
        ScopePolicy::AlwaysNonLocal => FaceScope::NonLocal,
        ScopePolicy::ByRemoteAddress => match remote_uri.map(host_is_loopback) {
            Some(true) => FaceScope::Local,
            _ => FaceScope::NonLocal,
        },
    }
}

/// Whether a FaceUri authority resolves to a loopback host. Accepts schemes
/// like `udp4://127.0.0.1:6363`, `wts://[::1]:4443`, `tcp4://localhost:6363`.
fn host_is_loopback(uri: &str) -> bool {
    // Strip `scheme://`, then take the authority up to the next `/` or `?`.
    let after_scheme = uri.split("://").nth(1).unwrap_or(uri);
    let authority = after_scheme
        .split(['/', '?'])
        .next()
        .unwrap_or(after_scheme);
    // Split host from port, honoring `[v6]:port`.
    let host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else {
        authority
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(authority)
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

/// Face persistence level (NFD semantics):
/// `OnDemand` (0) — destroyed on idle or I/O error;
/// `Persistent` (1) — survives I/O errors;
/// `Permanent` (2) — never destroyed (multicast, always-on links).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FacePersistency {
    OnDemand = 0,
    Persistent = 1,
    Permanent = 2,
}

/// Connectivity model of the underlying link. Forwarding strategies consult
/// this for multi-access suppression and partially-connected handling.
///
/// `PointToPoint`: unicast TCP/UDP, serial, Unix socket.
/// `MultiAccess`: every node receives every frame (Ethernet/UDP multicast).
/// `AdHoc`: partially-connected wireless (IBSS, MANET) — suppression off.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
pub enum LinkType {
    #[default]
    PointToPoint,
    MultiAccess,
    AdHoc,
}

impl core::fmt::Display for LinkType {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::PointToPoint => "point-to-point",
            Self::MultiAccess => "multi-access",
            Self::AdHoc => "ad-hoc",
        })
    }
}

impl FacePersistency {
    pub fn from_u64(v: u64) -> Option<Self> {
        match v {
            0 => Some(Self::OnDemand),
            1 => Some(Self::Persistent),
            2 => Some(Self::Permanent),
            _ => None,
        }
    }
}

/// Failure from a [`Face`] / [`Transport`] send or receive.
///
/// The variants imply different recovery: `Closed` means the link is gone and
/// the face should be torn down; `Full` is transient back-pressure from a
/// bounded send buffer (retry or drop the packet, but keep the face); `Io`
/// wraps the underlying OS error.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum FaceError {
    #[error("face closed")]
    Closed,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("send buffer full")]
    Full,
    /// No [`FaceFactory`](crate::FaceFactory) was registered for the requested
    /// [`FaceKind`] — a data-driven `add_face_of_kind` names a bearer this node
    /// cannot stand up. Distinct from an I/O failure of a bearer it *can* build.
    #[error("no face factory registered for kind {0}")]
    NoFactory(FaceKind),
}

/// A composed ([`Transport`] +
/// [`LinkService`]) pair. The Transport
/// owns wire-byte I/O; the LinkService owns NDNLPv2 framing, reliability,
/// IncomingFaceId tagging, and congestion-mark handling.
pub struct Face {
    pub transport: Arc<dyn ErasedTransport>,
    pub link_service: Arc<dyn LinkService>,
    /// Locality resolved once at construction from kind + remote address
    /// ([`resolve_scope`]); cached so hot-path scope checks avoid re-parsing
    /// the FaceUri.
    scope: FaceScope,
    /// Trust read once at construction from the transport
    /// ([`Transport::trust`]): what the transport's constructor knew of how
    /// the face was opened, never its peer's address.
    trust: FaceTrust,
    /// What a face opened for another program may do ([`Face::restricted`]).
    rights: Option<FaceRights>,
    /// The local namespace whose Data this face receives ([`Face::reading_local`]).
    reads_local: Option<ndn_packet::Name>,
}

impl Face {
    pub fn new(transport: Arc<dyn ErasedTransport>, link_service: Arc<dyn LinkService>) -> Self {
        let scope = resolve_scope(transport.kind(), transport.remote_uri().as_deref());
        let trust = transport.trust();
        Self {
            transport,
            link_service,
            scope,
            trust,
            rights: None,
            reads_local: None,
        }
    }

    /// This face as one opened for another program, with `rights`: it is
    /// unidentified (its transport's peer credentials are not reported, so
    /// management never takes it for a local user) and validated (never a
    /// program face), and management checks its rights before anything else.
    pub fn restricted(mut self, rights: FaceRights) -> Self {
        self.trust = FaceTrust::Validated;
        self.rights = Some(rights);
        self
    }

    /// This face as a reader of the local namespace `name`: it receives the
    /// Data a restricted face answers under its [`FaceRights::local`] equal
    /// to `name`, which no other face does.
    pub fn reading_local(mut self, name: ndn_packet::Name) -> Self {
        self.reads_local = Some(name);
        self
    }

    /// The face's rights, when it was opened for another program.
    pub fn rights(&self) -> Option<&FaceRights> {
        self.rights.as_ref()
    }

    /// The local namespace this face reads, if any.
    pub fn reads_local(&self) -> Option<&ndn_packet::Name> {
        self.reads_local.as_ref()
    }

    /// Pair the transport with the default LinkService for its `FaceKind`
    /// (Passthrough for IPC kinds, LpLinkService for wire kinds).
    pub fn from_transport<T: Transport>(transport: T) -> Self {
        let link_service = default_link_service_for_kind(Transport::kind(&transport));
        Self::new(Arc::new(transport), link_service)
    }

    /// Build a face from a pre-wrapped erased transport plus an explicit
    /// LinkService (tests, mgmt mount, demo CA, internal faces).
    pub fn from_parts(
        transport: Arc<dyn ErasedTransport>,
        link_service: Arc<dyn LinkService>,
    ) -> Self {
        Self::new(transport, link_service)
    }

    pub fn id(&self) -> FaceId {
        self.transport.id()
    }

    pub fn kind(&self) -> FaceKind {
        self.transport.kind()
    }

    /// Per-face locality (reach: `/localhost`, `/localhop`), resolved from kind +
    /// remote address at construction: a loopback TCP face is `Local`. Not a
    /// statement about trust, see [`Face::trust`].
    pub fn scope(&self) -> FaceScope {
        self.scope
    }

    /// Whether this face's Data is believed unchecked (a program face) or is
    /// validated, set by the transport's constructor ([`Transport::trust`]).
    /// Independent of [`Face::scope`]: a loopback TCP face is local in scope and
    /// [`FaceTrust::Validated`].
    pub fn trust(&self) -> FaceTrust {
        self.trust
    }

    /// This face with its trust lowered to `limit` if it is higher. It can
    /// never raise trust: a face opened for a validated requester stays
    /// [`FaceTrust::Validated`] whatever transport it rides on.
    pub fn with_trust_at_most(mut self, limit: FaceTrust) -> Self {
        if limit == FaceTrust::Validated {
            self.trust = FaceTrust::Validated;
        }
        self
    }

    pub fn remote_uri(&self) -> Option<String> {
        self.transport.remote_uri()
    }

    pub fn local_uri(&self) -> Option<String> {
        self.transport.local_uri()
    }

    /// Credentials of the peer process, when the transport is a local
    /// socket that captured them (see [`Transport::peer_credentials`]);
    /// never for a restricted face.
    pub fn peer_credentials(&self) -> Option<PeerCredentials> {
        if self.rights.is_some() {
            return None;
        }
        self.transport.peer_credentials()
    }

    pub fn link_type(&self) -> LinkType {
        self.transport.link_type()
    }

    /// Send through the paired LinkService (applies NDNLPv2 framing for
    /// non-local transports).
    pub async fn send_bytes(&self, pkt: Bytes) -> Result<(), FaceError> {
        self.link_service.send(&*self.transport, pkt, None).await
    }

    /// Send one side frame (see [`crate::side`]) on the transport **without**
    /// the link service: no LP header, no fragmentation, no reliability, no
    /// scope judge. Over [`side_frame_max`](Face::side_frame_max) it is
    /// refused, never split.
    pub async fn send_side(&self, frame: Bytes, class: SideClass) -> Result<(), SideRefused> {
        self.transport.send_side(frame, class).await
    }

    /// Hand one side frame to the transport without waiting (see
    /// [`Transport::forward_side`]).
    pub fn forward_side(&self, frame: Bytes, class: SideClass) -> Result<(), SideRefused> {
        self.transport.forward_side(frame, class)
    }

    /// Hand one side frame that arrived over face `ingress` to the transport
    /// without waiting (see [`Transport::forward_side_from`]).
    pub fn forward_side_from(
        &self,
        frame: Bytes,
        class: SideClass,
        ingress: FaceId,
    ) -> Result<(), SideRefused> {
        self.transport.forward_side_from(frame, class, ingress)
    }

    /// End of a pass of [`forward_side`](Face::forward_side) calls (see
    /// [`Transport::forward_side_flush`]).
    pub fn forward_side_flush(&self) {
        self.transport.forward_side_flush()
    }

    /// Tell the transport, as the source of a route, what the route's sinks take (see
    /// [`Transport::side_feedback`]).
    pub fn side_feedback(&self, feedback: SideFeedback) {
        self.transport.side_feedback(feedback)
    }

    /// The longest side frame [`send_side`](Face::send_side) accepts.
    pub fn side_frame_max(&self) -> usize {
        self.transport.side_frame_max()
    }

    /// Whether the face's transport carries side frames of `class` (see
    /// [`Transport::side_carries`]).
    pub fn side_carries(&self, class: SideClass) -> bool {
        self.transport.side_carries(class)
    }

    /// Whether a side frame of `class` handed to the transport now would be taken and not
    /// refused `Full` (see [`Transport::side_room`]): a hint, never a reservation.
    pub fn side_room(&self, class: SideClass) -> bool {
        self.transport.side_room(class)
    }

    /// [`side_room`](Self::side_room) for this `frame` (see [`Transport::side_room_for`]): what
    /// a sender holding the frame back waits on.
    pub fn side_room_for(&self, frame: &[u8], class: SideClass) -> bool {
        self.transport.side_room_for(frame, class)
    }

    /// Event-driven wait for side-frame room for `needed` octets on `class` (see
    /// [`Transport::side_room_ready`]).
    pub async fn side_room_ready(&self, class: SideClass, needed: usize) -> Option<()> {
        self.transport.side_room_ready(class, needed).await
    }

    /// Whether the transport hands over its channel stream's frames apart from the rest of
    /// what it receives (see [`Transport::side_stream_lane`]).
    pub fn side_stream_lane(&self) -> bool {
        self.transport.side_stream_lane()
    }

    /// The next frame of the channel stream (see [`Transport::recv_side_stream`]). Side frames
    /// bypass the link service: they carry no LP header and are never fragmented.
    pub async fn recv_side_stream(&self) -> Result<Bytes, FaceError> {
        self.transport.recv_side_stream().await
    }

    /// Send tagged with its originating face id. Passthrough routes the tag
    /// through the in-process tag-bag; LpLinkService drops it for now.
    pub async fn send_bytes_with_source(
        &self,
        pkt: Bytes,
        source: FaceId,
    ) -> Result<(), FaceError> {
        self.link_service
            .send(&*self.transport, pkt, Some(source))
            .await
    }

    /// Whether the transport carries answer tokens beside the bytes (an
    /// in-process face). See [`Transport::takes_answer_tokens`].
    ///
    /// [`Transport::takes_answer_tokens`]: crate::Transport::takes_answer_tokens
    pub fn takes_answer_tokens(&self) -> bool {
        self.transport.takes_answer_tokens()
    }

    /// Whether the forwarder issues this face answer tokens: an in-process
    /// face always ([`takes_answer_tokens`](Self::takes_answer_tokens)), a
    /// local stream face when its `ANSWER_TOKENS` option is on.
    pub fn receives_answer_tokens(&self) -> bool {
        self.takes_answer_tokens() || self.link_service.answer_tokens_enabled()
    }

    /// Send an Interest with its answer token beside the bytes. Only an
    /// in-process transport carries a token this way; it never goes through
    /// LP framing, so the link service is not involved.
    pub async fn send_interest_with_token(
        &self,
        pkt: Bytes,
        source: FaceId,
        token: crate::AnswerToken,
    ) -> Result<(), FaceError> {
        self.transport
            .send_interest_with_token(pkt, source, token)
            .await
    }

    /// Send a packet's already-framed NDNLPv2 fragment burst (all to the same
    /// peer) through the link service, which batches the egress syscall where
    /// the transport supports it (`sendmmsg`).
    pub async fn send_batch(
        &self,
        wires: &[Bytes],
        source: Option<FaceId>,
    ) -> Result<(), FaceError> {
        self.link_service
            .send_batch(&*self.transport, wires, source)
            .await
    }

    /// Receive the next wire packet. For link-layer addr or LP-surfaced
    /// metadata use [`Face::recv_frame`].
    pub async fn recv_bytes(&self) -> Result<Bytes, FaceError> {
        Ok(self.link_service.recv(&*self.transport).await?.wire)
    }

    /// Receive payload + link-layer sender address (multicast/broadcast
    /// surface it; unicast returns `None`).
    pub async fn recv_bytes_with_addr(&self) -> Result<(Bytes, Option<FaceAddr>), FaceError> {
        let frame = self.link_service.recv(&*self.transport).await?;
        Ok((frame.wire, frame.addr))
    }

    /// Receive the full [`LinkServiceFrame`](crate::link_service::LinkServiceFrame)
    /// (wire payload plus LP-surfaced fields).
    pub async fn recv_frame(&self) -> Result<crate::link_service::LinkServiceFrame, FaceError> {
        self.link_service.recv(&*self.transport).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn f01_ip_face_uri_ipv4_uses_scheme4() {
        let addr: std::net::SocketAddr = "192.0.2.7:6363".parse().unwrap();
        assert_eq!(ip_face_uri("udp", addr), "udp4://192.0.2.7:6363");
        assert_eq!(ip_face_uri("tcp", addr), "tcp4://192.0.2.7:6363");
    }

    #[test]
    fn f01_ip_face_uri_ipv6_uses_scheme6_with_brackets() {
        let addr: std::net::SocketAddr = "[2001:db8::1]:6363".parse().unwrap();
        assert_eq!(ip_face_uri("udp", addr), "udp6://[2001:db8::1]:6363");
        assert_eq!(ip_face_uri("tcp", addr), "tcp6://[2001:db8::1]:6363");
    }

    #[test]
    fn scope_policy_partitions_kinds() {
        assert_eq!(FaceKind::Shm.scope_policy(), ScopePolicy::AlwaysLocal);
        assert_eq!(
            FaceKind::Management.scope_policy(),
            ScopePolicy::AlwaysLocal
        );
        assert_eq!(
            FaceKind::Ethernet.scope_policy(),
            ScopePolicy::AlwaysNonLocal
        );
        assert_eq!(
            FaceKind::Multicast.scope_policy(),
            ScopePolicy::AlwaysNonLocal
        );
        assert_eq!(FaceKind::Udp.scope_policy(), ScopePolicy::ByRemoteAddress);
        assert_eq!(
            FaceKind::WebTransport.scope_policy(),
            ScopePolicy::ByRemoteAddress
        );
    }

    #[test]
    fn lp_framing_splits_ipc_from_wire() {
        // IPC kinds carry bare TLV; wire kinds (incl. WS/WT/WebRTC) use NDNLPv2.
        assert!(!FaceKind::Unix.uses_lp_framing());
        assert!(!FaceKind::App.uses_lp_framing());
        assert!(!FaceKind::Management.uses_lp_framing());
        assert!(FaceKind::Udp.uses_lp_framing());
        assert!(FaceKind::WebSocket.uses_lp_framing());
        assert!(FaceKind::WebTransport.uses_lp_framing());
        assert!(FaceKind::WebRtc.uses_lp_framing());
    }

    #[test]
    fn resolve_scope_by_remote_loopback() {
        // IPC: always local regardless of (absent) remote.
        assert_eq!(resolve_scope(FaceKind::Shm, None), FaceScope::Local);
        // L2: always non-local.
        assert_eq!(resolve_scope(FaceKind::Ethernet, None), FaceScope::NonLocal);
        // ByRemote: loopback host → Local.
        assert_eq!(
            resolve_scope(FaceKind::Udp, Some("udp4://127.0.0.1:6363")),
            FaceScope::Local
        );
        assert_eq!(
            resolve_scope(FaceKind::WebTransport, Some("wts://localhost:4443")),
            FaceScope::Local
        );
        assert_eq!(
            resolve_scope(FaceKind::Tcp, Some("tcp6://[::1]:6363")),
            FaceScope::Local
        );
        // ByRemote: non-loopback or unknown → NonLocal (safe default).
        assert_eq!(
            resolve_scope(FaceKind::Udp, Some("udp4://192.0.2.7:6363")),
            FaceScope::NonLocal
        );
        assert_eq!(
            resolve_scope(FaceKind::WebTransport, Some("wts://peer.example:4443")),
            FaceScope::NonLocal
        );
        assert_eq!(resolve_scope(FaceKind::WebRtc, None), FaceScope::NonLocal);
    }

    /// A side frame sent through a `Face` reaches the transport as is, with the
    /// link service nowhere on the path: an LP service that would wrap and
    /// fragment a packet at this MTU leaves it alone, and one over the limit
    /// is refused rather than fragmented.
    #[tokio::test]
    async fn face_send_side_bypasses_the_link_service() {
        use crate::{LpLinkService, SIDE_MARKER, SideClass, SideRefused};
        use std::sync::Mutex;

        struct Wire {
            sent: Mutex<Vec<Bytes>>,
        }
        impl Transport for Wire {
            fn id(&self) -> FaceId {
                FaceId(3)
            }
            fn kind(&self) -> FaceKind {
                FaceKind::Udp
            }
            fn send_mtu(&self) -> Option<usize> {
                Some(120)
            }
            fn side_frame_max(&self) -> usize {
                120
            }
            async fn send_bytes(&self, w: Bytes) -> Result<(), FaceError> {
                self.sent.lock().unwrap().push(w);
                Ok(())
            }
            async fn recv_bytes(&self) -> Result<Bytes, FaceError> {
                Err(FaceError::Closed)
            }
        }

        let wire = Arc::new(Wire {
            sent: Mutex::new(Vec::new()),
        });
        let face = Face::new(wire.clone(), Arc::new(LpLinkService::new()));
        assert_eq!(face.side_frame_max(), 120);

        let mut fits = vec![0x77; 120];
        fits[0] = SIDE_MARKER;
        let fits = Bytes::from(fits);
        face.send_side(fits.clone(), SideClass::Datagram)
            .await
            .unwrap();
        assert_eq!(*wire.sent.lock().unwrap(), vec![fits]);

        let mut over = vec![0x77; 121];
        over[0] = SIDE_MARKER;
        assert_eq!(
            face.send_side(Bytes::from(over), SideClass::Stream).await,
            Err(SideRefused::TooLarge {
                size: 121,
                max: 120
            })
        );
        assert_eq!(wire.sent.lock().unwrap().len(), 1, "nothing else was sent");
        assert_eq!(
            face.forward_side(Bytes::from_static(&[SIDE_MARKER]), SideClass::Datagram),
            Err(SideRefused::Unsupported)
        );
    }

    /// What a face carries is a fact of its medium, told through `Face` and the erased
    /// transport alike: a transport that opted in carries both classes by default, one that did
    /// not carries none, and one whose medium has no stream says so; the default `send_side`
    /// refuses the class it does not carry instead of sending it as a datagram.
    #[tokio::test]
    async fn a_face_reports_which_side_classes_it_carries_and_send_side_refuses_the_others() {
        use crate::{LpLinkService, SIDE_MARKER, SideClass, SideRefused};
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct Wire {
            max: usize,
            datagram_only: bool,
            sent: AtomicUsize,
        }
        impl Transport for Wire {
            fn id(&self) -> FaceId {
                FaceId(4)
            }
            fn kind(&self) -> FaceKind {
                FaceKind::Udp
            }
            fn side_frame_max(&self) -> usize {
                self.max
            }
            fn side_carries(&self, class: SideClass) -> bool {
                if self.datagram_only && class == SideClass::Stream {
                    return false;
                }
                self.max != 0
            }
            async fn send_bytes(&self, _w: Bytes) -> Result<(), FaceError> {
                self.sent.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            async fn recv_bytes(&self) -> Result<Bytes, FaceError> {
                Err(FaceError::Closed)
            }
        }
        struct Plain;
        impl Transport for Plain {
            fn id(&self) -> FaceId {
                FaceId(5)
            }
            fn kind(&self) -> FaceKind {
                FaceKind::Udp
            }
            fn side_frame_max(&self) -> usize {
                100
            }
            async fn send_bytes(&self, _w: Bytes) -> Result<(), FaceError> {
                Ok(())
            }
            async fn recv_bytes(&self) -> Result<Bytes, FaceError> {
                Err(FaceError::Closed)
            }
        }

        let frame = Bytes::from_static(&[SIDE_MARKER, 1, 2, 3]);
        let face = |wire: Arc<dyn ErasedTransport>| Face::new(wire, Arc::new(LpLinkService::new()));
        let carries = |face: &Face| {
            (
                face.side_carries(SideClass::Datagram),
                face.side_carries(SideClass::Stream),
            )
        };

        // The default follows `side_frame_max`.
        assert_eq!(carries(&face(Arc::new(Plain))), (true, true));
        let none = Arc::new(Wire {
            max: 0,
            datagram_only: false,
            sent: AtomicUsize::new(0),
        });
        assert_eq!(carries(&face(none)), (false, false));

        // A medium with no stream says so, and its `send_side` sends the datagram class only.
        let ether = Arc::new(Wire {
            max: 100,
            datagram_only: true,
            sent: AtomicUsize::new(0),
        });
        let on_ether = face(ether.clone());
        assert_eq!(carries(&on_ether), (true, false));
        assert_eq!(
            on_ether.send_side(frame.clone(), SideClass::Stream).await,
            Err(SideRefused::NotCarried)
        );
        assert_eq!(ether.sent.load(Ordering::SeqCst), 0, "nothing was sent");
        on_ether
            .send_side(frame, SideClass::Datagram)
            .await
            .unwrap();
        assert_eq!(ether.sent.load(Ordering::SeqCst), 1);
    }

    /// `forward_side_from` tells a transport which face a frame came over. A
    /// transport that only implements `forward_side` gets the frame (the
    /// ingress is dropped by the default); one that overrides it sees the
    /// ingress, through `Face` and through the erased transport alike.
    #[test]
    fn forward_side_from_carries_the_ingress_and_defaults_to_forward_side() {
        use crate::{SIDE_MARKER, SideClass, SideRefused};
        use std::sync::Mutex;

        struct Plain(Mutex<Vec<(Bytes, SideClass)>>);
        impl Transport for Plain {
            fn id(&self) -> FaceId {
                FaceId(1)
            }
            fn kind(&self) -> FaceKind {
                FaceKind::Internal
            }
            fn forward_side(&self, frame: Bytes, class: SideClass) -> Result<(), SideRefused> {
                self.0.lock().unwrap().push((frame, class));
                Ok(())
            }
            async fn send_bytes(&self, _w: Bytes) -> Result<(), FaceError> {
                Ok(())
            }
            async fn recv_bytes(&self) -> Result<Bytes, FaceError> {
                Err(FaceError::Closed)
            }
        }
        struct Aware(Mutex<Vec<FaceId>>);
        impl Transport for Aware {
            fn id(&self) -> FaceId {
                FaceId(2)
            }
            fn kind(&self) -> FaceKind {
                FaceKind::Internal
            }
            fn forward_side_from(
                &self,
                _frame: Bytes,
                _class: SideClass,
                ingress: FaceId,
            ) -> Result<(), SideRefused> {
                self.0.lock().unwrap().push(ingress);
                Ok(())
            }
            async fn send_bytes(&self, _w: Bytes) -> Result<(), FaceError> {
                Ok(())
            }
            async fn recv_bytes(&self) -> Result<Bytes, FaceError> {
                Err(FaceError::Closed)
            }
        }

        let frame = Bytes::from_static(&[SIDE_MARKER, 0x20, 1, 2, 3, 4, 5, 6, 7, 8]);
        let plain = Arc::new(Plain(Mutex::new(Vec::new())));
        let face = Face::new(plain.clone(), Arc::new(crate::LpLinkService::new()));
        face.forward_side_from(frame.clone(), SideClass::Stream, FaceId(9))
            .unwrap();
        let erased: &dyn ErasedTransport = &*plain;
        erased
            .forward_side_from(frame.clone(), SideClass::Datagram, FaceId(10))
            .unwrap();
        assert_eq!(
            *plain.0.lock().unwrap(),
            vec![
                (frame.clone(), SideClass::Stream),
                (frame.clone(), SideClass::Datagram)
            ]
        );

        let aware = Arc::new(Aware(Mutex::new(Vec::new())));
        let face = Face::new(aware.clone(), Arc::new(crate::LpLinkService::new()));
        face.forward_side_from(frame.clone(), SideClass::Datagram, FaceId(9))
            .unwrap();
        let erased: &dyn ErasedTransport = &*aware;
        erased
            .forward_side_from(frame, SideClass::Datagram, FaceId(10))
            .unwrap();
        assert_eq!(*aware.0.lock().unwrap(), vec![FaceId(9), FaceId(10)]);
    }

    /// The two ring notes reach a transport through `Face` and through the erased
    /// transport alike: `forward_side_flush` ends a pass of frames handed with
    /// `forward_side`, `side_feedback` tells the transport of a route's source what the
    /// route's sinks can take. A transport that overrides neither takes them as no-ops.
    #[test]
    fn the_flush_and_the_feedback_reach_the_transport_and_default_to_nothing() {
        use crate::SideFeedback;
        use std::sync::Mutex;

        struct Ring(Mutex<Vec<String>>);
        impl Transport for Ring {
            fn id(&self) -> FaceId {
                FaceId(3)
            }
            fn kind(&self) -> FaceKind {
                FaceKind::Internal
            }
            fn forward_side_flush(&self) {
                self.0.lock().unwrap().push("flush".into());
            }
            fn side_feedback(&self, feedback: SideFeedback) {
                self.0.lock().unwrap().push(format!(
                    "hold={} limit={} wait={}",
                    feedback.hold, feedback.sink_limit, feedback.stream_wait
                ));
            }
            async fn send_bytes(&self, _w: Bytes) -> Result<(), FaceError> {
                Ok(())
            }
            async fn recv_bytes(&self) -> Result<Bytes, FaceError> {
                Err(FaceError::Closed)
            }
        }
        struct Plain;
        impl Transport for Plain {
            fn id(&self) -> FaceId {
                FaceId(4)
            }
            fn kind(&self) -> FaceKind {
                FaceKind::Internal
            }
            async fn send_bytes(&self, _w: Bytes) -> Result<(), FaceError> {
                Ok(())
            }
            async fn recv_bytes(&self) -> Result<Bytes, FaceError> {
                Err(FaceError::Closed)
            }
        }

        assert_eq!(
            SideFeedback::default(),
            SideFeedback {
                hold: false,
                sink_limit: 0,
                stream_wait: false,
            }
        );
        let ring = Arc::new(Ring(Mutex::new(Vec::new())));
        let face = Face::new(ring.clone(), Arc::new(crate::LpLinkService::new()));
        face.forward_side_flush();
        face.side_feedback(SideFeedback {
            hold: true,
            sink_limit: 1_150,
            stream_wait: true,
        });
        let erased: &dyn ErasedTransport = &*ring;
        erased.forward_side_flush();
        erased.side_feedback(SideFeedback::default());
        assert_eq!(
            *ring.0.lock().unwrap(),
            vec![
                "flush".to_string(),
                "hold=true limit=1150 wait=true".to_string(),
                "flush".to_string(),
                "hold=false limit=0 wait=false".to_string()
            ]
        );

        let plain = Face::new(Arc::new(Plain), Arc::new(crate::LpLinkService::new()));
        plain.forward_side_flush();
        plain.side_feedback(SideFeedback::default());
    }

    #[test]
    fn every_face_kind_roundtrips_display_and_from_str() {
        let all = [
            FaceKind::Udp,
            FaceKind::Tcp,
            FaceKind::Unix,
            FaceKind::Ethernet,
            FaceKind::EtherMulticast,
            FaceKind::App,
            FaceKind::Shm,
            FaceKind::Serial,
            FaceKind::Bluetooth,
            FaceKind::Wfb,
            FaceKind::WifiAware,
            FaceKind::WifiDirect,
            FaceKind::InfraTunnel,
            FaceKind::Compute,
            FaceKind::Internal,
            FaceKind::Multicast,
            FaceKind::WebSocket,
            FaceKind::WebTransport,
            FaceKind::WebRtc,
            FaceKind::Quic,
            FaceKind::Management,
        ];
        for kind in all {
            let s = kind.to_string();
            let parsed: FaceKind = s
                .parse()
                .unwrap_or_else(|_| panic!("FaceKind::{kind:?} displayed as {s:?} failed FromStr"));
            assert_eq!(parsed, kind);
        }
        assert!(FaceKind::Udp.uses_udp_datagram_reliability());
        assert!(FaceKind::WifiDirect.uses_udp_datagram_reliability());
        assert!(FaceKind::InfraTunnel.uses_udp_datagram_reliability());
        assert!(!FaceKind::Tcp.uses_udp_datagram_reliability());
        assert!(!FaceKind::Shm.uses_udp_datagram_reliability());
    }
}

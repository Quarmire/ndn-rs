//! App-side client for a running `ndn-fwd`: opens the face socket
//! (UnixFace) for control, optionally creates an SHM face for the
//! data plane, registers prefixes via NFD `rib/{register,unregister}`,
//! and shuttles packets and channel frames (one plane carries both: the
//! unix socket as side records, an installed shared-memory ring on lanes of
//! its own, `docs/specs/channel.md` §14.14). On Android / iOS use
//! `ndn_engine::ForwarderEngine` with `ndn_face::local::AppFace`
//! instead — there's no separate forwarder daemon to connect to.
//!
//! One task reads the control face and demultiplexes it: management replies
//! go to the command awaiting them, the rest to [`ForwarderClient::recv`], so
//! registering a prefix while a receive loop runs is always answered.
use std::path::Path;
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use bytes::Bytes;
use tokio_util::sync::CancellationToken;

use ndn_face::local::IpcFace;
use ndn_packet::Name;
use ndn_packet::lp::encode_lp_packet;
use ndn_transport::side_stream::RECORD_MAX;
use ndn_transport::{FaceId, SideClass, SideRefused, Transport};

use crate::face_mux::FaceMux;
use crate::mgmt_client::MgmtClient;

#[derive(Debug, thiserror::Error)]
pub enum ForwarderError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("face error: {0}")]
    Face(#[from] ndn_transport::FaceError),
    #[error("management command failed: {code} {text}")]
    Command { code: u64, text: String },
    #[error("malformed management response")]
    MalformedResponse,
    #[error("signing failed: {0}")]
    SigningFailed(String),
    /// The connection to the forwarder closed before the reply came.
    #[error(
        "the forwarder closed the connection before answering; check that it is still running, \
         then reconnect and retry"
    )]
    Closed,
    /// An externally-registered data plane (e.g. the SHM ring in `ndn-ipc-shm`)
    /// failed to set up or move bytes. Carries the impl's own error rendered as
    /// text so this core crate need not know the data plane's error type.
    #[error("data-plane error: {0}")]
    DataPlane(String),
    /// [`ForwarderClient::require_shm`]: there is no shared memory, and what to do.
    #[error("no shared memory with the forwarder: {0}")]
    NoSharedMemory(String),
}

/// A pluggable client-side data plane for a [`ForwarderClient`].
///
/// The core crate ships only the Unix-socket data plane. Faster, non-standard
/// data planes (the SHM ring in `ndn-ipc-shm`) live in their own crates and plug
/// in here via [`register_data_plane_factory`] — that inversion keeps `ndn-ipc`
/// (a spec crate) from ever depending on an extension face crate, so the two can
/// live in independent repos. Object-safe + sans-io over the wire bytes.
#[async_trait]
pub trait DataPlane: Send + Sync {
    /// Send one packet (already a bare NDN TLV; the data plane owns its framing).
    async fn send(&self, pkt: Bytes) -> Result<(), ForwarderError>;
    /// Send a batch; impls may coalesce wakeups. Default loops over `send`.
    async fn send_batch(&self, pkts: &[Bytes]) -> Result<(), ForwarderError> {
        for pkt in pkts {
            self.send(pkt.clone()).await?;
        }
        Ok(())
    }
    /// Receive the next packet, or `None` when the channel is closed.
    async fn recv(&self) -> Option<Bytes>;
    /// Router-side face id for this data plane — used for `rib/register` routing
    /// and `faces/destroy` on close.
    fn face_id(&self) -> u64;

    /// The longest channel frame this data plane carries to the forwarder (channel.md §14.9);
    /// `0`, the default, when it carries none: a data plane that predates channel frames, or
    /// one the forwarder made no channel lanes for. A channel frame must reach the forwarder
    /// over the face its Data went out on, which is this data plane's, so a plane that carries
    /// none makes the client carry none. It says what the plane *can* carry; it carries none
    /// until [`open_side`](Self::open_side).
    fn side_frame_max(&self) -> usize {
        0
    }

    /// Say to the forwarder that this client reads channel frames, which it must before a frame
    /// goes either way (the forwarder sends none to a client that did not, and installs no
    /// channel route to it). Takes effect before anything this client sends after the call.
    /// No effect when [`side_frame_max`](Self::side_frame_max) is 0.
    fn open_side(&self) {}

    /// Whether [`open_side`](Self::open_side) took effect: the plane carries frames.
    fn side_open(&self) -> bool {
        false
    }

    /// Send one channel frame of `class`, waiting for room (a stream frame waits for as long as
    /// the forwarder takes none: the back pressure that holds the sender, never a drop). The
    /// default refuses [`NotCarried`](SideRefused::NotCarried).
    async fn send_side(&self, frame: Bytes, class: SideClass) -> Result<(), SideRefused> {
        let _ = (frame, class);
        Err(SideRefused::NotCarried)
    }

    /// [`send_side`](Self::send_side) that never waits: [`Full`](SideRefused::Full) when there is
    /// no room.
    fn try_send_side(&self, frame: Bytes, class: SideClass) -> Result<(), SideRefused> {
        let _ = (frame, class);
        Err(SideRefused::NotCarried)
    }

    /// Completes when [`try_send_side`](Self::try_send_side) may take a datagram frame again.
    async fn side_ready(&self) {}

    /// The next channel frame the forwarder routed to this client, with the id of the face it
    /// arrived over at the forwarder; `None` when the plane is closed. The default never
    /// completes (a plane that carries none receives none).
    async fn recv_side(&self) -> Option<(Bytes, FaceId)> {
        std::future::pending().await
    }

    /// How many channel frames were dropped because this client did not read them fast enough:
    /// datagram frames only, since a stream frame waits (the plane stops reading its stream
    /// until the reader takes one).
    fn side_dropped(&self) -> u64 {
        0
    }
}

/// Builds a [`DataPlane`] on demand during [`ForwarderClient::connect`].
///
/// Register the SHM factory once at process start with
/// `ndn_ipc_shm::install()`; thereafter the standard `connect` paths attach the
/// external data plane automatically, falling back to the Unix socket if it
/// can't be set up. With no factory registered, every client is Unix-only.
#[async_trait]
pub trait DataPlaneFactory: Send + Sync {
    /// Create the router-side face (via `mgmt`) and connect a data plane to it.
    /// `cancel` is a child token fired on control-face disconnect.
    async fn connect(
        &self,
        mgmt: &crate::mgmt_client::MgmtClient,
        name: &str,
        mtu: Option<usize>,
        cancel: CancellationToken,
    ) -> Result<Box<dyn DataPlane>, ForwarderError>;
}

static DATA_PLANE_FACTORY: OnceLock<Box<dyn DataPlaneFactory>> = OnceLock::new();

/// Install the process-wide data-plane factory. Idempotent: the first call wins,
/// later calls return `false` and are ignored. Called by `ndn_ipc_shm::install`.
pub fn register_data_plane_factory(factory: Box<dyn DataPlaneFactory>) -> bool {
    DATA_PLANE_FACTORY.set(factory).is_ok()
}

fn data_plane_factory() -> Option<&'static dyn DataPlaneFactory> {
    DATA_PLANE_FACTORY.get().map(Box::as_ref)
}

enum DataTransport {
    /// An externally-registered fast data plane (e.g. SHM).
    External(Box<dyn DataPlane>),
    Unix,
}

pub struct ForwarderClient {
    control: Arc<IpcFace>,
    pub mgmt: MgmtClient,
    /// The control face's single reader. It routes each management reply to
    /// the `mgmt` exchange awaiting it and everything else to `recv()` (the
    /// Unix data plane), so a prefix registered while a receive loop waits is
    /// answered to the registration, whatever the timing. It also watches the
    /// face: on close it sets `dead` and cancels `cancel`.
    mux: Arc<FaceMux>,
    transport: DataTransport,
    /// Cancelled on control-face disconnect (by `mux`) or drop; propagates to
    /// an external data plane so its recv/send abort promptly.
    cancel: CancellationToken,
    dead: Arc<AtomicBool>,
}

impl ForwarderClient {
    /// Attempts SHM data plane; falls back to Unix socket on failure.
    pub async fn connect(face_socket: impl AsRef<Path>) -> Result<Self, ForwarderError> {
        Self::connect_with_mtu(face_socket, None).await
    }

    /// `mtu_hint` only affects the SHM data plane.
    ///
    /// `mtu` is passed to the router's `faces/create` so the SHM ring
    /// is sized to carry Data packets whose content body can be up
    /// to `mtu` bytes. Pass `None` to use the default slot size
    /// (packets up to 64 KiB, the unix socket's frame). Producers that plan to
    /// emit larger segments — e.g. chunked transfers at 1 MiB per
    /// segment — should pass `Some(chunk_size)` here.
    pub async fn connect_with_mtu(
        face_socket: impl AsRef<Path>,
        mtu: Option<usize>,
    ) -> Result<Self, ForwarderError> {
        Self::connect_with_name(face_socket, Some(&auto_shm_name()), mtu).await
    }

    /// Connect using only the Unix socket for data (no SHM attempt).
    pub async fn connect_unix_only(face_socket: impl AsRef<Path>) -> Result<Self, ForwarderError> {
        Self::connect_with_name(face_socket, None, None).await
    }

    /// Connect with an explicit SHM name for the data plane.
    ///
    /// If `shm_name` is `Some`, creates an SHM face with that name.
    /// If `None` or SHM creation fails, falls back to Unix-only mode.
    /// `mtu` sizes the SHM ring slot for the expected max Data body.
    pub async fn connect_with_name(
        face_socket: impl AsRef<Path>,
        shm_name: Option<&str>,
        mtu: Option<usize>,
    ) -> Result<Self, ForwarderError> {
        let path = face_socket.as_ref().to_str().unwrap_or_default().to_owned();
        let control = Arc::new(ndn_face::local::ipc_face_connect(FaceId(0), &path).await?);
        let mut client = Self::over_control(control);

        if let (Some(name), Some(factory)) = (shm_name, data_plane_factory())
            && let Err(e) = client.attach(factory, name, mtu).await
        {
            tracing::warn!(error = %e, "data-plane setup failed, falling back to Unix");
        }
        Ok(client)
    }

    /// This client with the shared-memory data plane, or
    /// [`NoSharedMemory`](ForwarderError::NoSharedMemory) with why there is none: never the socket
    /// instead.
    pub async fn require_shm(mut self) -> Result<Self, ForwarderError> {
        if self.is_shm() {
            return Ok(self);
        }
        let factory = data_plane_factory().ok_or_else(|| {
            ForwarderError::NoSharedMemory(
                "this program did not set it up: call ndn_ipc_shm::install() once when it starts"
                    .into(),
            )
        })?;
        match self.attach(factory, &auto_shm_name(), None).await {
            Ok(()) => Ok(self),
            // What the forwarder says is meant for the reader; its code is not.
            Err(ForwarderError::Command { text, .. }) => Err(ForwarderError::NoSharedMemory(text)),
            Err(e) => Err(ForwarderError::NoSharedMemory(e.to_string())),
        }
    }

    /// Send and receive over the data plane `factory` makes from here on.
    async fn attach(
        &mut self,
        factory: &dyn DataPlaneFactory,
        name: &str,
        mtu: Option<usize>,
    ) -> Result<(), ForwarderError> {
        let cancel = self.cancel.child_token();
        let plane = factory.connect(&self.mgmt, name, mtu, cancel).await?;
        // The control face now carries management only.
        self.mux.discard_data();
        self.transport = DataTransport::External(plane);
        Ok(())
    }

    /// A Unix-data-plane client over `control`, read only by its [`FaceMux`].
    /// Must be called from within a Tokio runtime (the reader is a task).
    fn over_control(control: Arc<IpcFace>) -> Self {
        let cancel = CancellationToken::new();
        let dead = Arc::new(AtomicBool::new(false));
        let mux = FaceMux::new(Arc::clone(&control), cancel.clone(), Arc::clone(&dead));
        let mgmt = MgmtClient::from_mux(Arc::clone(&control), Arc::clone(&mux));
        Self {
            control,
            mgmt,
            mux,
            transport: DataTransport::Unix,
            cancel,
            dead,
        }
    }

    /// Build a client over an already-connected `SOCK_STREAM` fd instead of
    /// dialing a socket path — the mobile counterpart to [`Self::connect`].
    /// Android hands the UI one half of a `socketpair()` across Binder; the UI
    /// adopts it here. Unix-only, and Unix data plane only (no SHM negotiation
    /// over a handed fd — SHM is excluded on the mobile targets anyway). Must
    /// be called from within a Tokio runtime (callers adopt the fd inside
    /// `block_on`).
    #[cfg(unix)]
    pub fn from_raw_fd(fd: std::os::fd::RawFd) -> Result<Self, ForwarderError> {
        let control = Arc::new(ndn_face::local::ipc_face_from_raw_fd(
            FaceId(0),
            ndn_transport::FaceKind::Unix,
            fd,
        )?);
        Ok(Self::over_control(control))
    }

    /// `rib/register`. Routes to the SHM face when in SHM mode; in
    /// Unix mode `face_id = None` lets the router default to the
    /// requesting face (passing 0 would silently black-hole).
    pub async fn register_prefix(&self, prefix: &Name) -> Result<(), ForwarderError> {
        let face_id = self.shm_face_id();
        let resp = self.mgmt.route_add(prefix, face_id, 0).await?;
        tracing::debug!(
            face_id = ?resp.face_id,
            cost = ?resp.cost,
            "rib/register succeeded"
        );
        Ok(())
    }

    /// `rib/register` with explicit route flags (see
    /// `ndn_mgmt_wire::control_parameters::route_flags`).
    pub async fn register_prefix_with_flags(
        &self,
        prefix: &Name,
        flags: u64,
    ) -> Result<(), ForwarderError> {
        let face_id = self.shm_face_id();
        let resp = self
            .mgmt
            .route_add_with_flags(prefix, face_id, 0, flags)
            .await?;
        tracing::debug!(
            face_id = ?resp.face_id,
            cost = ?resp.cost,
            flags,
            "rib/register (with flags) succeeded"
        );
        Ok(())
    }

    /// `rib/register` marked for multi-destination fan-out
    /// (`CHILD_INHERIT | FANOUT`) so `AutoStrategy` multicasts sync/pub-sub
    /// group traffic without manual forwarder strategy configuration.
    pub async fn register_fanout_prefix(&self, prefix: &Name) -> Result<(), ForwarderError> {
        use ndn_mgmt_wire::control_parameters::route_flags;
        self.register_prefix_with_flags(prefix, route_flags::CHILD_INHERIT | route_flags::FANOUT)
            .await
    }

    /// Query the forwarder's unified "Why?" diagnostic report (`status/explain`)
    /// for `target`, returning the JSON report in `ControlResponse::status_text`.
    pub async fn status_explain(
        &self,
        target: &Name,
    ) -> Result<ndn_mgmt_wire::ControlResponse, ForwarderError> {
        self.mgmt.status_explain(target).await
    }

    pub async fn unregister_prefix(&self, prefix: &Name) -> Result<(), ForwarderError> {
        let face_id = self.shm_face_id();
        self.mgmt.route_remove(prefix, face_id).await?;
        Ok(())
    }

    /// Destroys the SHM face (if any) so the router cleans up
    /// immediately rather than waiting for GC.
    pub async fn close(self) {
        self.cancel.cancel();
        if let DataTransport::External(dp) = &self.transport {
            let _ = self.mgmt.face_destroy(dp.face_id()).await;
        }
    }

    fn shm_face_id(&self) -> Option<u64> {
        match &self.transport {
            DataTransport::External(dp) => Some(dp.face_id()),
            DataTransport::Unix => None,
        }
    }

    /// Unix transport wraps `pkt` in a minimal NDNLPv2 LpPacket
    /// (NFD/yanfd/ndnd reject bare TLV on Unix faces);
    /// `encode_lp_packet` is idempotent. SHM transport does not use
    /// LP — the engine handles framing.
    pub async fn send(&self, pkt: Bytes) -> Result<(), ForwarderError> {
        match &self.transport {
            DataTransport::External(dp) => dp.send(pkt).await,
            DataTransport::Unix => {
                let wire = encode_lp_packet(&pkt);
                self.control
                    .send_bytes(wire)
                    .await
                    .map_err(ForwarderError::Face)
            }
        }
    }

    /// SHM: single atomic tail advance + one wakeup. Unix: plain loop.
    pub async fn send_batch(&self, pkts: &[Bytes]) -> Result<(), ForwarderError> {
        if pkts.is_empty() {
            return Ok(());
        }
        match &self.transport {
            DataTransport::External(dp) => dp.send_batch(pkts).await,
            DataTransport::Unix => {
                for pkt in pkts {
                    let wire = encode_lp_packet(pkt);
                    self.control
                        .send_bytes(wire)
                        .await
                        .map_err(ForwarderError::Face)?;
                }
                Ok(())
            }
        }
    }

    /// Returns `None` if the data channel is closed. On the Unix data plane
    /// this drains what the control face's reader did not route to a
    /// management exchange (LP already stripped).
    pub async fn recv(&self) -> Option<Bytes> {
        match &self.transport {
            DataTransport::External(dp) => dp.recv().await,
            DataTransport::Unix => self.mux.recv().await,
        }
    }

    /// The longest side frame (a channel frame) this client can carry to the forwarder: what
    /// its control face grants on the Unix data plane (a record of up to 1 MiB), and what the
    /// external data plane's channel lanes carry (the stream lane's slot, 128 KiB, over the
    /// shared-memory plane; see [`DataPlane::side_frame_max`]). `0` over an external data plane
    /// whose forwarder made no lanes for it (a forwarder that predates them): connect with
    /// [`connect_unix_only`](Self::connect_unix_only) to carry channel frames there. This says
    /// what the client *can* do; it carries none until [`open_side`](Self::open_side).
    pub fn side_frame_max(&self) -> usize {
        match &self.transport {
            DataTransport::Unix if self.control.has_side_lane() => RECORD_MAX,
            DataTransport::Unix => 0,
            DataTransport::External(dp) => dp.side_frame_max(),
        }
    }

    /// Say to the forwarder that this client reads channel frames, which it must before it
    /// carries a frame in either direction. On the Unix data plane a client built before the
    /// record reads its socket as TLV elements, and the forwarder sends it no record (and
    /// installs no channel route to it) unless it said so; the hello goes first on the socket,
    /// before anything this client writes after the call, so it precedes every Interest and
    /// Data that follows, and a forwarder that predates the record closes the connection on
    /// reading it. On an external data plane the plane says it its own way (over shared memory,
    /// one word of the face's region, written before anything the client sends after the
    /// call). No effect when [`side_frame_max`](Self::side_frame_max) is 0.
    pub fn open_side(&self) {
        if self.side_frame_max() == 0 {
            return;
        }
        match &self.transport {
            DataTransport::Unix => self.control.open_side(),
            DataTransport::External(dp) => dp.open_side(),
        }
    }

    /// Whether [`open_side`](Self::open_side) was called and the client carries frames.
    pub fn side_open(&self) -> bool {
        self.side_frame_max() != 0
            && match &self.transport {
                DataTransport::Unix => self.control.side_open(),
                DataTransport::External(dp) => dp.side_open(),
            }
    }

    /// Send one side frame to the forwarder, waiting for room: in the face's queue on the Unix
    /// data plane, on the plane's lane of the frame's class on an external one (a stream frame
    /// waits for as long as the forwarder's lane takes none). Refused
    /// [`NotCarried`](SideRefused::NotCarried) over an external data plane that carries none,
    /// and [`Malformed`](SideRefused::Malformed) or [`TooLarge`](SideRefused::TooLarge) for a
    /// frame that is none or over its class's limit.
    pub async fn send_side(&self, frame: Bytes, class: SideClass) -> Result<(), SideRefused> {
        match &self.transport {
            DataTransport::External(dp) => dp.send_side(frame, class).await,
            DataTransport::Unix if self.side_frame_max() == 0 => Err(SideRefused::NotCarried),
            DataTransport::Unix => Transport::send_side(&*self.control, frame, class).await,
        }
    }

    /// [`send_side`](Self::send_side) that never waits: [`Full`](SideRefused::Full) when the
    /// face's queue, or the plane's lane, has no room.
    pub fn try_send_side(&self, frame: Bytes, class: SideClass) -> Result<(), SideRefused> {
        match &self.transport {
            DataTransport::External(dp) => dp.try_send_side(frame, class),
            DataTransport::Unix if self.side_frame_max() == 0 => Err(SideRefused::NotCarried),
            DataTransport::Unix => Transport::forward_side(&*self.control, frame, class),
        }
    }

    /// Completes when [`try_send_side`](Self::try_send_side) may take a frame again.
    pub async fn side_ready(&self) {
        match &self.transport {
            DataTransport::External(dp) => dp.side_ready().await,
            DataTransport::Unix => self.control.side_ready().await,
        }
    }

    /// The next side frame the forwarder routed to this client, with the id of the face it
    /// arrived over at the forwarder. `None` when the control face (or the data plane) has
    /// closed.
    pub async fn recv_side(&self) -> Option<(Bytes, FaceId)> {
        match &self.transport {
            DataTransport::External(dp) if dp.side_frame_max() != 0 => dp.recv_side().await,
            _ => self.mux.recv_side().await,
        }
    }

    /// How many side frames were dropped because this client did not read them fast enough.
    pub fn side_dropped(&self) -> u64 {
        match &self.transport {
            DataTransport::External(dp) => self.mux.side_dropped() + dp.side_dropped(),
            DataTransport::Unix => self.mux.side_dropped(),
        }
    }

    /// True when an external fast data plane (e.g. SHM) is attached, rather than
    /// the plain Unix-socket data plane.
    pub fn is_shm(&self) -> bool {
        matches!(&self.transport, DataTransport::External(_))
    }

    /// True once the control face has closed (the forwarder went away).
    pub fn is_dead(&self) -> bool {
        self.dead.load(Ordering::Relaxed)
    }

    /// A management client of its own on this connection's control face,
    /// for following a change-notification stream
    /// ([`EventSubscription`](crate::events::EventSubscription)): its
    /// long-poll holds only its own receive lock, so [`Self::mgmt`]'s
    /// commands (a prefix registration) do not wait behind it, and it
    /// needs no second connection to the daemon. Its replies are routed by
    /// the face's single reader, as `mgmt`'s are. It ends when this client
    /// is dropped or the daemon goes away.
    pub fn event_client(&self) -> MgmtClient {
        MgmtClient::from_mux(Arc::clone(&self.control), Arc::clone(&self.mux))
    }

    pub async fn probe_alive(&self) -> bool {
        if self.dead.load(Ordering::Relaxed) {
            return false;
        }
        let probe = ndn_packet::encode::InterestBuilder::new(ndn_packet::name!(
            "/localhost/nfd/status/general"
        ))
        .sign_digest_sha256();
        match self.control.send_bytes(probe).await {
            Ok(_) => true,
            Err(_) => {
                self.dead.store(true, Ordering::Relaxed);
                self.cancel.cancel();
                false
            }
        }
    }
}

impl Drop for ForwarderClient {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

/// A name for a shared-memory face of this process, no two the same.
fn auto_shm_name() -> String {
    static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("app-{}-{n}", std::process::id())
}

/// Unwraps an LPv2 `Fragment` and discards LP headers; passes
/// non-LP bytes through unchanged. Nack LP packets are returned
/// as-is so callers see the recognisable LP type (0x64) instead of
/// mistaking the nacked Interest fragment for a Data packet.
pub(crate) fn strip_lp(raw: Bytes) -> Bytes {
    use ndn_packet::lp::{LpPacket, is_lp_packet};
    if is_lp_packet(&raw)
        && let Ok(lp) = LpPacket::decode(raw.clone())
    {
        if lp.nack.is_some() {
            return raw;
        }
        if let Some(fragment) = lp.fragment {
            return fragment;
        }
    }
    raw
}

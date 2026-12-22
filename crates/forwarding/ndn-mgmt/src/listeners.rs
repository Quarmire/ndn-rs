//! Native-only listener loops — accept incoming face / udp / tcp
//! connections and add each new peer to the engine face table.

#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;
use std::time::Duration;

use ndn_engine::ForwarderEngine;
use ndn_face::local::{AcceptedPeer, IpcListener};
use ndn_transport::{FaceId, FaceKind};
use tokio_util::sync::CancellationToken;

/// Accept NDN face connections on `listener` and register each as an
/// `FaceKind::Management` face (the NFD management socket; each command is
/// authorized by the connection's peer credentials or by its signature).
///
/// Bind the listener first ([`IpcListener::bind`], which reports a failed
/// bind to you), so the socket accepts connections before this runs. Its
/// [`ProgramPeers`](ndn_face::local::ProgramPeers)
/// ([`IpcListener::with_program_peers`]) say whose connections are program
/// faces: the daemon's user and root always, plus the members of
/// `[security] program_groups`. The socket is world-connectable, so every
/// other user's connection is accepted but gets a validated face: its Data is
/// checked before it is cached. Membership of a program group skips that
/// check for the user's sockets.
///
/// At `cancel` the listener is cleaned up ([`IpcListener::cleanup`]): a
/// socket it bound is removed, one the caller bound is left to the caller.
pub async fn run_face_listener(
    listener: IpcListener,
    engine: ForwarderEngine,
    cancel: CancellationToken,
) {
    run_face_listener_as(listener, FaceKind::Management, engine, cancel).await
}

/// Like [`run_face_listener`] but accepts each connection with an explicit
/// [`FaceKind`]. A mobile UI/app listener (iOS App-Group UDS) should pass
/// `FaceKind::App` so connecting clients do **not** inherit operator-level
/// management trust — privileged verbs then go through signed-command auth, not
/// face-kind. (`FaceKind::App` is `FaceScope::Local`, so `/localhost` prefixes
/// stay reachable and congestion uses the app-face backpressure policy.)
///
/// A client that disconnects leaves nothing behind: its face, socket and tasks
/// are removed (an `App` face after `ndn_engine::APP_FACE_DRAIN`).
pub async fn run_face_listener_as(
    listener: IpcListener,
    kind: FaceKind,
    engine: ForwarderEngine,
    cancel: CancellationToken,
) {
    let child = cancel.clone();
    accept_loop(listener, &cancel, |peer| {
        let face_id = engine.faces().alloc_id();
        match peer.admit(face_id, kind, false) {
            Ok(face) => {
                tracing::debug!(target: "face.system", face = %face_id, ?kind, "face-listener: accepted connection");
                // Per-connection child token isolates teardown to one peer.
                engine.add_face(face, child.child_token());
            }
            Err(e) => {
                tracing::warn!(target: "face.system", error = %e, "face-listener: peer not admitted");
            }
        }
    })
    .await
}

/// Hand each connection `listener` accepts to `on_peer` until `cancel`.
async fn accept_loop(
    listener: IpcListener,
    cancel: &CancellationToken,
    mut on_peer: impl FnMut(AcceptedPeer),
) {
    tracing::info!(target: "face.system", path = %listener.uri(), "NDN face listener ready");

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            r = listener.accept_peer() => match r {
                Ok(peer) => on_peer(peer),
                Err(e) => {
                    tracing::warn!(target: "face.system", error = %e, "face-listener: accept error");
                    // An error that recurs at once (out of descriptors) must
                    // not spin the task.
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            },
        }
    }

    listener.cleanup();
    tracing::info!(target: "face.system", "NDN face listener stopped");
}

/// What [`run_face_listener_with`]'s identifying callback decides for an
/// accepted connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Admission {
    /// Make the peer's face, of `kind` (see [`AcceptedPeer::admit`]). With
    /// `require_validation` its Data is validated even when the listener's
    /// [`ProgramPeers`](ndn_face::local::ProgramPeers) admit the peer;
    /// without it, the policy decides.
    Admit {
        kind: FaceKind,
        require_validation: bool,
    },
    /// Close the peer's socket: nothing it sent reaches the forwarder.
    /// `reason` is logged; say why and what the peer's owner can do.
    Refuse { reason: String },
}

/// How many peers [`run_face_listener_with`] identifies at once, how long
/// one may take, and how many callbacks that overran `wait` may still hold a
/// thread. A peer that finds `concurrent` identifications under way, or
/// `overrunning` callbacks still running past their wait, is refused; so is
/// one whose identification outlasts `wait`. An overrun frees its slot at
/// once but keeps its thread (and the peer's socket) until the callback
/// returns, so a callback that never returns costs one of `overrunning`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdentifyLimits {
    pub concurrent: usize,
    pub wait: Duration,
    pub overrunning: usize,
}

impl Default for IdentifyLimits {
    /// Eight at once, five seconds each, eight overrunning.
    fn default() -> Self {
        Self {
            concurrent: 8,
            wait: Duration::from_secs(5),
            overrunning: 8,
        }
    }
}

/// Accept NDN face connections on `listener`, handing each accepted socket to
/// `identify` before its face is made: the callback can read the peer's
/// credentials, take a pidfd from the socket or learn its Flatpak id
/// ([`AcceptedPeer`]), and then refuse the peer (its socket is closed; nothing
/// it sent reaches the forwarder) or name its face's kind and whether its Data
/// must be validated. It is given the [`FaceId`] the face will have.
/// The listener's program peers bound program trust as in
/// [`run_face_listener`]: a peer they do not admit is validated whatever the
/// callback says. A listener the caller bound ([`IpcListener::from_std`]),
/// e.g. with mode `0600`, serves connections made before this runs, and its
/// path is left to the caller at `cancel`.
///
/// `identify` runs on a blocking thread, at most `limits.concurrent` within
/// their wait at once, so it may read files and sockets the peer influences.
/// A peer whose identification takes longer than `limits.wait`, or whose
/// callback panics, is refused; an overrun frees its slot at once but keeps
/// its thread until the callback returns. A peer that arrives while
/// `limits.concurrent` identifications are under way, or while
/// `limits.concurrent + limits.overrunning` callbacks hold threads, is
/// refused without running the callback ([`IdentifyLimits`]).
pub async fn run_face_listener_with(
    listener: IpcListener,
    identify: impl Fn(FaceId, &AcceptedPeer) -> Admission + Send + Sync + 'static,
    limits: IdentifyLimits,
    engine: ForwarderEngine,
    cancel: CancellationToken,
) {
    let identify = Arc::new(identify);
    let slots = Arc::new(tokio::sync::Semaphore::new(limits.concurrent));
    let threads = Arc::new(tokio::sync::Semaphore::new(
        limits.concurrent + limits.overrunning,
    ));
    let child = cancel.clone();
    accept_loop(listener, &cancel, |peer| {
        let Ok(thread) = threads.clone().try_acquire_owned() else {
            peer.refuse(&format!(
                "{} identifying callbacks are still running past their wait; connect again \
                 once they return, and have the forwarder's operator check the callback",
                limits.overrunning
            ));
            return;
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            peer.refuse(&format!(
                "the forwarder is identifying {} other peers already; connect again shortly",
                limits.concurrent
            ));
            return;
        };
        let face_id = engine.faces().alloc_id();
        let (identify, engine) = (identify.clone(), engine.clone());
        // Per-connection child token isolates teardown to one peer.
        let conn_cancel = child.child_token();
        tokio::spawn(async move {
            // The slot is this task's: it is freed when the wait ends, however
            // long the callback runs on. The thread permit is the callback's.
            let _slot = slot;
            let job = tokio::task::spawn_blocking(move || {
                let _thread = thread;
                let admission = identify(face_id, &peer);
                (peer, admission)
            });
            let (peer, admission) = match tokio::time::timeout(limits.wait, job).await {
                Ok(Ok(decided)) => decided,
                Ok(Err(e)) => {
                    tracing::warn!(target: "face.system", error = %e, "face-listener: the identifying callback failed; the peer is refused (its socket closed)");
                    return;
                }
                Err(_) => {
                    tracing::warn!(target: "face.system", wait = ?limits.wait, "face-listener: identifying a peer took too long; it is refused (its socket closes when the callback returns)");
                    return;
                }
            };
            match admission {
                Admission::Refuse { reason } => peer.refuse(&reason),
                Admission::Admit { .. } if conn_cancel.is_cancelled() => {
                    peer.refuse("the listener stopped while the peer was being identified");
                }
                Admission::Admit {
                    kind,
                    require_validation,
                } => match peer.admit(face_id, kind, require_validation) {
                    Ok(face) => {
                        tracing::debug!(target: "face.system", face = %face_id, ?kind, "face-listener: accepted connection");
                        engine.add_face(face, conn_cancel);
                    }
                    Err(e) => {
                        tracing::warn!(target: "face.system", error = %e, "face-listener: peer not admitted");
                    }
                },
            }
        });
    })
    .await
}

/// Mount a single already-connected fd as a `FaceKind::App` face on `engine`,
/// returning the allocated [`FaceId`].
///
/// Android has no `listen()` rendezvous for the UI↔tunnel seam — the foreground
/// `VpnService` creates a `socketpair()` and hands one end to the UI Activity
/// across Binder as a `ParcelFileDescriptor`. This is the fd analogue of
/// [`run_face_listener_as`]'s accept loop: one pre-handed fd per bound client,
/// mounted as a local app face (no operator trust). Unix only.
#[cfg(unix)]
pub fn mount_app_face_from_fd(
    fd: std::os::fd::RawFd,
    engine: &ForwarderEngine,
    cancel: CancellationToken,
) -> std::io::Result<FaceId> {
    let face_id = engine.faces().alloc_id();
    let face = ndn_face::local::ipc_face_from_raw_fd(face_id, FaceKind::App, fd)?;
    engine.add_face(face, cancel);
    tracing::debug!(target: "face.system", face = %face_id, "mounted app face from fd");
    Ok(face_id)
}

/// Mount an already-connected fd handed over by **another program** as a
/// `FaceKind::App` face held to `rights` ([`ndn_transport::Face::restricted`]):
/// unidentified (a `socketpair()` made in this process would otherwise
/// carry this process's own credentials, and its peer pass for a local
/// operator), validated (never a program face), and refused every
/// management command its rights do not allow. Returns the allocated
/// [`FaceId`]. The face of the forwarder's own app is mounted with
/// [`mount_app_face_from_fd`]. Unix only.
#[cfg(unix)]
pub fn mount_restricted_app_face_from_fd(
    fd: std::os::fd::RawFd,
    engine: &ForwarderEngine,
    cancel: CancellationToken,
    rights: ndn_transport::FaceRights,
) -> std::io::Result<FaceId> {
    let face_id = engine.faces().alloc_id();
    let transport = ndn_face::local::ipc_face_from_raw_fd(face_id, FaceKind::App, fd)?;
    let face = ndn_transport::Face::from_transport(transport).restricted(rights);
    let id = engine.add_composed_face(face, cancel, ndn_transport::FacePersistency::OnDemand);
    tracing::debug!(target: "face.system", face = %id, "mounted a restricted app face from fd");
    Ok(id)
}

/// Resolve the configured `rx_sockets` knob to an actual socket count:
/// `0` → auto (min(num_cpus, 4)); otherwise the configured value. Clamped to
/// 1 on platforms without `SO_REUSEPORT` flow-balancing.
fn resolve_rx_sockets(rx_sockets: usize) -> usize {
    #[cfg(unix)]
    {
        if rx_sockets == 0 {
            let cpus = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1);
            cpus.clamp(1, 4)
        } else {
            rx_sockets
        }
    }
    #[cfg(not(unix))]
    {
        let _ = rx_sockets;
        1
    }
}

/// A bound UDP listener: its port is claimed and its RX sockets are open, but
/// nothing reads them until [`run_udp_listener`].
pub struct UdpListener {
    addr: std::net::SocketAddr,
    sockets: Vec<std::net::UdpSocket>,
}

impl UdpListener {
    /// The bound address, with the resolved port when bound to port `0`.
    pub fn local_addr(&self) -> std::net::SocketAddr {
        self.addr
    }
}

/// Bind the UDP listener for `bind_addr`, claiming its port for this process.
///
/// Fails with [`std::io::ErrorKind::AddrInUse`] while another process holds
/// the port (see [`ndn_face::net::sockopt::bind_listener_udp`]): two
/// forwarders on one port would otherwise share one `SO_REUSEPORT` group and
/// the kernel would split inbound datagrams between them, silently. Bind the
/// listeners before any peer face, which joins the claimed port
/// (`ConnectedPort::Listener`) and would otherwise hold it first.
///
/// With `rx_sockets > 1` (unix), that many sockets in total are opened on the
/// port, each read by its own task, so the kernel spreads inbound flows
/// across cores. An extra socket that fails to bind is logged and skipped.
pub fn bind_udp_listener(
    bind_addr: std::net::SocketAddr,
    rx_sockets: usize,
) -> std::io::Result<UdpListener> {
    let first = ndn_face::net::sockopt::bind_listener_udp(bind_addr)?;
    first.set_nonblocking(true)?;
    let addr = first.local_addr()?;
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut sockets = vec![first];
    for _ in 1..resolve_rx_sockets(rx_sockets) {
        #[cfg(unix)]
        match ndn_face::net::sockopt::bind_reuseport_udp(addr).and_then(|s| {
            s.set_nonblocking(true)?;
            Ok(s)
        }) {
            Ok(s) => sockets.push(s),
            Err(e) => {
                tracing::warn!(target: "face.udp", addr=%addr, error=%e, "udp-listener: extra RX socket bind failed")
            }
        }
    }
    Ok(UdpListener { addr, sockets })
}

/// Serve a bound UDP listener: auto-create a `UdpFace` per source address
/// (NFD "UDP channel" pattern) until `cancel` fires.
///
/// Each listener socket serves every peer that the kernel steers to it. The
/// per-peer face shares that socket for sending via `send_to`; inbound bytes
/// are demuxed by the listener and injected directly into the pipeline, since
/// the face's own `recv()` would race the listener for the same socket.
pub async fn run_udp_listener(
    listener: UdpListener,
    engine: ForwarderEngine,
    cancel: CancellationToken,
) {
    let UdpListener { addr, sockets } = listener;
    let mut readers = tokio::task::JoinSet::new();
    for std_sock in sockets {
        match tokio::net::UdpSocket::from_std(std_sock) {
            Ok(sock) => {
                readers.spawn(udp_rx_loop(
                    Arc::new(sock),
                    engine.clone(),
                    cancel.child_token(),
                ));
            }
            Err(e) => {
                tracing::warn!(target: "face.udp", addr=%addr, error=%e, "udp-listener: from_std failed")
            }
        }
    }
    if readers.is_empty() {
        tracing::error!(target: "face.udp", addr=%addr, "udp-listener: no socket could be served");
        return;
    }
    tracing::info!(target: "face.udp", addr=%addr, sockets=readers.len(), "UDP listener ready");
    while readers.join_next().await.is_some() {}
}

/// One UDP receive loop: demux datagrams by source address into send-only
/// faces and inject into the engine. One of these runs per listener socket.
async fn udp_rx_loop(
    socket: Arc<tokio::net::UdpSocket>,
    engine: ForwarderEngine,
    cancel: CancellationToken,
) {
    // Dedupe faces by (IP, port). Replies go to the datagram's source
    // address so consumer apps on ephemeral ports — not port 6363 —
    // still receive the Data.
    let mut peers = std::collections::HashMap::<std::net::SocketAddr, FaceId>::new();
    let mut buf = [0u8; 9000];

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            r = socket.recv_from(&mut buf) => {
                let (n, src) = match r {
                    Ok(pair) => pair,
                    Err(e) => {
                        tracing::warn!(target: "face.udp", error=%e, "udp-listener: recv error");
                        continue;
                    }
                };

                tracing::debug!(target: "face.udp", src=%src, len=n, "udp-listener: recv packet");
                let raw = bytes::Bytes::copy_from_slice(&buf[..n]);

                // A cached mapping may point at a face the engine's idle
                // reaper has since removed — injecting under a dead FaceId is
                // a silent blackhole. Verify liveness and re-create if gone.
                let cached = peers
                    .get(&src)
                    .copied()
                    .filter(|id| engine.face_states().contains_key(id));
                let face_id = if let Some(id) = cached {
                    id
                } else {
                    if let Some(stale) = peers.remove(&src) {
                        tracing::info!(target: "face.udp", face=%stale, peer=%src, "udp-listener: cached face gone, re-creating");
                    }
                    // New peer: send-only UdpFace sharing the listener
                    // socket. Inbound bytes come from the listener's
                    // demux via `inject_packet`, so no recv loop runs.
                    let face_id = engine.faces().alloc_id();
                    let face = ndn_face::net::UdpFace::from_shared_socket(
                        face_id, Arc::clone(&socket), src,
                    );
                    let peer_cancel = cancel.child_token();
                    engine.add_face_send_only(face, peer_cancel);
                    peers.insert(src, face_id);
                    tracing::info!(target: "face.udp", face=%face_id, peer=%src, "udp-listener: new face");
                    face_id
                };

                // TlvDecode handles per-face fragment reassembly downstream.
                let arrival = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos() as u64;
                let meta = ndn_discovery_core::InboundMeta::udp(src);
                if engine.inject_packet(raw, face_id, arrival, meta).await.is_err() {
                    break;
                }
            }
        }
    }

    tracing::info!(target: "face.udp", "UDP listener stopped");
}

/// Accept incoming TCP connections on `bind_addr` and create a
/// `TcpFace` per connection. `TcpFace` owns TLV length-prefix framing.
pub async fn run_tcp_listener(
    bind_addr: std::net::SocketAddr,
    engine: ForwarderEngine,
    cancel: CancellationToken,
) {
    let listener = match tokio::net::TcpListener::bind(bind_addr).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(target: "face.tcp", addr=%bind_addr, error=%e, "tcp-listener: bind failed");
            return;
        }
    };

    let local = listener.local_addr().unwrap_or(bind_addr);
    tracing::info!(target: "face.tcp", addr=%local, "TCP listener ready");

    loop {
        let (stream, peer) = tokio::select! {
            _ = cancel.cancelled() => break,
            r = listener.accept() => match r {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(target: "face.tcp", error=%e, "tcp-listener: accept error");
                    continue;
                }
            },
        };

        let face_id = engine.faces().alloc_id();
        let face = ndn_face::net::tcp_face_from_stream(face_id, stream);
        let conn_cancel = cancel.child_token();
        engine.add_face(face, conn_cancel);
        tracing::info!(target: "face.tcp", face=%face_id, peer=%peer, "tcp-listener: accepted connection");
    }

    tracing::info!(target: "face.tcp", "TCP listener stopped");
}

#[cfg(test)]
mod tests {
    use super::bind_udp_listener;

    /// A UDP listener opens all its RX sockets on its port, and a second
    /// listener — another forwarder — is refused that port.
    #[test]
    fn a_udp_listener_port_is_not_shared_with_a_second_listener() {
        let first = bind_udp_listener("127.0.0.1:0".parse().unwrap(), 4).unwrap();
        #[cfg(unix)]
        assert_eq!(first.sockets.len(), 4);
        for rx_sockets in [1, 4] {
            let second = bind_udp_listener(first.local_addr(), rx_sockets);
            assert_eq!(
                second.err().map(|e| e.kind()),
                Some(std::io::ErrorKind::AddrInUse)
            );
        }
    }
}

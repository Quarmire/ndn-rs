//! Platform-agnostic IPC transport for the NDN management socket: Unix
//! domain sockets on Linux/macOS, Windows Named Pipes on Windows.
//! [`IpcFace`] boxes the read/write halves so the concrete type is identical
//! on every platform.
//!
//! The forwarder's default path is [`ndn_transport::DEFAULT_FACE_SOCKET`]:
//!
//! | Platform | Default path |
//! |----------|-------------|
//! | Unix     | `/run/nfd/nfd.sock` |
//! | Windows  | `\\.\pipe\ndn` |

use std::io;

use tokio::io::{AsyncRead, AsyncWrite};

use ndn_transport::face::ScopePolicy;
use ndn_transport::{FaceId, FaceKind, PeerCredentials, SideTlvCodec, StreamFace};

use super::operators::ProgramPeers;

type DynRead = Box<dyn AsyncRead + Send + Sync + Unpin>;
type DynWrite = Box<dyn AsyncWrite + Send + Sync + Unpin>;

/// An IPC face carries NDN packets as TLV elements and channel (side) frames as records
/// ([`ndn_transport::side_stream`]); both ends of the socket are IPC faces.
pub type IpcFace = StreamFace<DynRead, DynWrite, SideTlvCodec>;

/// An IPC face. `creds` are the peer credentials the operating system
/// reported for the socket, or `None` where it reports none (a Windows named
/// pipe). The face is a program face
/// ([`ndn_transport::FaceTrust::Program`]) only when `program` — the caller
/// found `creds` admitted by its [`ProgramPeers`]; otherwise its Data is
/// validated. The socket is world-connectable, so being identified is not
/// enough.
///
/// The face carries side frames: its pump (the task that writes queued records) is spawned
/// here and ends when the face is dropped. Call it from within a Tokio runtime.
fn make_face(
    id: FaceId,
    kind: FaceKind,
    uri: String,
    r: DynRead,
    w: DynWrite,
    program: bool,
    creds: Option<PeerCredentials>,
) -> IpcFace {
    let face =
        StreamFace::new(id, kind, None, Some(uri), r, w, SideTlvCodec).with_peer_credentials(creds);
    let face = if program { face.program_peer() } else { face };
    let (face, pump) = face.with_side_lane();
    tokio::spawn(pump.run());
    face
}

/// Kernel-attested credentials of the process at the other end of `stream`
/// (`SO_PEERCRED` on Linux, `getpeereid`/`LOCAL_PEERCRED` on BSD/macOS).
/// `None` when the OS refuses the query.
#[cfg(unix)]
pub(crate) fn unix_peer_credentials(stream: &tokio::net::UnixStream) -> Option<PeerCredentials> {
    match stream.peer_cred() {
        Ok(c) => Some(PeerCredentials {
            uid: c.uid(),
            gid: c.gid(),
            pid: c.pid(),
        }),
        Err(e) => {
            tracing::warn!(error = %e, "could not read peer credentials of local socket");
            None
        }
    }
}

/// Whether `creds` make a program face under `peers`: the kernel reported
/// them and the policy admits them.
fn is_program_peer(creds: Option<PeerCredentials>, peers: &ProgramPeers) -> bool {
    creds.is_some_and(|c| peers.contains(&c))
}

/// A connection [`IpcListener::accept_peer`] took that is not yet a face:
/// nothing it sends reaches the forwarder until [`admit`](Self::admit) makes
/// its face. Identify the peer first — its kernel credentials, its socket
/// (a pidfd from `SO_PEERPIDFD`, `SO_PEERSEC`, the Flatpak id under its
/// pidfd's `/proc` entry) — then admit or [`refuse`](Self::refuse) it.
/// Dropping it closes the socket, as a refusal does.
pub struct AcceptedPeer {
    socket: PlatformSocket,
    uri: String,
    creds: Option<PeerCredentials>,
    /// The listener's [`ProgramPeers`] admit `creds`.
    program: bool,
}

impl AcceptedPeer {
    /// The credentials the kernel reported for the socket when it was
    /// accepted; `None` where it reports none (a Windows named pipe) or
    /// refused. The pid is the connecting process's at `connect` time and may
    /// since have been reused: to act on the process, take a pidfd from the
    /// socket (`SO_PEERPIDFD`) and refuse the peer when the kernel has none.
    pub fn credentials(&self) -> Option<PeerCredentials> {
        self.creds
    }

    /// The listener's URI (`unix://<path>`, `pipe://<path>`).
    pub fn uri(&self) -> &str {
        &self.uri
    }

    /// The accepted socket, to identify the peer by. Only identify with it:
    /// bytes read here never reach the face, bytes written here precede the
    /// face's, and a descriptor duplicated from it outlives a refusal.
    #[cfg(unix)]
    pub fn socket(&self) -> &tokio::net::UnixStream {
        &self.socket
    }

    /// The accepted pipe instance, to identify the peer by (see
    /// [`socket`](Self::socket) for what not to do with it).
    #[cfg(windows)]
    pub fn pipe(&self) -> &tokio::net::windows::named_pipe::NamedPipeServer {
        &self.socket
    }

    /// Make the peer's face, of `kind`, with its trust fixed before its reader
    /// starts. It is a program face ([`ndn_transport::FaceTrust::Program`])
    /// only when `require_validation` is false *and* the listener's
    /// [`ProgramPeers`] admit the peer's kernel credentials; otherwise its Data
    /// is validated. Identification can demand validation, never grant trust
    /// the policy withholds.
    ///
    /// `kind` must be a local kind (`FaceKind::App` for clients; the socket
    /// frames bare TLV). `FaceKind::Management` grants operator authority over
    /// the forwarder, whatever the trust: give it only to peers you would let
    /// run the forwarder. A non-local kind is refused with `InvalidInput` and
    /// the socket closed.
    ///
    /// Call it from within a Tokio runtime (the face's side-frame pump is
    /// spawned here).
    pub fn admit(
        self,
        id: FaceId,
        kind: FaceKind,
        require_validation: bool,
    ) -> io::Result<IpcFace> {
        if kind.scope_policy() != ScopePolicy::AlwaysLocal {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "a local socket's face cannot be of the non-local kind {kind:?}; the peer at \
                     {} was closed. Admit it as FaceKind::App (a client) or FaceKind::Management",
                    self.uri
                ),
            ));
        }
        let (r, w) = split(self.socket);
        Ok(make_face(
            id,
            kind,
            self.uri,
            r,
            w,
            self.program && !require_validation,
            self.creds,
        ))
    }

    /// Refuse the peer: close its socket, so nothing it sent reaches the
    /// forwarder, and log why. The peer sees its connection closed; `reason`
    /// should say why and what the peer's owner can do about it.
    pub fn refuse(self, reason: &str) {
        tracing::info!(
            target: "face.system",
            uri = %self.uri,
            credentials = ?self.creds,
            reason = ?reason,
            "local peer refused; its socket is closed"
        );
    }
}

/// Unix: binds a domain socket at `path`, removing any stale file first;
/// call [`IpcListener::cleanup`] on shutdown to remove it. A listener the
/// caller bound ([`IpcListener::from_std`]) leaves its path to the caller.
/// Windows: `path` is a named pipe (`\\.\pipe\…`); cleanup is automatic.
pub struct IpcListener {
    inner: PlatformListener,
    peers: ProgramPeers,
}

impl IpcListener {
    /// Unix: bind `path` now: the socket accepts connections when this
    /// returns, and a failure is this call's error. A stale socket at the path
    /// is replaced; one a listener serves (`AddrInUse`) or a file that is not
    /// a socket is refused. The socket is made world-connectable (`0666`); to
    /// choose its mode or bind it under a directory descriptor, bind it
    /// yourself and use [`IpcListener::from_std`]. Windows: only the pipe name
    /// is checked here; the first pipe instance is created by the first accept.
    pub fn bind(path: &str) -> io::Result<Self> {
        Ok(Self {
            inner: PlatformListener::bind(path)?,
            peers: ProgramPeers::this_user(),
        })
    }

    /// Serve a socket the caller bound and is listening on. The caller owns
    /// its path, mode and removal: [`IpcListener::cleanup`] leaves it alone.
    #[cfg(unix)]
    pub fn from_std(listener: std::os::unix::net::UnixListener) -> io::Result<Self> {
        Ok(Self {
            inner: PlatformListener::from_std(listener)?,
            peers: ProgramPeers::this_user(),
        })
    }

    /// Decide whose connections are program faces ([`ProgramPeers`]); the
    /// default is the process's own user and root. A peer the policy does not
    /// admit still gets a face that carries its credentials, but its Data is
    /// validated.
    pub fn with_program_peers(mut self, peers: ProgramPeers) -> Self {
        self.peers = peers;
        self
    }

    /// Accept a connection as a `FaceKind::Management` face (the NFD
    /// management socket). The socket is world-connectable (`0666`, see
    /// `PlatformListener::bind`) so unprivileged tools work; trust-changing
    /// commands are gated per connection on the peer's credentials instead.
    pub async fn accept(&self, face_id: FaceId) -> io::Result<IpcFace> {
        self.accept_as(face_id, FaceKind::Management).await
    }

    /// Accept a connection with an explicit [`FaceKind`]: the peer is admitted
    /// at once ([`AcceptedPeer::admit`], validated unless [`ProgramPeers`]
    /// admit it). Use `FaceKind::App` for ordinary client connections that
    /// should *not* inherit operator-level management trust (privileged verbs
    /// then go through signed-command auth, not face-kind).
    pub async fn accept_as(&self, face_id: FaceId, kind: FaceKind) -> io::Result<IpcFace> {
        self.accept_peer().await?.admit(face_id, kind, false)
    }

    /// Accept a connection without making its face: identify the peer, then
    /// admit or refuse it ([`AcceptedPeer`]). Cancel-safe.
    pub async fn accept_peer(&self) -> io::Result<AcceptedPeer> {
        let (socket, uri, creds) = self.inner.accept().await?;
        Ok(AcceptedPeer {
            program: is_program_peer(creds, &self.peers),
            socket,
            uri,
            creds,
        })
    }

    /// Unix: remove the socket file [`IpcListener::bind`] made, if it is still
    /// the one at the path (never another socket that replaced it). Does
    /// nothing for a listener from [`IpcListener::from_std`].
    pub fn cleanup(&self) {
        self.inner.cleanup();
    }

    pub fn uri(&self) -> &str {
        self.inner.uri()
    }
}

/// Dial the socket at `path` as a `FaceKind::Unix` face. The kernel reports
/// who owns the far end ([`PeerCredentials`]); the face is a program face
/// when that is this process's user or root, and validated when it is any
/// other user (whoever bound the path is who answers).
pub async fn ipc_face_connect(id: FaceId, path: &str) -> io::Result<IpcFace> {
    let (r, w, uri, creds) = platform_connect(path).await?;
    Ok(make_face(
        id,
        FaceKind::Unix,
        uri,
        r,
        w,
        is_program_peer(creds, &ProgramPeers::this_user()),
        creds,
    ))
}

/// Adopt an already-connected `SOCK_STREAM` fd as an [`IpcFace`], taking
/// ownership of it. The mobile counterpart to [`ipc_face_connect`]: where there
/// is no socket path to dial — Android hands the UI one half of a `socketpair()`
/// across Binder as a `ParcelFileDescriptor` — the fd *is* the rendezvous. The
/// resulting face is the same `StreamFace` type as the path-based constructors.
///
/// Unix only; the mobile targets (`aarch64-apple-ios`, `aarch64-linux-android`)
/// are Unix, and the unsafe-fd-adoption idiom is already used elsewhere in this
/// crate (`l2/af_packet.rs`, `local/shm/spsc.rs`).
#[cfg(unix)]
pub fn ipc_face_from_raw_fd(
    id: FaceId,
    kind: FaceKind,
    fd: std::os::fd::RawFd,
) -> io::Result<IpcFace> {
    use std::os::fd::FromRawFd;
    // SAFETY: the caller transfers ownership of a valid, connected SOCK_STREAM
    // fd; `UnixStream` becomes its sole owner and closes it on drop.
    let std_stream = unsafe { std::os::unix::net::UnixStream::from_raw_fd(fd) };
    std_stream.set_nonblocking(true)?;
    let stream = tokio::net::UnixStream::from_std(std_stream)?;
    let creds = unix_peer_credentials(&stream);
    let (r, w) = stream.into_split();
    Ok(make_face(
        id,
        kind,
        format!("fd://{fd}"),
        Box::new(r),
        Box::new(w),
        is_program_peer(creds, &ProgramPeers::this_user()),
        creds,
    ))
}

#[cfg(unix)]
struct PlatformListener {
    listener: tokio::net::UnixListener,
    path: String,
    /// The device and inode of the socket file this listener bound, which
    /// cleanup removes; `None` when the caller bound it and owns the path.
    bound: Option<(u64, u64)>,
}

#[cfg(unix)]
impl PlatformListener {
    fn bind(path: &str) -> io::Result<Self> {
        if let Some(parent) = std::path::Path::new(path).parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        remove_stale_socket(path)?;
        // Fails with `AddrInUse` if another listener bound the path since.
        let listener = tokio::net::UnixListener::bind(path)?;
        // The socket file this bind made, so cleanup removes it and never a
        // file that later replaced it at the path.
        let meta = std::fs::symlink_metadata(path)?;
        let this = {
            use std::os::unix::fs::MetadataExt;
            Self {
                listener,
                path: path.to_owned(),
                bound: Some((meta.dev(), meta.ino())),
            }
        };
        // When the forwarder runs as root (required to bind a socket under
        // /run and to open privileged faces) the socket inherits root
        // ownership and the process umask — typically denying connect() to
        // the unprivileged user running ndn-ctl or the dashboard. Make it
        // world-RW so local management clients can connect; commands are
        // authorized per connection by the caller's peer credentials (or a
        // command signature). Mirrors NFD, whose local unix socket is
        // reachable by local clients.
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666)) {
                this.cleanup();
                return Err(io::Error::new(
                    e.kind(),
                    format!(
                        "cannot make the face socket {path} connectable by local users (mode \
                         0666): {e}; check the directory's owner, or bind the socket yourself \
                         and use IpcListener::from_std"
                    ),
                ));
            }
        }
        Ok(this)
    }

    fn from_std(listener: std::os::unix::net::UnixListener) -> io::Result<Self> {
        let addr = listener.local_addr()?;
        let path = match addr.as_pathname() {
            Some(p) => p.to_string_lossy().into_owned(),
            None => abstract_name(&addr).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the listener has no path or name, so no peer can connect to it; bind it \
                     to a path before handing it over",
                )
            })?,
        };
        if !is_listening(&listener)? {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "the socket {path} is bound but not listening, so it can accept no peer; \
                     call listen(2) on it (std's UnixListener::bind does) before handing it over"
                ),
            ));
        }
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener: tokio::net::UnixListener::from_std(listener)?,
            path,
            bound: None,
        })
    }

    async fn accept(&self) -> io::Result<(PlatformSocket, String, Option<PeerCredentials>)> {
        let (stream, _) = self.listener.accept().await?;
        let creds = unix_peer_credentials(&stream);
        let uri = format!("unix://{}", self.path);
        Ok((stream, uri, creds))
    }

    fn cleanup(&self) {
        use std::os::unix::fs::MetadataExt;
        let Some((dev, ino)) = self.bound else {
            return;
        };
        if let Ok(meta) = std::fs::symlink_metadata(&self.path)
            && (meta.dev(), meta.ino()) == (dev, ino)
        {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    fn uri(&self) -> &str {
        &self.path
    }
}

/// Clear the way for binding `path`: nothing there, or a socket nobody
/// listens on (left by a listener that died), which is removed. A socket a
/// listener serves is `AddrInUse` and any other file is refused: neither is
/// removed.
#[cfg(unix)]
fn remove_stale_socket(path: &str) -> io::Result<()> {
    use std::os::unix::fs::FileTypeExt;
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if !meta.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{path} exists and is not a socket; remove it or choose another socket path"),
        ));
    }
    match std::os::unix::net::UnixStream::connect(path) {
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!("another listener serves {path}; stop it or choose another socket path"),
        )),
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
            match std::fs::remove_file(path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            }
        }
        Err(e) => Err(io::Error::new(
            e.kind(),
            format!(
                "cannot tell whether a listener serves {path} ({e}); remove the socket or choose another path"
            ),
        )),
    }
}

/// `@name` for a Linux abstract socket address.
#[cfg(unix)]
fn abstract_name(addr: &std::os::unix::net::SocketAddr) -> Option<String> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        #[cfg(target_os = "android")]
        use std::os::android::net::SocketAddrExt;
        #[cfg(target_os = "linux")]
        use std::os::linux::net::SocketAddrExt;
        addr.as_abstract_name()
            .map(|name| format!("@{}", String::from_utf8_lossy(name)))
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = addr;
        None
    }
}

/// Whether `listen(2)` was called on the socket (`SO_ACCEPTCONN`).
#[cfg(unix)]
#[allow(unsafe_code)]
fn is_listening(listener: &std::os::unix::net::UnixListener) -> io::Result<bool> {
    use std::os::fd::AsRawFd;
    let mut on: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: a valid fd, and an int-sized buffer with its length.
    let r = unsafe {
        libc::getsockopt(
            listener.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ACCEPTCONN,
            (&mut on as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(on != 0)
}

#[cfg(unix)]
type PlatformSocket = tokio::net::UnixStream;

#[cfg(unix)]
fn split(socket: PlatformSocket) -> (DynRead, DynWrite) {
    let (r, w) = socket.into_split();
    (Box::new(r), Box::new(w))
}

#[cfg(unix)]
async fn platform_connect(
    path: &str,
) -> io::Result<(DynRead, DynWrite, String, Option<PeerCredentials>)> {
    let stream = tokio::net::UnixStream::connect(path).await?;
    let creds = unix_peer_credentials(&stream);
    let (r, w) = stream.into_split();
    let uri = format!("unix://{path}");
    Ok((Box::new(r), Box::new(w), uri, creds))
}

#[cfg(windows)]
struct PlatformListener {
    path: String,
    first: std::sync::atomic::AtomicBool,
}

#[cfg(windows)]
impl PlatformListener {
    fn bind(path: &str) -> io::Result<Self> {
        if !path.starts_with(r"\\.\pipe\") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Windows IPC path must start with \\\\.\\pipe\\ (got {path:?}). \
                     Use e.g. \\\\.\\pipe\ndn"
                ),
            ));
        }
        Ok(Self {
            path: path.to_owned(),
            first: std::sync::atomic::AtomicBool::new(true),
        })
    }

    /// Named pipes carry no peer credentials here (`None`).
    async fn accept(&self) -> io::Result<(PlatformSocket, String, Option<PeerCredentials>)> {
        use std::sync::atomic::Ordering;
        use tokio::net::windows::named_pipe::ServerOptions;

        let first = self.first.swap(false, Ordering::AcqRel);
        let server = ServerOptions::new()
            .first_pipe_instance(first)
            .access_inbound(true)
            .access_outbound(true)
            .create(&self.path)?;

        server.connect().await?;

        let uri = format!("pipe://{}", self.path);
        Ok((server, uri, None))
    }
}

#[cfg(windows)]
type PlatformSocket = tokio::net::windows::named_pipe::NamedPipeServer;

#[cfg(windows)]
fn split(socket: PlatformSocket) -> (DynRead, DynWrite) {
    let (r, w) = tokio::io::split(socket);
    (Box::new(r), Box::new(w))
}

#[cfg(windows)]
impl PlatformListener {
    fn cleanup(&self) {}

    fn uri(&self) -> &str {
        &self.path
    }
}

#[cfg(windows)]
async fn platform_connect(
    path: &str,
) -> io::Result<(DynRead, DynWrite, String, Option<PeerCredentials>)> {
    use tokio::net::windows::named_pipe::ClientOptions;

    // ERROR_PIPE_BUSY: all server instances busy — retry.
    let client = loop {
        match ClientOptions::new().open(path) {
            Ok(c) => break c,
            Err(e) if e.raw_os_error() == Some(231) => {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            Err(e) => return Err(e),
        }
    };

    let (r, w) = tokio::io::split(client);
    let uri = format!("pipe://{path}");
    Ok((Box::new(r), Box::new(w), uri, None))
}

#[cfg(not(any(unix, windows)))]
compile_error!(
    "ndn-face-local IPC transport requires Unix domain sockets (unix) \
     or Windows Named Pipes (windows)"
);

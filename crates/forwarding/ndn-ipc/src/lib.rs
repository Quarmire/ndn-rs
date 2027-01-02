//! App ↔ router IPC over Unix sockets (and optional SPSC shared-memory
//! rings via `spsc-shm`).
//!
//! [`IpcClient`] / [`IpcServer`] are the Unix-socket endpoints;
//! [`ForwarderClient`] and [`MgmtClient`] are the ergonomic data and
//! control-plane clients; [`ChunkedProducer`] / [`ChunkedConsumer`]
//! handle segmented object transfer; [`ServiceRegistry`] is a local
//! discovery table.

#![allow(missing_docs)]

pub mod blocking;
pub mod chunked;
pub mod client;
pub mod events;
// The single reader of a ForwarderClient's control face: management replies vs data.
mod face_mux;
pub mod forwarder_client;
pub mod mgmt_client;
pub mod refusal;
pub mod registry;
pub mod server;

pub use blocking::BlockingForwarderClient;
pub use chunked::{ChunkedConsumer, ChunkedProducer, NDN_DEFAULT_SEGMENT_SIZE};
pub use client::IpcClient;
pub use forwarder_client::{ForwarderClient, ForwarderError};

/// Resolve the default local forwarder socket path without hardcoding paths in
/// every application:
/// 1. `$NDN_FACE_SOCKET` if set and non-empty.
/// 2. `$XDG_RUNTIME_DIR/ndn/ndn-fwd.sock` or `$XDG_RUNTIME_DIR/ndn-fwd.sock`
///    when present on disk (user-mode daemons).
/// 3. [`ndn_transport::DEFAULT_FACE_SOCKET`] (`/run/nfd/nfd.sock` on Unix,
///    `\\.\pipe\ndn` on Windows).
pub fn default_face_socket() -> std::path::PathBuf {
    resolve_default_face_socket(
        std::env::var_os("NDN_FACE_SOCKET"),
        std::env::var_os("XDG_RUNTIME_DIR"),
    )
}

fn resolve_default_face_socket(
    env_socket: Option<std::ffi::OsString>,
    xdg_runtime_dir: Option<std::ffi::OsString>,
) -> std::path::PathBuf {
    if let Some(val) = env_socket
        && !val.is_empty()
    {
        return std::path::PathBuf::from(val);
    }
    if let Some(dir) = xdg_runtime_dir
        && !dir.is_empty()
    {
        let base = std::path::PathBuf::from(dir);
        if let Some(found) = probe_xdg_runtime_socket(&base) {
            return found;
        }
    }
    std::path::PathBuf::from(ndn_transport::DEFAULT_FACE_SOCKET)
}

#[cfg(unix)]
fn probe_xdg_runtime_socket(base: &std::path::Path) -> Option<std::path::PathBuf> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    if !base.is_absolute() {
        return None;
    }
    let euid = ndn_face::local::operators::daemon_euid();
    let base_meta = std::fs::symlink_metadata(base).ok()?;
    let base_ft = base_meta.file_type();
    if base_ft.is_symlink()
        || !base_ft.is_dir()
        || base_meta.uid() != euid
        || (base_meta.mode() & 0o077) != 0
    {
        return None;
    }

    for rel in ["ndn/ndn-fwd.sock", "ndn-fwd.sock"] {
        let cand = base.join(rel);
        if let Some(parent_rel) = std::path::Path::new(rel).parent()
            && !parent_rel.as_os_str().is_empty()
        {
            let parent = base.join(parent_rel);
            let Ok(parent_meta) = std::fs::symlink_metadata(&parent) else {
                continue;
            };
            let parent_ft = parent_meta.file_type();
            if parent_ft.is_symlink()
                || !parent_ft.is_dir()
                || parent_meta.uid() != euid
                || (parent_meta.mode() & 0o022) != 0
            {
                continue;
            }
        }
        let Ok(meta) = std::fs::symlink_metadata(&cand) else {
            continue;
        };
        let ft = meta.file_type();
        if ft.is_symlink() || !ft.is_socket() || meta.uid() != euid {
            continue;
        }
        match std::os::unix::net::UnixStream::connect(&cand) {
            Ok(_) => return Some(cand),
            Err(e)
                if !matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionRefused
                        | std::io::ErrorKind::NotFound
                        | std::io::ErrorKind::PermissionDenied
                ) =>
            {
                return Some(cand);
            }
            Err(_) => continue,
        }
    }
    None
}

#[cfg(not(unix))]
fn probe_xdg_runtime_socket(base: &std::path::Path) -> Option<std::path::PathBuf> {
    for rel in ["ndn/ndn-fwd.sock", "ndn-fwd.sock"] {
        let cand = base.join(rel);
        if cand.exists() {
            return Some(cand);
        }
    }
    None
}

pub use mgmt_client::MgmtClient;
pub use refusal::{trust_refusal, trust_refusal_in, trust_refusal_of};
pub use registry::ServiceRegistry;
pub use server::IpcServer;

#[cfg(test)]
mod default_socket_tests {
    use super::resolve_default_face_socket;
    use std::ffi::OsString;
    use std::path::PathBuf;

    fn fresh_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("ndn-ipc-sock-test-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn env_var_overrides_xdg_and_default() {
        let dir = fresh_dir("env");
        let xdg_sock = dir.join("ndn-fwd.sock");
        std::fs::write(&xdg_sock, b"").unwrap();
        let got = resolve_default_face_socket(
            Some(OsString::from("/custom/fwd.sock")),
            Some(dir.as_os_str().to_owned()),
        );
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(got, PathBuf::from("/custom/fwd.sock"));
    }

    #[cfg(unix)]
    fn set_mode(path: &std::path::Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn xdg_runtime_socket_accepts_live_owned_socket_in_0700_dir() {
        let dir = fresh_dir("xdg-live");
        set_mode(&dir, 0o700);
        // Empty dir -> falls back to system default.
        let got = resolve_default_face_socket(None, Some(dir.as_os_str().to_owned()));
        assert_eq!(got, PathBuf::from(ndn_transport::DEFAULT_FACE_SOCKET));

        let nested_dir = dir.join("ndn");
        std::fs::create_dir_all(&nested_dir).unwrap();
        set_mode(&nested_dir, 0o700);
        let nested_sock = nested_dir.join("ndn-fwd.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&nested_sock).unwrap();

        let got = resolve_default_face_socket(None, Some(dir.as_os_str().to_owned()));
        drop(_listener);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(got, nested_sock);
    }

    #[cfg(unix)]
    #[test]
    fn xdg_runtime_socket_rejects_relative_and_loose_modes() {
        // Relative $XDG_RUNTIME_DIR rejected.
        let got = resolve_default_face_socket(None, Some(OsString::from("relative/run")));
        assert_eq!(got, PathBuf::from(ndn_transport::DEFAULT_FACE_SOCKET));

        // Group/world-accessible base dir (0755) rejected.
        let dir = fresh_dir("xdg-0755");
        set_mode(&dir, 0o755);
        let sock = dir.join("ndn-fwd.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let got = resolve_default_face_socket(None, Some(dir.as_os_str().to_owned()));
        assert_eq!(got, PathBuf::from(ndn_transport::DEFAULT_FACE_SOCKET));

        // Group-writable nested `ndn/` dir (0775) skipped, falls back to direct socket.
        set_mode(&dir, 0o700);
        let nested_dir = dir.join("ndn");
        std::fs::create_dir_all(&nested_dir).unwrap();
        set_mode(&nested_dir, 0o775);
        let nested_sock = nested_dir.join("ndn-fwd.sock");
        let _nested_listener = std::os::unix::net::UnixListener::bind(&nested_sock).unwrap();
        let got = resolve_default_face_socket(None, Some(dir.as_os_str().to_owned()));
        assert_eq!(got, sock);

        drop((_nested_listener, _listener));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn xdg_runtime_socket_rejects_file_symlink_and_stale_socket() {
        let dir = fresh_dir("xdg-bad");
        set_mode(&dir, 0o700);
        let default = PathBuf::from(ndn_transport::DEFAULT_FACE_SOCKET);

        // Regular file rejected.
        let nested_dir = dir.join("ndn");
        std::fs::create_dir_all(&nested_dir).unwrap();
        set_mode(&nested_dir, 0o700);
        let nested_sock = nested_dir.join("ndn-fwd.sock");
        std::fs::write(&nested_sock, b"").unwrap();
        assert_eq!(
            resolve_default_face_socket(None, Some(dir.as_os_str().to_owned())),
            default
        );
        std::fs::remove_file(&nested_sock).unwrap();

        // Symlink to a live socket rejected.
        let real_sock = dir.join("real.sock");
        let _real_listener = std::os::unix::net::UnixListener::bind(&real_sock).unwrap();
        std::os::unix::fs::symlink(&real_sock, &nested_sock).unwrap();
        assert_eq!(
            resolve_default_face_socket(None, Some(dir.as_os_str().to_owned())),
            default
        );
        std::fs::remove_file(&nested_sock).unwrap();

        // Stale dead socket skipped to fall back cleanly to live direct socket.
        let stale = std::os::unix::net::UnixListener::bind(&nested_sock).unwrap();
        drop(stale);
        assert_eq!(
            resolve_default_face_socket(None, Some(dir.as_os_str().to_owned())),
            default
        );
        let direct_sock = dir.join("ndn-fwd.sock");
        let _direct_listener = std::os::unix::net::UnixListener::bind(&direct_sock).unwrap();
        assert_eq!(
            resolve_default_face_socket(None, Some(dir.as_os_str().to_owned())),
            direct_sock
        );

        drop((_direct_listener, _real_listener));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(not(unix))]
    #[test]
    fn xdg_runtime_socket_used_when_present_else_system_default() {
        let dir = fresh_dir("xdg");
        let got = resolve_default_face_socket(None, Some(dir.as_os_str().to_owned()));
        assert_eq!(got, PathBuf::from(ndn_transport::DEFAULT_FACE_SOCKET));
        let nested_dir = dir.join("ndn");
        std::fs::create_dir_all(&nested_dir).unwrap();
        let nested_sock = nested_dir.join("ndn-fwd.sock");
        std::fs::write(&nested_sock, b"").unwrap();
        let got = resolve_default_face_socket(None, Some(dir.as_os_str().to_owned()));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(got, nested_sock);
    }
}

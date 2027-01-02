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
        for rel in ["ndn/ndn-fwd.sock", "ndn-fwd.sock"] {
            let cand = base.join(rel);
            if cand.exists() {
                return cand;
            }
        }
    }
    std::path::PathBuf::from(ndn_transport::DEFAULT_FACE_SOCKET)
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

    #[test]
    fn xdg_runtime_socket_used_when_present_else_system_default() {
        let dir = fresh_dir("xdg");
        // Empty dir -> falls back to system default.
        let got = resolve_default_face_socket(None, Some(dir.as_os_str().to_owned()));
        assert_eq!(got, PathBuf::from(ndn_transport::DEFAULT_FACE_SOCKET));

        // User daemon socket under $XDG_RUNTIME_DIR/ndn/ndn-fwd.sock -> picked up.
        let nested_dir = dir.join("ndn");
        std::fs::create_dir_all(&nested_dir).unwrap();
        let nested_sock = nested_dir.join("ndn-fwd.sock");
        std::fs::write(&nested_sock, b"").unwrap();
        let got = resolve_default_face_socket(None, Some(dir.as_os_str().to_owned()));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(got, nested_sock);
    }
}

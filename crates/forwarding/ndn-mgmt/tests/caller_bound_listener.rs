//! A face listener serves a socket the caller bound: the caller picks its
//! mode, the socket answers as soon as the listener is handed over, and the
//! caller keeps the path (the listener never removes it). A listener that
//! binds the path itself reports a failed bind to its caller, and at cleanup
//! removes only the socket it bound, never another one now at the path.

#![cfg(target_os = "linux")]

use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use ndn_engine::{EngineBuilder, EngineConfig};
use ndn_face::local::{IpcListener, ProgramPeers};
use ndn_mgmt::listeners::{Admission, IdentifyLimits, run_face_listener_with};
use ndn_transport::FaceKind;
use tokio_util::sync::CancellationToken;

/// The request's case: bound `0600` by the caller, connected to before the
/// listener's task has run (a current-thread runtime runs no spawned task
/// until this one yields), served with a face, and left in place at cancel.
#[tokio::test(flavor = "current_thread")]
async fn a_caller_bound_socket_answers_at_once_and_stays_the_callers() {
    let (engine, _shutdown) = EngineBuilder::new(EngineConfig::default())
        .build()
        .await
        .expect("engine build");
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("agent.sock");
    let bound = std::os::unix::net::UnixListener::bind(&path).expect("the caller binds");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let listener = IpcListener::from_std(bound)
        .expect("adopt the caller's listener")
        .with_program_peers(ProgramPeers::this_user());

    let before = engine.faces().face_ids().len();
    let cancel = CancellationToken::new();
    let task = tokio::spawn(run_face_listener_with(
        listener,
        |_, _| Admission::Admit {
            kind: FaceKind::App,
            require_validation: false,
        },
        IdentifyLimits::default(),
        engine.clone(),
        cancel.clone(),
    ));
    // No await since the spawn: the listener's task has not run.
    let _client = std::os::unix::net::UnixStream::connect(&path)
        .expect("the socket answers as soon as the listener is handed over");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while engine.faces().face_ids().len() == before {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the client that connected at once got no face"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    cancel.cancel();
    task.await.expect("the listener stops");
    let mode = std::fs::metadata(&path)
        .expect("the caller's socket is left at its path")
        .permissions()
        .mode();
    assert_eq!(
        mode & 0o777,
        0o600,
        "the listener changed the caller's mode"
    );
}

/// A path the listener cannot bind is an error its caller gets, before any
/// task exists, so the caller can refuse to start.
#[tokio::test(flavor = "current_thread")]
async fn a_bind_failure_is_returned_to_the_caller() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("not-a-dir");
    std::fs::write(&file, b"").unwrap();
    let path = file.join("face.sock");
    let err = match IpcListener::bind(path.to_str().unwrap()) {
        Ok(_) => panic!("bound a socket under a regular file"),
        Err(e) => e,
    };
    assert_ne!(err.kind(), std::io::ErrorKind::Other, "{err}");
}

/// Cleanup removes the socket the listener bound, but not another socket that
/// has since replaced it at the path (another process's live listener).
#[tokio::test(flavor = "current_thread")]
async fn cleanup_never_removes_a_socket_it_did_not_bind() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("face.sock");
    let ours = IpcListener::bind(path.to_str().unwrap()).expect("bind");
    std::fs::remove_file(&path).unwrap();
    let _theirs = std::os::unix::net::UnixListener::bind(&path).expect("another binds the path");

    ours.cleanup();
    assert!(
        path.exists(),
        "cleanup removed a socket the listener did not bind"
    );
    std::os::unix::net::UnixStream::connect(&path).expect("the other socket still answers");
}

#[tokio::test(flavor = "current_thread")]
async fn cleanup_removes_the_socket_the_listener_bound() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("face.sock");
    let ours = IpcListener::bind(path.to_str().unwrap()).expect("bind");
    ours.cleanup();
    assert!(!path.exists(), "cleanup left the listener's own socket");
}

//! A face listener hands each accepted socket to an identifying callback
//! before the face is made. A peer the callback refuses is closed there: it
//! gets no face, so nothing it sends reaches the forwarder. A peer it admits
//! gets the kind it named, and a validated face when it asked for validation,
//! even when the listener's policy would have believed the peer.

#![cfg(target_os = "linux")]

use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ndn_engine::{EngineBuilder, EngineConfig, ForwarderEngine, ShutdownHandle};
use ndn_face::local::{AcceptedPeer, ProgramPeers};
use ndn_mgmt::listeners::{Admission, IdentifyLimits, run_face_listener_with};
use ndn_packet::Name;
use ndn_packet::encode::InterestBuilder;
use ndn_transport::{FaceId, FaceKind, FaceTrust, PeerCredentials};
use tokio_util::sync::CancellationToken;

struct Listening {
    engine: ForwarderEngine,
    _shutdown: ShutdownHandle,
    _dir: tempfile::TempDir,
    path: std::path::PathBuf,
    cancel: CancellationToken,
}

/// A forwarder with a face listener (whose policy admits this process's user
/// as a program peer) that decides each connection with `identify`.
async fn listen(
    identify: impl Fn(FaceId, &AcceptedPeer) -> Admission + Send + Sync + 'static,
) -> Listening {
    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .build()
        .await
        .expect("engine build");
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("identify.sock");
    let cancel = CancellationToken::new();
    tokio::spawn({
        let (engine, cancel) = (engine.clone(), cancel.clone());
        let path = path.to_str().expect("utf-8 path").to_owned();
        async move {
            run_face_listener_with(
                &path,
                ProgramPeers::this_user(),
                identify,
                IdentifyLimits::default(),
                engine,
                cancel,
            )
            .await
        }
    });
    for _ in 0..500 {
        if path.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    Listening {
        engine,
        _shutdown: shutdown,
        _dir: dir,
        path,
        cancel,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_peer_is_closed_before_any_packet_reaches_the_forwarder() {
    let seen: Arc<Mutex<Vec<Option<PeerCredentials>>>> = Arc::default();
    let l = listen({
        let seen = seen.clone();
        move |_, peer| {
            seen.lock().unwrap().push(peer.credentials());
            Admission::Refuse {
                reason: "this test refuses every peer".into(),
            }
        }
    })
    .await;

    let faces = l.engine.faces().face_ids();
    let interest = InterestBuilder::new("/t/refused".parse::<Name>().unwrap()).build();
    let path = l.path.clone();
    let read = tokio::task::spawn_blocking(move || {
        let mut client = std::os::unix::net::UnixStream::connect(&path).expect("connect");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        // The listener may have closed the socket already: a failed write is
        // the refusal too.
        let _ = client.write_all(&interest);
        let mut buf = [0u8; 64];
        client.read(&mut buf)
    })
    .await
    .unwrap();
    match read {
        Ok(0) => {}
        Ok(n) => panic!("a refused peer was answered with {n} bytes"),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
        Err(e) => panic!("a refused peer's socket was not closed: {e}"),
    }

    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(
            l.engine.faces().face_ids(),
            faces,
            "a refused peer got a face in the face table"
        );
    }
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "the callback saw each connection once");
    let creds = seen[0].expect("the callback saw the kernel's credentials");
    assert_eq!(creds.uid, ndn_face::local::operators::daemon_euid());
    assert_eq!(creds.pid, Some(std::process::id() as i32));
    l.cancel.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_admitted_peer_gets_the_named_kind_and_the_validation_asked_for() {
    let named: Arc<Mutex<Vec<FaceId>>> = Arc::default();
    let l = listen({
        let named = named.clone();
        move |id, _| {
            named.lock().unwrap().push(id);
            Admission::Admit {
                kind: FaceKind::App,
                require_validation: true,
            }
        }
    })
    .await;

    let before = l.engine.faces().face_ids();
    let _client = std::os::unix::net::UnixStream::connect(&l.path).expect("connect");
    let mut added = None;
    for _ in 0..500 {
        if let Some(id) = l
            .engine
            .faces()
            .face_ids()
            .into_iter()
            .find(|id| !before.contains(id))
        {
            added = Some(id);
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let id = added.expect("the listener added a face for the admitted peer");
    assert_eq!(
        *named.lock().unwrap(),
        vec![id],
        "the callback was given the id the face got"
    );
    let face = l.engine.faces().get(id).expect("the face");
    assert_eq!(face.kind(), FaceKind::App);
    assert_eq!(
        face.trust(),
        FaceTrust::Validated,
        "a program peer whose callback required validation was believed"
    );
    l.cancel.cancel();
}

//! A stalled egress send must not wedge `run_face_sender` or leak the face
//! when the face is removed or the engine shuts down.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use ndn_engine::{EngineBuilder, EngineConfig};
use ndn_face::local::InProcFace;
use ndn_packet::encode::encode_interest;
use ndn_transport::{FaceError, FaceId, FaceKind, FacePersistency, Transport};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

/// A face whose `send_bytes` / `send_batch` blocks indefinitely (modeling a
/// frozen app with a full SHM `e2a` ring or a stalled TCP/Unix peer).
struct StalledFace {
    id: FaceId,
    kind: FaceKind,
    send_entered: Arc<Notify>,
    dropped: Arc<AtomicBool>,
}

impl Drop for StalledFace {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
    }
}

impl Transport for StalledFace {
    fn id(&self) -> FaceId {
        self.id
    }

    fn kind(&self) -> FaceKind {
        self.kind
    }

    async fn send_bytes(&self, _wire: Bytes) -> Result<(), FaceError> {
        self.send_entered.notify_waiters();
        std::future::pending().await
    }

    async fn recv_bytes(&self) -> Result<Bytes, FaceError> {
        std::future::pending().await
    }
}

#[tokio::test]
async fn remove_face_cancels_blocked_sender_and_drops_transport() {
    for kind in [FaceKind::Shm, FaceKind::Unix, FaceKind::Tcp] {
        let (engine, _shutdown) = EngineBuilder::new(EngineConfig::default())
            .build()
            .await
            .expect("engine");
        let (app_face, app) = InProcFace::new(FaceId(1), 8);
        engine.add_face(app_face, CancellationToken::new());

        let send_entered = Arc::new(Notify::new());
        let dropped = Arc::new(AtomicBool::new(false));
        let stalled_id = FaceId(10);
        engine.add_face_with_persistency(
            StalledFace {
                id: stalled_id,
                kind,
                send_entered: Arc::clone(&send_entered),
                dropped: Arc::clone(&dropped),
            },
            CancellationToken::new(),
            FacePersistency::OnDemand,
        );
        engine
            .fib()
            .add_nexthop(&ndn_packet::name!("/stalled"), stalled_id, 1);

        let entered = send_entered.notified();
        tokio::pin!(entered);
        entered.as_mut().enable();

        let interest = encode_interest(&ndn_packet::name!("/stalled/ping"), None);
        app.send(interest).await.expect("send interest");

        tokio::time::timeout(Duration::from_secs(2), entered)
            .await
            .expect("run_face_sender must reach the blocked transport send");

        // Removing the face must cancel run_face_sender even while send_batch/send_bytes
        // is pending, dropping the last Arc<Face> promptly instead of leaking it forever.
        engine.remove_face(stalled_id);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !dropped.load(Ordering::SeqCst) {
            if tokio::time::Instant::now() >= deadline {
                panic!(
                    "face {kind:?}: run_face_sender stayed wedged in blocked send after remove_face and leaked the transport"
                );
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

/// Real-transport contract through `Face::from_transport` + `ForwarderEngine`:
/// verifies Interest -> Data roundtrip and clean `remove_face` teardown across
/// real `InProcFace`, `IpcFace` (Unix), `TcpFace`, and `UdpFace`.
#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn real_transports_roundtrip_and_teardown_through_engine() {
    use ndn_face::local::ipc_face_connect;
    use ndn_face::net::tcp::{tcp_face_connect, tcp_face_from_stream};
    use ndn_face::net::udp::UdpFace;
    use ndn_packet::encode::DataBuilder;
    use ndn_packet::lp::{LpPacket, encode_lp_packet, is_lp_packet};
    use ndn_packet::{Data, Interest};
    use tokio::net::{TcpListener, UdpSocket};

    async fn run_case<T: Transport, F, Fut>(
        label: &str,
        producer_face: T,
        uses_lp: bool,
        answer_one: F,
    ) where
        F: FnOnce(Bytes) -> Fut,
        Fut: Future<Output = ()>,
    {
        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .build()
            .await
            .expect("engine");
        let (app_face, app) = InProcFace::new(FaceId(1), 16);
        engine.add_face(app_face, CancellationToken::new());

        let prod_id = producer_face.id();
        engine.add_face(producer_face, CancellationToken::new());
        let name: ndn_packet::Name = format!("/contract/{label}/item").parse().unwrap();
        engine.fib().add_nexthop(&name, prod_id, 1);

        let interest = encode_interest(&name, None);
        app.send(interest).await.expect("send interest");

        let data_wire = DataBuilder::new(name.clone(), label.as_bytes()).build();
        let reply_wire = if uses_lp {
            encode_lp_packet(&data_wire)
        } else {
            data_wire.clone()
        };
        answer_one(reply_wire).await;

        let got = tokio::time::timeout(Duration::from_secs(2), app.recv())
            .await
            .unwrap_or_else(|_| panic!("{label}: timed out waiting for Data"))
            .unwrap_or_else(|| panic!("{label}: app closed before Data"));
        let raw = if is_lp_packet(&got) {
            LpPacket::decode(got).unwrap().fragment.unwrap()
        } else {
            got
        };
        let decoded = Data::decode(raw).unwrap_or_else(|e| panic!("{label}: bad Data: {e:?}"));
        assert_eq!(
            decoded.content().map(Bytes::as_ref),
            Some(label.as_bytes()),
            "{label}"
        );

        engine.remove_face(prod_id);
        assert!(
            engine.faces().get(prod_id).is_none(),
            "{label}: face must leave FaceTable on remove_face"
        );
        shutdown.shutdown().await;
    }

    // 1. InProcFace (bare IPC)
    {
        let (prod, handle) = InProcFace::new(FaceId(20), 16);
        run_case("inproc", prod, false, |reply| async move {
            let wire = tokio::time::timeout(Duration::from_secs(2), handle.recv())
                .await
                .expect("inproc interest timeout")
                .expect("inproc closed");
            assert!(Interest::decode(wire).is_ok());
            handle.send(reply).await.expect("inproc send data");
        })
        .await;
    }

    // 2. TcpFace (LP-framed stream)
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (c, s) = tokio::join!(tcp_face_connect(FaceId(21), addr), listener.accept());
        let prod = c.unwrap();
        let peer = tcp_face_from_stream(FaceId(22), s.unwrap().0);
        run_case("tcp", prod, true, |reply| async move {
            let wire = tokio::time::timeout(Duration::from_secs(2), peer.recv_bytes())
                .await
                .expect("tcp interest timeout")
                .expect("tcp recv");
            let inner = if is_lp_packet(&wire) {
                LpPacket::decode(wire).unwrap().fragment.unwrap()
            } else {
                wire
            };
            assert!(Interest::decode(inner).is_ok());
            peer.send_bytes(reply).await.expect("tcp send data");
        })
        .await;
    }

    // 3. UdpFace (LP-framed datagram)
    {
        let s1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let s2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let a1 = s1.local_addr().unwrap();
        let a2 = s2.local_addr().unwrap();
        let prod = UdpFace::from_socket(FaceId(23), s1, a2);
        let peer = UdpFace::from_socket(FaceId(24), s2, a1);
        run_case("udp", prod, true, |reply| async move {
            let wire = tokio::time::timeout(Duration::from_secs(2), peer.recv_bytes())
                .await
                .expect("udp interest timeout")
                .expect("udp recv");
            let inner = if is_lp_packet(&wire) {
                LpPacket::decode(wire).unwrap().fragment.unwrap()
            } else {
                wire
            };
            assert!(Interest::decode(inner).is_ok());
            peer.send_bytes(reply).await.expect("udp send data");
        })
        .await;
    }

    // 4. IpcFace (Unix domain socket, bare IPC)
    #[cfg(unix)]
    {
        use ndn_face::local::IpcListener;
        let path = format!("/tmp/ndn-engine-contract-{}.sock", std::process::id());
        let _ = std::fs::remove_file(&path);
        let listener = IpcListener::bind(&path).unwrap();
        let (c, s) = tokio::join!(
            ipc_face_connect(FaceId(25), &path),
            listener.accept(FaceId(26))
        );
        let prod = c.unwrap();
        let peer = s.unwrap();
        run_case("unix", prod, false, |reply| async move {
            let wire = tokio::time::timeout(Duration::from_secs(2), peer.recv_bytes())
                .await
                .expect("unix interest timeout")
                .expect("unix recv");
            assert!(Interest::decode(wire).is_ok());
            peer.send_bytes(reply).await.expect("unix send data");
        })
        .await;
        let _ = std::fs::remove_file(&path);
    }
}

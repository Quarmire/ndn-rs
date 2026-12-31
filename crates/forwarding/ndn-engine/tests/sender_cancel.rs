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

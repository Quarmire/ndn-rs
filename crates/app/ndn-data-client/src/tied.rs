//! A connection that ends together with something else.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use ndn_app::{AppError, Connection, LpInfo, Replies, RouteEvents};
use ndn_packet::Name;
use ndn_packet::lp::LpHeaders;
use ndn_transport::{FaceId, SideClass, SideRefused};
use tokio_util::sync::CancellationToken;

/// `conn`, over which nothing comes any more once `end` has come.
pub(crate) struct Tied {
    pub(crate) conn: Arc<dyn Connection>,
    pub(crate) end: CancellationToken,
}

#[async_trait]
impl Connection for Tied {
    async fn send(&self, wire: Bytes) -> Result<(), AppError> {
        self.conn.send(wire).await
    }
    async fn recv(&self) -> Option<Bytes> {
        self.end
            .run_until_cancelled(self.conn.recv())
            .await
            .flatten()
    }
    async fn recv_with_meta(&self) -> Option<(Bytes, LpInfo)> {
        let next = self.conn.recv_with_meta();
        self.end.run_until_cancelled(next).await.flatten()
    }
    async fn register_prefix(&self, prefix: &Name) -> Result<(), AppError> {
        self.conn.register_prefix(prefix).await
    }

    async fn unregister_prefix(&self, prefix: &Name) -> Result<(), AppError> {
        self.conn.unregister_prefix(prefix).await
    }
    fn replies(&self) -> Option<Replies> {
        self.conn.replies()
    }
    async fn send_with(&self, wire: Bytes, headers: LpHeaders) -> Result<(), AppError> {
        self.conn.send_with(wire, headers).await
    }
    fn may_pin(&self) {
        self.conn.may_pin();
    }
    fn side_frame_max(&self) -> usize {
        self.conn.side_frame_max()
    }
    fn open_side(&self) {
        self.conn.open_side();
    }
    async fn send_side(&self, frame: Bytes, class: SideClass) -> Result<(), AppError> {
        self.conn.send_side(frame, class).await
    }
    fn try_send_side(&self, frame: Bytes, class: SideClass) -> Result<(), SideRefused> {
        self.conn.try_send_side(frame, class)
    }
    async fn side_ready(&self) {
        self.conn.side_ready().await;
    }
    async fn recv_side(&self) -> Option<(Bytes, FaceId)> {
        let next = self.conn.recv_side();
        self.end.run_until_cancelled(next).await.flatten()
    }
    async fn side_quarantine(&self, face: FaceId) -> Result<Duration, AppError> {
        self.conn.side_quarantine(face).await
    }
    fn side_carries(&self, face: FaceId, class: SideClass) -> bool {
        self.conn.side_carries(face, class)
    }
    fn side_carries_here(&self, class: SideClass) -> bool {
        self.conn.side_carries_here(class)
    }
    fn side_sink_limit(&self, channel: u64) -> Option<usize> {
        self.conn.side_sink_limit(channel)
    }
    fn routes(&self) -> Option<RouteEvents> {
        self.conn.routes()
    }
}

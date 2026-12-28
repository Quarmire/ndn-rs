//! The packets of a process's connection: the one reader hands each Interest to the hub and each
//! answer to the ask that waits for it. Nothing else may read the connection's packets.

use std::collections::HashMap;
use std::sync::{Arc, Weak};
use std::time::Duration;

use bytes::Bytes;
use ndn_app::Connection;
use ndn_packet::lp::{LpPacket, is_lp_packet};
use ndn_packet::{Data, Interest, NackReason, Name, tlv_type};
use ndn_transport::FaceId;
use parking_lot::Mutex;
use tokio::sync::oneshot;

use super::task::Hub;
use crate::rt;

/// What came back for an ask.
pub(crate) enum Reply {
    /// The Data, and its octets.
    Data(Bytes, Box<Data>),
    Nack(Option<NackReason>),
}

/// The asks that wait for an answer, by name.
#[derive(Default)]
pub(crate) struct Waiting {
    asks: Mutex<HashMap<Name, oneshot::Sender<Reply>>>,
}

/// One ask that waits: it does not once this is dropped.
struct Waits<'a> {
    all: &'a Waiting,
    name: &'a Name,
}

impl Drop for Waits<'_> {
    fn drop(&mut self) {
        self.all.asks.lock().remove(self.name);
    }
}

impl Waiting {
    fn came(&self, name: &Name, reply: Reply) {
        if let Some(ask) = self.asks.lock().remove(name) {
            let _ = ask.send(reply);
        }
    }

    /// Send the Interest `wire`, whose name is `name` and no other's, over `conn` and wait at most
    /// `within` for what comes back. `None`: nothing did.
    pub(crate) async fn ask(
        &self,
        conn: &dyn Connection,
        wire: Bytes,
        name: &Name,
        within: Duration,
    ) -> Option<Reply> {
        let (tell, told) = oneshot::channel();
        self.asks.lock().insert(name.clone(), tell);
        let _waits = Waits { all: self, name };
        conn.send(wire).await.ok()?;
        rt::timeout(within, told).await.ok()?.ok()
    }
}

/// Read the packets of `conn` until it ends or the hub is gone.
pub(crate) async fn read(conn: Arc<dyn Connection>, hub: Weak<Hub>) {
    while let Some((wire, info)) = conn.recv_with_meta().await {
        let Some(hub) = hub.upgrade() else { return };
        packet(&hub, wire, info.incoming_face_id).await;
    }
    if let Some(hub) = hub.upgrade() {
        hub.connection_ended();
    }
}

async fn packet(hub: &Arc<Hub>, wire: Bytes, ingress: Option<FaceId>) {
    let wire = if is_lp_packet(&wire) {
        let Ok(lp) = LpPacket::decode(wire) else {
            return;
        };
        let Some(inner) = lp.fragment else { return };
        if let Some(nack) = lp.nack {
            if let Ok(of) = Interest::decode(inner) {
                hub.waiting.came(&of.name, Reply::Nack(nack.reason));
            }
            return;
        }
        inner
    } else {
        wire
    };
    match wire.first().map(|t| u64::from(*t)) {
        Some(tlv_type::INTEREST) => {
            if let Ok(interest) = Interest::decode(wire) {
                hub.interest(interest, ingress).await;
            }
        }
        Some(tlv_type::DATA) => {
            if let Ok(data) = Data::decode(wire.clone()) {
                let name = Arc::clone(&data.name);
                hub.waiting.came(&name, Reply::Data(wire, Box::new(data)));
            }
        }
        _ => {}
    }
}

//! `ForwarderClient::require_shm`: the shared-memory data plane or why there is none, never the
//! socket instead; and the token that opens the memory is in no name. Against a fake forwarder. One
//! test, since the data-plane factory is the process's.

use async_trait::async_trait;
use bytes::Bytes;
use ndn_face::local::{IpcFace, IpcListener};
use ndn_ipc::forwarder_client::{DataPlane, DataPlaneFactory, register_data_plane_factory};
use ndn_ipc::{ForwarderClient, ForwarderError, MgmtClient};
use ndn_mgmt_wire::control_response::status;
use ndn_mgmt_wire::{ControlParameters, ControlResponse};
use ndn_packet::Interest;
use ndn_packet::encode::DataBuilder;
use ndn_packet::lp::{LpPacket, is_lp_packet};
use ndn_transport::{FaceId, FaceKind, Transport};
use tokio_util::sync::CancellationToken;

const TOKEN: &[u8] = b"a token nobody else may ever see";

struct Plane(u64);

#[async_trait]
impl DataPlane for Plane {
    async fn send(&self, _pkt: Bytes) -> Result<(), ForwarderError> {
        Ok(())
    }
    async fn recv(&self) -> Option<Bytes> {
        None
    }
    fn face_id(&self) -> u64 {
        self.0
    }
}

struct Factory;

#[async_trait]
impl DataPlaneFactory for Factory {
    async fn connect(
        &self,
        mgmt: &MgmtClient,
        name: &str,
        mtu: Option<usize>,
        _cancel: CancellationToken,
    ) -> Result<Box<dyn DataPlane>, ForwarderError> {
        let (uri, mtu) = (format!("shm://{name}"), mtu.map(|m| m as u64));
        let made = mgmt.face_create_shm(&uri, mtu, Bytes::from_static(TOKEN));
        Ok(Box::new(Plane(made.await?.face_id.unwrap())))
    }
}

async fn fake_forwarder(n: u32) -> (ForwarderClient, IpcFace) {
    let path = std::env::temp_dir().join(format!("ndn-ipc-shm-{n}-{}.sock", std::process::id()));
    let path = path.to_str().unwrap().to_owned();
    let listener = IpcListener::bind(&path).unwrap();
    let (client, forwarder) = tokio::join!(
        ForwarderClient::connect_unix_only(&path),
        listener.accept_as(FaceId(1), FaceKind::App)
    );
    listener.cleanup();
    (client.unwrap(), forwarder.unwrap())
}

/// Answer the one command that comes with `answer`; returns what it asked.
async fn answers(forwarder: &IpcFace, answer: ControlResponse) -> Interest {
    let mut wire = forwarder.recv_bytes().await.unwrap();
    if is_lp_packet(&wire) {
        wire = LpPacket::decode(wire).unwrap().fragment.unwrap();
    }
    let asks = Interest::decode(wire).unwrap();
    let data = DataBuilder::new((*asks.name).clone(), &answer.encode()).sign_digest_sha256();
    forwarder.send_bytes(data).await.unwrap();
    asks
}

fn why(got: Result<ForwarderClient, ForwarderError>) -> String {
    match got {
        Err(ForwarderError::NoSharedMemory(why)) => why,
        Err(e) => panic!("another error: {e}"),
        Ok(client) => panic!("a client, over shared memory: {}", client.is_shm()),
    }
}

#[tokio::test]
async fn a_client_has_shared_memory_or_says_why_not() {
    let (client, _forwarder) = fake_forwarder(1).await;
    let said = why(client.require_shm().await);
    assert!(said.contains("ndn_ipc_shm::install()"), "{said}");

    assert!(register_data_plane_factory(Box::new(Factory)));
    let (client, forwarder) = fake_forwarder(2).await;
    let full = ControlResponse::error(status::TOO_MANY, "all are taken: close a program");
    let (got, _) = tokio::join!(client.require_shm(), answers(&forwarder, full));
    assert_eq!(why(got), "all are taken: close a program");

    let (client, forwarder) = fake_forwarder(3).await;
    let made = ControlParameters {
        face_id: Some(7),
        ..Default::default()
    };
    let made = ControlResponse::ok("OK", made);
    let (got, asked) = tokio::join!(client.require_shm(), answers(&forwarder, made));
    let client = got.unwrap();
    assert!(client.is_shm());
    let name = asked.name.encode_to_tlv();
    assert!(
        !name.windows(TOKEN.len()).any(|w| w == TOKEN),
        "the token is in the command's name: {}",
        asked.name
    );
    let params = ControlParameters::decode(asked.app_parameters().unwrap().clone()).unwrap();
    assert_eq!(params.shm_control_token.as_deref(), Some(TOKEN));
    assert!(params.uri.unwrap().starts_with("shm://app-"));

    // It has it already: nothing is asked again.
    assert!(client.require_shm().await.unwrap().is_shm());
}

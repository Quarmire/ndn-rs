//! Invariant: no management response is kept in the forwarder's Content
//! Store. A response can carry a secret (`ca/pair-make` answers the pairing
//! code, `ca/invite-create` the invite token) that only the operator who
//! asked may see; a cached copy would answer any face's CanBePrefix Interest
//! without the operator check.
#![cfg(unix)]

use std::sync::Arc;
use std::time::Duration;

use ndn_engine::{EngineBuilder, EngineConfig};
use ndn_face::local::ProgramPeers;
use ndn_face_local::InProcFace;
use ndn_ipc::MgmtClient;
use ndn_mgmt::{
    MgmtHandles, TrustAdminMgmtBackend, TrustRefusal, mount_management, run_face_listener,
};
use ndn_packet::Name;
use ndn_packet::encode::InterestBuilder;
use ndn_transport::FaceId;
use tokio_util::sync::CancellationToken;

const OTHER_FACE_ID: FaceId = FaceId(7500);
const SECRET: &str = "abandon ability able about above absent";

/// A CA backend whose `pair-make` answers a code holding [`SECRET`].
struct OneCode;

#[async_trait::async_trait]
impl TrustAdminMgmtBackend for OneCode {
    async fn adopt(
        &self,
        _: String,
        _: Option<Vec<bytes::Bytes>>,
    ) -> Result<ndn_mgmt::AdoptedContextInfo, TrustRefusal> {
        panic!("not used");
    }
    async fn pair_make(
        &self,
        _: Option<Name>,
        _: ndn_cert::PairCodeRequest,
        _: String,
    ) -> Result<ndn_cert::MadePairCode, TrustRefusal> {
        Ok(ndn_cert::MadePairCode {
            id: "c1".into(),
            ca: "/home/CA".into(),
            namespace: "/home".into(),
            code: format!("/home/CA 192.0.2.1:6367 {SECRET}"),
            contact: "192.0.2.1:6367".into(),
            until_secs: 300,
            role: "member".into(),
            mode: "token-then-approval".into(),
            warnings: Vec::new(),
        })
    }
}

#[tokio::test]
async fn a_pair_make_answer_is_not_served_from_the_content_store() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock = dir.path().join("mgmt.sock");

    let (other_face, other) = InProcFace::new(OTHER_FACE_ID, 64);
    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .face(other_face)
        .build()
        .await
        .expect("engine build");
    let cancel = CancellationToken::new();
    let handles = MgmtHandles {
        trust_context_handler: Some(Arc::new(OneCode)),
        ..MgmtHandles::default()
    };
    tokio::spawn(mount_management(
        &engine,
        cancel.clone(),
        Arc::new(ndn_config::ForwarderConfig::default()),
        None,
        handles,
    ));
    let sock_path = sock.to_str().expect("utf-8 path").to_owned();
    {
        let (path, engine, cancel) = (sock_path.clone(), engine.clone(), cancel.clone());
        tokio::spawn(async move {
            run_face_listener(&path, ProgramPeers::this_user(), engine, cancel).await
        });
    }
    for _ in 0..100 {
        if sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // The operator makes a code.
    let operator = MgmtClient::connect(&sock_path)
        .await
        .expect("connect to the management socket");
    let made = operator
        .ca_pair_make(
            None,
            &ndn_cert::PairCodeRequest::default(),
            Duration::from_secs(5),
        )
        .await
        .expect("pair-make answers");
    assert!(made.code.contains(SECRET));

    // Another face asks for any Data under the verb's name.
    let name: Name = "/localhost/nfd/ca/pair-make".parse().unwrap();
    other
        .send(InterestBuilder::new(name).can_be_prefix().build())
        .await
        .expect("send Interest");
    if let Ok(Some(wire)) = tokio::time::timeout(Duration::from_secs(2), other.recv()).await
        && let Ok(data) = crate::support::mgmt_data(wire)
    {
        let content = data.content().cloned().unwrap_or_default();
        assert!(
            !String::from_utf8_lossy(&content).contains(SECRET),
            "another face was answered the operator's pairing code from the content store"
        );
    }

    cancel.cancel();
    shutdown.shutdown().await;
}

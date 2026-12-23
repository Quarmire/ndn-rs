//! Invariant: a management answer reaches the face whose Interest it answers,
//! and no other. Management answers carry the Interest's answer token
//! (`InProcHandle::answer`), so the forwarder delivers them to that Interest
//! alone: a CanBePrefix subscriber under `/localhost/nfd`, or a face that sent
//! the same Interest at the same time, never sees an operator's answer. The
//! later segments of a multi-segment dataset are served only to the face the
//! dataset was answered to. A notification stream answers each subscriber's
//! own Interest.
#![cfg(unix)]

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_engine::{EngineBuilder, EngineConfig, ForwarderEngine, ShutdownHandle};
use ndn_face::local::ProgramPeers;
use ndn_face_local::{InProcFace, InProcHandle};
use ndn_ipc::MgmtClient;
use ndn_mgmt::{
    ApprovalMgmtBackend, FaceEvent, MgmtHandles, NotificationStream, RibEvent, StrategyEvent,
    TrustRefusal, mount_management, run_face_listener, run_ndn_mgmt_handler,
};
use ndn_mgmt_wire::{ApprovalListing, ControlResponse, PendingApproval};
use ndn_packet::encode::InterestBuilder;
use ndn_packet::{Data, Name, SubscriptionRequest};
use ndn_transport::{FaceId, Transport};
use tokio_util::sync::CancellationToken;

use crate::mgmt_responses_uncached::{OneCode, SECRET};

const S_FACE_ID: FaceId = FaceId(7600);
const B_FACE_ID: FaceId = FaceId(7601);

/// An approval backend whose listing holds [`SECRET`] in every row and takes
/// `delay` to compute; `rows` rows make it span several dataset segments.
struct SecretListing {
    delay: Duration,
    rows: usize,
}

#[async_trait::async_trait]
impl ApprovalMgmtBackend for SecretListing {
    async fn list(&self) -> Result<ApprovalListing, TrustRefusal> {
        tokio::time::sleep(self.delay).await;
        Ok(ApprovalListing {
            rows: (0..self.rows)
                .map(|i| PendingApproval {
                    request_id: format!("{i:04} {SECRET} {}", "x".repeat(120)),
                    key_name: format!("/home/member/d{i}/KEY/k"),
                    ..PendingApproval::default()
                })
                .collect(),
            notes: Vec::new(),
        })
    }
    async fn decide(
        &self,
        _: String,
        _: ndn_cert::Decision,
        _: String,
    ) -> Result<PendingApproval, TrustRefusal> {
        panic!("not used");
    }
}

struct Env {
    _dir: tempfile::TempDir,
    sock: String,
    _engine: ForwarderEngine,
    shutdown: ShutdownHandle,
    cancel: CancellationToken,
}

impl Env {
    async fn new(faces: Vec<InProcFace>, handles: MgmtHandles) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir
            .path()
            .join("mgmt.sock")
            .to_str()
            .expect("utf-8 path")
            .to_owned();
        let mut builder = EngineBuilder::new(EngineConfig::default());
        for face in faces {
            builder = builder.face(face);
        }
        let (engine, shutdown) = builder.build().await.expect("engine build");
        let cancel = CancellationToken::new();
        tokio::spawn(mount_management(
            &engine,
            cancel.clone(),
            Arc::new(ndn_config::ForwarderConfig::default()),
            None,
            handles,
        ));
        let listener = ndn_face::local::IpcListener::bind(&sock)
            .expect("bind the face socket")
            .with_program_peers(ProgramPeers::this_user());
        tokio::spawn(run_face_listener(listener, engine.clone(), cancel.clone()));
        Self {
            _dir: dir,
            sock,
            _engine: engine,
            shutdown,
            cancel,
        }
    }

    async fn operator(&self) -> MgmtClient {
        MgmtClient::connect(&self.sock)
            .await
            .expect("connect to the management socket")
    }

    async fn stop(self) {
        self.cancel.cancel();
        self.shutdown.shutdown().await;
    }
}

/// Every Data `face` receives within `within`.
async fn drain(face: &InProcHandle, within: Duration) -> Vec<Data> {
    let mut got = Vec::new();
    let deadline = tokio::time::Instant::now() + within;
    while let Ok(Some(wire)) = tokio::time::timeout_at(deadline, face.recv()).await {
        if let Ok(data) = crate::support::mgmt_data(wire) {
            got.push(data);
        }
    }
    got
}

fn holds_secret(data: &Data) -> bool {
    let content = data.content().cloned().unwrap_or_default();
    String::from_utf8_lossy(&content).contains(SECRET)
}

fn dataset_name() -> Name {
    "/localhost/nfd/ca/list-approvals".parse().unwrap()
}

/// §4.3 subscriber: a persistent CanBePrefix subscription at `/localhost/nfd`
/// (two answers allowed, so its own refusal does not reap it) must not
/// receive the operator's pairing code.
#[tokio::test]
async fn a_subscriber_under_the_management_prefix_does_not_get_the_operators_answer() {
    let (s_face, s) = InProcFace::new(S_FACE_ID, 64);
    let env = Env::new(
        vec![s_face],
        MgmtHandles {
            trust_context_handler: Some(Arc::new(OneCode)),
            ..MgmtHandles::default()
        },
    )
    .await;

    let subscription = SubscriptionRequest {
        version: 1,
        max_data_count: 5,
        max_lifetime_secs: 30,
        subscription_id: None,
    };
    s.send(
        InterestBuilder::new("/localhost/nfd".parse::<Name>().unwrap())
            .can_be_prefix()
            .lifetime(Duration::from_secs(20))
            .app_parameters(subscription.encode().to_vec())
            .sign_digest_sha256(),
    )
    .await
    .expect("send the subscription");
    // Its own answer (the name is no command) arrives first.
    let own = drain(&s, Duration::from_millis(300)).await;
    assert!(own.iter().all(|d| !holds_secret(d)));

    let made = env
        .operator()
        .await
        .ca_pair_make(
            None,
            &ndn_cert::PairCodeRequest::default(),
            Duration::from_secs(5),
        )
        .await
        .expect("pair-make answers the operator");
    assert!(made.code.contains(SECRET), "the operator gets its code");

    let later = drain(&s, Duration::from_secs(1)).await;
    assert!(
        later.iter().all(|d| !holds_secret(d)),
        "a CanBePrefix subscriber at /localhost/nfd received the operator's pairing code: {:?}",
        later.iter().map(|d| d.name.to_string()).collect::<Vec<_>>()
    );
    env.stop().await;
}

/// §4.3 aggregation: B sends the operator's unsigned `ca/list-approvals`
/// Interest while the operator's is pending. B gets its own refusal, never
/// the operator's listing.
#[tokio::test]
async fn a_face_asking_alongside_the_operator_gets_only_its_own_refusal() {
    let (b_face, b) = InProcFace::new(B_FACE_ID, 64);
    let env = Env::new(
        vec![b_face],
        MgmtHandles {
            approval_handler: Some(Arc::new(SecretListing {
                delay: Duration::from_millis(600),
                rows: 1,
            })),
            ..MgmtHandles::default()
        },
    )
    .await;
    let operator = env.operator().await;
    let listing = tokio::spawn(async move {
        operator
            .ca_list_approvals(Duration::from_secs(5))
            .await
            .expect("the operator gets the listing")
    });
    tokio::time::sleep(Duration::from_millis(150)).await;
    b.send(
        InterestBuilder::new(dataset_name())
            .can_be_prefix()
            .must_be_fresh()
            .lifetime(Duration::from_secs(5))
            .build(),
    )
    .await
    .expect("send B's Interest");

    let got = drain(&b, Duration::from_secs(2)).await;
    assert!(
        got.iter().all(|d| !holds_secret(d)),
        "B received the operator's approval listing: {:?}",
        got.iter().map(|d| d.name.to_string()).collect::<Vec<_>>()
    );
    let refusal = got
        .iter()
        .find_map(|d| ControlResponse::decode(d.content().cloned()?).ok())
        .expect("B is answered its own refusal");
    assert_ne!(refusal.status_code, 200, "B's own answer is a refusal");

    let listing = listing.await.expect("operator task");
    assert!(listing.rows[0].request_id.contains(SECRET));
    env.stop().await;
}

/// §4.3 notifications: a `faces/notifications` subscriber still receives
/// face events, as the answer to its own Interest.
#[tokio::test]
async fn a_face_notification_subscriber_still_gets_face_events() {
    let (s_face, s) = InProcFace::new(S_FACE_ID, 64);
    let env = Env::new(vec![s_face], MgmtHandles::default()).await;
    let prefix: Name = "/localhost/nfd/faces/notifications".parse().unwrap();
    s.send(
        InterestBuilder::new(prefix.clone())
            .can_be_prefix()
            .must_be_fresh()
            .lifetime(Duration::from_secs(5))
            .build(),
    )
    .await
    .expect("send the notification Interest");
    // A face event: the operator's socket face comes up.
    let _operator = env.operator().await;

    let got = drain(&s, Duration::from_secs(2)).await;
    assert!(
        got.iter().any(|d| d.name.has_prefix(&prefix)),
        "the subscriber got no face event: {:?}",
        got.iter().map(|d| d.name.to_string()).collect::<Vec<_>>()
    );
    env.stop().await;
}

/// The later segments of a multi-segment dataset go only to the face the
/// dataset was answered to. B, not the operator, guesses the version (the
/// daemon's clock in milliseconds) and asks for segment 1 by exact name; it
/// must never get a held segment of the operator's listing.
#[tokio::test]
async fn another_face_cannot_fetch_a_later_segment_of_the_operators_dataset() {
    let (b_face, b) = InProcFace::new(B_FACE_ID, 256);
    let env = Env::new(
        vec![b_face],
        MgmtHandles {
            approval_handler: Some(Arc::new(SecretListing {
                delay: Duration::ZERO,
                rows: 200,
            })),
            ..MgmtHandles::default()
        },
    )
    .await;
    let operator = env.operator().await;
    let now_ms = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    };
    let before = now_ms();
    let listing = operator
        .ca_list_approvals(Duration::from_secs(5))
        .await
        .expect("the operator reads the whole listing");
    let after = now_ms();
    assert_eq!(listing.rows.len(), 200, "the operator reads every segment");

    let mut leaked = Vec::new();
    for version in before..=after {
        let name = dataset_name().append_version(version).append_segment(1);
        b.send(
            InterestBuilder::new(name)
                .lifetime(Duration::from_secs(1))
                .build(),
        )
        .await
        .expect("send B's segment Interest");
        for data in drain(&b, Duration::from_millis(30)).await {
            if holds_secret(&data) {
                leaked.push(data.name.to_string());
            }
        }
    }
    assert!(
        leaked.is_empty(),
        "another face fetched a held segment of the operator's dataset: {leaked:?}"
    );
    env.stop().await;
}

/// A management answer without an answer token is not sent: the handler
/// fails closed instead of answering every face whose Interest matches.
#[tokio::test]
async fn an_interest_without_an_answer_token_is_not_answered() {
    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .build()
        .await
        .expect("engine build");
    let cancel = CancellationToken::new();
    // A management face outside the engine: the test writes Interests into
    // it bare, as a send path that issued no token would.
    let (mgmt_face, mgmt) = InProcFace::new(FaceId(7700), 16);
    tokio::spawn(run_ndn_mgmt_handler(
        mgmt,
        engine.clone(),
        cancel.clone(),
        Arc::new(ndn_config::ForwarderConfig::default()),
        None,
        MgmtHandles::default(),
        NotificationStream::<FaceEvent>::new("/localhost/nfd/faces/notifications".parse().unwrap()),
        NotificationStream::<RibEvent>::new("/localhost/nfd/rib/notifications".parse().unwrap()),
        NotificationStream::<StrategyEvent>::new(
            "/localhost/nfd/strategy-choice/notifications"
                .parse()
                .unwrap(),
        ),
    ));

    let status: Name = "/localhost/nfd/status/general".parse().unwrap();
    mgmt_face
        .send_bytes(InterestBuilder::new(status).can_be_prefix().build())
        .await
        .expect("deliver the Interest");
    let answer: Option<Bytes> =
        tokio::time::timeout(Duration::from_millis(500), mgmt_face.recv_bytes())
            .await
            .ok()
            .and_then(Result::ok);
    assert!(
        answer.is_none(),
        "management answered an Interest that carried no answer token"
    );
    cancel.cancel();
    shutdown.shutdown().await;
    let _ = engine;
}

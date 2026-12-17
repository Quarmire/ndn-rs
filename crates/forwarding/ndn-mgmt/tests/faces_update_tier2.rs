//! Face-system Tier 2 §C — integration witnesses for the
//! `faces/update` typed-option seam.
//!
//! Two cases pin the named-field error taxonomy end-to-end:
//!
//! - `faces_update_returns_locked_on_management_face` — the
//!   management-face protection guard returns `423 LOCKED` with
//!   `field=management-face reason=management-face-protected`
//!   when called from a non-management face.
//! - `faces_update_refused_option_carries_named_field` — a
//!   `flags+mask` request that names an LP-only bit against a
//!   local-scope face (`PassthroughLinkService`) returns
//!   `503 SERVICE_UNAVAILABLE` with `field=flags:lp-reliability
//!   reason=transport-not-eligible`.  Asserts the first-refused
//!   option appears in the body (no silent partial application).
//!
//! These run through the in-process mgmt dispatcher exactly as the
//! `nfd/faces/update` Interest does on the wire — the round-trip is
//! `app_face → mgmt module → ControlResponse → app_face`.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_config::{ControlParameters, ControlResponse};
use ndn_engine::{EngineBuilder, EngineConfig};
use ndn_face_local::InProcFace;
use ndn_mgmt::{MgmtHandles, mount_management};
use ndn_packet::{Name, encode::InterestBuilder};
use ndn_transport::{
    BIT_ANSWER_TOKENS, BIT_CONGESTION_MARKING, BIT_LOCAL_FIELDS, BIT_LP_RELIABILITY, FaceId,
    FaceKind,
};
use tokio_util::sync::CancellationToken;

const APP_FACE_ID: FaceId = FaceId(7000);
const SECOND_FACE_ID: FaceId = FaceId(7001);
const MGMT_FACE_ID: FaceId = FaceId(7002);

struct TestEnv {
    _engine: ndn_engine::ForwarderEngine,
    _shutdown: ndn_engine::ShutdownHandle,
    app_handle: ndn_face_local::InProcHandle,
    cancel: CancellationToken,
}

async fn setup_with_extra<F>(register_extra: F) -> TestEnv
where
    F: FnOnce(&mut EngineBuilder),
{
    let (app_face, app_handle) = InProcFace::new(APP_FACE_ID, 64);
    let mut builder = EngineBuilder::new(EngineConfig::default()).face(app_face);
    register_extra(&mut builder);
    let (engine, shutdown) = builder.build().await.expect("engine build");

    let cancel = CancellationToken::new();
    let mgmt_handles = MgmtHandles {
        extra_modules: Vec::new(),
        face_provisioners: Vec::new(),
        control_surfaces: Vec::new(),
        events: Default::default(),
        security_is_ephemeral: true,
        command_validator: None,
        localhop_command_validator: None,
        require_signed_commands: false,
        command_replay_cache: None,
        command_response_signer: None,
        log_inspector: None,
        coding_handler: None,
        rate_limit_handler: None,
        compute_handler: None,
        webtransport_status_handler: None,
        ble_handler: None,
        approval_handler: None,
        invite_handler: None,
        trust_context_handler: None,
        runtime_policy: None,
    };
    let fut = mount_management(
        &engine,
        cancel.clone(),
        Arc::new(ndn_config::ForwarderConfig::default()),
        None,
        mgmt_handles,
    );
    tokio::spawn(fut);
    tokio::time::sleep(Duration::from_millis(50)).await;
    TestEnv {
        _engine: engine,
        _shutdown: shutdown,
        app_handle,
        cancel,
    }
}

fn build_mgmt_interest(module: &[u8], verb: &[u8], params: &ControlParameters) -> Bytes {
    let name = Name::root()
        .append(b"localhost")
        .append(b"nfd")
        .append(module)
        .append(verb);
    InterestBuilder::new(name)
        .can_be_prefix()
        .must_be_fresh()
        .lifetime(Duration::from_millis(4000))
        .app_parameters(params.encode().to_vec())
        .build()
}

async fn dispatch(env: &TestEnv, params: &ControlParameters) -> ControlResponse {
    let interest = build_mgmt_interest(b"faces", b"update", params);
    env.app_handle.send(interest).await.expect("send Interest");
    let data_wire = tokio::time::timeout(Duration::from_secs(2), env.app_handle.recv())
        .await
        .expect("response within 2s")
        .expect("response not None");
    let data = crate::support::mgmt_data(data_wire).expect("Data decode");
    let content = data.content().cloned().unwrap_or_default();
    ControlResponse::decode(content).expect("ControlResponse decode")
}

/// faces/update against the router's management face from a
/// non-management face returns `423 LOCKED` with the named-field
/// body the operator can grep.
#[tokio::test]
async fn faces_update_returns_locked_on_management_face() {
    let env = setup_with_extra(|builder| {
        let (mgmt_face, _mgmt_handle) =
            InProcFace::new_kind(MGMT_FACE_ID, 64, FaceKind::Management);
        builder.add_face(mgmt_face);
    })
    .await;

    let cp = ControlParameters {
        face_id: Some(MGMT_FACE_ID.0),
        flags: Some(BIT_LP_RELIABILITY),
        mask: Some(BIT_LP_RELIABILITY),
        ..Default::default()
    };
    let cr = dispatch(&env, &cp).await;

    assert_eq!(
        cr.status_code, 423,
        "management face guard must return 423 LOCKED; got {} {:?}",
        cr.status_code, cr.status_text,
    );
    assert!(
        cr.status_text.contains("field=management-face"),
        "named field absent from body: {:?}",
        cr.status_text,
    );
    assert!(
        cr.status_text.contains("reason=management-face-protected"),
        "named reason absent from body: {:?}",
        cr.status_text,
    );

    env.cancel.cancel();
}

/// A flags+mask request that names an LP-only bit against a
/// local-scope face (PassthroughLinkService) comes back as
/// `503 SERVICE_UNAVAILABLE` with `field=flags:lp-reliability` —
/// the first-refused option appears in the body, no silent partial
/// application.
#[tokio::test]
async fn faces_update_refused_option_carries_named_field() {
    let env = setup_with_extra(|builder| {
        let (second_face, _h) = InProcFace::new(SECOND_FACE_ID, 64);
        builder.add_face(second_face);
    })
    .await;

    let mask = BIT_LP_RELIABILITY | BIT_CONGESTION_MARKING;
    let cp = ControlParameters {
        face_id: Some(SECOND_FACE_ID.0),
        flags: Some(mask),
        mask: Some(mask),
        ..Default::default()
    };
    let cr = dispatch(&env, &cp).await;

    assert_eq!(
        cr.status_code, 503,
        "refused LP-only option on local face must be 503; got {} {:?}",
        cr.status_code, cr.status_text,
    );
    assert!(
        cr.status_text.contains("field=flags:lp-reliability"),
        "first-refused option must appear in body: {:?}",
        cr.status_text,
    );
    assert!(
        cr.status_text.contains("reason=transport-not-eligible"),
        "named reason absent from body: {:?}",
        cr.status_text,
    );

    env.cancel.cancel();
}

const TCP_FACE_ID: FaceId = FaceId(7003);

/// A TCP face to a loopback address, and the far end of its connection (keep
/// it alive: closing it removes the face).
async fn loopback_tcp_face(id: FaceId) -> (ndn_face::TcpFace, tokio::net::TcpStream) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (client, accepted) = tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
    let (stream, _) = accepted.unwrap();
    (ndn_face::tcp_face_from_stream(id, stream), client.unwrap())
}

/// LocalFields lets a face choose the next hop (NextHopFaceId), so only a
/// program face may enable it. A TCP face to a loopback address is reachable
/// by every user of the host: `faces/update` refuses with the named field
/// and reason, says what to do, and leaves the bit off.
#[tokio::test]
async fn faces_update_refuses_local_fields_on_a_non_program_face() {
    let (tcp_face, _peer) = loopback_tcp_face(TCP_FACE_ID).await;
    let env = setup_with_extra(|builder| {
        builder.add_face(tcp_face);
    })
    .await;

    let cp = ControlParameters {
        face_id: Some(TCP_FACE_ID.0),
        flags: Some(BIT_LOCAL_FIELDS),
        mask: Some(BIT_LOCAL_FIELDS),
        ..Default::default()
    };
    let cr = dispatch(&env, &cp).await;

    assert_eq!(
        cr.status_code, 403,
        "LocalFields on a non-program face must be refused; got {} {:?}",
        cr.status_code, cr.status_text,
    );
    assert!(
        cr.status_text
            .contains("field=flags:local-fields reason=not-a-program-face"),
        "named field and reason absent from body: {:?}",
        cr.status_text,
    );
    assert!(
        cr.status_text.contains("NextHopFaceId") && cr.status_text.contains("program_groups"),
        "the refusal must say why and what to do: {:?}",
        cr.status_text,
    );
    assert!(
        !env._engine
            .face_states()
            .get(&TCP_FACE_ID)
            .expect("face state")
            .local_fields_enabled(),
        "the refused LocalFields bit was set anyway",
    );

    env.cancel.cancel();
}

/// The refusal is about trust, not about every face: a program face (an
/// in-process app face) is not told it is "not a program face" (its
/// pass-through link service has no LocalFields feature, which is a
/// different refusal).
#[tokio::test]
async fn faces_update_local_fields_on_a_program_face_is_not_refused_for_trust() {
    let env = setup_with_extra(|_| {}).await;
    let on = ControlParameters {
        face_id: Some(APP_FACE_ID.0),
        flags: Some(BIT_LOCAL_FIELDS),
        mask: Some(BIT_LOCAL_FIELDS),
        ..Default::default()
    };
    let cr = dispatch(&env, &on).await;
    assert!(
        !cr.status_text.contains("not-a-program-face"),
        "a program face was refused as not a program face: {:?}",
        cr.status_text,
    );

    env.cancel.cancel();
}

/// ANSWER_TOKENS decides whether the forwarder delivers a face's private
/// answers at all, so only that face itself (or the operator's management
/// face) may change it: another face asking for it is refused with the
/// named field and reason, and the option stays as it was.
#[tokio::test]
async fn faces_update_refuses_answer_tokens_on_another_face() {
    let env = setup_with_extra(|builder| {
        let (second_face, _h) = InProcFace::new(SECOND_FACE_ID, 64);
        builder.add_face(second_face);
    })
    .await;
    let cp = ControlParameters {
        face_id: Some(SECOND_FACE_ID.0),
        flags: Some(0),
        mask: Some(BIT_ANSWER_TOKENS),
        ..Default::default()
    };
    let cr = dispatch(&env, &cp).await;
    assert_eq!(
        cr.status_code, 403,
        "ANSWER_TOKENS on another face must be refused; got {} {:?}",
        cr.status_code, cr.status_text,
    );
    assert!(
        cr.status_text
            .contains("field=flags:answer-tokens reason=not-the-requesting-face"),
        "named field and reason absent from body: {:?}",
        cr.status_text,
    );
    env.cancel.cancel();
}

/// A face may set ANSWER_TOKENS on itself.
#[tokio::test]
async fn faces_update_answer_tokens_on_the_requesting_face_is_not_refused() {
    let env = setup_with_extra(|_| {}).await;
    let cp = ControlParameters {
        face_id: Some(APP_FACE_ID.0),
        flags: Some(BIT_ANSWER_TOKENS),
        mask: Some(BIT_ANSWER_TOKENS),
        ..Default::default()
    };
    let cr = dispatch(&env, &cp).await;
    assert_eq!(cr.status_code, 200, "{:?}", cr.status_text);
    env.cancel.cancel();
}

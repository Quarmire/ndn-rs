//! The person-key grant in the NDNCERT SUCCESS answer (stage 1d rule 9).
//! Each test guards one invariant:
//!
//! - an admin or member joiner's verified delivery-key Data reaches the
//!   CA's [`GrantSource`], and the grant it returns rides in SUCCESS;
//! - a guest joiner's delivery key is ignored: no grant, no hook call;
//! - a delivery key signed by another key, whose KeyLocator names another
//!   key, or named outside the requested identity, is refused: the device
//!   joins without the key.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures::future::BoxFuture;
use ndn_cert::ca::{CaConfig, CaState, EncDelivery, GrantSource};
use ndn_cert::challenge::ChallengeHandler;
use ndn_cert::client::EnrollmentSession;
use ndn_cert::roles::Role;
use ndn_cert::{HierarchicalPolicy, NopChallenge};
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Name, SignatureType};
use ndn_security::{Ed25519Signer, SecurityManager, Signer, wrap_x25519};
use parking_lot::Mutex;

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

/// What the grant source was given: subject key, role, delivery key name,
/// delivery public key.
type Seen = (Name, Role, Name, [u8; 32]);

/// Answers every delivery with `grant`, recording what it was given.
struct FakeGrants {
    grant: Bytes,
    seen: Mutex<Vec<Seen>>,
    approved: Mutex<Vec<(Name, Role)>>,
}

impl FakeGrants {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            grant: grant_wire(),
            seen: Mutex::new(Vec::new()),
            approved: Mutex::new(Vec::new()),
        })
    }
}

impl GrantSource for FakeGrants {
    fn grant_at_success<'a>(&'a self, delivery: &'a EncDelivery) -> BoxFuture<'a, Option<Bytes>> {
        self.seen.lock().push((
            delivery.subject_key.clone(),
            delivery.role,
            (*delivery.data.name).clone(),
            delivery.public,
        ));
        Box::pin(async move { Some(self.grant.clone()) })
    }

    fn device_approved<'a>(&'a self, subject_key: &'a Name, role: Role) -> BoxFuture<'a, ()> {
        self.approved.lock().push((subject_key.clone(), role));
        Box::pin(async {})
    }
}

fn make_ca(grants: Arc<FakeGrants>) -> Arc<CaState> {
    let mgr = Arc::new(SecurityManager::new());
    let ca_key_name = n("/home/bob/CA/KEY/k1");
    mgr.generate_ed25519(ca_key_name.clone()).unwrap();
    let ca_pubkey = mgr
        .get_signer_sync(&ca_key_name)
        .unwrap()
        .public_key()
        .unwrap();
    let ca_cert = mgr
        .issue_self_signed(&ca_key_name, ca_pubkey, 365 * 24 * 3600 * 1_000)
        .unwrap();
    mgr.add_trust_anchor(ca_cert);
    let challenges: Vec<Box<dyn ChallengeHandler>> = vec![Box::new(NopChallenge)];
    let config = CaConfig::new(
        n("/home/bob/CA"),
        "grant test CA".into(),
        Duration::from_secs(86_400),
        Duration::from_secs(7 * 86_400),
        challenges,
        Box::new(HierarchicalPolicy),
    )
    .with_signing_key(ca_key_name);
    let state = CaState::new(config, mgr);
    state.set_grant_source(grants);
    Arc::new(state)
}

/// A delivery-key Data `name` carrying the X25519 SPKI of `public`, signed
/// by `signer`.
fn delivery(name: &Name, public: [u8; 32], signer: &Ed25519Signer) -> Bytes {
    DataBuilder::new(name.clone(), &wrap_x25519(&public)).sign_sync(
        SignatureType::SignatureEd25519,
        Some(signer.key_name()),
        |region| signer.sign_sync(region).unwrap(),
    )
}

/// NEW (with `enc_delivery`) → CHALLENGE for `identity`'s key of seed 7;
/// the completed session.
async fn enroll(ca: &CaState, identity: &str, enc_delivery: Option<Bytes>) -> EnrollmentSession {
    let key_name = n(&format!("{identity}/KEY/k1"));
    let signer = Arc::new(Ed25519Signer::from_seed(&[7; 32], key_name.clone()));
    let mut session = EnrollmentSession::new(key_name, signer, 86_400);
    if let Some(delivery) = enc_delivery {
        session.set_enc_delivery(delivery);
    }
    let new_body = session.new_request_body().await.unwrap();
    let new_resp = ca.handle_new(&new_body).await.unwrap();
    session.handle_new_response(&new_resp).unwrap();
    let body = session
        .challenge_request_body("nop", serde_json::Map::new())
        .unwrap();
    let request_id = session.request_id().unwrap().to_string();
    let resp = ca.handle_challenge(&request_id, &body).await.unwrap();
    session.handle_challenge_response(&resp).unwrap();
    assert!(session.is_complete(), "{identity} is issued either way");
    session
}

fn grant_wire() -> Bytes {
    DataBuilder::new(n("/home/bob/32=enc/32=grant/0011223344556677/r"), b"g").build()
}

#[tokio::test]
async fn success_carries_the_grant_for_a_member_only() {
    let grants = FakeGrants::new();
    let ca = make_ca(grants.clone());
    let public = [9u8; 32];

    // A member's delivery key, signed by its device key: verified, granted.
    let member = n("/home/bob/member/phone");
    let member_key = Ed25519Signer::from_seed(&[7; 32], member.clone().append("KEY").append("k1"));
    let name = n("/home/bob/member/phone/32=enc/abcd");
    let session = enroll(
        &ca,
        "/home/bob/member/phone",
        Some(delivery(&name, public, &member_key)),
    )
    .await;
    assert_eq!(session.enc_grant(), Some(&grant_wire()));
    assert_eq!(
        grants.seen.lock().clone(),
        vec![(member_key.key_name().clone(), Role::Member, name, public)]
    );

    // A guest's is ignored.
    let guest = n("/home/bob/guest/tv");
    let guest_key = Ed25519Signer::from_seed(&[7; 32], guest.clone().append("KEY").append("k1"));
    let name = n("/home/bob/guest/tv/32=enc/abcd");
    let session = enroll(
        &ca,
        "/home/bob/guest/tv",
        Some(delivery(&name, public, &guest_key)),
    )
    .await;
    assert_eq!(session.enc_grant(), None);
    assert_eq!(grants.seen.lock().len(), 1);

    // No delivery: no grant.
    let session = enroll(&ca, "/home/bob/admin/desk", None).await;
    assert_eq!(session.enc_grant(), None);
    assert_eq!(grants.seen.lock().len(), 1);
}

#[tokio::test]
async fn a_delivery_key_not_bound_to_the_requester_is_refused() {
    let grants = FakeGrants::new();
    let ca = make_ca(grants.clone());
    let public = [9u8; 32];

    // Signed by another key.
    let laptop = n("/home/bob/member/laptop");
    let other = Ed25519Signer::from_seed(&[8; 32], laptop.clone().append("KEY").append("k1"));
    let name = n("/home/bob/member/laptop/32=enc/abcd");
    let session = enroll(
        &ca,
        "/home/bob/member/laptop",
        Some(delivery(&name, public, &other)),
    )
    .await;
    assert_eq!(session.enc_grant(), None);

    // Named under another identity.
    let tablet = n("/home/bob/member/tablet");
    let own = Ed25519Signer::from_seed(&[7; 32], tablet.clone().append("KEY").append("k1"));
    let elsewhere = n("/home/bob/member/laptop/32=enc/abcd");
    let session = enroll(
        &ca,
        "/home/bob/member/tablet",
        Some(delivery(&elsewhere, public, &own)),
    )
    .await;
    assert_eq!(session.enc_grant(), None);

    // Not an X25519 SPKI.
    let pad = n("/home/bob/admin/pad");
    let own = Ed25519Signer::from_seed(&[7; 32], pad.clone().append("KEY").append("k1"));
    let name = n("/home/bob/admin/pad/32=enc/abcd");
    let not_x25519 = DataBuilder::new(name, &[1u8; 32]).sign_sync(
        SignatureType::SignatureEd25519,
        Some(own.key_name()),
        |region| own.sign_sync(region).unwrap(),
    );
    let session = enroll(&ca, "/home/bob/admin/pad", Some(not_x25519)).await;
    assert_eq!(session.enc_grant(), None);

    // Signed by the requested key, but its KeyLocator names another device
    // (a revoked member would then pass as that device in the directory).
    let foreign = Ed25519Signer::from_seed(&[7; 32], n("/home/bob/member/ghost/KEY/k1"));
    let name = n("/home/bob/member/watch/32=enc/abcd");
    let session = enroll(
        &ca,
        "/home/bob/member/watch",
        Some(delivery(&name, public, &foreign)),
    )
    .await;
    assert_eq!(session.enc_grant(), None);

    assert!(grants.seen.lock().is_empty());
}

/// Routes the driver's Interests straight into a `CaState`.
struct CaWire(Arc<CaState>);

impl ndn_cert::CaExchange for CaWire {
    async fn express(
        &mut self,
        interest_wire: Bytes,
    ) -> Result<ndn_packet::Data, ndn_cert::CertError> {
        let proto = ndn_cert::CertError::Transport;
        let interest = ndn_packet::Interest::decode(interest_wire)
            .map_err(|e| proto(format!("decode: {e:?}")))?;
        let comps = interest.name.components();
        let verb = |v: &[u8]| comps.iter().position(|c| c.value.as_ref() == v);
        let params = || interest.app_parameters().cloned().unwrap_or_default();
        let body = if verb(b"NEW").is_some() {
            self.0.handle_new(&params()).await?
        } else if let Some(i) = verb(b"CHALLENGE") {
            let rid: String = comps[i + 1]
                .value
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            self.0.handle_challenge(&rid, &params()).await?
        } else {
            return Err(proto(format!("unexpected {}", interest.name)));
        };
        let reply = DataBuilder::new(interest.name.as_ref().clone(), &body).sign_digest_sha256();
        ndn_packet::Data::decode(reply).map_err(|e| proto(format!("{e:?}")))
    }
}

/// The drivers carry the delivery key in NEW and return the SUCCESS grant
/// (stage 1d rule 9): one round of `one_challenge_round`, the path the
/// approval poll takes, and `run_session`, the invite path's.
#[tokio::test]
async fn the_drivers_send_the_delivery_key_and_return_the_grant() {
    let grants = FakeGrants::new();
    let ca = make_ca(grants.clone());
    let key = n("/home/bob/member/phone/KEY/k1");
    let signer = Arc::new(Ed25519Signer::from_seed(&[7; 32], key.clone()));
    let name = n("/home/bob/member/phone/32=enc/abcd");
    let wire = delivery(&name, [9; 32], &signer);

    let mut exchange = CaWire(Arc::clone(&ca));
    let issued = ndn_cert::client::one_challenge_round(
        &mut exchange,
        &n("/home/bob/CA"),
        signer.clone(),
        86_400,
        "nop",
        serde_json::Map::new(),
        Some(wire.clone()),
    )
    .await
    .unwrap();
    match issued {
        ndn_cert::client::ChallengeExchange::Issued { enc_grant, .. } => {
            assert_eq!(enc_grant, Some(grant_wire()));
        }
        other => panic!("not issued: {other:?}"),
    }

    let mut params = Some(serde_json::Map::new());
    let session = ndn_cert::client::run_session(
        &mut exchange,
        &n("/home/bob/CA"),
        signer,
        86_400,
        "nop",
        |_| std::future::ready(Ok(params.take())),
        Some(wire),
    )
    .await
    .unwrap();
    assert_eq!(session.enc_grant(), Some(&grant_wire()));
    assert_eq!(grants.seen.lock().len(), 2);
}

/// `GrantSource::device_approved` fires ONLY when a `device-approval` challenge succeeds for an
/// admin or member with NO `ENC_DELIVERY`: never for non-approval issuance (e.g. renewal/nop),
/// never for guest or node roles, and never when `ENC_DELIVERY` was supplied.
#[tokio::test]
async fn device_approved_fires_only_for_approved_admin_or_member_without_delivery() {
    use ndn_cert::DeviceApprovalChallenge;
    use ndn_cert::approval::{ApprovalStore, DEVICE_APPROVAL, Decision, REQUEST_PARAM};

    let grants = FakeGrants::new();
    let approvals = ApprovalStore::new(
        n("/home/bob/CA"),
        Some(n("/home/bob")),
        Duration::from_secs(3600),
    );

    let mgr = Arc::new(SecurityManager::new());
    let ca_key_name = n("/home/bob/CA/KEY/k1");
    mgr.generate_ed25519(ca_key_name.clone()).unwrap();
    let ca_pubkey = mgr
        .get_signer_sync(&ca_key_name)
        .unwrap()
        .public_key()
        .unwrap();
    let ca_cert = mgr
        .issue_self_signed(&ca_key_name, ca_pubkey, 365 * 24 * 3600 * 1_000)
        .unwrap();
    mgr.add_trust_anchor(ca_cert);
    let challenges: Vec<Box<dyn ChallengeHandler>> = vec![
        Box::new(NopChallenge),
        Box::new(DeviceApprovalChallenge::new(approvals.clone())),
    ];
    let config = CaConfig::new(
        n("/home/bob/CA"),
        "grant test CA".into(),
        Duration::from_secs(86_400),
        Duration::from_secs(7 * 86_400),
        challenges,
        Box::new(HierarchicalPolicy),
    )
    .with_signing_key(ca_key_name);
    let ca = CaState::new(config, mgr);
    ca.set_grant_source(grants.clone());

    // 1. Non-`device-approval` issuance with no `ENC_DELIVERY` (same shape as a renewal):
    // neither `grant_at_success` nor `device_approved` fires.
    let _ = enroll(&ca, "/home/bob/member/renewed", None).await;
    let _ = enroll(&ca, "/home/bob/admin/renewed", None).await;
    assert!(grants.seen.lock().is_empty());
    assert!(grants.approved.lock().is_empty());

    // Helper: run a `device-approval` request through approval and completion.
    let approve_flow = |identity: &str, seed: u8, enc_delivery: Option<Bytes>| {
        let ca = &ca;
        let approvals = &approvals;
        let identity = identity.to_string();
        async move {
            let key_name = n(&format!("{identity}/KEY/k1"));
            let signer = Arc::new(Ed25519Signer::from_seed(&[seed; 32], key_name.clone()));
            let mut session = EnrollmentSession::new(key_name.clone(), signer, 86_400);
            if let Some(d) = enc_delivery {
                session.set_enc_delivery(d);
            }
            let new_body = session.new_request_body().await.unwrap();
            let new_resp = ca.handle_new(&new_body).await.unwrap();
            session.handle_new_response(&new_resp).unwrap();
            let req_id = session.request_id().unwrap().to_string();
            let body = session
                .challenge_request_body(DEVICE_APPROVAL, serde_json::Map::new())
                .unwrap();
            let resp = ca.handle_challenge(&req_id, &body).await.unwrap();
            session.handle_challenge_response(&resp).unwrap();
            let approval_id = session
                .challenge_parameters()
                .get(REQUEST_PARAM)
                .and_then(|v| v.as_str())
                .unwrap()
                .to_string();
            approvals
                .decide_locally(&approval_id, Decision::Approve, "her")
                .unwrap();
            let mut params = serde_json::Map::new();
            params.insert(
                REQUEST_PARAM.to_string(),
                serde_json::Value::String(approval_id),
            );
            let body = session
                .challenge_request_body(DEVICE_APPROVAL, params)
                .unwrap();
            let resp = ca.handle_challenge(&req_id, &body).await.unwrap();
            session.handle_challenge_response(&resp).unwrap();
            assert!(session.is_complete(), "{identity} must issue");
            key_name
        }
    };

    // 2. Approved Member & Admin with NO `ENC_DELIVERY` -> `device_approved` fires.
    let member_key = approve_flow("/home/bob/member/phone", 11, None).await;
    let admin_key = approve_flow("/home/bob/admin/laptop", 12, None).await;
    // 3. Approved Guest & Node with NO `ENC_DELIVERY` -> `device_approved` does NOT fire.
    let _ = approve_flow("/home/bob/guest/tv", 13, None).await;
    let _ = approve_flow("/home/bob/node/hub", 14, None).await;
    assert_eq!(
        grants.approved.lock().clone(),
        vec![(member_key, Role::Member), (admin_key, Role::Admin)]
    );
    assert!(grants.seen.lock().is_empty());

    // 4. Approved Member WITH `ENC_DELIVERY` -> `grant_at_success` fires, NOT `device_approved`.
    let with_del_key = n("/home/bob/member/tablet/KEY/k1");
    let signer = Ed25519Signer::from_seed(&[15; 32], with_del_key.clone());
    let del_name = n("/home/bob/member/tablet/32=enc/abcd");
    let _ = approve_flow(
        "/home/bob/member/tablet",
        15,
        Some(delivery(&del_name, [5; 32], &signer)),
    )
    .await;
    assert_eq!(grants.seen.lock().len(), 1);
    assert_eq!(grants.approved.lock().len(), 2);
}

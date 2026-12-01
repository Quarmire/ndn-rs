//! Invariant: the NDNCERT sessions a CA holds are bounded. NEW requests past
//! [`MAX_PENDING_SESSIONS`] are refused `ca-busy` (nothing more is held), so a
//! flood of NEW requests costs bounded memory.

use std::sync::Arc;
use std::time::Duration;

use ndn_cert::ca::{CaConfig, CaState, MAX_PENDING_SESSIONS};
use ndn_cert::challenge::ChallengeHandler;
use ndn_cert::client::EnrollmentSession;
use ndn_cert::{CertError, HierarchicalPolicy, NopChallenge};
use ndn_packet::Name;
use ndn_security::{Ed25519Signer, SecurityManager};

fn make_ca() -> Arc<CaState> {
    let mgr = Arc::new(SecurityManager::new());
    let ca_key_name: Name = "/registry/CA/KEY/k1/self/v=1".parse().unwrap();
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
        "/registry/CA".parse().unwrap(),
        "session cap test CA".into(),
        Duration::from_secs(86_400),
        Duration::from_secs(7 * 86_400),
        challenges,
        Box::new(HierarchicalPolicy),
    );
    Arc::new(CaState::new(config, mgr))
}

#[tokio::test]
async fn new_requests_past_the_session_cap_are_refused_busy() {
    let ca = make_ca();
    let key_name: Name = "/registry/device/KEY/k1".parse().unwrap();
    let signer = Arc::new(Ed25519Signer::from_seed(&[0xCD; 32], key_name.clone()));
    let mut session = EnrollmentSession::new(key_name, signer, 86_400);
    let body = session.new_request_body().await.unwrap();
    for _ in 0..MAX_PENDING_SESSIONS {
        ca.handle_new(&body).await.expect("a session under the cap");
    }
    match ca.handle_new(&body).await {
        Err(CertError::PolicyDenied(reason)) => {
            assert!(reason.starts_with("ca-busy: "), "{reason}")
        }
        other => panic!("the session past the cap must be refused ca-busy: {other:?}"),
    }
}

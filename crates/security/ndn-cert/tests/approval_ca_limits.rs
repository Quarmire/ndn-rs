//! The CA side of enrollment by approval resists unauthenticated requesters:
//! an unsigned decision learns nothing about a request, one key name holds
//! one pending request, pending requests are capped, and a request the CA
//! could not save does not spend its one-time invite.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use ndn_cert::approval::{MAX_PENDING_PER_PREFIX, MAX_UNINVITED_PENDING, decision_name};
use ndn_cert::roles::Role;
use ndn_cert::{
    ApprovalRecord, ApprovalStore, CaSnapshot, CaStore, CertError, ChallengeHandler,
    ChallengeOutcome, ChallengeState, Decision, DeviceApprovalChallenge, RefusalKind, TokenStore,
};
use ndn_packet::Name;
use ndn_packet::encode::DataBuilder;
use ndn_security::Keyring;

const TTL: Duration = Duration::from_secs(3600);

fn ns() -> Name {
    "/home/bob".parse().unwrap()
}

fn state(key: &str, public_key: &[u8]) -> ChallengeState {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public_key);
    ChallengeState {
        challenge_type: ndn_cert::approval::DEVICE_APPROVAL.to_string(),
        data: serde_json::json!({ "key": key, "public_key": b64 }),
    }
}

async fn ask(
    ch: &DeviceApprovalChallenge,
    key: &str,
    public_key: &[u8],
    params: serde_json::Map<String, serde_json::Value>,
) -> ChallengeOutcome {
    ch.verify(&state(key, public_key), &params).await.unwrap()
}

/// The request id of a pending outcome; panics otherwise.
fn pending_id(outcome: &ChallengeOutcome) -> String {
    match outcome {
        ChallengeOutcome::Pending { next_state, .. } => {
            next_state.data["request"].as_str().unwrap().to_owned()
        }
        other => panic!("expected a pending request: {other:?}"),
    }
}

fn denied(outcome: ChallengeOutcome) -> String {
    match outcome {
        ChallengeOutcome::Denied(why) => why,
        other => panic!("expected a refusal: {other:?}"),
    }
}

#[tokio::test]
async fn unsigned_decision_reveals_no_code() {
    let store = ApprovalStore::new(ns(), Some(ns()), TTL);
    let ch = DeviceApprovalChallenge::new(store.clone());
    let id = pending_id(&ask(&ch, "/home/bob/node/vps/KEY/k", b"pk", Default::default()).await);
    let record = store.get(&id).unwrap();
    let name = decision_name(&record, &Decision::Approve).unwrap();
    let wire = DataBuilder::new(name, b"not the code").sign_digest_sha256();

    let refusal = store
        .apply_signed(&wire, &Arc::new(Keyring::new()), &[], |_| false)
        .await
        .unwrap_err();
    assert_eq!(refusal.kind, RefusalKind::Unauthorized, "{refusal:?}");
    assert!(!refusal.reason.contains(&record.code), "{}", refusal.reason);
    assert!(store.get(&id).unwrap().is_pending());
}

#[tokio::test]
async fn second_pending_request_for_key_is_refused() {
    let store = ApprovalStore::new(ns(), Some(ns()), TTL);
    let ch = DeviceApprovalChallenge::new(store.clone());
    let key = "/home/bob/node/vps/KEY/k";
    let id = pending_id(&ask(&ch, key, b"victim", Default::default()).await);

    let why = denied(ask(&ch, key, b"attacker", Default::default()).await);
    assert!(why.contains(&id), "{why}");
    assert_eq!(store.pending().len(), 1);
    // The first requester still resumes its own request.
    assert_eq!(
        pending_id(&ask(&ch, key, b"victim", Default::default()).await),
        id
    );
}

/// Requests that redeemed no invite are capped per prefix and in all (at
/// a share of the CA's pending budget, the rest kept for invited ones).
/// Prefixes are the requester's choice only at a CA without a namespace.
#[tokio::test]
async fn uninvited_requests_are_capped() {
    let store = ApprovalStore::new(ns(), None, TTL);
    let ch = DeviceApprovalChallenge::new(store.clone());
    let mut opened = 0;
    let mut group = 0;
    while opened < MAX_UNINVITED_PENDING {
        for d in 0..MAX_PENDING_PER_PREFIX.min(MAX_UNINVITED_PENDING - opened) {
            let key = format!("/home/bob/g{group}/d{d}/KEY/k");
            pending_id(&ask(&ch, &key, key.as_bytes(), Default::default()).await);
            opened += 1;
        }
        if group == 0 {
            let key = format!("/home/bob/g0/d{MAX_PENDING_PER_PREFIX}/KEY/k");
            denied(ask(&ch, &key, key.as_bytes(), Default::default()).await);
            assert_eq!(store.pending().len(), opened);
        }
        group += 1;
    }
    let key = format!("/home/bob/g{group}/d0/KEY/k");
    denied(ask(&ch, &key, key.as_bytes(), Default::default()).await);
    assert_eq!(store.pending().len(), MAX_UNINVITED_PENDING);
}

/// Loads no records and fails every write.
struct FailingStore;

impl CaStore for FailingStore {
    fn load(&self) -> Result<CaSnapshot, CertError> {
        Ok(CaSnapshot::default())
    }
    fn record_issued(&self, _: &str, _: &[u8]) -> Result<(), CertError> {
        Err(CertError::Storage("disk full".into()))
    }
    fn record_revoked(&self, _: &str) -> Result<(), CertError> {
        Err(CertError::Storage("disk full".into()))
    }
    fn approval_records(&self) -> Result<Vec<ApprovalRecord>, CertError> {
        Ok(Vec::new())
    }
}

#[tokio::test]
async fn failed_save_keeps_invite() {
    let tokens = TokenStore::new();
    tokens.add("invite-token").unwrap();
    let mut params = serde_json::Map::new();
    params.insert("token".into(), "invite-token".into());
    let key = "/home/bob/node/vps/KEY/k";

    let failing = ApprovalStore::with_store(ns(), Some(ns()), TTL, Arc::new(FailingStore)).unwrap();
    let ch = DeviceApprovalChallenge::new(failing.clone()).requiring_invite(
        ns(),
        vec![Role::Node],
        tokens.clone(),
    );
    denied(ask(&ch, key, b"pk", params.clone()).await);
    assert!(failing.pending().is_empty());
    assert!(
        tokens.is_live("invite-token"),
        "the failed request spent the invite"
    );

    // Once storage works the same invite opens the request, and only then is spent.
    let working = ApprovalStore::new(ns(), Some(ns()), TTL);
    let ch = DeviceApprovalChallenge::new(working.clone()).requiring_invite(
        ns(),
        vec![Role::Node],
        tokens.clone(),
    );
    let id = pending_id(&ask(&ch, key, b"pk", params).await);
    assert!(working.get(&id).unwrap().invite_id.is_some());
    assert!(!tokens.is_live("invite-token"));
}

fn token_params(token: &str) -> serde_json::Map<String, serde_json::Value> {
    let mut params = serde_json::Map::new();
    params.insert("token".into(), token.into());
    params
}

/// A member invite opens a member request only: asked for an admin key it
/// is refused as out of scope, nothing is pending and the invite is not
/// spent.
#[tokio::test]
async fn an_invite_opens_a_request_only_under_its_own_role() {
    let tokens = TokenStore::new();
    tokens
        .add_scoped(
            "member-invite",
            None,
            Some("/home/bob/member".parse().unwrap()),
        )
        .unwrap();
    let store = ApprovalStore::new(ns(), Some(ns()), TTL);
    let ch = DeviceApprovalChallenge::new(store.clone()).requiring_invite(
        ns(),
        vec![Role::Admin, Role::Node, Role::Member],
        tokens.clone(),
    );
    let why = denied(
        ask(
            &ch,
            "/home/bob/admin/x/KEY/k",
            b"pk",
            token_params("member-invite"),
        )
        .await,
    );
    assert!(why.starts_with("invite-out-of-scope"), "{why}");
    assert!(store.pending().is_empty());
    assert!(tokens.is_live("member-invite"));
    pending_id(
        &ask(
            &ch,
            "/home/bob/member/phone/KEY/k",
            b"pk",
            token_params("member-invite"),
        )
        .await,
    );
    assert!(!tokens.is_live("member-invite"));
}

/// Approval records in memory, which outlive an [`ApprovalStore`]; saving and removing them can
/// be made to fail.
#[derive(Default)]
struct Shelf {
    records: Mutex<HashMap<String, ApprovalRecord>>,
    full: AtomicBool,
    keeps_removed: AtomicBool,
}

impl CaStore for Shelf {
    fn load(&self) -> Result<CaSnapshot, CertError> {
        Ok(CaSnapshot::default())
    }
    fn record_issued(&self, _: &str, _: &[u8]) -> Result<(), CertError> {
        Ok(())
    }
    fn record_revoked(&self, _: &str) -> Result<(), CertError> {
        Ok(())
    }
    fn approval_records(&self) -> Result<Vec<ApprovalRecord>, CertError> {
        Ok(self.records.lock().unwrap().values().cloned().collect())
    }
    fn record_approval(&self, record: &ApprovalRecord) -> Result<(), CertError> {
        if self.full.load(Ordering::Relaxed) {
            return Err(CertError::Storage("disk full".into()));
        }
        let id = record.request_id.clone();
        self.records.lock().unwrap().insert(id, record.clone());
        Ok(())
    }
    fn remove_approval(&self, id: &str) -> Result<(), CertError> {
        if self.keeps_removed.load(Ordering::Relaxed) {
            return Err(CertError::Storage("the CA stopped here".into()));
        }
        self.records.lock().unwrap().remove(id);
        Ok(())
    }
}

/// A CA over `shelf` whose members need one of `tokens`.
fn member_ca(shelf: &Arc<Shelf>, tokens: &TokenStore) -> (ApprovalStore, DeviceApprovalChallenge) {
    let shelf = Arc::clone(shelf) as Arc<dyn CaStore>;
    let store = ApprovalStore::with_store(ns(), Some(ns()), TTL, shelf).unwrap();
    let ch = DeviceApprovalChallenge::new(store.clone()).requiring_invite(
        ns(),
        vec![Role::Member, Role::Node],
        tokens.clone(),
    );
    (store, ch)
}

fn invite_for(tokens: &TokenStore, token: &str, role: &str) {
    let scope = format!("/home/bob/{role}").parse().unwrap();
    tokens.add_scoped(token, None, Some(scope)).unwrap();
}

fn deny(store: &ApprovalStore, id: &str) {
    let no = Decision::Deny {
        reason: "not mine".into(),
    };
    store.decide_locally(id, no, "test").unwrap();
}

const PHONE: &str = "/home/bob/member/phone/KEY/k";

/// A denied key asks again with a live invite, one request per invite; without one the "no"
/// stands, in the same words whatever was wrong with the invite.
#[tokio::test]
async fn a_no_gives_way_to_a_live_invite_only() {
    let tokens = TokenStore::new();
    for token in ["first", "second", "withdrawn"] {
        invite_for(&tokens, token, "member");
    }
    invite_for(&tokens, "for-a-node", "node");
    let withdrawn = tokens.get("withdrawn").unwrap().id;
    tokens.withdraw(&withdrawn).unwrap();
    let (store, ch) = member_ca(&Arc::default(), &tokens);
    let old = pending_id(&ask(&ch, PHONE, b"pk", token_params("first")).await);
    deny(&store, &old);

    let no = denied(ask(&ch, PHONE, b"pk", Default::default()).await);
    assert!(no.contains("not mine"), "{no}");
    for token in ["first", "withdrawn", "unknown", "for-a-node"] {
        let again = denied(ask(&ch, PHONE, b"pk", token_params(token)).await);
        assert_eq!(again, no, "with the invite {token:?}");
    }
    let mut resumed = token_params("second");
    resumed.insert("request".into(), old.clone().into());
    assert_eq!(denied(ask(&ch, PHONE, b"pk", resumed).await), no);
    assert!(tokens.is_live("for-a-node") && tokens.is_live("second"));
    assert_eq!(store.records().len(), 1);

    let new = pending_id(&ask(&ch, PHONE, b"pk", token_params("second")).await);
    assert_ne!(new, old);
    assert!(!tokens.is_live("second"));
    let kept: Vec<_> = store.records().into_iter().map(|r| r.request_id).collect();
    assert_eq!(kept, [new.as_str()], "the old request is gone");
    assert_eq!(
        pending_id(&ask(&ch, PHONE, b"pk", token_params("second")).await),
        new
    );
    deny(&store, &new);
    denied(ask(&ch, PHONE, b"pk", token_params("second")).await);
    assert!(store.pending().is_empty(), "one invite, one request");
}

/// What the CA hands the challenge when the CHALLENGE was signed by the request key.
fn proven(token: &str) -> serde_json::Map<String, serde_json::Value> {
    let mut params = token_params(token);
    params.insert(ndn_cert::approval::KEY_PROVEN_PARAM.into(), true.into());
    params
}

/// A second live invite, from who holds the key, opens a request of its own for a key whose
/// first one still waits: with its invite and other digits, and approving the first one's id
/// approves nothing. Without a live one, or the key, the waiting request is the answer, also to
/// an answer lost.
#[tokio::test]
async fn a_second_live_invite_replaces_the_waiting_request() {
    let tokens = TokenStore::new();
    for token in ["first", "second"] {
        invite_for(&tokens, token, "member");
    }
    invite_for(&tokens, "for-a-node", "node");
    let shelf: Arc<Shelf> = Arc::default();
    let (store, ch) = member_ca(&shelf, &tokens);
    let old = pending_id(&ask(&ch, PHONE, b"pk", token_params("first")).await);
    let before = store.get(&old).unwrap();
    for token in ["first", "unknown", "for-a-node"] {
        let again = pending_id(&ask(&ch, PHONE, b"pk", proven(token)).await);
        assert_eq!(again, old, "with the invite {token:?}");
    }
    let stranger = pending_id(&ask(&ch, PHONE, b"pk", token_params("second")).await);
    assert_eq!(stranger, old, "without the key");
    assert!(tokens.is_live("second"));
    assert!(tokens.is_live("for-a-node"));
    let mut resumed = proven("second");
    resumed.insert("request".into(), old.clone().into());
    assert_eq!(pending_id(&ask(&ch, PHONE, b"pk", resumed).await), old);
    assert!(tokens.is_live("second"));

    // Not saved, the first one stays, and the invite too.
    shelf.full.store(true, Ordering::Relaxed);
    denied(ask(&ch, PHONE, b"pk", proven("second")).await);
    shelf.full.store(false, Ordering::Relaxed);
    assert!(store.get(&old).unwrap().is_pending() && tokens.is_live("second"));

    let new = pending_id(&ask(&ch, PHONE, b"pk", proven("second")).await);
    assert!(!tokens.is_live("second"));
    let kept = store.records();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].request_id, new);
    assert_ne!(kept[0].invite_id, before.invite_id);
    assert_eq!(kept[0].invite_id, Some(tokens.get("second").unwrap().id));
    let refused = store.decide_locally(&old, Decision::Approve, "test");
    assert_eq!(refused.unwrap_err().kind, RefusalKind::NotFound);
    assert!(store.get(&new).unwrap().is_pending());
    let again = pending_id(&ask(&ch, PHONE, b"pk", proven("second")).await);
    assert_eq!(again, new, "a repeat of what was answered");

    // An approved one stays whatever comes.
    store
        .decide_locally(&new, Decision::Approve, "test")
        .unwrap();
    invite_for(&tokens, "third", "member");
    let approved = ask(&ch, PHONE, b"pk", proven("third")).await;
    assert!(matches!(approved, ChallengeOutcome::Approved { .. }));
    assert!(tokens.is_live("third"));
}

/// A waiting request whose removal failed on the disk isn't back after a restart, not even once
/// the one that replaced it was denied: nobody approves by its digits.
#[tokio::test]
async fn a_replaced_request_is_not_back_after_a_restart() {
    let tokens = TokenStore::new();
    for token in ["first", "second"] {
        invite_for(&tokens, token, "member");
    }
    let shelf: Arc<Shelf> = Arc::default();
    let (store, ch) = member_ca(&shelf, &tokens);
    let old = pending_id(&ask(&ch, PHONE, b"pk", proven("first")).await);
    let earlier = |r: &mut ApprovalRecord| r.created_secs -= 5;
    (shelf.records.lock().unwrap().get_mut(&old)).map(earlier);
    shelf.keeps_removed.store(true, Ordering::Relaxed);
    let new = pending_id(&ask(&ch, PHONE, b"pk", proven("second")).await);
    shelf.keeps_removed.store(false, Ordering::Relaxed);
    deny(&store, &new);

    let (store, ch) = member_ca(&shelf, &tokens);
    assert!(store.get(&old).is_none() && store.pending().is_empty());
    let why = denied(ask(&ch, PHONE, b"pk", Default::default()).await);
    assert!(why.contains(&new), "{why}");
}

/// The "no" goes only once the new request is saved. A CA that stopped between the two keeps
/// the new one.
#[tokio::test]
async fn a_no_goes_once_the_new_request_is_saved() {
    let tokens = TokenStore::new();
    let shelf: Arc<Shelf> = Arc::default();
    let (store, ch) = member_ca(&shelf, &tokens);
    // Several keys, for the two records of a key are found in any order.
    let phones: Vec<String> = (0..8)
        .map(|d| format!("/home/bob/member/phone{d}/KEY/k"))
        .collect();
    let mut asked = Vec::new();
    for (d, key) in phones.iter().enumerate() {
        let (first, second) = (format!("first-{d}"), format!("second-{d}"));
        invite_for(&tokens, &first, "member");
        invite_for(&tokens, &second, "member");
        let old = pending_id(&ask(&ch, key, b"pk", token_params(&first)).await);
        deny(&store, &old);

        shelf.full.store(true, Ordering::Relaxed);
        denied(ask(&ch, key, b"pk", token_params(&second)).await);
        assert!(!store.get(&old).unwrap().is_pending());
        assert!(tokens.is_live(&second));
        shelf.full.store(false, Ordering::Relaxed);

        shelf.keeps_removed.store(true, Ordering::Relaxed);
        asked.push(pending_id(
            &ask(&ch, key, b"pk", token_params(&second)).await,
        ));
        shelf.keeps_removed.store(false, Ordering::Relaxed);
    }

    let (store, ch) = member_ca(&shelf, &tokens);
    assert_eq!(store.records().len(), phones.len());
    for (key, new) in phones.iter().zip(&asked) {
        let found = pending_id(&ask(&ch, key, b"pk", Default::default()).await);
        assert_eq!(&found, new);
    }
}

/// The request records which invite it redeemed and the device name the
/// inviter suggested, so the approver sees where it came from.
#[tokio::test]
async fn the_request_records_its_invite_and_suggested_device() {
    use ndn_cert::{CaInvites, InviteIssuer, InviteRequest};
    let invites = CaInvites::new(
        TokenStore::new(),
        InviteIssuer {
            ca_prefix: ns(),
            namespace: ns(),
            expected_fingerprint: None,
        },
    );
    let made = invites
        .create(
            &InviteRequest {
                role: "member".into(),
                ttl_secs: None,
                device: Some("phone".into()),
            },
            "",
        )
        .unwrap();
    let store = ApprovalStore::new(ns(), Some(ns()), TTL);
    let ch = DeviceApprovalChallenge::new(store.clone()).requiring_invite(
        ns(),
        vec![Role::Member],
        invites.tokens().clone(),
    );
    let id = pending_id(
        &ask(
            &ch,
            "/home/bob/member/laptop/KEY/k",
            b"pk",
            token_params(&made.token),
        )
        .await,
    );
    let record = store.get(&id).unwrap();
    assert_eq!(record.invite_id.as_deref(), Some(made.id.as_str()));
    assert_eq!(record.suggested_device.as_deref(), Some("phone"));
    assert_eq!(record.device.as_deref(), Some("laptop"));
}

/// A namespace CA's approval requests are for device keys only: a key not
/// shaped `/<ns>/<role>/<device>/KEY/<id>` is refused and opens nothing.
#[tokio::test]
async fn a_key_off_the_role_layout_opens_no_request() {
    let store = ApprovalStore::new(ns(), Some(ns()), TTL);
    let ch = DeviceApprovalChallenge::new(store.clone());
    for key in [
        "/home/bob/g0/d0/KEY/k",
        "/home/bob/member/KEY/k",
        "/home/bob/member/a/b/KEY/k",
    ] {
        denied(ask(&ch, key, key.as_bytes(), Default::default()).await);
    }
    assert!(store.pending().is_empty());
}

/// Requests that redeemed an invite are not crowded out by requests that
/// did not: a role's uninvited requests are capped, invited ones are not
/// counted against that cap.
#[tokio::test]
async fn invited_requests_are_not_crowded_out() {
    let tokens = TokenStore::new();
    let store = ApprovalStore::new(ns(), Some(ns()), TTL);
    let ch = DeviceApprovalChallenge::new(store.clone()).requiring_invite(
        ns(),
        vec![Role::Member],
        tokens.clone(),
    );
    for d in 0..MAX_PENDING_PER_PREFIX {
        let key = format!("/home/bob/guest/d{d}/KEY/k");
        pending_id(&ask(&ch, &key, key.as_bytes(), Default::default()).await);
    }
    let key = format!("/home/bob/guest/d{MAX_PENDING_PER_PREFIX}/KEY/k");
    denied(ask(&ch, &key, key.as_bytes(), Default::default()).await);
    for d in 0..=MAX_PENDING_PER_PREFIX {
        let token = format!("member-{d}");
        tokens
            .add_scoped(&token, None, Some("/home/bob/member".parse().unwrap()))
            .unwrap();
        let key = format!("/home/bob/member/d{d}/KEY/k");
        pending_id(&ask(&ch, &key, key.as_bytes(), token_params(&token)).await);
    }
}

/// A record written before requests named their invite (the boolean
/// `invite`) still loads, carrying no invite: a CA restarts over it.
#[test]
fn a_record_with_the_retired_invite_flag_loads_without_an_invite() {
    let json = r#"{"request_id":"00112233aabbccdd","ca_prefix":"/home/bob",
        "key_name":"/home/bob/node/vps/KEY/k","public_key_sha256":"ab","code":"482 913",
        "created_secs":1,"expires_secs":2,"invite":true,"state":"pending"}"#;
    let record: ApprovalRecord = serde_json::from_str(json).unwrap();
    assert_eq!(record.invite_id, None);
    assert!(record.is_pending());
}

/// A PENDING Interest is answered once: replayed (same SignatureNonce and
/// SignatureTime from the same key), or signed outside the grace window,
/// it is refused as unauthorized.
#[tokio::test]
async fn a_replayed_or_stale_pending_interest_is_refused() {
    use ndn_cert::approval::{LISTING_SIG_TIME_GRACE, check_listing_fresh};
    use ndn_packet::Interest;
    use ndn_packet::encode::InterestBuilder;
    use ndn_security::{Ed25519Signer, ReplayGuard, Signer};

    let key: Name = "/home/bob/admin/laptop/KEY/k".parse().unwrap();
    let signer: Arc<dyn Signer> = Arc::new(Ed25519Signer::from_seed(&[3; 32], key.clone()));
    let sign = Arc::clone(&signer);
    let wire = InterestBuilder::new("/home/bob/CA/PENDING".parse::<Name>().unwrap())
        .must_be_fresh()
        .app_parameters(Vec::new())
        .sign_fallible(signer.sig_type(), Some(&key), |region| {
            let region = region.to_vec();
            async move { sign.sign(&region).await }
        })
        .await
        .unwrap();
    let interest = Interest::decode(wire).unwrap();
    let signed_at = interest.sig_info().unwrap().sig_time.unwrap();

    let seen = ReplayGuard::new(64, false);
    assert!(check_listing_fresh(&interest, &seen, signed_at).is_ok());
    let replayed = check_listing_fresh(&interest, &seen, signed_at + 1_000).unwrap_err();
    assert_eq!(replayed.kind, RefusalKind::Unauthorized);
    // Past the window it is refused even by a CA that never saw it (one
    // that restarted since).
    let late = signed_at + LISTING_SIG_TIME_GRACE.as_millis() as u64 + 1;
    let stale = check_listing_fresh(&interest, &ReplayGuard::new(64, false), late).unwrap_err();
    assert_eq!(stale.kind, RefusalKind::Unauthorized);
}

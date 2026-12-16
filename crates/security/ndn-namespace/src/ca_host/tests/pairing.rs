//! The CA side of pairing on a prepared namespace CA (SHAPES-R2R3 S4).

use std::net::SocketAddr;
use std::sync::Mutex as StdMutex;

use bytes::Bytes;
use ndn_cert::{ApprovalPolicy, InviteState, NamespacePolicies};
use ndn_packet::Data;
use ndn_pair_code::{HintCandidate, HintKind, LinkHint, ShortCode};
use ndn_security::AdvertisedRelay;

use super::*;
use crate::pair::ca::{MadeCode, PairRequest, ResolveFuture, Resolver, SystemResolver};
use crate::pair::wire::{PairGoneReason, PairMode, PairRecord, PairRole};
use crate::pair::{enrolment_token, hint_token};

/// The confirmation policy (§7 Q1): member among the approval roles, an invite required.
fn confirming() -> ApprovalPolicy {
    ApprovalPolicy {
        roles: vec![Role::Admin, Role::Node, Role::Member],
        invite_also: true,
    }
}

/// `/home/bob` in a PIB at `dir` whose context advertises `approval` and `relays`.
async fn bob_with(dir: &Path, approval: ApprovalPolicy, relays: Vec<AdvertisedRelay>) {
    let pib = FilePib::create(dir, None, ndn_security::keeper::KeyStore::File).unwrap();
    ndn_cert::init_namespace_in_pib_with(
        &pib,
        &n("/home/bob"),
        "desk",
        false,
        &ndn_cert::NewRootStore::File,
        &NamespacePolicies {
            approval,
            relays,
            ..Default::default()
        },
    )
    .await
    .expect("namespace init");
}

fn relay(endpoint: &str) -> AdvertisedRelay {
    AdvertisedRelay {
        device: n("/home/bob/node/vps"),
        key: None,
        endpoints: vec![endpoint.into()],
        preference: 0,
    }
}

async fn prepared(
    dir: &Path,
    approval: ApprovalPolicy,
    relays: Vec<AdvertisedRelay>,
) -> PreparedCa {
    bob_with(dir, approval, relays).await;
    prepare_at(&namespace_cfg(dir, vec![]), dir)
        .await
        .expect("CA prepares")
}

fn phone() -> PairRequest {
    PairRequest {
        role: Some(Role::Member),
        device: Some("phone".into()),
        created_by: "uid 1000 (bob)".into(),
        ..Default::default()
    }
}

async fn make(ca: &PreparedCa, request: &PairRequest) -> Result<MadeCode, TrustRefusal> {
    ca.pairing().make(request, &SystemResolver).await
}

/// A resolver that answers every name with `addr` and counts what it was asked.
struct FixedResolver {
    addr: SocketAddr,
    asked: StdMutex<Vec<String>>,
}

impl Resolver for FixedResolver {
    fn resolve<'a>(&'a self, endpoint: &'a str) -> ResolveFuture<'a> {
        self.asked.lock().unwrap().push(endpoint.to_owned());
        let addr = self.addr;
        Box::pin(async move { Ok(vec![addr]) })
    }
}

/// The secret a made code carries (read back as the joiner reads it).
fn secret_of(made: &MadeCode) -> [u8; 16] {
    ShortCode::parse(&made.code, true)
        .expect("the code reads")
        .secret
}

fn record(wire: &Bytes) -> (Data, PairRecord) {
    let data = Data::decode(wire.clone()).expect("a Data");
    let record = PairRecord::decode(data.content().cloned().unwrap_or_default()).expect("a record");
    (data, record)
}

/// Every file's octets under `dir`.
fn all_files(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            out.extend(all_files(&path));
        } else {
            out.push((path.clone(), std::fs::read(&path).unwrap()));
        }
    }
    out
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[tokio::test]
async fn make_records_hash_not_secret() {
    let dir = tempfile::tempdir().unwrap();
    let ca = prepared(dir.path(), confirming(), vec![relay("192.0.2.7:6363")]).await;
    let made = make(&ca, &phone()).await.expect("a code is made");
    assert!(
        made.code.starts_with("/home/bob/CA 192.0.2.7:6363 "),
        "{}",
        made.code
    );
    assert!(made.warnings.is_empty());

    let secret = secret_of(&made);
    let k = enrolment_token(&secret, PairRole::Member, made.until);
    let t = hex(&hint_token(&secret));
    // The CA redeems K, so it holds its hash.
    assert!(ca.invites().tokens().is_live(&k));

    let files = all_files(dir.path());
    let mut record_seen = false;
    for (path, octets) in &files {
        assert!(
            !contains(octets, k.as_bytes()),
            "{} holds K",
            path.display()
        );
        assert!(!contains(octets, &secret), "{} holds S", path.display());
        assert!(
            !contains(octets, hex(&secret).as_bytes()),
            "{} holds S (hex)",
            path.display()
        );
        assert!(
            !contains(octets, made.code.as_bytes()),
            "{} holds the code",
            path.display()
        );
        if contains(octets, t.as_bytes()) {
            let text = String::from_utf8_lossy(octets);
            assert!(text.contains("token-then-approval"), "{text}");
            assert!(text.contains(&made.until.to_string()), "{text}");
            assert!(text.contains("\"phone\""), "{text}");
            record_seen = true;
        }
    }
    assert!(
        record_seen,
        "the invite record keeps T, U, the mode and the device"
    );

    // Kept across a restart: listed, and its record still answered.
    drop(ca);
    let again = prepare_at(&namespace_cfg(dir.path(), vec![]), dir.path())
        .await
        .unwrap();
    let listed = again.invites().list();
    assert_eq!(listed.len(), 1);
    assert!(listed[0].info.pairing.is_some(), "listed as a pairing code");
    assert!(again.pairing().answer(&made.hint_name).await.is_some());
}

#[tokio::test]
async fn hint_answers_only_known_token() {
    let dir = tempfile::tempdir().unwrap();
    let ca = prepared(dir.path(), confirming(), vec![relay("192.0.2.7:6363")]).await;
    let made = make(&ca, &phone()).await.unwrap();

    let unknown = ndn_pair_code::hint_name(&n("/home/bob/CA"), &[7u8; 16]);
    assert!(ca.pairing().answer(&unknown).await.is_none(), "no oracle");

    let wire = ca
        .pairing()
        .answer(&made.hint_name)
        .await
        .expect("answered");
    let (data, rec) = record(&wire);
    assert_eq!(&*data.name, &made.hint_name);
    let ca_cert = ca.certificate().expect("the CA's certificate");
    assert!(
        signed_by(&data, &ca_cert.public_key).await,
        "signed by the CA key"
    );
    let PairRecord::Hint(hint) = rec else {
        panic!("an open code answers its hint")
    };
    assert_eq!(hint.until, made.until);
    assert_eq!(hint.mode, PairMode::TokenThenApproval);
    assert_eq!(hint.role, PairRole::Member);
    assert_eq!(
        hint.device.as_ref().map(|d| d.value.as_ref()),
        Some(&b"phone"[..])
    );
    assert!(Data::decode(hint.context.clone()).is_ok());

    // Over the engine: the known record, and nothing for an unknown T.
    let (engine, shutdown, mut handles) = engine(1).await;
    let host = ca.start(&engine, CancellationToken::new()).unwrap();
    let mut consumer = Consumer::from_handle(handles.remove(0));
    let fetched = consumer
        .fetch(made.hint_name.clone())
        .await
        .expect("fetched");
    assert_eq!(&*fetched.name, &made.hint_name);
    let none = tokio::time::timeout(Duration::from_millis(600), consumer.fetch(unknown)).await;
    assert!(
        !matches!(none, Ok(Ok(_))),
        "an unknown T is answered nothing"
    );
    host.stop().await;
    drop(engine);
    shutdown.shutdown().await;
}

#[tokio::test]
async fn gone_mark_after_redeem_withdraw_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let ca = prepared(dir.path(), confirming(), vec![relay("192.0.2.7:6363")]).await;
    let pairing = ca.pairing();
    let used = make(&ca, &phone()).await.unwrap();
    let withdrawn = make(&ca, &phone()).await.unwrap();
    let lapsing = make(&ca, &phone()).await.unwrap();

    let gone = |wire: Option<Bytes>| match record(&wire.expect("answered")).1 {
        PairRecord::Gone(g) => Some(g.reason),
        PairRecord::Hint(_) => None,
    };

    let k = enrolment_token(&secret_of(&used), PairRole::Member, used.until);
    assert_eq!(
        ca.invites()
            .tokens()
            .redeem_for(&k, &n("/home/bob/member/phone/KEY/k")),
        ndn_cert::challenge::token::TokenCheck::Ok
    );
    assert_eq!(
        gone(pairing.answer(&used.hint_name).await),
        Some(PairGoneReason::Used)
    );

    // A pairing code is withdrawn as the invite it is: the invite listing marks it withdrawn
    // and its record answers the gone mark.
    let entry = ca.invites().withdraw(&withdrawn.id).unwrap();
    assert!(entry.info.pairing.is_some());
    assert_eq!(entry.info.state.as_str(), "withdrawn");
    assert_eq!(
        gone(pairing.answer(&withdrawn.hint_name).await),
        Some(PairGoneReason::Withdrawn)
    );
    assert_eq!(
        ca.invites().withdraw("nope").unwrap_err().code,
        code::INVITE_UNKNOWN.code
    );

    // Expiry is the stored U against now, not a timer.
    let u = lapsing.until;
    assert_eq!(
        gone(pairing.answer_at(&lapsing.hint_name, u - 1).await),
        None
    );
    assert_eq!(
        gone(pairing.answer_at(&lapsing.hint_name, u).await),
        Some(PairGoneReason::Expired)
    );
}

#[tokio::test]
async fn open_max() {
    let dir = tempfile::tempdir().unwrap();
    let ca = prepared(dir.path(), confirming(), vec![relay("192.0.2.7:6363")]).await;
    let mut made = Vec::new();
    for _ in 0..4 {
        made.push(make(&ca, &phone()).await.unwrap());
    }
    let refused = make(&ca, &phone()).await.unwrap_err();
    assert_eq!(refused.code, code::PAIR_TOO_MANY_OPEN.code);
    assert_eq!(refused.next, ndn_cert::report::NextStep::FixRequest);
    ca.invites().withdraw(&made[0].id).unwrap();
    make(&ca, &phone()).await.expect("room again");
}

#[tokio::test]
async fn no_contact_refusal() {
    let dir = tempfile::tempdir().unwrap();
    let ca = prepared(dir.path(), confirming(), vec![]).await;
    let refused = make(&ca, &phone()).await.unwrap_err();
    assert_eq!(refused.code, code::PAIR_NO_CONTACT.code);
    assert_eq!(refused.next, ndn_cert::report::NextStep::FixLocal);
    assert!(ca.invites().list().is_empty(), "nothing recorded");
}

#[tokio::test]
async fn lan_only_warning() {
    let dir = tempfile::tempdir().unwrap();
    let ca = prepared(dir.path(), confirming(), vec![]).await;
    let host: SocketAddr = "192.168.1.5:6363".parse().unwrap();
    let request = PairRequest {
        own: Some(LinkHint {
            key: [3u8; 32],
            candidates: vec![HintCandidate {
                kind: HintKind::Host,
                addr: host,
            }],
        }),
        ..phone()
    };
    let made = make(&ca, &request).await.expect("a home-network code");
    assert_eq!(made.contact, host);
    assert_eq!(made.warnings.len(), 1);
    assert_eq!(made.warnings[0].code, code::PAIR_LAN_ONLY.code);
    // The record carries the device's own link hint.
    let PairRecord::Hint(hint) = record(&ca.pairing().answer(&made.hint_name).await.unwrap()).1
    else {
        panic!("open")
    };
    assert_eq!(hint.link.map(|l| l.key), Some([3u8; 32]));
}

#[tokio::test]
async fn relay_dns_resolved_at_make() {
    let dir = tempfile::tempdir().unwrap();
    let ca = prepared(dir.path(), confirming(), vec![relay("relay.example:6363")]).await;
    let resolver = FixedResolver {
        addr: "192.0.2.9:6363".parse().unwrap(),
        asked: StdMutex::default(),
    };
    let made = ca.pairing().make(&phone(), &resolver).await.unwrap();
    assert_eq!(made.contact, resolver.addr);
    assert!(made.code.starts_with("/home/bob/CA 192.0.2.9:6363 "));
    assert_eq!(
        *resolver.asked.lock().unwrap(),
        vec!["relay.example:6363".to_owned()]
    );
    assert!(made.warnings.is_empty());
}

#[tokio::test]
async fn admin_role_refused() {
    let dir = tempfile::tempdir().unwrap();
    let ca = prepared(dir.path(), confirming(), vec![relay("192.0.2.7:6363")]).await;
    let request = PairRequest {
        role: Some(Role::Admin),
        ..phone()
    };
    let refused = make(&ca, &request).await.unwrap_err();
    assert_eq!(refused.code, code::INVITE_ROLE_NEEDS_APPROVAL.code);
    assert!(refused.reason.contains("admin"), "{}", refused.reason);
    assert!(!refused.reason.contains("node"), "{}", refused.reason);
    assert!(ca.invites().list().is_empty());
}

/// A node code is made where the context confirms node (approval roles, invite required),
/// and is `TokenThenApproval` scoped to `/<ns>/node`.
#[tokio::test]
async fn a_node_code_is_made_where_node_is_confirmed() {
    let dir = tempfile::tempdir().unwrap();
    let ca = prepared(dir.path(), confirming(), vec![relay("192.0.2.7:6363")]).await;
    let request = PairRequest {
        role: Some(Role::Node),
        ..phone()
    };
    let made = make(&ca, &request).await.unwrap();
    assert_eq!(made.role, Role::Node);
    assert_eq!(made.mode, PairMode::TokenThenApproval);
    assert_eq!(made.entry.info.role.as_deref(), Some("node"));
}

/// Where node is not confirmed (not an approval role, or no invite required), no node code is
/// made: `pair-needs-confirmation`, naming node.
#[tokio::test]
async fn a_node_code_is_refused_where_node_is_not_confirmed() {
    for policy in [
        ApprovalPolicy {
            roles: vec![Role::Admin, Role::Member],
            invite_also: true,
        },
        ApprovalPolicy {
            roles: vec![Role::Admin, Role::Node, Role::Member],
            invite_also: false,
        },
    ] {
        let dir = tempfile::tempdir().unwrap();
        let ca = prepared(dir.path(), policy, vec![relay("192.0.2.7:6363")]).await;
        let request = PairRequest {
            role: Some(Role::Node),
            ..phone()
        };
        let refused = make(&ca, &request).await.unwrap_err();
        assert_eq!(refused.code, code::PAIR_NEEDS_CONFIRMATION.code);
        assert!(refused.reason.contains("node"), "{}", refused.reason);
        assert!(ca.invites().list().is_empty());
    }
}

#[tokio::test]
async fn every_pairing_is_token_then_approval() {
    let dir = tempfile::tempdir().unwrap();
    let ca = prepared(dir.path(), confirming(), vec![relay("192.0.2.7:6363")]).await;
    let made = make(&ca, &phone()).await.unwrap();
    assert_eq!(made.mode, PairMode::TokenThenApproval);
    assert_eq!(
        made.entry.info.pairing.as_ref().map(|p| p.mode.as_str()),
        Some("token-then-approval")
    );
    assert_eq!(made.entry.info.state, InviteState::Outstanding);

    // A context that does not confirm members makes no code.
    let older = tempfile::tempdir().unwrap();
    let ca = prepared(
        older.path(),
        ApprovalPolicy::default(),
        vec![relay("192.0.2.7:6363")],
    )
    .await;
    let refused = make(&ca, &phone()).await.unwrap_err();
    assert_eq!(refused.code, code::PAIR_NEEDS_CONFIRMATION.code);
    assert_eq!(refused.next, ndn_cert::report::NextStep::FixLocal);
    assert!(ca.invites().list().is_empty());
}

#[tokio::test]
async fn an_open_code_survives_a_ca_stop_and_start() {
    let dir = tempfile::tempdir().unwrap();
    let ca = prepared(dir.path(), confirming(), vec![relay("192.0.2.7:6363")]).await;
    let (engine, shutdown, mut handles) = engine(1).await;
    let mut consumer = Consumer::from_handle(handles.remove(0));
    let host = ca.start(&engine, CancellationToken::new()).unwrap();
    let made = host
        .pairing()
        .make(&phone(), &SystemResolver)
        .await
        .unwrap();
    host.stop().await;

    // Prepared and started again from the store: the hint answers, open.
    let again = prepare_at(&namespace_cfg(dir.path(), vec![]), dir.path())
        .await
        .unwrap();
    let host = again.start(&engine, CancellationToken::new()).unwrap();
    let fetched = tokio::time::timeout(
        Duration::from_secs(3),
        consumer.fetch(made.hint_name.clone()),
    )
    .await
    .expect("answered after the restart")
    .expect("fetched");
    let PairRecord::Hint(hint) = record(&fetched.raw().clone()).1 else {
        panic!("still open")
    };
    assert_eq!(hint.until, made.until);
    // And its token redeems once.
    let k = enrolment_token(&secret_of(&made), PairRole::Member, made.until);
    assert_eq!(
        host.invites()
            .tokens()
            .redeem_for(&k, &n("/home/bob/member/phone/KEY/k")),
        ndn_cert::challenge::token::TokenCheck::Ok
    );
    assert_eq!(
        host.invites()
            .tokens()
            .redeem_for(&k, &n("/home/bob/member/phone/KEY/k")),
        ndn_cert::challenge::token::TokenCheck::Redeemed
    );
    host.stop().await;
    drop(engine);
    shutdown.shutdown().await;
}

/// Version N+1 of /home/bob's newest stored context with `keys` revoked, signed by its root and
/// kept in the PIB at `dir` as the newest; its signed Data.
async fn revoke_in_store(dir: &Path, keys: &[Name]) -> Data {
    let ns = n("/home/bob");
    let (_, held) = ndn_cert::read_stored_context(dir, &ns).unwrap().unwrap();
    let root = FilePib::open(dir, None)
        .unwrap()
        .get_signer(&ndn_cert::root_key_name(&ns))
        .unwrap();
    let bump = ndn_cert::bump_context_revoking(root.as_ref(), &held, keys, &[], None)
        .await
        .unwrap()
        .expect("a new version");
    crate::ContextStore::persist(&PibContextStore::new(dir), &bump.context, &bump.data).unwrap();
    bump.data
}

fn hint_of(wire: Option<Bytes>) -> crate::pair::wire::PairHint {
    match record(&wire.expect("an answer")).1 {
        PairRecord::Hint(hint) => hint,
        PairRecord::Gone(_) => panic!("the code is open"),
    }
}

/// The record carries the namespace's newest context the CA's device holds when it answers,
/// read from the store, not the one held when the code was made.
#[tokio::test]
async fn a_hint_carries_the_newest_held_context() {
    let dir = tempfile::tempdir().unwrap();
    let ca = prepared(dir.path(), confirming(), vec![relay("192.0.2.7:6363")]).await;
    let made = make(&ca, &phone()).await.unwrap();
    let (_, v1) = ndn_cert::read_stored_context(dir.path(), &n("/home/bob"))
        .unwrap()
        .unwrap();
    assert_eq!(
        hint_of(ca.pairing().answer(&made.hint_name).await).context,
        *v1.raw()
    );

    let v2 = revoke_in_store(dir.path(), &[n("/home/bob/member/old/KEY/k1")]).await;
    assert_eq!(
        hint_of(ca.pairing().answer(&made.hint_name).await).context,
        *v2.raw()
    );
}

/// A code made before the CA's certificate is revoked: the record carries the version that
/// revokes it, so the joiner's check 4 refuses with `pair-ca-not-certified`, signed.
#[tokio::test]
async fn a_code_made_before_the_ca_cert_is_revoked_fails_check_4() {
    let dir = tempfile::tempdir().unwrap();
    let ca = prepared(dir.path(), confirming(), vec![relay("192.0.2.7:6363")]).await;
    let made = make(&ca, &phone()).await.unwrap();
    let ca_cert = Data::decode(hint_of(ca.pairing().answer(&made.hint_name).await).ca_cert)
        .expect("the CA certificate");
    let ca_key = ndn_cert::key_name_of(&ca_cert.name).expect("a key name");
    revoke_in_store(dir.path(), &[ca_key]).await;

    let wire = ca
        .pairing()
        .answer(&made.hint_name)
        .await
        .expect("an answer");
    let data = Data::decode(wire).unwrap();
    let short = ShortCode::parse(&made.code, true).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let refused = crate::pair::join::verify(
        &short,
        &data,
        &crate::pair::join::Held::default(),
        &SystemResolver,
        now,
    )
    .await
    .expect_err("check 4 refuses");
    assert_eq!(refused.check, 4, "{:?}", refused.refusal);
    assert_eq!(refused.refusal.code, code::PAIR_CA_NOT_CERTIFIED.code);
}

/// A made code is shown once, to its maker: printed for a log it is redacted.
#[tokio::test]
async fn a_made_code_never_prints_its_text() {
    let dir = tempfile::tempdir().unwrap();
    let ca = prepared(dir.path(), confirming(), vec![relay("192.0.2.7:6363")]).await;
    let made = make(&ca, &phone()).await.unwrap();
    let printed = format!("{made:?}");
    let words = made
        .code
        .split_whitespace()
        .skip(2)
        .collect::<Vec<_>>()
        .join(" ");
    assert!(!printed.contains(&words), "{printed}");
    assert!(printed.contains(&made.id), "{printed}");
}

/// A newest stored context that cannot be read is refused, never passed over for an older
/// version: at start-up, when a code is made, and when a code's record is answered.
#[tokio::test]
async fn an_unreadable_newest_context_refuses_never_falls_back() {
    let dir = tempfile::tempdir().unwrap();
    let ca = prepared(dir.path(), confirming(), vec![relay("192.0.2.7:6363")]).await;
    let made = make(&ca, &phone()).await.unwrap();
    assert!(ca.pairing().answer(&made.hint_name).await.is_some());

    // A newer version is kept, then its newest file is damaged; the older version still reads.
    revoke_in_store(dir.path(), &[n("/home/bob/member/old/KEY/k1")]).await;
    let newest = ndn_cert::context_file_path(dir.path(), &n("/home/bob"));
    std::fs::write(&newest, b"not a context").unwrap();

    assert!(
        ca.pairing().answer(&made.hint_name).await.is_none(),
        "a record must not carry an older context in place of the unreadable newest"
    );
    let refused = make(&ca, &phone()).await.unwrap_err();
    assert_eq!(refused.code, code::CA_STORE_UNREADABLE.code);
    let refused = prepare_at(&namespace_cfg(dir.path(), vec![]), dir.path())
        .await
        .err()
        .expect("the CA does not start on an older context");
    assert_eq!(refused.code, code::CA_STORE_UNREADABLE.code);
}

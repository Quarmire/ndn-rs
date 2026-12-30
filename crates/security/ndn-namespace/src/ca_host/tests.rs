use std::path::{Path, PathBuf};
use std::time::Duration;

use ndn_app::Consumer;
use ndn_cert::approval::DEVICE_APPROVAL;
use ndn_cert::namespace::{ANCHOR_CERT_FILE, CA_CERT_FILE};
use ndn_cert::{ApprovalPolicy, CaExchange, CaInvites, Decision, PolicyInput};
use ndn_engine::{EngineBuilder, EngineConfig, ForwarderEngine, ShutdownHandle};
use ndn_face::local::{InProcFace, InProcHandle};
use ndn_identity::NdncertClient;
use ndn_packet::Name;
use ndn_security::{Certificate, Ed25519Signer, FilePib, SecurityManager, Signer, VerifyOutcome};
use ndn_transport::FaceId;
use tokio_util::sync::CancellationToken;

use super::*;
use crate::{PibContextStore, code};

pub(crate) mod pair_join;
mod pairing;

const CLIENT_FACE: u64 = 10;

/// A PIB path that does not exist (ephemeral CAs never open it).
fn no_pib() -> &'static Path {
    Path::new("/nonexistent/ndn-namespace-ca-host-test-pib")
}

fn days(n: u64) -> Duration {
    Duration::from_secs(n * 86_400)
}

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

/// The `/home/bob` CA, its key in the PIB at `pib`, offering `challenges`.
pub(crate) fn namespace_cfg(pib: &Path, challenges: Vec<ChallengeSpec>) -> CaHostConfig {
    CaHostConfig {
        identity: n("/home/bob/CA"),
        prefix: n("/home/bob"),
        key: CaKey::Pib {
            pib_root: pib.to_path_buf(),
        },
        lifetimes: RoleLifetimes::uniform(days(90)),
        renewable: vec![Role::Admin, Role::Member, Role::Node],
        approval: PolicyInput::default(),
        approval_request_ttl: days(7),
        challenges,
        require_attestation: None,
        emit_attestations: false,
        pairing: crate::pair::ca::PairingPolicy::default(),
        info: "test CA".into(),
    }
}

fn ephemeral_cfg(challenges: Vec<ChallengeSpec>) -> CaHostConfig {
    CaHostConfig {
        key: CaKey::Ephemeral,
        ..namespace_cfg(no_pib(), challenges)
    }
}

/// Provision the PIB as a namespace's root device does (root key + anchor,
/// `/home/bob/CA` key, CA cert issued by the root under `ca/`, admin device
/// `/home/bob/admin/desk`), its context advertising members by invite alone
/// (a namespace made before members were confirmed). Returns the root anchor.
async fn write_namespace_pib(dir: &Path) -> Certificate {
    let pib = FilePib::create(dir, None, ndn_security::keeper::KeyStore::File).unwrap();
    init_by_invite(&pib, &n("/home/bob")).await;
    identity::read_cert_wire(&bob_ca_dir(dir).join(ANCHOR_CERT_FILE))
        .unwrap()
        .expect("init writes the root anchor cert")
}

/// `ns` initialized in `pib`, its members enrolled by invite alone
/// ([`ApprovalPolicy::default`]).
async fn init_by_invite(pib: &FilePib, ns: &Name) {
    ndn_cert::init_namespace_in_pib_with(
        pib,
        ns,
        "desk",
        false,
        &ndn_cert::NewRootStore::File,
        &ndn_cert::NamespacePolicies {
            approval: ApprovalPolicy::default(),
            ..Default::default()
        },
    )
    .await
    .expect("namespace init");
}

/// The CA directory of `/home/bob` in the PIB at `dir`.
fn bob_ca_dir(dir: &Path) -> PathBuf {
    ndn_cert::ca_dir(dir, &n("/home/bob"))
}

async fn prepare_at(cfg: &CaHostConfig, pib: &Path) -> Result<PreparedCa, TrustRefusal> {
    PreparedCa::prepare(cfg.clone(), Arc::new(PibContextStore::new(pib)), None, None).await
}

fn kinds(prepared: &PreparedCa) -> Vec<&'static str> {
    prepared
        .challenges
        .iter()
        .map(|c| c.challenge_type())
        .collect()
}

/// An engine (content store off, so every fetch reaches the CA) with
/// `clients` client faces.
async fn engine(clients: u64) -> (ForwarderEngine, ShutdownHandle, Vec<InProcHandle>) {
    let mut builder = EngineBuilder::new(EngineConfig::default())
        .security_profile(ndn_security::SecurityProfile::Disabled)
        .security(Arc::new(SecurityManager::new()));
    let mut handles = Vec::new();
    for i in 0..clients {
        let (face, handle) = InProcFace::new(FaceId(CLIENT_FACE + i), 64);
        builder = builder.face(face);
        handles.push(handle);
    }
    let (engine, shutdown) = builder.build().await.expect("engine builds");
    engine.cs().set_admit(false);
    engine.cs().set_serve(false);
    (engine, shutdown, handles)
}

struct Running {
    client: NdncertClient,
    host: CaHost,
    engine: ForwarderEngine,
    shutdown: ShutdownHandle,
}

impl Running {
    fn invite(&self, role: &str) -> String {
        make_invite(self.host.invites(), role)
    }

    async fn stop(self) {
        self.host.stop().await;
        drop(self.client);
        drop(self.engine);
        self.shutdown.shutdown().await;
    }
}

/// The token of a new invite of `invites` for `role`.
fn make_invite(invites: &CaInvites, role: &str) -> String {
    let request = ndn_cert::InviteRequest {
        role: role.into(),
        ..Default::default()
    };
    invites
        .create(&request, "uid 1000 (alice)")
        .expect("the CA makes the invite")
        .token
}

/// Prepare and start the CA `cfg` on a new engine with one client face.
async fn run_ca(cfg: &CaHostConfig, pib: &Path) -> Running {
    let prepared = prepare_at(cfg, pib).await.expect("CA prepares");
    let (engine, shutdown, mut handles) = engine(1).await;
    let host = prepared
        .start(&engine, CancellationToken::new())
        .expect("CA starts");
    let client = NdncertClient::new(
        Consumer::from_handle(handles.remove(0)),
        host.prefix().clone(),
    );
    Running {
        client,
        host,
        engine,
        shutdown,
    }
}

/// Enroll `/home/bob/<who>` over the CA's NDN face, re-polling pending
/// CHALLENGE rounds (device-approval) every 20 ms.
async fn enroll(
    client: &mut NdncertClient,
    who: &str,
    kind: &str,
    params: serde_json::Map<String, serde_json::Value>,
) -> Result<ndn_packet::Data, ndn_cert::CertError> {
    enroll_with(client, device_signer(who), kind, params).await
}

async fn enroll_with(
    client: &mut NdncertClient,
    signer: Arc<dyn Signer>,
    kind: &str,
    params: serde_json::Map<String, serde_json::Value>,
) -> Result<ndn_packet::Data, ndn_cert::CertError> {
    let ca_prefix = n("/home/bob");
    let cert_name = ndn_cert::client::enroll(client, &ca_prefix, signer, 86_400, kind, |r| {
        let params = params.clone();
        async move {
            if r.round > 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Ok((r.round < 250).then_some(params))
        }
    })
    .await?;
    ndn_cert::client::fetch_issued_cert(client, &cert_name).await
}

fn token(t: &str) -> serde_json::Map<String, serde_json::Value> {
    let mut m = serde_json::Map::new();
    m.insert("token".into(), serde_json::Value::String(t.into()));
    m
}

/// The key `enroll` uses for `/home/bob/<who>`.
fn device_signer(who: &str) -> Arc<dyn Signer> {
    let key = n(&format!("/home/bob/{who}/KEY/k1"));
    Arc::new(Ed25519Signer::from_seed(&[7; 32], key))
}

/// Whether the CA itself (MustBeFresh) answers a fetch for `name`.
async fn ca_serves(client: &mut NdncertClient, name: &Name) -> bool {
    let interest = ndn_packet::encode::InterestBuilder::new(name.clone())
        .must_be_fresh()
        .build();
    matches!(
        tokio::time::timeout(Duration::from_millis(500), client.express(interest)).await,
        Ok(Ok(_))
    )
}

/// The certificate the CA answers for the key `key` (CanBePrefix).
async fn ca_serves_key(client: &mut NdncertClient, key: &Name) -> Option<Name> {
    let interest = ndn_packet::encode::InterestBuilder::new(key.clone())
        .can_be_prefix()
        .must_be_fresh()
        .build();
    match tokio::time::timeout(Duration::from_millis(500), client.express(interest)).await {
        Ok(Ok(data)) => Some((*data.name).clone()),
        _ => None,
    }
}

async fn revoke_as(
    client: &mut NdncertClient,
    cert: &Name,
    signer: Arc<dyn Signer>,
) -> ndn_cert::RevokeStatus {
    ndn_cert::client::revoke(client, &n("/home/bob"), cert, signer)
        .await
        .expect("CA answers REVOKE")
}

async fn signed_by(data: &ndn_packet::Data, signer_key: &[u8]) -> bool {
    let sig_type = data.sig_info().map(|s| s.sig_type).unwrap();
    matches!(
        ndn_security::verifier::verify_by_sig_type(
            sig_type,
            data.signed_region(),
            data.sig_value(),
            signer_key,
        )
        .await,
        Ok(VerifyOutcome::Valid)
    )
}

/// Decide the first pending request (for a name under `/home/bob/<who>`)
/// as the CA host's local operator.
fn decide_locally(store: ApprovalStore, who: &'static str) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if let Some(req) = store.pending().into_iter().next() {
                assert!(req.key_name.starts_with(&format!("/home/bob/{who}/")));
                store
                    .decide_locally(&req.code, Decision::Approve, "uid 1000 (alice)")
                    .expect("a pending request is decided");
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
}

// ── moved from ndn-fwd's ca.rs ─────────────────────────────────────────────

/// Invites survive a restart of the CA: one redeemed before it stays
/// spent, one made before it is still redeemable after it, a withdrawn one
/// stays withdrawn; the store keeps no token.
#[tokio::test]
async fn invites_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    write_namespace_pib(dir.path()).await;
    let cfg = namespace_cfg(dir.path(), Vec::new());

    let mut ca = run_ca(&cfg, dir.path()).await;
    let make = |role: &str| {
        let request = ndn_cert::InviteRequest {
            role: role.into(),
            ..Default::default()
        };
        ca.host.invites().create(&request, "").unwrap()
    };
    let (used, kept, gone) = (make("member"), make("member"), make("guest"));
    ca.host.invites().withdraw(&gone.id).unwrap();
    enroll(&mut ca.client, "member/laptop", "token", token(&used.token))
        .await
        .expect("first redemption enrolls");
    ca.stop().await;

    let mut ca = run_ca(&cfg, dir.path()).await;
    let state = |id: &str| {
        ca.host
            .invites()
            .list()
            .into_iter()
            .find(|e| e.id == id)
            .map(|e| e.info.state)
    };
    use ndn_cert::InviteState::{Outstanding, Redeemed, Withdrawn};
    assert_eq!(state(&used.id), Some(Redeemed));
    assert_eq!(state(&kept.id), Some(Outstanding));
    assert_eq!(state(&gone.id), Some(Withdrawn));
    let replay = enroll(&mut ca.client, "member/phone", "token", token(&used.token)).await;
    assert!(replay.is_err(), "a redeemed invite is refused: {replay:?}");
    let withdrawn = enroll(&mut ca.client, "guest/tv", "token", token(&gone.token)).await;
    assert!(
        withdrawn.is_err(),
        "a withdrawn invite is refused: {withdrawn:?}"
    );
    enroll(&mut ca.client, "member/phone", "token", token(&kept.token))
        .await
        .expect("an invite made before the restart enrolls after it");
    ca.stop().await;

    let stored = bob_ca_dir(dir.path()).join("invites");
    let entries: Vec<_> = stored
        .read_dir()
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(entries.len(), 3);
    for path in entries {
        let stored = std::fs::read_to_string(path).unwrap();
        for made in [&used, &kept, &gone] {
            assert!(!stored.contains(&made.token), "token stored: {stored}");
        }
    }
}

/// NDNCERT REVOKE over NDN: an unrelated key is refused; the holder's
/// revocation is persisted, the CA stops serving the cert, and after a
/// restart it still refuses it. The CA identity may revoke any cert it
/// issued.
#[tokio::test]
async fn revoke_over_ndn_by_holder_or_ca_only() {
    let dir = tempfile::tempdir().unwrap();
    write_namespace_pib(dir.path()).await;
    let cfg = namespace_cfg(dir.path(), Vec::new());

    let mut ca = run_ca(&cfg, dir.path()).await;
    let invite = [
        ca.invite("member"),
        ca.invite("member"),
        ca.invite("member"),
    ];
    let laptop = enroll(&mut ca.client, "member/laptop", "token", token(&invite[0]))
        .await
        .expect("laptop enrolls");
    let laptop = (*laptop.name).clone();
    let phone = enroll(&mut ca.client, "member/phone", "token", token(&invite[1]))
        .await
        .expect("phone enrolls");
    let phone = (*phone.name).clone();

    let mallory = Arc::new(Ed25519Signer::from_seed(
        &[9; 32],
        n("/home/bob/mallory/KEY/k1"),
    ));
    assert_eq!(
        revoke_as(&mut ca.client, &laptop, mallory).await,
        ndn_cert::RevokeStatus::Unauthorized
    );
    assert!(
        ca_serves(&mut ca.client, &laptop).await,
        "refused REVOKE changes nothing"
    );

    assert_eq!(
        revoke_as(&mut ca.client, &laptop, device_signer("member/laptop")).await,
        ndn_cert::RevokeStatus::Revoked
    );
    assert!(
        !ca_serves(&mut ca.client, &laptop).await,
        "revoked cert is not served"
    );
    assert_eq!(
        bob_ca_dir(dir.path())
            .join("revoked")
            .read_dir()
            .unwrap()
            .count(),
        1,
        "revocation persisted"
    );

    let pib = FilePib::open(dir.path(), None).unwrap();
    let ca_signer = pib
        .get_signer(&ndn_cert::ca_key_name(&n("/home/bob")))
        .unwrap();
    assert_eq!(
        revoke_as(&mut ca.client, &phone, ca_signer).await,
        ndn_cert::RevokeStatus::Revoked
    );
    ca.stop().await;

    let mut ca = run_ca(&cfg, dir.path()).await;
    assert!(
        !ca_serves(&mut ca.client, &laptop).await,
        "still revoked after restart"
    );
    assert!(
        !ca_serves(&mut ca.client, &phone).await,
        "still revoked after restart"
    );
    let again = enroll(&mut ca.client, "member/laptop", "token", token(&invite[2])).await;
    assert!(
        again.is_err(),
        "a revoked key is not re-certified: {again:?}"
    );
    ca.stop().await;
}

/// The CA host's own administration (`CaState::revoke_issued_under`): every
/// cert of the key stops being served, the revocation is persisted, and the
/// device name is free for a new key, while the revoked key is never
/// certified again.
#[tokio::test]
async fn admin_revocation_stops_serving_and_frees_the_device_name() {
    let dir = tempfile::tempdir().unwrap();
    write_namespace_pib(dir.path()).await;
    let cfg = namespace_cfg(dir.path(), Vec::new());
    let mut ca = run_ca(&cfg, dir.path()).await;
    let invite: Vec<String> = (0..4).map(|_| ca.invite("member")).collect();
    let phone = enroll(&mut ca.client, "member/phone", "token", token(&invite[0]))
        .await
        .expect("phone enrolls");
    let phone = (*phone.name).clone();
    let new_key: Arc<dyn Signer> = Arc::new(Ed25519Signer::from_seed(
        &[8; 32],
        n("/home/bob/member/phone/KEY/k2"),
    ));
    let taken = enroll_with(
        &mut ca.client,
        Arc::clone(&new_key),
        "token",
        token(&invite[1]),
    )
    .await;
    assert!(
        taken.is_err(),
        "the name is held by the first key: {taken:?}"
    );

    let key = ndn_cert::key_name_of(&phone).unwrap();
    assert_eq!(
        ca_serves_key(&mut ca.client, &key).await,
        Some(phone.clone())
    );
    let ca_cert = ca_serves_key(&mut ca.client, &ndn_cert::ca_key_name(&n("/home/bob")))
        .await
        .expect("the CA's own certificate by its key name");
    assert!(ndn_security::cert_name::is_cert_name(&ca_cert), "{ca_cert}");
    let out = ca.host.state().revoke_issued_under(&key);
    assert_eq!(out.revoked, vec![phone.clone()]);
    assert!(out.not_persisted.is_none());
    assert!(
        !ca_serves(&mut ca.client, &phone).await,
        "a revoked cert is not served"
    );
    assert_eq!(
        ca_serves_key(&mut ca.client, &key).await,
        None,
        "nor by key name"
    );
    assert_eq!(
        bob_ca_dir(dir.path())
            .join("revoked")
            .read_dir()
            .unwrap()
            .count(),
        1,
        "revocation persisted"
    );
    assert!(ca.host.state().revoke_issued_under(&key).revoked.is_empty());

    let again = enroll(&mut ca.client, "member/phone", "token", token(&invite[2])).await;
    assert!(
        again.is_err(),
        "the revoked key is never certified again: {again:?}"
    );
    enroll_with(&mut ca.client, new_key, "token", token(&invite[3]))
        .await
        .expect("the device name is free for a new key");
    ca.stop().await;
}

/// A CA that lists no challenge admits by invite only: every CA offers
/// `token` over its invites, never `nop` unless listed.
#[tokio::test]
async fn a_ca_without_challenges_admits_by_invite() {
    let prepared = prepare_at(&ephemeral_cfg(Vec::new()), no_pib())
        .await
        .expect("a CA without challenges prepares");
    assert_eq!(kinds(&prepared), ["token"]);
}

#[tokio::test]
async fn nop_is_only_offered_when_listed() {
    let prepared = prepare_at(&ephemeral_cfg(vec![ChallengeSpec::Nop]), no_pib())
        .await
        .expect("explicit nop is allowed");
    assert_eq!(kinds(&prepared), ["nop", "token"]);
}

/// A listed `device-approval` entry is offered where it is listed on a CA that can offer it,
/// and refused, saying why, on one that cannot: never dropped in silence.
#[tokio::test]
async fn a_listed_device_approval_is_offered_or_refused_never_dropped() {
    let err = prepare_at(
        &ephemeral_cfg(vec![ChallengeSpec::DeviceApproval, ChallengeSpec::Nop]),
        no_pib(),
    )
    .await
    .err()
    .expect("an ephemeral CA cannot offer device-approval");
    assert!(err.is(code::CA_CONFIG_INVALID), "{err:?}");
    assert_eq!(err.param("challenge"), Some("device-approval"));
    assert_eq!(err.param("why"), Some("not-a-namespace-ca"));

    // A namespace that confirms members: offered where it is listed.
    let dir = tempfile::tempdir().unwrap();
    let pib = FilePib::create(dir.path(), None, ndn_security::keeper::KeyStore::File).unwrap();
    ndn_cert::init_namespace_in_pib_with(
        &pib,
        &n("/home/bob"),
        "desk",
        false,
        &ndn_cert::NewRootStore::File,
        &ndn_cert::NamespacePolicies {
            approval: ApprovalPolicy {
                roles: vec![Role::Member],
                invite_also: true,
            },
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let prepared = prepare_at(
        &namespace_cfg(
            dir.path(),
            vec![ChallengeSpec::DeviceApproval, ChallengeSpec::Nop],
        ),
        dir.path(),
    )
    .await
    .expect("a namespace CA with approval roles offers it");
    assert_eq!(kinds(&prepared), ["device-approval", "nop", "token"]);
}

#[tokio::test]
async fn prefix_ending_in_ca_is_rejected() {
    let mut cfg = ephemeral_cfg(vec![ChallengeSpec::Nop]);
    cfg.prefix = n("/home/bob/CA");
    let err = prepare_at(&cfg, no_pib())
        .await
        .err()
        .expect("/CA prefix refused");
    assert!(err.is(code::CA_PREFIX_ENDS_IN_CA), "{err:?}");
    assert_eq!(err.param("parent"), Some("/home/bob"));
    assert!(err.reason.contains("ends in /CA"), "{err}");
}

#[tokio::test]
async fn pib_ca_without_namespace_identity_refuses_to_start() {
    let dir = tempfile::tempdir().unwrap();
    FilePib::create(dir.path(), None, ndn_security::keeper::KeyStore::File).unwrap();
    let err = prepare_at(&namespace_cfg(dir.path(), Vec::new()), dir.path())
        .await
        .err()
        .expect("a missing CA cert refuses");
    assert!(err.is(code::CA_IDENTITY_MISSING), "{err:?}");
    assert!(err.reason.contains("no CA certificate"), "{err}");
    let err = prepare_at(&namespace_cfg(no_pib(), Vec::new()), no_pib())
        .await
        .err()
        .expect("a PIB-backed CA without a PIB refuses");
    assert!(err.is(code::CA_IDENTITY_MISSING), "{err:?}");
    assert!(err.reason.contains("cannot open PIB"), "{err}");
}

/// Restart with the same PIB: the CA signs with the same root-certified
/// key, still serves the cert it issued before, and new certs chain to the
/// same root.
#[tokio::test]
async fn pib_backed_ca_survives_restart() {
    let dir = tempfile::tempdir().unwrap();
    let root = write_namespace_pib(dir.path()).await;
    let cfg = namespace_cfg(dir.path(), Vec::new());
    let ca_cert = identity::read_cert_wire(&bob_ca_dir(dir.path()).join(CA_CERT_FILE))
        .unwrap()
        .unwrap();

    let mut ca = run_ca(&cfg, dir.path()).await;
    let invite = [ca.invite("member"), ca.invite("member")];
    let first = enroll(&mut ca.client, "member/laptop", "token", token(&invite[0]))
        .await
        .expect("first enrollment");
    ca.stop().await;

    let mut ca = run_ca(&cfg, dir.path()).await;
    let refetched = ca
        .client
        .express(ndn_packet::encode::InterestBuilder::new((*first.name).clone()).build())
        .await
        .expect("cert issued before the restart is still served");
    assert_eq!(refetched.raw(), first.raw());
    let second = enroll(&mut ca.client, "member/phone", "token", token(&invite[1]))
        .await
        .expect("enrollment after restart");
    for issued in [&first, &second] {
        let cert = Certificate::decode(issued).unwrap();
        assert_eq!(cert.issuer.as_deref(), Some(&ca_cert.key_name()));
        assert!(signed_by(issued, &ca_cert.public_key).await);
    }
    let ca_data =
        ndn_packet::Data::decode(bytes::Bytes::from(ndn_cert::ca::serialize_cert(&ca_cert)))
            .unwrap();
    assert!(
        signed_by(&ca_data, &root.public_key).await,
        "CA cert chains to root"
    );
    assert!(
        bob_ca_dir(dir.path())
            .join("issued")
            .read_dir()
            .unwrap()
            .count()
            >= 2
    );
    ca.stop().await;
}

/// A namespace CA issues only role-layout names, and an invite's role
/// bounds what it can certify. A refused request does not spend the
/// invite.
#[tokio::test]
async fn namespace_ca_invites_are_bounded_by_role() {
    let dir = tempfile::tempdir().unwrap();
    write_namespace_pib(dir.path()).await;
    let mut ca = run_ca(&namespace_cfg(dir.path(), Vec::new()), dir.path()).await;
    let (m1, m2) = (ca.invite("member"), ca.invite("member"));
    let (g1, g2) = (ca.invite("guest"), ca.invite("guest"));
    for name in ["admin/evil", "node/vps", "guest/bob", "laptop"] {
        let refused = enroll(&mut ca.client, name, "token", token(&m1)).await;
        assert!(
            refused.is_err(),
            "a member invite must not certify {name}: {refused:?}"
        );
    }
    let phone = enroll(&mut ca.client, "member/phone", "token", token(&m1))
        .await
        .expect("a member invite survives refused requests");
    assert_eq!(
        ndn_security::cert_name::key_name_of(&phone.name).to_string(),
        "/home/bob/member/phone/KEY/k1"
    );
    let guest = enroll(&mut ca.client, "guest/alice", "token", token(&m2)).await;
    assert!(
        guest.is_err(),
        "a member invite must not certify a guest: {guest:?}"
    );
    let member = enroll(&mut ca.client, "member/tv", "token", token(&g1)).await;
    assert!(
        member.is_err(),
        "a guest invite must not certify a member: {member:?}"
    );
    enroll(&mut ca.client, "guest/alice", "token", token(&g2))
        .await
        .expect("a guest invite certifies a guest");
    ca.stop().await;
}

/// On a namespace CA an admin cert needs an admin's device approval: the
/// token path is refused, the approved device-approval path issues it.
#[tokio::test]
async fn namespace_ca_admin_cert_needs_device_approval() {
    let dir = tempfile::tempdir().unwrap();
    write_namespace_pib(dir.path()).await;
    let mut ca = run_ca(&namespace_cfg(dir.path(), Vec::new()), dir.path()).await;
    let member = ca.invite("member");
    let by_token = enroll(&mut ca.client, "admin/tablet", "token", token(&member)).await;
    assert!(
        by_token.is_err(),
        "admin by token must be refused: {by_token:?}"
    );

    let store = ca.host.approvals().cloned().expect("device-approval store");
    let approver = decide_locally(store, "admin/tablet");
    let issued = enroll(
        &mut ca.client,
        "admin/tablet",
        DEVICE_APPROVAL,
        serde_json::Map::new(),
    )
    .await
    .expect("an approved admin request enrolls");
    approver.await.unwrap();
    assert_eq!(
        ndn_security::cert_name::key_name_of(&issued.name).to_string(),
        "/home/bob/admin/tablet/KEY/k1"
    );
    ca.stop().await;
}

/// A namespace CA enforces the approval policy its trust context
/// advertises: it offers `device-approval` unlisted, and refuses to
/// prepare when the host states another policy.
#[tokio::test]
async fn namespace_ca_enforces_the_policy_its_context_advertises() {
    let dir = tempfile::tempdir().unwrap();
    write_namespace_pib(dir.path()).await;
    let mut cfg = namespace_cfg(dir.path(), Vec::new());
    let prepared = prepare_at(&cfg, dir.path()).await.expect("the CA prepares");
    assert_eq!(kinds(&prepared), ["token", DEVICE_APPROVAL]);
    assert_eq!(prepared.approval_policy, Some(ApprovalPolicy::default()));

    cfg.approval.approval_roles = Some(vec!["node".into(), "admin".into()]);
    cfg.approval.approval_requires_invite = Some(false);
    prepare_at(&cfg, dir.path())
        .await
        .expect("restating the context's policy");
    for (roles, invite) in [
        (vec!["admin".to_string()], false),
        (vec!["admin".into(), "node".into()], true),
    ] {
        cfg.approval.approval_roles = Some(roles);
        cfg.approval.approval_requires_invite = Some(invite);
        let err = prepare_at(&cfg, dir.path())
            .await
            .err()
            .expect("a disagreeing policy is refused");
        assert!(err.is(code::CA_POLICY_DISAGREES), "{err:?}");
        assert!(
            err.reason
                .contains("disagree with the namespace's trust context"),
            "{err}"
        );
    }
}

/// The context carries the link policy and relays it was made with, and a
/// namespace CA refuses to prepare when its host states others.
#[tokio::test]
async fn the_context_carries_the_configured_link_policy_and_the_ca_checks_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = namespace_cfg(dir.path(), Vec::new());
    cfg.approval.link_roles = Some(vec!["admin".into(), "node".into()]);
    cfg.approval.enrollment_links = Some(false);
    cfg.approval.direct_paths = Some(false);
    cfg.approval.direct_pairs = Some(vec!["admin:node".into()]);
    let relay = ndn_security::AdvertisedRelay {
        device: n("/home/bob/node/vps"),
        key: None,
        endpoints: vec!["vps.example.net:6367".into()],
        preference: 0,
    };
    cfg.approval.relays = Some(vec![relay.clone()]);
    let ns = n("/home/bob");
    let policies = cfg.approval.new_namespace_policies(&ns).unwrap();
    let pib = FilePib::create(dir.path(), None, ndn_security::keeper::KeyStore::File).unwrap();
    ndn_cert::init_namespace_in_pib_with(
        &pib,
        &ns,
        "desk",
        false,
        &ndn_cert::NewRootStore::File,
        &policies,
    )
    .await
    .unwrap();
    let (ctx, _) = ndn_cert::read_stored_context(dir.path(), &ns)
        .unwrap()
        .unwrap();
    let expected = ndn_security::LinkPolicy {
        roles: vec!["admin".into(), "node".into()],
        relay_roles: vec!["node".into()],
        enrollment_links: false,
        direct_paths: false,
        direct_pairs: vec![("admin".into(), "node".into())],
    };
    assert_eq!(ctx.stated_link_policy(), Some(&expected));
    assert_eq!(ctx.relays(), [relay]);

    prepare_at(&cfg, dir.path())
        .await
        .expect("restating the context's link policy");
    cfg.approval.relays = Some(Vec::new());
    let err = prepare_at(&cfg, dir.path())
        .await
        .err()
        .expect("other relays are refused");
    assert!(err.is(code::CA_POLICY_DISAGREES), "{err:?}");
    assert!(err.reason.contains("relay entries disagree"), "{err}");
    cfg.approval.relays = None;
    cfg.approval.link_roles = Some(Vec::new());
    let err = prepare_at(&cfg, dir.path())
        .await
        .err()
        .expect("another link policy is refused");
    assert!(err.is(code::CA_POLICY_DISAGREES), "{err:?}");
}

/// A device that is the root of two trusted prefixes runs both CAs on one
/// engine, each from its own directory and face: each certifies devices of
/// its own namespace only, and their state is apart.
#[tokio::test]
async fn a_root_of_two_namespaces_runs_both_cas() {
    let dir = tempfile::tempdir().unwrap();
    let pib = FilePib::create(dir.path(), None, ndn_security::keeper::KeyStore::File).unwrap();
    let bob = n("/home/bob");
    let acme = n("/work/acme");
    for ns in [&bob, &acme] {
        init_by_invite(&pib, ns).await;
    }
    let (engine, shutdown, handles) = engine(2).await;
    let mut hosts = Vec::new();
    for ns in [&bob, &acme] {
        let cfg = CaHostConfig {
            identity: ns.clone().append("CA"),
            prefix: ns.clone(),
            ..namespace_cfg(dir.path(), Vec::new())
        };
        let prepared = prepare_at(&cfg, dir.path()).await.expect("both prepare");
        hosts.push(
            prepared
                .start(&engine, CancellationToken::new())
                .expect("both start"),
        );
    }
    assert_ne!(hosts[0].face_id, hosts[1].face_id, "a face each");
    let mut clients: Vec<NdncertClient> = handles
        .into_iter()
        .zip([&bob, &acme])
        .map(|(handle, ns)| NdncertClient::new(Consumer::from_handle(handle), ns.clone()))
        .collect();

    let signer_in = |device_ns: &Name| -> Arc<dyn Signer> {
        let key = n(&format!("{device_ns}/member/laptop/KEY/k1"));
        Arc::new(Ed25519Signer::from_seed(&[9; 32], key))
    };
    let answer = |params: serde_json::Map<String, serde_json::Value>| {
        move |_: ndn_cert::client::ChallengeRound| {
            let params = params.clone();
            async move { Ok::<_, ndn_cert::CertError>(Some(params)) }
        }
    };
    for (i, ns) in [&bob, &acme].into_iter().enumerate() {
        let other = if i == 0 { &acme } else { &bob };
        let own = token(&make_invite(hosts[i].invites(), "member"));
        let theirs = token(&make_invite(hosts[1 - i].invites(), "member"));
        let refused = ndn_cert::client::enroll(
            &mut clients[i],
            ns,
            signer_in(ns),
            86_400,
            "token",
            answer(theirs),
        )
        .await;
        assert!(refused.is_err(), "{ns}'s CA took an invite of {other}");
        let refused = ndn_cert::client::enroll(
            &mut clients[i],
            ns,
            signer_in(other),
            86_400,
            "token",
            answer(own.clone()),
        )
        .await;
        assert!(refused.is_err(), "{ns}'s CA certified a device of {other}");
        let cert = ndn_cert::client::enroll(
            &mut clients[i],
            ns,
            signer_in(ns),
            86_400,
            "token",
            answer(own),
        )
        .await
        .expect("its own device enrolls");
        assert!(cert.has_prefix(ns), "{cert}");
        let state = hosts[i].state();
        assert_eq!(state.issued_under(ns).len(), 1);
        assert!(state.issued_under(other).is_empty());
        assert!(state.is_ca_of(ns) && !state.is_ca_of(other));
    }
    for ns in [&bob, &acme] {
        let issued = ndn_cert::ca_dir(dir.path(), ns).join("issued");
        assert_eq!(issued.read_dir().unwrap().count(), 1, "{ns}");
    }
    for host in hosts {
        host.stop().await;
    }
    drop(clients);
    drop(engine);
    shutdown.shutdown().await;
}

// ── new with the library ───────────────────────────────────────────────────

/// `start` adds the CA's own face and the route for its prefix; `stop`
/// withdraws both and waits for the CA to end: nothing answers after it.
#[tokio::test]
async fn start_then_stop_withdraws_route_and_face() {
    let prepared = prepare_at(&ephemeral_cfg(vec![ChallengeSpec::Nop]), no_pib())
        .await
        .unwrap();
    let (engine, shutdown, mut handles) = engine(1).await;
    let faces_before = engine.faces().face_ids().len();
    let host = prepared.start(&engine, CancellationToken::new()).unwrap();
    let (prefix, face) = (host.prefix().clone(), host.face_id);
    assert!(engine.faces().get(face).is_some(), "the CA's face is added");
    let routed = engine
        .fib()
        .get(&prefix)
        .expect("a route for the CA prefix");
    assert!(routed.nexthops.iter().any(|h| h.face_id == face));

    let mut client = NdncertClient::new(Consumer::from_handle(handles.remove(0)), prefix.clone());
    let info = prefix.clone().append("CA").append("INFO");
    assert!(ca_serves(&mut client, &info).await, "the CA answers INFO");

    host.stop().await;
    assert!(engine.faces().get(face).is_none(), "the face is removed");
    assert!(
        engine
            .fib()
            .get(&prefix)
            .is_none_or(|e| e.nexthops.iter().all(|h| h.face_id != face)),
        "the route is withdrawn"
    );
    assert_eq!(engine.faces().face_ids().len(), faces_before);
    assert!(
        !ca_serves(&mut client, &info).await,
        "nothing answers after stop"
    );
    drop(client);
    drop(engine);
    shutdown.shutdown().await;
}

/// Everything that can refuse refuses in `prepare`, with its code, before
/// anything serves; `start` refuses device-approval without trust contexts.
#[tokio::test]
async fn prepare_refuses_before_serving() {
    let dir = tempfile::tempdir().unwrap();
    write_namespace_pib(dir.path()).await;

    let mut cfg = namespace_cfg(dir.path(), Vec::new());
    cfg.prefix = n("/home/bob/CA");
    let err = prepare_at(&cfg, dir.path()).await.err().unwrap();
    assert!(err.is(code::CA_PREFIX_ENDS_IN_CA), "{err:?}");

    let mut cfg = namespace_cfg(dir.path(), Vec::new());
    cfg.lifetimes.member = Some(Duration::ZERO);
    let err = prepare_at(&cfg, dir.path()).await.err().unwrap();
    assert!(err.is(code::CA_LIFETIME_ZERO), "{err:?}");
    assert_eq!(err.param("role"), Some("member"));

    let mut cfg = namespace_cfg(dir.path(), Vec::new());
    cfg.approval_request_ttl = Duration::ZERO;
    let err = prepare_at(&cfg, dir.path()).await.err().unwrap();
    assert!(err.is(code::CA_LIFETIME_ZERO), "{err:?}");
    assert_eq!(err.param("what"), Some("approval-request-ttl"));

    let mut cfg = namespace_cfg(dir.path(), Vec::new());
    cfg.identity = n("/work/acme/CA");
    let err = prepare_at(&cfg, dir.path()).await.err().unwrap();
    assert!(err.is(code::CA_IDENTITY_MISSING), "{err:?}");

    let mut cfg = namespace_cfg(dir.path(), Vec::new());
    cfg.approval.approval_roles = Some(vec!["admin".into()]);
    let err = prepare_at(&cfg, dir.path()).await.err().unwrap();
    assert!(err.is(code::CA_POLICY_DISAGREES), "{err:?}");
    assert_eq!(err.param("namespace"), Some("/home/bob"));

    let mut cfg = namespace_cfg(dir.path(), Vec::new());
    cfg.approval.approval_roles = Some(vec!["emperor".into()]);
    let err = prepare_at(&cfg, dir.path()).await.err().unwrap();
    assert!(err.is(code::NAMESPACE_POLICY_REFUSED), "{err:?}");

    let store: Arc<dyn CaStore> =
        Arc::new(ndn_cert::FileCaStore::open(dir.path().join("x")).unwrap());
    let err = PreparedCa::prepare(
        ephemeral_cfg(Vec::new()),
        Arc::new(PibContextStore::new(no_pib())),
        Some(store),
        None,
    )
    .await
    .err()
    .unwrap();
    assert!(err.is(code::CA_CONFIG_INVALID), "{err:?}");

    // The CA directory is unreadable: a file where it should be.
    let blocked = tempfile::tempdir().unwrap();
    write_namespace_pib(blocked.path()).await;
    let ca_dir = bob_ca_dir(blocked.path());
    std::fs::remove_dir_all(ca_dir.join("issued")).ok();
    std::fs::write(ca_dir.join("issued"), b"not a directory").unwrap();
    let err = prepare_at(&namespace_cfg(blocked.path(), Vec::new()), blocked.path())
        .await
        .err()
        .unwrap();
    assert!(err.is(code::CA_STORE_UNREADABLE), "{err:?}");

    // device-approval needs the engine's trust contexts: refused at start,
    // and nothing was added to the engine.
    let prepared = prepare_at(&namespace_cfg(dir.path(), Vec::new()), dir.path())
        .await
        .unwrap();
    let (bare, shutdown) = EngineBuilder::new(EngineConfig::default())
        .security_profile(ndn_security::SecurityProfile::Disabled)
        .build()
        .await
        .unwrap();
    let faces = bare.faces().face_ids().len();
    let err = prepared
        .start(&bare, CancellationToken::new())
        .err()
        .expect("no trust contexts");
    assert!(err.is(code::CA_NEEDS_TRUST_CONTEXTS), "{err:?}");
    assert_eq!(bare.faces().face_ids().len(), faces, "no face added");
    assert!(bare.fib().get(&n("/home/bob")).is_none(), "no route added");
    drop(bare);
    shutdown.shutdown().await;
}

/// A newer version adopted while the CA runs whose enrollment hint
/// disagrees with the running policy: new requests are refused with
/// `ca-policy-disagrees` before any challenge runs (nothing redeemed), while
/// a renewal of a certificate the CA issued continues.
#[tokio::test]
async fn a_newer_context_policy_stops_new_requests() {
    let dir = tempfile::tempdir().unwrap();
    write_namespace_pib(dir.path()).await;
    let ns = n("/home/bob");
    let (v1, v1_data) = ndn_cert::read_stored_context(dir.path(), &ns)
        .unwrap()
        .unwrap();

    let mut ca = run_ca(&namespace_cfg(dir.path(), Vec::new()), dir.path()).await;
    let keyring = Arc::clone(ca.engine.security().unwrap().keyring());
    keyring.adopt(Arc::new(v1)).unwrap();
    let invites: Vec<String> = (0..2).map(|_| ca.invite("member")).collect();
    let laptop = enroll(&mut ca.client, "member/laptop", "token", token(&invites[0]))
        .await
        .expect("enrolls under the running policy");

    // v2: members too need an admin's approval, with an invite.
    let narrowed = ApprovalPolicy {
        roles: vec![Role::Admin, Role::Node, Role::Member],
        invite_also: true,
    };
    let root = FilePib::open(dir.path(), None)
        .unwrap()
        .get_signer(&ndn_cert::root_key_name(&ns))
        .unwrap();
    let schema = ndn_cert::roles::namespace_schema(&ns).unwrap().blobs();
    let v2 = ndn_cert::bump_context_schema(
        root.as_ref(),
        &v1_data,
        &schema,
        &narrowed.to_hint(),
        None,
        None,
        true,
        &ndn_cert::KeysToEnd::default(),
        None,
    )
    .await
    .unwrap()
    .expect("a new version");
    keyring.adopt_update(Arc::new(v2.bump.context)).unwrap();

    let refused = enroll(&mut ca.client, "member/phone", "token", token(&invites[1])).await;
    let err = refused.expect_err("a new request is refused");
    assert!(err.to_string().contains("ca-policy-disagrees"), "{err}");
    let state = ca
        .host
        .invites()
        .list()
        .into_iter()
        .find(|e| e.info.state == ndn_cert::InviteState::Outstanding)
        .map(|e| e.info.state);
    assert_eq!(
        state,
        Some(ndn_cert::InviteState::Outstanding),
        "nothing redeemed"
    );
    assert!(
        ca.host.approvals().unwrap().records().is_empty(),
        "no approval request recorded"
    );

    let renewed = ndn_cert::renew_certificate(
        &keyring,
        &mut ca.client,
        &laptop,
        &[],
        device_signer("member/laptop"),
    )
    .await
    .expect("a renewal continues");
    assert_ne!(renewed.data.name, laptop.name);
    ca.stop().await;
}

/// An ephemeral CA writes nothing anywhere: it opens no PIB and no store,
/// and what it issued is gone with it.
#[tokio::test]
async fn ephemeral_keeps_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = CaHostConfig {
        key: CaKey::Ephemeral,
        ..namespace_cfg(dir.path(), Vec::new())
    };
    let prepared = PreparedCa::prepare(
        cfg.clone(),
        Arc::new(PibContextStore::new(dir.path())),
        None,
        None,
    )
    .await
    .unwrap();
    assert!(prepared.store.is_none());
    assert!(prepared.approvals().is_none(), "no namespace, no approvals");
    let (engine, shutdown, mut handles) = engine(1).await;
    let host = prepared.start(&engine, CancellationToken::new()).unwrap();
    let mut client = NdncertClient::new(Consumer::from_handle(handles.remove(0)), n("/home/bob"));
    let invite = make_invite(host.invites(), "member");
    enroll(&mut client, "member/laptop", "token", token(&invite))
        .await
        .expect("an ephemeral CA enrolls by invite");
    host.stop().await;
    assert_eq!(
        std::fs::read_dir(dir.path()).unwrap().count(),
        0,
        "nothing written"
    );

    let again = PreparedCa::prepare(cfg, Arc::new(PibContextStore::new(dir.path())), None, None)
        .await
        .unwrap();
    assert!(again.invites().list().is_empty(), "no invite kept");
    drop(client);
    drop(engine);
    shutdown.shutdown().await;
}

/// Two CAs on one engine are independent: stopping one leaves the other
/// serving on its own face and route.
#[tokio::test]
async fn two_cas_on_one_engine() {
    let (engine, shutdown, handles) = engine(2).await;
    let mut hosts = Vec::new();
    for prefix in ["/demo/one", "/demo/two"] {
        let cfg = CaHostConfig {
            identity: n(&format!("{prefix}/CA")),
            prefix: n(prefix),
            ..ephemeral_cfg(vec![ChallengeSpec::Nop])
        };
        let prepared = prepare_at(&cfg, no_pib()).await.unwrap();
        hosts.push(prepared.start(&engine, CancellationToken::new()).unwrap());
    }
    assert_ne!(hosts[0].face_id, hosts[1].face_id);
    let mut clients: Vec<NdncertClient> = handles
        .into_iter()
        .zip(["/demo/one", "/demo/two"])
        .map(|(h, p)| NdncertClient::new(Consumer::from_handle(h), n(p)))
        .collect();
    let info = |p: &str| n(p).append("CA").append("INFO");
    assert!(ca_serves(&mut clients[0], &info("/demo/one")).await);
    assert!(ca_serves(&mut clients[1], &info("/demo/two")).await);

    let first = hosts.remove(0);
    first.stop().await;
    assert!(
        !ca_serves(&mut clients[0], &info("/demo/one")).await,
        "stopped"
    );
    assert!(
        ca_serves(&mut clients[1], &info("/demo/two")).await,
        "the other CA still serves"
    );
    hosts.remove(0).stop().await;
    drop(clients);
    drop(engine);
    shutdown.shutdown().await;
}

/// A memory keeper, and the same keeper as the process passes it.
fn memory_keeper() -> (
    Arc<ndn_security::keeper::MemoryKeeper>,
    Option<Arc<dyn ndn_security::SecretKeeper>>,
) {
    let keeper = Arc::new(ndn_security::keeper::MemoryKeeper::new());
    (
        Arc::clone(&keeper),
        Some(keeper as Arc<dyn ndn_security::SecretKeeper>),
    )
}

async fn prepare_kept(
    cfg: &CaHostConfig,
    pib: &Path,
    keeper: Option<Arc<dyn ndn_security::SecretKeeper>>,
) -> Result<PreparedCa, TrustRefusal> {
    PreparedCa::prepare(
        cfg.clone(),
        Arc::new(PibContextStore::new(pib)),
        None,
        keeper,
    )
    .await
}

/// Every file named as a plaintext private key under `dir`.
fn plaintext_keys(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(plaintext_keys(&path));
        } else if matches!(
            path.file_name().and_then(|f| f.to_str()),
            Some("private.pkcs8.der" | "private.key")
        ) {
            found.push(path);
        }
    }
    found
}

/// `protect --all` on a root device moves its root key (a `file` root), its
/// own admin device key and the CA key into the keychain together; the CA
/// host then starts and the root signs, both through the process's keeper,
/// with no plaintext key left; without a keeper the CA host refuses.
#[tokio::test]
async fn the_root_device_admin_and_ca_keys_protect_together() {
    let dir = tempfile::tempdir().unwrap();
    write_namespace_pib(dir.path()).await;
    let (_memory, keeper) = memory_keeper();
    let pib = FilePib::open(dir.path(), keeper.clone()).unwrap();
    let keys = pib.list_keys().unwrap();
    for held in [
        "/home/bob/KEY",
        "/home/bob/CA/KEY",
        "/home/bob/admin/desk/KEY",
    ] {
        assert!(
            keys.iter().any(|k| k.has_prefix(&n(held))),
            "{held} in {keys:?}"
        );
    }
    pib.protect_all().unwrap();
    for key in &keys {
        assert_eq!(
            pib.key_custody(key).unwrap(),
            Some(ndn_security::KeyCustody::OsKeyring),
            "{key}"
        );
    }
    assert_eq!(
        pib.new_keys().unwrap(),
        Some(ndn_security::KeyStore::OsKeyring)
    );
    assert_eq!(
        plaintext_keys(&dir.path().join("keys")),
        Vec::<PathBuf>::new()
    );

    let cfg = namespace_cfg(dir.path(), Vec::new());
    prepare_kept(&cfg, dir.path(), keeper.clone())
        .await
        .expect("the CA host opens its kept key");
    let roots = crate::root::key::open(dir.path(), keeper.clone()).unwrap();
    roots
        .store(None, "a test signs")
        .unwrap()
        .signer(None)
        .await
        .expect("the root opens through the keeper");

    let refused = prepare_kept(&cfg, dir.path(), None).await.err().unwrap();
    assert_eq!(refused.code, code::KEY_STORE_NOT_BUILT.code, "{refused:?}");
}

/// A CA host started while the keychain is locked does not serve: it is
/// refused `keychain-locked` naming its identity and key, retryable, with
/// what to do; once unlocked the same start serves.
#[tokio::test]
async fn a_ca_host_whose_key_is_locked_does_not_serve_and_says_why() {
    let dir = tempfile::tempdir().unwrap();
    write_namespace_pib(dir.path()).await;
    let (memory, keeper) = memory_keeper();
    FilePib::open(dir.path(), keeper.clone())
        .unwrap()
        .protect_all()
        .unwrap();
    memory.lock();

    let cfg = namespace_cfg(dir.path(), Vec::new());
    let refused = prepare_kept(&cfg, dir.path(), keeper.clone())
        .await
        .err()
        .unwrap();
    assert_eq!(refused.code, code::KEYCHAIN_LOCKED.code, "{refused:?}");
    assert!(refused.retry);
    assert_eq!(refused.param("identity"), Some("/home/bob/CA"));
    let key = refused.param("key").expect("the key is named").to_owned();
    assert!(key.starts_with("/home/bob/CA/KEY"), "{key}");
    assert!(refused.reason.contains("unlock"), "{}", refused.reason);

    memory.unlock();
    prepare_kept(&cfg, dir.path(), keeper)
        .await
        .expect("unlocked, the CA host serves");
}

//! Certificate renewal (`ndn_cert::renew_certificate`, the CA's built-in
//! `renewal` challenge) against a namespace CA wired in process: a device
//! holding a current certificate renews without a token and keeps its key; a
//! revoked key, an expired certificate, a non-renewable role (guest, by
//! default) and a proof by another key are refused; each role's certificates
//! last what the policy sets for that role; a member that renews before its
//! certificate lapses keeps its Data accepted, one that does not is refused.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use bytes::Bytes;
use ndn_cert::ca::{CaConfig, CaState};
use ndn_cert::challenge::ChallengeHandler;
use ndn_cert::roles::Role;
use ndn_cert::{
    CaExchange, CertError, HierarchicalPolicy, InviteLink, NewRootStore, RENEWAL_CHALLENGE,
    RenewalError, RolePolicy, TokenChallenge, TokenStore, adopt_with_tofu, anchor_fingerprint,
    ca_key_name, enroll_with_invite, init_namespace_in_pib, new_device_key_name, renew_certificate,
    renewal_proof_message,
};
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Data, Interest, Name};
use ndn_security::{
    CertCache, Ed25519Signer, FilePib, Keyring, SecurityManager, Signer, TrustError,
    ValidationResult, Validator,
};
use ndn_trust_envelope::TrustEnvelope;

fn ns() -> Name {
    "/home/bob".parse().unwrap()
}

/// Routes Interests straight into a `CaState`.
struct CaWire(Arc<CaState>);

impl CaExchange for CaWire {
    async fn express(&mut self, interest_wire: Bytes) -> Result<Data, CertError> {
        let proto = CertError::Transport;
        let interest =
            Interest::decode(interest_wire).map_err(|e| proto(format!("decode: {e:?}")))?;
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
            let wire = self
                .0
                .cert_for_interest(&interest.name, interest.selectors().can_be_prefix)
                .ok_or_else(|| proto(format!("no served cert {}", interest.name)))?;
            return Data::decode(Bytes::from(wire)).map_err(|e| proto(format!("{e:?}")));
        };
        let reply = DataBuilder::new(interest.name.as_ref().clone(), &body).sign_digest_sha256();
        Data::decode(reply).map_err(|e| proto(format!("{e:?}")))
    }
}

struct Namespace {
    ca: Arc<CaState>,
    ca_cert: ndn_security::Certificate,
    ca_key: Arc<dyn Signer>,
    context: Data,
    fingerprint: [u8; 32],
    _dir: tempfile::TempDir,
}

/// A namespace `/home/bob` made as `ndn-fwd init` makes it (its context names
/// the CA and lists every role in `DataRequiresCut`) whose CA redeems a member
/// and a guest token and issues under `policy` (a `RolePolicy` unless the
/// test says otherwise).
async fn namespace(policy: impl FnOnce(Name) -> Box<dyn ndn_cert::IssuancePolicy>) -> Namespace {
    let dir = tempfile::tempdir().unwrap();
    let pib = FilePib::create(dir.path(), None, ndn_security::keeper::KeyStore::File).unwrap();
    let root = init_namespace_in_pib(&pib, &ns(), "desk", false, &NewRootStore::File)
        .await
        .unwrap();
    let ca_key = ca_key_name(&ns());
    let mgr = SecurityManager::new();
    let ca_signer = pib.get_signer(&ca_key).unwrap();
    mgr.register_signer(ca_key.clone(), pib.get_signer(&ca_key).unwrap());
    mgr.cert_cache().insert(root.ca_cert.clone());
    let ca_cert = root.ca_cert.clone();
    let store = TokenStore::new();
    for (token, role) in [
        ("member-aa", "member"),
        ("member-bb", "member"),
        ("guest-gg", "guest"),
    ] {
        store
            .add_scoped(token, None, Some(ns().append(role)))
            .unwrap();
    }
    let challenges: Vec<Box<dyn ChallengeHandler>> = vec![Box::new(TokenChallenge::new(store))];
    let mut config = CaConfig::new(
        ns(),
        "namespace CA".to_string(),
        Duration::from_secs(90 * 86_400),
        Duration::from_secs(90 * 86_400),
        challenges,
        Box::new(HierarchicalPolicy),
    )
    .with_signing_key(ca_key);
    config.issuance = policy(ns());
    Namespace {
        ca: Arc::new(CaState::new(config, Arc::new(mgr))),
        ca_cert,
        ca_key: ca_signer,
        context: Data::decode(root.init.context_data.raw().clone()).unwrap(),
        fingerprint: anchor_fingerprint(&root.init.anchor),
        _dir: dir,
    }
}

fn role_policy(ns: Name) -> Box<dyn ndn_cert::IssuancePolicy> {
    Box::new(
        RolePolicy::new(ns)
            .with_validity(Role::Member, Duration::from_secs(30 * 86_400))
            .with_validity(Role::Guest, Duration::from_secs(7 * 86_400)),
    )
}

/// A device of the namespace: its keyring holds the context.
struct Device {
    keyring: Arc<Keyring>,
    key: Arc<dyn Signer>,
    cert: Data,
}

async fn enroll(ns: &Namespace, role: &str, token: &str, device: &str, seed: u8) -> Device {
    let keyring = Arc::new(Keyring::new());
    adopt_with_tofu(&keyring, &ns.context, &self::ns(), &ns.fingerprint).unwrap();
    let uri = TrustEnvelope::Invite {
        ca_prefix: "/home/bob".into(),
        identity_namespace: format!("/home/bob/{role}"),
        token: token.into(),
        ttl_secs: None,
        anchor_fingerprint: Some(ns.fingerprint),
        device: None,
    }
    .to_uri();
    let invite = InviteLink::from_uri(&uri).unwrap();
    let key_name = new_device_key_name(&invite.device_identity(device).unwrap()).unwrap();
    let key: Arc<dyn Signer> = Arc::new(Ed25519Signer::from_seed(&[seed; 32], key_name));
    let enrolled = enroll_with_invite(
        &keyring,
        None,
        &mut CaWire(Arc::clone(&ns.ca)),
        &invite,
        Arc::clone(&key),
        None,
    )
    .await
    .map_err(|f| f.error)
    .expect("the token enrolls the device");
    Device {
        keyring,
        key,
        cert: enrolled.issued.data,
    }
}

async fn renew(
    ns: &Namespace,
    device: &Device,
) -> Result<ndn_cert::IssuedCertificate, RenewalError> {
    renew_certificate(
        &device.keyring,
        &mut CaWire(Arc::clone(&ns.ca)),
        &device.cert,
        &[],
        Arc::clone(&device.key),
    )
    .await
}

fn lifetime_secs(cert: &ndn_security::Certificate) -> u64 {
    (cert.valid_until - cert.valid_from) / 1_000_000_000
}

fn cert_of(data: &Data) -> ndn_security::Certificate {
    ndn_security::Certificate::decode(data).unwrap()
}

/// The CA's verdict on a renewal request sent as-is (no client-side
/// checks): `signer` signs the request and the proof for `cert_name`.
async fn raw_renewal(
    ns: &Namespace,
    signer: Arc<dyn Signer>,
    cert_name: &Name,
) -> Result<Name, CertError> {
    let proof_key = Arc::clone(&signer);
    let cert_name = cert_name.clone();
    ndn_cert::client::enroll(
        &mut CaWire(Arc::clone(&ns.ca)),
        &self::ns(),
        signer,
        0,
        RENEWAL_CHALLENGE,
        move |round| {
            let proof_key = Arc::clone(&proof_key);
            let cert_name = cert_name.clone();
            async move {
                if round.round > 0 {
                    return Ok(None);
                }
                let proof = proof_key
                    .sign(&renewal_proof_message(&round.request_id, &cert_name))
                    .await?;
                let mut params = serde_json::Map::new();
                params.insert("cert_name".into(), cert_name.to_string().into());
                params.insert(
                    "signature".into(),
                    base64::engine::general_purpose::URL_SAFE_NO_PAD
                        .encode(&proof)
                        .into(),
                );
                Ok(Some(params))
            }
        },
    )
    .await
}

/// A device holding a current member certificate renews it without any
/// token: same identity, same key, a new certificate (valid for longer)
/// with the member lifetime, chained to the root.
#[tokio::test]
async fn a_valid_device_renews_without_a_token_and_keeps_its_key() {
    let ns = namespace(role_policy).await;
    let device = enroll(&ns, "member", "member-aa", "phone", 1).await;
    let old = cert_of(&device.cert);
    // Validity periods are stored to the second.
    std::thread::sleep(Duration::from_millis(1_100));

    let renewed = renew(&ns, &device)
        .await
        .expect("a current member certificate renews");
    assert!(
        renewed.cert.name.has_prefix(device.key.key_name()),
        "for the same key name"
    );
    assert_eq!(renewed.cert.public_key, old.public_key, "for the same key");
    assert!(
        renewed.cert.valid_until > old.valid_until,
        "a new certificate, valid for longer"
    );
    assert_eq!(renewed.issuer.as_ref(), Some(&ca_key_name(&self::ns())));
    assert!((30 * 86_400 - 60..=30 * 86_400 + 60).contains(&lifetime_secs(&renewed.cert)));

    // The renewed certificate renews in turn.
    let again = Device {
        cert: renewed.data,
        ..device
    };
    renew(&ns, &again)
        .await
        .expect("a renewed certificate renews again");
}

/// Each role's certificates last what the policy sets for that role.
#[tokio::test]
async fn per_role_lifetimes_are_honoured() {
    let ns = namespace(role_policy).await;
    let member = enroll(&ns, "member", "member-aa", "phone", 1).await;
    let guest = enroll(&ns, "guest", "guest-gg", "friend", 2).await;
    let member_secs = lifetime_secs(&cert_of(&member.cert));
    let guest_secs = lifetime_secs(&cert_of(&guest.cert));
    assert!(
        (30 * 86_400 - 60..=30 * 86_400 + 60).contains(&member_secs),
        "{member_secs}"
    );
    assert!(
        (7 * 86_400 - 60..=7 * 86_400 + 60).contains(&guest_secs),
        "{guest_secs}"
    );
}

/// The Data `device` signs under its own name, for the reader's `validate_durable`.
fn signed_by(device: &Device, who: &str) -> Data {
    signed_as(device.key.as_ref(), &format!("member/{who}"))
}

fn signed_as(key: &dyn Signer, who: &str) -> Data {
    let wire = DataBuilder::new(
        format!("/home/bob/{who}/msg").parse::<Name>().unwrap(),
        b"payload",
    )
    .sign_sync(key.sig_type(), Some(key.key_name()), |region| {
        key.sign_sync(region).unwrap()
    });
    Data::decode(wire).unwrap()
}

/// Every role's lapsed keys are refused until ended (the context a namespace
/// makes lists all four), so a device that renews before its certificate
/// lapses must never wait: a member that renewed keeps its Data accepted past
/// the old certificate's NotAfter by the reader's clock, while one that did
/// not renew is refused from then on.
#[tokio::test]
async fn a_member_that_renews_before_expiry_keeps_its_data_accepted_across_the_old_not_after() {
    let ns = namespace(|ns| {
        Box::new(RolePolicy::new(ns).with_validity(Role::Member, Duration::from_secs(6)))
    })
    .await;
    let phone = enroll(&ns, "member", "member-aa", "phone", 1).await;
    let tablet = enroll(&ns, "member", "member-bb", "tablet", 2).await;
    let old = cert_of(&phone.cert);
    // Validity periods are stored to the second: renewing later gives a
    // later NotAfter, and a device enrolled a moment after the phone may be
    // enrolled in the next second, so its NotAfter is up to a second later
    // than the phone's. Renewing two seconds on puts the renewed NotAfter
    // past both.
    std::thread::sleep(Duration::from_millis(2_100));
    let renewed = renew(&ns, &phone)
        .await
        .expect("a current member certificate renews");
    assert!(renewed.cert.valid_until > old.valid_until);

    // A reader of the namespace: its keyring holds the context, its cache the
    // CA's certificate and the members' certificates.
    let keyring = Arc::new(Keyring::new());
    adopt_with_tofu(&keyring, &ns.context, &self::ns(), &ns.fingerprint).unwrap();
    let certs = Arc::new(CertCache::new());
    certs.insert(ns.ca_cert.clone());
    certs.insert(cert_of(&phone.cert));
    certs.insert(renewed.cert.clone());
    certs.insert(cert_of(&tablet.cert));
    let reader = Validator::with_keyring(keyring, certs, None, 5);
    let from_phone = signed_by(&phone, "phone");
    let from_tablet = signed_by(&tablet, "tablet");
    for (who, data) in [("phone", &from_phone), ("tablet", &from_tablet)] {
        let result = reader.validate_durable(data).await;
        assert!(
            matches!(result, ValidationResult::Valid(_)),
            "{who} before any certificate lapsed: {result:?}"
        );
    }

    // Past the old certificates' NotAfter (the reader's clock; the tablet's
    // may be a second after the phone's), before the renewed one's.
    let now_ns = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64
    };
    let both_lapsed = old.valid_until.max(cert_of(&tablet.cert).valid_until);
    while now_ns() <= both_lapsed {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        renewed.cert.is_valid_at(now_ns()),
        "the renewed certificate is still valid"
    );
    let result = reader.validate_durable(&from_phone).await;
    assert!(
        matches!(result, ValidationResult::Valid(_)),
        "an honest member that renewed was refused: {result:?}"
    );
    let result = reader.validate_durable(&from_tablet).await;
    assert!(
        matches!(result, ValidationResult::Invalid(TrustError::Lapsed { .. })),
        "a member that did not renew was accepted past its certificate: {result:?}"
    );
}

/// sc1 (SHAPES-DATA-CORE §13.5, CC1), under the generated schema: a device's old key certifies no
/// new key of the same device. Its thief's certificate for the new key, with the real public key
/// and a later NotBefore, decides nothing and is not genuine, before and beside the CA's.
#[tokio::test]
async fn sc1_an_old_key_of_the_device_certifies_no_new_one() {
    let ns = namespace(role_policy).await;
    let old = enroll(&ns, "member", "member-aa", "laptop", 1).await;
    // Its new key, certified by the CA, as after the old one expired.
    let name: Name = "/home/bob/member/laptop/KEY/2".parse().unwrap();
    let key = Arc::new(Ed25519Signer::from_seed(&[2; 32], name.clone()));
    let day = 86_400_000_000_000;
    let from = cert_of(&old.cert).valid_from;
    let certified = async |by: &dyn Signer, version: u64, from: u64| {
        let at = name.clone().append("NDNCERT").append_version(version);
        let wire =
            ndn_security::encode_cert_data(&at, &key.public_key_bytes(), by, from, from + 30 * day)
                .await
                .unwrap();
        Data::decode(wire).unwrap()
    };
    let new = Device {
        keyring: Arc::clone(&old.keyring),
        cert: certified(ns.ca_key.as_ref(), 1, from).await,
        key: Arc::clone(&key) as Arc<dyn Signer>,
    };
    let genuine = cert_of(&new.cert);
    let forged = cert_of(&certified(old.key.as_ref(), 2, from + day).await);
    let certs = Arc::new(CertCache::new());
    certs.insert(ns.ca_cert.clone());
    certs.insert(cert_of(&old.cert));
    let reader = Validator::with_keyring(Arc::clone(&new.keyring), Arc::clone(&certs), None, 5);
    let data = signed_by(&new, "laptop");
    assert!(certs.insert_unverified(forged.clone()));
    let a = reader.authenticate_durable(&data).await;
    assert!(!a.decided, "{:?}", a.result);
    assert!(!reader.is_genuine(&forged));
    assert!(reader.is_genuine(&genuine));
    // Dropped with the walk, it no longer stands before the CA's.
    assert!(certs.insert_unverified(genuine));
    let a = reader.authenticate_durable(&data).await;
    assert!(
        a.decided && matches!(a.result, ValidationResult::Valid(_)),
        "{:?}",
        a.result
    );
}

const DAY: u64 = 86_400_000_000_000;

/// An admin laptop with an old key the CA certified, and a new one; a reader's cache with the
/// CA's certificate and the old key's.
struct Admin {
    ca: Arc<dyn Signer>,
    old: Ed25519Signer,
    key: Ed25519Signer,
    /// When its certificates begin.
    from: u64,
    certs: Arc<CertCache>,
    reader: Validator,
}

impl Admin {
    async fn new() -> Admin {
        let ns = namespace(role_policy).await;
        let key = |i: u8| {
            let name = format!("/home/bob/admin/laptop/KEY/{i}");
            Ed25519Signer::from_seed(&[i; 32], name.parse().unwrap())
        };
        let keyring = Arc::new(Keyring::new());
        adopt_with_tofu(&keyring, &ns.context, &self::ns(), &ns.fingerprint).unwrap();
        let certs = Arc::new(CertCache::new());
        certs.insert(ns.ca_cert.clone());
        let w = Admin {
            ca: Arc::clone(&ns.ca_key),
            old: key(1),
            key: key(2),
            from: ns.ca_cert.valid_from,
            reader: Validator::with_keyring(keyring, Arc::clone(&certs), None, 5),
            certs,
        };
        let (from, until) = (w.from, w.from + 30 * DAY);
        w.certs
            .insert(certified(&w.old, "NDNCERT", w.ca.as_ref(), from, until).await);
        w
    }

    /// The new key's public key at `<new key>/<issuer>/<version>`, signed by the CA or, with
    /// `ndncert-approve`, by the old key.
    async fn packet(&self, issuer: &str, from: u64, until: u64) -> ndn_security::Certificate {
        let by: &dyn Signer = if issuer == "NDNCERT" {
            self.ca.as_ref()
        } else {
            &self.old
        };
        certified(&self.key, issuer, by, from, until).await
    }
}

/// `key`'s public key at `<key>/<issuer>/1`, signed by `by`.
async fn certified(
    key: &Ed25519Signer,
    issuer: &str,
    by: &dyn Signer,
    from: u64,
    until: u64,
) -> ndn_security::Certificate {
    let at = key.key_name().clone().append(issuer).append_version(1);
    let public = key.public_key_bytes();
    let wire = ndn_security::encode_cert_data(&at, &public, by, from, until).await;
    cert_of(&Data::decode(wire.unwrap()).unwrap())
}

/// The same for an admin device, whose key the schema lets sign decisions named like
/// certificates (`<key>/ndncert-approve/<id>`): such a packet ends no search for the CA's.
#[tokio::test]
async fn sc1_an_admin_s_decision_is_no_certificate() {
    let w = Admin::new().await;
    let (v, certs, from) = (&w.reader, &w.certs, w.from);
    let genuine = w.packet("NDNCERT", from, from + 30 * DAY).await;
    let decision = w
        .packet("ndncert-approve", from + DAY, from + 400 * DAY)
        .await;
    let data = signed_as(&w.key, "admin/laptop");
    assert!(certs.insert_unverified(decision.clone()));
    let a = v.authenticate_durable(&data).await;
    assert!(!a.decided, "{:?}", a.result);
    assert!(!v.is_genuine(&decision) && v.is_genuine(&genuine));
    assert!(certs.insert_unverified(genuine));
    let a = v.authenticate_durable(&data).await;
    assert!(a.decided && matches!(a.result, ValidationResult::Valid(_)));
}

/// Nor does such a packet, valid now and with the same public key, renew a lapsed key.
#[tokio::test]
async fn sc1_an_admin_s_decision_renews_no_lapsed_key() {
    let w = Admin::new().await;
    let (v, certs, from) = (&w.reader, &w.certs, w.from);
    let ended = w.packet("NDNCERT", from - 9 * DAY, from - 8 * DAY).await;
    certs.insert(ended.clone());
    let decision = w.packet("ndncert-approve", from, from + 400 * DAY).await;
    let data = signed_as(&w.key, "admin/laptop");
    assert!(certs.insert_unverified(decision));
    for result in [
        v.validate_durable_cached(&data).await.0,
        v.validate_durable(&data).await,
    ] {
        assert!(
            matches!(result, ValidationResult::Invalid(TrustError::Lapsed { .. })),
            "{result:?}"
        );
    }
    let held = certs.all(w.key.key_name());
    assert!(held.len() == 1 && held[0].name == ended.name);
}

/// A guest is not renewable by default, so guest access ends at expiry; a
/// policy may make it renewable.
#[tokio::test]
async fn a_guest_cannot_renew_by_default() {
    let ns = namespace(role_policy).await;
    let guest = enroll(&ns, "guest", "guest-gg", "friend", 2).await;
    let refused = renew(&ns, &guest).await;
    assert!(
        matches!(refused, Err(RenewalError::Refused { .. })),
        "{refused:?}"
    );

    let ns = namespace(|ns| Box::new(RolePolicy::new(ns).with_renewable(Role::Guest, true))).await;
    let guest = enroll(&ns, "guest", "guest-gg", "friend", 2).await;
    renew(&ns, &guest)
        .await
        .expect("a policy may make guests renewable");
}

/// A key the CA revoked is never renewed, whichever certificate of it the
/// device presents.
#[tokio::test]
async fn a_revoked_key_cannot_renew() {
    let ns = namespace(role_policy).await;
    let device = enroll(&ns, "member", "member-aa", "phone", 1).await;
    let renewed = renew(&ns, &device)
        .await
        .expect("renews before the revocation");
    let revoked = ns.ca.revoke_issued_under(device.key.key_name());
    assert!(!revoked.revoked.is_empty());

    for cert in [
        Data::decode(device.cert.raw().clone()).unwrap(),
        renewed.data,
    ] {
        let presenting = Device {
            keyring: Arc::clone(&device.keyring),
            key: Arc::clone(&device.key),
            cert,
        };
        let refused = renew(&ns, &presenting).await;
        assert!(
            matches!(refused, Err(RenewalError::Refused { .. })),
            "{refused:?}"
        );
    }
}

/// An expired certificate cannot renew: the device refuses before sending
/// anything, and the CA refuses a request that is sent anyway.
#[tokio::test]
async fn an_expired_certificate_cannot_renew() {
    let ns = namespace(|ns| {
        Box::new(RolePolicy::new(ns).with_validity(Role::Member, Duration::from_secs(2)))
    })
    .await;
    let device = enroll(&ns, "member", "member-aa", "phone", 1).await;
    std::thread::sleep(Duration::from_millis(3_100));

    let refused = renew(&ns, &device).await;
    match &refused {
        Err(e @ RenewalError::Expired { .. }) => {
            assert!(e.to_string().contains("re-enrol"), "{e}");
        }
        other => panic!("{other:?}"),
    }

    let cert_name = (*cert_of(&device.cert).name).clone();
    let at_ca = raw_renewal(&ns, Arc::clone(&device.key), &cert_name).await;
    match &at_ca {
        Err(CertError::ChallengeFailed(why)) => {
            assert!(
                why.contains("re-enrol") && !why.contains("renews"),
                "an expired device re-enrols, it does not renew: {why}"
            );
        }
        other => panic!("{other:?}"),
    }
}

/// Renewal proves possession of the certified key: another key cannot renew
/// someone's certificate, for itself or by naming it.
#[tokio::test]
async fn another_key_cannot_renew_a_certificate() {
    let ns = namespace(role_policy).await;
    let phone = enroll(&ns, "member", "member-aa", "phone", 1).await;
    let cert_name = (*cert_of(&phone.cert).name).clone();

    // Another key, under the phone's name: not the certified public key.
    let mallory: Arc<dyn Signer> = Arc::new(Ed25519Signer::from_seed(
        &[9; 32],
        phone.key.key_name().clone(),
    ));
    let refused = raw_renewal(&ns, mallory, &cert_name).await;
    assert!(refused.is_err(), "{refused:?}");

    // Another enrolled device's key naming the phone's certificate.
    let laptop = enroll(&ns, "member", "member-bb", "laptop", 3).await;
    let refused = raw_renewal(&ns, Arc::clone(&laptop.key), &cert_name).await;
    assert!(refused.is_err(), "{refused:?}");
}

/// A CA whose issuance policy does not renew does not offer renewal.
#[tokio::test]
async fn a_ca_that_does_not_renew_refuses() {
    let renewing = namespace(role_policy).await;
    let device = enroll(&renewing, "member", "member-aa", "phone", 1).await;
    let plain = namespace(|_| Box::new(ndn_cert::AcceptAllIssuance)).await;
    let refused = renew(&plain, &device).await;
    assert!(
        matches!(refused, Err(RenewalError::Refused { .. })),
        "{refused:?}"
    );
}

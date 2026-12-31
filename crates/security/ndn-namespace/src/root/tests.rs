//! The root-device operations on a PIB holding the roots of two namespaces
//! (`/a`, `/c`): each acts on the namespace named (or the only one / the
//! one covering the name) and leaves the other alone; refusals are asserted
//! by code and params, secrets by what was asked, in order.

use parking_lot::Mutex;
use std::path::{Path, PathBuf};

use ndn_cert::report::{ContextRefreshInfo, TrustRefusal, code};
use ndn_cert::{
    KitFormat, NewRootStore, PolicyInput, RootSecret, RootStoreKind, YubikeyKit,
    init_namespace_in_pib, read_stored_context,
};
use ndn_packet::{Data, Name};
use ndn_security::FilePib;
use tempfile::TempDir;

use super::init::{InitNamespace, InitRequest, RootStoreChoice, YubikeyRoot};
use super::kit::{KitRequest, KitSpec};
use super::recover::RecoverRequest;
use super::*;
use crate::admin::{HandedOver, SinkError};

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

/// Secrets from memory: every passphrase is `passphrase`, the kit words
/// those set; anything else is unavailable. Records each request.
struct Secrets {
    passphrase: &'static [u8],
    words: Mutex<Option<String>>,
    asked: Mutex<Vec<SecretRequest>>,
}

impl Secrets {
    fn new(passphrase: &'static [u8]) -> Self {
        Self {
            passphrase,
            words: Mutex::new(None),
            asked: Mutex::new(Vec::new()),
        }
    }

    fn asked(&self) -> Vec<SecretRequest> {
        self.asked.lock().clone()
    }
}

#[async_trait::async_trait]
impl SecretSource for Secrets {
    async fn secret(&self, request: &SecretRequest) -> Result<RootSecret, RootError> {
        self.asked.lock().push(request.clone());
        let unavailable = || {
            RootError::new(code::SECRET_UNAVAILABLE, "no secret was given")
                .with("secret", request.kind.as_str())
        };
        match request.kind {
            SecretKind::RootPassphrase | SecretKind::KitPassphrase => {
                Ok(RootSecret::new(self.passphrase.to_vec()))
            }
            SecretKind::KitWords => self
                .words
                .lock()
                .clone()
                .map(|w| RootSecret::new(w.into_bytes()))
                .ok_or_else(unavailable),
            SecretKind::RootPin | SecretKind::KitPin => Err(unavailable()),
        }
    }
}

/// The running device as reached.
enum Device {
    /// Nothing listens: versions are kept for its next start.
    NotRunning,
    /// A device using the PIB at the path, which refuses every version.
    Refusing(PathBuf),
}

#[async_trait::async_trait]
impl RunningDevice for Device {
    fn address(&self) -> String {
        "test-socket".into()
    }

    async fn collections(
        &self,
        _: &[collections::LostKey],
        _: Option<&ndn_security::Certificate>,
    ) -> Result<Vec<collections::KeptOfKey>, RootError> {
        Ok(Vec::new())
    }

    fn collections_done(&self, _: bool) {}

    async fn reach(&self) -> Result<Reach, RootError> {
        Ok(match self {
            Device::NotRunning => Reach::NotRunning {
                error: "nothing listens".into(),
            },
            Device::Refusing(pib) => Reach::Running(Box::new(Session(pib.clone()))),
        })
    }
}

struct Session(PathBuf);

#[async_trait::async_trait]
impl DeviceSession for Session {
    async fn pib(&self) -> Result<PathBuf, RootError> {
        Ok(self.0.clone())
    }

    async fn take(&self, _data: &Data) -> Result<ContextRefreshInfo, SinkError<RootError>> {
        Err(SinkError::Refused(TrustRefusal::new(
            code::HAND_OVER_REFUSED,
            "refused",
        )))
    }

    async fn refresh(&self, _namespace: &Name) -> Result<Option<ContextRefreshInfo>, RootError> {
        Err(RootError::new(
            code::DEVICE_FAILED,
            "not asked in these tests",
        ))
    }

    async fn adopt(&self, _adoption: &device::Adoption<'_>) -> Result<u64, RootError> {
        Err(RootError::new(
            code::DEVICE_FAILED,
            "not asked in these tests",
        ))
    }

    async fn forget(&self, _namespace: &Name) -> Result<(), RootError> {
        Err(RootError::new(
            code::DEVICE_FAILED,
            "not asked in these tests",
        ))
    }

    async fn route(
        &self,
        _namespace: &Name,
        _endpoints: &[std::net::SocketAddr],
    ) -> Result<Vec<super::device::RecoveryLink>, RootError> {
        Err(RootError::new(
            code::DEVICE_FAILED,
            "not asked in these tests",
        ))
    }

    async fn unroute(&self, _namespace: &Name, _links: &[super::device::RecoveryLink]) {}
}

/// A PIB holding the roots of `/a` and `/c` (plaintext roots: no secret).
async fn two_roots() -> (TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let pib = FilePib::create(dir.path(), None, ndn_security::keeper::KeyStore::File).unwrap();
    for ns in ["/a", "/c"] {
        init_namespace_in_pib(&pib, &n(ns), "desk", false, &NewRootStore::File)
            .await
            .unwrap();
    }
    let path = dir.path().to_path_buf();
    (dir, path)
}

/// The held versions of `/a` and `/c`.
fn versions(pib: &Path) -> (u64, u64) {
    let v = |ns| {
        read_stored_context(pib, &n(ns))
            .unwrap()
            .unwrap()
            .0
            .version()
    };
    (v("/a"), v("/c"))
}

fn word_kit(namespace: Option<&str>) -> KitRequest {
    KitRequest {
        pib_dir: PathBuf::new(),
        keeper: None,
        namespace: namespace.map(n),
        format: KitFormat::Words,
        out: None,
        yubikey: YubikeyKit {
            serial: None,
            slot: ndn_cert::recovery::DEFAULT_KIT_SLOT.to_string(),
            touch_policy: "always".to_string(),
        },
        replace_slot: false,
        escrow: false,
    }
}

#[track_caller]
fn assert_code(e: &RootError, kind: ndn_cert::report::RefusalCode) {
    assert!(e.is(kind), "{} expected, got {:?}", kind.code, e.refusal);
}

#[tokio::test]
async fn several_roots_and_none_named_is_refused_listing_them() {
    let (_dir, pib) = two_roots().await;
    let secrets = Secrets::new(b"unused");
    let request = KitRequest {
        pib_dir: pib.clone(),
        ..word_kit(None)
    };
    let refusals = [
        kit::create(
            request,
            end_keys::Ending::none(),
            &Device::NotRunning,
            &secrets,
        )
        .await
        .err()
        .unwrap(),
        schema::root_of(&pib, None, None).err().unwrap(),
        key::open(&pib, None)
            .unwrap()
            .move_to(None, RootStoreKind::SealedFile, &secrets)
            .await
            .err()
            .unwrap(),
    ];
    for e in &refusals {
        assert_code(e, code::SEVERAL_NAMESPACES);
        assert_eq!(e.param("namespaces"), Some("/a,/c"));
        assert_eq!(e.param("count"), Some("2"));
    }
    // A namespace named whose root this PIB does not hold.
    let roots = key::open(&pib, None).unwrap();
    for e in [
        schema::root_of(&pib, None, Some(&n("/b"))).err().unwrap(),
        roots.status(Some(&n("/b"))).err().unwrap(),
    ] {
        assert_code(&e, code::OTHER_NAMESPACE_ROOT);
        assert_eq!(e.param("requested"), Some("/b"));
        assert_eq!(e.param("namespace"), Some("/a,/c"));
    }
    let listed: Vec<Name> = roots
        .status(None)
        .unwrap()
        .into_iter()
        .map(|s| s.namespace)
        .collect();
    assert_eq!(listed, vec![n("/a"), n("/c")]);
    assert!(secrets.asked().is_empty(), "nothing asked before a refusal");
    assert_eq!(versions(&pib), (1, 1));
}

#[tokio::test]
async fn init_adds_a_root_beside_the_others_and_never_replaces_one() {
    let (_dir, pib) = two_roots().await;
    let secrets = Secrets::new(b"correct horse");
    let request = |ns: &str, root| InitRequest {
        pib_dir: pib.clone(),
        namespace: InitNamespace::Named(n(ns)),
        device: "desk".into(),
        force: false,
        stated: PolicyInput::default(),
        root,
        keeper: None,
        key_store: Some(ndn_security::KeyStore::File),
    };
    let made = init::init(request("/b", RootStoreChoice::SealedFile), &secrets)
        .await
        .unwrap();
    assert_eq!(made.persisted.init.context.namespace(), &n("/b"));
    assert_eq!(
        secrets.asked(),
        vec![SecretRequest {
            kind: SecretKind::RootPassphrase,
            purpose: SecretPurpose::CreateRoot,
            confirm: true,
        }]
    );
    let kinds: Vec<(Name, RootStoreKind)> = key::open(&pib, None)
        .unwrap()
        .status(None)
        .unwrap()
        .into_iter()
        .map(|s| (s.namespace, s.store.kind))
        .collect();
    assert_eq!(
        kinds,
        vec![
            (n("/a"), RootStoreKind::File),
            (n("/b"), RootStoreKind::SealedFile),
            (n("/c"), RootStoreKind::File),
        ]
    );
    let again = init::init(request("/a", RootStoreChoice::File), &secrets)
        .await
        .err()
        .unwrap();
    assert_code(&again, code::ALREADY_INITIALIZED);
    assert_eq!(versions(&pib), (1, 1));
}

/// `init` of a self-certifying namespace names it from its new root key,
/// and refuses — before anything is asked or made — a name that key does
/// not make, a self-certifying name given as an ordinary one, and a YubiKey
/// (it takes no Ed25519 key).
#[tokio::test]
async fn init_names_a_self_certifying_namespace_from_its_new_root() {
    let (_dir, pib) = two_roots().await;
    let secrets = Secrets::new(b"correct horse");
    let request = |namespace, root| InitRequest {
        pib_dir: pib.clone(),
        namespace,
        device: "desk".into(),
        force: false,
        stated: PolicyInput::default(),
        root,
        keeper: None,
        key_store: Some(ndn_security::KeyStore::File),
    };
    let someone = ndn_security::self_certifying::self_certifying_name(&[5; 32]);
    for refused in [
        request(
            InitNamespace::self_certifying(Some(someone.clone())).unwrap(),
            RootStoreChoice::SealedFile,
        ),
        request(
            InitNamespace::Named(someone.clone()),
            RootStoreChoice::SealedFile,
        ),
        request(
            InitNamespace::self_certifying(None).unwrap(),
            RootStoreChoice::YubikeyPiv(YubikeyRoot::default()),
        ),
    ] {
        let refused = init::init(refused, &secrets).await.err().unwrap();
        assert_code(&refused, code::ROOT_BAD_REQUEST);
        assert!(refused.to_string().contains("self-certifying"), "{refused}");
    }
    assert!(secrets.asked().is_empty(), "nothing asked before a refusal");
    assert_eq!(versions(&pib), (1, 1));

    let namespace = InitNamespace::self_certifying(None).unwrap();
    let InitNamespace::SelfCertifying { key, .. } = &namespace else {
        unreachable!()
    };
    let expected = key.namespace();
    let made = init::init(request(namespace, RootStoreChoice::SealedFile), &secrets)
        .await
        .unwrap();
    assert_eq!(made.persisted.init.context.namespace(), &expected);
    assert_eq!(
        made.persisted.init.anchor.public_key.as_ref(),
        &key_public(&expected, &made)[..]
    );
    // Its genesis, the root alone, then version 2 with the rest; a key
    // made now is looked for nowhere.
    let genesis = made.persisted.init.genesis.as_ref().unwrap();
    assert_eq!(genesis.context().version(), 1);
    assert!(genesis.context().ca_endpoints().is_empty());
    assert_eq!(made.persisted.init.context.version(), 2);
    assert_eq!(
        made.persisted.init.genesis_check,
        Some(ndn_cert::GenesisCheck::NewKey)
    );
}

/// The root public key whose SHA-256 `ns` names, checked.
fn key_public(ns: &Name, made: &init::Initialized) -> [u8; 32] {
    let pk: [u8; 32] = made
        .persisted
        .init
        .anchor
        .public_key
        .as_ref()
        .try_into()
        .unwrap();
    assert_eq!(
        ndn_security::self_certifying::self_certifying_name(&pk),
        *ns
    );
    pk
}

#[tokio::test]
async fn a_revocation_changes_only_the_namespace_of_the_name() {
    let (_dir, pib) = two_roots().await;
    let secrets = Secrets::new(b"unused");
    let key = n("/a/member/phone/KEY/k");

    let planned = revoke::plan(&pib, None, &key, None, None).unwrap();
    assert_eq!(planned.root.context.namespace(), &n("/a"));
    let other = revoke::plan(&pib, None, &key, Some(&n("/c")), None)
        .err()
        .unwrap();
    assert_code(&other, code::REVOKE_OTHER_NAMESPACE);
    assert_eq!(other.param("namespace"), Some("/a"));
    assert_eq!(other.param("requested"), Some("/c"));
    let outside = revoke::plan(&pib, None, &n("/b/member/x/KEY/k"), None, None)
        .err()
        .unwrap();
    assert_code(&outside, code::REVOKE_OUTSIDE_NAMESPACE);

    // A running device of another PIB is refused before the root unlocks.
    let elsewhere = tempfile::tempdir().unwrap();
    let refused = revoke::revoke(
        planned,
        &key,
        end_keys::Ending::none(),
        &pib,
        &Device::Refusing(elsewhere.path().to_path_buf()),
        &secrets,
    )
    .await
    .unwrap_err();
    assert_code(&refused, code::DEVICE_OTHER_PIB);

    // The running device refuses the version: nothing changed.
    let refused = revoke::revoke(
        revoke::plan(&pib, None, &key, None, None).unwrap(),
        &key,
        end_keys::Ending::none(),
        &pib,
        &Device::Refusing(pib.clone()),
        &secrets,
    )
    .await
    .unwrap_err();
    assert_code(&refused, code::VERSION_NOT_TAKEN);
    assert_eq!(refused.param("cause"), Some("hand-over-refused"));
    assert_eq!(
        (refused.param("held_version"), refused.param("version")),
        (Some("1"), Some("2"))
    );
    assert_eq!(versions(&pib), (1, 1));

    // No device runs: v2 of /a is kept for its next start; /c is untouched.
    let revoked = revoke::revoke(
        revoke::plan(&pib, None, &key, None, None).unwrap(),
        &key,
        end_keys::Ending::none(),
        &pib,
        &Device::NotRunning,
        &secrets,
    )
    .await
    .unwrap();
    assert_eq!(revoked.namespace, n("/a"));
    assert_eq!((revoked.held_version, revoked.version), (1, 2));
    assert_eq!(revoked.revoked, vec![key.clone()]);
    assert!(matches!(revoked.handed_over, HandedOver::Stored { .. }));
    assert_eq!(versions(&pib), (2, 1));

    let again = revoke::plan(&pib, None, &key, None, None).unwrap();
    assert!(again.adding.is_empty());
    let nothing = revoke::revoke(
        again,
        &key,
        end_keys::Ending::none(),
        &pib,
        &Device::NotRunning,
        &secrets,
    )
    .await
    .unwrap_err();
    assert_code(&nothing, code::NOTHING_TO_SIGN);
    assert!(secrets.asked().is_empty(), "plaintext roots need no secret");
}

/// A cut of a key the revocation adds is signed beside it, and its
/// manifest packets are stored beside the contexts (the running device
/// serves them); a cut of another key is `cut-refused` before anything is
/// asked. A re-admission adds full names of the key's device log to that
/// cut, and is refused by code for a key without a cut and a name outside
/// its log; names the cut accepts already are `nothing-to-sign`.
#[tokio::test]
async fn a_revocation_with_a_cut_and_a_readmission_into_it() {
    use ndn_cert::{CutFile, GivenCut};
    use ndn_packet::NameComponent;
    use ndn_security::RevocationCut;

    let (_dir, pib) = two_roots().await;
    let secrets = Secrets::new(b"unused");
    let key = n("/a/member/phone/KEY/k");
    let log = ndn_cert::device_log_of(&key);
    let bounded = |key: &Name| {
        let notes = ndn_cert::device_log_of(key).append("notes");
        let entries: Vec<(Name, u64, [u8; 32])> =
            (1..=4).map(|s| (notes.clone(), s, [s as u8; 32])).collect();
        let built = ndn_security::cut_manifest::build(&n("/a"), key, &entries).unwrap();
        let mut cut = RevocationCut::new(key.clone());
        cut.add_run(&notes, 1, 4);
        cut.set_key_digest([3; 32]);
        cut.set_manifest(built.root).unwrap();
        let mut file = CutFile::new(cut);
        file.held_before = Some(1_000);
        file.manifest = built.packets;
        GivenCut { file, lost: 1_000 }
    };
    let given = bounded(&key);
    let signed = given.clone().into_signed_file();
    let cut = signed.cut.clone();

    let other = bounded(&n("/a/member/tablet/KEY/t"));
    let refused = revoke::plan(&pib, None, &key, None, Some(other))
        .err()
        .unwrap();
    assert_code(&refused, code::CUT_REFUSED);

    let planned = revoke::plan(&pib, None, &key, None, Some(given.clone())).unwrap();
    let revoked = revoke::revoke(
        planned,
        &key,
        end_keys::Ending::none(),
        &pib,
        &Device::NotRunning,
        &secrets,
    )
    .await
    .unwrap();
    assert_eq!(revoked.cut.as_ref(), Some(&signed));
    let (held, _) = read_stored_context(&pib, &n("/a")).unwrap().unwrap();
    assert_eq!(held.revocation_cut(&key), Some(&cut));
    let stored: Vec<_> = ndn_cert::read_cut_manifest_packets(&pib, &n("/a"))
        .unwrap()
        .into_iter()
        .map(|(_, wire)| wire.unwrap())
        .collect();
    assert_eq!(stored.len(), given.file.manifest.len());
    assert!(given.file.manifest.iter().all(|p| stored.contains(p)));

    let full = |seq: u64| {
        log.clone()
            .append("notes")
            .append_component(NameComponent::sequence_num(seq))
            .append_component(NameComponent::new(
                ndn_packet::tlv_type::IMPLICIT_SHA256,
                bytes::Bytes::from(vec![seq as u8; 32]),
            ))
    };
    let planned = readmit::plan(&pib, None, &key, &[full(7)], None).unwrap();
    assert_eq!(planned.adding, vec![full(7)]);
    let readmitted = readmit::readmit(
        planned,
        end_keys::Ending::none(),
        &pib,
        &Device::NotRunning,
        &secrets,
    )
    .await
    .unwrap();
    assert_eq!((readmitted.held_version, readmitted.version), (2, 3));
    let (held, _) = read_stored_context(&pib, &n("/a")).unwrap().unwrap();
    let readmitted_cut = held.revocation_cut(&key).unwrap();
    assert_eq!(readmitted_cut.exact(), &[full(7)]);
    assert_eq!(readmitted_cut.ranges(), cut.ranges());

    for (asked, names, expected) in [
        (
            n("/a/member/tablet/KEY/t"),
            vec![full(7)],
            code::READMIT_NO_CUT,
        ),
        (
            key.clone(),
            vec![n("/a/member/phone/32=log/notes")],
            code::READMIT_REFUSED,
        ),
    ] {
        let refused = readmit::plan(&pib, None, &asked, &names, None)
            .err()
            .unwrap();
        assert_code(&refused, expected);
    }
    let nothing = readmit::readmit(
        readmit::plan(&pib, None, &key, &[full(7), full(2)], None).unwrap(),
        end_keys::Ending::none(),
        &pib,
        &Device::NotRunning,
        &secrets,
    )
    .await
    .unwrap_err();
    assert_code(&nothing, code::NOTHING_TO_SIGN);
    assert_eq!(versions(&pib), (3, 1));
}

/// A cut file whose cut names a tip of the key's device log and no
/// manifest is signed beside the revocation: no manifest packet is stored
/// or asked for, and the version holds the cut with its tip.
#[tokio::test]
async fn a_revocation_with_a_tip_cut_signs_without_a_manifest() {
    use ndn_cert::{CutFile, GivenCut};
    use ndn_security::RevocationCut;

    let (_dir, pib) = two_roots().await;
    let secrets = Secrets::new(b"unused");
    let key = n("/a/member/phone/KEY/k");
    let notes = ndn_cert::device_log_of(&key).append("notes");
    let mut cut = RevocationCut::new(key.clone());
    cut.add_tip(&notes, 4, [9; 32]);
    cut.set_key_digest([3; 32]);
    let mut file = CutFile::new(cut.clone());
    file.held_before = Some(1_000);
    let given = GivenCut { file, lost: 1_000 };

    let planned = revoke::plan(&pib, None, &key, None, Some(given.clone())).unwrap();
    let revoked = revoke::revoke(
        planned,
        &key,
        end_keys::Ending::none(),
        &pib,
        &Device::NotRunning,
        &secrets,
    )
    .await
    .unwrap();
    let signed = given.into_signed_file();
    assert_eq!(revoked.cut.as_ref(), Some(&signed));
    let (held, _) = read_stored_context(&pib, &n("/a")).unwrap().unwrap();
    let held_cut = held.revocation_cut(&key).unwrap();
    assert_eq!(held_cut, &signed.cut);
    assert_eq!(held_cut.manifest(), None);
    assert_eq!(held_cut.tip_for(&notes).map(|t| t.seq), Some(4));
    assert!(
        ndn_cert::read_cut_manifest_packets(&pib, &n("/a"))
            .unwrap()
            .is_empty(),
        "a tip cut names no manifest: none is stored"
    );
}

/// lt1: a version that newly revokes a device key says when the key was lost, though no cut was
/// given and no certificate of the key is held: what the person said, else the moment signing
/// began. The cut it says it in accepts nothing. Ending keys says it too.
#[tokio::test]
async fn lt1_a_revoked_device_key_says_when_it_was_lost() {
    let (_dir, pib) = two_roots().await;
    let secrets = Secrets::new(b"unused");
    let cut_of = |key: &Name| {
        let (held, _) = read_stored_context(&pib, &n("/a")).unwrap().unwrap();
        held.revocation_cut(key).cloned().unwrap()
    };

    let phone = n("/a/member/phone/KEY/k");
    let mut planned = revoke::plan(&pib, None, &phone, None, None).unwrap();
    planned.lost = Some(now_ms() + 60_000);
    let none = end_keys::Ending::none();
    let refused = revoke::revoke(planned, &phone, none, &pib, &Device::NotRunning, &secrets)
        .await
        .unwrap_err();
    assert!(refused.refusal.is(code::CUT_REFUSED), "{refused:?}");
    assert!(refused.refusal.reason.contains("future"), "{refused:?}");
    let (held, _) = read_stored_context(&pib, &n("/a")).unwrap().unwrap();
    assert!(!held.is_revoked(&phone), "nothing was signed");

    let mut planned = revoke::plan(&pib, None, &phone, None, None).unwrap();
    planned.lost = Some(1_234);
    let none = end_keys::Ending::none();
    revoke::revoke(planned, &phone, none, &pib, &Device::NotRunning, &secrets)
        .await
        .unwrap();
    let cut = cut_of(&phone);
    assert_eq!(cut.lost_at(), Some(1_234));
    assert!(cut.names_nothing());
    assert_eq!(cut.key_digest(), None);

    let tablet = n("/a/member/tablet/KEY/k");
    let ending = desk_ending(&pib, now_ms());
    let desk = ending.keys()[0].0.key.clone();
    let before = now_ms();
    let planned = revoke::plan(&pib, None, &tablet, None, None).unwrap();
    revoke::revoke(
        planned,
        &tablet,
        ending,
        &pib,
        &Device::NotRunning,
        &secrets,
    )
    .await
    .unwrap();
    for key in [&tablet, &desk] {
        let at = cut_of(key).lost_at().unwrap();
        assert!((before..=now_ms()).contains(&at), "{key}: {at}");
    }
    assert_eq!(cut_of(&phone).lost_at(), Some(1_234), "carried on");
}

/// lt1: `end-keys` says when each key it ends was lost.
#[tokio::test]
async fn lt1_an_ended_key_says_when_it_was_lost() {
    let (_dir, pib) = two_roots().await;
    let secrets = Secrets::new(b"unused");
    let ending = desk_ending(&pib, now_ms());
    let desk = ending.keys()[0].0.key.clone();
    let pibf = FilePib::open(&pib, None).unwrap();
    let plan = end_keys::EndPlan {
        root: ndn_cert::root_device(&pibf, Some(&n("/a")), "test").unwrap(),
        ending,
        without_cut: Vec::new(),
    };
    let before = now_ms();
    end_keys::end(plan, &pib, &Device::NotRunning, &secrets)
        .await
        .unwrap();
    let (held, _) = read_stored_context(&pib, &n("/a")).unwrap().unwrap();
    let cut = held.revocation_cut(&desk).unwrap();
    assert!((before..=now_ms()).contains(&cut.lost_at().unwrap()));
    assert_eq!(cut.tips().len(), 1, "what the cut accepts stays");
}

/// R29: `revoke --lost "2026-12-02 14:00"` on a namespace from
/// `root::init` signs that loss time into the key's cut. After a restart
/// (a participant rebuilt from the same PIB), the held context's cut names
/// it, and so does the devices list's `revoked` state.
#[tokio::test]
async fn the_stated_loss_time_is_signed_and_shown_after_a_restart() {
    use ndn_cert::devices::{DeviceState, RevokedBy};
    use ndn_cert::{CutFile, GivenCut};
    use ndn_security::RevocationCut;

    let dir = tempfile::tempdir().unwrap();
    let pib = dir.path().to_path_buf();
    let secrets = Secrets::new(b"unused");
    init::init(
        InitRequest {
            pib_dir: pib.clone(),
            namespace: InitNamespace::Named(n("/home/bob")),
            device: "desk".into(),
            force: false,
            stated: PolicyInput::default(),
            root: RootStoreChoice::File,
            keeper: None,
            key_store: Some(ndn_security::KeyStore::File),
        },
        &secrets,
    )
    .await
    .unwrap();

    let now = 1_796_313_600_000; // 2026-12-03T16:00:00Z
    let lost = revoke::parse_when("2026-12-02 14:00", now).unwrap();
    assert_eq!(revoke::format_when(lost), "2026-12-02T14:00:00.000Z");
    let key = n("/home/bob/member/phone/KEY/p");
    let notes = ndn_cert::device_log_of(&key).append("notes");
    let mut cut = RevocationCut::new(key.clone());
    cut.add_tip(&notes, 4, [9; 32]);
    cut.set_key_digest([3; 32]);
    let mut file = CutFile::new(cut);
    file.held_before = Some(lost);
    let planned = revoke::plan(&pib, None, &key, None, Some(GivenCut { file, lost })).unwrap();
    let revoked = revoke::revoke(
        planned,
        &key,
        end_keys::Ending::none(),
        &pib,
        &Device::NotRunning,
        &secrets,
    )
    .await
    .unwrap();
    assert_eq!(revoked.cut.unwrap().cut.lost_at(), Some(lost));

    // The restart: everything read back from the PIB.
    let (held, _) = read_stored_context(&pib, &n("/home/bob")).unwrap().unwrap();
    assert_eq!(held.revocation_cut(&key).unwrap().lost_at(), Some(lost));
    let (p, shutdown) = crate::devices::tests::device(&pib, held).await;
    let listed = crate::devices::list(
        &p,
        &n("/home/bob"),
        None,
        &crate::devices::tests::Vault::default(),
        now,
    )
    .await
    .unwrap();
    let entry = listed.entries.iter().find(|e| e.key == key).unwrap();
    assert_eq!(
        entry.state,
        DeviceState::Revoked {
            by: RevokedBy::Version {
                version: 2,
                lost_at: Some(lost),
            }
        }
    );
    shutdown.shutdown().await;
}

/// A revocation with a cut that the running device did not take (or may
/// not have) names the loss time it signed (`lost`, RFC 3339): asking
/// again with exactly that time signs the same version, which a device
/// that took the first one accepts as the same.
#[tokio::test]
async fn a_revocation_not_taken_names_the_signed_loss_time() {
    use ndn_cert::{CutFile, GivenCut};
    use ndn_security::RevocationCut;

    let (_dir, pib) = two_roots().await;
    let key = n("/a/member/phone/KEY/k");
    let mut cut = RevocationCut::new(key.clone());
    cut.add_tip(&ndn_cert::device_log_of(&key).append("notes"), 4, [9; 32]);
    cut.set_key_digest([3; 32]);
    let mut file = CutFile::new(cut);
    file.held_before = Some(1_000);
    let planned =
        revoke::plan(&pib, None, &key, None, Some(GivenCut { file, lost: 1_500 })).unwrap();
    let refused = revoke::revoke(
        planned,
        &key,
        end_keys::Ending::none(),
        &pib,
        &Device::Refusing(pib.clone()),
        &Secrets::new(b"unused"),
    )
    .await
    .unwrap_err();
    assert_code(&refused, code::VERSION_NOT_TAKEN);
    assert_eq!(refused.param("lost"), Some("1970-01-01T00:00:01.500Z"));
}

/// A re-admission adds one exact full name above a tip to the tip cut:
/// that packet only, and the cut keeps its tip; asking for it again signs
/// nothing (`nothing-to-sign`).
#[tokio::test]
async fn readmit_adds_an_exact_entry_to_a_tip_cut() {
    use ndn_cert::{CutFile, GivenCut};
    use ndn_packet::NameComponent;
    use ndn_security::RevocationCut;

    let (_dir, pib) = two_roots().await;
    let secrets = Secrets::new(b"unused");
    let key = n("/a/member/phone/KEY/k");
    let notes = ndn_cert::device_log_of(&key).append("notes");
    let mut cut = RevocationCut::new(key.clone());
    cut.add_tip(&notes, 4, [9; 32]);
    cut.set_key_digest([3; 32]);
    let mut file = CutFile::new(cut);
    file.held_before = Some(1_000);
    let planned =
        revoke::plan(&pib, None, &key, None, Some(GivenCut { file, lost: 1_000 })).unwrap();
    revoke::revoke(
        planned,
        &key,
        end_keys::Ending::none(),
        &pib,
        &Device::NotRunning,
        &secrets,
    )
    .await
    .unwrap();

    let full = |seq: u64| {
        notes
            .clone()
            .append_component(NameComponent::sequence_num(seq))
            .append_component(NameComponent::new(
                ndn_packet::tlv_type::IMPLICIT_SHA256,
                bytes::Bytes::from(vec![seq as u8; 32]),
            ))
    };
    let planned = readmit::plan(&pib, None, &key, &[full(7)], None).unwrap();
    assert_eq!(planned.adding, vec![full(7)]);
    let readmitted = readmit::readmit(
        planned,
        end_keys::Ending::none(),
        &pib,
        &Device::NotRunning,
        &secrets,
    )
    .await
    .unwrap();
    assert_eq!((readmitted.held_version, readmitted.version), (2, 3));
    let (held, _) = read_stored_context(&pib, &n("/a")).unwrap().unwrap();
    let cut = held.revocation_cut(&key).unwrap();
    assert_eq!(cut.exact(), &[full(7)]);
    assert_eq!(cut.tip_for(&notes).map(|t| t.seq), Some(4));
    assert!(
        cut.accepts(
            &notes
                .clone()
                .append_component(NameComponent::sequence_num(7)),
            &[7; 32]
        )
    );

    // Listed already: nothing to sign.
    let nothing = readmit::readmit(
        readmit::plan(&pib, None, &key, &[full(7)], None).unwrap(),
        end_keys::Ending::none(),
        &pib,
        &Device::NotRunning,
        &secrets,
    )
    .await
    .unwrap_err();
    assert_code(&nothing, code::NOTHING_TO_SIGN);
    assert_eq!(versions(&pib), (3, 1));
}

/// A re-admission of a full name BELOW a tip signs too: the tip accepts it
/// by name, but the data layer keeps only chain ancestors of the tip, and
/// an exact entry exempts it from that test. Asking for it again is
/// `nothing-to-sign`.
#[tokio::test]
async fn readmit_adds_an_exact_entry_below_a_tip() {
    use ndn_cert::{CutFile, GivenCut};
    use ndn_packet::NameComponent;
    use ndn_security::RevocationCut;

    let (_dir, pib) = two_roots().await;
    let secrets = Secrets::new(b"unused");
    let key = n("/a/member/phone/KEY/k");
    let notes = ndn_cert::device_log_of(&key).append("notes");
    let mut cut = RevocationCut::new(key.clone());
    cut.add_tip(&notes, 4, [9; 32]);
    cut.set_key_digest([3; 32]);
    let mut file = CutFile::new(cut);
    file.held_before = Some(1_000);
    let planned =
        revoke::plan(&pib, None, &key, None, Some(GivenCut { file, lost: 1_000 })).unwrap();
    revoke::revoke(
        planned,
        &key,
        end_keys::Ending::none(),
        &pib,
        &Device::NotRunning,
        &secrets,
    )
    .await
    .unwrap();

    let full = |seq: u64| {
        notes
            .clone()
            .append_component(NameComponent::sequence_num(seq))
            .append_component(NameComponent::new(
                ndn_packet::tlv_type::IMPLICIT_SHA256,
                bytes::Bytes::from(vec![seq as u8; 32]),
            ))
    };
    let planned = readmit::plan(&pib, None, &key, &[full(2)], None).unwrap();
    assert_eq!(planned.adding, vec![full(2)]);
    let readmitted = readmit::readmit(
        planned,
        end_keys::Ending::none(),
        &pib,
        &Device::NotRunning,
        &secrets,
    )
    .await
    .unwrap();
    assert_eq!((readmitted.held_version, readmitted.version), (2, 3));
    assert_eq!(readmitted.readmitted, vec![full(2)]);
    let (held, _) = read_stored_context(&pib, &n("/a")).unwrap().unwrap();
    let cut = held.revocation_cut(&key).unwrap();
    assert_eq!(cut.exact(), &[full(2)]);
    assert_eq!(cut.tip_for(&notes).map(|t| t.seq), Some(4));

    let nothing = readmit::readmit(
        readmit::plan(&pib, None, &key, &[full(2)], None).unwrap(),
        end_keys::Ending::none(),
        &pib,
        &Device::NotRunning,
        &secrets,
    )
    .await
    .unwrap_err();
    assert_code(&nothing, code::NOTHING_TO_SIGN);
    assert_eq!(versions(&pib), (3, 1));
}

#[tokio::test]
async fn a_recovery_kit_changes_only_its_namespace() {
    let (_dir, pib) = two_roots().await;
    let secrets = Secrets::new(b"unused");
    let device = Device::NotRunning;
    let created = kit::create(
        KitRequest {
            pib_dir: pib.clone(),
            ..word_kit(Some("/c"))
        },
        end_keys::Ending::none(),
        &device,
        &secrets,
    )
    .await
    .unwrap();
    assert_eq!(created.namespace, n("/c"));
    assert_eq!((created.held_version, created.version), (1, 2));
    assert!(matches!(created.handed, Ok((HandedOver::Stored { .. }, 1))));
    assert_eq!(versions(&pib), (1, 2));

    let kits: Vec<(Name, usize)> = kit::list(&pib, None)
        .unwrap()
        .contexts
        .into_iter()
        .map(|c| (c.namespace, c.recovery_kits))
        .collect();
    assert_eq!(kits, vec![(n("/a"), 0), (n("/c"), 1)]);

    // The words open the kit of /c; it is no anchor of /a.
    *secrets.words.lock() = Some(created.words.as_ref().unwrap().to_words().to_string());
    let checked = kit::check(&pib, &KitSpec::Words, Some(&n("/c")), &secrets)
        .await
        .unwrap();
    assert_eq!(
        (checked.namespace, checked.key, checked.version),
        (n("/c"), created.key.clone(), 2)
    );
    let elsewhere = kit::check(&pib, &KitSpec::Words, Some(&n("/a")), &secrets)
        .await
        .unwrap_err();
    assert_code(&elsewhere, code::KIT_NOT_AN_ANCHOR);
    // What holds no kit is refused before a passphrase is asked for.
    let photo = KitSpec::Text(ndn_cert::KitText::new([0xff, 0xd8]));
    let no_kit = kit::check(&pib, &photo, None, &secrets).await.unwrap_err();
    assert_code(&no_kit, code::NOT_A_KIT);
    let purposes: Vec<SecretPurpose> = secrets.asked().into_iter().map(|r| r.purpose).collect();
    assert_eq!(
        purposes,
        vec![
            SecretPurpose::CheckKit { namespace: n("/c") },
            SecretPurpose::CheckKit { namespace: n("/a") },
        ]
    );

    // Revoking: in the namespace covering the key, or the one named.
    let outside = kit::revoke(
        &pib,
        None,
        &n("/b/KEY/r00"),
        None,
        end_keys::Ending::none(),
        &device,
        &secrets,
    )
    .await
    .unwrap_err();
    assert_code(&outside, code::REVOKE_OUTSIDE_NAMESPACE);
    assert_eq!(outside.param("namespace"), Some("/a,/c"));
    let not_a_kit = kit::revoke(
        &pib,
        None,
        &created.key,
        Some(&n("/a")),
        end_keys::Ending::none(),
        &device,
        &secrets,
    )
    .await
    .unwrap_err();
    assert_code(&not_a_kit, code::NOT_A_RECOVERY_KIT);
    assert_eq!(not_a_kit.param("namespace"), Some("/a"));
    let revoked = kit::revoke(
        &pib,
        None,
        &created.key,
        None,
        end_keys::Ending::none(),
        &device,
        &secrets,
    )
    .await
    .unwrap();
    assert_eq!(revoked.namespace, n("/c"));
    assert_eq!((revoked.held_version, revoked.version), (2, 3));
    assert_eq!(revoked.recovery_kits, 0);
    assert_eq!(versions(&pib), (1, 3));
}

/// Two kits in one version, then a third that the first signs, and the first revoked: each
/// recovers for who follows, and the list says so. One that the root adds alone doesn't.
#[tokio::test]
async fn kits_made_together_or_by_an_old_one_count() {
    let (_dir, pib) = two_roots().await;
    let secrets = Secrets::new(b"a passphrase");
    let device = Device::NotRunning;
    let new = |file: Option<&str>| {
        let one = word_kit(None);
        kit::NewKit {
            format: file.map_or(KitFormat::Words, |_| KitFormat::File),
            out: file.map(|f| pib.join(f)),
            yubikey: one.yubikey,
            replace_slot: false,
            escrow: false,
        }
    };
    let make = async |kits, signed_by| {
        let request = kit::KitsRequest {
            pib_dir: pib.clone(),
            keeper: None,
            namespace: Some(n("/c")),
            kits,
            signed_by,
        };
        kit::create_several(request, end_keys::Ending::none(), &device, &secrets).await
    };
    let counting = || {
        let listed = kit::list(&pib, Some(&n("/c"))).unwrap().contexts.remove(0);
        let kits = listed.anchors.into_iter().filter(|a| a.recovery_kit);
        let counting = kits.filter(|a| a.counts).map(|a| a.key);
        (
            counting.collect::<std::collections::BTreeSet<_>>(),
            listed.new_kit_counts,
        )
    };
    assert!(counting().1, "the first ones do");
    let both = make(vec![new(None), new(Some("kit"))], None).await.unwrap();
    assert!(both.count && both.kits.len() == 2 && pib.join("kit").exists());
    assert_eq!((both.held_version, both.version), (1, 2));
    let keys: Vec<Name> = both.kits.iter().map(|k| k.key.clone()).collect();
    assert_eq!(counting(), (keys.iter().cloned().collect(), false));

    let alone = make(vec![new(None)], None).await.unwrap();
    assert!(!alone.count);
    assert_eq!(counting().0.len(), 2);

    *secrets.words.lock() = Some(both.kits[0].words.as_ref().unwrap().to_words().to_string());
    let third = make(vec![new(None)], Some(KitSpec::Words)).await.unwrap();
    assert!(third.count && third.signer == keys[0] && third.root_signed);
    assert_eq!((third.held_version, third.version), (3, 5));
    // A code names the root as the newest version's signer.
    let (ctx, held) = ndn_cert::read_stored_context(&pib, &n("/c"))
        .unwrap()
        .unwrap();
    let by = ndn_security::SignedTrustContext::open_signed(&held)
        .await
        .unwrap()
        .1;
    assert_eq!(ctx.version(), 5);
    assert!(!ctx.has_key_role(&by.key_name(), ndn_security::KeyRole::RECOVERY_ANCHOR));
    let ending = end_keys::Ending::none();
    kit::revoke(&pib, None, &keys[0], None, ending, &device, &secrets)
        .await
        .unwrap();
    let left = [keys[1].clone(), third.kits[0].key.clone()];
    assert_eq!(counting(), (left.into_iter().collect(), false));

    // Stopped between the two versions: the root signs what a kit signed last, once.
    let kit_of = |kit: &kit::MadeKit| kit.words.as_ref().unwrap().signer(&n("/c"));
    let catch_up = async || {
        let ns = n("/c");
        kit::root_signs_newest(&pib, None, Some(&ns), &device, &secrets).await
    };
    assert_eq!(catch_up().await.unwrap(), None);
    let (ctx, held) = ndn_cert::read_stored_context(&pib, &n("/c"))
        .unwrap()
        .unwrap();
    let by_a_kit = ndn_cert::reissue_version(&kit_of(&third.kits[0]), &held)
        .await
        .unwrap();
    ndn_cert::persist_context(&pib, &by_a_kit.context, &by_a_kit.data).unwrap();
    assert_eq!(catch_up().await.unwrap(), Some(ctx.version() + 2));
    assert_eq!(catch_up().await.unwrap(), None);

    // Whoever had the root lists his key under the kit's name, newer than hers: the root signs one
    // without it, and so does her kit when it makes another.
    let hers = third.kits[0].key.clone();
    for with_her_kit in [false, true] {
        let (ctx, held) = ndn_cert::read_stored_context(&pib, &n("/c"))
            .unwrap()
            .unwrap();
        let his = ndn_security::Ed25519Signer::from_seed(&[66; 32], hers.clone());
        let name = hers.clone().append("self").append_version(u64::MAX >> 1);
        let cert =
            ndn_security::encode_cert_data(&name, &his.public_key_bytes(), &his, 0, u64::MAX).await;
        let cert = ndn_packet::Data::decode(cert.unwrap()).unwrap();
        let listed = ctx.with_version(0);
        assert!(listed.add_anchor(ndn_security::Certificate::decode(&cert).unwrap()));
        let version = ndn_cert::open_signed_context(&held).unwrap().0.version() + 1;
        let listed = listed.with_version(version);
        let store = FilePib::open(&pib, None).unwrap();
        let root = ndn_cert::root_device(&store, Some(&n("/c")), "a test").unwrap();
        let root = root.store.signer(None).await.unwrap();
        let data = listed.sign_into_data_async(root.as_ref()).await.unwrap();
        ndn_cert::persist_context(&pib, &listed, &data).unwrap();
        assert_eq!(ndn_cert::keys_under_kits_names(&listed), [name]);
        if with_her_kit {
            let words = third.kits[0].words.as_ref().unwrap().to_words().to_string();
            *secrets.words.lock() = Some(words);
            make(vec![new(None)], Some(KitSpec::Words)).await.unwrap();
        } else {
            assert_eq!(catch_up().await.unwrap(), Some(version + 1));
        }
        let (now, _) = ndn_cert::read_stored_context(&pib, &n("/c"))
            .unwrap()
            .unwrap();
        assert!(ndn_cert::keys_under_kits_names(&now).is_empty());
        let mut anchors = now.anchors().iter();
        assert!(anchors.all(|a| a.value().public_key[..] != his.public_key_bytes()));
        drop(anchors);
        assert!(now.anchor_for(&hers).is_some() && catch_up().await.unwrap().is_none());
    }

    // A kit that isn't one of the namespace signs nothing, and none is made.
    *secrets.words.lock() = Some(both.kits[0].words.as_ref().unwrap().to_words().to_string());
    let gone = make(vec![new(Some("other"))], Some(KitSpec::Words)).await;
    assert_code(&gone.err().unwrap(), code::KIT_NOT_AN_ANCHOR);
    assert!(!pib.join("other").exists());
}

/// Every version the root signs says the public keys of its device, the first one too. Where the
/// newest is from a program that didn't, the root signs one for that, once; another public key said
/// later is told, and the next version says the right one again.
#[tokio::test]
async fn the_versions_say_the_root_device_s_public_keys() {
    use ndn_security::KeyRole;
    let (_dir, pib) = two_roots().await;
    let (ns, secrets) = (n("/a"), Secrets::new(b"unused"));
    let held = || read_stored_context(&pib, &ns).unwrap().unwrap().0;
    let store = FilePib::open(&pib, None).unwrap();
    let own = ndn_cert::root_device_digests(&store, &held()).unwrap();
    let says_them = || own.iter().all(|(k, d)| held().key_digest(k) == Some(*d));
    assert!(own.len() == 2 && says_them() && held().names_root_device_digests());
    let once = async || {
        kit::root_names_its_keys(&pib, None, Some(&ns), &Device::NotRunning, &secrets)
            .await
            .unwrap()
    };
    assert_eq!(once().await, None);
    assert!(secrets.asked().is_empty());

    let root = ndn_cert::root_device(&store, Some(&ns), "a test").unwrap();
    let signer = root.store.signer(None).await.unwrap();
    let keep = async |next: ndn_security::SignedTrustContext| {
        let data = next.sign_into_data_async(signer.as_ref()).await.unwrap();
        ndn_cert::persist_context(&pib, &next, &data).unwrap();
    };
    let older = |version| {
        held()
            .without_key_roles(|role, _| role == KeyRole::KEY_DIGEST)
            .with_version(version)
    };
    keep(older(2)).await;
    assert!(!held().names_root_device_digests());
    assert_eq!(once().await, Some(3));
    assert!(says_them());
    assert_eq!(once().await, None);

    keep(older(4)).await;
    let phone = n("/a/member/phone/KEY/1");
    let planned = revoke::plan(&pib, None, &phone, None, None).unwrap();
    let ending = end_keys::Ending::none();
    let removed = revoke::revoke(planned, &phone, ending, &pib, &Device::NotRunning, &secrets);
    removed.await.unwrap();
    assert!(held().is_revoked(&phone) && says_them());
    let otherwise = || ndn_cert::keys_named_otherwise(&pib, &ns).unwrap();
    assert!(otherwise().is_empty());

    let (key, hers) = own[0].clone();
    keep(held().with_key_digest(&key, [9; 32]).with_version(6)).await;
    assert_eq!(once().await, Some(7));
    let told = ndn_cert::NamedOtherwise {
        key,
        first: (1, hers),
        other: (6, [9; 32]),
    };
    assert_eq!(otherwise(), [told]);
    assert!(says_them());
}
/// Killed between keeping the version of a removal and making it the newest, the root
/// signs the one after it next, not another of the same number that forgets the removal.
#[tokio::test]
async fn an_operation_after_a_kill_goes_on_from_the_version_kept() {
    let (_dir, pib) = two_roots().await;
    let secrets = Secrets::new(b"unused");
    let remove = async |key: &Name| {
        let planned = revoke::plan(&pib, None, key, None, None).unwrap();
        let ending = end_keys::Ending::none();
        let device = Device::NotRunning;
        let removed = revoke::revoke(planned, key, ending, &pib, &device, &secrets).await;
        removed.unwrap();
    };
    let newest = ndn_cert::context_file_path(&pib, &n("/a"));
    let before = std::fs::read(&newest).unwrap();
    let (phone, tablet) = (n("/a/member/phone/KEY/1"), n("/a/member/tablet/KEY/1"));
    remove(&phone).await;
    std::fs::write(&newest, before).unwrap();
    remove(&tablet).await;
    let (held, _) = read_stored_context(&pib, &n("/a")).unwrap().unwrap();
    assert_eq!(held.version(), 3);
    assert!(held.is_revoked(&phone) && held.is_revoked(&tablet));
}

#[tokio::test]
async fn moving_a_root_asks_its_secrets_and_leaves_the_other_root() {
    let (_dir, pib) = two_roots().await;
    let secrets = Secrets::new(b"correct horse");
    let moved = key::open(&pib, None)
        .unwrap()
        .move_to(Some(&n("/a")), RootStoreKind::SealedFile, &secrets)
        .await
        .unwrap();
    assert_eq!(
        (moved.namespace, moved.from, moved.to.kind),
        (n("/a"), RootStoreKind::File, RootStoreKind::SealedFile)
    );
    assert_eq!(
        secrets.asked(),
        vec![SecretRequest {
            kind: SecretKind::RootPassphrase,
            purpose: SecretPurpose::SealRoot,
            confirm: true,
        }]
    );
    let kinds: Vec<RootStoreKind> = key::open(&pib, None)
        .unwrap()
        .status(None)
        .unwrap()
        .into_iter()
        .map(|s| s.store.kind)
        .collect();
    assert_eq!(kinds, vec![RootStoreKind::SealedFile, RootStoreKind::File]);

    // Signing in /a now unlocks that root with its passphrase.
    let key = n("/a/member/phone/KEY/k");
    let plan = revoke::plan(&pib, None, &key, None, None).unwrap();
    revoke::revoke(
        plan,
        &key,
        end_keys::Ending::none(),
        &pib,
        &Device::NotRunning,
        &secrets,
    )
    .await
    .unwrap();
    assert_eq!(
        secrets.asked().last(),
        Some(&SecretRequest {
            kind: SecretKind::RootPassphrase,
            purpose: SecretPurpose::SignVersion {
                change: VersionChange::Revoke { name: key },
                ending: Vec::new(),
            },
            confirm: false,
        })
    );
    // A wrong passphrase signs nothing.
    let wrong = Secrets::new(b"wrong");
    let tablet = n("/a/member/tablet/KEY/k");
    let plan = revoke::plan(&pib, None, &tablet, None, None).unwrap();
    let refused = revoke::revoke(
        plan,
        &tablet,
        end_keys::Ending::none(),
        &pib,
        &Device::NotRunning,
        &wrong,
    )
    .await
    .unwrap_err();
    assert_code(&refused, code::ROOT_NOT_UNLOCKED);
    assert_eq!(refused.param("cause"), Some("wrong-secret"));
    assert_eq!(versions(&pib), (2, 1));

    // A version that ends keys says which, as the root's secret is asked.
    let ending = desk_ending(&pib, now_ms());
    let desk = ending.keys()[0].0.key.clone();
    let plan = revoke::plan(&pib, None, &tablet, None, None).unwrap();
    revoke::revoke(plan, &tablet, ending, &pib, &Device::NotRunning, &secrets)
        .await
        .unwrap();
    assert_eq!(
        secrets.asked().last().map(|r| &r.purpose),
        Some(&SecretPurpose::SignVersion {
            change: VersionChange::Revoke { name: tablet },
            ending: vec![desk],
        })
    );
}

#[tokio::test]
async fn a_schema_update_without_change_signs_nothing() {
    let (_dir, pib) = two_roots().await;
    let secrets = Secrets::new(b"unused");
    let root = schema::root_of(&pib, None, Some(&n("/c"))).unwrap();
    assert_eq!(root.context.namespace(), &n("/c"));
    let update = schema::plan_update(root, &PolicyInput::default(), false).unwrap();
    assert!(update.plan.change.is_empty());
    let nothing = schema::update(
        update,
        end_keys::Ending::none(),
        &pib,
        &Device::NotRunning,
        &secrets,
    )
    .await
    .err()
    .unwrap();
    assert_code(&nothing, code::NOTHING_TO_SIGN);
    assert_eq!(versions(&pib), (1, 1));
}

#[tokio::test]
async fn a_recovery_is_refused_only_where_the_namespace_root_is_held() {
    let (_dir, pib) = two_roots().await;
    let secrets = Secrets::new(b"unused");
    let request = |ns: &str| RecoverRequest {
        pib_dir: pib.clone(),
        kit: KitSpec::Words,
        namespace: Some(n(ns)),
        device: "spare".into(),
        kept_kits: Vec::new(),
        cuts: Vec::new(),
        lost: None,
        in_hand: Vec::new(),
        from: recover::RecoverFrom::Held,
        from_held: false,
        root: RootStoreChoice::File,
        recertify: recover::Recertify::No,
        keeper: None,
        key_store: Some(ndn_security::KeyStore::File),
        without_escrow: false,
    };
    let here = recover::recover(request("/a"), &Device::NotRunning, &secrets)
        .await
        .err()
        .unwrap();
    assert_code(&here, code::ALREADY_ROOT_DEVICE);
    assert_eq!(here.param("namespace"), Some("/a"));
    // The roots of other namespaces do not stop it: it goes on to the
    // running device, which must run.
    let next = recover::recover(request("/b"), &Device::NotRunning, &secrets)
        .await
        .err()
        .unwrap();
    assert_code(&next, code::DEVICE_NOT_RUNNING);
    assert!(secrets.asked().is_empty());
    assert_eq!(versions(&pib), (1, 1));
}

/// Round-8 L-d: the root device's own admin key lapses like any other key of
/// a listed role (its certificate is the one `init` wrote beside the CA's
/// store, not one the CA's store records) and is listed to end once its
/// certificate's NotAfter has passed; before then nothing is. The CA's own
/// key is never listed.
#[tokio::test]
async fn the_root_devices_own_lapsed_key_is_listed_to_end() {
    let (_dir, pib) = two_roots().await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let a = n("/a");
    assert!(
        end_keys::pending(&pib, None, Some(&a), now)
            .unwrap()
            .ending
            .is_empty()
    );

    let eleven_years = 11 * 365 * 24 * 3600 * 1000;
    let later = end_keys::pending(&pib, None, Some(&a), now + eleven_years).unwrap();
    let keys: Vec<String> = later.ending.iter().map(|e| e.key.to_string()).collect();
    assert_eq!(keys, ["/a/admin/desk/KEY/device"]);
    assert!(matches!(
        later.ending[0].why,
        ndn_cert::Ending::Lapsed { .. }
    ));
}

/// A current key the CA's record alone revokes still signs accepted Data:
/// `end-keys` lists it to end now, its cut bounded at its first NotBefore,
/// as the devices list shows it.
#[tokio::test]
async fn a_key_revoked_at_the_ca_only_is_listed_to_end() {
    let (_dir, pib) = two_roots().await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let a = n("/a");
    let dir = ndn_cert::ca_dir(&pib, &a);
    let wire = std::fs::read(dir.join(ndn_cert::namespace::DEVICE_CERT_FILE)).unwrap();
    let desk = ndn_cert::ca::deserialize_cert(&wire).unwrap();
    ndn_cert::store::CaStore::record_revoked(
        &ndn_cert::FileCaStore::open(&dir).unwrap(),
        &desk.name.to_string(),
    )
    .unwrap();
    let pending = end_keys::pending(&pib, None, Some(&a), now).unwrap();
    assert_eq!(
        pending.ending,
        [ndn_cert::EndingKey {
            key: desk.key_name(),
            why: ndn_cert::Ending::CaRevoked,
            held_before: desk.valid_from / 1_000_000,
        }]
    );
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

/// The root device's own key, revoked at the CA only (so pending to end),
/// with a tip cut bounded at its end: the ending a root operation carries.
fn desk_ending(pib: &Path, now: u64) -> end_keys::Ending {
    use ndn_security::RevocationCut;
    let a = n("/a");
    let dir = ndn_cert::ca_dir(pib, &a);
    let wire = std::fs::read(dir.join(ndn_cert::namespace::DEVICE_CERT_FILE)).unwrap();
    let desk = ndn_cert::ca::deserialize_cert(&wire).unwrap();
    ndn_cert::store::CaStore::record_revoked(
        &ndn_cert::FileCaStore::open(&dir).unwrap(),
        &desk.name.to_string(),
    )
    .unwrap();
    let key = desk.key_name();
    let mut cut = RevocationCut::new(key.clone());
    cut.add_tip(&ndn_cert::device_log_of(&key).append("notes"), 4, [9; 32]);
    cut.set_key_digest([3; 32]);
    let mut file = ndn_cert::CutFile::new(cut);
    file.held_before = Some(desk.valid_from / 1_000_000);
    end_keys::plan(pib, None, Some(&a), vec![file], now)
        .unwrap()
        .ending
}

/// R43: a revocation with a key to end pending makes ONE version revoking
/// both, the ended key's cut beside it; nothing is left to end.
#[tokio::test]
async fn a_revocation_ends_the_pending_keys_in_its_one_version() {
    let (_dir, pib) = two_roots().await;
    let secrets = Secrets::new(b"unused");
    let now = now_ms();
    let ending = desk_ending(&pib, now);
    let desk = ending.keys()[0].0.key.clone();
    let key = n("/a/member/phone/KEY/k");

    let planned = revoke::plan(&pib, None, &key, None, None).unwrap();
    let revoked = revoke::revoke(planned, &key, ending, &pib, &Device::NotRunning, &secrets)
        .await
        .unwrap();
    assert_eq!((revoked.held_version, revoked.version), (1, 2));
    assert_eq!(revoked.ended.keys().len(), 1);
    assert_eq!(versions(&pib), (2, 1));
    let (held, _) = read_stored_context(&pib, &n("/a")).unwrap().unwrap();
    assert!(held.is_revoked(&key) && held.is_revoked(&desk));
    assert!(held.revocation_cut(&desk).is_some());
    let pending = end_keys::pending(&pib, None, Some(&n("/a")), now).unwrap();
    assert!(pending.ending.is_empty(), "{:?}", pending.ending);
}

/// R43: a revocation naming a key to end without a cut of its own keeps
/// the ending's cut for it, so what the key published honestly stays
/// accepted.
#[tokio::test]
async fn a_revocation_of_a_key_to_end_keeps_the_endings_cut() {
    let (_dir, pib) = two_roots().await;
    let secrets = Secrets::new(b"unused");
    let ending = desk_ending(&pib, now_ms());
    let desk = ending.keys()[0].0.key.clone();

    let planned = revoke::plan(&pib, None, &desk, None, None).unwrap();
    let revoked = revoke::revoke(planned, &desk, ending, &pib, &Device::NotRunning, &secrets)
        .await
        .unwrap();
    assert_eq!(revoked.ended.keys().len(), 1);
    let (held, _) = read_stored_context(&pib, &n("/a")).unwrap().unwrap();
    assert!(held.is_revoked(&desk));
    assert!(
        held.revocation_cut(&desk).is_some(),
        "the ending's cut is kept"
    );
}

/// R43: any root operation carries the ending, here setting the
/// DataRequiresCut roles: one version with both changes.
#[tokio::test]
async fn a_data_requires_cut_change_ends_the_pending_keys_in_its_one_version() {
    let (_dir, pib) = two_roots().await;
    let secrets = Secrets::new(b"unused");
    let now = now_ms();
    let ending = desk_ending(&pib, now);
    let desk = ending.keys()[0].0.key.clone();
    let pibf = FilePib::open(&pib, None).unwrap();
    let root = ndn_cert::root_device(&pibf, Some(&n("/a")), "test").unwrap();
    let plan = schema::plan_data_requires_cut(root, &[]);
    let set = schema::set_data_requires_cut(plan, ending, &pib, &Device::NotRunning, &secrets)
        .await
        .unwrap();
    assert_eq!((set.held_version, set.version), (1, 2));
    assert_eq!(set.ended.keys().len(), 1);
    let (held, _) = read_stored_context(&pib, &n("/a")).unwrap().unwrap();
    assert!(held.data_requires_cut().is_empty());
    assert!(held.is_revoked(&desk) && held.revocation_cut(&desk).is_some());
}

/// An `os-keyring` root made by `init` opens in every later root operation
/// given the process's keeper, and refuses `key-store-not-built` (never a
/// fallback) without one.
#[tokio::test]
async fn an_os_keyring_root_opens_in_root_operations_with_the_process_keeper() {
    let dir = tempfile::tempdir().unwrap();
    let pib = dir.path().to_path_buf();
    let keeper: Option<std::sync::Arc<dyn ndn_security::SecretKeeper>> = Some(std::sync::Arc::new(
        ndn_security::keeper::MemoryKeeper::new(),
    ));
    let made = init::init(
        InitRequest {
            pib_dir: pib.clone(),
            namespace: InitNamespace::Named(n("/k")),
            device: "desk".into(),
            force: false,
            stated: PolicyInput::default(),
            root: RootStoreChoice::OsKeyring,
            keeper: keeper.clone(),
            key_store: Some(ndn_security::KeyStore::OsKeyring),
        },
        &Secrets::new(b"unused"),
    )
    .await
    .unwrap();
    assert_eq!(made.persisted.root_store.kind(), RootStoreKind::OsKeyring);

    let roots = key::open(&pib, keeper.clone()).unwrap();
    let store = roots.store(None, "a test signs").unwrap();
    let signer = store.signer(None).await.unwrap();
    assert_eq!(signer.key_name(), store.key_name());
    let device = made.persisted.device_key.clone();
    let planned = revoke::plan(&pib, keeper.clone(), &device, None, None).unwrap();
    assert_eq!(planned.root.context.namespace(), &n("/k"));
    schema::root_of(&pib, keeper.clone(), None).unwrap();
    end_keys::pending(&pib, keeper.clone(), None, 0).unwrap();

    let without = key::open(&pib, None).unwrap();
    let refused = without
        .store(None, "a test signs")
        .unwrap()
        .signer(None)
        .await
        .err()
        .unwrap();
    assert!(
        matches!(refused, ndn_cert::RootStoreError::NotBuilt { .. }),
        "{refused:?}"
    );
}

/// A PIB whose keys the OS keychain keeps (a memory keeper here) makes,
/// certifies and seals person encryption keys in root operations: a kit
/// made with escrow certifies the escrow key with the keychain-kept CA key
/// and grants it the keychain-kept person key.
#[tokio::test]
async fn an_os_keyring_pib_makes_and_grants_encryption_keys_with_the_process_keeper() {
    let dir = tempfile::tempdir().unwrap();
    let pib = dir.path().to_path_buf();
    let keeper: Option<std::sync::Arc<dyn ndn_security::SecretKeeper>> = Some(std::sync::Arc::new(
        ndn_security::keeper::MemoryKeeper::new(),
    ));
    init::init(
        InitRequest {
            pib_dir: pib.clone(),
            namespace: InitNamespace::Named(n("/k")),
            device: "desk".into(),
            force: false,
            stated: PolicyInput::default(),
            root: RootStoreChoice::OsKeyring,
            keeper: keeper.clone(),
            key_store: Some(ndn_security::KeyStore::OsKeyring),
        },
        &Secrets::new(b"unused"),
    )
    .await
    .unwrap();
    let status = super::enc::status(&pib, keeper.clone(), None).unwrap();
    assert!(status.key.is_some(), "init lists the first key: {status:?}");
    let made = kit::create(
        KitRequest {
            pib_dir: pib.clone(),
            keeper: keeper.clone(),
            escrow: true,
            ..word_kit(Some("/k"))
        },
        end_keys::Ending::none(),
        &Device::NotRunning,
        &Secrets::new(b"unused"),
    )
    .await
    .unwrap();
    assert!(made.escrow.is_some());
    let escrow = super::enc::status(&pib, keeper, None)
        .unwrap()
        .escrow
        .unwrap();
    let cert = super::enc::certificate(&pib, &n("/k"), &escrow).unwrap();
    assert!(cert.is_some(), "the escrow key's certificate is kept");
}

/// Review L1: the grant targets refuse when the CA's record cannot be
/// read (a device revoked only there would otherwise be granted), so a
/// rotation refuses before it signs.
#[tokio::test]
async fn grant_targets_refuse_when_the_ca_record_cannot_be_read() {
    let dir = tempfile::tempdir().unwrap();
    let pib = dir.path().to_path_buf();
    init::init(
        InitRequest {
            pib_dir: pib.clone(),
            namespace: InitNamespace::Named(n("/k")),
            device: "desk".into(),
            force: false,
            stated: PolicyInput::default(),
            root: RootStoreChoice::File,
            keeper: None,
            key_store: Some(ndn_security::KeyStore::File),
        },
        &Secrets::new(b"unused"),
    )
    .await
    .unwrap();
    let ctx = read_stored_context(&pib, &n("/k")).unwrap().unwrap().0;
    let handle = FilePib::open(&pib, None).unwrap();
    assert!(super::enc::targets(&handle, &ctx, &[]).is_ok());
    // A revocation record that cannot be read (a directory in its place).
    std::fs::create_dir(
        ndn_cert::ca_dir(&pib, &n("/k"))
            .join("revoked")
            .join("unreadable"),
    )
    .unwrap();
    let refused = super::enc::targets(&handle, &ctx, &[]).expect_err("refused");
    assert_code(&refused, code::ROOT_LOCAL_FAILURE);
}

/// `init` whose key store in effect is the OS keychain — given, or
/// recorded in the PIB — refuses before anything is asked or written when
/// the process has no keeper or it is locked.
#[tokio::test]
async fn init_with_key_store_os_keyring_and_no_keeper_refuses_before_any_write() {
    let dir = tempfile::tempdir().unwrap();
    let secrets = Secrets::new(b"correct horse");
    let request = |pib_dir: std::path::PathBuf, keeper, key_store| InitRequest {
        pib_dir,
        namespace: InitNamespace::Named(n("/k")),
        device: "desk".into(),
        force: false,
        stated: PolicyInput::default(),
        root: RootStoreChoice::SealedFile,
        keeper,
        key_store,
    };
    // Given, no keeper in this process.
    let fresh = dir.path().join("fresh");
    let refused = init::init(
        request(fresh.clone(), None, Some(ndn_security::KeyStore::OsKeyring)),
        &secrets,
    )
    .await
    .err()
    .unwrap();
    assert_code(&refused, code::KEY_STORE_NOT_BUILT);
    assert!(!fresh.exists(), "no PIB made");
    // Recorded, keeper locked.
    let recorded = dir.path().join("recorded");
    let locked = std::sync::Arc::new(ndn_security::keeper::MemoryKeeper::new());
    ndn_security::FilePib::new(&recorded, None)
        .unwrap()
        .set_new_keys(ndn_security::KeyStore::OsKeyring)
        .unwrap();
    locked.lock();
    let before: Vec<_> = std::fs::read_dir(&recorded)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    let keeper: Option<std::sync::Arc<dyn ndn_security::SecretKeeper>> = Some(locked);
    let refused = init::init(request(recorded.clone(), keeper, None), &secrets)
        .await
        .err()
        .unwrap();
    assert_code(&refused, code::KEYCHAIN_LOCKED);
    let after: Vec<_> = std::fs::read_dir(&recorded)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(before, after, "nothing written");
    assert!(secrets.asked().is_empty(), "nothing asked before a refusal");
}

/// A loss time is any `u64` a cut file holds: past the last millisecond RFC 3339 can write
/// (9999-12-31T23:59:59.999Z) it reads as a fixed text, never a panic.
#[test]
fn format_when_writes_every_time_a_cut_can_hold() {
    assert_eq!(revoke::format_when(0), "1970-01-01T00:00:00.000Z");
    assert_eq!(
        revoke::format_when(253_402_300_799_999),
        "9999-12-31T23:59:59.999Z"
    );
    assert_eq!(revoke::format_when(253_402_300_800_000), "after 9999-12-31");
    assert_eq!(revoke::format_when(u64::MAX), "after 9999-12-31");
}

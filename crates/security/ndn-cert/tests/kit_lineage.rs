//! What a file kit carries outside its sealed key (R45), and the jump of a
//! recovery from a kit's own copy. Each test guards one invariant:
//!
//! - a file kit carries the namespace's shortest lineage up to the kit's
//!   version and the Hub's endpoints beside the sealed key, read back as
//!   written, and the key still opens with the passphrase alone;
//! - refreshing a kit file rewrites its lineage and endpoints (relays not
//!   revoked) from the versions held, never its sealed key, writes no
//!   expected fingerprint, and refuses a kit the held version no longer
//!   lists;
//! - a lineage over the bound is never cut short: the kit's version alone;
//! - a kit's certificate, and a recovery anchor's, is signed by the kit's
//!   own key;
//! - a recovery signs at the version asked, a holder of a version between
//!   whose anchors list the kit takes it directly, and a version asked at
//!   or below the one recovered from is refused before anything is signed.

use std::net::SocketAddr;
use std::sync::Arc;

use ndn_cert::{
    FileKit, KeysToEnd, KitPublic, NewRootStore, RecoveryError, RecoveryPlan, RecoverySeed,
    RootSecret, RootStore, add_recovery_anchor, init_namespace_in_pib, kit_lineage,
    open_context_update, persist_context, recovery_anchor, recovery_version, refresh_file_kit,
    reissue_version, seal_file_kit,
};
use ndn_packet::{Data, Name};
use ndn_security::{FilePib, SignedTrustContext, Signer};

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

fn a(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn version(data: &Data) -> u64 {
    ndn_cert::open_signed_context(data).unwrap().0.version()
}

fn copy(data: &Data) -> Data {
    Data::decode(data.raw().clone()).unwrap()
}

/// A root device of `/home/bob` with a word kit listed from version 2, and
/// the root's signer.
struct Bob {
    dir: tempfile::TempDir,
    root: Arc<dyn Signer>,
    seed: RecoverySeed,
    anchor: ndn_security::Certificate,
    versions: Vec<Data>,
}

impl Bob {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let pib = FilePib::create(dir.path(), None, ndn_security::keeper::KeyStore::File).unwrap();
        let out = init_namespace_in_pib(&pib, &n("/home/bob"), "desk", false, &NewRootStore::File)
            .await
            .unwrap();
        let root = RootStore::open(&pib)
            .unwrap()
            .unwrap()
            .signer(None)
            .await
            .unwrap();
        let seed = RecoverySeed::generate().unwrap();
        let anchor = recovery_anchor(Arc::new(seed.signer(&n("/home/bob"))))
            .await
            .unwrap();
        let v2 = add_recovery_anchor(
            root.as_ref(),
            &out.init.context_data,
            &anchor,
            None,
            &KeysToEnd::default(),
            None,
        )
        .await
        .unwrap();
        persist_context(dir.path(), &v2.context, &v2.data).unwrap();
        let mut bob = Self {
            dir,
            root,
            seed,
            anchor,
            versions: vec![copy(&out.init.context_data), v2.data],
        };
        bob.extend_to(2).await;
        bob
    }

    /// Versions up to `newest`, re-signed by the root and kept.
    async fn extend_to(&mut self, newest: u64) {
        while (self.versions.len() as u64) < newest {
            let next = reissue_version(self.root.as_ref(), self.versions.last().unwrap())
                .await
                .unwrap();
            persist_context(self.dir.path(), &next.context, &next.data).unwrap();
            self.versions.push(next.data);
        }
    }

    fn passphrase() -> RootSecret {
        RootSecret::new(b"kit passphrase".to_vec())
    }

    /// The kit sealed into a file with `public`.
    fn kit_file(&self, public: &KitPublic) -> tempfile::NamedTempFile {
        let uri = seal_file_kit(
            &self.seed,
            &self.anchor,
            &n("/home/bob"),
            public,
            &Self::passphrase(),
        )
        .unwrap();
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), format!("{uri}\n")).unwrap();
        file
    }
}

#[tokio::test]
async fn a_file_kit_carries_its_lineage_and_endpoints_beside_the_sealed_key() {
    let bob = Bob::new().await;
    let lineage = kit_lineage(&bob.versions);
    assert_eq!(lineage.iter().map(version).collect::<Vec<_>>(), [1, 2]);
    let public = KitPublic {
        lineage: lineage.iter().map(copy).collect(),
        written_secs: Some(1_765_000_000),
        endpoints: vec![a("192.0.2.10:6363"), a("[2001:db8::10]:6363")],
    };
    let file = bob.kit_file(&public);
    let kit = FileKit::read(file.path()).unwrap();
    assert_eq!(kit.public.written_secs, Some(1_765_000_000));
    assert_eq!(kit.public.endpoints, public.endpoints);
    let raw = |d: &[Data]| d.iter().map(|d| d.raw().clone()).collect::<Vec<_>>();
    assert_eq!(raw(&kit.public.lineage), raw(&lineage));
    assert_eq!(kit.v_kit(), Some(2));
    assert_eq!(
        kit.open(&Bob::passphrase())
            .unwrap()
            .signer(&n("/home/bob"))
            .public_key_bytes(),
        bob.seed.signer(&n("/home/bob")).public_key_bytes()
    );

    // An old kit carries neither: it reads, with no lineage.
    let old = bob.kit_file(&KitPublic::default());
    let kit = FileKit::read(old.path()).unwrap();
    assert!(kit.public.lineage.is_empty() && kit.public.endpoints.is_empty());
    assert_eq!(kit.v_kit(), None);
}

#[tokio::test]
async fn refreshing_a_kit_file_rewrites_what_is_public_and_never_the_sealed_key() {
    let mut bob = Bob::new().await;
    let file = bob.kit_file(&KitPublic {
        lineage: kit_lineage(&bob.versions),
        written_secs: Some(1),
        endpoints: Vec::new(),
    });
    let bag_before = sealed_bag(file.path());
    bob.extend_to(5).await;

    let refreshed = refresh_file_kit(file.path(), bob.dir.path()).unwrap();
    assert!(!refreshed.alone, "the name proves no key");
    assert_eq!(refreshed.namespace, n("/home/bob"));
    assert_eq!(refreshed.v_kit, Some(5));
    let kit = FileKit::read(file.path()).unwrap();
    assert_eq!(kit.v_kit(), Some(5));
    match ndn_trust_envelope::TrustEnvelope::from_uri(
        std::fs::read_to_string(file.path()).unwrap().trim(),
    )
    .unwrap()
    {
        ndn_trust_envelope::TrustEnvelope::Bag { fingerprint, .. } => {
            assert_eq!(fingerprint, None, "no expected fingerprint written")
        }
        other => panic!("{other:?}"),
    }
    assert!(kit.public.written_secs.unwrap() > 1);
    assert_eq!(
        sealed_bag(file.path()),
        bag_before,
        "the sealed key is untouched"
    );
    assert!(kit.open(&Bob::passphrase()).is_ok());

    // A kit the held version no longer lists is refused, the file as it was.
    let removed = ndn_cert::remove_recovery_anchor(
        bob.root.as_ref(),
        bob.versions.last().unwrap(),
        &bob.anchor.key_name(),
        &KeysToEnd::default(),
        None,
    )
    .await
    .unwrap();
    persist_context(bob.dir.path(), &removed.context, &removed.data).unwrap();
    let before = std::fs::read(file.path()).unwrap();
    let refused = refresh_file_kit(file.path(), bob.dir.path()).unwrap_err();
    assert!(
        matches!(refused, RecoveryError::NotARecoveryAnchor { .. }),
        "{refused}"
    );
    assert_eq!(std::fs::read(file.path()).unwrap(), before);
}

/// The sealed key of the kit at `path`, as its envelope carries it.
fn sealed_bag(path: &std::path::Path) -> bytes::Bytes {
    let text = std::fs::read_to_string(path).unwrap();
    match ndn_trust_envelope::TrustEnvelope::from_uri(text.trim()).unwrap() {
        ndn_trust_envelope::TrustEnvelope::Bag { safebag, .. } => safebag,
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_lineage_over_the_bound_keeps_the_kit_version_alone() {
    // Each version signed by a new root: every one is kept, 20 > 16.
    let mut keys: Vec<Arc<dyn Signer>> = Vec::new();
    for i in 0..20u8 {
        keys.push(Arc::new(ndn_security::Ed25519Signer::from_seed(
            &[i + 1; 32],
            n(&format!("/home/bob/KEY/r{i}")),
        )));
    }
    let anchor =
        |k: &Arc<dyn Signer>| futures::executor::block_on(recovery_anchor(Arc::clone(k))).unwrap();
    let first = SignedTrustContext::hierarchical(n("/home/bob")).with_version(1);
    assert!(first.add_anchor(anchor(&keys[0])));
    let mut versions = vec![first.sign_into_data_async(keys[0].as_ref()).await.unwrap()];
    for i in 1..20usize {
        let prev = versions.last().unwrap();
        let next =
            SignedTrustContext::decode_content(prev.content().unwrap(), i as u64 + 1).unwrap();
        next.anchors().retain(|_, _| false);
        assert!(next.add_anchor(anchor(&keys[i])));
        versions.push(
            next.sign_into_data_async(keys[i - 1].as_ref())
                .await
                .unwrap(),
        );
    }
    // The floor stays: the kit's version alone (no walk from it).
    let kept = kit_lineage(&versions);
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].raw(), versions[19].raw());
    assert_eq!(kit_lineage(&versions[..10]).len(), 10);
}

/// Review M4: a refreshed kit names only relays (role `node`) whose key the
/// newest version does not revoke: a stolen relay revoked since, or a
/// member's device, is no source of the namespace's trust context.
#[tokio::test]
async fn a_refreshed_kit_names_only_relays_not_revoked() {
    use ndn_cert::CaStore as _;
    let mut bob = Bob::new().await;
    let ca = ndn_cert::ca_dir(bob.dir.path(), &n("/home/bob"));
    std::fs::create_dir_all(&ca).unwrap();
    let store = ndn_cert::FileCaStore::open(&ca).unwrap();
    let record =
        |id: &str, role: &str, device: &str, at: u64, endpoint: &str| ndn_cert::ApprovalRecord {
            request_id: id.repeat(16),
            ca_prefix: "/home/bob".into(),
            key_name: format!("/home/bob/{role}/{device}/KEY/k"),
            public_key_sha256: "00".repeat(32),
            role: Some(role.into()),
            device: Some(device.into()),
            code: "482 913".into(),
            created_secs: at,
            expires_secs: u64::MAX,
            code_until: None,
            link_fingerprint: None,
            endpoints: vec![a(endpoint)],
            invite_id: None,
            suggested_device: None,
            asked_again: None,
            state: ndn_cert::ApprovalState::Approved {
                by: ndn_cert::Approver::LocalOperator { who: "bob".into() },
                at_secs: at,
                issued: None,
            },
        };
    for r in [
        record("1", "node", "hub", 10, "192.0.2.1:6363"),
        record("2", "member", "phone", 20, "192.0.2.2:6363"),
        record("3", "node", "stolen", 30, "192.0.2.3:6363"),
    ] {
        store.record_approval(&r).unwrap();
    }
    let revoked = ndn_cert::bump_context_revoking(
        bob.root.as_ref(),
        bob.versions.last().unwrap(),
        &[n("/home/bob/node/stolen/KEY/k")],
        &[],
        None,
    )
    .await
    .unwrap()
    .unwrap();
    persist_context(bob.dir.path(), &revoked.context, &revoked.data).unwrap();
    bob.versions.push(revoked.data);

    let file = bob.kit_file(&KitPublic::default());
    let refreshed = refresh_file_kit(file.path(), bob.dir.path()).unwrap();
    assert_eq!(refreshed.endpoints, vec![a("192.0.2.1:6363")]);
}

/// Re-review: a kit refreshed where the CA records no relay carries no
/// endpoint — the ones it carried before are dropped, never kept (a relay
/// since revoked would stay a source of the namespace otherwise).
#[tokio::test]
async fn a_refreshed_kit_drops_endpoints_no_record_names() {
    let bob = Bob::new().await;
    let file = bob.kit_file(&KitPublic {
        lineage: kit_lineage(&bob.versions),
        written_secs: Some(1),
        endpoints: vec![a("192.0.2.9:6363")],
    });
    let refreshed = refresh_file_kit(file.path(), bob.dir.path()).unwrap();
    assert_eq!(refreshed.endpoints, Vec::<std::net::SocketAddr>::new());
    let kit = FileKit::read(file.path()).unwrap();
    assert!(
        kit.public.endpoints.is_empty(),
        "{:?}",
        kit.public.endpoints
    );
}

#[tokio::test]
async fn a_recovery_signs_at_the_version_asked() {
    let mut bob = Bob::new().await;
    bob.extend_to(4).await;
    let v_kit = copy(bob.versions.last().unwrap());
    let new_root = ndn_security::Ed25519Signer::from_seed(&[42; 32], n("/home/bob/KEY/new"));
    let new_anchor = recovery_anchor(Arc::new(new_root)).await.unwrap();
    let plan = |at| RecoveryPlan {
        new_root: &new_anchor,
        new_root_device_keys: &[],
        kept_kits: &[],
        device_keys: &[],
        cuts: &[],
        lost_at: 1,
        stood: ndn_cert::StoodList::Carried,
        before: None,
        earlier: None,
        at,
    };
    let kit = bob.seed.signer(&n("/home/bob"));
    let jumped = recovery_version(&kit, &v_kit, &plan(Some(4 + 64)), None)
        .await
        .unwrap();
    assert_eq!(jumped.bump.context.version(), 68);

    // A holder of v14, whose anchors still list the kit, takes v68 directly.
    bob.extend_to(14).await;
    let held = ndn_cert::open_signed_context(bob.versions.last().unwrap())
        .unwrap()
        .0;
    let (taken, _) = open_context_update(&held, &jumped.bump.data).await.unwrap();
    assert_eq!(taken.version(), 68);

    // At or below the version recovered from: refused.
    for at in [3, 4] {
        let refused = recovery_version(&kit, &v_kit, &plan(Some(at)), None)
            .await
            .unwrap_err();
        assert!(
            matches!(refused, RecoveryError::VersionNotAfter { .. }),
            "{refused}"
        );
    }
    assert_eq!(
        recovery_version(&kit, &v_kit, &plan(None), None)
            .await
            .unwrap()
            .bump
            .context
            .version(),
        5
    );
}

/// A certificate of the kit's public key, named under `namespace` and
/// signed by `issuer` (not by the kit's key).
async fn forged_kit_certificate(
    public_key: &bytes::Bytes,
    namespace: &Name,
    issuer: Arc<dyn Signer>,
) -> ndn_security::Certificate {
    let key = ndn_cert::recovery_key_name(namespace, public_key);
    let mgr = ndn_security::SecurityManager::new();
    mgr.register_signer(issuer.key_name().clone(), Arc::clone(&issuer));
    mgr.certify_as(
        &key,
        public_key.clone(),
        issuer.key_name(),
        30 * 86_400 * 1000,
        ndn_security::cert_name::NDNCERT_ISSUER,
        None,
    )
    .await
    .unwrap()
}

/// Review M1: a kit file pointed at another namespace — its certificate
/// re-made under the other name by someone without the kit's key, the
/// sealed key kept — is refused when read: only the kit's key signs its
/// certificate, which binds the namespace to the sealed key.
#[tokio::test]
async fn a_kit_certificate_not_signed_by_the_kit_key_is_refused() {
    let bob = Bob::new().await;
    let file = bob.kit_file(&KitPublic::default());
    let bag = ndn_security::safebag::SafeBag::decode(&sealed_bag(file.path())).unwrap();
    let eve_ns = n("/home/eve");
    let eve: Arc<dyn Signer> = Arc::new(ndn_security::Ed25519Signer::from_seed(
        &[9; 32],
        n("/home/eve/KEY/eve"),
    ));
    let forged = forged_kit_certificate(&bob.anchor.public_key, &eve_ns, eve).await;
    let swapped = ndn_security::safebag::SafeBag {
        certificate: forged.data_wire().unwrap(),
        encrypted_key: bag.encrypted_key.clone(),
    };
    let uri = ndn_trust_envelope::TrustEnvelope::Bag {
        key_name: forged.key_name().to_string(),
        safebag: swapped.encode(),
        namespace: Some(eve_ns.to_string()),
        fingerprint: None,
        lineage: Vec::new(),
        lineage_at: None,
        endpoints: Vec::new(),
    }
    .to_uri();
    std::fs::write(file.path(), format!("{uri}\n")).unwrap();
    let refused = FileKit::read(file.path()).unwrap_err();
    assert!(
        matches!(refused, RecoveryError::NotAKit { .. }),
        "{refused}"
    );
}

/// Review M1: a version listing the kit's public key as a recovery anchor
/// whose certificate the kit's key did not sign (anyone can certify a
/// public key) is no recovery anchor of the kit.
#[tokio::test]
async fn a_recovery_anchor_not_signed_by_its_own_key_is_no_kit_anchor() {
    let bob = Bob::new().await;
    let forged = forged_kit_certificate(
        &bob.anchor.public_key,
        &n("/home/bob"),
        Arc::clone(&bob.root),
    )
    .await;
    let listed = add_recovery_anchor(
        bob.root.as_ref(),
        &bob.versions[0],
        &forged,
        None,
        &KeysToEnd::default(),
        None,
    )
    .await
    .unwrap();
    let refused = ndn_cert::kit_anchor(&listed.context, &bob.anchor.public_key).unwrap_err();
    assert!(
        matches!(refused, RecoveryError::NotARecoveryAnchor { .. }),
        "{refused}"
    );
    let genuine = ndn_cert::open_signed_context(&bob.versions[1]).unwrap().0;
    ndn_cert::kit_anchor(&genuine, &bob.anchor.public_key).unwrap();
}

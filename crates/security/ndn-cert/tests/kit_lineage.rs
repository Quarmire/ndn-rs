//! What a file kit carries outside its sealed key (R45), and the jump of a
//! recovery from a kit's own copy. Each test guards one invariant:
//!
//! - a file kit carries the namespace's shortest lineage up to the kit's
//!   version and the Hub's endpoints beside the sealed key, read back as
//!   written, and the key still opens with the passphrase alone;
//! - refreshing a kit file rewrites its lineage, fingerprint and endpoints
//!   from the versions held, never its sealed key, and refuses a kit the
//!   held version no longer lists;
//! - a lineage over the bound is left out, never cut short;
//! - a recovery signs at the version asked, a holder of a version between
//!   whose anchors list the kit takes it directly, and a version asked at
//!   or below the one recovered from is refused before anything is signed.

use std::net::SocketAddr;
use std::sync::Arc;

use ndn_cert::{
    FileKit, KeysToEnd, KitPublic, NewRootStore, OldRoot, RecoveryError, RecoveryPlan,
    RecoverySeed, RootSecret, RootStore, add_recovery_anchor, anchor_fingerprint,
    init_namespace_in_pib, kit_lineage, open_context_update, persist_context, read_stored_context,
    recovery_anchor, recovery_version, refresh_file_kit, reissue_version, seal_file_kit,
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
            &KeysToEnd::default(),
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
        fingerprint: Some([7; 32]),
        lineage: lineage.iter().map(copy).collect(),
        written_secs: Some(1_765_000_000),
        endpoints: vec![a("192.0.2.10:6363"), a("[2001:db8::10]:6363")],
    };
    let file = bob.kit_file(&public);
    let kit = FileKit::read(file.path()).unwrap();
    assert_eq!(kit.public.fingerprint, Some([7; 32]));
    assert_eq!(kit.public.written_secs, Some(1_765_000_000));
    assert_eq!(kit.public.endpoints, public.endpoints);
    let raw = |d: &[Data]| d.iter().map(|d| d.raw().clone()).collect::<Vec<_>>();
    assert_eq!(raw(&kit.public.lineage), raw(&lineage));
    assert_eq!(kit.v_kit(), Some(2));
    assert_eq!(
        kit.open(&Bob::passphrase()).unwrap().public_key_bytes(),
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
        fingerprint: None,
        lineage: kit_lineage(&bob.versions),
        written_secs: Some(1),
        endpoints: Vec::new(),
    });
    let bag_before = sealed_bag(file.path());
    bob.extend_to(5).await;

    let refreshed = refresh_file_kit(file.path(), bob.dir.path()).unwrap();
    assert_eq!(refreshed.namespace, n("/home/bob"));
    assert_eq!(refreshed.v_kit, Some(5));
    let kit = FileKit::read(file.path()).unwrap();
    assert_eq!(kit.v_kit(), Some(5));
    let newest = read_stored_context(bob.dir.path(), &n("/home/bob"))
        .unwrap()
        .unwrap()
        .0;
    let root_fp = newest
        .anchors()
        .iter()
        .map(|a| anchor_fingerprint(a.value()))
        .find(|fp| Some(*fp) == kit.public.fingerprint);
    assert!(root_fp.is_some(), "the fingerprint is an anchor's of v5");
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
async fn a_lineage_over_the_bound_is_left_out() {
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
    assert!(kit_lineage(&versions).is_empty());
    assert_eq!(kit_lineage(&versions[..10]).len(), 10);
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
        old_root: OldRoot::Compromised,
        kept_kits: &[],
        cuts: &[],
        at,
    };
    let kit = bob.seed.signer(&n("/home/bob"));
    let jumped = recovery_version(&kit, &v_kit, &plan(Some(4 + 64)))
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
        let refused = recovery_version(&kit, &v_kit, &plan(Some(at)))
            .await
            .unwrap_err();
        assert!(
            matches!(refused, RecoveryError::VersionNotAfter { .. }),
            "{refused}"
        );
    }
    assert_eq!(
        recovery_version(&kit, &v_kit, &plan(None))
            .await
            .unwrap()
            .bump
            .context
            .version(),
        5
    );
}

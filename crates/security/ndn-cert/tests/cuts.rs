//! Revocation cuts across the versions the root device (or a recovery kit)
//! makes (`ndn_cert::context_update`, `ndn_cert::recovery`). Each test
//! guards one invariant:
//!
//! - a cut is signed only with the revocation of exactly its key, lists
//!   only that key's device log, names its public key, and carries its
//!   manifest when it has ranges (a cut of tips alone needs none, but each
//!   tip names a log of the key's device; carried and re-admitted into like
//!   any cut, a lowered tip being a cut that accepts less);
//! - every producer of a version `N+1` from `N` carries every cut verbatim
//!   (another revocation, a schema update, a recovery kit added or revoked,
//!   a recovery's `N+1` and `N+2`, a re-admission of another key) — except
//!   an orphan cut (no revocation names its key), which a revocation and a
//!   recovery drop, and which never decides a key revoked later;
//! - a re-admission adds exact full names to the cut of a key revoked with
//!   one, never anything else, and signs nothing when the cut accepts them
//!   already;
//! - a compromised recovery takes cuts only for keys it newly revokes; the
//!   new CA re-certifies a key revoked with a cut only from a certificate
//!   whose public key is the one the cut names.

use std::sync::Arc;

use bytes::Bytes;
use ndn_cert::{
    ApprovalPolicy, BumpError, EncRotation, KeysToEnd, LostKeys, NewRootStore, OldRoot,
    PersistedNamespace, RecoveryError, RecoveryPlan, RecoverySeed, RootStore, add_recovery_anchor,
    bump_context_readmitting, bump_context_revoking, bump_context_schema, device_log_of,
    init_namespace_in_pib, namespace_schema, read_stored_context, recertify_cut_keys,
    recertify_cut_keys_in_pib, recover_namespace_in_pib, recovery_anchor, recovery_version,
    reissue_version, remove_recovery_anchor,
};
use ndn_packet::{Data, Name, NameComponent, tlv_type};
use ndn_security::{
    Certificate, Ed25519Signer, FilePib, KeyRole, LinkPolicy, RevocationCut, SecurityManager,
    SignedTrustContext, Signer, cut_manifest, public_key_digest, stood,
};

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

/// `name` with an implicit digest component of `fill` octets: a full name.
fn full(name: &Name, fill: u8) -> Name {
    name.clone().append_component(NameComponent::new(
        tlv_type::IMPLICIT_SHA256,
        Bytes::from(vec![fill; 32]),
    ))
}

/// The log entry `seq` of collection `collection` of `key`'s device.
fn entry(key: &Name, collection: &str, seq: u64) -> Name {
    device_log_of(key)
        .append(collection)
        .append_component(NameComponent::sequence_num(seq))
}

fn open(data: &Data) -> SignedTrustContext {
    futures::executor::block_on(SignedTrustContext::open_signed(data))
        .unwrap()
        .0
}

/// A root device: namespace /home/bob, root in the PIB (`file` store).
struct RootDevice {
    _dir: tempfile::TempDir,
    pib: FilePib,
    out: PersistedNamespace,
}

impl RootDevice {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let pib = FilePib::create(dir.path(), None, ndn_security::keeper::KeyStore::File).unwrap();
        let out = init_namespace_in_pib(&pib, &n("/home/bob"), "desk", false, &NewRootStore::File)
            .await
            .unwrap();
        Self {
            _dir: dir,
            pib,
            out,
        }
    }

    async fn root(&self) -> Arc<dyn Signer> {
        RootStore::open(&self.pib)
            .unwrap()
            .unwrap()
            .signer(None)
            .await
            .unwrap()
    }

    fn held(&self) -> Data {
        read_stored_context(self.pib.root(), &n("/home/bob"))
            .unwrap()
            .unwrap()
            .1
    }

    /// A certificate of the member key `key` with the public key of seed
    /// `seed`, issued by the namespace CA now.
    async fn member_cert(&self, key: &Name, seed: u8) -> Certificate {
        let mgr = SecurityManager::new();
        mgr.register_signer(
            self.out.ca_key.clone(),
            self.pib.get_signer(&self.out.ca_key).unwrap(),
        );
        mgr.certify_as(
            key,
            public_key(seed),
            &self.out.ca_key,
            30 * 86_400 * 1000,
            ndn_security::cert_name::NDNCERT_ISSUER,
            None,
        )
        .await
        .unwrap()
    }

    /// `held` with a cut for `key` beside its revocations — and no
    /// revocation of `key` — signed by the root: an orphan cut, as only
    /// whoever held a compromised root would sign.
    async fn plant_orphan(&self, held: &Data, cut: &RevocationCut) -> Data {
        let ctx = open(held);
        SignedTrustContext::decode_content(held.content().unwrap(), ctx.version() + 1)
            .unwrap()
            .with_revocation_cut(cut.clone())
            .sign_into_data_async(self.root().await.as_ref())
            .await
            .unwrap()
    }
}

/// The list of what the phone signed before it was lost.
fn list() -> Name {
    let listing = stood::Listing {
        key: phone(),
        sig_type: ndn_packet::SignatureType::SignatureEd25519,
        public_key: public_key(PHONE_SEED),
        lost_at: LOST_AT,
        digests: vec![[7; 32]],
    };
    let prefix = stood::stood_prefix(&n("/home/bob"));
    let built = stood::build(
        &n("/home/bob"),
        2,
        vec![listing],
        vec![],
        &stood::Fill::new([1; 32]),
    )
    .unwrap();
    assert!(built.root.has_prefix(&prefix));
    built.root
}

/// `held` made anew, naming `list`.
async fn with_list(root_dev: &RootDevice, held: &Data, list: &Name) -> Data {
    let ctx = open(held);
    SignedTrustContext::decode_content(held.content().unwrap(), ctx.version() + 1)
        .unwrap()
        .with_stood_before(Some(list.clone()))
        .unwrap()
        .sign_into_data_async(root_dev.root().await.as_ref())
        .await
        .unwrap()
}

/// The public key of the Ed25519 key of seed `seed`.
fn public_key(seed: u8) -> Bytes {
    let signer = Ed25519Signer::from_seed(&[seed; 32], n("/k"));
    Bytes::copy_from_slice(&signer.public_key_bytes())
}

const PHONE_SEED: u8 = 3;
const TABLET_SEED: u8 = 4;

/// The cut of `key` (public key of seed `seed`) accepting seqs 1..=`last`
/// of its device's `notes`, with its manifest.
fn cut_of(key: &Name, last: u64, seed: u8) -> RevocationCut {
    let notes = device_log_of(key).append("notes");
    let entries: Vec<(Name, u64, [u8; 32])> = (1..=last)
        .map(|s| (notes.clone(), s, [s as u8; 32]))
        .collect();
    let built = cut_manifest::build(&n("/home/bob"), key, &entries).unwrap();
    let mut cut = RevocationCut::new(key.clone());
    cut.add_run(&notes, 1, last);
    cut.set_key_digest(public_key_digest(&public_key(seed)));
    cut.set_manifest(built.root).unwrap();
    cut
}

fn phone() -> Name {
    n("/home/bob/member/phone/KEY/p")
}

fn tablet() -> Name {
    n("/home/bob/member/tablet/KEY/t")
}

/// `held` with `key` revoked with `cut`, signed by the root.
async fn revoke_with(root_dev: &RootDevice, held: &Data, key: &Name, cut: &RevocationCut) -> Data {
    bump_context_revoking(
        root_dev.root().await.as_ref(),
        held,
        std::slice::from_ref(key),
        std::slice::from_ref(cut),
        None,
    )
    .await
    .unwrap()
    .expect("a new version")
    .data
}

/// When the keys a recovery revokes were lost.
const LOST_AT: u64 = 1_700_000_000_000;

/// A recovery plan installing `new_root`, keeping no other kit.
fn recovery_plan<'a>(
    new_root: &'a Certificate,
    old_root: OldRoot,
    cuts: &'a [RevocationCut],
) -> RecoveryPlan<'a> {
    RecoveryPlan {
        new_root,
        new_root_device_keys: &[],
        old_root,
        kept_kits: &[],
        device_keys: &[],
        cuts,
        lost_at: LOST_AT,
        stood: ndn_cert::StoodList::Carried,
        at: None,
    }
}

/// A revocation with a cut signs both in one version; without one it keeps
/// today's meaning; a cut of another key, a cut after the key's
/// revocation, and a cut listing outside the key's device log are refused.
#[tokio::test]
async fn a_cut_is_signed_only_with_the_revocation_of_its_key() {
    let root_dev = RootDevice::new().await;
    let root = root_dev.root().await;
    let v1 = root_dev.held();
    let cut = cut_of(&phone(), 4, PHONE_SEED);

    let v2 = revoke_with(&root_dev, &v1, &phone(), &cut).await;
    let ctx = open(&v2);
    assert!(ctx.is_revoked(&phone()));
    assert_eq!(ctx.revocation_cut(&phone()), Some(&cut));

    let bare = bump_context_revoking(root.as_ref(), &v1, &[tablet()], &[], None)
        .await
        .unwrap()
        .unwrap();
    assert!(bare.context.is_revoked(&tablet()));
    assert!(bare.context.revocation_cut(&tablet()).is_none());

    let given = std::slice::from_ref(&cut);
    assert!(matches!(
        bump_context_revoking(root.as_ref(), &v1, &[tablet()], given, None).await,
        Err(BumpError::CutOtherKey { .. })
    ));
    assert!(matches!(
        bump_context_revoking(root.as_ref(), &v2, &[phone()], given, None).await,
        Err(BumpError::CutAfterRevocation { .. })
    ));
    let mut outside = RevocationCut::new(phone());
    outside.add_seq(&device_log_of(&tablet()).append("notes"), 1);
    assert!(matches!(
        bump_context_revoking(root.as_ref(), &v1, &[phone()], &[outside], None).await,
        Err(BumpError::CutOutsideLog { .. })
    ));
}

/// S5-03, S5-05: a new cut names the public key that signed what it
/// accepts (CutKeyDigest), and a cut with ranges carries its manifest (the
/// digest of every entry they accept): a range alone binds names, not
/// bytes, and a cut without a key digest would excuse any key later
/// certified under the name. Both are refused before anything is signed.
#[tokio::test]
async fn a_new_cut_names_its_public_key_and_carries_its_manifest() {
    let root_dev = RootDevice::new().await;
    let root = root_dev.root().await;
    let v1 = root_dev.held();
    let notes = device_log_of(&phone()).append("notes");

    let mut names_only = RevocationCut::new(phone());
    names_only.add_run(&notes, 1, 4);
    names_only.set_key_digest(public_key_digest(&public_key(PHONE_SEED)));
    assert!(matches!(
        bump_context_revoking(root.as_ref(), &v1, &[phone()], &[names_only], None).await,
        Err(BumpError::CutWithoutManifest { .. })
    ));

    let full_cut = cut_of(&phone(), 4, PHONE_SEED);
    let mut no_digest = RevocationCut::new(phone());
    no_digest.add_run(&notes, 1, 4);
    no_digest
        .set_manifest(full_cut.manifest().unwrap().clone())
        .unwrap();
    assert!(matches!(
        bump_context_revoking(root.as_ref(), &v1, &[phone()], &[no_digest], None).await,
        Err(BumpError::CutWithoutKeyDigest { .. })
    ));
}

/// S5-05: an orphan cut (one no revocation names, which only whoever held
/// a compromised root signs) never decides which packets of its key stay
/// accepted: revoking the key without giving its own cut is refused, and a
/// revocation of another key does not carry the orphan.
#[tokio::test]
async fn an_orphan_cut_is_never_carried_into_a_revocation() {
    let root_dev = RootDevice::new().await;
    let root = root_dev.root().await;
    let planted = root_dev
        .plant_orphan(&root_dev.held(), &cut_of(&tablet(), 9, 99))
        .await;

    assert!(matches!(
        bump_context_revoking(root.as_ref(), &planted, &[tablet()], &[], None).await,
        Err(BumpError::OrphanCut { .. })
    ));
    let own = cut_of(&tablet(), 2, TABLET_SEED);
    let with_own = revoke_with(&root_dev, &planted, &tablet(), &own).await;
    assert_eq!(open(&with_own).revocation_cut(&tablet()), Some(&own));

    let other = bump_context_revoking(root.as_ref(), &planted, &[phone()], &[], None)
        .await
        .unwrap()
        .unwrap();
    assert!(
        other.context.revocation_cut(&tablet()).is_none(),
        "the orphan cut is not carried"
    );
}

/// A recovery kit revoked drops an orphan cut the held version carries, as
/// every version that revokes a key does (the kit's key is revoked).
#[tokio::test]
async fn revoking_a_kit_drops_an_orphan_cut() {
    let root_dev = RootDevice::new().await;
    let root = root_dev.root().await;
    let seed = RecoverySeed::generate().unwrap();
    let kit = recovery_anchor(Arc::new(seed.signer(&n("/home/bob"))))
        .await
        .unwrap();
    let none = ndn_cert::KeysToEnd::default();
    let with_kit = add_recovery_anchor(root.as_ref(), &root_dev.held(), &kit, None, &none, None)
        .await
        .unwrap()
        .data;
    let planted = root_dev
        .plant_orphan(&with_kit, &cut_of(&tablet(), 9, 99))
        .await;
    let removed = remove_recovery_anchor(root.as_ref(), &planted, &kit.key_name(), &none, None)
        .await
        .unwrap();
    assert!(removed.context.is_revoked(&kit.key_name()));
    assert!(
        removed.context.revocation_cut(&tablet()).is_none(),
        "the orphan cut is not carried"
    );
}

/// Every version the root device makes from one holding a cut carries it
/// verbatim: another revocation, a schema update, a recovery kit added and
/// a kit revoked, a re-admission into another key's cut.
#[tokio::test]
async fn every_root_version_carries_every_cut() {
    let root_dev = RootDevice::new().await;
    let root = root_dev.root().await;
    let cut = cut_of(&phone(), 4, PHONE_SEED);
    let v2 = revoke_with(&root_dev, &root_dev.held(), &phone(), &cut).await;
    let list = list();
    let v2 = with_list(&root_dev, &v2, &list).await;
    let carries = |data: &Data| {
        assert_eq!(open(data).revocation_cut(&phone()), Some(&cut));
        assert_eq!(open(data).stood_before(), Some(&list));
    };

    let tablet_cut = cut_of(&tablet(), 2, TABLET_SEED);
    let v3 = revoke_with(&root_dev, &v2, &tablet(), &tablet_cut).await;
    carries(&v3);

    let schema = namespace_schema(&n("/home/bob")).unwrap().blobs();
    let link = LinkPolicy {
        roles: vec!["admin".into(), "node".into()],
        relay_roles: vec!["node".into()],
        enrollment_links: true,
        direct_paths: true,
        direct_pairs: LinkPolicy::default_direct_pairs(),
    };
    let hint = ApprovalPolicy::default().to_hint();
    let v4 = bump_context_schema(
        root.as_ref(),
        &v3,
        &schema,
        &hint,
        Some(&link),
        None,
        true,
        &ndn_cert::KeysToEnd::default(),
        None,
    )
    .await
    .unwrap()
    .expect("another link policy")
    .bump
    .data;
    carries(&v4);

    let seed = RecoverySeed::generate().unwrap();
    let kit = recovery_anchor(Arc::new(seed.signer(&n("/home/bob"))))
        .await
        .unwrap();
    let v5 = add_recovery_anchor(
        root.as_ref(),
        &v4,
        &kit,
        None,
        &ndn_cert::KeysToEnd::default(),
        None,
    )
    .await
    .unwrap()
    .data;
    carries(&v5);
    let v6 = remove_recovery_anchor(
        root.as_ref(),
        &v5,
        &kit.key_name(),
        &ndn_cert::KeysToEnd::default(),
        None,
    )
    .await
    .unwrap()
    .data;
    carries(&v6);

    let readmitted = full(&entry(&tablet(), "notes", 9), 7);
    let v7 = bump_context_readmitting(
        root.as_ref(),
        &v6,
        &tablet(),
        std::slice::from_ref(&readmitted),
        &ndn_cert::KeysToEnd::default(),
        None,
    )
    .await
    .unwrap()
    .expect("a new version")
    .data;
    carries(&v7);
    assert_eq!(
        open(&v7).revocation_cut(&tablet()).unwrap().ranges(),
        tablet_cut.ranges(),
        "a re-admission never changes the ranges"
    );
}

/// A re-admission adds exact full names of the key's device log to its cut
/// and nothing else; names the cut accepts already sign nothing; a key
/// without a cut, a name without its digest, and a name outside the key's
/// device log are refused.
#[tokio::test]
async fn a_readmission_adds_exact_names_to_an_existing_cut_only() {
    let root_dev = RootDevice::new().await;
    let root = root_dev.root().await;
    let cut = cut_of(&phone(), 4, PHONE_SEED);
    let v2 = revoke_with(&root_dev, &root_dev.held(), &phone(), &cut).await;

    let late = full(&entry(&phone(), "notes", 7), 1);
    let snapshot = full(
        &device_log_of(&phone()).append_component(NameComponent::sequence_num(2)),
        2,
    );
    let bump = bump_context_readmitting(
        root.as_ref(),
        &v2,
        &phone(),
        &[late.clone(), snapshot.clone(), late.clone()],
        &ndn_cert::KeysToEnd::default(),
        None,
    )
    .await
    .unwrap()
    .expect("a new version");
    let readmitted = bump.context.revocation_cut(&phone()).unwrap();
    assert_eq!(readmitted.ranges(), cut.ranges());
    let mut exact = readmitted.exact().to_vec();
    exact.sort();
    let mut expected = vec![late.clone(), snapshot];
    expected.sort();
    assert_eq!(exact, expected);
    assert!(bump.added.is_empty(), "no key is revoked by it");

    // Present already, or accepted by a range: nothing to sign.
    let in_range = full(&entry(&phone(), "notes", 3), 9);
    assert!(
        bump_context_readmitting(
            root.as_ref(),
            &bump.data,
            &phone(),
            &[late, in_range],
            &ndn_cert::KeysToEnd::default(),
            None,
        )
        .await
        .unwrap()
        .is_none()
    );

    let v1 = root_dev.held();
    assert!(matches!(
        bump_context_readmitting(
            root.as_ref(),
            &v1,
            &phone(),
            &[full(&entry(&phone(), "notes", 7), 1)],
            &ndn_cert::KeysToEnd::default(),
            None,
        )
        .await,
        Err(BumpError::ReadmitNoCut { .. })
    ));
    let bare = bump_context_revoking(root.as_ref(), &v2, &[tablet()], &[], None)
        .await
        .unwrap()
        .unwrap()
        .data;
    assert!(matches!(
        bump_context_readmitting(
            root.as_ref(),
            &bare,
            &tablet(),
            &[full(&entry(&tablet(), "notes", 1), 1)],
            &ndn_cert::KeysToEnd::default(),
            None,
        )
        .await,
        Err(BumpError::ReadmitRevokedWithoutCut { .. })
    ));
    assert!(matches!(
        bump_context_readmitting(
            root.as_ref(),
            &v2,
            &phone(),
            &[entry(&phone(), "notes", 7)],
            &ndn_cert::KeysToEnd::default(),
            None,
        )
        .await,
        Err(BumpError::ReadmitNotFullName { .. })
    ));
    for outside in [
        full(&entry(&tablet(), "notes", 7), 1),
        full(&n("/home/bob/member/phone/summary"), 1),
        full(&device_log_of(&phone()), 1),
    ] {
        assert!(
            matches!(
                bump_context_readmitting(
                    root.as_ref(),
                    &v2,
                    &phone(),
                    std::slice::from_ref(&outside),
                    &ndn_cert::KeysToEnd::default(),
                    None,
                )
                .await,
                Err(BumpError::ReadmitOutsideLog { .. })
            ),
            "{outside}"
        );
    }
    assert!(matches!(
        bump_context_readmitting(
            root.as_ref(),
            &v2,
            &n("/home/alice/member/phone/KEY/p"),
            &[],
            &ndn_cert::KeysToEnd::default(),
            None,
        )
        .await,
        Err(BumpError::NotAKeyOfNamespace { .. })
    ));
}

/// A recovery's `N+1` and `N+2` carry the held cuts (old root destroyed or
/// compromised); with it compromised a cut is taken for a key it newly
/// revokes, and refused for any other key, twice for one key, or at all
/// with the old root destroyed. An orphan cut the held version carries
/// (S5-05: planted by whoever held the old root) is dropped from both and
/// reported.
#[tokio::test]
async fn a_recovery_carries_every_cut_and_takes_cuts_only_for_keys_it_revokes() {
    let root_dev = RootDevice::new().await;
    let root = root_dev.root().await;
    let ns = n("/home/bob");
    let cut = cut_of(&phone(), 4, PHONE_SEED);
    let v2 = revoke_with(&root_dev, &root_dev.held(), &phone(), &cut).await;
    let seed = RecoverySeed::generate().unwrap();
    let kit = recovery_anchor(Arc::new(seed.signer(&ns))).await.unwrap();
    let v3 = add_recovery_anchor(
        root.as_ref(),
        &v2,
        &kit,
        None,
        &ndn_cert::KeysToEnd::default(),
        None,
    )
    .await
    .unwrap()
    .data;
    let v3 = root_dev.plant_orphan(&v3, &cut_of(&tablet(), 9, 99)).await;
    let list = list();
    let v3 = with_list(&root_dev, &v3, &list).await;

    let new_root_mgr = SecurityManager::new();
    let new_root_key = n("/home/bob/KEY/root2");
    new_root_mgr.generate_ed25519(new_root_key.clone()).unwrap();
    let new_root = new_root_mgr.get_signer_sync(&new_root_key).unwrap();
    let new_anchor = new_root_mgr
        .issue_self_signed_async(&new_root_key, new_root.public_key().unwrap(), u64::MAX)
        .await
        .unwrap();
    let admin_key = root_dev.out.device_key.clone();
    let admin_cut = cut_of(&admin_key, 3, 5);
    let signer = seed.signer(&ns);

    for (old_root, cuts) in [
        (OldRoot::Destroyed, &[][..]),
        (OldRoot::Compromised, std::slice::from_ref(&admin_cut)),
    ] {
        let plan = recovery_plan(&new_anchor, old_root, cuts);
        let version = recovery_version(&signer, &v3, &plan, None).await.unwrap();
        assert_eq!(
            version
                .dropped_cuts
                .iter()
                .map(|d| d.key.clone())
                .collect::<Vec<_>>(),
            vec![tablet()],
            "{old_root}"
        );
        let next = version.bump;
        let after = reissue_version(new_root.as_ref(), &next.data)
            .await
            .unwrap();
        for version in [&next.context, &after.context] {
            assert_eq!(version.revocation_cut(&phone()), Some(&cut), "{old_root}");
            // Who had the old root may have added to the list.
            let carried = (old_root == OldRoot::Destroyed).then_some(&list);
            assert_eq!(version.stood_before(), carried, "{old_root}");
            // As given, and saying when the key was lost.
            let mut signed = cuts.first().cloned();
            if let Some(cut) = &mut signed {
                cut.set_lost_at(LOST_AT);
            }
            assert_eq!(
                version.revocation_cut(&admin_key),
                signed.as_ref(),
                "{old_root}"
            );
            assert!(
                version.revocation_cut(&tablet()).is_none(),
                "{old_root}: the orphan cut is dropped"
            );
        }
    }

    let other = cut_of(&tablet(), 1, TABLET_SEED);
    let again = cut_of(&phone(), 9, PHONE_SEED);
    let twice = [admin_cut.clone(), admin_cut.clone()];
    for (old_root, cuts) in [
        (OldRoot::Destroyed, std::slice::from_ref(&admin_cut)),
        (OldRoot::Compromised, std::slice::from_ref(&other)),
        (OldRoot::Compromised, std::slice::from_ref(&again)),
        (OldRoot::Compromised, &twice[..]),
    ] {
        let plan = recovery_plan(&new_anchor, old_root, cuts);
        let refused = recovery_version(&signer, &v3, &plan, None).await;
        assert!(
            matches!(
                refused,
                Err(RecoveryError::CutsNeedCompromised
                    | RecoveryError::CutNotRevoked { .. }
                    | RecoveryError::DuplicateCut(_))
            ),
            "{old_root}: {refused:?}"
        );
    }
}

/// S5-05: after a compromised recovery the new CA certifies again a key
/// revoked with a cut only from a certificate whose public key is the one
/// the cut names (CutKeyDigest) — never a certificate of the key name with
/// another public key, however new, whoever gave it; a cut naming no public
/// key is never re-certified (reported). The recovery itself certifies
/// nothing: the operator confirms re-certification afterwards; running it
/// again certifies only what is still missing.
#[tokio::test]
async fn recertification_certifies_only_the_public_key_the_cut_names() {
    let root_dev = RootDevice::new().await;
    let root = root_dev.root().await;
    let ns = n("/home/bob");
    let v2 = revoke_with(
        &root_dev,
        &root_dev.held(),
        &phone(),
        &cut_of(&phone(), 4, PHONE_SEED),
    )
    .await;
    let v3 = revoke_with(
        &root_dev,
        &v2,
        &tablet(),
        &cut_of(&tablet(), 2, TABLET_SEED),
    )
    .await;
    // A cut made before cuts named their key's public key.
    let laptop = n("/home/bob/member/laptop/KEY/l");
    let mut old_cut = RevocationCut::new(laptop.clone());
    old_cut.add_run(&device_log_of(&laptop).append("notes"), 1, 2);
    let v4 = SignedTrustContext::decode_content(v3.content().unwrap(), open(&v3).version() + 1)
        .unwrap()
        .with_revocation(laptop.clone())
        .with_revocation_cut(old_cut)
        .sign_into_data_async(root.as_ref())
        .await
        .unwrap();
    let seed = RecoverySeed::generate().unwrap();
    let kit = recovery_anchor(Arc::new(seed.signer(&ns))).await.unwrap();
    let v5 = add_recovery_anchor(
        root.as_ref(),
        &v4,
        &kit,
        None,
        &ndn_cert::KeysToEnd::default(),
        None,
    )
    .await
    .unwrap()
    .data;

    let phone_cert = root_dev.member_cert(&phone(), PHONE_SEED).await;
    let laptop_cert = root_dev.member_cert(&laptop, 6).await;
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    // Certificates of the cut keys' names with other public keys, newer
    // than the genuine ones: what whoever held the old CA could hand over.
    let forged_phone = root_dev.member_cert(&phone(), 66).await;
    let forged_tablet = root_dev.member_cert(&tablet(), 77).await;
    let tablet_cert = root_dev.member_cert(&tablet(), TABLET_SEED).await;
    let dir = tempfile::tempdir().unwrap();
    let pib = FilePib::create(dir.path(), None, ndn_security::keeper::KeyStore::File).unwrap();
    pib.store_cert(&phone(), &phone_cert).unwrap();
    pib.store_cert(&phone(), &forged_phone).unwrap();
    pib.store_cert(&laptop, &laptop_cert).unwrap();

    let recovered = recover_namespace_in_pib(
        &pib,
        &v5,
        &seed.signer(&ns),
        "spare",
        OldRoot::Compromised,
        &[],
        LostKeys::at(LOST_AT),
        &NewRootStore::File,
        None,
        None,
    )
    .await
    .unwrap();
    // The device holds the recovered versions as the daemon would store them.
    ndn_cert::persist_context(
        dir.path(),
        &recovered.root_version.context,
        &recovered.root_version.data,
    )
    .unwrap();

    let first = recertify_cut_keys_in_pib(&pib, &ns, std::slice::from_ref(&forged_tablet))
        .await
        .unwrap();
    assert_eq!(first.issued.len(), 1);
    let issued = &first.issued[0];
    assert_eq!(issued.key_name(), phone());
    assert_eq!(
        issued.public_key, phone_cert.public_key,
        "never the forged key"
    );
    assert_ne!(issued.name, phone_cert.name);
    assert_eq!(
        issued
            .issuer
            .as_deref()
            .map(ndn_security::cert_name::key_name_of),
        Some(recovered.ca_key.clone())
    );
    assert_eq!(
        first.unheld,
        vec![tablet()],
        "the forged tablet is not used"
    );
    assert_eq!(first.no_key_digest, vec![laptop.clone()]);

    let again = recertify_cut_keys_in_pib(&pib, &ns, std::slice::from_ref(&tablet_cert))
        .await
        .unwrap();
    assert_eq!(
        again
            .issued
            .iter()
            .map(|c| (c.key_name(), c.public_key.clone()))
            .collect::<Vec<_>>(),
        vec![(tablet(), tablet_cert.public_key.clone())],
        "the phone is certified already"
    );
    assert!(again.unheld.is_empty());

    // The pure form certifies from the certificates given, nothing else,
    // and only the public key each cut names.
    let ca = pib.get_signer(&recovered.ca_key).unwrap();
    let pure = recertify_cut_keys(
        ca,
        &recovered.root_version.context,
        &[forged_phone, tablet_cert.clone()],
    )
    .await
    .unwrap();
    assert_eq!(
        pure.issued
            .iter()
            .map(|c| c.public_key.clone())
            .collect::<Vec<_>>(),
        vec![tablet_cert.public_key]
    );
    assert_eq!(pure.unheld, vec![phone()]);
    assert_eq!(pure.no_key_digest, vec![laptop]);
}

// ── Cuts as tips (trust-context.md §3.3.12) ─────────────────────────────────

/// The tip cut of `key` (public key of seed `seed`): one tip, the log
/// `<device>/32=log/notes` at seq `seq` with signed-region digest
/// `[seq; 32]`. No ranges, no manifest.
fn tip_cut_of(key: &Name, seq: u64, seed: u8) -> RevocationCut {
    let mut cut = RevocationCut::new(key.clone());
    cut.add_tip(&device_log_of(key).append("notes"), seq, [seq as u8; 32]);
    cut.set_key_digest(public_key_digest(&public_key(seed)));
    cut
}

/// A cut naming tips and no ranges needs no manifest: it is checked,
/// signed and carried like any cut, though it still names its public key
/// (the tip binds bytes of the log, not the key that signed them). With
/// ranges it is the contingency form and needs its manifest as before.
#[tokio::test]
async fn a_cut_of_tips_needs_no_manifest() {
    let root_dev = RootDevice::new().await;
    let root = root_dev.root().await;
    let v1 = root_dev.held();
    let ctx = open(&v1);
    let adding = [phone()];

    let tips = tip_cut_of(&phone(), 4, PHONE_SEED);
    assert!(tips.manifest().is_none() && tips.ranges().is_empty());
    ndn_cert::check_cut(&ctx, &adding, &tips).unwrap();
    ndn_cert::check_cuts(&ctx, &adding, std::slice::from_ref(&tips)).unwrap();
    let v2 = revoke_with(&root_dev, &v1, &phone(), &tips).await;
    assert_eq!(open(&v2).revocation_cut(&phone()), Some(&tips));

    // Still no cut without the key digest.
    let mut unbound = RevocationCut::new(phone());
    unbound.add_tip(&device_log_of(&phone()).append("notes"), 4, [4; 32]);
    assert!(matches!(
        ndn_cert::check_cut(&ctx, &adding, &unbound),
        Err(BumpError::CutWithoutKeyDigest { .. })
    ));

    // The contingency form: ranges and tips together need the manifest.
    let mut both = cut_of(&phone(), 4, PHONE_SEED);
    both.add_tip(&device_log_of(&phone()).append("todo"), 2, [2; 32]);
    ndn_cert::check_cut(&ctx, &adding, &both).unwrap();
    let v2b = revoke_with(&root_dev, &v1, &phone(), &both).await;
    assert_eq!(open(&v2b).revocation_cut(&phone()), Some(&both));
    let mut no_manifest = tip_cut_of(&phone(), 4, PHONE_SEED);
    no_manifest.add_run(&device_log_of(&phone()).append("notes"), 1, 3);
    assert!(matches!(
        bump_context_revoking(root.as_ref(), &v1, &[phone()], &[no_manifest], None).await,
        Err(BumpError::CutWithoutManifest { .. })
    ));
}

/// The full name of a packet under `prefix`: `<prefix>/note/<digest>`.
fn full_under(prefix: &Name, digest: u8) -> Name {
    prefix
        .clone()
        .append("note")
        .append_implicit_digest([digest; 32])
}

/// The policy owner's revoke flow publishes the revocation of one of its
/// keys listing its checkpoint versions by full name (SHAPES-DATA-CORE
/// §13.3 D3.9 step 4, the manifest `ndn-policy`'s `ContextRevocations`
/// reads): an exact name under the namespace's `32=pol` is listed beside
/// the device log. Under another keyword, under another namespace's
/// `32=pol`, or as a tip there, it is still refused.
#[tokio::test]
async fn a_cut_lists_its_namespaces_policy_versions_exactly() {
    let root_dev = RootDevice::new().await;
    let v1 = root_dev.held();
    let ctx = open(&v1);
    let adding = [phone()];
    let keyword = |ns: &str, kw: &'static [u8]| {
        n(ns).append_component(NameComponent::keyword(Bytes::from_static(kw)))
    };

    let mut cut = tip_cut_of(&phone(), 4, PHONE_SEED);
    let checkpoint = full_under(&keyword("/home/bob", b"pol"), 9);
    assert!(cut.readmit(checkpoint.clone()).unwrap());
    ndn_cert::check_cut(&ctx, &adding, &cut).unwrap();
    let v2 = revoke_with(&root_dev, &v1, &phone(), &cut).await;
    let carried = open(&v2);
    assert_eq!(
        carried.revocation_cut(&phone()).map(|c| c.exact().to_vec()),
        Some(vec![checkpoint])
    );

    for outside in [
        full_under(&keyword("/home/bob", b"obj"), 9),
        full_under(&keyword("/home/alice", b"pol"), 9),
    ] {
        let mut cut = tip_cut_of(&phone(), 4, PHONE_SEED);
        assert!(cut.readmit(outside.clone()).unwrap());
        assert!(
            matches!(
                ndn_cert::check_cut(&ctx, &adding, &cut),
                Err(BumpError::CutOutsideLog { .. })
            ),
            "{outside}"
        );
    }
    let mut tip_there = RevocationCut::new(phone());
    tip_there.add_tip(&keyword("/home/bob", b"pol"), 3, [3; 32]);
    tip_there.set_key_digest(public_key_digest(&public_key(PHONE_SEED)));
    assert!(matches!(
        ndn_cert::check_cut(&ctx, &adding, &tip_there),
        Err(BumpError::CutOutsideLog { .. })
    ));
}

/// ac13 (SHAPES-DATA-CORE §13.4 RK6): the owner's re-key lists the reader
/// list versions its revoked key signed before the bound by full name, so
/// they still cross forwarders as content (D4.7). An exact name under the
/// namespace's `32=acl` is accepted; a range or a tip there is refused, and
/// `32=key` / `32=cap` names stay refused.
#[tokio::test]
async fn a_cut_lists_its_namespaces_acl_versions_exactly_only() {
    let root_dev = RootDevice::new().await;
    let ctx = open(&root_dev.held());
    let adding = [phone()];
    let keyword = |ns: &str, kw: &'static [u8]| {
        n(ns).append_component(NameComponent::keyword(Bytes::from_static(kw)))
    };

    let mut cut = tip_cut_of(&phone(), 4, PHONE_SEED);
    assert!(
        cut.readmit(full_under(&keyword("/home/bob", b"acl"), 9))
            .unwrap()
    );
    ndn_cert::check_cut(&ctx, &adding, &cut).unwrap();

    for outside in [
        full_under(&keyword("/home/bob", b"key"), 9),
        full_under(&keyword("/home/bob", b"cap"), 9),
        full_under(&keyword("/home/alice", b"acl"), 9),
    ] {
        let mut cut = tip_cut_of(&phone(), 4, PHONE_SEED);
        assert!(cut.readmit(outside.clone()).unwrap());
        assert!(
            matches!(
                ndn_cert::check_cut(&ctx, &adding, &cut),
                Err(BumpError::CutOutsideLog { .. })
            ),
            "{outside}"
        );
    }
    let acl = keyword("/home/bob", b"acl").append("l");
    let mut tip_there = RevocationCut::new(phone());
    tip_there.add_tip(&acl, 3, [3; 32]);
    tip_there.set_key_digest(public_key_digest(&public_key(PHONE_SEED)));
    let mut range_there = RevocationCut::new(phone());
    range_there.add_run(&acl, 1, 3);
    range_there.set_key_digest(public_key_digest(&public_key(PHONE_SEED)));
    for cut in [tip_there, range_there] {
        assert!(matches!(
            ndn_cert::check_cut(&ctx, &adding, &cut),
            Err(BumpError::CutOutsideLog { .. })
        ));
    }
}

/// A tip names a log of the revoked key's own device: one under another
/// device's log, outside the log, or above it is refused before anything is
/// signed, with the name, the log, and what to do — in a revocation, and
/// when a recovery carries a held cut with such a tip.
#[tokio::test]
async fn a_tip_outside_the_keys_device_log_is_refused() {
    let root_dev = RootDevice::new().await;
    let root = root_dev.root().await;
    let v1 = root_dev.held();
    let ctx = open(&v1);
    let adding = [phone()];

    for outside in [
        device_log_of(&tablet()).append("notes"),
        n("/home/bob/member/phone/summary"),
        n("/home/bob/member/phone"),
    ] {
        let mut cut = RevocationCut::new(phone());
        cut.add_tip(&outside, 3, [3; 32]);
        cut.set_key_digest(public_key_digest(&public_key(PHONE_SEED)));
        let refused = ndn_cert::check_cut(&ctx, &adding, &cut).unwrap_err();
        let BumpError::CutOutsideLog { name, log, .. } = &refused else {
            panic!("{outside}: {refused:?}")
        };
        assert_eq!(name, &outside.to_string());
        assert_eq!(log, &device_log_of(&phone()).to_string());
        let said = refused.to_string();
        assert!(
            said.contains("not in the key's device log") && said.contains("make the cut again"),
            "{said}"
        );
        assert!(matches!(
            bump_context_revoking(root.as_ref(), &v1, &[phone()], &[cut], None).await,
            Err(BumpError::CutOutsideLog { .. })
        ));
    }

    // A held cut whose tip lies outside its key's log (planted by whoever
    // held a compromised root) is dropped by a recovery and reported.
    let tips = tip_cut_of(&phone(), 4, PHONE_SEED);
    let v2 = revoke_with(&root_dev, &v1, &phone(), &tips).await;
    let mut planted = RevocationCut::new(tablet());
    planted.add_tip(&device_log_of(&phone()).append("notes"), 9, [9; 32]);
    planted.set_key_digest(public_key_digest(&public_key(TABLET_SEED)));
    let ns = n("/home/bob");
    let seed = RecoverySeed::generate().unwrap();
    let kit = recovery_anchor(Arc::new(seed.signer(&ns))).await.unwrap();
    let v3 = add_recovery_anchor(
        root.as_ref(),
        &v2,
        &kit,
        None,
        &ndn_cert::KeysToEnd::default(),
        None,
    )
    .await
    .unwrap()
    .data;
    let ctx3 = open(&v3);
    let signed = SignedTrustContext::decode_content(v3.content().unwrap(), ctx3.version() + 1)
        .unwrap()
        .with_revocation(tablet())
        .with_revocation_cut(planted)
        .sign_into_data_async(root.as_ref())
        .await
        .unwrap();
    let new_root_mgr = SecurityManager::new();
    let new_root_key = n("/home/bob/KEY/root2");
    new_root_mgr.generate_ed25519(new_root_key.clone()).unwrap();
    let new_root = new_root_mgr.get_signer_sync(&new_root_key).unwrap();
    let new_anchor = new_root_mgr
        .issue_self_signed_async(&new_root_key, new_root.public_key().unwrap(), u64::MAX)
        .await
        .unwrap();
    let plan = recovery_plan(&new_anchor, OldRoot::Destroyed, &[]);
    let version = recovery_version(&seed.signer(&ns), &signed, &plan, None)
        .await
        .unwrap();
    assert_eq!(
        version
            .dropped_cuts
            .iter()
            .map(|d| d.key.clone())
            .collect::<Vec<_>>(),
        vec![tablet()]
    );
    assert!(version.dropped_cuts[0].reason.contains("device log"));
    assert_eq!(
        version.bump.context.revocation_cut(&phone()),
        Some(&tips),
        "the honest tip cut is carried"
    );
}

/// A tip cut is carried verbatim by every producer (another revocation, a
/// schema update, a recovery kit added and revoked, a re-admission, a
/// recovery); a revocation of its key again with another tip is refused (a
/// cut comes with the revocation only); and an adopter treats a later
/// version that lowers a tip, changes the digest at its number, drops it or
/// drops the cut as revoking (it accepts less), while one that raises the
/// tip, re-admits an entry or carries it verbatim is not.
#[tokio::test]
async fn a_tip_cut_is_carried_verbatim_and_never_lowered() {
    let root_dev = RootDevice::new().await;
    let root = root_dev.root().await;
    let tips = tip_cut_of(&phone(), 4, PHONE_SEED);
    let v2 = revoke_with(&root_dev, &root_dev.held(), &phone(), &tips).await;
    let carries = |data: &Data| assert_eq!(open(data).revocation_cut(&phone()), Some(&tips));

    let tablet_cut = tip_cut_of(&tablet(), 2, TABLET_SEED);
    let v3 = revoke_with(&root_dev, &v2, &tablet(), &tablet_cut).await;
    carries(&v3);
    let schema = namespace_schema(&n("/home/bob")).unwrap().blobs();
    let link = LinkPolicy {
        roles: vec!["admin".into(), "node".into()],
        relay_roles: vec!["node".into()],
        enrollment_links: true,
        direct_paths: true,
        direct_pairs: LinkPolicy::default_direct_pairs(),
    };
    let hint = ApprovalPolicy::default().to_hint();
    let v4 = bump_context_schema(
        root.as_ref(),
        &v3,
        &schema,
        &hint,
        Some(&link),
        None,
        true,
        &ndn_cert::KeysToEnd::default(),
        None,
    )
    .await
    .unwrap()
    .expect("another link policy")
    .bump
    .data;
    carries(&v4);
    let seed = RecoverySeed::generate().unwrap();
    let kit = recovery_anchor(Arc::new(seed.signer(&n("/home/bob"))))
        .await
        .unwrap();
    let v5 = add_recovery_anchor(
        root.as_ref(),
        &v4,
        &kit,
        None,
        &ndn_cert::KeysToEnd::default(),
        None,
    )
    .await
    .unwrap()
    .data;
    carries(&v5);
    let v6 = remove_recovery_anchor(
        root.as_ref(),
        &v5,
        &kit.key_name(),
        &ndn_cert::KeysToEnd::default(),
        None,
    )
    .await
    .unwrap()
    .data;
    carries(&v6);

    // Another revocation of the key, with a lower tip, is refused.
    let lower = tip_cut_of(&phone(), 2, PHONE_SEED);
    assert!(matches!(
        bump_context_revoking(root.as_ref(), &v6, &[phone()], &[lower], None).await,
        Err(BumpError::CutAfterRevocation { .. })
    ));

    // An adopter: what accepts less is revoking.
    let keyring = ndn_security::Keyring::new();
    let version = |v: u64, cut: Option<RevocationCut>| {
        let ctx = SignedTrustContext::hierarchical(n("/home/bob"))
            .with_version(v)
            .with_revocation(phone());
        Arc::new(match cut {
            Some(cut) => ctx.with_revocation_cut(cut),
            None => ctx,
        })
    };
    keyring.adopt(version(1, Some(tips.clone()))).unwrap();
    let epoch = keyring.revocation_epoch();
    let mut next = 2;
    let mut adopt = |cut: Option<RevocationCut>| {
        keyring.adopt_update(version(next, cut)).unwrap();
        next += 1;
        keyring.revocation_epoch()
    };
    assert_eq!(adopt(Some(tips.clone())), epoch, "carried verbatim");
    let mut higher = tip_cut_of(&phone(), 6, PHONE_SEED);
    assert_eq!(adopt(Some(higher.clone())), epoch, "a higher tip");
    higher
        .readmit(full(&entry(&phone(), "notes", 9), 7))
        .unwrap();
    assert_eq!(adopt(Some(higher.clone())), epoch, "a re-admission");
    let lowered = tip_cut_of(&phone(), 5, PHONE_SEED);
    assert_eq!(adopt(Some(lowered)), epoch + 1, "a lower tip");
    let mut changed = tip_cut_of(&phone(), 5, PHONE_SEED);
    changed.add_tip(&device_log_of(&phone()).append("notes"), 5, [0xEE; 32]);
    assert_eq!(
        adopt(Some(changed)),
        epoch + 2,
        "another digest at the number"
    );
    let mut dropped = RevocationCut::new(phone());
    dropped.set_key_digest(public_key_digest(&public_key(PHONE_SEED)));
    assert_eq!(adopt(Some(dropped)), epoch + 3, "the tip dropped");
    assert_eq!(adopt(None), epoch + 4, "the cut dropped");
}

/// A re-admission into a tip cut adds an exact entry for every name a range
/// does not decide, below the tip too: the tip accepts it by name, but the
/// data layer keeps only chain ancestors of the tip and honours an exact
/// entry as an exemption from that test. Each name is added once (listed
/// already: nothing to sign), and the tip is carried unchanged.
#[tokio::test]
async fn a_readmission_of_an_entry_below_a_tip_is_added_as_an_exact_entry() {
    let root_dev = RootDevice::new().await;
    let root = root_dev.root().await;
    let tips = tip_cut_of(&phone(), 4, PHONE_SEED);
    let v2 = revoke_with(&root_dev, &root_dev.held(), &phone(), &tips).await;

    let above = full(&entry(&phone(), "notes", 7), 1);
    let at_tip = full(&entry(&phone(), "notes", 4), 2);
    let below = full(&entry(&phone(), "notes", 3), 3);
    let asked = [above.clone(), at_tip.clone(), below.clone()];
    let bump = bump_context_readmitting(
        root.as_ref(),
        &v2,
        &phone(),
        &asked,
        &ndn_cert::KeysToEnd::default(),
        None,
    )
    .await
    .unwrap()
    .expect("a name below the tip is signed too");
    let readmitted = bump.context.revocation_cut(&phone()).unwrap();
    assert_eq!(readmitted.tips(), tips.tips());
    let mut exact = readmitted.exact().to_vec();
    exact.sort();
    let mut expected = asked.to_vec();
    expected.sort();
    assert_eq!(exact, expected);
    assert!(readmitted.covers(&tips));
    assert!(bump.added.is_empty());

    // Listed already: nothing more to sign, for each of them.
    for name in &asked {
        assert!(
            bump_context_readmitting(
                root.as_ref(),
                &bump.data,
                &phone(),
                std::slice::from_ref(name),
                &ndn_cert::KeysToEnd::default(),
                None,
            )
            .await
            .unwrap()
            .is_none(),
            "{name}"
        );
    }
    assert_eq!(
        ndn_cert::readmissions_to_add(&open(&v2), &phone(), &asked).unwrap(),
        asked.to_vec()
    );
    assert!(
        ndn_cert::readmissions_to_add(&open(&bump.data), &phone(), &asked)
            .unwrap()
            .is_empty()
    );
}

/// A cut file carries a tip cut as the RevocationCut TLV, verbatim: no
/// sub-TLV of its own, nothing to carry for a manifest. A tips-only cut
/// has a complete manifest (there is none); the bound is checked as for any
/// cut; and a revocation plan accepts it.
#[test]
fn a_cut_file_carries_a_tip_cut_verbatim() {
    use ndn_cert::CutFile;
    let tips = tip_cut_of(&phone(), 4, PHONE_SEED);
    let mut file = CutFile::new(tips.clone());
    file.held_before = Some(1_790_000_000_000);
    let back = CutFile::decode(&file.encode()).unwrap();
    assert_eq!(back, file);
    assert_eq!(back.cut.tips(), tips.tips());
    back.check_manifest().unwrap();
    back.check_bound(1_790_000_000_000).unwrap();
    assert!(matches!(
        back.check_bound(1_789_999_999_999),
        Err(BumpError::CutAfterLoss { .. })
    ));
    assert!(matches!(
        CutFile::new(tips.clone()).check_bound(1),
        Err(BumpError::CutUnbounded { .. })
    ));
    let bare = CutFile::decode(&tips.encode()).unwrap();
    assert_eq!(bare.cut, tips);
    bare.check_manifest().unwrap();

    // The contingency form still needs its manifest packets.
    let mut both = cut_of(&phone(), 2, PHONE_SEED);
    both.add_tip(&device_log_of(&phone()).append("todo"), 2, [2; 32]);
    assert!(matches!(
        CutFile::new(both).check_manifest(),
        Err(BumpError::CutManifestIncomplete { .. })
    ));
}

const ENC_OLD: &str = "/home/bob/32=enc/KEY/0011223344556677";
const ENC_NEW: &str = "/home/bob/32=enc/KEY/8899aabbccddeeff";
const ESCROW: &str = "/home/bob/32=enc/ESCROW/0123456789abcdef";

/// `held` with `key` listed in KeyRole `role`, signed by the root.
async fn list_role(root_dev: &RootDevice, held: &Data, role: KeyRole, key: &str) -> Data {
    let ctx = open(held);
    SignedTrustContext::decode_content(held.content().unwrap(), ctx.version() + 1)
        .unwrap()
        .with_key_role(role, n(key))
        .sign_into_data_async(root_dev.root().await.as_ref())
        .await
        .unwrap()
}

/// The first grant set of `key`, at version 1.
fn first_set(key: &str) -> Name {
    let kid = key.rsplit('/').next().unwrap();
    n(&format!("/home/bob/32=enc/32=grant/{kid}/32=set/v=1"))
}

/// `escrow` listed with the listed key's (`ENC_OLD`'s) first set.
fn escrow_listing(escrow: &Name) -> ndn_cert::EscrowListing {
    ndn_cert::EscrowListing {
        key: escrow.clone(),
        grant_set: first_set(ENC_OLD),
    }
}

fn rotation(revoke: bool) -> EncRotation {
    EncRotation {
        new_key: n(ENC_NEW),
        retire: Some(n(ENC_OLD)),
        revoke,
        grant_set: first_set(ENC_NEW),
    }
}

/// The new key is the one code-3 entry; the old one is revoked iff `revoke`.
fn assert_rotated(ctx: &SignedTrustContext, revoke: bool) {
    let listed: Vec<&Name> = ctx.keys_with_role(KeyRole::PERSON_ENCRYPTION).collect();
    assert_eq!(listed, vec![&n(ENC_NEW)]);
    assert_eq!(ctx.is_revoked(&n(ENC_OLD)), revoke);
}

fn assert_rotation_required(err: &BumpError) {
    assert!(
        matches!(err, BumpError::EncRotationRequired { .. }),
        "{err}"
    );
    assert_eq!(
        ndn_cert::report::code::ENC_ROTATION_REQUIRED.code,
        "enc-rotation-required"
    );
}

/// Re-admit one tablet log entry after `held`, ending `ending`.
async fn readmit(
    root: &dyn Signer,
    held: &Data,
    ending: &KeysToEnd,
    enc: Option<&EncRotation>,
) -> Result<Option<ndn_cert::ContextBump>, BumpError> {
    let readmitted = full(&entry(&tablet(), "notes", 9), 7);
    bump_context_readmitting(
        root,
        held,
        &tablet(),
        std::slice::from_ref(&readmitted),
        ending,
        enc,
    )
    .await
}

/// A schema version after `held` with another link policy, ending `ending`.
async fn schema_bump(
    root: &dyn Signer,
    held: &Data,
    ending: &KeysToEnd,
    enc: Option<&EncRotation>,
) -> Result<Option<ndn_cert::SchemaBump>, BumpError> {
    let schema = namespace_schema(&n("/home/bob")).unwrap().blobs();
    let link = LinkPolicy {
        roles: vec!["admin".into(), "node".into()],
        relay_roles: vec!["node".into()],
        enrollment_links: true,
        direct_paths: true,
        direct_pairs: LinkPolicy::default_direct_pairs(),
    };
    let hint = ApprovalPolicy::default().to_hint();
    bump_context_schema(
        root,
        held,
        &schema,
        &hint,
        Some(&link),
        None,
        true,
        ending,
        enc,
    )
    .await
}

/// x8: with a code-3 entry, every version that revokes a device key rotates
/// the person encryption key: without a rotation it is refused, with one it
/// signs, lists the new key and revokes the old one when asked.
#[tokio::test]
async fn x8_every_revoking_version_rotates_the_person_encryption_key() {
    let root_dev = RootDevice::new().await;
    let root = root_dev.root().await;
    let ns = n("/home/bob");
    let tablet_cut = cut_of(&tablet(), 2, TABLET_SEED);
    let v2 = revoke_with(&root_dev, &root_dev.held(), &tablet(), &tablet_cut).await;
    let seed = RecoverySeed::generate().unwrap();
    let kit = recovery_anchor(Arc::new(seed.signer(&ns))).await.unwrap();
    let v3 = add_recovery_anchor(root.as_ref(), &v2, &kit, None, &KeysToEnd::default(), None)
        .await
        .unwrap()
        .data;
    let held = list_role(&root_dev, &v3, KeyRole::PERSON_ENCRYPTION, ENC_OLD).await;
    let end_phone = KeysToEnd {
        keys: vec![phone()],
        ..KeysToEnd::default()
    };

    // bump_context_revoking
    let err = bump_context_revoking(root.as_ref(), &held, &[phone()], &[], None)
        .await
        .unwrap_err();
    assert_rotation_required(&err);
    let bump = bump_context_revoking(root.as_ref(), &held, &[phone()], &[], Some(&rotation(true)))
        .await
        .unwrap()
        .expect("a new version");
    assert_rotated(&bump.context, true);

    // bump_context_readmitting: nothing ended needs no rotation; keys to end do.
    let r = root.as_ref();
    let plain = readmit(r, &held, &KeysToEnd::default(), None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        plain
            .context
            .keys_with_role(KeyRole::PERSON_ENCRYPTION)
            .collect::<Vec<_>>(),
        vec![&n(ENC_OLD)]
    );
    assert_rotation_required(&readmit(r, &held, &end_phone, None).await.unwrap_err());
    // A device revoke revokes the old key too (rule 5): `revoke: false` is refused.
    assert_rotation_required(
        &readmit(r, &held, &end_phone, Some(&rotation(false)))
            .await
            .unwrap_err(),
    );
    let bump = readmit(r, &held, &end_phone, Some(&rotation(true)))
        .await
        .unwrap()
        .unwrap();
    assert_rotated(&bump.context, true);
    assert_rotation_required(
        &bump_context_revoking(
            root.as_ref(),
            &held,
            &[phone()],
            &[],
            Some(&rotation(false)),
        )
        .await
        .unwrap_err(),
    );

    // bump_context_schema with keys to end.
    assert_rotation_required(&schema_bump(r, &held, &end_phone, None).await.unwrap_err());
    let bump = schema_bump(r, &held, &end_phone, Some(&rotation(true)))
        .await
        .unwrap()
        .unwrap()
        .bump;
    assert_rotated(&bump.context, true);
    assert!(bump.context.is_revoked(&phone()));

    // A schema update with no code-3 entry lists the first key.
    let first = EncRotation {
        new_key: n(ENC_NEW),
        retire: None,
        revoke: false,
        grant_set: first_set(ENC_NEW),
    };
    let bump = schema_bump(r, &v3, &KeysToEnd::default(), Some(&first))
        .await
        .unwrap()
        .unwrap()
        .bump;
    assert_eq!(
        bump.context
            .keys_with_role(KeyRole::PERSON_ENCRYPTION)
            .collect::<Vec<_>>(),
        vec![&n(ENC_NEW)]
    );
    // A rotation must retire the listed key, never another.
    assert_rotation_required(
        &schema_bump(r, &held, &KeysToEnd::default(), Some(&first))
            .await
            .unwrap_err(),
    );

    // recovery_version: destroyed retires the key, compromised revokes it;
    // the other way round is refused.
    let new_root_mgr = SecurityManager::new();
    let new_root_key = n("/home/bob/KEY/root2");
    new_root_mgr.generate_ed25519(new_root_key.clone()).unwrap();
    let new_root = new_root_mgr.get_signer_sync(&new_root_key).unwrap();
    let new_anchor = new_root_mgr
        .issue_self_signed_async(&new_root_key, new_root.public_key().unwrap(), u64::MAX)
        .await
        .unwrap();
    let signer = seed.signer(&ns);
    for (old_root, revoke) in [(OldRoot::Destroyed, false), (OldRoot::Compromised, true)] {
        let plan = recovery_plan(&new_anchor, old_root, &[]);
        match recovery_version(&signer, &held, &plan, None).await {
            Err(RecoveryError::EncRotation(err)) => assert_rotation_required(&err),
            other => panic!("{old_root}: {other:?}"),
        }
        match recovery_version(&signer, &held, &plan, Some(&rotation(!revoke))).await {
            Err(RecoveryError::EncRotation(err)) => assert_rotation_required(&err),
            other => panic!("{old_root} with revoke = {}: {other:?}", !revoke),
        }
        let version = recovery_version(&signer, &held, &plan, Some(&rotation(revoke)))
            .await
            .unwrap();
        assert_rotated(&version.bump.context, revoke);
    }
}

/// The escrow key of `kit` (`<ns>/32=enc/ESCROW/<hex KeyId of its key>`).
fn escrow_of(kit: &Certificate) -> Name {
    ndn_security::escrow_key_name(&n("/home/bob"), &kit.public_key).unwrap()
}

/// Removing the escrow kit ends escrow by itself: the escrow key is revoked
/// and code 4 dropped though the caller names nothing to end.
#[tokio::test]
async fn removing_the_escrow_kit_ends_escrow_without_a_hint() {
    let root_dev = RootDevice::new().await;
    let root = root_dev.root().await;
    let ns = n("/home/bob");
    let seed = RecoverySeed::generate().unwrap();
    let kit = recovery_anchor(Arc::new(seed.signer(&ns))).await.unwrap();
    let escrow = escrow_of(&kit);
    let listed = list_role(
        &root_dev,
        &root_dev.held(),
        KeyRole::PERSON_ENCRYPTION,
        ENC_OLD,
    )
    .await;
    let held = add_recovery_anchor(
        root.as_ref(),
        &listed,
        &kit,
        Some(&escrow_listing(&escrow)),
        &KeysToEnd::default(),
        None,
    )
    .await
    .unwrap()
    .data;
    assert_eq!(open(&held).escrow_kit(), Some(kit.key_name()));
    let none = KeysToEnd::default();
    match remove_recovery_anchor(root.as_ref(), &held, &kit.key_name(), &none, None).await {
        Err(RecoveryError::EncRotation(err)) => assert_rotation_required(&err),
        other => panic!("{other:?}"),
    }
    let bump = remove_recovery_anchor(
        root.as_ref(),
        &held,
        &kit.key_name(),
        &none,
        Some(&rotation(true)),
    )
    .await
    .unwrap();
    assert_rotated(&bump.context, true);
    assert!(bump.context.is_revoked(&escrow));
    assert_eq!(bump.context.keys_with_role(KeyRole::ESCROW).count(), 0);
}

/// A compromised recovery that does not keep the escrow kit ends escrow; a
/// destroyed one keeps it. Derived from the version, never from the caller.
#[tokio::test]
async fn a_compromised_recovery_ends_escrow_with_its_kit() {
    let root_dev = RootDevice::new().await;
    let root = root_dev.root().await;
    let ns = n("/home/bob");
    let signing_seed = RecoverySeed::generate().unwrap();
    let signing = recovery_anchor(Arc::new(signing_seed.signer(&ns)))
        .await
        .unwrap();
    let escrow_seed = RecoverySeed::generate().unwrap();
    let escrow_kit = recovery_anchor(Arc::new(escrow_seed.signer(&ns)))
        .await
        .unwrap();
    let escrow = escrow_of(&escrow_kit);
    let none = KeysToEnd::default();
    let v2 = add_recovery_anchor(root.as_ref(), &root_dev.held(), &signing, None, &none, None)
        .await
        .unwrap()
        .data;
    let v3 = list_role(&root_dev, &v2, KeyRole::PERSON_ENCRYPTION, ENC_OLD).await;
    let held = add_recovery_anchor(
        root.as_ref(),
        &v3,
        &escrow_kit,
        Some(&escrow_listing(&escrow)),
        &none,
        None,
    )
    .await
    .unwrap()
    .data;
    let new_root_mgr = SecurityManager::new();
    let new_root_key = n("/home/bob/KEY/root2");
    new_root_mgr.generate_ed25519(new_root_key.clone()).unwrap();
    let new_root = new_root_mgr.get_signer_sync(&new_root_key).unwrap();
    let new_anchor = new_root_mgr
        .issue_self_signed_async(&new_root_key, new_root.public_key().unwrap(), u64::MAX)
        .await
        .unwrap();
    let signer = signing_seed.signer(&ns);
    let plan = recovery_plan(&new_anchor, OldRoot::Compromised, &[]);
    let version = recovery_version(&signer, &held, &plan, Some(&rotation(true)))
        .await
        .unwrap();
    assert!(version.bump.context.is_revoked(&escrow));
    assert_eq!(
        version.bump.context.keys_with_role(KeyRole::ESCROW).count(),
        0
    );
    let plan = recovery_plan(&new_anchor, OldRoot::Destroyed, &[]);
    let version = recovery_version(&signer, &held, &plan, Some(&rotation(false)))
        .await
        .unwrap();
    assert!(!version.bump.context.is_revoked(&escrow));
    assert_eq!(
        version
            .bump
            .context
            .keys_with_role(KeyRole::ESCROW)
            .collect::<Vec<_>>(),
        vec![&escrow]
    );
}

/// Revoking the escrow key (a kit's end) drops its code-4 entry and, as a
/// key revoke, rotates the person encryption key in the same version.
#[tokio::test]
async fn ending_the_escrow_key_drops_code_4_and_rotates() {
    let root_dev = RootDevice::new().await;
    let root = root_dev.root().await;
    let ns = n("/home/bob");
    let seed = RecoverySeed::generate().unwrap();
    let kit = recovery_anchor(Arc::new(seed.signer(&ns))).await.unwrap();
    let v2 = add_recovery_anchor(
        root.as_ref(),
        &root_dev.held(),
        &kit,
        None,
        &KeysToEnd::default(),
        None,
    )
    .await
    .unwrap()
    .data;
    let v3 = list_role(&root_dev, &v2, KeyRole::PERSON_ENCRYPTION, ENC_OLD).await;
    let held = list_role(&root_dev, &v3, KeyRole::ESCROW, ESCROW).await;
    let ending = KeysToEnd {
        keys: vec![n(ESCROW)],
        ..KeysToEnd::default()
    };
    match remove_recovery_anchor(root.as_ref(), &held, &kit.key_name(), &ending, None).await {
        Err(RecoveryError::EncRotation(err)) => assert_rotation_required(&err),
        other => panic!("{other:?}"),
    }
    let bump = remove_recovery_anchor(
        root.as_ref(),
        &held,
        &kit.key_name(),
        &ending,
        Some(&rotation(true)),
    )
    .await
    .unwrap();
    assert_rotated(&bump.context, true);
    assert!(bump.context.is_revoked(&n(ESCROW)));
    assert_eq!(bump.context.keys_with_role(KeyRole::ESCROW).count(), 0);
}

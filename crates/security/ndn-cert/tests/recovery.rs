//! Recovery kits and `recover` (`ndn_cert::recovery`). Each test guards one
//! invariant:
//!
//! - a kit never contains or stores the root key;
//! - a kit whose key is not a recovery anchor cannot recover, and nothing is
//!   written;
//! - a mistyped word list is refused (checksum) before anything can sign;
//! - `destroyed` keeps the certificates the old CA issued valid;
//! - `compromised` makes every chain through the old CA invalid, and keeps
//!   no recovery anchor the operator did not vouch for;
//! - holders of version `N` adopt the recovered `N+1` by continuity, and
//!   refuse a version the revoked old root signs;
//! - a node offline across a recovery and a later root-signed version
//!   catches up version by version, and a forged or missing version in
//!   between stops it with nothing changed;
//! - after a recovery the newest version is signed by the new root, so a
//!   device holding nothing adopts with the root's expected fingerprint;
//! - revoking a kit removes its power.

use std::sync::Arc;

use bytes::Bytes;
use ndn_cert::{
    AnchorLink, CaExchange, CatchUpStop, CertError, ContextRefresh, FileKit, LostKeys,
    MAX_CATCH_UP_VERSIONS, NewRootStore, PersistedNamespace, RecoveryError, RecoverySeed,
    RefreshError, RootSecret, RootStore, UpdateRefusal, add_recovery_anchor, anchor_fingerprint,
    bump_context_revoking, init_namespace_in_pib, open_context_update, rdr_metadata_name,
    read_stored_context, recover_namespace_in_pib, recovery_anchor, recovery_version,
    refresh_context, remove_recovery_anchor, seal_file_kit,
};
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Data, Interest, Name};
use ndn_security::{
    CertCache, Certificate, Ed25519Signer, FilePib, KeyRole, Keyring, SecurityManager,
    SignedTrustContext, Signer, ValidationResult, Validator,
};

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// A root device: namespace /home/bob, plaintext root (so the test can read
/// it), and its stored context.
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

    fn held(&self) -> (SignedTrustContext, Data) {
        read_stored_context(self.pib.root(), &n("/home/bob"))
            .unwrap()
            .unwrap()
    }

    /// A member device certificate the CA issues now.
    async fn member_cert(&self) -> Certificate {
        let mgr = SecurityManager::new();
        mgr.register_signer(
            self.out.ca_key.clone(),
            self.pib.get_signer(&self.out.ca_key).unwrap(),
        );
        let member =
            ndn_security::Ed25519Signer::from_seed(&[9; 32], n("/home/bob/member/phone/KEY/k1"));
        mgr.certify_as(
            &n("/home/bob/member/phone/KEY/k1"),
            bytes::Bytes::copy_from_slice(&member.public_key_bytes()),
            &self.out.ca_key,
            30 * 86_400 * 1000,
            ndn_security::cert_name::NDNCERT_ISSUER,
            None,
        )
        .await
        .unwrap()
    }
}

/// Add a word kit to the root device's context; returns the seed and the
/// new version's Data.
async fn add_word_kit(root_dev: &RootDevice, held: &Data) -> (RecoverySeed, Data) {
    let seed = RecoverySeed::generate().unwrap();
    let anchor = recovery_anchor(Arc::new(seed.signer(&n("/home/bob"))))
        .await
        .unwrap();
    let bump = add_recovery_anchor(
        root_dev.root().await.as_ref(),
        held,
        &anchor,
        None,
        &ndn_cert::KeysToEnd::default(),
        None,
    )
    .await
    .unwrap();
    (seed, bump.data)
}

fn open(data: &Data) -> SignedTrustContext {
    futures::executor::block_on(SignedTrustContext::open_signed(data))
        .unwrap()
        .0
}

/// Whether `cert` validates under `ctx`, with `issuers` known.
async fn validates(ctx: SignedTrustContext, cert: &Certificate, issuers: &[&Certificate]) -> bool {
    let keyring = Arc::new(Keyring::new());
    keyring.adopt(Arc::new(ctx)).unwrap();
    let validator = Validator::with_keyring(keyring, Arc::new(CertCache::new()), None, 8);
    for issuer in issuers {
        validator.cert_cache().insert((*issuer).clone());
    }
    let data = Data::decode(cert.data_wire().unwrap()).unwrap();
    matches!(
        validator.validate_chain_cached(&data).await.0,
        ValidationResult::Valid(_)
    )
}

#[tokio::test]
async fn a_kit_never_contains_or_stores_the_root_key() {
    let root_dev = RootDevice::new().await;
    let root_pkcs8 = root_dev
        .pib
        .export_pkcs8(&root_dev.out.init.anchor_key)
        .unwrap();
    let root_seed = ndn_security::safebag::pkcs8_to_ed25519_seed(&root_pkcs8).unwrap();
    let before: Vec<_> = std::fs::read_dir(root_dev.pib.root()).unwrap().collect();

    let (_, held) = root_dev.held();
    let seed = RecoverySeed::generate().unwrap();
    let kit = seed.signer(&n("/home/bob"));
    let anchor = recovery_anchor(Arc::new(seed.signer(&n("/home/bob"))))
        .await
        .unwrap();
    assert_ne!(
        kit.public_key_bytes()[..],
        root_dev.out.init.anchor.public_key[..]
    );
    assert!(kit.key_name().has_prefix(&n("/home/bob/KEY")));

    // The words encode the kit's seed, not the root's.
    let words = seed.to_words();
    let back = RecoverySeed::from_words(&words).unwrap();
    assert_eq!(
        back.signer(&n("/home/bob")).public_key_bytes(),
        kit.public_key_bytes()
    );
    assert_ne!(
        RecoverySeed::from_words(&words)
            .unwrap()
            .signer(&Name::root())
            .public_key_bytes(),
        ndn_security::Ed25519Signer::from_seed(&root_seed, Name::root()).public_key_bytes()
    );

    // A file kit holds the recovery key and nothing of the root.
    let uri = seal_file_kit(
        &seed,
        &anchor,
        &n("/home/bob"),
        &ndn_cert::KitPublic::default(),
        &RootSecret::new(b"kit".to_vec()),
    )
    .unwrap();
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), &uri).unwrap();
    let opened = FileKit::read(file.path())
        .unwrap()
        .open(&RootSecret::new(b"kit".to_vec()))
        .unwrap()
        .signer(&n("/home/bob"));
    assert_eq!(opened.public_key_bytes(), kit.public_key_bytes());
    let sealed = opened.to_pkcs8_der().unwrap();
    assert!(!contains(&sealed, &root_seed));
    assert!(!contains(uri.as_bytes(), &root_seed) && !contains(uri.as_bytes(), &root_pkcs8));

    // Adding it changes the context only; the PIB gains no key.
    let bump = add_recovery_anchor(
        root_dev.root().await.as_ref(),
        &held,
        &anchor,
        None,
        &ndn_cert::KeysToEnd::default(),
        None,
    )
    .await
    .unwrap();
    assert!(
        bump.context
            .has_key_role(&anchor.key_name(), KeyRole::RECOVERY_ANCHOR)
    );
    assert!(!root_dev.pib.has_private_key(&anchor.key_name()));
    let after: Vec<_> = std::fs::read_dir(root_dev.pib.root()).unwrap().collect();
    assert_eq!(before.len(), after.len());
}

#[tokio::test]
async fn a_kit_that_is_not_a_recovery_anchor_cannot_recover() {
    let root_dev = RootDevice::new().await;
    let (_, held) = root_dev.held();
    let (_, with_kit) = add_word_kit(&root_dev, &held).await;
    let stranger = RecoverySeed::generate().unwrap().signer(&n("/home/bob"));

    let replacement = tempfile::tempdir().unwrap();
    let pib = FilePib::create(
        replacement.path(),
        None,
        ndn_security::keeper::KeyStore::File,
    )
    .unwrap();
    let keys_before = pib.list_keys().unwrap();
    let err = recover_namespace_in_pib(
        &pib,
        &with_kit,
        &stranger,
        "phone",
        &[],
        LostKeys::at(1),
        &NewRootStore::File,
        None,
        None,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, RecoveryError::NotARecoveryAnchor { .. }),
        "{err}"
    );
    // The root itself is an anchor, but not a recovery key.
    let root = root_dev.root().await;
    let err = recovery_version(
        root.as_ref(),
        &with_kit,
        &ndn_cert::RecoveryPlan {
            new_root: &root_dev.out.init.anchor,
            new_root_device_keys: &[],
            kept_kits: &[],
            device_keys: &[],
            cuts: &[],
            lost_at: 1,
            stood: ndn_cert::StoodList::Carried,
            at: None,
        },
        None,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, RecoveryError::NotARecoveryAnchor { .. }),
        "{err}"
    );
    // Nothing was written.
    assert!(RootStore::open(&pib).unwrap().is_none());
    assert_eq!(pib.list_keys().unwrap(), keys_before);
    assert!(!replacement.path().join("ca").exists());
}

/// `held` once more, signed by `by` as version `version` and with `more` among its kits: the
/// thief's work.
async fn with_kits(held: &Data, version: u64, more: &[Certificate], by: &dyn Signer) -> Data {
    let mut ctx = SignedTrustContext::decode_content(held.content().unwrap(), version).unwrap();
    for cert in more {
        ctx = ctx.with_key_role(KeyRole::RECOVERY_ANCHOR, cert.key_name());
        assert!(ctx.add_anchor(cert.clone()));
    }
    ctx.sign_into_data_async(by).await.unwrap()
}

/// Whoever has the root lists his own key under the name of her recovery kit, by any name under
/// it, older or newer than hers. After her recovery it is no anchor.
#[tokio::test]
async fn a_key_under_the_name_of_her_kit_is_no_kit() {
    let ns = n("/home/bob");
    let root_dev = RootDevice::new().await;
    let root = root_dev.root().await;
    let (seed, with_kit) = add_word_kit(&root_dev, &root_dev.held().1).await;
    let hers = seed.signer(&ns);
    let kit = hers.key_name().clone();
    let real = recovery_anchor(Arc::new(seed.signer(&ns))).await.unwrap();
    for name in [
        kit.clone().append("self").append_version(7),
        kit.clone().append("self").append_version(u64::MAX >> 1),
        // The very name of hers.
        Name::clone(&open(&with_kit).anchor_for(&kit).unwrap().name),
        kit.clone(),
        kit.clone().append("x"),
        kit.clone().append("a").append("b").append("c"),
        kit.clone().append("a").append("KEY").append("d"),
    ] {
        let his = Ed25519Signer::from_seed(&[66; 32], kit.clone());
        let his_key = his.public_key_bytes();
        let cert = ndn_security::encode_cert_data(&name, &his_key, &his, 0, u64::MAX).await;
        let cert = Certificate::decode(&Data::decode(cert.unwrap()).unwrap()).unwrap();
        // `real` is under another version of hers: both of her certificates stay hers.
        let more = [real.clone(), cert.clone()];
        let n3 = with_kits(&with_kit, 3, &more, root.as_ref()).await;
        let is_anchor = |ctx: &SignedTrustContext, key: &[u8]| {
            (ctx.anchors().iter()).any(|a| a.value().public_key[..] == *key)
        };
        assert!(is_anchor(&open(&n3), &his_key), "{name}: held");
        let after = recovers(&with_kit, &n3, &hers, None, &name.to_string()).await;

        // What he certifies counts nowhere, and what he signs isn't taken.
        let phone = n("/home/bob/member/his/KEY/k");
        let mgr = SecurityManager::new();
        let signer = Ed25519Signer::from_seed(&[66; 32], kit.clone());
        mgr.register_signer(kit.clone(), Arc::new(signer));
        let key = Bytes::from_static(&[1; 32]);
        let issued = mgr.certify_as(&phone, key, &kit, 86_400_000, "x", None);
        let (content, version) = (after.encode_content(), after.version());
        let copy = SignedTrustContext::decode_content(&content, version).unwrap();
        assert!(!validates(copy, &issued.await.unwrap(), &[]).await);
        let copy = SignedTrustContext::decode_content(&content, version + 1).unwrap();
        assert!(copy.add_anchor(cert));
        let his_next = copy.sign_into_data_async(&his).await.unwrap();
        let taken = open_context_update(&after, &his_next).await;
        assert!(taken.is_err(), "{name}: he signs on");
    }
}

/// She recovers from `n3` with the kit `hers`, and who held `with_kit` and took `n3` follows:
/// `N+2` as they have it. It has exactly the new root and her kit for anchors, and the new CA and
/// device count.
async fn recovers(
    with_kit: &Data,
    n3: &Data,
    hers: &Ed25519Signer,
    enc: Option<&ndn_cert::EncRotation>,
    case: &str,
) -> SignedTrustContext {
    let (held, _) = open_context_update(&open(with_kit), n3).await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let pib = FilePib::create(dir.path(), None, ndn_security::keeper::KeyStore::File).unwrap();
    let (lost, new_root) = (LostKeys::at(1), NewRootStore::File);
    let done = recover_namespace_in_pib(&pib, n3, hers, "phone", &[], lost, &new_root, None, enc);
    let done = done.await.unwrap_or_else(|e| panic!("{case}: {e}"));
    let first = open_context_update(&held, &done.version.bump.data).await;
    let first = first.unwrap_or_else(|e| panic!("{case}: {e}")).0;
    let after = open_context_update(&first, &done.root_version.data).await;
    let after = after.unwrap().0;
    for ctx in [&first, &after] {
        let mut keys: Vec<_> = (ctx.anchors().iter())
            .map(|a| a.value().public_key.clone())
            .collect();
        keys.sort();
        keys.dedup();
        let her_key = Bytes::copy_from_slice(&hers.public_key_bytes());
        let mut expected = [done.anchor.public_key.clone(), her_key];
        expected.sort();
        assert_eq!(keys, expected, "{case}");
        for anchor in ctx.anchors().iter() {
            assert!(!ctx.is_revoked(anchor.key()), "{case}: {}", anchor.key());
        }
        assert!(!ctx.is_revoked(&done.ca_key), "{case}: the new CA");
        let device = done.device_cert.key_name();
        assert!(!ctx.is_revoked(&device), "{case}: the new device");
    }
    let copy = SignedTrustContext::decode_content(&after.encode_content(), after.version());
    let counts = validates(copy.unwrap(), &done.device_cert, &[&done.ca_cert]).await;
    assert!(counts, "{case}: the new device's certificate");
    after
}

/// What the root alone can write into a version so that she can't recover, or so that her own
/// recovery ends what it makes: all of it is dropped, and she recovers.
#[tokio::test]
async fn nothing_the_root_wrote_keeps_her_from_recovering() {
    use KeyRole as R;
    let ns = n("/home/bob");
    let root_dev = RootDevice::new().await;
    let root = root_dev.root().await;
    let (seed, with_kit) = add_word_kit(&root_dev, &root_dev.held().1).await;
    let hers = seed.signer(&ns);
    let kit = hers.key_name().to_string();
    let (all, ca, admins) = ("/home/bob", "/home/bob/CA", "/home/bob/admin");
    let his_escrow = "/home/bob/32=enc/ESCROW/0000000000000001";
    let enc_1 = "/home/bob/32=enc/KEY/0000000000000001";
    let enc_2 = "/home/bob/32=enc/KEY/0000000000000002";
    let cases: [&[(KeyRole, &str)]; 14] = [
        &[],
        &[(R::ROOT_DEVICE, &kit)],
        &[(R::ROOT_DEVICE, all)],
        &[(R::ROOT_DEVICE, "/")],
        &[(R::ROOT_DEVICE, ca)],
        &[(R::ROOT_DEVICE, admins)],
        &[(R::PERSON_ENCRYPTION, enc_1)],
        &[(R::PERSON_ENCRYPTION, enc_1), (R::PERSON_ENCRYPTION, enc_2)],
        &[(R::PERSON_ENCRYPTION, all)],
        &[(R::PERSON_ENCRYPTION, all), (R::PERSON_ENCRYPTION, enc_1)],
        &[(R::ESCROW, all)],
        &[(R::ESCROW, his_escrow), (R::ESCROW, all)],
        &[(R::ESCROW, &kit)],
        &[(R::RECOVERY_ANCHOR, ca)],
    ];
    for roles in cases {
        let case = format!("{roles:?}");
        let content = with_kit.content().unwrap();
        let mut ctx = SignedTrustContext::decode_content(content, 3).unwrap();
        for (role, key) in roles {
            ctx = ctx.with_key_role(*role, n(key));
        }
        let n3 = ctx.sign_into_data_async(root.as_ref()).await.unwrap();
        let mut listed = Vec::new();
        for (_, key) in roles.iter().filter(|(_, key)| [enc_1, enc_2].contains(key)) {
            listed.push(n(key));
        }
        let new_key = n("/home/bob/32=enc/KEY/0000000000000009");
        let set = n("/home/bob/32=enc/32=grant/0000000000000009/32=set").append_version(1);
        let rotation = ndn_cert::EncRotation {
            new_key: new_key.clone(),
            retire: listed.first().cloned(),
            revoke: true,
            grant_set: set,
        };
        let encrypts = (roles.iter()).any(|(role, _)| *role == R::PERSON_ENCRYPTION);
        let after = recovers(&with_kit, &n3, &hers, encrypts.then_some(&rotation), &case).await;
        for key in listed {
            assert!(after.is_revoked(&key), "{case}: {key}");
        }
        let now: Vec<&Name> = after.keys_with_role(R::PERSON_ENCRYPTION).collect();
        assert_eq!(now, Vec::from_iter(encrypts.then_some(&new_key)), "{case}");
        let of = |role| after.keys_with_role(role).count();
        let counts = (of(R::ESCROW), of(R::RECOVERY_ANCHOR), of(R::ROOT_DEVICE));
        assert_eq!(counts, (0, 1, 2), "{case}");
    }
}

/// `ctx` signed with each entry of `roles` in it as often as it's there, which no function here
/// writes.
async fn with_entries(
    ctx: &SignedTrustContext,
    roles: &[(KeyRole, Name)],
    by: &dyn Signer,
) -> Data {
    use ndn_security::trust_context::tlv;
    let content = ctx.encode_content();
    let mut reader = ndn_tlv::TlvReader::new(content);
    let (typ, inner) = reader.read_tlv().unwrap();
    let mut w = ndn_tlv::TlvWriter::new();
    w.write_nested(typ, |w| {
        w.write_raw(&inner);
        for (role, key) in roles {
            let mut value = vec![role.0];
            value.extend_from_slice(&key.encode_to_tlv());
            w.write_tlv(tlv::KEY_ROLE, &value);
        }
    });
    let wire = DataBuilder::new(ctx.rdr_name(), &w.finish()).sign_fallible(
        by.sig_type(),
        Some(by.key_name()),
        |region| {
            let region = region.to_vec();
            async move { by.sign(&region).await }
        },
    );
    Data::decode(wire.await.unwrap()).unwrap()
}

/// The same entry twice, in each role: she recovers, and it is ended once.
#[tokio::test]
async fn an_entry_listed_twice_keeps_her_from_nothing() {
    let ns = n("/home/bob");
    let root_dev = RootDevice::new().await;
    let root = root_dev.root().await;
    let (seed, with_kit) = add_word_kit(&root_dev, &root_dev.held().1).await;
    let hers = seed.signer(&ns);
    let enc = n("/home/bob/32=enc/KEY/0000000000000001");
    let new_key = n("/home/bob/32=enc/KEY/0000000000000009");
    let rotation = ndn_cert::EncRotation {
        new_key: new_key.clone(),
        retire: Some(enc.clone()),
        revoke: true,
        grant_set: n("/home/bob/32=enc/32=grant/0000000000000009/32=set").append_version(1),
    };
    let twice = [
        (KeyRole::PERSON_ENCRYPTION, enc.clone()),
        (KeyRole::ROOT_DEVICE, root_dev.out.ca_key.clone()),
        (KeyRole::ROOT_DEVICE, root_dev.out.device_key.clone()),
        (
            KeyRole::ESCROW,
            n("/home/bob/32=enc/ESCROW/0000000000000001"),
        ),
        (KeyRole::RECOVERY_ANCHOR, hers.key_name().clone()),
    ];
    for (role, key) in twice {
        let content = with_kit.content().unwrap();
        let ctx = SignedTrustContext::decode_content(content, 3).unwrap();
        let entries = [(role, key.clone()), (role, key.clone())];
        let n3 = with_entries(&ctx, &entries, root.as_ref()).await;
        let listed = open(&n3)
            .keys_with_role(role)
            .filter(|k| **k == key)
            .count();
        assert!(listed >= 2, "{role:?}");
        let encrypts = role == KeyRole::PERSON_ENCRYPTION;
        let enc = encrypts.then_some(&rotation);
        let after = recovers(&with_kit, &n3, &hers, enc, &format!("{role:?} twice")).await;
        let kit = role == KeyRole::RECOVERY_ANCHOR;
        assert_eq!(after.is_revoked(&key), !kit, "{role:?}");
        let mut roles = after.key_roles().to_vec();
        let all = roles.len();
        roles.sort_by_key(|(role, key)| (role.0, key.clone()));
        roles.dedup();
        assert_eq!(roles.len(), all, "{role:?}: each once");
    }
}

/// Her kit's public key under other names and with others' signatures, kits and roots with names
/// that are no key's: she recovers all the same, however often it is tried.
#[tokio::test]
async fn her_key_under_other_names_and_anchors_of_any_name() {
    let ns = n("/home/bob");
    let root_dev = RootDevice::new().await;
    let root = root_dev.root().await;
    let (seed, with_kit) = add_word_kit(&root_dev, &root_dev.held().1).await;
    let hers = seed.signer(&ns);
    let his = Ed25519Signer::from_seed(&[66; 32], n("/home/bob/KEY/his"));
    let certify = async |name: Name, key: [u8; 32]| {
        let cert = ndn_security::encode_cert_data(&name, &key, &his, 0, u64::MAX).await;
        Certificate::decode(&Data::decode(cert.unwrap()).unwrap()).unwrap()
    };
    let content = with_kit.content().unwrap();
    let her_key = hers.public_key_bytes();
    let mut others = SignedTrustContext::decode_content(content, 3).unwrap();
    for i in 0..5 {
        let key = ns.clone().append("KEY").append(format!("other{i}"));
        let cert = certify(key.clone().append("self").append_version(1), her_key).await;
        others = others.with_key_role(KeyRole::RECOVERY_ANCHOR, key);
        assert!(others.add_anchor(cert));
    }
    // One under her kit's own name, but by him.
    let own = hers.key_name().clone().append("him").append_version(9);
    assert!(others.add_anchor(certify(own, her_key).await));
    let n3 = others.sign_into_data_async(root.as_ref()).await.unwrap();
    for _ in 0..4 {
        recovers(&with_kit, &n3, &hers, None, "her key, other names").await;
    }

    for name in ["/home/bob/CA", "/home/bob", "/home", "/home/bob/admin"] {
        let mut kit = SignedTrustContext::decode_content(content, 3).unwrap();
        kit = kit.with_key_role(KeyRole::RECOVERY_ANCHOR, n(name));
        assert!(kit.add_anchor(certify(n(name), his.public_key_bytes()).await));
        let n3 = kit.sign_into_data_async(root.as_ref()).await.unwrap();
        recovers(&with_kit, &n3, &hers, None, name).await;
    }
}

/// BIP39 test vector: 32 bytes of 0x7f.
const VECTOR: &str = "legal winner thank year wave sausage worth useful legal winner thank \
                      year wave sausage worth useful legal winner thank year wave sausage \
                      worth title";

#[test]
fn a_mistyped_word_list_is_refused() {
    // The words are the seed: the test vector is the key of 0x7f × 32.
    let seed = RecoverySeed::from_words(VECTOR).unwrap();
    assert_eq!(
        seed.signer(&Name::root()).public_key_bytes(),
        ndn_security::Ed25519Signer::from_seed(&[0x7f; 32], Name::root()).public_key_bytes()
    );
    assert_eq!(
        *seed.to_words(),
        VECTOR.split_whitespace().collect::<Vec<_>>().join(" ")
    );
    // Case and spacing are forgiven.
    assert!(RecoverySeed::from_words(&format!("  {}  ", VECTOR.to_uppercase())).is_ok());

    let list: Vec<&str> = VECTOR.split_whitespace().collect();
    let mut swapped = list.clone();
    swapped.swap(0, 1);
    let mut typo = list.clone();
    typo[2] = "thing";
    let mut unknown = list.clone();
    unknown[0] = "notaword";
    for bad in [
        swapped.join(" "),
        typo.join(" "),
        unknown.join(" "),
        list[..23].join(" "),
    ] {
        assert!(
            matches!(
                RecoverySeed::from_words(&bad),
                Err(RecoveryError::BadWords(_))
            ),
            "{bad}"
        );
    }
}

/// x10: the escrow key of the 0x7f × 32 seed is the X25519 public of
/// HKDF-SHA256(seed, info "ndn/enc-escrow") clamped, and is not the kit's
/// Ed25519 public key.
#[test]
fn x10_escrow_key_is_hkdf_of_the_seed() {
    use hkdf::Hkdf;
    use sha2::Sha256;
    let seed = RecoverySeed::from_words(VECTOR).unwrap();
    let mut secret = [0u8; 32];
    Hkdf::<Sha256>::new(None, &[0x7f; 32])
        .expand(b"ndn/enc-escrow", &mut secret)
        .unwrap();
    secret[0] &= 248;
    secret[31] &= 127;
    secret[31] |= 64;
    let expected = ndn_security::RecipientKey::from_bytes(secret).public();
    assert_eq!(seed.escrow_key(), expected);
    assert_ne!(
        seed.escrow_key().as_slice(),
        seed.signer(&Name::root()).public_key_bytes().as_slice()
    );
}

/// A new kit's recovery anchor.
async fn new_kit_anchor() -> Certificate {
    recovery_anchor(Arc::new(
        RecoverySeed::generate().unwrap().signer(&n("/home/bob")),
    ))
    .await
    .unwrap()
}

/// An escrow kit's version lists its escrow key as code 4, at most once: a
/// second escrow key, one not named `<ns>/32=enc/ESCROW/<id>`, or one that
/// is not derived from the kit's anchor (`escrow_key_name`), is refused and
/// nothing is signed (stage 1d rule 10; re-review R3).
#[tokio::test]
async fn an_escrow_kit_lists_its_escrow_key_once() {
    let root_dev = RootDevice::new().await;
    let (ctx, held) = root_dev.held();
    let ns = n("/home/bob");
    // The version lists a person key: an escrow kit's version names the
    // grant set sealing it to the escrow key (R53).
    let key = n("/home/bob/32=enc/KEY/0011223344556677");
    let held = SignedTrustContext::decode_content(held.content().unwrap(), ctx.version() + 1)
        .unwrap()
        .with_key_role(KeyRole::PERSON_ENCRYPTION, key)
        .sign_into_data_async(root_dev.root().await.as_ref())
        .await
        .unwrap();
    let set = n("/home/bob/32=enc/32=grant/0011223344556677/32=set/v=1");
    let listing = |key: Name, grant_set: &Name| ndn_cert::EscrowListing {
        key,
        grant_set: grant_set.clone(),
    };
    let escrow_of = |anchor: &Certificate| {
        ndn_security::escrow_key_name(&ns, &anchor.public_key).expect("an Ed25519 anchor")
    };
    let kit = new_kit_anchor().await;
    let escrow = escrow_of(&kit);
    let other = new_kit_anchor().await;
    let underived = add_recovery_anchor(
        root_dev.root().await.as_ref(),
        &held,
        &kit,
        Some(&listing(escrow_of(&other), &set)),
        &ndn_cert::KeysToEnd::default(),
        None,
    )
    .await;
    assert!(
        matches!(underived, Err(RecoveryError::Escrow(_))),
        "{underived:?}"
    );
    // A set not of the listed key is refused: the version would point a
    // node at another key's set.
    let elsewhere = add_recovery_anchor(
        root_dev.root().await.as_ref(),
        &held,
        &kit,
        Some(&listing(
            escrow.clone(),
            &n("/home/bob/32=enc/32=grant/8899aabbccddeeff/32=set/v=1"),
        )),
        &ndn_cert::KeysToEnd::default(),
        None,
    )
    .await;
    assert!(
        matches!(elsewhere, Err(RecoveryError::Escrow(_))),
        "{elsewhere:?}"
    );
    let bump = add_recovery_anchor(
        root_dev.root().await.as_ref(),
        &held,
        &kit,
        Some(&listing(escrow.clone(), &set)),
        &ndn_cert::KeysToEnd::default(),
        None,
    )
    .await
    .unwrap();
    let listed: Vec<_> = bump
        .context
        .keys_with_role(KeyRole::ESCROW)
        .cloned()
        .collect();
    assert_eq!(listed, vec![escrow.clone()]);
    assert_eq!(
        bump.context
            .keys_with_role(KeyRole::GRANT_SET)
            .collect::<Vec<_>>(),
        vec![&set]
    );

    let second = add_recovery_anchor(
        root_dev.root().await.as_ref(),
        &bump.data,
        &other,
        Some(&listing(escrow_of(&other), &set)),
        &ndn_cert::KeysToEnd::default(),
        None,
    )
    .await;
    assert!(
        matches!(second, Err(RecoveryError::Escrow(_))),
        "{second:?}"
    );
    let misnamed = add_recovery_anchor(
        root_dev.root().await.as_ref(),
        &held,
        &new_kit_anchor().await,
        Some(&listing(n("/home/bob/32=enc/KEY/0011223344556677"), &set)),
        &ndn_cert::KeysToEnd::default(),
        None,
    )
    .await;
    assert!(
        matches!(misnamed, Err(RecoveryError::Escrow(_))),
        "{misnamed:?}"
    );
}

/// The seed opens grants to its escrow key without leaving `RecoverySeed`;
/// the person key opened is held and the escrow secret is not.
#[test]
fn open_escrowed_holds_the_opened_key_not_the_escrow_key() {
    let dir = tempfile::tempdir().unwrap();
    let pib =
        Arc::new(FilePib::create(dir.path(), None, ndn_security::keeper::KeyStore::File).unwrap());
    let keys = ndn_security::EncKeys::open(Arc::clone(&pib));
    let seed = RecoverySeed::from_words(VECTOR).unwrap();
    let escrow = n("/home/bob/32=enc/ESCROW/0011223344556677");
    let root_dir = tempfile::tempdir().unwrap();
    let root = ndn_security::EncKeys::open(Arc::new(
        FilePib::create(root_dir.path(), None, ndn_security::keeper::KeyStore::File).unwrap(),
    ));
    let key = n("/home/bob/32=enc/KEY/8899aabbccddeeff");
    let public = root.generate(&key).unwrap();
    let gname = n("/home/bob/32=enc/32=grant/8899aabbccddeeff/rrrrrrrrrrrrrrrr");
    let grant = root.grant(&key, &seed.escrow_key(), &gname).unwrap();
    let grant = ndn_packet::Data::decode(
        ndn_packet::encode::DataBuilder::new(gname, &grant.encode()).build(),
    )
    .unwrap();
    let cert = ndn_security::PersonEncKey {
        key: key.clone(),
        cert: key.clone().append("NDNCERT").append_version(1),
        public,
        id: ndn_security::KeyId::of(&public),
        not_after_ms: u64::MAX,
    };
    assert_eq!(
        seed.open_escrowed(&keys, &escrow, &[(grant, cert)])
            .unwrap(),
        vec![key.clone()]
    );
    let held: Vec<Name> = keys.held().unwrap().into_iter().map(|(k, _)| k).collect();
    assert_eq!(held, vec![key]);
    assert!(pib.secret(&escrow).unwrap().is_none());
}

/// A file kit opens to its seed: the same recovery key and escrow key as
/// the seed it was sealed from.
#[tokio::test]
async fn a_file_kit_opens_to_its_seed() {
    let root_dev = RootDevice::new().await;
    let (_, held) = root_dev.held();
    let (seed, with_kit) = add_word_kit(&root_dev, &held).await;
    let anchor = recovery_anchor(Arc::new(seed.signer(&n("/home/bob"))))
        .await
        .unwrap();
    let public = ndn_cert::kit_public(
        root_dev.pib.root(),
        &n("/home/bob"),
        Some(&with_kit),
        &anchor.key_name(),
        &anchor.public_key,
    )
    .unwrap();
    let passphrase = RootSecret::new(b"correct horse".to_vec());
    let uri = seal_file_kit(&seed, &anchor, &n("/home/bob"), &public, &passphrase).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kit");
    std::fs::write(&path, format!("{uri}\n")).unwrap();
    let opened = FileKit::read(&path).unwrap().open(&passphrase).unwrap();
    assert_eq!(opened.escrow_key(), seed.escrow_key());
    assert_eq!(
        opened.signer(&n("/home/bob")).public_key_bytes(),
        seed.signer(&n("/home/bob")).public_key_bytes()
    );
}

/// Recover from `held` with `seed` into a fresh replacement PIB.
async fn recover(
    held: &Data,
    seed: &RecoverySeed,
) -> (tempfile::TempDir, ndn_cert::RecoveredNamespace) {
    let dir = tempfile::tempdir().unwrap();
    let pib = FilePib::create(dir.path(), None, ndn_security::keeper::KeyStore::File).unwrap();
    let recovered = recover_namespace_in_pib(
        &pib,
        held,
        &seed.signer(&n("/home/bob")),
        "phone",
        &[],
        LostKeys::at(1),
        &NewRootStore::File,
        None,
        None,
    )
    .await
    .unwrap();
    (dir, recovered)
}

#[tokio::test]
async fn a_recovery_invalidates_every_chain_through_the_old_ca() {
    let root_dev = RootDevice::new().await;
    let (_, held) = root_dev.held();
    let (seed, with_kit) = add_word_kit(&root_dev, &held).await;
    let member = root_dev.member_cert().await;
    let ca = &root_dev.out.ca_cert;
    assert!(validates(open(&with_kit), &member, &[ca]).await);

    let (_dir, recovered) = recover(&with_kit, &seed).await;
    let next = open(&recovered.version.bump.data);
    assert!(!next.is_anchor(&root_dev.out.init.anchor_key));
    for key in [
        &root_dev.out.init.anchor_key,
        &root_dev.out.ca_key,
        &root_dev.out.device_key,
    ] {
        assert!(next.is_revoked(key), "{key} revoked");
    }
    assert!(
        !validates(next, &member, &[ca]).await,
        "old-CA chain refused"
    );
    assert!(
        validates(
            open(&recovered.version.bump.data),
            &recovered.device_cert,
            &[&recovered.ca_cert]
        )
        .await,
        "the new CA's chain validates"
    );
    assert_ne!(recovered.ca_key, root_dev.out.ca_key);
}

#[tokio::test]
async fn holders_adopt_the_recovered_version_and_refuse_the_revoked_old_root() {
    let root_dev = RootDevice::new().await;
    let (_, held) = root_dev.held();
    let (seed, with_kit) = add_word_kit(&root_dev, &held).await;
    let (_dir, recovered) = recover(&with_kit, &seed).await;
    let n1 = &recovered.version.bump.data;

    // A node holding N adopts N+1 by continuity.
    let held_n = open(&with_kit);
    let (adopted, signer) = open_context_update(&held_n, n1).await.unwrap();
    assert_eq!(adopted.version(), held_n.version() + 1);
    assert_eq!(signer.key_name(), recovered.version.recovery_key);

    // The old root signs a newer version (listing itself again): refused.
    let content = n1.content().unwrap();
    let forged = SignedTrustContext::decode_content(content, held_n.version() + 2).unwrap();
    forged.add_anchor(root_dev.out.init.anchor.clone());
    let forged = forged
        .sign_into_data_async(root_dev.root().await.as_ref())
        .await
        .unwrap();
    let refused = open_context_update(&open(n1), &forged).await.unwrap_err();
    assert!(
        matches!(refused, UpdateRefusal::NotSignedByHeldAnchor { .. }),
        "{refused}"
    );
}

#[tokio::test]
async fn a_compromised_recovery_keeps_no_kit_nobody_vouched_for() {
    let ns = n("/home/bob");
    let root_dev = RootDevice::new().await;
    let (_, held) = root_dev.held();
    let (seed, with_kit) = add_word_kit(&root_dev, &held).await;
    // Whoever holds the stolen root adds a kit of their own; the owner has
    // a spare kit too.
    let (planted, with_planted) = add_word_kit(&root_dev, &with_kit).await;
    let (spare, with_spare) = add_word_kit(&root_dev, &with_planted).await;
    let planted = planted.signer(&ns);
    let spare = spare.signer(&ns);

    let dir = tempfile::tempdir().unwrap();
    let pib = FilePib::create(dir.path(), None, ndn_security::keeper::KeyStore::File).unwrap();
    let recovered = recover_namespace_in_pib(
        &pib,
        &with_spare,
        &seed.signer(&ns),
        "phone",
        std::slice::from_ref(spare.key_name()),
        LostKeys::at(1),
        &NewRootStore::File,
        None,
        None,
    )
    .await
    .unwrap();
    let n1 = open(&recovered.version.bump.data);
    assert!(!n1.is_anchor(planted.key_name()));
    assert!(n1.is_revoked(planted.key_name()));
    assert!(n1.is_anchor(spare.key_name()) && n1.is_anchor(seed.signer(&ns).key_name()));

    // Nothing it did not vouch for can sign the next version; a kept kit can.
    let newest = open(&recovered.root_version.data);
    let content = recovered.root_version.data.content().unwrap();
    for (signer, adopted) in [(&planted, false), (&spare, true)] {
        let next = SignedTrustContext::decode_content(content, newest.version() + 1)
            .unwrap()
            .sign_into_data_async(signer)
            .await
            .unwrap();
        assert_eq!(
            open_context_update(&newest, &next).await.is_ok(),
            adopted,
            "{}",
            signer.key_name()
        );
    }
}

#[tokio::test]
async fn a_kit_to_keep_that_is_no_recovery_anchor_is_refused_before_anything_is_written() {
    let root_dev = RootDevice::new().await;
    let (_, held) = root_dev.held();
    let (seed, with_kit) = add_word_kit(&root_dev, &held).await;
    let stranger = RecoverySeed::generate().unwrap().signer(&n("/home/bob"));

    let replacement = tempfile::tempdir().unwrap();
    let pib = FilePib::create(
        replacement.path(),
        None,
        ndn_security::keeper::KeyStore::File,
    )
    .unwrap();
    let keys_before = pib.list_keys().unwrap();
    let err = recover_namespace_in_pib(
        &pib,
        &with_kit,
        &seed.signer(&n("/home/bob")),
        "phone",
        &[stranger.key_name().clone()],
        LostKeys::at(1),
        &NewRootStore::File,
        None,
        None,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, RecoveryError::NotARecoveryAnchor { .. }),
        "{err}"
    );
    assert!(RootStore::open(&pib).unwrap().is_none());
    assert_eq!(pib.list_keys().unwrap(), keys_before);
    assert!(!replacement.path().join("ca").exists());
}

#[tokio::test]
async fn revoking_a_kit_removes_its_power() {
    let root_dev = RootDevice::new().await;
    let (_, held) = root_dev.held();
    let (seed, with_kit) = add_word_kit(&root_dev, &held).await;
    let kit = seed.signer(&n("/home/bob"));
    let kit_key = kit.key_name().clone();

    let removed = remove_recovery_anchor(
        root_dev.root().await.as_ref(),
        &with_kit,
        &kit_key,
        &ndn_cert::KeysToEnd::default(),
        None,
    )
    .await
    .unwrap();
    let after = open(&removed.data);
    assert!(!after.is_anchor(&kit_key));
    assert!(after.is_revoked(&kit_key));
    assert!(!after.has_key_role(&kit_key, KeyRole::RECOVERY_ANCHOR));

    // It cannot recover any more…
    let replacement = tempfile::tempdir().unwrap();
    let pib = FilePib::create(
        replacement.path(),
        None,
        ndn_security::keeper::KeyStore::File,
    )
    .unwrap();
    let err = recover_namespace_in_pib(
        &pib,
        &removed.data,
        &kit,
        "phone",
        &[],
        LostKeys::at(1),
        &NewRootStore::File,
        None,
        None,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, RecoveryError::NotARecoveryAnchor { .. }),
        "{err}"
    );
    // …and a version it signs (listing itself again) is refused by holders.
    let forged =
        SignedTrustContext::decode_content(removed.data.content().unwrap(), after.version() + 1)
            .unwrap();
    forged.add_anchor(
        recovery_anchor(Arc::new(seed.signer(&n("/home/bob"))))
            .await
            .unwrap(),
    );
    let forged = forged.sign_into_data_async(&kit).await.unwrap();
    let refused = open_context_update(&after, &forged).await.unwrap_err();
    assert!(
        matches!(refused, UpdateRefusal::NotSignedByHeldAnchor { .. }),
        "{refused}"
    );
}

/// A node that kept every version it held, as a refreshing node reaches it:
/// RDR metadata naming the newest of `versions`, and each of them by its
/// exact name. Records the names asked for.
struct Upstream {
    versions: Vec<Bytes>,
    asked: Vec<Name>,
}

impl Upstream {
    fn serving(versions: &[&Data]) -> Self {
        Self {
            versions: versions.iter().map(|d| d.raw().clone()).collect(),
            asked: Vec::new(),
        }
    }
}

impl CaExchange for Upstream {
    async fn express(&mut self, interest: Bytes) -> Result<Data, CertError> {
        let interest = Interest::decode(interest).unwrap();
        self.asked.push((*interest.name).clone());
        let meta_name = rdr_metadata_name(&n("/home/bob"));
        if *interest.name == meta_name {
            let newest = Data::decode(self.versions.last().unwrap().clone()).unwrap();
            let version = newest
                .name
                .components()
                .last()
                .unwrap()
                .as_version()
                .unwrap();
            let wire = DataBuilder::new(
                meta_name.append_version(version).append_segment(0),
                &newest.name.encode_to_tlv(),
            )
            .build();
            return Ok(Data::decode(wire).unwrap());
        }
        self.versions
            .iter()
            .map(|wire| Data::decode(wire.clone()).unwrap())
            .find(|d| *d.name == *interest.name)
            .ok_or_else(|| CertError::Transport(format!("no reply for {}", interest.name)))
    }
}

/// `Upstream` where nobody says which version is the newest.
struct Nameless(Upstream);

impl CaExchange for Nameless {
    async fn express(&mut self, interest: Bytes) -> Result<Data, CertError> {
        let name = Interest::decode(interest.clone()).unwrap().name;
        if *name == rdr_metadata_name(&n("/home/bob")) {
            return Err(CertError::Transport("no route".into()));
        }
        self.0.express(interest).await
    }
}

/// `Upstream` seen through this node's validating forwarder, which drops
/// what its validator does not admit (as `ndn-fwd` does).
struct Forwarded<'a> {
    upstream: Upstream,
    forwarder: &'a Validator,
}

impl CaExchange for Forwarded<'_> {
    async fn express(&mut self, interest: Bytes) -> Result<Data, CertError> {
        let data = self.upstream.express(interest).await?;
        match self.forwarder.validate_chain_cached(&data).await.0 {
            ValidationResult::Valid(_) => Ok(data),
            other => Err(CertError::Transport(format!("dropped: {other:?}"))),
        }
    }
}

/// A node holding version `held`.
fn holding(held: &Data) -> Arc<Keyring> {
    let keyring = Arc::new(Keyring::new());
    keyring.adopt(Arc::new(open(held))).unwrap();
    keyring
}

/// A node offline across a recovery and a later root-signed version: it
/// holds `N`; the namespace serves `N+1` (the recovery key), `N+2` (the new
/// root, same content) and `N+3` (the new root revokes a key). `N+3` is not
/// signed by an anchor of `N`, so the node follows `N+1`, `N+2`, `N+3` by
/// exact name, each under the continuity rule from the one before, and
/// adopts `N+3` — with or without a validating forwarder. A forged `N+1`,
/// a missing `N+1`, or a newest version further ahead than a walk goes,
/// stops it and changes nothing.
#[tokio::test]
async fn a_node_offline_across_a_recovery_catches_up_version_by_version() {
    let ns = n("/home/bob");
    let root_dev = RootDevice::new().await;
    let (_, held) = root_dev.held();
    let (seed, with_kit) = add_word_kit(&root_dev, &held).await;
    let (_dir, recovered) = recover(&with_kit, &seed).await;
    let new_root = recovered.root_store.signer(None).await.unwrap();
    let n1 = &recovered.version.bump.data;
    let n2 = &recovered.root_version.data;
    let revoked = n("/home/bob/member/phone/KEY/k1");
    let n3 = bump_context_revoking(
        new_root.as_ref(),
        n2,
        std::slice::from_ref(&revoked),
        &[],
        None,
    )
    .await
    .unwrap()
    .unwrap()
    .data;
    let v = open(&with_kit).version();
    assert!(matches!(
        open_context_update(&open(&with_kit), &n3).await,
        Err(UpdateRefusal::NotSignedByHeldAnchor { .. })
    ));

    let node = holding(&with_kit);
    let mut upstream = Upstream::serving(&[&with_kit, n1, n2, &n3]);
    let Ok(ContextRefresh::Updated(update)) =
        refresh_context(&node, None, &mut upstream, &ns).await
    else {
        panic!("the node did not follow the recovery");
    };
    let walked: Vec<u64> = update.walked.iter().map(|s| s.context.version()).collect();
    assert_eq!(walked, [v + 1, v + 2]);
    assert_eq!(
        update.walked[0].signer.key_name(),
        recovered.version.recovery_key
    );
    assert_eq!(
        update.walked[1].signer.key_name(),
        recovered.anchor.key_name()
    );
    assert_eq!((update.previous, update.context.version()), (v, v + 3));
    assert_eq!(node.version_of(&ns), Some(v + 3));
    assert!(node.contexts()[0].is_revoked(&revoked));

    // Through a validating forwarder, told to expect each version in turn.
    let node = holding(&with_kit);
    let validator = Validator::with_keyring(Arc::clone(&node), Arc::new(CertCache::new()), None, 4);
    let mut forwarded = Forwarded {
        upstream: Upstream::serving(&[&with_kit, n1, n2, &n3]),
        forwarder: &validator,
    };
    let res = refresh_context(&node, Some(&validator), &mut forwarded, &ns).await;
    assert!(matches!(res, Ok(ContextRefresh::Updated(_))), "{res:?}");
    assert_eq!(node.version_of(&ns), Some(v + 3));

    // A forged N+1: a stranger signs N's content, listing itself.
    let stranger: Arc<dyn Signer> = Arc::new(Ed25519Signer::from_seed(
        &[7; 32],
        n("/home/bob/KEY/stranger"),
    ));
    let forged = SignedTrustContext::decode_content(with_kit.content().unwrap(), v + 1).unwrap();
    forged.add_anchor(recovery_anchor(Arc::clone(&stranger)).await.unwrap());
    let forged = forged
        .sign_into_data_async(stranger.as_ref())
        .await
        .unwrap();
    let node = holding(&with_kit);
    let mut upstream = Upstream::serving(&[&with_kit, &forged, n2, &n3]);
    match refresh_context(&node, None, &mut upstream, &ns).await {
        Err(RefreshError::Refused {
            refusal:
                UpdateRefusal::CatchUp {
                    stop: CatchUpStop::Missing { first, reason, .. },
                    ..
                },
            ..
        }) => {
            assert_eq!(first, v + 1);
            assert!(reason.contains("refused"), "{reason}");
        }
        other => panic!("a forged intermediate version was not refused: {other:?}"),
    }
    assert_eq!(node.version_of(&ns), Some(v));

    // N+1 served by nobody: N+2 does not follow from N without it.
    let mut upstream = Upstream::serving(&[&with_kit, n2, &n3]);
    match refresh_context(&node, None, &mut upstream, &ns).await {
        Err(RefreshError::Refused {
            refusal:
                UpdateRefusal::CatchUp {
                    stop:
                        CatchUpStop::Missing {
                            first,
                            last,
                            version,
                            ..
                        },
                    ..
                },
            ..
        }) => assert_eq!((first, last, version), (v + 1, v + 2, v + 3)),
        other => panic!("a missing intermediate version was not reported: {other:?}"),
    }
    assert_eq!(node.version_of(&ns), Some(v));

    // Further ahead than a walk goes: refused before any version in
    // between is fetched.
    let far = v + MAX_CATCH_UP_VERSIONS + 2;
    let far = SignedTrustContext::decode_content(n3.content().unwrap(), far)
        .unwrap()
        .sign_into_data_async(new_root.as_ref())
        .await
        .unwrap();
    let mut upstream = Upstream::serving(&[&with_kit, &far]);
    let res = refresh_context(&node, None, &mut upstream, &ns).await;
    assert!(
        matches!(
            res,
            Err(RefreshError::Refused {
                refusal: UpdateRefusal::CatchUp {
                    stop: CatchUpStop::TooFar { .. },
                    ..
                },
                ..
            })
        ),
        "{res:?}"
    );
    assert_eq!(
        upstream.asked,
        [rdr_metadata_name(&ns), (*far.name).clone()]
    );
    assert_eq!(node.version_of(&ns), Some(v));
}

/// `content` as `version`, signed by `signer`.
async fn resigned(content: &Data, version: u64, signer: &dyn Signer) -> Data {
    SignedTrustContext::decode_content(content.content().unwrap(), version)
        .unwrap()
        .sign_into_data_async(signer)
        .await
        .unwrap()
}

/// After a first recovery, whoever has the old root goes on signing versions, and the Hub that
/// missed it follows them; a second recovery numbers past them. The device that took the first
/// one refuses all of the old root's, and still comes to the newest: directly, through a
/// validating forwarder and by name alone. Nothing of what it refused counts. Where the last
/// doesn't follow either, it is told of the refusal, and however many it is served, it fetches
/// a bounded number.
#[tokio::test]
async fn versions_of_the_replaced_root_are_passed_over() {
    let ns = n("/home/bob");
    let root_dev = RootDevice::new().await;
    let (_, held) = root_dev.held();
    let (seed, with_kit) = add_word_kit(&root_dev, &held).await;
    let old_root = root_dev.root().await;
    let (_dir, recovered) = recover(&with_kit, &seed).await;
    let new_root = recovered.root_store.signer(None).await.unwrap();
    let tablet = &recovered.root_version.data;
    let v = open(tablet).version();

    let mut thief = Vec::new();
    for version in v + 1..=v + 16 {
        thief.push(resigned(&with_kit, version, old_root.as_ref()).await);
    }
    let second = resigned(tablet, v + 80, new_root.as_ref()).await;
    // Another root, which the kit brings with `second`: the newest follows from that alone.
    let third: Arc<dyn Signer> =
        Arc::new(Ed25519Signer::from_seed(&[9; 32], n("/home/bob/KEY/third")));
    let installing = SignedTrustContext::decode_content(second.content().unwrap(), v + 80).unwrap();
    installing.add_anchor(recovery_anchor(Arc::clone(&third)).await.unwrap());
    let second = installing.sign_into_data(&seed.signer(&ns)).unwrap();
    let newest = resigned(&second, v + 82, third.as_ref()).await;
    let between = resigned(&second, v + 81, third.as_ref()).await;

    let mut served: Vec<&Data> = thief.iter().collect();
    served.extend([&second, &between, &newest]);
    for forwarded in [false, true] {
        let node = holding(tablet);
        let validator =
            Validator::with_keyring(Arc::clone(&node), Arc::new(CertCache::new()), None, 4);
        let mut upstream = Upstream::serving(&served);
        let res = if forwarded {
            let mut through = Forwarded {
                upstream,
                forwarder: &validator,
            };
            let res = refresh_context(&node, Some(&validator), &mut through, &ns).await;
            upstream = through.upstream;
            res
        } else {
            refresh_context(&node, None, &mut upstream, &ns).await
        };
        // The metadata, the newest, the first refused, and back from the newest.
        assert!(upstream.asked.len() <= 8, "{:?}", upstream.asked);
        let Ok(ContextRefresh::Updated(update)) = res else {
            panic!("forwarded {forwarded}: {res:?}");
        };
        let walked: Vec<u64> = update.walked.iter().map(|s| s.context.version()).collect();
        assert_eq!(walked, [v + 80, v + 81]);
        assert_eq!(node.version_of(&ns), Some(v + 82));
        assert_eq!(update.refused.map(|r| r.version), Some(v + 1));
        assert!(
            !node.contexts()[0]
                .anchors()
                .contains_key(old_root.key_name())
        );
    }

    // The last follows from nothing: the refusal is told, at a bounded cost.
    let mut many = Vec::new();
    for version in v + 1..=v + MAX_CATCH_UP_VERSIONS {
        many.push(resigned(&with_kit, version, old_root.as_ref()).await);
    }
    let node = holding(tablet);
    let mut upstream = Upstream::serving(&many.iter().collect::<Vec<_>>());
    let Err(e) = refresh_context(&node, None, &mut upstream, &ns).await else {
        panic!("a version of the old root was taken");
    };
    assert!(
        e.to_string().contains(&format!("v{} was refused", v + 1)),
        "{e}"
    );
    assert!(upstream.asked.len() as u64 <= MAX_CATCH_UP_VERSIONS + 2);
    // So it is where nobody names the newest.
    let mut upstream = Nameless(upstream);
    let e = refresh_context(&node, None, &mut upstream, &ns).await;
    assert!(
        e.as_ref()
            .is_err_and(|e| e.to_string().contains(&format!("v{} was refused", v + 1))),
        "{e:?}"
    );
    assert_eq!(node.version_of(&ns), Some(v));
    let mut upstream = Nameless(Upstream::serving(&served));
    let found = refresh_context(&node, None, &mut upstream, &ns).await;
    assert!(
        matches!(&found, Ok(ContextRefresh::Updated(u)) if u.context.version() == v + 82),
        "{found:?}"
    );
}

/// Whoever has the old root signs a version after the recovery that replaced it. It follows from
/// what a device holds that missed the recovery, and lies nearer to the newest, which doesn't
/// follow from it: the device goes the way in order then. The refused one is told of.
#[tokio::test]
async fn a_version_of_the_old_root_after_the_recovery_hides_no_way() {
    let ns = n("/home/bob");
    let root_dev = RootDevice::new().await;
    let (_, held) = root_dev.held();
    let (seed, with_kit) = add_word_kit(&root_dev, &held).await;
    let old_root = root_dev.root().await;
    let (_dir, recovered) = recover(&with_kit, &seed).await;
    let new_root = recovered.root_store.signer(None).await.unwrap();
    let v = open(&with_kit).version();
    let kit = seed.signer(&ns);
    // v + 1 isn't had.
    let recovery = resigned(&recovered.version.bump.data, v + 2, &kit).await;
    let thief = resigned(&with_kit, v + 3, old_root.as_ref()).await;
    let newest = resigned(&recovered.root_version.data, v + 4, new_root.as_ref()).await;
    let node = holding(&with_kit);
    let mut upstream = Upstream::serving(&[&recovery, &thief, &newest]);
    let res = refresh_context(&node, None, &mut upstream, &ns).await;
    let Ok(ContextRefresh::Updated(update)) = res else {
        panic!("{res:?}");
    };
    let walked: Vec<u64> = update.walked.iter().map(|s| s.context.version()).collect();
    assert_eq!((walked, update.context.version()), (vec![v + 2], v + 4));
    assert_eq!(update.refused.map(|r| r.version), Some(v + 3));
}

/// After a recovery the newest version is `N+2`, signed by the new root:
/// a device holding nothing adopts it from a link or invite naming the
/// root's fingerprint as the expected fingerprint. While `N+1` (signed by
/// the recovery key) was the newest, that link was refused — the expected
/// fingerprint must be the signer's, never merely an anchor the fetched
/// context lists.
#[tokio::test]
async fn after_a_recovery_the_root_fingerprint_adopts_a_fresh_device() {
    let ns = n("/home/bob");
    let root_dev = RootDevice::new().await;
    let (_, held) = root_dev.held();
    let (seed, with_kit) = add_word_kit(&root_dev, &held).await;
    let (_dir, recovered) = recover(&with_kit, &seed).await;
    let n1 = &recovered.version.bump.data;
    let n2 = &recovered.root_version.data;
    assert_eq!(open(n2).version(), open(n1).version() + 1);
    for key in [
        &recovered.anchor.key_name(),
        &recovered.version.recovery_key,
    ] {
        assert!(
            open(n2).is_anchor(key),
            "{key} is an anchor of N+2 as of N+1"
        );
    }
    let link = AnchorLink {
        namespace: ns.clone(),
        expected_fingerprint: anchor_fingerprint(&recovered.anchor),
        min_version: None,
        context_data: None,
    };

    let fresh = Keyring::new();
    let mut upstream = Upstream::serving(&[&with_kit, n1]);
    assert!(
        ndn_cert::adopt_anchor_link(&fresh, None, &mut upstream, &link)
            .await
            .is_err(),
        "N+1 is signed by the recovery key, not the root the link names"
    );
    assert!(fresh.is_empty());

    let mut upstream = Upstream::serving(&[&with_kit, n1, n2]);
    let adopted = ndn_cert::adopt_anchor_link(&fresh, None, &mut upstream, &link)
        .await
        .unwrap();
    assert_eq!(adopted.context.version(), open(n2).version());
    assert_eq!(fresh.version_of(&ns), Some(open(n2).version()));
}

/// A node holding `N` takes a recovery from a link only by continuity: the
/// link carrying `N+2` (signed by the new root, which is no anchor of `N`)
/// leaves `N` in force, while the link carrying `N+1` (signed by the
/// recovery key, an anchor of `N`) is adopted — and a refresh then follows
/// `N+2` from it.
#[tokio::test]
async fn a_held_namespace_takes_a_recovery_from_a_link_only_by_continuity() {
    let ns = n("/home/bob");
    let root_dev = RootDevice::new().await;
    let (_, held) = root_dev.held();
    let (seed, with_kit) = add_word_kit(&root_dev, &held).await;
    let (_dir, recovered) = recover(&with_kit, &seed).await;
    let n1 = &recovered.version.bump.data;
    let n2 = &recovered.root_version.data;
    let node = holding(&with_kit);
    let v = open(&with_kit).version();
    let inline = |data: &Data, fingerprint: [u8; 32]| AnchorLink {
        namespace: ns.clone(),
        expected_fingerprint: fingerprint,
        min_version: None,
        context_data: Some(Data::decode(data.raw().clone()).unwrap()),
    };

    let skipping = inline(n2, anchor_fingerprint(&recovered.anchor));
    let _ = ndn_cert::adopt_anchor_link(&node, None, &mut Upstream::serving(&[]), &skipping).await;
    assert_eq!(
        node.version_of(&ns),
        Some(v),
        "a link replaced the held version with one that does not follow from it"
    );

    let recovery_key = open(&with_kit)
        .anchors()
        .iter()
        .map(|a| a.value().clone())
        .find(|a| a.key_name() == recovered.version.recovery_key)
        .expect("the kit's key is an anchor of N");
    let next = inline(n1, anchor_fingerprint(&recovery_key));
    let adopted = ndn_cert::adopt_anchor_link(&node, None, &mut Upstream::serving(&[]), &next)
        .await
        .expect("N+1 follows from N");
    assert_eq!(adopted.context.version(), v + 1);
    let mut upstream = Upstream::serving(&[&with_kit, n1, n2]);
    let res = refresh_context(&node, None, &mut upstream, &ns).await;
    assert!(matches!(res, Ok(ContextRefresh::Updated(_))), "{res:?}");
    assert_eq!(node.version_of(&ns), Some(v + 2));
}

/// A namespace made with a person encryption key lists it as code 3 in its
/// first version and carries its X25519 certificate issued by the new CA
/// (stage 1d: `root::init` names the key; the first version lists it).
#[tokio::test]
async fn a_first_version_lists_the_person_key_it_is_given() {
    let dir = tempfile::tempdir().unwrap();
    let pib = FilePib::create(dir.path(), None, ndn_security::keeper::KeyStore::File).unwrap();
    let key = n("/home/bob/32=enc/KEY/0011223344556677");
    let spki = ndn_security::wrap_x25519(&[9; 32]);
    let policies = ndn_cert::NamespacePolicies {
        enc_key: Some(ndn_cert::EncKeyInit {
            key: key.clone(),
            spki,
        }),
        ..Default::default()
    };
    let out = ndn_cert::init_namespace_in_pib_with(
        &pib,
        &n("/home/bob"),
        "desk",
        false,
        &NewRootStore::File,
        &policies,
    )
    .await
    .unwrap();
    let listed: Vec<_> = out
        .init
        .context
        .keys_with_role(KeyRole::PERSON_ENCRYPTION)
        .cloned()
        .collect();
    assert_eq!(listed, vec![key.clone()]);
    let cert = out.enc_cert.expect("the key's certificate");
    assert!(cert.name.has_prefix(&key.clone().append("NDNCERT")));
    assert_eq!(cert.content().map(|c| c.to_vec()), Some(spki.to_vec()));

    let other = tempfile::tempdir().unwrap();
    let pib = FilePib::create(other.path(), None, ndn_security::keeper::KeyStore::File).unwrap();
    let plain = init_namespace_in_pib(&pib, &n("/home/alice"), "desk", false, &NewRootStore::File)
        .await
        .unwrap();
    assert!(plain.enc_cert.is_none());
    let listed = plain
        .init
        .context
        .keys_with_role(KeyRole::PERSON_ENCRYPTION)
        .count();
    assert_eq!(listed, 0);
}

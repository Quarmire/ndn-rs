//! Revocation by context bump and its distribution by refresh
//! (`ndn_cert::context_update`). Each test guards one invariant:
//!
//! - a revoked key's Data is refused by a node once it holds the bumped
//!   context, which only the root key can make;
//! - an update not signed by an anchor of the held version is never adopted;
//! - a lower or equal version never replaces the held one;
//! - a failed refresh never drops a good context.

use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use ndn_cert::{
    BumpError, CaExchange, CertError, ContextBump, ContextRefresh, NewRootStore,
    PersistedNamespace, RefreshError, RootStore, UpdateRefusal, anchor_fingerprint,
    bump_context_revoking, open_context_update, rdr_metadata_name, refresh_context,
};
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Data, Interest, Name};
use ndn_security::{CertCache, FilePib, Keyring, TrustError, ValidationResult, Validator};

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

// What earlier in-tree compilers made for `/home/bob`, which counted every
// pattern as a named one (made with their sources from git history):
/// `namespace_schema` as of b535e694 (December 2026, the last of them).
const LVS_BEFORE_CAPTURES: &str = include_str!("fixtures/namespace_lvs_before_captures.hex");
/// `namespace_schema` as of aff01c37 (October 2026, the first): key names,
/// and an approval rule for each role.
const LVS_OF_KEY_NAMES: &str = include_str!("fixtures/namespace_lvs_october_first.hex");
/// The same source by the compiler of fefb339d to b535e694, which lets rules
/// share their leading steps: `#approve_admin` and its signer `#admin` do.
const LVS_OF_KEY_NAMES_SHARED: &str = include_str!("fixtures/key_name_lvs_shared_steps.hex");

fn bytes_of(hex: &str) -> Vec<u8> {
    let digits: Vec<u8> = hex
        .chars()
        .filter_map(|c| c.to_digit(16).map(|d| d as u8))
        .collect();
    digits.chunks(2).map(|d| d[0] << 4 | d[1]).collect()
}

/// The earlier compilers could tie nothing, so nothing in their output is
/// tied, whichever steps its rules share.
#[test]
fn the_earlier_compilers_schemas_tie_nothing() {
    for hex in [LVS_OF_KEY_NAMES, LVS_OF_KEY_NAMES_SHARED] {
        let lvs = ndn_security::LvsModel::decode(&bytes_of(hex)).unwrap();
        let laptop = n("/home/bob/admin/laptop/KEY/k1");
        for (data, key, allowed) in [
            (
                "/home/bob/admin/tablet/KEY/k2/ndncert-approve/r",
                &laptop,
                true,
            ),
            (
                "/home/bob/member/tv/KEY/k2/ndncert-approve/r",
                &laptop,
                true,
            ),
            (
                "/home/bob/admin/tablet/KEY/k2",
                &n("/home/bob/CA/KEY/c"),
                true,
            ),
            ("/home/bob/KEY/r2", &n("/home/bob/KEY/r1"), true),
            (
                "/home/bob/admin/tablet/KEY/k2/ndncert-approve/r",
                &n("/home/bob/member/tv/KEY/k"),
                false,
            ),
            ("/home/bob/admin/tablet/KEY/k2", &laptop, false),
        ] {
            assert_eq!(lvs.check(&n(data), key), allowed, "{data} by {key}");
        }
        let text = lvs.to_text();
        assert!(!text.contains("/<"), "{text}");
        ndn_security::compile_lvs(&text).expect("the text of an old model compiles");
    }
    let last = ndn_security::LvsModel::decode(&bytes_of(LVS_BEFORE_CAPTURES)).unwrap();
    assert!(last.check(
        &n("/home/bob/KEY/r/self/v=2"),
        &n("/home/bob/KEY/r/self/v=1")
    ));
}

/// A context signed by an earlier release keeps its verdicts: an admin
/// approves other devices, and the CA certifies them. Today's schema grants
/// the same, so there is nothing to update.
#[test]
fn an_earlier_releases_lvs_keeps_its_verdicts_and_updates() {
    use ndn_security::{EnrollmentHint, SchemaBlob, SignedTrustContext};

    let current = ndn_cert::namespace_schema(&n("/home/bob")).unwrap();
    let held = SignedTrustContext::hierarchical(n("/home/bob"))
        .with_schema_blobs(vec![
            SchemaBlob::lvs(bytes_of(LVS_BEFORE_CAPTURES)),
            SchemaBlob::native_text(current.native_rules.clone()),
        ])
        .unwrap()
        .schema_authoritative();
    let root = "/home/bob/KEY/r/self/v=1";
    let ca = "/home/bob/CA/KEY/c/NA/v=1";
    let laptop = "/home/bob/admin/laptop/KEY/k/NDNCERT/v=1";
    for (data, key, allowed) in [
        (root, root, true),
        (ca, root, true),
        ("/home/bob/32=trust-context/v=2", root, true),
        (laptop, ca, true),
        ("/home/bob/member/phone/KEY/k2/NDNCERT/v=9", ca, true),
        (
            "/home/bob/member/phone/KEY/k2/ndncert-approve/r1",
            laptop,
            true,
        ),
        ("/home/bob/admin/desk/KEY/k2/ndncert-deny/r1", laptop, true),
        ("/home/bob/CA/PENDING/d", laptop, true),
        (
            "/home/bob/member/phone/KEY/k2/ndncert-approve/r1",
            "/home/bob/member/tv/KEY/k/NDNCERT/v=1",
            false,
        ),
        ("/home/bob/member/phone/notes", laptop, false),
    ] {
        assert_eq!(
            held.authorizes_hop(&n(data), &n(key), None),
            allowed,
            "{data} by {key}"
        );
    }

    let hint = EnrollmentHint {
        challenges: vec!["token".into()],
        require_all: true,
        approval_roles: Vec::new(),
    };
    let change =
        ndn_cert::schema_change(&held, &current.blobs(), &hint, None, None, false).unwrap();
    assert!(change.removed.is_empty(), "{:?}", change.removed);
    // T7 added `#service`, and 32=PA self-learning added `#pa` for admin/member/node.
    assert_eq!(
        change.added,
        vec![
            r#"#service: /"home"/"bob"/"service"/_/"KEY"/_/"NDNCERT"/_ <= #ca"#,
            r#"#pa: /"home"/"bob"/"keyword=PA"/_ <= #admin"#,
            r#"#pa: /"home"/"bob"/"keyword=PA"/_ <= #member"#,
            r#"#pa: /"home"/"bob"/"keyword=PA"/_ <= #node"#,
        ]
    );
}

/// Tying a signer to the data it signs, or no longer allowing any, is a
/// narrowing.
#[test]
fn a_rule_that_ties_its_signer_is_narrower() {
    use ndn_security::{EnrollmentHint, SchemaBlob, SignedTrustContext, compile_lvs_to_binary};

    let schema = |x: &str| {
        let source = format!("#key: /\"k\"/{x}\n#doc: /\"d\"/{x} <= #key");
        vec![SchemaBlob::lvs(compile_lvs_to_binary(&source).unwrap())]
    };
    let hint = EnrollmentHint {
        challenges: vec!["token".into()],
        require_all: true,
        approval_roles: Vec::new(),
    };
    let change = |held: &str, next: &str| {
        let held = SignedTrustContext::hierarchical(n("/d"))
            .with_schema_blobs(schema(held))
            .unwrap();
        ndn_cert::schema_change(&held, &schema(next), &hint, None, None, false)
    };
    assert!(matches!(
        change("_", "<x>"),
        Err(BumpError::Narrowing { removed, .. }) if removed.len() == 1
    ));
    let widened = change("<x>", "_").unwrap();
    assert!(widened.removed.is_empty());
    assert_eq!(widened.added.len(), 1);
    assert!(change("<x>", "<x>").unwrap().added.is_empty());
}

/// A root device: namespace `/home/bob` initialized into a PIB at `dir`,
/// its root in the PIB (`file` store).
fn root_device(dir: &Path) -> (FilePib, PersistedNamespace) {
    let pib = FilePib::create(dir, None, ndn_security::keeper::KeyStore::File).unwrap();
    let ns = futures::executor::block_on(ndn_cert::init_namespace_in_pib(
        &pib,
        &n("/home/bob"),
        "desk",
        false,
        &NewRootStore::File,
    ))
    .unwrap();
    (pib, ns)
}

/// Bump `held` with the root of `pib`'s root store.
async fn bump(
    pib: &FilePib,
    held: &Data,
    revoke: &[Name],
) -> Result<Option<ContextBump>, BumpError> {
    let store = RootStore::open(pib).unwrap().expect("a root device");
    let signer = store.signer(None).await.unwrap();
    bump_context_revoking(signer.as_ref(), held, revoke, &[], None).await
}

/// An in-memory upstream: answers an Interest whose name equals a
/// registered one; records every Interest.
struct Upstream {
    replies: Vec<(Name, Bytes)>,
    sent: Vec<Name>,
}

impl Upstream {
    /// Serving `context` (a signed context Data) as the newest version.
    fn serving(context: &Data) -> Self {
        let ns = n("/home/bob");
        let versioned = (*context.name).clone();
        let version = versioned.components().last().unwrap().as_version().unwrap();
        let meta_name = rdr_metadata_name(&ns);
        let meta = DataBuilder::new(
            meta_name.clone().append_version(version).append_segment(0),
            &versioned.encode_to_tlv(),
        )
        .build();
        Self {
            replies: vec![(meta_name, meta), (versioned, context.raw().clone())],
            sent: Vec::new(),
        }
    }
}

impl CaExchange for Upstream {
    async fn express(&mut self, interest: Bytes) -> Result<Data, CertError> {
        let interest = Interest::decode(interest).unwrap();
        self.sent.push((*interest.name).clone());
        self.replies
            .iter()
            .find(|(name, _)| *name == *interest.name)
            .map(|(_, wire)| Data::decode(wire.clone()).unwrap())
            .ok_or_else(|| CertError::Transport(format!("no reply for {}", interest.name)))
    }
}

/// The upstream seen through this node's validating forwarder, which drops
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

/// A node (e.g. a relay) holding `/home/bob` v1, with a validator over its
/// keyring that knows the CA's and the device's certificates.
fn node_holding(root: &PersistedNamespace) -> (Arc<Keyring>, Validator) {
    let keyring = Arc::new(Keyring::new());
    ndn_cert::adopt_with_tofu(
        &keyring,
        &root.init.context_data,
        &n("/home/bob"),
        &anchor_fingerprint(&root.init.anchor),
    )
    .unwrap();
    let certs = Arc::new(CertCache::new());
    certs.insert(root.ca_cert.clone());
    certs.insert(root.device_cert.clone());
    let validator = Validator::with_keyring(Arc::clone(&keyring), certs, None, 4);
    (keyring, validator)
}

/// Data the root device's admin device `/home/bob/admin/desk` produces.
fn device_data(pib: &FilePib, root: &PersistedNamespace, suffix: &str) -> Data {
    let signer = pib.get_signer(&root.device_key).unwrap();
    let wire = DataBuilder::new(root.device_identity.clone().append(suffix), b"photo").sign_sync(
        signer.sig_type(),
        Some(signer.key_name()),
        |region| signer.sign_sync(region).unwrap(),
    );
    Data::decode(wire).unwrap()
}

fn validate(v: &Validator, data: &Data) -> ValidationResult {
    futures::executor::block_on(v.validate_chain_cached(data)).0
}

#[tokio::test]
async fn revoked_key_is_refused_once_the_bumped_context_is_held() {
    let dir = tempfile::tempdir().unwrap();
    let (pib, root) = root_device(dir.path());
    let (relay, relay_validator) = node_holding(&root);
    assert!(matches!(
        validate(&relay_validator, &device_data(&pib, &root, "before")),
        ValidationResult::Valid(_)
    ));

    // The root device revokes the device's key: v2, signed by the root.
    let bump = bump(
        &pib,
        &root.init.context_data,
        std::slice::from_ref(&root.device_key),
    )
    .await
    .unwrap()
    .expect("a new version");
    assert_eq!(bump.context.version(), 2);
    assert_eq!(bump.added, std::slice::from_ref(&root.device_key));
    // Everything else is carried over.
    assert_eq!(
        bump.context.ca_endpoints(),
        root.init.context.ca_endpoints()
    );
    assert_eq!(bump.context.anchors().len(), 1);

    // The relay refreshes through its own validating forwarder.
    let mut upstream = Forwarded {
        upstream: Upstream::serving(&bump.data),
        forwarder: &relay_validator,
    };
    let refreshed = refresh_context(
        &relay,
        Some(&relay_validator),
        &mut upstream,
        &n("/home/bob"),
    )
    .await
    .unwrap();
    let ContextRefresh::Updated(update) = refreshed else {
        panic!("expected an update: {refreshed:?}");
    };
    assert_eq!((update.previous, update.context.version()), (1, 2));
    assert_eq!(update.revoked, std::slice::from_ref(&root.device_key));
    assert_eq!(
        update.data.raw(),
        bump.data.raw(),
        "kept verbatim to store and republish"
    );
    assert_eq!(relay.version_of(&n("/home/bob")), Some(2));

    // Old and new Data of the revoked key are refused now; nothing else is.
    for suffix in ["before", "after"] {
        match validate(&relay_validator, &device_data(&pib, &root, suffix)) {
            ValidationResult::Invalid(TrustError::Revoked { name, .. }) => {
                assert_eq!(name, root.device_key.to_string())
            }
            other => panic!("revoked key's Data accepted: {other:?}"),
        }
    }

    // A downstream node refreshes from the relay's copy: hop by hop.
    let (device, device_validator) = node_holding(&root);
    let mut from_relay = Forwarded {
        upstream: Upstream::serving(&update.data),
        forwarder: &device_validator,
    };
    let refreshed = refresh_context(
        &device,
        Some(&device_validator),
        &mut from_relay,
        &n("/home/bob"),
    )
    .await
    .unwrap();
    assert!(matches!(refreshed, ContextRefresh::Updated(_)));
    assert!(!matches!(
        validate(&device_validator, &device_data(&pib, &root, "later")),
        ValidationResult::Valid(_)
    ));
}

#[tokio::test]
async fn an_update_not_signed_by_a_held_anchor_is_never_adopted() {
    let (genuine_dir, forged_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (_, genuine) = root_device(genuine_dir.path());
    // Another root for the same namespace name, with a higher version that
    // lists only itself — what an impersonator would serve.
    let (forged_pib, forged) = root_device(forged_dir.path());
    let forged_v2 = bump(
        &forged_pib,
        &forged.init.context_data,
        std::slice::from_ref(&genuine.device_key),
    )
    .await
    .unwrap()
    .unwrap();

    // Through a validating forwarder: dropped there, with the reason.
    let (relay, relay_validator) = node_holding(&genuine);
    let mut upstream = Forwarded {
        upstream: Upstream::serving(&forged_v2.data),
        forwarder: &relay_validator,
    };
    let res = refresh_context(
        &relay,
        Some(&relay_validator),
        &mut upstream,
        &n("/home/bob"),
    )
    .await;
    match res {
        Err(RefreshError::Refused {
            refusal: UpdateRefusal::DroppedByForwarder(reason),
            held: 1,
            ..
        }) => assert!(
            reason.contains("not an anchor of the held version"),
            "{reason}"
        ),
        other => panic!("forged update not refused at the forwarder: {other:?}"),
    }
    assert_eq!(relay.version_of(&n("/home/bob")), Some(1));

    // Without a validating forwarder: the continuity check refuses it.
    let res = refresh_context(
        &relay,
        None,
        &mut Upstream::serving(&forged_v2.data),
        &n("/home/bob"),
    )
    .await;
    assert!(
        matches!(
            res,
            Err(RefreshError::Refused {
                refusal: UpdateRefusal::NotSignedByHeldAnchor { .. },
                ..
            })
        ),
        "{res:?}"
    );
    assert_eq!(relay.version_of(&n("/home/bob")), Some(1));
    assert!(!relay.contexts()[0].is_revoked(&genuine.device_key));
}

#[tokio::test]
async fn a_lower_or_equal_version_never_replaces_the_held_one() {
    let dir = tempfile::tempdir().unwrap();
    let (pib, root) = root_device(dir.path());
    let v2 = bump(
        &pib,
        &root.init.context_data,
        std::slice::from_ref(&root.device_key),
    )
    .await
    .unwrap()
    .unwrap();
    let (relay, _) = node_holding(&root);
    let ns = n("/home/bob");
    let mut serving_v2 = Upstream::serving(&v2.data);
    assert!(matches!(
        refresh_context(&relay, None, &mut serving_v2, &ns).await,
        Ok(ContextRefresh::Updated(_))
    ));

    // An upstream still at v1 (a relay that has not refreshed, or a replay):
    // not even fetched.
    let mut serving_v1 = Upstream::serving(&root.init.context_data);
    let res = refresh_context(&relay, None, &mut serving_v1, &ns).await;
    assert!(
        matches!(
            res,
            Ok(ContextRefresh::UpstreamOlder {
                held: 2,
                offered: 1
            })
        ),
        "{res:?}"
    );
    assert_eq!(serving_v1.sent, [rdr_metadata_name(&ns)]);
    let mut serving_v2 = Upstream::serving(&v2.data);
    assert!(matches!(
        refresh_context(&relay, None, &mut serving_v2, &ns).await,
        Ok(ContextRefresh::Current { version: 2 })
    ));
    assert_eq!(relay.version_of(&ns), Some(2));

    // Offered directly, an equal or older genuine version is refused too.
    let held = relay.contexts().pop().unwrap();
    for data in [&v2.data, &root.init.context_data] {
        assert!(matches!(
            open_context_update(&held, data).await,
            Err(UpdateRefusal::NotNewer { held: 2, .. })
        ));
    }
    assert_eq!(relay.adopt_update(Arc::clone(&held)), Err(Some(2)));
    assert!(relay.contexts()[0].is_revoked(&root.device_key));
}

/// Where nobody says which version is the newest, those after the held one are looked for by name,
/// past the numbers that aren't there, and no further than a walk may go.
#[tokio::test]
async fn versions_are_found_by_name_where_nobody_names_the_newest() {
    let dir = tempfile::tempdir().unwrap();
    let (pib, root) = root_device(dir.path());
    let (relay, validator) = node_holding(&root);
    let ns = n("/home/bob");
    let first = &root.init.context_data;
    let v2 = bump(&pib, first, &[n("/home/bob/member/a/KEY/1")]).await;
    let v2 = v2.unwrap().unwrap();
    let v3 = bump(&pib, &v2.data, &[n("/home/bob/member/b/KEY/1")]).await;
    let v3 = v3.unwrap().unwrap();
    let named = |v: &ContextBump| ((*v.data.name).clone(), v.data.raw().clone());

    let mut only_newest = Upstream {
        replies: vec![named(&v3)],
        sent: Vec::new(),
    };
    let found = refresh_context(&relay, Some(&validator), &mut only_newest, &ns).await;
    assert!(matches!(found, Ok(ContextRefresh::Updated(_))), "{found:?}");
    assert_eq!(relay.version_of(&ns), Some(3));
    let most = 2 + ndn_cert::MAX_CATCH_UP_MISSES as usize + 1;
    assert!(only_newest.sent.len() <= most, "{}", only_newest.sent.len());

    let (behind, validator) = node_holding(&root);
    let mut both = Upstream {
        replies: vec![named(&v2), named(&v3)],
        sent: Vec::new(),
    };
    let found = refresh_context(&behind, Some(&validator), &mut both, &ns).await;
    let Ok(ContextRefresh::Updated(update)) = found else {
        panic!("{found:?}");
    };
    let walked: Vec<u64> = (update.walked.iter())
        .map(|s| s.context.version())
        .collect();
    assert_eq!((update.context.version(), walked), (3, vec![2]));
}

/// Never answers; what it was asked for.
#[derive(Default)]
struct Silent(Vec<Name>);

impl CaExchange for Silent {
    async fn express(&mut self, interest: Bytes) -> Result<Data, CertError> {
        self.0
            .push((*Interest::decode(interest).unwrap().name).clone());
        std::future::pending().await
    }
}

/// Whoever is one of several has a time of its own, longer only while it brings versions that
/// follow: slowly, but one after the other, it brings them all; what follows from nothing ends it.
#[tokio::test(start_paused = true)]
async fn a_link_has_its_time_while_it_brings_what_follows() {
    use std::time::Duration;

    struct Slow(Upstream);
    impl CaExchange for Slow {
        async fn express(&mut self, interest: Bytes) -> Result<Data, CertError> {
            let metadata = rdr_metadata_name(&n("/home/bob"));
            if *Interest::decode(interest.clone()).unwrap().name != metadata {
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            self.0.express(interest).await
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let (pib, root) = root_device(dir.path());
    let ns = n("/home/bob");
    let mut honest = Vec::new();
    let mut held = Data::decode(root.init.context_data.raw().clone()).unwrap();
    for i in 0..7 {
        let key = n(&format!("/home/bob/member/d{i}/KEY/1"));
        let next = bump(&pib, &held, &[key]).await.unwrap().unwrap().data;
        honest.push(((*next.name).clone(), next.raw().clone()));
        held = next;
    }
    let junk = (2..200).map(|v| {
        let name = ndn_cert::rdr_prefix(&ns).append_version(v);
        (name.clone(), DataBuilder::new(name, b"junk").build())
    });
    for (replies, takes) in [(honest, Some(8)), (junk.collect(), None)] {
        let (relay, _) = node_holding(&root);
        let mut slow = Slow(Upstream {
            replies,
            sent: Vec::new(),
        });
        let (newest, patience) = (Duration::from_secs(4), Duration::from_secs(6));
        let began = tokio::time::Instant::now();
        let found =
            ndn_cert::refresh_context_within(&relay, None, &mut slow, &ns, newest, patience);
        let found = found.await;
        assert_eq!(found.is_ok(), takes.is_some(), "{found:?}");
        assert_eq!(relay.version_of(&ns), Some(takes.unwrap_or(1)));
        if takes.is_none() {
            assert!(began.elapsed() <= patience, "{:?}", began.elapsed());
        }
    }
}

/// While somebody reads a stranger's line of the same person, the stranger's version comes to the
/// refresh that asks for hers under the same name: asked once more, hers is taken.
#[tokio::test]
async fn a_strangers_version_let_in_for_a_reading_ends_no_refresh() {
    struct Shared<'a>(Upstream, &'a Validator, Vec<Data>);
    impl CaExchange for Shared<'_> {
        async fn express(&mut self, interest: Bytes) -> Result<Data, CertError> {
            let asked = Interest::decode(interest.clone()).unwrap();
            let strange = self.2.iter().position(|d| d.name == asked.name);
            let data = match strange {
                Some(i) => self.2.remove(i),
                None => self.0.express(interest).await?,
            };
            if *data.name != rdr_metadata_name(&n("/home/bob")) {
                self.1.validate_durable_cached_told(&data).await;
            }
            Ok(data)
        }
    }

    let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
    let mut second = Vec::new();
    let mut hers = None;
    for dir in &dirs {
        let (pib, root) = root_device(dir.path());
        let first = Data::decode(root.init.context_data.raw().clone()).unwrap();
        let key = n("/home/bob/member/d/KEY/1");
        second.push(bump(&pib, &first, &[key]).await.unwrap().unwrap().data);
        hers.get_or_insert(root);
    }
    let ns = n("/home/bob");
    let copy = |d: &Data| Data::decode(d.raw().clone()).unwrap();
    for (strangers, taken) in [(1, true), (2, false)] {
        let (relay, validator) = node_holding(hers.as_ref().unwrap());
        let _reading = validator.expect_any_context(ns.clone(), std::time::Duration::from_secs(30));
        let strange = (0..strangers).map(|_| copy(&second[1])).collect();
        let mut link = Shared(Upstream::serving(&second[0]), &validator, strange);
        let found = refresh_context(&relay, Some(&validator), &mut link, &ns).await;
        assert_eq!(found.is_ok(), taken, "{found:?}");
        assert_eq!(relay.version_of(&ns), Some(if taken { 2 } else { 1 }));
    }
}

/// While a refresh fetches the newest version, another one adopts a version: an older one, and the
/// refresh goes on from there to the newest; the same or a newer one, and it is told what is held.
#[tokio::test]
async fn a_version_adopted_meanwhile_ends_no_refresh() {
    struct Overtaken<'a> {
        serves: Upstream,
        keyring: &'a Keyring,
        by: Option<Data>,
    }
    impl CaExchange for Overtaken<'_> {
        async fn express(&mut self, interest: Bytes) -> Result<Data, CertError> {
            let asked = Interest::decode(interest.clone()).unwrap();
            if *asked.name != rdr_metadata_name(&n("/home/bob"))
                && let Some(by) = self.by.take()
            {
                let context = ndn_cert::open_signed_context(&by).unwrap().0;
                let held = self.keyring.contexts().remove(0);
                (self.keyring.adopt_update_from(&held, Arc::new(context))).unwrap();
            }
            self.serves.express(interest).await
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let (pib, root) = root_device(dir.path());
    let ns = n("/home/bob");
    let mut versions = vec![Data::decode(root.init.context_data.raw().clone()).unwrap()];
    for i in 0..3 {
        let key = n(&format!("/home/bob/member/d{i}/KEY/1"));
        let last = versions.last().unwrap();
        versions.push(bump(&pib, last, &[key]).await.unwrap().unwrap().data);
    }
    let v3 = &versions[2];
    for (by, holds) in [(1, 3), (2, 3), (3, 4)] {
        let (relay, validator) = node_holding(&root);
        let mut link = Overtaken {
            serves: Upstream::serving(v3),
            keyring: &relay,
            by: Some(Data::decode(versions[by].raw().clone()).unwrap()),
        };
        let found = refresh_context(&relay, Some(&validator), &mut link, &ns).await;
        match (by, found.unwrap()) {
            (1, ContextRefresh::Updated(update)) => assert_eq!(update.previous, 2),
            (2, ContextRefresh::Current { version }) => assert_eq!(version, 3),
            (3, ContextRefresh::UpstreamOlder { held, offered }) => {
                assert_eq!((held, offered), (4, 3))
            }
            (_, other) => panic!("v{} came first: {other:?}", by + 1),
        }
        assert_eq!(relay.version_of(&ns), Some(holds));
    }
}

/// Where nobody answers at all, one version is asked for beside the metadata, since who leaves the
/// one unanswered may have the other, and then it is over: not later than three asks for the
/// metadata took.
#[tokio::test(start_paused = true)]
async fn a_look_nobody_answers_ends_soon() {
    let dir = tempfile::tempdir().unwrap();
    let (_, root) = root_device(dir.path());
    let (relay, validator) = node_holding(&root);
    let ns = n("/home/bob");
    let mut silent = Silent::default();
    let began = tokio::time::Instant::now();
    let found = refresh_context(&relay, Some(&validator), &mut silent, &ns).await;
    assert!(
        matches!(found, Err(ndn_cert::RefreshError::NoAnswer { .. })),
        "{found:?}"
    );
    let took = began.elapsed().as_millis();
    assert!(took <= 13_500, "{took} ms");
    assert_eq!(silent.0.len(), 2, "{:?}", silent.0);
}

#[tokio::test]
async fn a_failed_refresh_never_drops_a_good_context() {
    let dir = tempfile::tempdir().unwrap();
    let (pib, root) = root_device(dir.path());
    let (relay, validator) = node_holding(&root);
    let ns = n("/home/bob");
    let v2 = bump(
        &pib,
        &root.init.context_data,
        std::slice::from_ref(&root.device_key),
    )
    .await
    .unwrap()
    .unwrap();

    // Nothing answers: the namespace could not be asked at all.
    let mut silent = Upstream {
        replies: Vec::new(),
        sent: Vec::new(),
    };
    let res = refresh_context(&relay, Some(&validator), &mut silent, &ns).await;
    assert!(
        matches!(res, Err(RefreshError::NoAnswer { held: 1, .. })),
        "{res:?}"
    );
    // The metadata announces v2, the context itself never arrives: something
    // answered, so this is not "nothing answered".
    let mut half = Upstream::serving(&v2.data);
    half.replies.truncate(1);
    let res = refresh_context(&relay, Some(&validator), &mut half, &ns).await;
    assert!(matches!(res, Err(RefreshError::Fetch { .. })), "{res:?}");
    // A tampered v2 (one byte of its content flipped).
    let mut wire = v2.data.raw().to_vec();
    let at = wire.len() - 80;
    wire[at] ^= 0xff;
    if let Ok(tampered) = Data::decode(Bytes::from(wire)) {
        let res = refresh_context(&relay, None, &mut Upstream::serving(&tampered), &ns).await;
        assert!(res.is_err(), "{res:?}");
    }

    assert_eq!(relay.version_of(&ns), Some(1));
    assert!(matches!(
        validate(&validator, &device_data(&pib, &root, "still")),
        ValidationResult::Valid(_)
    ));
    // Not held at all: refused, nothing adopted.
    let res = refresh_context(
        &relay,
        None,
        &mut Upstream::serving(&v2.data),
        &n("/home/eve"),
    )
    .await;
    assert!(matches!(res, Err(RefreshError::NotHeld(_))), "{res:?}");
}

#[tokio::test]
async fn only_the_root_key_bumps_and_never_against_the_root() {
    let (root_dir, other_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (pib, root) = root_device(root_dir.path());
    let held = &root.init.context_data;

    // A PIB without a namespace root (any other device) has no root store.
    let other =
        FilePib::create(other_dir.path(), None, ndn_security::keeper::KeyStore::File).unwrap();
    assert!(RootStore::open(&other).unwrap().is_none());
    // A key that is not an anchor — the admin device's own, or another
    // root under the same name — does not sign this namespace.
    let device = pib.get_signer(&root.device_key).unwrap();
    assert!(matches!(
        bump_context_revoking(
            device.as_ref(),
            held,
            std::slice::from_ref(&root.device_key),
            &[],
            None,
        )
        .await,
        Err(BumpError::NotAnAnchor { .. })
    ));
    let (forged_pib, _) = root_device(other_dir.path().join("forged").as_path());
    let forged = RootStore::open(&forged_pib).unwrap().unwrap();
    let forged = forged.signer(None).await.unwrap();
    assert!(matches!(
        bump_context_revoking(
            forged.as_ref(),
            held,
            std::slice::from_ref(&root.device_key),
            &[],
            None,
        )
        .await,
        Err(BumpError::NotAnAnchor { .. })
    ));

    for name in ["/home/bob/KEY/root", "/home/bob"] {
        let res = bump(&pib, held, &[n(name)]).await;
        assert!(res.is_err(), "{name}: {res:?}");
    }
    assert!(matches!(
        bump(&pib, held, &[n("/home/bob/admin/desk")]).await,
        Err(BumpError::NotAKeyOfNamespace { .. })
    ));
    assert!(matches!(
        bump(&pib, held, &[n("/home/eve/member/x/KEY/k")]).await,
        Err(BumpError::NotAKeyOfNamespace { .. })
    ));

    // Revoking twice adds nothing.
    let v2 = bump(&pib, held, std::slice::from_ref(&root.device_key))
        .await
        .unwrap()
        .unwrap();
    assert!(
        bump(&pib, &v2.data, std::slice::from_ref(&root.device_key))
            .await
            .unwrap()
            .is_none()
    );
    // A certificate name designates its key.
    assert_eq!(
        ndn_cert::key_name_of(&root.device_key.clone().append("CA").append_version(3)),
        Some(root.device_key.clone())
    );
    assert_eq!(ndn_cert::key_name_of(&n("/home/bob/admin/desk")), None);
}

/// An upstream whose newest version this node's forwarder refuses for
/// `reason` (as `ndn-fwd` reports it: [`CertError::Refused`]).
struct RefusingVersion {
    upstream: Upstream,
    versioned: Name,
    reason: ndn_packet::Refusal,
}

impl CaExchange for RefusingVersion {
    async fn express(&mut self, interest: Bytes) -> Result<Data, CertError> {
        let name = (*Interest::decode(interest.clone()).unwrap().name).clone();
        if name == self.versioned {
            return Err(CertError::Refused {
                name: name.to_string(),
                reason: self.reason,
            });
        }
        self.upstream.express(interest).await
    }
}

/// A version refused for now (`unverifiable`: its signer's certificate
/// could not be fetched yet) is a fetch to try again, not a refusal of the
/// update; a final refusal is one.
#[tokio::test]
async fn a_version_refused_for_now_is_fetched_again_later() {
    let dir = tempfile::tempdir().unwrap();
    let (pib, root) = root_device(dir.path());
    let v2 = bump(
        &pib,
        &root.init.context_data,
        std::slice::from_ref(&root.device_key),
    )
    .await
    .unwrap()
    .expect("a new version");
    let (relay, _) = node_holding(&root);
    for reason in [
        ndn_packet::Refusal::Unverifiable,
        ndn_packet::Refusal::Revoked,
    ] {
        let mut upstream = RefusingVersion {
            upstream: Upstream::serving(&v2.data),
            versioned: (*v2.data.name).clone(),
            reason,
        };
        let res = refresh_context(&relay, None, &mut upstream, &n("/home/bob")).await;
        match (reason.is_final(), res) {
            (false, Err(RefreshError::Fetch { held: 1, .. })) => {}
            (
                true,
                Err(RefreshError::Refused {
                    refusal: UpdateRefusal::DroppedByForwarder(_),
                    held: 1,
                    ..
                }),
            ) => {}
            (_, other) => panic!("{reason}: {other:?}"),
        }
    }
    assert_eq!(relay.version_of(&n("/home/bob")), Some(1));
}

/// Helper: issue a valid self-signed Ed25519 certificate with wire bytes for a
/// device key under `/home/bob`.
async fn make_device_cert(
    seed: u8,
    key_name: &str,
) -> (ndn_security::Ed25519Signer, ndn_security::Certificate) {
    let signer = ndn_security::Ed25519Signer::from_seed(&[seed; 32], n(key_name));
    let cert_name = n(key_name).append("NDNCERT").append_version(1);
    let pk = signer.public_key_bytes();
    let wire = ndn_security::encode_cert_data(&cert_name, &pk, &signer, 0, u64::MAX)
        .await
        .unwrap();
    let data = Data::decode(wire).unwrap();
    let cert = ndn_security::Certificate::decode(&data).unwrap();
    (signer, cert)
}

#[tokio::test]
async fn delegated_admin_revokes_lost_device_and_root_device_keys_offline() {
    let dir = tempfile::tempdir().unwrap();
    let (pib, root) = root_device(dir.path());
    let root_store = RootStore::open(&pib).unwrap().expect("root store");
    let root_signer = root_store.signer(None).await.unwrap();

    let (phone_signer, phone_cert) = make_device_cert(11, "/home/bob/admin/phone/KEY/p1").await;

    // Non-root cannot promote a delegated admin.
    assert!(matches!(
        ndn_cert::bump_context_delegated_admins(
            &phone_signer,
            &root.init.context_data,
            std::slice::from_ref(&phone_cert),
            &[],
        )
        .await,
        Err(BumpError::NotAnAnchor { .. })
    ));

    // Root promotes phone to delegated admin (v2).
    let v2 = ndn_cert::bump_context_delegated_admins(
        root_signer.as_ref(),
        &root.init.context_data,
        std::slice::from_ref(&phone_cert),
        &[],
    )
    .await
    .unwrap()
    .expect("v2");
    assert_eq!(v2.context.version(), 2);
    assert_eq!(v2.context.delegated_admins().len(), 1);

    // Calling again with same set is a no-op.
    assert!(
        ndn_cert::bump_context_delegated_admins(
            root_signer.as_ref(),
            &v2.data,
            std::slice::from_ref(&phone_cert),
            &[],
        )
        .await
        .unwrap()
        .is_none()
    );

    // With root offline, delegated-admin phone revokes both a lost tablet key
    // AND the stolen master laptop's device + CA keys in v3!
    let tablet_key = n("/home/bob/member/tablet/KEY/t1");
    let ca_key = root.ca_key.clone();
    let v3 = bump_context_revoking(
        &phone_signer,
        &v2.data,
        &[tablet_key.clone(), root.device_key.clone(), ca_key.clone()],
        &[],
        None,
    )
    .await
    .unwrap()
    .expect("v3");
    assert_eq!(v3.context.version(), 3);
    assert!(v3.context.is_revoked(&tablet_key));
    assert!(v3.context.is_revoked(&root.device_key));
    assert!(v3.context.is_revoked(&ca_key));

    // Continuity check accepts v3 from v2 and preserves counting kits.
    let (opened, by) = open_context_update(&v2.context, &v3.data).await.unwrap();
    assert_eq!(opened.version(), 3);
    assert_eq!(by.name, phone_cert.name);
    assert!(!opened.kits().counts(&phone_cert.public_key));

    // End-to-end refresh_context through a validating forwarder (using
    // Validator::expect_context_update) adopts v3 on a peer holding v2.
    let peer_keyring = Arc::new(Keyring::new());
    peer_keyring.adopt(Arc::new(v2.context)).unwrap();
    let peer_validator = Validator::with_keyring(
        Arc::clone(&peer_keyring),
        Arc::new(CertCache::new()),
        None,
        8,
    )
    .refuse_without_anchors();
    let mut upstream = Upstream::serving(&v3.data);
    let refreshed = refresh_context(
        &peer_keyring,
        Some(&peer_validator),
        &mut upstream,
        &n("/home/bob"),
    )
    .await
    .unwrap();
    assert!(matches!(refreshed, ContextRefresh::Updated(u) if u.context.version() == 3));
    assert_eq!(peer_keyring.version_of(&n("/home/bob")), Some(3));
}

#[tokio::test]
async fn delegated_admin_cannot_escalate_or_mutate_non_revocation_fields() {
    let dir = tempfile::tempdir().unwrap();
    let (pib, root) = root_device(dir.path());
    let root_store = RootStore::open(&pib).unwrap().expect("root store");
    let root_signer = root_store.signer(None).await.unwrap();

    let (phone_signer, phone_cert) = make_device_cert(21, "/home/bob/admin/phone/KEY/p1").await;
    let (_other_signer, other_cert) = make_device_cert(22, "/home/bob/admin/other/KEY/o1").await;
    let (_rogue_signer, rogue_anchor) = make_device_cert(23, "/home/bob/KEY/rogue").await;

    // v2: root promotes phone AND revokes an existing key so we can test un-revocation.
    let v2 = ndn_cert::bump_context_delegated_admins(
        root_signer.as_ref(),
        &root.init.context_data,
        std::slice::from_ref(&phone_cert),
        &[],
    )
    .await
    .unwrap()
    .unwrap();
    let already_revoked = n("/home/bob/member/old/KEY/k0");
    let v3 = bump_context_revoking(
        root_signer.as_ref(),
        &v2.data,
        std::slice::from_ref(&already_revoked),
        &[],
        None,
    )
    .await
    .unwrap()
    .unwrap();

    let clone_next = || {
        ndn_security::SignedTrustContext::decode_content(
            v3.data.content().unwrap().as_ref(),
            v3.context.version() + 1,
        )
        .unwrap()
    };

    // 1. Add a rogue anchor.
    let bad_anchor = clone_next();
    assert!(bad_anchor.add_anchor(rogue_anchor));
    let data = bad_anchor.sign_into_data(&phone_signer).unwrap();
    assert!(matches!(
        open_context_update(&v3.context, &data).await,
        Err(UpdateRefusal::DelegatedAdminForbidden {
            field: "anchors",
            ..
        })
    ));

    // 2. Promote another delegated admin (no transitive delegation).
    let bad_promote = clone_next().with_delegated_admin(other_cert);
    let data = bad_promote.sign_into_data(&phone_signer).unwrap();
    assert!(matches!(
        open_context_update(&v3.context, &data).await,
        Err(UpdateRefusal::DelegatedAdminForbidden {
            field: "delegated_admins",
            ..
        })
    ));

    // 3. Alter schema.
    let bad_schema = clone_next()
        .with_schema_blob(ndn_security::SchemaBlob::native_text("/* => /*"))
        .unwrap();
    let data = bad_schema.sign_into_data(&phone_signer).unwrap();
    assert!(matches!(
        open_context_update(&v3.context, &data).await,
        Err(UpdateRefusal::DelegatedAdminForbidden {
            field: "schema",
            ..
        })
    ));

    // 4. Alter relays.
    let bad_relay = clone_next().with_relays(vec![ndn_security::AdvertisedRelay {
        device: n("/home/bob/node/evil"),
        key: None,
        endpoints: vec!["198.51.100.1:6363".into()],
        preference: 0,
    }]);
    let data = bad_relay.sign_into_data(&phone_signer).unwrap();
    assert!(matches!(
        open_context_update(&v3.context, &data).await,
        Err(UpdateRefusal::DelegatedAdminForbidden {
            field: "relays",
            ..
        })
    ));

    // 5. Alter link_policy.
    let mut lp = v3.context.link_policy();
    lp.enrollment_links = !lp.enrollment_links;
    let bad_lp = clone_next().with_link_policy(lp);
    let data = bad_lp.sign_into_data(&phone_signer).unwrap();
    assert!(matches!(
        open_context_update(&v3.context, &data).await,
        Err(UpdateRefusal::DelegatedAdminForbidden {
            field: "link_policy",
            ..
        })
    ));

    // 6. Alter ca_endpoints.
    let bad_ca = clone_next().with_ca_endpoint(n("/home/bob/CA/evil"));
    let data = bad_ca.sign_into_data(&phone_signer).unwrap();
    assert!(matches!(
        open_context_update(&v3.context, &data).await,
        Err(UpdateRefusal::DelegatedAdminForbidden {
            field: "ca_endpoints",
            ..
        })
    ));

    // 7. Alter key_roles.
    let bad_role = clone_next().with_key_role(
        ndn_security::KeyRole::RECOVERY_ANCHOR,
        phone_cert.key_name(),
    );
    let data = bad_role.sign_into_data(&phone_signer).unwrap();
    assert!(matches!(
        open_context_update(&v3.context, &data).await,
        Err(UpdateRefusal::DelegatedAdminForbidden {
            field: "key_roles",
            ..
        })
    ));

    // 8. Un-revoke an already revoked key.
    let bad_unrevoke = clone_next().without_revocations(|r| *r == already_revoked);
    let data = bad_unrevoke.sign_into_data(&phone_signer).unwrap();
    assert!(matches!(
        open_context_update(&v3.context, &data).await,
        Err(UpdateRefusal::DelegatedAdminForbidden {
            field: "revocations (removed)",
            ..
        })
    ));

    // 9. Revoke the root anchor.
    let root_key = root.init.anchor_key.clone();
    let bad_root_rev = clone_next().with_revocation(root_key);
    let data = bad_root_rev.sign_into_data(&phone_signer).unwrap();
    assert!(matches!(
        open_context_update(&v3.context, &data).await,
        Err(UpdateRefusal::DelegatedAdminForbidden {
            field: "revocations (covers anchor)",
            ..
        })
    ));

    // 10. Alter stood_before.
    let fake_stood = ndn_security::stood::stood_prefix(&n("/home/bob"))
        .append_version(1)
        .append_segment(0)
        .append_implicit_digest([0xAB; 32]);
    let bad_stood = clone_next().with_stood_before(Some(fake_stood)).unwrap();
    let data = bad_stood.sign_into_data(&phone_signer).unwrap();
    assert!(matches!(
        open_context_update(&v3.context, &data).await,
        Err(UpdateRefusal::DelegatedAdminForbidden {
            field: "stood_before",
            ..
        })
    ));
}

#[tokio::test]
async fn demoted_or_revoked_delegated_admin_loses_authority_immediately() {
    let dir = tempfile::tempdir().unwrap();
    let (pib, root) = root_device(dir.path());
    let root_store = RootStore::open(&pib).unwrap().expect("root store");
    let root_signer = root_store.signer(None).await.unwrap();

    let (phone_signer, phone_cert) = make_device_cert(31, "/home/bob/admin/phone/KEY/p1").await;
    let (stranger_signer, _stranger_cert) =
        make_device_cert(32, "/home/bob/member/stranger/KEY/s1").await;

    // Promote phone in v2.
    let v2 = ndn_cert::bump_context_delegated_admins(
        root_signer.as_ref(),
        &root.init.context_data,
        std::slice::from_ref(&phone_cert),
        &[],
    )
    .await
    .unwrap()
    .unwrap();

    // Non-delegated regular device cannot bump.
    assert!(matches!(
        bump_context_revoking(
            &stranger_signer,
            &v2.data,
            &[n("/home/bob/member/x/KEY/k")],
            &[],
            None,
        )
        .await,
        Err(BumpError::NotAnAnchor { .. })
    ));

    // Branch A: Root demotes phone in v3 -> phone can no longer sign v4.
    let v3_demoted = ndn_cert::bump_context_delegated_admins(
        root_signer.as_ref(),
        &v2.data,
        &[],
        &[phone_cert.key_name()],
    )
    .await
    .unwrap()
    .unwrap();
    assert!(v3_demoted.context.delegated_admins().is_empty());
    assert!(matches!(
        bump_context_revoking(
            &phone_signer,
            &v3_demoted.data,
            &[n("/home/bob/member/x/KEY/k")],
            &[],
            None,
        )
        .await,
        Err(BumpError::NotAnAnchor { .. })
    ));
    // Even a hand-signed v4 (re-listing phone) is refused against v3_demoted.
    let forged_v4 = ndn_security::SignedTrustContext::decode_content(
        v3_demoted.data.content().unwrap().as_ref(),
        4,
    )
    .unwrap()
    .with_delegated_admin(phone_cert.clone())
    .with_revocation(n("/home/bob/member/x/KEY/k"))
    .sign_into_data(&phone_signer)
    .unwrap();
    assert!(matches!(
        open_context_update(&v3_demoted.context, &forged_v4).await,
        Err(UpdateRefusal::NotSignedByHeldAnchor { .. })
    ));

    // Branch B: Root revokes phone's key in v3 (without removing it from
    // delegated_admins) -> phone immediately loses authority.
    let v3_revoked = bump_context_revoking(
        root_signer.as_ref(),
        &v2.data,
        &[phone_cert.key_name()],
        &[],
        None,
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        !v3_revoked
            .context
            .is_delegated_admin(&phone_cert.key_name())
    );
    let forged_after_revoke = ndn_security::SignedTrustContext::decode_content(
        v3_revoked.data.content().unwrap().as_ref(),
        4,
    )
    .unwrap()
    .with_revocation(n("/home/bob/member/y/KEY/k"))
    .sign_into_data(&phone_signer)
    .unwrap();
    assert!(matches!(
        open_context_update(&v3_revoked.context, &forged_after_revoke).await,
        Err(UpdateRefusal::NotSignedByHeldAnchor { .. })
    ));
}

#[tokio::test]
async fn delegated_ca_cert_installs_in_pib_and_certifies_device_under_existing_schema() {
    use ndn_security::Signer as _;

    let master_dir = tempfile::tempdir().unwrap();
    let (master_pib, root) = root_device(master_dir.path());
    let root_store = RootStore::open(&master_pib).unwrap().expect("root store");
    let root_signer = root_store.signer(None).await.unwrap();
    let ns = n("/home/bob");

    // 1. Promoted phone generates its own delegated CA key locally (private key never leaves phone).
    let phone_dir = tempfile::tempdir().unwrap();
    let phone_pib =
        FilePib::create(phone_dir.path(), None, ndn_security::keeper::KeyStore::File).unwrap();
    let phone_ca_key = ndn_cert::delegated_ca_key_name(&ns, "phone").unwrap();
    let phone_ca_signer = phone_pib.generate_ed25519(&phone_ca_key).unwrap();
    let phone_ca_pk = phone_ca_signer.public_key_bytes();

    // 2. Master certifies only the public key with a bounded 90-day lifetime.
    let ca_cert = ndn_cert::certify_delegated_ca(
        &ns,
        root_signer.as_ref(),
        &phone_ca_key,
        &phone_ca_pk,
        ndn_cert::DELEGATED_CA_VALIDITY_MS,
    )
    .await
    .unwrap();
    assert_eq!(ca_cert.key_name(), phone_ca_key);

    // 3. Phone verifies and installs the root-signed delegated CA cert into its PIB.
    let installed_path =
        ndn_cert::install_delegated_ca_in_pib(&phone_pib, &ns, &ca_cert, &root.init.context)
            .await
            .unwrap();
    assert!(installed_path.is_file());
    assert!(
        installed_path
            .parent()
            .unwrap()
            .join(ndn_cert::namespace::ANCHOR_CERT_FILE)
            .is_file()
    );

    // Wrong-signer (untrusted) delegated CA cert must be refused on install.
    let (rogue_signer, _) = make_device_cert(77, "/home/bob/KEY/rogue").await;
    let fake_ca_cert = ndn_cert::certify_delegated_ca(
        &ns,
        &rogue_signer,
        &phone_ca_key,
        &phone_ca_pk,
        ndn_cert::DELEGATED_CA_VALIDITY_MS,
    )
    .await
    .unwrap();
    assert!(
        ndn_cert::install_delegated_ca_in_pib(&phone_pib, &ns, &fake_ca_cert, &root.init.context)
            .await
            .is_err()
    );

    // 4. Delegated CA certifies a brand-new device `/home/bob/member/laptop2/KEY/l2`, and a
    //    strict Validator using the UNMODIFIED existing LVS schema validates laptop2's Data!
    let laptop2_key = n("/home/bob/member/laptop2/KEY/l2");
    let laptop2_signer = ndn_security::Ed25519Signer::from_seed(&[88; 32], laptop2_key.clone());
    let laptop2_cert_name = laptop2_key.clone().append("NDNCERT").append_version(1);
    let laptop2_cert_wire = ndn_security::encode_cert_data(
        &laptop2_cert_name,
        &laptop2_signer.public_key_bytes(),
        &phone_ca_signer,
        0,
        u64::MAX,
    )
    .await
    .unwrap();
    let laptop2_cert =
        ndn_security::Certificate::decode(&Data::decode(laptop2_cert_wire).unwrap()).unwrap();

    let certs = Arc::new(CertCache::new());
    certs.insert_unverified(ca_cert.clone());
    certs.insert_unverified(laptop2_cert);
    let keyring = Arc::new(Keyring::new());
    keyring.adopt(Arc::clone(&root.init.context)).unwrap();
    let validator =
        Validator::with_keyring(Arc::clone(&keyring), certs, None, 8).refuse_without_anchors();

    let data_wire = DataBuilder::new(n("/home/bob/member/laptop2/note"), b"hello-offline")
        .sign_sync(
            laptop2_signer.sig_type(),
            Some(laptop2_signer.key_name()),
            |r| laptop2_signer.sign_sync(r).unwrap(),
        );
    let data = Data::decode(data_wire).unwrap();
    assert!(
        matches!(validator.validate(&data).await, ValidationResult::Valid(_)),
        "device certified by delegated CA must validate under existing namespace LVS schema"
    );

    // 5. Master atomically demotes phone + revokes its delegated CA key -> validator immediately rejects!
    let (_, phone_dev_cert) = make_device_cert(44, "/home/bob/member/phone/KEY/p1").await;
    let v2 = ndn_cert::bump_context_delegated_admins(
        root_signer.as_ref(),
        &root.init.context_data,
        std::slice::from_ref(&phone_dev_cert),
        &[],
    )
    .await
    .unwrap()
    .unwrap();
    let v3 = ndn_cert::bump_context_delegated_admins_revoking(
        root_signer.as_ref(),
        &v2.data,
        &[],
        &[phone_dev_cert.key_name()],
        std::slice::from_ref(&phone_ca_key),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(v3.context.delegated_admins().is_empty());
    assert!(v3.context.is_revoked(&phone_ca_key));
    keyring.adopt_update(Arc::new(v3.context)).unwrap();
    let after_revoke = validator.validate(&data).await;
    assert!(
        matches!(
            after_revoke,
            ValidationResult::Invalid(TrustError::Revoked { .. })
        ),
        "revoking delegated CA on demote must immediately invalidate its chain, got {after_revoke:?}"
    );
}

#[tokio::test]
async fn t6_explicit_m_of_n_anchor_quorum_enforced_on_org_updates() {
    use ndn_security::SignedTrustContext;

    let ns = n("/acme");
    let (s1, c1) = make_device_cert(61, "/acme/KEY/steward-1").await;
    let (s2, c2) = make_device_cert(62, "/acme/KEY/steward-2").await;
    let (_s3, c3) = make_device_cert(63, "/acme/KEY/steward-3").await;
    let (_s4, c4) = make_device_cert(64, "/acme/KEY/steward-4").await;

    let make_ctx = |version: u64, quorum: u8, anchors: &[ndn_security::Certificate]| {
        let ctx = SignedTrustContext::hierarchical(ns.clone())
            .with_version(version)
            .with_anchor_quorum(quorum);
        for a in anchors {
            ctx.add_anchor(a.clone());
        }
        ctx
    };

    let held = make_ctx(1, 2, &[c1.clone(), c2.clone(), c3.clone()]);

    // 1. Single steward alone (1-of-3) is refused with QuorumNotMet.
    let v2_single = make_ctx(2, 2, &[c1.clone(), c2.clone(), c3.clone()])
        .with_revocation(n("/acme/member/bob/KEY/k1"));
    let data_single = v2_single.sign_into_data(&s1).unwrap();
    let res = open_context_update(&held, &data_single).await;
    assert!(
        matches!(
            res,
            Err(UpdateRefusal::QuorumNotMet {
                required: 2,
                verified: 1,
                held: 1
            })
        ),
        "1-of-3 update must be refused, got {res:?}"
    );

    // 2. Single steward trying to downgrade anchor_quorum 2 -> 1 is STILL refused
    //    because held.anchor_quorum() governs the update.
    let v2_downgrade = make_ctx(2, 1, &[c1.clone(), c2.clone(), c3.clone()]);
    let data_downgrade = v2_downgrade.sign_into_data(&s1).unwrap();
    assert!(matches!(
        open_context_update(&held, &data_downgrade).await,
        Err(UpdateRefusal::QuorumNotMet {
            required: 2,
            verified: 1,
            held: 1
        })
    ));

    // 3. Same steward co-signing AND primary-signing counts only once (distinct public keys).
    let dup_cosig = v2_single.sign_cosignature(&s1).await.unwrap();
    let data_dup = v2_single
        .with_cosignature(dup_cosig)
        .sign_into_data(&s1)
        .unwrap();
    assert!(matches!(
        open_context_update(&held, &data_dup).await,
        Err(UpdateRefusal::QuorumNotMet {
            required: 2,
            verified: 1,
            held: 1
        })
    ));

    // 4. Async 2-of-3 organizational anchor rotation (steward-1 cosigns offline, steward-2 signs Data)
    //    adding steward-4 and removing steward-3 succeeds without personal recovery kits!
    let v2_rotate = make_ctx(2, 2, &[c1.clone(), c2.clone(), c4.clone()]);
    let cosig1 = v2_rotate.sign_cosignature(&s1).await.unwrap();
    let data_rotate = v2_rotate
        .with_cosignature(cosig1.clone())
        .sign_into_data(&s2)
        .unwrap();
    let (adopted, primary) = open_context_update(&held, &data_rotate).await.unwrap();
    assert_eq!(adopted.version(), 2);
    assert_eq!(adopted.anchor_quorum(), 2);
    assert_eq!(adopted.cosignatures().len(), 1);
    assert_eq!(primary.key_name(), c2.key_name());

    // 5. Tampering with the update after steward-1 cosigned invalidates the cosignature.
    let v2_tampered = make_ctx(2, 2, &[c1.clone(), c2.clone(), c4.clone()])
        .with_revocation(n("/acme/member/evil/KEY/k9"))
        .with_cosignature(cosig1);
    let data_tampered = v2_tampered.sign_into_data(&s2).unwrap();
    assert!(matches!(
        open_context_update(&held, &data_tampered).await,
        Err(UpdateRefusal::QuorumNotMet {
            required: 2,
            verified: 1,
            held: 1
        })
    ));
}

#[tokio::test]
async fn t6_scoped_cross_endorsement_bump_expiry_revoke_and_da_forbidden() {
    use ndn_security::{PeerEndorsement, SignedTrustContext};

    let ns = n("/edu/memphis");
    let (root_signer, root_cert) = make_device_cert(71, "/edu/memphis/KEY/root").await;
    let (da_signer, da_cert) = make_device_cert(72, "/edu/memphis/member/dean/KEY/k1").await;

    let v1 = SignedTrustContext::hierarchical(ns.clone())
        .with_version(1)
        .with_delegated_admin(da_cert.clone());
    v1.add_anchor(root_cert.clone());
    let v1_data = v1.sign_into_data(&root_signer).unwrap();

    // 1. Root adds a scoped endorsement for `/edu/ucla` expiring at t=2000.
    let ucla_fp = [0x5Au8; 32];
    let v2 = ndn_cert::bump_context_endorsements(
        &root_signer,
        &v1_data,
        &[PeerEndorsement {
            namespace: n("/edu/ucla"),
            fingerprint: ucla_fp,
            expires_at: Some(2_000),
        }],
        &[],
    )
    .await
    .unwrap()
    .unwrap();
    let (v2_adopted, _) = open_context_update(&v1, &v2.data).await.unwrap();
    assert_eq!(
        v2_adopted.endorsed_fingerprint(&n("/edu/ucla"), 1_500),
        Some(ucla_fp)
    );
    assert_eq!(
        v2_adopted.endorsed_fingerprint(&n("/edu/ucla"), 2_000),
        None,
        "expired"
    );
    assert_eq!(
        v2_adopted.endorsed_fingerprint(&n("/edu/mit"), 1_500),
        None,
        "unendorsed"
    );
    assert_eq!(
        v2_adopted.endorsed_fingerprint(&n("/edu/memphis"), 1_500),
        None,
        "self"
    );

    // 2. Delegated admin is forbidden from adding or removing peer endorsements.
    let da_forged = SignedTrustContext::decode_content(v2.data.content().unwrap(), 3)
        .unwrap()
        .with_peer_endorsement(PeerEndorsement {
            namespace: n("/edu/evil"),
            fingerprint: [0xEE; 32],
            expires_at: None,
        });
    let da_data = da_forged.sign_into_data(&da_signer).unwrap();
    assert!(matches!(
        open_context_update(&v2_adopted, &da_data).await,
        Err(UpdateRefusal::DelegatedAdminForbidden {
            field: "peer_endorsements",
            ..
        })
    ));

    // 3. Root locally revokes `/edu/ucla`'s endorsement in v3.
    let v3 = ndn_cert::bump_context_endorsements(&root_signer, &v2.data, &[], &[n("/edu/ucla")])
        .await
        .unwrap()
        .unwrap();
    let (v3_adopted, _) = open_context_update(&v2_adopted, &v3.data).await.unwrap();
    assert!(v3_adopted.peer_endorsements().is_empty());
    assert_eq!(
        v3_adopted.endorsed_fingerprint(&n("/edu/ucla"), 1_500),
        None
    );
}

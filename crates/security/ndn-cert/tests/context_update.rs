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
    assert!(change.added.is_empty(), "{:?}", change.added);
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

//! What a revoked key signed before it was lost, by the context's list
//! (`docs/specs/trust-context.md` §3.3.15): the reader's cases.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use ndn_packet::encode::DataBuilder;
use ndn_packet::meta_info::ContentType;
use ndn_packet::{Data, Name, NameComponent, SignatureType};

use crate::cert_name::key_name_of;
use crate::cut_manifest::MAX_PACKET_SIZE;
use crate::safe_data::TrustPath;
use crate::signer::{Ed25519Signer, Signer};
use crate::stood::{
    self, AskedDigest, BuiltList, FETCHES_A_MINUTE, LEAF_DIGESTS, Listing, ShownDigest, StoodError,
    StoodLists, build,
};
use crate::trust_context::tlv;
use crate::{
    CertCache, CertFetcher, Certificate, FetchFn, FetchMiss, Keyring, RevocationCut,
    SignedTrustContext, TrustError, ValidationResult, Validator, chain_clear, public_key_digest,
};

const PHONE: &str = "/home/bob/member/phone/KEY/k1";
const CA: &str = "/home/bob/CA/KEY/ca";
const FILL: stood::Fill = stood::Fill::new([1; 32]);
const LOST: u64 = 1_790_000_000_000;

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

fn signer(key: &str, seed: u8) -> Ed25519Signer {
    Ed25519Signer::from_seed(&[seed; 32], n(key))
}

fn phone() -> Ed25519Signer {
    signer(PHONE, 72)
}

fn public(key: &Ed25519Signer) -> Bytes {
    Bytes::copy_from_slice(&key.public_key_bytes())
}

fn signed(name: Name, content: &[u8], by: &Ed25519Signer) -> Data {
    let wire = DataBuilder::new(name, content).sign_sync(
        SignatureType::SignatureEd25519,
        Some(by.key_name()),
        |region| by.sign_sync(region).unwrap(),
    );
    Data::decode(wire).unwrap()
}

/// The phone's thing `i`, as an app names it.
fn thing(i: usize) -> Data {
    let name = n("/home/bob/member/phone/notes").append(i.to_string());
    signed(name, b"a thing", &phone())
}

fn again(data: &Data) -> Data {
    Data::decode(data.raw().clone()).unwrap()
}

fn listing(by: &Ed25519Signer, things: &[Data]) -> Listing {
    Listing {
        key: by.key_name().clone(),
        sig_type: SignatureType::SignatureEd25519,
        public_key: public(by),
        lost_at: LOST,
        digests: things.iter().map(Data::implicit_digest).collect(),
    }
}

fn list_of(by: &Ed25519Signer, things: &[Data]) -> BuiltList {
    build(&n("/home/bob"), 2, vec![listing(by, things)], vec![], &FILL).unwrap()
}

/// `key` revoked with a cut that names `by`'s public key and admits nothing.
fn ended(ctx: SignedTrustContext, by: &Ed25519Signer) -> SignedTrustContext {
    let mut cut = RevocationCut::new(by.key_name().clone());
    cut.set_key_digest(public_key_digest(&public(by)));
    cut.set_lost_at(LOST);
    ctx.with_revocation(by.key_name().clone())
        .with_revocation_cut(cut)
}

fn cert(name: &str, key: &Ed25519Signer, issuer: &Ed25519Signer) -> Certificate {
    let wire = futures::executor::block_on(crate::encode_cert_data(
        &n(name),
        &key.public_key_bytes(),
        issuer,
        0,
        u64::MAX,
    ))
    .unwrap();
    Certificate::decode(&Data::decode(wire).unwrap()).unwrap()
}

/// Version `version` of `/home/bob`: its root, and the CA the root certified.
fn context(version: u64) -> SignedTrustContext {
    let root = signer("/home/bob/KEY/root", 70);
    let ctx = SignedTrustContext::hierarchical(n("/home/bob"))
        .with_ca_endpoint(n("/home/bob/CA"))
        .with_version(version);
    assert!(ctx.add_anchor(cert("/home/bob/KEY/root/self/v=1", &root, &root)));
    ctx
}

fn with_list(ctx: SignedTrustContext, list: &BuiltList) -> SignedTrustContext {
    let ctx = ctx.with_stood_before(Some(list.root.clone())).unwrap();
    // As it comes over the wire.
    SignedTrustContext::decode_content(&ctx.encode_content(), ctx.version()).unwrap()
}

/// The phone removed in version 2, with `list`.
fn removed(list: &BuiltList) -> SignedTrustContext {
    with_list(ended(context(2), &phone()), list)
}

/// A reader of `/home/bob` with a network that has `served`, and what it was
/// asked for.
struct Reader {
    v: Validator,
    served: Arc<Mutex<HashMap<Name, Bytes>>>,
    asked: Arc<AtomicUsize>,
}

fn full_name(wire: &Bytes) -> Name {
    let data = Data::decode(wire.clone()).unwrap();
    let digest = data.implicit_digest();
    data.name.as_ref().clone().append_implicit_digest(digest)
}

impl Reader {
    /// Holds the CA's certificate and the phone's, unless `bare`.
    fn new(ctx: SignedTrustContext, bare: bool) -> Self {
        let keyring = Arc::new(Keyring::new());
        keyring.adopt(Arc::new(ctx)).unwrap();
        let cache = Arc::new(CertCache::new());
        if !bare {
            let (root, ca) = (signer("/home/bob/KEY/root", 70), signer(CA, 71));
            cache.insert(cert("/home/bob/CA/KEY/ca/root/v=1", &ca, &root));
            let phone = phone();
            cache.insert(cert("/home/bob/member/phone/KEY/k1/CA/v=1", &phone, &ca));
        }
        let served: Arc<Mutex<HashMap<Name, Bytes>>> = Arc::default();
        let asked = Arc::new(AtomicUsize::new(0));
        let (net, count) = (Arc::clone(&served), Arc::clone(&asked));
        let fetch: FetchFn = Arc::new(move |name: Name| {
            count.fetch_add(1, Ordering::Relaxed);
            let found = net.lock().unwrap().get(&name).cloned();
            Box::pin(async move {
                found
                    .map(|w| Data::decode(w).unwrap())
                    .ok_or(FetchMiss::Absent)
            })
        });
        let fetcher = CertFetcher::new(Arc::clone(&cache), fetch, Duration::from_secs(1));
        Self {
            v: Validator::with_keyring(keyring, cache, Some(Arc::new(fetcher)), 5),
            served,
            asked,
        }
    }

    fn serve(self, list: &BuiltList) -> Self {
        for wire in &list.packets {
            let mut served = self.served.lock().unwrap();
            served.insert(full_name(wire), wire.clone());
        }
        self
    }

    /// Holds the whole of `list` already.
    fn hold(self, list: &BuiltList) -> Self {
        for wire in &list.packets {
            let data = Data::decode(wire.clone()).unwrap();
            self.v.cert_cache().stood().insert(&data).unwrap();
        }
        self
    }

    fn asked(&self) -> usize {
        self.asked.load(Ordering::Relaxed)
    }

    async fn judge(&self, data: &Data) -> ValidationResult {
        self.v.validate_durable(data).await
    }
}

fn stands(result: &ValidationResult) -> bool {
    matches!(result, ValidationResult::Valid(safe)
        if matches!(safe.trust_path(), TrustPath::StoodBefore { .. }))
}

fn revoked(result: &ValidationResult) -> bool {
    matches!(
        result,
        ValidationResult::Invalid(TrustError::Revoked { .. })
    )
}

/// sb1, for a reader who has nothing but the context: what is listed counts,
/// what isn't is revoked, and nobody asks for a certificate once the list is
/// here. The cache's own check says the same.
#[tokio::test]
async fn what_is_listed_counts_and_nothing_else() {
    let list = list_of(&phone(), &[thing(1), thing(2)]);
    let reader = Reader::new(removed(&list), false).serve(&list);
    let result = reader.judge(&thing(1)).await;
    assert!(stands(&result), "{result:?}");
    let ValidationResult::Valid(safe) = result else {
        unreachable!()
    };
    assert_eq!(safe.signer(), Some(&n(PHONE)));
    let digest = public_key_digest(&public(&phone()));
    assert_eq!(safe.signer_key_digest(), Some(digest));
    let asked = reader.asked();
    assert!(asked <= 3, "the index and a way down: {asked}");
    assert!(stands(&reader.judge(&thing(2)).await));
    assert!(revoked(&reader.judge(&thing(3)).await));
    assert_eq!(reader.asked(), asked, "it is all here");

    let ctx = reader.v.keyring().context_for(&n("/home/bob/x"));
    let certs = reader.v.cert_cache();
    assert!(chain_clear(&ctx, certs, &thing(1)));
    assert!(!chain_clear(&ctx, certs, &thing(3)));
    assert!(!chain_clear(&ctx, &CertCache::new(), &thing(1)));
}

/// sb4: the CA is gone with the lost computer, and no certificate is to be
/// had any more.
#[tokio::test]
async fn it_counts_though_its_ca_is_gone() {
    let list = list_of(&phone(), &[thing(1)]);
    let ctx = ended(context(2), &phone()).with_revocation(n(CA));
    for bare in [true, false] {
        let ctx = ended(context(2), &phone()).with_revocation(n(CA));
        let reader = Reader::new(with_list(ctx, &list), bare).serve(&list);
        assert!(stands(&reader.judge(&thing(1)).await), "bare: {bare}");
        assert!(!stands(&reader.judge(&thing(3)).await), "bare: {bare}");
    }
    let held = Reader::new(with_list(ctx, &list), true).hold(&list);
    assert!(stands(&held.judge(&thing(1)).await));
    assert_eq!(
        held.asked(),
        0,
        "with the list here no certificate is looked for"
    );
}

/// sb6, sb17: a list with the digest of something else than an app's Data,
/// or of what the schema forbids that key.
#[tokio::test]
async fn a_list_is_no_master_key() {
    let phone = phone();
    let kw = |s: &'static str| NameComponent::keyword(Bytes::from_static(s.as_bytes()));
    let own = n("/home/bob/member/phone");
    let wrong = [
        n("/home/bob/member/phone/KEY/k2/CA/v=1"),
        own.clone()
            .append_component(kw("log"))
            .append_sequence_num(1),
        own.clone().append_component(kw("enc")).append("x"),
        n("/home/bob")
            .append_component(kw("trust-context"))
            .append_version(9),
        own.clone()
            .append_component(kw("somebody-invents"))
            .append("x"),
        n("/home/bob/CA/x"),
        // Not this key's to sign.
        n("/home/bob/member/tablet/notes/1"),
        n("/home/alice/notes/1"),
        n("/localhost/nfd/x"),
    ];
    let mut things: Vec<Data> = (wrong.into_iter())
        .map(|name| signed(name, b"x", &phone))
        .collect();
    let key_packet = DataBuilder::new(own.clone().append("a-key"), b"x")
        .content_type(ContentType::Key)
        .sign_sync(
            SignatureType::SignatureEd25519,
            Some(phone.key_name()),
            |region| phone.sign_sync(region).unwrap(),
        );
    things.push(Data::decode(key_packet).unwrap());
    let list = list_of(&phone, &things);
    let reader = Reader::new(removed(&list), false).hold(&list);
    for data in &things {
        let result = reader.judge(data).await;
        assert!(
            !matches!(result, ValidationResult::Valid(_)),
            "{}",
            data.name
        );
        let live = reader.v.validate_chain(data).await;
        assert!(!matches!(live, ValidationResult::Valid(_)), "{}", data.name);
    }
    // A website's things and an app's under their own keywords do.
    for name in [kw("web"), kw("app")] {
        let data = signed(own.clone().append_component(name).append("x"), b"x", &phone);
        let list = list_of(&phone, std::slice::from_ref(&data));
        let reader = Reader::new(removed(&list), false).hold(&list);
        assert!(stands(&reader.judge(&data).await), "{}", data.name);
        assert!(!matches!(
            reader.v.validate_chain(&data).await,
            ValidationResult::Valid(_)
        ));
        let authentic = reader.v.authenticate_durable(&data).await.result;
        assert!(!stands(&authentic), "{authentic:?}");
    }
}

/// Real packets, as the apps made them, asked of a list that has them all:
/// each version counts, by the key that signed it, and no certificate.
#[test]
fn versions_made_by_apps_count() {
    let mut packets: Vec<Data> = Vec::new();
    for hex in include_str!("../tests/fixtures/app_packets.hex").split("\n\n") {
        let hex: String = hex.lines().filter(|l| !l.starts_with('#')).collect();
        let octets = (0..hex.len()).step_by(2);
        let octets = octets.map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap());
        let octets: Bytes = octets.collect();
        if !octets.is_empty() {
            packets.push(Data::decode(octets).unwrap());
        }
    }
    let certificates: Vec<Certificate> = (packets.iter())
        .filter_map(|d| Certificate::decode(d).ok())
        .collect();
    let mut counted = 0;
    for cert in &certificates {
        let key = key_name_of(&cert.name);
        // Its test keys are `<ns>/<device>/KEY/1`, with no role.
        let ns = Name::from_components(key.components()[..key.len() - 3].iter().cloned());
        let all = Listing {
            key: key.clone(),
            sig_type: SignatureType::SignatureEd25519,
            public_key: cert.public_key.clone(),
            lost_at: LOST,
            digests: packets.iter().map(Data::implicit_digest).collect(),
        };
        let list = build(&ns, 2, vec![all], vec![], &FILL).unwrap();
        let lists = StoodLists::default();
        for wire in &list.packets {
            lists.insert(&Data::decode(wire.clone()).unwrap()).unwrap();
        }
        let mut cut = RevocationCut::new(key.clone());
        cut.set_key_digest(public_key_digest(&cert.public_key));
        let ctx = SignedTrustContext::accept_all(ns)
            .with_revocation(key.clone())
            .with_revocation_cut(cut)
            .with_stood_before(Some(list.root))
            .unwrap();
        for data in &packets {
            let by = data.sig_info().and_then(|s| s.key_locator_name()).unwrap();
            let its = key_name_of(&by) == key && !data.name.has_prefix(&key);
            let counts = matches!(stood::ask(&ctx, &lists, data), stood::Stood::By(_));
            assert_eq!(counts, its, "{}", data.name);
            counted += usize::from(counts);
        }
    }
    assert_eq!((certificates.len(), counted), (2, 3));
}

/// J2a: a verdict that asks no list refuses what is listed as revoked, and
/// waits for no part of a list.
#[tokio::test]
async fn a_verdict_without_the_list_says_revoked() {
    let list = list_of(&phone(), &[thing(1)]);
    for held in [true, false] {
        let mut reader = Reader::new(removed(&list), false);
        if held {
            reader = reader.hold(&list);
        }
        let (result, missing) = reader.v.validate_durable_cached_unlisted(&thing(1)).await;
        assert!(revoked(&result), "{result:?}");
        assert_eq!(missing, None);
        let (result, missing) = reader.v.validate_durable_cached(&thing(1)).await;
        assert_eq!(stands(&result), held);
        assert_eq!(missing.is_some(), !held);
    }
}

/// sb7: another key under the same name, a changed octet, another signer.
#[tokio::test]
async fn a_listed_digest_vouches_for_its_own_key_alone() {
    let thief = signer(PHONE, 99);
    let forged = signed(n("/home/bob/member/phone/notes/9"), b"x", &thief);
    let tablet = signer("/home/bob/member/tablet/KEY/k1", 73);
    let other = signed(n("/home/bob/member/phone/notes/8"), b"x", &tablet);
    let list = list_of(&phone(), &[thing(1), again(&forged), again(&other)]);
    let reader = Reader::new(removed(&list), false).hold(&list);
    assert!(stands(&reader.judge(&thing(1)).await));
    let mut octets = thing(1).raw().to_vec();
    let at = octets.windows(7).position(|w| w == b"a thing").unwrap();
    octets[at] ^= 1;
    let changed = Data::decode(octets.into()).unwrap();
    for data in [&forged, &other, &changed] {
        let result = reader.judge(data).await;
        assert!(!matches!(result, ValidationResult::Valid(_)), "{result:?}");
    }
    // Listed under the key the cut doesn't name.
    let list = list_of(&thief, std::slice::from_ref(&forged));
    let reader = Reader::new(removed(&list), false).hold(&list);
    assert!(!stands(&reader.judge(&forged).await));
}

/// sb17: a list that names a key the context doesn't end, or ends without
/// saying which public key.
#[tokio::test]
async fn a_list_admits_only_a_key_the_context_ends_by_its_public_key() {
    let list = list_of(&phone(), &[thing(1)]);
    let living = Reader::new(with_list(context(2), &list), true).hold(&list);
    assert!(!matches!(
        living.judge(&thing(1)).await,
        ValidationResult::Valid(_)
    ));
    let bare = context(2).with_revocation(n(PHONE));
    let no_digest = context(2)
        .with_revocation(n(PHONE))
        .with_revocation_cut(RevocationCut::new(n(PHONE)));
    for ctx in [bare, no_digest] {
        let reader = Reader::new(with_list(ctx, &list), false).hold(&list);
        let result = reader.judge(&thing(1)).await;
        assert!(revoked(&result), "{result:?}");
    }
}

/// sb8, sb18: junk costs as many fetches as the list has parts, and no more
/// than so many a minute; with a bad signature none but the index.
#[tokio::test(start_paused = true)]
async fn junk_costs_few_fetches() {
    let phone = phone();
    let things: Vec<Data> = (0..40).map(thing).collect();
    // More than a minute's fetches.
    let mut many = listing(&phone, &things);
    many.digests
        .extend((0..190 * LEAF_DIGESTS).map(|i| public_key_digest(&i.to_be_bytes())));
    let list = build(&n("/home/bob"), 2, vec![many], vec![], &FILL).unwrap();
    let reader = Reader::new(removed(&list), false).serve(&list);
    let forger = signer(PHONE, 99);
    for i in 0..100 {
        let name = n("/home/bob/member/phone/junk").append(i.to_string());
        let result = reader.judge(&signed(name, b"x", &forger)).await;
        assert!(!matches!(result, ValidationResult::Valid(_)));
    }
    assert_eq!(reader.asked(), 1, "bad signatures: the index alone");

    let mut waits = 0;
    for i in 0..300 {
        let name = n("/home/bob/member/phone/junk").append(i.to_string());
        match reader.judge(&signed(name, b"x", &phone)).await {
            ValidationResult::Pending => waits += 1,
            other => assert!(revoked(&other), "{other:?}"),
        }
    }
    assert_eq!(reader.asked(), 1 + FETCHES_A_MINUTE as usize);
    assert!(waits > 0);
    for _ in 0..10 {
        tokio::time::advance(Duration::from_secs(61)).await;
        for t in &things {
            reader.judge(t).await;
        }
    }
    assert!(reader.asked() <= list.packets.len());
    for t in &things {
        assert!(stands(&reader.judge(t).await), "at last, all");
    }
}

/// sb9, sb16: what isn't here is waited for, never `revoked`; a living key
/// waits for nothing, and nothing is fetched where nothing may be.
#[tokio::test]
async fn a_part_kept_back_is_waited_for_and_stops_nobody_else() {
    let list = list_of(&phone(), &[thing(1)]);
    let tablet = signer("/home/bob/member/tablet/KEY/k1", 73);
    let living = signed(n("/home/bob/member/tablet/notes/1"), b"x", &tablet);
    for held in 0..list.packets.len() {
        let reader = Reader::new(removed(&list), false);
        let ca = signer(CA, 71);
        let of_tablet = cert("/home/bob/member/tablet/KEY/k1/CA/v=1", &tablet, &ca);
        reader.v.cert_cache().insert(of_tablet);
        for wire in &list.packets[..held] {
            let data = Data::decode(wire.clone()).unwrap();
            reader.v.cert_cache().stood().insert(&data).unwrap();
        }
        let (result, missing) = reader.v.validate_durable_cached(&thing(1)).await;
        assert!(matches!(result, ValidationResult::Pending), "{result:?}");
        let missing = missing.expect("it says what for");
        assert!(stood::is_part_of(&n("/home/bob"), &missing), "{missing}");
        assert!(!reader.v.can_resolve_durable(&missing));
        assert_eq!(reader.asked(), 0, "a judging that may not fetch");

        let result = reader.judge(&living).await;
        assert!(matches!(result, ValidationResult::Valid(_)), "{result:?}");
        assert_eq!(reader.asked(), 0, "a living key");

        assert!(matches!(
            reader.judge(&thing(1)).await,
            ValidationResult::Pending
        ));
        assert_eq!(reader.asked(), 1);
    }
}

/// sb19: a version that drops or changes a list makes the caches look
/// again; the first list doesn't, nor the same one carried on.
#[tokio::test]
async fn a_list_that_changes_moves_the_revocation_epoch() {
    let one = list_of(&phone(), &[thing(1)]);
    let two = list_of(&phone(), &[thing(1), thing(2)]);
    let version = |v: u64, list: Option<&BuiltList>| {
        let ctx = ended(context(v), &phone());
        let list = list.map(|l| l.root.clone());
        Arc::new(ctx.with_stood_before(list).unwrap())
    };
    let keyring = Keyring::new();
    keyring.adopt(version(2, None)).unwrap();
    let start = keyring.revocation_epoch();
    for (v, list, moves) in [
        (3, Some(&one), 0),
        (4, Some(&one), 0),
        (5, Some(&two), 1),
        (6, None, 2),
        (7, Some(&two), 2),
    ] {
        keyring.adopt_update(version(v, list)).unwrap();
        assert_eq!(keyring.revocation_epoch() - start, moves, "version {v}");
    }
}

/// The field: at most once, a list packet of this namespace or nothing, and
/// carried on by whoever makes the next version from this one.
#[test]
fn the_field_names_a_packet_of_this_namespace_or_is_lost() {
    let list = list_of(&phone(), &[thing(1)]);
    let ctx = removed(&list);
    assert_eq!(ctx.stood_before(), Some(&list.root));
    let field = |name: &Name, times: usize| {
        let plain = ended(context(2), &phone()).encode_content();
        let mut w = ndn_tlv::TlvWriter::new();
        for _ in 0..times {
            w.write_tlv(tlv::STOOD_BEFORE, &name.encode_to_tlv());
        }
        let (_, tn) = ndn_tlv::read_varu64(&plain).unwrap();
        let (_, ln) = ndn_tlv::read_varu64(&plain[tn..]).unwrap();
        let value = [&plain[tn + ln..], &w.finish()].concat();
        let mut w = ndn_tlv::TlvWriter::new();
        w.write_tlv(tlv::TRUST_CONTEXT, &value);
        SignedTrustContext::decode_content(&w.finish(), 2)
    };
    let kept = field(&list.root, 1).unwrap();
    assert_eq!(kept.stood_before(), Some(&list.root));
    assert!(field(&list.root, 2).is_err());
    let elsewhere = build(
        &n("/home/eve"),
        2,
        vec![listing(&phone(), &[])],
        vec![],
        &FILL,
    )
    .unwrap();
    for name in [n("/home/bob/x"), elsewhere.root.clone()] {
        assert_eq!(field(&name, 1).unwrap().stood_before(), None);
        assert!(context(2).with_stood_before(Some(name)).is_err());
    }
}

/// A list of many keys: its index in several packets, what an earlier
/// version made carried on, and every packet small enough.
#[test]
fn a_list_of_many_keys_is_made_and_read() {
    let ns = n("/home/bob");
    let earlier = list_of(&phone(), &[thing(1)]);
    let held = StoodLists::default();
    let put = |list: &BuiltList| {
        for wire in &list.packets {
            assert!(wire.len() <= MAX_PACKET_SIZE);
            held.insert(&Data::decode(wire.clone()).unwrap()).unwrap();
        }
    };
    assert_eq!(held.missing(&ns, &earlier.root), vec![earlier.root.clone()]);
    assert_eq!(held.keys(&ns, &earlier.root), None);
    put(&earlier);
    assert!(held.missing(&ns, &earlier.root).is_empty());
    let carried = held.keys(&ns, &earlier.root).unwrap();
    let new: Vec<Listing> = (0..200)
        .map(|i| {
            let key = signer(&format!("/home/bob/member/d{i}/KEY/k"), i as u8);
            listing(&key, &[thing(i)])
        })
        .collect();
    let list = build(&ns, 3, new, carried.clone(), &FILL).unwrap();
    put(&list);
    assert!(held.missing(&ns, &list.root).is_empty());
    let keys = held.keys(&ns, &list.root).unwrap();
    assert_eq!(keys.len(), 201);
    let phone = keys.iter().find(|k| k.key == n(PHONE)).unwrap();
    assert_eq!(phone, &carried[0], "its tree stands");
}

/// sb24 and M9: the bounds, and that the size tells little.
#[test]
fn the_bounds_and_the_filling() {
    let ns = n("/home/bob");
    let many = |keys: usize| -> Vec<Listing> {
        (0..keys)
            .map(|i| Listing {
                key: n("/home/bob/a/KEY").append(i.to_string()),
                ..listing(&phone(), &[])
            })
            .collect()
    };
    assert!(matches!(
        build(&ns, 2, many(stood::MAX_KEYS + 1), vec![], &FILL),
        Err(StoodError::TooMany { .. })
    ));
    let twice = vec![listing(&phone(), &[]), listing(&phone(), &[])];
    assert!(matches!(
        build(&ns, 2, twice, vec![], &FILL),
        Err(StoodError::Malformed(_))
    ));
    let packets = |n: usize| {
        let mut one = listing(&phone(), &[]);
        one.digests = (0..n as u64)
            .map(|i| crate::public_key_digest(&i.to_be_bytes()))
            .collect();
        build(&ns, 2, vec![one], vec![], &FILL)
            .unwrap()
            .packets
            .len()
    };
    assert_eq!(packets(0), packets(LEAF_DIGESTS));
    assert_eq!(packets(2 * LEAF_DIGESTS + 1), packets(4 * LEAF_DIGESTS));
    assert_eq!(packets(65 * LEAF_DIGESTS), packets(128 * LEAF_DIGESTS));
    assert_ne!(packets(1), packets(LEAF_DIGESTS + 1));
}

/// Whoever signs a context can't make a reader look for more than a list may
/// have: a child named again and again is one, and an index that counts more
/// lists nothing.
#[tokio::test]
async fn a_list_without_end_ends() {
    let ns = n("/home/bob");
    let base = stood::stood_prefix(&ns).append_version(2);
    let element = |t: u64, value: &[u8]| {
        let mut w = ndn_tlv::TlvWriter::new();
        w.write_tlv(t, value);
        w.finish()
    };
    let packet = |segment: u64, content: &[u8]| {
        let name = base.clone().append_segment(segment);
        let wire = DataBuilder::new(name, content).sign_digest_sha256();
        Data::decode(wire).unwrap()
    };
    // Every level names one child, a hundred times.
    let mut child = [9u8; 32];
    let mut packets = Vec::new();
    for segment in 1..=3u32 {
        let entries: Vec<u8> = (0..100u8)
            .flat_map(|i| [&[i; 32][..], &(segment - 1).to_be_bytes(), &child].concat())
            .collect();
        let data = packet(segment.into(), &element(tlv::STOOD_CHILDREN, &entries));
        child = data.implicit_digest();
        packets.push(data);
    }
    let index = |count: u32| {
        let mut value = n(PHONE).encode_to_tlv().to_vec();
        value.extend_from_slice(&element(0x1B, &[5]));
        value.extend_from_slice(&element(0x15, &public(&phone())));
        value.extend_from_slice(&LOST.to_be_bytes());
        value.extend_from_slice(&count.to_be_bytes());
        value.extend_from_slice(&2u64.to_be_bytes());
        value.extend_from_slice(&3u32.to_be_bytes());
        value.extend_from_slice(&child);
        packet(0, &element(tlv::STOOD_KEY, &value))
    };
    let held = StoodLists::default();
    for data in &packets {
        held.insert(data).unwrap();
    }
    let good = held.insert(&index(1 << 20)).unwrap();
    assert_eq!(held.missing(&ns, &good).len(), 1);
    assert_eq!(held.keys(&ns, &good).unwrap().len(), 1);
    let too_many = held.insert(&index((1 << 20) + 1)).unwrap();
    assert!(held.missing(&ns, &too_many).is_empty());
    assert!(held.keys(&ns, &too_many).unwrap().is_empty());
}

/// A walk that threw a certificate away says so of that certificate, not of
/// the part of the list its verdict waits for then.
#[tokio::test]
async fn a_refused_certificate_is_not_the_missing_part() {
    let list = list_of(&phone(), &[thing(1)]);
    let reader = Reader::new(removed(&list), true);
    let (root, ca) = (signer("/home/bob/KEY/root", 70), signer(CA, 71));
    let certs = reader.v.cert_cache();
    certs.insert(cert("/home/bob/CA/KEY/ca/root/v=1", &ca, &root));
    let forged = signer(PHONE, 99);
    certs.insert_unverified(cert("/home/bob/member/phone/KEY/k1/CA/v=1", &forged, &ca));
    let (result, missing, refused) = reader.v.validate_durable_cached_told(&thing(1)).await;
    assert!(matches!(result, ValidationResult::Pending), "{result:?}");
    assert!(stood::is_stood_part(&missing.unwrap()));
    assert!(!refused);
}

/// Two public keys under one name: the one the cut names counts.
#[tokio::test]
async fn of_two_keys_of_one_name_the_cuts_counts() {
    let (first, second) = (phone(), signer(PHONE, 99));
    let old = signed(n("/home/bob/member/phone/notes/9"), b"x", &second);
    let ns = n("/home/bob");
    let both = vec![
        listing(&first, &[thing(1)]),
        listing(&second, std::slice::from_ref(&old)),
    ];
    let list = build(&ns, 2, both, vec![], &FILL).unwrap();
    let reader = Reader::new(removed(&list), false).hold(&list);
    assert!(stands(&reader.judge(&thing(1)).await));
    assert!(!stands(&reader.judge(&old).await));
}

/// J7: a reader with the context alone judges by the packets it is shown, and
/// by no others; what isn't held is named, never "not listed".
#[tokio::test]
async fn what_is_shown_is_enough_for_another_reader() {
    let things: Vec<Data> = (0..600).map(thing).collect();
    let list = list_of(&phone(), &things[..599]);
    let ctx = removed(&list);
    let here = StoodLists::default();
    let key = phone().key_name().clone();
    let public_key = public_key_digest(&public(&phone()));
    let one = |data: &Data| AskedDigest {
        key: key.clone(),
        public_key,
        digest: data.implicit_digest(),
    };
    let mut living = one(&things[3]);
    living.key = n("/home/bob/member/tablet/KEY/t");
    let nothing = here.shown(&ctx, &[one(&things[3]), living]);
    let root = ctx.stood_before().unwrap().clone();
    let missing = ShownDigest::Missing(root.clone());
    let index_says = ShownDigest::NotListed(vec![]);
    assert_eq!(nothing.answers, [missing, index_says.clone()]);
    assert!(nothing.index.is_empty());
    for wire in &list.packets {
        here.insert(&Data::decode(wire.clone()).unwrap()).unwrap();
    }
    let asked = [one(&things[3]), one(&things[599])];
    let shown = here.shown(&ctx, &asked);
    assert_eq!(shown.index[0].name, root);
    let [ShownDigest::Listed(parts), ShownDigest::NotListed(lacking)] = &shown.answers[..] else {
        panic!("{:?}", shown.answers);
    };
    assert!(parts.len() < list.packets.len() - shown.index.len());

    let there = Reader::new(removed(&list), true);
    for packet in shown.index.iter().chain(parts) {
        assert_eq!(full_name(&packet.wire), packet.name);
        let data = Data::decode(packet.wire.clone()).unwrap();
        there.v.cert_cache().stood().insert(&data).unwrap();
    }
    assert!(stands(&there.judge(&things[3]).await));
    // Nor is more needed to see that one isn't listed.
    let there = StoodLists::default();
    for packet in shown.index.iter().chain(lacking) {
        assert_eq!(full_name(&packet.wire), packet.name);
        there
            .insert(&Data::decode(packet.wire.clone()).unwrap())
            .unwrap();
    }
    assert_eq!(there.shown(&ctx, &asked[1..]).answers, shown.answers[1..]);

    // A key that isn't ended by the listed public key is listed for nobody.
    let (mut another, mut thiefs) = (one(&things[3]), one(&things[3]));
    another.key = n("/home/bob/member/tablet/KEY/t");
    thiefs.public_key = [9; 32];
    let answers = here.shown(&ctx, &[another, thiefs]).answers;
    assert_eq!(answers, [index_says.clone(), index_says.clone()]);
    let living = with_list(context(9), &list);
    let answers = here.shown(&living, &asked[..1]).answers;
    assert_eq!(answers, [index_says]);
    // A leaf that isn't here is named.
    let less = StoodLists::default();
    let leaf = &parts.last().unwrap().name;
    for wire in list.packets.iter().filter(|w| full_name(w) != *leaf) {
        less.insert(&Data::decode(wire.clone()).unwrap()).unwrap();
    }
    let answers = less.shown(&ctx, &asked[..1]).answers;
    assert_eq!(answers, [ShownDigest::Missing(leaf.clone())]);
}

/// Looking for digests somebody made up uses up nobody's fetches; what the
/// caller lets be fetched is.
#[tokio::test(start_paused = true)]
async fn looking_fetches_nothing() {
    let phone = phone();
    let mut many = listing(&phone, &[thing(1)]);
    let filling = (0..190 * LEAF_DIGESTS).map(|i| public_key_digest(&i.to_be_bytes()));
    many.digests.extend(filling);
    let list = build(&n("/home/bob"), 2, vec![many], vec![], &FILL).unwrap();
    let ctx = removed(&list);
    let reader = Reader::new(removed(&list), false).serve(&list);
    let lists = reader.v.cert_cache().stood();
    // All but the leaves is held.
    let key = {
        let whole = StoodLists::default();
        for wire in &list.packets {
            whole.insert(&Data::decode(wire.clone()).unwrap()).unwrap();
        }
        let asked = AskedDigest {
            key: phone.key_name().clone(),
            public_key: public_key_digest(&public(&phone)),
            digest: thing(1).implicit_digest(),
        };
        let shown = whole.shown(&ctx, std::slice::from_ref(&asked));
        let ShownDigest::Listed(parts) = &shown.answers[0] else {
            panic!("{:?}", shown.answers[0]);
        };
        for packet in shown.index.iter().chain(&parts[..parts.len() - 1]) {
            let data = Data::decode(packet.wire.clone()).unwrap();
            lists.insert(&data).unwrap();
        }
        asked
    };
    let made_up: Vec<AskedDigest> = (0..5_000u32)
        .map(|i| AskedDigest {
            digest: public_key_digest(&[&i.to_be_bytes()[..], b"made up"].concat()),
            ..key.clone()
        })
        .collect();
    let answers = lists.shown(&ctx, &made_up).answers;
    let missing: Vec<&Name> = (answers.iter())
        .filter_map(|a| match a {
            ShownDigest::Missing(name) => Some(name),
            _ => None,
        })
        .collect();
    assert!(missing.len() > FETCHES_A_MINUTE as usize);
    assert!(missing.iter().all(|name| !lists.may_fetch(name)));
    lists.fetch_for(&key, missing[0]);
    assert!(lists.may_fetch(missing[0]));
    assert!(
        stands(&reader.judge(&thing(1)).await),
        "its part is fetched"
    );
}

/// A packet that breaks a rule lists nothing, whoever signed the context.
#[tokio::test]
async fn a_malformed_packet_lists_nothing() {
    let base = stood::stood_prefix(&n("/home/bob")).append_version(2);
    let made = |content: &[u8]| {
        let wire = DataBuilder::new(base.clone().append_segment(0), content).sign_digest_sha256();
        BuiltList {
            root: full_name(&wire),
            packets: vec![wire],
        }
    };
    let good = list_of(&phone(), &[thing(1)]);
    let index = Data::decode(good.packets[0].clone()).unwrap();
    let index = index.content().unwrap().clone();
    let cases: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0xFD],
        index[..index.len() - 1].to_vec(),
        [&index[..], &index[..]].concat(),
        [&index[..], &[0x81, 0x01, 0x00]].concat(),
        // A leaf where an index belongs.
        [&[0xFD, 0x08, 0x7A, 32], &[7u8; 32][..]].concat(),
    ];
    for content in cases {
        let list = made(&content);
        let reader = Reader::new(removed(&list), false);
        let data = Data::decode(list.packets[0].clone()).unwrap();
        let _ = reader.v.cert_cache().stood().insert(&data);
        let result = reader.judge(&thing(1)).await;
        assert!(revoked(&result), "{result:?} by {content:02x?}");
    }
}

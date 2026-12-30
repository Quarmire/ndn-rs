//! Suspect marks and the first-verified record (SHAPES-DATA-CORE §13.1c, v1–v16).

use std::cell::Cell;
use std::sync::Arc;

use bytes::Bytes;
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::{Data, Interest, Name, SignatureType};
use ndn_refusal::{NextStep, Refused};

use crate::suspect::Caps;
use crate::{
    CertCache, Certificate, Ed25519Signer, FirstVerified, InterestValidationOutcome, Keyring,
    MarkEntry, MemorySuspectStore, RecordBound, RevocationCut, SignedTrustContext, Signer, Stored,
    SuspectMarks, TrustError, ValidationResult, Validator,
};

thread_local! {
    static NOW: Cell<u64> = const { Cell::new(1_000) };
}

fn clock() -> u64 {
    NOW.with(Cell::get)
}

fn set_now(ms: u64) {
    NOW.with(|c| c.set(ms));
}

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

struct Key {
    name: Name,
    signer: Ed25519Signer,
}

impl Key {
    fn new(name: &str, seed: u8) -> Self {
        let name = n(name);
        let signer = Ed25519Signer::from_seed(&[seed; 32], name.clone());
        Self { name, signer }
    }

    fn pk(&self) -> Bytes {
        Bytes::copy_from_slice(&self.signer.public_key_bytes())
    }

    fn digest(&self) -> [u8; 32] {
        crate::public_key_digest(&self.pk())
    }

    fn anchor(&self) -> Certificate {
        Certificate {
            name: Arc::new(self.name.clone()),
            public_key: self.pk(),
            valid_from: 0,
            valid_until: u64::MAX,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: SignatureType::SignatureEd25519,
        }
    }

    /// Data `name` with `content`, its KeyLocator `locator`.
    fn data_as(&self, name: &str, content: &[u8], locator: &Name) -> Data {
        let wire = DataBuilder::new(n(name), content).sign_sync(
            SignatureType::SignatureEd25519,
            Some(locator),
            |region| self.signer.sign_sync(region).unwrap(),
        );
        Data::decode(wire).unwrap()
    }

    fn data(&self, name: &str, content: &[u8]) -> Data {
        self.data_as(name, content, &self.name)
    }

    /// Data `name` whose KeyLocator is this key's digest.
    fn data_by_digest(&self, name: &str) -> Data {
        use ndn_tlv::TlvWriter;
        let name_tlv = n(name).encode_to_tlv();
        let mut w = TlvWriter::new();
        w.write_nested(0x16, |w| {
            w.write_tlv(0x1b, &[5u8]);
            w.write_nested(0x1c, |w| {
                w.write_tlv(0x1d, &self.digest());
            });
        });
        let sinfo = w.finish();
        let region: Vec<u8> = name_tlv.iter().chain(sinfo.iter()).copied().collect();
        let sig = self.signer.sign_sync(&region).unwrap();
        let mut w = TlvWriter::new();
        w.write_tlv(0x17, &sig);
        let sval = w.finish();
        let inner: Vec<u8> = region.iter().chain(sval.iter()).copied().collect();
        let mut w = TlvWriter::new();
        w.write_tlv(0x06, &inner);
        Data::decode(w.finish()).unwrap()
    }

    fn cert_name(&self) -> Name {
        self.name.clone().append("NA").append_version(1)
    }

    /// This key's certificate, issued by `issuer`.
    fn certified_by(&self, issuer: &Key) -> Certificate {
        let wire = DataBuilder::new(self.cert_name(), &self.signer.public_key_bytes())
            .content_type(ndn_packet::meta_info::ContentType::Key)
            .sign_sync(
                SignatureType::SignatureEd25519,
                Some(&issuer.name),
                |region| issuer.signer.sign_sync(region).unwrap(),
            );
        Certificate::decode(&Data::decode(wire).unwrap()).unwrap()
    }

    async fn interest(&self, name: &str) -> Interest {
        let wire = InterestBuilder::new(n(name))
            .sign_fallible(
                self.signer.sig_type(),
                Some(&self.name),
                |region: &[u8]| {
                    let region = Bytes::copy_from_slice(region);
                    async move { self.signer.sign(&region).await.map_err(|_| ()) }
                },
            )
            .await
            .unwrap();
        Interest::decode(wire).unwrap()
    }
}

const A: &str = "/home/bob/member/d/a";
const B: &str = "/home/bob/member/d/b";
const C: &str = "/home/bob/member/d/c";

fn context(root: &Key, version: u64) -> SignedTrustContext {
    let ctx = SignedTrustContext::hierarchical(n("/home/bob"))
        .with_ca_endpoint(n("/home/bob/CA"))
        .with_version(version);
    assert!(ctx.add_anchor(root.anchor()));
    ctx
}

/// Bob's node: `/home/bob` anchored at `root`, the device key `dev`
/// certified by the root, a validator with marks over `store`.
struct World {
    root: Key,
    dev: Key,
    keyring: Arc<Keyring>,
    certs: Arc<CertCache>,
    v: Validator,
    store: Arc<MemorySuspectStore>,
    marks: Arc<SuspectMarks>,
}

impl World {
    fn new() -> Self {
        Self::with(Stored::default(), vec![n("/home/bob")], Caps::DEFAULT)
    }

    fn with(stored: Stored, watched: Vec<Name>, caps: Caps) -> Self {
        set_now(1_000);
        let root = Key::new("/home/bob/KEY/0", 10);
        let dev = Key::new("/home/bob/member/d/KEY/4", 12);
        let keyring = Arc::new(Keyring::new());
        keyring.adopt(Arc::new(context(&root, 1))).unwrap();
        let certs = Arc::new(CertCache::new());
        certs.insert(dev.certified_by(&root));
        let v = Validator::with_keyring(Arc::clone(&keyring), Arc::clone(&certs), None, 5);
        let store = Arc::new(MemorySuspectStore::with(stored));
        let marks = SuspectMarks::open_with_caps(
            Arc::clone(&store) as Arc<dyn crate::SuspectStore>,
            watched,
            clock,
            caps,
        )
        .unwrap();
        v.attach_suspect_marks(Arc::clone(&marks)).unwrap();
        Self {
            root,
            dev,
            keyring,
            certs,
            v,
            store,
            marks,
        }
    }
}

fn valid(r: &ValidationResult) -> bool {
    matches!(r, ValidationResult::Valid(_))
}

fn suspected(r: &ValidationResult) -> bool {
    matches!(r, ValidationResult::Invalid(TrustError::Suspected { .. }))
}

fn verdict(r: &ValidationResult) -> String {
    match r {
        ValidationResult::Valid(_) => "valid".into(),
        ValidationResult::Invalid(e) => e.to_string(),
        ValidationResult::Pending => "pending".into(),
    }
}

fn reason(r: &Refused) -> (NextStep, u8) {
    (r.next(), r.reason.n())
}

fn record_of(key: &Key, data: &Data, at_ms: u64, seq: u64) -> FirstVerified {
    FirstVerified {
        name: data.name.as_ref().clone(),
        implicit_digest: data.implicit_digest(),
        signed_digest: crate::signed_region_digest(data),
        key_digest: key.digest(),
        at_ms,
        seq,
    }
}

#[tokio::test]
async fn v1_a_marked_key_keeps_what_was_first_verified_before_the_mark() {
    let w = World::new();
    let a = w.dev.data(A, b"a");
    let first = w.v.validate_chain(&a).await;
    assert!(valid(&first), "{}", verdict(&first));
    let ValidationResult::Valid(safe) = first else {
        unreachable!()
    };
    assert_eq!(safe.signer(), Some(&w.dev.name));
    set_now(2_000);
    w.v.suspect(&w.dev.name, 2_000).unwrap();
    let again = w.v.validate_chain(&a).await;
    assert!(valid(&again), "A again: {}", verdict(&again));
    let b = w.v.validate_chain(&w.dev.data(B, b"b")).await;
    assert!(suspected(&b), "B after the mark: {}", verdict(&b));
    assert!(verdict(&b).contains("unsuspect"), "says what to do");
}

#[tokio::test]
async fn v2_another_packet_at_a_recorded_name_is_refused() {
    let w = World::new();
    assert!(valid(&w.v.validate_chain(&w.dev.data(A, b"a")).await));
    set_now(2_000);
    w.v.suspect(&w.dev.name, 2_000).unwrap();
    let other = w.v.validate_chain(&w.dev.data(A, b"other")).await;
    assert!(suspected(&other), "{}", verdict(&other));
}

#[tokio::test]
async fn v3_a_record_at_or_after_the_mark_does_not_excuse() {
    let w = World::new();
    let a = w.dev.data(A, b"a");
    assert!(valid(&w.v.validate_chain(&a).await));
    w.v.suspect(&w.dev.name, 1_000).unwrap();
    assert!(
        suspected(&w.v.validate_chain(&a).await),
        "at_ms == since is not before the mark"
    );

    // A record after the mark (by seq) with a clock set back.
    let dev = Key::new("/home/bob/member/d/KEY/4", 12);
    let c = dev.data(C, b"c");
    let a2 = dev.data(A, b"a");
    let stored = Stored {
        marks: vec![MarkEntry {
            key: dev.name.clone(),
            since_ms: 2_000,
            seq: 5,
            public_keys: vec![dev.digest()],
        }],
        records: vec![
            (dev.name.clone(), record_of(&dev, &a2, 400, 3)),
            (dev.name.clone(), record_of(&dev, &c, 500, 9)),
        ],
    };
    let w = World::with(stored, vec![n("/home/bob")], Caps::DEFAULT);
    set_now(3_000);
    assert!(
        valid(&w.v.validate_chain(&a2).await),
        "before by seq and time"
    );
    let r = w.v.validate_chain(&c).await;
    assert!(suspected(&r), "recorded after the mark: {}", verdict(&r));
}

#[tokio::test]
async fn v4_unsuspect_lifts_the_refusal() {
    let w = World::new();
    w.v.suspect(&w.dev.name, 1_000).unwrap();
    let b = w.dev.data(B, b"b");
    assert!(suspected(&w.v.validate_chain(&b).await));
    assert!(w.marks.unsuspect(&w.dev.name).unwrap());
    assert!(valid(&w.v.validate_chain(&b).await));
    assert_eq!(w.marks.suspected(&w.dev.name), None);
    assert!(!w.marks.unsuspect(&w.dev.name).unwrap());
}

#[tokio::test]
async fn v5_a_revocation_in_the_judging_context_decides_alone() {
    const IN_CUT: &str = "/home/bob/member/d/notes/seq=2";
    const OUT_OF_CUT: &str = "/home/bob/member/d/notes/seq=5";
    let marked = World::new();
    let plain = World::new();
    marked.v.suspect(&marked.dev.name, 1_000).unwrap();
    for w in [&marked, &plain] {
        let mut cut = RevocationCut::new(w.dev.name.clone());
        cut.add_run(&n("/home/bob/member/d/notes"), 1, 3);
        let ctx = context(&w.root, 2)
            .with_revocation(w.dev.name.clone())
            .with_revocation_cut(cut);
        w.keyring.adopt_update(Arc::new(ctx)).unwrap();
    }
    for name in [IN_CUT, OUT_OF_CUT] {
        let with = marked
            .v
            .validate_durable(&marked.dev.data(name, b"n"))
            .await;
        let without = plain.v.validate_durable(&plain.dev.data(name, b"n")).await;
        assert_eq!(verdict(&with), verdict(&without), "{name}");
    }
    assert!(valid(
        &marked
            .v
            .validate_durable(&marked.dev.data(IN_CUT, b"n"))
            .await
    ));
}

#[tokio::test]
async fn v6_cut_candidates_list_what_was_first_verified_before_the_bound() {
    let w = World::new();
    let a = w.dev.data(A, b"a");
    let b = w.dev.data(B, b"b");
    assert!(valid(&w.v.validate_chain(&b).await));
    assert!(valid(&w.v.validate_chain(&a).await));
    set_now(3_000);
    let c = w.dev.data(C, b"c");
    assert!(valid(&w.v.validate_chain(&c).await));
    w.v.suspect(&w.dev.name, 2_000).unwrap();

    let full = |d: &Data| {
        d.name
            .as_ref()
            .clone()
            .append_implicit_digest(d.implicit_digest())
    };
    let names = |b: RecordBound| -> Vec<Name> {
        w.marks
            .cut_candidates(&w.dev.name, b)
            .unwrap()
            .into_iter()
            .map(|c| c.full_name)
            .collect()
    };
    assert_eq!(names(RecordBound::default()), vec![full(&a), full(&b)]);
    let all = w
        .marks
        .cut_candidates(&w.dev.cert_name(), RecordBound::default())
        .unwrap();
    assert!(all.iter().all(|c| c.key_digest == w.dev.digest()));
    assert_eq!(
        names(RecordBound {
            held_before_ms: Some(4_000)
        }),
        vec![full(&a), full(&b), full(&c)]
    );
    assert_eq!(
        names(RecordBound {
            held_before_ms: Some(500)
        }),
        Vec::<Name>::new()
    );
    let other = n("/home/bob/member/x/KEY/1");
    assert_eq!(
        reason(
            &w.marks
                .cut_candidates(&other, RecordBound::default())
                .unwrap_err()
        ),
        (NextStep::FixRequest, 2)
    );

    let mut twin = record_of(&w.dev, &a, 100, 1);
    twin.key_digest = [9; 32];
    let stored = Stored {
        marks: vec![],
        records: vec![
            (w.dev.name.clone(), twin),
            (w.dev.name.clone(), record_of(&w.dev, &b, 100, 2)),
        ],
    };
    let two = World::with(stored, vec![n("/home/bob")], Caps::DEFAULT);
    let bound = RecordBound {
        held_before_ms: Some(1_000),
    };
    assert_eq!(
        reason(&two.marks.cut_candidates(&two.dev.name, bound).unwrap_err()),
        (NextStep::FixRequest, 7)
    );
}

#[tokio::test]
async fn v7_past_the_per_key_cap_nothing_new_is_recorded() {
    let caps = Caps {
        per_key: 2,
        ..Caps::DEFAULT
    };
    let w = World::with(Stored::default(), vec![n("/home/bob")], caps);
    let (a, b, c) = (
        w.dev.data(A, b"a"),
        w.dev.data(B, b"b"),
        w.dev.data(C, b"c"),
    );
    for d in [&a, &b, &c] {
        assert!(valid(&w.v.validate_chain(d).await));
    }
    assert!(w.marks.record_full());
    set_now(2_000);
    w.v.suspect(&w.dev.name, 2_000).unwrap();
    assert!(valid(&w.v.validate_chain(&a).await), "the oldest are kept");
    assert!(suspected(&w.v.validate_chain(&c).await));
}

#[tokio::test]
async fn v8_an_unwatched_key_is_not_recorded() {
    let w = World::with(Stored::default(), vec![n("/elsewhere")], Caps::DEFAULT);
    let a = w.dev.data(A, b"a");
    assert!(valid(&w.v.validate_chain(&a).await));
    let bound = RecordBound {
        held_before_ms: Some(u64::MAX),
    };
    assert!(
        w.marks
            .cut_candidates(&w.dev.name, bound)
            .unwrap()
            .is_empty()
    );
    assert!(w.store.stored().records.is_empty());
    set_now(2_000);
    w.v.suspect(&w.dev.name, 2_000).unwrap();
    assert!(suspected(&w.v.validate_chain(&a).await));
}

#[tokio::test]
async fn v9_a_failing_store_still_marks_for_this_run() {
    let w = World::new();
    w.store.set_failing(true);
    let refused = w.v.suspect(&w.dev.name, 1_000).unwrap_err();
    assert_eq!(reason(&refused), (NextStep::FixLocal, 3));
    assert!(refused.why.contains("this run"));
    assert!(suspected(&w.v.validate_chain(&w.dev.data(B, b"b")).await));
}

#[tokio::test]
async fn v10_every_data_entry_point_is_gated_but_a_scoped_view() {
    let w = World::new();
    w.v.suspect(&w.dev.name, 1_000).unwrap();
    let b = w.dev.data(B, b"b");
    assert!(suspected(&w.v.validate(&b).await), "validate");
    assert!(suspected(&w.v.validate_chain(&b).await), "validate_chain");
    assert!(
        suspected(&w.v.validate_chain_cached(&b).await.0),
        "validate_chain_cached"
    );
    assert!(
        suspected(&w.v.validate_durable(&b).await),
        "validate_durable"
    );
    assert!(
        suspected(&w.v.validate_durable_cached(&b).await.0),
        "validate_durable_cached"
    );
    let view = w.v.scoped_view(&scoped().await);
    assert!(view.suspect_marks().is_none());
    let r = view.validate_chain(&b).await;
    assert!(valid(&r), "a scoped view carries no marks: {}", verdict(&r));
}

/// Some person's namespace adopted for one scope at its genesis.
async fn scoped() -> crate::ScopedContext {
    use crate::SecurityManager;
    use crate::self_certifying::{Genesis, self_certifying_name};
    let mgr = SecurityManager::new();
    let secret = [7u8; 32];
    let pk = Ed25519Signer::from_seed(&secret, Name::root()).public_key_bytes();
    let ns = self_certifying_name(&pk);
    let root = ns.clone().append("KEY").append("root");
    mgr.generate_ed25519_from_seed(root.clone(), &secret)
        .unwrap();
    let anchor = mgr
        .issue_self_signed(&root, Bytes::copy_from_slice(&pk), u64::MAX)
        .unwrap();
    let ctx = SignedTrustContext::hierarchical(ns).with_version(1);
    ctx.add_anchor(anchor);
    let signer = mgr.get_signer_sync(&root).unwrap();
    let data = ctx.sign_into_data_async(signer.as_ref()).await.unwrap();
    let g = Genesis::open_received(&data).await.unwrap();
    let v1 = Arc::clone(g.context());
    crate::ScopedContext::new(g, v1).unwrap()
}

#[tokio::test]
async fn v11_no_marks_attached_changes_nothing() {
    set_now(1_000);
    let root = Key::new("/home/bob/KEY/0", 10);
    let dev = Key::new("/home/bob/member/d/KEY/4", 12);
    let keyring = Arc::new(Keyring::new());
    keyring.adopt(Arc::new(context(&root, 1))).unwrap();
    let certs = Arc::new(CertCache::new());
    certs.insert(dev.certified_by(&root));
    let v = Validator::with_keyring(keyring, certs, None, 5);
    let e0 = v.trust_epoch();
    assert!(valid(&v.validate_chain(&dev.data(A, b"a")).await));
    let forger = Key::new("/home/bob/member/d/KEY/4", 99);
    let forged = forger.data(B, b"b");
    assert!(matches!(
        v.validate_chain(&forged).await,
        ValidationResult::Invalid(TrustError::InvalidSignature)
    ));
    assert_eq!(v.counters(), (1, 1));
    assert_eq!(v.trust_epoch(), e0);
    assert!(v.suspect(&dev.name, 1_000).is_err(), "nothing to mark with");
}

#[tokio::test]
async fn v12_a_key_certified_by_a_marked_key_is_refused() {
    let w = World::new();
    let mid = Key::new("/home/bob/KEY/m", 20);
    let leaf = Key::new("/home/bob/member/e/KEY/5", 21);
    w.certs.insert(mid.certified_by(&w.root));
    w.certs.insert(leaf.certified_by(&mid));
    let data = leaf.data("/home/bob/member/e/x", b"x");
    assert!(valid(&w.v.validate_chain(&data).await));
    w.v.suspect(&mid.name, 1_000).unwrap();
    match w
        .v
        .validate_chain(&leaf.data("/home/bob/member/e/y", b"y"))
        .await
    {
        ValidationResult::Invalid(TrustError::Suspected { key, .. }) => {
            assert_eq!(key, mid.name.to_string())
        }
        other => panic!("issuer marked: {}", verdict(&other)),
    }
    assert!(
        suspected(&w.v.validate_chain(&data).await),
        "a record never excuses a marked issuer"
    );

    // Under accept_signed: the signer's certificate's issuer, one hop.
    let signed = Validator::with_keyring(Arc::clone(&w.keyring), Arc::clone(&w.certs), None, 5)
        .accept_signed();
    let marks = SuspectMarks::open(
        Arc::new(MemorySuspectStore::new()),
        vec![n("/home/bob")],
        clock,
    )
    .unwrap();
    signed.attach_suspect_marks(marks).unwrap();
    assert!(valid(&signed.validate_chain(&data).await));
    signed.suspect(&mid.name, 1_000).unwrap();
    assert!(suspected(&signed.validate_chain(&data).await));
    assert!(suspected(&signed.validate(&data).await));
}

#[tokio::test]
async fn v13_the_same_public_key_under_another_locator_is_refused() {
    // The key's certificate name and its key digest as locators.
    let w = World::new();
    let by_cert = w.dev.data_as(A, b"a", &w.dev.cert_name());
    let by_digest = w.dev.data_by_digest("/home/bob/member/d/kd");
    for d in [&by_cert, &by_digest] {
        let r = w.v.validate_chain(d).await;
        assert!(valid(&r), "{}: {}", d.name, verdict(&r));
    }
    set_now(2_000);
    w.v.suspect(&w.dev.name, 2_000).unwrap();
    let late_cert = w.dev.data_as(B, b"b", &w.dev.cert_name());
    let late_digest = w.dev.data_by_digest("/home/bob/member/d/kd2");
    for d in [&late_cert, &late_digest] {
        let r = w.v.validate_chain(d).await;
        assert!(suspected(&r), "{}: {}", d.name, verdict(&r));
    }

    // The same public key certified under another key name: the mark's
    // public-key digest matches it.
    let w = World::new();
    let twin = Key::new("/home/bob/member/f/KEY/6", 12);
    w.certs.insert(twin.certified_by(&w.root));
    let r =
        w.v.validate_chain(&twin.data("/home/bob/member/f/t", b"t"))
            .await;
    assert!(valid(&r), "{}", verdict(&r));
    set_now(2_000);
    w.v.suspect(&w.dev.name, 2_000).unwrap();
    let r =
        w.v.validate_chain(&twin.data("/home/bob/member/f/u", b"u"))
            .await;
    assert!(suspected(&r), "{}", verdict(&r));
}

#[tokio::test]
async fn v14_a_signed_interest_of_a_marked_key_is_refused() {
    let w = World::new();
    let i = w.dev.interest("/home/bob/member/d/cmd").await;
    let as_name = n("/home/bob/member/d");
    assert!(matches!(
        w.v.validate_interest(&i).await,
        InterestValidationOutcome::Valid
    ));
    assert!(matches!(
        w.v.validate_interest_chain(&i).await,
        InterestValidationOutcome::Valid
    ));
    assert!(matches!(
        w.v.validate_interest_cached_as(&i, &as_name).await.0,
        InterestValidationOutcome::Valid
    ));
    w.v.suspect(&w.dev.name, 1_000).unwrap();
    let is_suspected = |o: &InterestValidationOutcome| {
        matches!(
            o,
            InterestValidationOutcome::Invalid(TrustError::Suspected { .. })
        )
    };
    assert!(is_suspected(&w.v.validate_interest(&i).await));
    assert!(is_suspected(&w.v.validate_interest_chain(&i).await));
    assert!(is_suspected(
        &w.v.validate_interest_cached_as(&i, &as_name).await.0
    ));
}

#[tokio::test]
async fn v15_suspect_refuses_what_it_cannot_mark() {
    let w = World::new();
    let not_key = w.v.suspect(&n("/home/bob/photo"), 1_000).unwrap_err();
    assert_eq!(reason(&not_key), (NextStep::FixRequest, 3));
    let anchor = w.v.suspect(&w.root.name, 1_000).unwrap_err();
    assert_eq!(reason(&anchor), (NextStep::FixRequest, 5));
    assert!(anchor.why.contains("context version"));
    let future = w.v.suspect(&w.dev.name, clock() + 1).unwrap_err();
    assert_eq!(reason(&future), (NextStep::FixRequest, 6));
    assert!(w.marks.suspects().is_empty());
}

#[tokio::test]
async fn v16_the_trust_epoch_moves_on_mark_and_lift() {
    let w = World::new();
    let e0 = w.v.trust_epoch();
    w.v.suspect(&w.dev.name, 1_000).unwrap();
    let e1 = w.v.trust_epoch();
    assert!(e1 > e0);
    w.marks.unsuspect(&w.dev.name).unwrap();
    assert!(w.v.trust_epoch() > e1);
}

// Review round (CodeReview1c).

fn caps_with(f: impl FnOnce(&mut Caps)) -> Caps {
    let mut caps = Caps::DEFAULT;
    f(&mut caps);
    caps
}

/// H1: a certificate planted unverified under the marked key, carrying the
/// root's public key, does not put the root's key in the mark.
#[tokio::test]
async fn r_h1_a_planted_unverified_certificate_does_not_mark_the_root() {
    let w = World::new();
    let other = Key::new("/home/bob/member/g/KEY/7", 30);
    w.certs.insert(other.certified_by(&w.root));
    let planted = Certificate {
        name: Arc::new(w.dev.name.clone().append("evil").append_version(9)),
        public_key: w.root.pk(),
        valid_from: 0,
        valid_until: u64::MAX,
        issuer: Some(Arc::new(w.root.name.clone())),
        signed_region: None,
        sig_value: None,
        sig_type: SignatureType::SignatureEd25519,
    };
    w.certs.insert_unverified(planted);
    w.v.suspect(&w.dev.name, 1_000).unwrap();
    let r =
        w.v.validate_chain(&other.data("/home/bob/member/g/x", b"x"))
            .await;
    assert!(
        valid(&r),
        "root-chained Data of another key: {}",
        verdict(&r)
    );
    let mark = &w.store.stored().marks[0];
    assert_eq!(mark.public_keys, vec![w.dev.digest()]);
}

/// M1: a failing `sync_records` still writes the mark; a failing
/// `put_marks` still marks for this run. Each refuses `FixLocal` 3.
#[tokio::test]
async fn r_m1_each_store_step_failing_alone() {
    let w = World::new();
    w.store.set_sync_failing(true);
    let e = w.v.suspect(&w.dev.name, 1_000).unwrap_err();
    assert_eq!(reason(&e), (NextStep::FixLocal, 3));
    assert_eq!(w.store.stored().marks.len(), 1, "the mark is written");

    let w = World::new();
    w.store.set_put_marks_failing(true);
    let e = w.v.suspect(&w.dev.name, 1_000).unwrap_err();
    assert_eq!(reason(&e), (NextStep::FixLocal, 3));
    assert!(w.store.stored().marks.is_empty());
    assert_eq!(w.marks.suspected(&w.dev.name), Some(1_000));
    assert!(suspected(&w.v.validate_chain(&w.dev.data(B, b"b")).await));
}

/// M2: attaching marks moves the trust epoch.
#[tokio::test]
async fn r_m2_attaching_marks_moves_the_trust_epoch() {
    let root = Key::new("/home/bob/KEY/0", 10);
    let keyring = Arc::new(Keyring::new());
    keyring.adopt(Arc::new(context(&root, 1))).unwrap();
    let v = Validator::with_keyring(keyring, Arc::new(CertCache::new()), None, 5);
    let e0 = v.trust_epoch();
    let marks = SuspectMarks::open(Arc::new(MemorySuspectStore::new()), vec![], clock).unwrap();
    v.attach_suspect_marks(marks).unwrap();
    assert_ne!(v.trust_epoch(), e0);
}

/// M3: the byte caps, per key and in all; L9: the key and total caps.
#[tokio::test]
async fn r_m3_byte_key_and_total_caps_stop_recording() {
    for caps in [
        caps_with(|c| c.per_key_bytes = 1),
        caps_with(|c| c.total_bytes = 1),
    ] {
        let w = World::with(Stored::default(), vec![n("/home/bob")], caps);
        let a = w.dev.data(A, b"a");
        assert!(valid(&w.v.validate_chain(&a).await));
        assert!(w.marks.record_full(), "{caps:?}");
        assert!(w.store.stored().records.is_empty(), "{caps:?}");
    }
    for caps in [caps_with(|c| c.keys = 1), caps_with(|c| c.total = 1)] {
        let w = World::with(Stored::default(), vec![n("/home/bob")], caps);
        let other = Key::new("/home/bob/member/g/KEY/7", 30);
        w.certs.insert(other.certified_by(&w.root));
        assert!(valid(&w.v.validate_chain(&w.dev.data(A, b"a")).await));
        assert!(!w.marks.record_full());
        let x = other.data("/home/bob/member/g/x", b"x");
        assert!(valid(&w.v.validate_chain(&x).await));
        assert!(w.marks.record_full(), "{caps:?}");
        assert_eq!(w.store.stored().records.len(), 1, "{caps:?}");
    }
}

/// L1: a mark lists at most 255 public keys (the marks file's count).
#[tokio::test]
async fn r_l1_more_than_255_public_keys_are_refused() {
    let w = World::new();
    let keys: Vec<[u8; 32]> = (0..256u16)
        .map(|i| {
            let mut d = [0u8; 32];
            d[..2].copy_from_slice(&i.to_be_bytes());
            d
        })
        .collect();
    let e = w.marks.suspect(&w.dev.name, 1_000, keys).unwrap_err();
    assert_eq!(reason(&e), (NextStep::FixRequest, 4));
    assert!(w.marks.suspects().is_empty());
}

/// L3: a stored seq of `u64::MAX` is corrupt: dropped, and the order goes on.
#[tokio::test]
async fn r_l3_a_maximal_seq_is_corrupt() {
    let dev = Key::new("/home/bob/member/d/KEY/4", 12);
    let c = dev.data(C, b"c");
    let stored = Stored {
        marks: vec![],
        records: vec![(dev.name.clone(), record_of(&dev, &c, 500, u64::MAX))],
    };
    let w = World::with(stored, vec![n("/home/bob")], Caps::DEFAULT);
    let a = w.dev.data(A, b"a");
    assert!(valid(&w.v.validate_chain(&a).await));
    set_now(2_000);
    w.v.suspect(&w.dev.name, 2_000).unwrap();
    assert!(valid(&w.v.validate_chain(&a).await));
    assert!(
        suspected(&w.v.validate_chain(&c).await),
        "the corrupt record excuses nothing"
    );
}

/// L6: a certificate issued by a marked key is not vouched for by the walk
/// the gate refuses.
#[tokio::test]
async fn r_l6_a_walk_through_a_marked_key_vouches_for_nothing() {
    let w = World::new();
    let mid = Key::new("/home/bob/KEY/m", 20);
    let leaf = Key::new("/home/bob/member/e/KEY/5", 21);
    w.certs.insert(mid.certified_by(&w.root));
    w.v.suspect(&mid.name, 1_000).unwrap();
    w.certs.insert_unverified(leaf.certified_by(&mid));
    let r =
        w.v.validate_chain(&leaf.data("/home/bob/member/e/x", b"x"))
            .await;
    assert!(suspected(&r), "{}", verdict(&r));
    assert!(!w.certs.holds_vouched(&leaf.cert_name()));
}

/// L9: nothing new of a marked key is recorded; `MARKS_MAX`; the
/// `<key>/<issuer-id>` locator; a signed Interest whose issuer is marked.
#[tokio::test]
async fn r_l9_more_cases() {
    let w = World::new();
    w.v.suspect(&w.dev.name, 1_000).unwrap();
    assert!(suspected(&w.v.validate_chain(&w.dev.data(B, b"b")).await));
    assert!(
        w.store.stored().records.is_empty(),
        "nothing recorded while marked"
    );

    let w = World::with(
        Stored::default(),
        vec![n("/home/bob")],
        caps_with(|c| c.marks = 1),
    );
    w.v.suspect(&w.dev.name, 1_000).unwrap();
    let e =
        w.v.suspect(&n("/home/bob/member/x/KEY/1"), 1_000)
            .unwrap_err();
    assert_eq!(reason(&e), (NextStep::FixRequest, 4));
    w.v.suspect(&w.dev.name, 900).unwrap();

    let w = World::new();
    let locator = w.dev.name.clone().append("NA");
    let early = w.dev.data_as(A, b"a", &locator);
    let r = w.v.validate_chain(&early).await;
    assert!(valid(&r), "{}", verdict(&r));
    set_now(2_000);
    w.v.suspect(&w.dev.name, 2_000).unwrap();
    let r = w.v.validate_chain(&w.dev.data_as(B, b"b", &locator)).await;
    assert!(suspected(&r), "{}", verdict(&r));

    let w = World::new();
    let mid = Key::new("/home/bob/KEY/m", 20);
    let leaf = Key::new("/home/bob/member/e/KEY/5", 21);
    w.certs.insert(mid.certified_by(&w.root));
    w.certs.insert(leaf.certified_by(&mid));
    let i = leaf.interest("/home/bob/member/e/cmd").await;
    assert!(matches!(
        w.v.validate_interest_chain(&i).await,
        InterestValidationOutcome::Valid
    ));
    w.v.suspect(&mid.name, 1_000).unwrap();
    for o in [
        w.v.validate_interest(&i).await,
        w.v.validate_interest_chain(&i).await,
        w.v.validate_interest_cached_as(&i, &n("/home/bob/member/e"))
            .await
            .0,
    ] {
        assert!(matches!(
            o,
            InterestValidationOutcome::Invalid(TrustError::Suspected { .. })
        ));
    }
}

/// L10: a name that is no key name is refused 3 even when an anchor has it;
/// no store attached is `FixLocal` 4.
#[tokio::test]
async fn r_l10_shape_first_and_no_store() {
    let w = World::new();
    let legacy = Key::new("/home/bob/legacy-root", 40);
    assert!(
        w.keyring
            .context_for(&n("/home/bob"))
            .add_anchor(legacy.anchor())
    );
    let e = w.v.suspect(&legacy.name, 1_000).unwrap_err();
    assert_eq!(reason(&e), (NextStep::FixRequest, 3));

    let root = Key::new("/home/bob/KEY/0", 10);
    let keyring = Arc::new(Keyring::new());
    keyring.adopt(Arc::new(context(&root, 1))).unwrap();
    let v = Validator::with_keyring(keyring, Arc::new(CertCache::new()), None, 5);
    let e = v
        .suspect(&n("/home/bob/member/d/KEY/4"), 1_000)
        .unwrap_err();
    assert_eq!(reason(&e), (NextStep::FixLocal, 4));
}

/// Re-review: a mark with a corrupt seq refuses `open` (never dropped: a
/// dropped mark would admit the lost key's packets).
#[test]
fn r2_a_corrupt_mark_seq_refuses_open() {
    let stored = Stored {
        marks: vec![MarkEntry {
            key: n("/home/bob/member/d/KEY/4"),
            since_ms: 1,
            seq: u64::MAX,
            public_keys: vec![],
        }],
        records: vec![],
    };
    let e =
        SuspectMarks::open(Arc::new(MemorySuspectStore::with(stored)), vec![], clock).unwrap_err();
    assert_eq!(reason(&e), (NextStep::FixLocal, 3));
    assert!(e.why.contains("marks"), "{}", e.why);
}

/// Marking an already-marked key again keeps the digests its durable mark lists, even when
/// the certificate cache no longer holds the key's certificate (a restart): the union,
/// never replaced by none.
#[tokio::test]
async fn v17_re_marking_keeps_the_mark_s_digests() {
    let w = World::new();
    w.v.suspect(&w.dev.name, 1_000).unwrap();
    w.certs.remove(&w.dev.name);
    w.v.suspect(&w.dev.name, 900).unwrap();
    assert!(w.marks.suspected_digest(&w.dev.digest()).is_some());
    assert_eq!(w.store.stored().marks[0].public_keys, vec![w.dev.digest()]);
}

/// A forwarder that only wants to know since when it knows a device: one record of each key and
/// public key, however much passes, from when its namespace is watched.
#[tokio::test]
async fn only_the_first_packet_of_a_key_is_recorded_where_nothing_else_is_asked() {
    set_now(1_000);
    let root = Key::new("/home/bob/KEY/0", 10);
    let devices = [4, 5].map(|i| Key::new(&format!("/home/bob/member/d{i}/KEY/4"), i));
    let keyring = Arc::new(Keyring::new());
    keyring.adopt(Arc::new(context(&root, 1))).unwrap();
    let certs = Arc::new(CertCache::new());
    for dev in &devices {
        certs.insert(dev.certified_by(&root));
    }
    let v = Validator::with_keyring(keyring, certs, None, 5);
    let store = Arc::new(MemorySuspectStore::new());
    let kept: Arc<dyn crate::SuspectStore> = Arc::clone(&store) as _;
    let marks = SuspectMarks::open_first_seen(Arc::clone(&kept), clock).unwrap();
    v.attach_suspect_marks(Arc::clone(&marks)).unwrap();
    let says = async |dev: &Key, at: u64, what: &[u8]| {
        set_now(at);
        let data = dev.data(&format!("{}/said", dev.name), what);
        assert!(valid(&v.validate_chain(&data).await));
    };
    says(&devices[0], 1_000, b"unwatched").await;
    assert!(kept.load().unwrap().records.is_empty());
    marks.watch(&n("/home/bob"));
    for i in 0..5 {
        says(&devices[0], 2_000 + i, &[i as u8]).await;
        says(&devices[1], 3_000 + i, &[i as u8]).await;
    }
    let records = kept.load().unwrap().records;
    let seen: Vec<_> = records.iter().map(|(k, r)| (k.clone(), r.at_ms)).collect();
    let [a, b] = &devices;
    assert_eq!(seen, [(a.name.clone(), 2_000), (b.name.clone(), 3_000)]);
}

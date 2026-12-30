//! The durable authentication API for a policy layer (SHAPES-DATA-CORE
//! §13.3 commit 2): `Validator::authenticate_durable`, `Keyring::generation`,
//! the per-key `Validator::generation`, `Validator::record_verified`, and
//! the raw-key digest of an SPKI anchor (pa34's last clause).

use std::cell::Cell;
use std::sync::Arc;

use bytes::Bytes;
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Data, Name, SignatureType};
use ndn_refusal::NextStep;

use crate::suspect::Caps;
use crate::{
    CertCache, Certificate, Ed25519Signer, Keyring, MemorySuspectStore, RecordBound, Recorded,
    SafeData, SignedTrustContext, Signer, SuspectMarks, TrustError, TrustSchema, ValidationResult,
    Validator,
};

thread_local! {
    static NOW: Cell<u64> = const { Cell::new(1_000) };
}

fn clock() -> u64 {
    NOW.with(Cell::get)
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

    fn raw(&self) -> [u8; 32] {
        self.signer.public_key_bytes()
    }

    fn digest(&self) -> [u8; 32] {
        crate::public_key_digest(&self.raw())
    }

    fn anchor_with(&self, public_key: Bytes) -> Certificate {
        Certificate {
            name: Arc::new(self.name.clone()),
            public_key,
            valid_from: 0,
            valid_until: u64::MAX,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: SignatureType::SignatureEd25519,
        }
    }

    fn anchor(&self) -> Certificate {
        self.anchor_with(Bytes::copy_from_slice(&self.raw()))
    }

    fn data(&self, name: &str, content: &[u8]) -> Data {
        let wire = DataBuilder::new(n(name), content).sign_sync(
            SignatureType::SignatureEd25519,
            Some(&self.name),
            |region| self.signer.sign_sync(region).unwrap(),
        );
        Data::decode(wire).unwrap()
    }

    /// This key's certificate (version `v`), issued by `issuer`.
    fn certified_by_v(&self, issuer: &Key, v: u64) -> Certificate {
        let name = self.name.clone().append("NA").append_version(v);
        let wire = DataBuilder::new(name, &self.raw())
            .content_type(ndn_packet::meta_info::ContentType::Key)
            .sign_sync(
                SignatureType::SignatureEd25519,
                Some(&issuer.name),
                |region| issuer.signer.sign_sync(region).unwrap(),
            );
        Certificate::decode(&Data::decode(wire).unwrap()).unwrap()
    }

    fn certified_by(&self, issuer: &Key) -> Certificate {
        self.certified_by_v(issuer, 1)
    }
}

const A: &str = "/home/bob/member/d/a";
const B: &str = "/home/bob/member/d/b";
const C: &str = "/home/bob/member/d/c";
const D: &str = "/home/bob/member/d/d";

fn context(root: &Key, version: u64) -> SignedTrustContext {
    let ctx = SignedTrustContext::hierarchical(n("/home/bob"))
        .with_ca_endpoint(n("/home/bob/CA"))
        .with_version(version);
    assert!(ctx.add_anchor(root.anchor()));
    ctx
}

/// Bob's node: `/home/bob` anchored at `root`, the device key `dev`
/// certified by the root, marks over `store` watching `watched`.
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
        Self::with(vec![n("/home/bob")], Caps::DEFAULT)
    }

    fn with(watched: Vec<Name>, caps: Caps) -> Self {
        NOW.with(|c| c.set(1_000));
        let root = Key::new("/home/bob/KEY/0", 10);
        let dev = Key::new("/home/bob/member/d/KEY/4", 12);
        let keyring = Arc::new(Keyring::new());
        keyring.adopt(Arc::new(context(&root, 1))).unwrap();
        let certs = Arc::new(CertCache::new());
        certs.insert(dev.certified_by(&root));
        let v = Validator::with_keyring(Arc::clone(&keyring), Arc::clone(&certs), None, 5);
        let store = Arc::new(MemorySuspectStore::new());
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

    /// Adopt `/home/bob` v2 made by `f` from v1's content.
    fn update(&self, f: impl FnOnce(SignedTrustContext) -> SignedTrustContext) {
        let held = self.keyring.held(&n("/home/bob")).unwrap();
        let next = f(context(&self.root, held.version() + 1));
        self.keyring
            .adopt_update_from(&held, Arc::new(next))
            .unwrap();
    }

    async fn safe(&self, data: &Data) -> SafeData {
        let a = self.v.authenticate_durable(data).await;
        assert!(a.decided);
        match a.result {
            ValidationResult::Valid(safe) => *safe,
            r => panic!("{} not authenticated: {r:?} {:?}", data.name, a.missing),
        }
    }
}

fn verdict(r: &ValidationResult) -> String {
    match r {
        ValidationResult::Valid(_) => "valid".into(),
        ValidationResult::Invalid(e) => e.to_string(),
        ValidationResult::Pending => "pending".into(),
    }
}

#[tokio::test]
async fn ad1_a_revoked_signer_still_authenticates() {
    let w = World::new();
    let a = w.dev.data(A, b"a");
    w.update(|c| c.with_revocation(w.dev.name.clone()));
    let durable = w.v.validate_durable(&a).await;
    assert!(
        matches!(
            durable,
            ValidationResult::Invalid(TrustError::Revoked { .. })
        ),
        "the durable rule refuses it: {}",
        verdict(&durable)
    );
    let safe = w.safe(&a).await;
    assert_eq!(safe.signer(), Some(&w.dev.name));
    assert_eq!(safe.signer_key_digest(), Some(w.dev.digest()));
}

#[tokio::test]
async fn ad2_the_suspect_gate_is_not_applied() {
    let w = World::new();
    NOW.with(|c| c.set(2_000));
    w.v.suspect(&w.dev.name, 2_000).unwrap();
    let b = w.dev.data(B, b"b");
    let durable = w.v.validate_durable(&b).await;
    assert!(
        matches!(
            durable,
            ValidationResult::Invalid(TrustError::Suspected { .. })
        ),
        "{}",
        verdict(&durable)
    );
    assert_eq!(w.safe(&b).await.signer_key_digest(), Some(w.dev.digest()));
}

#[tokio::test]
async fn ad3_a_missing_certificate_is_named_never_fetched() {
    let w = World::new();
    let other = Key::new("/home/bob/member/e/KEY/5", 13);
    let a =
        w.v.authenticate_durable(&other.data("/home/bob/member/e/x", b"x"))
            .await;
    let r = a.result;
    assert!(matches!(r, ValidationResult::Pending), "{}", verdict(&r));
    assert!(!a.decided);
    assert_eq!(a.missing.as_deref(), Some(&other.name));
}

#[tokio::test]
async fn ad4_chain_schema_and_issuer_revocation_still_refuse() {
    let w = World::new();
    // The hierarchy floor: the device key signs nothing outside its identity.
    let r =
        w.v.authenticate_durable(&w.dev.data("/home/bob/member/z/a", b"a"))
            .await
            .result;
    assert!(
        matches!(r, ValidationResult::Invalid(TrustError::SchemaMismatch)),
        "{}",
        verdict(&r)
    );
    // A forged signature.
    let mut forged = w.dev.data(A, b"a").raw().to_vec();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    let r =
        w.v.authenticate_durable(&Data::decode(Bytes::from(forged)).unwrap())
            .await
            .result;
    assert!(matches!(r, ValidationResult::Invalid(_)), "{}", verdict(&r));
    // An issuer on the chain revoked: refused, the signer's own excuse
    // does not reach above it.
    let mid = Key::new("/home/bob/member/KEY/7", 14);
    let leaf = Key::new("/home/bob/member/f/KEY/8", 15);
    w.certs.insert(mid.certified_by(&w.root));
    w.certs.insert(leaf.certified_by(&mid));
    let c = leaf.data("/home/bob/member/f/c", b"c");
    assert_eq!(
        w.safe(&c).await.signer_key_digest(),
        Some(leaf.digest()),
        "the chain checks out before the revocation"
    );
    w.update(|ctx| ctx.with_revocation(mid.name.clone()));
    let r = w.v.authenticate_durable(&c).await.result;
    assert!(
        matches!(r, ValidationResult::Invalid(TrustError::Revoked { .. })),
        "{}",
        verdict(&r)
    );
}

#[tokio::test]
async fn pa34_an_spki_anchor_yields_the_raw_key_digest() {
    let w = World::new();
    let ctx = SignedTrustContext::hierarchical(n("/home/ann")).with_version(1);
    let ann = Key::new("/home/ann/KEY/0", 20);
    let spki = crate::spki::wrap_ed25519(&ann.raw());
    assert!(ctx.add_anchor(ann.anchor_with(spki.clone())));
    w.keyring.adopt(Arc::new(ctx)).unwrap();
    let safe = w.safe(&ann.data("/home/ann/x", b"x")).await;
    assert_eq!(
        safe.signer_key_digest(),
        Some(ann.digest()),
        "SHA-256 of the raw 32-octet key, not of the SPKI"
    );
    // A certificate cached with its key as SPKI: the same digest as raw.
    let dev = Key::new("/home/ann/d/KEY/1", 21);
    let mut cert = dev.certified_by(&ann);
    cert.public_key = crate::spki::wrap_ed25519(&dev.raw());
    w.certs.insert(cert);
    let safe = w.safe(&dev.data("/home/ann/d/x", b"x")).await;
    assert_eq!(safe.signer_key_digest(), Some(dev.digest()));
}

/// `now` is above `g`, which becomes `now`.
fn moved(g: &mut u64, now: u64, what: &str) {
    assert!(now > *g, "{what} moves the generation ({g} -> {now})");
    *g = now;
}

#[tokio::test]
async fn g1_the_keyring_generation_moves_on_every_change() {
    let root = Key::new("/home/bob/KEY/0", 10);
    let keyring = Keyring::new();
    let mut g = keyring.generation();
    let v1 = Arc::new(context(&root, 1));
    keyring.adopt(Arc::clone(&v1)).unwrap();
    moved(&mut g, keyring.generation(), "an adoption");
    keyring.adopt(Arc::clone(&v1)).unwrap();
    assert_eq!(keyring.generation(), g, "re-adopting the held version");
    let v2 = Arc::new(context(&root, 2).with_revocation(n("/home/bob/member/d/KEY/4")));
    keyring.adopt_update_from(&v1, Arc::clone(&v2)).unwrap();
    moved(
        &mut g,
        keyring.generation(),
        "an exact-list change (an update)",
    );
    v2.set_schema(TrustSchema::new());
    moved(&mut g, keyring.generation(), "a held context's schema");
    keyring.ambient().set_schema(TrustSchema::new());
    moved(&mut g, keyring.generation(), "the ambient schema");
    assert!(
        keyring
            .ambient()
            .add_anchor(Key::new("/x/KEY/1", 30).anchor())
    );
    moved(&mut g, keyring.generation(), "an anchor added");
    let view = keyring.with_ambient_view(Arc::new(SignedTrustContext::hierarchical(Name::root())));
    view.adopt(Arc::new(
        SignedTrustContext::hierarchical(n("/home/ann")).with_version(1),
    ))
    .unwrap();
    moved(&mut g, keyring.generation(), "an adoption through a view");
    assert!(keyring.forget(&n("/home/bob")));
    moved(&mut g, keyring.generation(), "a forget");
    assert!(!keyring.forget(&n("/home/bob")));
    assert_eq!(keyring.generation(), g, "forgetting nothing");
    // A forgotten context edited no longer moves it, and nothing goes back.
    v2.set_schema(TrustSchema::new());
    assert_eq!(keyring.generation(), g);
}

#[tokio::test]
async fn g2_a_key_generation_moves_for_its_key_alone() {
    let w = World::new();
    let d = w.dev.digest();
    let other = Key::new("/home/bob/member/e/KEY/5", 13);
    let mut g = w.v.generation(&d);
    let g_other = w.v.generation(&other.digest());
    // P7-5: a certificate of another key moves nothing of this one.
    w.certs.insert(other.certified_by(&w.root));
    assert_eq!(w.v.generation(&d), g, "another key's certificate");
    assert!(w.v.generation(&other.digest()) > g_other, "its own key's");
    w.certs.insert(w.dev.certified_by_v(&w.root, 2));
    moved(&mut g, w.v.generation(&d), "a certificate of the key");
    w.update(|c| c);
    moved(&mut g, w.v.generation(&d), "its context's adoption");
    w.update(|c| c.with_revocation(other.name.clone()));
    moved(&mut g, w.v.generation(&d), "an exact-list change");
    w.keyring
        .held(&n("/home/bob"))
        .unwrap()
        .set_schema(TrustSchema::new());
    moved(&mut g, w.v.generation(&d), "a schema change");
    NOW.with(|c| c.set(2_000));
    w.v.suspect(&other.name, 2_000).unwrap();
    moved(&mut g, w.v.generation(&d), "a mark");
}

/// AuthReview (§13.3a): a certificate dropped, or displaced under its name by another
/// copy, may have been on any key's chain (an issuer): every key's generation moves.
/// The displaced copy's own key moves too.
#[tokio::test]
async fn g3_a_dropped_or_displaced_certificate_moves_every_key() {
    let w = World::new();
    let d = w.dev.digest();
    let issuer = Key::new("/home/bob/member/e/KEY/5", 13);
    let first = issuer.certified_by(&w.root);
    w.certs.insert(first.clone());
    let mut g = w.v.generation(&d);
    let g_issuer = w.v.generation(&issuer.digest());
    let mut second = Key::new("/home/bob/member/e/KEY/5", 14).certified_by(&w.root);
    second.name = Arc::clone(&first.name);
    w.certs.insert(second);
    assert!(
        w.v.generation(&issuer.digest()) > g_issuer,
        "the displaced copy's key"
    );
    moved(&mut g, w.v.generation(&d), "a certificate displaced");
    w.certs.insert(w.certs.get(&first.name).unwrap());
    assert_eq!(
        w.v.generation(&d),
        g,
        "the same copy again displaces nothing"
    );
    assert!(w.certs.remove(&first.name).is_some());
    moved(&mut g, w.v.generation(&d), "a certificate dropped");
}

/// sc1 (CC1): unverified certificates, which anyone asked may serve, move no
/// generation, whether they come, are displaced or are dropped, whatever key or
/// issuer they claim. Vouching for one, and dropping a vouched one, still do (g2, g3).
#[tokio::test]
async fn sc1_an_unverified_certificate_moves_no_generation() {
    let w = World::new();
    let issuer = Key::new("/home/bob/member/i/KEY/7", 14);
    let leaf = Key::new("/home/bob/member/i/x/KEY/8", 15);
    w.certs.insert(issuer.certified_by(&w.root));
    let genuine = leaf.certified_by(&issuer);
    let keys = [w.dev.digest(), issuer.digest(), leaf.digest()];
    let generations = || keys.map(|k| w.v.generation(&k));
    let before = generations();
    let forger = Key::new("/home/bob/member/z/KEY/9", 99);
    let mut certs = Vec::new();
    for i in 0..1_000u64 {
        // A held key's own octets, and a held issuer's name, by the forger's hand.
        let claimed = [&w.dev, &issuer][i as usize % 2];
        let mut c = claimed.certified_by_v(&forger, i / 2 + 2);
        if i % 4 > 1 {
            c.public_key = Bytes::copy_from_slice(&forger.raw());
        }
        assert!(w.certs.insert_unverified(c.clone()));
        // Another copy under the same name displaces it.
        c.sig_value = Some(Bytes::from(vec![1; 64]));
        assert!(w.certs.insert_unverified(c.clone()));
        certs.push(c);
    }
    assert_eq!(generations(), before, "come and displaced");
    let held = certs.iter().filter(|c| w.certs.drop_unverified(c)).count();
    let most = 2 * crate::cert_cache::UNVERIFIED_PER_KEY;
    assert_eq!(held, most, "of two keys, the rest went as others came");
    assert_eq!(generations(), before, "dropped");
    // A genuine one moves its key once a walk vouches for it, and only then.
    let data = leaf.data("/home/bob/member/i/x/d", b"d");
    assert!(w.certs.insert_unverified(genuine.clone()));
    assert_eq!(generations(), before);
    w.safe(&data).await;
    let vouched = generations();
    assert!(vouched[2] > before[2] && vouched[0] == before[0]);
    w.certs.remove(&genuine.name).unwrap();
    assert!((0..3).all(|k| generations()[k] > vouched[k]), "dropped");
}

/// A signature known to verify under a key isn't verified again under that key, and nothing else
/// is left out: another key, the schema, a revoked issuer.
#[tokio::test]
async fn sc1_a_known_signature_skips_only_itself() {
    let w = World::new();
    let known = crate::public_key_digest(&w.dev.raw());
    let good = w.dev.data(A, b"a");
    // The same packet with another signature value: nobody verified it, so only the caller's
    // word makes it pass.
    let mut wire = good.raw().to_vec();
    *wire.last_mut().unwrap() ^= 1;
    let altered = Data::decode(Bytes::from(wire)).unwrap();
    let is = |a: &crate::Authentication| matches!(a.result, ValidationResult::Valid(_));
    assert!(!is(&w.v.authenticate_durable(&altered).await));
    assert!(is(&w.v.authenticate_durable_again(&altered, known).await));
    assert!(!is(&w
        .v
        .authenticate_durable_again(&altered, [1; 32])
        .await));
    assert!(is(&w.v.authenticate_durable_again(&good, [1; 32]).await));
    let elsewhere = w.dev.data("/home/bob/member/z/a", b"a");
    let a = w.v.authenticate_durable_again(&elsewhere, known).await;
    assert!(!is(&a), "not its name to sign");
}

/// sc1's walk half: an authentication decides only on an authentic certificate. A forged
/// one, whatever error it causes, leaves it undecided; an authentic one that is refused
/// stays held, so the answer stays.
#[tokio::test]
async fn sc1_a_forged_certificate_decides_nothing() {
    let w = World::new();
    let leaf = Key::new("/home/bob/member/e/KEY/5", 13);
    let data = leaf.data("/home/bob/member/e/x", b"x");
    let absent = Key::new("/home/bob/member/q/KEY/1", 77);
    let mut bad = leaf.certified_by_v(&w.root, 3);
    bad.sig_value = Some(Bytes::from(vec![1; 64]));
    for (what, forged) in [
        ("an absent issuer", leaf.certified_by_v(&absent, 1)),
        ("self-issued", leaf.certified_by_v(&leaf, 2)),
        (
            "issued by a vouched device that certifies nobody else",
            leaf.certified_by_v(&w.dev, 5),
        ),
        ("a bad signature of the genuine issuer", bad),
    ] {
        assert!(w.certs.insert_unverified(forged));
        let a = w.v.authenticate_durable(&data).await;
        assert!(!a.decided, "{what}: {}", verdict(&a.result));
        assert!(!matches!(a.result, ValidationResult::Valid(_)), "{what}");
    }
    // Certified by the root, for a name the hierarchy does not let it sign.
    let elsewhere = leaf.data("/home/bob/member/z/x", b"x");
    assert!(w.certs.insert_unverified(leaf.certified_by_v(&w.root, 4)));
    for _ in 0..2 {
        let a = w.v.authenticate_durable(&elsewhere).await;
        assert!(a.decided, "{}", verdict(&a.result));
        assert!(matches!(a.result, ValidationResult::Invalid(_)));
    }
    let a = w.v.authenticate_durable(&data).await;
    assert!(a.decided && matches!(a.result, ValidationResult::Valid(_)));
    // Under a marked key nothing is vouched for, and it decides all the same.
    let other = Key::new("/home/bob/member/f/KEY/6", 16);
    NOW.with(|c| c.set(2_000));
    w.v.suspect(&other.name, 2_000).unwrap();
    assert!(w.certs.insert_unverified(other.certified_by(&w.root)));
    let a =
        w.v.authenticate_durable(&other.data("/home/bob/member/f/x", b"x"))
            .await;
    assert!(a.decided && matches!(a.result, ValidationResult::Valid(_)));
    assert!(!w.certs.holds_vouched(&other.name));
}

/// A genuine certificate decides nothing while one above it is forged.
#[tokio::test]
async fn sc1_a_forged_issuer_decides_nothing() {
    let w = World::new();
    let issuer = Key::new("/home/bob/member/i/KEY/7", 14);
    let leaf = Key::new("/home/bob/member/i/x/KEY/8", 15);
    let data = leaf.data("/home/bob/member/i/x/d", b"d");
    // The device's certificate was given by its host; its issuer's is served by anyone.
    w.certs.insert(leaf.certified_by(&issuer));
    assert!(w.certs.insert_unverified(issuer.certified_by_v(&issuer, 9)));
    let a = w.v.authenticate_durable(&data).await;
    assert!(!a.decided, "{}", verdict(&a.result));
    assert!(w.certs.insert_unverified(issuer.certified_by(&w.root)));
    let a = w.v.authenticate_durable(&data).await;
    assert!(a.decided && matches!(a.result, ValidationResult::Valid(_)));
}

/// A walk vouches for no certificate whose name another held context governs: what one person's
/// context lets its keys certify counts under that context alone. What it accepts stays.
#[tokio::test]
async fn sc1_a_walk_vouches_for_no_other_context_s_certificate() {
    let w = World::new();
    let theirs = Key::new("/mallory/member/d/KEY/1", 41);
    let mut open = TrustSchema::new();
    open.add_rule(crate::SchemaRule::parse("/<**r> => /<**k>").unwrap());
    let ctx = SignedTrustContext::hierarchical(n("/mallory"))
        .with_version(1)
        .schema_authoritative();
    assert!(ctx.add_anchor(theirs.anchor()));
    ctx.set_schema(open);
    w.keyring.adopt(Arc::new(ctx)).unwrap();
    // Named as Bob's CA, by her hand, with a public key of hers.
    let ca = Key::new("/home/bob/CA/KEY/ca", 98);
    let mut forged = ca.certified_by(&theirs);
    forged.valid_until = u64::MAX;
    let data = ca.data("/mallory/member/d/x", b"x");
    // Accepted under her context, as before, each time and by each of a forwarder's walks.
    for _ in 0..2 {
        w.certs.insert_unverified(forged.clone());
        let live = w.v.validate_chain_cached(&data).await.0;
        let durable = w.v.validate_durable_cached(&data).await.0;
        for r in [live, durable] {
            assert!(matches!(r, ValidationResult::Valid(_)), "{}", verdict(&r));
        }
        assert!(w.v.authenticate_durable(&data).await.decided);
    }
    assert!(!w.certs.holds_vouched(&ca.name));
    assert!(!w.v.is_genuine(&forged));
    // So nothing it certifies in Bob's name is authentic.
    let leaf = Key::new("/home/bob/member/e/KEY/5", 13);
    assert!(w.certs.insert_unverified(leaf.certified_by(&ca)));
    let data = leaf.data("/home/bob/member/e/x", b"x");
    let a = w.v.authenticate_durable(&data).await;
    assert!(!a.decided, "{}", verdict(&a.result));
    // A certificate of her own namespace is vouched for as ever.
    let own = Key::new("/mallory/member/e/KEY/2", 42);
    assert!(w.certs.insert_unverified(own.certified_by(&theirs)));
    w.safe(&own.data("/mallory/member/e/x", b"x")).await;
    assert!(w.certs.holds_vouched(&own.name));
}

/// A chain of issuers longer than the walk follows is authentic to nobody: the walk refuses
/// every packet under it, so it must not decide one.
#[tokio::test]
async fn sc1_a_chain_the_walk_does_not_follow_decides_nothing() {
    // The walk ends at the root as its fifth key, so with two of the thief's between.
    for (between, follows) in [(2, true), (3, false), (5, false)] {
        let w = World::new();
        // An old key of the device, vouched for, and the thief's below it, each certifying the
        // next.
        let mut above = Key::new("/home/bob/member/d/KEY/old", 50);
        w.certs.insert(above.certified_by(&w.root));
        for i in 0..between {
            let next = Key::new(&format!("/home/bob/member/d/KEY/t{i}"), 51 + i);
            assert!(w.certs.insert_unverified(next.certified_by(&above)));
            above = next;
        }
        let new = Key::new("/home/bob/member/d/KEY/new", 60);
        let forged = new.certified_by_v(&above, 9);
        assert!(w.certs.insert_unverified(forged.clone()));
        assert_eq!(w.v.is_genuine(&forged), follows, "{between} between");
        let data = new.data("/home/bob/member/d/x", b"x");
        let a = w.v.authenticate_durable(&data).await;
        assert_eq!(a.decided, follows, "{between}: {}", verdict(&a.result));
        assert_eq!(matches!(a.result, ValidationResult::Valid(_)), follows);
    }
}

/// What a walk vouched for in a namespace whose context was not held yet is unverified once it
/// is: that context alone says who certifies there. Under another person's context nothing
/// outside that person's namespace is vouched for at all.
#[tokio::test]
async fn sc1_an_adoption_leaves_nothing_vouched_for_by_others() {
    let w = World::new();
    let (bob, theirs) = (n("/home/bob"), Key::new("/mallory/member/d/KEY/1", 41));
    let mut open = TrustSchema::new();
    open.add_rule(crate::SchemaRule::parse("/<**r> => /<**k>").unwrap());
    let ctx = SignedTrustContext::hierarchical(n("/mallory"))
        .with_version(1)
        .schema_authoritative();
    assert!(ctx.add_anchor(theirs.anchor()));
    ctx.set_schema(open.clone());
    let op = Key::new("/operator/KEY/1", 91);
    let keyring = Arc::new(Keyring::new());
    keyring.ambient().add_anchor(op.anchor());
    keyring.ambient().set_schema(open);
    keyring.adopt(Arc::new(ctx)).unwrap();
    let certs = Arc::new(CertCache::new());
    let v = Validator::with_keyring(Arc::clone(&keyring), Arc::clone(&certs), None, 5);
    let (a, b, own) = (
        Key::new("/home/bob/member/e/KEY/5", 13),
        Key::new("/home/bob/member/f/KEY/6", 14),
        Key::new("/home/bob/member/g/KEY/7", 15),
    );
    for (k, by) in [(&a, &theirs), (&b, &op)] {
        assert!(certs.insert_unverified(k.certified_by(by)));
    }
    certs.insert(own.certified_by(&op));
    let valid = async |d: &Data| {
        let r = v.validate_durable_cached(d).await.0;
        assert!(matches!(r, ValidationResult::Valid(_)), "{}", verdict(&r));
    };
    valid(&a.data("/mallory/member/d/x", b"x")).await;
    assert!(!certs.holds_vouched(&a.name), "under Mallory's context");
    let x = b.data("/home/bob/member/f/x", b"x");
    valid(&x).await;
    assert!(certs.holds_vouched(&b.name), "no context governs it yet");
    let g = v.generation(&b.digest());
    keyring.adopt(Arc::new(context(&w.root, 1))).unwrap();
    assert!(!certs.holds_vouched(&b.name));
    assert_eq!(certs.all(&b.name).len(), 1, "held as unverified");
    assert!(v.generation(&b.digest()) > g);
    assert!(certs.holds_vouched(&own.name), "its holder put it there");
    assert!(!v.authenticate_durable(&x).await.decided);
    // What Bob's own context vouches for stays through a newer version of it.
    let c = Key::new("/home/bob/member/h/KEY/8", 16);
    assert!(certs.insert_unverified(c.certified_by(&w.root)));
    valid(&c.data("/home/bob/member/h/x", b"x")).await;
    let held = keyring.held(&bob).unwrap();
    let next = Arc::new(context(&w.root, 2));
    keyring.adopt_update_from(&held, next).unwrap();
    assert!(certs.holds_vouched(&c.name));
}

/// The lapse of a key whose role needs a cut: told with the key that verified the packet, a
/// forged renewal aside; none for a key the context revokes with a cut.
#[tokio::test]
async fn sc1_a_lapsed_signer_is_told() {
    let w = World::new();
    w.update(|c| c.with_data_requires_cut("member"));
    let leaf = Key::new("/home/bob/member/e/KEY/5", 13);
    let data = leaf.data("/home/bob/member/e/x", b"x");
    let mut ended = leaf.certified_by(&w.root);
    ended.valid_until = 5_000_000;
    w.certs.insert(ended);
    let absent = Key::new("/home/bob/member/q/KEY/1", 77);
    assert!(w.certs.insert_unverified(leaf.certified_by_v(&absent, 9)));
    let a = w.v.authenticate_durable(&data).await;
    assert!(a.decided);
    assert_eq!(a.signer, Some((leaf.name.clone(), leaf.digest())));
    assert!(
        matches!(
            a.result,
            ValidationResult::Invalid(TrustError::Lapsed { not_after: 5, .. })
        ),
        "{}",
        verdict(&a.result)
    );
    // The same key name revoked with a cut of another public key: that cut says nothing of
    // this one.
    for (of, clear) in [(w.dev.digest(), false), (leaf.digest(), true)] {
        let mut cut = crate::RevocationCut::new(leaf.name.clone());
        cut.set_key_digest(of);
        w.update(|c| {
            c.with_data_requires_cut("member")
                .with_revocation(leaf.name.clone())
                .with_revocation_cut(cut)
        });
        let r = w.v.authenticate_durable(&data).await.result;
        assert_eq!(
            matches!(r, ValidationResult::Valid(_)),
            clear,
            "{}",
            verdict(&r)
        );
    }
}

#[tokio::test]
async fn r1_record_verified_writes_the_first_verified_record() {
    let w = World::new();
    let a = w.dev.data(A, b"a");
    let safe = w.safe(&a).await;
    assert_eq!(w.v.record_verified(&safe), Ok(Recorded::New));
    assert_eq!(w.v.record_verified(&safe), Ok(Recorded::Held));
    let bound = RecordBound {
        held_before_ms: Some(5_000),
    };
    let cands = w.marks.cut_candidates(&w.dev.name, bound).unwrap();
    assert_eq!(cands.len(), 1);
    assert_eq!(
        cands[0].full_name,
        a.name
            .as_ref()
            .clone()
            .append_implicit_digest(a.implicit_digest())
    );
    assert_eq!(cands[0].key_digest, w.dev.digest());
    // Durable across a restart, as stage 1c's record.
    let again = SuspectMarks::open(
        Arc::new(MemorySuspectStore::with(w.store.stored())),
        vec![n("/home/bob")],
        clock,
    )
    .unwrap();
    assert_eq!(again.cut_candidates(&w.dev.name, bound).unwrap(), cands);
}

#[tokio::test]
async fn r2_the_authority_cap_is_separate_and_tells_when_full() {
    let caps = Caps {
        per_key: 1,
        authority_per_key: 2,
        ..Caps::DEFAULT
    };
    let w = World::with(vec![n("/home/bob")], caps);
    // Data verified through the gate fills the data cap.
    for name in [A, B] {
        let r = w.v.validate_durable(&w.dev.data(name, b"x")).await;
        assert!(matches!(r, ValidationResult::Valid(_)), "{}", verdict(&r));
    }
    assert!(w.marks.record_full(), "the data cap is full");
    assert!(!w.marks.authority_full(&w.dev.name));
    let c = w.safe(&w.dev.data(C, b"c")).await;
    let d = w.safe(&w.dev.data(D, b"d")).await;
    let e = w.safe(&w.dev.data("/home/bob/member/d/e", b"e")).await;
    assert_eq!(w.v.record_verified(&c), Ok(Recorded::New));
    assert_eq!(w.v.record_verified(&d), Ok(Recorded::New));
    assert_eq!(w.v.record_verified(&e), Ok(Recorded::Full));
    assert!(w.marks.authority_full(&w.dev.name), "the key's cap is full");
    let bound = RecordBound {
        held_before_ms: Some(5_000),
    };
    assert_eq!(
        w.marks.cut_candidates(&w.dev.name, bound).unwrap().len(),
        3,
        "one data record and two authority records"
    );
    // Reloaded, each record counts in its own pool again.
    let again = SuspectMarks::open_with_caps(
        Arc::new(MemorySuspectStore::with(w.store.stored())),
        vec![n("/home/bob")],
        clock,
        caps,
    )
    .unwrap();
    assert_eq!(again.cut_candidates(&w.dev.name, bound).unwrap().len(), 3);
    assert!(!again.record_full(), "nothing past a cap at load");
}

/// Data records go when the host says so, on the disk too, and then there is room again; the
/// authority records stay, and a marked key's all do.
#[tokio::test]
async fn r4_data_records_go_when_told() {
    let caps = Caps {
        per_key: 2,
        ..Caps::DEFAULT
    };
    let w = World::with(vec![n("/home/bob")], caps);
    let a = w.dev.data(A, b"a");
    let seen = async |d: &Data| {
        assert!(matches!(
            w.v.validate_durable(d).await,
            ValidationResult::Valid(_)
        ))
    };
    for d in [&a, &w.dev.data(B, b"b"), &w.dev.data(C, b"c")] {
        seen(d).await;
    }
    let safe = w.safe(&w.dev.data(D, b"d")).await;
    assert_eq!(w.v.record_verified(&safe), Ok(Recorded::New));
    assert!(w.marks.record_full());
    assert_eq!(w.marks.data_fill(), 100);
    let gone = |key: &Name, r: &crate::FirstVerified| *key == w.dev.name && r.name == *a.name;
    assert_eq!(w.marks.forget_data(gone), Ok(1));
    assert!(!w.marks.record_full());
    assert_eq!(w.marks.data_fill(), 50);
    seen(&w.dev.data(C, b"c")).await;
    let held = |marks: &SuspectMarks| marks.data_before(u64::MAX);
    assert_eq!(held(&w.marks), [n(B), n(C)].into());
    let again = MemorySuspectStore::with(w.store.stored());
    let again = SuspectMarks::open(Arc::new(again), vec![n("/home/bob")], clock).unwrap();
    assert_eq!(held(&again), [n(B), n(C)].into());
    NOW.with(|c| c.set(2_000));
    w.v.suspect(&w.dev.name, 2_000).unwrap();
    assert_eq!(w.marks.forget_data(|_, _| true), Ok(0));
    let all = w.marks.cut_candidates(&w.dev.name, RecordBound::default());
    assert_eq!(all.unwrap().len(), 3);
}

/// Every record of a key, or of all, comes once and in the order it was made, however few are asked
/// for at a time and also after a restart, with what a list of them needs.
#[tokio::test]
async fn r6_records_are_gone_through_in_order() {
    let w = World::new();
    let other = Key::new("/home/bob/member/e/KEY/k", 9);
    w.certs.insert(other.certified_by(&w.root));
    let mut made = Vec::new();
    let (e1, e2) = ("/home/bob/member/e/1", "/home/bob/member/e/2");
    for (i, (key, name)) in [(&w.dev, A), (&other, e2), (&w.dev, C), (&other, e1)]
        .into_iter()
        .enumerate()
    {
        let at = 1_000 + i as u64;
        NOW.with(|c| c.set(at));
        let data = key.data(name, &[i as u8]);
        let judged = w.v.validate_durable(&data).await;
        assert!(matches!(judged, ValidationResult::Valid(_)), "{judged:?}");
        made.push((key.name.clone(), n(name), data.implicit_digest(), at));
    }
    let safe = w.safe(&w.dev.data(D, b"d")).await;
    assert_eq!(w.v.record_verified(&safe), Ok(Recorded::New));
    let through = |marks: &SuspectMarks, key: Option<&Name>, most| {
        let (mut all, mut after) = (Vec::new(), None);
        loop {
            let some = marks.records_after(key, after, most);
            assert!(some.len() <= most);
            let Some((_, last)) = some.last() else {
                return all;
            };
            after = Some(last.seq);
            all.extend(some);
        }
    };
    let again = MemorySuspectStore::with(w.store.stored());
    let again = SuspectMarks::open(Arc::new(again), vec![n("/home/bob")], clock).unwrap();
    for marks in [&*w.marks, &*again] {
        for most in [1, 2, 100] {
            let all = through(marks, None, most);
            assert_eq!(all.len(), 5);
            assert_eq!((&all[4].0, &all[4].1.name), (&w.dev.name, &n(D)));
            for ((key, rec), made) in all.iter().zip(&made) {
                let got = (key, &rec.name, &rec.implicit_digest, &rec.at_ms);
                assert_eq!(got, (&made.0, &made.1, &made.2, &made.3));
            }
            let of: Vec<_> = (all.iter().filter(|r| r.0 == other.name))
                .cloned()
                .collect();
            assert_eq!(of.len(), 2);
            assert_ne!(of[0].1.key_digest, all[0].1.key_digest);
            assert_eq!(through(marks, Some(&other.name), most), of);
        }
        assert!(marks.records_after(None, None, 0).is_empty());
        assert!(
            marks
                .records_after(Some(&n("/no/KEY/1")), None, 9)
                .is_empty()
        );
    }
}

#[tokio::test]
async fn r3_what_record_verified_does_not_record() {
    let w = World::new();
    let a = w.safe(&w.dev.data(A, b"a")).await;
    NOW.with(|c| c.set(2_000));
    w.v.suspect(&w.dev.name, 2_000).unwrap();
    assert_eq!(w.v.record_verified(&a), Ok(Recorded::Marked));

    let elsewhere = World::with(vec![n("/elsewhere")], Caps::DEFAULT);
    let a = elsewhere.safe(&elsewhere.dev.data(A, b"a")).await;
    assert_eq!(elsewhere.v.record_verified(&a), Ok(Recorded::Unwatched));
    assert!(elsewhere.store.stored().records.is_empty());

    // A digest names no signer: nothing verified it.
    let digest = Data::decode(DataBuilder::new(n(A), b"x").sign_sync(
        SignatureType::DigestSha256,
        None,
        |region| {
            use sha2::Digest;
            Bytes::copy_from_slice(&sha2::Sha256::digest(region))
        },
    ))
    .unwrap();
    let safe = elsewhere.safe(&digest).await;
    let refused = elsewhere.v.record_verified(&safe).unwrap_err();
    assert_eq!(
        (refused.next(), refused.reason.n()),
        (NextStep::FixRequest, 13)
    );

    // No marks attached.
    let bare = Validator::with_keyring(
        Arc::clone(&elsewhere.keyring),
        Arc::clone(&elsewhere.certs),
        None,
        5,
    );
    let refused = bare.record_verified(&a).unwrap_err();
    assert_eq!(
        (refused.next(), refused.reason.n()),
        (NextStep::FixLocal, 4)
    );
}

#[tokio::test]
async fn r4_a_store_failure_is_reported() {
    let w = World::new();
    let a = w.safe(&w.dev.data(A, b"a")).await;
    w.store.set_failing(true);
    let refused = w.v.record_verified(&a).unwrap_err();
    assert_eq!(
        (refused.next(), refused.reason.n()),
        (NextStep::FixLocal, 3)
    );
}

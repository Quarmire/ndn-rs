//! The person encryption key (SHAPES-DATA-CORE §13.1d, commit 1): e1, e4
//! (verify half), p1, x1–x7.

use std::sync::Arc;

use bytes::Bytes;
use hkdf::Hkdf;
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Data, Name, NameComponent, SignatureType};
use ndn_refusal::{NextStep, Reason, Refused};
use sha2::{Digest, Sha256};

use crate::keeper::{KeyStore, MemoryKeeper};
use crate::spki::{
    X25519_SPKI_LEN, X25519_SPKI_PREFIX, is_ed25519_spki, is_x25519_spki, unwrap_x25519,
    wrap_ed25519, wrap_x25519,
};
use crate::{
    AGREE_LABEL, AgreeKey, CertCache, Certificate, ESCROW_LABEL, Ed25519Signer, EncGrant,
    EncHistory, EncKeys, FilePib, KeyCustody, KeyId, KeyRole, Keyring, OLDER_KEYS_MAX,
    PersonEncKey, RecipientKey, RecoverySeedRef, SignedTrustContext, Signer, TrustError,
    ValidationResult, Validator, enc_key_name, is_enc_key_name, is_escrow_key_name, resolve,
    verify_public_key_signature,
};

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

/// The refusal's code: `why` up to the first `:`.
fn code(r: &Refused) -> &str {
    r.why.split(':').next().unwrap()
}

#[track_caller]
fn refused(r: Result<impl std::fmt::Debug, Refused>, want: &str, class: NextStep, num: u8) {
    let r = r.expect_err("must refuse");
    assert_eq!(code(&r), want, "{r}");
    assert_eq!(r.reason, Reason::new(class, num), "{r}");
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn x25519_public(secret: [u8; 32]) -> [u8; 32] {
    RecipientKey::from_bytes(secret).public()
}

const ID: &str = "0011223344556677";

fn alice_enc() -> Name {
    n(&format!("/alice/32=enc/KEY/{ID}"))
}

// ── x1: X25519 SPKI ─────────────────────────────────────────────────────

#[test]
fn x1_x25519_spki_round_trips_and_differs_from_ed25519() {
    let key = [0x42u8; 32];
    let spki = wrap_x25519(&key);
    assert_eq!(spki.len(), X25519_SPKI_LEN);
    assert_eq!(X25519_SPKI_LEN, 44);
    assert!(is_x25519_spki(&spki));
    assert!(!is_ed25519_spki(&spki));
    assert_eq!(unwrap_x25519(&spki), Some(key));
    // OID 1.3.101.110 = 06 03 2B 65 6E.
    assert_eq!(
        X25519_SPKI_PREFIX,
        [
            0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x6E, 0x03, 0x21, 0x00
        ]
    );
    let ed = wrap_ed25519(&key);
    assert!(!is_x25519_spki(&ed));
    assert_eq!(unwrap_x25519(&ed), None);
    assert_eq!(unwrap_x25519(&key), None);
}

// ── e1: KeyRole 3 ───────────────────────────────────────────────────────

#[test]
fn e1_key_role_3_round_trips_and_two_entries_are_ambiguous() {
    assert_eq!(KeyRole::PERSON_ENCRYPTION, KeyRole(3));
    assert_eq!(KeyRole::ESCROW, KeyRole(4));
    assert_eq!(KeyRole::PERSON_ENCRYPTION.as_str(), "person-encryption");
    assert_eq!(KeyRole::ESCROW.as_str(), "escrow");

    let ctx = SignedTrustContext::hierarchical(n("/alice"))
        .with_version(2)
        .with_key_role(KeyRole::PERSON_ENCRYPTION, alice_enc());
    let wire = ctx.encode_content();
    let decoded = SignedTrustContext::decode_content(&wire, 2).unwrap();
    assert!(decoded.has_key_role(&alice_enc(), KeyRole::PERSON_ENCRYPTION));
    // An older ndn-rs keeps the unknown code 3 and re-emits it: the same bytes.
    let old = SignedTrustContext::hierarchical(n("/alice"))
        .with_version(2)
        .with_key_role(KeyRole(3), alice_enc());
    assert_eq!(old.encode_content(), wire);
    assert_eq!(decoded.encode_content(), wire);
    assert_eq!(decoded.person_enc_listing().unwrap().key, alice_enc());

    let two = SignedTrustContext::hierarchical(n("/alice"))
        .with_key_role(KeyRole::PERSON_ENCRYPTION, alice_enc())
        .with_key_role(
            KeyRole::PERSON_ENCRYPTION,
            n("/alice/32=enc/KEY/8899aabbccddeeff"),
        );
    refused(
        two.person_enc_listing(),
        "enc-ambiguous",
        NextStep::AskOwner,
        2,
    );
}

#[test]
fn listing_rules() {
    let none = SignedTrustContext::hierarchical(n("/alice"));
    refused(
        none.person_enc_listing(),
        "enc-no-key",
        NextStep::AskOwner,
        1,
    );
    let bad = SignedTrustContext::hierarchical(n("/alice")).with_key_role(
        KeyRole::PERSON_ENCRYPTION,
        n(&format!("/alice/enc/KEY/{ID}")),
    );
    refused(
        bad.person_enc_listing(),
        "enc-misnamed",
        NextStep::AskOwner,
        3,
    );
    // A misnamed escrow entry drops the escrow only.
    let esc = SignedTrustContext::hierarchical(n("/alice"))
        .with_key_role(KeyRole::PERSON_ENCRYPTION, alice_enc())
        .with_key_role(KeyRole::ESCROW, n(&format!("/alice/32=enc/KEY/{ID}0")));
    let l = esc.person_enc_listing().unwrap();
    assert_eq!((l.key, l.escrow), (alice_enc(), None));
    let esc_name = n("/alice/32=enc/ESCROW/8899aabbccddeeff");
    let ok = SignedTrustContext::hierarchical(n("/alice"))
        .with_key_role(KeyRole::PERSON_ENCRYPTION, alice_enc())
        .with_key_role(KeyRole::ESCROW, esc_name.clone());
    assert_eq!(ok.person_enc_listing().unwrap().escrow, Some(esc_name));
}

#[test]
fn enc_names() {
    let ns = n("/alice");
    let k = enc_key_name(&ns).unwrap();
    assert!(is_enc_key_name(&ns, &k));
    assert_eq!(k.len(), 4);
    assert_eq!(
        k.components()[1],
        NameComponent::keyword(Bytes::from_static(b"enc"))
    );
    assert!(!is_enc_key_name(&n("/bob"), &k));
    assert!(!is_enc_key_name(
        &ns,
        &n(&format!("/alice/32=enc/ESCROW/{ID}"))
    ));
    assert!(is_escrow_key_name(
        &ns,
        &n(&format!("/alice/32=enc/ESCROW/{ID}"))
    ));
    assert!(!is_enc_key_name(
        &ns,
        &n("/alice/32=enc/KEY/00112233445566")
    ));
    assert!(!is_enc_key_name(
        &ns,
        &n("/alice/32=enc/KEY/00112233445566GG")
    ));
    assert!(!is_enc_key_name(&ns, &n(&format!("/alice/enc/KEY/{ID}"))));
}

// ── e4 (verify half) and rule 3 ─────────────────────────────────────────

#[test]
fn e4_x25519_spki_never_verifies() {
    let spki = wrap_x25519(&[7u8; 32]);
    let out = verify_public_key_signature(
        SignatureType::SignatureEd25519,
        b"region",
        &[0u8; 64],
        &spki,
    );
    assert!(matches!(out, Err(TrustError::NotASigningKey)), "{out:?}");
    for t in [
        SignatureType::SignatureSha256WithEcdsa,
        SignatureType::SignatureSha256WithRsa,
        SignatureType::DigestSha256,
    ] {
        let out = verify_public_key_signature(t, b"region", &[0u8; 64], &spki);
        assert!(matches!(out, Err(TrustError::NotASigningKey)), "{out:?}");
    }
}

#[tokio::test]
async fn cert_encoding_keeps_x25519_spki_as_given() {
    let ca = Ed25519Signer::from_seed(&[3u8; 32], n("/alice/CA/KEY/c"));
    let spki = wrap_x25519(&[9u8; 32]);
    let wire = crate::encode_cert_data(
        &n(&format!("/alice/32=enc/KEY/{ID}/NDNCERT/v=1")),
        &spki,
        &ca,
        0,
        u64::MAX,
    )
    .await
    .unwrap();
    let data = Data::decode(wire).unwrap();
    assert_eq!(data.content().unwrap().as_ref(), &spki[..]);
    let cert = Certificate::decode(&data).unwrap();
    assert_eq!(cert.public_key.as_ref(), &spki[..]);
}

// ── p1: resolve, the file-ng shape ──────────────────────────────────────

struct World {
    root: Ed25519Signer,
    ca: Ed25519Signer,
    ca_cert: Certificate,
    enc_secret: [u8; 32],
}

async fn cert_wire(name: &Name, key: &[u8], by: &Ed25519Signer, until_ns: u64) -> Bytes {
    crate::encode_cert_data(name, key, by, 0, until_ns)
        .await
        .unwrap()
}

impl World {
    async fn new() -> Self {
        let root = Ed25519Signer::from_seed(&[1u8; 32], n("/alice/KEY/r"));
        let ca = Ed25519Signer::from_seed(&[2u8; 32], n("/alice/CA/KEY/c"));
        let ca_wire = cert_wire(
            &n("/alice/CA/KEY/c/NDNCERT/v=1"),
            &ca.public_key_bytes(),
            &root,
            u64::MAX,
        )
        .await;
        let ca_cert = Certificate::decode(&Data::decode(ca_wire).unwrap()).unwrap();
        Self {
            root,
            ca,
            ca_cert,
            enc_secret: [5u8; 32],
        }
    }

    fn enc_public(&self) -> [u8; 32] {
        x25519_public(self.enc_secret)
    }

    /// A context for `/alice` with `roles` and `revoked`, adopted by a fresh
    /// validator holding the CA certificate.
    async fn ctx(
        &self,
        roles: &[(KeyRole, Name)],
        revoked: &[Name],
    ) -> (Arc<SignedTrustContext>, Validator) {
        let mut ctx = SignedTrustContext::hierarchical(n("/alice"))
            .with_version(1)
            .with_ca_endpoint(n("/alice/CA"))
            // As the generated namespace schema: no hierarchy floor, so the
            // CA's key may sign `<ns>/32=enc/KEY/…` certificates.
            .schema_authoritative();
        for (r, k) in roles {
            ctx = ctx.with_key_role(*r, k.clone());
        }
        for r in revoked {
            ctx = ctx.with_revocation(r.clone());
        }
        let root_wire = cert_wire(
            &n("/alice/KEY/r/self/v=1"),
            &self.root.public_key_bytes(),
            &self.root,
            u64::MAX,
        )
        .await;
        let root_cert = Certificate::decode(&Data::decode(root_wire).unwrap()).unwrap();
        assert!(ctx.add_anchor(root_cert));
        let ctx = Arc::new(ctx);
        let keyring = Arc::new(Keyring::new());
        keyring.adopt(Arc::clone(&ctx)).unwrap();
        let cache = Arc::new(CertCache::new());
        cache.insert(self.ca_cert.clone());
        (ctx, Validator::with_keyring(keyring, cache, None, 5))
    }

    async fn enc_cert(&self, key: &Name, content: &[u8], until_ns: u64) -> Data {
        let name = key.clone().append("NDNCERT").append_version(7);
        Data::decode(cert_wire(&name, content, &self.ca, until_ns).await).unwrap()
    }
}

#[tokio::test]
async fn p1_resolve_file_ng_shape() {
    let w = World::new().await;
    let key = alice_enc();
    let listed = [(KeyRole::PERSON_ENCRYPTION, key.clone())];
    let spki = wrap_x25519(&w.enc_public());
    let good = w.enc_cert(&key, &spki, u64::MAX).await;
    let now = now_ms();

    // One code-3 entry: the key.
    let (ctx, v) = w.ctx(&listed, &[]).await;
    let got: PersonEncKey = resolve(&ctx, &good, &v, now).await.unwrap();
    assert_eq!(got.key, key);
    assert_eq!(got.cert, *good.name);
    assert_eq!(got.public, w.enc_public());
    let digest = Sha256::digest(w.enc_public());
    assert_eq!(got.id, KeyId(digest[..8].try_into().unwrap()));
    assert_eq!(KeyId::of(&w.enc_public()), got.id);
    assert!(got.not_after_ms > now);

    // Zero.
    let (ctx, v) = w.ctx(&[], &[]).await;
    refused(
        resolve(&ctx, &good, &v, now).await,
        "enc-no-key",
        NextStep::AskOwner,
        1,
    );
    // Two.
    let two = [
        (KeyRole::PERSON_ENCRYPTION, key.clone()),
        (
            KeyRole::PERSON_ENCRYPTION,
            n("/alice/32=enc/KEY/8899aabbccddeeff"),
        ),
    ];
    let (ctx, v) = w.ctx(&two, &[]).await;
    refused(
        resolve(&ctx, &good, &v, now).await,
        "enc-ambiguous",
        NextStep::AskOwner,
        2,
    );
    // Misnamed listing, and a certificate of another key.
    let bad = n(&format!("/alice/enc/KEY/{ID}"));
    let (ctx, v) = w.ctx(&[(KeyRole::PERSON_ENCRYPTION, bad)], &[]).await;
    refused(
        resolve(&ctx, &good, &v, now).await,
        "enc-misnamed",
        NextStep::AskOwner,
        3,
    );
    let (ctx, v) = w.ctx(&listed, &[]).await;
    let other = w
        .enc_cert(&n("/alice/32=enc/KEY/8899aabbccddeeff"), &spki, u64::MAX)
        .await;
    refused(
        resolve(&ctx, &other, &v, now).await,
        "enc-misnamed",
        NextStep::AskOwner,
        3,
    );
    // An Ed25519 certificate under the key's name.
    let ed = w.enc_cert(&key, &wrap_ed25519(&[8u8; 32]), u64::MAX).await;
    refused(
        resolve(&ctx, &ed, &v, now).await,
        "enc-wrong-key-type",
        NextStep::AskOwner,
        4,
    );
    // Revoked key, and revoked certificate.
    let (ctx, v) = w.ctx(&listed, std::slice::from_ref(&key)).await;
    refused(
        resolve(&ctx, &good, &v, now).await,
        "enc-revoked",
        NextStep::AskOwner,
        6,
    );
    let (ctx, v) = w.ctx(&listed, &[(*good.name).clone()]).await;
    refused(
        resolve(&ctx, &good, &v, now).await,
        "enc-revoked",
        NextStep::AskOwner,
        6,
    );
    // Expired.
    let (ctx, v) = w.ctx(&listed, &[]).await;
    let old = w.enc_cert(&key, &spki, 1_000_000_000_000).await;
    refused(
        resolve(&ctx, &old, &v, now).await,
        "enc-expired",
        NextStep::RetryLater,
        1,
    );
    // A CA that is not the context's.
    let foreign = Ed25519Signer::from_seed(&[4u8; 32], n("/alice/CA/KEY/c"));
    let forged = Data::decode(
        cert_wire(
            &key.clone().append("NDNCERT").append_version(8),
            &spki,
            &foreign,
            u64::MAX,
        )
        .await,
    )
    .unwrap();
    refused(
        resolve(&ctx, &forged, &v, now).await,
        "enc-unchained",
        NextStep::AskOwner,
        5,
    );
    let mallory = Ed25519Signer::from_seed(&[6u8; 32], n("/mallory/CA/KEY/m"));
    let name = key.clone().append("NDNCERT").append_version(9);
    let by_mallory = Data::decode(cert_wire(&name, &spki, &mallory, u64::MAX).await).unwrap();
    refused(
        resolve(&ctx, &by_mallory, &v, now).await,
        "enc-unchained",
        NextStep::AskOwner,
        5,
    );
}

/// A walk never takes an X25519 certificate as an issuer.
#[tokio::test]
async fn walk_refuses_an_x25519_issuer() {
    let w = World::new().await;
    let key = alice_enc();
    let (_ctx, v) = w
        .ctx(&[(KeyRole::PERSON_ENCRYPTION, key.clone())], &[])
        .await;
    let enc_cert = w
        .enc_cert(&key, &wrap_x25519(&w.enc_public()), u64::MAX)
        .await;
    v.cert_cache()
        .insert(Certificate::decode(&enc_cert).unwrap());
    let forger = Ed25519Signer::from_seed(&[11u8; 32], key.clone());
    let wire = DataBuilder::new(n("/alice/32=enc/x"), b"payload").sign_sync(
        SignatureType::SignatureEd25519,
        Some(&key),
        |region| forger.sign_sync(region).unwrap(),
    );
    let data = Data::decode(wire).unwrap();
    match v.validate_chain(&data).await {
        ValidationResult::Invalid(TrustError::NotASigningKey) => {}
        other => panic!("{other:?}"),
    }
}

// ── EncKeys ─────────────────────────────────────────────────────────────

fn file_pib(dir: &tempfile::TempDir) -> Arc<FilePib> {
    Arc::new(FilePib::create(dir.path().join("pib"), None, KeyStore::File).unwrap())
}

fn grant_name(kid: &Name, r: u8) -> Name {
    let ns = Name::from_components(kid.components()[..kid.len() - 3].iter().cloned());
    ns.append_component(NameComponent::keyword(Bytes::from_static(b"enc")))
        .append_component(NameComponent::keyword(Bytes::from_static(b"grant")))
        .append_component(kid.components()[kid.len() - 1].clone())
        .append_component(NameComponent::generic(Bytes::copy_from_slice(&[r; 16])))
}

fn grant_data(name: &Name, grant: &EncGrant) -> Data {
    let signer = Ed25519Signer::from_seed(&[12u8; 32], n("/alice/admin/root/KEY/k"));
    let wire = DataBuilder::new(name.clone(), &grant.encode()).sign_sync(
        SignatureType::SignatureEd25519,
        Some(signer.key_name()),
        |region| signer.sign_sync(region).unwrap(),
    );
    Data::decode(wire).unwrap()
}

fn person_key(key: &Name, public: [u8; 32]) -> PersonEncKey {
    PersonEncKey {
        key: key.clone(),
        cert: key.clone().append("NDNCERT").append_version(1),
        public,
        id: KeyId::of(&public),
        not_after_ms: u64::MAX,
    }
}

// ── x2: EncGrant ────────────────────────────────────────────────────────

#[test]
fn x2_grant_codec_length_and_aad() {
    let root_dir = tempfile::tempdir().unwrap();
    let root = EncKeys::open(file_pib(&root_dir));
    let dev_dir = tempfile::tempdir().unwrap();
    let dev = EncKeys::open(file_pib(&dev_dir));

    let key = alice_enc();
    let public = root.generate(&key).unwrap();
    let (delivery, delivery_pub) = dev.make_delivery(&n("/alice/member/phone")).unwrap();
    assert!(delivery.has_prefix(&n("/alice/member/phone/32=enc")));
    assert_eq!(delivery.len(), 5);

    let gname = grant_name(&key, 1);
    let grant = root.grant(&key, &delivery_pub, &gname).unwrap();
    assert_eq!(grant.key, key);
    let enc = grant.encode();
    let back = EncGrant::decode(&enc).unwrap();
    assert_eq!(back.key, grant.key);
    assert_eq!(back.wrap, grant.wrap);

    // ENC_WRAP of 91 or 93 octets.
    for len in [91usize, 93] {
        let mut v = Vec::new();
        let name = key.encode_to_tlv();
        let mut inner = name.to_vec();
        inner.push(0xFD);
        inner.extend_from_slice(&0x0409u16.to_be_bytes());
        inner.push(len as u8);
        inner.extend(std::iter::repeat_n(0u8, len));
        v.push(0xFD);
        v.extend_from_slice(&0x0408u16.to_be_bytes());
        v.push(inner.len() as u8);
        v.extend_from_slice(&inner);
        refused(
            EncGrant::decode(&v),
            "enc-grant-bad",
            NextStep::FixRequest,
            8,
        );
    }
    // A grant for a name not of the KeyRole-3 shape.
    let wrong = EncGrant {
        key: n("/alice/member/phone/KEY/k"),
        wrap: grant.wrap,
    };
    refused(
        EncGrant::decode(&wrong.encode()),
        "enc-grant-bad",
        NextStep::FixRequest,
        8,
    );

    // Opens under its name; re-named, it does not.
    let cert = person_key(&key, public);
    let renamed = grant_data(&grant_name(&key, 2), &grant);
    assert!(dev.apply_grant(&renamed, &cert, &delivery).is_err());
    assert!(dev.held().unwrap().iter().all(|(k, _)| *k != key));
    assert_eq!(
        dev.apply_grant(&grant_data(&gname, &grant), &cert, &delivery)
            .unwrap(),
        key
    );
    assert!(
        dev.held()
            .unwrap()
            .contains(&(key.clone(), KeyId::of(&public)))
    );

    // A grant whose secret is not the certificate's.
    let other = person_key(&key, [9u8; 32]);
    let dev2_dir = tempfile::tempdir().unwrap();
    let dev2 = EncKeys::open(file_pib(&dev2_dir));
    let (d2, d2_pub) = dev2.make_delivery(&n("/alice/admin/laptop")).unwrap();
    let g2 = root.grant(&key, &d2_pub, &gname).unwrap();
    refused(
        dev2.apply_grant(&grant_data(&gname, &g2), &other, &d2),
        "enc-grant-bad",
        NextStep::FixRequest,
        8,
    );
    // The crate-private open binds the name.
    let rk = RecipientKey::from_bytes([1u8; 32]);
    let g3 = EncGrant::seal(&key, &[5u8; 32], &rk.public(), &gname).unwrap();
    assert_eq!(*g3.open(&rk, &gname).unwrap(), [5u8; 32]);
    assert!(g3.open(&rk, &grant_name(&key, 3)).is_err());
}

// ── x3–x6: agree ────────────────────────────────────────────────────────

fn ctx_v(version: u64, key: &Name, revoked: &[Name]) -> SignedTrustContext {
    let mut c = SignedTrustContext::hierarchical(n("/alice"))
        .with_version(version)
        .with_key_role(KeyRole::PERSON_ENCRYPTION, key.clone());
    for r in revoked {
        c = c.with_revocation(r.clone());
    }
    c
}

fn expected(secret: [u8; 32], eph: &[u8; 32], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let ss = curve25519_dalek::montgomery::MontgomeryPoint(*eph).mul_clamped(secret);
    let mut out = [0u8; 32];
    let full_info = [AGREE_LABEL, info].concat();
    Hkdf::<Sha256>::new(Some(salt), ss.as_bytes())
        .expand(&full_info, &mut out)
        .unwrap();
    out
}

/// One person key held under a file PIB; its secret read back for the test only.
fn agree_setup() -> (tempfile::TempDir, EncKeys, Name, EncHistory, [u8; 32]) {
    let dir = tempfile::tempdir().unwrap();
    let pib = file_pib(&dir);
    let keys = EncKeys::open(Arc::clone(&pib));
    let key = alice_enc();
    keys.generate(&key).unwrap();
    let secret: [u8; 32] = pib.secret(&key).unwrap().unwrap()[..].try_into().unwrap();
    let history = EncHistory::from_contexts(&[ctx_v(1, &key, &[])]);
    assert_eq!(history.current, Some(key.clone()));
    (dir, keys, key, history, secret)
}

#[test]
fn x3_agree_is_hkdf_with_label() {
    let (_d, keys, key, history, secret) = agree_setup();
    let eph = RecipientKey::from_bytes([33u8; 32]).public();
    let random: [u8; 32] = Sha256::digest(b"salt").into();
    for salt in [&[][..], &[0u8; 32][..], &random[..]] {
        let (public, out) = keys
            .agree(AgreeKey::Current, &history, &eph, salt, b"app")
            .unwrap();
        assert_eq!(public, x25519_public(secret));
        assert_eq!(*out, expected(secret, &eph, salt, b"app"));
    }
    let _ = key;
    refused(
        keys.agree(AgreeKey::Current, &history, &eph, &[0u8; 65], b""),
        "agree-bad-input",
        NextStep::FixRequest,
        10,
    );
    refused(
        keys.agree(AgreeKey::Current, &history, &eph, &[], &[0u8; 257]),
        "agree-bad-input",
        NextStep::FixRequest,
        10,
    );
    assert!(
        keys.agree(AgreeKey::Current, &history, &eph, &[0u8; 64], &[0u8; 256])
            .is_ok()
    );
}

fn hex32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

#[test]
fn x4_agree_refuses_bad_points() {
    let (_d, keys, _key, history, _secret) = agree_setup();
    let ff = "ff".repeat(30);
    let points = [
        "00".repeat(32),
        format!("01{}", "00".repeat(31)),
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800".to_string(),
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157".to_string(),
        format!("ec{ff}7f"),
        format!("ed{ff}7f"),
        format!("ee{ff}7f"),
    ];
    for p in &points {
        let u = hex32(p);
        let mut high = u;
        high[31] |= 0x80;
        for eph in [u, high] {
            let out = keys.agree(AgreeKey::Current, &history, &eph, b"", b"");
            if let Ok((_, k)) = &out {
                assert_ne!(**k, [0u8; 32]);
            }
            refused(out, "agree-bad-point", NextStep::FixRequest, 9);
        }
    }
}

#[test]
fn x5_agree_differs_from_kek() {
    let (_d, keys, _key, history, secret) = agree_setup();
    let eph = RecipientKey::from_bytes([44u8; 32]).public();
    let recipient = x25519_public(secret);
    let ss = curve25519_dalek::montgomery::MontgomeryPoint(eph).mul_clamped(secret);
    let kek = crate::confidentiality::x25519_kek(&ss, &eph, &recipient).unwrap();
    let mut kek_info = crate::confidentiality::X25519_KEK_LABEL.to_vec();
    kek_info.extend_from_slice(&eph);
    kek_info.extend_from_slice(&recipient);
    for salt in [&[][..], &[0u8; 32][..]] {
        for info in [&b""[..], b"x", &kek_info[..]] {
            let (_, out) = keys
                .agree(AgreeKey::Current, &history, &eph, salt, info)
                .unwrap();
            assert_ne!(&*out, kek.expose());
        }
    }
}

#[test]
fn x6_agree_by_name_and_id() {
    let dir = tempfile::tempdir().unwrap();
    let keys = EncKeys::open(file_pib(&dir));
    let k1 = alice_enc();
    let k2 = n("/alice/32=enc/KEY/8899aabbccddeeff");
    let k3 = n("/alice/32=enc/KEY/0123456789abcdef");
    let p1 = keys.generate(&k1).unwrap();
    let p2 = keys.generate(&k2).unwrap();
    // k1 retired at v2.
    let history = EncHistory::from_contexts(&[ctx_v(2, &k2, &[]), ctx_v(1, &k1, &[])]);
    assert_eq!(history.current, Some(k2.clone()));
    assert_eq!(history.known, vec![k2.clone(), k1.clone()]);
    let eph = RecipientKey::from_bytes([55u8; 32]).public();
    let (used, a) = keys
        .agree(AgreeKey::Named(&k1), &history, &eph, b"", b"i")
        .unwrap();
    assert_eq!(used, p1);
    let (used, b) = keys
        .agree(AgreeKey::Id(KeyId::of(&p1)), &history, &eph, b"", b"i")
        .unwrap();
    assert_eq!(used, p1);
    assert_eq!(*a, *b);
    let (used, _) = keys
        .agree(AgreeKey::Current, &history, &eph, b"", b"i")
        .unwrap();
    assert_eq!(used, p2);
    // k3 is well formed and of this namespace, never received here: it
    // may be the person's (a device that joined after it was retired
    // never saw it listed), so another device of the person may hold it.
    refused(
        keys.agree(AgreeKey::Named(&k3), &history, &eph, b"", b""),
        "agree-key-not-held",
        NextStep::UseOtherDevice,
        1,
    );
    refused(
        keys.agree(AgreeKey::Id(KeyId([0; 8])), &history, &eph, b"", b""),
        "agree-key-not-held",
        NextStep::UseOtherDevice,
        1,
    );
    // Provably not this person's: a key of another namespace, another
    // shape, or an escrow key.
    for foreign in [
        n("/bob/32=enc/KEY/0123456789abcdef"),
        n("/alice/32=enc/ESCROW/0123456789abcdef"),
        n("/alice/KEY/0123456789abcdef"),
        n("/alice/32=enc/KEY/not-an-id"),
    ] {
        refused(
            keys.agree(AgreeKey::Named(&foreign), &history, &eph, b"", b""),
            "agree-unknown-key",
            NextStep::FixRequest,
            11,
        );
    }
    // k3 listed (current) but never received here.
    let h3 = EncHistory::from_contexts(&[ctx_v(3, &k3, &[]), ctx_v(2, &k2, &[])]);
    refused(
        keys.agree(AgreeKey::Named(&k3), &h3, &eph, b"", b""),
        "agree-key-not-held",
        NextStep::UseOtherDevice,
        1,
    );
    // By id: k3 is known and not held, so an id held keys do not match
    // may be k3's (its id needs its public key).
    refused(
        keys.agree(AgreeKey::Id(KeyId([0; 8])), &h3, &eph, b"", b""),
        "agree-key-not-held",
        NextStep::UseOtherDevice,
        1,
    );
    refused(
        keys.agree(AgreeKey::Current, &h3, &eph, b"", b""),
        "agree-no-key",
        NextStep::AskOwner,
        7,
    );
    // The current key revoked; and no code-3 entry at all.
    let revoked = EncHistory::from_contexts(&[ctx_v(3, &k2, std::slice::from_ref(&k2))]);
    assert_eq!(revoked.current, None);
    refused(
        keys.agree(AgreeKey::Current, &revoked, &eph, b"", b""),
        "agree-no-key",
        NextStep::AskOwner,
        7,
    );
    assert!(
        keys.agree(AgreeKey::Named(&k2), &revoked, &eph, b"", b"")
            .is_ok()
    );
    let empty = EncHistory::from_contexts(&[SignedTrustContext::hierarchical(n("/alice"))]);
    refused(
        keys.agree(AgreeKey::Current, &empty, &eph, b"", b""),
        "agree-no-key",
        NextStep::AskOwner,
        7,
    );
}

/// A history that names a delivery or escrow key, even one held here, never
/// lets `agree` use its private half.
#[test]
fn agree_refuses_a_history_naming_no_person_key() {
    let dir = tempfile::tempdir().unwrap();
    let keys = EncKeys::open(file_pib(&dir));
    let (delivery, dp) = keys.make_delivery(&n("/alice/member/phone")).unwrap();
    let eph = RecipientKey::from_bytes([55u8; 32]).public();
    let history = EncHistory {
        namespace: Some(n("/alice")),
        current: Some(delivery.clone()),
        known: vec![delivery.clone()],
    };
    for which in [
        AgreeKey::Current,
        AgreeKey::Named(&delivery),
        AgreeKey::Id(KeyId::of(&dp)),
    ] {
        refused(
            keys.agree(which, &history, &eph, b"", b""),
            "agree-unknown-key",
            NextStep::FixRequest,
            11,
        );
    }
}

/// Review F2: a history whose keys are not of its namespace (or that names
/// none) never lets `agree` use a person key of another namespace held in
/// the same PIB.
#[test]
fn agree_refuses_a_history_naming_another_namespaces_key() {
    let dir = tempfile::tempdir().unwrap();
    let keys = EncKeys::open(file_pib(&dir));
    let bob = n("/bob/32=enc/KEY/0123456789abcdef");
    keys.generate(&bob).unwrap();
    let eph = RecipientKey::from_bytes([55u8; 32]).public();
    for namespace in [Some(n("/alice")), None] {
        let history = EncHistory {
            namespace,
            current: Some(bob.clone()),
            known: vec![bob.clone()],
        };
        for which in [AgreeKey::Current, AgreeKey::Named(&bob)] {
            refused(
                keys.agree(which, &history, &eph, b"", b""),
                "agree-unknown-key",
                NextStep::FixRequest,
                11,
            );
        }
    }
}

// ── x7: custody ─────────────────────────────────────────────────────────

#[test]
fn x7_custody_follows_the_pib() {
    let key = alice_enc();
    // Keychain when new keys go to the keeper.
    let dir = tempfile::tempdir().unwrap();
    let keeper = Arc::new(MemoryKeeper::new());
    let pib = Arc::new(
        FilePib::create(
            dir.path().join("pib"),
            Some(keeper.clone()),
            KeyStore::OsKeyring,
        )
        .unwrap(),
    );
    let keys = EncKeys::open(Arc::clone(&pib));
    keys.generate(&key).unwrap();
    assert_eq!(
        pib.secret_custody(&key).unwrap(),
        Some(KeyCustody::OsKeyring)
    );
    assert!(!keeper.is_empty());

    // The file otherwise; protect_all moves it.
    let dir = tempfile::tempdir().unwrap();
    let keeper = Arc::new(MemoryKeeper::new());
    let pib = Arc::new(
        FilePib::create(dir.path().join("pib"), Some(keeper.clone()), KeyStore::File).unwrap(),
    );
    let keys = EncKeys::open(Arc::clone(&pib));
    let public = keys.generate(&key).unwrap();
    assert_eq!(pib.secret_custody(&key).unwrap(), Some(KeyCustody::File));
    pib.protect_all().unwrap();
    assert_eq!(
        pib.secret_custody(&key).unwrap(),
        Some(KeyCustody::OsKeyring)
    );
    assert_eq!(
        keys.held().unwrap(),
        vec![(key.clone(), KeyId::of(&public))]
    );

    // A held key is never replaced.
    assert!(keys.generate(&key).is_err());
    // A name of the wrong shape.
    refused(
        keys.generate(&n("/alice/KEY/k")),
        "enc-misnamed",
        NextStep::AskOwner,
        3,
    );
}

/// Eight followers applying one grant at once keep one copy that opens: the
/// check-then-store of each kept item is one critical section, so no writer's
/// sealed file ends up under another's keychain entry.
#[test]
fn concurrent_grants_keep_one_key_that_opens() {
    let key = alice_enc();
    let root_dir = tempfile::tempdir().unwrap();
    let root = EncKeys::open(file_pib(&root_dir));
    let public = root.generate(&key).unwrap();
    let cert = Arc::new(person_key(&key, public));
    let history = EncHistory::from_contexts(&[ctx_v(1, &key, &[])]);
    let eph = x25519_public([3u8; 32]);
    for round in 0..200 {
        let dir = tempfile::tempdir().unwrap();
        let keeper = Arc::new(MemoryKeeper::new());
        let pib = Arc::new(
            FilePib::create(dir.path().join("pib"), Some(keeper), KeyStore::OsKeyring).unwrap(),
        );
        let dev = Arc::new(EncKeys::open(pib));
        let (delivery, delivery_pub) = dev.make_delivery(&n("/alice/member/phone")).unwrap();
        let gname = grant_name(&key, 1);
        let grant = Arc::new(grant_data(
            &gname,
            &root.grant(&key, &delivery_pub, &gname).unwrap(),
        ));
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let (dev, grant, cert, delivery, barrier) = (
                    Arc::clone(&dev),
                    Arc::clone(&grant),
                    Arc::clone(&cert),
                    delivery.clone(),
                    Arc::clone(&barrier),
                );
                std::thread::spawn(move || {
                    barrier.wait();
                    dev.apply_grant(&grant, &cert, &delivery)
                })
            })
            .collect();
        for t in threads {
            assert_eq!(t.join().unwrap().unwrap(), key, "round {round}");
        }
        let held = dev
            .held()
            .unwrap_or_else(|e| panic!("round {round}: {}", e.why));
        assert_eq!(
            held.iter().filter(|(k, _)| *k == key).collect::<Vec<_>>(),
            vec![&(key.clone(), KeyId::of(&public))],
            "round {round}"
        );
        dev.agree(AgreeKey::Current, &history, &eph, b"", b"")
            .unwrap_or_else(|e| panic!("round {round}: {}", e.why));
    }
}

#[test]
fn open_escrowed_derives_the_escrow_key_and_never_stores_it() {
    let dir = tempfile::tempdir().unwrap();
    let pib = file_pib(&dir);
    let keys = EncKeys::open(Arc::clone(&pib));
    let seed = [0x7fu8; 32];
    let esc = n(&format!("/alice/32=enc/ESCROW/{ID}"));
    let public = RecoverySeedRef(&seed).escrow_public();
    let mut okm = [0u8; 32];
    Hkdf::<Sha256>::new(None, &seed)
        .expand(ESCROW_LABEL, &mut okm)
        .unwrap();
    okm[0] &= 248;
    okm[31] &= 127;
    okm[31] |= 64;
    assert_eq!(public, x25519_public(okm));
    assert_eq!(ESCROW_LABEL, b"ndn/enc-escrow");
    // The root grants two keys to escrow; a third grant's certificate
    // carries another public key, so it is not stored: it is of the current
    // key. Of an earlier one, both are held.
    let root_dir = tempfile::tempdir().unwrap();
    let root = EncKeys::open(file_pib(&root_dir));
    let k1 = alice_enc();
    let k2 = n("/alice/32=enc/KEY/8899aabbccddeeff");
    let k3 = n("/alice/32=enc/KEY/0123456789abcdef");
    let p1 = root.generate(&k1).unwrap();
    let p2 = root.generate(&k2).unwrap();
    root.generate(&k3).unwrap();
    let g = |k: &Name, r: u8| {
        grant_data(
            &grant_name(k, r),
            &root.grant(k, &public, &grant_name(k, r)).unwrap(),
        )
    };
    let of = |k: &Name, r: u8, public: [u8; 32], earlier: bool| EscrowGrant {
        grant: g(k, r),
        key: k.clone(),
        public: Some(public),
        earlier,
    };
    let grants = vec![
        of(&k1, 4, p1, true),
        of(&k2, 5, p2, true),
        of(&k3, 6, p1, false),
    ];
    let mut opened = keys
        .open_escrowed(&RecoverySeedRef(&seed), &esc, &grants)
        .unwrap();
    opened.sort();
    let mut want = vec![k1.clone(), k2.clone()];
    want.sort();
    assert_eq!(opened, want);
    // The opened keys are held; the escrow secret is nowhere in the PIB.
    assert!(pib.secret(&esc).unwrap().is_none());
    let held: Vec<Name> = keys.held().unwrap().into_iter().map(|(k, _)| k).collect();
    assert_eq!(held, want);
    assert!(
        pib.list_secrets()
            .unwrap()
            .iter()
            .all(|s| pib.secret(s).unwrap().unwrap()[..] != okm[..])
    );
    refused(
        keys.open_escrowed(&RecoverySeedRef(&seed), &k1, &grants),
        "enc-misnamed",
        NextStep::AskOwner,
        3,
    );

    // No certificate at hand, or one of other bits: whatever opens is held.
    let other = tempfile::tempdir().unwrap();
    let other = EncKeys::open(file_pib(&other));
    let p2_other = other.generate(&k2).unwrap();
    let id = KeyId::of(&p2_other);
    let name = grant_name(&k2, 7);
    let sealed = other.grant_bits(&k2, id, &public, &name).unwrap();
    let two = [
        EscrowGrant {
            grant: grant_data(&name, &sealed),
            key: k2.clone(),
            public: None,
            earlier: true,
        },
        of(&k2, 5, p2_other, true),
    ];
    let new = tempfile::tempdir().unwrap();
    let new = EncKeys::open(file_pib(&new));
    let opened = new.open_escrowed(&RecoverySeedRef(&seed), &esc, &two);
    assert_eq!(opened.unwrap(), std::slice::from_ref(&k2));
    let all = new.person_keys(&n("/alice")).unwrap();
    assert_eq!(all, [(k2.clone(), id), (k2, KeyId::of(&p2))]);
}

// ── u1–u5: the reader tag and EncKeys::unwrap (§13.4) ───────────────────

/// The packet of earlier keys: the most it gives fits one Data packet, one more is refused; only a
/// key the caller lets through is kept, a held one stays as it is, and it opens under its own name
/// and for its own device alone.
#[test]
fn earlier_keys_are_given_to_one_device_in_one_packet() {
    let (rd, dd) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (root, dev) = (EncKeys::open(file_pib(&rd)), EncKeys::open(file_pib(&dd)));
    let ns = n("/alice");
    let keys: Vec<Name> = (0..=OLDER_KEYS_MAX)
        .map(|_| {
            let key = crate::enc_key_name(&ns).unwrap();
            root.generate(&key).unwrap();
            key
        })
        .collect();
    let (to, public) = dev.make_delivery(&n("/alice/member/phone")).unwrap();
    let name = n("/alice/32=enc/32=grant/32=older/x").append_version(1);
    let packet = |name: &Name, content: &Bytes| {
        Data::decode(DataBuilder::new(name.clone(), content).build()).unwrap()
    };

    let all = root.person_keys(&ns).unwrap();
    let of = |key: &Name| all.iter().find(|(k, _)| k == key).unwrap().clone();
    let full = root
        .older(&ns, &all[..OLDER_KEYS_MAX], &public, &name)
        .unwrap();
    assert!(packet(&name, &full).raw().len() + 512 < 8800);
    let more = root.older(&ns, &all, &public, &name);
    refused(more, "enc-grant-bad", NextStep::FixRequest, 8);

    let [one, other] = [of(&keys[0]), of(&keys[1])];
    let pair = [one.clone(), other.clone()];
    let two = packet(&name, &root.older(&ns, &pair, &public, &name).unwrap());
    let given = dev
        .apply_older(&two, &ns, &to, |k, _| *k == keys[0], |_, _| false)
        .unwrap();
    assert_eq!(given, [(one.0.clone(), one.1, true)]);
    let given = dev
        .apply_older(&two, &ns, &to, |_, _| true, |_, _| false)
        .unwrap();
    assert_eq!(given, [(one.0, one.1, false), (other.0, other.1, true)]);

    let moved = packet(&name.clone().append("y"), two.content().unwrap());
    let other = dev.make_delivery(&n("/alice/member/tv")).unwrap().0;
    for (packet, via) in [(&moved, &to), (&two, &other)] {
        let opened = dev.apply_older(packet, &ns, via, |_, _| true, |_, _| false);
        refused(opened, "enc-grant-bad", NextStep::FixRequest, 8);
    }
}

/// Two devices give different bits for one key, in either order: both are held, over a new start
/// too, and what is sealed to either opens; the one that a certificate vouches for takes the name.
#[test]
fn bits_given_for_a_held_key_stand_beside_it() {
    let ns = n("/alice");
    let key = crate::enc_key_name(&ns).unwrap();
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let [true_one, false_one] = [&dirs[0], &dirs[1]].map(|d| {
        let keys = EncKeys::open(file_pib(d));
        let public = keys.generate(&key).unwrap();
        (keys, public)
    });
    let dev = EncKeys::open(file_pib(&dirs[2]));
    let (to, delivery) = dev.make_delivery(&n("/alice/member/phone")).unwrap();
    let give = |to_dev: &EncKeys, of: &(EncKeys, [u8; 32]), v: u64, certified: bool| {
        let name = n("/alice/32=enc/32=grant/32=older/x").append_version(v);
        let what = of.0.person_keys(&ns).unwrap();
        let content = of.0.older(&ns, &what, &delivery, &name).unwrap();
        let data = Data::decode(DataBuilder::new(name, &content).build()).unwrap();
        let is_true = |_: &Name, p: &[u8; 32]| certified && *p == true_one.1;
        to_dev
            .apply_older(&data, &ns, &to, |_, _| true, is_true)
            .unwrap()
    };
    let history = EncHistory {
        namespace: Some(ns.clone()),
        current: None,
        known: vec![key.clone()],
    };
    let eph = RecipientKey::from_bytes([7; 32]).public();
    let named = |keys: &EncKeys| {
        keys.agree(AgreeKey::Named(&key), &history, &eph, b"", b"")
            .unwrap()
            .0
    };
    let false_id = KeyId::of(&false_one.1);
    assert_eq!(
        give(&dev, &false_one, 1, false),
        [(key.clone(), false_id, true)]
    );
    assert_eq!(give(&dev, &true_one, 2, false).len(), 1);
    assert_eq!(
        give(&dev, &false_one, 3, false),
        [(key.clone(), false_id, false)]
    );
    assert_eq!(
        named(&dev),
        false_one.1,
        "nothing tells which is the true one"
    );

    let dev = EncKeys::open(file_pib(&dirs[2]));
    for public in [true_one.1, false_one.1] {
        let by_id = AgreeKey::Id(KeyId::of(&public));
        let used = dev.agree(by_id, &history, &eph, b"", b"").unwrap().0;
        assert_eq!(used, public);
        let t = [5; 32];
        let tags = dev
            .reader_tags(&history, &RecipientKey::from_bytes(t).public())
            .unwrap();
        assert!(tags.contains(&reader_tag_for(&t, &public).unwrap()));
    }
    assert_eq!(
        dev.held()
            .unwrap()
            .iter()
            .filter(|(k, _)| *k == key)
            .count(),
        1
    );

    give(&dev, &true_one, 4, true);
    assert_eq!(named(&dev), true_one.1);
    give(&dev, &false_one, 5, true);
    assert_eq!(named(&dev), true_one.1);
    let ids: Vec<KeyId> = dev.person_keys(&ns).unwrap().iter().map(|k| k.1).collect();
    assert_eq!(ids, [KeyId::of(&true_one.1), false_id], "none is lost");
}

use crate::confidentiality::{ContentKey, X25519_KEK_LABEL};
use crate::person_enc::{EscrowGrant, TAG_LABEL};
use crate::{WRAPPED_LEN, reader_tag_for, wrap_key_packet, x25519_point_ok};

const OLD_ID: &str = "8899aabbccddeeff";

fn alice_old() -> Name {
    n(&format!("/alice/32=enc/KEY/{OLD_ID}"))
}

/// A key packet Name `/alice/32=key/<lid>/<A vd>/<B>/162=<vd>`.
fn packet_name(b: &[u8; 16]) -> Name {
    n("/alice")
        .append_component(NameComponent::keyword(Bytes::from_static(b"key")))
        .append_component(NameComponent::generic(Bytes::copy_from_slice(&[1u8; 16])))
        .append_component(NameComponent::generic(Bytes::copy_from_slice(&[2u8; 32])))
        .append_component(NameComponent::generic(Bytes::copy_from_slice(b)))
        .append_component(NameComponent::new(162, Bytes::copy_from_slice(&[3u8; 32])))
}

fn aad(name: &Name) -> Bytes {
    Name::from_components(name.components()[..name.len() - 1].iter().cloned()).encode_to_tlv()
}

/// The tag by hand: HKDF-SHA256(X25519(t, R), none, label ‖ t_pub ‖ R)[..16].
fn tag_by_hand(t: [u8; 32], reader: &[u8; 32]) -> [u8; 16] {
    let ss = curve25519_dalek::montgomery::MontgomeryPoint(*reader).mul_clamped(t);
    let info = [TAG_LABEL, &x25519_public(t), reader].concat();
    let mut out = [0u8; 16];
    Hkdf::<Sha256>::new(None, ss.as_bytes())
        .expand(&info, &mut out)
        .unwrap();
    out
}

struct Reader {
    _dir: tempfile::TempDir,
    pib: Arc<FilePib>,
    keys: EncKeys,
    history: EncHistory,
    own: SignedTrustContext,
}

fn admin() -> Name {
    n("/alice/admin/laptop/KEY/k")
}

/// Alice's device holding her retired key (v1) and current key (v2).
fn reader() -> Reader {
    let dir = tempfile::tempdir().unwrap();
    let pib = file_pib(&dir);
    let keys = EncKeys::open(Arc::clone(&pib));
    keys.generate(&alice_old()).unwrap();
    keys.generate(&alice_enc()).unwrap();
    let own = ctx_v(2, &alice_enc(), &[]);
    let history =
        EncHistory::from_contexts(&[ctx_v(1, &alice_old(), &[]), ctx_v(2, &alice_enc(), &[])]);
    Reader {
        _dir: dir,
        pib,
        keys,
        history,
        own,
    }
}

impl Reader {
    fn public(&self, k: &Name) -> [u8; 32] {
        let s: [u8; 32] = self.pib.secret(k).unwrap().unwrap()[..].try_into().unwrap();
        x25519_public(s)
    }

    /// A key packet for `to` under tag key `t`: its Name and WRAPPED of `ck`.
    fn packet(t: [u8; 32], to: &[u8; 32], ck: &ContentKey) -> (Name, [u8; WRAPPED_LEN]) {
        let name = packet_name(&reader_tag_for(&t, to).unwrap());
        let w = wrap_key_packet(to, ck, &aad(&name)).unwrap();
        (name, w)
    }

    fn unwrap(
        &self,
        name: &Name,
        t: [u8; 32],
        w: &[u8; WRAPPED_LEN],
    ) -> Result<(Name, ContentKey), Refused> {
        self.keys.unwrap(
            &self.history,
            &self.own,
            &admin(),
            name,
            &x25519_public(t),
            w,
        )
    }
}

#[test]
fn u1_tag_by_hand_and_unwrap_current_then_retired() {
    let r = reader();
    let t = [7u8; 32];
    let ck = ContentKey::from_bytes([9u8; 32]);
    for k in [alice_enc(), alice_old()] {
        let public = r.public(&k);
        assert_eq!(
            reader_tag_for(&t, &public).unwrap(),
            tag_by_hand(t, &public)
        );
        let (name, w) = Reader::packet(t, &public, &ck);
        let (used, got) = r.unwrap(&name, t, &w).unwrap();
        assert_eq!(used, k);
        assert_eq!(got.expose(), ck.expose());
    }
    // A delivery key held here, and the escrow key: never candidates.
    let (_, delivery) = r.keys.make_delivery(&n("/alice/admin/laptop")).unwrap();
    let escrow = RecoverySeedRef(&[5u8; 32]).escrow_public();
    for to in [delivery, escrow] {
        let (name, w) = Reader::packet(t, &to, &ck);
        refused(
            r.unwrap(&name, t, &w).map(|x| x.0),
            "unwrap-not-a-reader",
            NextStep::AskOwner,
            8,
        );
    }
}

fn x4_points() -> Vec<[u8; 32]> {
    let ff = "ff".repeat(30);
    let mut out = Vec::new();
    for p in [
        "00".repeat(32),
        format!("01{}", "00".repeat(31)),
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800".to_string(),
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157".to_string(),
        format!("ec{ff}7f"),
        format!("ed{ff}7f"),
        format!("ee{ff}7f"),
    ] {
        let u = hex32(&p);
        let mut high = u;
        high[31] |= 0x80;
        out.extend([u, high]);
    }
    out
}

#[test]
fn u2_bad_points_refuse_14() {
    let r = reader();
    let t = [7u8; 32];
    let ck = ContentKey::from_bytes([9u8; 32]);
    let points = x4_points();
    assert_eq!(points.len(), 14);
    let (name, good) = Reader::packet(t, &r.public(&alice_enc()), &ck);
    for p in &points {
        assert!(!x25519_point_ok(p));
        let mut w = good;
        w[..32].copy_from_slice(p);
        refused(
            r.unwrap(&name, t, &w).map(|x| x.0),
            "unwrap-bad-point",
            NextStep::FixRequest,
            14,
        );
        refused(
            reader_tag_for(&t, p),
            "unwrap-bad-point",
            NextStep::FixRequest,
            14,
        );
        refused(
            wrap_key_packet(p, &ck, b"x"),
            "unwrap-bad-point",
            NextStep::FixRequest,
            14,
        );
    }
    assert!(x25519_point_ok(&r.public(&alice_enc())));
}

#[test]
fn u3_aad_changed_by_one_octet_refuses_15() {
    let r = reader();
    let t = [7u8; 32];
    let ck = ContentKey::from_bytes([9u8; 32]);
    let public = r.public(&alice_enc());
    let (name, w) = Reader::packet(t, &public, &ck);
    // Another <A vd> (one octet), same B: the AAD differs.
    let c = name.components();
    let mut vd = c[3].value.to_vec();
    vd[0] ^= 1;
    let moved = Name::from_components(
        c[..3]
            .iter()
            .cloned()
            .chain([NameComponent::generic(Bytes::from(vd))])
            .chain(c[4..].iter().cloned()),
    );
    refused(
        r.unwrap(&moved, t, &w).map(|x| x.0),
        "unwrap-tampered",
        NextStep::FixRequest,
        15,
    );
    // The last component (the version digest) is outside the AAD.
    let other_vd = Name::from_components(
        c[..5]
            .iter()
            .cloned()
            .chain([NameComponent::new(162, Bytes::copy_from_slice(&[4u8; 32]))]),
    );
    assert!(r.unwrap(&other_vd, t, &w).is_ok());
}

#[test]
fn u4_no_candidate_by_device() {
    let dir = tempfile::tempdir().unwrap();
    let keys = EncKeys::open(file_pib(&dir));
    keys.generate(&alice_old()).unwrap();
    // The context lists alice_enc, which this device does not hold.
    let own = ctx_v(2, &alice_enc(), &[]);
    let history =
        EncHistory::from_contexts(&[ctx_v(1, &alice_old(), &[]), ctx_v(2, &alice_enc(), &[])]);
    let t = [7u8; 32];
    let stranger = RecipientKey::from_bytes([66u8; 32]).public();
    let ck = ContentKey::from_bytes([9u8; 32]);
    let (name, w) = Reader::packet(t, &stranger, &ck);
    let tp = x25519_public(t);
    refused(
        keys.unwrap(&history, &own, &admin(), &name, &tp, &w)
            .map(|x| x.0),
        "enc-grant-missing",
        NextStep::RetryLater,
        2,
    );
    let revoking = ctx_v(2, &alice_enc(), &[admin()]);
    refused(
        keys.unwrap(&history, &revoking, &admin(), &name, &tp, &w)
            .map(|x| x.0),
        "unwrap-not-a-reader",
        NextStep::AskOwner,
        8,
    );
    refused(
        keys.unwrap(&history, &own, &n("/alice/guest/tv/KEY/k"), &name, &tp, &w)
            .map(|x| x.0),
        "agree-key-not-held",
        NextStep::UseOtherDevice,
        1,
    );
    // Every listed key held.
    let r = reader();
    refused(
        r.unwrap(&name, t, &w).map(|x| x.0),
        "unwrap-not-a-reader",
        NextStep::AskOwner,
        8,
    );
}

#[test]
fn u5_agree_never_yields_kek_or_tag() {
    let r = reader();
    let k = alice_enc();
    let secret: [u8; 32] = r.pib.secret(&k).unwrap().unwrap()[..].try_into().unwrap();
    let public = x25519_public(secret);
    let t = [7u8; 32];
    let t_pub = x25519_public(t);
    let ck = ContentKey::from_bytes([9u8; 32]);
    let (name, w) = Reader::packet(t, &public, &ck);
    let eph: [u8; 32] = w[..32].try_into().unwrap();
    let ss = curve25519_dalek::montgomery::MontgomeryPoint(eph).mul_clamped(secret);
    let kek = crate::confidentiality::x25519_kek(&ss, &eph, &public).unwrap();
    let tag = reader_tag_for(&t, &public).unwrap();
    let kek_info = [X25519_KEK_LABEL, &eph, &public].concat();
    let tag_info = [TAG_LABEL, &t_pub, &public].concat();
    let infos: Vec<&[u8]> = vec![
        b"",
        X25519_KEK_LABEL,
        &kek_info,
        &tag_info,
        &kek_info[13..],
        &tag_info[13..],
    ];
    let random: [u8; 32] = Sha256::digest(b"u5").into();
    let sealed = crate::Sealed {
        nonce: w[32..44].try_into().unwrap(),
        tag: w[44..60].try_into().unwrap(),
        ciphertext: Bytes::copy_from_slice(&w[60..]),
    };
    for point in [eph, t_pub] {
        for salt in [&[][..], &[0u8; 32][..], &random[..]] {
            for info in &infos {
                let (_, out) = r
                    .keys
                    .agree(AgreeKey::Current, &r.history, &point, salt, info)
                    .unwrap();
                assert_ne!(&*out, kek.expose());
                assert_ne!(&out[..16], &tag[..]);
                let as_kek = ContentKey::from_bytes(*out);
                assert!(crate::unwrap_ck(&as_kek, &sealed, &aad(&name)).is_err());
            }
        }
    }
}

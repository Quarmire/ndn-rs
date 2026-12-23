use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::{Data, Interest, Name, SignatureType};
use ndn_refusal::{NextStep, Reason};
use ndn_security::keeper::{KeeperEntry, MemoryKeeper, SecretKeeper};
use ndn_security::{Ed25519Signer, Ed25519Verifier, Signer, TrustError, VerifyOutcome};

use crate::{Calls, CountingSigner, LocalSigner, PacketSigner};

type SignFuture<'a> = Pin<Box<dyn Future<Output = Result<Bytes, TrustError>> + Send + 'a>>;

fn name(s: &str) -> Name {
    s.parse().unwrap()
}

/// An Ed25519 key whose seed a `MemoryKeeper` keeps; it reads the seed at each signature, so a
/// locked keeper refuses to sign.
struct KeeperSigner {
    keeper: Arc<MemoryKeeper>,
    at: KeeperEntry,
    key_name: Name,
}

impl KeeperSigner {
    fn new(seed: [u8; 32]) -> (Self, [u8; 32], Arc<MemoryKeeper>) {
        let keeper = Arc::new(MemoryKeeper::new());
        let at = KeeperEntry {
            service: "ndn-signer-test".into(),
            account: "alice".into(),
        };
        keeper.put(&at, &zeroize::Zeroizing::new(seed)).unwrap();
        let key_name = name("/alice/KEY/k1");
        let public = Ed25519Signer::from_seed(&seed, key_name.clone()).public_key_bytes();
        let signer = Self {
            keeper: Arc::clone(&keeper),
            at,
            key_name,
        };
        (signer, public, keeper)
    }
}

impl Signer for KeeperSigner {
    fn sig_type(&self) -> SignatureType {
        SignatureType::SignatureEd25519
    }
    fn key_name(&self) -> &Name {
        &self.key_name
    }
    fn sign<'a>(&'a self, region: &'a [u8]) -> SignFuture<'a> {
        Box::pin(async move { self.sign_sync(region) })
    }
    fn sign_sync(&self, region: &[u8]) -> Result<Bytes, TrustError> {
        let seed = self
            .keeper
            .get(&self.at)
            .map_err(|e| TrustError::KeyStore(e.to_string()))?;
        Ed25519Signer::from_seed(&seed, self.key_name.clone()).sign_sync(region)
    }
}

/// Refuses any region holding the marker (a name with a `refuse-me` component); counts calls.
struct Marked {
    inner: Ed25519Signer,
    calls: AtomicU64,
    refusal: fn() -> TrustError,
}

impl Marked {
    fn new(refusal: fn() -> TrustError) -> Self {
        Self {
            inner: Ed25519Signer::from_seed(&[3u8; 32], name("/marked/KEY/k1")),
            calls: AtomicU64::new(0),
            refusal,
        }
    }
}

impl Signer for Marked {
    fn sig_type(&self) -> SignatureType {
        self.inner.sig_type()
    }
    fn key_name(&self) -> &Name {
        self.inner.key_name()
    }
    fn sign<'a>(&'a self, region: &'a [u8]) -> SignFuture<'a> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if region.windows(9).any(|w| w == b"refuse-me") {
                return Err((self.refusal)());
            }
            self.inner.sign_sync(region)
        })
    }
}

fn data_verifies(wire: &Bytes, public: &[u8; 32]) -> Data {
    let data = Data::decode(wire.clone()).unwrap();
    assert_eq!(
        Ed25519Verifier.verify_sync(data.signed_region(), data.sig_value(), public),
        VerifyOutcome::Valid
    );
    data
}

fn interest_verifies(wire: &Bytes, public: &[u8; 32]) -> Interest {
    let interest = Interest::decode(wire.clone()).unwrap();
    let region = interest.signed_region().expect("a signed Interest");
    let sig = interest.sig_value().expect("a SignatureValue");
    assert_eq!(
        Ed25519Verifier.verify_sync(&region, sig, public),
        VerifyOutcome::Valid
    );
    interest
}

/// The app side of s1: it sees only `&dyn PacketSigner`. Nothing here names a key type.
mod app {
    use bytes::Bytes;
    use ndn_packet::encode::{DataBuilder, InterestBuilder};

    use crate::PacketSigner;

    pub async fn publish(signer: &dyn PacketSigner) -> (Bytes, Bytes) {
        let data = signer
            .sign(DataBuilder::new(
                "/alice/app/hello".parse::<ndn_packet::Name>().unwrap(),
                b"hello",
            ))
            .await
            .unwrap();
        let interest = signer
            .sign_interest(
                InterestBuilder::new("/alice/app/ask".parse::<ndn_packet::Name>().unwrap())
                    .app_parameters(b"ask".to_vec()),
            )
            .await
            .unwrap();
        (data, interest)
    }
}

/// s1 (R37 adapted): an app holding only `&dyn PacketSigner` signs one Data and one Interest.
#[tokio::test(flavor = "current_thread")]
async fn s1_app_signs_through_the_trait_only() {
    let (keeper_signer, public, _keeper) = KeeperSigner::new([7u8; 32]);
    let signer = CountingSigner::new(LocalSigner::new(Arc::new(keeper_signer)));
    assert_eq!(signer.key(), &name("/alice/KEY/k1"));

    let (data, interest) = app::publish(&signer).await;

    let data = data_verifies(&data, &public);
    assert_eq!(*data.name, name("/alice/app/hello"));
    let si = data.sig_info().unwrap();
    assert_eq!(si.sig_type, SignatureType::SignatureEd25519);
    let interest = interest_verifies(&interest, &public);
    assert_eq!(
        interest.app_parameters().map(|p| p.as_ref()),
        Some(&b"ask"[..])
    );
    assert_eq!(
        signer.calls(),
        Calls {
            sign: 1,
            sign_many: 0,
            sign_interest: 1,
            packets: 2,
        }
    );
}

/// s6: `sign_many` keeps input order, and every packet verifies.
#[tokio::test(flavor = "current_thread")]
async fn s6_sign_many_in_order() {
    let (keeper_signer, public, _keeper) = KeeperSigner::new([8u8; 32]);
    let signer = CountingSigner::new(LocalSigner::new(Arc::new(keeper_signer)));
    let names = ["/alice/a/0", "/alice/a/1", "/alice/a/2"].map(name);
    let builders = names
        .iter()
        .map(|n| DataBuilder::new(n.clone(), b"v"))
        .collect();
    let packets = signer.sign_many(builders).await.unwrap();
    assert_eq!(packets.len(), 3);
    for (wire, n) in packets.iter().zip(&names) {
        assert_eq!(&*data_verifies(wire, &public).name, n);
    }
    assert_eq!(
        signer.calls(),
        Calls {
            sign: 0,
            sign_many: 1,
            sign_interest: 0,
            packets: 3,
        }
    );
    assert!(signer.sign_many(Vec::new()).await.unwrap().is_empty());
}

/// s7: one refusal in `sign_many` returns that refusal and no packet, and nothing after it is
/// signed.
#[tokio::test(flavor = "current_thread")]
async fn s7_sign_many_all_or_nothing() {
    let marked = Arc::new(Marked::new(|| {
        TrustError::KeyStore("the key refuses marked names".into())
    }));
    let signer = CountingSigner::new(LocalSigner::new(Arc::clone(&marked)));
    let builders = ["/alice/b/0", "/alice/refuse-me/1", "/alice/b/2"]
        .map(|n| DataBuilder::new(name(n), b"v"))
        .into();
    let refused = signer.sign_many(builders).await.unwrap_err();
    assert_eq!(refused.next(), NextStep::FixLocal);
    assert!(
        refused.why.contains("the key refuses marked names"),
        "{refused}"
    );
    assert_eq!(signer.calls().packets, 0);
    assert_eq!(signer.calls().sign_many, 1);
    assert_eq!(
        marked.calls.load(Ordering::SeqCst),
        2,
        "stops at the refusal"
    );
}

/// s8: a key store refusal is `FixLocal` 1 with the store's text; any other is `FixLocal` 2.
#[tokio::test(flavor = "current_thread")]
async fn s8_trust_errors_map_to_fix_local() {
    let (keeper_signer, _public, keeper) = KeeperSigner::new([9u8; 32]);
    let signer = LocalSigner::new(Arc::new(keeper_signer));
    keeper.lock();
    let refused = signer
        .sign(DataBuilder::new(name("/alice/c"), b"v"))
        .await
        .unwrap_err();
    assert_eq!(refused.reason, Reason::new(NextStep::FixLocal, 1));
    assert!(
        refused.why.contains("the test keeper is locked"),
        "{refused}"
    );
    assert_eq!(refused.retry_after_ms, None);
    let refused = signer
        .sign_interest(InterestBuilder::new(name("/alice/c")).app_parameters(b"p".to_vec()))
        .await
        .unwrap_err();
    assert_eq!(refused.reason, Reason::new(NextStep::FixLocal, 1));

    let other = LocalSigner::new(Arc::new(Marked::new(|| TrustError::InvalidKey)));
    let refused = other
        .sign(DataBuilder::new(name("/alice/refuse-me"), b"v"))
        .await
        .unwrap_err();
    assert_eq!(refused.reason, Reason::new(NextStep::FixLocal, 2));
    assert!(refused.why.contains(&TrustError::InvalidKey.to_string()));
}

/// s9 (review M1): a signed Interest whose first name component has TLV type 7 (Name) has a
/// signed region that reads as a Data value (Name, MetaInfo, Content, SignatureInfo, then the
/// Interest's AppParameters and SignatureInfo, which a Data decoder skips). Its signature would
/// verify as a Data under this key, so it is refused before the key is asked.
#[tokio::test(flavor = "current_thread")]
async fn s9_interest_that_reads_as_data_is_refused() {
    use ndn_packet::NameComponent;
    let victim = name("/victim/KEY/k1");
    let mut victim_value = Vec::new();
    for c in victim.components() {
        victim_value.extend_from_slice(&[c.typ as u8, c.value.len() as u8]);
        victim_value.extend_from_slice(&c.value);
    }
    let forged = Name::from_components([
        NameComponent::new(0x07, Bytes::from(victim_value)),
        NameComponent::new(0x14, Bytes::from_static(&[0x18, 0x01, 0x02])),
        NameComponent::new(0x15, Bytes::from_static(b"a key the owner never made")),
        NameComponent::new(0x16, Bytes::from_static(&[0x1b, 0x01, 0x05])),
    ]);
    let marked = Arc::new(Marked::new(|| TrustError::InvalidKey));
    let signer = LocalSigner::new(Arc::clone(&marked));
    let refused = signer
        .sign_interest(InterestBuilder::new(forged).app_parameters(b"p".to_vec()))
        .await
        .unwrap_err();
    assert_eq!(refused.reason, Reason::new(NextStep::FixRequest, 1));
    assert!(
        refused.why.contains("would also verify as a Data"),
        "{refused}"
    );
    assert_eq!(
        marked.calls.load(Ordering::SeqCst),
        0,
        "the key is never asked"
    );

    let ok = signer
        .sign_interest(
            InterestBuilder::new(
                name("/alice/ask")
                    .append_component(NameComponent::new(0x07, Bytes::from_static(b"x"))),
            )
            .app_parameters(b"p".to_vec()),
        )
        .await;
    assert!(
        ok.is_ok(),
        "a type-7 component after the first is not a Data name"
    );
}

/// §16: the builders a `PacketSigner` takes by value are `Send` and small.
#[test]
fn builders_are_send_and_small() {
    fn send<T: Send + 'static>() {}
    send::<DataBuilder>();
    send::<InterestBuilder>();
    send::<Box<dyn PacketSigner>>();
    assert!(std::mem::size_of::<DataBuilder>() <= 256);
    assert!(std::mem::size_of::<InterestBuilder>() <= 256);
}

/// l0: `ticket_input`'s layout (L9), and `StreamKey`'s order (key digest, `pid`, lane).
#[test]
fn l0_ticket_input_layout_and_stream_key_order() {
    use crate::{Claim, Reservation, StreamKey, ticket_input};
    let pid = name("/r/doc");
    let r = Reservation {
        claim: Claim {
            stream: StreamKey {
                key_digest: [0xAB; 32],
                pid: pid.clone(),
                lane: 0x0102,
            },
            epoch: 0x0304,
            instance: [0xCD; 16],
        },
        first: 0x0506,
        n: 7,
        wprev: Some(name("/ignored/by/the/ticket")),
        not_after_ms: 0x0809,
    };
    let mut want = b"ndn-signer/ticket/1".to_vec();
    want.extend_from_slice(&[0xAB; 32]);
    want.extend_from_slice(&pid.encode_to_tlv());
    want.extend_from_slice(&0x0102u16.to_be_bytes());
    want.extend_from_slice(&0x0304u64.to_be_bytes());
    want.extend_from_slice(&0x0506u64.to_be_bytes());
    want.push(7);
    want.extend_from_slice(&[0xCD; 16]);
    want.extend_from_slice(&0x0809u64.to_be_bytes());
    assert_eq!(ticket_input(&r), want);
    let mut other = r.clone();
    other.wprev = None;
    assert_eq!(ticket_input(&other), want, "the ticket binds no WPREV");

    let k = |d: u8, p: &str, lane: u16| StreamKey {
        key_digest: [d; 32],
        pid: name(p),
        lane,
    };
    assert!(k(1, "/z", 9) < k(2, "/a", 0), "key digest first");
    assert!(k(1, "/a", 9) < k(1, "/b", 0), "then pid");
    assert!(k(1, "/a", 1) < k(1, "/a", 2), "then lane");
}

/// ko1: `KeyOpener` is object safe; `seal`/`open` round trip under one AAD; another AAD or a
/// damaged byte is `FixRequest` 67; `Unwrapped::Unproven` carries `want`. (`OpenedKey` is not
/// `Clone`: the compile-fail doc test on `OpenedKey`.)
#[tokio::test(flavor = "current_thread")]
async fn ko1_opener_object_safe_and_round_trip() {
    use crate::{KeyOpener, OpenedKey, Unwrapped};
    use ndn_security::ContentKey;

    struct Waits(Vec<Name>);
    impl KeyOpener for Waits {
        fn unwrap<'a>(
            &'a self,
            _key_packet: &'a Bytes,
        ) -> crate::OpenFuture<'a, Result<Unwrapped, ndn_refusal::Refused>> {
            Box::pin(async move {
                Ok(Unwrapped::Unproven {
                    want: self.0.clone(),
                })
            })
        }

        fn tags<'a>(
            &'a self,
            _t_pub: &'a [u8; 32],
        ) -> crate::OpenFuture<'a, Result<Vec<[u8; 16]>, ndn_refusal::Refused>> {
            Box::pin(async move { Ok(vec![[1; 16]]) })
        }
    }
    let want = vec![name("/alice/32=acl/l/162=v")];
    let opener: Box<dyn KeyOpener> = Box::new(Waits(want.clone()));
    match opener.unwrap(&Bytes::from_static(b"kp")).await.unwrap() {
        Unwrapped::Unproven { want: got } => assert_eq!(got, want),
        Unwrapped::Key(_) => panic!("expected Unproven"),
    }

    let key = OpenedKey::new(ContentKey::generate());
    let sealed = key.seal(b"value", b"aad");
    assert_eq!(sealed.len(), 12 + 16 + 5, "nonce ‖ tag ‖ ct");
    assert_eq!(key.open(&sealed, b"aad").unwrap(), b"value");

    let tampered = Reason::new(NextStep::FixRequest, 67);
    assert_eq!(key.open(&sealed, b"other").unwrap_err().reason, tampered);
    let mut damaged = sealed.to_vec();
    damaged[20] ^= 1;
    assert_eq!(key.open(&damaged, b"aad").unwrap_err().reason, tampered);
    assert_eq!(
        key.open(&sealed[..27], b"aad").unwrap_err().reason,
        tampered
    );
    let other = OpenedKey::new(ContentKey::generate());
    assert_eq!(other.open(&sealed, b"aad").unwrap_err().reason, tampered);
}

/// Native keeps `Send`: a `dyn KeyOpener`'s futures can cross threads (only wasm32 drops it).
#[cfg(not(target_arch = "wasm32"))]
#[test]
fn ko2_opener_futures_are_send_on_native() {
    use crate::{KeyOpener, Unwrapped};

    fn send<T: Send>(_: &T) {}
    fn check(o: &dyn KeyOpener, kp: &Bytes, t: &[u8; 32]) {
        let u: crate::OpenFuture<'_, Result<Unwrapped, ndn_refusal::Refused>> = o.unwrap(kp);
        send(&u);
        send(&o.tags(t));
    }
    let _ = check;
}

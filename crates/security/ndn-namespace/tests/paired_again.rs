//! After a recovery, a device paired again with the key it has, as another
//! device's forwarder sees it: the CA key that certified it is revoked, and it
//! has a certificate of the new one.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use ndn_app::{Consumer, Producer};
use ndn_engine::{EngineBuilder, EngineConfig, ShutdownHandle};
use ndn_face::local::InProcFace;
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::{Data, Name, SignatureType};
use ndn_security::{
    Certificate, Ed25519Signer, Keyring, SecurityManager, SignedTrustContext, Signer,
    encode_cert_data,
};
use ndn_transport::FaceId;
use tokio_util::sync::CancellationToken;

const NS: &str = "/home/bob";
const PHONE: &str = "/home/bob/member/phone/KEY/k";
const OLD_CA: &str = "/home/bob/CA/KEY/old";
const NEW_CA: &str = "/home/bob/CA/KEY/new";

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

fn key(name: &str, seed: u8) -> Ed25519Signer {
    Ed25519Signer::from_seed(&[seed; 32], n(name))
}

/// The certificate `name` of `of`'s key, signed by `by`.
async fn certified(name: String, of: &Ed25519Signer, by: &Ed25519Signer) -> Bytes {
    encode_cert_data(&n(&name), &of.public_key_bytes(), by, 1, u64::MAX)
        .await
        .unwrap()
}

/// The context of a namespace as `ndn-fwd init` makes one, at `version`.
fn context(version: u64, root: &Bytes, revoked: Option<&str>) -> Arc<SignedTrustContext> {
    let schema = ndn_cert::roles::namespace_schema(&n(NS)).unwrap();
    let mut ctx = SignedTrustContext::hierarchical(n(NS))
        .with_schema_blobs(schema.blobs())
        .unwrap()
        .schema_authoritative()
        .with_ca_endpoint(n("/home/bob/CA"))
        .with_version(version);
    if let Some(key) = revoked {
        ctx = ctx.with_revocation(n(key));
    }
    let root = Certificate::decode(&Data::decode(root.clone()).unwrap()).unwrap();
    assert!(ctx.add_anchor(root));
    Arc::new(ctx)
}

/// A node that holds `/home/bob`, and the phone it reaches over a face whose Data it validates.
struct Node {
    keyring: Arc<Keyring>,
    consumer: Consumer,
    /// The root's certificate.
    root: Bytes,
    /// The certificate the phone serves of its key, and how often it was asked for.
    phones: Arc<Mutex<Bytes>>,
    asked: Arc<AtomicUsize>,
    /// The one of the new CA.
    new: Bytes,
    photos: u32,
    _shutdown: ShutdownHandle,
}

impl Node {
    async fn start() -> Self {
        let root = key("/home/bob/KEY/root", 70);
        let (old_ca, new_ca) = (key(OLD_CA, 71), key(NEW_CA, 72));
        let phone = Arc::new(key(PHONE, 73));
        let root_cert = certified("/home/bob/KEY/root/self/v=1".into(), &root, &root).await;
        let old_ca_cert = certified(format!("{OLD_CA}/NA/v=1"), &old_ca, &root).await;
        let new_ca_cert = certified(format!("{NEW_CA}/NA/v=2"), &new_ca, &root).await;
        let old = certified(format!("{PHONE}/NDNCERT/v=1"), &phone, &old_ca).await;
        let new = certified(format!("{PHONE}/NDNCERT/v=2"), &phone, &new_ca).await;

        let (consumer_face, consumer) = InProcFace::new(FaceId(1), 64);
        let (phone_face, producer) = InProcFace::new(FaceId(2), 64);
        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .security(Arc::new(SecurityManager::new()))
            .face(consumer_face)
            .face(phone_face)
            .build()
            .await
            .unwrap();
        engine.set_require_data_validation(FaceId(2), true);
        engine.fib().add_nexthop(&n(NS), FaceId(2), 0);
        assert!(ndn_app::install_engine_cert_fetcher(
            &engine,
            CancellationToken::new()
        ));
        let keyring = Arc::clone(engine.security().unwrap().keyring());
        keyring.adopt(context(1, &root_cert, None)).unwrap();

        let phones = Arc::new(Mutex::new(old));
        let asked = Arc::new(AtomicUsize::new(0));
        let (served, count) = (Arc::clone(&phones), Arc::clone(&asked));
        let producer = Producer::from_handle(producer, n(NS));
        tokio::spawn(async move {
            let _ = producer
                .serve(move |interest, responder| {
                    let name = (*interest.name).clone();
                    let wire = if name.has_prefix(&n(PHONE)) {
                        count.fetch_add(1, Ordering::SeqCst);
                        served.lock().unwrap().clone()
                    } else if name.has_prefix(&n(OLD_CA)) {
                        old_ca_cert.clone()
                    } else if name.has_prefix(&n(NEW_CA)) {
                        new_ca_cert.clone()
                    } else {
                        DataBuilder::new(name, b"photo").sign_sync(
                            SignatureType::SignatureEd25519,
                            Some(&n(PHONE)),
                            |region| phone.sign_sync(region).unwrap(),
                        )
                    };
                    async move {
                        // Cleared: it has none.
                        let _ = match wire.is_empty() {
                            true => responder.nack(ndn_packet::NackReason::NoRoute).await,
                            false => responder.respond_bytes(wire).await,
                        };
                    }
                })
                .await;
        });
        Self {
            keyring,
            consumer: Consumer::from_handle(consumer),
            root: root_cert,
            phones,
            asked,
            new,
            photos: 0,
            _shutdown: shutdown,
        }
    }

    /// The phone's next photo, if it reaches the node's own application.
    async fn photo(&mut self) -> Result<Data, ndn_app::AppError> {
        self.photos += 1;
        let name = n("/home/bob/member/phone/photo").append(self.photos.to_string());
        let ask = InterestBuilder::new(name).lifetime(Duration::from_secs(3));
        self.consumer.fetch_with(ask).await
    }

    fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }

    /// The recovery reaches the node: the context's next version revokes the old CA's key.
    fn recovered(&self) {
        let next = context(2, &self.root, Some(OLD_CA));
        self.keyring.adopt_update(next).unwrap();
    }

    fn paired_again(&self) {
        *self.phones.lock().unwrap() = self.new.clone();
    }
}

/// The phone's first Data after the recovery waits in the forwarder while the new certificate is
/// fetched, and is delivered.
#[tokio::test]
async fn the_first_data_waits_for_the_new_certificate_and_is_delivered() {
    let mut node = Node::start().await;
    node.photo().await.unwrap();
    assert_eq!(node.asked(), 1);

    node.recovered();
    node.paired_again();
    node.photo().await.unwrap();
    assert_eq!(node.asked(), 2);
    node.photo().await.unwrap();
    assert_eq!(node.asked(), 2);
}

/// After a compromise nobody gives the old certificate any more, and the phone has no other: its
/// Data is refused as revoked, for good, and not as something to ask for again. Once it paired
/// again it is believed.
#[tokio::test]
async fn with_no_certificate_to_be_had_it_is_revoked_for_good() {
    let mut node = Node::start().await;
    node.photo().await.unwrap();

    node.recovered();
    node.phones.lock().unwrap().clear();
    for _ in 0..3 {
        let refused = node.photo().await.unwrap_err();
        let revoked = ndn_packet::Refusal::Revoked;
        assert!(
            matches!(&refused, ndn_app::AppError::Refused { reason } if *reason == revoked),
            "{refused:?}"
        );
    }

    node.paired_again();
    let since = Instant::now();
    while node.photo().await.is_err() {
        assert!(since.elapsed() < Duration::from_secs(30), "still refused");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Until the phone paired again only the old certificate is to be had: its Data is refused, at
/// one fetch and not one for each. Once it has, its Data is delivered as soon as the node asks
/// again.
#[tokio::test]
async fn only_the_old_certificate_to_be_had_costs_one_fetch() {
    let mut node = Node::start().await;
    node.photo().await.unwrap();

    node.recovered();
    for _ in 0..4 {
        node.photo().await.unwrap_err();
    }
    assert_eq!(node.asked(), 2);

    node.paired_again();
    let since = Instant::now();
    while node.photo().await.is_err() {
        assert!(since.elapsed() < Duration::from_secs(30), "still refused");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

//! A restricted face (`Face::restricted`) is validated like any face that is
//! not a program face, except for Data under its own local namespace
//! (`FaceRights::local`): that Data is taken unvalidated from that face only,
//! delivered only to faces that read that namespace (`Face::reading_local`),
//! and neither cached nor forwarded to any other face.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_engine::{EngineBuilder, EngineConfig, ForwarderEngine};
use ndn_face_local::{InProcFace, InProcHandle};
use ndn_packet::Name;
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_transport::{Face, FaceId, FacePersistency, FaceRegister, FaceRights};
use tokio_util::sync::CancellationToken;

const PRODUCER: FaceId = FaceId(11);
const READER: FaceId = FaceId(12);
const OTHER: FaceId = FaceId(13);
const PROGRAM: FaceId = FaceId(14);

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

async fn recv(h: &InProcHandle) -> Option<Bytes> {
    tokio::time::timeout(Duration::from_millis(300), h.recv())
        .await
        .ok()
        .flatten()
}

fn interest(name: &str) -> Bytes {
    InterestBuilder::new(n(name))
        .lifetime(Duration::from_secs(2))
        .build()
}

fn data(name: &str) -> Bytes {
    DataBuilder::new(n(name), b"payload").sign_digest_sha256()
}

/// A Data whose digest does not match: it fails validation.
fn forged(name: &str) -> Bytes {
    let mut wire = data(name).to_vec();
    *wire.last_mut().unwrap() ^= 0xff;
    Bytes::from(wire)
}

fn is_data(wire: &Bytes) -> bool {
    wire.first() == Some(&0x06)
}

struct Net {
    engine: ForwarderEngine,
    shutdown: ndn_engine::ShutdownHandle,
    producer: InProcHandle,
    reader: InProcHandle,
    other: InProcHandle,
    program: InProcHandle,
}

async fn net() -> Net {
    let (other, other_h) = InProcFace::new(OTHER, 64);
    let (program, program_h) = InProcFace::new(PROGRAM, 64);
    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .face(other)
        .face(program)
        .build()
        .await
        .expect("engine build");
    let cancel = CancellationToken::new();
    let (producer, producer_h) = InProcFace::new(PRODUCER, 64);
    let rights = FaceRights {
        local: Some(n("/localhost/com.a")),
        ..FaceRights::none()
    };
    engine.add_composed_face(
        Face::from_transport(producer).restricted(rights),
        cancel.clone(),
        FacePersistency::OnDemand,
    );
    let (reader, reader_h) = InProcFace::new(READER, 64);
    engine.add_composed_face(
        Face::from_transport(reader).reading_local(n("/localhost/com.a")),
        cancel,
        FacePersistency::OnDemand,
    );
    engine
        .fib()
        .add_nexthop(&n("/localhost/com.a"), PRODUCER, 0);
    engine.fib().add_nexthop(&n("/person"), PRODUCER, 0);
    engine.fib().add_nexthop(&n("/prog"), PROGRAM, 0);
    Net {
        engine,
        shutdown,
        producer: producer_h,
        reader: reader_h,
        other: other_h,
        program: program_h,
    }
}

/// `asker` asks `name`, `answerer` (which must see the Interest) answers
/// `answer`; whether `asker` gets a Data.
async fn ask(asker: &InProcHandle, answerer: &InProcHandle, name: &str, answer: Bytes) -> bool {
    asker.send(interest(name)).await.unwrap();
    assert!(
        recv(answerer).await.is_some(),
        "the Interest for {name} reached its producer"
    );
    answerer.send(answer).await.unwrap();
    recv(asker).await.as_ref().is_some_and(is_data)
}

#[tokio::test]
async fn local_data_reaches_only_its_reader_and_is_never_cached() {
    let net = net().await;
    // Unsigned by design (here: a forged digest) under its own namespace.
    assert!(
        ask(
            &net.reader,
            &net.producer,
            "/localhost/com.a/x",
            forged("/localhost/com.a/x")
        )
        .await,
        "the reader of the namespace gets the face's local Data"
    );
    assert!(
        !ask(
            &net.other,
            &net.producer,
            "/localhost/com.a/y",
            data("/localhost/com.a/y")
        )
        .await,
        "no other face gets it"
    );
    // Not cached: the same name asked again reaches the producer again.
    net.reader
        .send(interest("/localhost/com.a/x"))
        .await
        .unwrap();
    assert!(
        recv(&net.producer).await.is_some(),
        "local Data was not cached"
    );
    net.shutdown.shutdown().await;
    drop(net.engine);
}

#[tokio::test]
async fn the_restricted_face_is_validated_outside_its_namespace() {
    let net = net().await;
    assert!(
        !ask(&net.reader, &net.producer, "/person/a", forged("/person/a")).await,
        "a restricted face's Data that fails validation is dropped"
    );
    assert!(
        ask(&net.reader, &net.producer, "/person/b", data("/person/b")).await,
        "a restricted face's Data that validates is served"
    );
    assert!(
        ask(&net.reader, &net.program, "/prog/a", forged("/prog/a")).await,
        "the same forged Data from a program face is believed (the baseline)"
    );
    net.shutdown.shutdown().await;
    drop(net.engine);
}

/// Data under a face's local namespace from another restricted face (another
/// app, with a namespace of its own) is no local Data: it is validated.
#[tokio::test]
async fn another_apps_data_under_the_namespace_is_validated() {
    let net = net().await;
    let (spoof, spoof_h) = InProcFace::new(FaceId(15), 64);
    let rights = FaceRights {
        local: Some(n("/localhost/com.b")),
        ..FaceRights::none()
    };
    let id = net.engine.add_composed_face(
        Face::from_transport(spoof).restricted(rights),
        CancellationToken::new(),
        FacePersistency::OnDemand,
    );
    net.engine
        .fib()
        .add_nexthop(&n("/localhost/com.a/spoof"), id, 0);
    assert!(
        !ask(
            &net.reader,
            &spoof_h,
            "/localhost/com.a/spoof/1",
            forged("/localhost/com.a/spoof/1")
        )
        .await,
        "a forged Data under another app's namespace is dropped"
    );
    net.shutdown.shutdown().await;
    drop(net.engine);
}

/// A restricted face's Interest carrying a ReflexiveName outside its rights
/// installs no reverse route: it cannot take over the Interests of another
/// producer's prefix.
#[tokio::test]
async fn a_restricted_face_captures_no_prefix_by_a_reflexive_name() {
    let net = net().await;
    net.engine
        .fib()
        .add_nexthop(&n("/localhost/ndn-person/signer"), PROGRAM, 0);
    let capture = InterestBuilder::new(n("/prog/q"))
        .reflexive_name(n("/localhost/ndn-person/signer"))
        .lifetime(Duration::from_secs(4))
        .build();
    net.producer.send(capture).await.unwrap();
    assert!(
        recv(&net.program).await.is_some(),
        "the carrier Interest went on"
    );
    net.other
        .send(interest("/localhost/ndn-person/signer/req"))
        .await
        .unwrap();
    assert!(
        recv(&net.program).await.is_some(),
        "the signer's Interests still reach the signer"
    );
    assert!(
        recv(&net.producer).await.is_none(),
        "and never the restricted face"
    );
    net.shutdown.shutdown().await;
    drop(net.engine);
}

/// A PrefixAnnouncement a restricted face carries installs no route its
/// rights do not allow, under the self-learning strategy.
#[tokio::test]
async fn a_restricted_face_learns_no_route_beyond_its_rights() {
    use ndn_packet::{NameComponent, SignatureType};
    use ndn_security::{Ed25519Signer, Signer};
    let net = net().await;
    // Trusted, so that only the face's rights stand in the way of the route.
    let signer = Ed25519Signer::from_seed(&[5; 32], n("/learned/KEY/announcer"));
    let validator = net.engine.validator().expect("the engine validates");
    assert!(validator.add_trust_anchor(ndn_security::Certificate {
        name: Arc::new(signer.key_name().clone()),
        public_key: Bytes::copy_from_slice(&signer.public_key_bytes()),
        valid_from: 0,
        valid_until: u64::MAX,
        issuer: None,
        signed_region: None,
        sig_value: None,
        sig_type: SignatureType::SignatureEd25519,
    }));
    let sl = ndn_strategy::registry::create_by_name(b"self-learning").expect("self-learning");
    net.engine.strategy_table().insert(&n("/"), sl);
    let pa = DataBuilder::new(
        n("/learned")
            .append_component(NameComponent::keyword(Bytes::from_static(b"PA")))
            .append_version(1),
        b"",
    )
    .sign_sync(
        SignatureType::SignatureEd25519,
        Some(signer.key_name()),
        |region| signer.sign_sync(region).unwrap(),
    );
    net.reader.send(interest("/person/d")).await.unwrap();
    assert!(recv(&net.producer).await.is_some());
    let data = data("/person/d");
    let mut w = ndn_tlv::TlvWriter::new();
    w.write_nested(ndn_packet::tlv_type::LP_PACKET, |w| {
        w.write_tlv(ndn_packet::tlv_type::LP_PREFIX_ANNOUNCEMENT, &pa);
        w.write_tlv(ndn_packet::tlv_type::LP_FRAGMENT, &data);
    });
    net.producer.send(w.finish()).await.unwrap();
    assert!(
        recv(&net.reader).await.is_some(),
        "the carrier Data was served"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !net.engine
            .fib()
            .lpm(&n("/learned/x"))
            .is_some_and(|e| e.nexthops.iter().any(|h| h.face_id == PRODUCER)),
        "no route beyond the face's rights was learned"
    );
    net.shutdown.shutdown().await;
    drop(net.engine);
}

/// A face the forwarder opens for a restricted face keeps its rights, and a
/// face that does not exist may hold no route.
#[tokio::test]
async fn rights_follow_inherited_faces_and_absent_faces_hold_nothing() {
    let net = net().await;
    let (extra, _h) = InProcFace::new(FaceId(40), 8);
    let id = net.engine.add_face_inheriting(
        extra,
        CancellationToken::new(),
        FacePersistency::OnDemand,
        PRODUCER,
    );
    let face = net.engine.faces().get(id).unwrap();
    let rights = face.rights().expect("the inherited face is restricted too");
    assert!(
        !rights.reads && !rights.manage,
        "with the same rights: {rights:?}"
    );
    drop(face);
    assert!(
        !net.engine
            .face_may_register(id, &n("/localhost/ndn-person/signer"))
    );
    assert!(
        !net.engine.face_may_register(FaceId(9_999), &n("/person")),
        "an absent face may hold no route"
    );
    assert!(
        !net.engine
            .command_may_route(FaceId(9_999), &n("/person"), Some(FaceId(9_999))),
        "a face's own registration arriving after it closed adds no route"
    );
    assert!(
        net.engine
            .command_may_route(FaceId(9_999), &n("/person"), Some(FaceId(1))),
        "another face (the operator) routes toward an absent face as before face rights"
    );
    net.shutdown.shutdown().await;
    drop(net.engine);
}

/// A grant that withdraws itself and prunes from another thread at its first
/// reading, then answers yes: the reading's install and the prune race.
struct WithdrawnOnRead {
    engine: std::sync::OnceLock<ForwarderEngine>,
    gone: Arc<std::sync::atomic::AtomicBool>,
}

impl FaceRegister for WithdrawnOnRead {
    fn allows(&self, name: &Name) -> bool {
        use std::sync::atomic::Ordering;
        if !name.has_prefix(&n("/rfx/grant")) || self.gone.swap(true, Ordering::SeqCst) {
            return false;
        }
        let engine = self.engine.get().expect("set").clone();
        std::thread::spawn(move || {
            engine.prune_routes_beyond_rights();
        });
        // Without the rights gate, the prune finishes here, before the install.
        std::thread::sleep(Duration::from_millis(200));
        true
    }
}

/// A reflexive route installed on a grant withdrawn meanwhile does not
/// survive the prune that follows the withdrawal: the check and install, and
/// the prune, never interleave.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reflexive_route_racing_a_prune_does_not_survive_it() {
    let net = net().await;
    let register = Arc::new(WithdrawnOnRead {
        engine: Default::default(),
        gone: Default::default(),
    });
    register.engine.set(net.engine.clone()).ok().unwrap();
    let (racer, racer_h) = InProcFace::new(FaceId(41), 64);
    let id = net.engine.add_composed_face(
        Face::from_transport(racer).restricted(FaceRights::app(register, None)),
        CancellationToken::new(),
        FacePersistency::OnDemand,
    );
    let carrier = InterestBuilder::new(n("/prog/r"))
        .reflexive_name(n("/rfx/grant"))
        .lifetime(Duration::from_secs(4))
        .build();
    racer_h.send(carrier).await.unwrap();
    assert!(recv(&net.program).await.is_some(), "the carrier went on");
    tokio::time::sleep(Duration::from_millis(300)).await;
    net.other.send(interest("/rfx/grant/x")).await.unwrap();
    assert!(
        recv(&racer_h).await.is_none(),
        "no reflexive route toward face {id} outlived the prune"
    );
    net.shutdown.shutdown().await;
    drop(net.engine);
}

/// A nexthop written straight to the FIB toward a restricted face (as
/// `fib/add-nexthop` or a sync group's route does) is removed by the prune
/// once its rights no longer allow it.
#[tokio::test]
async fn a_fib_nexthop_beyond_rights_is_pruned() {
    let net = net().await;
    net.engine.fib().add_nexthop(&n("/elsewhere"), PRODUCER, 0);
    net.engine.fib().add_nexthop(&n("/elsewhere"), PROGRAM, 0);
    net.engine.prune_routes_beyond_rights();
    let hops: Vec<FaceId> = net
        .engine
        .fib()
        .lpm(&n("/elsewhere"))
        .map(|e| e.nexthops.iter().map(|h| h.face_id).collect())
        .unwrap_or_default();
    assert_eq!(
        hops,
        vec![PROGRAM],
        "only the restricted face's nexthop goes"
    );
    net.shutdown.shutdown().await;
    drop(net.engine);
}

/// Send `carrier` with ReflexiveName `rname` from `h` (its Interest routed to
/// PROGRAM), then report whether a reverse route at `rname` was installed.
async fn reflexive_installed(net: &Net, h: &InProcHandle, carrier: &str, rname: &str) -> bool {
    let wire = InterestBuilder::new(n(carrier))
        .reflexive_name(n(rname))
        .lifetime(Duration::from_secs(4))
        .build();
    h.send(wire).await.unwrap();
    let _ = recv(&net.program).await;
    net.engine
        .reflexive()
        .lookup(&n(&format!("{rname}/probe")), 0)
        .is_some()
}

/// Any face, a remote one included, installs no reverse route outside the
/// reserved reflexive form `/rfx/<nonce…>`: not under `/localhost`, not over
/// a routable prefix.
#[tokio::test]
async fn a_reflexive_name_must_have_the_reserved_form() {
    let net = net().await;
    let (remote, remote_h) = InProcFace::new_kind(FaceId(50), 64, ndn_transport::FaceKind::Udp);
    net.engine.add_face(remote, CancellationToken::new());
    assert!(
        !reflexive_installed(&net, &remote_h, "/prog/a", "/localhost/nfd").await,
        "a remote face installs no reverse route over /localhost/nfd"
    );
    assert!(
        !reflexive_installed(&net, &net.other, "/prog/b", "/person/notes").await,
        "nor over a routable prefix"
    );
    assert!(
        reflexive_installed(&net, &net.other, "/prog/c", "/rfx/0123456789abcdef").await,
        "the reserved form is installed"
    );
    net.shutdown.shutdown().await;
    drop(net.engine);
}

/// A reverse route never shadows a FIB entry toward another face, at, above
/// or below its name: the FIB holds nothing under `/rfx`, whichever comes
/// first.
#[tokio::test]
async fn a_reflexive_route_never_shadows_a_registered_prefix() {
    let net = net().await;
    for prefix in ["/rfx", "/rfx/shared", "/rfx/shared/deeper"] {
        net.engine.fib().add_nexthop(&n(prefix), PROGRAM, 0);
        assert!(
            net.engine.fib().get(&n(prefix)).is_none(),
            "the FIB refuses {prefix}"
        );
    }
    assert!(
        reflexive_installed(&net, &net.other, "/prog/d", "/rfx/shared").await,
        "with nothing to shadow the reverse route is installed"
    );
    net.engine
        .fib()
        .add_nexthop(&n("/rfx/shared/later"), PROGRAM, 0);
    assert!(
        net.engine.fib().lpm(&n("/rfx/shared/later/x")).is_none(),
        "nor is a deeper entry added after the reverse route"
    );
    assert!(
        reflexive_installed(&net, &net.program, "/other/e", "/rfx/live").await,
        "a consumer's reverse route"
    );
    let _ = reflexive_installed(&net, &net.other, "/prog/f", "/rfx/live/params").await;
    assert_eq!(
        net.engine.reflexive().lookup(&n("/rfx/live/params/x"), 0),
        Some(PROGRAM),
        "a longer name under another consumer's live reverse route is not taken"
    );
    net.shutdown.shutdown().await;
    drop(net.engine);
}

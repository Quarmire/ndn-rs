//! A face mounted with face rights (`Face::restricted`) and `manage: false` is
//! refused every management command (`face-not-allowed`, checked before the
//! trust-change gate and command authentication) except the registration on
//! itself of a name its rights allow — under its local namespace or a prefix
//! its `FaceRegister` allows, read at each command. With `reads: false` it is
//! refused every dataset and notification stream too.
//! An allowed registration needs no signature even where signed commands are
//! required. Routes its rights no longer allow are removed by
//! `ForwarderEngine::prune_routes_beyond_rights`.
#![cfg(unix)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use ndn_config::{ControlParameters, ControlResponse};
use ndn_engine::{EngineBuilder, EngineConfig, ForwarderEngine};
use ndn_face_local::{InProcFace, InProcHandle};
use ndn_mgmt::{MgmtHandles, mount_management};
use ndn_packet::Name;
use ndn_packet::encode::encode_interest;
use ndn_transport::{Face, FaceId, FacePersistency, FaceRegister, FaceRights, FaceTrust};
use tokio_util::sync::CancellationToken;

const LEAF: FaceId = FaceId(7500);
const OTHER: FaceId = FaceId(7501);

/// The prefixes granted now, changed by the test between commands.
#[derive(Default)]
struct Grants(Mutex<Vec<Name>>);

impl FaceRegister for Grants {
    fn allows(&self, name: &Name) -> bool {
        self.0.lock().unwrap().iter().any(|g| name.has_prefix(g))
    }
}

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

pub(crate) fn handles() -> MgmtHandles {
    MgmtHandles {
        extra_modules: Vec::new(),
        face_provisioners: Vec::new(),
        control_surfaces: Vec::new(),
        events: Default::default(),
        security_is_ephemeral: true,
        command_validator: None,
        localhop_command_validator: None,
        require_signed_commands: true,
        command_replay_cache: None,
        command_response_signer: None,
        log_inspector: None,
        coding_handler: None,
        rate_limit_handler: None,
        compute_handler: None,
        webtransport_status_handler: None,
        ble_handler: None,
        approval_handler: None,
        invite_handler: None,
        trust_context_handler: None,
        runtime_policy: None,
    }
}

/// Send `/localhost/nfd/<module>/<verb>/<params>` on `h`; the answer's Data content.
async fn command(h: &InProcHandle, module: &str, verb: &str, params: ControlParameters) -> Bytes {
    let name = Name::root()
        .append(b"localhost")
        .append(b"nfd")
        .append(module.as_bytes())
        .append(verb.as_bytes())
        .append(params.encode().as_ref());
    h.send(encode_interest(&name, None)).await.expect("send");
    let wire = tokio::time::timeout(Duration::from_secs(2), h.recv())
        .await
        .expect("an answer within 2 s")
        .expect("an answer");
    crate::support::mgmt_data(wire)
        .unwrap()
        .content()
        .cloned()
        .unwrap_or_default()
}

async fn status(
    h: &InProcHandle,
    module: &str,
    verb: &str,
    params: ControlParameters,
) -> (u32, String) {
    let cr =
        ControlResponse::decode(command(h, module, verb, params).await).expect("a ControlResponse");
    (cr.status_code as u32, cr.status_text.to_string())
}

fn named(name: &str) -> ControlParameters {
    ControlParameters {
        name: Some(n(name)),
        ..Default::default()
    }
}

fn routes_on(engine: &ForwarderEngine, face: FaceId) -> Vec<Name> {
    let mut names: Vec<Name> = engine
        .rib()
        .dump()
        .into_iter()
        .filter(|(_, routes)| routes.iter().any(|r| r.face_id == face))
        .map(|(name, _)| name)
        .collect();
    names.sort();
    names
}

#[tokio::test]
async fn a_face_without_manage_rights_registers_only_what_its_rights_allow() {
    let (leaf, leaf_h) = InProcFace::new(LEAF, 64);
    let (other, _other_h) = InProcFace::new(OTHER, 64);
    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .face(other)
        .build()
        .await
        .expect("engine build");
    let grants = Arc::new(Grants::default());
    grants.0.lock().unwrap().push(n("/person/apps/com.ex"));
    let rights = FaceRights {
        reads: true,
        ..FaceRights::app(grants.clone(), Some(n("/localhost/com.ex")))
    };
    let cancel = CancellationToken::new();
    let id = engine.add_composed_face(
        Face::from_transport(leaf).restricted(rights),
        cancel.clone(),
        FacePersistency::OnDemand,
    );
    assert_eq!(id, LEAF);
    let face = engine.faces().get(LEAF).expect("the leaf's face");
    assert_eq!(
        face.trust(),
        FaceTrust::Validated,
        "a restricted face is never a program face"
    );
    assert!(
        face.peer_credentials().is_none(),
        "a restricted face is unidentified"
    );
    drop(face);
    tokio::spawn(mount_management(
        &engine,
        cancel.clone(),
        Arc::new(ndn_config::ForwarderConfig::default()),
        None,
        handles(),
    ));
    tokio::time::sleep(Duration::from_millis(500)).await;

    let refused = |(code, text): (u32, String), what: &str| {
        assert_eq!(code, 403, "{what}: {text}");
        assert!(text.contains("face-not-allowed"), "{what}: {text}");
    };
    // Another's prefix, the forwarder's own modules and every trust verb.
    refused(
        status(
            &leaf_h,
            "rib",
            "register",
            named("/localhost/ndn-person/signer"),
        )
        .await,
        "a name outside its rights",
    );
    refused(
        status(&leaf_h, "faces", "create", ControlParameters::default()).await,
        "faces/create",
    );
    refused(
        status(&leaf_h, "security", "transit", named("/person")).await,
        "security/transit, before the trust-change gate",
    );
    refused(
        status(
            &leaf_h,
            "security",
            "context-adopt",
            ControlParameters::default(),
        )
        .await,
        "a trust verb",
    );
    refused(
        status(&leaf_h, "ca", "approve", ControlParameters::default()).await,
        "a CA verb",
    );
    // Its own namespace and its grant, unsigned, on itself.
    assert_eq!(
        status(&leaf_h, "rib", "register", named("/localhost/com.ex/x"))
            .await
            .0,
        200
    );
    assert_eq!(
        status(&leaf_h, "rib", "register", named("/person/apps/com.ex/a"))
            .await
            .0,
        200
    );
    assert_eq!(
        status(&leaf_h, "rib", "register", named("/person/apps/com.ex/b"))
            .await
            .0,
        200
    );
    // Never on another face.
    let mut elsewhere = named("/person/apps/com.ex/c");
    elsewhere.face_id = Some(OTHER.0);
    refused(
        status(&leaf_h, "rib", "register", elsewhere).await,
        "a route to another face",
    );
    assert_eq!(
        status(&leaf_h, "rib", "unregister", named("/person/apps/com.ex/b"))
            .await
            .0,
        200
    );
    // A public dataset is read: its rights say it may.
    let list: Name = "/localhost/nfd/faces/list".parse().unwrap();
    leaf_h
        .send(
            ndn_packet::encode::InterestBuilder::new(list.clone())
                .can_be_prefix()
                .must_be_fresh()
                .build(),
        )
        .await
        .unwrap();
    let wire = tokio::time::timeout(Duration::from_secs(2), leaf_h.recv())
        .await
        .expect("the dataset within 2 s")
        .expect("the dataset");
    let dataset = crate::support::mgmt_data(wire).unwrap();
    assert!(
        dataset.name.has_prefix(&list),
        "the public datasets are read: {}",
        dataset.name
    );
    let mut expected = vec![n("/localhost/com.ex/x"), n("/person/apps/com.ex/a")];
    expected.sort();
    assert_eq!(routes_on(&engine, LEAF), expected);

    // The grant is withdrawn: read at the next command, and its routes go.
    grants.0.lock().unwrap().clear();
    refused(
        status(&leaf_h, "rib", "register", named("/person/apps/com.ex/d")).await,
        "a name under a withdrawn grant",
    );
    assert_eq!(engine.prune_routes_beyond_rights(), 1);
    assert_eq!(routes_on(&engine, LEAF), vec![n("/localhost/com.ex/x")]);
    assert!(
        engine.fib().lpm(&n("/person/apps/com.ex/a/1")).is_none(),
        "an Interest under the withdrawn grant no longer reaches the leaf"
    );

    cancel.cancel();
    shutdown.shutdown().await;
}

/// `mount_restricted_app_face_from_fd`: a socketpair made inside this process
/// carries this process's own credentials, yet the face is unidentified and
/// validated, and carries its rights.
#[tokio::test]
async fn a_restricted_fd_face_carries_no_credentials() {
    use std::os::fd::IntoRawFd;
    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .build()
        .await
        .expect("engine build");
    let (ours, _theirs) = std::os::unix::net::UnixStream::pair().expect("socketpair");
    let rights = FaceRights::app(Arc::new(Grants::default()), Some(n("/localhost/com.ex")));
    let cancel = CancellationToken::new();
    let id = ndn_mgmt::listeners::mount_restricted_app_face_from_fd(
        ours.into_raw_fd(),
        &engine,
        cancel.clone(),
        rights,
    )
    .expect("mounted");
    let face = engine.faces().get(id).expect("the face");
    assert!(face.peer_credentials().is_none());
    assert_eq!(face.trust(), FaceTrust::Validated);
    let held = face.rights().expect("its rights").clone();
    assert_eq!(held.local, Some(n("/localhost/com.ex")));
    assert!(
        !held.manage && !held.reads,
        "an app's face neither manages nor reads this forwarder: {held:?}"
    );
    drop(face);
    cancel.cancel();
    shutdown.shutdown().await;
}

/// A grant whose first reading (management's check of the command)
/// withdraws itself and prunes from another thread, as a host's
/// `disallow_sign` would while the registration is in flight.
struct Withdrawn {
    grant: Name,
    reads: std::sync::atomic::AtomicUsize,
    engine: std::sync::OnceLock<ForwarderEngine>,
    gone: Arc<std::sync::atomic::AtomicBool>,
}

impl FaceRegister for Withdrawn {
    fn allows(&self, name: &Name) -> bool {
        use std::sync::atomic::Ordering;
        if self.gone.load(Ordering::SeqCst) || !name.has_prefix(&self.grant) {
            return false;
        }
        if self.reads.fetch_add(1, Ordering::SeqCst) == 0 {
            let engine = self.engine.get().expect("set").clone();
            let gone = Arc::clone(&self.gone);
            std::thread::spawn(move || {
                gone.store(true, Ordering::SeqCst);
                engine.prune_routes_beyond_rights();
            });
            // The prune runs after this check and before the route is added.
            std::thread::sleep(Duration::from_millis(200));
        }
        true
    }
}

/// A registration racing the withdrawal of its grant leaves no route: the
/// prune that follows the withdrawal waits for it, or it finds the grant gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_racing_a_withdrawal_leaves_no_route() {
    let (leaf, leaf_h) = InProcFace::new(LEAF, 64);
    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .build()
        .await
        .expect("engine build");
    let register = Arc::new(Withdrawn {
        grant: n("/person/apps/com.ex"),
        reads: Default::default(),
        engine: Default::default(),
        gone: Default::default(),
    });
    register.engine.set(engine.clone()).ok().unwrap();
    let rights = FaceRights::app(register.clone(), None);
    let cancel = CancellationToken::new();
    engine.add_composed_face(
        Face::from_transport(leaf).restricted(rights),
        cancel.clone(),
        FacePersistency::OnDemand,
    );
    tokio::spawn(mount_management(
        &engine,
        cancel.clone(),
        Arc::new(ndn_config::ForwarderConfig::default()),
        None,
        handles(),
    ));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let _ = status(&leaf_h, "rib", "register", named("/person/apps/com.ex/a")).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        routes_on(&engine, LEAF),
        Vec::<Name>::new(),
        "no route outlives the grant it rested on"
    );
    cancel.cancel();
    shutdown.shutdown().await;
}

const OPERATOR: FaceId = FaceId(7600);
const PROGRAM: FaceId = FaceId(7601);
const GONE: FaceId = FaceId(7602);
const LATER: FaceId = FaceId(7700);

/// The operator's face (unrestricted; unsigned commands accepted, as on a
/// local operator's socket) and a running management.
async fn operator_rig(
    extra: Vec<InProcFace>,
) -> (
    ForwarderEngine,
    ndn_engine::ShutdownHandle,
    InProcHandle,
    CancellationToken,
) {
    let (op, op_h) = InProcFace::new(OPERATOR, 64);
    let mut builder = EngineBuilder::new(EngineConfig::default()).face(op);
    for face in extra {
        builder = builder.face(face);
    }
    let (engine, shutdown) = builder.build().await.expect("engine build");
    let cancel = CancellationToken::new();
    tokio::spawn(mount_management(
        &engine,
        cancel.clone(),
        Arc::new(ndn_config::ForwarderConfig::default()),
        None,
        MgmtHandles {
            require_signed_commands: false,
            ..handles()
        },
    ));
    tokio::time::sleep(Duration::from_millis(300)).await;
    (engine, shutdown, op_h, cancel)
}

fn routed(name: &str, face: FaceId) -> ControlParameters {
    ControlParameters {
        face_id: Some(face.0),
        ..named(name)
    }
}

/// Face rights hold restricted faces only: the operator routes toward
/// another program's ordinary face, a face that has closed, or an id no face
/// has yet, as before them.
#[tokio::test]
async fn the_operator_routes_toward_any_ordinary_face_as_before() {
    let (program, _program_h) = InProcFace::new(PROGRAM, 64);
    let (gone, _gone_h) = InProcFace::new(GONE, 64);
    let (engine, shutdown, op_h, cancel) = operator_rig(vec![program, gone]).await;
    engine.remove_face(GONE);
    for (verb_module, verb, name, face) in [
        ("rib", "register", "/ng/program", PROGRAM),
        ("rib", "register", "/ng/gone", GONE),
        ("rib", "register", "/ng/later", LATER),
        ("fib", "add-nexthop", "/ng/program-fib", PROGRAM),
        ("fib", "add-nexthop", "/ng/gone-fib", GONE),
    ] {
        let (code, text) = status(&op_h, verb_module, verb, routed(name, face)).await;
        assert_eq!(
            code, 200,
            "{verb_module}/{verb} {name} on face {}: {text}",
            face.0
        );
    }
    assert_eq!(routes_on(&engine, PROGRAM), vec![n("/ng/program")]);
    cancel.cancel();
    shutdown.shutdown().await;
}

/// A route the operator put toward an id before a restricted face took it
/// does not outlive the face's arrival beyond its rights; one within them
/// stays. The operator's route toward a restricted face is asked its rights.
#[tokio::test]
async fn a_restricted_face_arriving_at_a_routed_id_keeps_only_its_rights() {
    let (engine, shutdown, op_h, cancel) = operator_rig(Vec::new()).await;
    for name in ["/person", "/person/apps/com.ex/a"] {
        assert_eq!(
            status(&op_h, "rib", "register", routed(name, LATER))
                .await
                .0,
            200
        );
    }
    assert_eq!(
        status(&op_h, "fib", "add-nexthop", routed("/ng/fib", LATER))
            .await
            .0,
        200
    );
    let grants = Arc::new(Grants::default());
    grants.0.lock().unwrap().push(n("/person/apps/com.ex"));
    let (leaf, _leaf_h) = InProcFace::new(LATER, 64);
    engine.add_composed_face(
        Face::from_transport(leaf).restricted(FaceRights::app(grants, None)),
        cancel.clone(),
        FacePersistency::OnDemand,
    );
    assert_eq!(routes_on(&engine, LATER), vec![n("/person/apps/com.ex/a")]);
    for beyond in ["/person/x", "/ng/fib/x"] {
        assert!(
            engine
                .fib()
                .lpm(&n(beyond))
                .is_none_or(|e| e.nexthops.iter().all(|h| h.face_id != LATER)),
            "{beyond} no longer reaches the restricted face"
        );
    }
    let (code, text) = status(&op_h, "rib", "register", routed("/person/y", LATER)).await;
    assert_eq!(code, 403, "{text}");
    assert!(text.contains("face-not-allowed"), "{text}");
    cancel.cancel();
    shutdown.shutdown().await;
}

const BLIND: FaceId = FaceId(7800);
const READER: FaceId = FaceId(7801);

/// Every public dataset (`auth::is_public_dataset_verb`).
const DATASETS: &[(&str, &str)] = &[
    ("faces", "list"),
    ("faces", "link-quality"),
    ("fib", "list"),
    ("rib", "list"),
    ("cs", "list"),
    ("cs", "info"),
    ("strategy-choice", "list"),
    ("status", "general"),
    ("security", "identity-list"),
    ("security", "identity-status"),
    ("security", "anchor-list"),
    ("security", "schema-list"),
    ("security", "policy-get"),
    ("security", "validation-stats"),
    ("security", "validate"),
    ("compute", "list"),
    ("ext", "list"),
];

/// The operator rig with one more face, held to `rights`.
async fn restricted_rig(
    id: FaceId,
    rights: FaceRights,
) -> (
    ForwarderEngine,
    ndn_engine::ShutdownHandle,
    InProcHandle,
    InProcHandle,
    CancellationToken,
) {
    let (engine, shutdown, op_h, cancel) = operator_rig(Vec::new()).await;
    let (face, h) = InProcFace::new(id, 64);
    engine.add_composed_face(
        Face::from_transport(face).restricted(rights),
        cancel.clone(),
        FacePersistency::OnDemand,
    );
    (engine, shutdown, op_h, h, cancel)
}

fn granted(prefix: &str) -> Arc<Grants> {
    Arc::new(Grants(Mutex::new(vec![n(prefix)])))
}

/// The answer's content, as text, to a dataset read as a client sends it.
async fn read_dataset(h: &InProcHandle, module: &str, verb: &str) -> String {
    let name = n(&format!("/localhost/nfd/{module}/{verb}"));
    h.send(
        ndn_packet::encode::InterestBuilder::new(name)
            .can_be_prefix()
            .must_be_fresh()
            .build(),
    )
    .await
    .unwrap();
    let wire = tokio::time::timeout(Duration::from_secs(2), h.recv())
        .await
        .unwrap_or_else(|_| panic!("{module}/{verb}: an answer within 2 s"))
        .expect("an answer");
    let data = crate::support::mgmt_data(wire).unwrap();
    String::from_utf8_lossy(data.content().map(|c| c.as_ref()).unwrap_or_default()).into_owned()
}

/// R58: a face that may not read gets no dataset — not the other faces'
/// addresses, nor the routes, nor the identities — and still registers what
/// it may, unsigned.
#[tokio::test]
async fn a_face_that_may_not_read_gets_no_dataset() {
    let rights = FaceRights::app(granted("/person/apps/com.ex"), Some(n("/localhost/com.ex")));
    let (engine, shutdown, _op, blind, cancel) = restricted_rig(BLIND, rights.clone()).await;
    for (module, verb) in DATASETS {
        let answer = read_dataset(&blind, module, verb).await;
        assert!(
            answer.contains("face-not-allowed") && answer.contains("may not read"),
            "{module}/{verb} is refused, in words: {answer}"
        );
    }
    for name in ["/localhost/com.ex/x", "/person/apps/com.ex/a"] {
        let (code, text) = status(&blind, "rib", "register", named(name)).await;
        assert_eq!(code, 200, "{name}: {text}");
    }
    assert_eq!(
        status(&blind, "rib", "unregister", named("/person/apps/com.ex/a"))
            .await
            .0,
        200
    );
    assert_eq!(routes_on(&engine, BLIND), vec![n("/localhost/com.ex/x")]);
    cancel.cancel();
    shutdown.shutdown().await;

    // The same names are datasets to a face that may read…
    let reader = FaceRights {
        reads: true,
        ..rights.clone()
    };
    let (_engine, shutdown, _op, reader, cancel) = restricted_rig(READER, reader).await;
    for (module, verb) in DATASETS {
        let answer = read_dataset(&reader, module, verb).await;
        assert!(
            !answer.contains("face-not-allowed"),
            "{module}/{verb}: {answer}"
        );
    }
    cancel.cancel();
    shutdown.shutdown().await;

    // …and `reads` is its own switch: managing does not imply it.
    let manager = FaceRights {
        manage: true,
        ..rights
    };
    let (_engine, shutdown, _op, manager, cancel) = restricted_rig(BLIND, manager).await;
    let answer = read_dataset(&manager, "faces", "list").await;
    assert!(answer.contains("face-not-allowed"), "{answer}");
    cancel.cancel();
    shutdown.shutdown().await;
}

/// Every Data `h` receives within `within`.
async fn drain(h: &InProcHandle, within: Duration) -> Vec<ndn_packet::Data> {
    let until = tokio::time::Instant::now() + within;
    let mut got = Vec::new();
    while let Ok(Some(wire)) = tokio::time::timeout_at(until, h.recv()).await {
        if let Ok(data) = crate::support::mgmt_data(wire) {
            got.push(data);
        }
    }
    got
}

/// R58: nor does it hear the notification streams, which tell the same
/// (faces coming up, prefixes routed) as they change — not by asking for an
/// event, nor by having the operator's very Interest, or a standing
/// subscription over it, pending when the event the operator asked for comes.
#[tokio::test]
async fn a_face_that_may_not_read_hears_no_notification() {
    let (engine, shutdown, op, blind, cancel) =
        restricted_rig(BLIND, FaceRights::app(granted("/person/apps/com.ex"), None)).await;
    let stream = n("/localhost/nfd/faces/notifications");
    let ask = |name: Name| {
        ndn_packet::encode::InterestBuilder::new(name)
            .can_be_prefix()
            .must_be_fresh()
            .lifetime(Duration::from_secs(4))
            .build()
    };
    // The newest event so far, and so the number of the next.
    op.send(ask(stream.clone())).await.unwrap();
    let newest = drain(&op, Duration::from_millis(300)).await;
    let last = newest.first().expect("the operator reads the stream");
    let seq = last.name.components().last().unwrap();
    let seq = seq.value.iter().fold(0u64, |n, b| (n << 8) | u64::from(*b));
    let next = stream.clone().append_sequence_num(seq + 1);

    for name in [next.clone(), stream.clone()] {
        blind.send(ask(name)).await.unwrap();
    }
    let standing = ndn_packet::SubscriptionRequest {
        version: 1,
        max_data_count: 5,
        max_lifetime_secs: 30,
        subscription_id: None,
    };
    blind
        .send(
            ndn_packet::encode::InterestBuilder::new(stream.clone())
                .can_be_prefix()
                .lifetime(Duration::from_secs(20))
                .app_parameters(standing.encode().to_vec())
                .sign_digest_sha256(),
        )
        .await
        .unwrap();
    op.send(ask(next.clone())).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (up, _up_h) = InProcFace::new(FaceId(7850), 4);
    engine.add_face(up, cancel.clone());

    let heard = drain(&op, Duration::from_secs(1)).await;
    assert!(
        heard.iter().any(|d| *d.name == next),
        "the operator hears the event"
    );
    let told = drain(&blind, Duration::from_millis(500)).await;
    assert_eq!(told.len(), 3, "each of its Interests is answered once");
    for data in told {
        let answer = ControlResponse::decode(data.content().cloned().unwrap_or_default())
            .unwrap_or_else(|e| panic!("{} told it an event ({e:?})", data.name));
        assert_eq!(answer.status_code, 403, "{}", answer.status_text);
        assert!(
            answer.status_text.contains("face-not-allowed"),
            "{}",
            answer.status_text
        );
    }
    cancel.cancel();
    shutdown.shutdown().await;
}

/// Management is handed whole Interests: the forwarder reassembles NDNLPv2
/// fragments before it forwards, so a command sent in fragments is held to
/// the face's rights as one sent whole.
#[tokio::test]
async fn a_fragmented_command_is_held_to_the_rights() {
    let (engine, shutdown, _op, blind, cancel) =
        restricted_rig(BLIND, FaceRights::app(granted("/person/apps/com.ex"), None)).await;
    let long = "a".repeat(200);
    for (i, (module, verb, name, code)) in [
        (
            "rib",
            "register",
            format!("/person/apps/com.ex/{long}"),
            200,
        ),
        ("rib", "register", format!("/person/{long}"), 403),
        ("faces", "list", format!("/{long}"), 403),
    ]
    .into_iter()
    .enumerate()
    {
        let interest = encode_interest(
            &n(&format!("/localhost/nfd/{module}/{verb}")).append(named(&name).encode().as_ref()),
            None,
        );
        let fragments =
            ndn_packet::fragment::fragment_packet(&interest, 120, 1_000 * (i as u64 + 1));
        assert!(fragments.len() > 1, "sent in fragments");
        for fragment in fragments {
            blind.send(fragment).await.unwrap();
        }
        let told = drain(&blind, Duration::from_millis(500)).await;
        let answer = told
            .first()
            .and_then(|d| ControlResponse::decode(d.content().cloned()?).ok())
            .unwrap_or_else(|| panic!("{module}/{verb}: a ControlResponse"));
        assert_eq!(answer.status_code, code, "{}", answer.status_text);
    }
    assert_eq!(
        routes_on(&engine, BLIND),
        vec![n(&format!("/person/apps/com.ex/{long}"))]
    );
    cancel.cancel();
    shutdown.shutdown().await;
}

/// Nor is it told that a dataset was read: a later segment of one held for
/// another face, and of one nobody read, are refused it alike.
#[tokio::test]
async fn a_face_that_may_not_read_is_not_told_a_dataset_is_held() {
    let (_engine, shutdown, op, blind, cancel) = restricted_rig(BLIND, FaceRights::none()).await;
    let list = n("/localhost/nfd/faces/list");
    op.send(
        ndn_packet::encode::InterestBuilder::new(list.clone())
            .can_be_prefix()
            .must_be_fresh()
            .build(),
    )
    .await
    .unwrap();
    let read = drain(&op, Duration::from_millis(500)).await;
    let held = (*read.first().expect("the dataset").name).clone();
    for name in [held, list.append_version(1).append_segment(0)] {
        blind.send(encode_interest(&name, None)).await.unwrap();
        let told = drain(&blind, Duration::from_millis(300)).await;
        let answer = told
            .first()
            .and_then(|d| ControlResponse::decode(d.content().cloned()?).ok())
            .unwrap_or_else(|| panic!("{name}: a refusal"));
        assert_eq!(answer.status_code, 403, "{name}: {}", answer.status_text);
        assert!(
            answer.status_text.contains("face-not-allowed"),
            "{name}: {}",
            answer.status_text
        );
    }
    cancel.cancel();
    shutdown.shutdown().await;
}

/// `status/explain` and `status/diagnostics` are no longer public datasets:
/// restricted faces (whether `reads: false` or `reads: true` without
/// `manage`) get `face-not-allowed`, and even a `manage: true` unidentified
/// face sending them unsigned is refused when signed commands are required.
#[tokio::test]
async fn status_explain_and_diagnostics_are_not_public_and_require_signature() {
    let base = FaceRights::app(granted("/person/apps/com.ex"), Some(n("/localhost/com.ex")));
    for (id, rights) in [
        (BLIND, base.clone()),
        (
            READER,
            FaceRights {
                reads: true,
                ..base.clone()
            },
        ),
    ] {
        let (_engine, shutdown, _op, h, cancel) = restricted_rig(id, rights).await;
        for (verb, params) in [
            ("diagnostics", ControlParameters::default()),
            ("explain", named("/person/apps/com.ex")),
        ] {
            let (code, text) = status(&h, "status", verb, params).await;
            assert_eq!(code, 403, "status/{verb} for {id:?}: {text}");
            assert!(
                text.contains("face-not-allowed"),
                "status/{verb} for {id:?}: {text}"
            );
        }
        cancel.cancel();
        shutdown.shutdown().await;
    }

    // With `require_signed_commands: true`, even a `manage: true` face sending
    // unsigned `status/diagnostics` or `status/explain` hits the signature gate.
    let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
        .build()
        .await
        .expect("engine build");
    let cancel = CancellationToken::new();
    let (face, h) = InProcFace::new(FaceId(7802), 64);
    engine.add_composed_face(
        Face::from_transport(face).restricted(FaceRights {
            manage: true,
            ..base
        }),
        cancel.clone(),
        FacePersistency::OnDemand,
    );
    tokio::spawn(mount_management(
        &engine,
        cancel.clone(),
        Arc::new(ndn_config::ForwarderConfig::default()),
        None,
        handles(),
    ));
    tokio::time::sleep(Duration::from_millis(300)).await;
    for (verb, params) in [
        ("diagnostics", ControlParameters::default()),
        ("explain", named("/person/apps/com.ex")),
    ] {
        let (code, text) = status(&h, "status", verb, params).await;
        assert_eq!(
            code, 403,
            "status/{verb} unsigned should be refused: {text}"
        );
        assert!(
            !text.contains("face-not-allowed"),
            "status/{verb} should hit signature gate, not face-rights: {text}"
        );
    }
    cancel.cancel();
    shutdown.shutdown().await;
}

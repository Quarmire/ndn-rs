//! R12: every background task of this crate is one a holder can wait for. Each `spawn` takes the
//! holder's [`TaskTracker`]; cancelling the token, then closing the tracker and awaiting it, means
//! every task has ended: the test runtime's count of live tasks is back to what it was before, at
//! once, with no yield between the await and the count. The engine is built on a runtime of its
//! own, so its core tasks (which its own shutdown awaits) are not counted. A renewal already
//! running at the cancel is abandoned before it writes anything.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ndn_engine::{EngineBuilder, EngineConfig, ForwarderEngine, ShutdownHandle};
use ndn_face::local::InProcFace;
use ndn_packet::Name;
use ndn_security::{FilePib, Keyring, SecurityManager};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::ca_host::tests::pair_join::TestVault;
use crate::{KeyVault, Participant, ParticipantParts, PibContextStore};

fn alive() -> usize {
    tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks()
}

/// A namespace made in `dir` (its root device's PIB), and its signed context.
async fn namespace(dir: &Path) -> (Name, ndn_cert::PersistedNamespace) {
    let ns: Name = "/home/bob".parse().unwrap();
    let pib = FilePib::create(dir, None, ndn_security::keeper::KeyStore::File).unwrap();
    let init =
        ndn_cert::init_namespace_in_pib(&pib, &ns, "desk", false, &ndn_cert::NewRootStore::File)
            .await
            .unwrap();
    (ns, init)
}

struct Bed {
    engine: ForwarderEngine,
    shutdown: ShutdownHandle,
    /// The engine's own runtime.
    runtime: tokio::runtime::Runtime,
    admin: Arc<Participant>,
    publisher: Option<crate::publish::ContextPublisher>,
}

async fn bed(dir: &Path, init: &ndn_cert::PersistedNamespace) -> Bed {
    let (face, publisher) = crate::publish::prepare(
        &PibContextStore::new(dir),
        ndn_transport::FaceId(0xFFFF_0005),
    );
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let builder = EngineBuilder::new(EngineConfig::default())
        .security_profile(ndn_security::SecurityProfile::Disabled)
        .security(Arc::new(SecurityManager::new()))
        .face(face);
    let (engine, shutdown) = std::thread::scope(|s| {
        s.spawn(|| runtime.block_on(builder.build()))
            .join()
            .unwrap()
    })
    .unwrap();
    let keyring = Keyring::new();
    let held = ndn_cert::open_signed_context(&init.init.context_data)
        .unwrap()
        .0;
    keyring.adopt(Arc::new(held)).unwrap();
    let store: Arc<dyn crate::ContextStore> = Arc::new(PibContextStore::new(dir));
    let (sync, groups) = crate::sync::prepare(crate::sync::member_id(dir), Arc::clone(&store));
    drop(groups);
    let admin = Arc::new(Participant::new(ParticipantParts {
        engine: engine.clone(),
        keyring: Arc::new(keyring),
        store,
        publisher: None,
        own_certs: None,
        sync: Some(sync),
        cas: Vec::new(),
        words: Default::default(),
    }));
    Bed {
        engine,
        shutdown,
        runtime,
        admin,
        publisher: Some(publisher),
    }
}

/// Let what was spawned run a while, so each task is inside its loop when cancelled.
async fn settle() {
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
}

/// Cancel, close and await the tracker: nothing of ours is left, counted at once. Then the
/// engine is shut down.
async fn end(before: usize, what: &str, cancel: CancellationToken, tasks: TaskTracker, bed: Bed) {
    cancel.cancel();
    tasks.close();
    tokio::time::timeout(Duration::from_secs(10), tasks.wait())
        .await
        .unwrap_or_else(|_| panic!("{what}: the tracker never emptied"));
    assert_eq!(
        alive(),
        before,
        "{what}: a task is still alive after cancel and await"
    );
    stop(bed).await;
}

async fn stop(bed: Bed) {
    drop(bed.admin);
    drop(bed.engine);
    bed.shutdown.shutdown().await;
    bed.runtime.shutdown_background();
}

#[tokio::test(flavor = "current_thread")]
async fn refresh_ends_at_cancel_and_await() {
    let dir = tempfile::tempdir().unwrap();
    let (_, init) = namespace(dir.path()).await;
    let bed = bed(dir.path(), &init).await;
    let before = alive();
    let (cancel, tasks) = (CancellationToken::new(), TaskTracker::new());
    crate::refresh::spawn_periodic(
        Arc::clone(&bed.admin),
        Duration::from_secs(3600),
        cancel.clone(),
        &tasks,
    );
    settle().await;
    end(before, "refresh", cancel, tasks, bed).await;
}

#[tokio::test(flavor = "current_thread")]
async fn renewal_ends_at_cancel_and_await() {
    let dir = tempfile::tempdir().unwrap();
    let (_, init) = namespace(dir.path()).await;
    let bed = bed(dir.path(), &init).await;
    let before = alive();
    let (cancel, tasks) = (CancellationToken::new(), TaskTracker::new());
    let vault: Arc<dyn KeyVault> = Arc::new(TestVault {
        root: dir.path().to_path_buf(),
    });
    crate::renewal::spawn_periodic(
        Arc::clone(&bed.admin),
        vault,
        ndn_identity::RenewBefore::ONE_THIRD,
        cancel.clone(),
        &tasks,
    );
    settle().await;
    end(before, "renewal", cancel, tasks, bed).await;
}

#[tokio::test(flavor = "current_thread")]
async fn groups_end_at_cancel_and_await() {
    let dir = tempfile::tempdir().unwrap();
    let (_, init) = namespace(dir.path()).await;
    let bed = bed(dir.path(), &init).await;
    let before = alive();
    let (cancel, tasks) = (CancellationToken::new(), TaskTracker::new());
    let store: Arc<dyn crate::ContextStore> = Arc::new(PibContextStore::new(dir.path()));
    let (_sync, groups) = crate::sync::prepare(crate::sync::member_id(dir.path()), store);
    groups.spawn(Arc::clone(&bed.admin), cancel.clone(), &tasks);
    settle().await;
    end(before, "groups", cancel, tasks, bed).await;
}

#[tokio::test(flavor = "current_thread")]
async fn own_certificates_end_at_cancel_and_await() {
    let dir = tempfile::tempdir().unwrap();
    let (_, init) = namespace(dir.path()).await;
    let bed = bed(dir.path(), &init).await;
    let before = alive();
    let (cancel, tasks) = (CancellationToken::new(), TaskTracker::new());
    let _own = crate::publish::OwnCertificates::spawn(
        &bed.engine,
        Vec::new(),
        std::slice::from_ref(&init.device_key),
        bed.admin.keyring(),
        cancel.clone(),
        &tasks,
    );
    settle().await;
    end(before, "own certificates", cancel, tasks, bed).await;
}

#[tokio::test(flavor = "current_thread")]
async fn the_context_publisher_ends_at_cancel_and_await() {
    let dir = tempfile::tempdir().unwrap();
    let (_, init) = namespace(dir.path()).await;
    let mut bed = bed(dir.path(), &init).await;
    let before = alive();
    let (cancel, tasks) = (CancellationToken::new(), TaskTracker::new());
    let publisher = bed.publisher.take().unwrap();
    let _published = publisher.spawn(&bed.engine, cancel.clone(), &tasks);
    settle().await;
    end(before, "context publisher", cancel, tasks, bed).await;
}

/// A renewal already asking the CA when the holder cancels is abandoned before it writes: the
/// await returns without waiting for the CA, and the device's certificate is the one it held.
#[tokio::test(flavor = "current_thread")]
async fn a_renewal_in_flight_at_the_cancel_is_abandoned_with_nothing_written() {
    let dir = tempfile::tempdir().unwrap();
    let (ns, init) = namespace(dir.path()).await;
    let bed = bed(dir.path(), &init).await;
    // The namespace's CA is reached through a face that takes every Interest and never answers.
    let silent = bed.engine.faces().alloc_id();
    let (face, handle) = InProcFace::new(silent, 64);
    let face_cancel = CancellationToken::new();
    bed.engine.add_face(face, face_cancel.clone());
    bed.engine.fib().add_nexthop(&ns, silent, 0);
    // Counted after the test's own face, whose tasks (the engine's) end at `face_cancel`.
    let before = alive();

    let vault = Arc::new(TestVault {
        root: dir.path().to_path_buf(),
    });
    let held = vault
        .issued_certificate(&init.device_key)
        .unwrap()
        .expect("the device holds its certificate");
    let (cancel, tasks) = (CancellationToken::new(), TaskTracker::new());
    crate::renewal::spawn_periodic(
        Arc::clone(&bed.admin),
        Arc::clone(&vault) as Arc<dyn KeyVault>,
        // Due at once: renewed from the start of its validity.
        ndn_identity::RenewBefore::Fraction(1.0),
        cancel.clone(),
        &tasks,
    );
    bed.admin.notify_certificates_changed();
    // The renewal is in flight once its request reaches the CA's face.
    tokio::time::timeout(Duration::from_secs(10), handle.recv())
        .await
        .expect("the renewal asked the CA")
        .expect("the face is open");
    cancel.cancel();
    tasks.close();
    tokio::time::timeout(Duration::from_secs(2), tasks.wait())
        .await
        .expect("the await returns without waiting for the CA's answer");
    assert_eq!(
        alive(),
        before,
        "a task is still alive after cancel and await"
    );
    assert_eq!(
        vault.issued_certificate(&init.device_key).unwrap(),
        Some(held),
        "nothing was written"
    );
    face_cancel.cancel();
    drop(handle);
    stop(bed).await;
}

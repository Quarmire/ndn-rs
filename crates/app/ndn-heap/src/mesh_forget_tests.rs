//! Forgetting pieces over the network (spec §8.8): a value a device forgot is fetched again from
//! a peer when a caller reads it, or when a withdrawal makes it a head again.
//!
//! A child of `mesh_tests`: it runs on its mesh (PKI devices, one engine).

use super::*;
use crate::error::Refusal;
use crate::register::EntryId;
use crate::space::Forget;

fn pieces() -> PutOptions {
    PutOptions {
        pieces: true,
        ..PutOptions::default()
    }
}

fn first() -> Bytes {
    Bytes::from((0..2048u32).map(|i| (i % 251) as u8).collect::<Vec<u8>>())
}

/// The laptop writes `/doc` in pieces and then inline over it; the phone reads the superseded
/// value whole (asking for it) and forgets it.
async fn forgotten_on_the_phone(m: &Mesh) -> (Node, Node, Heap, EntryId, EntryId) {
    let (laptop, phone) = (m.boot(0, fast()).await, m.boot(1, fast()).await);
    let heap = laptop.create(&space(), public()).await.unwrap();
    let theirs = phone.open(&space()).await.unwrap();
    let v1 = heap.put(&n("/doc"), first(), pieces()).await.unwrap();
    let v2 = heap
        .put(&n("/doc"), bytes("two"), PutOptions::default())
        .await
        .unwrap();
    eventually("the phone holds the head", || async {
        has(&theirs, "/doc", "two").await
    })
    .await;
    eventually("the phone reads the superseded value", || async {
        matches!(theirs.kept_entry(&v1, &n("/doc")).await, Ok(item) if item.bytes == first())
    })
    .await;
    // Not the phone's own value: no opt-in is needed, and nothing warns.
    let gone = theirs
        .forget(Forget::Entries(vec![v1.clone()]), false)
        .await
        .unwrap();
    assert_eq!(gone.entries, vec![v1.clone()]);
    assert!(gone.pieces > 0);
    assert!(!gone.last_copy_risk, "not the phone's own value");
    assert!(theirs.kept_entry(&v1, &n("/doc")).await.is_err());
    (laptop, phone, theirs, v1, v2)
}

/// A read of a forgotten value fetches it again from the peer that holds it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kept_entry_refetches_a_forgotten_value() {
    let m = mesh(&["/alice/laptop", "/alice/phone"]).await;
    let (_laptop, _phone, theirs, v1, _) = forgotten_on_the_phone(&m).await;
    eventually("the phone reads it again", || async {
        matches!(theirs.kept_entry(&v1, &n("/doc")).await, Ok(item) if item.bytes == first())
    })
    .await;
}

/// A withdrawal that makes a forgotten value the head again owes it again, and the peer refills
/// it with no caller asking.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withdrawal_owes_a_forgotten_value_again_and_a_peer_refills_it() {
    let m = mesh(&["/alice/laptop", "/alice/phone"]).await;
    let (_laptop, phone, theirs, v1, v2) = forgotten_on_the_phone(&m).await;
    let held = theirs.held();
    let routed = {
        let mut log = held.inner.log.lock();
        let fx = log.withdraw(&v2.device, v2.seq, Refusal::NotMember);
        held.inner.route(&phone.inner, &log, fx, false)
    };
    held.inner.finish(&phone.inner, routed);
    eventually("the phone holds the first value as the head again", || async {
        matches!(theirs.kept(&n("/doc")).await, Ok(Some(item)) if item.bytes == first() && item.id == v1)
    })
    .await;
}

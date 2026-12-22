//! av1: sealing and opening values (V1–V3).

use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use bytes::Bytes;
use ndn_object::{Value, VersionName};
use ndn_refusal::NextStep::{AskOwner, FixRequest, RetryLater};
use ndn_signer::KeyOpener;

use super::assert_reason;
use super::world::*;
use crate::keys::context_want;
use crate::{Opened, Sealed};

/// The sealed value of `v` held on `d`.
async fn sealed_of(d: &Dev, v: &VersionName) -> (ndn_packet::Name, Bytes) {
    match d.objects.value(v, None).await.unwrap() {
        Value::Sealed { acl, ct } => (acl, ct),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn av1_seal_and_open() {
    let w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    let tablet = w.device("alice", "tablet").await;
    let bob = w.device("bob", "laptop").await;
    let carol = w.device("carol", "d").await;
    let mallory = w.device("mallory", "d").await;
    let writers = [w.ns("bob"), w.ns("carol"), w.ns("mallory")];
    let (p, _) = laptop.create("photos", &writers).await;
    laptop
        .access
        .create_list(&p, readers(&[w.ns("bob"), w.ns("carol")]))
        .await
        .unwrap();
    for d in [&bob, &carol, &mallory, &tablet] {
        d.take(&laptop, &w.ns("alice")).await;
    }
    let pv = laptop.head(&p).await;

    // Round trip.
    let x = bob.put_sealed(&pv, b"hello").await;
    carol.take(&bob, &w.ns("bob")).await;
    assert_eq!(
        carol.access.open_value(&x).await.unwrap(),
        Opened::Value(Bytes::from_static(b"hello"))
    );
    // A writer not in the list → AskOwner 64.
    let root = mallory.objects.reserve_sealed_root().unwrap();
    assert_reason(mallory.access.seal(&pv, root, b"m").await, AskOwner, 64);

    // First contact: a co-reader whose context was never held → Unproven, then a seal.
    let first = w
        .device_with(
            "bob",
            "phone",
            Opts {
                without: vec!["carol".into()],
                ..Opts::default()
            },
        )
        .await;
    first.take(&laptop, &w.ns("alice")).await;
    let root = first.objects.reserve_sealed_root().unwrap();
    assert_eq!(
        first.access.seal(&pv, root, b"f").await.unwrap(),
        Sealed::Unproven {
            want: context_want(&w.ns("carol"))
        }
    );
    first.adopt(&w.p("carol").ctx);
    assert!(matches!(
        first.access.seal(&pv, root, b"f").await.unwrap(),
        Sealed::Value(Value::Sealed { .. })
    ));

    // AAD bound: the same ct at another root, or by another writer → 67.
    let (acl, ct) = sealed_of(&bob, &x).await;
    let moved = Value::Sealed {
        acl: acl.clone(),
        ct: ct.clone(),
    };
    let r2 = bob.objects.reserve_sealed_root().unwrap();
    let x2 = bob
        .put(&pv, Some(sealed_oid(r2)), Vec::new(), moved.clone())
        .await
        .unwrap();
    let r3 = carol.objects.reserve_sealed_root().unwrap();
    let x3 = carol
        .put(&pv, Some(sealed_oid(r3)), Vec::new(), moved)
        .await
        .unwrap();
    carol.take(&bob, &w.ns("bob")).await;
    bob.take(&carol, &w.ns("carol")).await;
    assert_reason(carol.access.open_value(&x2).await, FixRequest, 67);
    assert_reason(bob.access.open_value(&x3).await, FixRequest, 67);

    // V3: a counting opener sees one unwrap per call, and none kept between calls.
    let spec = {
        let d = w.device("bob", "phone").await;
        d.spec.clone()
    };
    let slot: std::sync::Mutex<Option<Arc<Counting>>> = std::sync::Mutex::new(None);
    let wrap = |o: Arc<crate::LocalOpener>| -> Arc<dyn KeyOpener> {
        let c = Arc::new(Counting {
            inner: o,
            unwraps: AtomicU64::new(0),
        });
        *slot.lock().unwrap() = Some(Arc::clone(&c));
        c
    };
    let counted = Dev::build_with(spec, Some(&wrap)).await;
    let counter = slot.lock().unwrap().clone().unwrap();
    counted.take(&laptop, &w.ns("alice")).await;
    counted.take(&bob, &w.ns("bob")).await;
    let n0 = counter.count();
    let root = counted.objects.reserve_sealed_root().unwrap();
    counted.access.seal(&pv, root, b"c").await.unwrap();
    assert_eq!(counter.count(), n0 + 1);
    counted.access.open_value(&x).await.unwrap();
    assert_eq!(counter.count(), n0 + 2);
    counted.access.open_value(&x).await.unwrap();
    assert_eq!(counter.count(), n0 + 3, "no CK kept across calls");

    // A pending reader with an empty key Name (never known anywhere) makes no writer wait.
    let c2 = laptop
        .access
        .change_list(&p, readers(&[w.ns("bob"), w.ns("carol"), n("/erin")]))
        .await
        .unwrap();
    assert_eq!(c2.pending.len(), 1);
    let pv2 = laptop.head(&p).await;
    for d in [&bob, &carol] {
        d.take(&laptop, &w.ns("alice")).await;
    }
    let root = bob.objects.reserve_sealed_root().unwrap();
    assert!(matches!(
        bob.access.seal(&pv2, root, b"e").await.unwrap(),
        Sealed::Value(_)
    ));
    // Another ACL_REF: x's ct as a continuation under the new list → 67.
    let x4 = bob
        .put(
            &pv2,
            Some(sealed_oid(x.root())),
            vec![x.clone()],
            Value::Sealed {
                acl: c2.version.name().clone(),
                ct,
            },
        )
        .await
        .unwrap();
    carol.take(&bob, &w.ns("bob")).await;
    assert_reason(carol.access.open_value(&x4).await, FixRequest, 67);

    // Heads naming different lists → RetryLater 65.
    laptop
        .access
        .change_list(&p, readers(&[w.ns("bob")]))
        .await
        .unwrap();
    tablet
        .access
        .change_list(&p, readers(&[w.ns("bob"), w.ns("carol")]))
        .await
        .unwrap();
    bob.take(&laptop, &w.ns("alice")).await;
    bob.take(&tablet, &w.ns("alice")).await;
    let heads = bob.policy.policy_heads(&p).await.unwrap();
    assert_eq!(heads.len(), 2);
    let root = bob.objects.reserve_sealed_root().unwrap();
    assert_reason(bob.access.seal(&heads[0], root, b"d").await, RetryLater, 65);
}

//! av1: sealing and opening values (V1–V3).

use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use bytes::Bytes;
use ndn_object::{Value, VersionName};
use ndn_refusal::NextStep::{AskOwner, FixRequest, RetryLater};
use ndn_signer::KeyOpener;

use super::assert_reason;
use super::world::*;
use crate::{Opened, Placed, Sealed};

/// The sealed value of `v` held on `d`.
async fn sealed_of(d: &Dev, v: &VersionName) -> (ndn_packet::Name, Bytes) {
    match d.objects.value(v, None).await.unwrap() {
        Value::Sealed { acl, ct } => (acl, ct),
        other => panic!("{other:?}"),
    }
}

impl Dev {
    /// Seal `plain` at `path` for `root` and put it.
    async fn put_at(
        &self,
        pv: &VersionName,
        parent: Option<&VersionName>,
        path: &ndn_packet::Name,
        plain: &[u8],
    ) -> VersionName {
        let root = match parent {
            Some(v) => v.root(),
            None => self.objects.reserve_sealed_root().unwrap(),
        };
        let Sealed::Value(value) = self.access.seal(pv, root, plain).await.unwrap() else {
            panic!("not sealed");
        };
        let path = self.access.seal_path(&value, root, path).await.unwrap();
        let parents = parent.into_iter().cloned().collect();
        self.put_with(pv, root, parents, value, Some(path)).await
    }

    async fn put_with(
        &self,
        pv: &VersionName,
        root: ndn_object::ObjectRoot,
        parents: Vec<VersionName>,
        value: Value,
        path: Option<Bytes>,
    ) -> VersionName {
        let claim = self.claim(&pv.pid()).await;
        let draft = ndn_object::Draft {
            oid: Some(sealed_oid(root)),
            kind: ndn_object::KIND_DATA_MIN,
            parents,
            policy: Some(pv.clone()),
            claim,
            value,
            path,
        };
        self.objects.put(draft).await.unwrap()
    }

    async fn at(&self, v: &VersionName) -> Result<Placed, ndn_refusal::Refused> {
        let of = std::slice::from_ref(v);
        self.access.open_path(of).await.remove(0)
    }
}

/// ac15: a path is sealed beside its value under one key, and neither opens as the other, nor
/// at another object or by another writer.
#[tokio::test]
async fn ac15_a_sealed_path() {
    let w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    let bob = w.device("bob", "laptop").await;
    let carol = w.device("carol", "d").await;
    let writers = [w.ns("bob"), w.ns("carol")];
    let (p, _) = laptop.create("photos", &writers).await;
    let both = readers(&writers);
    laptop.access.create_list(&p, both).await.unwrap();
    for d in [&bob, &carol] {
        d.take(&laptop, &w.ns("alice")).await;
    }
    let pv = laptop.head(&p).await;
    let x = bob.put_at(&pv, None, &n("/notes/today"), b"hello").await;
    // A removal says where it lies too.
    let gone = bob.put_at(&pv, Some(&x), &n("/notes/today"), b"").await;
    let plain = bob.put_sealed(&pv, b"made without a path").await;
    carol.take(&bob, &w.ns("bob")).await;
    let placed = Placed::At(n("/notes/today"));
    assert_eq!(carol.at(&x).await.unwrap(), placed);
    assert_eq!(carol.at(&gone).await.unwrap(), placed);
    assert_eq!(carol.at(&plain).await.unwrap(), Placed::Nowhere);
    assert_eq!(
        carol.access.open_value(&gone).await.unwrap(),
        Opened::Value(Bytes::new())
    );

    // Outside only the length shows, in steps of 32.
    let root = bob.objects.reserve_sealed_root().unwrap();
    let Sealed::Value(value) = bob.access.seal(&pv, root, b"v").await.unwrap() else {
        panic!("not sealed");
    };
    let long = |octets: usize| n(&format!("/{}", "a".repeat(octets)));
    let mut last = 0;
    for (octets, len) in [
        (1, 60),
        (28, 60),
        (29, 92),
        (250, 284),
        (251, 316),
        (280, 316),
    ] {
        let s = bob.access.seal_path(&value, root, &long(octets)).await;
        assert_eq!(s.unwrap().len(), len, "{octets}");
        last = octets;
    }
    for path in [long(last + 1), ndn_packet::Name::root()] {
        let s = bob.access.seal_path(&value, root, &path).await;
        assert_reason(s, FixRequest, 66);
    }

    // A path as a value and a value as a path, moved to another object, by another writer.
    let path = bob.access.seal_path(&value, root, &n("/a")).await.unwrap();
    let Value::Sealed { acl, ct } = value.clone() else {
        panic!("sealed");
    };
    let as_value = Value::Sealed {
        acl: acl.clone(),
        ct: path.clone(),
    };
    let swapped = bob
        .put_with(&pv, root, Vec::new(), as_value, Some(path.clone()))
        .await;
    let filled = {
        let r = bob.objects.reserve_sealed_root().unwrap();
        // The value has a path's length and shape, so only the AAD tells them apart.
        let mut plain = n("/a").encode_to_tlv().to_vec();
        plain.resize(32, 0);
        let Sealed::Value(v) = bob.access.seal(&pv, r, &plain).await.unwrap() else {
            panic!("not sealed");
        };
        let Value::Sealed { ct, .. } = v.clone() else {
            panic!("sealed");
        };
        bob.put_with(&pv, r, Vec::new(), v, Some(ct)).await
    };
    let r = bob.objects.reserve_sealed_root().unwrap();
    let moved = bob
        .put_with(&pv, r, Vec::new(), value.clone(), Some(path.clone()))
        .await;
    let r = carol.objects.reserve_sealed_root().unwrap();
    let copied = carol.put_with(&pv, r, Vec::new(), value, Some(path)).await;
    carol.take(&bob, &w.ns("bob")).await;
    assert_reason(carol.access.open_value(&swapped).await, FixRequest, 67);
    assert_eq!(carol.at(&swapped).await.unwrap(), Placed::At(n("/a")));
    assert_reason(carol.at(&filled).await, FixRequest, 67);
    assert_reason(carol.at(&moved).await, FixRequest, 67);
    assert_reason(carol.at(&copied).await, FixRequest, 67);
    let _ = ct;

    // Many versions of one list, one unwrap.
    let slot: std::sync::Mutex<Option<Arc<Counting>>> = std::sync::Mutex::new(None);
    let wrap = |o: Arc<crate::LocalOpener>| -> Arc<dyn KeyOpener> {
        let c = Arc::new(Counting {
            inner: o,
            unwraps: AtomicU64::new(0),
        });
        *slot.lock().unwrap() = Some(Arc::clone(&c));
        c
    };
    let spec = w.device("bob", "phone").await.spec.clone();
    let counted = Dev::build_with(spec, Some(&wrap)).await;
    let counter = slot.lock().unwrap().clone().unwrap();
    counted.take(&laptop, &w.ns("alice")).await;
    counted.take(&bob, &w.ns("bob")).await;
    let before = counter.count();
    let of = [x.clone(), moved.clone(), gone.clone(), plain.clone()];
    let got = counted.access.open_path(&of).await;
    assert_eq!(counter.count(), before + 1);
    assert_eq!(got[0], Ok(placed.clone()));
    assert!(got[1].is_err(), "one bad path is its own");
    assert_eq!(got[2..], [Ok(placed), Ok(Placed::Nowhere)]);

    // Who is no reader is told what to fetch.
    let mallory = w.device("mallory", "d").await;
    mallory.take(&laptop, &w.ns("alice")).await;
    mallory.take(&bob, &w.ns("bob")).await;
    assert!(matches!(
        mallory.at(&x).await.unwrap(),
        Placed::Unproven { want } if !want.is_empty()
    ));
}

/// ac16: the readers every current list names, as each list change leaves them.
#[tokio::test]
async fn ac16_agreed_follows_a_change_of_list() {
    let w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    let tablet = w.device("alice", "tablet").await;
    let bob = w.device("bob", "laptop").await;
    let mallory = w.device("mallory", "d").await;
    let (p, _) = laptop.create("photos", &[]).await;
    let of = |xs: &[&str]| xs.iter().map(|x| w.ns(x)).collect::<Vec<_>>();
    let agreed = async |d: &Dev| {
        for from in [&laptop, &tablet] {
            if from.spec.key.name != d.spec.key.name {
                d.take(from, &w.ns("alice")).await;
            }
        }
        let mut all = d.access.agreed(&p).await.unwrap();
        all.sort_by_key(ToString::to_string);
        all
    };
    assert_eq!(agreed(&bob).await, of(&[]), "a plain collection has none");
    let two = readers(&of(&["bob", "carol"]));
    laptop.access.create_list(&p, two).await.unwrap();
    assert_eq!(agreed(&bob).await, of(&["bob", "carol"]));
    assert_eq!(agreed(&mallory).await, of(&[]), "it opens no list");
    agreed(&tablet).await;
    let more = readers(&of(&["bob", "carol", "dave"]));
    tablet.access.change_list(&p, more).await.unwrap();
    assert_eq!(agreed(&bob).await, of(&["bob", "carol", "dave"]));
    // The laptop drops Carol meanwhile: neither she nor Dave is named by both.
    let one = readers(&of(&["bob"]));
    laptop.access.change_list(&p, one).await.unwrap();
    assert_eq!(agreed(&bob).await, of(&["bob"]));
    agreed(&laptop).await;
    let one = readers(&of(&["bob", "dave"]));
    laptop.access.change_list(&p, one).await.unwrap();
    assert_eq!(agreed(&bob).await, of(&["bob", "dave"]));
}

/// Q16: a co-reader whose context was never here holds up no seal; once it comes and shows their
/// key revoked, nothing is sealed under that list.
#[tokio::test]
async fn av1_a_reader_never_met() {
    let mut w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    let carol = w.device("carol", "d").await;
    let (p, _) = laptop.create("photos", &[w.ns("bob")]).await;
    let both = readers(&[w.ns("bob"), w.ns("carol")]);
    laptop.access.create_list(&p, both).await.unwrap();
    let opts = Opts {
        without: vec!["carol".into()],
        ..Opts::default()
    };
    let bob = w.device_with("bob", "phone", opts).await;
    for d in [&bob, &carol] {
        d.take(&laptop, &w.ns("alice")).await;
    }
    let pv = laptop.head(&p).await;
    let x = bob.put_sealed(&pv, b"for both").await;
    carol.take(&bob, &w.ns("bob")).await;
    assert_eq!(
        carol.access.open_value(&x).await.unwrap(),
        Opened::Value(Bytes::from_static(b"for both"))
    );

    let old = w.p("carol").enc_now().key.clone();
    w.new_enc("carol").await;
    let ctx = w.publish("carol", |c| {
        c.revoked.push(old);
        c.listed = 1;
    });
    bob.adopt(&ctx);
    let root = bob.objects.reserve_sealed_root().unwrap();
    assert_reason(bob.access.seal(&pv, root, b"x").await, RetryLater, 66);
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

//! The additive API `ndn-policy` builds on (SHAPES-DATA-CORE §13.3 D4 and L7): oa1 `envelope`,
//! oa2 `admitted_since`, oa3 `open_unreplayed` and `replayed`.

use ndn_signer::{Signed, StreamLedger};

use super::*;
use crate::wire::{Body, Carried, OBJ, Object, encode_object, object_prefix, version_name};
use crate::{KIND_POL, envelope};

#[tokio::test]
async fn oa1_envelope_reads_a_version_whole_or_refuses() {
    let (_ts, s) = test_store();
    let a = alice(&s);
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    let wire = s.fetch(p.name()).unwrap().unwrap();
    let e = envelope(&wire).unwrap();
    assert_eq!(e.name, p);
    assert_eq!(e.kind, KIND_POL);
    assert_eq!(e.signer, a.key_digest());
    assert_eq!(e.policy, None);
    assert_eq!(e.wprev, None);
    assert_eq!(e.inline.as_deref(), Some(&b"policy"[..]));
    assert_eq!(e.acl, None);
    let mut bad = wire.to_vec();
    let at = bad.windows(6).position(|w| w == b"policy").unwrap();
    bad[at] ^= 1;
    assert!(envelope(&Bytes::from(bad)).is_err(), "a damaged copy");
}

#[tokio::test]
async fn oa2_admitted_since_tails_every_stored_version_durably() {
    let (ts, s) = test_store();
    let a = alice(&s);
    let (none, start) = a.admitted_since(0);
    assert!(none.is_empty());
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    let d = a
        .put(data_draft(&a, "d", &p, vec![1; 2000]).await)
        .await
        .unwrap();
    let (names, next) = a.admitted_since(start);
    assert_eq!(
        names,
        vec![p.name().clone(), d.name().clone()],
        "versions, not pieces"
    );
    // The same bytes again add nothing.
    a.admit(s.fetch(p.name()).unwrap().unwrap()).unwrap();
    assert_eq!(a.admitted_since(next), (Vec::new(), next));
    drop(a);
    let s2 = Store::open(ts as Arc<dyn DataStore>).unwrap();
    let b = alice(&s2);
    assert_eq!(b.admitted_since(start).0.len(), 2, "durable across reopen");
}

/// A store without an atomic `apply`, killed anywhere in the batch that stores a version, and
/// told of it again: whoever tails the sequence hears of every version held.
#[tokio::test]
async fn oa2_a_batch_torn_anywhere_loses_no_version_of_the_sequence() {
    /// Keeps the first `whole` changes of a batch.
    struct Torn(MemoryStore, AtomicU64);
    impl DataStore for Torn {
        fn insert(&self, name: Name, wire: Bytes) {
            self.0.insert(name, wire);
        }
        fn get(&self, name: &Name) -> Option<Bytes> {
            self.0.get(name)
        }
        fn scan_under(&self, prefix: &Name, limit: usize) -> Vec<(Name, Bytes)> {
            self.0.scan_under(prefix, limit)
        }
        fn remove(&self, name: &Name) {
            self.0.remove(name);
        }
        fn apply(&self, ops: Vec<StoreOp>) {
            let whole = self.1.load(Ordering::SeqCst) as usize;
            self.0.apply(ops.into_iter().take(whole).collect());
        }
        fn sync(&self) -> std::io::Result<()> {
            self.0.sync()
        }
    }
    let (_ts, s) = test_store();
    let a = alice(&s);
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    let wire = s.fetch(p.name()).unwrap().unwrap();
    for whole in 0..8 {
        let ds = Arc::new(Torn(MemoryStore::new(), AtomicU64::new(whole)));
        let _ = Store::open(ds.clone()).unwrap().insert(wire.clone());
        ds.1.store(u64::MAX, Ordering::SeqCst);
        let s = Store::open(ds).unwrap();
        s.insert(wire.clone()).unwrap();
        let (names, _) = s.admitted_since(0);
        assert!(names.contains(p.name()), "torn after {whole}");
    }
}

#[tokio::test]
async fn oa3_open_unreplayed_leaves_the_pend_records_to_the_caller() {
    let (_ts, s) = test_store();
    let a = alice(&s);
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    let c = claim_on(&a, &p.pid()).await;
    let r = a.ledger().reserve(&c, 1).await.unwrap();
    let o = Object {
        kind: 16,
        parents: vec![],
        policy: Some(p.name().clone()),
        signer: a.key_digest(),
        lane: c.stream.lane,
        seq: r.first,
        wprev: r.wprev.clone(),
        value: Carried::Plain(Body::Inline(Bytes::from_static(b"x"))),
    };
    let content = encode_object(&o);
    let name = version_name(object_prefix(&n(WRITER), OBJ, &readable("x")), &content);
    let wire = TestSigner::new(7, KEY).sign_now(DataBuilder::new(name.clone(), &content));
    a.ledger()
        .signed(
            &c,
            vec![Signed {
                wseq: r.first,
                name: name.clone(),
                wire,
            }],
        )
        .await
        .unwrap();
    drop(a);
    let k = TestSigner::new(7, KEY);
    let own = k.public();
    let ledger = Arc::new(LocalLedger::open(s.clone(), &[own]).unwrap());
    let b = Objects::open_unreplayed(ledger, n(WRITER), Arc::new(k), own).unwrap();
    let pend = b.ledger().pending_all().unwrap();
    assert_eq!(pend.len(), 1, "not replayed");
    assert!(s.fetch(&name).unwrap().is_none());
    b.replayed(&[(c.stream.clone(), r.first)]);
    assert!(b.ledger().pending_all().unwrap().is_empty(), "cleared");
}

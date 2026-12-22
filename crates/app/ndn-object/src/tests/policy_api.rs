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

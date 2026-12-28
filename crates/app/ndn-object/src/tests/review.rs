//! The findings of the stage-2 code review, each as the invariant it broke.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use ndn_app::{InProcConnection, Node};
use ndn_face_local::InProcFace;
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Data, NameComponent};
use ndn_refusal::NextStep;
use ndn_sync::DataStore;
use ndn_transport::{FaceId, Transport};

use super::*;
use crate::ledger::{clean_key, read_stream};
use crate::store::key;
use crate::wire::{
    Body, Carried, OBJ, Object, decode_object, encode_object, object_prefix, sha256, version_name,
};
use crate::{Alert, Forget, Net, pieces_base};

fn seq_of(s: &Store, v: &VersionName) -> u64 {
    let wire = s.fetch(v.name()).unwrap().unwrap();
    decode_object(Data::decode(wire).unwrap().content().unwrap())
        .unwrap()
        .seq
}

/// An own data version under `p` at `(lane, seq)`, signed by `signer` as `/alice/laptop`.
fn own(p: &VersionName, lane: u16, seq: u64, signer: &TestSigner) -> Bytes {
    let o = Object {
        kind: 16,
        parents: vec![],
        policy: Some(p.name().clone()),
        signer: crate::key_digest(&signer.public()),
        lane,
        seq,
        wprev: None,
        value: Carried::Plain(Body::Inline(Bytes::from(seq.to_be_bytes().to_vec()))),
    };
    let content = encode_object(&o);
    let name = version_name(object_prefix(&n(WRITER), OBJ, &readable("seen")), &content);
    signer.sign_now(DataBuilder::new(name, &content))
}

fn stream(p: &VersionName, lane: u16) -> ndn_signer::StreamKey {
    ndn_signer::StreamKey {
        key_digest: crate::key_digest(&TestSigner::new(7, KEY).public()),
        pid: p.pid(),
        lane,
    }
}

/// A claim on lane 1 of `p`'s stream (instance 2; the draft helpers' instance holds lane 0).
async fn lane_1(a: &Objects, p: &VersionName) -> ndn_signer::Claim {
    use ndn_signer::StreamLedger;
    let c = a
        .ledger()
        .claim(a.key_digest(), &p.pid(), [2; 16])
        .await
        .unwrap();
    assert_eq!(c.stream.lane, 1);
    c
}

#[tokio::test]
async fn h1_a_store_that_cannot_scan_never_restarts_a_stream() {
    let ts = Arc::new(TestStore::default());
    let s = Store::open(Arc::new(NoScan(ts.clone())) as Arc<dyn DataStore>).unwrap();
    let a = alice(&s);
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    a.put(data_draft(&a, "d", &p, vec![1]).await).await.unwrap();
    drop(a);
    let a = alice(&s);
    let d = a.put(data_draft(&a, "d", &p, vec![2]).await).await.unwrap();
    assert!(
        seq_of(&s, &d) > 64,
        "reopened without a scan, the stream resumes above R: {}",
        seq_of(&s, &d)
    );
    let (r, _) = read_stream(&*ts, &stream(&p, 0)).unwrap().unwrap();
    assert!(r >= 128, "R never goes down: {r}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h2_a_rollback_during_a_reservation_never_lowers_r() {
    let (ts, s) = test_store();
    let a = Arc::new(alice(&s));
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    let mut d = data_draft(&a, "d", &p, vec![1]).await;
    d.claim = lane_1(&a, &p).await;
    ts.hold_next_sync();
    let put = {
        let a = a.clone();
        tokio::spawn(async move { a.put(d).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    a.admit(own(&p, 1, 200, &TestSigner::new(7, KEY))).unwrap();
    ts.release();
    let v = put.await.unwrap().unwrap();
    assert!(
        seq_of(&s, &v) > 200,
        "the put signs above the rollback: {}",
        seq_of(&s, &v)
    );
    let (r, last) = read_stream(&*ts, &stream(&p, 1)).unwrap().unwrap();
    assert!(
        r >= 264 && last.wseq > 200,
        "the durable records never go below it: R {r}, last {}",
        last.wseq
    );
    drop(a);
    let a = alice(&s);
    let mut d = data_draft(&a, "d", &p, vec![2]).await;
    d.claim = lane_1(&a, &p).await;
    let v = a.put(d).await.unwrap();
    assert!(
        seq_of(&s, &v) > 264,
        "a reopen resumes above R: {}",
        seq_of(&s, &v)
    );
}

#[tokio::test]
async fn h3_bytes_after_the_data_are_refused() {
    let (_ts, s) = test_store();
    let a = alice(&s);
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    let wire = s.fetch(p.name()).unwrap().unwrap();
    let mut longer = wire.to_vec();
    longer.push(0);
    let e = s.insert(Bytes::from(longer.clone())).unwrap_err();
    assert!(
        is(&e, NextStep::FixRequest, 1),
        "trailing bytes are FixRequest 1: {e}"
    );
    assert!(
        a.admit(Bytes::from(longer)).is_err(),
        "admit refuses them too"
    );
    assert!(a.take_alerts().is_empty(), "and raises no equivocation");
}

#[test]
fn l4_a_data_name_ending_in_an_implicit_digest_is_refused() {
    let (_ts, s) = test_store();
    let name = n("/x/y").append_implicit_digest([1; 32]);
    let e = s
        .insert(DataBuilder::new(name, b"x").sign_digest_sha256())
        .unwrap_err();
    assert!(is(&e, NextStep::FixRequest, 1), "FixRequest 1: {e}");
}

#[tokio::test]
async fn m1_value_takes_the_copy_its_digest_names() {
    let (_ts, s) = test_store();
    let a = alice(&s);
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    let v = a
        .put(data_draft(&a, "d", &p, b"real".to_vec()).await)
        .await
        .unwrap();
    let wire = s.fetch(v.name()).unwrap().unwrap();
    let (_tb, sb) = test_store();
    let b = objects(&sb, Arc::new(TestSigner::new(8, "/bob/KEY/k")), [0; 32]).unwrap();
    let forged = DataBuilder::new(v.name().clone(), b"forged content").sign_digest_sha256();
    sb.insert(forged).unwrap();
    b.admit(wire).unwrap();
    let got = b.value(&v, None).await;
    assert_eq!(
        got,
        Ok(Value::Plain(Bytes::from_static(b"real"))),
        "value is the copy vd names"
    );
}

#[tokio::test]
async fn m2_put_makes_its_own_copy_first() {
    let (_ts, s) = test_store();
    let signer = TestSigner::new(7, KEY);
    let public = signer.public();
    let a = alice(&s);
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    let o = Object {
        kind: 16,
        parents: vec![],
        policy: Some(p.name().clone()),
        signer: crate::key_digest(&public),
        lane: 0,
        seq: 2,
        wprev: Some(p.name().clone()),
        value: Carried::Plain(Body::Inline(Bytes::from_static(b"x"))),
    };
    let content = encode_object(&o);
    let name = version_name(object_prefix(&n(WRITER), OBJ, &readable("d")), &content);
    for i in 0..4u8 {
        s.insert(DataBuilder::new(name.clone(), &[i]).sign_digest_sha256())
            .unwrap();
    }
    let v = a
        .put(data_draft(&a, "d", &p, b"x".to_vec()).await)
        .await
        .unwrap();
    assert_eq!(v.name(), &name, "the predicted name");
    let first = s.fetch(&name).unwrap().unwrap();
    assert!(
        ndn_crypto_core::verify_data_ed25519(&first, &public),
        "the writer's own copy is first"
    );
    let displaced = a
        .take_alerts()
        .into_iter()
        .filter(|x| matches!(x, Alert::Equivocation { name: n, .. } if n == &name))
        .count();
    assert_eq!(displaced, 4, "one Equivocation alert per displaced copy");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m3_a_failed_sync_stops_a_put_already_signing() {
    let (ts, s) = test_store();
    let signer = Arc::new(GatedSigner {
        inner: TestSigner::new(7, KEY),
        hold: false.into(),
        entered: Default::default(),
        go: Default::default(),
    });
    let own = TestSigner::new(7, KEY).public();
    let a = Arc::new(objects(&s, signer.clone(), own).unwrap());
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    let q = pol_draft(&a, "q").await;
    signer.hold.store(true, Ordering::SeqCst);
    let waiting = {
        let (a, p) = (a.clone(), p.clone());
        tokio::spawn(async move { a.put(data_draft(&a, "w", &p, vec![1]).await).await })
    };
    signer.entered.notified().await;
    signer.hold.store(false, Ordering::SeqCst);
    ts.fail_sync.store(true, Ordering::SeqCst);
    let e = a.put(q).await.unwrap_err();
    assert!(
        is(&e, NextStep::FixLocal, 1),
        "the other stream's sync fails: {e}"
    );
    signer.go.notify_one();
    let e = waiting.await.unwrap().unwrap_err();
    assert!(
        is(&e, NextStep::FixLocal, 1),
        "the waiting put is refused: {e}"
    );
    let held = s.held(&n(WRITER));
    assert_eq!(held.len(), 1, "only the first policy is stored: {held:?}");
}

#[tokio::test]
async fn m4_forget_value_is_not_pinned_by_other_copies() {
    let (_ts, s) = test_store();
    let a = alice(&s);
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    let v = a
        .put(data_draft(&a, "b", &p, vec![4; 5000]).await)
        .await
        .unwrap();
    let wire = s.fetch(v.name()).unwrap().unwrap();
    let mut other_sig = wire.to_vec();
    let last = other_sig.len() - 1;
    other_sig[last] ^= 1;
    s.insert(Bytes::from(other_sig)).unwrap();
    let content = Data::decode(wire).unwrap().content().unwrap().clone();
    let pin = v.object_prefix().append_component(NameComponent::new(
        ndn_packet::tlv_type::VERSION_DIGEST,
        Bytes::from(vec![7u8; 32]),
    ));
    s.insert(DataBuilder::new(pin, &content).sign_digest_sha256())
        .unwrap();
    s.forget(v.name(), Forget::Value).unwrap();
    let base = pieces_base(&v.object_prefix(), &sha256(&[4u8; 5000]));
    assert!(
        s.held(&base).is_empty(),
        "neither a copy at the same Name nor a bad envelope pins the pieces"
    );
}

#[tokio::test]
async fn l1_close_after_a_failed_sync_refuses() {
    let (ts, s) = test_store();
    let a = alice(&s);
    let d = pol_draft(&a, "p").await;
    ts.fail_sync.store(true, Ordering::SeqCst);
    a.put(d).await.unwrap_err();
    ts.fail_sync.store(false, Ordering::SeqCst);
    let e = a.close().await.unwrap_err();
    assert!(is(&e, NextStep::FixLocal, 1), "close refuses: {e}");
    assert!(ts.get(&clean_key()).is_none(), "no clean record");
}

#[tokio::test]
async fn l3_a_rollback_alert_is_never_evicted() {
    let (_ts, s) = test_store();
    let a = alice(&s);
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    a.admit(own(&p, 0, 50, &TestSigner::new(7, KEY))).unwrap();
    for seed in 100..=164u8 {
        a.admit(own(&p, 0, 2, &TestSigner::new(seed, KEY))).unwrap();
    }
    let alerts = a.take_alerts();
    assert!(
        alerts
            .iter()
            .any(|x| matches!(x, Alert::RolledBack { seen: 50, .. })),
        "the RolledBack alert survives 64 equivocations"
    );
}

#[test]
fn l5_copies_refuses_a_corrupt_list() {
    let (ts, s) = test_store();
    let name = n("/c/x");
    ts.insert(
        key("at", [crate::store::tlv_component(&name)]),
        Bytes::from_static(&[1, 2, 3]),
    );
    let e = s.copies(&name).unwrap_err();
    assert!(is(&e, NextStep::FixLocal, 1), "FixLocal 1: {e}");
}

#[tokio::test]
async fn l5_objects_fetch_waits_past_a_wrong_copy() {
    let (_ts, s) = test_store();
    let a = alice(&s);
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    let v = a
        .put(data_draft(&a, "d", &p, b"real".to_vec()).await)
        .await
        .unwrap();
    let honest = s.fetch(v.name()).unwrap().unwrap();
    let liar = DataBuilder::new(v.name().clone(), b"lie").sign_digest_sha256();
    let (face, handle) = InProcFace::new(FaceId(9), 64);
    let net = Net::new(
        Node::from_connection(Arc::new(InProcConnection::new(handle))),
        Duration::from_millis(500),
    );
    let far = tokio::spawn(async move {
        face.recv_bytes().await.unwrap();
        face.send_bytes(liar).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        face.send_bytes(honest).await.unwrap();
        face
    });
    let (_tb, sb) = test_store();
    let b = objects(&sb, Arc::new(TestSigner::new(8, "/bob/KEY/k")), [0; 32]).unwrap();
    let got = b.fetch(&net, &v).await;
    assert_eq!(
        got,
        Ok(crate::Admitted::New(v.clone())),
        "the honest copy is taken"
    );
    drop(far.await.unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p5b_admit_racing_concurrent_puts() {
    let (ts, s) = test_store();
    let a = Arc::new(alice(&s));
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    let mut tasks = Vec::new();
    for i in 0..16u8 {
        let (a, p) = (a.clone(), p.clone());
        tasks.push(tokio::spawn(async move {
            a.put(data_draft(&a, &format!("c{i}"), &p, vec![i]).await)
                .await
                .unwrap()
        }));
    }
    a.admit(own(&p, 0, 100, &TestSigner::new(7, KEY))).unwrap();
    let mut seqs = Vec::new();
    for t in tasks {
        seqs.push(seq_of(&s, &t.await.unwrap()));
    }
    let mut sorted = seqs.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), 16, "distinct: {seqs:?}");
    assert!(!sorted.contains(&100), "none at the seen position");
    let after = a
        .put(data_draft(&a, "after", &p, vec![0]).await)
        .await
        .unwrap();
    assert!(seq_of(&s, &after) > 100);
    let (r, last) = read_stream(&*ts, &stream(&p, 0)).unwrap().unwrap();
    assert!(r >= 164 && last.wseq > 100, "R {r}, last {}", last.wseq);
}

#[tokio::test]
async fn r2_m1_a_valid_looking_envelope_does_not_pin_pieces() {
    let (_ts, s) = test_store();
    let a = alice(&s);
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    let v = a
        .put(data_draft(&a, "b", &p, vec![4; 5000]).await)
        .await
        .unwrap();
    // A stranger's vd-valid envelope under the same prefix naming the same payload.
    let content = Data::decode(s.fetch(v.name()).unwrap().unwrap())
        .unwrap()
        .content()
        .unwrap()
        .clone();
    let mut o = decode_object(&content).unwrap();
    o.seq = 999;
    let c2 = encode_object(&o);
    let pin = version_name(v.object_prefix(), &c2);
    s.insert(DataBuilder::new(pin, &c2).sign_digest_sha256())
        .unwrap();
    s.forget(v.name(), Forget::Value).unwrap();
    let base = pieces_base(&v.object_prefix(), &sha256(&[4u8; 5000]));
    assert!(
        s.held(&base).is_empty(),
        "the pieces are forgotten regardless"
    );
}

#[tokio::test]
async fn r2_m2_vd_bad_copies_take_no_slot() {
    let (_ts, s) = test_store();
    let a = alice(&s);
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    let v = a
        .put(data_draft(&a, "d", &p, b"real".to_vec()).await)
        .await
        .unwrap();
    let honest = s.fetch(v.name()).unwrap().unwrap();
    let (_tb, sb) = test_store();
    let b = objects(&sb, Arc::new(TestSigner::new(8, "/bob/KEY/k")), [0; 32]).unwrap();
    for i in 0..4u8 {
        sb.insert(DataBuilder::new(v.name().clone(), &[i]).sign_digest_sha256())
            .unwrap();
    }
    b.admit(honest.clone()).unwrap();
    let full = v.name().clone().append_implicit_digest(sha256(&honest));
    assert_eq!(
        sb.fetch(&full).unwrap(),
        Some(honest),
        "the honest copy is kept"
    );
    assert_eq!(
        b.value(&v, None).await,
        Ok(Value::Plain(Bytes::from_static(b"real")))
    );
}

/// A store whose reads of stream records fail as absent (as `BackendStore` reports a read
/// error), while its scan still lists them.
struct HidesReserve(Arc<TestStore>);

impl DataStore for HidesReserve {
    fn insert(&self, name: ndn_packet::Name, wire: Bytes) {
        self.0.insert(name, wire)
    }
    fn get(&self, name: &ndn_packet::Name) -> Option<Bytes> {
        let comps = name.components();
        let hidden = comps.get(2).is_some_and(|c| c.value.as_ref() == b"ledger")
            && comps
                .get(3)
                .is_some_and(|c| matches!(c.value.as_ref(), b"r" | b"last"));
        if hidden { None } else { self.0.get(name) }
    }
    fn scan_under(
        &self,
        prefix: &ndn_packet::Name,
        limit: usize,
    ) -> Vec<(ndn_packet::Name, Bytes)> {
        self.0.scan_under(prefix, limit)
    }
    fn remove(&self, name: &ndn_packet::Name) {
        self.0.remove(name)
    }
    fn apply(&self, ops: Vec<ndn_sync::StoreOp>) {
        self.0.apply(ops)
    }
    fn sync(&self) -> std::io::Result<()> {
        self.0.sync()
    }
}

#[tokio::test]
async fn r2_open_refuses_a_listed_stream_it_cannot_read() {
    let (ts, s) = test_store();
    let a = alice(&s);
    a.put(pol_draft(&a, "p").await).await.unwrap();
    drop(a);
    let hs = Store::open(Arc::new(HidesReserve(ts)) as Arc<dyn DataStore>).unwrap();
    let e = alice_try(&hs).unwrap_err();
    assert!(is(&e, NextStep::FixLocal, 1), "FixLocal 1: {e}");
}

fn alice_try(s: &Store) -> Result<Objects, ndn_refusal::Refused> {
    let signer = TestSigner::new(7, KEY);
    let own = signer.public();
    objects(s, Arc::new(signer), own)
}

#[tokio::test]
async fn r2_admit_refuses_before_storing() {
    let (ts, s) = test_store();
    let a = alice(&s);
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    // Damage the records of lane 5's stream, not yet used.
    let rk = crate::ledger::rec_key("r", &stream(&p, 5), None);
    ts.insert(rk, Bytes::from_static(&[1, 2, 3]));
    let wire = own(&p, 5, 9, &TestSigner::new(7, KEY));
    let name = Data::decode(wire.clone()).unwrap().name.as_ref().clone();
    assert!(a.admit(wire).is_err(), "admit refuses");
    assert!(s.copies(&name).unwrap().is_empty(), "and stored nothing");
}

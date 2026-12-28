//! st1–st7: the M1a store.

use std::sync::Arc;

use bytes::Bytes;
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::meta_info::ContentType;
use ndn_packet::tlv_type::VERSION_DIGEST;
use ndn_packet::{Name, NameComponent};
use ndn_refusal::NextStep;
use ndn_sync::{DataStore, StoreOp};

use super::*;
use crate::ledger::{Last, stream_ops};
use crate::store::key;
use crate::wire::sha256;
use crate::{Forget, Inserted, pieces_base};

fn digest_data(name: &str, content: &[u8]) -> Bytes {
    DataBuilder::new(n(name), content).sign_digest_sha256()
}

fn full(name: &Name, wire: &Bytes) -> Name {
    name.clone().append_implicit_digest(sha256(wire))
}

/// A file-ng `VERSION` packet: Content one 0x0891 TLV, Ed25519-signed.
fn fng_version(name: &Name, body: &[u8]) -> Bytes {
    let mut content = vec![0xFD, 0x08, 0x91, body.len() as u8];
    content.extend_from_slice(body);
    TestSigner::new(3, "/creator/KEY/k").sign_now(DataBuilder::new(name.clone(), &content))
}

fn fng_name(kw: &'static [u8]) -> Name {
    n("/creator/id").append_component(NameComponent::keyword(Bytes::from_static(kw)))
}

fn version_name() -> Name {
    n("/w/x").append_component(NameComponent::new(
        VERSION_DIGEST,
        Bytes::from(vec![9u8; 32]),
    ))
}

#[test]
fn st1_any_data_round_trips_and_others_are_refused() {
    let (ts, s) = test_store();
    let ed = TestSigner::new(1, "/a/KEY/k").sign_now(DataBuilder::new(n("/a/ed"), b"ed"));
    let wires = [
        digest_data("/a/digest", b"d"),
        ed,
        fng_version(&fng_name(b"v"), b"one"),
    ];
    for w in &wires {
        assert_eq!(s.insert(w.clone()).unwrap(), Inserted::New);
        let name = (*ndn_packet::Data::decode(w.clone()).unwrap().name).clone();
        assert_eq!(
            s.fetch(&full(&name, w)).unwrap().as_ref(),
            Some(w),
            "full-name fetch is byte for byte"
        );
        assert_eq!(
            s.fetch(&name).unwrap().as_ref(),
            Some(w),
            "bare-name fetch is byte for byte"
        );
    }
    let before = ts.mem.len();
    let interest = InterestBuilder::new(n("/a/i")).build();
    assert!(
        is(&s.insert(interest).unwrap_err(), NextStep::FixRequest, 1),
        "a non-Data is FixRequest 1"
    );
    let nack = DataBuilder::new(n("/a/nack"), b"")
        .content_type(ContentType::Nack)
        .sign_digest_sha256();
    assert!(
        is(&s.insert(nack).unwrap_err(), NextStep::FixRequest, 1),
        "an app Nack is FixRequest 1"
    );
    let local = digest_data("/localhost/ndn-object/at/x", b"x");
    assert!(
        is(&s.insert(local).unwrap_err(), NextStep::FixRequest, 2),
        "insert under /localhost is FixRequest 2"
    );
    assert!(
        is(
            &s.fetch(&n("/localhost/ndn-object/keep")).unwrap_err(),
            NextStep::FixRequest,
            2
        ),
        "fetch under /localhost is FixRequest 2"
    );
    assert_eq!(ts.mem.len(), before, "a refused insert writes nothing");
}

#[test]
fn st2_file_ng_versions_and_chunks_coexist_by_full_name() {
    let (_ts, s) = test_store();
    let v = fng_name(b"v");
    let c = fng_name(b"c");
    let versions = [fng_version(&v, b"first"), fng_version(&v, b"second")];
    let chunks: Vec<Bytes> = (0..3u8)
        .map(|i| DataBuilder::new(c.clone(), &[i; 10]).sign_digest_sha256())
        .collect();
    for w in versions.iter().chain(&chunks) {
        assert_eq!(
            s.insert(w.clone()).unwrap(),
            Inserted::New,
            "every copy is New"
        );
    }
    for (name, w) in versions
        .iter()
        .map(|w| (&v, w))
        .chain(chunks.iter().map(|w| (&c, w)))
    {
        assert_eq!(s.fetch(&full(name, w)).unwrap().as_ref(), Some(w));
    }
    assert_eq!(
        s.fetch(&v).unwrap().as_ref(),
        Some(&versions[0]),
        "bare fetch gives the first version"
    );
    assert_eq!(
        s.fetch(&c).unwrap().as_ref(),
        Some(&chunks[0]),
        "bare fetch gives the first chunk"
    );
}

#[test]
fn st3_one_name_one_content_at_version_names() {
    let (ts, s) = test_store();
    let name = version_name();
    let w: Vec<Bytes> = (0..6u8)
        .map(|i| DataBuilder::new(name.clone(), &[i]).sign_digest_sha256())
        .collect();
    assert_eq!(s.insert(w[0].clone()).unwrap(), Inserted::New);
    let applies = ts.applies();
    assert_eq!(s.insert(w[0].clone()).unwrap(), Inserted::Same);
    assert_eq!(ts.applies(), applies, "Same writes nothing");
    let first = sha256(&w[0]);
    for (i, wire) in w.iter().enumerate().skip(1) {
        assert_eq!(
            s.insert(wire.clone()).unwrap(),
            Inserted::Equivocation { first },
            "copy {i} is reported as equivocation"
        );
    }
    assert_eq!(
        s.fetch(&name).unwrap().as_ref(),
        Some(&w[0]),
        "the first stays first"
    );
    assert_eq!(
        s.copies(&name).unwrap().len(),
        4,
        "at most four copies are kept"
    );
    assert_eq!(
        s.fetch(&full(&name, &w[5])).unwrap(),
        None,
        "the 6th copy is not kept"
    );
}

#[tokio::test]
async fn st4_forget_value_removes_pieces() {
    let (ts, s) = test_store();
    let a = alice(&s);
    let p = a.put(pol_draft(&a, "p").await).await.unwrap();
    // Two versions of one object with one payload share pieces.
    let big = vec![5u8; 5000];
    let v1 = a
        .put(data_draft(&a, "shared", &p, big.clone()).await)
        .await
        .unwrap();
    let mut d2 = data_draft(&a, "shared", &p, big.clone()).await;
    d2.parents = vec![v1.clone()];
    let v2 = a.put(d2).await.unwrap();
    s.forget(v1.name(), Forget::Value).unwrap();
    let e = a.value(&v2, None).await.unwrap_err();
    assert_eq!(
        e.reason.next(),
        NextStep::RetryLater,
        "a sibling sharing the forgotten payload is not whole offline (refetchable): {e}"
    );

    let v3 = a
        .put(data_draft(&a, "alone", &p, vec![6u8; 5000]).await)
        .await
        .unwrap();
    let base = pieces_base(&v3.object_prefix(), &sha256(&[6u8; 5000]));
    let pieces = s.held(&base);
    assert!(pieces.len() >= 3);
    let wires: Vec<Bytes> = pieces
        .iter()
        .map(|f| s.fetch(f).unwrap().unwrap())
        .collect();
    s.forget(v3.name(), Forget::Value).unwrap();
    assert!(s.held(&base).is_empty(), "the pieces are gone");
    assert!(
        s.fetch(v3.name()).unwrap().is_some(),
        "the envelope is still served"
    );
    assert!(
        is(&s.fetch(&pieces[0]).unwrap_err(), NextStep::RetryLater, 1),
        "a forgotten piece is Forgotten"
    );
    let e = a.value(&v3, None).await.unwrap_err();
    assert!(
        is(&e, NextStep::RetryLater, 1),
        "an offline value of a forgotten version is Forgotten: {e}"
    );
    assert_eq!(s.insert(wires[0].clone()).unwrap(), Inserted::New);
    assert_eq!(
        s.fetch(&pieces[0]).unwrap().as_ref(),
        Some(&wires[0]),
        "the same piece again clears its record"
    );
    let piece_name = Name::from_components(
        pieces[1].components()[..pieces[1].len() - 1]
            .iter()
            .cloned(),
    );
    s.insert(DataBuilder::new(piece_name, b"other").sign_digest_sha256())
        .unwrap();
    assert!(
        is(&s.fetch(&pieces[1]).unwrap_err(), NextStep::RetryLater, 1),
        "other bytes do not clear the record"
    );

    let inline = a
        .put(data_draft(&a, "small", &p, vec![1u8; 10]).await)
        .await
        .unwrap();
    let applies = ts.applies();
    let len = ts.mem.len();
    s.forget(inline.name(), Forget::Value).unwrap();
    assert_eq!(
        (ts.applies(), ts.mem.len()),
        (applies, len),
        "forgetting an inline value changes nothing"
    );
}

#[test]
fn st5_forget_whole_keeps_evidence_in_one_apply() {
    let (ts, s) = test_store();
    let name = version_name();
    let a = DataBuilder::new(name.clone(), b"a").sign_digest_sha256();
    let b = DataBuilder::new(name.clone(), b"b").sign_digest_sha256();
    s.insert(a.clone()).unwrap();
    s.insert(b.clone()).unwrap();
    let applies = ts.applies();
    s.forget(&name, Forget::Whole).unwrap();
    assert_eq!(ts.applies(), applies + 1, "one apply");
    assert!(
        is(&s.fetch(&name).unwrap_err(), NextStep::RetryLater, 1),
        "the first copy is Forgotten"
    );
    assert_eq!(
        s.fetch(&full(&name, &b)).unwrap().as_ref(),
        Some(&b),
        "evidence stays"
    );
    let held = s.held(&n("/w"));
    assert_eq!(
        held,
        vec![full(&name, &b)],
        "the forgotten copy is not held"
    );
}

#[test]
fn st6_insert_many_is_one_apply() {
    let (ts, s) = test_store();
    let wires: Vec<Bytes> = (0..5)
        .map(|i| digest_data(&format!("/m/{i}"), b"x"))
        .collect();
    let applies = ts.applies();
    let out = s.insert_many(wires).unwrap();
    assert_eq!(out, vec![Inserted::New; 5]);
    assert_eq!(ts.applies(), applies + 1, "one apply");
}

#[test]
fn st7_corrupt_records_are_never_absent() {
    let (ts, s) = test_store();
    let name = n("/c/x");
    ts.insert(
        key("at", [crate::store::tlv_component(&name)]),
        Bytes::from_static(&[1, 2, 3]),
    );
    assert!(
        is(
            &s.insert(digest_data("/c/x", b"x")).unwrap_err(),
            NextStep::FixLocal,
            1
        ),
        "a corrupt at/ refuses insert"
    );
    assert!(
        is(&s.fetch(&name).unwrap_err(), NextStep::FixLocal, 1),
        "a corrupt at/ refuses fetch"
    );

    let w = digest_data("/c/y", b"y");
    s.insert(w.clone()).unwrap();
    let f = full(&n("/c/y"), &w);
    ts.insert(
        key("forgot", [crate::store::tlv_component(&f)]),
        Bytes::from_static(&[7]),
    );
    assert!(
        is(&s.fetch(&f).unwrap_err(), NextStep::FixLocal, 1),
        "a corrupt forgot/ refuses fetch"
    );

    let signer = TestSigner::new(7, KEY);
    let stream = ndn_signer::StreamKey {
        key_digest: crate::key_digest(&signer.public()),
        pid: n("/p"),
        lane: 0,
    };
    let [reserve, last] = stream_ops(&stream, 64, &Last::default());
    let (StoreOp::Insert(rk, rv), StoreOp::Insert(lk, lv)) = (reserve, last) else {
        unreachable!()
    };
    for (bad_key, good) in [(&rk, (&lk, &lv)), (&lk, (&rk, &rv))] {
        let (ts, s) = test_store();
        ts.insert(good.0.clone(), good.1.clone());
        ts.insert(bad_key.clone(), Bytes::from_static(&[1, 2, 3]));
        let e = alice_open(&s).unwrap_err();
        assert!(
            is(&e, NextStep::FixLocal, 1),
            "a corrupt {bad_key} refuses open: {e}"
        );
    }
    let (ts, s) = test_store();
    ts.insert(rk, rv);
    let e = alice_open(&s).unwrap_err();
    assert!(
        is(&e, NextStep::FixLocal, 1),
        "R without last refuses open: {e}"
    );
    let (ts, s) = test_store();
    ts.insert(key("clean", []), Bytes::from_static(&[9]));
    assert!(
        is(&alice_open(&s).unwrap_err(), NextStep::FixLocal, 1),
        "a corrupt clean record refuses open"
    );
}

fn alice_open(s: &Store) -> Result<Objects, ndn_refusal::Refused> {
    let signer = TestSigner::new(7, KEY);
    let own = signer.public();
    objects(s, Arc::new(signer), own)
}

//! lg1–lg14: the writer ledger (SHAPES-DATA-CORE §13.3, rules L1–L10).

use std::sync::Arc;
use std::sync::atomic::Ordering;

use bytes::Bytes;
use ndn_packet::Name;
use ndn_packet::encode::DataBuilder;
use ndn_refusal::NextStep;
use ndn_signer::{Claim, CountingSigner, Signed, StreamKey, StreamLedger};
use ndn_sync::DataStore;

use super::*;
use crate::store::{key, tlv_component};
use crate::wire::{
    Body, Carried, KIND_POL, Object, POL, decode_object, encode_object, object_prefix, version_name,
};
use crate::{Alert, LocalLedger, key_digest};

pub(crate) const A: [u8; 16] = [0xA; 16];
pub(crate) const B: [u8; 16] = [0xB; 16];
pub(crate) const C: [u8; 16] = [0xC; 16];

pub(crate) fn alice_key() -> TestSigner {
    TestSigner::new(7, KEY)
}

pub(crate) fn digest() -> [u8; 32] {
    key_digest(&alice_key().public())
}

pub(crate) fn pid(oid: &str) -> Name {
    readable(oid).pid()
}

pub(crate) fn open(store: &Store) -> LocalLedger {
    LocalLedger::open(store.clone(), &[alice_key().public()]).unwrap()
}

/// A `pol` version of `p` on stream `s` at `seq`, signed by `signer`.
pub(crate) fn version_by(
    signer: &TestSigner,
    s: &StreamKey,
    seq: u64,
    wprev: Option<&Name>,
) -> Signed {
    let o = Object {
        kind: KIND_POL,
        parents: vec![],
        policy: None,
        signer: s.key_digest,
        lane: s.lane,
        seq,
        wprev: wprev.cloned(),
        value: Carried::Plain(Body::Inline(Bytes::from(seq.to_be_bytes().to_vec()))),
    };
    let content = encode_object(&o);
    let name = version_name(object_prefix(&n(WRITER), POL, &readable("p")), &content);
    Signed {
        wseq: seq,
        name: name.clone(),
        wire: signer.sign_now(DataBuilder::new(name, &content)),
    }
}

/// [`version_by`] with Alice's key.
pub(crate) fn version(s: &StreamKey, seq: u64, wprev: Option<&Name>) -> Signed {
    version_by(&alice_key(), s, seq, wprev)
}

pub(crate) async fn claim(l: &LocalLedger, oid: &str, inst: [u8; 16]) -> Claim {
    l.claim(digest(), &pid(oid), inst).await.unwrap()
}

fn stale(c: &Claim) -> Claim {
    Claim {
        epoch: c.epoch + 1,
        ..c.clone()
    }
}

#[tokio::test]
async fn lg1_claims_lanes_epochs_and_reopen() {
    let (_ts, s) = test_store();
    let l = open(&s);
    let a = claim(&l, "p", A).await;
    assert_eq!((a.stream.lane, a.epoch), (0, 1), "the first claim: lane 0");
    assert_eq!(a.stream.pid, pid("p"));
    assert_eq!(a.stream.key_digest, digest());
    let b = claim(&l, "p", B).await;
    assert_eq!(b.stream.lane, 1, "another instance: the next lane");
    assert_eq!(
        claim(&l, "p", A).await,
        a,
        "the same instance gets its claim back"
    );
    l.release(&a).await.unwrap();
    let c = claim(&l, "p", C).await;
    assert_eq!(
        (c.stream.lane, c.epoch),
        (0, 2),
        "after a release another instance gets lane 0 at epoch + 1"
    );
    drop(l);
    let l = open(&s);
    let b2 = claim(&l, "p", B).await;
    assert_eq!(
        (b2.stream.lane, b2.epoch),
        (1, b.epoch + 1),
        "a reopen bumps every live claim's epoch once"
    );
    let e = l.reserve(&b, 1).await.unwrap_err();
    assert!(is(&e, NextStep::FixLocal, 32), "the old epoch lapsed: {e}");
}

#[tokio::test]
async fn lg2_bounds() {
    let (_ts, s) = test_store();
    let l = open(&s);
    let a = claim(&l, "p", A).await;
    for bad in [0, 65] {
        let e = l.reserve(&a, bad).await.unwrap_err();
        assert!(is(&e, NextStep::FixRequest, 33), "n = {bad}: {e}");
    }
    for _ in 0..4 {
        l.reserve(&a, 64).await.unwrap();
    }
    let e = l.reserve(&a, 1).await.unwrap_err();
    assert!(
        is(&e, NextStep::RetryLater, 36),
        "a 5th open reservation: {e}"
    );

    // 16 live claims with no open reservation: the 17th releases the least recently used.
    let mut cs = Vec::new();
    for i in 0..16 {
        cs.push(claim(&l, &format!("q{i}"), B).await);
    }
    let extra = claim(&l, "q16", B).await;
    let e = l.reserve(&cs[0], 1).await.unwrap_err();
    assert!(
        is(&e, NextStep::FixLocal, 32),
        "the least recently used claim was released: {e}"
    );
    // Every live claim of C holds an open reservation: the 17th is refused.
    for i in 0..16 {
        let c = claim(&l, &format!("r{i}"), C).await;
        l.reserve(&c, 1).await.unwrap();
    }
    let e = l.claim(digest(), &pid("r16"), C).await.unwrap_err();
    assert!(is(&e, NextStep::RetryLater, 35), "a 17th live claim: {e}");
    l.reserve(&extra, 1).await.unwrap();
}

#[tokio::test]
async fn lg3_positions_increase_and_wprev_is_the_last_signed() {
    let (_ts, s) = test_store();
    let l = open(&s);
    let a = claim(&l, "p", A).await;
    let r1 = l.reserve(&a, 3).await.unwrap();
    assert_eq!((r1.first, r1.wprev.clone()), (1, None));
    let v1 = version(&a.stream, 1, None);
    l.signed(&a, vec![v1.clone()]).await.unwrap();
    let r2 = l.reserve(&a, 2).await.unwrap();
    assert_eq!(r2.first, 4, "positions never reused");
    assert_eq!(r2.wprev.as_ref(), Some(&v1.name), "WPREV = the last signed");
    let v4 = version(&a.stream, 4, Some(&v1.name));
    l.signed(&a, vec![v4.clone()]).await.unwrap();
    let e = l
        .signed(&a, vec![version(&a.stream, 2, Some(&v4.name))])
        .await
        .unwrap_err();
    assert!(
        is(&e, NextStep::FixRequest, 35),
        "a closed reservation's unsigned position is skipped: {e}"
    );
    l.release(&a).await.unwrap();
    let b = claim(&l, "p", B).await;
    assert_eq!(b.stream, a.stream, "lane 0 again");
    let r3 = l.reserve(&b, 1).await.unwrap();
    assert!(r3.first > r2.first + 1, "across epochs: {}", r3.first);
    assert_eq!(r3.wprev.as_ref(), Some(&v4.name));
}

#[tokio::test]
async fn lg4_a_lapsed_claim_changes_nothing() {
    let (ts, s) = test_store();
    let l = open(&s);
    let a = claim(&l, "p", A).await;
    l.reserve(&a, 1).await.unwrap();
    let applies = ts.applies();
    let other = Claim {
        instance: B,
        ..a.clone()
    };
    for c in [stale(&a), other] {
        let e = l.reserve(&c, 1).await.unwrap_err();
        assert!(is(&e, NextStep::FixLocal, 32), "reserve: {e}");
        let e = l
            .signed(&c, vec![version(&a.stream, 1, None)])
            .await
            .unwrap_err();
        assert!(is(&e, NextStep::FixLocal, 32), "signed: {e}");
        let e = l.release(&c).await.unwrap_err();
        assert!(is(&e, NextStep::FixLocal, 32), "release: {e}");
    }
    assert_eq!(ts.applies(), applies, "nothing written");
}

#[tokio::test]
async fn lg5_signed_checks_position_wprev_signature_and_signer() {
    let (_ts, s) = test_store();
    let l = open(&s);
    let a = claim(&l, "p", A).await;
    l.reserve(&a, 4).await.unwrap();
    let v1 = version(&a.stream, 1, None);
    l.signed(&a, vec![v1.clone()]).await.unwrap();
    let forger = TestSigner::new(99, KEY);
    let mut foreign = a.stream.clone();
    foreign.key_digest = key_digest(&forger.public());
    let cases = [
        (
            version(&a.stream, 9, Some(&v1.name)),
            "outside the reservation",
        ),
        (version(&a.stream, 1, Some(&v1.name)), "not above last"),
        (version(&a.stream, 2, None), "a stale WPREV"),
        (
            version_by(&forger, &a.stream, 2, Some(&v1.name)),
            "a signature that does not verify",
        ),
        (
            version_by(&forger, &foreign, 2, Some(&v1.name)),
            "a signer digest other than the claim's",
        ),
    ];
    for (v, what) in cases {
        let e = l.signed(&a, vec![v]).await.unwrap_err();
        assert!(is(&e, NextStep::FixRequest, 35), "{what}: {e}");
    }
    l.signed(&a, vec![version(&a.stream, 2, Some(&v1.name))])
        .await
        .unwrap();
}

#[tokio::test]
async fn lg6_seen_moves_r_and_the_next_reserve_syncs() {
    let (_ts, s) = test_store();
    let l = open(&s);
    let a = claim(&l, "p", A).await;
    l.reserve(&a, 1).await.unwrap();
    let v = version(&a.stream, 500, None);
    assert!(l.seen(&a.stream, 500, &v.name).unwrap().is_some());
    let st = l.state(&a.stream).unwrap();
    assert!(st.r_written >= 564, "R written at seen + 64: {st:?}");
    assert!(st.r_durable < 500, "not yet synced: {st:?}");
    let r = l.reserve(&a, 2).await.unwrap();
    assert!(r.first > 500, "the next first is above seen: {}", r.first);
    assert_eq!(r.wprev.as_ref(), Some(&v.name));
    let st = l.state(&a.stream).unwrap();
    assert!(st.r_durable > r.first, "synced first: {st:?}");
    assert_eq!(
        l.seen(&a.stream, 400, &version(&a.stream, 400, None).name)
            .unwrap(),
        None
    );
    assert_eq!(l.state(&a.stream).unwrap(), st, "below last: no change");
}

#[tokio::test]
async fn lg7_a_failed_sync_is_sticky() {
    let (ts, s) = test_store();
    let l = open(&s);
    let a = claim(&l, "p", A).await;
    let before = l.state(&a.stream).unwrap().r_durable;
    ts.fail_sync.store(true, Ordering::SeqCst);
    let e = l.reserve(&a, 1).await.unwrap_err();
    assert!(is(&e, NextStep::FixLocal, 1), "{e}");
    assert_eq!(l.state(&a.stream).unwrap().r_durable, before);
    ts.fail_sync.store(false, Ordering::SeqCst);
    let e = l.reserve(&a, 1).await.unwrap_err();
    assert!(is(&e, NextStep::FixLocal, 1), "sticky: {e}");
}

#[tokio::test]
async fn lg8_all_lanes_live() {
    let (_ts, s) = test_store();
    let l = open(&s);
    l.set_lanes(4);
    for i in 0..4u8 {
        l.claim(digest(), &pid("p"), [i; 16]).await.unwrap();
    }
    let e = l.claim(digest(), &pid("p"), [9; 16]).await.unwrap_err();
    assert!(is(&e, NextStep::RetryLater, 34), "{e}");
}

#[tokio::test]
async fn lg9_signed_is_one_apply_and_stored_clears_it() {
    let (ts, s) = test_store();
    let l = open(&s);
    let a = claim(&l, "p", A).await;
    l.reserve(&a, 3).await.unwrap();
    let v1 = version(&a.stream, 1, None);
    let v2 = version(&a.stream, 2, Some(&v1.name));
    let v3 = version(&a.stream, 3, Some(&v2.name));
    let applies = ts.applies();
    l.signed(&a, vec![v1.clone(), v2.clone(), v3.clone()])
        .await
        .unwrap();
    assert_eq!(ts.applies(), applies + 1, "one apply");
    let pend = l.pending_all().unwrap();
    assert_eq!(
        pend,
        vec![
            (a.stream.clone(), 1, v1.wire.clone()),
            (a.stream.clone(), 2, v2.wire.clone()),
            (a.stream.clone(), 3, v3.wire.clone()),
        ]
    );
    let done: Vec<_> = pend.iter().map(|(s, w, _)| (s.clone(), *w)).collect();
    ts.apply(l.stored(&done));
    assert!(l.pending_all().unwrap().is_empty());

    // Through `Objects`: the records are gone once the version is stored.
    let (ts, s) = test_store();
    let o = alice(&s);
    let applies = ts.applies();
    let p = o.put(pol_draft(&o, "p").await).await.unwrap();
    assert!(o.ledger().pending_all().unwrap().is_empty());
    assert!(s.fetch(p.name()).unwrap().is_some());
    assert!(ts.applies() > applies);
}

#[tokio::test]
async fn lg10_damaged_records_and_the_stage_2_layout() {
    let at = |kind: &'static str| {
        key(
            "ledger",
            [
                ndn_packet::NameComponent::generic(Bytes::from_static(kind.as_bytes())),
                ndn_packet::NameComponent::generic(Bytes::copy_from_slice(&digest())),
                tlv_component(&pid("p")),
                ndn_packet::NameComponent::generic(Bytes::from_static(&[0, 0])),
            ],
        )
    };
    let (ts, s) = test_store();
    let l = open(&s);
    let a = claim(&l, "p", A).await;
    l.reserve(&a, 1).await.unwrap();
    drop(l);
    let r = ts.get(&at("r")).expect("an R record");
    ts.insert(at("r"), r.slice(..3));
    let e = LocalLedger::open(s.clone(), &[alice_key().public()]).unwrap_err();
    assert!(is(&e, NextStep::FixLocal, 1), "a corrupt R: {e}");
    ts.insert(at("r"), r);
    ts.remove(&at("last"));
    let e = LocalLedger::open(s.clone(), &[alice_key().public()]).unwrap_err();
    assert!(is(&e, NextStep::FixLocal, 1), "R without last: {e}");

    let (ts, s) = test_store();
    ts.insert(
        key("reserve", [tlv_component(&n(KEY))]),
        Bytes::from_static(&[0; 8]),
    );
    let e = LocalLedger::open(s, &[alice_key().public()]).unwrap_err();
    assert!(
        is(&e, NextStep::FixLocal, 1) && e.why.contains("stage-2"),
        "{e}"
    );
}

#[tokio::test]
async fn lg11_put_through_the_ledger() {
    let (_ts, s) = test_store();
    let o = alice(&s);
    let c = o
        .ledger()
        .claim(o.key_digest(), &pid("p"), B)
        .await
        .unwrap();
    let p = o
        .put(Draft {
            claim: c.clone(),
            ..pol_draft(&o, "p").await
        })
        .await
        .unwrap();
    let env = |v: &VersionName| {
        let wire = s.fetch(v.name()).unwrap().unwrap();
        decode_object(ndn_packet::Data::decode(wire).unwrap().content().unwrap()).unwrap()
    };
    let e = env(&p);
    assert_eq!((e.signer, e.lane, e.seq), (digest(), c.stream.lane, 1));
    let mut ds = Vec::new();
    for id in ["a", "b"] {
        let mut d = data_draft(&o, id, &p, vec![1]).await;
        d.claim = c.clone();
        ds.push(d);
    }
    let vs = o.put_many(ds).await.unwrap();
    assert_eq!(env(&vs[0]).wprev.as_ref(), Some(p.name()));
    assert_eq!(env(&vs[1]).wprev.as_ref(), Some(vs[0].name()));
    assert_eq!((env(&vs[0]).seq, env(&vs[1]).seq), (2, 3));
}

#[tokio::test]
async fn lg12_revoke_instance() {
    let (_ts, s) = test_store();
    let l = open(&s);
    let a1 = claim(&l, "p", A).await;
    let a2 = claim(&l, "q", A).await;
    let b = claim(&l, "p", B).await;
    l.revoke_instance(A).await.unwrap();
    for c in [&a1, &a2] {
        let e = l.reserve(c, 1).await.unwrap_err();
        assert!(is(&e, NextStep::FixLocal, 32), "{e}");
    }
    l.reserve(&b, 1).await.unwrap();
}

#[tokio::test]
async fn lg13_a_draft_on_another_stream_is_refused_unsigned() {
    let (_ts, s) = test_store();
    let signer = Arc::new(CountingSigner::new(alice_key()));
    let l = Arc::new(open(&s));
    let o = Objects::open(l.clone(), n(WRITER), signer.clone(), alice_key().public()).unwrap();
    let q = l.claim(digest(), &pid("q"), A).await.unwrap();
    let other = TestSigner::new(8, "/alice/laptop/KEY/k2").public();
    let foreign = l.claim(key_digest(&other), &pid("p"), A).await.unwrap();
    for (c, what) in [(q, "another pid"), (foreign, "another key")] {
        let mut d = pol_draft(&o, "p").await;
        d.claim = c;
        let e = o.put(d).await.unwrap_err();
        assert!(is(&e, NextStep::FixRequest, 32), "{what}: {e}");
    }
    assert_eq!(signer.calls().sign + signer.calls().sign_many, 0);
}

#[tokio::test]
async fn lg14_reservations_close_and_a_far_jump_moves_r() {
    let (_ts, s) = test_store();
    let l = open(&s);
    let a = claim(&l, "p", A).await;
    for _ in 0..4 {
        l.reserve(&a, 1).await.unwrap();
    }
    l.signed(&a, vec![version(&a.stream, 4, None)])
        .await
        .unwrap();
    for _ in 0..4 {
        l.reserve(&a, 1).await.unwrap();
    }
    let r = l.state(&a.stream).unwrap().r_written;
    let far = r + (1 << 32) + 5;
    let v = version(&a.stream, far, None);
    assert!(l.seen(&a.stream, far, &v.name).unwrap().is_some());
    assert!(l.state(&a.stream).unwrap().r_written >= far + 64);

    // Through `Objects::admit`: the alert.
    let (_ts, s) = test_store();
    let o = alice(&s);
    let c = o
        .ledger()
        .claim(o.key_digest(), &pid("p"), A)
        .await
        .unwrap();
    let far = (1 << 32) + 100;
    let wire = version(&c.stream, far, None).wire;
    o.admit(wire).unwrap();
    assert!(matches!(o.take_alerts().as_slice(), [Alert::RolledBack { seen, .. }] if *seen == far));
}

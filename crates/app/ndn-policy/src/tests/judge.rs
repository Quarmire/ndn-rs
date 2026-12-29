//! pj1–pj8: per-version validity (§4.1) in order, and the verdict cache.

use std::sync::atomic::Ordering;

use bytes::Bytes;
use ndn_object::{KIND_ACL, KIND_CAP, KIND_DATA_MIN, KIND_KEY, KIND_POL, Oid, VersionName};
use ndn_packet::Name;
use ndn_refusal::NextStep::{AskOwner, FixRequest};
use ndn_security::SchemaRule;

use super::world::*;
use super::{Raw, is, n, prefix, raw};
use crate::{PolicyBody, PolicyId, Removal, Verdict};

/// `O`'s phone (K2) owns `photos` with Bob as writer; the tablet (K3) judges.
pub(crate) struct S {
    pub pp: People,
    pub owner: Device,
    pub d: Device,
    pub p: PolicyId,
    pub pv: VersionName,
    pub bob: Pen,
}

pub(crate) async fn setup() -> S {
    set_clock(1_000);
    let pp = people();
    let owner = Device::new(&pp, &pp.k2).await;
    let d = Device::new(&pp, &pp.k3).await;
    let (p, pv) = owner
        .create(&oid(&n("/o"), "photos"), body(&[&pp.bob]))
        .await;
    let bob = Pen::new(&pp.bob);
    S {
        pp,
        owner,
        d,
        p,
        pv,
        bob,
    }
}

impl S {
    pub(crate) fn pv_wire(&self) -> Bytes {
        self.owner.wire(self.pv.name())
    }
}

/// A version under `w` signed by `key`, built by hand.
#[allow(clippy::too_many_arguments)]
pub(crate) fn by_hand(
    key: &Key,
    w: &Name,
    kw: &'static [u8],
    o: &Oid,
    kind: u64,
    policy: Option<&VersionName>,
    seq: u64,
    wprev: Option<Name>,
) -> (VersionName, Bytes) {
    let wire = raw(
        &key.signer(),
        &Raw {
            prefix: prefix(w, kw, o),
            kind,
            parents: Vec::new(),
            policy: policy.map(|p| p.name().clone()),
            digest: key.digest(),
            lane: 0,
            seq,
            wprev,
            value: b"v".to_vec(),
        },
    );
    let name = ndn_packet::Data::decode(wire.clone()).unwrap().name;
    (VersionName::parse((*name).clone()).unwrap(), wire)
}

fn flip_last(w: &Bytes) -> Bytes {
    let mut b = w.to_vec();
    let l = b.len() - 1;
    b[l] ^= 1;
    Bytes::from(b)
}

/// `/alice` also trusts Bob's root and lets Bob's member keys write under `/alice` (so a
/// Bob-signed version under `/alice` passes step 2 and fails step 3).
fn alice_trusts_bob(s: &S, d: &Device) {
    let ctx = context(&s.pp.roots["alice"], 2);
    assert!(ctx.add_anchor(s.pp.roots["bob"].anchor()));
    let mut sch = schema();
    sch.add_rule(SchemaRule::parse("/alice/<**r> => /bob/member/<d>/KEY/<k>").unwrap());
    sch.add_rule(SchemaRule::parse("/o/<**r> => /bob/member/<d>/KEY/<k>").unwrap());
    ctx.set_schema(sch);
    d.adopt(ctx);
    let o = context(&s.pp.o_root, 2);
    assert!(o.add_anchor(s.pp.roots["bob"].anchor()));
    let mut sch = schema();
    sch.add_rule(SchemaRule::parse("/o/<**r> => /bob/member/<d>/KEY/<k>").unwrap());
    o.set_schema(sch);
    d.adopt(o);
}

#[tokio::test]
async fn pj1_a_version_failing_two_steps_reports_the_earlier() {
    let s = setup().await;
    let d = &s.d;
    alice_trusts_bob(&s, d);
    d.take(&[s.pv_wire()]).await;
    let ax = oid(&n("/alice"), "x");
    // Steps 2 and 3: a bad signature on a Bob-signed version under /alice → 37.
    let (_, w) = by_hand(
        &s.pp.bob,
        &n("/alice"),
        b"obj",
        &ax,
        KIND_DATA_MIN,
        Some(&s.pv),
        1,
        None,
    );
    let e = d.admit(&flip_last(&w)).await.unwrap_err();
    assert!(is(&e, FixRequest, 37), "{e:?}");
    // Steps 3 and 4: the same naming an unheld policy version → 38, not Unproven.
    let unheld = s.owner.change(&s.p, body(&[&s.pp.bob, &s.pp.carol])).await;
    let (v, w) = by_hand(
        &s.pp.bob,
        &n("/alice"),
        b"obj",
        &ax,
        KIND_DATA_MIN,
        Some(&unheld),
        2,
        None,
    );
    d.take(&[w]).await;
    refused(&d.judge(&v).await, FixRequest, 38);
    // Steps 4 and 5: out of scope and not a writer → 36.
    let narrow = PolicyBody {
        scope: vec![oid(&n("/o"), "only").pid()],
        ..body(&[&s.pp.bob])
    };
    let (_, nv) = s.owner.create(&oid(&n("/o"), "narrow"), narrow).await;
    d.take(&[s.owner.wire(nv.name())]).await;
    let carol = Pen::new(&s.pp.carol);
    let (cv, cw) = carol.data(&nv, &oid(&n("/carol"), "c"), b"c").await;
    d.take(&[cw]).await;
    refused(&d.judge(&cv).await, AskOwner, 36);
    // Steps 5 and 6: not a writer, and a WPREV to another stream's version → 37.
    let (bv, bw) = s.bob.data(&s.pv, &oid(&n("/bob"), "b"), b"b").await;
    d.take(&[bw]).await;
    let co = oid(&n("/carol"), "w");
    let (cv2, cw2) = by_hand(
        &s.pp.carol,
        &n("/carol"),
        b"obj",
        &co,
        KIND_DATA_MIN,
        Some(&s.pv),
        9,
        Some(bv.name().clone()),
    );
    d.take(&[cw2]).await;
    refused(&d.judge(&cv2).await, AskOwner, 37);
    // Inside step 6: a bad WPREV and a revoked key → 39; a revoked and removed writer → 38.
    let (bv2, bw2) = by_hand(
        &s.pp.bob,
        &n("/bob"),
        b"obj",
        &co,
        KIND_DATA_MIN,
        Some(&s.pv),
        9,
        Some(cv2.name().clone()),
    );
    d.take(&[bw2]).await;
    let removing = PolicyBody {
        scope: vec![Name::root()],
        writers: vec![n("/carol")],
        removes: vec![Removal {
            person: n("/bob"),
            rid: [1; 16],
            cuts: Vec::new(),
        }],
        ..PolicyBody::default()
    };
    let r = s.owner.change(&s.p, removing).await;
    d.take(&[s.owner.wire(r.name())]).await;
    d.adopt(revoking(&s.pp.roots["bob"], 2, &s.pp.bob, &[]));
    refused(&d.judge(&bv2).await, FixRequest, 39);
    refused(&d.judge(&bv).await, AskOwner, 38);
}

#[tokio::test]
async fn pj2_authentic_signer() {
    let s = setup().await;
    let d = &s.d;
    d.take(&[s.pv_wire()]).await;
    let (v, w) = s.bob.data(&s.pv, &oid(&n("/bob"), "x"), b"x").await;
    let e = d.admit(&flip_last(&w)).await.unwrap_err();
    assert!(is(&e, FixRequest, 37), "bad signature: {e:?}");
    // A key named under /bob whose chain ends at a self-signed key /bob's context does not
    // anchor: anyone can make one, so it is refused, not kept as lagging (L2).
    let bo = oid(&n("/bob"), "m");
    let fake = Key::new("/bob/KEY/77", 77);
    let m = Key::new("/bob/member/m/KEY/5", 45);
    d.certs.insert(fake.certified_by(&fake, 0, u64::MAX));
    d.certs.insert(m.certified_by(&fake, 0, u64::MAX));
    let (_, mw) = by_hand(
        &m,
        &n("/bob"),
        b"obj",
        &bo,
        KIND_DATA_MIN,
        Some(&s.pv),
        1,
        None,
    );
    let e = d.admit(&mw).await.unwrap_err();
    assert!(is(&e, FixRequest, 37), "a self-made chain: {e:?}");
    // A guest key on 32=obj: the schema refuses it.
    let (_, gw) = by_hand(
        &s.pp.guest,
        &n("/bob"),
        b"obj",
        &bo,
        KIND_DATA_MIN,
        Some(&s.pv),
        1,
        None,
    );
    let r = d.admit(&gw).await.unwrap();
    assert!(matches!(r, crate::Admitted::Pending { .. }), "{r:?}");
    let last = d.policy.evidence().pop().unwrap().1;
    assert!(is(&last, AskOwner, 34), "guest key: {last:?}");
    // An expired, unrevoked key's earlier version: valid on the durable path.
    d.take(&[w]).await;
    d.certs
        .insert(s.pp.bob.certified_by(&s.pp.roots["bob"], 0, 2_000));
    set_clock(1_000_000);
    assert!(valid(&d.judge(&v).await), "{:?}", d.judge(&v).await);
    // Nothing that failed step 2 is held.
    assert_eq!(d.policy.evidence().len(), 3);
}

#[tokio::test]
async fn pj3_own_namespace() {
    let s = setup().await;
    let d = &s.d;
    alice_trusts_bob(&s, d);
    d.take(&[s.pv_wire()]).await;
    let (v, w) = by_hand(
        &s.pp.bob,
        &n("/alice"),
        b"obj",
        &oid(&n("/alice"), "x"),
        KIND_DATA_MIN,
        Some(&s.pv),
        1,
        None,
    );
    d.take(&[w]).await;
    refused(&d.judge(&v).await, FixRequest, 38);
}

/// K1 (the laptop) made R1 listing Bob, Carol and Mallory; the phone made R2, a second
/// root of the same policy listing Bob and removing Carol with a cut through her first
/// version, scope `/o…/a` only. Then K1 is revoked.
#[tokio::test]
async fn pj4_policy_reference() {
    let s = setup().await;
    let d = &s.d;
    // Unheld Pv → Unproven{want: [Pv]}.
    let (v, w) = s.bob.data(&s.pv, &oid(&n("/bob"), "x"), b"x").await;
    d.take(&[w]).await;
    assert_eq!(unproven(&d.judge(&v).await), vec![s.pv.name().clone()]);
    // Not in force for another reason: a child dropping Bob without an entry → 35.
    d.take(&[s.pv_wire()]).await;
    assert!(valid(&d.judge(&v).await));
    let k2 = Pen::new(&s.pp.k2);
    let po = oid(&n("/o"), "photos");
    let (bad, bw) = k2.pol(&po, vec![s.pv.clone()], &body(&[])).await;
    d.take(&[bw]).await;
    let (v2, w2) = s.bob.data(&bad, &oid(&n("/bob"), "y"), b"y").await;
    d.take(&[w2]).await;
    refused(&d.judge(&v2).await, AskOwner, 35);
    // Out of scope → 36; the empty scope covers all (the setup's).
    let narrow = PolicyBody {
        scope: vec![oid(&n("/o"), "a").pid()],
        ..body(&[&s.pp.bob])
    };
    let (_, nv) = s.owner.create(&oid(&n("/o"), "n"), narrow).await;
    d.take(&[s.owner.wire(nv.name())]).await;
    let (v3, w3) = s.bob.data(&nv, &oid(&n("/bob"), "z"), b"z").await;
    d.take(&[w3]).await;
    refused(&d.judge(&v3).await, AskOwner, 36);

    // D3.10.
    let laptop = Device::new(&s.pp, &s.pp.k1).await;
    let q = oid(&n("/o"), "q");
    let (qp, r1) = laptop
        .create(&q, body(&[&s.pp.bob, &s.pp.carol, &s.pp.mallory]))
        .await;
    let carol = Pen::new(&s.pp.carol);
    let mallory = Pen::new(&s.pp.mallory);
    let (c1, c1w) = carol.data(&r1, &oid(&n("/o"), "a"), b"1").await;
    let (c2, c2w) = carol.data(&r1, &oid(&n("/o"), "a"), b"2").await;
    let (m1, m1w) = mallory.data(&r1, &oid(&n("/o"), "a"), b"m").await;
    let (b1, b1w) = s.bob.data(&r1, &oid(&n("/o"), "a"), b"a").await;
    let (b2, b2w) = s.bob.data(&r1, &oid(&n("/o"), "b"), b"b").await;
    let k2pen = Pen::new(&s.pp.k2);
    let c1_digest = signed_digest(&c1w);
    let r2_body = PolicyBody {
        scope: vec![oid(&n("/o"), "a").pid()],
        writers: vec![n("/bob")],
        removes: vec![Removal {
            person: n("/carol"),
            rid: [7; 16],
            cuts: vec![crate::Cut {
                stream: ndn_signer::StreamKey {
                    key_digest: s.pp.carol.digest(),
                    pid: q.pid(),
                    lane: 0,
                },
                runs: vec![(1, 1)],
                tips: vec![crate::Tip {
                    wseq: 1,
                    name: c1.name().clone(),
                    signed_digest: c1_digest,
                }],
            }],
        }],
        ..PolicyBody::default()
    };
    let (_r2, r2w) = k2pen.pol(&q, vec![r1.clone()], &r2_body).await;
    d.take(&[laptop.wire(r1.name()), r2w, c1w, c2w, m1w, b1w, b2w])
        .await;
    d.adopt(revoking(&s.pp.o_root, 2, &s.pp.k1, &[]));
    assert!(valid(&d.judge(&b1).await), "Bob, listed by the head");
    assert!(valid(&d.judge(&c1).await), "Carol inside her cut");
    refused(&d.judge(&c2).await, AskOwner, 39);
    refused(&d.judge(&m1).await, AskOwner, 37);
    refused(&d.judge(&b2).await, AskOwner, 36);
    let _ = qp;
}

#[tokio::test]
async fn pj5_who_may_sign_this_kind() {
    let s = setup().await;
    let d = &s.d;
    alice_trusts_bob(&s, d);
    d.take(&[s.pv_wire()]).await;
    // Two heads: Carol listed only in the sibling.
    let sib = s
        .owner
        .create(&oid(&n("/o"), "sib"), body(&[&s.pp.carol]))
        .await;
    d.take(&[s.owner.wire(sib.1.name())]).await;
    let carol = Pen::new(&s.pp.carol);
    let (cv, cw) = carol.data(&s.pv, &oid(&n("/carol"), "c"), b"c").await;
    d.take(&[cw]).await;
    refused(&d.judge(&cv).await, AskOwner, 37);
    for (kind, kw) in [
        (KIND_ACL, &b"acl"[..]),
        (KIND_KEY, b"key"),
        (KIND_CAP, b"cap"),
    ] {
        let (v, w) = s
            .bob
            .put(&s.pv, &oid(&n("/bob"), "k"), kind, Vec::new(), 1, b"x")
            .await;
        assert_eq!(v.keyword(), kw);
        let e = d.admit(&w).await.unwrap_err();
        assert!(is(&e, FixRequest, 43), "{e:?}");
        assert!(!d.policy.is_of(&s.p, v.name()), "not kept");
    }
    // A pol version under O's policy signed by Bob: refused 43 before storage.
    let pb = body(&[&s.pp.bob, &s.pp.mallory]).encode();
    let w = raw(
        &s.pp.bob.signer(),
        &Raw {
            prefix: s.pv.object_prefix(),
            kind: KIND_POL,
            parents: vec![s.pv.name().clone()],
            policy: None,
            digest: s.pp.bob.digest(),
            lane: 0,
            seq: 1,
            wprev: None,
            value: pb.to_vec(),
        },
    );
    let e = d.admit(&w).await.unwrap_err();
    assert!(is(&e, FixRequest, 43), "{e:?}");
}

#[tokio::test]
async fn pj6_one_level_parent_rules() {
    let s = setup().await;
    let d = &s.d;
    let po = oid(&n("/o"), "photos");
    let k2 = Pen::new(&s.pp.k2);
    // R1 lists Bob and Carol.
    let r1 = s.owner.change(&s.p, body(&[&s.pp.bob, &s.pp.carol])).await;
    // A child dropping Carol without an entry.
    let (c1, c1w) = k2.pol(&po, vec![r1.clone()], &body(&[&s.pp.bob])).await;
    d.take(&[s.pv_wire(), c1w.clone()]).await;
    assert!(
        valid(&d.judge(&c1).await),
        "parent unheld: judged on its own"
    );
    d.take(&[s.owner.wire(r1.name())]).await;
    refused(&d.judge(&c1).await, FixRequest, 34);
    // R2 removes Bob; a child changing the entry's cuts → 34.
    let entry = Removal {
        person: n("/bob"),
        rid: [2; 16],
        cuts: Vec::new(),
    };
    let r2 = PolicyBody {
        removes: vec![entry.clone()],
        ..body(&[&s.pp.carol])
    };
    let r2v = s.owner.change(&s.p, r2.clone()).await;
    let mut changed = r2.clone();
    changed.removes[0].cuts = vec![crate::Cut {
        stream: ndn_signer::StreamKey {
            key_digest: s.pp.bob.digest(),
            pid: po.pid(),
            lane: 0,
        },
        runs: vec![(1, 5)],
        tips: Vec::new(),
    }];
    let (c2, c2w) = k2.pol(&po, vec![r2v.clone()], &changed).await;
    let mut dropped = r2;
    dropped.removes.clear();
    let (c3, c3w) = k2.pol(&po, vec![r2v.clone()], &dropped).await;
    d.take(&[s.owner.wire(r2v.name()), c2w, c3w]).await;
    refused(&d.judge(&c2).await, FixRequest, 34);
    refused(&d.judge(&c3).await, FixRequest, 34);
    // A parent signed by a revoked key is not checked.
    let k1 = Pen::new(&s.pp.k1);
    let (p1, p1w) = k1
        .pol(&po, vec![s.pv.clone()], &body(&[&s.pp.bob, &s.pp.alice]))
        .await;
    let (c4, c4w) = k2.pol(&po, vec![p1.clone()], &body(&[&s.pp.bob])).await;
    d.take(&[p1w, c4w]).await;
    refused(&d.judge(&c4).await, FixRequest, 34);
    d.adopt(revoking(&s.pp.o_root, 2, &s.pp.k1, &[]));
    assert!(valid(&d.judge(&c4).await), "{:?}", d.judge(&c4).await);
    // A readmit naming another version's rid → 41 at admission.
    let mut other = body(&[&s.pp.carol]);
    other.removes = vec![entry];
    other.readmits = vec![crate::Readmit {
        person: n("/bob"),
        rid: [9; 16],
        from: Vec::new(),
    }];
    let w = raw(
        &s.pp.k2.signer(),
        &Raw {
            prefix: s.pv.object_prefix(),
            kind: KIND_POL,
            parents: Vec::new(),
            policy: None,
            digest: s.pp.k2.digest(),
            lane: 3,
            seq: 1,
            wprev: None,
            value: other.encode().to_vec(),
        },
    );
    let e = d.admit(&w).await.unwrap_err();
    assert!(is(&e, FixRequest, 41), "{e:?}");
}

#[tokio::test]
async fn pj7_every_cache_input_moves_the_verdict_and_nothing_else_does() {
    let s = setup().await;
    let d = &s.d;
    d.take(&[s.pv_wire()]).await;
    let bo = oid(&n("/bob"), "x");
    let (v, w) = s.bob.data(&s.pv, &bo, b"x").await;
    d.take(&[w]).await;
    assert!(valid(&d.judge(&v).await));
    // A certificate insert and a data flood for another key re-judge nothing.
    let writes = d.records.writes();
    let calls = d.trust_calls.load(Ordering::SeqCst);
    d.certs
        .insert(s.pp.carol.certified_by(&s.pp.roots["carol"], 0, u64::MAX));
    let carol = Pen::new(&s.pp.carol);
    let c_body = body(&[&s.pp.bob, &s.pp.carol]);
    let cp = s.owner.change(&s.p, c_body).await;
    let _ = cp;
    for i in 0..20u8 {
        let (_, cw) = carol.data(&s.pv, &oid(&n("/carol"), "c"), &[i]).await;
        d.take(&[cw]).await;
    }
    let after_flood = d.records.writes();
    assert!(valid(&d.judge(&v).await));
    assert_eq!(
        d.trust_calls.load(Ordering::SeqCst) - calls,
        20,
        "only the flood's own admissions"
    );
    assert_eq!(d.records.writes(), after_flood, "the cached verdict stands");
    assert!(after_flood > writes);
    // A schema narrowing: Bob's member keys may no longer write.
    let ctx = context(&s.pp.roots["bob"], 2);
    ctx.set_schema(schema_of(&["admin"]));
    d.adopt(ctx);
    refused(&d.judge(&v).await, AskOwner, 34);
    d.adopt(context(&s.pp.roots["bob"], 3));
    assert!(valid(&d.judge(&v).await));
    // A source generation for the signer: Bob's key marked.
    set_clock(5_000);
    d.mark(&s.pp.bob, 500);
    refused(&d.judge(&v).await, AskOwner, 38);
    // An added exact entry re-admits it.
    let full = full(&d.objects, &v);
    d.adopt(revoking(&s.pp.roots["bob"], 4, &s.pp.bob, &[full]));
    assert!(valid(&d.judge(&v).await), "{:?}", d.judge(&v).await);
    // A new held WPREV target: Bob's next version names one held later, of another stream.
    let (x, xw) = s
        .bob
        .put(&s.pv, &bo, KIND_DATA_MIN, Vec::new(), 2, b"other lane")
        .await;
    let (y, yw) = by_hand(
        &s.pp.bob,
        &n("/bob"),
        b"obj",
        &bo,
        KIND_DATA_MIN,
        Some(&s.pv),
        9,
        Some(x.name().clone()),
    );
    d.adopt(context(&s.pp.roots["bob"], 5));
    d.marks.unsuspect(&s.pp.bob.name).unwrap();
    d.take(&[yw]).await;
    assert!(valid(&d.judge(&y).await), "WPREV unheld: not checked");
    d.take(&[xw]).await;
    refused(&d.judge(&y).await, FixRequest, 39);
    // A context adopted after Unproven, a certificate insert for the signer.
    let alice = Pen::new(&s.pp.alice);
    let (a, aw) = alice.data(&s.pv, &oid(&n("/alice"), "a"), b"a").await;
    d.certs.remove(&s.pp.alice.name);
    let r = d.admit(&aw).await.unwrap();
    assert!(matches!(r, crate::Admitted::Pending { .. }), "{r:?}");
    d.certs
        .insert(s.pp.alice.certified_by(&s.pp.roots["alice"], 0, u64::MAX));
    d.policy.refresh().await.unwrap();
    refused(&d.judge(&a).await, AskOwner, 37);
    // The clock passing valid_until (ns; the policy clock is in ms) re-judges.
    let calls = d.trust_calls.load(Ordering::SeqCst);
    d.certs
        .insert(s.pp.bob.certified_by(&s.pp.roots["bob"], 0, 9_000_000_000));
    assert!(valid(&d.judge(&v).await));
    let mid = d.trust_calls.load(Ordering::SeqCst);
    assert!(mid > calls);
    assert!(valid(&d.judge(&v).await));
    assert_eq!(d.trust_calls.load(Ordering::SeqCst), mid, "cached");
    set_clock(9_001);
    let _ = d.judge(&v).await;
    assert!(
        d.trust_calls.load(Ordering::SeqCst) > mid,
        "re-judged past valid_until"
    );
}

#[tokio::test]
async fn pj8_want_is_bounded_and_a_future_not_before_is_rejudged() {
    let s = setup().await;
    let d = &s.d;
    d.take(&[s.pv_wire()]).await;
    let alice = Pen::new(&s.pp.alice);
    let (_, aw) = alice.data(&s.pv, &oid(&n("/alice"), "a"), b"a").await;
    d.certs.remove(&s.pp.alice.name);
    match d.admit(&aw).await.unwrap() {
        crate::Admitted::Pending { want } => {
            assert!(!want.is_empty() && want.len() <= 4);
            assert!(want.iter().all(|w| w.has_prefix(&n("/alice"))), "{want:?}");
        }
        other => panic!("{other:?}"),
    }
    // A certificate valid only from 5,000: re-judged when the clock passes it.
    let (v, w) = s.bob.data(&s.pv, &oid(&n("/bob"), "x"), b"x").await;
    d.take(&[w]).await;
    d.certs.insert(
        s.pp.bob
            .certified_by(&s.pp.roots["bob"], 5_000_000_000, u64::MAX),
    );
    let first = d.judge(&v).await;
    let calls = d.trust_calls.load(Ordering::SeqCst);
    let _ = d.judge(&v).await;
    assert_eq!(d.trust_calls.load(Ordering::SeqCst), calls, "cached");
    set_clock(5_001);
    let _ = d.judge(&v).await;
    assert!(
        d.trust_calls.load(Ordering::SeqCst) > calls,
        "re-judged at NotBefore: {first:?}"
    );
    let _: Option<Verdict> = None;
}

/// M4 (§4.6): two versions at one (stream, `WSEQ`) raise `Equivocation` naming both, both
/// kept as evidence; a second copy at one Name is ndn-object's alert, not this one.
#[tokio::test]
async fn pj9_equivocation_per_stream_position() {
    let s = setup().await;
    let d = &s.d;
    d.take(&[s.pv_wire()]).await;
    let bo = oid(&n("/bob"), "x");
    let bo2 = oid(&n("/bob"), "y");
    let mk = |o: &Oid| {
        by_hand(
            &s.pp.bob,
            &n("/bob"),
            b"obj",
            o,
            KIND_DATA_MIN,
            Some(&s.pv),
            5,
            None,
        )
    };
    let (a, aw) = mk(&bo);
    let (b, bw) = mk(&bo2);
    d.take(std::slice::from_ref(&aw)).await;
    let _ = d.policy.take_alerts();
    d.take(&[bw]).await;
    let stream = ndn_signer::StreamKey {
        key_digest: s.pp.bob.digest(),
        pid: s.pv.pid(),
        lane: 0,
    };
    assert_eq!(
        d.policy.take_alerts(),
        vec![crate::PolicyAlert::Equivocation {
            stream,
            wseq: 5,
            names: [a.name().clone(), b.name().clone()],
        }]
    );
    for v in [&a, &b] {
        assert!(
            d.objects.store().fetch(v.name()).unwrap().is_some(),
            "both kept"
        );
    }
    // Another copy at a's Name (other signed bytes): no stream-position alert.
    let other = super::raw_by(
        &Raw {
            prefix: prefix(&n("/bob"), b"obj", &bo),
            kind: KIND_DATA_MIN,
            parents: Vec::new(),
            policy: Some(s.pv.name().clone()),
            digest: s.pp.bob.digest(),
            lane: 0,
            seq: 5,
            wprev: None,
            value: b"v".to_vec(),
        },
        |b| {
            s.pp.bob
                .signer()
                .sign_now(b.freshness(std::time::Duration::from_secs(1)))
        },
    );
    assert_ne!(other, aw);
    d.take(&[other]).await;
    assert!(
        !d.policy
            .take_alerts()
            .iter()
            .any(|x| matches!(x, crate::PolicyAlert::Equivocation { .. })),
    );
    assert!(
        !d.objects.take_alerts().is_empty(),
        "ndn-object's own alert"
    );
}

/// L2: only "no held context certifies the key" and a missing adoption are this device's
/// lagging context (`AskOwner` 33, pending), a namespace without anchors too; a self-made
/// key's chain, a cycle or a chain too deep is refused (37), a non-signing key 46, a
/// revoked, suspected or lapsed key 38.
#[tokio::test]
async fn pj10_only_a_lagging_context_waits() {
    use ndn_security::TrustError as T;
    let name = n("/o/x");
    let s = |x: &str| x.to_string();
    for (e, class, k) in [
        (
            T::PersonalNamespaceNotHeld {
                name: s("/a"),
                namespace: s("/a"),
            },
            AskOwner,
            33,
        ),
        (
            T::UntrustedSelfSigned {
                cert: s("/c"),
                namespace: s("/o"),
            },
            FixRequest,
            37,
        ),
        (T::ChainCycle { name: s("/c") }, FixRequest, 37),
        (T::ChainTooDeep { limit: 5 }, FixRequest, 37),
        (T::NoTrustAnchors { namespace: s("/o") }, AskOwner, 33),
        (T::NotASigningKey, FixRequest, 46),
        (
            T::Revoked {
                name: s("/k"),
                why: T::REVOKED,
            },
            AskOwner,
            38,
        ),
        (
            T::Lapsed {
                name: s("/k"),
                not_after: 1,
                now: 2,
            },
            AskOwner,
            38,
        ),
    ] {
        let r = crate::trust::map(&name, &e);
        assert!(is(&r, class, k), "{e:?} → {r:?}");
    }
    // A version under a self-made key: refused, not pending.
    let st = setup().await;
    let d = &st.d;
    let forger = Key::new("/o/admin/forge/KEY/99", 99);
    d.certs.insert(forger.certified_by(&forger, 0, u64::MAX));
    let (_, w) = by_hand(
        &forger,
        &n("/o"),
        b"obj",
        &oid(&n("/o"), "photos"),
        KIND_DATA_MIN,
        Some(&st.pv),
        1,
        None,
    );
    let e = d.admit(&w).await.unwrap_err();
    assert!(is(&e, FixRequest, 37), "{e:?}");
}

/// A version Name under writer `w` that no device holds.
fn unheld_version(w: &Name) -> VersionName {
    let o = super::world::oid(w, "d");
    VersionName::parse(
        prefix(w, b"obj", &o).append_component(ndn_packet::NameComponent::new(
            162,
            Bytes::from(vec![1; 32]),
        )),
    )
    .unwrap()
}

/// ndf_7: judging an unheld version whose writer is an unheld self-certifying namespace
/// listed as a writer by an in-force `pol` version held here wants that namespace's
/// context by name (genesis, then the newest's metadata) before the version; an unlisted
/// one wants only the version, and its context is never taken except from its genesis.
#[tokio::test]
async fn pj11_a_listed_self_certifying_writer_s_context_is_wanted() {
    set_clock(1_000);
    let pp = people();
    let d = Device::new(&pp, &pp.k3).await;
    let owner = Device::new(&pp, &pp.k2).await;
    let dave = ndn_security::self_certifying::self_certifying_name(&[9; 32]);
    let eve = ndn_security::self_certifying::self_certifying_name(&[8; 32]);
    let mut b = body(&[&pp.bob]);
    b.writers.push(dave.clone());
    b.writers.sort();
    let (_, pv) = owner.create(&oid(&n("/o"), "photos"), b).await;
    d.take(&[owner.wire(pv.name())]).await;
    d.policy.refresh().await.unwrap();
    let ctx = |ns: &Name| {
        ns.clone()
            .append_component(ndn_packet::NameComponent::keyword(Bytes::from_static(
                b"trust-context",
            )))
    };
    let v = unheld_version(&dave);
    match d.judge(&v).await {
        Verdict::Unproven { want, .. } => assert_eq!(
            want,
            vec![
                ctx(&dave).append_component(ndn_packet::NameComponent::version(1)),
                ctx(&dave).append_component(ndn_packet::NameComponent::keyword(
                    Bytes::from_static(b"metadata")
                )),
                v.name().clone(),
            ]
        ),
        other => panic!("{other:?}"),
    }
    let u = unheld_version(&eve);
    match d.judge(&u).await {
        Verdict::Unproven { want, .. } => assert_eq!(want, vec![u.name().clone()], "not listed"),
        other => panic!("{other:?}"),
    }
    // A context for Dave not from its genesis is refused.
    let forged = std::sync::Arc::new(
        ndn_security::SignedTrustContext::hierarchical(dave.clone()).with_version(2),
    );
    assert!(matches!(
        d.keyring.adopt(forged),
        Err(ndn_security::AdoptRefusal::GenesisRequired { .. })
    ));
}

/// §13.3a change 3: the judge reuses admission's step 2 for the copy it authenticated
/// only while the signer's trust generation and validity edge stand; a schema edit, a
/// certificate cached for the key, or the clock passing the edge between admission and
/// the first judge runs it again.
#[tokio::test]
async fn pj12_admission_step_2_is_reused_only_at_its_generation() {
    let s = setup().await;
    let d = &s.d;
    d.take(&[s.pv_wire()]).await;
    // Nothing moved: no second step 2 for the copy just admitted.
    let (v, w) = s.bob.data(&s.pv, &oid(&n("/bob"), "x"), b"x").await;
    d.take(&[w]).await;
    let calls = d.trust_calls.load(Ordering::SeqCst);
    assert!(valid(&d.judge(&v).await));
    assert_eq!(
        d.trust_calls.load(Ordering::SeqCst),
        calls,
        "admission's step 2 reused"
    );
    // A schema narrowing between admission and the first judge.
    let (v2, w2) = s.bob.data(&s.pv, &oid(&n("/bob"), "y"), b"y").await;
    d.take(&[w2]).await;
    let ctx = context(&s.pp.roots["bob"], 2);
    ctx.set_schema(schema_of(&["admin"]));
    d.adopt(ctx);
    refused(&d.judge(&v2).await, AskOwner, 34);
    d.adopt(context(&s.pp.roots["bob"], 3));
    // A certificate of the signer's key cached between admission and the first judge.
    let (v3, w3) = s.bob.data(&s.pv, &oid(&n("/bob"), "z"), b"z").await;
    d.take(&[w3]).await;
    d.certs
        .insert(s.pp.bob.certified_by(&s.pp.roots["bob"], 0, 9_000_000_000));
    let calls = d.trust_calls.load(Ordering::SeqCst);
    assert!(valid(&d.judge(&v3).await));
    assert!(
        d.trust_calls.load(Ordering::SeqCst) > calls,
        "re-run after a certificate of the key"
    );
    // The clock passing the signer's validity edge between admission and the first judge.
    let (v4, w4) = s.bob.data(&s.pv, &oid(&n("/bob"), "t"), b"t").await;
    d.take(&[w4]).await;
    set_clock(9_001);
    let calls = d.trust_calls.load(Ordering::SeqCst);
    let _ = d.judge(&v4).await;
    assert!(
        d.trust_calls.load(Ordering::SeqCst) > calls,
        "re-run past the validity edge"
    );
}

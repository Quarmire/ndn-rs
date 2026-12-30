//! pa1–pa8, ps1–ps4: policy authority (A1–A5) and sticky removal (S1–S5).

use bytes::Bytes;
use ndn_object::{KIND_ACL, KIND_DATA_MIN, KIND_POL, VersionName};
use ndn_packet::Name;
use ndn_refusal::NextStep::{AskOwner, FixRequest, RetryLater};
use ndn_signer::StreamKey;

use super::judge::{S, by_hand, setup};
use super::world::*;
use super::{Raw, is, n, raw};
use crate::{Caps, Cut, FromPos, PolicyBody, PolicyId, Readmit, Removal, Tip};

/// A removal of `who` with one cut over `stream` up to `tip`.
pub(crate) fn removal(
    who: &str,
    rid: u8,
    cut: Option<(StreamKey, u64, &VersionName, &Bytes)>,
) -> Removal {
    Removal {
        person: n(who),
        rid: [rid; 16],
        cuts: cut
            .map(|(stream, w, tip, wire)| Cut {
                stream,
                runs: vec![(1, w)],
                tips: vec![Tip {
                    wseq: w,
                    name: tip.name().clone(),
                    signed_digest: signed_digest(wire),
                }],
            })
            .into_iter()
            .collect(),
    }
}

pub(crate) fn stream(k: &Key, pid: &Name, lane: u16) -> StreamKey {
    StreamKey {
        key_digest: k.digest(),
        pid: pid.clone(),
        lane,
    }
}

/// The body `b` with `e` added to its removals (sorted).
pub(crate) fn with_removal(mut b: PolicyBody, e: Removal) -> PolicyBody {
    b.writers.retain(|w| *w != e.person);
    b.removes.push(e);
    b.removes
        .sort_by(|a, b| (&a.person, a.rid).cmp(&(&b.person, b.rid)));
    b
}

#[tokio::test]
async fn pa1_concurrent_heads_remove_and_add() {
    let s = setup().await;
    let laptop = Device::new(&s.pp, &s.pp.k1).await;
    laptop.take(&[s.pv_wire()]).await;
    let bo = oid(&n("/bob"), "x");
    let (b1, b1w) = s.bob.data(&s.pv, &bo, b"1").await;
    let st = stream(&s.pp.bob, &s.p.pid, 0);
    let entry = removal("/bob", 1, Some((st, 1, &b1, &b1w)));
    let rl = laptop
        .change(&s.p, with_removal(body(&[]), entry.clone()))
        .await;
    let rp = s.owner.change(&s.p, body(&[&s.pp.bob, &s.pp.carol])).await;
    let (b2, b2w) = s.bob.data(&s.pv, &bo, b"2").await;
    let (b3, b3w) = s.bob.data(&rp, &bo, b"3").await;
    let carol = Pen::new(&s.pp.carol);
    let (c1, c1w) = carol.data(&rp, &oid(&n("/carol"), "c"), b"c").await;
    let d = &s.d;
    d.take(&[s.pv_wire(), laptop.wire(rl.name()), s.owner.wire(rp.name())])
        .await;
    d.take(&[b1w, b2w, b3w, c1w]).await;
    assert!(valid(&d.judge(&b1).await), "inside the cut");
    refused(&d.judge(&b2).await, AskOwner, 39);
    refused(&d.judge(&b3).await, AskOwner, 39);
    assert!(valid(&d.judge(&c1).await));
    // The phone merges both heads once it has refreshed after the laptop's arrived.
    s.owner.take(&[laptop.wire(rl.name())]).await;
    s.owner.fresh().await;
    let (parents, merged) = s.owner.policy.merge_base(&s.p).await.unwrap();
    assert_eq!(parents.len(), 2);
    assert_eq!(merged.removes, vec![entry], "byte-identical");
    let mut dropped = merged.clone();
    dropped.removes.clear();
    dropped.writers = vec![n("/bob"), n("/carol")];
    let claim = s.owner.claim(&s.p.pid).await;
    let e = s
        .owner
        .policy
        .change(&claim, &s.p, dropped)
        .await
        .unwrap_err();
    assert!(is(&e, FixRequest, 34), "{e:?}");
    let m = s.owner.change(&s.p, merged).await;
    assert_eq!(s.owner.policy.policy_heads(&s.p).await.unwrap(), vec![m]);
}

#[tokio::test]
async fn pa2_three_concurrent_heads_in_every_order() {
    let s = setup().await;
    let po = oid(&n("/o"), "photos");
    let pens = [Pen::new(&s.pp.k1), Pen::new(&s.pp.k2), Pen::new(&s.pp.k3)];
    let bodies = [
        with_removal(body(&[]), removal("/bob", 1, None)),
        body(&[&s.pp.bob, &s.pp.carol]),
        body(&[&s.pp.bob, &s.pp.alice]),
    ];
    let mut heads = Vec::new();
    for (pen, b) in pens.iter().zip(&bodies) {
        heads.push(pen.pol(&po, vec![s.pv.clone()], b).await.1);
    }
    let (bv, bw) = s.bob.data(&s.pv, &oid(&n("/bob"), "x"), b"x").await;
    let (cv, cw) = Pen::new(&s.pp.carol)
        .data(&s.pv, &oid(&n("/carol"), "c"), b"c")
        .await;
    let orders = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    let mut seen = None;
    for o in orders {
        let d = Device::new(&s.pp, &s.pp.k3).await;
        d.take(&[s.pv_wire()]).await;
        for i in o {
            d.take(&[heads[i].clone()]).await;
        }
        d.take(&[bw.clone(), cw.clone()]).await;
        let view = (
            d.policy.policy_heads(&s.p).await.unwrap(),
            d.policy.members(&s.p).await.unwrap(),
            format!("{:?}", d.judge(&bv).await),
            format!("{:?}", d.judge(&cv).await),
        );
        match &seen {
            None => seen = Some(view),
            Some(v) => assert_eq!(v, &view, "order {o:?}"),
        }
    }
}

#[tokio::test]
async fn pa3_a_readmit_lifts_forward_only_and_only_in_its_head() {
    let s = setup().await;
    let d = &s.d;
    let bo = oid(&n("/bob"), "x");
    let (b1, b1w) = s.bob.data(&s.pv, &bo, b"1").await;
    let (b2, b2w) = s.bob.data(&s.pv, &bo, b"2").await;
    let (b3, b3w) = s.bob.data(&s.pv, &bo, b"3").await;
    let st = stream(&s.pp.bob, &s.p.pid, 0);
    let entry = removal("/bob", 1, Some((st.clone(), 1, &b1, &b1w)));
    let ra = s
        .owner
        .change(&s.p, with_removal(body(&[]), entry.clone()))
        .await;
    let mut lifted = with_removal(body(&[]), entry.clone());
    lifted.writers = vec![n("/bob")];
    lifted.readmits = vec![Readmit {
        person: n("/bob"),
        rid: [1; 16],
        from: vec![FromPos {
            key_digest: st.key_digest,
            lane: 0,
            wseq: 3,
        }],
    }];
    let k2 = Pen::new(&s.pp.k2);
    let po = oid(&n("/o"), "photos");
    let (rb, rbw) = k2.pol(&po, vec![ra.clone()], &lifted).await;
    let carry = with_removal(body(&[&s.pp.carol]), entry.clone());
    let (rc, rcw) = k2.pol(&po, vec![ra.clone()], &carry).await;
    d.take(&[
        s.pv_wire(),
        s.owner.wire(ra.name()),
        rbw.clone(),
        rcw.clone(),
    ])
    .await;
    d.take(&[b1w, b2w, b3w]).await;
    assert!(valid(&d.judge(&b1).await));
    refused(&d.judge(&b2).await, AskOwner, 39);
    refused(&d.judge(&b3).await, AskOwner, 39);
    // A merge carrying the readmit lifts b3, never b2.
    let mut merged = lifted.clone();
    merged.writers = vec![n("/bob"), n("/carol")];
    let (_, mw) = k2.pol(&po, vec![rb, rc], &merged).await;
    d.take(&[mw]).await;
    assert!(valid(&d.judge(&b3).await), "{:?}", d.judge(&b3).await);
    refused(&d.judge(&b2).await, AskOwner, 39);
    // A P_READMIT with an extra field is malformed.
    let mut wire = lifted.encode().to_vec();
    let at = wire
        .windows(3)
        .position(|w| w == [0xfd, 0x08, 0xbb])
        .unwrap();
    wire[at + 3] += 1;
    wire.push(0);
    wire[3] += 1;
    let w = raw(
        &s.pp.k2.signer(),
        &Raw {
            prefix: s.pv.object_prefix(),
            kind: KIND_POL,
            parents: vec![],
            policy: None,
            digest: s.pp.k2.digest(),
            lane: 5,
            seq: 1,
            wprev: None,
            value: wire,
        },
    );
    let e = d.admit(&w).await.unwrap_err();
    assert!(is(&e, FixRequest, 36), "{e:?}");
}

#[tokio::test]
async fn pa4_a_thief_flood_and_the_storage_cap() {
    thief_flood(Caps {
        envelopes_per_policy: 40,
        tombs_per_key: 64,
        ..Caps::DEFAULT
    })
    .await;
}

/// pa4 at the spec's caps (65,536 envelopes per policy): release mode only. Run with
/// `cargo test --release -p ndn-policy --lib -- --ignored default_caps`.
#[tokio::test]
#[ignore = "release mode at Caps::DEFAULT: cargo test --release -p ndn-policy --lib -- --ignored default_caps"]
async fn pa4_at_default_caps() {
    thief_flood(Caps::DEFAULT).await;
}

/// A body made distinct by `i` (an unknown non-critical field).
fn distinct(mut b: PolicyBody, i: u32) -> PolicyBody {
    b.unknown = vec![crate::Unknown {
        after: 0,
        typ: 0x08B2,
        value: Bytes::copy_from_slice(&i.to_be_bytes()),
    }];
    b
}

/// pa4 under `caps`: a thief flood up to the envelope cap, its revocation, the honest head,
/// unrevoked keys at the cap, writer-signed `pol` versions.
async fn thief_flood(caps: Caps) {
    let s = setup().await;
    let cap = caps.envelopes_per_policy as u32;
    let root = Device::new(&s.pp, &s.pp.o_root).await;
    let d = &s.d;
    for dev in [&root, d] {
        dev.policy.set_caps(caps);
        dev.take(&[s.pv_wire()]).await;
    }
    let po = oid(&n("/o"), "photos");
    let thief = Pen::new(&s.pp.k1);
    let mut taken = 0;
    for i in 0..cap + 4 {
        let (_, w) = thief
            .pol(&po, vec![], &distinct(body(&[&s.pp.mallory]), i))
            .await;
        match d.admit(&w).await {
            Ok(_) => taken += 1,
            Err(e) => assert!(is(&e, RetryLater, 32), "{e:?}"),
        }
    }
    assert_eq!(taken, cap - 1, "the cap (the honest root is one)");
    // Revoked: K1's envelopes leave the count and become tombstones.
    let ctx = revoking(&s.pp.o_root, 2, &s.pp.k1, &[]);
    d.adopt(ctx);
    assert!(d.policy.policy_heads(&s.p).await.unwrap().contains(&s.pv));
    assert_eq!(
        d.policy.tombstones(&s.pp.k1.digest()),
        (taken as usize).min(caps.tombs_per_key)
    );
    // An honest head and room again.
    let h = s.owner.change(&s.p, body(&[&s.pp.bob])).await;
    d.take(&[s.owner.wire(h.name())]).await;
    assert_eq!(d.policy.policy_heads(&s.p).await.unwrap(), vec![h.clone()]);
    // Unrevoked keys at the cap: RetryLater 32 and no in-force change.
    let k3 = Pen::new(&s.pp.k3);
    let mut refused_at_cap = 0;
    for i in 0..cap + 1 {
        let (_, w) = k3.pol(&po, vec![], &distinct(body(&[&s.pp.bob]), i)).await;
        if let Err(e) = d.admit(&w).await {
            assert!(is(&e, RetryLater, 32), "{e:?}");
            refused_at_cap += 1;
        }
    }
    assert!(refused_at_cap >= 1);
    // Writer-signed pol versions are refused 43 one by one.
    for i in 0..20u64 {
        let w = raw(
            &s.pp.bob.signer(),
            &Raw {
                prefix: s.pv.object_prefix(),
                kind: KIND_POL,
                parents: vec![],
                policy: None,
                digest: s.pp.bob.digest(),
                lane: 0,
                seq: i + 1,
                wprev: None,
                value: body(&[&s.pp.bob]).encode().to_vec(),
            },
        );
        let r = d.admit(&w).await;
        assert!(!matches!(r, Ok(crate::Admitted::Stored(_))), "{r:?}");
    }
}

#[tokio::test]
async fn pa5_in_force_on_its_own_and_a_forged_key() {
    let s = setup().await;
    let d = &s.d;
    let bo = oid(&n("/bob"), "x");
    let (b1, b1w) = s.bob.data(&s.pv, &bo, b"1").await;
    let (b2, b2w) = s.bob.data(&s.pv, &bo, b"2").await;
    let st = stream(&s.pp.bob, &s.p.pid, 0);
    // An intermediate version d never holds: r's only parent.
    let x = s.owner.change(&s.p, body(&[&s.pp.bob, &s.pp.carol])).await;
    let r = s
        .owner
        .change(
            &s.p,
            with_removal(
                body(&[&s.pp.carol]),
                removal("/bob", 1, Some((st, 1, &b1, &b1w))),
            ),
        )
        .await;
    assert!(s.owner.policy.body(&r).await.is_ok());
    let _ = x;
    d.take(&[s.pv_wire(), s.owner.wire(r.name()), b1w, b2w])
        .await;
    assert!(valid(&d.judge(&b1).await));
    refused(&d.judge(&b2).await, AskOwner, 39);
    let heads = d.policy.policy_heads(&s.p).await.unwrap();
    assert!(heads.contains(&r), "in force on its own");
    // A forged version under an unknown O key removing Alice: Unproven, removes nobody.
    let forger = Key::new("/o/KEY/99", 99);
    let w = raw(
        &forger.signer(),
        &Raw {
            prefix: s.pv.object_prefix(),
            kind: KIND_POL,
            parents: vec![r.name().clone()],
            policy: None,
            digest: forger.digest(),
            lane: 0,
            seq: 1,
            wprev: None,
            value: with_removal(body(&[]), removal("/alice", 1, None))
                .encode()
                .to_vec(),
        },
    );
    assert!(matches!(
        d.admit(&w).await.unwrap(),
        crate::Admitted::Pending { .. }
    ));
    assert_eq!(d.policy.policy_heads(&s.p).await.unwrap(), heads);
}

#[tokio::test]
async fn pa6_owner_kinds_never_pass_a_cut_or_exact() {
    let s = setup().await;
    let d = &s.d;
    let laptop = Device::new(&s.pp, &s.pp.k1).await;
    laptop.take(&[s.pv_wire()]).await;
    d.take(&[s.pv_wire()]).await;
    // Mallory's acl-shaped version below her data tip: 43 (not O).
    let mallory = Pen::new(&s.pp.mallory);
    let mo = oid(&n("/mallory"), "m");
    let (_, maw) = mallory.put(&s.pv, &mo, KIND_ACL, vec![], 1, b"a").await;
    let e = d.admit(&maw).await.unwrap_err();
    assert!(is(&e, FixRequest, 43), "{e:?}");
    // Nor does a writer say where a device of O's is: nothing would show what it holds.
    let bo = oid(&n("/bob"), "at");
    let (at, atw) = s
        .bob
        .put(&s.pv, &bo, ndn_object::KIND_ADDRESS, vec![], 1, b"x")
        .await;
    let e = d.admit(&atw).await.unwrap_err();
    assert!(is(&e, FixRequest, 43), "{e:?}");
    assert!(d.objects.store().fetch(at.name()).unwrap().is_none());
    // O's K1 acl version below a K1 data tip reached by the revocation cut's tip.
    let k1 = Pen::new(&s.pp.k1);
    let oo = oid(&n("/o"), "doc");
    let (acl, aclw) = k1.put(&s.pv, &oo, KIND_ACL, vec![], 1, b"acl").await;
    let (tip, tipw) = k1.put(&s.pv, &oo, KIND_DATA_MIN, vec![], 1, b"tip").await;
    d.take(&[aclw, tipw]).await;
    // Its full name, read before A4 reduces the revoked key's acl to a tombstone.
    let f = full(&d.objects, &acl);
    d.mark(&s.pp.k1, 900);
    let _ = (tip, laptop);
    refused(&d.judge(&acl).await, AskOwner, 38);
    // Named in a context revocation's exact list: still out of force.
    d.adopt(revoking(&s.pp.o_root, 2, &s.pp.k1, &[f]));
    refused(&d.judge(&acl).await, AskOwner, 38);
}

#[tokio::test]
async fn pa7_data_puts_do_not_move_authority() {
    let s = setup().await;
    let d = &s.d;
    d.take(&[s.pv_wire()]).await;
    let bo = oid(&n("/bob"), "x");
    let (first, fw) = s.bob.data(&s.pv, &bo, b"0").await;
    d.take(&[fw]).await;
    assert!(valid(&d.judge(&first).await));
    let g = d.policy.authority_generation(&s.p).await;
    let writes = d.records.writes();
    for i in 0..1000u32 {
        let (_, w) = s.bob.data(&s.pv, &bo, &i.to_be_bytes()).await;
        d.take(&[w]).await;
    }
    assert_eq!(d.policy.authority_generation(&s.p).await, g);
    let per = (d.records.writes() - writes) as f64 / 1000.0;
    assert!(per < 8.0, "{per} record writes per data admission");
    let before = d.records.writes();
    assert!(valid(&d.judge(&first).await));
    assert_eq!(d.records.writes(), before, "no other verdict re-judged");
    // A pol admission moves it once.
    let r = s.owner.change(&s.p, body(&[&s.pp.bob, &s.pp.carol])).await;
    d.take(&[s.owner.wire(r.name())]).await;
    let g2 = d.policy.authority_generation(&s.p).await;
    assert!(g2 > g);
    // A revocation of an O key with no pol arrival moves it.
    d.adopt(revoking(&s.pp.o_root, 2, &s.pp.k2, &[]));
    assert!(d.policy.authority_generation(&s.p).await > g2);
}

/// M1: with a key marked anywhere, a data admission moves no other key's revocation
/// generation, so it runs no full authority recompute and re-judges no other verdict.
#[tokio::test]
async fn pa38_a_mark_elsewhere_and_data_admissions() {
    let s = setup().await;
    let d = &s.d;
    d.take(&[s.pv_wire()]).await;
    let bo = oid(&n("/bob"), "x");
    let (first, fw) = s
        .bob
        .put(&s.pv, &bo, KIND_DATA_MIN, Vec::new(), 2, b"other lane")
        .await;
    d.take(&[fw]).await;
    d.mark(&s.pp.mallory, 500);
    assert!(valid(&d.judge(&first).await));
    let bob_fp = d.policy.key_fp(&s.pp.bob.digest());
    let o_fp = d.policy.key_fp(&s.pp.k2.digest());
    let full = d.policy.full_recomputes();
    let calls = d.trust_calls.load(std::sync::atomic::Ordering::SeqCst);
    for i in 0..20u32 {
        let (_, w) = s.bob.data(&s.pv, &bo, &i.to_be_bytes()).await;
        d.take(&[w]).await;
    }
    assert_eq!(d.policy.key_fp(&s.pp.bob.digest()), bob_fp);
    assert_eq!(d.policy.key_fp(&s.pp.k2.digest()), o_fp);
    assert!(valid(&d.judge(&first).await));
    assert_eq!(d.policy.full_recomputes(), full, "no full recompute");
    assert_eq!(
        d.trust_calls.load(std::sync::atomic::Ordering::SeqCst) - calls,
        20,
        "only the admissions' own step 2: the cached verdict stands"
    );
}

/// M3: with many `pol` versions of `p`, a judge with nothing moved visits none of them, a
/// heads read checks `p`'s authority once, and a `pol` admission visits O(parents).
#[tokio::test]
async fn pa39_authority_cost_does_not_grow_with_pol_versions() {
    let s = setup().await;
    let d = &s.d;
    d.take(&[s.pv_wire()]).await;
    for _ in 0..30 {
        let v = s.owner.change(&s.p, body(&[&s.pp.bob])).await;
        d.take(&[s.owner.wire(v.name())]).await;
    }
    let bo = oid(&n("/bob"), "x");
    let mut vs = Vec::new();
    for i in 0..10u8 {
        let (v, w) = s.bob.data(&s.pv, &bo, &[i]).await;
        d.take(&[w]).await;
        vs.push(v);
    }
    assert!(valid(&d.judge(&vs[0]).await));
    let (_, visits) = d.policy.auth_cost();
    assert!(valid(&d.judge(&vs[1]).await));
    assert_eq!(
        d.policy.auth_cost().1,
        visits,
        "a judge visits no pol version"
    );
    let (checks, visits) = d.policy.auth_cost();
    let h = d.policy.heads(&s.p, &bo.pid()).await.unwrap();
    assert_eq!(h.all.len(), 10);
    let (c2, v2) = d.policy.auth_cost();
    assert_eq!(c2 - checks, 1, "one authority check per heads read");
    assert_eq!(v2, visits);
    let v = s.owner.change(&s.p, body(&[&s.pp.bob])).await;
    d.take(&[s.owner.wire(v.name())]).await;
    let _ = d.policy.policy_heads(&s.p).await.unwrap();
    assert!(
        d.policy.auth_cost().1 - v2 < 10,
        "a pol admission visits its parents and children, not every version: {}",
        d.policy.auth_cost().1 - v2
    );
}

#[tokio::test]
async fn pa8_merge_trees_and_heads_that_cannot_merge() {
    let s = setup().await;
    let po = oid(&n("/o"), "photos");
    let k1 = Pen::new(&s.pp.k1);
    let mut heads = Vec::new();
    for i in 0..20usize {
        let b = body(&[
            &s.pp.bob,
            &Key::new(&format!("/w{i:02}/member/d/KEY/1"), 100 + i as u8),
        ]);
        heads.push(k1.pol(&po, vec![s.pv.clone()], &b).await.1);
    }
    let o = &s.owner;
    o.take(&heads).await;
    o.fresh().await;
    let mut steps = 0;
    while o.policy.policy_heads(&s.p).await.unwrap().len() > 1 {
        let (parents, merged) = o.policy.merge_base(&s.p).await.unwrap();
        assert!(parents.len() <= 8 && parents.len() >= 2);
        let m = o.change(&s.p, merged).await;
        assert!(valid(&o.judge(&m).await), "each step meets D3.4");
        o.fresh().await;
        steps += 1;
    }
    assert_eq!(
        steps, 3,
        "20 heads: 8, 8, then the rest with the two merges"
    );
    let members = o.policy.members(&s.p).await.unwrap();
    assert_eq!(members.writers.len(), 21 + 1, "bob, 20 writers and O");
    // Three heads with 200 distinct removals each.
    let q = oid(&n("/o"), "big");
    let (qp, q0) = o.create(&q, body(&[])).await;
    let mut big = Vec::new();
    for h in 0..3usize {
        let mut b = body(&[]);
        for i in 0..200usize {
            b = with_removal(b, removal(&format!("/r{h}x{i:03}"), 1, None));
        }
        big.push(k1.pol(&q, vec![q0.clone()], &b).await.0);
    }
    for v in &big {
        o.carry(&k1.objects, v).await;
    }
    o.fresh().await;
    let (parents, _) = o.policy.merge_base(&qp).await.unwrap();
    assert!(parents.len() <= 1, "no merge over 256 removals");
    let members = o.policy.members(&qp).await.unwrap();
    assert_eq!(members.removed.len(), 600);
    let root = Device::new(&s.pp, &s.pp.o_root).await;
    root.take(&[o.wire(q0.name())]).await;
    for v in &big {
        root.carry(&k1.objects, v).await;
    }
    set_clock(2_000_000);
    root.mark(&s.pp.k1, 1_000_000);
    let claim = root.claim(&qp.pid).await;
    let r = root
        .policy
        .ratify(
            &claim,
            &qp,
            &[(
                s.pp.k1.digest(),
                ndn_security::RecordBound {
                    held_before_ms: Some(1_000_000),
                },
            )],
        )
        .await
        .unwrap();
    assert_eq!(r.checkpoints.len(), 3, "{:?}", r.checkpoints);
    assert_eq!(root.policy.members(&qp).await.unwrap().removed.len(), 600);
}

#[tokio::test]
async fn ps1_removal_sticks_across_ancestor_sibling_and_descendant() {
    let s = setup().await;
    let d = &s.d;
    let bo = oid(&n("/bob"), "x");
    let (b1, b1w) = s.bob.data(&s.pv, &bo, b"1").await;
    let po = oid(&n("/o"), "photos");
    let k2 = Pen::new(&s.pp.k2);
    let st = stream(&s.pp.bob, &s.p.pid, 0);
    let (p2, p2w) = k2
        .pol(
            &po,
            vec![s.pv.clone()],
            &with_removal(body(&[]), removal("/bob", 1, Some((st, 1, &b1, &b1w)))),
        )
        .await;
    let (p2b, p2bw) = k2
        .pol(&po, vec![s.pv.clone()], &body(&[&s.pp.bob, &s.pp.carol]))
        .await;
    let (b2, b2w) = s.bob.data(&p2b, &bo, b"2").await;
    let (b3, b3w) = s.bob.data(&s.pv, &bo, b"3").await;
    d.take(&[s.pv_wire(), p2w, p2bw, b1w, b2w, b3w]).await;
    refused(&d.judge(&b2).await, AskOwner, 39);
    refused(&d.judge(&b3).await, AskOwner, 39);
    assert!(valid(&d.judge(&b1).await));
    let _ = p2;
}

#[tokio::test]
async fn ps2_readmit_by_rid_and_from() {
    let s = setup().await;
    let d = &s.d;
    let bo = oid(&n("/bob"), "x");
    let (b1, b1w) = s.bob.data(&s.pv, &bo, b"1").await;
    let (b2, b2w) = s.bob.data(&s.pv, &bo, b"2").await;
    // A fresh lane of Bob: no FROM; lifted from 1 only if no cut names it.
    let (f1, f1w) = s
        .bob
        .put(&s.pv, &bo, KIND_DATA_MIN, vec![], 2, b"fresh")
        .await;
    let st = stream(&s.pp.bob, &s.p.pid, 0);
    let e1 = removal("/bob", 1, Some((st.clone(), 1, &b1, &b1w)));
    let e2 = removal("/bob", 2, None);
    let mut b = with_removal(with_removal(body(&[]), e1), e2);
    b.readmits = vec![Readmit {
        person: n("/bob"),
        rid: [1; 16],
        from: vec![FromPos {
            key_digest: st.key_digest,
            lane: 0,
            wseq: 2,
        }],
    }];
    let r = s.owner.change(&s.p, b.clone()).await;
    d.take(&[s.pv_wire(), s.owner.wire(r.name()), b1w, b2w, f1w])
        .await;
    refused(&d.judge(&b2).await, AskOwner, 39);
    // Lift the second entry too: b2 (at FROM) and the fresh lane pass.
    b.readmits.push(Readmit {
        person: n("/bob"),
        rid: [2; 16],
        from: vec![],
    });
    b.writers = vec![n("/bob")];
    let r2 = s.owner.change(&s.p, b).await;
    d.take(&[s.owner.wire(r2.name())]).await;
    assert!(valid(&d.judge(&b2).await), "{:?}", d.judge(&b2).await);
    assert!(valid(&d.judge(&f1).await), "a fresh lane no cut names");
    assert!(valid(&d.judge(&b1).await));
}

/// D3.6 at admission (po20): a well-formed `pol` copy at `O`'s Name, continuing `O`'s version,
/// whose KeyLocator names a key outside `O`'s namespace — a writer's, adding a friend — is
/// refused 43 before step 2, every time: it is never parked in the pending set (whose per-`W`
/// quota is `O`'s) as a lagging-context copy, and nothing of it is held.
#[tokio::test]
async fn pa40_a_writers_pol_copy_at_the_owners_name_is_refused_at_admission() {
    let s = setup().await;
    let wire = raw(
        &s.pp.bob.signer(),
        &Raw {
            prefix: super::prefix(&n("/o"), b"pol", &oid(&n("/o"), "photos")),
            kind: KIND_POL,
            parents: vec![s.pv.name().clone()],
            policy: None,
            digest: s.pp.bob.digest(),
            lane: 0,
            seq: 1,
            wprev: None,
            value: body(&[&s.pp.bob, &s.pp.carol]).encode().to_vec(),
        },
    );
    let v = ndn_packet::Data::decode(wire.clone()).unwrap().name;
    s.d.take(&[s.pv_wire()]).await;
    for _ in 0..2 {
        let e = s.d.admit(&wire).await.unwrap_err();
        assert!(is(&e, FixRequest, 43), "{e:?}");
    }
    assert!(s.d.objects.store().copies(&v).unwrap().is_empty());
    assert_eq!(
        s.d.policy.policy_heads(&s.p).await.unwrap(),
        vec![s.pv.clone()]
    );
}

#[tokio::test]
async fn ps3_a_look_alike_policy_changes_nothing() {
    let s = setup().await;
    let d = &s.d;
    let mallory = Pen::new(&s.pp.mallory);
    let po = oid(&n("/o"), "photos");
    let mut b = body(&[&s.pp.bob]);
    b.scope = vec![Name::root()];
    let (mp, mpw) = mallory.pol(&po, vec![], &b).await;
    d.take(&[s.pv_wire(), mpw]).await;
    assert_eq!(
        d.policy.policy_heads(&s.p).await.unwrap(),
        vec![s.pv.clone()]
    );
    assert_eq!(
        d.policy.policy_heads(&PolicyId::of(&mp)).await.unwrap(),
        vec![mp.clone()],
        "Mallory's own policy"
    );
    let (mv, mw) = mallory.data(&mp, &oid(&n("/mallory"), "m"), b"m").await;
    d.take(&[mw]).await;
    assert!(valid(&d.judge(&mv).await), "under her own policy");
    // D3.8: Mallory's versions of `O`'s oid, under her look-alike, never enter `O`'s heads.
    let (bv, bw) = s.bob.data(&s.pv, &po, b"b").await;
    let (mo, mow) = mallory
        .put(&mp, &po, KIND_DATA_MIN, vec![bv.clone()], 1, b"m")
        .await;
    d.take(&[bw, mow]).await;
    assert!(valid(&d.judge(&mo).await), "valid under her own policy");
    assert_eq!(d.policy.heads(&s.p, &po.pid()).await.unwrap().all, vec![bv]);
    assert_eq!(
        d.policy
            .heads(&PolicyId::of(&mp), &po.pid())
            .await
            .unwrap()
            .all,
        vec![mo]
    );
}

#[tokio::test]
async fn ps4_members_across_two_heads() {
    let s = setup().await;
    let d = &s.d;
    let po = oid(&n("/o"), "photos");
    let k2 = Pen::new(&s.pp.k2);
    let (_, a) = k2
        .pol(
            &po,
            vec![s.pv.clone()],
            &with_removal(body(&[&s.pp.carol]), removal("/bob", 1, None)),
        )
        .await;
    let (_, b) = k2
        .pol(&po, vec![s.pv.clone()], &body(&[&s.pp.bob, &s.pp.alice]))
        .await;
    d.take(&[s.pv_wire(), a, b]).await;
    let m = d.policy.members(&s.p).await.unwrap();
    assert_eq!(m.writers, vec![n("/o"), n("/alice"), n("/carol")]);
    assert_eq!(m.removed, vec![n("/bob")]);
}

#[allow(dead_code)]
fn unused(_: &S) -> Option<(VersionName, Bytes)> {
    let _ = by_hand;
    None
}

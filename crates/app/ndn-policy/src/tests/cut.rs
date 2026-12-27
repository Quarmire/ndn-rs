//! pk1–pk5: cuts (C2 passing, C3 walk and budget, C4 `removal_cut`).

use std::sync::Arc;

use bytes::Bytes;
use ndn_object::{KIND_DATA_MIN, VersionName};
use ndn_refusal::NextStep::{AskOwner, FixRequest, RetryLater};

use super::authority::{stream, with_removal};
use super::judge::{by_hand, setup};
use super::world::*;
use super::{is, n};
use crate::{Cut, CutBound, PolicyAlert, Removal, Tip, Verdict};

fn entry(cuts: Vec<Cut>) -> Removal {
    Removal {
        person: n("/bob"),
        rid: [1; 16],
        cuts,
    }
}

pub(crate) fn tip(v: &VersionName, w: u64, wire: &Bytes) -> Tip {
    Tip {
        wseq: w,
        name: v.name().clone(),
        signed_digest: signed_digest(wire),
    }
}

#[tokio::test]
async fn pk1_passing_a_cut() {
    let s = setup().await;
    let d = &s.d;
    let bo = oid(&n("/bob"), "x");
    let mut vs = Vec::new();
    for i in 1..=4u8 {
        vs.push(s.bob.data(&s.pv, &bo, &[i]).await);
    }
    let (l1, l1w) = s
        .bob
        .put(&s.pv, &bo, KIND_DATA_MIN, vec![], 2, b"lane 1")
        .await;
    let st = stream(&s.pp.bob, &s.p.pid, 0);
    let mut bad_tip = tip(&vs[2].0, 3, &vs[2].1);
    bad_tip.signed_digest[0] ^= 1;
    let cut = Cut {
        stream: st,
        runs: vec![(1, 3)],
        tips: vec![bad_tip, tip(&vs[1].0, 2, &vs[1].1)],
    };
    let r = s
        .owner
        .change(&s.p, with_removal(body(&[]), entry(vec![cut])))
        .await;
    d.take(&[s.pv_wire(), s.owner.wire(r.name())]).await;
    for (_, w) in &vs {
        d.take(std::slice::from_ref(w)).await;
    }
    d.take(&[l1w]).await;
    refused(&d.judge(&vs[2].0).await, AskOwner, 39); // tip by Name with other bytes
    assert!(valid(&d.judge(&vs[1].0).await)); // the tip
    assert!(valid(&d.judge(&vs[0].0).await)); // reached by WPREV
    refused(&d.judge(&vs[3].0).await, AskOwner, 39); // outside the runs
    refused(&d.judge(&l1).await, AskOwner, 39); // an unnamed stream
}

#[tokio::test]
async fn pk2_the_walk_its_budget_and_the_chain_index() {
    let s = setup().await;
    let bo = oid(&n("/bob"), "x");
    let mut vs = Vec::new();
    for i in 0..300u32 {
        vs.push(s.bob.data(&s.pv, &bo, &i.to_be_bytes()).await);
    }
    let st = stream(&s.pp.bob, &s.p.pid, 0);
    let last = vs.last().unwrap();
    let cut = Cut {
        stream: st,
        runs: vec![(1, 300)],
        tips: vec![tip(&last.0, 300, &last.1)],
    };
    let r = s
        .owner
        .change(&s.p, with_removal(body(&[]), entry(vec![cut])))
        .await;
    let rw = s.owner.wire(r.name());
    // Fully held: valid in one call, no fetch.
    let d = &s.d;
    d.take(&[s.pv_wire(), rw.clone()]).await;
    for (_, w) in &vs {
        d.take(std::slice::from_ref(w)).await;
    }
    assert!(valid(&d.judge(&vs[0].0).await));
    // One unheld link.
    let e = Device::new(&s.pp, &s.pp.k3).await;
    e.take(&[s.pv_wire(), rw.clone()]).await;
    for (i, (_, w)) in vs.iter().enumerate() {
        if i != 150 {
            e.take(std::slice::from_ref(w)).await;
        }
    }
    assert_eq!(
        unproven(&e.judge(&vs[0].0).await),
        vec![vs[150].0.name().clone()]
    );
    e.take(&[vs[150].1.clone()]).await;
    assert!(valid(&e.judge(&vs[0].0).await));
    // 257 unheld links: the budget.
    let g = Device::new(&s.pp, &s.pp.k3).await;
    g.take(&[s.pv_wire(), rw.clone(), vs[0].1.clone(), last.1.clone()])
        .await;
    let mut asked = 0;
    loop {
        match g.judge(&vs[0].0).await {
            Verdict::Unproven { want, why } if want.is_empty() => {
                assert!(is(&why.unwrap(), RetryLater, 33));
                break;
            }
            Verdict::Unproven { want, .. } => {
                asked += 1;
                let i = vs.iter().position(|(v, _)| v.name() == &want[0]).unwrap();
                assert!(asked <= 300, "no budget");
                g.take(&[vs[i].1.clone()]).await;
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(asked, 256);
    // Stays spent while nothing arrives; a link on its path arriving by another route resets it.
    assert!(unproven(&g.judge(&vs[0].0).await).is_empty());
    let stuck = 299 - 1 - asked;
    g.take(&[vs[stuck].1.clone()]).await;
    assert_eq!(
        unproven(&g.judge(&vs[0].0).await),
        vec![vs[stuck - 1].0.name().clone()]
    );
    for (_, w) in &vs[1..stuck] {
        g.take(std::slice::from_ref(w)).await;
    }
    assert!(valid(&g.judge(&vs[0].0).await));
    // The chain index persists across reopen.
    let objects_ds = Arc::clone(&d.ds);
    let records = Arc::clone(&d.records);
    let (keyring, certs) = (Arc::clone(&d.keyring), Arc::clone(&d.certs));
    drop(s.d);
    let again = Device::with(&s.pp.k3, keyring, certs, objects_ds, records, vec![]).await;
    let steps = again.policy.walk_steps();
    assert!(valid(&again.judge(&vs[0].0).await));
    assert!(
        again.policy.walk_steps() - steps < 50,
        "no walk of 300 envelopes"
    );
}

#[tokio::test]
async fn pk3_removal_cut() {
    let s = setup().await;
    let d = &s.d;
    d.take(&[s.pv_wire()]).await;
    let bo = oid(&n("/bob"), "x");
    let (v1, w1) = s.bob.data(&s.pv, &bo, b"1").await;
    let (v2, w2) = s.bob.data(&s.pv, &bo, b"2").await;
    let (v3, w3) = s.bob.data(&s.pv, &bo, b"3").await;
    let (l1, lw) = s.bob.put(&s.pv, &bo, KIND_DATA_MIN, vec![], 2, b"l").await;
    d.take(&[w1, w2.clone(), w3.clone(), lw.clone()]).await;
    let st0 = stream(&s.pp.bob, &s.p.pid, 0);
    let st1 = stream(&s.pp.bob, &s.p.pid, 1);
    let all = d
        .policy
        .removal_cut(
            &s.p,
            &n("/bob"),
            CutBound {
                held_before_ms: None,
                upto: vec![(st0.clone(), 10), (st1.clone(), 10)],
            },
        )
        .await
        .unwrap();
    assert_eq!(all.cuts.len(), 2, "one tip per held head per stream");
    assert_eq!(all.cuts[0].runs, vec![(1, 3)]);
    assert_eq!(all.cuts[0].tips, vec![tip(&v3, 3, &w3)]);
    // A stream upto does not name keeps nothing; upto 2 keeps 1–2 with tip 2.
    let two = d
        .policy
        .removal_cut(
            &s.p,
            &n("/bob"),
            CutBound {
                held_before_ms: None,
                upto: vec![(st0, 2)],
            },
        )
        .await
        .unwrap();
    assert_eq!(two.cuts.len(), 1);
    assert_eq!(two.cuts[0].runs, vec![(1, 2)]);
    assert_eq!(two.cuts[0].tips, vec![tip(&v2, 2, &w2)]);
    // held_before_ms with no record → 42.
    let e = d
        .policy
        .removal_cut(
            &s.p,
            &n("/bob"),
            CutBound {
                held_before_ms: Some(5_000),
                upto: vec![],
            },
        )
        .await
        .unwrap_err();
    assert!(is(&e, FixRequest, 42), "{e:?}");
    let _ = (v1, l1);
}

#[tokio::test]
async fn pk4_a_wprev_upward_or_across_streams() {
    let s = setup().await;
    let d = &s.d;
    d.take(&[s.pv_wire()]).await;
    let bo = oid(&n("/bob"), "x");
    let (hi, hiw) = by_hand(
        &s.pp.bob,
        &n("/bob"),
        b"obj",
        &bo,
        KIND_DATA_MIN,
        Some(&s.pv),
        9,
        None,
    );
    let (up, upw) = by_hand(
        &s.pp.bob,
        &n("/bob"),
        b"obj",
        &bo,
        KIND_DATA_MIN,
        Some(&s.pv),
        5,
        Some(hi.name().clone()),
    );
    // Lane 0 is taken first, so instance 2 gets lane 1: another stream.
    let _ = s.bob.data(&s.pv, &bo, b"0").await;
    let (l, lw) = s.bob.put(&s.pv, &bo, KIND_DATA_MIN, vec![], 2, b"l").await;
    let (x, xw) = by_hand(
        &s.pp.bob,
        &n("/bob"),
        b"obj",
        &bo,
        KIND_DATA_MIN,
        Some(&s.pv),
        20,
        Some(l.name().clone()),
    );
    d.take(&[hiw, upw, lw, xw]).await;
    refused(&d.judge(&up).await, FixRequest, 39);
    refused(&d.judge(&x).await, FixRequest, 39);
    let alerts = d.policy.take_alerts();
    assert!(
        alerts
            .iter()
            .any(|a| matches!(a, PolicyAlert::BadChain { name } if name == up.name()))
    );
}

#[tokio::test]
async fn pk5_a_cut_over_300_streams_fits_and_names_what_it_drops() {
    let s = setup().await;
    let d = &s.d;
    d.take(&[s.pv_wire()]).await;
    let bo = oid(&n("/bob"), "x");
    let mut upto = Vec::new();
    for i in 0..300u16 {
        let instance = 10 + i;
        let (v, w) = s
            .bob
            .put(
                &s.pv,
                &bo,
                KIND_DATA_MIN,
                vec![],
                instance,
                &i.to_be_bytes(),
            )
            .await;
        d.take(&[w]).await;
        let e = ndn_object::envelope(&d.wire(v.name())).unwrap();
        upto.push((stream(&s.pp.bob, &s.p.pid, e.lane), 1));
    }
    let rc = d
        .policy
        .removal_cut(
            &s.p,
            &n("/bob"),
            CutBound {
                held_before_ms: None,
                upto,
            },
        )
        .await
        .unwrap();
    assert_eq!(rc.cuts.len(), crate::wire::CUTS_MAX);
    assert_eq!(rc.dropped.len(), 300 - crate::wire::CUTS_MAX);
    let kept_low = rc.cuts.iter().map(|c| c.stream.lane).min().unwrap();
    assert!(
        rc.dropped.iter().all(|s| s.lane < kept_low),
        "lowest streams dropped first"
    );
    let b = with_removal(
        body(&[]),
        Removal {
            person: n("/bob"),
            rid: [1; 16],
            cuts: rc.cuts.clone(),
        },
    );
    assert!(b.core_len() <= crate::wire::POLICY_CORE_MAX);
}

/// L5 (C4): a removal cut keeps only the person's valid versions, and a bound with neither
/// `held_before_ms` nor `upto` is refused 42.
#[tokio::test]
async fn pk6_removal_cut_keeps_only_valid_versions() {
    let s = setup().await;
    let d = &s.d;
    d.take(&[s.pv_wire()]).await;
    // Carol is no writer: her held version is refused 37.
    let carol = Pen::new(&s.pp.carol);
    let (c, cw) = carol.data(&s.pv, &oid(&n("/carol"), "c"), b"c").await;
    d.take(&[cw]).await;
    refused(&d.judge(&c).await, AskOwner, 37);
    let none = d
        .policy
        .removal_cut(
            &s.p,
            &n("/carol"),
            CutBound {
                held_before_ms: None,
                upto: vec![(stream(&s.pp.carol, &s.p.pid, 0), 10)],
            },
        )
        .await
        .unwrap();
    assert!(none.cuts.is_empty(), "{none:?}");
    let e = d
        .policy
        .removal_cut(&s.p, &n("/bob"), CutBound::default())
        .await
        .unwrap_err();
    assert!(is(&e, FixRequest, 42), "{e:?}");
}

/// L7 (C3): the held-step bound is per `judge` call, across every cut it walks.
#[tokio::test]
async fn pk7_the_step_bound_is_per_judge() {
    let s = setup().await;
    let d = &s.d;
    let bo = oid(&n("/bob"), "x");
    let mut vs = Vec::new();
    for i in 0..20u8 {
        vs.push(s.bob.data(&s.pv, &bo, &[i]).await);
    }
    let st = stream(&s.pp.bob, &s.p.pid, 0);
    let cut = |w: u64, (v, wire): &(VersionName, Bytes)| Cut {
        stream: st.clone(),
        runs: vec![(1, w)],
        tips: vec![tip(v, w, wire)],
    };
    let mut e2 = entry(vec![cut(19, &vs[18])]);
    e2.rid = [2; 16];
    let b = with_removal(with_removal(body(&[]), entry(vec![cut(20, &vs[19])])), e2);
    let r = s.owner.change(&s.p, b).await;
    d.take(&[s.pv_wire(), s.owner.wire(r.name())]).await;
    for (_, w) in &vs {
        d.take(std::slice::from_ref(w)).await;
    }
    d.policy.set_caps(crate::Caps {
        steps: 25,
        ..crate::Caps::DEFAULT
    });
    let steps = d.policy.walk_steps();
    let v = d.judge(&vs[0].0).await;
    assert!(
        matches!(v, Verdict::Unproven { .. }),
        "two walks of 19 and 18 steps exceed 25: {v:?}"
    );
    assert!(d.policy.walk_steps() - steps <= 26);
}

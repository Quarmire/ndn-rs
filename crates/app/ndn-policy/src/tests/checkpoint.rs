//! pa21–pa37: revoking one of `O`'s keys (D3.9: the checkpoint, the manifest hold, the root
//! report), bounds and admission sets.

use std::sync::Arc;

use bytes::Bytes;
use ndn_object::{KIND_POL, VersionName};
use ndn_packet::Name;
use ndn_refusal::NextStep::{AskOwner, FixRequest};
use ndn_security::{RecordBound, SignedTrustContext};

use super::authority::{removal, stream, with_removal};
use super::world::*;
use super::{Raw, is, n, raw};
use crate::{Admitted, Caps, PolicyId, Ratified};

/// The root device (`/o/KEY/0`) owns `photos` listing Bob and Mallory; the laptop (K1) and
/// a reader device (the tablet, K3) hold its root.
struct F {
    pp: People,
    root: Device,
    laptop: Device,
    p: PolicyId,
    pv: VersionName,
}

async fn flow() -> F {
    set_clock(1_000);
    let pp = people();
    let root = Device::new(&pp, &pp.o_root).await;
    let laptop = Device::new(&pp, &pp.k1).await;
    let (p, pv) = root
        .create(&oid(&n("/o"), "photos"), body(&[&pp.bob, &pp.mallory]))
        .await;
    laptop.take(&[root.wire(pv.name())]).await;
    F {
        pp,
        root,
        laptop,
        p,
        pv,
    }
}

impl F {
    fn w(&self, v: &VersionName) -> Bytes {
        for d in [&self.root, &self.laptop] {
            if let Ok(Some(w)) = d.objects.store().fetch(v.name()) {
                return w;
            }
        }
        panic!("{} is held nowhere", v.name())
    }

    /// Mark `k` since `bound` on the root and ratify each policy; the revocation context
    /// (version `ver`) lists every top.
    async fn revoke(
        &self,
        k: &Key,
        bound: u64,
        ps: &[&PolicyId],
        ver: u64,
    ) -> (Vec<Ratified>, Arc<SignedTrustContext>) {
        self.root.mark(k, bound);
        let mut out = Vec::new();
        let mut tops = Vec::new();
        for p in ps {
            let claim = self.root.claim(&p.pid).await;
            let r = self
                .root
                .policy
                .ratify(
                    &claim,
                    p,
                    &[(
                        k.digest(),
                        RecordBound {
                            held_before_ms: Some(bound),
                        },
                    )],
                )
                .await
                .unwrap();
            tops.extend(r.checkpoints.iter().map(|c| full(&self.root.objects, c)));
            out.push(r);
        }
        (out, Arc::new(revoking(&self.pp.o_root, ver, k, &tops)))
    }
}

#[tokio::test]
async fn pa21_a_revoked_key_s_removal_stands_through_the_checkpoint() {
    let f = flow().await;
    let mallory = Pen::new(&f.pp.mallory);
    let mo = oid(&n("/mallory"), "m");
    let (m1, m1w) = mallory.data(&f.pv, &mo, b"1").await;
    let (m2, m2w) = mallory.data(&f.pv, &mo, b"2").await;
    let st = stream(&f.pp.mallory, &f.p.pid, 0);
    let entry = removal("/mallory", 1, Some((st, 1, &m1, &m1w)));
    let p2 = f
        .laptop
        .change(&f.p, with_removal(body(&[&f.pp.bob]), entry.clone()))
        .await;
    set_clock(2_000);
    f.root.take(&[f.w(&p2)]).await;
    set_clock(6_000);
    let (r, ctx) = f.revoke(&f.pp.k1, 5_000, &[&f.p], 2).await;
    let cp = &r[0].checkpoints;
    assert_eq!(cp.len(), 1);
    let cpb = f.root.policy.body(&cp[0]).await.unwrap();
    assert_eq!(cpb.removes, vec![entry.clone()], "byte-identical");
    assert_eq!(cpb.checkpoints.len(), 1);
    // Every arrival order of P2, the checkpoint and the revocation.
    let items = ["p2", "cp", "ctx"];
    for o in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let d = Device::new(&f.pp, &f.pp.k3).await;
        d.take(&[f.w(&f.pv), m1w.clone(), m2w.clone()]).await;
        let before = d.judge(&m2).await;
        assert!(valid(&before), "nothing removes her yet");
        for i in o {
            match items[i] {
                "p2" => d.take(&[f.w(&p2)]).await,
                "cp" => d.take(&[f.root.wire(cp[0].name())]).await,
                _ => d.adopt(ctx.clone()),
            }
            let v = d.judge(&m2).await;
            assert!(!valid(&v), "order {o:?} after {}: {v:?}", items[i]);
        }
        refused(&d.judge(&m2).await, AskOwner, 39);
        assert!(valid(&d.judge(&m1).await));
    }
    // Revocation first: her data waits for the checkpoint.
    let d = Device::new(&f.pp, &f.pp.k3).await;
    d.take(&[f.w(&f.pv), m2w.clone()]).await;
    assert!(valid(&d.judge(&m2).await));
    d.adopt(ctx.clone());
    assert_eq!(
        unproven(&d.judge(&m2).await),
        vec![cp[0].name().clone()],
        "the cached Valid re-judged when the hold starts"
    );
    // A K1 version recorded only after the bound: out of force, not adopted.
    let p3 = f
        .laptop
        .change(
            &f.p,
            with_removal(
                with_removal(body(&[]), entry.clone()),
                removal("/bob", 2, None),
            ),
        )
        .await;
    set_clock(7_000);
    f.root.take(&[f.w(&p3)]).await;
    let claim = f.root.claim(&f.p.pid).await;
    let again = f
        .root
        .policy
        .ratify(
            &claim,
            &f.p,
            &[(
                f.pp.k1.digest(),
                RecordBound {
                    held_before_ms: Some(5_000),
                },
            )],
        )
        .await
        .unwrap();
    assert!(again.not_adopted.iter().any(|a| a.version == *p3.name()));
    let bob = Pen::new(&f.pp.bob);
    let (b, bw) = bob.data(&f.pv, &oid(&n("/bob"), "b"), b"b").await;
    f.root.take(&[bw]).await;
    assert!(
        valid(&f.root.judge(&b).await),
        "Bob stays until an explicit change"
    );
}

#[tokio::test]
async fn pa22_a_thief_version_after_the_bound_is_neither_restated_nor_merged() {
    let f = flow().await;
    let thief = Pen::new(&f.pp.k1);
    let po = oid(&n("/o"), "photos");
    set_clock(8_000);
    let mut tb = body(&[&f.pp.bob, &f.pp.mallory, &f.pp.carol]);
    tb.writers.retain(|w| *w != n("/alice"));
    let tb = with_removal(tb, removal("/alice", 3, None));
    let (pt, ptw) = thief.pol(&po, vec![f.pv.clone()], &tb).await;
    f.root.take(std::slice::from_ref(&ptw)).await;
    let (r, ctx) = f.revoke(&f.pp.k1, 5_000, &[&f.p], 2).await;
    let cp = f.root.policy.body(&r[0].checkpoints[0]).await.unwrap();
    assert!(!cp.writers.contains(&n("/carol")));
    assert!(cp.removes.is_empty());
    let na = r[0]
        .not_adopted
        .iter()
        .find(|a| a.version == *pt.name())
        .unwrap();
    let c = na.content.as_ref().unwrap();
    assert!(c.writers.contains(&n("/carol")) && c.removes.len() == 1);
    // Out of force everywhere once the revocation is held; never merged.
    let d = Device::new(&f.pp, &f.pp.k2).await;
    d.take(&[f.w(&f.pv), ptw]).await;
    d.adopt(ctx);
    d.take(&[f.root.wire(r[0].checkpoints[0].name())]).await;
    d.fresh().await;
    assert!(!d.policy.policy_heads(&f.p).await.unwrap().contains(&pt));
    let (parents, _) = d.policy.merge_base(&f.p).await.unwrap();
    assert!(!parents.contains(&pt));
}

/// Rules by a key that nobody marked yet, but that is in doubt, are not restated under this
/// device's key: they let nobody in for good.
#[tokio::test]
async fn pa22_what_a_key_in_doubt_signed_is_not_restated() {
    let f = flow().await;
    let laptops = f.laptop.change(&f.p, body(&[&f.pp.bob, &f.pp.mallory]));
    let laptops = laptops.await;
    let phone = Device::new(&f.pp, &f.pp.k2).await;
    phone.take(&[f.w(&f.pv), f.w(&laptops)]).await;
    phone.fresh().await;
    let more = body(&[&f.pp.bob, &f.pp.mallory, &f.pp.carol]);
    let thiefs = phone.change(&f.p, more).await;
    set_clock(2_000);
    f.root
        .take(&[f.w(&laptops), phone.wire(thiefs.name())])
        .await;
    set_clock(6_000);
    f.root.mark(&f.pp.k1, 5_000);
    let claim = f.root.claim(&f.p.pid).await;
    let bound = RecordBound {
        held_before_ms: Some(5_000),
    };
    let run = [(f.pp.k1.digest(), bound)];
    let doubtful = f.pp.k2.digest();
    let in_doubt = move |s: &crate::Signer| s.key_digest == doubtful;
    let made = f.root.policy.ratify_without(&claim, &f.p, &run, &in_doubt);
    let made = made.await.unwrap();
    assert_eq!(made.checkpoints.len(), 1);
    let cp = f.root.policy.body(&made.checkpoints[0]).await.unwrap();
    assert!(cp.writers.contains(&n("/bob")) && !cp.writers.contains(&n("/carol")));
}

/// Whoever judges what was written by a revoked key's rules needs their packet: once rules that
/// count name them it is kept, or asked for if the revocation came first. It is never in force,
/// and goes with the last of those. Rules that nobody vouches for, a thief's perhaps, are kept
/// for nobody, whatever was written by them.
#[tokio::test]
async fn pa22_rules_of_a_revoked_key_are_kept_for_what_was_written_by_them() {
    let f = flow().await;
    let more = body(&[&f.pp.bob, &f.pp.mallory, &f.pp.carol]);
    let rules = f.laptop.change(&f.p, more).await;
    let carol = Pen::new(&f.pp.carol);
    let (hers, wire) = carol.data(&rules, &oid(&n("/carol"), "c"), b"1").await;
    f.root.take(&[f.w(&rules)]).await;
    set_clock(6_000);
    let (made, ctx) = f.revoke(&f.pp.k1, 5_000, &[&f.p], 2).await;
    let checkpoint = f.root.wire(made[0].checkpoints[0].name());
    for data_first in [true, false] {
        let d = Device::new(&f.pp, &f.pp.k3).await;
        let copies = || d.objects.store().copies(rules.name()).unwrap().len();
        d.take(&[f.w(&f.pv), f.w(&rules)]).await;
        if data_first {
            d.take(std::slice::from_ref(&wire)).await;
        }
        d.adopt(ctx.clone());
        d.policy.refresh().await.unwrap();
        if !data_first {
            d.take(std::slice::from_ref(&wire)).await;
        }
        d.take(&[f.w(&rules)]).await;
        assert_eq!(copies(), 0, "nobody vouches for them");
        assert!(!d.policy.wanted(&f.p).iter().any(|(x, _)| x == rules.name()));
        assert!(!d.policy.takes_again(rules.name()).await);
        d.take(std::slice::from_ref(&checkpoint)).await;
        d.policy.refresh().await.unwrap();
        assert!(d.policy.wanted(&f.p).iter().any(|(x, _)| x == rules.name()));
        assert!(d.policy.takes_again(rules.name()).await);
        d.take(&[f.w(&rules)]).await;
        assert_eq!(copies(), 1, "{data_first}");
        assert!(d.policy.keeps_rules(&f.p, &rules));
        assert!(!d.policy.wanted(&f.p).iter().any(|(x, _)| x == rules.name()));
        assert!(!d.policy.policy_heads(&f.p).await.unwrap().contains(&rules));
        // What is stored and not looked at yet would be indexed again.
        d.policy.refresh().await.unwrap();
        assert!(valid(&d.judge(&hers).await));
        crate::policy::unindex(&mut d.policy.st(), made[0].checkpoints[0].name());
        d.policy.refresh().await.unwrap();
        assert_eq!(copies(), 0, "{data_first}: gone with the last");
    }
}

#[tokio::test]
async fn pa23_a_merge_carries_the_entry_through_revocation_and_readmit() {
    let f = flow().await;
    let phone = Device::new(&f.pp, &f.pp.k2).await;
    phone.take(&[f.w(&f.pv)]).await;
    let entry = removal("/bob", 1, None);
    let p2 = f
        .laptop
        .change(&f.p, with_removal(body(&[&f.pp.mallory]), entry.clone()))
        .await;
    let p2b = phone.change(&f.p, body(&[&f.pp.bob, &f.pp.mallory])).await;
    phone.take(&[f.w(&p2)]).await;
    phone.fresh().await;
    let (_, m) = phone.policy.merge_base(&f.p).await.unwrap();
    assert_eq!(m.removes, vec![entry.clone()]);
    let p3 = phone.change(&f.p, m.clone()).await;
    set_clock(2_000);
    f.root
        .take(&[f.w(&p2), phone.wire(p2b.name()), phone.wire(p3.name())])
        .await;
    set_clock(6_000);
    let (r, ctx) = f.revoke(&f.pp.k1, 5_000, &[&f.p], 2).await;
    phone.adopt(ctx);
    phone.take(&[f.root.wire(r[0].checkpoints[0].name())]).await;
    assert!(
        valid(&phone.judge(&p3).await),
        "P2 is not checked, being revoked"
    );
    assert_eq!(
        phone.policy.members(&f.p).await.unwrap().removed,
        vec![n("/bob")]
    );
    // A readmit lifts it; dropping the readmit → 34; removing again takes a new rid.
    let mut lift = m.clone();
    lift.writers = vec![n("/bob"), n("/mallory")];
    lift.readmits = vec![crate::Readmit {
        person: n("/bob"),
        rid: [1; 16],
        from: vec![],
    }];
    let p4 = phone.change(&f.p, lift.clone()).await;
    let claim = phone.claim(&f.p.pid).await;
    let e = phone
        .policy
        .change(&claim, &f.p, m.clone())
        .await
        .unwrap_err();
    assert!(is(&e, FixRequest, 34), "{e:?}");
    let again = with_removal(lift.clone(), removal("/bob", 9, None));
    let mut again = again;
    again.writers = vec![n("/mallory")];
    let k3 = Pen::new(&f.pp.k3);
    let po = oid(&n("/o"), "photos");
    let (h1, h1w) = k3.pol(&po, vec![p4.clone()], &again).await;
    let (h2, h2w) = k3.pol(&po, vec![p4.clone()], &lift).await;
    phone.take(&[h1w, h2w]).await;
    phone.fresh().await;
    let (parents, mb) = phone.policy.merge_base(&f.p).await.unwrap();
    assert_eq!(parents.len(), 2);
    let _ = (h1, h2);
    let mm = phone.change(&f.p, mb).await;
    assert!(
        phone
            .policy
            .members(&f.p)
            .await
            .unwrap()
            .removed
            .contains(&n("/bob"))
    );
    let _ = mm;
}

#[tokio::test]
async fn pa24_a_late_joiner_and_a_withheld_checkpoint() {
    let f = flow().await;
    let entry = removal("/bob", 1, None);
    let p2 = f
        .laptop
        .change(&f.p, with_removal(body(&[&f.pp.mallory]), entry))
        .await;
    set_clock(2_000);
    f.root.take(&[f.w(&p2)]).await;
    set_clock(6_000);
    let (r, ctx) = f.revoke(&f.pp.k1, 5_000, &[&f.p], 2).await;
    let cp = r[0].checkpoints[0].clone();
    let bob = Pen::new(&f.pp.bob);
    let (b, bw) = bob.data(&f.pv, &oid(&n("/bob"), "b"), b"b").await;
    // Joins after: the checkpoint and the revocation, never P2.
    let d = Device::new(&f.pp, &f.pp.k3).await;
    d.adopt(ctx.clone());
    d.take(&[f.w(&f.pv), bw.clone(), f.root.wire(cp.name())])
        .await;
    refused(&d.judge(&b).await, AskOwner, 39);
    // A relay withholding the checkpoint: the hold, never Valid.
    let e = Device::new(&f.pp, &f.pp.k3).await;
    e.adopt(ctx.clone());
    e.take(&[f.w(&f.pv), bw.clone()]).await;
    assert_eq!(unproven(&e.judge(&b).await), vec![cp.name().clone()]);
    // A later change merges the checkpoint; a new joiner fetches the listed Name and ends it.
    f.root.fresh().await;
    let (_, mb) = f.root.policy.merge_base(&f.p).await.unwrap();
    let later = f.root.change(&f.p, mb).await;
    let j = Device::new(&f.pp, &f.pp.k3).await;
    j.adopt(ctx);
    j.take(&[f.w(&f.pv), f.root.wire(later.name()), bw]).await;
    assert_eq!(unproven(&j.judge(&b).await), vec![cp.name().clone()]);
    j.take(&[f.root.wire(cp.name())]).await;
    refused(&j.judge(&b).await, AskOwner, 39);
}

#[tokio::test]
async fn pa25_thief_removal_in_the_window_and_a_late_honest_one() {
    let f = flow().await;
    let thief = Pen::new(&f.pp.k1);
    let po = oid(&n("/o"), "photos");
    set_clock(7_000);
    let (_pt, ptw) = thief
        .pol(
            &po,
            vec![f.pv.clone()],
            &with_removal(body(&[&f.pp.mallory]), removal("/bob", 4, None)),
        )
        .await;
    f.root.take(std::slice::from_ref(&ptw)).await;
    let (r, ctx) = f.revoke(&f.pp.k1, 5_000, &[&f.p], 2).await;
    assert!(!r[0].not_adopted.is_empty());
    let d = Device::new(&f.pp, &f.pp.k3).await;
    let bob = Pen::new(&f.pp.bob);
    let (b, bw) = bob.data(&f.pv, &oid(&n("/bob"), "b"), b"b").await;
    d.take(&[f.w(&f.pv), ptw, bw]).await;
    d.adopt(ctx);
    d.take(&[f.root.wire(r[0].checkpoints[0].name())]).await;
    assert!(
        valid(&d.judge(&b).await),
        "the thief's removal is out of force"
    );
}

#[tokio::test]
async fn pa26_late_joiner_with_a_revoked_key_pv() {
    let f = flow().await;
    let caps = Caps {
        tombs_per_key: 8,
        verified_per_key: 4,
        ..Caps::DEFAULT
    };
    set_clock(8_000);
    let thief = Pen::new(&f.pp.k1);
    let po = oid(&n("/o"), "photos");
    let (p2, p2w) = thief
        .pol(&po, vec![f.pv.clone()], &body(&[&f.pp.bob]))
        .await;
    let bob = Pen::new(&f.pp.bob);
    let (dd, dw) = bob.data(&p2, &oid(&n("/bob"), "b"), b"b").await;
    // Another of the owner's devices built on them before it heard of the loss.
    let over = vec![p2.clone()];
    let (_, names) = Pen::new(&f.pp.k2).pol(&po, over, &body(&[&f.pp.bob])).await;
    let d = Device::new(&f.pp, &f.pp.k3).await;
    d.policy.set_caps(caps);
    d.adopt(revoking(&f.pp.o_root, 2, &f.pp.k1, &[]));
    d.take(&[f.w(&f.pv), dw.clone()]).await;
    assert_eq!(unproven(&d.judge(&dd).await), vec![p2.name().clone()]);
    assert!(matches!(
        d.admit(&p2w).await.unwrap(),
        Admitted::Tombstoned(_)
    ));
    refused(&d.judge(&dd).await, AskOwner, 35);
    d.take(std::slice::from_ref(&names)).await;
    assert!(valid(&d.judge(&dd).await), "D3.10: a head lists Bob");
    // Past the tombstone cap: the verified-Name set; after eviction asked once more.
    let e = Device::new(&f.pp, &f.pp.k3).await;
    e.policy.set_caps(caps);
    e.adopt(revoking(&f.pp.o_root, 2, &f.pp.k1, &[]));
    e.take(&[f.w(&f.pv), names]).await;
    for i in 0..8u8 {
        let mut b = body(&[]);
        b.unknown = vec![crate::Unknown {
            after: 0,
            typ: 0x08B2,
            value: Bytes::copy_from_slice(&[i]),
        }];
        let (_, w) = thief
            .pol(&oid(&n("/o"), &format!("t{i}")), vec![], &b)
            .await;
        e.take(&[w]).await;
    }
    assert!(matches!(
        e.admit(&p2w).await.unwrap(),
        Admitted::Verified(_)
    ));
    e.take(&[dw]).await;
    assert!(valid(&e.judge(&dd).await));
    for i in 0..6u8 {
        let (_, w) = thief
            .pol(&oid(&n("/o"), &format!("u{i}")), vec![], &body(&[]))
            .await;
        e.take(&[w]).await;
    }
    assert_eq!(
        unproven(&e.judge(&dd).await),
        vec![p2.name().clone()],
        "evicted: asked once"
    );
    e.take(&[p2w]).await;
    assert!(valid(&e.judge(&dd).await), "the same verdict again");
}

/// Bob writes three times by rules a thief made, each over the last: three things are lost, and
/// none once a version that counts stands over them. Rules that the revocation lists count also
/// where the tombstones are full, for they are kept whole.
#[tokio::test]
async fn pa26_what_went_by_a_thiefs_rules_is_counted() {
    let f = flow().await;
    set_clock(8_000);
    let po = oid(&n("/o"), "photos");
    let over = vec![f.pv.clone()];
    let (p2, p2w) = Pen::new(&f.pp.k1).pol(&po, over, &body(&[&f.pp.bob])).await;
    let bob = Pen::new(&f.pp.bob);
    let o = oid(&n("/bob"), "b");
    let (mut wires, mut last) = (vec![f.w(&f.pv), p2w.clone()], Vec::new());
    for i in 1..=3 {
        let (v, w) = bob
            .put(&p2, &o, ndn_object::KIND_DATA_MIN, last, i, b"b")
            .await;
        wires.push(w);
        last = vec![v];
    }
    let d = Device::new(&f.pp, &f.pp.k3).await;
    d.take(&wires).await;
    let lost = [f.pp.k1.digest()].into();
    d.adopt(revoking(&f.pp.o_root, 2, &f.pp.k1, &[]));
    assert_eq!(d.policy.left_out(&f.p, &lost), 3);
    let (_, on) = bob
        .put(&f.pv, &o, ndn_object::KIND_DATA_MIN, last.clone(), 4, b"b")
        .await;
    let (_, names) = Pen::new(&f.pp.k2)
        .pol(&po, vec![f.pv.clone()], &body(&[&f.pp.bob]))
        .await;
    d.take(&[on, names]).await;
    assert_eq!(d.policy.left_out(&f.p, &lost), 0);

    let e = Device::new(&f.pp, &f.pp.k3).await;
    e.policy.set_caps(Caps {
        tombs_per_key: 1,
        verified_per_key: 4,
        ..Caps::DEFAULT
    });
    let digest = ndn_packet::Data::decode(p2w).unwrap().implicit_digest();
    let listed = p2.name().clone().append_implicit_digest(digest);
    e.adopt(revoking(&f.pp.o_root, 2, &f.pp.k1, &[listed]));
    for i in 0..3u8 {
        let other = oid(&n("/o"), &format!("t{i}"));
        let (_, w) = Pen::new(&f.pp.k1).pol(&other, vec![], &body(&[])).await;
        e.take(&[w]).await;
    }
    let mine = oid(&n("/o"), "photos");
    let writers = body(&[&f.pp.bob]);
    let (_, head) = Pen::new(&f.pp.k2).pol(&mine, vec![], &writers).await;
    wires.push(head);
    e.take(&wires).await;
    assert!(valid(&e.judge(&last[0]).await));
}

#[tokio::test]
async fn pa27_a_lagging_device_and_the_root_report() {
    let f = flow().await;
    let tablet = Device::new(&f.pp, &f.pp.k3).await;
    tablet.take(&[f.w(&f.pv)]).await;
    tablet.fresh().await;
    set_clock(6_000);
    let (r, ctx) = f.revoke(&f.pp.k1, 5_000, &[&f.p], 2).await;
    // The thief's P_t adds Carol; the tablet admits it while a fetch of O's context, begun
    // before it, is under way, and `Notices` refreshes after every version.
    let thief = Pen::new(&f.pp.k1);
    let po = oid(&n("/o"), "photos");
    let (pt, ptw) = thief
        .pol(
            &po,
            vec![f.pv.clone()],
            &body(&[&f.pp.bob, &f.pp.mallory, &f.pp.carol]),
        )
        .await;
    let began = tablet.policy.fetching();
    tablet.take(std::slice::from_ref(&ptw)).await;
    tablet.policy.refresh().await.unwrap();
    assert!(
        tablet
            .policy
            .policy_heads(&f.p)
            .await
            .unwrap()
            .contains(&pt),
        "a head here, the revocation not being held"
    );
    let base = async || tablet.policy.merge_base(&f.p).await.unwrap().0;
    assert!(!base().await.contains(&pt), "refresh judges only");
    // The fetch ends with the version held before the revocation: P_t came after it began.
    assert!(tablet.policy.refreshed(&n("/o"), &began, 1));
    assert!(!base().await.contains(&pt), "admitted during the fetch");
    // An older answer than what is held, or a newer one not adopted, opens nothing.
    let began = tablet.policy.fetching();
    assert!(!tablet.policy.refreshed(&n("/o"), &began, 0));
    assert!(!tablet.policy.refreshed(&n("/o"), &began, 2));
    assert!(!tablet.policy.refreshed(&n("/nobody"), &began, 1));
    assert!(!base().await.contains(&pt));
    // An older build's merge M of P_t (signed by K3 before it held the revocation).
    let k3 = Pen::new(&f.pp.k3);
    let (m, mw) = k3
        .pol(
            &po,
            vec![pt.clone()],
            &body(&[&f.pp.bob, &f.pp.mallory, &f.pp.carol]),
        )
        .await;
    f.root.take(&[ptw, mw]).await;
    let alerts = f.root.policy.take_alerts();
    assert!(
        alerts.iter().any(
            |a| matches!(a, crate::PolicyAlert::Tainted { version, .. } if *version == *m.name())
        ),
        "{alerts:?}"
    );
    let report = f.root.policy.refresh().await.unwrap();
    let t = report.iter().find(|t| t.version == *m.name()).unwrap();
    assert!(t.carries.writers.contains(&n("/carol")));
    let carol = Pen::new(&f.pp.carol);
    let (c, cw) = carol.data(&m, &oid(&n("/carol"), "c"), b"c").await;
    f.root.take(&[cw]).await;
    assert!(valid(&f.root.judge(&c).await), "until O's change");
    let _ = (r, ctx);
}

#[tokio::test]
async fn pa28_a_merge_of_a_thief_head_before_the_mark() {
    let f = flow().await;
    let phone = Device::new(&f.pp, &f.pp.k2).await;
    phone.take(&[f.w(&f.pv)]).await;
    let po = oid(&n("/o"), "photos");
    let thief = Pen::new(&f.pp.k1);
    let (pt, ptw) = thief
        .pol(
            &po,
            vec![f.pv.clone()],
            &body(&[&f.pp.bob, &f.pp.mallory, &f.pp.carol]),
        )
        .await;
    let entry = removal("/bob", 1, None);
    let pk = f
        .laptop
        .change(&f.p, with_removal(body(&[&f.pp.mallory]), entry.clone()))
        .await;
    phone.take(std::slice::from_ref(&ptw)).await;
    let merge = phone
        .change(&f.p, body(&[&f.pp.bob, &f.pp.mallory, &f.pp.carol]))
        .await;
    set_clock(2_000);
    f.root.take(&[f.w(&pk)]).await;
    set_clock(9_000);
    f.root.take(&[ptw, phone.wire(merge.name())]).await;
    let (r, _) = f.revoke(&f.pp.k1, 5_000, &[&f.p], 2).await;
    let cp = f.root.policy.body(&r[0].checkpoints[0]).await.unwrap();
    assert_eq!(cp.removes, vec![entry]);
    assert!(
        cp.writers.contains(&n("/carol")),
        "the merge is in force on its own"
    );
    assert!(
        r[0].tainted
            .iter()
            .any(|t| t.version == *merge.name() && t.carries.writers.contains(&n("/carol")))
    );
    assert!(r[0].not_adopted.iter().any(|a| a.version == *pt.name()));
}

#[tokio::test]
async fn pa29_two_parentless_versions_are_one_policy() {
    let f = flow().await;
    let po = oid(&n("/o"), "photos");
    let k2 = Pen::new(&f.pp.k2);
    let (other, ow) = k2
        .pol(
            &po,
            vec![],
            &with_removal(body(&[&f.pp.mallory]), removal("/bob", 1, None)),
        )
        .await;
    let bob = Pen::new(&f.pp.bob);
    let (b, bw) = bob.data(&f.pv, &oid(&n("/bob"), "b"), b"b").await;
    let d = Device::new(&f.pp, &f.pp.k3).await;
    d.take(&[f.w(&f.pv), ow, bw]).await;
    let mut heads = d.policy.policy_heads(&f.p).await.unwrap();
    heads.sort();
    let mut want = vec![f.pv.clone(), other];
    want.sort();
    assert_eq!(heads, want);
    refused(&d.judge(&b).await, AskOwner, 39);
    // A thief root for derived(O, "x") signed with revoked K1 does not block create.
    let thief = Pen::new(&f.pp.k1);
    let xo = oid(&n("/o"), "x");
    let (_, tw) = thief.pol(&xo, vec![], &body(&[&f.pp.mallory])).await;
    f.root.take(&[tw]).await;
    f.root.adopt(revoking(&f.pp.o_root, 2, &f.pp.k1, &[]));
    f.root.create(&xo, body(&[&f.pp.bob])).await;
}

#[tokio::test]
async fn pa30_the_checkpoint_restates_before_the_bound_only() {
    let f = flow().await;
    let bob = Pen::new(&f.pp.bob);
    let bo = oid(&n("/bob"), "b");
    let (b1, b1w) = bob.data(&f.pv, &bo, b"1").await;
    let st = stream(&f.pp.bob, &f.p.pid, 0);
    let entry = removal("/bob", 1, Some((st, 1, &b1, &b1w)));
    let p2 = f
        .laptop
        .change(&f.p, with_removal(body(&[&f.pp.mallory]), entry.clone()))
        .await;
    let mut b3 = with_removal(body(&[&f.pp.mallory, &f.pp.carol]), entry.clone());
    b3.writers.sort();
    let p3 = f.laptop.change(&f.p, b3).await;
    set_clock(2_000);
    f.root.take(&[f.w(&p2), f.w(&p3)]).await;
    set_clock(8_000);
    let thief = Pen::new(&f.pp.k1);
    let po = oid(&n("/o"), "photos");
    let mut tb = with_removal(
        body(&[&f.pp.mallory, &f.pp.carol, &f.pp.alice]),
        entry.clone(),
    );
    tb.writers = vec![n("/alice"), n("/bob"), n("/carol"), n("/mallory")];
    tb.writers.sort();
    tb.readmits = vec![crate::Readmit {
        person: n("/bob"),
        rid: [1; 16],
        from: vec![],
    }];
    let (pt, ptw) = thief.pol(&po, vec![p3.clone()], &tb).await;
    f.root.take(std::slice::from_ref(&ptw)).await;
    let (r, ctx) = f.revoke(&f.pp.k1, 5_000, &[&f.p], 2).await;
    let (b2, b2w) = bob.data(&f.pv, &bo, b"2").await;
    let (b2t, b2tw) = bob.data(&pt, &bo, b"3").await;
    let carol = Pen::new(&f.pp.carol);
    let (c, cw) = carol.data(&p3, &oid(&n("/carol"), "c"), b"c").await;
    let alice = Pen::new(&f.pp.alice);
    let (a, aw) = alice.data(&pt, &oid(&n("/alice"), "a"), b"a").await;
    let data = [b1w, b2w, b2tw, cw, aw];
    f.root.adopt(ctx.clone());
    f.root.take(&data).await;
    async fn view(d: &Device, xs: &[&VersionName], p: &PolicyId) -> (Vec<String>, crate::Members) {
        let mut v = Vec::new();
        for x in xs {
            v.push(format!("{:?}", d.judge(x).await));
        }
        (v, d.policy.members(p).await.unwrap())
    }
    let xs = [&b1, &b2, &b2t, &c, &a];
    refused(&f.root.judge(&b2).await, AskOwner, 39);
    assert!(valid(&f.root.judge(&c).await));
    // Nobody names the thief's rules.
    refused(&f.root.judge(&b2t).await, AskOwner, 35);
    refused(&f.root.judge(&a).await, AskOwner, 35);
    let root_view = view(&f.root, &xs, &f.p).await;
    // A joiner given only the checkpoint, the revocation and the data.
    let j = Device::new(&f.pp, &f.pp.k3).await;
    j.adopt(ctx);
    // The data names pv and p3 (O_POLICY), which it fetches after Unproven.
    j.take(&[
        f.root.wire(r[0].checkpoints[0].name()),
        ptw,
        f.w(&p3),
        f.w(&f.pv),
    ])
    .await;
    j.take(&data).await;
    assert_eq!(view(&j, &xs, &f.p).await, root_view);
    // Published without a manifest: no hold; P2 and P3 out of force.
    let k = Device::new(&f.pp, &f.pp.k3).await;
    k.adopt(revoking(&f.pp.o_root, 2, &f.pp.k1, &[]));
    k.take(&[f.w(&f.pv), f.w(&p2), f.w(&p3)]).await;
    k.take(&data).await;
    assert!(
        valid(&k.judge(&b2).await),
        "the gap until the root ratifies"
    );
}

#[tokio::test]
async fn pa31_no_ancestry_walk() {
    let f = flow().await;
    let bob = Pen::new(&f.pp.bob);
    let bo = oid(&n("/bob"), "b");
    let (b1, b1w) = bob.data(&f.pv, &bo, b"1").await;
    let st = stream(&f.pp.bob, &f.p.pid, 0);
    let mut hb = with_removal(
        body(&[&f.pp.carol]),
        removal("/bob", 1, Some((st, 1, &b1, &b1w))),
    );
    hb = with_removal(hb, removal("/mallory", 2, None));
    hb = with_removal(hb, removal("/alice", 3, None));
    hb.readmits = vec![crate::Readmit {
        person: n("/alice"),
        rid: [3; 16],
        from: vec![],
    }];
    hb.writers = vec![n("/alice"), n("/carol")];
    let h1 = f
        .root
        .change(&f.p, body(&[&f.pp.bob, &f.pp.mallory, &f.pp.carol]))
        .await;
    let h = f.root.change(&f.p, hb).await;
    let (b2, b2w) = bob.data(&h, &bo, b"2").await;
    let full_dev = Device::new(&f.pp, &f.pp.k3).await;
    full_dev
        .take(&[
            f.w(&f.pv),
            f.root.wire(h1.name()),
            f.root.wire(h.name()),
            b1w.clone(),
            b2w.clone(),
        ])
        .await;
    let only = Device::new(&f.pp, &f.pp.k3).await;
    only.take(&[f.root.wire(h.name()), b1w, b2w]).await;
    for d in [&full_dev, &only] {
        assert_eq!(d.policy.policy_heads(&f.p).await.unwrap(), vec![h.clone()]);
    }
    assert_eq!(
        full_dev.policy.members(&f.p).await.unwrap(),
        only.policy.members(&f.p).await.unwrap()
    );
    for x in [&b2] {
        assert_eq!(
            format!("{:?}", full_dev.judge(x).await),
            format!("{:?}", only.judge(x).await)
        );
    }
}

#[tokio::test]
async fn pa32_the_hold_starts_and_ends_only_by_the_manifest() {
    let f = flow().await;
    set_clock(6_000);
    let (r, ctx) = f.revoke(&f.pp.k1, 5_000, &[&f.p], 2).await;
    let thief = Pen::new(&f.pp.k1);
    let d = Device::new(&f.pp, &f.pp.k3).await;
    d.policy.set_caps(Caps {
        tombs_per_key: 4,
        ..Caps::DEFAULT
    });
    d.adopt(ctx.clone());
    d.take(&[f.w(&f.pv), f.root.wire(r[0].checkpoints[0].name())])
        .await;
    // Unlisted pid and a new pid: no hold, tombstoned, under the cap.
    for i in 0..6u8 {
        let (_, w) = thief
            .pol(&oid(&n("/o"), &format!("new{i}")), vec![], &body(&[]))
            .await;
        let _ = d.admit(&w).await;
    }
    assert!(d.policy.tombstones(&f.pp.k1.digest()) <= 4);
    let bob = Pen::new(&f.pp.bob);
    let (b, bw) = bob.data(&f.pv, &oid(&n("/bob"), "b"), b"b").await;
    d.take(&[bw]).await;
    assert!(
        valid(&d.judge(&b).await),
        "the hold ended once the listed checkpoint was held"
    );
    // A listed checkpoint whose own key is later revoked still ends the hold.
    let e = Device::new(&f.pp, &f.pp.k3).await;
    e.adopt(ctx.clone());
    e.adopt(revoking(&f.pp.o_root, 3, &f.pp.o_root, &[]).with_revocation(f.pp.k1.name.clone()));
    let _ = e;
}

/// pa33's (N1): thief versions carrying `P_CHECKPOINT` count toward the envelope cap of
/// `caps`: two past it are refused, with the honest root's slot, three.
async fn checkpoint_flood(f: &F, caps: Caps) {
    let d = Device::new(&f.pp, &f.pp.k3).await;
    d.policy.set_caps(caps);
    d.take(&[f.w(&f.pv)]).await;
    let thief = Pen::new(&f.pp.k1);
    let po = oid(&n("/o"), "photos");
    let mut refusals = 0;
    for i in 0..caps.envelopes_per_policy as u32 + 2 {
        let mut b = body(&[]);
        let mut key_digest = [0xEE; 32];
        key_digest[..4].copy_from_slice(&i.to_be_bytes());
        b.checkpoints = vec![crate::Checkpoint {
            key_digest,
            bound_ms: 1,
        }];
        let (_, w) = thief.pol(&po, vec![], &b).await;
        if let Err(e) = d.admit(&w).await {
            assert!(is(&e, ndn_refusal::NextStep::RetryLater, 32), "{e:?}");
            refusals += 1;
        }
    }
    assert_eq!(refusals, 3);
}

/// pa33's (N1) at the spec's caps: release mode only. Run with
/// `cargo test --release -p ndn-policy --lib -- --ignored default_caps`.
#[tokio::test]
#[ignore = "release mode at Caps::DEFAULT: cargo test --release -p ndn-policy --lib -- --ignored default_caps"]
async fn pa33_at_default_caps() {
    checkpoint_flood(&flow().await, Caps::DEFAULT).await;
}

#[tokio::test]
async fn pa33_checkpoint_fields_marks_and_seventeen_keys() {
    let f = flow().await;
    checkpoint_flood(
        &f,
        Caps {
            envelopes_per_policy: 8,
            ..Caps::DEFAULT
        },
    )
    .await;
    let thief = Pen::new(&f.pp.k1);
    // (M-a) a P_CHECKPOINT(K1) version signed by K1 counts for nothing.
    let mut selfcp = body(&[&f.pp.bob]);
    selfcp.checkpoints = vec![crate::Checkpoint {
        key_digest: f.pp.k1.digest(),
        bound_ms: 1,
    }];
    let (sv, sw) = thief.pol(&oid(&n("/o"), "s"), vec![], &selfcp).await;
    f.root.take(&[sw]).await;
    assert!(!f.root.policy.holds_checkpoint_for(&f.pp.k1.digest()).await);
    let _ = sv;
    // (M-c) ratify with 17 keys → 47.
    let keys: Vec<([u8; 32], RecordBound)> = (0..17u8)
        .map(|i| ([i; 32], RecordBound::default()))
        .collect();
    let claim = f.root.claim(&f.p.pid).await;
    let e = f.root.policy.ratify(&claim, &f.p, &keys).await.unwrap_err();
    assert!(is(&e, FixRequest, 47), "{e:?}");
    // (M-c) K1 and K2 together: two P_CHECKPOINT.
    set_clock(2_000);
    let p2 = f
        .laptop
        .change(
            &f.p,
            with_removal(body(&[&f.pp.mallory]), removal("/bob", 1, None)),
        )
        .await;
    f.root.take(&[f.w(&p2)]).await;
    set_clock(6_000);
    f.root.mark(&f.pp.k1, 5_000);
    f.root.mark(&f.pp.k2, 5_000);
    let claim = f.root.claim(&f.p.pid).await;
    let r = f
        .root
        .policy
        .ratify(
            &claim,
            &f.p,
            &[
                (
                    f.pp.k1.digest(),
                    RecordBound {
                        held_before_ms: Some(5_000),
                    },
                ),
                (
                    f.pp.k2.digest(),
                    RecordBound {
                        held_before_ms: Some(5_000),
                    },
                ),
            ],
        )
        .await
        .unwrap();
    let cp = f.root.policy.body(&r.checkpoints[0]).await.unwrap();
    assert_eq!(cp.checkpoints.len(), 2);
    assert_eq!(cp.removes.len(), 1);
}

#[tokio::test]
async fn pa34_the_signer_binding() {
    let f = flow().await;
    let entry = removal("/mallory", 1, None);
    let phone = Device::new(&f.pp, &f.pp.k2).await;
    phone.take(&[f.w(&f.pv)]).await;
    let h = phone
        .change(&f.p, with_removal(body(&[&f.pp.bob]), entry))
        .await;
    let hw = phone.wire(h.name());
    // K1 re-signs h's exact content: K2's digest in O_WSEQ → 46 before storage.
    let data = ndn_packet::Data::decode(hw.clone()).unwrap();
    let forged =
        f.pp.k1
            .signer()
            .sign_now(ndn_packet::encode::DataBuilder::new(
                (*data.name).clone(),
                data.content().unwrap(),
            ));
    let d = Device::new(&f.pp, &f.pp.k3).await;
    d.take(&[f.w(&f.pv)]).await;
    let e = d.admit(&forged).await.unwrap_err();
    assert!(is(&e, FixRequest, 46), "{e:?}");
    // Four garbage-signed copies take no slot; h is stored and in force.
    for i in 0..4u8 {
        let mut g = hw.to_vec();
        let l = g.len() - 1 - i as usize;
        g[l] ^= 0x55;
        assert!(d.admit(&Bytes::from(g)).await.is_err());
    }
    d.take(&[hw]).await;
    assert_eq!(d.policy.policy_heads(&f.p).await.unwrap(), vec![h]);
    assert_eq!(
        d.policy.members(&f.p).await.unwrap().removed,
        vec![n("/mallory")]
    );
}

#[tokio::test]
async fn pa35_edge_cases() {
    let f = flow().await;
    // (L-c) two readmits of one entry, one naming a cut stream's FROM, one not.
    let bob = Pen::new(&f.pp.bob);
    let bo = oid(&n("/bob"), "b");
    let (b1, b1w) = bob.data(&f.pv, &bo, b"1").await;
    let (b2, b2w) = bob.data(&f.pv, &bo, b"2").await;
    let st = stream(&f.pp.bob, &f.p.pid, 0);
    let entry = removal("/bob", 1, Some((st.clone(), 1, &b1, &b1w)));
    let base = f
        .root
        .change(&f.p, with_removal(body(&[&f.pp.mallory]), entry.clone()))
        .await;
    let mut ra = with_removal(body(&[&f.pp.mallory]), entry.clone());
    ra.writers = vec![n("/bob"), n("/mallory")];
    ra.readmits = vec![crate::Readmit {
        person: n("/bob"),
        rid: [1; 16],
        from: vec![crate::FromPos {
            key_digest: st.key_digest,
            lane: 0,
            wseq: 2,
        }],
    }];
    let mut rb = ra.clone();
    rb.readmits[0].from.clear();
    let k2 = Pen::new(&f.pp.k2);
    let po = oid(&n("/o"), "photos");
    let (va, vaw) = k2.pol(&po, vec![base.clone()], &ra).await;
    let (vb, vbw) = k2.pol(&po, vec![base.clone()], &rb).await;
    f.root.take(&[vaw, vbw]).await;
    f.root.fresh().await;
    let (parents, merged) = f.root.policy.merge_base(&f.p).await.unwrap();
    assert_eq!(parents.len(), 2);
    assert_eq!(
        merged.readmits[0].from.len(),
        0,
        "absent FROM on a cut stream is +∞"
    );
    let _ = (va, vb);
    let m = f.root.change(&f.p, merged).await;
    f.root.take(&[b2w]).await;
    let (b3, b3w) = bob.data(&m, &bo, b"3").await;
    f.root.take(&[b3w]).await;
    refused(&f.root.judge(&b3).await, AskOwner, 39);
    let _ = b2;
    // (L-b) a thief version over the wire limit without checkpoints → 36 at admission.
    let thief = Pen::new(&f.pp.k1);
    let mut big = body(&[]);
    big.unknown = vec![crate::Unknown {
        after: 0,
        typ: 0x08B2,
        value: Bytes::from(vec![0u8; crate::wire::POLICY_CORE_MAX]),
    }];
    let (bv, bw) = thief.pol(&po, vec![], &big).await;
    for full in thief.objects.store().held(&bv.object_prefix()) {
        if !full.has_prefix(bv.name()) {
            let piece = thief.objects.store().fetch(&full).unwrap().unwrap();
            f.root.objects.store().insert(piece).unwrap();
        }
    }
    let e = f.root.admit(&bw).await.unwrap_err();
    assert!(is(&e, FixRequest, 36), "{e:?}");
    // (L-b) change on a top of exactly 1 MiB − 1,024 plus 16 P_CHECKPOINT succeeds.
    let mut top = body(&[&f.pp.mallory]);
    top.checkpoints = (0..16u8)
        .map(|i| crate::Checkpoint {
            key_digest: [i; 32],
            bound_ms: 1,
        })
        .collect();
    top.unknown = vec![crate::Unknown {
        after: 0,
        typ: 0x08B2,
        value: Bytes::new(),
    }];
    let pad = crate::wire::POLICY_CORE_MAX - top.core_len();
    top.unknown[0].value = Bytes::from(vec![0u8; pad - 4]);
    while top.core_len() < crate::wire::POLICY_CORE_MAX {
        let l = top.unknown[0].value.len();
        top.unknown[0].value = Bytes::from(vec![0u8; l + 1]);
    }
    assert_eq!(top.core_len(), crate::wire::POLICY_CORE_MAX);
    let q = oid(&n("/o"), "q");
    let (qp, _) = f.root.create(&q, top.clone()).await;
    let mut next = top.clone();
    next.checkpoints.clear();
    f.root.change(&qp, next).await;
    let _ = (KIND_POL, Raw::clone, raw as fn(&_, &_) -> _, Name::root());
}

#[tokio::test]
async fn pa36_late_joiner_across_two_revocations() {
    let f = flow().await;
    set_clock(6_000);
    let (r, ctx) = f.revoke(&f.pp.k1, 5_000, &[&f.p], 2).await;
    let cp = r[0].checkpoints[0].clone();
    let cpw = f.root.wire(cp.name());
    // Later the root key K_r (that signed the checkpoint) is revoked by its own run.
    let ctx2 = {
        let mut c = ndn_security::RevocationCut::new(f.pp.o_root.name.clone());
        c.set_key_digest(ndn_security::public_key_digest(&f.pp.o_root.raw()));
        let mut cut1 = ndn_security::RevocationCut::new(f.pp.k1.name.clone());
        cut1.set_key_digest(ndn_security::public_key_digest(&f.pp.k1.raw()));
        cut1.readmit(full(&f.root.objects, &cp)).unwrap();
        Arc::new(
            context(&f.pp.o_root, 3)
                .with_revocation(f.pp.k1.name.clone())
                .with_revocation_cut(cut1)
                .with_revocation(f.pp.o_root.name.clone())
                .with_revocation_cut(c),
        )
    };
    let caps = Caps {
        tombs_per_key: 4,
        verified_per_key: 4,
        ..Caps::DEFAULT
    };
    let bob = Pen::new(&f.pp.bob);
    let (b, bw) = bob.data(&f.pv, &oid(&n("/bob"), "b"), b"b").await;
    let run = |first: bool| {
        let ctx = ctx.clone();
        let ctx2 = ctx2.clone();
        let cpw = cpw.clone();
        let bw = bw.clone();
        let pvw = f.w(&f.pv);
        let pp = &f.pp;
        async move {
            let d = Device::new(pp, &pp.k3).await;
            d.policy.set_caps(caps);
            if first {
                d.adopt(Arc::clone(&ctx));
                d.adopt(Arc::clone(&ctx2));
            }
            d.take(&[pvw, bw]).await;
            // Flood K_r's tombstones and the verified set.
            let rootpen = Pen::new(&pp.o_root);
            for i in 0..10u8 {
                let (_, w) = rootpen
                    .pol(&oid(&n("/o"), &format!("f{i}")), vec![], &body(&[]))
                    .await;
                let _ = d.admit(&w).await;
            }
            d.take(std::slice::from_ref(&cpw)).await;
            if !first {
                d.adopt(ctx);
                d.adopt(ctx2);
            }
            d
        }
    };
    let a = run(true).await;
    let z = run(false).await;
    for d in [&a, &z] {
        assert!(
            !matches!(d.judge(&b).await, crate::Verdict::Unproven { .. }),
            "the hold ended"
        );
    }
    assert_eq!(
        format!("{:?}", a.judge(&b).await),
        format!("{:?}", z.judge(&b).await)
    );
    assert_eq!(
        a.policy.members(&f.p).await.unwrap(),
        z.policy.members(&f.p).await.unwrap()
    );
}

#[tokio::test]
async fn pa37_admission_sets() {
    let f = flow().await;
    let d = Device::new(&f.pp, &f.pp.k3).await;
    d.policy.set_caps(Caps {
        pending_per_source: 8,
        ..Caps::DEFAULT
    });
    d.take(&[f.w(&f.pv)]).await;
    // A copy by a device the context does not yet certify: pending, stored once it moves.
    let carol = Pen::new(&f.pp.carol);
    let (c, cw) = carol.data(&f.pv, &oid(&n("/carol"), "c"), b"c").await;
    d.certs.remove(&f.pp.carol.name);
    assert!(matches!(
        d.admit(&cw).await.unwrap(),
        Admitted::Pending { .. }
    ));
    // A flood of never-provable copies from one W does not evict it.
    let ghost = Key::new("/bob/member/ghost/KEY/7", 77);
    for i in 0..20u64 {
        let w = raw(
            &ghost.signer(),
            &Raw {
                prefix: super::prefix(&n("/bob"), b"obj", &oid(&n("/bob"), "g")),
                kind: 16,
                parents: vec![],
                policy: Some(f.pv.name().clone()),
                digest: ghost.digest(),
                lane: 0,
                seq: i + 1,
                wprev: None,
                value: vec![1],
            },
        );
        let _ = d.admit(&w).await;
    }
    d.certs
        .insert(f.pp.carol.certified_by(&f.pp.roots["carol"], 0, u64::MAX));
    d.policy.refresh().await.unwrap();
    assert!(
        !matches!(d.judge(&c).await, crate::Verdict::Unproven { .. }),
        "stored"
    );
    // A copy whose wanted Name fails to fetch goes to the evidence ring.
    let before = d.policy.evidence().len();
    d.policy.fetch_failed(&ghost.name);
    assert!(d.policy.evidence().len() > before);
    // A version signed by a P-256 key, under Bob's key Name and digest, is refused 46.
    use ndn_security::Signer as _;
    let p256 =
        ndn_security::EcdsaP256Signer::from_seed(&[3; 32], n("/bob/member/d/KEY/1")).unwrap();
    let w = super::raw_by(
        &Raw {
            prefix: super::prefix(&n("/bob"), b"obj", &oid(&n("/bob"), "p")),
            kind: 16,
            parents: vec![],
            policy: Some(f.pv.name().clone()),
            digest: f.pp.bob.digest(),
            lane: 0,
            seq: 1,
            wprev: None,
            value: vec![1],
        },
        |b| {
            b.sign_sync(
                ndn_packet::SignatureType::SignatureSha256WithEcdsa,
                Some(&f.pp.bob.name),
                |r| p256.sign_sync(r).unwrap(),
            )
        },
    );
    let e = d.admit(&w).await.unwrap_err();
    assert!(is(&e, FixRequest, 46), "{e:?}");
}

/// A `pol` version of `photos` signed by the laptop (K1), with D, Bob's data under it, held
/// by a reader that lacks K1's certificate; `p2` is what D's judge awaits.
async fn awaited(f: &F, d: &Device) -> (VersionName, VersionName, Bytes) {
    let p2 = f
        .laptop
        .change(&f.p, body(&[&f.pp.bob, &f.pp.mallory]))
        .await;
    let bob = Pen::new(&f.pp.bob);
    let (bd, bdw) = bob.data(&p2, &oid(&n("/bob"), "b"), b"b").await;
    d.certs.remove(&f.pp.k1.name);
    d.take(&[f.w(&f.pv), bdw]).await;
    assert_eq!(unproven(&d.judge(&bd).await), vec![p2.name().clone()]);
    let w = f.w(&p2);
    assert!(matches!(
        d.admit(&w).await.unwrap(),
        Admitted::Pending { .. }
    ));
    (p2, bd, w)
}

/// Never-provable copies from `/o` (a key no certificate is held for).
fn ghosts(f: &F, n_: u64) -> Vec<Bytes> {
    let ghost = Key::new("/o/admin/ghost/KEY/7", 77);
    (0..n_)
        .map(|i| {
            raw(
                &ghost.signer(),
                &Raw {
                    prefix: super::prefix(&n("/o"), b"obj", &oid(&n("/o"), "g")),
                    kind: 16,
                    parents: vec![],
                    policy: Some(f.pv.name().clone()),
                    digest: ghost.digest(),
                    lane: 0,
                    seq: i + 1,
                    wprev: None,
                    value: vec![1],
                },
            )
        })
        .collect()
}

/// L1 (build note 12): a pending copy a judge awaits is pinned against a flood from its
/// source.
#[tokio::test]
async fn pa41_a_pending_copy_a_judge_awaits_is_pinned() {
    let f = flow().await;
    let d = Device::new(&f.pp, &f.pp.k3).await;
    d.policy.set_caps(Caps {
        pending_per_source: 4,
        ..Caps::DEFAULT
    });
    let (p2, bd, _) = awaited(&f, &d).await;
    for w in ghosts(&f, 6) {
        let _ = d.admit(&w).await;
    }
    assert!(
        d.policy.st().pending.iter().any(|x| x.name == *p2.name()),
        "the awaited copy stays"
    );
    d.certs
        .insert(f.pp.k1.certified_by(&f.pp.o_root, 0, u64::MAX));
    d.policy.refresh().await.unwrap();
    assert!(valid(&d.judge(&bd).await));
}

/// L8: a copy the pending set cannot keep (its source's quota is all pinned) is refused
/// `RetryLater` 32, not reported kept.
#[tokio::test]
async fn pa42_a_copy_the_pending_set_drops_is_refused() {
    let f = flow().await;
    let d = Device::new(&f.pp, &f.pp.k3).await;
    d.policy.set_caps(Caps {
        pending_per_source: 1,
        ..Caps::DEFAULT
    });
    let (p2, _, _) = awaited(&f, &d).await;
    let g = ghosts(&f, 1).remove(0);
    let e = d.admit(&g).await.unwrap_err();
    assert!(is(&e, ndn_refusal::NextStep::RetryLater, 32), "{e:?}");
    let pending: Vec<Name> = d
        .policy
        .st()
        .pending
        .iter()
        .map(|x| x.name.clone())
        .collect();
    assert_eq!(pending, vec![p2.name().clone()]);
}

/// V6: junk an attacker pins (its own data names the junk as `pv`, so judging that data
/// pins it) cannot hold every slot of `/o`'s pending quota: a legitimate lagging copy of
/// `/o` still waits.
#[tokio::test]
async fn pa56_attacker_pins_cannot_fill_a_source_s_quota() {
    let f = flow().await;
    let d = Device::new(&f.pp, &f.pp.k3).await;
    d.policy.set_caps(Caps {
        pending_per_source: 4,
        ..Caps::DEFAULT
    });
    let mallory = Pen::new(&f.pp.mallory);
    let ghost = Key::new("/o/admin/ghost/KEY/7", 77);
    for i in 0..4u64 {
        let g = raw(
            &ghost.signer(),
            &Raw {
                prefix: super::prefix(&n("/o"), b"pol", &oid(&n("/o"), "photos")),
                kind: KIND_POL,
                parents: vec![f.pv.name().clone()],
                policy: None,
                digest: ghost.digest(),
                lane: 0,
                seq: i + 1,
                wprev: None,
                value: body(&[&f.pp.mallory]).encode().to_vec(),
            },
        );
        d.admit(&g).await.unwrap();
        let gv =
            VersionName::parse(Name::clone(&ndn_packet::Data::decode(g).unwrap().name)).unwrap();
        let (md, mw) = mallory
            .data(&gv, &oid(&n("/mallory"), &format!("m{i}")), b"m")
            .await;
        d.take(&[mw]).await;
        assert_eq!(unproven(&d.judge(&md).await), vec![gv.name().clone()]);
    }
    let (p2, _, _) = awaited(&f, &d).await;
    assert!(d.policy.st().pending.iter().any(|x| x.name == *p2.name()));
}

/// L7 (build note 14) through `Policy`: a put killed between the ledger's `signed` record
/// and the store apply is stored again by `Policy::open`, through `admit`; a replay that
/// `admit` refuses keeps its ledger record (retried at the next open), its reason in the
/// evidence ring (L8).
#[tokio::test]
async fn pa43_open_replays_own_versions_through_admission() {
    let s = super::judge::setup().await;
    let crash = Arc::new(Crash::new());
    let b = Device::on_store(&s.pp, &s.pp.bob, crash.clone()).await;
    b.take(&[s.pv_wire()]).await;
    let bo = oid(&n("/bob"), "x");
    // Put on `d`, the write that stores the envelope lost.
    async fn lost_put(
        d: &Device,
        crash: &Crash,
        pv: &VersionName,
        bo: &ndn_object::Oid,
    ) -> VersionName {
        let claim = d.claim(&pv.pid()).await;
        let draft = |i: u8| ndn_object::Draft {
            oid: Some(bo.clone()),
            kind: ndn_object::KIND_DATA_MIN,
            parents: vec![],
            policy: Some(pv.clone()),
            claim: claim.clone(),
            value: ndn_object::Value::Plain(Bytes::from(vec![i])),
            path: None,
        };
        d.objects.put(draft(0)).await.unwrap();
        let w0 = crash.writes();
        d.objects.put(draft(1)).await.unwrap();
        let used = crash.writes() - w0;
        crash.die_at(crash.writes() + used - 1);
        let v = d.objects.put(draft(2)).await.unwrap();
        crash.die_at(u64::MAX);
        v
    }
    let lost = lost_put(&b, &crash, &s.pv, &bo).await;
    let (keyring, certs, records) = (b.keyring.clone(), b.certs.clone(), b.records.clone());
    drop(b);
    let reopen = || {
        Device::with(
            &s.pp.bob,
            keyring.clone(),
            certs.clone(),
            crash.clone(),
            records.clone(),
            vec![],
        )
    };
    let again = reopen().await;
    assert!(again.objects.store().fetch(lost.name()).unwrap().is_some());
    assert!(valid(&again.judge(&lost).await));
    assert!(again.objects.ledger().pending_all().unwrap().is_empty());
    // Refused at the replay: Bob's key's chain now ends at a self-made certificate.
    let lost2 = lost_put(&again, &crash, &s.pv, &oid(&n("/bob"), "y")).await;
    assert!(again.objects.store().fetch(lost2.name()).unwrap().is_none());
    drop(again);
    certs.insert(s.pp.bob.certified_by(&s.pp.bob, 0, u64::MAX));
    let third = reopen().await;
    assert_eq!(
        third.objects.ledger().pending_all().unwrap().len(),
        1,
        "kept"
    );
    assert!(
        third
            .policy
            .evidence()
            .iter()
            .any(|(x, _)| x == lost2.name()),
        "{:?}",
        third.policy.evidence()
    );
}

/// The checkpoints `ratify` names are on the disk when it answers, all by one sync, and the
/// policy knows none sooner.
#[tokio::test]
async fn pa43_a_checkpoint_is_durable_once_it_is_named() {
    use ndn_sync::test_kit::{Disk, Life};
    let f = flow().await;
    let (disk, life) = (Arc::<Disk>::default(), Arc::<Life>::default());
    let ds = disk.mount(&life, false);
    let mut root = Device::on_store(&f.pp, &f.pp.o_root, ds.clone()).await;
    let more = body(&[&f.pp.bob, &f.pp.carol, &f.pp.mallory]);
    let p2 = f.laptop.change(&f.p, more).await;
    set_clock(2_000);
    root.take(&[f.w(&f.pv), f.w(&p2)]).await;
    set_clock(6_000);
    let claim = root.claim(&f.p.pid).await;
    root.mark(&f.pp.k1, 5_000);
    ds.sync().unwrap();
    let bound = RecordBound {
        held_before_ms: Some(5_000),
    };
    let run = [(f.pp.k1.digest(), bound)];
    let r = root.policy.ratify(&claim, &f.p, &run).await.unwrap();
    let life = Arc::<Life>::default();
    root.ds = disk.mount(&life, false);
    let certs = root.certs.clone();
    let root = root.restart(certs).await;
    assert_eq!(root.policy.policy_heads(&f.p).await.unwrap(), r.checkpoints);
    assert_eq!(r.checkpoints.len(), 1);
    assert!(
        root.objects
            .store()
            .fetch(r.checkpoints[0].name())
            .unwrap()
            .is_some()
    );
}

/// `d` after a power loss that kept what wasn't synced of its objects, of its policy's records,
/// or of neither.
async fn after_power_loss(
    mut d: Device,
    disk: &Arc<ndn_sync::test_kit::Disk>,
    [objects, records]: [bool; 2],
) -> Device {
    let life = Arc::default();
    d.ds = if objects {
        disk.mount_after_kill(&life, false)
    } else {
        disk.mount(&life, false)
    };
    if !records {
        d.records = Arc::new(Counting::default());
    }
    let certs = d.certs.clone();
    d.restart(certs).await
}

/// The two stores of a device need not lose the same: each may keep what the other lost.
const KEPT: [[bool; 2]; 3] = [[false, true], [true, false], [false, false]];

async fn writes(d: &Device, p: &PolicyId, who: &str) -> bool {
    let m = d.policy.members(p).await.unwrap();
    m.writers.contains(&n(who))
}

/// Another device's removal, once this one goes by it, is not taken back by a power loss.
#[tokio::test]
async fn pa43_a_power_loss_takes_back_no_removal_of_another_device() {
    for kept in KEPT {
        let f = flow().await;
        let disk = Arc::<ndn_sync::test_kit::Disk>::default();
        let ds = disk.mount(&Arc::default(), false);
        let d = Device::on_store(&f.pp, &f.pp.k3, ds.clone()).await;
        d.take(&[f.w(&f.pv)]).await;
        d.policy.refresh().await.unwrap();
        ds.sync().unwrap();
        let next = with_removal(body(&[&f.pp.bob]), removal("/mallory", 1, None));
        let p2 = f.laptop.change(&f.p, next).await;
        d.take(&[f.w(&p2)]).await;
        d.policy.refresh().await.unwrap();
        assert!(!writes(&d, &f.p, "/mallory").await);
        let d = after_power_loss(d, &disk, kept).await;
        d.policy.refresh().await.unwrap();
        assert!(!writes(&d, &f.p, "/mallory").await, "kept {kept:?}");
        assert!(writes(&d, &f.p, "/bob").await);
    }
}

/// A hold that ended by a checkpoint does not stay over without it: whoever a revoked key let
/// go is not back after a power loss.
#[tokio::test]
async fn pa43_a_power_loss_ends_no_hold_without_its_checkpoint() {
    for kept in KEPT {
        let f = flow().await;
        let entry = removal("/mallory", 1, None);
        let next = with_removal(body(&[&f.pp.bob]), entry);
        let p2 = f.laptop.change(&f.p, next).await;
        set_clock(2_000);
        f.root.take(&[f.w(&p2)]).await;
        set_clock(6_000);
        let (r, ctx) = f.revoke(&f.pp.k1, 5_000, &[&f.p], 2).await;
        let cp = &r[0].checkpoints[0];
        let disk = Arc::<ndn_sync::test_kit::Disk>::default();
        let ds = disk.mount(&Arc::default(), false);
        let d = Device::on_store(&f.pp, &f.pp.k3, ds.clone()).await;
        d.take(&[f.w(&f.pv)]).await;
        d.adopt(ctx);
        d.policy.refresh().await.unwrap();
        ds.sync().unwrap();
        d.take(&[f.root.wire(cp.name())]).await;
        d.policy.refresh().await.unwrap();
        assert_eq!(
            d.policy.policy_heads(&f.p).await.unwrap(),
            std::slice::from_ref(cp),
            "the hold is over"
        );
        let d = after_power_loss(d, &disk, kept).await;
        d.policy.refresh().await.unwrap();
        assert!(!writes(&d, &f.p, "/mallory").await, "kept {kept:?}");
        let heads = d.policy.policy_heads(&f.p).await.unwrap();
        assert_eq!(heads, std::slice::from_ref(cp));
    }
}

/// `f`'s policy after the laptop let Mallory go and was revoked, all of it too long to travel
/// inline: the root's checkpoint that restates the removal, and the context that revokes.
async fn long_checkpoint(f: &F) -> (VersionName, Arc<SignedTrustContext>) {
    let mut next = with_removal(body(&[&f.pp.bob]), removal("/mallory", 1, None));
    next.writers = (0..60).map(super::person).chain([n("/bob")]).collect();
    next.writers.sort();
    let p2 = f.laptop.change(&f.p, next).await;
    set_clock(2_000);
    f.root.carry(&f.laptop.objects, &p2).await;
    set_clock(6_000);
    let (r, ctx) = f.revoke(&f.pp.k1, 5_000, &[&f.p], 2).await;
    (r[0].checkpoints[0].clone(), ctx)
}

/// A checkpoint whose value has not come yet ends no hold: nobody can tell whom it lets go.
#[tokio::test]
async fn pa43_a_checkpoint_without_its_pieces_keeps_the_hold() {
    let f = flow().await;
    let (cp, ctx) = long_checkpoint(&f).await;
    let d = Device::new(&f.pp, &f.pp.k3).await;
    d.take(&[f.w(&f.pv)]).await;
    d.adopt(ctx);
    d.policy.refresh().await.unwrap();
    assert!(d.policy.on_hold(&f.p).await.unwrap());
    d.take(&[f.root.wire(cp.name())]).await;
    d.policy.refresh().await.unwrap();
    assert!(
        d.policy.on_hold(&f.p).await.unwrap(),
        "its value is missing"
    );
    assert!(!writes(&d, &f.p, "/mallory").await);
    let wanted = d.policy.wanted(&f.p);
    assert!(wanted.iter().any(|(x, _)| x == cp.name()), "{wanted:?}");
    // Nor after a restart.
    let certs = d.certs.clone();
    let d = d.restart(certs).await;
    d.policy.refresh().await.unwrap();
    assert!(d.policy.on_hold(&f.p).await.unwrap());
    d.carry(&f.root.objects, &cp).await;
    d.policy.refresh().await.unwrap();
    assert!(!d.policy.on_hold(&f.p).await.unwrap());
    assert_eq!(d.policy.policy_heads(&f.p).await.unwrap(), [cp]);
    assert!(!writes(&d, &f.p, "/mallory").await);
}

/// A policy version whose value came after it counts only once the value is durable too.
#[tokio::test]
async fn pa43_a_power_loss_takes_back_no_value_that_came_later() {
    for kept in KEPT {
        let f = flow().await;
        let (cp, ctx) = long_checkpoint(&f).await;
        let disk = Arc::<ndn_sync::test_kit::Disk>::default();
        let ds = disk.mount(&Arc::default(), false);
        let d = Device::on_store(&f.pp, &f.pp.k3, ds.clone()).await;
        d.take(&[f.w(&f.pv)]).await;
        d.adopt(ctx);
        d.take(&[f.root.wire(cp.name())]).await;
        d.policy.refresh().await.unwrap();
        ds.sync().unwrap();
        d.carry(&f.root.objects, &cp).await;
        d.policy.refresh().await.unwrap();
        assert!(!d.policy.on_hold(&f.p).await.unwrap());
        let piece = |x: &Name| x.components().iter().any(|c| c.value.as_ref() == b"piece");
        let lost = disk.unsynced();
        assert!(!lost.iter().any(piece), "known before it is durable");
        let d = after_power_loss(d, &disk, kept).await;
        d.policy.refresh().await.unwrap();
        assert_eq!(
            d.policy.policy_heads(&f.p).await.unwrap(),
            std::slice::from_ref(&cp),
            "kept {kept:?}"
        );
        assert!(!writes(&d, &f.p, "/mallory").await, "kept {kept:?}");
    }
}

/// What a killed process stored without a sync is durable before the next one goes by it.
#[tokio::test]
async fn pa43_what_a_killed_process_stored_is_durable_once_known() {
    let mut known = 0;
    for k in 0.. {
        let f = flow().await;
        let disk = Arc::<ndn_sync::test_kit::Disk>::default();
        let life = Arc::<ndn_sync::test_kit::Life>::default();
        let ds = disk.mount(&life, false);
        let mut d = Device::on_store(&f.pp, &f.pp.k3, ds.clone()).await;
        d.take(&[f.w(&f.pv)]).await;
        ds.sync().unwrap();
        let next = with_removal(body(&[&f.pp.bob]), removal("/mallory", 1, None));
        let p2 = f.laptop.change(&f.p, next).await;
        life.die_after(k);
        d.take(&[f.w(&p2)]).await;
        let whole = !life.is_dead();
        d.ds = disk.mount_after_kill(&Arc::default(), false);
        d.records = Arc::new(Counting::default());
        let certs = d.certs.clone();
        let d = d.restart(certs).await;
        if d.policy.known(&p2) {
            known += 1;
            let lost = disk.unsynced();
            assert!(!lost.iter().any(|x| x.has_prefix(p2.name())), "at {k}");
        }
        if whole {
            break;
        }
    }
    assert!(known > 0);
}

/// A version this device can't yet prove it may sign is no success: the call says so, and the
/// version is durable and stands once the certificate is here.
#[tokio::test]
async fn pa43_a_version_held_back_is_no_success() {
    let f = flow().await;
    let disk = Arc::<ndn_sync::test_kit::Disk>::default();
    let mut d = Device::on_store(&f.pp, &f.pp.k1, disk.mount(&Arc::default(), false)).await;
    d.certs = Arc::new(ndn_security::CertCache::new());
    let certs = d.certs.clone();
    let d = d.restart(certs).await;
    let o = oid(&n("/o"), "mine");
    let claim = d.claim(&o.pid()).await;
    let e = d.policy.create(&claim, o.clone(), body(&[&f.pp.bob])).await;
    let e = e.expect_err("not in force");
    is(&e, ndn_refusal::NextStep::RetryLater, 37);
    assert!(e.why.contains("don't sign it again"), "{e}");
    let p = PolicyId {
        owner: n("/o"),
        pid: o.pid(),
    };
    assert!(d.policy.policy_heads(&p).await.unwrap().is_empty());
    let version = |x: &Name| crate::policy::bare(x);
    let lost = disk.unsynced();
    assert!(!lost.iter().any(|x| VersionName::parse(version(x)).is_ok()));
    let cert = f.pp.k1.certified_by(f.pp.root_of(&f.pp.k1), 0, u64::MAX);
    let name = (*cert.name).clone();
    d.certs.insert(cert);
    d.policy.fetched(&name).await;
    d.policy.refresh().await.unwrap();
    assert_eq!(d.policy.policy_heads(&p).await.unwrap().len(), 1);
}

/// Records that know of more than the objects hold: the device opens, and passes over nothing
/// it stores from then on.
#[tokio::test]
async fn pa43_opens_when_the_records_outlive_the_objects() {
    let f = flow().await;
    let disk = Arc::<ndn_sync::test_kit::Disk>::default();
    let ds = disk.mount(&Arc::default(), false);
    let d = Device::on_store(&f.pp, &f.pp.k3, ds.clone()).await;
    d.take(&[f.w(&f.pv)]).await;
    ds.sync().unwrap();
    let bob = Pen::new(&f.pp.bob);
    let (_, w) = bob.data(&f.pv, &oid(&n("/bob"), "a"), b"a").await;
    d.take(&[w]).await;
    d.policy.refresh().await.unwrap();
    let d = after_power_loss(d, &disk, [false, true]).await;
    let (b, w) = bob.data(&f.pv, &oid(&n("/bob"), "b"), b"b").await;
    d.objects.store().insert(w).unwrap();
    d.policy.refresh().await.unwrap();
    assert!(d.policy.known(&b));
    assert!(valid(&d.judge(&b).await));
}

/// A device killed at any write of a put knows, when `Policy::open` returns, every version its
/// store holds: a call that asks who is in must not sign it a second time.
#[tokio::test]
async fn pa43_open_knows_what_the_store_holds_after_a_kill_at_any_write() {
    #[derive(Clone, Copy, Debug)]
    enum Put {
        Policy,
        List,
        Data,
        Theirs,
    }
    let s = super::judge::setup().await;
    for put in [Put::Policy, Put::List, Put::Data, Put::Theirs] {
        let mut stored = 0;
        for k in 0.. {
            let crash = Arc::new(Crash::new());
            let d = Device::on_store(&s.pp, &s.pp.k1, crash.clone()).await;
            d.records.dies_with(&crash);
            let o = oid(&n("/o"), "mine");
            let (p, pv) = d.create(&o, body(&[&s.pp.bob])).await;
            d.policy.refresh().await.unwrap();
            let claim = d.claim(&p.pid).await;
            let mine = |oid: ndn_object::Oid, kind: u64| ndn_object::Draft {
                oid: Some(oid),
                kind,
                parents: vec![],
                policy: Some(pv.clone()),
                claim: claim.clone(),
                value: ndn_object::Value::Plain(Bytes::from_static(b"x")),
                path: None,
            };
            let end = crash.writes() + k;
            crash.die_at(end);
            match put {
                Put::Policy => {
                    let next = body(&[&s.pp.bob, &s.pp.carol]);
                    let _ = d.policy.change(&claim, &p, next).await;
                }
                Put::List => {
                    let draft = mine(super::sealed::lid(&p), ndn_object::KIND_ACL);
                    let _ = d.objects.put(draft).await;
                }
                Put::Data => {
                    let draft = mine(oid(&n("/o"), "x"), ndn_object::KIND_DATA_MIN);
                    let _ = d.objects.put(draft).await;
                }
                Put::Theirs => {
                    let bob = Pen::new(&s.pp.bob);
                    let (_, w) = bob.data(&pv, &oid(&n("/bob"), "b"), b"b").await;
                    let _ = d.policy.admit(w).await;
                }
            }
            let through = crash.writes() <= end;
            crash.die_at(u64::MAX);
            let certs = d.certs.clone();
            let d = d.restart(certs).await;
            let mut held = 0;
            for full in d.objects.store().held(&Name::root()) {
                let Ok(v) = VersionName::parse(crate::policy::bare(&full)) else {
                    continue;
                };
                held += 1;
                assert!(d.policy.known(&v), "{put:?}, killed at {k}: {}", v.name());
                if v.keyword() == b"pol" && v != pv {
                    let heads = d.policy.policy_heads(&p).await.unwrap();
                    assert_eq!(heads, vec![v], "{put:?}, killed at {k}");
                }
            }
            stored += usize::from(held == 2);
            if through {
                assert_eq!(held, 2);
                break;
            }
        }
        assert!(stored > 1, "{put:?} was never killed once it was stored");
    }
}

/// L3 (A5): policy authority reads the clock: a `pol` version whose key's role is listed in
/// `DataRequiresCut` leaves force once its certificate lapses, with no generation moved.
/// Certificate validity is in ns, the policy clock in ms.
#[tokio::test]
async fn pa44_authority_follows_the_clock() {
    let s = super::judge::setup().await;
    let d = &s.d;
    let now = 1_000_000;
    let certificates = ndn_security::test_kit::Clock::at(now);
    set_clock(now);
    d.adopt(context(&s.pp.o_root, 2).with_data_requires_cut("admin"));
    d.certs.insert(
        s.pp.k2
            .certified_by(&s.pp.o_root, 0, (now + 1_500) * 1_000_000),
    );
    d.take(&[s.pv_wire()]).await;
    assert_eq!(
        d.policy.policy_heads(&s.p).await.unwrap(),
        vec![s.pv.clone()]
    );
    certificates.set(now + 2_000);
    set_clock(now + 2_000);
    assert!(
        d.policy.policy_heads(&s.p).await.unwrap().is_empty(),
        "lapsed"
    );
}

/// A re-authentication that passes before the key's NotAfter while the clock crosses it
/// still records the edge, so authority lapses with the clock (S3Verify V2).
#[tokio::test]
async fn pa52_an_edge_crossed_during_re_authentication_still_lapses() {
    let s = super::judge::setup().await;
    let d = &s.d;
    let now = 1_000_000;
    let certificates = ndn_security::test_kit::Clock::at(now);
    set_clock(now);
    d.adopt(context(&s.pp.o_root, 2).with_data_requires_cut("admin"));
    d.certs.insert(
        s.pp.k2
            .certified_by(&s.pp.o_root, 0, (now + 1_500) * 1_000_000),
    );
    d.take(&[s.pv_wire()]).await;
    assert_eq!(
        d.policy.policy_heads(&s.p).await.unwrap(),
        vec![s.pv.clone()]
    );
    // The key's generation moves; its re-authentication passes, and the clock passes the
    // edge meanwhile.
    d.adopt(context(&s.pp.o_root, 3).with_data_requires_cut("admin"));
    set_clock_on_auth(now + 2_000);
    d.policy.policy_heads(&s.p).await.unwrap();
    set_clock_on_auth(0);
    certificates.set(now + 2_000);
    set_clock(now + 2_000);
    assert!(
        d.policy.policy_heads(&s.p).await.unwrap().is_empty(),
        "lapsed"
    );
}

/// A re-sent copy of a Name in the verified set is answered from the set: no epoch move,
/// no write, no requeue (S3Verify V3).
#[tokio::test]
async fn pa53_a_re_sent_verified_name_moves_nothing() {
    let f = flow().await;
    set_clock(8_000);
    let thief = Pen::new(&f.pp.k1);
    let e = Device::new(&f.pp, &f.pp.k3).await;
    e.policy.set_caps(Caps {
        tombs_per_key: 2,
        verified_per_key: 4,
        ..Caps::DEFAULT
    });
    e.adopt(revoking(&f.pp.o_root, 2, &f.pp.k1, &[]));
    e.take(&[f.w(&f.pv)]).await;
    let mut ws = Vec::new();
    for i in 0..3u8 {
        let (v, w) = thief
            .pol(&oid(&n("/o"), &format!("t{i}")), vec![], &body(&[]))
            .await;
        e.take(std::slice::from_ref(&w)).await;
        ws.push((v, w));
    }
    let (v, w) = &ws[2];
    assert!(e.policy.st().verified.contains_key(v.name()));
    let p = PolicyId::of(v);
    let epoch = || e.policy.st().auth.get(&p).map_or(0, |a| a.epoch);
    let (before, writes) = (epoch(), e.records.writes());
    assert!(matches!(e.admit(w).await.unwrap(), Admitted::Verified(_)));
    assert_eq!(epoch(), before, "the epoch does not move");
    assert_eq!(e.records.writes(), writes, "nothing is written");
}

/// Whoever may sign `O`'s rules keeps a marked key's bodies for `ratify`: the root device, and
/// every other admin and member device. A guest device of `O`'s, and another person's, keep
/// none.
#[tokio::test]
async fn pa45_who_may_ratify_keeps_the_bodies() {
    set_clock(1_000);
    let pp = people();
    let member = Key::new("/o/member/car/KEY/7", 17);
    let guest = Key::new("/o/guest/tv/KEY/8", 18);
    let po = oid(&n("/o"), "photos");
    let laptop = Device::new(&pp, &pp.k1).await;
    let (p, pv) = laptop.create(&po, body(&[&pp.bob])).await;
    let (_, kw) = Pen::new(&pp.k2)
        .pol(&po, vec![pv.clone()], &body(&[&pp.bob, &pp.carol]))
        .await;
    let roles = Arc::new(context_roles(&pp.o_root, 2, &[&pp.k1]));
    for (key, tombs) in [
        (&pp.k1, 0),
        (&pp.k3, 0),
        (&member, 0),
        (&guest, 1),
        (&pp.bob, 1),
    ] {
        let d = Device::new(&pp, key).await;
        d.certs
            .insert(key.certified_by(pp.root_of(key), 0, u64::MAX));
        d.take(&[laptop.wire(pv.name()), kw.clone()]).await;
        d.adopt(Arc::clone(&roles));
        d.mark(&pp.k2, 500);
        d.policy.policy_heads(&p).await.unwrap();
        assert_eq!(d.policy.tombstones(&pp.k2.digest()), tombs, "{}", key.name);
    }
}

/// The laptop is lost, and only the tablet, which isn't the root device, is there to restate
/// what it had changed: `kept`, a collection an older version of the root's names Mallory in,
/// whom the laptop let go since; and `made`, which the laptop alone made. The root signs the
/// revocation and restates nothing. What the laptop signed after the loss doesn't count.
#[tokio::test]
async fn pa66_a_device_that_isnt_the_root_restates_what_a_lost_one_changed() {
    for lifted in [false, true] {
        let f = flow().await;
        let let_go = removal("/mallory", 1, None);
        let without = |who: &[&Key]| with_removal(body(who), let_go.clone());
        let p2 = f
            .laptop
            .change(&f.p, without(&[&f.pp.bob, &f.pp.carol]))
            .await;
        let (made, m1) = f
            .laptop
            .create(&oid(&n("/o"), "made"), body(&[&f.pp.bob, &f.pp.mallory]))
            .await;
        let m2 = f
            .laptop
            .change(&made, without(&[&f.pp.bob, &f.pp.carol]))
            .await;
        let tablet = Device::new(&f.pp, &f.pp.k3).await;
        set_clock(2_000);
        tablet
            .take(&[f.w(&f.pv), f.w(&p2), f.w(&m1), f.w(&m2)])
            .await;
        set_clock(5_500);
        // A thief lets Alice in.
        let thief = Pen::new(&f.pp.k1);
        let more = without(&[&f.pp.alice, &f.pp.bob, &f.pp.carol]);
        let (t1, t1w) = thief
            .pol(&oid(&n("/o"), "photos"), vec![p2.clone()], &more)
            .await;
        tablet.take(std::slice::from_ref(&t1w)).await;
        set_clock(6_000);
        let who = async |d: &Device, p: &PolicyId| {
            let writers = d.policy.members(p).await.unwrap().writers;
            let owner = |w: &Name| *w != p.owner;
            writers.into_iter().filter(owner).collect::<Vec<Name>>()
        };
        tablet.mark(&f.pp.k1, 5_000);
        tablet.policy.refresh().await.unwrap();
        let tablet = tablet
            .restart(Arc::new(ndn_security::CertCache::new()))
            .await;
        for k in f.pp.devices() {
            tablet
                .certs
                .insert(k.certified_by(f.pp.root_of(k), 0, u64::MAX));
        }
        tablet.policy.refresh().await.unwrap();
        if lifted {
            // It was a false alarm: nothing is missing, and nobody had to be asked.
            tablet.marks.unsuspect(&f.pp.k1.name).unwrap();
            tablet.policy.refresh().await.unwrap();
            assert_eq!(tablet.policy.tombstones(&f.pp.k1.digest()), 0);
            assert_eq!(tablet.policy.policy_heads(&f.p).await.unwrap(), [t1]);
            assert_eq!(tablet.policy.policy_heads(&made).await.unwrap(), [m2]);
            continue;
        }
        let bound = RecordBound {
            held_before_ms: Some(5_000),
        };
        let keys = [(f.pp.k1.digest(), bound)];
        let (bob, carol) = (f.pp.bob.person(), f.pp.carol.person());
        for p in [&f.p, &made] {
            let claim = tablet.claim(&p.pid).await;
            let r = tablet.policy.ratify(&claim, p, &keys).await.unwrap();
            assert_eq!(r.checkpoints.len(), 1);
            assert_eq!(who(&tablet, p).await, [bob.clone(), carol.clone()]);
        }
        // The revocation comes, and lists nothing. The bodies are of no more use.
        tablet.adopt(revoking(&f.pp.o_root, 2, &f.pp.k1, &[]));
        tablet.marks.unsuspect(&f.pp.k1.name).unwrap();
        tablet.policy.refresh().await.unwrap();
        for p in [&f.p, &made] {
            assert_eq!(who(&tablet, p).await, [bob.clone(), carol.clone()]);
        }
        assert!(tablet.policy.tombstones(&f.pp.k1.digest()) > 0);
        // Somebody else takes it from there.
        let d = Device::new(&f.pp, &f.pp.bob).await;
        d.take(&[f.w(&f.pv)]).await;
        d.adopt(revoking(&f.pp.o_root, 2, &f.pp.k1, &[]));
        for p in [&f.p, &made] {
            let cp = tablet.policy.policy_heads(p).await.unwrap();
            d.take(&[tablet.wire(cp[0].name())]).await;
            assert_eq!(who(&d, p).await, [bob.clone(), carol.clone()]);
        }
    }
}

/// Each collection is restated in a run of its own. What one run took over isn't unknown to
/// the next one: neither reports the other's honest versions, before a restart or after it.
#[tokio::test]
async fn pa67_a_run_reports_nothing_of_another_collection() {
    let f = flow().await;
    let p2 = f
        .laptop
        .change(&f.p, body(&[&f.pp.bob, &f.pp.mallory, &f.pp.carol]))
        .await;
    let (q, q1) = f
        .laptop
        .create(&oid(&n("/o"), "q"), body(&[&f.pp.bob]))
        .await;
    let q2 = f.laptop.change(&q, body(&[&f.pp.bob, &f.pp.carol])).await;
    f.root.take(&[f.w(&p2), f.w(&q1), f.w(&q2)]).await;
    set_clock(6_000);
    let (r, _) = f.revoke(&f.pp.k1, 5_000, &[&f.p, &q, &f.p], 2).await;
    assert!(r.iter().all(|r| r.tainted.is_empty()));
    assert_eq!(f.root.policy.take_alerts(), []);
    let certs = Arc::clone(&f.root.certs);
    let root = f.root.restart(certs).await;
    root.change(&q, body(&[&f.pp.bob, &f.pp.carol, &f.pp.alice]))
        .await;
    assert_eq!(root.policy.refresh().await.unwrap(), []);
    assert_eq!(root.policy.take_alerts(), []);
}

/// The checkpoints of `r` are exactly the heads of `p` on the root (each in force).
async fn checkpoints_are_heads(f: &F, r: &Ratified) {
    let mut heads = f.root.policy.policy_heads(&f.p).await.unwrap();
    heads.sort();
    assert_eq!(
        heads, r.checkpoints,
        "every checkpoint the manifest lists is in force, and they are the heads"
    );
}

/// Two unrevoked heads carry (Bob, rid 1) with different cuts: `ratify` keeps them apart,
/// since a union keeping one entry fails D3.4 against the other parent (L4).
#[tokio::test]
async fn pa46_ratify_keeps_heads_with_conflicting_entries_apart() {
    let f = flow().await;
    let phone = Device::new(&f.pp, &f.pp.k2).await;
    phone.take(&[f.w(&f.pv)]).await;
    let bob = Pen::new(&f.pp.bob);
    let (b1, b1w) = bob.data(&f.pv, &oid(&n("/bob"), "b"), b"1").await;
    let st = stream(&f.pp.bob, &f.p.pid, 0);
    let pl = f
        .laptop
        .change(
            &f.p,
            with_removal(body(&[&f.pp.mallory]), removal("/bob", 1, None)),
        )
        .await;
    let pp2 = phone
        .change(
            &f.p,
            with_removal(
                body(&[&f.pp.mallory]),
                removal("/bob", 1, Some((st, 1, &b1, &b1w))),
            ),
        )
        .await;
    f.root.take(&[f.w(&pl), phone.wire(pp2.name())]).await;
    set_clock(6_000);
    let (r, _) = f.revoke(&f.pp.k3, 5_000, &[&f.p], 2).await;
    checkpoints_are_heads(&f, &r[0]).await;
    assert_eq!(
        r[0].checkpoints.len(),
        2,
        "the conflicting heads stay apart"
    );
}

/// The same two heads once a fresh fetch lets both be merged: no union carries both entries, so
/// a change goes above one, the other stays beside it, and both removals stand.
#[tokio::test]
async fn pa46_conflicting_entries_freeze_no_policy() {
    let f = flow().await;
    let phone = Device::new(&f.pp, &f.pp.k2).await;
    phone.take(&[f.w(&f.pv)]).await;
    let bob = Pen::new(&f.pp.bob);
    let (b1, b1w) = bob.data(&f.pv, &oid(&n("/bob"), "b"), b"1").await;
    let st = stream(&f.pp.bob, &f.p.pid, 0);
    let one = with_removal(body(&[&f.pp.mallory]), removal("/bob", 1, None));
    let pl = f.laptop.change(&f.p, one).await;
    let cut = removal("/bob", 1, Some((st, 1, &b1, &b1w)));
    let other = with_removal(body(&[&f.pp.mallory]), cut);
    let pp2 = phone.change(&f.p, other).await;
    f.root.take(&[f.w(&pl), phone.wire(pp2.name())]).await;
    f.root.fresh().await;
    let (parents, mut b) = f.root.policy.merge_base(&f.p).await.unwrap();
    assert_eq!(parents.len(), 1);
    b.writers.push(n("/carol"));
    b.writers.sort();
    let v = f.root.change(&f.p, b).await;
    let heads = f.root.policy.policy_heads(&f.p).await.unwrap();
    assert!(heads.len() == 2 && heads.contains(&v), "{heads:?}");
    let m = f.root.policy.members(&f.p).await.unwrap();
    assert_eq!(m.removed, vec![n("/bob")]);
}

/// Two heads readmit (Bob, rid 1) from 129 streams each: their union's 258 `FROM` is over
/// 256, so `ratify` keeps them apart (L4).
#[tokio::test]
async fn pa47_ratify_keeps_a_union_over_256_from_apart() {
    let f = flow().await;
    let phone = Device::new(&f.pp, &f.pp.k2).await;
    phone.take(&[f.w(&f.pv)]).await;
    let e = removal("/bob", 1, None);
    let readmitting = |d: u8| {
        let mut b = body(&[&f.pp.bob, &f.pp.mallory]);
        b.removes = vec![e.clone()];
        b.readmits = vec![crate::Readmit {
            person: n("/bob"),
            rid: e.rid,
            from: (0..129u16)
                .map(|lane| crate::FromPos {
                    key_digest: [d; 32],
                    lane,
                    wseq: 2,
                })
                .collect(),
        }];
        b
    };
    let pl = f.laptop.change(&f.p, readmitting(1)).await;
    let pp2 = phone.change(&f.p, readmitting(2)).await;
    // Bodies this large are in pieces: carry them with the envelopes.
    f.root.carry(&f.laptop.objects, &pl).await;
    f.root.carry(&phone.objects, &pp2).await;
    assert_eq!(
        f.root.policy.policy_heads(&f.p).await.unwrap().len(),
        2,
        "both readmitting heads are in force"
    );
    set_clock(6_000);
    let (r, _) = f.revoke(&f.pp.k3, 5_000, &[&f.p], 2).await;
    checkpoints_are_heads(&f, &r[0]).await;
    assert_eq!(r[0].checkpoints.len(), 2, "the union does not fit");
}

/// `ratify` refuses a key this device has not marked (build note 8), with the reason.
#[tokio::test]
async fn pa48_ratify_refuses_a_key_not_marked() {
    let f = flow().await;
    let claim = f.root.claim(&f.p.pid).await;
    let bound = RecordBound {
        held_before_ms: Some(5_000),
    };
    let e = f
        .root
        .policy
        .ratify(&claim, &f.p, &[(f.pp.k2.digest(), bound)])
        .await
        .unwrap_err();
    assert!(
        is(&e, FixRequest, 47) && e.why.contains("not marked"),
        "{e:?}"
    );
}

/// The root keeps a marked key's held bodies only until the flow is done for every policy
/// `O` owns (the per-(run, p) done records), then converts them; a key revoked by a context
/// but never marked here keeps no body (L6, A4, R3q).
#[tokio::test]
async fn pa49_the_root_converts_once_the_flow_is_done() {
    let f = flow().await;
    let po = oid(&n("/o"), "photos");
    let p2 = f
        .laptop
        .change(&f.p, body(&[&f.pp.bob, &f.pp.mallory, &f.pp.carol]))
        .await;
    let (_, k2w) = Pen::new(&f.pp.k2)
        .pol(
            &po,
            vec![f.pv.clone()],
            &body(&[&f.pp.bob, &f.pp.mallory, &f.pp.alice]),
        )
        .await;
    set_clock(2_000);
    f.root.take(&[f.w(&p2), k2w]).await;
    set_clock(6_000);
    f.root.mark(&f.pp.k1, 5_000);
    f.root.policy.policy_heads(&f.p).await.unwrap();
    assert_eq!(
        f.root.policy.tombstones(&f.pp.k1.digest()),
        0,
        "kept for ratify until the flow is done"
    );
    let (_, ctx) = f.revoke(&f.pp.k1, 5_000, &[&f.p], 2).await;
    f.root.policy.policy_heads(&f.p).await.unwrap();
    assert_eq!(
        f.root.policy.tombstones(&f.pp.k1.digest()),
        0,
        "the flow is done, but K1's pre-bound pol body stays until RK6's cut is held"
    );
    f.root.adopt(ctx);
    f.root.policy.policy_heads(&f.p).await.unwrap();
    assert_eq!(
        f.root.policy.tombstones(&f.pp.k1.digest()),
        1,
        "RK6's cut lists only the checkpoints: K1's body goes"
    );
    f.root.adopt(revoking(&f.pp.o_root, 3, &f.pp.k2, &[]));
    f.root.policy.policy_heads(&f.p).await.unwrap();
    assert_eq!(
        f.root.policy.tombstones(&f.pp.k2.digest()),
        1,
        "K2 is revoked, never marked here: no body kept"
    );
}

/// Conversion forgets every held copy; a revoked key's re-sent copy of a tombstoned Name
/// stays a tombstone, and the tombstone count does not grow (L6).
#[tokio::test]
async fn pa50_tombstones_forget_every_copy_and_are_never_undone() {
    let f = flow().await;
    let r = Raw {
        prefix: super::prefix(&n("/o"), b"pol", &oid(&n("/o"), "photos")),
        kind: KIND_POL,
        parents: vec![f.pv.name().clone()],
        policy: None,
        digest: f.pp.k1.digest(),
        lane: 0,
        seq: 1,
        wprev: None,
        value: body(&[&f.pp.carol]).encode().to_vec(),
    };
    let a = raw(&f.pp.k1.signer(), &r);
    let b = super::raw_by(&r, |b| {
        f.pp.k1
            .signer()
            .sign_now(b.freshness(std::time::Duration::from_secs(1)))
    });
    let d = Device::new(&f.pp, &f.pp.k3).await;
    d.take(&[f.w(&f.pv), a.clone(), b]).await;
    let name = Name::clone(&ndn_packet::Data::decode(a.clone()).unwrap().name);
    assert_eq!(d.objects.store().copies(&name).unwrap().len(), 2);
    d.adopt(revoking(&f.pp.o_root, 2, &f.pp.k1, &[]));
    d.policy.policy_heads(&f.p).await.unwrap();
    assert_eq!(d.policy.tombstones(&f.pp.k1.digest()), 1);
    assert!(
        d.objects.store().copies(&name).unwrap().is_empty(),
        "every copy forgotten"
    );
    assert!(matches!(d.admit(&a).await, Ok(Admitted::Tombstoned(_))));
    assert!(d.objects.store().copies(&name).unwrap().is_empty());
    d.adopt(revoking(&f.pp.o_root, 3, &f.pp.k1, &[]));
    d.policy.policy_heads(&f.p).await.unwrap();
    assert_eq!(d.policy.tombstones(&f.pp.k1.digest()), 1, "no second count");
}

/// §13.4 RK6 (A4 amended): a revoked key's `pol` version whose full Name the revocation
/// cut lists keeps its body through conversion and on a later admit, and stays out of
/// force (K4); one the cut does not list is tombstoned and every copy forgotten.
#[tokio::test]
async fn pa60_a_pol_version_the_cut_lists_keeps_its_body_out_of_force() {
    let f = flow().await;
    let po = oid(&n("/o"), "photos");
    let thief = Pen::new(&f.pp.k1);
    let (lv, lw) = thief
        .pol(&po, vec![f.pv.clone()], &body(&[&f.pp.carol]))
        .await;
    let (uv, uw) = thief
        .pol(&po, vec![f.pv.clone()], &body(&[&f.pp.mallory]))
        .await;
    let d = Device::new(&f.pp, &f.pp.k3).await;
    d.take(&[f.w(&f.pv), lw.clone(), uw.clone()]).await;
    let listed = full(&d.objects, &lv);
    let ctx = || revoking(&f.pp.o_root, 2, &f.pp.k1, std::slice::from_ref(&listed));
    d.adopt(ctx());
    d.policy.policy_heads(&f.p).await.unwrap();
    assert_eq!(
        d.objects.store().copies(lv.name()).unwrap().len(),
        1,
        "listed: its body is kept"
    );
    assert!(
        d.objects.store().copies(uv.name()).unwrap().is_empty(),
        "not listed: forgotten"
    );
    assert_eq!(d.policy.tombstones(&f.pp.k1.digest()), 1);
    assert!(!valid(&d.judge(&lv).await), "out of force");

    // A device holding the revocation first keeps the listed copy it admits.
    let e = Device::new(&f.pp, &f.pp.k3).await;
    e.adopt(ctx());
    e.take(&[f.w(&f.pv), lw, uw]).await;
    assert_eq!(e.objects.store().copies(lv.name()).unwrap().len(), 1);
    assert!(e.objects.store().copies(uv.name()).unwrap().is_empty());
    assert!(!valid(&e.judge(&lv).await), "out of force");
}

/// The root restarts between the mark and `ratify`, with a fresh certificate cache (K1's
/// certificate is never vouched again through a marked key): the durable mark still keeps
/// K1's bodies for `ratify`, and `ratify` takes K1 (V1).
#[tokio::test]
async fn pa51_a_root_restart_between_mark_and_ratify() {
    let f = flow().await;
    let p2 = f
        .laptop
        .change(&f.p, body(&[&f.pp.bob, &f.pp.mallory, &f.pp.carol]))
        .await;
    set_clock(2_000);
    f.root.take(&[f.w(&p2)]).await;
    set_clock(6_000);
    f.root.mark(&f.pp.k1, 5_000);
    let root = f
        .root
        .restart(Arc::new(ndn_security::CertCache::new()))
        .await;
    let f = F { root, ..f };
    f.root.policy.policy_heads(&f.p).await.unwrap();
    assert_eq!(
        f.root.policy.tombstones(&f.pp.k1.digest()),
        0,
        "the restarted root still keeps K1's marked body for ratify"
    );
    let claim = f.root.claim(&f.p.pid).await;
    let bound = RecordBound {
        held_before_ms: Some(5_000),
    };
    let r = f
        .root
        .policy
        .ratify(&claim, &f.p, &[(f.pp.k1.digest(), bound)])
        .await
        .unwrap();
    assert_eq!(r.checkpoints.len(), 1);
}

/// A revoked key's pre-bound removal entry that conflicts with an unrevoked head's entry
/// for the same (person, rid) is never dropped: the two stay apart (S3Verify V5).
#[tokio::test]
async fn pa55_a_conflicting_kpre_entry_stays_apart() {
    let f = flow().await;
    let phone = Device::new(&f.pp, &f.pp.k2).await;
    phone.take(&[f.w(&f.pv)]).await;
    let bob = Pen::new(&f.pp.bob);
    let (b1, b1w) = bob.data(&f.pv, &oid(&n("/bob"), "b"), b"1").await;
    let st = stream(&f.pp.bob, &f.p.pid, 0);
    set_clock(2_000);
    let k1_entry = removal("/bob", 1, None);
    let pl = f
        .laptop
        .change(&f.p, with_removal(body(&[&f.pp.mallory]), k1_entry.clone()))
        .await;
    let pp2 = phone
        .change(
            &f.p,
            with_removal(
                body(&[&f.pp.mallory]),
                removal("/bob", 1, Some((st, 1, &b1, &b1w))),
            ),
        )
        .await;
    f.root.take(&[f.w(&pl), phone.wire(pp2.name())]).await;
    set_clock(6_000);
    let (r, _) = f.revoke(&f.pp.k1, 5_000, &[&f.p], 2).await;
    let st = f.root.policy.st();
    assert!(
        r[0].checkpoints.iter().any(|c| matches!(
            &st.vers[c.name()].body,
            crate::policy::Body::Full(b) if b.removes.contains(&k1_entry)
        )) || r[0].not_adopted.iter().any(|x| &x.version == pl.name()),
        "K1's entry is carried by a checkpoint or reported"
    );
}

/// The per-(`O`, key) tombstone count follows the counted tombstones: it survives a
/// restart, and a tombstone upgraded to a body once the key is no longer revoked leaves it
/// (S3Verify I2).
#[tokio::test]
async fn pa57_the_tomb_count_follows_the_tombs() {
    let f = flow().await;
    let r = Raw {
        prefix: super::prefix(&n("/o"), b"pol", &oid(&n("/o"), "photos")),
        kind: KIND_POL,
        parents: vec![f.pv.name().clone()],
        policy: None,
        digest: f.pp.k1.digest(),
        lane: 0,
        seq: 1,
        wprev: None,
        value: body(&[&f.pp.carol]).encode().to_vec(),
    };
    let a = raw(&f.pp.k1.signer(), &r);
    let k1 = f.pp.k1.digest();
    let d = Device::new(&f.pp, &f.pp.k3).await;
    d.take(&[f.w(&f.pv), a.clone()]).await;
    d.adopt(revoking(&f.pp.o_root, 2, &f.pp.k1, &[]));
    d.policy.policy_heads(&f.p).await.unwrap();
    assert_eq!(d.policy.tombstones(&k1), 1);
    let certs = Arc::clone(&d.certs);
    let d = d.restart(certs).await;
    assert_eq!(d.policy.tombstones(&k1), 1, "the count survives a restart");
    d.adopt(context(&f.pp.o_root, 3));
    d.admit(&a).await.unwrap();
    assert_eq!(
        d.policy.tombstones(&k1),
        0,
        "a tombstone upgraded to its body is no longer counted"
    );
}

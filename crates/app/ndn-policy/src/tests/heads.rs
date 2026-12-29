//! ph1–ph9: the heads of an object under a policy (H1–H5).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;

use bytes::Bytes;
use ndn_object::{KIND_DATA_MIN, Oid, VersionName};
use ndn_packet::Name;
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use super::n;
use super::world::*;
use crate::heads::{HeadSet, Rank};
use crate::{Caps, Changed, Heads, PolicyId, Verdict};

/// `O`'s policy of `photos` with Bob, Carol and Alice as writers (Mallory is not one).
struct Ph {
    pp: People,
    p: PolicyId,
    pv: VersionName,
    pv_wire: Bytes,
    o: Oid,
}

async fn ph() -> Ph {
    set_clock(1_000);
    let pp = people();
    let owner = Device::new(&pp, &pp.k2).await;
    let o = oid(&n("/o"), "photos");
    let (p, pv) = owner
        .create(&o, body(&[&pp.bob, &pp.carol, &pp.alice]))
        .await;
    let pv_wire = owner.wire(pv.name());
    Ph {
        pp,
        p,
        pv,
        pv_wire,
        o,
    }
}

impl Ph {
    async fn device(&self) -> Device {
        let d = Device::new(&self.pp, &self.pp.k3).await;
        d.take(std::slice::from_ref(&self.pv_wire)).await;
        d
    }

    async fn heads(&self, d: &Device) -> Heads {
        self.heads_of(d, &self.o).await
    }

    async fn heads_of(&self, d: &Device, o: &Oid) -> Heads {
        d.policy.heads(&self.p, &o.pid()).await.unwrap()
    }
}

/// One version of the DAG: its writer (index into the pens), its parents (earlier indices).
#[derive(Clone, Debug)]
struct Node {
    writer: usize,
    parents: Vec<usize>,
}

fn dag(max: usize) -> impl Strategy<Value = Vec<Node>> {
    prop::collection::vec(
        (
            0..4usize,
            prop::collection::vec(any::<prop::sample::Index>(), 0..4),
        ),
        1..=max,
    )
    .prop_map(|raw| {
        raw.into_iter()
            .enumerate()
            .map(|(i, (writer, ps))| {
                let parents: BTreeSet<usize> = if i == 0 {
                    BTreeSet::new()
                } else {
                    ps.iter().map(|x| x.index(i)).collect()
                };
                Node {
                    writer,
                    parents: parents.into_iter().collect(),
                }
            })
            .collect()
    })
}

/// The versions of `nodes`, written by Bob, Carol, Alice and Mallory (refused 37).
async fn write(w: &Ph, nodes: &[Node]) -> Vec<(VersionName, Bytes)> {
    let pens = [
        Pen::new(&w.pp.bob),
        Pen::new(&w.pp.carol),
        Pen::new(&w.pp.alice),
        Pen::new(&w.pp.mallory),
    ];
    let mut out: Vec<(VersionName, Bytes)> = Vec::new();
    for (i, nd) in nodes.iter().enumerate() {
        let parents = nd.parents.iter().map(|&j| out[j].0.clone()).collect();
        let v = pens[nd.writer]
            .put(
                &w.pv,
                &w.o,
                KIND_DATA_MIN,
                parents,
                1,
                format!("v{i}").as_bytes(),
            )
            .await;
        out.push(v);
    }
    out
}

/// H1 and H2 by brute force: the valid versions minus those a valid version names, in rank
/// order (signed-region digest, device, `WSEQ`; highest first).
async fn brute(d: &Device, vs: &[(VersionName, Bytes)]) -> Vec<VersionName> {
    let mut valid = Vec::new();
    for (v, wire) in vs {
        if matches!(d.judge(v).await, Verdict::Valid) {
            valid.push((v.clone(), wire.clone()));
        }
    }
    let named: BTreeSet<Name> = valid
        .iter()
        .flat_map(|(_, w)| ndn_object::envelope(w).unwrap().parents)
        .collect();
    let mut heads: Vec<_> = valid
        .into_iter()
        .filter(|(v, _)| !named.contains(v.name()))
        .map(|(v, w)| {
            let env = ndn_object::envelope(&w).unwrap();
            // Every pen's key is `/<person>/member/d/KEY/1`.
            let device = n(&format!("{}/member/d", v.writer()));
            ((signed_digest(&w), device, env.seq), v)
        })
        .collect();
    heads.sort_by(|a, b| b.0.cmp(&a.0));
    heads.into_iter().map(|(_, v)| v).collect()
}

fn runner(seed: u8, cases: u32) -> TestRunner {
    TestRunner::new_with_rng(
        Config {
            cases,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[seed; 32]),
    )
}

fn block<T>(f: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

/// A permutation of 0..n from `seed` (Fisher–Yates over a xorshift).
fn permutation(n: usize, mut seed: u64) -> Vec<usize> {
    let mut p: Vec<usize> = (0..n).collect();
    for i in (1..n).rev() {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        p.swap(i, (seed % (i as u64 + 1)) as usize);
    }
    p
}

/// H2's rank of a written version, as the brute force computes it.
fn rank(v: &VersionName, wire: &Bytes) -> Rank {
    let env = ndn_object::envelope(wire).unwrap();
    // Every pen's key is `/<person>/member/d/KEY/1`.
    (
        signed_digest(wire),
        n(&format!("{}/member/d", v.writer())),
        env.seq,
    )
}

#[test]
fn ph1_heads_do_not_depend_on_arrival_order() {
    let strategy = (
        dag(64),
        prop::collection::vec(any::<bool>(), 64),
        prop::collection::vec(1..u64::MAX, 64),
    );
    runner(1, 3)
        .run(&strategy, |(nodes, validity, seeds)| {
            block(async {
                let w = ph().await;
                let vs = write(&w, &nodes).await;
                let parents: Vec<Vec<Name>> = vs
                    .iter()
                    .map(|(_, wire)| ndn_object::envelope(wire).unwrap().parents)
                    .collect();
                // The valid set (random validity) over 64 arrival permutations: every version
                // arrives valid, then the invalid ones are withdrawn in another order.
                let mut first: Option<Heads> = None;
                for (k, seed) in seeds.iter().enumerate() {
                    let mut h = HeadSet::default();
                    for i in permutation(vs.len(), *seed) {
                        h.insert(vs[i].0.clone(), rank(&vs[i].0, &vs[i].1), &parents[i]);
                    }
                    for i in permutation(vs.len(), seed.rotate_left(17) | 1) {
                        if !validity[i] {
                            h.remove(vs[i].0.name());
                        }
                    }
                    // Duplicated arrivals change nothing (H2).
                    let i = k % vs.len();
                    if validity[i] {
                        h.insert(vs[i].0.clone(), rank(&vs[i].0, &vs[i].1), &parents[i]);
                    }
                    let got = HeadSet::read(&[&h], |_| false);
                    match &first {
                        None => first = Some(got),
                        Some(f) => prop_assert_eq!(f, &got),
                    }
                }
                // The whole path, through `Policy::admit` and `judge`, in two arrival orders
                // (Mallory's versions are the invalid ones there).
                let mut through = Vec::new();
                for order in [
                    (0..vs.len()).collect::<Vec<_>>(),
                    (0..vs.len()).rev().collect(),
                ] {
                    let d = w.device().await;
                    for i in order {
                        d.take(std::slice::from_ref(&vs[i].1)).await;
                    }
                    through.push(w.heads(&d).await);
                }
                prop_assert_eq!(&through[0], &through[1]);
                Ok(())
            })
        })
        .unwrap();
}

#[test]
fn ph2_duplicates_and_evidence_copies_change_nothing_but_the_evidence() {
    runner(2, 4)
        .run(&dag(24), |nodes| {
            block(async {
                let w = ph().await;
                let vs = write(&w, &nodes).await;
                let d = w.device().await;
                for (_, wire) in &vs {
                    d.take(std::slice::from_ref(wire)).await;
                }
                let before = w.heads(&d).await;
                for (_, wire) in &vs {
                    let _ = d.admit(wire).await;
                    let mut b = wire.to_vec();
                    let l = b.len() - 1;
                    b[l] ^= 1;
                    prop_assert!(d.admit(&Bytes::from(b)).await.is_err());
                }
                prop_assert!(!d.policy.evidence().is_empty());
                prop_assert_eq!(before, w.heads(&d).await);
                Ok(())
            })
        })
        .unwrap();
}

#[test]
fn ph3_heads_equal_the_brute_force_definition() {
    runner(3, 6)
        .run(&dag(64), |nodes| {
            block(async {
                let w = ph().await;
                let vs = write(&w, &nodes).await;
                let d = w.device().await;
                for (_, wire) in &vs {
                    d.take(std::slice::from_ref(wire)).await;
                }
                let h = w.heads(&d).await;
                let want = brute(&d, &vs).await;
                prop_assert_eq!(h.winner.as_ref(), want.first());
                let got: BTreeSet<_> = h.all.iter().cloned().collect();
                prop_assert_eq!(got, want.iter().cloned().collect::<BTreeSet<_>>());
                prop_assert_eq!(&h.all, &want, "rank order");
                prop_assert_eq!(h.omitted, 0);
                Ok(())
            })
        })
        .unwrap();
}

#[tokio::test]
async fn ph4_rank_ties_go_to_device_then_wseq() {
    let w = ph().await;
    let bob = Pen::new(&w.pp.bob);
    let carol = Pen::new(&w.pp.carol);
    let (b1, b1w) = bob.data(&w.pv, &w.o, b"b1").await;
    let (b2, b2w) = bob.data(&w.pv, &w.o, b"b2").await;
    let (c1, c1w) = carol.data(&w.pv, &w.o, b"c1").await;
    let d = w.device().await;
    d.policy.tie_digests();
    d.take(&[b1w, b2w, c1w]).await;
    let h = w.heads(&d).await;
    // `/carol/member/d` > `/bob/member/d` (canonical); then Bob's higher WSEQ.
    assert_eq!(h.all, vec![c1.clone(), b2, b1]);
    assert_eq!(h.winner, Some(c1));
}

#[tokio::test]
async fn ph5_withdrawal_restores_parents_and_queues_once() {
    let w = ph().await;
    let bob = Pen::new(&w.pp.bob);
    let carol = Pen::new(&w.pp.carol);
    let (c1, c1w) = carol.data(&w.pv, &w.o, b"c1").await;
    let (b1, b1w) = bob
        .put(&w.pv, &w.o, KIND_DATA_MIN, vec![c1.clone()], 1, b"b1")
        .await;
    let d = w.device().await;
    assert_eq!(d.policy.take_changed(), Changed::All, "nobody looked yet");
    d.take(&[c1w, b1w]).await;
    assert_eq!(w.heads(&d).await.all, vec![b1]);
    let once = Changed::These(vec![(w.p.clone(), w.o.pid())]);
    assert_eq!(d.policy.take_changed(), once, "two versions, one object");
    assert_eq!(d.policy.take_changed(), Changed::These(vec![]));
    d.mark(&w.pp.bob, 0);
    assert_eq!(
        w.heads(&d).await.all,
        vec![c1.clone()],
        "the parent is back"
    );
    assert_eq!(w.heads(&d).await.all, vec![c1]);
    assert_eq!(d.policy.take_changed(), once, "queued once");
    assert_eq!(d.policy.take_changed(), Changed::These(vec![]));

    // One more object withdrawn than the queue holds (4,096; shrunk to 16 through the caps
    // hook, as pa26/pa36 do): everything is to be read again, and `held_data` gives it.
    assert_eq!(Caps::DEFAULT.changed, 4_096);
    let e = ph().await;
    let bob = Pen::new(&e.pp.bob);
    let d = e.device().await;
    d.policy.set_caps(Caps {
        changed: 16,
        ..Caps::DEFAULT
    });
    let mut oids = Vec::new();
    for i in 0..17 {
        let o = oid(&n("/o"), &format!("f{i}"));
        let (_, wire) = bob.data(&e.pv, &o, b"x").await;
        d.take(&[wire]).await;
        assert_eq!(e.heads_of(&d, &o).await.all.len(), 1);
        oids.push(o);
        d.policy.take_changed();
    }
    d.mark(&e.pp.bob, 0);
    for o in &oids {
        assert!(e.heads_of(&d, o).await.all.is_empty());
    }
    assert_eq!(d.policy.take_changed(), Changed::All);
    let held = d.policy.held_data(&e.p).await.unwrap();
    assert_eq!(held.len(), 17);
    assert_eq!(d.policy.take_changed(), Changed::These(vec![]));
}

#[tokio::test]
async fn ph6_one_writer_cannot_crowd_out_the_others() {
    let w = ph().await;
    let bob = Pen::new(&w.pp.bob);
    let carol = Pen::new(&w.pp.carol);
    let alice = Pen::new(&w.pp.alice);
    let d = w.device().await;
    for i in 0..300 {
        let (_, wire) = bob.data(&w.pv, &w.o, format!("b{i}").as_bytes()).await;
        d.take(&[wire]).await;
    }
    let mut others = Vec::new();
    for (pen, tag) in [(&carol, "c1"), (&carol, "c2"), (&alice, "a1")] {
        let (v, wire) = pen.data(&w.pv, &w.o, tag.as_bytes()).await;
        d.take(&[wire]).await;
        others.push(v);
    }
    let h = w.heads(&d).await;
    assert_eq!(h.all.len(), 256);
    assert_eq!(h.omitted, 47);
    for v in &others {
        assert!(h.all.contains(v), "{v:?} is in `all`");
    }
    // Rank order within `all`, and the winner first.
    assert_eq!(h.winner.as_ref(), h.all.first());
    // A second read judges nothing again (cached): its cost is the heads, not the trust.
    let calls = d.trust_calls.load(Ordering::Relaxed);
    assert_eq!(w.heads(&d).await, h);
    assert_eq!(d.trust_calls.load(Ordering::Relaxed), calls);
}

#[tokio::test]
async fn ph7_missing_parents_are_bounded_per_writer() {
    let w = ph().await;
    let ghost = Pen::new(&w.pp.mallory);
    let bob = Pen::new(&w.pp.bob);
    let carol = Pen::new(&w.pp.carol);
    let mut ghosts = Vec::new();
    for i in 0..81 {
        ghosts.push(ghost.data(&w.pv, &w.o, format!("g{i}").as_bytes()).await);
    }
    let d = w.device().await;
    // Ghost 0 is held and refused (Mallory is no writer): it is not missing.
    d.take(std::slice::from_ref(&ghosts[0].1)).await;
    let ghosts: Vec<VersionName> = ghosts.into_iter().map(|g| g.0).collect();
    for chunk in ghosts[..80].chunks(8) {
        let (_, wire) = bob
            .put(&w.pv, &w.o, KIND_DATA_MIN, chunk.to_vec(), 1, b"b")
            .await;
        d.take(&[wire]).await;
    }
    let (_, wire) = carol
        .put(
            &w.pv,
            &w.o,
            KIND_DATA_MIN,
            vec![ghosts[80].clone()],
            1,
            b"c",
        )
        .await;
    d.take(&[wire]).await;
    let h = w.heads(&d).await;
    assert!(
        h.missing_parents.contains(ghosts[80].name()),
        "Carol's missing parent stays"
    );
    assert!(!h.missing_parents.contains(ghosts[0].name()));
    let bobs: BTreeMap<_, _> = ghosts[1..80]
        .iter()
        .map(|g| (g.name().clone(), ()))
        .collect();
    let from_bob = h
        .missing_parents
        .iter()
        .filter(|m| bobs.contains_key(*m))
        .count();
    assert_eq!(from_bob, 8, "at most 8 per writer");
    assert!(h.missing_parents.len() <= 64);
}

/// H1: what Bob wrote under rules that a since-revoked key signed stands, and wins over what he
/// wrote it on: on a device that had those rules' body, on one that joins later and keeps only
/// their tombstone, and on one that keeps no more of them than the name. What Mallory wrote
/// under them, whom only they let in, stands nowhere.
#[tokio::test]
async fn ph9_what_was_written_under_a_revoked_keys_rules_stands() {
    let w = ph().await;
    let laptop = Pen::new(&w.pp.k1);
    let folder = oid(&n("/o"), "photos");
    let more = body(&[&w.pp.alice, &w.pp.bob, &w.pp.carol, &w.pp.mallory]);
    let (theirs, rules) = laptop.pol(&folder, vec![w.pv.clone()], &more).await;
    let (bob, mallory) = (Pen::new(&w.pp.bob), Pen::new(&w.pp.mallory));
    let (b1, b1w) = bob.data(&w.pv, &w.o, b"b1").await;
    let over = vec![b1.clone()];
    let (b2, b2w) = bob
        .put(&theirs, &w.o, KIND_DATA_MIN, over.clone(), 1, b"b2")
        .await;
    let (m, mw) = mallory
        .put(&theirs, &w.o, KIND_DATA_MIN, over, 1, b"m")
        .await;
    let data = [b1w, b2w, mw];
    let revoked = || revoking(&w.pp.o_root, 2, &w.pp.k1, &[]);
    // The owner's checkpoint names those rules.
    let writers = body(&[&w.pp.alice, &w.pp.bob, &w.pp.carol]);
    let (_, names) = Pen::new(&w.pp.k2)
        .pol(&folder, vec![theirs.clone()], &writers)
        .await;

    let held = w.device().await;
    held.take(std::slice::from_ref(&rules)).await;
    held.take(&data).await;
    assert_eq!(w.heads(&held).await.all.len(), 2, "Bob's and Mallory's");
    held.adopt(revoked());
    held.policy.refresh().await.unwrap();

    let late = w.device().await;
    late.adopt(revoked());
    late.take(std::slice::from_ref(&rules)).await;
    late.take(&data).await;

    let full = w.device().await;
    full.policy.set_caps(Caps {
        tombs_per_key: 2,
        verified_per_key: 4,
        ..Caps::DEFAULT
    });
    full.adopt(revoked());
    for i in 0..2 {
        let other = oid(&n("/o"), &format!("t{i}"));
        let (_, wire) = laptop.pol(&other, vec![], &body(&[])).await;
        full.take(&[wire]).await;
    }
    full.take(std::slice::from_ref(&rules)).await;
    full.take(&data).await;
    assert!(!full.policy.st().vers.contains_key(theirs.name()));

    for d in [&held, &late, &full] {
        // Without it no device counts them, whether it had them before or not.
        refused(&d.judge(&b2).await, ndn_refusal::NextStep::AskOwner, 35);
        d.take(std::slice::from_ref(&names)).await;
        assert!(matches!(d.judge(&b2).await, Verdict::Valid));
        let h = w.heads(d).await;
        assert_eq!(h.winner, Some(b2.clone()));
        assert_eq!(h.all, std::slice::from_ref(&b2));
        refused(&d.judge(&m).await, ndn_refusal::NextStep::AskOwner, 37);
    }
}

/// M2 (§4.5, H5): a shown head is withdrawn at the next `refresh` when authority moves (the
/// owner removes its writer) or its writer's key is revoked, with no `judge` or `heads` call
/// on that object.
#[tokio::test]
async fn ph8_authority_moves_withdraw_without_a_read() {
    use super::authority::{removal, with_removal};
    let s = super::judge::setup().await;
    let d = &s.d;
    let other = Device::new(&s.pp, &s.pp.k1).await;
    let bo = oid(&n("/bob"), "x");
    let (_, bw) = s.bob.data(&s.pv, &bo, b"x").await;
    for dev in [d, &other] {
        dev.take(&[s.pv_wire(), bw.clone()]).await;
        assert_eq!(
            dev.policy.heads(&s.p, &bo.pid()).await.unwrap().all.len(),
            1
        );
        dev.policy.take_changed();
    }
    // The owner removes Bob.
    let r = s
        .owner
        .change(&s.p, with_removal(body(&[]), removal("/bob", 1, None)))
        .await;
    d.take(&[s.owner.wire(r.name())]).await;
    d.policy.refresh().await.unwrap();
    // The policy itself changed too: its new version came into force.
    assert_eq!(
        d.policy.take_changed(),
        Changed::These(vec![
            (s.p.clone(), s.p.pid.clone()),
            (s.p.clone(), bo.pid())
        ])
    );
    // Bob's key revoked by his context.
    other.adopt(revoking(&s.pp.roots["bob"], 2, &s.pp.bob, &[]));
    other.policy.refresh().await.unwrap();
    assert_eq!(
        other.policy.take_changed(),
        Changed::These(vec![(s.p.clone(), bo.pid())])
    );
}

//! pc1–pc5, pc7: what `refresh` judges, what it tells and what it wants
//! (`docs/specs/policy.md`, What `refresh` judges).

use std::sync::Arc;
use std::sync::atomic::Ordering;

use bytes::Bytes;
use ndn_object::{Draft, Forget, KIND_DATA_MIN, KIND_POL, Oid, VersionName};
use ndn_packet::{Name, NameComponent};
use ndn_refusal::NextStep::{AskOwner, FixRequest};
use ndn_security::{
    Ed25519Signer, RecordBound, SchemaRule, SecurityManager, SignedTrustContext, TrustSchema,
    self_certifying,
};

use super::authority::{removal, stream, with_removal};
use super::cut::tip;
use super::judge::setup;
use super::revoked::copy;
use super::world::*;
use super::{Raw, n, prefix, raw};
use crate::{Admitted, Caps, Changed, Cut, PolicyId, Readmit, Removal, Tip};

pub(crate) fn these(of: &[(&PolicyId, Name)]) -> Changed {
    Changed::These(of.iter().map(|(p, o)| ((*p).clone(), o.clone())).collect())
}

/// `refresh`, then what changed.
pub(crate) async fn told(d: &Device) -> Changed {
    d.policy.refresh().await.unwrap();
    d.policy.take_changed()
}

/// The next number of judgements a call may add.
fn judgements(d: &Device) -> u64 {
    d.policy.st().judgements
}

/// `count` versions of `pen` at `o` under `pv`, each naming the one before.
async fn chain(pen: &Pen, pv: &VersionName, o: &Oid, count: u32) -> Vec<(VersionName, Bytes)> {
    let mut out = Vec::new();
    for i in 0..count {
        out.push(pen.data(pv, o, &i.to_be_bytes()).await);
    }
    out
}

fn wires(vs: &[(VersionName, Bytes)]) -> Vec<Bytes> {
    vs.iter().map(|(_, w)| w.clone()).collect()
}

/// A removal of Bob keeping `runs` with `tips` of stream `lane`.
pub(crate) fn cut_of(bob: &Key, p: &PolicyId, lane: u16, upto: u64, tips: Vec<Tip>) -> Removal {
    let mut tips = tips;
    tips.sort();
    Removal {
        person: bob.person(),
        rid: [1; 16],
        cuts: vec![Cut {
            stream: stream(bob, &p.pid, lane),
            runs: vec![(1, upto)],
            tips,
        }],
    }
}

/// Bob's hand-made version `seq` on lane 0 of `o` naming `wprev`.
pub(crate) fn link(
    bob: &Key,
    pv: &VersionName,
    o: &Oid,
    seq: u64,
    wprev: Option<&Name>,
    tag: u16,
) -> Raw {
    Raw {
        prefix: prefix(&bob.person(), b"obj", o),
        kind: KIND_DATA_MIN,
        parents: Vec::new(),
        policy: Some(pv.name().clone()),
        digest: bob.digest(),
        lane: 0,
        seq,
        wprev: wprev.cloned(),
        value: tag.to_be_bytes().to_vec(),
    }
}

pub(crate) fn sign(k: &Key, r: &Raw) -> (VersionName, Bytes) {
    let w = raw(&k.signer(), r);
    (super::revoked::version(&w), w)
}

/// A version Name of `p` nobody holds.
fn absent_pol(p: &PolicyId, i: u32) -> VersionName {
    let mut vd = [7u8; 32];
    vd[..4].copy_from_slice(&i.to_be_bytes());
    let name = p
        .pid
        .components()
        .iter()
        .fold(
            p.owner
                .clone()
                .append_component(NameComponent::keyword(Bytes::from_static(b"pol"))),
            |n, c| n.append_component(c.clone()),
        )
        .append_component(NameComponent::new(162, Bytes::copy_from_slice(&vd)));
    VersionName::parse(name).unwrap()
}

#[tokio::test]
async fn pc1_each_change_of_a_verdict_is_told_once() {
    let s = setup().await;
    let bo = oid(&n("/bob"), "x");
    let (b, bw) = s.bob.data(&s.pv, &bo, b"x").await;
    let gone = s
        .owner
        .change(&s.p, with_removal(body(&[]), removal("/bob", 1, None)))
        .await;
    let mut back = body(&[&s.pp.bob]);
    back.removes = s.owner.policy.body(&gone).await.unwrap().removes;
    back.readmits = vec![Readmit {
        person: n("/bob"),
        rid: [1; 16],
        from: Vec::new(),
    }];
    let back = s.owner.change(&s.p, back).await;
    let d = &s.d;
    assert_eq!(told(d).await, Changed::All);
    d.take(&[s.owner.wire(gone.name())]).await;
    assert_eq!(told(d).await, these(&[(&s.p, s.p.pid.clone())]));
    // Its policy version is not held: nothing counts, nothing is told.
    d.take(&[bw]).await;
    assert_eq!(told(d).await, these(&[]));
    assert_eq!(unproven(&d.judge(&b).await), vec![s.pv.name().clone()]);
    // It arrives: Bob is removed there, and not readmitted.
    d.take(&[s.pv_wire()]).await;
    assert_eq!(told(d).await, these(&[(&s.p, s.p.pid.clone())]));
    refused(&d.judge(&b).await, AskOwner, 39);
    // The re-admission.
    d.take(&[s.owner.wire(back.name())]).await;
    assert_eq!(
        told(d).await,
        these(&[(&s.p, s.p.pid.clone()), (&s.p, bo.pid())])
    );
    assert!(valid(&d.judge(&b).await));
    assert_eq!(told(d).await, these(&[]), "once");
}

/// The overflow is `ph5`'s.
#[tokio::test]
async fn pc2_what_became_valid_late_is_told_and_a_restart_tells_everything() {
    let s = setup().await;
    let d = s.d;
    // K1's version removes Bob; the tablet's own names it and drops the entry: 34.
    let po = oid(&n("/o"), "photos");
    let removes = with_removal(body(&[]), removal("/bob", 1, None));
    let k1 = Pen::new(&s.pp.k1);
    let (q, qw) = k1.pol(&po, vec![s.pv.clone()], &removes).await;
    let k3 = Pen::new(&s.pp.k3);
    let (h, hw) = k3.pol(&po, vec![q], &body(&[&s.pp.carol])).await;
    d.take(&[s.owner.wire(s.pv.name()), qw, hw]).await;
    told(&d).await;
    refused(&d.judge(&h).await, FixRequest, 34);
    // K1 is revoked: its version carries nothing any more.
    d.adopt(revoking(&s.pp.o_root, 2, &s.pp.k1, &[]));
    assert_eq!(told(&d).await, these(&[(&s.p, s.p.pid.clone())]));
    assert!(valid(&d.judge(&h).await));
    // A kill between `refresh` and the read of the queue.
    let bo = oid(&n("/bob"), "x");
    let (b, bw) = s.bob.data(&s.pv, &bo, b"x").await;
    d.take(&[bw]).await;
    d.policy.refresh().await.unwrap();
    let certs = Arc::clone(&d.certs);
    let d = d.restart(certs).await;
    assert_eq!(told(&d).await, Changed::All);
    assert_eq!(d.policy.held_data(&s.p).await.unwrap(), vec![b.clone()]);
    assert!(valid(&d.judge(&b).await));
    assert_eq!(told(&d).await, these(&[]));
}

#[tokio::test]
async fn pc3_an_event_judges_only_what_it_concerns() {
    events(1_000, 200).await;
}

/// In release: signing and verifying 11,000 versions takes minutes in a debug build.
#[tokio::test]
#[ignore = "11,000 signatures; run in release"]
async fn pc3_at_full_size() {
    events(10_000, 1_000).await;
}

/// `held` versions of Mallory's wait while `arrivals` of Bob's come one by one.
async fn events(held: u32, arrivals: u32) {
    let s = setup().await;
    let d = &s.d;
    let everyone = s
        .owner
        .change(&s.p, body(&[&s.pp.bob, &s.pp.carol, &s.pp.mallory]))
        .await;
    d.take(&[s.pv_wire(), s.owner.wire(everyone.name())]).await;
    // Mallory's, each waiting for another policy version.
    let mo = oid(&n("/mallory"), "m");
    for i in 0..held {
        let pv = absent_pol(&s.p, i);
        let mut r = link(&s.pp.mallory, &pv, &mo, u64::from(i) + 1, None, 0);
        r.value = i.to_be_bytes().to_vec();
        d.take(&[sign(&s.pp.mallory, &r).1]).await;
    }
    let carol = Pen::new(&s.pp.carol);
    let co = oid(&n("/carol"), "c");
    let carols = chain(&carol, &everyone, &co, 20).await;
    d.take(&wires(&carols)).await;
    d.policy.refresh().await.unwrap();
    // The arrivals, each followed by a refresh.
    let before = (judgements(d), d.trust_calls.load(Ordering::SeqCst));
    for i in 0..arrivals {
        let bo = oid(&n("/bob"), &format!("b{}", i % 50));
        let (_, w) = s.bob.data(&everyone, &bo, &i.to_be_bytes()).await;
        d.take(&[w]).await;
        d.policy.refresh().await.unwrap();
    }
    assert_eq!(
        judgements(d) - before.0,
        u64::from(arrivals),
        "each arrival, and no other"
    );
    assert_eq!(
        d.trust_calls.load(Ordering::SeqCst) - before.1,
        u64::from(arrivals),
        "step 2 of each arrival alone"
    );
    // A renewal of Carol's certificate judges her versions, and no other's.
    let before = judgements(d);
    let root = &s.pp.roots["carol"];
    d.certs
        .insert(s.pp.carol.certified_at(root, 2, 0, u64::MAX));
    d.policy.refresh().await.unwrap();
    assert_eq!(judgements(d) - before, 20);
    let before = judgements(d);
    d.policy.refresh().await.unwrap();
    assert_eq!(judgements(d), before, "nothing moved");
}

#[tokio::test]
async fn pc4_known_and_wanted() {
    let s = setup().await;
    let root = Device::new(&s.pp, &s.pp.o_root).await;
    root.take(&[s.pv_wire()]).await;
    let thief = Pen::new(&s.pp.k1);
    let po = oid(&n("/o"), "photos");
    let d = Device::new(&s.pp, &s.pp.k3).await;
    d.policy.set_caps(Caps {
        tombs_per_key: 1,
        ..Caps::DEFAULT
    });
    d.take(&[s.pv_wire()]).await;
    assert!(d.policy.known(&s.pv));
    // The revocation lists a checkpoint this device lacks.
    let checkpoint = absent_pol(&s.p, 1_000_000);
    let listed = checkpoint.name().clone().append_implicit_digest([9; 32]);
    d.adopt(revoking(&s.pp.o_root, 2, &s.pp.k1, &[listed]));
    let mut kept = Vec::new();
    for w in [&s.pp.alice, &s.pp.carol] {
        kept.push(thief.pol(&po, vec![s.pv.clone()], &body(&[w])).await);
    }
    assert!(matches!(
        d.admit(&kept[0].1).await.unwrap(),
        Admitted::Tombstoned(_)
    ));
    assert!(matches!(
        d.admit(&kept[1].1).await.unwrap(),
        Admitted::Verified(_)
    ));
    assert!(d.policy.known(&kept[0].0), "a tombstone");
    assert!(d.policy.known(&kept[1].0), "a verified Name");
    assert!(!d.policy.known(&checkpoint));
    // Mallory's 1,024 name absent policy versions; Bob's names another.
    let mo = oid(&n("/mallory"), "m");
    for i in 0..1_024u32 {
        let r = link(
            &s.pp.mallory,
            &absent_pol(&s.p, i),
            &mo,
            u64::from(i) + 1,
            None,
            0,
        );
        d.take(&[sign(&s.pp.mallory, &r).1]).await;
    }
    let bobs = absent_pol(&s.p, 2_000_000);
    let r = link(&s.pp.bob, &bobs, &oid(&n("/bob"), "x"), 1, None, 0);
    d.take(&[sign(&s.pp.bob, &r).1]).await;
    // Alice's certificate is not held: her copy waits for it.
    d.certs.remove(&s.pp.alice.name);
    let r = link(&s.pp.alice, &s.pv, &oid(&n("/alice"), "a"), 1, None, 0);
    assert!(matches!(
        d.admit(&sign(&s.pp.alice, &r).1).await.unwrap(),
        Admitted::Pending { .. }
    ));
    d.policy.refresh().await.unwrap();
    let wanted = d.policy.wanted(&s.p);
    assert_eq!(wanted[0], (checkpoint.name().clone(), None), "first");
    assert!(wanted.contains(&(bobs.name().clone(), Some(n("/bob")))));
    assert!(wanted.contains(&(s.pp.alice.name.clone(), Some(n("/alice")))));
    let hers = wanted.iter().filter(|(_, w)| *w == Some(n("/mallory")));
    assert_eq!(hers.count(), 64);
    let at = |n: &Name| wanted.iter().position(|(x, _)| x == n).unwrap();
    assert!(at(bobs.name()) < 6, "the writers in turn");

    // A `O_WPREV` is wanted of its own writer only.
    let e = Device::new(&s.pp, &s.pp.k3).await;
    e.take(&[s.pv_wire()]).await;
    let bo = oid(&n("/bob"), "x");
    let foreign = carol_name(&s.pv);
    let mine = sign(&s.pp.bob, &link(&s.pp.bob, &s.pv, &bo, 1, None, 1)).0;
    let (v3, w3) = sign(
        &s.pp.bob,
        &link(&s.pp.bob, &s.pv, &bo, 3, Some(mine.name()), 0),
    );
    let (v5, w5) = sign(
        &s.pp.bob,
        &link(&s.pp.bob, &s.pv, &bo, 5, Some(&foreign), 0),
    );
    e.take(&[w3, w5]).await;
    e.policy.refresh().await.unwrap();
    assert!(valid(&e.judge(&v3).await) && valid(&e.judge(&v5).await));
    assert_eq!(
        e.policy.wanted(&s.p),
        vec![(mine.name().clone(), Some(n("/bob")))]
    );

    // A checkpoint for a key nobody revokes here: O's context is wanted.
    root.mark(&s.pp.k1, 900);
    let claim = root.claim(&s.p.pid).await;
    let run = [(
        s.pp.k1.digest(),
        RecordBound {
            held_before_ms: Some(900),
        },
    )];
    let r = root.policy.ratify(&claim, &s.p, &run).await.unwrap();
    e.take(&[root.wire(r.checkpoints[0].name())]).await;
    e.policy.refresh().await.unwrap();
    let context =
        n("/o").append_component(NameComponent::keyword(Bytes::from_static(b"trust-context")));
    assert!(e.policy.wanted(&s.p).contains(&(context.clone(), None)));
    let listed = full(&root.objects, &r.checkpoints[0]);
    e.adopt(revoking(&s.pp.o_root, 2, &s.pp.k1, &[listed]));
    e.policy.refresh().await.unwrap();
    assert!(!e.policy.wanted(&s.p).iter().any(|(n, _)| *n == context));

    // Who may announce.
    let node = Key::new("/bob/node/r/KEY/8", 28);
    e.certs
        .insert(node.certified_by(&s.pp.roots["bob"], 0, u64::MAX));
    let may = |k: &Key| {
        e.policy.inner.trust.may_announce(&crate::Signer {
            key: k.name.clone(),
            key_digest: k.digest(),
            device: crate::trust::device_of(&k.name),
            person: k.person(),
        })
    };
    assert!(may(&s.pp.bob) && may(&s.pp.k2));
    assert!(!may(&s.pp.guest) && !may(&node));
}

/// A version Name of Carol's.
fn carol_name(pv: &VersionName) -> Name {
    let carol = people().carol;
    let r = link(&carol, pv, &oid(&n("/carol"), "c"), 1, None, 0);
    sign(&carol, &r).0.name().clone()
}

/// Dave, whose namespace is his root key's digest: his root and his member device.
fn dave() -> (Key, Key) {
    let ns = self_certifying::self_certifying_name(&Key::new("/x", 61).raw());
    let named = |tail: &str, seed| {
        let mut k = Key::new("/x", seed);
        k.name = n(tail)
            .components()
            .iter()
            .fold(ns.clone(), |n, c| n.append_component(c.clone()));
        k
    };
    (named("/KEY/root", 61), named("/member/d/KEY/1", 62))
}

#[tokio::test]
async fn pc5_a_removed_writer_s_context_is_wanted_while_a_cut_keeps_something() {
    let s = setup().await;
    let (root, phone) = dave();
    let d = &s.d;
    d.certs.insert(phone.certified_by(&root, 0, u64::MAX));
    let pen = Pen::new(&phone);
    let o = oid(&root.person(), "x");
    // K1's version, which had listed him, is out of force with its key.
    let mut listing = body(&[&s.pp.bob]);
    listing.writers.push(root.person());
    listing.writers.sort();
    let po = oid(&n("/o"), "photos");
    let k1 = Pen::new(&s.pp.k1);
    let (listed, listed_w) = k1.pol(&po, Vec::new(), &listing).await;
    d.adopt(revoking(&s.pp.o_root, 2, &s.pp.k1, &[]));
    let (v, vw) = pen.data(&listed, &o, b"x").await;
    let kept = cut_of(&phone, &s.p, 0, 1, vec![tip(&v, 1, &vw)]);
    // The one version in force lists him nowhere: it only removes him.
    let only = |e: Removal| {
        let mut b = with_removal(body(&[&s.pp.bob]), e);
        b.scope = vec![Name::root()];
        b
    };
    let k3 = Pen::new(&s.pp.k3);
    let (_, bare) = k3
        .pol(&po, Vec::new(), &only(removal_of(&phone, None)))
        .await;
    d.take(&[bare]).await;
    assert_eq!(
        unproven(&d.judge(&v).await),
        vec![v.name().clone()],
        "the cut keeps nothing: only the version"
    );
    // A device that joins now: the one version in force removes him with a cut.
    let d = &Device::new(&s.pp, &s.pp.k2).await;
    d.certs.insert(phone.certified_by(&root, 0, u64::MAX));
    d.adopt(revoking(&s.pp.o_root, 2, &s.pp.k1, &[]));
    let (_, cut) = k3.pol(&po, Vec::new(), &only(kept)).await;
    d.take(&[cut, listed_w]).await;
    let word = |c: NameComponent| {
        root.person()
            .append_component(NameComponent::keyword(Bytes::from_static(b"trust-context")))
            .append_component(c)
    };
    let contexts = [
        word(NameComponent::version(1)),
        word(NameComponent::keyword(Bytes::from_static(b"metadata"))),
    ];
    match d.admit(&vw).await.unwrap() {
        Admitted::Pending { want } => {
            assert!(contexts.iter().all(|c| want.contains(c)), "{want:?}");
        }
        other => panic!("{other:?}"),
    }
    d.policy.refresh().await.unwrap();
    let wanted: Vec<Name> = d.policy.wanted(&s.p).into_iter().map(|(n, _)| n).collect();
    assert!(contexts.iter().all(|c| wanted.contains(c)), "{wanted:?}");
    // Adopted by name, from its genesis.
    let ctx = SignedTrustContext::hierarchical(root.person())
        .with_version(1)
        .schema_authoritative();
    let mut schema = TrustSchema::new();
    for signer in ["KEY/<k>", "member/<d>/KEY/<k>"] {
        let rule = format!("/user/<h>/<**r> => /user/<h>/{signer}");
        schema.add_rule(SchemaRule::parse(&rule).unwrap());
    }
    ctx.set_schema(schema);
    let mgr = SecurityManager::new();
    mgr.generate_ed25519_from_seed(root.name.clone(), &[61; 32])
        .unwrap();
    let anchor = mgr
        .issue_self_signed(&root.name, Bytes::copy_from_slice(&root.raw()), u64::MAX)
        .unwrap();
    assert!(ctx.add_anchor(anchor));
    let signed = ctx
        .sign_into_data(&Ed25519Signer::from_seed(&[61; 32], root.name.clone()))
        .unwrap();
    let genesis = self_certifying::Genesis::open_received(&signed)
        .await
        .unwrap();
    let held = Arc::clone(genesis.context());
    d.keyring.adopt_genesis(&genesis, held).unwrap();
    d.policy.take_changed();
    assert_eq!(told(d).await, these(&[(&s.p, o.pid())]));
    assert!(valid(&d.judge(&v).await));
}

fn removal_of(who: &Key, cuts: Option<Cut>) -> Removal {
    Removal {
        person: who.person(),
        rid: [1; 16],
        cuts: cuts.into_iter().collect(),
    }
}

/// Bob's removal in force on a new device, over `cut`.
async fn cut_device(s: &super::judge::S, e: Removal, caps: Caps) -> (Device, VersionName) {
    let d = Device::new(&s.pp, &s.pp.k3).await;
    d.policy.set_caps(caps);
    let owner = Pen::new(&s.pp.k1);
    let (r, _) = owner
        .pol(
            &oid(&n("/o"), "photos"),
            vec![s.pv.clone()],
            &with_removal(body(&[]), e),
        )
        .await;
    d.take(&[s.pv_wire()]).await;
    d.carry(&owner.objects, &r).await;
    d.policy.refresh().await.unwrap();
    d.policy.take_changed();
    (d, r)
}

const EIGHT: Caps = Caps {
    steps: 8,
    ..Caps::DEFAULT
};

/// The walk of a cut goes on at each `refresh`, whatever its tips are.
#[tokio::test]
async fn pc7_a_walk_goes_on_past_the_step_cap() {
    let s = setup().await;
    // The links are out of the policy's scope, so only the lowest version is walked for.
    let near = oid(&n("/bob"), "near");
    let far = oid(&n("/bob"), "far");
    let mut b = body(&[&s.pp.bob]);
    b.scope = vec![near.pid(), oid(&n("/o"), "photos").pid()];
    let narrow = s.owner.change(&s.p, b.clone()).await;
    let pv = &narrow;
    let bob = &s.pp.bob;
    let low = sign(bob, &link(bob, pv, &near, 1, None, 0));
    let mut links = vec![low.clone()];
    for seq in 2..=21u64 {
        let up = links.last().unwrap().0.name().clone();
        links.push(sign(bob, &link(bob, pv, &far, seq, Some(&up), 0)));
    }
    let top = links.last().unwrap();
    let scoped = |e: Removal| {
        let mut r = with_removal(b.clone(), e);
        r.writers.clear();
        r
    };
    // Twelve more tips, each ending at once.
    let ended: Vec<_> = (0..12u16)
        .map(|i| sign(bob, &link(bob, pv, &far, 21, None, 100 + i)))
        .collect();
    let tips = |all: bool| {
        let mut t = vec![tip(&top.0, 21, &top.1)];
        if all {
            t.extend(ended.iter().map(|(v, w)| tip(v, 21, w)));
        }
        t
    };
    for all in [false, true] {
        let d = Device::new(&s.pp, &s.pp.k3).await;
        d.policy.set_caps(EIGHT);
        let owner = Pen::new(&s.pp.k1);
        let (r, _) = owner
            .pol(
                &oid(&n("/o"), "photos"),
                vec![s.pv.clone(), narrow.clone()],
                &scoped(cut_of(bob, &s.p, 0, 21, tips(all))),
            )
            .await;
        d.take(&[s.pv_wire(), s.owner.wire(narrow.name())]).await;
        d.carry(&owner.objects, &r).await;
        d.take(&wires(&links)).await;
        if all {
            d.take(&wires(&ended)).await;
        }
        for call in 1..=3 {
            assert!(!d.policy.st().valid.contains(low.0.name()), "call {call}");
            d.policy.refresh().await.unwrap();
            let edge = d.policy.next_edge();
            if call < 3 {
                assert_eq!(
                    edge,
                    Some(clock()),
                    "call {call}, all {all}: {:?} {}",
                    d.judge(&low.0).await,
                    d.policy.walk_steps()
                );
            } else {
                assert_eq!(edge, None);
            }
        }
        assert!(d.policy.st().valid.contains(low.0.name()));
        assert_eq!(d.policy.walk_steps(), 20, "each link once");
        // The index is durable: nothing is walked again.
        let certs = Arc::clone(&d.certs);
        let d = d.restart(certs).await;
        d.policy.refresh().await.unwrap();
        assert!(valid(&d.judge(&low.0).await));
        assert_eq!(d.policy.walk_steps(), 0);
    }
}

#[tokio::test]
async fn pc7_sibling_tips_write_each_link_once() {
    let s = setup().await;
    let bob = &s.pp.bob;
    let bo = oid(&n("/bob"), "x");
    let mut links: Vec<(VersionName, Bytes)> = Vec::new();
    for seq in 1..=1_000u64 {
        let up = links.last().map(|(v, _)| v.name().clone());
        links.push(sign(bob, &link(bob, &s.pv, &bo, seq, up.as_ref(), 0)));
    }
    let up = links.last().unwrap().0.name().clone();
    let tips: Vec<_> = (0..256u16)
        .map(|i| sign(bob, &link(bob, &s.pv, &bo, 1_001, Some(&up), i)))
        .collect();
    let named = tips.iter().map(|(v, w)| tip(v, 1_001, w)).collect();
    let (d, _) = cut_device(&s, cut_of(bob, &s.p, 0, 1_001, named), Caps::DEFAULT).await;
    d.take(&wires(&links)).await;
    d.take(&wires(&tips)).await;
    let writes = d.records.writes();
    d.policy.refresh().await.unwrap();
    assert!(valid(&d.judge(&links[0].0).await));
    let steps = d.policy.walk_steps();
    assert!(steps <= 1_000 + 256, "{steps} steps");
    let wrote = d.records.writes() - writes;
    assert!(wrote <= steps + 1, "{wrote} records for {steps} links");
}

/// Every point a walk stopped at wakes what lies below it.
#[tokio::test]
async fn pc7_the_second_tip_decides_when_it_can_go_on() {
    let s = setup().await;
    let bob = &s.pp.bob;
    let bo = oid(&n("/bob"), "x");
    let never = sign(bob, &link(bob, &s.pv, &bo, 8, None, 999)).0;
    let low = sign(bob, &link(bob, &s.pv, &bo, 1, None, 0));
    let mid = sign(bob, &link(bob, &s.pv, &bo, 2, Some(low.0.name()), 0));
    let dead = sign(bob, &link(bob, &s.pv, &bo, 9, Some(never.name()), 1));
    let live = sign(bob, &link(bob, &s.pv, &bo, 9, Some(mid.0.name()), 2));
    let e = || {
        cut_of(
            bob,
            &s.p,
            0,
            9,
            vec![tip(&dead.0, 9, &dead.1), tip(&live.0, 9, &live.1)],
        )
    };
    let (d, _) = cut_device(&s, e(), Caps::DEFAULT).await;
    d.take(&[dead.1.clone(), live.1.clone(), low.1.clone()])
        .await;
    d.policy.refresh().await.unwrap();
    let want = unproven(&d.judge(&low.0).await);
    assert!(want.contains(never.name()) && want.contains(mid.0.name()));
    let wanted: Vec<Name> = d.policy.wanted(&s.p).into_iter().map(|(n, _)| n).collect();
    assert!(wanted.contains(never.name()) && wanted.contains(mid.0.name()));
    d.policy.take_changed();
    d.take(std::slice::from_ref(&mid.1)).await;
    assert_eq!(told(&d).await, these(&[(&s.p, bo.pid())]));
    assert!(d.policy.st().valid.contains(low.0.name()));
    // The budget spent: what it stopped at is not wanted, and still wakes it.
    let spent = Caps {
        budget: 0,
        ..Caps::DEFAULT
    };
    let (d, _) = cut_device(&s, e(), spent).await;
    d.take(&[dead.1.clone(), live.1.clone(), low.1.clone()])
        .await;
    d.policy.refresh().await.unwrap();
    assert!(unproven(&d.judge(&low.0).await).is_empty(), "nothing asked");
    d.take(std::slice::from_ref(&mid.1)).await;
    d.policy.refresh().await.unwrap();
    assert!(d.policy.st().valid.contains(low.0.name()));
}

#[tokio::test]
async fn pc7_another_copy_of_the_tip_and_a_link_that_breaks_the_chain() {
    let s = setup().await;
    let bob = &s.pp.bob;
    let bo = oid(&n("/bob"), "x");
    let low = sign(bob, &link(bob, &s.pv, &bo, 1, None, 0));
    let top = link(bob, &s.pv, &bo, 2, Some(low.0.name()), 0);
    let (one, other) = (copy(bob, &top, 0), copy(bob, &top, 1));
    let name = super::revoked::version(&one);
    let e = cut_of(bob, &s.p, 0, 2, vec![tip(&name, 2, &other)]);
    let (d, _) = cut_device(&s, e, Caps::DEFAULT).await;
    d.take(&[low.1.clone(), one]).await;
    d.policy.refresh().await.unwrap();
    refused(&d.judge(&low.0).await, AskOwner, 39);
    refused(&d.judge(&name).await, AskOwner, 39);
    d.policy.take_changed();
    d.take(&[other]).await;
    assert_eq!(told(&d).await, these(&[(&s.p, bo.pid())]));
    for v in [&low.0, &name] {
        assert!(d.policy.st().valid.contains(v.name()));
    }
    // A valid version names one that turns out to be no version before it.
    let d = &s.d;
    d.take(&[s.pv_wire()]).await;
    let high = sign(bob, &link(bob, &s.pv, &bo, 9, None, 0));
    let odd = sign(bob, &link(bob, &s.pv, &bo, 5, Some(high.0.name()), 0));
    d.take(&[odd.1]).await;
    d.policy.refresh().await.unwrap();
    assert!(d.policy.st().valid.contains(odd.0.name()));
    d.policy.take_changed();
    d.take(&[high.1]).await;
    assert_eq!(told(d).await, these(&[(&s.p, bo.pid())]));
    refused(&d.judge(&odd.0).await, FixRequest, 39);
}

/// Own versions written while the device's certificate is not held, and a stored version of
/// another, wait by their Names; a restart looks at them again.
#[tokio::test]
async fn pc7_a_stored_version_is_indexed_once_its_certificate_comes() {
    let s = setup().await;
    let d = Device::new(&s.pp, &s.pp.bob).await;
    d.take(&[s.pv_wire()]).await;
    let carol = Pen::new(&s.pp.carol);
    let (c, cw) = carol.data(&s.pv, &oid(&n("/carol"), "c"), b"c").await;
    d.certs.remove(&s.pp.bob.name);
    d.certs.remove(&s.pp.carol.name);
    d.objects.admit(cw).unwrap();
    let bo = oid(&n("/bob"), "x");
    let claim = d.claim(&s.p.pid).await;
    let mut own = Vec::new();
    for i in 0..300u32 {
        let v = d
            .objects
            .put(Draft {
                oid: Some(bo.clone()),
                kind: KIND_DATA_MIN,
                parents: Vec::new(),
                policy: Some(s.pv.clone()),
                claim: claim.clone(),
                value: ndn_object::Value::Plain(Bytes::copy_from_slice(&i.to_be_bytes())),
                path: None,
            })
            .await
            .unwrap();
        own.push(v);
    }
    d.policy.refresh().await.unwrap();
    assert!(!d.policy.known(&own[0]) && !d.policy.known(&c));
    let wanted: Vec<Name> = d.policy.wanted(&s.p).into_iter().map(|(n, _)| n).collect();
    assert!(wanted.contains(&s.pp.bob.name) && wanted.contains(&s.pp.carol.name));
    let certs = Arc::clone(&d.certs);
    let d = d.restart(certs).await;
    d.policy.refresh().await.unwrap();
    assert!(!d.policy.known(&own[0]), "looked at again, and not yet");
    for k in [&s.pp.bob, &s.pp.carol] {
        d.certs.insert(k.certified_by(
            &s.pp.roots[if k.seed == 21 { "bob" } else { "carol" }],
            0,
            u64::MAX,
        ));
        d.policy.fetched(&k.name).await;
    }
    assert!(d.policy.known(&c) && own.iter().all(|v| d.policy.known(v)));
    d.policy.refresh().await.unwrap();
    assert!(own.iter().all(|v| d.policy.st().valid.contains(v.name())));
}

/// A certificate's start and end are each told once, with no arrival at all.
#[tokio::test]
async fn pc7_the_clock_tells_a_certificate_s_start_and_end() {
    let s = setup().await;
    let d = &s.d;
    let real = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    };
    let t0 = real();
    set_clock(t0);
    let bob = &s.pp.roots["bob"];
    d.adopt(context(bob, 2).with_data_requires_cut("member"));
    let (from, until) = (t0 + 700, t0 + 1_400);
    d.certs.insert(
        s.pp.bob
            .certified_by(bob, from * 1_000_000, until * 1_000_000),
    );
    let bo = oid(&n("/bob"), "x");
    let (v, w) = s.bob.data(&s.pv, &bo, b"x").await;
    d.take(&[s.pv_wire()]).await;
    // Held by a raw put: a copy of a key not yet valid is not taken.
    d.objects.admit(w).unwrap();
    told(d).await;
    assert!(!d.policy.st().valid.contains(v.name()));
    let mut seen = Vec::new();
    for _ in 0..2 {
        let edge = d.policy.next_edge().unwrap();
        seen.push(edge);
        let now = real();
        std::thread::sleep(std::time::Duration::from_millis(
            edge.saturating_sub(now) + 2,
        ));
        set_clock(real());
        assert_eq!(told(d).await, these(&[(&s.p, bo.pid())]), "at {edge}");
        assert_eq!(told(d).await, these(&[]));
    }
    assert_eq!(seen, vec![from, until + 1]);
    refused(&d.judge(&v).await, AskOwner, 38);
}

/// A policy body in pieces: wanted by its own Name until its envelope is admitted again,
/// which reads it; one that is no policy leaves the index. What the person forgot is not
/// fetched back.
#[tokio::test]
async fn pc7_a_body_in_pieces_is_read_once_and_the_forgotten_stays_so() {
    let s = setup().await;
    let d = &s.d;
    d.take(&[s.pv_wire()]).await;
    let k1 = Pen::new(&s.pp.k1);
    let po = oid(&n("/o"), "photos");
    let mut long = body(&[&s.pp.bob]);
    long.writers = (0..60).map(super::person).chain([n("/bob")]).collect();
    long.writers.sort();
    let good = long.encode();
    for (value, fine) in [
        (good.clone(), true),
        (Bytes::from(vec![0xff; 4_000]), false),
    ] {
        let claim = k1.claim(&s.p.pid, 1).await;
        let v = k1
            .objects
            .put(Draft {
                oid: Some(po.clone()),
                kind: KIND_POL,
                parents: vec![s.pv.clone()],
                policy: None,
                claim,
                value: ndn_object::Value::Plain(value),
                path: None,
            })
            .await
            .unwrap();
        let w = k1.wire(&v);
        d.take(std::slice::from_ref(&w)).await;
        let bo = oid(&n("/bob"), if fine { "good" } else { "bad" });
        let (b, bw) = s.bob.data(&v, &bo, b"b").await;
        d.take(&[bw]).await;
        d.policy.refresh().await.unwrap();
        assert_eq!(unproven(&d.judge(&v).await), vec![v.name().clone()]);
        assert_eq!(unproven(&d.judge(&b).await), vec![v.name().clone()]);
        let wants = |d: &Device| d.policy.wanted(&s.p).iter().any(|(n, _)| n == v.name());
        assert!(wants(d));
        for full in k1.objects.store().held(&v.object_prefix()) {
            if !full.has_prefix(v.name()) {
                let piece = k1.objects.store().fetch(&full).unwrap().unwrap();
                d.objects.store().insert(piece).unwrap();
            }
        }
        d.policy.take_changed();
        let again = d.admit(&w).await;
        assert_eq!(again.is_ok(), fine, "{again:?}");
        let expect = [(&s.p, s.p.pid.clone()), (&s.p, bo.pid())];
        assert_eq!(told(d).await, these(if fine { &expect } else { &[] }));
        if fine {
            assert!(!wants(d));
            assert!(valid(&d.judge(&b).await));
        } else {
            assert!(!d.policy.known(&v));
        }
    }
    // Forgotten by the person.
    let (f, fw) = s.bob.data(&s.pv, &oid(&n("/bob"), "f"), b"f").await;
    d.take(&[fw]).await;
    d.policy.refresh().await.unwrap();
    let whole = full(&d.objects, &f);
    d.objects.store().forget(&whole, Forget::Whole).unwrap();
    d.certs
        .insert(s.pp.bob.certified_at(&s.pp.roots["bob"], 2, 0, u64::MAX));
    d.policy.refresh().await.unwrap();
    assert!(!d.policy.wanted(&s.p).iter().any(|(n, _)| n == f.name()));
}

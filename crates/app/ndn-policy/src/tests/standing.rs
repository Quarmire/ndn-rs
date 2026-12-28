//! pc10–pc12: which key may act now, the heads of several objects together, and the counter
//! that says whether an answer about a policy may be another one (`docs/specs/policy.md`,
//! Standing and authority).

use std::sync::atomic::Ordering;

use bytes::Bytes;
use ndn_object::{KIND_ACL, KIND_DATA_MIN, KIND_KEY, VersionName};
use ndn_packet::{Name, NameComponent};
use ndn_refusal::{NextStep, Reason, Refused};

use super::authority::{removal, with_removal};
use super::judge::{S, setup};
use super::sealed::lid;
use super::world::*;
use super::{is, n};
use crate::{Admitted, Caps, Signer};

const MS: u64 = 1_000_000;

fn signer(k: &Key) -> Signer {
    let c = k.name.components();
    Signer {
        key: k.name.clone(),
        key_digest: k.digest(),
        device: Name::from_components(c[..c.len() - 2].iter().cloned()),
        person: k.person(),
    }
}

#[track_caller]
fn stands_not(r: Result<u64, Refused>, class: NextStep, k: u8, says: &str) {
    let e = r.expect_err("does not stand");
    assert_eq!(e.reason, Reason::new(class, k), "{}", e.why);
    assert!(e.why.contains(says), "{}", e.why);
}

#[tokio::test]
async fn pc10_a_key_stands_by_its_whole_chain_now() {
    set_clock(1_000);
    let pp = people();
    let bob = signer(&pp.bob);
    let root = &pp.roots["bob"];
    let new = || Device::new(&pp, &pp.k3);
    let d = new().await;
    assert_eq!(d.policy.stands(&bob).unwrap(), u64::MAX);
    assert_eq!(d.policy.stands(&signer(root)).unwrap(), u64::MAX);
    // A guest and a node are no writing devices.
    let node = Key::new("/bob/node/r/KEY/7", 27);
    d.certs.insert(node.certified_by(root, 0, u64::MAX));
    for k in [&pp.guest, &node] {
        stands_not(
            d.policy.stands(&signer(k)),
            NextStep::AskOwner,
            34,
            "enrol the device",
        );
    }
    // Marked, and unmarked again.
    d.mark(&pp.bob, 500);
    stands_not(d.policy.stands(&bob), NextStep::AskOwner, 38, "");
    assert!(d.marks.unsuspect(&pp.bob.name).unwrap());
    assert!(d.policy.stands(&bob).is_ok());
    // Revoked: on until the adoption, not after it.
    d.adopt(revoking(root, 2, &pp.bob, &[]));
    stands_not(d.policy.stands(&bob), NextStep::AskOwner, 38, "");

    // Its certificate has an end; a renewed one held goes on.
    let d = new().await;
    d.certs.remove(&pp.bob.name);
    stands_not(
        d.policy.stands(&bob),
        NextStep::RetryLater,
        37,
        &pp.bob.name.to_string(),
    );
    d.certs
        .insert(pp.bob.certified_at(root, 1, 500 * MS, 2_000 * MS));
    assert_eq!(d.policy.stands(&bob).unwrap(), 2_001);
    set_clock(2_000);
    assert_eq!(d.policy.stands(&bob).unwrap(), 2_001);
    set_clock(2_001);
    stands_not(d.policy.stands(&bob), NextStep::AskOwner, 38, "renew");
    d.certs
        .insert(pp.bob.certified_at(root, 2, 3_000 * MS, 9_000 * MS));
    stands_not(d.policy.stands(&bob), NextStep::AskOwner, 38, "renew");
    set_clock(3_000);
    assert_eq!(d.policy.stands(&bob).unwrap(), 9_001);
    // The certificate is of this public key, not of another under the same name.
    let thief = Key {
        name: pp.bob.name.clone(),
        seed: 99,
    };
    stands_not(
        d.policy.stands(&signer(&thief)),
        NextStep::RetryLater,
        37,
        &thief.name.to_string(),
    );
    set_clock(1_000);
}

#[tokio::test]
async fn pc10_an_issuer_revoked_ended_or_missing() {
    set_clock(1_000);
    let pp = people();
    let bob = signer(&pp.bob);
    let root = &pp.roots["bob"];
    let ca = Key::new("/bob/KEY/ca", 71);
    // Bob's device certified by the CA, and the CA by the root until 5 s.
    let new = || async {
        let d = Device::new(&pp, &pp.k3).await;
        d.certs.remove(&pp.bob.name);
        d.certs.insert(pp.bob.certified_at(&ca, 1, 0, 9_000 * MS));
        d
    };
    let d = new().await;
    let of_ca = || ca.certified_by(root, 0, 5_000 * MS);
    d.certs.insert(of_ca());
    assert_eq!(d.policy.stands(&bob).unwrap(), 5_001, "the first to end");
    set_clock(5_001);
    stands_not(d.policy.stands(&bob), NextStep::AskOwner, 38, "renew");
    set_clock(1_000);
    d.adopt(revoking(root, 2, &ca, &[]));
    stands_not(
        d.policy.stands(&bob),
        NextStep::AskOwner,
        38,
        &ca.name.to_string(),
    );
    // Another certificate of the same key, past the revoked issuer.
    d.certs.insert(pp.bob.certified_at(root, 2, 0, 7_000 * MS));
    assert_eq!(d.policy.stands(&bob).unwrap(), 7_001);

    // The CA's certificate is not held: nothing to find while nothing is revoked.
    let d = new().await;
    assert_eq!(d.policy.stands(&bob).unwrap(), 9_001);
    d.adopt(revoking(root, 2, &pp.guest, &[]));
    stands_not(
        d.policy.stands(&bob),
        NextStep::RetryLater,
        37,
        &ca.name.to_string(),
    );
    d.certs.insert(of_ca());
    assert_eq!(d.policy.stands(&bob).unwrap(), 5_001);
}

/// Every order of `0..len`.
fn orders(len: usize) -> Vec<Vec<usize>> {
    if len == 0 {
        return vec![Vec::new()];
    }
    let shorter = orders(len - 1);
    (0..len)
        .flat_map(|at| {
            shorter.iter().map(move |o| {
                let mut o = o.clone();
                o.insert(at, len - 1);
                o
            })
        })
        .collect()
}

#[tokio::test]
async fn pc11_several_objects_heads_are_ranked_together() {
    let s = setup().await;
    let everyone = body(&[&s.pp.bob, &s.pp.carol]);
    let pv = s.owner.change(&s.p, everyone).await;
    let carol = Pen::new(&s.pp.carol);
    let (x, y) = (oid(&n("/bob"), "x"), oid(&n("/carol"), "y"));
    let absent = VersionName::parse(
        n("/carol")
            .append_component(NameComponent::keyword(Bytes::from_static(b"obj")))
            .append_component(y.pid().components()[0].clone())
            .append_component(y.pid().components()[1].clone())
            .append_component(NameComponent::new(162, Bytes::from_static(&[9; 32]))),
    )
    .unwrap();
    let b1 = s.bob.data(&pv, &x, b"b1").await;
    let k = KIND_DATA_MIN;
    let c1 = carol.put(&pv, &x, k, vec![b1.0.clone()], 1, b"c1").await;
    let c2 = carol.put(&pv, &y, k, vec![absent.clone()], 1, b"c2").await;
    let b3 = s.bob.data(&pv, &y, b"b3").await;
    let all = [&b1, &c1, &c2, &b3];
    // Everything but what `c1` names, highest signed-region digest first.
    let mut heads = [&c1, &c2, &b3];
    heads.sort_by_key(|(_, w)| std::cmp::Reverse(signed_digest(w)));
    let want: Vec<VersionName> = heads.iter().map(|(v, _)| v.clone()).collect();
    let (xp, yp) = (x.pid(), y.pid());
    for order in orders(all.len()) {
        let d = Device::new(&s.pp, &s.pp.k3).await;
        d.take(&[s.pv_wire(), s.owner.wire(pv.name())]).await;
        for i in &order {
            d.take(std::slice::from_ref(&all[*i].1)).await;
        }
        for of in [
            vec![xp.clone(), yp.clone()],
            vec![yp.clone(), xp.clone(), yp.clone()],
        ] {
            let h = d.policy.heads_at(&s.p, &of).await.unwrap();
            assert_eq!(h.all, want, "{order:?}");
            assert_eq!(h.winner, want.first().cloned());
            assert_eq!(h.missing_parents, vec![absent.name().clone()]);
        }
        let one = d
            .policy
            .heads_at(&s.p, std::slice::from_ref(&xp))
            .await
            .unwrap();
        assert_eq!(one, d.policy.heads(&s.p, &xp).await.unwrap());
        assert_eq!(one.all, vec![c1.0.clone()]);
        assert!(d.policy.heads_at(&s.p, &[]).await.unwrap().all.is_empty());
    }
}

/// A writer's nine heads over two objects: her highest eight come first, as for one object.
#[tokio::test]
async fn pc11_a_writer_has_eight_places_over_all_of_them() {
    let s = setup().await;
    let d = &s.d;
    d.take(&[s.pv_wire()]).await;
    let (x, y) = (oid(&n("/bob"), "x"), oid(&n("/bob"), "y"));
    let owner = Pen::new(&s.pp.k1);
    let mut wires = Vec::new();
    for i in 0..9u8 {
        let o = if i % 2 == 0 { &x } else { &y };
        wires.push(s.bob.data(&s.pv, o, &[i]).await);
    }
    let own = owner.data(&s.pv, &y, b"o").await;
    d.take(&wires.iter().map(|w| w.1.clone()).collect::<Vec<_>>())
        .await;
    d.take(std::slice::from_ref(&own.1)).await;
    let h = d.policy.heads_at(&s.p, &[x.pid(), y.pid()]).await.unwrap();
    assert_eq!((h.all.len(), h.omitted), (10, 0));
    let lowest = wires.iter().min_by_key(|(_, w)| signed_digest(w)).unwrap();
    assert!(h.all.contains(&lowest.0));
}

/// The numbers a call starts from: the policy's authority and `changes`' tick.
struct Watch<'a> {
    d: &'a Device,
    s: &'a S,
    rx: tokio::sync::watch::Receiver<u64>,
    at: u64,
}

impl<'a> Watch<'a> {
    fn new(s: &'a S, d: &'a Device) -> Self {
        let rx = d.policy.changes();
        let at = d.policy.authority(&s.p).load(Ordering::SeqCst);
        Watch { d, s, rx, at }
    }

    /// Whether the authority moved since the last call; if so, `changes` ticked.
    #[track_caller]
    fn moved(&mut self) -> bool {
        let now = self.d.policy.authority(&self.s.p).load(Ordering::SeqCst);
        assert!(now >= self.at, "it only rises");
        let moved = std::mem::replace(&mut self.at, now) != now;
        let ticked = self.rx.has_changed().unwrap();
        self.rx.mark_unchanged();
        assert!(ticked || !moved, "a move ticks");
        moved
    }

    /// Everything is judged, and nothing moves any more.
    async fn settle(&mut self) {
        self.d.policy.refresh().await.unwrap();
        self.d.policy.policy_heads(&self.s.p).await.unwrap();
        self.moved();
        self.d.policy.refresh().await.unwrap();
        assert!(!self.moved(), "settled");
    }
}

/// Nobody but the owner's devices moves the authority, and they do once by each version.
#[tokio::test]
async fn pc12_a_writer_s_list_or_key_and_a_copy_again_move_nothing() {
    let s = setup().await;
    let d = &s.d;
    d.take(&[s.pv_wire()]).await;
    let owner = Pen::new(&s.pp.k1);
    let list = owner
        .put(&s.pv, &lid(&s.p), KIND_ACL, vec![], 1, b"l")
        .await;
    let next = s.owner.change(&s.p, body(&[&s.pp.bob, &s.pp.carol])).await;
    let held = [s.pv_wire(), list.1, s.owner.wire(next.name())];
    d.take(&held).await;
    let mut w = Watch::new(&s, d);
    w.settle().await;
    for wire in &held {
        d.admit(wire).await.unwrap();
        assert!(!w.moved(), "the same copy again");
    }
    for (i, kind) in [KIND_ACL, KIND_KEY, ndn_object::KIND_CAP]
        .into_iter()
        .enumerate()
    {
        let mine = oid(&n("/bob"), &format!("k{i}"));
        let (_, wire) = s.bob.put(&s.pv, &mine, kind, vec![], 1, b"x").await;
        let e = d.admit(&wire).await.unwrap_err();
        assert!(is(&e, NextStep::FixRequest, 43), "{e:?}");
        assert!(!w.moved(), "a writer's version of kind {kind}");
    }
}

#[tokio::test]
async fn pc12_the_authority_moves_with_what_decides_and_with_nothing_else() {
    let s = setup().await;
    let (_, other) = s
        .owner
        .create(&oid(&n("/o"), "other"), body(&[&s.pp.bob]))
        .await;
    let d = &s.d;
    d.take(&[s.pv_wire(), s.owner.wire(other.name())]).await;
    let other = d.policy.authority(&crate::PolicyId::of(&other));
    let mut w = Watch::new(&s, d);
    w.settle().await;
    let others = other.load(Ordering::SeqCst);
    let handle = d.policy.authority(&s.p);

    // Data: stored, judged, valid; never the authority, but told.
    let bo = oid(&n("/bob"), "x");
    let mut data = Vec::new();
    for i in 0..20u8 {
        data.push(s.bob.data(&s.pv, &bo, &[i]).await);
    }
    let changed = d.policy.changes();
    d.take(&data.iter().map(|x| x.1.clone()).collect::<Vec<_>>())
        .await;
    d.policy.refresh().await.unwrap();
    assert!(valid(&d.judge(&data[0].0).await));
    assert!(changed.has_changed().unwrap(), "an object changed");
    assert!(!w.moved(), "a data version");

    // A list and a key packet: when `admit` returns, and again when they come to be valid,
    // which with their policy version still to come is only then.
    let p2 = s.owner.change(&s.p, body(&[&s.pp.bob, &s.pp.carol])).await;
    let owner = Pen::new(&s.pp.k1);
    let list = owner.put(&p2, &lid(&s.p), KIND_ACL, vec![], 1, b"l").await;
    let packet = {
        let mut o = lid(&s.p);
        o.readable = vec![
            NameComponent::generic(Bytes::copy_from_slice(&list.0.digest())),
            NameComponent::generic(Bytes::from_static(&[3; 16])),
        ];
        owner.put(&p2, &o, KIND_KEY, vec![], 1, b"k").await
    };
    for (v, what) in [(&list, "list"), (&packet, "packet")] {
        d.take(std::slice::from_ref(&v.1)).await;
        assert!(w.moved(), "a {what} is admitted");
        d.policy.refresh().await.unwrap();
        assert!(!w.moved(), "and waits for its policy version");
    }
    let before = d.policy.st().judgements;
    d.take(&[s.owner.wire(p2.name())]).await;
    assert!(w.moved(), "a policy version is admitted");
    assert_eq!(handle.load(Ordering::SeqCst), w.at, "one counter");
    d.policy.policy_heads(&s.p).await.unwrap();
    assert!(w.moved(), "and in force");
    d.policy.refresh().await.unwrap();
    assert!(w.moved(), "the list and the packet are valid");
    assert!(d.policy.st().judgements > before);
    w.settle().await;

    // A list more judges itself and no data version.
    let more = owner
        .put(&p2, &lid(&s.p), KIND_ACL, vec![list.0.clone()], 1, b"m")
        .await;
    let before = d.policy.st().judgements;
    d.take(std::slice::from_ref(&more.1)).await;
    d.policy.refresh().await.unwrap();
    assert_eq!(d.policy.st().judgements, before + 1);
    assert!(w.moved());

    // A removal: before anybody asks.
    let gone = with_removal(body(&[&s.pp.carol]), removal("/bob", 1, None));
    let gone = s.owner.change(&s.p, gone).await;
    d.take(&[s.owner.wire(gone.name())]).await;
    assert!(w.moved(), "a removal is admitted");
    assert!(
        d.policy
            .members(&s.p)
            .await
            .unwrap()
            .removed
            .contains(&n("/bob"))
    );
    w.settle().await;

    // A hold begins, and ends with the version it waits for.
    let last = s
        .owner
        .change(
            &s.p,
            with_removal(body(&[&s.pp.carol, &s.pp.alice]), removal("/bob", 1, None)),
        )
        .await;
    let listed = full(&s.owner.objects, &last);
    d.adopt(revoking(&s.pp.o_root, 2, &s.pp.k1, &[listed]));
    assert!(d.policy.on_hold(&s.p).await.unwrap());
    assert!(w.moved(), "the hold begins");
    w.settle().await;
    d.take(&[s.owner.wire(last.name())]).await;
    assert!(w.moved());
    assert!(!d.policy.on_hold(&s.p).await.unwrap());
    assert!(w.moved(), "the hold ends");
    w.settle().await;

    // A revoked key's version, kept as a tombstone, then as a Name.
    d.policy.set_caps(Caps {
        tombs_per_key: 1,
        ..Caps::DEFAULT
    });
    let po = oid(&n("/o"), "photos");
    let mut kept = Vec::new();
    for k in [&s.pp.alice, &s.pp.mallory] {
        let v = owner.pol(&po, vec![s.pv.clone()], &body(&[k])).await;
        kept.push(d.admit(&v.1).await.unwrap());
        assert!(w.moved(), "{:?}", kept.last());
    }
    assert!(matches!(
        kept[..],
        [Admitted::Tombstoned(_), Admitted::Verified(_)]
    ));
    // Refused: nothing is held, nothing moved.
    w.settle().await;
    let theirs = s.bob.pol(&po, vec![], &body(&[])).await;
    let _ = d.admit(&theirs.1).await;
    let foreign = by_mallory(&s).await;
    assert!(is(
        &d.admit(&foreign).await.unwrap_err(),
        NextStep::FixRequest,
        43
    ));
    assert!(!w.moved());

    assert_eq!(other.load(Ordering::SeqCst), others, "the other policy's");
}

/// A `pol` version of `s`'s policy Mallory signed.
async fn by_mallory(s: &S) -> Bytes {
    let o = oid(&n("/o"), "photos");
    super::judge::by_hand(&s.pp.mallory, &n("/o"), b"pol", &o, 1, None, 1, None).1
}

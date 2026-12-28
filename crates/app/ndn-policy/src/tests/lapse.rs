//! pc6 and pc8: a version whose key's certificate is missing, forged or ended
//! (`docs/specs/policy.md`, §4.1 step 2 and "What a removal keeps outlives the certificate").

use std::sync::Arc;
use std::sync::atomic::Ordering;

use bytes::Bytes;
use ndn_object::{KIND_ACL, Oid, VersionName};
use ndn_refusal::NextStep::{AskOwner, FixRequest};
use ndn_security::CertCache;

use super::authority::{stream, with_removal};
use super::changes::{cut_of, link, sign, these, told};
use super::cut::tip;
use super::revoked::{copy, version};
use super::sealed::lid;
use super::world::*;
use super::{Raw, is, n, prefix, raw};
use crate::{
    Admitted, Caps, Cut, CutBound, FromPos, PolicyBody, PolicyId, Readmit, Removal, Verdict,
};

/// When Mallory's certificate ends (ms). The validator's own clock is the real one, far past
/// it: a device ends her certificate by holding this one.
pub(crate) const END: u64 = 5_000;

/// `O`'s phone owns `photos` with Bob and Mallory as writers; Mallory wrote a chain of six.
pub(crate) struct W {
    pub pp: People,
    pub owner: Device,
    pub p: PolicyId,
    pub pv: VersionName,
    pub o: Oid,
    pub raws: Vec<Raw>,
    pub vs: Vec<(VersionName, Bytes)>,
}

/// Mallory's `count` versions of `o` under `pv`, each naming the one before.
fn chain(k: &Key, pv: &VersionName, o: &Oid, count: u64) -> (Vec<Raw>, Vec<(VersionName, Bytes)>) {
    let (mut raws, mut vs) = (Vec::new(), Vec::<(VersionName, Bytes)>::new());
    for seq in 1..=count {
        let up = vs.last().map(|(v, _)| v.name().clone());
        let r = link(k, pv, o, seq, up.as_ref(), seq as u16);
        // Signed as `copy` signs its copy 0, so another copy differs in freshness alone.
        let w = copy(k, &r, 0);
        vs.push((version(&w), w));
        raws.push(r);
    }
    (raws, vs)
}

pub(crate) async fn world() -> W {
    set_clock(1_000);
    let pp = people();
    let owner = Device::new(&pp, &pp.k2).await;
    let (p, pv) = owner
        .create(&oid(&n("/o"), "photos"), body(&[&pp.bob, &pp.mallory]))
        .await;
    let o = oid(&n("/mallory"), "m");
    let (raws, vs) = chain(&pp.mallory, &pv, &o, 6);
    let w = W {
        pp,
        owner,
        p,
        pv,
        o,
        raws,
        vs,
    };
    w.lists_roles(&w.owner);
    w
}

impl W {
    /// Mallory's context lists her role among those whose data needs a valid certificate.
    fn lists_roles(&self, d: &Device) {
        d.adopt(context(&self.pp.roots["mallory"], 2).with_data_requires_cut("member"));
    }

    pub(crate) fn end(&self, d: &Device) {
        let root = &self.pp.roots["mallory"];
        d.certs
            .insert(self.pp.mallory.certified_by(root, 0, END * 1_000_000));
    }

    /// The tablet, knowing the policy.
    pub(crate) async fn device(&self, ended: bool) -> Device {
        let d = Device::new(&self.pp, &self.pp.k3).await;
        self.lists_roles(&d);
        if ended {
            self.end(&d);
        }
        d.take(&[self.owner.wire(self.pv.name())]).await;
        told(&d).await;
        d
    }

    pub(crate) fn wires(&self, r: std::ops::Range<usize>) -> Vec<Bytes> {
        self.vs[r].iter().map(|(_, w)| w.clone()).collect()
    }

    /// Mallory's removal keeping what lies below version `upto`.
    pub(crate) fn removal(&self, upto: u64) -> Removal {
        let (v, w) = &self.vs[upto as usize - 1];
        cut_of(&self.pp.mallory, &self.p, 0, upto, vec![tip(v, upto, w)])
    }

    /// The owner's removal of Mallory with `e`: its wire.
    pub(crate) async fn removed(&self, e: Removal) -> Bytes {
        let r = self
            .owner
            .change(&self.p, with_removal(body(&[&self.pp.bob]), e))
            .await;
        self.owner.wire(r.name())
    }

    async fn verdicts(&self, d: &Device) -> Vec<Verdict> {
        d.policy.refresh().await.unwrap();
        let mut out = Vec::new();
        for (v, _) in &self.vs {
            out.push(d.judge(v).await);
        }
        out
    }

    /// Versions 1 to `n` count, and the rest are neither valid nor held.
    pub(crate) async fn counts_to(&self, d: &Device, n: usize, what: &str) {
        for (i, v) in self.verdicts(d).await.iter().enumerate() {
            assert_eq!(valid(v), i < n, "{what}: version {}: {v:?}", i + 1);
        }
    }
}

/// Every order of `0..n`.
fn orders(n: usize) -> Vec<Vec<usize>> {
    if n == 0 {
        return vec![Vec::new()];
    }
    orders(n - 1)
        .into_iter()
        .flat_map(|o| {
            (0..n).map(move |at| {
                let mut o = o.clone();
                o.insert(at, n - 1);
                o
            })
        })
        .collect()
}

#[tokio::test]
async fn pc8a_a_removal_before_the_end_keeps_its_versions_after_it() {
    let w = world().await;
    let held = w.device(false).await;
    held.take(&w.wires(0..5)).await;
    let late = w.device(true).await;
    // Offered before the removal came: refused, and nothing stored.
    for wire in w.wires(0..5) {
        let e = late.admit(&wire).await.unwrap_err();
        assert!(is(&e, AskOwner, 38), "{e:?}");
    }
    assert!(late.policy.held_data(&w.p).await.unwrap().is_empty());
    assert!(late.objects.store().held(&n("/mallory")).is_empty());
    let r = w.removed(w.removal(5)).await;
    held.take(std::slice::from_ref(&r)).await;
    w.counts_to(&held, 5, "removed, not ended").await;
    told(&held).await;
    w.end(&held);
    assert_eq!(told(&held).await, these(&[]), "the end changes nothing");
    w.counts_to(&held, 5, "ended").await;
    late.take(std::slice::from_ref(&r)).await;
    for (i, wire) in w.wires(0..5).iter().enumerate() {
        let a = late.admit(wire).await.unwrap();
        match a {
            // Below the tip, not held yet: it waits for it.
            Admitted::Pending { want } if i < 4 => {
                assert_eq!(want, vec![w.vs[4].0.name().clone()]);
            }
            Admitted::Stored(_) if i == 4 => {}
            other => panic!("version {}: {other:?}", i + 1),
        }
    }
    w.counts_to(&late, 5, "offered again").await;
    // Every order of the tip and three links, the lowest among them in turn.
    for (i, mut o) in orders(4).into_iter().enumerate() {
        o.iter_mut().for_each(|x| *x += 1);
        o.insert(i % 5, 0);
        let d = w.device(true).await;
        d.take(std::slice::from_ref(&r)).await;
        for &i in &o {
            d.policy.admit(w.vs[i].1.clone()).await.unwrap();
        }
        w.counts_to(&d, 5, &format!("order {o:?}")).await;
        if i == 7 {
            let certs = Arc::clone(&d.certs);
            let d = d.restart(certs).await;
            w.counts_to(&d, 5, "after a restart").await;
        }
    }
}

fn before(ms: u64) -> CutBound {
    CutBound {
        held_before_ms: Some(ms),
        upto: Vec::new(),
    }
}

#[tokio::test]
async fn pc8b_a_removal_after_the_end_brings_them_back() {
    let w = world().await;
    let d = w.device(false).await;
    d.take(&w.wires(0..5)).await;
    w.counts_to(&d, 5, "held").await;
    told(&d).await;
    w.end(&d);
    assert_eq!(told(&d).await, these(&[(&w.p, w.o.pid())]));
    refused(&d.judge(&w.vs[0].0).await, AskOwner, 38);
    let mallory = n("/mallory");
    let e = d
        .policy
        .removal_cut(&w.p, &mallory, before(END - 1))
        .await
        .unwrap_err();
    assert!(is(&e, FixRequest, 42), "{e:?}");
    let cut = d
        .policy
        .removal_cut(&w.p, &mallory, before(END))
        .await
        .unwrap();
    assert_eq!(cut.cuts, w.removal(5).cuts);
    assert!(cut.left_out.is_empty());
    let r = d
        .change(
            &w.p,
            with_removal(
                body(&[&w.pp.bob]),
                Removal {
                    cuts: cut.cuts,
                    ..w.removal(5)
                },
            ),
        )
        .await;
    assert!(valid(&d.judge(&r).await));
    assert_eq!(
        told(&d).await,
        these(&[(&w.p, w.p.pid.clone()), (&w.p, w.o.pid())])
    );
    assert_eq!(told(&d).await, these(&[]), "once");
    w.counts_to(&d, 5, "removed after the end").await;

    // What is left out though it may count: a version still `Unproven`, a link not held.
    let d = w.device(false).await;
    d.take(&[w.vs[0].1.clone(), w.vs[3].1.clone()]).await;
    let absent = w
        .owner
        .change(&w.p, body(&[&w.pp.bob, &w.pp.mallory]))
        .await;
    let waits = sign(
        &w.pp.mallory,
        &link(&w.pp.mallory, &absent, &w.o, 9, None, 9),
    );
    d.take(std::slice::from_ref(&waits.1)).await;
    let at = |upto| CutBound {
        held_before_ms: None,
        upto: vec![(stream(&w.pp.mallory, &w.p.pid, 0), upto)],
    };
    let of = async |b| {
        let mut l = d
            .policy
            .removal_cut(&w.p, &mallory, b)
            .await
            .unwrap()
            .left_out;
        l.sort();
        l
    };
    let mut both = vec![w.vs[2].0.name().clone(), waits.0.name().clone()];
    both.sort();
    assert_eq!(of(at(9)).await, both);
    assert_eq!(of(at(4)).await, vec![w.vs[2].0.name().clone()]);
}

/// A person recovers: the CA of her device is revoked, and the new certificate is not here yet.
/// What she wrote is refused only until it comes, so a removal's cut names it as left out.
#[tokio::test]
async fn pc8b_what_waits_for_a_new_certificate_is_left_out_by_name() {
    let w = world().await;
    let (m, root) = (&w.pp.mallory, &w.pp.roots["mallory"]);
    let ca = Key::new("/mallory/KEY/ca", 47);
    let d = w.device(false).await;
    d.certs.insert(ca.certified_by(root, 0, u64::MAX));
    d.certs.insert(m.certified_by(&ca, 0, u64::MAX));
    d.take(&w.wires(0..3)).await;
    assert!(valid(&d.judge(&w.vs[0].0).await));
    d.adopt(revoking(root, 3, &ca, &[]));
    for (v, _) in &w.vs[..3] {
        refused(&d.judge(v).await, AskOwner, 38);
    }
    let bound = CutBound {
        held_before_ms: None,
        upto: vec![(stream(m, &w.p.pid, 0), 9)],
    };
    let cut = (d.policy.removal_cut(&w.p, &m.person(), bound.clone()).await).unwrap();
    let mut all: Vec<_> = w.vs[..3].iter().map(|(v, _)| v.name().clone()).collect();
    all.sort();
    assert_eq!(cut.left_out, all);
    // It came: they are kept.
    d.certs.insert(m.certified_by(root, 0, u64::MAX));
    let cut = d
        .policy
        .removal_cut(&w.p, &m.person(), bound)
        .await
        .unwrap();
    assert!(cut.left_out.is_empty() && !cut.cuts.is_empty());
}

/// Carol's key has records, but of what she wrote here none, as held copies leave none: a bound
/// by time keeps none of it and names all of it.
#[tokio::test]
async fn pc8b_what_has_no_record_is_left_out_by_name() {
    let w = world().await;
    let (m, root) = (&w.pp.mallory, &w.pp.roots["mallory"]);
    let new = Key::new("/mallory/member/e/KEY/2", 48);
    let d = w.device(false).await;
    d.certs.insert(new.certified_by(root, 0, u64::MAX));
    // A policy of her own, whose version is recorded.
    set_clock(1_000);
    let pen = Pen::new(&new);
    let (_, own) = pen
        .pol(&oid(&m.person(), "own"), Vec::new(), &body(&[]))
        .await;
    d.take(&[own]).await;
    let (v, wire) = Pen::new(&new).data(&w.pv, &w.o, b"here").await;
    d.take(&w.wires(0..5)).await;
    d.take(&[wire]).await;
    assert!(valid(&d.judge(&v).await));
    let recorded = |k: &Key| {
        let bound = ndn_security::RecordBound {
            held_before_ms: Some(END),
        };
        d.policy.inner.trust.recorded(&k.name, bound).unwrap().0
    };
    assert_eq!(recorded(&new).len(), 1, "her policy alone");
    // Another key of hers has ended, so the bound is no wrong one.
    w.end(&d);
    let cut = d.policy.removal_cut(&w.p, &m.person(), before(END)).await;
    let cut = cut.unwrap();
    assert_eq!(cut.cuts, w.removal(5).cuts);
    assert_eq!(cut.left_out, vec![v.name().clone()]);
}

/// Two public keys under one of Carol's key Names: each has its own records, and her removal by
/// a time goes through.
#[tokio::test]
async fn pc8b_two_public_keys_under_one_name_stop_no_removal() {
    let w = world().await;
    let (m, root) = (&w.pp.mallory, &w.pp.roots["mallory"]);
    let d = w.device(false).await;
    let twin = Key::new(&m.name.to_string(), 49);
    let mut expect = Vec::new();
    set_clock(1_000);
    let again = twin.certified_at(root, 2, 0, u64::MAX);
    d.certs.insert(again);
    for k in [m, &twin] {
        let (v, wire) = Pen::new(k).data(&w.pv, &w.o, &k.digest()).await;
        d.take(std::slice::from_ref(&wire)).await;
        let data = ndn_packet::Data::decode(wire).unwrap();
        assert!(matches!(
            d.validator.validate_durable(&data).await,
            ndn_security::ValidationResult::Valid(_)
        ));
        expect.push((stream(k, &w.p.pid, 0), v.name().clone()));
    }
    set_clock(9_000);
    let cut = d.policy.removal_cut(&w.p, &m.person(), before(END)).await;
    let cut = cut.unwrap();
    let mut kept: Vec<_> = (cut.cuts.iter())
        .flat_map(|c| c.tips.iter().map(|t| (c.stream.clone(), t.name.clone())))
        .collect();
    kept.sort();
    expect.sort();
    assert_eq!(kept, expect);
    assert!(cut.left_out.is_empty());
}

/// She enrols another device and writes once: that key has no record before the bound, so
/// nothing of it is kept, it is named, and it doesn't stop the removal once the owner agrees.
#[tokio::test]
async fn pc8b_a_new_key_stops_no_removal() {
    let w = world().await;
    let (m, root) = (&w.pp.mallory, &w.pp.roots["mallory"]);
    let d = w.device(false).await;
    let new = Key::new("/mallory/member/e/KEY/2", 48);
    d.certs.insert(new.certified_by(root, 0, u64::MAX));
    let (v, wire) = Pen::new(&new).data(&w.pv, &w.o, b"late").await;
    d.take(&w.wires(0..5)).await;
    d.take(&[wire]).await;
    assert!(valid(&d.judge(&v).await));
    w.end(&d);
    let cut = d.policy.removal_cut(&w.p, &m.person(), before(END)).await;
    let cut = cut.unwrap();
    assert_eq!(cut.cuts, w.removal(5).cuts);
    assert_eq!(cut.left_out, vec![v.name().clone()]);
}

/// What a thief of the ended key signs now: nothing of it is taken, or listed by a later cut.
#[tokio::test]
async fn pc8c_nothing_signed_after_the_end_is_taken() {
    let w = world().await;
    let m = &w.pp.mallory;
    let d = w.device(true).await;
    d.take(&[w.removed(w.removal(5)).await]).await;
    d.take(&[w.vs[4].1.clone()]).await;
    let forged = [
        w.vs[5].clone(),
        sign(m, &link(m, &w.pv, &w.o, 3, Some(w.vs[1].0.name()), 77)),
        sign(m, &link(m, &w.pv, &w.o, 5, Some(w.vs[3].0.name()), 78)),
    ];
    for order in [false, true] {
        if order {
            // Again once the whole chain is held and walked.
            d.take(&w.wires(0..4)).await;
        }
        for (v, wire) in &forged {
            match d.admit(wire).await {
                Err(e) => assert!(is(&e, AskOwner, 38), "{e:?}"),
                Ok(Admitted::Pending { .. }) => assert!(!order, "decided once walked"),
                other => panic!("{other:?}"),
            }
            assert!(!d.policy.known(v));
        }
    }
    w.counts_to(&d, 5, "the kept ones").await;
    let all = CutBound {
        held_before_ms: None,
        upto: vec![(stream(m, &w.p.pid, 0), 100)],
    };
    let again = d.policy.removal_cut(&w.p, &m.person(), all).await.unwrap();
    assert_eq!(again.cuts, w.removal(5).cuts);

    // A list version of hers on the chain is never taken, and what lies below it waits.
    let low = sign(m, &link(m, &w.pv, &w.o, 1, None, 1));
    let list = Raw {
        prefix: prefix(&m.person(), b"acl", &lid(&w.p)),
        kind: KIND_ACL,
        ..link(m, &w.pv, &w.o, 2, Some(low.0.name()), 2)
    };
    let list = sign(m, &list);
    let top = sign(m, &link(m, &w.pv, &w.o, 3, Some(list.0.name()), 3));
    let w2 = world().await;
    let d = w2.device(true).await;
    let e = cut_of(m, &w2.p, 0, 3, vec![tip(&top.0, 3, &top.1)]);
    d.take(&[w2.removed(e).await, top.1.clone()]).await;
    let e = d.admit(&list.1).await.unwrap_err();
    assert!(is(&e, ndn_refusal::NextStep::FixRequest, 43), "{e:?}");
    match d.admit(&low.1).await.unwrap() {
        Admitted::Pending { want } => assert_eq!(want, vec![list.0.name().clone()]),
        other => panic!("{other:?}"),
    }
    d.policy.refresh().await.unwrap();
    assert!(valid(&d.judge(&top.0).await) && !d.policy.known(&low.0));
}

#[tokio::test]
async fn pc8d_without_a_removal_an_ended_key_counts_nowhere() {
    let w = world().await;
    let held = w.device(false).await;
    held.take(&w.wires(0..5)).await;
    w.end(&held);
    held.policy.refresh().await.unwrap();
    refused(&held.judge(&w.vs[0].0).await, AskOwner, 38);
    let late = w.device(true).await;
    let e = late.admit(&w.vs[0].1).await.unwrap_err();
    assert!(is(&e, AskOwner, 38), "{e:?}");
}

#[tokio::test]
async fn pc8e_a_readmitted_writer_keeps_what_the_cut_kept() {
    let w = world().await;
    let r = w.removed(w.removal(5)).await;
    let mut back = with_removal(body(&[&w.pp.bob]), w.removal(5));
    back.writers = vec![n("/bob"), n("/mallory")];
    back.readmits = vec![readmit(1, None)];
    let b = w.owner.change(&w.p, back).await;
    let d = w.device(true).await;
    d.take(&[r, w.owner.wire(b.name())]).await;
    for wire in w.wires(0..5).iter().rev() {
        d.take(std::slice::from_ref(wire)).await;
    }
    w.counts_to(&d, 5, "readmitted").await;
    let e = d.admit(&w.vs[5].1).await.unwrap_err();
    assert!(is(&e, AskOwner, 38), "a later one: {e:?}");
}

fn readmit(rid: u8, from: Option<FromPos>) -> Readmit {
    Readmit {
        person: n("/mallory"),
        rid: [rid; 16],
        from: from.into_iter().collect(),
    }
}

/// The end of the certificate is all a removal's cut outlives.
#[tokio::test]
async fn pc8f_every_other_refusal_of_step_2_stands() {
    let w = world().await;
    let r = w.removed(w.removal(5)).await;
    let root = &w.pp.roots["mallory"];
    let top = &w.vs[4];
    let roles = |v| context(root, v).with_data_requires_cut("member");
    // Not valid yet.
    let d = w.device(false).await;
    d.certs
        .insert(w.pp.mallory.certified_by(root, u64::MAX - 1, u64::MAX));
    d.take(std::slice::from_ref(&r)).await;
    let e = d.admit(&top.1).await.unwrap_err();
    assert!(is(&e, AskOwner, 38), "{e:?}");
    // Its issuer revoked.
    let d = w.device(true).await;
    let mid = Key::new("/mallory/KEY/7", 47);
    d.certs.remove(&w.pp.mallory.name);
    d.certs.insert(mid.certified_by(root, 0, u64::MAX));
    d.certs
        .insert(w.pp.mallory.certified_by(&mid, 0, END * 1_000_000));
    d.adopt(roles(3).with_revocation(mid.name.clone()));
    d.take(std::slice::from_ref(&r)).await;
    let e = d.admit(&top.1).await.unwrap_err();
    assert!(is(&e, AskOwner, 38), "{e:?}");
    // The key revoked too, without a cut.
    let d = w.device(true).await;
    d.take(&[r.clone(), top.1.clone()]).await;
    assert!(valid(&d.judge(&top.0).await));
    d.adopt(roles(3).with_revocation(w.pp.mallory.name.clone()));
    d.policy.refresh().await.unwrap();
    refused(&d.judge(&top.0).await, AskOwner, 38);
    // Another signer digest in `O_WSEQ`, under a cut that names it.
    let w = world().await;
    let d = w.device(true).await;
    let mut odd = link(&w.pp.mallory, &w.pv, &w.o, 1, None, 1);
    odd.digest = w.pp.bob.digest();
    let odd = raw(&w.pp.mallory.signer(), &odd);
    let v = version(&odd);
    let e = Removal {
        cuts: vec![Cut {
            stream: stream(&w.pp.bob, &w.p.pid, 0),
            runs: vec![(1, 1)],
            tips: vec![tip(&v, 1, &odd)],
        }],
        ..w.removal(5)
    };
    d.take(&[w.removed(e).await]).await;
    let e = d.admit(&odd).await.unwrap_err();
    assert!(is(&e, FixRequest, 46), "{e:?}");
}

#[tokio::test]
async fn pc8g_only_a_removal_of_the_writer_in_the_policy_counts() {
    let w = world().await;
    let top = &w.vs[4];
    // Bob's removal, whose cut names Mallory's stream.
    let d = w.device(true).await;
    let e = Removal {
        person: n("/bob"),
        ..w.removal(5)
    };
    let r = w
        .owner
        .change(&w.p, with_removal(body(&[&w.pp.mallory]), e))
        .await;
    d.take(&[w.owner.wire(r.name())]).await;
    let e = d.admit(&top.1).await.unwrap_err();
    assert!(is(&e, AskOwner, 38), "{e:?}");
    // Carol's policy of the same `pid` removes Mallory.
    let d = w.device(true).await;
    let carol = Pen::new(&w.pp.carol);
    let (_, other) = carol
        .pol(
            &oid(&n("/o"), "photos"),
            Vec::new(),
            &with_removal(body(&[&w.pp.bob]), w.removal(5)),
        )
        .await;
    d.take(&[other]).await;
    let e = d.admit(&top.1).await.unwrap_err();
    assert!(is(&e, AskOwner, 38), "{e:?}");
}

#[tokio::test]
async fn pc8h_a_kept_version_signed_again() {
    let w = world().await;
    let m = &w.pp.mallory;
    let d = w.device(true).await;
    d.take(&[w.removed(w.removal(5)).await]).await;
    d.take(&w.wires(0..5)).await;
    w.counts_to(&d, 5, "walked").await;
    let copies = |i: usize| d.objects.store().copies(w.vs[i].0.name()).unwrap().len();
    // The tip's content: the cut names the copy.
    let e = d.admit(&copy(m, &w.raws[4], 1)).await.unwrap_err();
    assert!(is(&e, AskOwner, 38), "{e:?}");
    assert_eq!(copies(4), 1);
    // Below it the link names the content alone.
    d.take(&[copy(m, &w.raws[2], 1)]).await;
    assert_eq!(copies(2), 2);
    w.counts_to(&d, 5, "signed again").await;
}

#[tokio::test]
async fn pc8i_a_hundred_versions_newest_first_under_a_small_step_cap() {
    let w = world().await;
    let m = &w.pp.mallory;
    let (_, vs) = chain(m, &w.pv, &w.o, 100);
    let d = w.device(true).await;
    d.policy.set_caps(Caps {
        steps: 8,
        ..Caps::DEFAULT
    });
    let last = &vs[99];
    let e = cut_of(m, &w.p, 0, 100, vec![tip(&last.0, 100, &last.1)]);
    let r = w.removed(e).await;
    d.take(std::slice::from_ref(&r)).await;
    for (_, wire) in vs.iter().rev() {
        d.take(std::slice::from_ref(wire)).await;
    }
    d.policy.refresh().await.unwrap();
    let held = d.policy.held_data(&w.p).await.unwrap();
    assert_eq!(held.len(), 100);
    assert_eq!(d.policy.walk_steps(), 99, "each link once");
    // Oldest first: they wait for the tip, and go on by themselves past the cap.
    let d = w.device(true).await;
    d.policy.set_caps(Caps {
        steps: 8,
        ..Caps::DEFAULT
    });
    d.take(std::slice::from_ref(&r)).await;
    for (i, (_, wire)) in vs.iter().enumerate() {
        if i != 49 {
            d.take(std::slice::from_ref(wire)).await;
        }
    }
    d.policy.refresh().await.unwrap();
    let missing = (vs[49].0.name().clone(), Some(m.person()));
    assert!(
        d.policy.wanted(&w.p).contains(&missing),
        "a link no notice names"
    );
    d.take(&[vs[49].1.clone()]).await;
    d.policy.refresh().await.unwrap();
    assert_eq!(d.policy.held_data(&w.p).await.unwrap().len(), 100);
    for (v, _) in &vs {
        assert!(valid(&d.judge(v).await));
    }
    assert_eq!(d.policy.walk_steps(), 99, "each link once");
    // All but the lowest held before the end, the removal after it: the copy of the lowest
    // waits for no Name, and enters by itself.
    let d = w.device(false).await;
    for (_, wire) in &vs[1..] {
        d.take(std::slice::from_ref(wire)).await;
    }
    d.policy.refresh().await.unwrap();
    d.policy.set_caps(Caps {
        steps: 8,
        ..Caps::DEFAULT
    });
    w.end(&d);
    d.take(&[r]).await;
    match d.admit(&vs[0].1).await.unwrap() {
        Admitted::Pending { want } => assert!(want.is_empty(), "past the step cap"),
        other => panic!("{other:?}"),
    }
    let mut calls = 0;
    while d.policy.next_edge() == Some(clock()) {
        d.policy.refresh().await.unwrap();
        calls += 1;
        assert!(calls < 20, "it ends");
    }
    assert!(calls > 0 && d.policy.known(&vs[0].0));
    assert!(valid(&d.judge(&vs[0].0).await));
    assert_eq!(d.policy.walk_steps(), 99, "each link once");
}

#[tokio::test]
async fn pc8j_two_removals_at_once_both_bound_it() {
    let w = world().await;
    let laptop = Device::new(&w.pp, &w.pp.k1).await;
    laptop.take(&[w.owner.wire(w.pv.name())]).await;
    let three = Removal {
        rid: [2; 16],
        ..w.removal(3)
    };
    let rl = laptop
        .change(&w.p, with_removal(body(&[&w.pp.bob]), three))
        .await;
    let to_five = w.removed(w.removal(5)).await;
    let d = w.device(true).await;
    d.take(&[to_five, laptop.wire(rl.name())]).await;
    for wire in w.wires(0..5).iter().rev() {
        d.take(std::slice::from_ref(wire)).await;
    }
    w.counts_to(&d, 3, "both").await;
    refused(&d.judge(&w.vs[3].0).await, AskOwner, 39);
    refused(&d.judge(&w.vs[4].0).await, AskOwner, 39);
    // The way back: the narrower one lifted from 4.
    w.owner.take(&[laptop.wire(rl.name())]).await;
    w.owner.fresh().await;
    let (_, mut b) = w.owner.policy.merge_base(&w.p).await.unwrap();
    b.readmits = vec![readmit(
        2,
        Some(FromPos {
            key_digest: w.pp.mallory.digest(),
            lane: 0,
            wseq: 4,
        }),
    )];
    let m = w.owner.change(&w.p, b).await;
    d.take(&[w.owner.wire(m.name())]).await;
    w.counts_to(&d, 5, "lifted from 4").await;
    let members = d.policy.members(&w.p).await.unwrap();
    assert_eq!(members.removed, vec![n("/mallory")], "still removed");
}

/// `d`'s caches as a restart leaves them: without `without`'s certificate.
fn emptied(pp: &People, without: &Key) -> Arc<CertCache> {
    let certs = Arc::new(CertCache::new());
    for k in pp.devices() {
        if k.name != without.name {
            let person = k.person().to_string();
            certs.insert(k.certified_by(&pp.roots[&person[1..]], 0, u64::MAX));
        }
    }
    certs
}

/// The certificates anyone may serve for `k`, all with its real public key: one of an absent
/// issuer, a self-issued one, one another person's vouched key issued, and one naming the
/// genuine CA with a signature that is not its.
fn forgeries(k: &Key, ca: &Key) -> Vec<ndn_security::Certificate> {
    let absent = Key::new("/o/KEY/9", 90);
    let mallory = Key::new("/mallory/member/d/KEY/1", 41);
    let mut bad = k.certified_at(ca, 33, 0, u64::MAX);
    bad.sig_value = Some(Bytes::from(vec![1; 64]));
    vec![
        k.certified_at(&absent, 31, 0, u64::MAX),
        k.certified_at(k, 32, 0, u64::MAX),
        k.certified_at(&mallory, 34, 0, u64::MAX),
        bad,
    ]
}

/// pc6: after a restart, a kept policy version whose certificate is not held is undecided,
/// whatever forgeries are served for it, until the certificate itself comes.
#[tokio::test]
async fn pc6_a_missing_or_forged_certificate_refuses_nothing() {
    for marked in [false, true] {
        let s = super::judge::setup().await;
        let k1 = &s.pp.k1;
        let po = oid(&n("/o"), "photos");
        let (v1, w1) = Pen::new(k1)
            .pol(&po, vec![s.pv.clone()], &body(&[&s.pp.bob]))
            .await;
        let bo = oid(&n("/bob"), "x");
        let (b, bw) = s.bob.data(&v1, &bo, b"x").await;
        let d = s.d;
        d.take(&[s.owner.wire(s.pv.name()), w1.clone(), bw]).await;
        if marked {
            // Marked elsewhere than on a root: its versions recorded before stay with it.
            set_clock(2_000);
            d.mark(k1, 1_500);
        } else {
            let kept = full(&d.objects, &v1);
            d.adopt(revoking(&s.pp.o_root, 2, k1, &[kept]));
        }
        told(&d).await;
        assert!(valid(&d.judge(&b).await), "marked {marked}");
        let certs = emptied(&s.pp, k1);
        let d = d.restart(certs).await;
        told(&d).await;
        let waits = async |what: &str| {
            assert_eq!(told(&d).await, these(&[]), "{what}");
            if marked {
                // Reduced to its Name by the mark: nothing of it is left to authenticate.
                return;
            }
            assert_eq!(
                unproven(&d.judge(&b).await),
                vec![k1.name.clone()],
                "{what}"
            );
            assert!(
                d.policy
                    .wanted(&s.p)
                    .contains(&(k1.name.clone(), Some(n("/o")))),
                "{what}"
            );
        };
        waits("missing").await;
        for (i, c) in forgeries(k1, &s.pp.o_root).into_iter().enumerate() {
            d.certs.insert_unverified(c);
            d.policy.fetched(&k1.name).await;
            waits(&format!("forgery {i}")).await;
        }
        assert!(
            d.certs
                .insert_unverified(k1.certified_by(&s.pp.o_root, 0, u64::MAX))
        );
        d.policy.fetched(&k1.name).await;
        assert!(
            valid(&d.judge(&b).await),
            "marked {marked}: without a restart"
        );
    }
}

/// pc6: data of a marked key itself: what its record keeps waits for its certificate too.
#[tokio::test]
async fn pc6_a_marked_key_s_kept_data_waits_for_its_certificate() {
    let s = super::judge::setup().await;
    let d = s.d;
    let bo = oid(&n("/bob"), "x");
    let (b, bw) = s.bob.data(&s.pv, &bo, b"x").await;
    d.take(&[s.owner.wire(s.pv.name()), bw.clone()]).await;
    let r = d
        .validator
        .validate_durable(&ndn_packet::Data::decode(bw).unwrap())
        .await;
    assert!(matches!(r, ndn_security::ValidationResult::Valid(_)));
    set_clock(2_000);
    d.mark(&s.pp.bob, 1_500);
    d.policy.refresh().await.unwrap();
    assert!(valid(&d.judge(&b).await));
    let bob = &s.pp.bob;
    let certs = emptied(&s.pp, bob);
    let d = d.restart(certs).await;
    d.policy.refresh().await.unwrap();
    for c in std::iter::once(None).chain(forgeries(bob, &s.pp.roots["bob"]).into_iter().map(Some)) {
        if let Some(c) = c {
            d.certs.insert_unverified(c);
            d.policy.fetched(&bob.name).await;
        }
        assert_eq!(unproven(&d.judge(&b).await), vec![bob.name.clone()]);
    }
    d.certs
        .insert_unverified(bob.certified_by(&s.pp.roots["bob"], 0, u64::MAX));
    d.policy.fetched(&bob.name).await;
    assert!(valid(&d.judge(&b).await));
    assert!(
        !d.certs.holds_vouched(&bob.name),
        "a marked key vouches for nothing"
    );
}

/// pc6: a renewal of a lapsed key that names an absent issuer renews nothing and hides
/// nothing: the version waits for the genuine one.
#[tokio::test]
async fn pc6_a_forged_renewal_of_a_lapsed_key() {
    let s = super::judge::setup().await;
    let d = &s.d;
    let k2 = &s.pp.k2;
    d.adopt(context(&s.pp.o_root, 2).with_data_requires_cut("admin"));
    let bo = oid(&n("/bob"), "x");
    let (b, bw) = s.bob.data(&s.pv, &bo, b"x").await;
    d.take(&[s.owner.wire(s.pv.name()), bw]).await;
    told(d).await;
    d.certs
        .insert(k2.certified_by(&s.pp.o_root, 0, END * 1_000_000));
    assert_eq!(
        told(d).await,
        these(&[(&s.p, s.p.pid.clone()), (&s.p, bo.pid())])
    );
    for c in forgeries(k2, &s.pp.o_root) {
        d.certs.insert_unverified(c);
        d.policy.fetched(&k2.name).await;
        assert_eq!(told(d).await, these(&[]));
        assert!(!valid(&d.judge(&s.pv).await));
        assert!(
            d.policy
                .wanted(&s.p)
                .contains(&(k2.name.clone(), Some(n("/o"))))
        );
    }
    d.certs
        .insert_unverified(k2.certified_at(&s.pp.o_root, 40, 0, u64::MAX));
    d.policy.fetched(&k2.name).await;
    assert!(valid(&d.judge(&s.pv).await) && valid(&d.judge(&b).await));
}

/// pc6: however many versions wait for one certificate, a judgement runs step 2 on none of
/// them again.
#[tokio::test]
async fn pc6_step_2_runs_once_per_event() {
    const N: u32 = 200;
    let s = super::judge::setup().await;
    let d = s.d;
    let po = oid(&n("/o"), "photos");
    let k1 = Pen::new(&s.pp.k1);
    d.take(&[s.owner.wire(s.pv.name())]).await;
    for i in 0..N {
        let mut b: PolicyBody = body(&[&s.pp.bob]);
        b.unknown = vec![crate::Unknown {
            after: 0,
            typ: 0x08B2,
            value: Bytes::copy_from_slice(&i.to_be_bytes()),
        }];
        let (_, w) = k1.pol(&po, vec![s.pv.clone()], &b).await;
        d.take(&[w]).await;
    }
    let certs = emptied(&s.pp, &s.pp.k1);
    let d = d.restart(certs).await;
    let calls = || d.trust_calls.load(Ordering::SeqCst);
    let start = calls();
    d.policy.refresh().await.unwrap();
    let after = calls();
    assert!(after - start <= u64::from(N) + 1, "{}", after - start);
    let bo = oid(&n("/bob"), "x");
    for i in 0..N {
        let (_, w) = s.bob.data(&s.pv, &bo, &i.to_be_bytes()).await;
        d.take(&[w]).await;
        d.policy.refresh().await.unwrap();
    }
    assert_eq!(calls() - after, u64::from(N), "each arrival's own");
}

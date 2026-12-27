//! pc9: what waits, wakes and is kept at the edges of `refresh` and of a removal's walk
//! (`docs/specs/policy.md`, What `refresh` judges and "What a removal keeps outlives the
//! certificate").

use std::sync::Arc;
use std::sync::atomic::Ordering;

use bytes::Bytes;
use ndn_object::VersionName;
use ndn_packet::Name;
use ndn_refusal::NextStep::{AskOwner, FixRequest, RetryLater};

use super::authority::with_removal;
use super::changes::{cut_of, link, sign, these, told};
use super::cut::tip;
use super::judge::setup;
use super::lapse::{END, world};
use super::revoked::copy;
use super::world::*;
use super::{is, n};
use crate::{Admitted, CutBound, PolicyId};

/// Real time (ms), which the validator reads.
fn real() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn sleep_until(ms: u64) {
    std::thread::sleep(std::time::Duration::from_millis(ms.saturating_sub(real())));
}

fn wants(d: &Device, p: &PolicyId, name: &Name) -> bool {
    d.policy.wanted(p).iter().any(|(n, _)| n == name)
}

/// A refusal another certificate of the key may change (33, 34) waits for the one the
/// KeyLocator names, pending, stored or held.
#[tokio::test]
async fn pc9_a_lagging_refusal_waits_for_the_key_s_certificate() {
    let s = setup().await;
    let d = &s.d;
    d.take(&[s.pv_wire()]).await;
    let g = &s.pp.guest;
    let (v, w) = sign(g, &link(g, &s.pv, &oid(&n("/bob"), "g"), 1, None, 0));
    match d.admit(&w).await.unwrap() {
        Admitted::Pending { want } => assert_eq!(want, vec![g.name.clone()]),
        other => panic!("{other:?}"),
    }
    d.policy.refresh().await.unwrap();
    assert!(wants(d, &s.p, &g.name), "also after a refresh");
    // Stored by hand: held back, and waiting for it.
    let e = Device::new(&s.pp, &s.pp.k3).await;
    e.take(&[s.pv_wire()]).await;
    e.objects.admit(w).unwrap();
    e.policy.refresh().await.unwrap();
    assert!(!e.policy.known(&v) && wants(&e, &s.p, &g.name));
    // Held, and the context's schema no longer lets its key sign it.
    let (b, bw) = s.bob.data(&s.pv, &oid(&n("/bob"), "x"), b"x").await;
    e.take(&[bw]).await;
    let mut ctx = context(&s.pp.roots["bob"], 2);
    ctx.set_schema(schema_of(&["admin"]));
    e.adopt(ctx);
    e.policy.refresh().await.unwrap();
    refused(&e.judge(&b).await, AskOwner, 34);
    assert!(wants(&e, &s.p, &s.pp.bob.name));
    // A policy version too.
    ctx = context(&s.pp.o_root, 2);
    ctx.set_schema(schema_of(&["member"]));
    e.adopt(ctx);
    e.policy.refresh().await.unwrap();
    assert!(wants(&e, &s.p, &s.pp.k2.name));
}

/// The copy a standing tip names is known by its digest even when four others hold every
/// place at its Name.
#[tokio::test]
async fn pc9_a_tip_s_copy_counts_though_the_store_is_full_at_its_name() {
    let w = world().await;
    let d = w.device(false).await;
    d.take(&w.wires(0..4)).await;
    for i in 1..=4 {
        d.take(&[copy(&w.pp.mallory, &w.raws[4], i)]).await;
    }
    d.take(&[w.removed(w.removal(5)).await]).await;
    w.counts_to(&d, 0, "another copy than the tip's").await;
    d.take(&[w.vs[4].1.clone()]).await;
    w.counts_to(&d, 5, "once the tip's own came").await;
    let copies = d.policy.st().vers[w.vs[4].0.name()].copies.len();
    // A copy no tip names adds nothing.
    d.take(&[copy(&w.pp.mallory, &w.raws[4], 9)]).await;
    assert_eq!(
        d.policy.st().vers[w.vs[4].0.name()].copies.len(),
        copies,
        "only a named one"
    );
    let certs = Arc::clone(&d.certs);
    let d = d.restart(certs).await;
    w.counts_to(&d, 5, "after a restart").await;
}

/// Pending copies, which anyone may make in a writer's name, take at most half its places.
#[tokio::test]
async fn pc9_forged_pending_copies_leave_a_writer_s_needs_their_places() {
    let s = setup().await;
    let d = &s.d;
    d.take(&[s.pv_wire()]).await;
    // Bob's version waits for a policy version nobody has given yet.
    let next = s.owner.change(&s.p, body(&[&s.pp.bob])).await;
    let bo = oid(&n("/bob"), "x");
    d.take(&[sign(&s.pp.bob, &link(&s.pp.bob, &next, &bo, 1, None, 0)).1])
        .await;
    for i in 0..100u16 {
        let k = Key::new(&format!("/bob/member/z{i}/KEY/1"), 99);
        let (_, w) = sign(&k, &link(&k, &s.pv, &bo, 1, None, i));
        assert!(matches!(
            d.admit(&w).await.unwrap(),
            Admitted::Pending { .. }
        ));
    }
    d.policy.refresh().await.unwrap();
    assert!(wants(d, &s.p, next.name()));
    let forged = d.policy.wanted(&s.p);
    let forged = forged
        .iter()
        .filter(|(n, _)| n.components()[3].value.as_ref() == b"KEY");
    assert_eq!(forged.count(), 32);
}

/// A certificate's end that passes while a policy's authority is brought up to date is told
/// in that very `refresh`.
#[tokio::test]
async fn pc9_an_end_passed_during_refresh_is_told() {
    let s = setup().await;
    let d = &s.d;
    let t0 = real();
    set_clock(t0);
    let bob = &s.pp.roots["bob"];
    d.adopt(context(bob, 2).with_data_requires_cut("member"));
    let end = t0 + 1_000;
    d.certs
        .insert(s.pp.bob.certified_by(bob, 0, end * 1_000_000));
    let bo = oid(&n("/bob"), "x");
    let (v, w) = s.bob.data(&s.pv, &bo, b"x").await;
    d.take(&[s.pv_wire(), w]).await;
    told(d).await;
    assert!(valid(&d.judge(&v).await));
    // The owner's key alone moves, so its versions pass step 2 again, and the clock passes
    // the end of Bob's certificate meanwhile.
    sleep_until(end + 5);
    d.certs
        .insert(s.pp.k2.certified_at(&s.pp.o_root, 2, 0, u64::MAX));
    set_clock_on_auth(end + 5);
    let what = told(d).await;
    set_clock_on_auth(0);
    assert_eq!(what, these(&[(&s.p, bo.pid())]));
    assert!(wants(d, &s.p, &s.pp.bob.name), "its renewal");
}

/// While no head may be merged, a change is refused: it would stand beside them carrying
/// nothing of theirs, a list included.
#[tokio::test]
async fn pc9_a_change_waits_until_a_head_may_be_merged() {
    let s = setup().await;
    let d = Device::new(&s.pp, &s.pp.k3).await;
    d.take(&[s.pv_wire()]).await;
    d.policy.refresh().await.unwrap();
    let claim = d.claim(&s.p.pid).await;
    let e = d
        .policy
        .change(&claim, &s.p, body(&[&s.pp.bob]))
        .await
        .unwrap_err();
    assert!(is(&e, RetryLater, 38), "{e:?}");
    d.fresh().await;
    let v = d
        .policy
        .change(&claim, &s.p, body(&[&s.pp.bob]))
        .await
        .unwrap();
    assert_eq!(d.policy.policy_heads(&s.p).await.unwrap(), vec![v]);
}

/// A revoked key's policy version whose step 2 passes again (a renewed certificate) is in
/// force no more than before, and what names it is judged again all the same.
#[tokio::test]
async fn pc9_a_revoked_key_s_policy_version_renewed_judges_what_names_it() {
    let s = setup().await;
    let d = Device::new(&s.pp, &s.pp.o_root).await;
    let k1 = &s.pp.k1;
    d.adopt(context(&s.pp.o_root, 2).with_data_requires_cut("admin"));
    let (v1, w1) = Pen::new(k1)
        .pol(
            &oid(&n("/o"), "photos"),
            vec![s.pv.clone()],
            &body(&[&s.pp.bob]),
        )
        .await;
    let bo = oid(&n("/bob"), "x");
    let (b, bw) = s.bob.data(&v1, &bo, b"x").await;
    d.take(&[s.pv_wire(), w1, bw]).await;
    set_clock(2_000);
    d.mark(k1, 1_500);
    told(&d).await;
    assert!(valid(&d.judge(&b).await), "as its writer still is one");
    d.certs
        .insert(k1.certified_by(&s.pp.o_root, 0, END * 1_000_000));
    told(&d).await;
    refused(&d.judge(&b).await, AskOwner, 35);
    d.certs
        .insert(k1.certified_at(&s.pp.o_root, 2, 0, u64::MAX));
    told(&d).await;
    assert!(valid(&d.judge(&b).await));
}

/// A device killed while a walk's links are written goes on from the tip down: no link is
/// left out below which the walk would take itself for done.
#[tokio::test]
async fn pc9_a_walk_torn_by_a_kill_leaves_no_hole() {
    let s = setup().await;
    let bob = &s.pp.bob;
    let bo = oid(&n("/bob"), "x");
    let mut links: Vec<(VersionName, Bytes)> = Vec::new();
    for seq in 1..=12u64 {
        let up = links.last().map(|(v, _)| v.name().clone());
        links.push(sign(bob, &link(bob, &s.pv, &bo, seq, up.as_ref(), 0)));
    }
    let top = &links[11];
    let e = cut_of(bob, &s.p, 0, 12, vec![tip(&top.0, 12, &top.1)]);
    let r = s.owner.change(&s.p, with_removal(body(&[]), e)).await;
    let d = Device::new(&s.pp, &s.pp.k3).await;
    d.take(&[s.pv_wire()]).await;
    let wires: Vec<Bytes> = links.iter().map(|(_, w)| w.clone()).collect();
    d.take(&wires).await;
    d.policy.refresh().await.unwrap();
    d.take(&[s.owner.wire(r.name())]).await;
    // The lowest first: one walk of eleven links, of which five are written.
    d.records.tear.store(5, Ordering::SeqCst);
    d.judge(&links[0].0).await;
    d.records.tear.store(u64::MAX, Ordering::SeqCst);
    let certs = Arc::clone(&d.certs);
    let d = d.restart(certs).await;
    d.policy.refresh().await.unwrap();
    for (i, (v, _)) in links.iter().enumerate() {
        assert!(valid(&d.judge(v).await), "version {}", i + 1);
    }
}

/// A stored version that could not be read is looked at again once the store is repaired
/// and opened again.
#[tokio::test]
async fn pc9_an_unread_version_is_looked_at_again_after_a_restart() {
    let s = setup().await;
    let d = Device::new(&s.pp, &s.pp.k3).await;
    d.take(&[s.pv_wire()]).await;
    let (b, bw) = s.bob.data(&s.pv, &oid(&n("/bob"), "x"), b"x").await;
    d.objects.admit(bw.clone()).unwrap();
    let at = full(&d.objects, &b);
    // The copy cannot be read, though the store lists it.
    d.ds.remove(&at);
    d.policy.refresh().await.unwrap();
    assert!(!d.policy.known(&b));
    let later = s.bob.data(&s.pv, &oid(&n("/bob"), "y"), b"y").await;
    d.take(&[later.1]).await;
    d.policy.refresh().await.unwrap();
    d.ds.insert(at, bw);
    let certs = Arc::clone(&d.certs);
    let d = d.restart(certs).await;
    d.policy.refresh().await.unwrap();
    assert!(d.policy.known(&b));
}

/// A pending copy that waits beside what it asks for on a Name held already is tried again
/// when a copy comes there, not at every `refresh`.
#[tokio::test]
async fn pc9_a_refresh_with_no_news_runs_step_2_on_no_pending_copy() {
    let w = world().await;
    let d = w.device(false).await;
    // Another copy than the tip's is held at its Name; a second tip is not held at all.
    d.take(&[copy(&w.pp.mallory, &w.raws[4], 1)]).await;
    w.end(&d);
    let m = &w.pp.mallory;
    let other = sign(m, &link(m, &w.pv, &w.o, 5, None, 50));
    let e = cut_of(
        m,
        &w.p,
        0,
        5,
        vec![tip(&w.vs[4].0, 5, &w.vs[4].1), tip(&other.0, 5, &other.1)],
    );
    d.take(&[w.removed(e).await]).await;
    assert!(matches!(
        d.admit(&w.vs[2].1).await.unwrap(),
        Admitted::Pending { .. }
    ));
    d.policy.refresh().await.unwrap();
    let calls = || d.trust_calls.load(Ordering::SeqCst);
    let before = calls();
    for _ in 0..3 {
        d.policy.refresh().await.unwrap();
    }
    assert_eq!(calls(), before);
    d.take(&[w.vs[4].1.clone(), w.vs[3].1.clone()]).await;
    assert!(d.policy.known(&w.vs[2].0), "and it goes on by itself");
}

/// Step 2 of a marked key, whose certificate is never vouched for, is kept with the end of
/// the certificate it took.
#[tokio::test]
async fn pc9_a_marked_key_s_step_2_knows_its_certificate_s_end() {
    let s = setup().await;
    let bob = &s.pp.bob;
    let d = s.d;
    d.take(&[s.owner.wire(s.pv.name())]).await;
    set_clock(2_000);
    d.mark(bob, 1_500);
    let d = d.restart(Arc::new(ndn_security::CertCache::new())).await;
    let until = 9_000_000_000_000u64;
    d.certs
        .insert_unverified(bob.certified_by(&s.pp.roots["bob"], 0, until * 1_000_000));
    let (b, w) = s.bob.data(&s.pv, &oid(&n("/bob"), "x"), b"x").await;
    d.take(&[w]).await;
    let step2 = d.policy.st().vers[b.name()].step2.unwrap();
    assert_eq!(step2.read.until, Some(until + 1));
}

/// During a hold a pending copy waits for the hold's end, not for each Name it lists.
#[tokio::test]
async fn pc9_a_copy_pending_in_a_hold_is_tried_once_at_its_end() {
    let w = world().await;
    let d = w.device(true).await;
    d.take(&[w.removed(w.removal(5)).await]).await;
    let pen = Pen::new(&w.pp.k3);
    let po = oid(&n("/o"), "photos");
    let mut listed = Vec::new();
    for k in [&w.pp.alice, &w.pp.bob, &w.pp.carol] {
        let (v, wire) = pen.pol(&po, vec![w.pv.clone()], &body(&[k])).await;
        listed.push((full(&pen.objects, &v), wire));
    }
    let names: Vec<Name> = listed.iter().map(|(n, _)| n.clone()).collect();
    d.adopt(revoking(&w.pp.o_root, 2, &w.pp.k1, &names));
    let v5 = &w.vs[4];
    assert!(matches!(
        d.admit(&v5.1).await.unwrap(),
        Admitted::Pending { .. }
    ));
    d.policy.refresh().await.unwrap();
    let calls = || d.trust_calls.load(Ordering::SeqCst);
    for (_, wire) in &listed[..2] {
        let before = calls();
        d.take(std::slice::from_ref(wire)).await;
        assert_eq!(calls() - before, 1, "the arrival's own");
    }
    d.take(&[listed[2].1.clone()]).await;
    d.policy.refresh().await.unwrap();
    assert!(d.policy.known(&v5.0), "once it is over");
}

/// A version refused for good is no longer one its key's ended certificate alone refuses: a
/// removal made now doesn't keep it.
#[tokio::test]
async fn pc9_a_version_refused_for_good_is_no_longer_only_lapsed() {
    let w = world().await;
    let d = w.device(false).await;
    let m = &w.pp.mallory;
    let second = Key::new("/mallory/member/e/KEY/2", 42);
    d.certs
        .insert(second.certified_by(&w.pp.roots["mallory"], 0, u64::MAX));
    // Its `O_WPREV` is of another key's stream.
    let other = sign(&second, &link(&second, &w.pv, &w.o, 1, None, 60));
    let bad = sign(m, &link(m, &w.pv, &w.o, 6, Some(other.0.name()), 61));
    d.take(&w.wires(0..5)).await;
    d.take(std::slice::from_ref(&bad.1)).await;
    w.counts_to(&d, 5, "held").await;
    w.end(&d);
    told(&d).await;
    refused(&d.judge(&bad.0).await, AskOwner, 38);
    d.take(std::slice::from_ref(&other.1)).await;
    told(&d).await;
    refused(&d.judge(&bad.0).await, FixRequest, 39);
    let cut = d
        .policy
        .removal_cut(
            &w.p,
            &n("/mallory"),
            CutBound {
                held_before_ms: Some(END),
                upto: Vec::new(),
            },
        )
        .await;
    // Her second key is alive and has no record: name both streams instead.
    assert!(cut.is_err());
    let upto = [m, &second].map(|k| (super::authority::stream(k, &w.p.pid, 0), 9));
    let cut = d
        .policy
        .removal_cut(
            &w.p,
            &n("/mallory"),
            CutBound {
                held_before_ms: None,
                upto: upto.to_vec(),
            },
        )
        .await
        .unwrap();
    let tips: Vec<&Name> = cut
        .cuts
        .iter()
        .flat_map(|c| c.tips.iter().map(|t| &t.name))
        .collect();
    assert!(!tips.contains(&bad.0.name()), "{tips:?}");
    assert!(tips.contains(&w.vs[4].0.name()));
}

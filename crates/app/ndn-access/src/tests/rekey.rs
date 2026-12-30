//! ar1: the owner's re-key on device revocation (RK4 `reissue`, RK5 `reversion`).

use std::collections::BTreeSet;
use std::sync::Arc;

use ndn_object::envelope;
use ndn_packet::Name;
use ndn_refusal::NextStep::{AskOwner, FixRequest, RetryLater};

use super::assert_reason;
use super::world::*;
use crate::wire::{KeyName, ListName, lid_of};

/// A new code-3 key `E′` of alice, certified and held on `root` (RK2).
pub(super) async fn rotate(w: &mut World, root: &Dev) -> (Enc, ndn_security::PersonEncKey) {
    let e2 = w.new_enc("alice").await;
    root.spec.pib.store_secret(&e2.key, &e2.secret).unwrap();
    root.insert(&[w.p("alice").certs.last().unwrap().clone()]);
    let cert = e2.key.clone().append("NDNCERT").append_version(1);
    let k = e2.person_key(cert);
    (e2, k)
}

/// Every list version of `p` held on `d`.
fn lists_of(d: &Dev, p: &ndn_policy::PolicyId) -> Vec<Name> {
    d.versions(&crate::list_prefix(&p.owner, &lid_of(p)))
}

#[tokio::test]
async fn ar1_reversion_reissue_and_the_revoked_tablet_s_change() {
    let mut w = World::new().await;
    let phone = w.device("alice", "phone").await; // the root device
    let laptop = w.device("alice", "laptop").await;
    let tablet = w.device("alice", "tablet").await;
    let bob = w.device("bob", "laptop").await;
    let (p1, _) = phone.create("photos", &[]).await;
    let (p3, _) = phone.create("notes", &[]).await;
    phone
        .access
        .create_list(&p1, readers(&[w.ns("bob"), w.ns("carol")]))
        .await
        .unwrap();
    phone
        .access
        .create_list(&p3, readers(&[w.ns("bob")]))
        .await
        .unwrap();
    laptop.take(&phone, &w.ns("alice")).await;
    tablet.take(&phone, &w.ns("alice")).await;
    // Offline: the laptop removes Carol; the tablet (K, to be revoked) adds Dave.
    laptop
        .access
        .change_list(&p1, readers(&[w.ns("bob")]))
        .await
        .unwrap();
    let kc = tablet
        .access
        .change_list(&p1, readers(&[w.ns("bob"), w.ns("carol"), w.ns("dave")]))
        .await
        .unwrap();
    phone.take(&laptop, &w.ns("alice")).await;
    phone.take(&tablet, &w.ns("alice")).await;
    bob.take(&phone, &w.ns("alice")).await;
    // After the bound: a K-signed list change of `notes` (post-bound packets).
    set_clock(2_500_000);
    let late = tablet
        .access
        .change_list(&p3, readers(&[w.ns("bob")]))
        .await
        .unwrap();
    phone.take(&tablet, &w.ns("alice")).await;
    let post: BTreeSet<Name> = packets(&tablet, late.version.name()).into_iter().collect();
    set_clock(3_000_000);
    let k = w.p("alice").device("tablet").clone();
    let old = w.p("alice").enc_now().clone();

    // RK1, RK3, RK4.
    let tops = ratify(&phone, &k, 2_000_000, &[&p1, &p3]).await;
    let tops_bare: BTreeSet<Name> = tops.iter().map(bare).collect();
    let re = phone.access.reissue(&[run(&k, 2_000_000)]).await.unwrap();
    assert!(!re.resigned.is_empty());
    for n in &re.resigned {
        let env = envelope(&phone.wire(n)).unwrap();
        assert_ne!(env.signer, k.digest());
        let prefix = KeyName::parse(n).unwrap().prefix();
        let original = tablet.versions(&prefix);
        assert_eq!(original.len(), 1, "the same prefix as K's packet");
        let k_env = envelope(&tablet.wire(&original[0])).unwrap();
        assert_eq!(env.inline, k_env.inline, "identical WRAPPED octets");
        assert!(
            tops_bare.contains(env.policy.as_ref().unwrap()),
            "names a ratify top"
        );
    }
    let not_adopted: BTreeSet<Name> = re.not_adopted.iter().cloned().collect();
    assert_eq!(not_adopted, post, "post-bound packets are not adopted");

    // RK5: refused (70, nothing signed) for the listed key or a revoked one.
    let before = phone.versions(&w.ns("alice"));
    let listed_now = old.person_key(old.key.clone().append("NDNCERT").append_version(1));
    assert_reason(
        phone.access.reversion(&listed_now, &[]).await,
        FixRequest,
        70,
    );
    let (e2, e2k) = rotate(&mut w, &phone).await;
    assert_reason(
        phone.access.reversion(&e2k, &[e2.public()]).await,
        FixRequest,
        70,
    );
    assert_eq!(phone.versions(&w.ns("alice")), before, "nothing signed");
    let out = phone.access.reversion(&e2k, &[old.public()]).await.unwrap();
    assert_eq!(out.len(), 2, "every owned list re-versioned");
    let photos = out.iter().find(|c| PolicyIdOf(&c.policy) == p1).unwrap();
    assert_eq!(
        listed(&phone, photos.version.name()).await,
        vec![w.ns("bob")]
    );
    let confirm: Vec<Name> = photos
        .pending
        .iter()
        .filter(|(_, e)| crate::is(e, AskOwner, 67))
        .map(|(p, _)| p.clone())
        .collect();
    assert_eq!(
        confirm,
        vec![w.ns("dave")],
        "the tablet's addition: confirm, not added"
    );
    // O's packets wrap to E′ and none to the old key.
    let (_d1, by_old) = phone.opener_with(&[&old]);
    let (_d2, by_new) = phone.opener_with(&[&e2]);
    for c in &out {
        let a = c.version.name();
        assert_eq!(
            phone.acls(&PolicyIdOf(&c.policy)).await,
            vec![Some(a.clone())]
        );
        let (_, wire) = own_packet(&phone, &by_new, a).await.expect("wrapped to E′");
        unwrapped(&by_new, &wire).await;
        assert!(own_packet(&phone, &by_old, a).await.is_none(), "none to E");
        // A′ supersedes every top's list.
        let parents = envelope(&phone.wire(a)).unwrap().parents;
        assert!(!parents.is_empty());
    }
    // RK6: N+1 revokes K and E, lists E′, and readmits RK3's tops and K's pre-bound pol
    // and acl versions.
    let listed = phone.access.readmits(&[run(&k, 2_000_000)], &tops).unwrap();
    let ctx = w.revoke_device("alice", "tablet", &listed, |a| {
        a.revoked.push(old.key.clone());
        a.listed = 1;
    });
    assert!(
        own_packet(&phone, &by_new, kc.version.name())
            .await
            .is_none()
    );
    phone.adopt(&ctx);
    // A device that only ever has E′ opens what was sealed before, and E what is new never.
    let photos_p = PolicyIdOf(&photos.policy);
    let has_new = async || own_packet(&phone, &by_new, kc.version.name()).await;
    phone.access.wrap_pending(&photos_p).await.unwrap();
    assert!(has_new().await.is_none(), "nobody said where E′ comes from");
    phone.access.gives_older_to(BTreeSet::from([old.public()]));
    phone.access.wrap_pending(&photos_p).await.unwrap();
    assert!(
        has_new().await.is_none(),
        "another key than the current one"
    );
    phone
        .access
        .gives_older_to(BTreeSet::from([old.public(), e2.public()]));
    phone.access.wrap_pending(&photos_p).await.unwrap();
    let (_, wire) = own_packet(&phone, &by_new, kc.version.name())
        .await
        .unwrap();
    unwrapped(&by_new, &wire).await;
    for c in &out {
        assert!(
            own_packet(&phone, &by_old, c.version.name())
                .await
                .is_none()
        );
    }
    // O's laptop opens a re-signed packet with its retired key.
    laptop.adopt(&ctx);
    // A K-signed list version arriving before an in-force packet naming it is a tombstone
    // (A4); its next copy, after the re-signed packets, keeps its body.
    laptop.sync(&phone, &w.ns("alice")).await;
    let again = laptop.sync(&phone, &w.ns("alice")).await;
    assert!(again.is_empty(), "{again:?}");
    let (resigned, wire) = own_packet(&laptop, &*laptop.opener, kc.version.name())
        .await
        .unwrap();
    assert!(re.resigned.contains(&resigned));
    unwrapped(&*laptop.opener, &wire).await;
    // A reader whose key rotated opens the re-signed packet with its retired key.
    let bob_old = w.p("bob").enc_now().key.clone();
    w.new_enc("bob").await;
    let bctx = w.publish("bob", |b| b.listed = 1);
    bob.adopt(&bctx);
    bob.adopt(&ctx);
    bob.sync(&phone, &w.ns("alice")).await;
    let (resigned, wire) = own_packet(&bob, &*bob.opener, kc.version.name())
        .await
        .unwrap();
    assert!(re.resigned.contains(&resigned));
    unwrapped(&*bob.opener, &wire).await;
    let _ = bob_old;
}

/// Somebody with the root key certifies a key of theirs under the name of the one that came with a
/// removal: the older lists are given to the key, not to its name.
#[tokio::test]
async fn ar1_another_key_under_the_same_name_gets_nothing_older() {
    let mut w = World::new().await;
    let phone = w.device("alice", "phone").await;
    let (p, _) = phone.create("photos", &[]).await;
    let first = phone.access.create_list(&p, readers(&[w.ns("bob")])).await;
    let first = first.unwrap().version;
    let old = w.p("alice").enc_now().clone();
    let (e2, e2k) = rotate(&mut w, &phone).await;
    phone.access.reversion(&e2k, &[old.public()]).await.unwrap();
    let ctx = w.publish("alice", |a| {
        a.revoked.push(old.key.clone());
        a.listed = 1;
    });
    phone.adopt(&ctx);
    phone.access.gives_older_to(BTreeSet::from([e2.public()]));
    let theirs = Enc {
        key: e2.key.clone(),
        secret: [7; 32],
    };
    let spki = ndn_security::wrap_x25519(&theirs.public());
    let cert = w.certify("alice", 1, &spki, u64::MAX).await;
    phone.insert(&[cert]);
    match phone.access.keys.current(&w.ns("alice")).await {
        crate::KeyAnswer::Key(current) => assert_eq!(current.public, theirs.public()),
        other => panic!("{other:?}"),
    }
    phone.access.wrap_pending(&p).await.unwrap();
    let (_d, by_theirs) = phone.opener_with(&[&theirs]);
    let got = own_packet(&phone, &by_theirs, first.name()).await;
    assert!(got.is_none());
}

/// RK5 never drops a source silently: a top's list version not held here (a laptop's
/// removal of Carol, its policy version held but not its list) makes `reversion` refuse
/// `RetryLater` 67 naming what to fetch, signing nothing; it never re-adds Carol from the
/// list the removal superseded.
#[tokio::test]
async fn ar1_a_top_s_list_not_held_waits() {
    let mut w = World::new().await;
    let phone = w.device("alice", "phone").await;
    let laptop = w.device("alice", "laptop").await;
    let (p, _) = phone.create("photos", &[]).await;
    phone
        .access
        .create_list(&p, readers(&[w.ns("bob"), w.ns("carol")]))
        .await
        .unwrap();
    laptop.take(&phone, &w.ns("alice")).await;
    let removal = laptop
        .access
        .change_list(&p, readers(&[w.ns("bob")]))
        .await
        .unwrap();
    let s1 = removal.version.name().clone();
    let names: Vec<Name> = laptop
        .objects
        .store()
        .held(&w.ns("alice"))
        .into_iter()
        .filter(|n| !n.has_prefix(&s1))
        .collect();
    let r = phone.sync_names(&laptop, &names).await;
    assert!(r.is_empty(), "{r:?}");
    phone.refresh().await;
    assert_eq!(phone.acls(&p).await, vec![Some(s1.clone())]);
    assert!(!phone.holds(&s1));
    let old = w.p("alice").enc_now().clone();
    let (_, e2k) = rotate(&mut w, &phone).await;
    let before = phone.versions(&w.ns("alice"));
    let e = phone
        .access
        .reversion(&e2k, &[old.public()])
        .await
        .expect_err("a source list not held: wait");
    assert!(crate::is(&e, RetryLater, 67), "{e:?}");
    assert!(format!("{e:?}").contains(&s1.to_string()), "{e:?}");
    assert_eq!(phone.versions(&w.ns("alice")), before, "nothing signed");
}

/// `reversion`'s future is `Send` (callers spawn it on a multi-threaded runtime).
#[allow(dead_code)]
fn ar1_reversion_is_send(a: &crate::Access, k: &ndn_security::PersonEncKey) {
    fn send<T: Send>(_: T) {}
    send(a.reversion(k, &[]));
}

/// RK6's readmission: RK3's checkpoints and the `pol` and `acl` versions a run key signed
/// before its bound, by full Name; nothing it signed after. A listing that would not fit
/// one context version is refused `FixRequest` 71 before anything is signed.
#[tokio::test]
async fn ar1_rk6_readmits_pre_bound_pol_and_acl_versions_and_refuses_71_past_the_size() {
    let w = World::new().await;
    let phone = w.device("alice", "phone").await; // the root device
    let tablet = w.device("alice", "tablet").await;
    let (p, _) = phone.create("photos", &[]).await;
    phone
        .access
        .create_list(&p, readers(&[w.ns("bob")]))
        .await
        .unwrap();
    tablet.take(&phone, &w.ns("alice")).await;
    let pre = tablet
        .access
        .change_list(&p, readers(&[w.ns("bob"), w.ns("carol")]))
        .await
        .unwrap();
    phone.take(&tablet, &w.ns("alice")).await;
    set_clock(2_500_000);
    let late = tablet
        .access
        .change_list(&p, readers(&[w.ns("bob")]))
        .await
        .unwrap();
    phone.take(&tablet, &w.ns("alice")).await;
    set_clock(3_000_000);
    let k = w.p("alice").device("tablet").clone();
    let tops = ratify(&phone, &k, 2_000_000, &[&p]).await;
    let before = phone.versions(&w.ns("alice"));
    let listed = phone.access.readmits(&[run(&k, 2_000_000)], &tops).unwrap();
    let listed: BTreeSet<Name> = listed.iter().map(bare).collect();
    for top in &tops {
        assert!(listed.contains(&bare(top)), "checkpoint {top}");
    }
    for v in [&pre.version, &pre.policy] {
        assert!(listed.contains(v.name()), "pre-bound {}", v.name());
    }
    for v in [&late.version, &late.policy] {
        assert!(!listed.contains(v.name()), "post-bound {}", v.name());
    }

    let many: Vec<Name> = (0..2000u32)
        .map(|i| {
            let pad = "x".repeat(24);
            format!("/alice/32=pol/{pad}{i}/{}", "%01".repeat(32))
                .parse::<Name>()
                .unwrap()
                .append_implicit_digest([7; 32])
        })
        .collect();
    assert_reason(
        phone.access.readmits(&[run(&k, 2_000_000)], &many),
        FixRequest,
        71,
    );
    assert_eq!(phone.versions(&w.ns("alice")), before, "nothing signed");
}

/// The version before the lost tablet's is a head again once those are out of force, beside the
/// root's own later one that names the list. Whichever comes first by Name, the checkpoint names
/// the list: a collection with readers never turns plain.
#[tokio::test]
async fn ar3_a_checkpoint_keeps_the_list() {
    let w = World::new().await;
    let phone = w.device("alice", "phone").await; // the root device
    let tablet = w.device("alice", "tablet").await;
    let mut all = Vec::new();
    for i in 0..8 {
        let (p, _) = phone.create(&format!("photos{i}"), &[]).await;
        tablet.take(&phone, &w.ns("alice")).await;
        tablet.refresh().await;
        let (_, mut body) = tablet.policy.merge_base(&p).await.unwrap();
        body.writers = vec![w.ns("bob")];
        let claim = tablet.claim(&p.pid).await;
        tablet.policy.change(&claim, &p, body).await.unwrap();
        assert!(phone.sync(&tablet, &w.ns("alice")).await.is_empty());
        phone.refresh().await;
        let bob = readers(&[w.ns("bob")]);
        let list = phone.access.create_list(&p, bob).await.unwrap();
        all.push((p, list.version));
    }
    set_clock(3_000_000);
    let k = w.p("alice").device("tablet").clone();
    let of: Vec<_> = all.iter().map(|(p, _)| p).collect();
    ratify(&phone, &k, 2_000_000, &of).await;
    for (p, list) in &all {
        for h in phone.policy.policy_heads(p).await.unwrap() {
            assert_eq!(phone.policy.acl_of(&h).as_ref(), Some(list.name()));
        }
    }
}

/// RK6 also lists a list version the root recorded after the bound when a key packet it
/// recorded before the bound names it: the packet names it by digest, so its content was
/// fixed by then. A reader that judges `N+1` before the re-signed packet arrives keeps it.
#[tokio::test]
async fn ar2_a_list_recorded_after_its_packet_is_readmitted() {
    let mut w = World::new().await;
    let phone = w.device("alice", "phone").await; // the root device
    let tablet = w.device("alice", "tablet").await;
    let bob = w.device("bob", "laptop").await;
    let (p, _) = phone.create("photos", &[]).await;
    phone
        .access
        .create_list(&p, readers(&[w.ns("bob")]))
        .await
        .unwrap();
    tablet.take(&phone, &w.ns("alice")).await;
    // Whoever has the tablet also signs `key` versions whose Names are no key packet's,
    // under a list's root and under one nobody uses.
    let pv = phone.policy.policy_heads(&p).await.unwrap()[0].clone();
    for root in [lid_of(&p), ndn_object::ObjectRoot([9; 16])] {
        let claim = tablet.access.claim(&pv.pid()).await.unwrap();
        let v = tablet
            .objects
            .put(ndn_object::Draft {
                oid: Some(ndn_object::Oid {
                    root,
                    readable: Vec::new(),
                }),
                kind: ndn_object::KIND_KEY,
                parents: Vec::new(),
                policy: Some(pv.clone()),
                claim,
                value: ndn_object::Value::Plain(bytes::Bytes::from_static(b"no packet")),
                path: None,
            })
            .await
            .unwrap();
        let wire = tablet.objects.store().fetch(v.name()).unwrap().unwrap();
        phone.policy.admit(wire).await.unwrap();
    }
    let kc = tablet
        .access
        .change_list(&p, readers(&[w.ns("bob"), w.ns("carol")]))
        .await
        .unwrap();
    let ka = kc.version.name().clone();
    let is_ka = |f: &Name| f.has_prefix(&ka);
    let (list, rest): (Vec<Name>, Vec<Name>) = tablet
        .objects
        .store()
        .held(&w.ns("alice"))
        .into_iter()
        .partition(is_ka);
    assert!(phone.sync_names(&tablet, &rest).await.is_empty());
    bob.take(&tablet, &w.ns("alice")).await;
    set_clock(2_500_000);
    assert!(phone.sync_names(&tablet, &list).await.is_empty());
    phone.refresh().await;

    set_clock(3_000_000);
    let k = w.p("alice").device("tablet").clone();
    let tops = ratify(&phone, &k, 2_000_000, &[&p]).await;
    let re = phone.access.reissue(&[run(&k, 2_000_000)]).await.unwrap();
    assert!(!re.resigned.is_empty());
    let listed = phone.access.readmits(&[run(&k, 2_000_000)], &tops).unwrap();
    assert!(listed.contains(&full(&phone, &ka)), "{listed:?}");

    let ctx = w.revoke_device("alice", "tablet", &listed, |_| {});
    phone.adopt(&ctx);
    bob.adopt(&ctx);
    bob.policy.policy_heads(&p).await.unwrap();
    let sent: Vec<Name> = phone
        .objects
        .store()
        .held(&w.ns("alice"))
        .into_iter()
        .filter(|f| !is_ka(f))
        .collect();
    assert!(bob.sync_names(&phone, &sent).await.is_empty());
    let l = ListName::parse(&ka).unwrap();
    match bob
        .access
        .open_list(&l, |_| panic!("Bob holds a packet"))
        .await
    {
        Ok(crate::Got::Yes((_, _, rl))) => assert_eq!(rl.readers.len(), 2),
        Ok(crate::Got::Want(want)) => panic!("Bob lacks {want:?}"),
        Err(e) => panic!("{e:?}"),
    }
}

/// The `PolicyId` a policy version belongs to.
#[allow(non_snake_case)]
fn PolicyIdOf(v: &ndn_object::VersionName) -> ndn_policy::PolicyId {
    ndn_policy::PolicyId::of(v)
}

/// RK5 with 9 distinct lists across the tops: two link versions (≤ 8 parents each, an
/// empty reader list, only O's packet), `A′` naming them, and policy changes until every
/// head names `A′` (each passing P1).
#[tokio::test]
async fn ar1_nine_lists_make_a_link_chain() {
    let mut w = World::with(&[], 9).await;
    let phone = w.device("alice", "phone").await;
    let (p, _) = phone.create("photos", &[]).await;
    phone
        .access
        .create_list(&p, readers(&[w.ns("bob")]))
        .await
        .unwrap();
    let mut nine = BTreeSet::new();
    let mut devs = Vec::new();
    for i in 0..9 {
        let d = w.device("alice", &format!("d{i}")).await;
        d.take(&phone, &w.ns("alice")).await;
        devs.push(d);
    }
    // Nine offline changes, none seeing another.
    for d in &devs {
        let c = d
            .access
            .change_list(&p, readers(&[w.ns("bob")]))
            .await
            .unwrap();
        nine.insert(c.version.name().clone());
    }
    for d in &devs {
        phone.take(d, &w.ns("alice")).await;
    }
    assert_eq!(phone.acls(&p).await.len(), 9);
    let old = w.p("alice").enc_now().clone();
    let (_, e2k) = rotate(&mut w, &phone).await;
    let out = phone.access.reversion(&e2k, &[old.public()]).await.unwrap();
    let a = out[0].version.name().clone();
    assert_eq!(
        phone.acls(&p).await,
        vec![Some(a.clone())],
        "every head names A′"
    );
    assert_eq!(phone.policy.policy_heads(&p).await.unwrap().len(), 1);
    let links = envelope(&phone.wire(&a)).unwrap().parents;
    assert_eq!(links.len(), 2);
    let mut reached = BTreeSet::new();
    for l in &links {
        let env = envelope(&phone.wire(l)).unwrap();
        assert!(env.parents.len() <= 8);
        reached.extend(env.parents);
        assert!(listed(&phone, l).await.is_empty(), "a link lists no reader");
        assert_eq!(packets(&phone, l).len(), 1, "only O's packet");
    }
    assert_eq!(reached, nine);
    assert_eq!(listed(&phone, &a).await, vec![w.ns("bob")]);
}

/// A kill at every write of RK4 and RK5 on the root: the restarted root runs them again
/// with the same `E′`; every head then names a list wrapping O's packet to `E′`, and no
/// list version wraps it to a key other than `E` or `E′`.
#[tokio::test]
async fn ar1_a_kill_at_every_step_resumes_with_the_same_key() {
    let mut k_at = 0u64;
    loop {
        let mut w = World::new().await;
        let crash = Arc::new(Crash::new());
        let phone = w.device_on("alice", "phone", crash.clone()).await;
        let tablet = w.device("alice", "tablet").await;
        let (p1, _) = phone.create("photos", &[]).await;
        let (p2, _) = phone.create("notes", &[]).await;
        for p in [&p1, &p2] {
            phone
                .access
                .create_list(p, readers(&[w.ns("bob")]))
                .await
                .unwrap();
        }
        tablet.take(&phone, &w.ns("alice")).await;
        tablet
            .access
            .change_list(&p1, readers(&[w.ns("bob"), w.ns("carol")]))
            .await
            .unwrap();
        phone.take(&tablet, &w.ns("alice")).await;
        set_clock(3_000_000);
        let key = w.p("alice").device("tablet").clone();
        let old = w.p("alice").enc_now().clone();
        ratify(&phone, &key, 2_000_000, &[&p1, &p2]).await;
        let (e2, e2k) = rotate(&mut w, &phone).await;
        let base = crash.writes();
        crash.die_at(base + k_at);
        let _ = phone.access.reissue(&[run(&key, 2_000_000)]).await;
        let _ = phone.access.reversion(&e2k, &[old.public()]).await;
        let total = crash.writes();
        crash.die_at(u64::MAX);
        let phone = phone.restart().await;
        phone.refresh().await;
        phone.access.reissue(&[run(&key, 2_000_000)]).await.unwrap();
        phone.access.reversion(&e2k, &[old.public()]).await.unwrap();
        for p in [&p1, &p2] {
            for acl in phone.acls(p).await {
                let a = acl.expect("a list");
                assert_eq!(
                    reader_list(&phone, &a).await.own_key,
                    e2.key,
                    "kill at {k_at}"
                );
            }
            // A list version the kill left without O's packet opens to no one; every
            // other one wraps O's packet to E or E′.
            for a in lists_of(&phone, p) {
                let l = ListName::parse(&a).unwrap();
                let Ok(crate::Got::Yes((_, _, rl))) = phone
                    .access
                    .open_list(&l, |_| crate::refusal::grant_missing("none"))
                    .await
                else {
                    assert!(
                        !phone.acls(p).await.contains(&Some(a.clone())),
                        "a named list opens"
                    );
                    continue;
                };
                let own = rl.own_key.clone();
                assert!(own == e2.key || own == old.key, "{a} wraps to {own}");
            }
        }
        if base + k_at >= total {
            break;
        }
        k_at += 1;
    }
}

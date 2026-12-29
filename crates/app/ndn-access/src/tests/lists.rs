//! al1–al5: the owner's lists (L1–L7, `let_go`).

use std::collections::BTreeSet;
use std::sync::Arc;

use ndn_object::{Value, VersionName, envelope};
use ndn_packet::Name;
use ndn_policy::{CutBound, Verdict};
use ndn_refusal::NextStep::{AskOwner, FixRequest, RetryLater};
use ndn_security::wrap_x25519;
use ndn_signer::KeyOpener;

use super::assert_reason;
use super::world::*;
use crate::wire::{From, ListName, key_list_prefix, list_prefix};
use crate::{Admission, Changed, LetGo};

fn persons(c: &[(Name, ndn_refusal::Refused)]) -> BTreeSet<Name> {
    c.iter().map(|(p, _)| p.clone()).collect()
}

/// The list change of a `let_go` of a collection with a list.
fn with_list(g: LetGo) -> Changed {
    match g {
        LetGo::Listed(c) => c,
        LetGo::Plain(v) => panic!("no list beside {v:?}"),
    }
}

fn set(xs: &[Name]) -> BTreeSet<Name> {
    xs.iter().cloned().collect()
}

#[tokio::test]
async fn al1_create_and_change() {
    let w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    let (p, _) = laptop.create("photos", &[]).await;
    let rs = readers(&[w.ns("bob"), w.ns("carol")]);
    // L1: A in force, one packet per reader and O's, then the policy change.
    let c1 = laptop.access.create_list(&p, rs.clone()).await.unwrap();
    let a1 = c1.version.name().clone();
    assert_eq!(laptop.policy.judge(&c1.version).await, Verdict::Valid);
    assert!(c1.pending.is_empty());
    assert_eq!(packets(&laptop, &a1).len(), 3);
    assert_eq!(laptop.acls(&p).await, vec![Some(a1.clone())]);
    assert_eq!(laptop.head(&p).await, c1.policy);
    // L2: a new t and CK; parents = the heads' lists.
    let c2 = laptop.access.change_list(&p, rs.clone()).await.unwrap();
    let a2 = c2.version.name().clone();
    assert_eq!(laptop.acls(&p).await, vec![Some(a2.clone())]);
    let (acl1, acl2) = (list_acl(&laptop, &a1).await, list_acl(&laptop, &a2).await);
    assert_ne!(acl1.tag_key, acl2.tag_key, "a fresh tag key");
    let (_, w1) = own_packet(&laptop, &*laptop.opener, &a1).await.unwrap();
    let ck1 = unwrapped(&*laptop.opener, &w1).await;
    let (l1, l2) = (ListName::parse(&a1).unwrap(), ListName::parse(&a2).unwrap());
    acl1.open(&ck1, &l1).unwrap();
    assert!(acl2.open(&ck1, &l2).is_err(), "the two CKs differ");
    assert_eq!(
        envelope(&laptop.wire(&a2)).unwrap().parents,
        vec![a1.clone()]
    );
    // A device whose own current key is not held: RetryLater 2, nothing signed.
    let tablet = w
        .device_with(
            "alice",
            "tablet",
            Opts {
                enc: Some(Vec::new()),
                ..Opts::default()
            },
        )
        .await;
    tablet.take(&laptop, &w.ns("alice")).await;
    let (p2, _) = tablet.create("notes", &[]).await;
    let before = tablet.versions(&w.ns("alice"));
    assert_reason(
        tablet.access.change_list(&p, rs.clone()).await,
        RetryLater,
        2,
    );
    assert_reason(tablet.access.create_list(&p2, rs).await, RetryLater, 2);
    assert_eq!(tablet.versions(&w.ns("alice")), before, "nothing signed");
}

/// al1's crash: the device dies at every write of a `change_list`; after its restart
/// `P_ACL` names the old list or a new one with every packet, and some crash leaves the
/// new list version stored with `P_ACL` on the old list.
#[tokio::test]
async fn al1_a_crash_before_the_policy_change_leaves_the_old_list() {
    let w = World::new().await;
    let mut before_change = false;
    for k in 0.. {
        let crash = Arc::new(Crash::new());
        let laptop = w.device_on("alice", "laptop", crash.clone()).await;
        let (p, _) = laptop.create("photos", &[]).await;
        let c1 = laptop
            .access
            .create_list(&p, readers(&[w.ns("bob")]))
            .await
            .unwrap();
        let a1 = c1.version.name().clone();
        let base = crash.writes();
        crash.die_at(base + k);
        let _ = laptop
            .access
            .change_list(&p, readers(&[w.ns("bob"), w.ns("carol")]))
            .await;
        let total = crash.writes();
        crash.die_at(u64::MAX);
        let d = laptop.restart().await;
        let acls = d.acls(&p).await;
        assert_eq!(acls.len(), 1, "{acls:?}");
        let a = acls[0].clone().unwrap();
        let lists = d.versions(&ListName::parse(&a1).unwrap().prefix());
        if a == a1 {
            if lists.len() > 1 {
                before_change = true;
            }
        } else {
            assert_eq!(
                packets(&d, &a).len(),
                3,
                "P_ACL never names a list missing packets"
            );
        }
        if base + k >= total {
            break;
        }
    }
    assert!(
        before_change,
        "no crash fell between the packets and the policy change"
    );
}

#[tokio::test]
async fn al2_unresolved_readers_and_wrap_pending() {
    set_clock(10_000_000);
    let mut w = World::new().await;
    let carol_pub = w.p("carol").enc_now().public();
    let dave_pub = w.p("dave").enc_now().public();
    // Carol's only certificate expired (an older valid one would resolve: certificates are
    // tried newest first); Dave's certified key is of low order.
    let carol_key = w.p("carol").enc_now().key.clone();
    w.persons.get_mut("carol").unwrap().certs.retain(|c| {
        !ndn_packet::Data::decode(c.clone())
            .unwrap()
            .name
            .has_prefix(&carol_key)
    });
    w.certify("carol", 0, &wrap_x25519(&carol_pub), 5_000_000 * 1_000_000)
        .await;
    w.certify("dave", 0, &wrap_x25519(&[0u8; 32]), u64::MAX)
        .await;
    let laptop = w.device("alice", "laptop").await;
    let (p, _) = laptop.create("photos", &[]).await;
    let rs = readers(&[w.ns("bob"), w.ns("carol"), w.ns("dave")]);
    let c1 = laptop.access.create_list(&p, rs.clone()).await.unwrap();
    let a1 = c1.version.name().clone();
    assert_eq!(persons(&c1.pending), set(&[w.ns("carol"), w.ns("dave")]));
    let dave_why = &c1
        .pending
        .iter()
        .find(|(p, _)| *p == w.ns("dave"))
        .unwrap()
        .1;
    assert_eq!(dave_why.reason, ndn_refusal::Reason::new(FixRequest, 14));
    assert_eq!(packets(&laptop, &a1).len(), 2, "Bob's and O's");
    let rl = reader_list(&laptop, &a1).await;
    for e in &rl.readers {
        let p = e.person.to_string();
        let p = p.trim_start_matches('/');
        assert_eq!(
            e.key,
            w.p(p).enc_now().key,
            "the listed key Name is recorded"
        );
    }
    // Carol renews: wrap_pending wraps the same CK under the same A.
    let renewed = w
        .certify("carol", 0, &wrap_x25519(&carol_pub), u64::MAX)
        .await;
    laptop.insert(&[renewed]);
    // L3 "refreshed first": Carol's context was not refreshed, so nothing is wrapped to her.
    let r = laptop.access.wrap_pending(&p).await.unwrap();
    let carol_why = &r
        .pending
        .iter()
        .find(|(p, _)| *p == w.ns("carol"))
        .expect("Carol stays pending")
        .1;
    assert_eq!(carol_why.reason, ndn_refusal::Reason::new(RetryLater, 67));
    for n in crate::keys::context_want(&w.ns("carol")) {
        assert!(carol_why.why.contains(&n.to_string()), "{carol_why:?}");
    }
    assert_eq!(packets(&laptop, &a1).len(), 2, "nothing wrapped to Carol");
    laptop.fetched_fresh(&w.ns("carol"));
    let r = laptop.access.wrap_pending(&p).await.unwrap();
    assert_eq!(r.version, c1.version);
    assert_eq!(persons(&r.pending), set(&[w.ns("dave")]));
    assert_eq!(packets(&laptop, &a1).len(), 3);
    let carol = w.device("carol", "d").await;
    carol.take(&laptop, &w.ns("alice")).await;
    let (_, cw) = own_packet(&carol, &*carol.opener, &a1).await.unwrap();
    let ck = unwrapped(&*carol.opener, &cw).await;
    list_acl(&carol, &a1)
        .await
        .open(&ck, &ListName::parse(&a1).unwrap())
        .expect("A's own CK");
    // A further change; then Dave's key is fixed: wrapped under the new A only.
    let c2 = laptop.access.change_list(&p, rs).await.unwrap();
    let a2 = c2.version.name().clone();
    assert_eq!(persons(&c2.pending), set(&[w.ns("dave")]));
    let fixed = w
        .certify("dave", 0, &wrap_x25519(&dave_pub), u64::MAX)
        .await;
    laptop.insert(&[fixed]);
    laptop.fetched_fresh(&w.ns("dave"));
    let old = packets(&laptop, &a1);
    let r = laptop.access.wrap_pending(&p).await.unwrap();
    assert!(r.pending.is_empty(), "{:?}", r.pending);
    assert_eq!(packets(&laptop, &a1), old, "never under the old A");
    assert_eq!(packets(&laptop, &a2).len(), 4);
    let _ = dave_pub;
}

/// A person listed before their context was here: no key is recorded, which only another list
/// mends.
#[tokio::test]
async fn al2_a_reader_listed_without_a_key() {
    set_clock(10_000_000);
    let mut w = World::new().await;
    let laptop = w
        .device_with(
            "alice",
            "laptop",
            Opts {
                without: vec!["bob".into()],
                ..Opts::default()
            },
        )
        .await;
    let (p, _) = laptop.create("photos", &[]).await;
    let list = readers(&[w.ns("bob"), w.ns("carol")]);
    laptop.access.create_list(&p, list).await.unwrap();
    assert_eq!(laptop.access.keyless(&p).await, Ok(vec![w.ns("bob")]));
    let bob = Admission {
        person: w.ns("bob"),
        write: false,
        readmit: Vec::new(),
    };
    let e = laptop.access.admit(&p, &bob).await.unwrap_err();
    assert_eq!(e.reason, ndn_refusal::Reason::new(RetryLater, 67));

    laptop.adopt(&w.p("bob").ctx);
    laptop.fetched_fresh(&w.ns("bob"));
    let r = laptop.access.wrap_pending(&p).await.unwrap();
    assert_eq!(persons(&r.pending), set(&[w.ns("bob")]));
    assert_eq!(laptop.access.keyless(&p).await, Ok(vec![w.ns("bob")]));
    laptop.access.admit(&p, &bob).await.unwrap();
    assert_eq!(laptop.access.keyless(&p).await, Ok(Vec::new()));
    let phone = w.device("bob", "phone").await;
    phone.take(&laptop, &w.ns("alice")).await;
    assert_eq!(
        phone.access.readers(&p).await.unwrap().agreed.len(),
        2,
        "the list opens for him"
    );

    // Carol's key changed since: one is recorded, and it is hers no more.
    w.new_enc("carol").await;
    let ctx = w.publish("carol", |c| c.listed = 1);
    laptop.adopt(&ctx);
    laptop.insert(&[w.p("carol").certs.last().unwrap().clone()]);
    assert_eq!(laptop.access.keyless(&p).await, Ok(Vec::new()));
}

#[tokio::test]
async fn al3_history_current_and_whole() {
    let extra: Vec<String> = (0..241).map(|i| format!("r{i:03}")).collect();
    let w = World::with(&extra, 0).await;
    let laptop = w.device("alice", "laptop").await;
    let bob = w.device("bob", "laptop").await;
    let (p, _) = laptop.create("photos", &[w.ns("bob")]).await;
    let bob_only = readers(&[w.ns("bob")]);
    let c1 = laptop
        .access
        .create_list(&p, bob_only.clone())
        .await
        .unwrap();
    bob.take(&laptop, &w.ns("alice")).await;
    let y1 = bob.put_sealed(&laptop.head(&p).await, b"y1").await;
    let c2 = laptop
        .access
        .change_list(&p, bob_only.clone())
        .await
        .unwrap();
    bob.take(&laptop, &w.ns("alice")).await;
    let _x1 = bob.put_sealed(&laptop.head(&p).await, b"x1").await;
    let c3 = laptop
        .access
        .change_list(&p, bob_only.clone())
        .await
        .unwrap();
    bob.take(&laptop, &w.ns("alice")).await;
    // Y continues under A3: the heads name A2 (X) and A3 (Y), never A1.
    let pv = laptop.head(&p).await;
    let root = y1.root();
    let y2 = match bob.access.seal(&pv, root, b"y2").await.unwrap() {
        crate::Sealed::Value(v) => v,
        other => panic!("{other:?}"),
    };
    bob.put(&pv, Some(sealed_oid(root)), vec![y1.clone()], y2)
        .await
        .unwrap();
    laptop.take(&bob, &w.ns("bob")).await;
    // Carol from Current.
    let with_carol = vec![
        crate::Reader {
            person: w.ns("bob"),
            from: From::Now,
        },
        crate::Reader {
            person: w.ns("carol"),
            from: From::Current,
        },
    ];
    let c4 = laptop
        .access
        .change_list(&p, with_carol.clone())
        .await
        .unwrap();
    let carol = w.device("carol", "d").await;
    carol.take(&laptop, &w.ns("alice")).await;
    let mut lists = vec![&c1, &c2, &c3, &c4];
    let mut got = Vec::new();
    for c in &lists {
        got.push(
            own_packet(&carol, &*carol.opener, c.version.name())
                .await
                .is_some(),
        );
    }
    assert_eq!(
        got,
        vec![false, true, true, true],
        "Current: the heads' ACL_REFs"
    );
    // Dave from History: every earlier version.
    let mut with_dave = with_carol.clone();
    with_dave.push(crate::Reader {
        person: w.ns("dave"),
        from: From::History,
    });
    let c5 = laptop
        .access
        .change_list(&p, with_dave.clone())
        .await
        .unwrap();
    lists.push(&c5);
    let dave = w.device("dave", "d").await;
    dave.take(&laptop, &w.ns("alice")).await;
    for c in &lists {
        assert!(
            own_packet(&dave, &*dave.opener, c.version.name())
                .await
                .is_some()
        );
    }
    // 17 earlier versions; 241 readers from History: 4,097 packets, one left pending.
    for _ in 0..12 {
        laptop
            .access
            .change_list(&p, with_dave.clone())
            .await
            .unwrap();
    }
    let l = ListName::parse(c1.version.name()).unwrap();
    assert_eq!(laptop.versions(&l.prefix()).len(), 17);
    let mut all = with_dave;
    all.extend(readers_from(
        &extra.iter().map(|e| w.ns(e)).collect::<Vec<_>>(),
        From::History,
    ));
    let big = laptop.access.change_list(&p, all).await.unwrap();
    assert_eq!(big.history_pending, 1);
    let made = || -> usize {
        laptop
            .versions(&l.prefix())
            .iter()
            .map(|a| packets(&laptop, a).len())
            .sum()
    };
    let first = made();
    // The readers are wrapped in order, so the packet left is the last one's. Only it is
    // refreshed: each refreshed reader has its 17 lists opened again, slow in a debug build.
    laptop.fetched_fresh(&w.ns(extra.last().unwrap()));
    let r = laptop.access.wrap_pending(&p).await.unwrap();
    assert_eq!(r.history_pending, 0);
    assert_eq!(made(), first + 1, "the packet that was left, and no other");
    // Packets: every version's own and readers', plus 241 × 17 history packets.
    assert!(made() >= 241 * 17);
}

#[tokio::test]
async fn al4_concurrent_lists_intersect_and_serving() {
    let mut w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    let tablet = w.device("alice", "tablet").await;
    let (p, _) = laptop.create("photos", &[w.ns("mallory")]).await;
    laptop
        .access
        .create_list(&p, readers(&[w.ns("bob"), w.ns("carol")]))
        .await
        .unwrap();
    tablet.take(&laptop, &w.ns("alice")).await;
    // Offline: the laptop removes Carol, the tablet adds Dave.
    let cl = laptop
        .access
        .change_list(&p, readers(&[w.ns("bob")]))
        .await
        .unwrap();
    let ct = tablet
        .access
        .change_list(&p, readers(&[w.ns("bob"), w.ns("carol"), w.ns("dave")]))
        .await
        .unwrap();
    // The root sees both before any merge (for the ratify case below).
    let phone = w.device("alice", "phone").await;
    phone.take(&laptop, &w.ns("alice")).await;
    phone.take(&tablet, &w.ns("alice")).await;
    laptop.take(&tablet, &w.ns("alice")).await;
    let r = laptop.access.readers(&p).await.unwrap();
    let names = |rs: &[crate::Reader]| rs.iter().map(|r| r.person.clone()).collect::<Vec<_>>();
    assert_eq!(names(&r.agreed), vec![w.ns("bob")]);
    assert_eq!(
        names(&r.confirm),
        vec![w.ns("dave")],
        "Carol's removal stands"
    );
    // An ordinary change merging the two lists → 49.
    let (_, mut body) = laptop.policy.merge_base(&p).await.unwrap();
    body.acl = Some(cl.version.name().clone());
    let claim = laptop.claim(&p.pid).await;
    assert_reason(laptop.policy.change(&claim, &p, body).await, FixRequest, 49);
    // change_list merges without Carol.
    let m = laptop
        .access
        .change_list(&p, r.agreed.clone())
        .await
        .unwrap();
    assert_eq!(laptop.acls(&p).await, vec![Some(m.version.name().clone())]);
    assert_eq!(listed(&laptop, m.version.name()).await, vec![w.ns("bob")]);
    let parents: BTreeSet<Name> = envelope(&laptop.wire(m.version.name()))
        .unwrap()
        .parents
        .into_iter()
        .collect();
    assert_eq!(
        parents,
        set(&[cl.version.name().clone(), ct.version.name().clone()])
    );

    // The same through ratify (P1): the root's checkpoint restates one list; RK5's
    // change_list on it takes the intersection over the sources.
    set_clock(3_000_000);
    let gone = w.p("alice").device("tablet").clone();
    let tops = ratify(&phone, &gone, 2_000_000, &[&p]).await;
    assert_eq!(
        phone.acls(&p).await.len(),
        1,
        "the checkpoint restates one list"
    );
    let re = phone
        .access
        .reissue(&[run(&gone, 2_000_000)])
        .await
        .unwrap();
    assert!(!re.resigned.is_empty());
    let e2 = w.new_enc("alice").await;
    phone.spec.pib.store_secret(&e2.key, &e2.secret).unwrap();
    phone.insert(&[w.p("alice").certs.last().unwrap().clone()]);
    let old = w.p("alice").enc_now().public();
    let cert = e2.key.clone().append("NDNCERT").append_version(1);
    let out = phone
        .access
        .reversion(&e2.person_key(cert), &[old])
        .await
        .unwrap();
    assert_eq!(out.len(), 1);
    let a = out[0].version.name().clone();
    assert_eq!(
        listed(&phone, &a).await,
        vec![w.ns("bob")],
        "the intersection"
    );
    let confirm: Vec<Name> = out[0]
        .pending
        .iter()
        .filter(|(_, e)| crate::is(e, AskOwner, 67))
        .map(|(p, _)| p.clone())
        .collect();
    assert_eq!(confirm, vec![w.ns("dave")]);
    assert_eq!(
        phone.acls(&p).await,
        vec![Some(a)],
        "every head names A′ (P1 passed)"
    );
    let _ = tops;

    // L6: owner and writer; a reader's device stays out of sight (D5.10), as a stranger's.
    let lid = crate::lid_of(&p);
    let want = vec![
        key_list_prefix(&w.ns("alice"), &lid),
        list_prefix(&w.ns("alice"), &lid),
    ];
    let mut want_sorted = want.clone();
    want_sorted.sort();
    assert_eq!(laptop.access.serve_prefixes().await.unwrap(), want_sorted);
    let mallory = w.device("mallory", "d").await;
    let bob = w.device("bob", "laptop").await;
    let stranger = w.device("dave", "d").await;
    for d in [&mallory, &bob, &stranger] {
        d.take(&laptop, &w.ns("alice")).await;
    }
    assert_eq!(
        mallory.access.serve_prefixes().await.unwrap(),
        want_sorted,
        "writer"
    );
    assert!(
        bob.access
            .open_list(&crate::ListName::parse(m.version.name()).unwrap(), |_| {
                panic!("Bob holds a packet")
            })
            .await
            .is_ok(),
        "Bob reads the list"
    );
    assert!(
        bob.access.serve_prefixes().await.unwrap().is_empty(),
        "reader"
    );
    assert!(
        stranger.access.serve_prefixes().await.unwrap().is_empty(),
        "stranger"
    );
}

#[tokio::test]
async fn al5_stale_lists_and_let_go() {
    let mut w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    let carol = w.device("carol", "d").await;
    let (p, _) = laptop.create("photos", &[w.ns("carol")]).await;
    let rs = readers(&[w.ns("bob"), w.ns("carol")]);
    let c1 = laptop.access.create_list(&p, rs.clone()).await.unwrap();
    let alice = w.ns("alice");
    only_own(&laptop, &carol, &alice, c1.version.name()).await;
    let pv = laptop.head(&p).await;
    let root = carol.objects.reserve_sealed_root().unwrap();
    assert!(!carol.access.stale(&p).await.unwrap());
    // Bob's context revokes his code-3 key and lists a new one.
    let old_bob = w.p("bob").enc_now().key.clone();
    w.new_enc("bob").await;
    let ctx = w.publish("bob", |b| {
        b.revoked.push(old_bob.clone());
        b.listed = 1;
    });
    carol.adopt(&ctx);
    assert!(
        carol.access.stale(&p).await.unwrap(),
        "from A_READERS alone"
    );
    assert_eq!(
        carol.access.stale_by(&p).await.unwrap(),
        [w.ns("bob")].into()
    );
    assert_reason(carol.access.seal(&pv, root, b"x").await, RetryLater, 66);
    laptop.adopt(&ctx);
    laptop.insert(&[w.p("bob").certs.last().unwrap().clone()]);
    let c2 = laptop.access.change_list(&p, rs.clone()).await.unwrap();
    only_own(&laptop, &carol, &alice, c2.version.name()).await;
    assert!(!carol.access.stale(&p).await.unwrap());
    let pv = laptop.head(&p).await;
    let sealed = carol.access.seal(&pv, root, b"x").await.unwrap();
    let crate::Sealed::Value(value @ Value::Sealed { .. }) = sealed else {
        panic!("{sealed:?}");
    };
    let cv = carol
        .put(&pv, Some(sealed_oid(root)), Vec::new(), value)
        .await
        .unwrap();
    laptop.take(&carol, &w.ns("carol")).await;
    let ce = envelope(&carol.wire(cv.name())).unwrap();
    let upto = vec![(
        ndn_signer::StreamKey {
            key_digest: ce.signer,
            pid: pv.pid(),
            lane: ce.lane,
        },
        ce.seq,
    )];

    // let_go: one policy version with the removal and the new list.
    let pol = pv.object_prefix();
    let before = laptop.versions(&pol).len();
    let g = laptop
        .access
        .let_go(
            &p,
            &w.ns("carol"),
            CutBound {
                held_before_ms: None,
                upto,
            },
            &[],
        )
        .await
        .unwrap();
    let g = with_list(g);
    assert_eq!(laptop.versions(&pol).len(), before + 1);
    let body = laptop.policy.body(&g.policy).await.unwrap();
    assert_eq!(body.acl.as_ref(), Some(g.version.name()));
    assert!(body.removes.iter().any(|r| r.person == w.ns("carol")));
    assert_eq!(listed(&laptop, g.version.name()).await, vec![w.ns("bob")]);
}

/// A2's base: a head that came since the owner's context was last fetched (a thief's, maybe)
/// holds back no removal and gives it no list: both go below it.
#[tokio::test]
async fn al5_let_go_goes_below_a_head_that_may_not_be_merged() {
    let w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    let tablet = w.device("alice", "tablet").await;
    let (p, _) = laptop.create("photos", &[w.ns("mallory")]).await;
    let c1 = laptop
        .access
        .create_list(&p, readers(&[w.ns("bob"), w.ns("carol")]))
        .await
        .unwrap();
    tablet.take(&laptop, &w.ns("alice")).await;
    let phone = w.device("alice", "phone").await;
    phone.take(&laptop, &w.ns("alice")).await;
    tablet
        .access
        .change_list(&p, readers(&[w.ns("bob"), w.ns("carol"), w.ns("mallory")]))
        .await
        .unwrap();
    assert!(phone.sync(&tablet, &w.ns("alice")).await.is_empty());
    let bound = CutBound {
        held_before_ms: None,
        upto: vec![(
            ndn_signer::StreamKey {
                key_digest: [1; 32],
                pid: p.pid.clone(),
                lane: 0,
            },
            0,
        )],
    };
    let g = phone
        .access
        .let_go(&p, &w.ns("carol"), bound, &[])
        .await
        .unwrap();
    let g = with_list(g);
    let env = envelope(&phone.wire(g.policy.name())).unwrap();
    assert_eq!(env.parents, vec![c1.policy.name().clone()]);
    let env = envelope(&phone.wire(g.version.name())).unwrap();
    assert_eq!(env.parents, vec![c1.version.name().clone()]);
    assert_eq!(listed(&phone, g.version.name()).await, vec![w.ns("bob")]);
    let m = phone.policy.members(&p).await.unwrap();
    assert!(m.removed.contains(&w.ns("carol")));
}

pub(super) fn nothing_of(p: &ndn_policy::PolicyId) -> CutBound {
    CutBound {
        held_before_ms: None,
        upto: vec![(
            ndn_signer::StreamKey {
                key_digest: [1; 32],
                pid: p.pid.clone(),
                lane: 0,
            },
            0,
        )],
    }
}

/// Whoever another of the owner's devices let go, by a removal or a list alone, gets no new key
/// from a device that may not merge that change yet.
#[tokio::test]
async fn al5_let_go_gives_nobody_let_go_elsewhere_a_key() {
    let w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    let tablet = w.device("alice", "tablet").await;
    let (p, _) = laptop
        .create("photos", &[w.ns("mallory"), w.ns("bob")])
        .await;
    let all = ["bob", "carol", "mallory", "dave"].map(|x| w.ns(x));
    let access = &laptop.access;
    access.create_list(&p, readers(&all)).await.unwrap();
    tablet.take(&laptop, &w.ns("alice")).await;
    let phone = w.device("alice", "phone").await;
    phone.take(&laptop, &w.ns("alice")).await;
    // The tablet removes Bob, and lists Dave no more.
    let t = &tablet.access;
    t.let_go(&p, &w.ns("bob"), nothing_of(&p), &[])
        .await
        .unwrap();
    t.change_list(&p, readers(&[w.ns("carol"), w.ns("mallory")]))
        .await
        .unwrap();
    assert!(phone.sync(&tablet, &w.ns("alice")).await.is_empty());
    let g = phone
        .access
        .let_go(&p, &w.ns("mallory"), nothing_of(&p), &[])
        .await
        .unwrap();
    let g = with_list(g);
    assert_eq!(listed(&phone, g.version.name()).await, vec![w.ns("carol")]);
    assert_eq!(
        packets(&phone, g.version.name()).len(),
        2,
        "hers and Alice's"
    );
    assert_eq!(persons(&g.pending), set(&[w.ns("dave")]), "Bob is let go");
}

/// A collection whose name doesn't say that it is for few never gets a list: whoever took it for
/// public may have written in it in clear.
#[tokio::test]
async fn al1_a_public_collection_gets_no_list() {
    let w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    let (p, _) = laptop.create_public("photos", &[]).await;
    let before = laptop.versions(&w.ns("alice"));
    for of in [readers(&[w.ns("bob")]), Vec::new()] {
        let r = laptop.access.create_list(&p, of.clone()).await;
        assert_reason(r, FixRequest, 66);
        let r = laptop.access.change_list(&p, of).await;
        assert_reason(r, FixRequest, 66);
    }
    assert_eq!(laptop.versions(&w.ns("alice")), before, "nothing signed");
}

/// Letting someone go from a collection without a list leaves it open: no list is made, and the
/// others' plain values stand. It needs no encryption key, and a re-key passes it by.
#[tokio::test]
async fn al5_let_go_leaves_a_plain_collection_plain() {
    let mut w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    let bob = w.device("bob", "laptop").await;
    let carol = w.device("carol", "d").await;
    let (p, _) = laptop
        .create_public("notes", &[w.ns("bob"), w.ns("carol")])
        .await;
    let g = laptop
        .access
        .let_go(&p, &w.ns("carol"), nothing_of(&p), &[])
        .await
        .unwrap();
    let made = laptop.versions(&list_prefix(&w.ns("alice"), &crate::lid_of(&p)));
    assert!(made.is_empty(), "{made:?}");
    assert!(matches!(&g, LetGo::Plain(v) if *v == laptop.head(&p).await));
    assert_eq!(laptop.acls(&p).await, vec![None]);
    let members = laptop.policy.members(&p).await.unwrap();
    assert_eq!(members.removed, vec![w.ns("carol")]);
    let plain = |d: &'static str| Value::Plain(bytes::Bytes::from_static(d.as_bytes()));
    for (d, name) in [(&bob, "bob"), (&carol, "carol")] {
        d.take(&laptop, &w.ns("alice")).await;
        let v = d
            .put(
                g.policy(),
                Some(oid(&w.ns(name), "x")),
                Vec::new(),
                plain("x"),
            )
            .await
            .unwrap();
        let _ = laptop.sync(d, &w.ns(name)).await;
        laptop.refresh().await;
        let verdict = laptop.policy.judge(&v).await;
        assert_eq!(verdict == Verdict::Valid, name == "bob", "{verdict:?}");
    }
    let e2 = w.new_enc("alice").await;
    let cert = e2.key.clone().append("NDNCERT").append_version(1);
    let done = laptop.access.reversion(&e2.person_key(cert), &[]).await;
    assert!(done.unwrap().is_empty());
    assert_eq!(laptop.acls(&p).await, vec![None]);
    // Alice's context now lists that key, which this laptop doesn't hold.
    let ctx = w.publish("alice", |a| a.listed = 1);
    laptop.adopt(&ctx);
    laptop.refresh().await;
    let g = laptop
        .access
        .let_go(&p, &w.ns("bob"), nothing_of(&p), &[])
        .await;
    assert!(matches!(g, Ok(LetGo::Plain(_))), "{g:?}");
}

/// Of two heads one names a list: letting someone go keeps the collection sealed.
#[tokio::test]
async fn al5_let_go_keeps_a_half_sealed_collection_sealed() {
    let w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    // Which head comes first goes by Name, so several collections.
    let tablet = w.device("alice", "tablet").await;
    let mut ps = Vec::new();
    for i in 0..6 {
        let both = [w.ns("bob"), w.ns("carol")];
        ps.push(laptop.create(&format!("p{i}"), &both).await.0);
    }
    tablet.take(&laptop, &w.ns("alice")).await;
    for p in &ps {
        let rs = readers(&[w.ns("bob"), w.ns("carol")]);
        laptop.access.create_list(p, rs).await.unwrap();
        let (_, mut b) = tablet.policy.merge_base(p).await.unwrap();
        b.writers.push(w.ns("dave"));
        b.writers.sort();
        let claim = tablet.claim(&p.pid).await;
        tablet.policy.change(&claim, p, b).await.unwrap();
    }
    laptop.take(&tablet, &w.ns("alice")).await;
    for p in &ps {
        assert_eq!(laptop.policy.policy_heads(p).await.unwrap().len(), 2);
        let g = laptop
            .access
            .let_go(p, &w.ns("carol"), nothing_of(p), &[])
            .await
            .unwrap();
        let g = with_list(g);
        assert_eq!(laptop.head(p).await, g.policy);
        assert_eq!(laptop.acls(p).await, vec![Some(g.version.name().clone())]);
        // The plain head lists nobody, so nobody is listed on; Bob is told of, Carol isn't.
        assert!(listed(&laptop, g.version.name()).await.is_empty());
        assert_eq!(persons(&g.pending), set(&[w.ns("bob")]));
        let why = ndn_refusal::Reason::new(AskOwner, 67);
        assert!(g.pending.iter().all(|(_, e)| e.reason == why));
    }
}

/// A list gives nobody a key whom a removal in any head names, until it is lifted; one only a
/// list dropped may be listed again, and is told.
#[tokio::test]
async fn al5_change_list_gives_nobody_let_go_a_key() {
    let w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    let tablet = w.device("alice", "tablet").await;
    let (p, _) = laptop.create("photos", &[w.ns("bob")]).await;
    let all = ["bob", "carol", "dave"].map(|x| w.ns(x));
    let access = &laptop.access;
    access.create_list(&p, readers(&all)).await.unwrap();
    tablet.take(&laptop, &w.ns("alice")).await;
    let phone = w.device("alice", "phone").await;
    phone.take(&laptop, &w.ns("alice")).await;
    let t = &tablet.access;
    t.let_go(&p, &w.ns("bob"), nothing_of(&p), &[])
        .await
        .unwrap();
    t.change_list(&p, readers(&[w.ns("carol")])).await.unwrap();
    assert!(phone.sync(&tablet, &w.ns("alice")).await.is_empty());
    let packets_now = || phone.versions(&key_list_prefix(&w.ns("alice"), &crate::wire::lid_of(&p)));
    let before = packets_now().len();
    let refused = phone.access.change_list(&p, readers(&all)).await;
    let e = refused.as_ref().unwrap_err().clone();
    assert!(e.why.contains("/bob") && e.why.contains("let go") && e.why.contains("lift"));
    assert_reason(refused, AskOwner, 69);
    assert_eq!(packets_now().len(), before, "nothing was signed");
    let again = readers(&[w.ns("carol"), w.ns("dave"), w.ns("mallory")]);
    let c = phone.access.change_list(&p, again).await.unwrap();
    assert_eq!(c.added_again, vec![w.ns("dave")], "Mallory is new");
    // The device that dropped him merges both and lists him: told there too.
    let c = t
        .change_list(&p, readers(&[w.ns("carol"), w.ns("dave")]))
        .await;
    assert_eq!(c.unwrap().added_again, vec![w.ns("dave")]);
    // Lifted, Bob may read again.
    let (_, mut body) = tablet.policy.merge_base(&p).await.unwrap();
    body.readmits = vec![ndn_policy::Readmit {
        person: w.ns("bob"),
        rid: body.removes[0].rid,
        from: Vec::new(),
    }];
    let claim = tablet.claim(&p.pid).await;
    tablet.policy.change(&claim, &p, body).await.unwrap();
    t.change_list(&p, readers(&all)).await.unwrap();
}

/// Heads that name a list and one made from it: their union names the newer, which a reader
/// dropped since can't open. By chance the first would be it half the time, so eight of them.
#[tokio::test]
async fn al5_a_merge_names_the_newest_list() {
    let w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    let tablet = w.device("alice", "tablet").await;
    for i in 0..8 {
        let (p, _) = laptop.create(&format!("p{i}"), &[w.ns("bob")]).await;
        let two = readers(&[w.ns("bob"), w.ns("carol")]);
        laptop.access.create_list(&p, two).await.unwrap();
        tablet.take(&laptop, &w.ns("alice")).await;
        // The tablet adds a writer, while the laptop drops Bob from the list.
        let (_, mut b) = tablet.policy.merge_base(&p).await.unwrap();
        b.writers.push(w.ns("dave"));
        b.writers.sort();
        let claim = tablet.claim(&p.pid).await;
        tablet.policy.change(&claim, &p, b).await.unwrap();
        let carol = readers(&[w.ns("carol")]);
        let newest = laptop.access.change_list(&p, carol).await.unwrap().version;
        laptop.take(&tablet, &w.ns("alice")).await;
        laptop.fetched_fresh(&w.ns("alice"));
        let (parents, b) = laptop.policy.merge_base(&p).await.unwrap();
        assert_eq!(parents.len(), 2, "{i}");
        assert_eq!(b.acl.as_ref(), Some(newest.name()), "{i}");
        let claim = laptop.claim(&p.pid).await;
        laptop.policy.change(&claim, &p, b).await.unwrap();
        tablet.take(&laptop, &w.ns("alice")).await;
        tablet.fetched_fresh(&w.ns("alice"));
    }
}

/// A hold hides who is a member, not who was let go: no list gives them a key meanwhile.
#[tokio::test]
async fn al5_a_hold_gives_nobody_let_go_a_key() {
    let mut w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    let (p, pv) = laptop.create("photos", &[w.ns("bob")]).await;
    let (q, _) = laptop.create("notes", &[w.ns("bob")]).await;
    let access = &laptop.access;
    let two = readers(&[w.ns("bob"), w.ns("carol")]);
    access.create_list(&p, two.clone()).await.unwrap();
    access
        .let_go(&p, &w.ns("bob"), nothing_of(&p), &[])
        .await
        .unwrap();
    // The plain one: a removal without a list.
    let (_, mut b) = laptop.policy.merge_base(&q).await.unwrap();
    b.writers.clear();
    b.removes = vec![ndn_policy::Removal {
        person: w.ns("bob"),
        rid: [1; 16],
        cuts: Vec::new(),
    }];
    let claim = laptop.claim(&q.pid).await;
    laptop.policy.change(&claim, &q, b).await.unwrap();
    // A revocation lists versions of both that are not here.
    let absent = |p: &ndn_policy::PolicyId| {
        let c = pv.name().components();
        let at = Name::from_components(c[..c.len() - 1 - pv.pid().len()].iter().cloned());
        (p.pid.components().iter().cloned())
            .fold(at, Name::append_component)
            .append_component(ndn_packet::NameComponent::new(
                162,
                bytes::Bytes::from_static(&[9; 32]),
            ))
            .append_implicit_digest([9; 32])
    };
    let ctx = w.revoke_device("alice", "tablet", &[absent(&p), absent(&q)], |_| {});
    laptop.adopt(&ctx);
    laptop.refresh().await;
    for x in [&p, &q] {
        assert!(laptop.policy.on_hold(x).await.unwrap());
    }
    assert_reason(access.create_list(&q, two.clone()).await, RetryLater, 70);
    assert_reason(access.change_list(&p, two).await, RetryLater, 70);
}

/// The revoked tablet itself had let Bob go. Until the checkpoint that restates it is here, no
/// version in force says so, and no call that gives a key goes through.
#[tokio::test]
async fn al5_a_hold_hides_who_the_revoked_device_let_go() {
    let mut w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    let tablet = w.device("alice", "tablet").await;
    let (p, _) = laptop.create("photos", &[w.ns("bob")]).await;
    let (q, _) = laptop.create("notes", &[w.ns("bob")]).await;
    let access = &laptop.access;
    let two = readers(&[w.ns("bob"), w.ns("carol")]);
    access.create_list(&p, two.clone()).await.unwrap();
    tablet.take(&laptop, &w.ns("alice")).await;
    let t = &tablet.access;
    t.let_go(&p, &w.ns("bob"), nothing_of(&p), &[])
        .await
        .unwrap();
    let (_, mut b) = tablet.policy.merge_base(&q).await.unwrap();
    b.writers.clear();
    b.removes = vec![ndn_policy::Removal {
        person: w.ns("bob"),
        rid: [1; 16],
        cuts: Vec::new(),
    }];
    let claim = tablet.claim(&q.pid).await;
    tablet.policy.change(&claim, &q, b).await.unwrap();
    laptop.take(&tablet, &w.ns("alice")).await;
    for x in [&p, &q] {
        assert!(
            laptop
                .policy
                .removed(x)
                .await
                .unwrap()
                .contains(&w.ns("bob"))
        );
    }
    let checkpoints = [&p, &q].map(|x| {
        (x.pid.components().iter().cloned())
            .fold(
                w.ns("alice")
                    .append_component(ndn_packet::NameComponent::keyword(
                        bytes::Bytes::from_static(b"pol"),
                    )),
                Name::append_component,
            )
            .append_component(ndn_packet::NameComponent::new(
                162,
                bytes::Bytes::from_static(&[9; 32]),
            ))
            .append_implicit_digest([9; 32])
    });
    let ctx = w.revoke_device("alice", "tablet", &checkpoints, |_| {});
    laptop.adopt(&ctx);
    laptop.refresh().await;
    laptop.fetched_fresh(&w.ns("bob"));
    let alice = w.ns("alice");
    let given = || laptop.versions(&alice).len();
    let before = given();
    for x in [&p, &q] {
        assert!(laptop.policy.on_hold(x).await.unwrap());
        assert!(laptop.policy.removed(x).await.unwrap().is_empty());
    }
    let e2 = w.new_enc("alice").await;
    let cert = e2.key.clone().append("NDNCERT").append_version(1);
    assert_reason(access.create_list(&q, two.clone()).await, RetryLater, 70);
    assert_reason(access.change_list(&p, two).await, RetryLater, 70);
    assert_reason(access.wrap_pending(&p).await, RetryLater, 70);
    let r = access.reversion(&e2.person_key(cert), &[]).await;
    assert_reason(r, RetryLater, 70);
    let r = access.let_go(&p, &w.ns("carol"), nothing_of(&p), &[]).await;
    assert_reason(r, RetryLater, 70);
    assert_eq!(given(), before, "nothing was signed");
}

/// Two heads whose entries for one removal differ can't be merged: a re-key that moves only one
/// to the new list says that the other still names the old one. Which it can move goes by Name, so
/// eight collections.
#[tokio::test]
async fn al5_a_re_key_tells_of_a_head_it_could_not_move() {
    let mut w = World::new().await;
    let phone = w.device("alice", "phone").await;
    let laptop = w.device("alice", "laptop").await;
    let mut ps = Vec::new();
    for i in 0..8 {
        let (p, _) = phone.create(&format!("p{i}"), &[w.ns("carol")]).await;
        let bob = readers(&[w.ns("bob")]);
        phone.access.create_list(&p, bob).await.unwrap();
        ps.push(p);
    }
    laptop.take(&phone, &w.ns("alice")).await;
    let tip = w
        .ns("carol")
        .append_component(ndn_packet::NameComponent::keyword(
            bytes::Bytes::from_static(b"obj"),
        ))
        .append([5u8; 16])
        .append_component(ndn_packet::NameComponent::new(
            162,
            bytes::Bytes::from_static(&[6; 32]),
        ));
    let cut = |p: &ndn_policy::PolicyId| ndn_policy::Cut {
        stream: ndn_signer::StreamKey {
            key_digest: [1; 32],
            pid: p.pid.clone(),
            lane: 0,
        },
        runs: vec![(1, 1)],
        tips: vec![ndn_policy::Tip {
            wseq: 1,
            name: tip.clone(),
            signed_digest: [7; 32],
        }],
    };
    for p in &ps {
        for (d, cuts) in [(&phone, Vec::new()), (&laptop, vec![cut(p)])] {
            let (_, mut b) = d.policy.merge_base(p).await.unwrap();
            b.writers.clear();
            b.removes = vec![ndn_policy::Removal {
                person: w.ns("carol"),
                rid: [1; 16],
                cuts,
            }];
            let claim = d.claim(&p.pid).await;
            d.policy.change(&claim, p, b).await.unwrap();
        }
    }
    phone.take(&laptop, &w.ns("alice")).await;
    phone.fetched_fresh(&w.ns("alice"));
    let old = w.p("alice").enc_now().clone();
    let e2 = w.new_enc("alice").await;
    phone.spec.pib.store_secret(&e2.key, &e2.secret).unwrap();
    phone.insert(&[w.p("alice").certs.last().unwrap().clone()]);
    let cert = e2.key.clone().append("NDNCERT").append_version(1);
    let key = e2.person_key(cert);
    let r = phone.access.reversion(&key, &[old.public()]).await.unwrap();
    assert_eq!(r.len(), ps.len());
    let mut stuck = 0;
    for p in &ps {
        let heads = phone.policy.policy_heads(p).await.unwrap();
        assert_eq!(heads.len(), 2);
        let of = |c: &&crate::Changed| crate::lid_of(p) == c.version.root();
        let c = r.iter().find(of).unwrap();
        let left: Vec<&Name> = (heads.iter())
            .filter(|h| phone.policy.acl_of(h).as_ref() != Some(c.version.name()))
            .map(|h| h.name())
            .collect();
        let told: Vec<&Name> = (c.pending.iter())
            .filter(|(_, e)| e.reason == ndn_refusal::Reason::new(RetryLater, 65))
            .map(|(n, _)| n)
            .collect();
        assert_eq!(told, left);
        stuck += left.len();
    }
    assert!(stuck > 0, "none was left behind, so this shows nothing");
}

/// A removal that would lose what the person wrote and this device cannot judge yet is signed
/// only once the owner agreed to it by name.
#[tokio::test]
async fn al5_let_go_loses_no_version_unasked() {
    let w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    let (p, pv) = laptop.create_public("photos", &[w.ns("bob")]).await;
    let bob = w.device("bob", "phone").await;
    bob.take(&laptop, &w.ns("alice")).await;
    let root = ndn_object::ObjectRoot([3; 16]);
    let v1 = bob
        .put(
            &pv,
            Some(sealed_oid(root)),
            Vec::new(),
            Value::Plain(bytes::Bytes::from_static(b"1")),
        )
        .await
        .unwrap();
    let v2 = bob
        .put(
            &pv,
            Some(sealed_oid(root)),
            Vec::new(),
            Value::Plain(bytes::Bytes::from_static(b"2")),
        )
        .await
        .unwrap();
    // Only the second is here: it names the first.
    laptop.policy.admit(bob.wire(v2.name())).await.unwrap();
    let e = envelope(&bob.wire(v2.name())).unwrap();
    let stream = ndn_signer::StreamKey {
        key_digest: e.signer,
        pid: pv.pid(),
        lane: e.lane,
    };
    let bound = CutBound {
        held_before_ms: None,
        upto: vec![(stream, e.seq)],
    };
    let refused = laptop
        .access
        .let_go(&p, &w.ns("bob"), bound.clone(), &[])
        .await;
    assert_reason(refused, RetryLater, 69);
    assert!(laptop.policy.members(&p).await.unwrap().removed.is_empty());
    let cut = laptop
        .policy
        .removal_cut(&p, &w.ns("bob"), bound.clone())
        .await;
    let left = cut.unwrap().left_out;
    assert_eq!(left, vec![v1.name().clone()]);
    let access = &laptop.access;
    (access.let_go(&p, &w.ns("bob"), bound, &left).await).unwrap();
    assert_eq!(
        laptop.policy.members(&p).await.unwrap().removed,
        vec![w.ns("bob")]
    );
}

/// al5's second half: a list version Alice's offline laptop wrapped to her old key reaches
/// the root after `N+1`: stale, re-versioned by the root (which holds the manifest's tops,
/// its own); RK5's lists are not stale.
#[tokio::test]
async fn al5_a_lagging_laptop_s_list_is_re_versioned_and_rk5_s_are_not() {
    let mut w = World::new().await;
    let phone = w.device("alice", "phone").await;
    let laptop = w.device("alice", "laptop").await;
    let (p, _) = phone.create("photos", &[]).await;
    let (p2, _) = phone.create("notes", &[]).await;
    for q in [&p, &p2] {
        phone
            .access
            .create_list(q, readers(&[w.ns("bob")]))
            .await
            .unwrap();
    }
    laptop.take(&phone, &w.ns("alice")).await;
    // The root's run (the tablet revoked): RK3, RK4, RK5 with E′, then N+1.
    set_clock(3_000_000);
    let tablet = w.p("alice").device("tablet").clone();
    let tops = ratify(&phone, &tablet, 2_000_000, &[&p, &p2]).await;
    phone
        .access
        .reissue(&[run(&tablet, 2_000_000)])
        .await
        .unwrap();
    let old = w.p("alice").enc_now().clone();
    let e2 = w.new_enc("alice").await;
    phone.spec.pib.store_secret(&e2.key, &e2.secret).unwrap();
    phone.insert(&[w.p("alice").certs.last().unwrap().clone()]);
    let cert = e2.key.clone().append("NDNCERT").append_version(1);
    let rk5 = phone
        .access
        .reversion(&e2.person_key(cert), &[old.public()])
        .await
        .unwrap();
    assert_eq!(rk5.len(), 2);
    let ctx = w.revoke_device("alice", "tablet", &tops, |a| {
        a.revoked.push(old.key.clone());
        a.listed = 1;
    });
    phone.adopt(&ctx);
    // The laptop, offline, changes `photos`' list wrapped to the old key.
    let lag = laptop
        .access
        .change_list(&p, readers(&[w.ns("bob"), w.ns("carol")]))
        .await
        .unwrap();
    assert_eq!(
        reader_list(&laptop, lag.version.name()).await.own_key,
        old.key
    );
    phone.take(&laptop, &w.ns("alice")).await;
    let stale = |a: &VersionName| {
        let l = ListName::parse(a.name()).unwrap();
        let phone = &phone;
        async move {
            match phone.access.list_stale_by(&l).await.unwrap() {
                crate::Got::Yes(by) => !by.is_empty(),
                crate::Got::Want(w) => panic!("{w:?}"),
            }
        }
    };
    assert!(stale(&lag.version).await);
    for c in &rk5 {
        assert!(!stale(&c.version).await, "RK5's lists are fresh");
    }
    assert!(phone.access.stale(&p).await.unwrap());
    assert!(!phone.access.stale(&p2).await.unwrap(), "never forked");
    let readers_now = phone.access.readers(&p).await.unwrap().agreed;
    let again = phone.access.change_list(&p, readers_now).await.unwrap();
    assert!(!phone.access.stale(&p).await.unwrap());
    assert_eq!(
        phone.acls(&p).await,
        vec![Some(again.version.name().clone())]
    );
    assert_eq!(
        reader_list(&phone, again.version.name()).await.own_key,
        e2.key
    );
}

/// al5, L7's first half alone: a list version whose signer is revoked is stale even when
/// every key Name its `A_READERS` records is still current (the tablet's change, `E` not
/// rotated).
#[tokio::test]
async fn al5_a_revoked_signer_s_list_is_stale() {
    let mut w = World::new().await;
    let phone = w.device("alice", "phone").await;
    let tablet = w.device("alice", "tablet").await;
    let (p, _) = phone.create("photos", &[]).await;
    phone
        .access
        .create_list(&p, readers(&[w.ns("bob")]))
        .await
        .unwrap();
    tablet.take(&phone, &w.ns("alice")).await;
    let by_tablet = tablet
        .access
        .change_list(&p, readers(&[w.ns("bob"), w.ns("carol")]))
        .await
        .unwrap();
    phone.take(&tablet, &w.ns("alice")).await;
    let l = ListName::parse(by_tablet.version.name()).unwrap();
    let stale = || async {
        match phone.access.list_stale_by(&l).await.unwrap() {
            crate::Got::Yes(by) => !by.is_empty(),
            crate::Got::Want(w) => panic!("{w:?}"),
        }
    };
    assert!(!stale().await);
    assert_eq!(
        reader_list(&phone, by_tablet.version.name()).await.own_key,
        w.p("alice").enc_now().key,
        "E stays current: only the signer makes it stale"
    );
    set_clock(3_000_000);
    let tablet_key = w.p("alice").device("tablet").clone();
    let tops = ratify(&phone, &tablet_key, 2_000_000, &[&p]).await;
    let ctx = w.revoke_device("alice", "tablet", &tops, |_| {});
    phone.adopt(&ctx);
    assert!(stale().await, "its signer is revoked");
}

/// `carol` takes everything `laptop` holds of `alice` but the key packets under list
/// version `a` other than her own.
async fn only_own(laptop: &Dev, carol: &Dev, alice: &Name, a: &Name) {
    let l = ListName::parse(a).unwrap();
    let acl = list_acl(laptop, a).await;
    let mine = carol.opener.tags(&acl.tag_key).await.unwrap()[0];
    let names: Vec<Name> = laptop
        .objects
        .store()
        .held(alice)
        .into_iter()
        .filter(|f| !f.has_prefix(&l.keys_prefix()) || f.has_prefix(&l.key_prefix(&mine)))
        .collect();
    assert!(carol.sync_names(laptop, &names).await.is_empty());
    carol.refresh().await;
}

/// al1: a device whose heads arrived after its last refresh (A2's gate leaves no parent
/// to merge) is refused RetryLater 68 before anything is signed; after a refresh it
/// changes the list.
#[tokio::test]
async fn al1_change_before_refresh_is_refused_68() {
    let w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    let tablet = w.device("alice", "tablet").await;
    let (p, _) = laptop.create("photos", &[]).await;
    laptop
        .access
        .create_list(&p, readers(&[w.ns("bob")]))
        .await
        .unwrap();
    // The tablet admits the heads without a refresh.
    assert!(tablet.sync(&laptop, &w.ns("alice")).await.is_empty());
    let before = tablet.versions(&w.ns("alice"));
    assert_reason(
        tablet
            .access
            .change_list(&p, readers(&[w.ns("bob"), w.ns("carol")]))
            .await,
        RetryLater,
        68,
    );
    assert_eq!(
        tablet.versions(&w.ns("alice")),
        before,
        "no acl or key version"
    );
    tablet.refresh().await;
    let c = tablet
        .access
        .change_list(&p, readers(&[w.ns("bob"), w.ns("carol")]))
        .await
        .unwrap();
    assert_eq!(tablet.acls(&p).await, vec![Some(c.version.name().clone())]);
}

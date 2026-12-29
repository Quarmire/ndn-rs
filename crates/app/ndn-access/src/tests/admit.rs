//! ja1–ja10: `admit`, what it merges, what it leaves alone, and that the calls that sign a list
//! or a policy change take turns.

use std::future::poll_fn;
use std::pin::pin;
use std::task::Poll;

use bytes::Bytes;
use ndn_object::{KIND_DATA_MIN, Value, VersionName, envelope};
use ndn_packet::Name;
use ndn_policy::{CutBound, PolicyId, Verdict};
use ndn_refusal::NextStep::{AskOwner, FixRequest, RetryLater};
use ndn_security::reader_tag_for;
use ndn_signer::{StreamKey, StreamLedger as _};

use super::assert_reason;
use super::lists::nothing_of;
use super::world::*;
use crate::wire::{key_list_prefix, lid_of, list_prefix};
use crate::{Admission, ListName, Opened, Reader, Sealed};

pub(super) fn writer(person: &Name) -> Admission {
    Admission {
        person: person.clone(),
        write: true,
        readmit: Vec::new(),
    }
}

/// The policy version `admit` answers, with nobody left without a key.
async fn let_in(
    access: &crate::Access,
    p: &PolicyId,
    a: &Admission,
) -> Result<VersionName, ndn_refusal::Refused> {
    let got = access.admit(p, a).await?;
    assert_eq!((got.pending, got.history_pending), (Vec::new(), 0));
    Ok(got.policy)
}

fn reader(person: &Name) -> Admission {
    Admission {
        write: false,
        ..writer(person)
    }
}

/// How many versions this device ever stored: a call that signs nothing leaves it.
pub(super) fn stored(d: &Dev) -> u64 {
    d.objects.admitted_since(u64::MAX).1
}

fn names(rs: &[Reader]) -> Vec<Name> {
    sorted(rs.iter().map(|r| r.person.clone()))
}

fn sorted(xs: impl IntoIterator<Item = Name>) -> Vec<Name> {
    let mut v: Vec<Name> = xs.into_iter().collect();
    v.sort();
    v
}

/// The one list of the one head of `p`, and whom it lists.
pub(super) async fn the_list(d: &Dev, p: &PolicyId) -> (Name, Vec<Name>) {
    d.head(p).await;
    let a = d.acls(p).await.remove(0).expect("a list");
    let of = sorted(listed(d, &a).await);
    (a, of)
}

async fn writers(d: &Dev, p: &PolicyId) -> Vec<Name> {
    let mut w = d.policy.members(p).await.unwrap().writers;
    w.retain(|x| x != d.person());
    sorted(w)
}

impl World {
    pub(super) fn all(&self, xs: &[&str]) -> Vec<Name> {
        sorted(xs.iter().map(|x| self.ns(x)))
    }
}

#[tokio::test]
async fn ja1_one_version_lets_in_and_the_next_call_signs_nothing() {
    let w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    let access = &laptop.access;
    let alice = w.ns("alice");
    // Plain: the policy version alone.
    let (q, _) = laptop.create_public("notes", &[w.ns("carol")]).await;
    let before = stored(&laptop);
    let v = let_in(access, &q, &writer(&w.ns("bob"))).await.unwrap();
    assert_eq!(laptop.head(&q).await, v);
    assert_eq!(stored(&laptop), before + 1);
    assert_eq!(laptop.acls(&q).await, vec![None]);
    assert_eq!(writers(&laptop, &q).await, w.all(&["bob", "carol"]));
    let again = let_in(access, &q, &writer(&w.ns("bob"))).await;
    assert_eq!(again.unwrap(), v);
    assert_eq!(stored(&laptop), before + 1);

    // Sealed: an object of two versions, each under a list of its own.
    let (p, _) = laptop.create("photos", &[]).await;
    let carol = readers(&[w.ns("carol")]);
    access.create_list(&p, carol.clone()).await.unwrap();
    let x1 = laptop.put_sealed(&laptop.head(&p).await, b"draft").await;
    access.change_list(&p, carol).await.unwrap();
    let pv = laptop.head(&p).await;
    let Sealed::Value(value) = access.seal(&pv, x1.root(), b"final").await.unwrap() else {
        panic!("not sealed");
    };
    let x2 = laptop
        .put(&pv, Some(sealed_oid(x1.root())), vec![x1.clone()], value)
        .await
        .unwrap();
    laptop.policy.refresh().await.unwrap();
    let pols = laptop.versions(&pv.object_prefix()).len();
    let lists = list_prefix(&alice, &lid_of(&p));
    let v = let_in(access, &p, &writer(&w.ns("bob"))).await.unwrap();
    assert_eq!(laptop.head(&p).await, v);
    assert_eq!(laptop.versions(&pv.object_prefix()).len(), pols + 1);
    assert_eq!(laptop.versions(&lists).len(), 3);
    assert_eq!(the_list(&laptop, &p).await.1, w.all(&["bob", "carol"]));
    assert_eq!(writers(&laptop, &p).await, w.all(&["bob"]));
    // Bob reads what stands now, and not what stood before.
    let bob = w.device("bob", "laptop").await;
    bob.take(&laptop, &alice).await;
    let opens = async |v: &VersionName| bob.access.open_value(v).await.unwrap();
    let present = Opened::Value(Bytes::from_static(b"final"));
    assert_eq!(opens(&x2).await, present);
    assert!(matches!(opens(&x1).await, Opened::Unproven { .. }));
    let root = bob.objects.reserve_sealed_root().unwrap();
    let sealed = bob.access.seal(&v, root, b"mine").await.unwrap();
    assert!(matches!(sealed, Sealed::Value(_)));

    // Again, as often as anybody likes.
    let before = stored(&laptop);
    for a in [writer(&w.ns("bob")), reader(&w.ns("bob"))] {
        assert_eq!(let_in(access, &p, &a).await.unwrap(), v);
    }
    assert_eq!(stored(&laptop), before);
    // A reader is listed and writes nothing; made a writer later, one version more.
    let v = let_in(access, &p, &reader(&w.ns("dave"))).await.unwrap();
    assert_eq!(
        the_list(&laptop, &p).await.1,
        w.all(&["bob", "carol", "dave"])
    );
    assert_eq!(writers(&laptop, &p).await, w.all(&["bob"]));
    let more = let_in(access, &p, &writer(&w.ns("dave"))).await.unwrap();
    assert_ne!(more, v);
    assert_eq!(writers(&laptop, &p).await, w.all(&["bob", "dave"]));
}

/// A plain version of `d`'s person at a new object, on the lane of `instance`.
async fn note(d: &Dev, pv: &VersionName, instance: u8, i: u8) -> (VersionName, StreamKey, u64) {
    let claim = d
        .objects
        .ledger()
        .claim(d.objects.key_digest(), &pv.pid(), [instance; 16])
        .await
        .unwrap();
    let stream = claim.stream.clone();
    let v = d
        .objects
        .put(ndn_object::Draft {
            oid: Some(oid(d.person(), &format!("{instance}-{i}"))),
            kind: KIND_DATA_MIN,
            parents: Vec::new(),
            policy: Some(pv.clone()),
            claim,
            value: Value::Plain(Bytes::copy_from_slice(&[i])),
            path: None,
        })
        .await
        .unwrap();
    let seq = envelope(&d.wire(v.name())).unwrap().seq;
    (v, stream, seq)
}

#[tokio::test]
async fn ja2_who_was_let_go_comes_back_only_by_the_removals_named() {
    let w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    let tablet = w.device("alice", "tablet").await;
    let bob = w.device("bob", "laptop").await;
    let (alice, b) = (w.ns("alice"), w.ns("bob"));
    let (p, pv) = laptop
        .create_public("photos", std::slice::from_ref(&b))
        .await;
    bob.take(&laptop, &alice).await;
    let mut before = Vec::new();
    for i in 0..3 {
        before.push(note(&bob, &pv, 1, i).await);
    }
    laptop.take(&bob, &b).await;
    let (_, stream, seq) = before[2].clone();
    let upto = |s: &StreamKey, seq: u64| CutBound {
        held_before_ms: None,
        upto: vec![(s.clone(), seq)],
    };
    let access = &laptop.access;
    let bound = upto(&stream, seq);
    access.let_go(&p, &b, bound, &[]).await.unwrap();
    tablet.take(&laptop, &alice).await;
    let rid = |body: &ndn_policy::PolicyBody, i: usize| body.removes[i].rid;
    let head = laptop.head(&p).await;
    let first = rid(&laptop.policy.body(&head).await.unwrap(), 0);
    // While he is out he writes on, on that stream and on a fresh lane.
    let mut out = Vec::new();
    for i in 3..6 {
        out.push(note(&bob, &pv, 1, i).await);
    }
    for i in 0..5 {
        out.push(note(&bob, &pv, 2, i).await);
    }
    laptop.take(&bob, &b).await;
    let nothing = stored(&laptop);
    let by = |readmit: Vec<[u8; 16]>| Admission {
        readmit,
        ..writer(&b)
    };
    for a in [by(vec![]), by(vec![[7; 16]])] {
        assert_reason(access.admit(&p, &a).await, AskOwner, 69);
    }
    assert_eq!(stored(&laptop), nothing);
    let back = let_in(access, &p, &by(vec![first])).await.unwrap();
    let from = async |v: &VersionName| {
        let body = laptop.policy.body(v).await.unwrap();
        let mut of = body.readmits[0].from.clone();
        of.sort_by_key(|f| f.wseq);
        of.iter().map(|f| (f.lane, f.wseq)).collect::<Vec<_>>()
    };
    let lanes = vec![(out[7].1.lane, 6), (stream.lane, 7)];
    assert_eq!(from(&back).await, lanes);
    bob.take(&laptop, &alice).await;
    let mut after = Vec::new();
    for i in 6..10 {
        after.push(note(&bob, &pv, 1, i).await);
        after.push(note(&bob, &pv, 2, i).await);
    }
    laptop.take(&bob, &b).await;
    let count = async |when: &str| {
        for (vs, valid) in [(&before, true), (&out, false), (&after, true)] {
            for (v, _, seq) in vs {
                let got = laptop.policy.judge(v).await == Verdict::Valid;
                assert_eq!(got, valid, "{when}: {seq}");
            }
        }
    };
    count("back").await;

    // The tablet's older head, where the removal stands, comes back.
    let (_, mut body) = tablet.policy.merge_base(&p).await.unwrap();
    body.writers.push(w.ns("dave"));
    let claim = tablet.claim(&p.pid).await;
    tablet.policy.change(&claim, &p, body).await.unwrap();
    laptop.take(&tablet, &alice).await;
    assert_eq!(laptop.policy.policy_heads(&p).await.unwrap().len(), 2);
    assert_reason(access.admit(&p, &by(vec![])).await, AskOwner, 69);
    let merged = let_in(access, &p, &by(vec![first])).await.unwrap();
    assert_eq!(laptop.head(&p).await, merged);
    assert_eq!(from(&merged).await, lanes, "nothing is raised");
    count("merged").await;
    assert_eq!(writers(&laptop, &p).await, w.all(&["bob", "dave"]));

    // Let go once more: a code made before that lifts nothing.
    let (_, s, seq) = after[6].clone();
    access.let_go(&p, &b, upto(&s, seq), &[]).await.unwrap();
    assert_reason(access.admit(&p, &by(vec![first])).await, AskOwner, 69);
    let head = laptop.head(&p).await;
    let body = laptop.policy.body(&head).await.unwrap();
    let both = vec![rid(&body, 0), rid(&body, 1)];
    assert!(both.contains(&first));
    access.admit(&p, &by(both)).await.unwrap();
    assert!(writers(&laptop, &p).await.contains(&b));

    // A sealed one: no list, no packet.
    let (q, _) = laptop.create("notes", &[]).await;
    let two = readers(&w.all(&["bob", "carol"]));
    access.create_list(&q, two).await.unwrap();
    access.let_go(&q, &b, nothing_of(&q), &[]).await.unwrap();
    let nothing = stored(&laptop);
    assert_reason(access.admit(&q, &reader(&b)).await, AskOwner, 69);
    assert_eq!(stored(&laptop), nothing);
    let head = laptop.head(&q).await;
    let rid = laptop.policy.body(&head).await.unwrap().removes[0].rid;
    let a = Admission {
        readmit: vec![rid],
        ..reader(&b)
    };
    access.admit(&q, &a).await.unwrap();
    assert_eq!(the_list(&laptop, &q).await.1, w.all(&["bob", "carol"]));
}

/// A removal that keeps a stream to its very end can be lifted.
#[tokio::test]
async fn ja2_a_cut_that_ends_at_the_last_number_there_is() {
    let w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    let bob = w.ns("bob");
    let (p, _) = laptop.create_public("photos", &[]).await;
    let (_, mut body) = laptop.policy.merge_base(&p).await.unwrap();
    body.removes.push(ndn_policy::Removal {
        person: bob.clone(),
        rid: [7; 16],
        cuts: vec![ndn_policy::Cut {
            stream: StreamKey {
                key_digest: [9; 32],
                pid: p.pid.clone(),
                lane: 0,
            },
            runs: vec![(1, u64::MAX)],
            tips: Vec::new(),
        }],
    });
    let claim = laptop.claim(&p.pid).await;
    laptop.policy.change(&claim, &p, body).await.unwrap();
    let a = Admission {
        readmit: vec![[7; 16]],
        ..writer(&bob)
    };
    let v = let_in(&laptop.access, &p, &a).await.unwrap();
    let body = laptop.policy.body(&v).await.unwrap();
    assert_eq!(body.readmits[0].from[0].wseq, u64::MAX);
}

/// The laptop and the tablet of Alice with `photos`, whose list names `first`.
pub(super) async fn two_devices(w: &World, first: &[&str]) -> (Dev, Dev, PolicyId, Name) {
    let laptop = w.device("alice", "laptop").await;
    let tablet = w.device("alice", "tablet").await;
    let (p, _) = laptop.create("photos", &[]).await;
    let first = readers(&w.all(first));
    let c = laptop.access.create_list(&p, first).await.unwrap();
    tablet.take(&laptop, &w.ns("alice")).await;
    (laptop, tablet, p, c.version.name().clone())
}

/// A list that names nobody and was made from none is where each list of its collection begins:
/// two of them, each made by a device that lacked the other's, take nobody out.
#[tokio::test]
async fn ja3_first_lists_made_apart_are_one() {
    let w = World::new().await;
    let alice = w.ns("alice");
    let laptop = w.device("alice", "laptop").await;
    let tablet = w.device("alice", "tablet").await;
    let (p, _) = laptop.create("photos", &[]).await;
    tablet.take(&laptop, &alice).await;
    for d in [&laptop, &tablet] {
        d.access.create_list(&p, Vec::new()).await.unwrap();
    }
    for who in ["bob", "carol"] {
        let a = writer(&w.ns(who));
        laptop.access.admit(&p, &a).await.unwrap();
    }
    tablet.take(&laptop, &alice).await;
    // Only one let anybody in: they are in.
    tablet.access.mergeable(&p).await.unwrap();
    let r = tablet.access.readers(&p).await.unwrap();
    assert_eq!(names(&r.agreed), w.all(&["bob", "carol"]));
    assert!(r.confirm.is_empty() && r.elsewhere.is_empty());

    // Both did: each named by one.
    let phone = w.device("alice", "phone").await;
    let (q, _) = laptop.create("notes", &[]).await;
    phone.take(&laptop, &alice).await;
    for (d, who) in [(&laptop, "bob"), (&phone, "dave")] {
        d.access.create_list(&q, Vec::new()).await.unwrap();
        d.access.admit(&q, &writer(&w.ns(who))).await.unwrap();
    }
    laptop.take(&phone, &alice).await;
    laptop
        .access
        .admit(&q, &writer(&w.ns("bob")))
        .await
        .unwrap();
    assert_eq!(the_list(&laptop, &q).await.1, w.all(&["bob", "dave"]));
}

#[tokio::test]
async fn ja3_one_step_apart_both_stay_and_who_was_dropped_stays_out() {
    let w = World::new().await;
    let alice = w.ns("alice");
    let (laptop, tablet, p, common) = two_devices(&w, &["carol", "mallory"]).await;
    let (bob, dave) = (w.ns("bob"), w.ns("dave"));
    laptop.access.admit(&p, &writer(&bob)).await.unwrap();
    tablet.access.admit(&p, &writer(&dave)).await.unwrap();
    // Two more of hers hold both, but not the list both were made from, or no key to it.
    let phone = w.device("alice", "phone").await;
    let l = ListName::parse(&common).unwrap();
    for d in [&laptop, &tablet] {
        let held = d.objects.store().held(&alice);
        let names: Vec<Name> = (held.into_iter())
            .filter(|n| !n.has_prefix(&common) && !n.has_prefix(&l.keys_prefix()))
            .collect();
        phone.sync_names(d, &names).await;
    }
    phone.refresh().await;
    let nothing = stored(&phone);
    assert_reason(phone.access.mergeable(&p).await, RetryLater, 67);
    assert_reason(phone.access.admit(&p, &writer(&bob)).await, RetryLater, 67);
    phone.sync(&laptop, &common).await;
    assert_eq!(stored(&phone), nothing + 1, "the list, without a packet");
    assert_reason(phone.access.admit(&p, &writer(&bob)).await, RetryLater, 67);
    assert_eq!(stored(&phone), nothing + 1, "nothing signed");

    laptop.take(&tablet, &alice).await;
    laptop.access.mergeable(&p).await.unwrap();
    laptop.access.admit(&p, &writer(&bob)).await.unwrap();
    let (a, of) = the_list(&laptop, &p).await;
    assert_eq!(of, w.all(&["bob", "carol", "dave", "mallory"]));
    assert_eq!(writers(&laptop, &p).await, w.all(&["bob", "dave"]));
    assert_eq!(packets(&laptop, &a).len(), 5);

    // The tablet lists Dave and drops Mallory in its one step.
    let (laptop, tablet, p, _) = two_devices(&w, &["carol", "mallory"]).await;
    laptop.access.admit(&p, &writer(&bob)).await.unwrap();
    let two = readers(&w.all(&["carol", "dave"]));
    tablet.access.change_list(&p, two).await.unwrap();
    laptop.take(&tablet, &alice).await;
    laptop.access.admit(&p, &writer(&bob)).await.unwrap();
    assert_eq!(
        the_list(&laptop, &p).await.1,
        w.all(&["bob", "carol", "dave"])
    );
}

/// One side has Bob back while the other, where he is still let go, lets Dave in. The merge that
/// lets in somebody else keeps him; one more removal on the other side doesn't.
#[tokio::test]
async fn ja3_who_one_side_has_back_stays() {
    let w = World::new().await;
    let (alice, bob, dave) = (w.ns("alice"), w.ns("bob"), w.ns("dave"));
    for removed_again in [false, true] {
        let (laptop, tablet, p, _) = two_devices(&w, &["bob", "carol"]).await;
        let access = &laptop.access;
        access.let_go(&p, &bob, nothing_of(&p), &[]).await.unwrap();
        tablet.take(&laptop, &alice).await;
        let head = laptop.head(&p).await;
        let rid = laptop.policy.body(&head).await.unwrap().removes[0].rid;
        let back = Admission {
            readmit: vec![rid],
            ..writer(&bob)
        };
        access.admit(&p, &back).await.unwrap();
        if removed_again {
            tablet.access.admit(&p, &back).await.unwrap();
            let none = nothing_of(&p);
            tablet.access.let_go(&p, &bob, none, &[]).await.unwrap();
        } else {
            tablet.access.admit(&p, &writer(&dave)).await.unwrap();
        }
        laptop.take(&tablet, &alice).await;
        let merged = access.admit(&p, &writer(&dave)).await;
        if removed_again {
            // Two steps apart: a person's to settle, and he isn't let in by it.
            assert_reason(merged, RetryLater, 65);
            continue;
        }
        merged.unwrap();
        let (a, of) = the_list(&laptop, &p).await;
        assert_eq!(of, w.all(&["bob", "carol", "dave"]));
        assert_eq!(packets(&laptop, &a).len(), 4);
        assert_eq!(writers(&laptop, &p).await, w.all(&["bob", "dave"]));
    }
}

/// Letting somebody go over two heads leaves out whom only one of them lists, and names each of
/// them for the owner to confirm: also whom one side brought back while the other still carries
/// their removal; but nobody the new version leaves removed.
#[tokio::test]
async fn ja3_letting_go_names_whom_only_one_side_lists() {
    let w = World::new().await;
    let (alice, bob, dave) = (w.ns("alice"), w.ns("bob"), w.ns("dave"));
    let (laptop, tablet, p, _) = two_devices(&w, &["bob", "carol", "mallory"]).await;
    let access = &laptop.access;
    let none = || nothing_of(&p);
    access.let_go(&p, &bob, none(), &[]).await.unwrap();
    tablet.take(&laptop, &alice).await;
    let head = laptop.head(&p).await;
    let rid = laptop.policy.body(&head).await.unwrap().removes[0].rid;
    let back = Admission {
        readmit: vec![rid],
        ..writer(&bob)
    };
    access.admit(&p, &back).await.unwrap();
    tablet.access.admit(&p, &writer(&dave)).await.unwrap();
    let mallory = w.ns("mallory");
    let gone = tablet.access.let_go(&p, &mallory, none(), &[]).await;
    gone.unwrap();
    laptop.take(&tablet, &alice).await;
    let crate::LetGo::Listed(c) = access
        .let_go(&p, &w.ns("carol"), none(), &[])
        .await
        .unwrap()
    else {
        panic!("the collection has a list")
    };
    let told: Vec<&Name> = c.pending.iter().map(|(x, _)| x).collect();
    assert_eq!(told, [&bob, &dave]);
    for (_, why) in &c.pending {
        assert_eq!((why.reason.next(), why.reason.n()), (AskOwner, 67));
    }
    assert_eq!(the_list(&laptop, &p).await.1, Vec::<Name>::new());
    assert_eq!(writers(&laptop, &p).await, w.all(&["bob", "dave"]));
    // Confirmed, he reads again.
    let both = readers(&[bob.clone(), dave]);
    access.change_list(&p, both).await.unwrap();
    assert_eq!(the_list(&laptop, &p).await.1, w.all(&["bob", "dave"]));
}

/// The common list names nobody, and what lies below it does: whom one side added again and
/// whom the other dropped look alike, so a person settles it.
#[tokio::test]
async fn ja3_from_an_emptied_list_nobody_is_lost_unasked() {
    let w = World::new().await;
    let alice = w.ns("alice");
    let (carol, dave) = (writer(&w.ns("carol")), writer(&w.ns("dave")));
    let (laptop, tablet, p, _) = two_devices(&w, &["carol"]).await;
    laptop.access.change_list(&p, Vec::new()).await.unwrap();
    tablet.take(&laptop, &alice).await;
    laptop.access.admit(&p, &carol).await.unwrap();
    tablet.access.admit(&p, &dave).await.unwrap();
    laptop.take(&tablet, &alice).await;
    let nothing = stored(&laptop);
    assert_reason(laptop.access.admit(&p, &dave).await, RetryLater, 65);
    assert_eq!(stored(&laptop), nothing);
    // One made with nobody in it is where both began: it stands for no other.
    let (laptop, tablet, p, _) = two_devices(&w, &[]).await;
    laptop.access.admit(&p, &carol).await.unwrap();
    tablet.access.admit(&p, &dave).await.unwrap();
    laptop.take(&tablet, &alice).await;
    laptop.access.admit(&p, &dave).await.unwrap();
    assert_eq!(the_list(&laptop, &p).await.1, w.all(&["carol", "dave"]));
}

#[tokio::test]
async fn ja4_a_removal_beside_a_head_that_lists_them_stands() {
    let w = World::new().await;
    let alice = w.ns("alice");
    let (laptop, tablet, p, _) = two_devices(&w, &["bob", "carol"]).await;
    let (bob, dave) = (w.ns("bob"), w.ns("dave"));
    let none = nothing_of(&p);
    tablet.access.let_go(&p, &bob, none, &[]).await.unwrap();
    laptop.access.admit(&p, &writer(&bob)).await.unwrap();
    laptop.take(&tablet, &alice).await;
    let nothing = stored(&laptop);
    let r = laptop.access.admit(&p, &writer(&bob)).await;
    assert_reason(r, AskOwner, 69);
    assert_eq!(stored(&laptop), nothing);
    laptop.access.admit(&p, &writer(&dave)).await.unwrap();
    assert_eq!(the_list(&laptop, &p).await.1, w.all(&["carol", "dave"]));
    assert_eq!(writers(&laptop, &p).await, w.all(&["dave"]));
    let m = laptop.policy.members(&p).await.unwrap();
    assert_eq!(m.removed, vec![bob]);
}

#[tokio::test]
async fn ja5_what_stops_it_stops_it_before_anything_is_signed() {
    let mut w = World::new().await;
    let alice = w.ns("alice");
    let (laptop, tablet, p, _) = two_devices(&w, &["carol"]).await;
    let (bob, dave) = (w.ns("bob"), w.ns("dave"));
    // Bob's key does not resolve here.
    let nothing = stored(&laptop);
    laptop.spec.stops.hide(Some(bob.clone()));
    let r = laptop.access.admit(&p, &writer(&bob)).await;
    assert_reason(r, RetryLater, 67);
    assert_eq!(stored(&laptop), nothing);
    laptop.spec.stops.hide(None);
    // More writers than a policy holds: known before the list is made.
    let (q, _) = laptop.create("full", &[]).await;
    let (_, mut full) = laptop.policy.merge_base(&q).await.unwrap();
    full.writers = sorted((0..1_024).map(|i| n(&format!("/w{i:04}"))));
    let list = readers(&[w.ns("carol")]);
    let c = laptop.access.create_list(&q, list).await.unwrap();
    full.acl = Some(c.version.name().clone());
    let claim = laptop.claim(&q.pid).await;
    laptop.policy.change(&claim, &q, full).await.unwrap();
    let before = stored(&laptop);
    let r = laptop.access.admit(&q, &writer(&bob)).await;
    assert_reason(r, FixRequest, 36);
    assert_eq!(stored(&laptop), before);
    // A device that has not fetched the owner's context since the versions came.
    let phone = w.device("alice", "phone").await;
    phone.sync(&laptop, &alice).await;
    let before = stored(&phone);
    let r = phone.access.admit(&p, &writer(&bob)).await;
    assert_reason(r, RetryLater, 68);
    // Of two heads the one that lets Bob go may not be merged yet: he can't be let back by a
    // version that says nothing of it.
    phone.refresh().await;
    let v = tablet.access.let_go(&p, &bob, nothing_of(&p), &[]).await;
    let body = tablet.policy.body(v.unwrap().policy()).await.unwrap();
    phone.sync(&tablet, &alice).await;
    let taken = stored(&phone);
    let a = Admission {
        readmit: vec![body.removes[0].rid],
        ..writer(&bob)
    };
    assert_reason(phone.access.admit(&p, &a).await, RetryLater, 68);
    assert_eq!(stored(&phone), taken);
    assert!(taken > before);
    phone.refresh().await;
    phone.access.admit(&p, &a).await.unwrap();
    assert_eq!(the_list(&phone, &p).await.1, w.all(&["bob", "carol"]));
    // On hold.
    let pv = laptop.head(&p).await;
    let absent = pv
        .object_prefix()
        .append_component(ndn_packet::NameComponent::new(
            162,
            Bytes::from_static(&[9; 32]),
        ))
        .append_implicit_digest([9; 32]);
    let ctx = w.revoke_device("alice", "phone", &[absent], |_| {});
    laptop.adopt(&ctx);
    let before = stored(&laptop);
    let r = laptop.access.admit(&p, &writer(&dave)).await;
    assert_reason(r, RetryLater, 70);
    assert_eq!(stored(&laptop), before);
}

#[tokio::test]
async fn ja6_a_reader_of_a_plain_collection_and_somebody_else_s() {
    let w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    let (p, _) = laptop.create_public("notes", &[w.ns("bob")]).await;
    let nothing = stored(&laptop);
    for who in ["carol", "bob"] {
        let r = laptop.access.admit(&p, &reader(&w.ns(who))).await;
        assert_reason(r, FixRequest, 66);
    }
    let bob = w.device("bob", "laptop").await;
    bob.take(&laptop, &w.ns("alice")).await;
    let r = bob.access.admit(&p, &writer(&w.ns("carol"))).await;
    assert_reason(r, AskOwner, 65);
    assert_eq!(stored(&laptop), nothing);
}

#[tokio::test]
async fn ja7_a_deeper_split_is_a_person_s_to_settle() {
    let w = World::with(&["erin".into()], 0).await;
    let alice = w.ns("alice");
    let (laptop, tablet, p, _) = two_devices(&w, &["erin"]).await;
    for who in ["bob", "carol", "dave"] {
        let a = writer(&w.ns(who));
        laptop.access.admit(&p, &a).await.unwrap();
    }
    let mallory = writer(&w.ns("mallory"));
    tablet.access.admit(&p, &mallory).await.unwrap();
    laptop.take(&tablet, &alice).await;
    let nothing = stored(&laptop);
    for who in ["bob", "mallory"] {
        let r = laptop.access.admit(&p, &writer(&w.ns(who))).await;
        assert_reason(r, RetryLater, 65);
    }
    assert_eq!(stored(&laptop), nothing);
    let r = laptop.access.readers(&p).await.unwrap();
    assert_eq!(names(&r.agreed), w.all(&["erin"]));
    assert_eq!(names(&r.confirm), w.all(&["dave", "mallory"]));
    assert_eq!(names(&r.elsewhere), w.all(&["bob", "carol"]));
    let all = [r.agreed, r.confirm, r.elsewhere].concat();
    laptop.access.change_list(&p, all).await.unwrap();
    let before = stored(&laptop);
    laptop.access.admit(&p, &mallory).await.unwrap();
    assert_eq!(stored(&laptop), before, "everyone is in");
    let everyone = ["bob", "carol", "dave", "erin", "mallory"];
    assert_eq!(the_list(&laptop, &p).await.1, w.all(&everyone));
    let writing = ["bob", "carol", "dave", "mallory"];
    assert_eq!(writers(&laptop, &p).await, w.all(&writing));
}

#[tokio::test]
async fn ja8_a_changed_key_makes_one_list_more_and_a_head_out_of_reach_none() {
    let mut w = World::new().await;
    let alice = w.ns("alice");
    let (laptop, tablet, p, _) = two_devices(&w, &["carol"]).await;
    let bob = w.ns("bob");
    let v1 = let_in(&laptop.access, &p, &writer(&bob)).await.unwrap();
    tablet.take(&laptop, &alice).await;
    let new = w.new_enc("bob").await;
    let ctx = w.publish("bob", |b| b.listed = 1);
    laptop.adopt(&ctx);
    let cert = w.p("bob").certs.last().unwrap().clone();
    laptop.insert(&[cert]);
    let v2 = let_in(&laptop.access, &p, &writer(&bob)).await.unwrap();
    assert_ne!(v1, v2);
    let (a, _) = the_list(&laptop, &p).await;
    let rl = reader_list(&laptop, &a).await;
    let tag = reader_tag_for(rl.t.expose(), &new.public()).unwrap();
    let l = ListName::parse(&a).unwrap();
    assert_eq!(laptop.versions(&l.key_prefix(&tag)).len(), 1);
    let before = stored(&laptop);
    let again = let_in(&laptop.access, &p, &writer(&bob)).await;
    assert_eq!(again.unwrap(), v2);
    assert_eq!(stored(&laptop), before);
    // The tablet's head drops him, and may not be merged yet: signing again wouldn't change it.
    let one = readers(&[w.ns("carol")]);
    tablet.access.change_list(&p, one).await.unwrap();
    laptop.sync(&tablet, &alice).await;
    assert_eq!(laptop.policy.policy_heads(&p).await.unwrap().len(), 2);
    let before = stored(&laptop);
    for _ in 0..3 {
        let again = let_in(&laptop.access, &p, &writer(&bob)).await;
        assert_eq!(again.unwrap(), v2);
    }
    assert_eq!(stored(&laptop), before);
}

/// Whom a new list leaves without a key is told; and one made of two gives those each side
/// added what was sealed on the other.
#[tokio::test]
async fn admit_tells_who_has_no_key_and_gives_both_sides_both() {
    let w = World::new().await;
    let alice = w.ns("alice");
    let (laptop, tablet, p, _) = two_devices(&w, &["carol"]).await;
    let (bob, carol, dave) = (w.ns("bob"), w.ns("carol"), w.ns("dave"));
    laptop.access.admit(&p, &writer(&bob)).await.unwrap();
    let left = laptop.put_sealed(&laptop.head(&p).await, b"left").await;
    tablet.access.admit(&p, &writer(&dave)).await.unwrap();
    let right = tablet.put_sealed(&tablet.head(&p).await, b"right").await;
    laptop.take(&tablet, &alice).await;
    let_in(&laptop.access, &p, &writer(&bob)).await.unwrap();
    for (who, dev, v) in [("bob", "laptop", &right), ("dave", "d", &left)] {
        let d = w.device(who, dev).await;
        d.take(&laptop, &alice).await;
        let got = d.access.open_value(v).await.unwrap();
        assert!(matches!(got, Opened::Value(_)), "{who}: {got:?}");
    }

    // Carol's key can't be found while Mallory comes in.
    laptop.spec.stops.hide(Some(carol.clone()));
    let mallory = writer(&w.ns("mallory"));
    let got = laptop.access.admit(&p, &mallory).await.unwrap();
    laptop.spec.stops.hide(None);
    let who: Vec<&Name> = got.pending.iter().map(|(x, _)| x).collect();
    assert_eq!(who, vec![&carol]);
    assert_eq!(laptop.head(&p).await, got.policy);
}

#[tokio::test]
async fn ja10_mergeable_says_what_admit_would_and_to_whom() {
    let w = World::new().await;
    let alice = w.ns("alice");
    let (laptop, tablet, p, _) = two_devices(&w, &["carol"]).await;
    let (bob, dave) = (w.ns("bob"), w.ns("dave"));
    let (q, _) = laptop.create_public("notes", &[]).await;
    for x in [&p, &q] {
        laptop.access.mergeable(x).await.unwrap();
    }
    laptop.access.admit(&p, &writer(&bob)).await.unwrap();
    tablet.access.admit(&p, &writer(&dave)).await.unwrap();
    laptop.take(&tablet, &alice).await;
    laptop.access.mergeable(&p).await.unwrap();
    laptop.access.admit(&p, &writer(&bob)).await.unwrap();
    // Two steps on one side.
    let again = readers(&w.all(&["bob", "carol"]));
    laptop.access.change_list(&p, again).await.unwrap();
    let one = readers(&w.all(&["carol", "dave"]));
    tablet.access.change_list(&p, one).await.unwrap();
    laptop.take(&tablet, &alice).await;
    let hers = laptop.access.mergeable(&p).await.unwrap_err();
    let pv = laptop.head_of(&p).await;
    let root = laptop.objects.reserve_sealed_root().unwrap();
    let sealing = laptop.access.seal(&pv, root, b"x").await.unwrap_err();
    for e in [&hers, &sealing] {
        assert!(e.why.contains("your devices changed the list"), "{}", e.why);
        assert!(e.why.contains("change_list"), "{}", e.why);
        assert!(!e.why.contains("wait"), "{}", e.why);
    }
    assert_reason::<()>(Err(hers), RetryLater, 65);
    assert_reason::<()>(Err(sealing), RetryLater, 65);
    let guest = w.device("carol", "d").await;
    guest.take(&laptop, &alice).await;
    let root = guest.objects.reserve_sealed_root().unwrap();
    let theirs = guest.access.seal(&pv, root, b"x").await.unwrap_err();
    assert!(
        theirs.why.contains("wait for their merge"),
        "{}",
        theirs.why
    );
    assert_reason::<()>(Err(theirs), RetryLater, 65);

    // One head names a list, the other none.
    let (q, _) = laptop.create("half", &[]).await;
    tablet.take(&laptop, &alice).await;
    let one = readers(&[w.ns("carol")]);
    laptop.access.create_list(&q, one).await.unwrap();
    let (_, mut body) = tablet.policy.merge_base(&q).await.unwrap();
    body.writers.push(dave);
    let claim = tablet.claim(&q.pid).await;
    tablet.policy.change(&claim, &q, body).await.unwrap();
    laptop.take(&tablet, &alice).await;
    assert_reason(laptop.access.mergeable(&q).await, RetryLater, 65);
    let r = laptop.access.admit(&q, &writer(&bob)).await;
    assert_reason(r, RetryLater, 65);
}

/// Run `a` up to its `k`-th stop, then `b` as far as it comes alone, then both to their ends.
/// Whether `a` was through before `b` began.
pub(super) async fn stopped_at<A, B>(
    k: usize,
    a: impl Future<Output = A>,
    b: impl Future<Output = B>,
) -> (A, B, bool) {
    let (mut a, mut b) = (pin!(a), pin!(b));
    let run = poll_fn(|cx| {
        let (mut x, mut y) = (None, None);
        for _ in 0..k {
            if let Poll::Ready(r) = a.as_mut().poll(cx) {
                x = Some(r);
                break;
            }
        }
        let first = x.is_some();
        for _ in 0..1_000 {
            if let Poll::Ready(r) = b.as_mut().poll(cx) {
                y = Some(r);
                break;
            }
        }
        for _ in 0..10_000 {
            if x.is_none()
                && let Poll::Ready(r) = a.as_mut().poll(cx)
            {
                x = Some(r);
            }
            if y.is_none()
                && let Poll::Ready(r) = b.as_mut().poll(cx)
            {
                y = Some(r);
            }
            if x.is_some() && y.is_some() {
                break;
            }
        }
        Poll::Ready((x.expect("a ends"), y.expect("b ends"), first))
    });
    tokio::task::unconstrained(run).await
}

/// Nothing `d` signed for `p` after `removal`, the version that lets `gone` go, gives them a
/// key: no list names them and no key packet is theirs; nor does a list a head names.
async fn no_key_after(d: &Dev, w: &World, p: &PolicyId, gone: &str, removal: &VersionName) {
    let person = w.ns(gone);
    let public = w.p(gone).enc_now().public();
    let seq = |n: &Name| envelope(&d.wire(n)).unwrap().seq;
    let from = seq(removal.name());
    let lid = lid_of(p);
    let lists = d.versions(&list_prefix(&p.owner, &lid));
    let named = d.acls(p).await;
    for a in &lists {
        let rl = reader_list(d, a).await;
        let names_them = rl.readers.iter().any(|e| e.person == person);
        let current = named.contains(&Some(a.clone()));
        assert!(
            !names_them || (seq(a) < from && !current),
            "{a} lists {person}"
        );
        let l = ListName::parse(a).unwrap();
        let tag = reader_tag_for(rl.t.expose(), &public).unwrap();
        for k in d.versions(&l.key_prefix(&tag)) {
            assert!(seq(&k) < from, "{k} gives {person} a key");
        }
    }
    assert!(!d.versions(&key_list_prefix(&p.owner, &lid)).is_empty());
    assert!(d.policy.removed(p).await.unwrap().contains(&person));
}

#[derive(Clone, Copy, Debug)]
enum Other {
    Change,
    Wrap,
    Admit,
}

#[tokio::test]
async fn ja9_whoever_is_let_go_gets_no_key_from_a_call_under_way() {
    let w = World::new().await;
    let laptop = w.device("alice", "laptop").await;
    let stops = &laptop.spec.stops;
    let (bob, carol) = (w.ns("bob"), w.ns("carol"));
    laptop.fetched_fresh(&bob);
    laptop.fetched_fresh(&carol);
    for other in [Other::Change, Other::Wrap, Other::Admit] {
        for let_go_first in [false, true] {
            for k in 0.. {
                let (p, _) = laptop
                    .create(&format!("{other:?}{let_go_first}{k}"), &[])
                    .await;
                // Carol's packet is still to be wrapped.
                stops.hide(Some(carol.clone()));
                let mut two = readers(&[bob.clone(), carol.clone()]);
                if matches!(other, Other::Admit) {
                    two.remove(0);
                }
                laptop.access.create_list(&p, two.clone()).await.unwrap();
                stops.hide(None);
                stops.set(true);
                let gone = laptop.access.let_go(&p, &carol, nothing_of(&p), &[]);
                let call = async {
                    let _ = match other {
                        Other::Change => laptop.access.change_list(&p, two).await,
                        Other::Wrap => laptop.access.wrap_pending(&p).await,
                        Other::Admit => {
                            laptop.access.admit(&p, &writer(&bob)).await.unwrap();
                            return;
                        }
                    };
                };
                let (gone, through) = if let_go_first {
                    let (g, (), through) = stopped_at(k, gone, call).await;
                    (g, through)
                } else {
                    let ((), g, through) = stopped_at(k, call, gone).await;
                    (g, through)
                };
                stops.set(false);
                let gone = gone.unwrap();
                no_key_after(&laptop, &w, &p, "carol", gone.policy()).await;
                assert_eq!(
                    the_list(&laptop, &p).await.1,
                    vec![bob.clone()],
                    "{other:?}"
                );
                let writing = writers(&laptop, &p).await.contains(&bob);
                assert_eq!(writing, matches!(other, Other::Admit));
                if through {
                    assert!(k > 5, "{other:?} stopped only {k} times");
                    break;
                }
            }
        }
    }
}

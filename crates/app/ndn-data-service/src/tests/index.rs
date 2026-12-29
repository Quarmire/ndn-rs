//! A person's collections appear on all their devices.

use std::collections::BTreeSet;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use ndn_join::Offer;
use ndn_object::ObjectRoot;
use ndn_packet::Name;
use ndn_policy::PolicyId;
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_security::{FOLLOWED_GROUPS_MAX, RevocationCut};
use sha2::{Digest, Sha256};

use super::heads;
use super::revoke::{at, put};
use super::world::{Dev, World, clock, hours_pass, until};
use crate::Sharing;
use crate::apps::Caller;

const EVERYBODY: &[&str] = &["alice", "bob"];

fn index_of(d: &Dev) -> PolicyId {
    d.service.parts().index().unwrap()
}

/// The collections of `d` whose changes come.
fn has(d: &Dev) -> BTreeSet<PolicyId> {
    let all = d.service.collections().into_iter();
    all.filter(|c| c.waiting.is_none()).map(|c| c.id).collect()
}

fn path_of(p: &PolicyId) -> Name {
    let digest = Sha256::digest(p.prefix().encode_to_tlv());
    let hex: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
    Name::root().append(hex)
}

/// Write `value` at `path` of the list, as only a device of alice's can.
async fn writes(d: &Dev, path: &Name, value: Bytes) {
    let index = index_of(d);
    until(60, async || {
        let mut id = [0; 16];
        getrandom::getrandom(&mut id).unwrap();
        let parts = d.service.parts();
        let who = &Caller::Service;
        let done = parts.put(who, &index, path, &value, &id, false).await;
        done.is_ok()
    })
    .await;
}

/// Whether `p` is entered in the list as `d` has it.
async fn lists(d: &Dev, p: &PolicyId) -> bool {
    let kept = d.service.read(&index_of(d), &path_of(p)).await;
    let value = kept.ok().flatten().and_then(|k| k.value);
    value.is_some_and(|v| v == p.prefix().encode_to_tlv())
}

/// sx1: what the tablet made reaches the phone and the root device, whose service never ran
/// before, with what is in it; no program is shown the list itself.
#[tokio::test(start_paused = true)]
async fn sx1_a_collection_appears_on_every_device() {
    let w = World::new().await;
    let tablet = w.device("alice", "member/tablet", EVERYBODY).await;
    let phone = w.device("alice", "member/phone", EVERYBODY).await;
    let mine = tablet.service.create([1; 16], Sharing::Private).await;
    let ours = tablet.service.create([2; 16], Sharing::Shared).await;
    let all: BTreeSet<PolicyId> = [mine.unwrap(), ours.unwrap()].into();
    for p in &all {
        put(&tablet, p, "/a", "x").await.unwrap();
    }
    let laptop = w.device("alice", "admin/laptop", EVERYBODY).await;
    for d in [&phone, &laptop] {
        until(120, async || has(d) == all).await;
        for p in &all {
            until(120, async || at(d, p, "/a").await.is_some()).await;
        }
        let kept = d.service.parts().collections_of(&Caller::Person);
        assert_eq!(BTreeSet::from_iter(kept), all);
    }
    // And after a restart, with nobody else on.
    let kept = laptop.killed().await;
    tablet.killed().await;
    phone.killed().await;
    let laptop = kept.open().await.unwrap();
    assert_eq!(has(&laptop), all);
}

/// sx2: two and three lists that were made apart are one in the end, and every device has it all.
#[tokio::test(start_paused = true)]
async fn sx2_lists_made_apart_become_one() {
    let w = World::new().await;
    let places = ["admin/laptop", "member/phone", "member/tablet"];
    let (mut kept, mut all) = (Vec::new(), BTreeSet::new());
    for (i, place) in (1..).zip(places) {
        let d = w.device("alice", place, EVERYBODY).await;
        let p = d.service.create([i; 16], Sharing::Shared).await.unwrap();
        until(60, async || lists(&d, &p).await).await;
        all.insert(p);
        kept.push(d.killed().await);
    }
    let [a, b, c] = &kept[..] else { panic!() };
    let (a, b) = (a.open().await.unwrap(), b.open().await.unwrap());
    let two = |d: &Dev| has(d).len() == 2;
    until(900, async || two(&a) && two(&b)).await;
    let c = c.open().await.unwrap();
    for d in [&a, &b, &c] {
        until(1_800, async || {
            has(d) == all && d.lists(&index_of(d)).await.len() == 1
        })
        .await;
    }
    assert!(a.service.splits().borrow().is_empty());
}

/// sx3: also one that somebody else let this person into, by a code typed on the phone.
#[tokio::test(start_paused = true)]
async fn sx3_a_joined_collection_appears_too() {
    let w = World::new().await;
    let _online = (w.publishes("alice").await, w.publishes("bob").await);
    let alice = w.device("alice", "admin/laptop", EVERYBODY).await;
    let phone = w.device("bob", "member/phone", EVERYBODY).await;
    let tablet = w.device("bob", "member/tablet", &["bob"]).await;
    let p = alice.service.create([1; 16], Sharing::Shared).await;
    let p = p.unwrap();
    put(&alice, &p, "/a", "alice's").await.unwrap();
    let code = alice.service.invite(&p, Offer::default()).await.unwrap();
    phone.service.join(&code.text).await.unwrap();
    until(120, async || has(&tablet).contains(&p)).await;
    until(120, async || at(&tablet, &p, "/a").await.is_some()).await;
    until(120, async || put(&tablet, &p, "/b", "bob's").await.is_ok()).await;
    until(120, async || at(&alice, &p, "/b").await.is_some()).await;
    // What this person was never let into isn't entered, whatever was asked for.
    let other = alice.service.create([2; 16], Sharing::Public).await;
    let other = other.unwrap();
    phone
        .service
        .follow(&other, &[], &alice.device())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert!(!lists(&phone, &other).await && !has(&tablet).contains(&other));
}

/// sx4: a guest device, and a relay, are told of nothing.
#[tokio::test(start_paused = true)]
async fn sx4_a_guest_device_is_told_of_nothing() {
    let w = World::new().await;
    let laptop = w.device("alice", "admin/laptop", EVERYBODY).await;
    let p = laptop.service.create([1; 16], Sharing::Private).await;
    let p = p.unwrap();
    until(60, async || lists(&laptop, &p).await).await;
    for place in ["guest/tv", "node/hub"] {
        let d = w.device("alice", place, EVERYBODY).await;
        tokio::time::sleep(Duration::from_secs(120)).await;
        assert!(d.service.collections().is_empty());
        assert!(d.service.parts().kept().is_empty() && d.service.parts().index().is_none());
        assert!(d.kept.agent().carried.lock().0.is_empty());
    }
}

/// X5: a device that hasn't got the person's key makes no list, and one once it has.
#[tokio::test(start_paused = true)]
async fn sx4_without_the_key_no_list_is_made() {
    let w = World::new().await;
    let d = w.device("alice", "member/phone", EVERYBODY).await;
    let p = d.service.create([1; 16], Sharing::Public).await.unwrap();
    d.kept.agent().locked.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(120)).await;
    let made = || d.service.parts().policy.policies().contains(&index_of(&d));
    assert!(!made());
    d.kept.agent().locked.store(false, Ordering::SeqCst);
    until(600, async || made() && lists(&d, &p).await).await;
}

/// sx5, sx6: a stolen tablet writes something else where a collection is entered, removes another
/// entry, and enters one of its own at a wrong place. What was entered is entered again by who
/// knows it, a new device finds it, and what lies at a wrong place is followed by nobody.
#[tokio::test(start_paused = true)]
async fn sx5_sx6_what_is_wrong_or_removed_is_entered_again() {
    let w = World::new().await;
    let laptop = w.device("alice", "admin/laptop", EVERYBODY).await;
    let tablet = w.device("alice", "member/tablet", EVERYBODY).await;
    let mut all = Vec::new();
    for i in 1..=2 {
        let p = laptop.service.create([i; 16], Sharing::Private).await;
        all.push(p.unwrap());
    }
    for d in [&laptop, &tablet] {
        for p in &all {
            until(120, async || lists(d, p).await).await;
        }
    }
    let stranger = PolicyId {
        owner: w.ns("bob"),
        pid: Name::root().append([9; 16]),
    };
    let its = stranger.prefix().encode_to_tlv();
    let wrong = |d: &Dev| {
        let kept = d.service.parts().kept();
        kept.contains(&stranger)
    };
    // The honest devices are off meanwhile.
    let laptop = laptop.killed().await;
    writes(&tablet, &path_of(&all[0]), its.clone()).await;
    writes(&tablet, &path_of(&all[1]), Bytes::new()).await;
    writes(&tablet, &"/elsewhere".parse().unwrap(), its).await;
    assert!(!wrong(&tablet));

    let laptop = laptop.open().await.unwrap();
    for d in [&laptop, &tablet] {
        for p in &all {
            until(600, async || lists(d, p).await).await;
        }
        assert!(!wrong(d));
    }
    tablet.killed().await;
    let phone = w.device("alice", "member/phone", EVERYBODY).await;
    let all: BTreeSet<PolicyId> = all.into_iter().collect();
    until(120, async || has(&phone) == all).await;
}

/// A device that takes an entry away again and again makes another sign ever more rarely.
#[tokio::test(start_paused = true)]
async fn sx6_an_entry_is_written_again_ever_more_rarely() {
    let w = World::new().await;
    let laptop = w.device("alice", "admin/laptop", EVERYBODY).await;
    let tablet = w.device("alice", "member/tablet", EVERYBODY).await;
    let p = laptop.service.create([1; 16], Sharing::Private).await;
    let p = p.unwrap();
    for d in [&laptop, &tablet] {
        until(120, async || lists(d, &p).await).await;
    }
    let index = index_of(&laptop);
    let signed = || {
        let me = laptop.service.parts();
        let own = me.objects.key_digest();
        let all = me.policy.versions(&index, None).into_iter();
        all.filter(|(v, s)| s.key_digest == own && v.keyword() == b"obj")
            .count()
    };
    // The tablet itself says no more of it.
    let before = signed();
    tokio::time::sleep(Duration::from_secs(60)).await;
    let begun = tokio::time::Instant::now();
    while begun.elapsed() < Duration::from_secs(1_800) {
        writes(&tablet, &path_of(&p), Bytes::new()).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    // After 0, 1, 3, 7 and 15 minutes.
    let times = signed() - before;
    assert!((2..=6).contains(&times), "{times}");
}

/// What the agent didn't carry when it was found is followed at a later round.
#[tokio::test(start_paused = true)]
async fn sx1_what_is_not_carried_yet_is_followed_later() {
    let w = World::new().await;
    let tablet = w.device("alice", "member/tablet", EVERYBODY).await;
    let phone = w.device("alice", "member/phone", EVERYBODY).await;
    let refused = Refused {
        reason: Reason::new(NextStep::RetryLater, 9),
        why: "not now".into(),
        retry_after_ms: None,
    };
    *phone.kept.agent().no_carry.lock() = Some(refused);
    let p = tablet.service.create([1; 16], Sharing::Private).await;
    let p = p.unwrap();
    let waits = |c: &crate::Collection| c.id == p && c.waiting.is_some();
    until(60, async || phone.service.collections().iter().any(waits)).await;
    *phone.kept.agent().no_carry.lock() = None;
    until(700, async || has(&phone).contains(&p)).await;
}

/// However many names a stolen tablet enters, only so many are followed or wait for it, and they
/// give way to what the person makes and joins on the laptop. Once the tablet is removed they are
/// gone, and what the phone makes appears on the laptop.
#[tokio::test(start_paused = true)]
async fn sx5_so_many_names_are_taken_and_no_more() {
    let mut w = World::new().await;
    let alice = w.people.get_mut("alice").unwrap();
    let laptop = alice.ns.clone().append("admin").append("laptop");
    alice.rooted = Some(laptop.append("KEY").append("1"));
    alice.publish();
    let laptop = w.device("alice", "admin/laptop", EVERYBODY).await;
    let tablet = w.device("alice", "member/tablet", EVERYBODY).await;
    let p = laptop.service.create([1; 16], Sharing::Private).await;
    let p = p.unwrap();
    for d in [&laptop, &tablet] {
        until(120, async || lists(d, &p).await).await;
    }
    hours_pass(1);
    let mut cut = RevocationCut::new(tablet.service.parts().me.key.clone());
    cut.set_lost_at(clock());
    hours_pass(1);
    for i in 0..2 * FOLLOWED_GROUPS_MAX + 10 {
        let other = PolicyId {
            owner: w.ns("carol"),
            pid: Name::root().append((i as u128).to_be_bytes()),
        };
        let value = other.prefix().encode_to_tlv();
        writes(&tablet, &path_of(&other), value).await;
    }
    let full = || {
        laptop.service.parts().kept().len() == 2 * FOLLOWED_GROUPS_MAX
            && has(&laptop).len() == FOLLOWED_GROUPS_MAX - 1
    };
    until(600, async || full()).await;
    assert!(has(&laptop).contains(&p));

    let made = laptop.service.create([2; 16], Sharing::Private).await;
    let made = made.unwrap();
    let bob = w.device("bob", "member/phone", EVERYBODY).await;
    let theirs = bob.service.create([3; 16], Sharing::Public).await.unwrap();
    let code = bob.service.invite(&theirs, Offer::default()).await.unwrap();
    laptop.service.join(&code.text).await.unwrap();
    let mine: BTreeSet<PolicyId> = [p, made, theirs].into();
    assert!(mine.is_subset(&has(&laptop)));
    assert!(has(&laptop).len() < FOLLOWED_GROUPS_MAX);

    tablet.killed().await;
    let person = w.people.get_mut("alice").unwrap();
    person.cuts.push(cut);
    person.publish();
    let now = w.contexts(EVERYBODY);
    laptop.kept.agent().contexts.send_replace(now);
    until(1_800, async || {
        BTreeSet::from_iter(laptop.service.collections().into_iter().map(|c| c.id)) == mine
    })
    .await;
    let groups = laptop.kept.agent().carried.lock().0.len();
    assert_eq!(groups, mine.len() + 1);
    let phone = w.device("alice", "member/phone", EVERYBODY).await;
    let new = phone.service.create([4; 16], Sharing::Private).await;
    let new = new.unwrap();
    until(600, async || has(&laptop).contains(&new)).await;
}

/// The list is for the person alone: a stolen device that lets somebody read it, and write in it,
/// is put right before anything more is entered; what they entered counts nowhere, and nobody is
/// asked who should be in.
#[tokio::test(start_paused = true)]
async fn nobody_else_reads_the_list() {
    let w = World::new().await;
    let laptop = w.device("alice", "admin/laptop", EVERYBODY).await;
    let tablet = w.device("alice", "member/tablet", EVERYBODY).await;
    let p = laptop.service.create([1; 16], Sharing::Private).await;
    let p = p.unwrap();
    for d in [&laptop, &tablet] {
        until(120, async || lists(d, &p).await).await;
        let parts = d.service.parts();
        parts.refresh(&w.ns("alice")).await.unwrap();
    }
    let index = index_of(&laptop);
    let _online = w.publishes("bob").await;
    let bob = w.ns("bob");
    tablet.service.parts().refresh(&bob).await.unwrap();
    // Its own service would put that right at once.
    tablet.kept.agent().offline.store(true, Ordering::SeqCst);
    tablet
        .list(&index, std::slice::from_ref(&bob))
        .await
        .unwrap();
    tablet.let_write(&index, &bob).await.unwrap();
    let theirs = heads(&tablet, &index).await;
    let his = w.device("bob", "member/phone", EVERYBODY).await;
    let from = tablet.device();
    his.service.follow(&index, &theirs, &from).await.unwrap();
    for d in [&his, &laptop] {
        until(120, async || heads(d, &index).await == theirs).await;
    }
    let named = async || {
        let readers = laptop.service.parts().access.readers(&index).await;
        readers.is_ok_and(|r| r.agreed.iter().any(|r| r.person == bob))
    };
    assert!(named().await);
    let stranger = PolicyId {
        owner: w.ns("carol"),
        pid: Name::root().append([9; 16]),
    };
    let may = async || his.service.parts().access.agreed(&index).await.is_ok();
    until(120, may).await;
    let (path, its) = (path_of(&stranger).to_string(), stranger.prefix());
    let v = his.seal(&index, &path, its.encode_to_tlv()).await;
    let there = || laptop.service.parts().policy.known(&v);
    until(120, async || there()).await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(!laptop.service.parts().kept().contains(&stranger));

    let q = laptop.service.create([2; 16], Sharing::Private).await;
    until(60, async || lists(&laptop, q.as_ref().unwrap()).await).await;
    assert!(!named().await);
    assert!(laptop.service.splits().borrow().is_empty());
}

/// The names of the list are the ones `docs/specs/data-service.md` gives.
#[tokio::test(start_paused = true)]
async fn the_list_has_its_name() {
    let w = World::new().await;
    let d = w.device("alice", "admin/laptop", EVERYBODY).await;
    let alice = w.ns("alice");
    let root = ObjectRoot::derived(&alice, b"ndn-data/index/1");
    let pid = Name::root().append(root.0).append("private");
    assert_eq!(index_of(&d), PolicyId { owner: alice, pid });
}

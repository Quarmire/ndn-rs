//! A person's collections appear on all their devices.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use ndn_join::Offer;
use ndn_object::{ObjectRoot, VersionName};
use ndn_packet::Name;
use ndn_packet::fields::{write_flag, write_name, write_number};
use ndn_policy::PolicyId;
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_security::{FOLLOWED_GROUPS_MAX, RevocationCut};
use ndn_surface::Surfaced as _;
use ndn_tlv::TlvWriter;
use sha2::{Digest, Sha256};

use super::heads;
use super::revoke::{alerts, asks, at, put, says};
use super::values::{here, long, whole};
use super::world::{Dev, World, clock, hours_pass, until};
use crate::apps::Caller;
use crate::make::id_of;
use crate::{Event, LetGo, LostKey, Sharing, Told, What};

const EVERYBODY: &[&str] = &["alice", "bob"];

fn index_of(d: &Dev) -> PolicyId {
    d.service.parts().index().unwrap()
}

/// The collections of `d` whose changes come.
fn has(d: &Dev) -> BTreeSet<PolicyId> {
    let all = d.service.collections().into_iter();
    all.filter(|c| c.waiting.is_none()).map(|c| c.id).collect()
}

fn path_of(p: &PolicyId, device: &Name) -> Name {
    let mut digest = Sha256::new();
    digest.update(p.prefix().encode_to_tlv());
    digest.update(device.encode_to_tlv());
    let digest = digest.finalize();
    let hex: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
    Name::root().append(hex)
}

/// The value that enters `p`, by a device that made or joined it.
fn entry(p: &PolicyId) -> Bytes {
    let mut w = TlvWriter::new();
    write_name(&mut w, 0x81, &p.prefix());
    write_number(&mut w, 0x85, 0);
    w.finish()
}

/// The value by which `p` is left, after it was joined again `turn` times.
fn left(p: &PolicyId, turn: u64) -> Bytes {
    let mut w = TlvWriter::new();
    write_name(&mut w, 0x81, &p.prefix());
    write_number(&mut w, 0x85, turn);
    write_flag(&mut w, 0x87, true);
    w.finish()
}

/// `d` enters `p`, as if it had made or joined it.
async fn enters(d: &Dev, p: &PolicyId) {
    writes(d, &path_of(p, &d.device()), entry(p)).await;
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
    d.service.parts().reasons.lists(p)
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

/// sx1: what the phone made is in use on the laptop before the list names it, and the laptop is
/// started again with nobody else on. It isn't said to be none, for a program would forget it.
#[tokio::test(start_paused = true)]
async fn sx1_what_the_list_does_not_name_yet_is_not_denied() {
    let w = World::new().await;
    let phone = w.device("alice", "member/phone", EVERYBODY).await;
    let laptop = w.device("alice", "admin/laptop", EVERYBODY).await;
    let first = phone.service.create([1; 16], Sharing::Shared).await;
    let first = first.unwrap();
    until(120, async || lists(&laptop, &first).await).await;
    let parts = Arc::clone(phone.service.parts());
    let list = parts.places.of(&index_of(&phone));
    // It enters nothing more.
    let turn = list.turn.lock().await;
    let late = phone.service.create([2; 16], Sharing::Shared).await;
    let late = late.unwrap();
    put(&phone, &late, "/a", "x").await.unwrap();
    let rules = phone.service.parts().policy.policy_heads(&late).await;
    let rules: Vec<Name> = rules.unwrap().iter().map(|v| v.name().clone()).collect();
    let from = phone.device();
    (laptop.service.follow(&late, &rules, &from).await).unwrap();
    until(120, async || at(&laptop, &late, "/a").await.is_some()).await;
    assert!(!lists(&laptop, &late).await);

    let laptop = laptop.killed().await;
    drop(turn);
    drop((list, parts));
    let phone = phone.killed().await;
    let laptop = laptop.open().await.unwrap();
    let opens = async |p| laptop.service.parts().opens(p).await;
    let later = |e: &Refused| assert_eq!(e.reason.next(), NextStep::RetryLater, "{e}");
    until(60, async || opens(&first).await.inspect_err(later).is_ok()).await;
    later(&opens(&late).await.unwrap_err());
    let nobody = id_of(&w.ns("alice"), [77; 16], Sharing::Shared);
    let e = opens(&nobody).await.unwrap_err();
    assert!(super::is(&e, NextStep::FixRequest, 200), "{e}");
    let _phone = phone.open().await.unwrap();
    until(900, async || opens(&late).await.is_ok()).await;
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

/// sx3: a join is a reason to keep a collection by itself: it is followed from the start, whether
/// the list names it or not.
#[tokio::test(start_paused = true)]
async fn sx3_what_was_joined_is_kept_by_the_join_alone() {
    let w = World::new().await;
    let _online = (w.publishes("alice").await, w.publishes("bob").await);
    let alice = w.device("alice", "admin/laptop", EVERYBODY).await;
    let phone = w.device("bob", "member/phone", EVERYBODY).await;
    let p = alice.service.create([1; 16], Sharing::Shared).await;
    let p = p.unwrap();
    let code = alice.service.invite(&p, Offer::default()).await.unwrap();
    phone.service.join(&code.text).await.unwrap();
    let index = index_of(&phone);
    // Nothing of the join is left to do then.
    tokio::time::sleep(Duration::from_secs(600)).await;
    let mut entries = phone.service.parts().policy.versions(&index, None);
    entries.retain(|(v, _)| v.keyword() == b"obj");
    let phone = phone.killed().await;
    let disk = phone.disk();
    for (v, _) in entries {
        for (name, _) in disk.scan_under(v.name(), usize::MAX) {
            disk.remove(&name);
        }
    }
    disk.sync().unwrap();
    let phone = phone.open().await.unwrap();
    assert!(phone.service.parts().kept().contains(&p));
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

/// sx5, sx6: a stolen tablet writes something else where a collection is entered, and removes
/// another entry. What was entered stays so, also for a new device.
#[tokio::test(start_paused = true)]
async fn sx5_sx6_what_was_entered_stays_so() {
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
    let device = laptop.device();
    let kept = async |p| {
        laptop
            .service
            .read(&index_of(&laptop), &path_of(p, &device))
            .await
    };
    for p in &all {
        assert_eq!(kept(p).await.unwrap().unwrap().value, Some(entry(p)));
    }
    // The honest devices are off meanwhile, and have nothing to say to it later.
    let laptop = laptop.killed().await;
    let nothing = Bytes::from_static(b"nothing");
    writes(&tablet, &path_of(&all[0], &device), nothing).await;
    writes(&tablet, &path_of(&all[1], &device), Bytes::new()).await;

    let laptop = laptop.open().await.unwrap();
    for d in [&laptop, &tablet] {
        for p in &all {
            until(600, async || lists(d, p).await).await;
        }
    }
    tablet.killed().await;
    let phone = w.device("alice", "member/phone", EVERYBODY).await;
    let all: BTreeSet<PolicyId> = all.into_iter().collect();
    until(120, async || has(&phone) == all).await;
}

/// Her whole story. A stolen tablet enters collections of carol's, whose rules name alice, and
/// joins another by a code. Alice's devices follow them until the tablet is removed; then they
/// keep what one of them joined, and what the tablet had joined before it was lost, and nothing
/// of carol's, also after a restart. How many are left the person is told.
#[tokio::test(start_paused = true)]
async fn sx7_what_a_stolen_device_listed_is_left() {
    for made_here in [true, false] {
        a_stolen_device_lists(made_here).await;
    }
}

/// `made_here`: the laptop makes the removal itself; else it hears of it.
async fn a_stolen_device_lists(made_here: bool) {
    const ALL: &[&str] = &["alice", "bob", "carol", "dora"];
    let mut w = World::new().await;
    let alice = w.people.get_mut("alice").unwrap();
    let laptop = alice.ns.clone().append("admin").append("laptop");
    alice.rooted = Some(laptop.append("KEY").append("1"));
    alice.publish();
    let laptop = w.device("alice", "admin/laptop", ALL).await;
    let phone = w.device("alice", "member/phone", ALL).await;
    let tablet = w.device("alice", "member/tablet", ALL).await;
    let bob = w.device("bob", "member/phone", ALL).await;
    let dora = w.device("dora", "member/phone", ALL).await;
    let shares = async |from: &Dev, with: &Dev, n: u8| {
        let p = from.service.create([n; 16], Sharing::Shared).await;
        let p = p.unwrap();
        let code = from.service.invite(&p, Offer::default()).await.unwrap();
        with.service.join(&code.text).await.unwrap();
        p
    };
    let notebook = shares(&bob, &laptop, 1).await;
    let doras = shares(&dora, &tablet, 2).await;
    let honest: BTreeSet<PolicyId> = [notebook.clone(), doras].into();
    for d in [&laptop, &phone, &tablet] {
        until(600, async || has(d) == honest).await;
    }

    hours_pass(1);
    let lost_at = clock();
    hours_pass(1);
    let carol = w.device("carol", "member/phone", ALL).await;
    let mut hers = vec![shares(&carol, &tablet, 3).await];
    for id in ["a", "b"] {
        let p = carol.create(id, &[w.ns("alice")]).await.unwrap();
        carol.put(&p, "/a", &[], &"x".repeat(3_000)).await.unwrap();
        enters(&tablet, &p).await;
        hers.push(p);
    }
    for d in [&laptop, &phone] {
        until(600, async || has(d).len() == 5).await;
        until(600, async || at(d, &hers[2], "/a").await.is_some()).await;
        // Also one that this device changed or wrote in is no more alice's for that.
        until(600, async || put(d, &hers[1], "/b", "mine").await.is_ok()).await;
    }
    // One value the laptop can't take yet.
    laptop.kept.leaves(0);
    let big = carol.put(&hers[2], "/big", &[], &long(1 << 20, 'a')).await;
    let big = big.unwrap();
    until(60, async || here(&laptop, &big)).await;

    let key = tablet.service.parts().me.key.clone();
    let mut cut = RevocationCut::new(key.clone());
    cut.set_lost_at(lost_at);
    if made_here {
        let lost = LostKey {
            key,
            digest: None,
            lost_at,
        };
        let ready = asks(&laptop, vec![lost], None).await.unwrap();
        assert!(ready.told.contains(&Told::CollectionsLeft(3)), "{ready:?}");
        for kept in ready.kept {
            cut.set_key_digest(kept.digest);
            for full in kept.exact {
                cut.readmit(full).unwrap();
            }
        }
    }
    let person = w.people.get_mut("alice").unwrap();
    person.cuts.push(cut);
    person.publish();
    tablet.killed().await;
    if made_here {
        says(&laptop, Event::Revoked(true)).await;
    }
    for d in [&laptop, &phone] {
        d.kept.agent().contexts.send_replace(w.contexts(ALL));
    }
    for d in [&laptop, &phone] {
        until(1_800, async || has(d) == honest).await;
    }
    // Now it could, but wants it no more.
    laptop.kept.leaves(50 << 30);
    tokio::time::sleep(Duration::from_secs(1_300)).await;
    assert!(!whole(&laptop, &big));
    // The phone is told too, once it has mended what it can.
    let told = |a: &What| matches!(a, What::Lost { .. });
    until(1_800, async || alerts(&phone).iter().any(told)).await;

    let laptop = laptop.killed().await.open().await.unwrap();
    let kept: BTreeSet<PolicyId> = laptop.service.parts().kept().into_iter().collect();
    let mut all = honest.clone();
    all.insert(index_of(&laptop));
    assert_eq!(kept, all);
    until(60, async || {
        !laptop
            .kept
            .agent()
            .carried
            .lock()
            .1
            .contains(&w.ns("carol"))
    })
    .await;
    put(&bob, &notebook, "/new", "bob's").await.unwrap();
    until(600, async || at(&laptop, &notebook, "/new").await.is_some()).await;
    tokio::time::sleep(Duration::from_secs(1_300)).await;
    assert_eq!(has(&laptop), honest);
}

/// sx10: what was fetched unasked of a collection goes once it is left, so that what this person's
/// own devices wrote has room again; what was read here or this person wrote stays. Joined later
/// after all, it is fetched again.
#[tokio::test(start_paused = true)]
async fn sx10_what_nobody_asked_for_is_forgotten_with_its_collection() {
    const ALL: &[&str] = &["alice", "carol"];
    const MIB: usize = 1 << 20;
    let mut w = World::new().await;
    let _online = (w.publishes("alice").await, w.publishes("carol").await);
    let laptop = w.device("alice", "admin/laptop", ALL).await;
    let phone = w.device("alice", "member/phone", ALL).await;
    let tablet = w.device("alice", "member/tablet", ALL).await;
    let own = laptop.service.create([1; 16], Sharing::Private).await;
    let own = own.unwrap();
    until(600, async || has(&phone).contains(&own)).await;
    hours_pass(1);
    let mut cut = RevocationCut::new(tablet.service.parts().me.key.clone());
    cut.set_lost_at(clock());
    hours_pass(1);
    let carol = w.device("carol", "member/phone", ALL).await;
    let hers = carol.service.create([2; 16], Sharing::Shared).await;
    let hers = hers.unwrap();
    let invites = async || carol.service.invite(&hers, Offer::default()).await.unwrap();
    let code = invites().await;
    tablet.service.join(&code.text).await.unwrap();
    until(600, async || has(&laptop).contains(&hers)).await;
    let film = saves(&carol, &hers, "/film", &long(MIB, 'a')).await;
    let seen = saves(&carol, &hers, "/seen", &long(MIB, 'b')).await;
    let theirs = saves(&phone, &own, "/theirs", &long(MIB, 'e')).await;
    let refreshed = async || laptop.service.parts().refresh(&w.ns("carol")).await.is_ok();
    until(120, refreshed).await;
    until(120, async || {
        put(&laptop, &hers, "/mine", &long(MIB, 'c')).await.is_ok()
    })
    .await;
    for v in [&film, &seen, &theirs] {
        until(600, async || whole(&laptop, v)).await;
    }
    assert!(at(&laptop, &hers, "/seen").await.is_some());
    laptop.kept.leaves(MIB as u64 / 2);
    let more = saves(&phone, &own, "/more", &long(MIB, 'd')).await;
    until(120, async || here(&laptop, &more)).await;
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert!(!whole(&laptop, &more));

    let person = w.people.get_mut("alice").unwrap();
    person.cuts.push(cut);
    person.publish();
    tablet.killed().await;
    laptop.kept.agent().contexts.send_replace(w.contexts(ALL));
    until(1_800, async || !has(&laptop).contains(&hers)).await;
    until(120, async || whole(&laptop, &more)).await;
    assert!(!offline(&laptop, &film).await);
    assert!(offline(&laptop, &seen).await && offline(&laptop, &theirs).await);
    let mine = laptop
        .service
        .parts()
        .policy
        .held_data(&hers)
        .await
        .unwrap();
    let mine = mine.iter().find(|v| v.writer() == w.ns("alice"));
    assert!(offline(&laptop, mine.unwrap()).await);
    // The rules are here, so that it is known should it come again.
    assert!(laptop.service.parts().policy.policies().contains(&hers));

    laptop.kept.leaves(50 << 30);
    phone.killed().await;
    let laptop = laptop.killed().await.open().await.unwrap();
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(offline(&laptop, &theirs).await && !offline(&laptop, &film).await);
    let code = invites().await;
    laptop.service.join(&code.text).await.unwrap();
    until(600, async || offline(&laptop, &film).await).await;
}

/// Whether the value of `v` can be read on `d` with nobody else there.
async fn offline(d: &Dev, v: &VersionName) -> bool {
    let objects = &d.service.parts().objects;
    objects.value(v, None).await.is_ok()
}

/// The version in which `d` saves `value` at `path` of `p`.
async fn saves(d: &Dev, p: &PolicyId, path: &str, value: &str) -> VersionName {
    put(d, p, path, value).await.unwrap();
    let kept = d.service.read(p, &path.parse().unwrap()).await;
    kept.unwrap().unwrap().version.unwrap()
}

/// Collections in alice's own name that a stolen tablet made after it was lost: that the laptop
/// changed the rules of one is no reason to keep it, and nothing of one that was left is fetched,
/// nor is anybody in it asked after.
#[tokio::test(start_paused = true)]
async fn sx8_what_a_stolen_device_made_is_left() {
    let mut w = World::new().await;
    let alice = w.people.get_mut("alice").unwrap();
    let laptop = alice.ns.clone().append("admin").append("laptop");
    alice.rooted = Some(laptop.append("KEY").append("1"));
    alice.publish();
    let laptop = w.device("alice", "admin/laptop", EVERYBODY).await;
    let tablet = w.device("alice", "member/tablet", EVERYBODY).await;
    let before = tablet.service.create([1; 16], Sharing::Private).await;
    let mine = laptop.service.create([2; 16], Sharing::Private).await;
    let honest: BTreeSet<PolicyId> = [before.unwrap(), mine.unwrap()].into();
    for d in [&laptop, &tablet] {
        until(600, async || has(d) == honest).await;
    }
    hours_pass(1);
    let lost_at = clock();
    hours_pass(1);
    let theirs = tablet.create("late", &[]).await.unwrap();
    tablet.put(&theirs, "/a", &[], "x").await.unwrap();
    enters(&tablet, &theirs).await;
    until(600, async || at(&laptop, &theirs, "/a").await.is_some()).await;
    let parts = laptop.service.parts();
    parts.refresh(&w.ns("alice")).await.unwrap();
    laptop.let_write(&theirs, &w.ns("bob")).await.unwrap();

    let mut cut = RevocationCut::new(tablet.service.parts().me.key.clone());
    cut.set_lost_at(lost_at);
    let person = w.people.get_mut("alice").unwrap();
    person.cuts.push(cut);
    person.publish();
    tablet.killed().await;
    let now = w.contexts(EVERYBODY);
    laptop.kept.agent().contexts.send_replace(now);
    until(1_800, async || has(&laptop) == honest).await;
    let laptop = laptop.killed().await.open().await.unwrap();
    tokio::time::sleep(Duration::from_secs(700)).await;
    assert_eq!(has(&laptop), honest);
    // Its rules lie here still, and count no more: whoever asks may forget it.
    let e = laptop.service.parts().opens(&theirs).await.unwrap_err();
    assert!(super::is(&e, NextStep::FixRequest, 200), "{e}");
}

/// sx9: a device paired after a removal, with the person's new key alone, sees also what a device
/// that is off had entered before. That another device wrote it again doesn't vouch for it: what
/// the tablet entered after it was lost goes from both, and what it made before stays.
#[tokio::test(start_paused = true)]
async fn sx9_a_device_paired_later_sees_what_was_entered_before() {
    const ALL: &[&str] = &["alice", "carol"];
    let mut w = World::new().await;
    let alice = w.people.get_mut("alice").unwrap();
    let laptop = alice.ns.clone().append("admin").append("laptop");
    alice.rooted = Some(laptop.append("KEY").append("1"));
    alice.publish();
    let laptop = w.device("alice", "admin/laptop", ALL).await;
    let phone = w.device("alice", "member/phone", ALL).await;
    let tablet = w.device("alice", "member/tablet", ALL).await;
    let carol = w.device("carol", "member/phone", ALL).await;
    let taxes = tablet.service.create([1; 16], Sharing::Private).await;
    let taxes = taxes.unwrap();
    until(600, async || has(&laptop).contains(&taxes)).await;
    let parts = laptop.service.parts();
    parts.refresh(&w.ns("alice")).await.unwrap();
    hours_pass(1);
    let lost_at = clock();
    hours_pass(1);
    let hers = carol.create("a", &[w.ns("alice")]).await.unwrap();
    enters(&tablet, &hers).await;
    let both: BTreeSet<PolicyId> = [taxes.clone(), hers].into();
    until(600, async || has(&laptop) == both).await;
    let cut = |d: &Dev, at| {
        let mut cut = RevocationCut::new(d.service.parts().me.key.clone());
        cut.set_lost_at(at);
        cut
    };
    let (mut first, second) = (cut(&phone, clock()), cut(&tablet, lost_at));
    let lost = LostKey {
        key: phone.service.parts().me.key.clone(),
        digest: None,
        lost_at: clock(),
    };
    phone.killed().await;
    tablet.killed().await;

    let person = w.people.get_mut("alice").unwrap();
    let old = person.enc_key();
    person.change_key(2).await;
    let certificate = person.enc_cert();
    laptop.kept.agent().gets_key(&w.people["alice"]);
    let ready = asks(&laptop, vec![lost], Some(certificate)).await.unwrap();
    for kept in ready.kept {
        first.set_key_digest(kept.digest);
    }
    let person = w.people.get_mut("alice").unwrap();
    person.revoked.push(old);
    person.cuts.push(first);
    person.publish();
    says(&laptop, Event::Revoked(true)).await;
    laptop.kept.agent().contexts.send_replace(w.contexts(ALL));
    let new = w.device("alice", "member/new", ALL).await;
    until(3_600, async || has(&new) == both).await;

    let person = w.people.get_mut("alice").unwrap();
    person.cuts.push(second);
    person.publish();
    let honest: BTreeSet<PolicyId> = [taxes].into();
    for d in [&laptop, &new] {
        d.kept.agent().contexts.send_replace(w.contexts(ALL));
    }
    for d in [&laptop, &new] {
        until(3_600, async || has(d) == honest).await;
    }
    tokio::time::sleep(Duration::from_secs(4_000)).await;
    assert_eq!(has(&laptop), honest);
    let last = w.device("alice", "member/last", ALL).await;
    until(3_600, async || has(&last) == honest).await;
}

/// sx11: who leaves another's collection has it on none of their devices, also after a restart, on
/// one that was off, and on one that joined it itself; a new code on any of them brings it back to
/// all. One's own is left by nobody.
#[tokio::test(start_paused = true)]
async fn sx11_a_collection_is_left_on_every_device() {
    let w = World::new().await;
    let _online = (w.publishes("alice").await, w.publishes("bob").await);
    let laptop = w.device("alice", "admin/laptop", EVERYBODY).await;
    let phone = w.device("alice", "member/phone", EVERYBODY).await;
    let tablet = w.device("alice", "member/tablet", EVERYBODY).await;
    let bob = w.device("bob", "member/phone", EVERYBODY).await;
    let p = bob.service.create([1; 16], Sharing::Shared).await.unwrap();
    let own = laptop.service.create([2; 16], Sharing::Private).await;
    let own = own.unwrap();
    let joins = async |d: &Dev| {
        let code = bob.service.invite(&p, Offer::default()).await.unwrap();
        d.service.join(&code.text).await.unwrap();
    };
    joins(&phone).await;
    let both: BTreeSet<PolicyId> = [p.clone(), own.clone()].into();
    for d in [&laptop, &phone, &tablet] {
        until(600, async || has(d) == both).await;
    }
    let kept = |d: &Dev| d.service.joined().unwrap().len();
    assert_eq!(kept(&phone), 1);
    let refused = laptop.service.leave(&own).await.unwrap_err();
    assert_eq!(refused.reason, Reason::new(NextStep::FixRequest, 208));
    let refused = laptop.service.leave(&index_of(&laptop)).await;
    let nothing = Reason::new(NextStep::FixRequest, 200);
    assert_eq!(refused.unwrap_err().reason, nothing);

    let mine: BTreeSet<PolicyId> = [own].into();
    let tablet = tablet.killed().await;
    laptop.service.leave(&p).await.unwrap();
    assert_eq!(has(&laptop), mine);
    // No link of the phone goes by its join any more.
    let head = heads(&bob, &p).await.remove(0);
    let links = |d: &Dev| {
        let table = &d.kept.agent().table;
        table.peer_may_ask(&p.prefix(), &head)
    };
    assert!(links(&phone));
    until(120, async || has(&phone) == mine).await;
    until(60, async || !links(&phone)).await;
    assert_eq!(kept(&phone), 0);
    assert_eq!(laptop.service.leave(&p).await.unwrap_err().reason, nothing);
    let tablet = tablet.open().await.unwrap();
    until(120, async || has(&tablet) == mine).await;
    let phone = phone.killed().await.open().await.unwrap();
    let laptop = laptop.killed().await.open().await.unwrap();
    // What it had of the others just before it was killed may be lost; they give it again.
    until(120, async || phone.service.parts().reasons.is_left(&p)).await;
    // What is still to be done of the phone's join doesn't bring it back.
    let again = phone.service.parts().follow(&p).await;
    assert_eq!(again.unwrap_err().reason, nothing);
    tokio::time::sleep(Duration::from_secs(1_300)).await;
    for d in [&laptop, &phone, &tablet] {
        assert_eq!(has(d), mine);
    }

    // By another device than the one that left it, once bob let alice go: the rules that let her
    // in again are fetched by the join; and by the one that left it.
    let gone = bob.service.let_go(&p, &w.ns("alice"), None, None).await;
    assert_eq!(gone.unwrap(), LetGo::Done);
    let back = Offer {
        readmit: Some(w.ns("alice")),
        ..Offer::default()
    };
    let code = bob.service.invite(&p, back).await.unwrap();
    phone.service.join(&code.text).await.unwrap();
    assert!(links(&phone));
    for d in [&phone, &laptop] {
        if !has(d).contains(&p) {
            joins(d).await;
        }
        for d in [&laptop, &phone, &tablet] {
            until(600, async || has(d) == both).await;
        }
        assert_eq!(kept(d), 1);
        d.service.leave(&p).await.unwrap();
        assert!(d.service.parts().joined_here().is_empty());
        for d in [&laptop, &phone, &tablet] {
            until(600, async || has(d) == mine).await;
        }
    }
}

/// sx12: a stolen device that leaves a collection takes it from the others only until its removal,
/// and one's own never.
#[tokio::test(start_paused = true)]
async fn sx12_what_a_stolen_device_left_comes_back() {
    let mut w = World::new().await;
    let laptop = w.device("alice", "admin/laptop", EVERYBODY).await;
    let phone = w.device("alice", "member/phone", EVERYBODY).await;
    let tablet = w.device("alice", "member/tablet", EVERYBODY).await;
    let bob = w.device("bob", "member/phone", EVERYBODY).await;
    let own = laptop.service.create([1; 16], Sharing::Private).await;
    let own = own.unwrap();
    let p = bob.service.create([2; 16], Sharing::Shared).await.unwrap();
    let code = bob.service.invite(&p, Offer::default()).await.unwrap();
    laptop.service.join(&code.text).await.unwrap();
    let both: BTreeSet<PolicyId> = [own.clone(), p.clone()].into();
    for d in [&laptop, &phone, &tablet] {
        until(600, async || has(d) == both).await;
    }
    hours_pass(1);
    let mut cut = RevocationCut::new(tablet.service.parts().me.key.clone());
    cut.set_lost_at(clock());
    hours_pass(1);
    for of in [&own, &p] {
        let at = path_of(of, &tablet.device());
        writes(&tablet, &at, left(of, u64::MAX)).await;
    }
    let mine: BTreeSet<PolicyId> = [own].into();
    for d in [&laptop, &phone] {
        until(600, async || has(d) == mine).await;
    }
    let person = w.people.get_mut("alice").unwrap();
    person.cuts.push(cut);
    person.publish();
    tablet.killed().await;
    for d in [&laptop, &phone] {
        d.kept.agent().contexts.send_replace(w.contexts(EVERYBODY));
    }
    for d in [&laptop, &phone] {
        until(1_800, async || has(d) == both).await;
    }
}

/// sx13: a stolen tablet leaves a collection at a turn one below the highest there is, and the
/// phone joins it again. Once the tablet is removed, the person leaves it and joins it again as
/// often as they like. So it is too when the tablet had written where the phone enters it, so that
/// the phone's own word was written over that; and when the laptop had left it again meanwhile: it
/// stays left then.
#[tokio::test(start_paused = true)]
async fn sx13_no_turn_of_a_stolen_device_stays() {
    for (at_the_phones, left_again) in [(false, false), (true, false), (false, true)] {
        a_stolen_device_leaves(at_the_phones, left_again).await;
    }
}

async fn a_stolen_device_leaves(at_the_phones: bool, left_again: bool) {
    let mut w = World::new().await;
    let _bobs = w.publishes("bob").await;
    let laptop = w.device("alice", "admin/laptop", EVERYBODY).await;
    let phone = w.device("alice", "member/phone", EVERYBODY).await;
    let tablet = w.device("alice", "member/tablet", EVERYBODY).await;
    let bob = w.device("bob", "member/phone", EVERYBODY).await;
    let p = bob.service.create([2; 16], Sharing::Shared).await.unwrap();
    let joins = async |d: &Dev| {
        let code = bob.service.invite(&p, Offer::default()).await.unwrap();
        d.service.join(&code.text).await.unwrap();
    };
    let (none, one): (BTreeSet<PolicyId>, BTreeSet<_>) = ([].into(), [p.clone()].into());
    let all = async |devices: &[&Dev], want: &BTreeSet<PolicyId>| {
        for d in devices {
            until(1_800, async || has(d) == *want).await;
        }
    };
    joins(&laptop).await;
    all(&[&laptop, &phone, &tablet], &one).await;
    hours_pass(1);
    let mut cut = RevocationCut::new(tablet.service.parts().me.key.clone());
    cut.set_lost_at(clock());
    hours_pass(1);
    let at = match at_the_phones {
        true => phone.device(),
        false => tablet.device(),
    };
    writes(&tablet, &path_of(&p, &at), left(&p, u64::MAX - 1)).await;
    all(&[&laptop, &phone], &none).await;
    joins(&phone).await;
    all(&[&laptop, &phone], &one).await;
    let stays = if left_again { &none } else { &one };
    if left_again {
        laptop.service.leave(&p).await.unwrap();
        all(&[&laptop, &phone], &none).await;
    }

    let person = w.people.get_mut("alice").unwrap();
    person.cuts.push(cut);
    person.publish();
    tablet.killed().await;
    for d in [&laptop, &phone] {
        d.kept.agent().contexts.send_replace(w.contexts(EVERYBODY));
    }
    tokio::time::sleep(Duration::from_secs(1_300)).await;
    all(&[&laptop, &phone], stays).await;
    if left_again {
        joins(&laptop).await;
        all(&[&laptop, &phone], &one).await;
    }
    for (leaves, comes) in [(&laptop, &phone), (&phone, &laptop), (&laptop, &laptop)] {
        leaves.service.leave(&p).await.unwrap();
        all(&[&laptop, &phone], &none).await;
        joins(comes).await;
        all(&[&laptop, &phone], &one).await;
    }
}

/// sx14: a device is removed that nobody stole, and a word another device said rests on its own.
/// While that other device is off, the collection stays left on the ones that are there, and on
/// one that is paired only then and has the person's new key alone. Also without a new key a
/// device that opens everything says anew what rests on what was signed anew.
#[tokio::test(start_paused = true)]
async fn sx14_what_was_left_stays_so_when_an_old_device_goes() {
    for new_key in [true, false] {
        an_old_device_goes(new_key).await;
    }
}

async fn an_old_device_goes(new_key: bool) {
    let mut w = World::new().await;
    let alice = w.people.get_mut("alice").unwrap();
    let tablet = alice.ns.clone().append("member").append("tablet");
    alice.rooted = Some(tablet.append("KEY").append("1"));
    alice.publish();
    let _bobs = w.publishes("bob").await;
    let laptop = w.device("alice", "admin/laptop", EVERYBODY).await;
    let phone = w.device("alice", "member/phone", EVERYBODY).await;
    let tablet = w.device("alice", "member/tablet", EVERYBODY).await;
    let bob = w.device("bob", "member/phone", EVERYBODY).await;
    let p = bob.service.create([2; 16], Sharing::Shared).await.unwrap();
    let own = tablet.service.create([3; 16], Sharing::Private).await;
    let own = own.unwrap();
    let (none, one): (BTreeSet<PolicyId>, BTreeSet<_>) =
        ([own.clone()].into(), [own, p.clone()].into());
    let all = async |want: &BTreeSet<PolicyId>| {
        for d in [&laptop, &phone, &tablet] {
            until(600, async || has(d) == *want).await;
        }
    };
    // The tablet made the list, so the phone's removal needs no other.
    all(&none).await;
    for _ in 0..2 {
        let code = bob.service.invite(&p, Offer::default()).await.unwrap();
        phone.service.join(&code.text).await.unwrap();
        all(&one).await;
        laptop.service.leave(&p).await.unwrap();
        all(&none).await;
    }
    tokio::time::sleep(Duration::from_secs(60)).await;
    laptop.killed().await;
    let parts = tablet.service.parts();
    parts.refresh(&w.ns("alice")).await.unwrap();
    hours_pass(1);
    let lost = LostKey {
        key: phone.service.parts().me.key.clone(),
        digest: None,
        lost_at: clock(),
    };
    let mut cut = RevocationCut::new(lost.key.clone());
    cut.set_lost_at(lost.lost_at);
    phone.killed().await;
    let person = w.people.get_mut("alice").unwrap();
    let old = person.enc_key();
    if new_key {
        person.change_key(2).await;
    }
    let certificate = new_key.then(|| person.enc_cert());
    tablet.kept.agent().gets_key(&w.people["alice"]);
    let ready = asks(&tablet, vec![lost], certificate).await.unwrap();
    for kept in ready.kept {
        cut.set_key_digest(kept.digest);
    }
    let person = w.people.get_mut("alice").unwrap();
    if new_key {
        person.revoked.push(old);
    }
    person.cuts.push(cut);
    person.publish();
    says(&tablet, Event::Revoked(true)).await;
    tablet
        .kept
        .agent()
        .contexts
        .send_replace(w.contexts(EVERYBODY));
    for _ in 0..1_300 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(has(&tablet), none);
    }
    let at = path_of(&p, &tablet.device());
    let anew = tablet.service.read(&index_of(&tablet), &at).await;
    assert!(anew.unwrap().is_some());
    let new = w.device("alice", "member/new", EVERYBODY).await;
    until(600, async || has(&new) == none).await;
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert_eq!(has(&new), none);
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
        enters(&tablet, &other).await;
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
    let path = path_of(&stranger, &his.device()).to_string();
    let v = his.seal(&index, &path, entry(&stranger)).await;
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

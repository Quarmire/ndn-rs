//! The cases of `docs/specs/data-service.md`.

mod address;
mod apps;
mod data;
mod duties;
mod index;
mod links;
mod recovery;
mod remote;
mod revoke;
mod values;
mod world;
mod write;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use ndn_channel::Core as _;
use ndn_notice::Changed;
use ndn_packet::Name;
use ndn_policy::PolicyId;
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_security::FOLLOWED_GROUPS_MAX;
use ndn_sync::test_kit::Life;

use world::{Dev, World, oid, until};

use crate::{Agent, Config, Ended, Event, Service, What};

fn is(e: &Refused, class: NextStep, n: u8) -> bool {
    e.reason == Reason::new(class, n)
}

fn refused(why: &str) -> Refused {
    Refused {
        reason: Reason::new(NextStep::FixLocal, 9),
        why: why.into(),
        retry_after_ms: None,
    }
}

fn count(changed: &Changed, p: &PolicyId, path: &str) -> usize {
    let at = (p.clone(), oid(p, path).pid());
    match changed {
        Changed::All => 1,
        Changed::These(these) => these.iter().filter(|c| **c == at).count(),
    }
}

/// so1: two services for one device number the same versions. One store has one lock, and one
/// device one role, whatever the store.
#[tokio::test(start_paused = true)]
async fn so1_one_service_for_one_store_and_one_device() {
    let w = World::new().await;
    let kept = w.kept("alice", "admin/laptop", &["alice"]).await;
    let dir = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let open = |at: &tempfile::TempDir| {
        let cfg = Config::new(at.path().join("data"));
        Service::open(cfg, Arc::clone(kept.agent()) as Arc<dyn Agent>)
    };
    let first = open(&dir).await.unwrap();
    let e = open(&dir).await.err().unwrap();
    assert!(is(&e, NextStep::FixLocal, 192), "{e}");
    let e = open(&other).await.err().unwrap();
    assert!(is(&e, NextStep::RetryLater, 7), "{e}");
    first.close().await.unwrap();
    assert_eq!(first.ended().await, Ended::Closed);
    drop(first);
    let first = open(&dir).await.unwrap();
    first.close().await.unwrap();
    // The lock of a program that was killed ends a moment after it.
    let ends = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(2)).await;
        drop(first);
    });
    open(&dir).await.unwrap().close().await.unwrap();
    ends.await.unwrap();
}

/// so2: what this device wrote in a former run stands at once, with nobody else there. Without
/// its own certificate it would not, so the service doesn't open.
#[tokio::test(start_paused = true)]
async fn so2_own_versions_stand_at_once() {
    let w = World::new().await;
    let laptop = w.device("alice", "admin/laptop", &["alice"]).await;
    let p = laptop.create("notes", &[]).await.unwrap();
    laptop.put(&p, "/a", &[], "one").await.unwrap();
    laptop.service.close().await.unwrap();
    let kept = laptop.kept.clone();
    drop(laptop);

    let chain = std::mem::take(&mut *kept.agent().chain.lock());
    let e = kept.open().await.err().unwrap();
    assert!(is(&e, NextStep::FixLocal, 195), "{e}");
    assert!(e.why.contains("pair this device again"), "{e}");

    *kept.agent().chain.lock() = chain;
    let again = kept.open().await.unwrap();
    let all = again.service.collections();
    assert_eq!(all.len(), 1);
    assert_eq!((&all[0].id, &all[0].waiting), (&p, &None));
    let by = w.ns("alice");
    assert_eq!(again.stands(&p, "/a").await, [(by, "one".to_owned())]);
}

/// Whoever closed the service may keep it, and its connections with it: the forwarder sends
/// it nothing of what the next one of this device answers.
#[tokio::test(start_paused = true)]
async fn a_closed_service_that_is_kept_gets_no_interests() {
    let w = World::new().await;
    let kept = w.kept("alice", "admin/laptop", &["alice"]).await;
    let served = || {
        let all = w.engine.fib().dump();
        let faces = all.into_iter().map(|(name, e)| (name, e.nexthops.len()));
        faces
            .filter(|(_, faces)| *faces > 0)
            .collect::<BTreeMap<_, _>>()
    };
    let before = served();
    let first = kept.open().await.unwrap();
    first.create("notes", &[]).await.unwrap();
    until(60, async || served().len() > before.len() + 4).await;
    first.service.close().await.unwrap();
    until(1, async || served() == before).await;
    drop(first);
}

/// so3: killed at each write of opening, creating and putting, it opens again. (That what was
/// answered is there is the doing of the objects and the policies; it is looked at all the same.)
#[tokio::test(start_paused = true)]
async fn so3_killed_at_every_write_it_opens_again() {
    let w = World::new().await;
    let mut finished = false;
    for n in 0.. {
        assert!(n < 1_000, "it never finishes");
        let kept = w.kept("alice", "admin/laptop", &["alice"]).await;
        let life = Arc::<Life>::default();
        life.die_after(n);
        let mut answered: (Option<PolicyId>, Vec<&str>) = Default::default();
        if let Ok(dev) = kept.open_as(&life).await {
            // What a dead process says, nobody hears.
            if let Ok(p) = dev.create("notes", &[]).await
                && !life.is_dead()
            {
                answered.0 = Some(p.clone());
                for value in ["/a", "/b"] {
                    if dev.put(&p, value, &[], value).await.is_ok() && !life.is_dead() {
                        answered.1.push(value);
                    }
                }
            }
            finished = !life.is_dead();
            dev.killed().await;
        }
        let again = kept
            .open()
            .await
            .unwrap_or_else(|e| panic!("after {n} writes: {e}"));
        if let Some(p) = answered.0 {
            assert!(again.service.collections().iter().any(|c| c.id == p), "{n}");
            for path in answered.1 {
                let stands = again.stands(&p, path).await;
                assert_eq!(stands, [(w.ns("alice"), path.to_owned())], "{n}");
            }
        }
        again.service.close().await.unwrap();
        if finished {
            break;
        }
    }
}

async fn heads(d: &Dev, p: &PolicyId) -> Vec<Name> {
    let all = d.service.parts().policy.policy_heads(p).await.unwrap();
    all.iter().map(|v| v.name().clone()).collect()
}

/// so4: the trust context of somebody who only writes in a collection comes from whoever gave
/// their notice, though nobody serves it by name; it is kept, so a restart needs no network.
#[tokio::test(start_paused = true)]
async fn so4_a_co_writers_context_comes_from_who_gave_the_notice() {
    let mut w = World::new().await;
    w.people.get_mut("bob").unwrap().publish();
    let alice = w.device("alice", "admin/laptop", &["alice", "bob"]).await;
    let bob = w.device("bob", "member/phone", &["bob", "alice"]).await;
    let carol = w.device("carol", "member/phone", &["carol", "alice"]).await;
    let writers = [w.ns("bob"), w.ns("carol")];
    let p = alice.create("notes", &writers).await.unwrap();
    let want = heads(&alice, &p).await;
    for d in [&bob, &carol] {
        d.service.follow(&p, &want, &alice.device()).await.unwrap();
    }
    until(30, async || bob.put(&p, "/a", &[], "hello").await.is_ok()).await;
    until(30, async || !carol.stands(&p, "/a").await.is_empty()).await;
    let by = w.ns("bob");
    let hello = [(by.clone(), "hello".to_owned())];
    assert_eq!(carol.stands(&p, "/a").await, hello);
    // The agent lets through whoever is in the collection.
    let (_, persons) = carol.kept.agent().carried.lock().clone();
    assert!(persons.contains(&by) && persons.contains(&w.ns("alice")));

    for d in [alice, bob] {
        d.killed().await;
    }
    carol.service.close().await.unwrap();
    let kept = carol.kept.clone();
    drop(carol);
    let again = kept.open().await.unwrap();
    assert_eq!(again.stands(&p, "/a").await, hello);
    let version = || {
        let parts = again.service.parts();
        parts.validator.keyring().held(&by).unwrap().version()
    };
    assert_eq!(version(), 2);
}

/// so4: somebody the agent kept at first and keeps no more is taken again after a restart with
/// no network, though only a later version of theirs was ever fetched here.
#[tokio::test(start_paused = true)]
async fn so4_somebody_the_agent_lets_go_is_kept_whole() {
    let mut w = World::new().await;
    let kept = w.kept("alice", "admin/laptop", &["alice", "bob"]).await;
    let dev = kept.open().await.unwrap();
    let bob = w.ns("bob");
    kept.agent().contexts.send_replace(w.contexts(&["alice"]));
    tokio::time::sleep(Duration::from_secs(1)).await;
    w.people.get_mut("bob").unwrap().publish();
    let online = w.publishes("bob").await;
    dev.service.parts().refresh(&bob).await.unwrap();
    drop(online);
    dev.service.close().await.unwrap();
    drop(dev);
    let again = kept.open().await.unwrap();
    let held = again.service.parts().validator.keyring().held(&bob);
    assert_eq!(held.map(|c| c.version()), Some(2));
}

/// so5: the agent ends while a value is put: the service ends in order, and started again it has
/// one version of it.
#[tokio::test(start_paused = true)]
async fn so5_the_agent_ends_during_a_put() {
    let w = World::new().await;
    let laptop = w.device("alice", "admin/laptop", &["alice"]).await;
    let p = laptop.create("notes", &[]).await.unwrap();
    let (put, ()) = tokio::join!(laptop.put(&p, "/a", &[], "one"), async {
        laptop.kept.agent().dies();
    });
    let ended = tokio::time::timeout(Duration::from_secs(30), laptop.service.ended()).await;
    assert_eq!(ended, Ok(Ended::AgentGone));
    let e = laptop.service.follow(&p, &[], &laptop.device()).await;
    assert!(is(&e.unwrap_err(), NextStep::RetryLater, 192));
    let kept = laptop.kept.clone();
    drop(laptop);

    let again = kept.open().await.unwrap();
    if put.is_err() {
        again.put(&p, "/a", &[], "one").await.unwrap();
    }
    let one = [(w.ns("alice"), "one".to_owned())];
    until(10, async || again.stands(&p, "/a").await == one).await;
}

/// so6: every reader sees each change once, whoever looks first: the notices' own queue is
/// emptied by the service alone.
#[tokio::test(start_paused = true)]
async fn so6_each_reader_sees_each_change_once() {
    let w = World::new().await;
    let laptop = w.device("alice", "admin/laptop", &["alice"]).await;
    let phone = w.device("alice", "admin/phone", &["alice"]).await;
    let p = laptop.create("notes", &[]).await.unwrap();
    let want = heads(&laptop, &p).await;
    phone
        .service
        .follow(&p, &want, &laptop.device())
        .await
        .unwrap();
    until(30, async || !heads(&phone, &p).await.is_empty()).await;
    tokio::time::sleep(Duration::from_secs(5)).await;

    let (one, two) = (phone.service.changes(), phone.service.changes());
    let core = phone.service.core();
    for first in [one.take(), two.take(), core.take_changed()] {
        assert_eq!(first, Changed::All);
    }
    let mut ticks = two.ticks();
    ticks.borrow_and_update();
    laptop.put(&p, "/a", &[], "one").await.unwrap();
    until(30, async || !phone.stands(&p, "/a").await.is_empty()).await;
    assert!(ticks.has_changed().unwrap(), "who waits is woken");
    for seen in [one.take(), two.take(), core.take_changed()] {
        assert_eq!(count(&seen, &p, "/a"), 1, "{seen:?}");
        assert_ne!(seen, Changed::All);
    }
    for later in [one.take(), two.take(), core.take_changed()] {
        assert_eq!(later, Changed::These(Vec::new()));
    }
}

/// so7: a device put back from a backup meets what it signed since then. Its person hears of it,
/// once.
#[tokio::test(start_paused = true)]
async fn so7_a_restored_device_says_so_once() {
    let w = World::new().await;
    let laptop = w.device("alice", "admin/laptop", &["alice"]).await;
    let phone = w.device("alice", "admin/phone", &["alice"]).await;
    let p = laptop.create("notes", &[]).await.unwrap();
    let want = heads(&laptop, &p).await;
    phone
        .service
        .follow(&p, &want, &laptop.device())
        .await
        .unwrap();
    // Whom the laptop can ask later: it knows only devices that wrote.
    until(30, async || {
        phone.put(&p, "/phone", &[], "hi").await.is_ok()
    })
    .await;
    until(30, async || !laptop.stands(&p, "/phone").await.is_empty()).await;
    let backup = laptop.kept.backup();
    // More than the numbers it had reserved.
    for i in 0..200 {
        laptop.put(&p, &format!("/n{i}"), &[], "new").await.unwrap();
    }
    until(120, async || !phone.stands(&p, "/n199").await.is_empty()).await;
    let kept = laptop.kept.with_disk(backup);
    laptop.service.close().await.unwrap();
    drop(laptop);

    let restored = kept.open().await.unwrap();
    until(120, async || !restored.stands(&p, "/n199").await.is_empty()).await;
    until(30, async || !restored.service.alerts().0.is_empty()).await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    let (told, _) = restored.service.alerts();
    let mine = told.iter().filter(|a| a.what == What::Restored).count();
    assert_eq!((mine, told.len()), (1, 1), "{told:?}");
    assert!(told[0].why.contains("backup"), "{told:?}");
}

/// `d` saves something in `p`, and `to` has it: from then on `to` knows `d`.
async fn greets(d: &Dev, p: &PolicyId, to: &Dev) {
    let path = d.device();
    let hi = bytes::Bytes::from("hi");
    let put = async || d.service.put(p, &path, &hi, &[9; 16], false).await;
    until(60, async || put().await.is_ok()).await;
    let there = async || {
        let kept = to.service.read(p, &path).await;
        kept.is_ok_and(|k| k.is_some())
    };
    until(120, there).await;
}

/// A person made just now, whose store has nothing yet, not their own key's certificate either,
/// joins at the first try.
#[tokio::test(start_paused = true)]
async fn a_new_store_joins_at_once() {
    let w = World::new().await;
    let laptop = w.device("alice", "admin/laptop", &["alice", "bob"]).await;
    let bob = w.kept("bob", "member/phone", &["alice", "bob"]).await;
    let bob = bob.open().await.unwrap();
    let p = laptop.service.create([1; 16], crate::Sharing::Shared).await;
    let p = p.unwrap();
    let code = laptop.service.invite(&p, ndn_join::Offer::default()).await;
    // What the device looked for by itself at its start wasn't there yet.
    tokio::time::sleep(Duration::from_secs(20)).await;
    let _online = w.publishes("bob").await;
    let joined = bob.service.join(&code.unwrap().text).await.unwrap();
    assert_eq!(joined.collection, p);
}

/// An owner's only device is put back to before they let the only other member go. That person's
/// device was never heard here, so nothing tells of it, and they are in again; let go once more
/// they are out, for everybody.
#[tokio::test(start_paused = true)]
async fn so7_who_was_let_go_after_the_backup_is_let_go_again() {
    let w = World::new().await;
    let laptop = w.device("alice", "admin/laptop", &["alice", "bob"]).await;
    let bob = w.device("bob", "member/phone", &["alice", "bob"]).await;
    let who = w.ns("bob");
    let shared = laptop.service.create([1; 16], crate::Sharing::Shared);
    let p = shared.await.unwrap();
    let code = laptop.service.invite(&p, ndn_join::Offer::default()).await;
    bob.service.join(&code.unwrap().text).await.unwrap();
    let backup = laptop.kept.backup();
    let is_in = async |d: &Dev| {
        let members = d.service.parts().policy.members(&p).await.unwrap();
        members.writers.contains(&who)
    };
    laptop.service.let_go(&p, &who, None, None).await.unwrap();
    until(120, async || !is_in(&bob).await).await;
    let kept = laptop.kept.with_disk(backup);
    laptop.service.close().await.unwrap();
    drop(laptop);
    let restored = kept.open().await.unwrap();
    tokio::time::sleep(Duration::from_secs(3_600)).await;
    let gone = restored.service.let_go(&p, &who, None, None).await;
    gone.unwrap();
    tokio::time::sleep(Duration::from_secs(120)).await;
    for d in [&restored, &bob] {
        assert!(!is_in(d).await);
    }
    let put = revoke::put(&restored, &p, "/after", "hers").await;
    put.unwrap();
}

/// The same with somebody else still in it whose device was heard here: that one gives the
/// removal back.
#[tokio::test(start_paused = true)]
async fn so7_whoever_is_left_tells_a_restored_owner() {
    const ALL: &[&str] = &["alice", "bob", "carol"];
    let w = World::new().await;
    let laptop = w.device("alice", "admin/laptop", ALL).await;
    let who = w.ns("bob");
    let shared = laptop.service.create([1; 16], crate::Sharing::Shared);
    let p = shared.await.unwrap();
    let mut joined = Vec::new();
    for person in ["bob", "carol"] {
        let phone = w.device(person, "member/phone", ALL).await;
        let code = laptop.service.invite(&p, ndn_join::Offer::default()).await;
        phone.service.join(&code.unwrap().text).await.unwrap();
        greets(&phone, &p, &laptop).await;
        joined.push(phone);
    }
    tokio::time::sleep(Duration::from_secs(60)).await;
    let backup = laptop.kept.backup();
    let is_in = async |d: &Dev| {
        let members = d.service.parts().policy.members(&p).await.unwrap();
        members.writers.contains(&who)
    };
    laptop.service.let_go(&p, &who, None, None).await.unwrap();
    until(120, async || !is_in(&joined[1]).await).await;
    let kept = laptop.kept.with_disk(backup);
    laptop.service.close().await.unwrap();
    drop(laptop);
    let restored = kept.open().await.unwrap();
    until(900, async || !is_in(&restored).await).await;
}

/// The keys the agent calls suspected are the service's own marks, from the beginning and
/// whenever they change.
#[tokio::test(start_paused = true)]
async fn the_agents_marks_are_in_force_here() {
    let w = World::new().await;
    let kept = w.kept("alice", "admin/laptop", &["alice"]).await;
    let key: Name = format!("{}/admin/phone/KEY/1", w.ns("alice"))
        .parse()
        .unwrap();
    let marks = &kept.agent().marks;
    marks.lock().push((key.clone(), 500));
    let dev = kept.open().await.unwrap();
    let since = || {
        dev.service
            .parts()
            .validator
            .suspect_marks()
            .unwrap()
            .suspected(&key)
    };
    assert_eq!(since(), Some(500));
    let tx = kept.agent().events.lock().clone().unwrap();
    tx.send(Event::Marks(Vec::new())).await.unwrap();
    until(5, async || since().is_none()).await;
    // A clock ahead of this one's: from now on, not refused.
    tx.send(Event::Marks(vec![(key.clone(), u64::MAX)]))
        .await
        .unwrap();
    until(5, async || since() == Some(world::clock())).await;

    // The same mark again, later: what the key signed meanwhile stays suspected.
    let marked = world::clock();
    world::hours_pass(1);
    for (says, then) in [(u64::MAX, marked), (400, 400), (600, 400)] {
        tx.send(Event::Marks(vec![(key.clone(), says)]))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(since(), Some(then), "told {says}");
    }
}

/// The agent carries so many people and no more: the collection that would bring one too many
/// waits, and says so, and the people of the others are carried.
#[tokio::test(start_paused = true)]
async fn a_collection_with_too_many_people_waits_alone() {
    let w = World::new().await;
    let mut kept = w.kept("alice", "admin/laptop", &["alice"]).await;
    kept.crowd = 2;
    let dev = kept.open().await.unwrap();
    let agent = Arc::clone(dev.kept.agent());
    let carried = || {
        agent
            .carried
            .lock()
            .1
            .iter()
            .cloned()
            .collect::<BTreeSet<Name>>()
    };
    let [bob, carol, dora] = ["bob", "carol", "dora"].map(|who| w.ns(who));
    let first = dev.create("0", std::slice::from_ref(&bob)).await.unwrap();
    let second = dev.create("1", std::slice::from_ref(&bob)).await.unwrap();
    let e = dev
        .create("2", &[bob.clone(), carol.clone(), dora.clone()])
        .await;
    assert!(is(&e.unwrap_err(), NextStep::FixLocal, 193));
    // The third one is held, and waits from the next round on.
    dev.let_write(&first, &carol).await.unwrap();
    let both: BTreeSet<Name> = [bob.clone(), carol.clone()].into();
    until(10, async || carried() == both).await;
    dev.let_write(&first, &dora).await.unwrap();
    let waits = || {
        let all = dev.service.collections().into_iter();
        let waiting = all.filter(|c| c.waiting.is_some());
        waiting.map(|c| c.id).collect::<Vec<_>>()
    };
    until(10, async || waits() == [first.clone()]).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let now = carried();
    assert!(now.len() <= 2 && now.contains(&bob), "{now:?}");

    // What the agent didn't take when it changed it is told again.
    *agent.no_carry.lock() = Some(refused("not now"));
    dev.let_write(&second, &dora).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    *agent.no_carry.lock() = None;
    let both: BTreeSet<Name> = [bob, dora].into();
    assert_ne!(carried(), both);
    until(700, async || carried() == both).await;
}

/// Nothing is joined that the agent does not carry, and why is said. As many are followed as the
/// links can name, one's own among them and the list of them; started again with one more, that
/// one says why it waits, and all others are followed by one word to the agent.
#[tokio::test(start_paused = true)]
async fn a_collection_the_agent_does_not_carry_is_not_joined() {
    let w = World::new().await;
    let dev = w.device("bob", "member/phone", &["bob"]).await;
    let theirs = |i: u8| PolicyId {
        owner: w.ns("alice"),
        pid: Name::root().append([i; 16]),
    };
    let me = dev.device();
    let refused = refused("no");
    *dev.kept.agent().no_carry.lock() = Some(refused.clone());
    let e = dev.service.follow(&theirs(0), &[], &me).await.unwrap_err();
    assert_eq!(e, refused);
    assert!(dev.service.collections().is_empty());
    *dev.kept.agent().no_carry.lock() = None;
    let first = dev.create("0", &[]).await.unwrap();
    for i in 2..FOLLOWED_GROUPS_MAX {
        dev.create(&i.to_string(), &[]).await.unwrap();
    }
    let agent = Arc::clone(dev.kept.agent());
    assert_eq!(agent.carried.lock().0.len(), FOLLOWED_GROUPS_MAX);
    let e = dev.service.follow(&theirs(0), &[], &me).await.unwrap_err();
    assert!(is(&e, NextStep::FixLocal, 193), "{e}");
    let e = dev.create("one more", &[]).await.unwrap_err();
    assert!(is(&e, NextStep::FixLocal, 193), "{e}");
    // One followed already is no other one.
    dev.service.follow(&first, &[], &me).await.unwrap();

    let kept = dev.killed().await;
    let asked = agent.asked.load(Ordering::SeqCst);
    let again = kept.open().await.unwrap();
    let all = again.service.collections();
    assert_eq!(all.len(), FOLLOWED_GROUPS_MAX);
    let waiting: Vec<&Refused> = all.iter().filter_map(|c| c.waiting.as_ref()).collect();
    assert!(
        waiting.len() == 1 && is(waiting[0], NextStep::FixLocal, 193),
        "{waiting:?}"
    );
    let asked = agent.asked.load(Ordering::SeqCst) - asked;
    assert!(asked <= 2, "all at once, and not {asked} times");
    // The list of them is never the one that waits.
    let parts = again.service.parts();
    *parts.carried.lock().await = Default::default();
    let mut all: Vec<PolicyId> = again
        .service
        .collections()
        .into_iter()
        .map(|c| c.id)
        .collect();
    let index = parts.index().unwrap();
    all.push(index.clone());
    parts.follow_all(all).await;
    assert!(parts.followed().contains(&index));
}

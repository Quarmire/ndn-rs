//! What the service does for the owner and the readers of its collections without being asked.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use ndn_access::KeyAnswer;
use ndn_join::{CodeState, Offer};
use ndn_packet::Name;
use ndn_policy::PolicyId;
use ndn_refusal::{NextStep, Refused};
use ndn_security::{FOLLOWED_GROUPS_MAX, FOLLOWED_OCTETS_MAX};
use ndn_surface::{Entry, Surfaced as _};
use tokio::sync::oneshot;
use tokio::time::Instant;

use crate::Event;

use super::world::{Dev, Key, World, until};
use super::{heads, is};

/// `d` follows `p` as `from` has it, and holds its policy.
async fn follows(d: &Dev, p: &PolicyId, from: &Dev) {
    let want = heads(from, p).await;
    let done = d.service.follow(p, &want, &from.device()).await;
    done.unwrap();
    until(30, async || heads(d, p).await == want).await;
}

/// sd1: what a stolen device changed is not merged on the word of a trust context this device or
/// its agent holds already: only a fresh one, which names the theft, lets anything be merged.
#[tokio::test(start_paused = true)]
async fn sd1_only_a_fresh_context_lets_a_change_be_merged() {
    let mut w = World::new().await;
    let alice = w.ns("alice");
    let laptop = w.device("alice", "admin/laptop", &["alice"]).await;
    let phone = w.device("alice", "admin/phone", &["alice"]).await;
    let p = laptop.create("notes", &[]).await.unwrap();
    follows(&phone, &p, &laptop).await;
    phone
        .service
        .parts()
        .policy
        .refreshed(&alice, &phone.service.parts().policy.fetching(), 1);
    let theirs = phone.let_write(&p, &w.ns("carol")).await.unwrap();
    until(30, async || {
        heads(&laptop, &p).await.contains(theirs.name())
    })
    .await;

    let me = laptop.service.parts();
    let agent = laptop.kept.agent();
    let merges = async || {
        let (of, _) = me.policy.merge_base(&p).await.unwrap();
        of.contains(&theirs)
    };
    agent.offline.store(true, Ordering::SeqCst);
    assert!(me.refresh(&alice).await.is_err());
    assert!(!merges().await, "nobody answered");

    // The network has the version that names the theft; the agent has not given it yet.
    let person = w.people.get_mut("alice").unwrap();
    person.revoked.push(phone.kept.agent().key_name());
    person.publish();
    agent.offline.store(false, Ordering::SeqCst);
    agent.fresh.lock().insert(alice.clone(), 2);
    let e = me.refresh(&alice).await.unwrap_err();
    assert!(is(&e, NextStep::RetryLater, 197), "{e}");
    assert!(!merges().await, "the version held is not the fresh one");

    let (contexts, now) = (agent.contexts.clone(), w.contexts(&["alice"]));
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(1)).await;
        contexts.send_replace(now);
    });
    me.refresh(&alice).await.unwrap();
    assert!(!heads(&laptop, &p).await.contains(theirs.name()));
    assert!(!merges().await);
}

/// sd1, somebody the agent doesn't keep: the network is asked for what is fresh, and what a
/// cache has doesn't count. The certificate of their key comes too.
#[tokio::test(start_paused = true)]
async fn sd1_a_person_the_agent_does_not_keep_is_asked_of_the_network() {
    let mut w = World::new().await;
    let alice = w.ns("alice");
    let bob = w.device("bob", "member/phone", &["bob"]).await;
    let me = bob.service.parts();
    let e = me.refresh(&alice).await.unwrap_err();
    assert!(is(&e, NextStep::RetryLater, 197), "{e}");

    let version = || {
        let held = me.validator.keyring().held(&alice);
        held.map(|c| c.version())
    };
    let online = w.publishes("alice").await;
    me.refresh(&alice).await.unwrap();
    assert_eq!(version(), Some(1));
    drop(online);

    let person = w.people.get_mut("alice").unwrap();
    person.revoked.push(person.enc_key());
    person.change_key(2).await;
    person.publish();
    assert!(me.refresh(&alice).await.is_err(), "nobody answers");
    let _online = w.publishes("alice").await;
    me.refresh(&alice).await.unwrap();
    assert_eq!(version(), Some(2));
    let now = me.keys.current(&alice).await;
    let of = w.people["alice"].enc_key();
    assert!(matches!(&now, KeyAnswer::Key(k) if k.key == of), "{now:?}");
    // It is kept.
    let kept = bob.kept.clone();
    bob.service.close().await.unwrap();
    drop(bob);
    let again = kept.open().await.unwrap();
    let held = again.service.parts().validator.keyring().held(&alice);
    assert_eq!(held.map(|c| c.version()), Some(2));
}

/// A kit that the root alone added beside another counts no more after a restart than before it,
/// so no recovery with it is taken; where the version that lists it is the first one held here it
/// counts, after a restart too.
#[tokio::test(start_paused = true)]
async fn wy13_a_restart_makes_no_kit_count() {
    for first_held in [1, 2] {
        let mut w = World::new().await;
        let alice = w.ns("alice");
        let bob = w.device("bob", "member/phone", &["bob"]).await;
        let person = w.people.get_mut("alice").unwrap();
        person.another_kit().await;
        if first_held == 1 {
            let online = w.publishes("alice").await;
            bob.service.parts().refresh(&alice).await.unwrap();
            drop(online);
        }
        w.people.get_mut("alice").unwrap().publish();
        let online = w.publishes("alice").await;
        bob.service.parts().refresh(&alice).await.unwrap();
        drop(online);
        let kept = bob.kept.clone();
        bob.service.close().await.unwrap();
        drop(bob);
        let bob = kept.open().await.unwrap();
        let held = bob.service.parts().validator.keyring().held(&alice);
        assert_eq!(held.map(|c| c.version()), Some(2), "it is kept");

        let main = alice
            .clone()
            .append("member")
            .append("new")
            .append("KEY")
            .append("1");
        let person = w.people.get_mut("alice").unwrap();
        person.recovers(&main, Vec::new()).await;
        let _online = w.publishes("alice").await;
        let taken = bob.service.parts().refresh(&alice).await;
        let held = bob.service.parts().validator.keyring().held(&alice);
        let held = held.unwrap().version();
        match first_held {
            1 => assert!(taken.is_err() && held == 2, "{taken:?}, v{held}"),
            _ => assert!(taken.is_ok() && held == 3, "{taken:?}, v{held}"),
        }
    }
}

/// Alice made her recovery kit with version 2; version 3 is the newest.
fn made_a_kit_later(w: &mut World, who: &str) {
    let person = w.people.get_mut(who).unwrap();
    person.contexts.clear();
    person.no_kit = true;
    person.publish();
    person.no_kit = false;
    person.publish();
    person.publish();
}

fn new_main(person: &Name) -> Name {
    let device = person.clone().append("member").append("new");
    device.append("KEY").append("1")
}

/// A store that a program kept which didn't know where a history starts: the first version and a
/// later one. The recovery is taken with the kit that came in between.
#[tokio::test(start_paused = true)]
async fn a_store_an_older_program_kept_follows_a_recovery() {
    let mut w = World::new().await;
    let alice = w.ns("alice");
    let bob = w.device("bob", "member/phone", &["bob"]).await;
    made_a_kit_later(&mut w, "alice");
    let online = w.publishes("alice").await;
    bob.service.parts().refresh(&alice).await.unwrap();
    drop(online);
    let kept = bob.kept.clone();
    bob.service.close().await.unwrap();
    drop(bob);
    {
        let disk = kept.disk();
        let of = |what: &str| crate::store::record(what);
        for (at, _) in disk.scan_under(&of("starts"), 0) {
            disk.remove(&at);
        }
        let versions = disk.scan_under(&of("context"), 0);
        let versions: Vec<_> = versions.into_iter().map(|(at, _)| at).collect();
        // As they are kept: the one that brought the kit isn't.
        let last = |at: &Name| {
            u64::from_be_bytes(
                at.components().last().unwrap().value[..]
                    .try_into()
                    .unwrap(),
            )
        };
        for at in versions.iter().filter(|at| last(at) == 2) {
            disk.remove(at);
        }
        let kept: Vec<u64> = versions.iter().map(last).filter(|v| *v != 2).collect();
        assert_eq!(kept, [1, 3]);
        disk.sync().unwrap();
    }
    let person = w.people.get_mut("alice").unwrap();
    person.recovers(&new_main(&alice), Vec::new()).await;
    let _online = w.publishes("alice").await;
    for _ in ["at the first start", "after another"] {
        let bob = kept.open().await.unwrap();
        bob.service.parts().refresh(&alice).await.unwrap();
        let held = bob.service.parts().validator.keyring().held(&alice);
        assert_eq!(held.unwrap().version(), 4);
        bob.service.close().await.unwrap();
    }
}

/// An agent may keep only the first version of a person's context and the newest. A recovery that
/// it took is taken here on its word.
#[tokio::test(start_paused = true)]
async fn a_recovery_the_agent_took_is_taken_over_a_gap() {
    let mut w = World::new().await;
    let (alice, bob) = (w.ns("alice"), w.ns("bob"));
    for who in ["alice", "bob"] {
        made_a_kit_later(&mut w, who);
        w.people.get_mut(who).unwrap().contexts[1] = w.people[who].contexts[0].clone();
    }
    let laptop = w.device("alice", "admin/laptop", &["alice", "bob"]).await;
    for (who, ns) in [("alice", &alice), ("bob", &bob)] {
        let person = w.people.get_mut(who).unwrap();
        person.recovers(&new_main(ns), Vec::new()).await;
    }
    let now = w.contexts(&["alice", "bob"]);
    laptop.kept.agent().contexts.send_replace(now);
    let version = |of: &Name| {
        let keyring = laptop.service.parts().validator.keyring().clone();
        keyring.held(of).unwrap().version()
    };
    until(60, async || version(&bob) == 4).await;
    until(60, async || version(&alice) == 4).await;
}

/// Somebody who was never met is let in by a code, and both write. The links hear of it, and of
/// all of it again when they lost it.
#[tokio::test(start_paused = true)]
async fn a_code_lets_somebody_in_and_the_links_hear_of_it() {
    let w = World::new().await;
    let alice = w.device("alice", "admin/laptop", &["alice"]).await;
    let bob = w.device("bob", "member/phone", &["bob"]).await;
    let p = alice.create("notes", &[]).await.unwrap();
    let code = alice.service.invite(&p, Offer::default()).await.unwrap();
    let joined = bob.service.join(&code.text).await.unwrap();
    assert_eq!(joined.collection, p);
    until(30, async || bob.put(&p, "/a", &[], "hi").await.is_ok()).await;
    until(30, async || !alice.stands(&p, "/a").await.is_empty()).await;
    let state = || alice.service.codes().unwrap()[0].state.clone();
    let person = w.ns("bob");
    until(10, async || {
        state()
            == CodeState::Used {
                person: person.clone(),
            }
    })
    .await;
    let (_, carried) = alice.kept.agent().carried.lock().clone();
    assert!(carried.contains(&person));

    let agent = alice.kept.agent();
    let folder = p.prefix();
    let grants = || {
        let all = agent.entries.lock();
        let of = |e: &&Entry| matches!(e, Entry::Grant(g) if g.person == person);
        all.iter().filter(of).count()
    };
    let policy = heads(&alice, &p).await.remove(0);
    let served = async || grants() > 0 && agent.table.peer_may_ask(&folder, &policy);
    until(10, served).await;

    // Two commands get lost: nothing is let through meanwhile, then all of it again.
    agent.no_links.store(2, Ordering::SeqCst);
    agent.entries.lock().clear();
    alice.put(&p, "/b", &[], "more").await.unwrap();
    until(10, async || agent.no_links.load(Ordering::SeqCst) == 0).await;
    until(30, served).await;
}

/// Who was let go hears of it for as long as it says so, though the links lost it meanwhile.
#[tokio::test(start_paused = true)]
async fn a_departure_is_told_again_when_the_links_lost_it() {
    let w = World::new().await;
    let alice = w.device("alice", "admin/laptop", &["alice"]).await;
    let bob = w.device("bob", "member/phone", &["bob"]).await;
    let p = alice.create("notes", &[]).await.unwrap();
    let code = alice.service.invite(&p, Offer::default()).await.unwrap();
    bob.service.join(&code.text).await.unwrap();
    let agent = alice.kept.agent();
    let departed = async || {
        let all = agent.entries.lock();
        all.iter().any(|e| matches!(e, Entry::Departure(_)))
    };
    let granted = async || {
        let all = agent.entries.lock();
        all.iter().any(|e| matches!(e, Entry::Grant(_)))
    };
    until(30, granted).await;
    alice.lets_go(&p, &w.ns("bob")).await;
    until(30, departed).await;

    for over in [false, true] {
        if over {
            super::world::hours_pass(24 * 365);
        }
        agent.no_links.store(1, Ordering::SeqCst);
        agent.entries.lock().clear();
        // Something to tell the links.
        let q = alice.create(&format!("{over}"), &[]).await.unwrap();
        alice.service.invite(&q, Offer::default()).await.unwrap();
        until(10, async || agent.no_links.load(Ordering::SeqCst) == 0).await;
        tokio::time::sleep(Duration::from_secs(30)).await;
        assert_eq!(departed().await, !over);
    }
}

/// What the links let nothing of through is asked for again as soon as they do, and not after
/// the pause it had come to.
#[tokio::test(start_paused = true)]
async fn what_the_links_held_back_is_asked_for_at_once() {
    let w = World::new().await;
    let alice = w.device("alice", "admin/laptop", &["alice"]).await;
    let bob = w.device("bob", "member/phone", &["bob"]).await;
    let p = alice.create("notes", &[]).await.unwrap();
    let code = alice.service.invite(&p, Offer::default()).await.unwrap();
    bob.service.join(&code.text).await.unwrap();
    until(30, async || bob.put(&p, "/a", &[], "hi").await.is_ok()).await;
    // Made while Bob is off, and gone before he is there again.
    let kept = bob.kept.clone();
    bob.service.close().await.unwrap();
    drop(bob);
    let v = alice.put(&p, "/b", &[], "late").await.unwrap();
    let store = |d: &Dev| d.service.parts().objects.store().fetch(v.name()).unwrap();
    let wire = store(&alice).unwrap();
    let from = alice.device();
    let _off = alice.killed().await;

    let bob = kept.open().await.unwrap();
    let agent = Arc::clone(bob.kept.agent());
    let want = [v.name().clone()];
    bob.service.follow(&p, &want, &from).await.unwrap();
    let q = bob.create("own", &[]).await.unwrap();
    let open = bob.service.invite(&q, Offer::default()).await.unwrap();
    tokio::time::sleep(Duration::from_secs(200)).await;
    assert!(store(&bob).is_none());
    let before = agent.commands.load(Ordering::SeqCst);
    let took = Arc::clone(&agent);
    let when = move || took.commands.load(Ordering::SeqCst) > before;
    let _there = w.gives(wire, when).await;
    // The links lose everything, and are told again.
    agent.no_links.store(1, Ordering::SeqCst);
    bob.service.close_code(&open.id).await.unwrap();
    until(10, async || agent.commands.load(Ordering::SeqCst) > before).await;
    // An ask that is on its way to nobody when they do is waited for, and made once more.
    until(15, async || store(&bob).is_some()).await;
}

/// A departure a peer tells of is taken only of a collection joined here.
#[tokio::test(start_paused = true)]
async fn a_departure_nobody_can_say_is_refused() {
    let w = World::new().await;
    let bob = w.device("bob", "member/phone", &["bob"]).await;
    let tx = bob.kept.agent().events.lock().clone().unwrap();
    let (answer, said) = oneshot::channel();
    let folder: Name = format!("{}/32=pol/x", w.ns("alice")).parse().unwrap();
    let departed = Event::Departed {
        from: w.ns("alice").append("admin").append("laptop"),
        version: folder.clone().append("y"),
        folder,
        answer,
    };
    tx.send(departed).await.unwrap();
    assert!(said.await.unwrap().is_err());
}

/// sd2: a join that gave up on taking somebody in takes in nobody, however late the agent does
/// it, and also when it says nothing or its answers get lost. The next try goes through.
#[tokio::test(start_paused = true)]
async fn sd2_an_adoption_given_up_on_takes_in_nobody() {
    let late = Some(Duration::from_secs(7));
    for (thinks, unheard) in [(late, 0), (None, 0), (late, 2)] {
        let w = World::new().await;
        let alice = w.device("alice", "admin/laptop", &["alice"]).await;
        let bob = w.device("bob", "member/phone", &["bob"]).await;
        let p = alice.create("notes", &[]).await.unwrap();
        let code = alice.service.invite(&p, Offer::default()).await.unwrap();
        let agent = bob.kept.agent();
        {
            let mut keeps = agent.keeps.lock();
            (keeps.thinks, keeps.unheard) = (thinks, unheard);
        }
        let e = bob.service.join(&code.text).await.unwrap_err();
        assert_eq!(e.reason.next(), NextStep::RetryLater, "{e}");
        let undone = async || {
            let keeps = agent.keeps.lock();
            keeps.unheard == 0 && !keeps.void.is_empty()
        };
        until(30, undone).await;
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert!(agent.keeps.lock().by_id.is_empty(), "{thinks:?} {unheard}");
        let keyring = bob.service.parts().validator.keyring();
        assert!(keyring.held(&w.ns("alice")).is_none());

        agent.keeps.lock().thinks = Some(Duration::ZERO);
        bob.service.join(&code.text).await.unwrap();
        assert_eq!(agent.keeps.lock().by_id.len(), 1);
    }
}

/// sd7: one collection too many is refused before anybody is asked, or taken in.
#[tokio::test(start_paused = true)]
async fn sd7_a_collection_too_many_is_not_joined() {
    let w = World::new().await;
    let alice = w.device("alice", "admin/laptop", &["alice"]).await;
    let bob = w.device("bob", "member/phone", &["bob"]).await;
    let p = alice.create("notes", &[]).await.unwrap();
    let code = alice.service.invite(&p, Offer::default()).await.unwrap();
    // Beside the list of them.
    for i in 1..FOLLOWED_GROUPS_MAX {
        let other = PolicyId {
            owner: w.ns("carol"),
            pid: Name::root().append([i as u8; 16]),
        };
        bob.service
            .follow(&other, &[], &bob.device())
            .await
            .unwrap();
    }
    let e = bob.service.join(&code.text).await.unwrap_err();
    assert!(is(&e, NextStep::FixLocal, 193), "{e}");
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(bob.kept.agent().keeps.lock().by_id.is_empty());
    assert_eq!(alice.service.codes().unwrap()[0].state, CodeState::Open);
}

/// sd7: also one whose name the links have no room left for. Started again with such a one held,
/// that one says why it waits, and no other does.
#[tokio::test(start_paused = true)]
async fn sd7_a_collection_with_too_long_a_name_is_not_joined() {
    let w = World::new().await;
    let alice = w.device("alice", "admin/laptop", &["alice"]).await;
    let bob = w.device("bob", "member/phone", &["bob"]).await;
    let p = alice.create("notes", &[]).await.unwrap();
    let code = alice.service.invite(&p, Offer::default()).await.unwrap();
    let mine = bob.create("mine", &[]).await.unwrap();
    // Of others, whose names are long: seven take nearly all the room.
    let long = |i: u8, octets: usize| PolicyId {
        owner: Name::root().append(vec![b'x'; octets]),
        pid: Name::root().append([i; 16]),
    };
    let me = bob.device();
    let follow = async |p: &PolicyId| bob.service.follow(p, &[], &me).await;
    for i in 0..6 {
        follow(&long(i, 5_000)).await.unwrap();
    }
    let used: usize = {
        let carried = bob.kept.agent().carried.lock();
        carried.0.iter().map(|g| g.encode_to_tlv().len()).sum()
    };
    follow(&long(6, FOLLOWED_OCTETS_MAX - used - 60))
        .await
        .unwrap();
    let e = follow(&long(7, 5_000)).await.unwrap_err();
    assert!(is(&e, NextStep::FixLocal, 193), "{e}");
    assert!(e.why.contains("names"), "{e}");
    let e = bob.service.join(&code.text).await.unwrap_err();
    assert!(is(&e, NextStep::FixLocal, 193), "{e}");
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(bob.kept.agent().keeps.lock().by_id.is_empty());
    assert_eq!(alice.service.codes().unwrap()[0].state, CodeState::Open);

    // As at a start: one's own first, though all are more than the room.
    let parts = bob.service.parts();
    *parts.carried.lock().await = Default::default();
    let mut all: Vec<PolicyId> = (0..8).map(|i| long(i, 5_000)).collect();
    all.push(mine.clone());
    parts.follow_all(all).await;
    let of = bob.service.collections();
    let waits = |p: &PolicyId| of.iter().find(|c| c.id == *p).unwrap().waiting.clone();
    assert_eq!(waits(&mine), None);
    let waiting: Vec<Refused> = (0..8).filter_map(|i| waits(&long(i, 5_000))).collect();
    assert!(
        waiting.len() == 2 && waiting.iter().all(|e| is(e, NextStep::FixLocal, 193)),
        "{waiting:?}"
    );
}

/// sd7: what the agent carries of none is no reason to keep all others from being carried.
#[tokio::test(start_paused = true)]
async fn sd7_one_the_agent_refuses_keeps_no_other_waiting() {
    let w = World::new().await;
    let bob = w.device("bob", "member/phone", &["bob"]).await;
    let of = |i: u8| PolicyId {
        owner: w.ns("carol"),
        pid: Name::root().append([i; 16]),
    };
    *bob.kept.agent().never.lock() = Some(ndn_notice::group_of(&of(1)));
    bob.service
        .parts()
        .follow_all((0..3).map(of).collect())
        .await;
    let all = bob.service.collections();
    let waiting: Vec<&PolicyId> = (all.iter().filter(|c| c.waiting.is_some()))
        .map(|c| &c.id)
        .collect();
    assert_eq!((all.len(), waiting), (3, vec![&of(1)]));
}

/// sd8: a private collection invites nobody.
#[tokio::test(start_paused = true)]
async fn sd8_a_private_collection_invites_nobody() {
    let w = World::new().await;
    let alice = w.device("alice", "admin/laptop", &["alice"]).await;
    let p = PolicyId {
        owner: w.ns("alice"),
        pid: Name::root().append([1; 16]).append("private"),
    };
    let e = alice
        .service
        .invite(&p, Offer::default())
        .await
        .unwrap_err();
    assert!(is(&e, NextStep::FixRequest, 193), "{e}");
    assert!(alice.service.codes().unwrap().is_empty());
}

const EVERYBODY: &[&str] = &["alice", "bob", "carol", "dora"];

/// `who` has another encryption key from now on, and revokes the last one if `revokes`; `knows`
/// are told by their agents.
async fn changes_key(w: &mut World, who: &'static str, n: u64, revokes: bool, knows: &[&Dev]) {
    let person = w.people.get_mut(who).unwrap();
    if revokes {
        person.revoked.push(person.enc_key());
    }
    person.change_key(n).await;
    person.publish();
    for d in knows {
        let now = w.contexts(EVERYBODY);
        d.kept.agent().contexts.send_replace(now);
    }
}

/// Bob recovered in a way the agent couldn't check, and the person said that it is him: the line
/// it keeps then has fewer versions than the one before, and is held here in its place, also
/// after a restart.
#[tokio::test(start_paused = true)]
async fn wy13_another_line_of_the_agent_s_replaces_the_one_held() {
    let mut w = World::new().await;
    let bob = w.ns("bob");
    let of = |who: &str| {
        let device = bob.clone().append("member").append(who);
        device.append("KEY").append("1")
    };
    let first = w.people["bob"].contexts.len();
    for who in ["a", "b"] {
        let person = w.people.get_mut("bob").unwrap();
        person.revoked.push(of(who));
        person.publish();
    }
    let laptop = w.device("alice", "admin/laptop", EVERYBODY).await;
    let held = |d: &Dev| {
        let keyring = d.service.parts().validator.keyring().clone();
        let held = keyring.held(&bob).unwrap();
        (
            held.version(),
            held.is_revoked(&of("a")),
            held.is_revoked(&of("c")),
        )
    };
    assert_eq!(held(&laptop), (first as u64 + 2, true, false));

    let person = w.people.get_mut("bob").unwrap();
    person.contexts.truncate(first);
    person.revoked = vec![of("c")];
    person.publish();
    let now = w.contexts(EVERYBODY);
    laptop.kept.agent().contexts.send_replace(now);
    until(60, async || {
        held(&laptop) == (first as u64 + 1, false, true)
    })
    .await;
    let laptop = laptop.killed().await.open().await.unwrap();
    assert_eq!(held(&laptop), (first as u64 + 1, false, true));
}

fn minutes(n: u64) -> Duration {
    Duration::from_secs(60 * n)
}

/// sd3: everyone's context is fetched anew every ten minutes, and a collection the agent did not
/// carry at first is tried again.
#[tokio::test(start_paused = true)]
async fn sd3_the_round() {
    let w = World::new().await;
    let _online = w.publishes("bob").await;
    let laptop = w.device("alice", "admin/laptop", EVERYBODY).await;
    let p = laptop.create_shared("notes", &[]).await.unwrap();
    laptop.list(&p, &[w.ns("bob")]).await.unwrap();
    let kept = laptop.kept.clone();
    laptop.service.close().await.unwrap();
    drop(laptop);

    let agent = Arc::clone(kept.agent());
    *agent.no_carry.lock() = Some(super::refused("no"));
    let again = kept.open().await.unwrap();
    assert!(again.service.collections()[0].waiting.is_some());
    tokio::time::sleep(minutes(1)).await;
    *agent.no_carry.lock() = None;
    agent.refreshed.lock().clear();
    let count = |who: &str| {
        let all = agent.refreshed.lock();
        all.iter().filter(|x| **x == w.ns(who)).count()
    };
    tokio::time::sleep(minutes(31)).await;
    assert_eq!(again.service.collections()[0].waiting, None);
    assert!((3..=4).contains(&count("bob")), "{}", count("bob"));
    assert!((3..=4).contains(&count("alice")), "{}", count("alice"));
    assert_eq!(count("carol"), 0, "she is in none");
}

/// sd9: a reader who had no key gets one once they have, though another one still has none, and
/// nobody loses theirs: while the certificate of a reader's key isn't to be had, the list stays.
#[tokio::test(start_paused = true)]
async fn sd9_a_reader_without_a_key_gets_one_later() {
    let mut w = World::new().await;
    for who in ["bob", "dora"] {
        let person = w.people.get_mut(who).unwrap();
        person.unlisted = true;
        person.publish();
    }
    let laptop = w.device("alice", "admin/laptop", EVERYBODY).await;
    let p = laptop.create_shared("notes", &[]).await.unwrap();
    let me = laptop.service.parts();
    let packets = || {
        let of = ndn_access::key_list_prefix(&p.owner, &ndn_access::lid_of(&p));
        me.objects.store().held(&of).len()
    };
    let all = [w.ns("bob"), w.ns("carol"), w.ns("dora")];
    laptop.list(&p, &all).await.unwrap();
    let keyless = async || me.access.keyless(&p).await.unwrap().len();
    assert_eq!(keyless().await, 2);
    let first = laptop.lists(&p).await;

    let bob = w.people.get_mut("bob").unwrap();
    bob.unlisted = false;
    changes_key(&mut w, "bob", 2, false, &[&laptop]).await;
    let _bob = w.publishes("bob").await;
    tokio::time::sleep(minutes(25)).await;
    assert_eq!(laptop.lists(&p).await, first, "carol would lose hers");

    // Her key's certificate comes: she gets a packet to the list there is, then he to a new one.
    let before = packets();
    let _carol = w.publishes("carol").await;
    until(11 * 60, async || keyless().await == 1).await;
    assert!(packets() > before);
    let now = laptop.lists(&p).await;
    assert_ne!(now, first);
    assert_eq!(me.access.agreed(&p).await.unwrap().len(), 3);
    tokio::time::sleep(minutes(30)).await;
    assert_eq!(laptop.lists(&p).await, now, "and that is all");
}

/// sd9: who is in and whose key isn't to be had when the list is made gets theirs to that very
/// list soon after it is, and not only when everybody is looked at again after ten minutes.
#[tokio::test(start_paused = true)]
async fn sd9_who_is_in_without_a_key_is_served_soon_after_it_is_there() {
    let w = World::new().await;
    let laptop = w.device("alice", "admin/laptop", EVERYBODY).await;
    let p = laptop.create_shared("notes", &[]).await.unwrap();
    let me = laptop.service.parts();
    laptop.list(&p, &[w.ns("carol")]).await.unwrap();
    let list = laptop.lists(&p).await;
    let unserved = async || me.access.unserved(&p).await.unwrap();
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(unserved().await, [w.ns("carol")]);
    let _carol = w.publishes("carol").await;
    until(100, async || unserved().await.is_empty()).await;
    assert_eq!(laptop.lists(&p).await, list, "nobody's key is taken for it");
}

/// What somebody made up for the certificate of a person's CA isn't kept: it would be looked at
/// each time, and only more of them. The one their root made is.
#[tokio::test(start_paused = true)]
async fn sd9_only_a_genuine_issuer_is_kept() {
    let w = World::new().await;
    let laptop = w.device("alice", "admin/laptop", EVERYBODY).await;
    let me = laptop.service.parts();
    let bob = w.ns("bob");
    let ca = Key::new(bob.clone().append("CA").append("KEY").append("ca"));
    let made = async |by: &Key, version: u64| {
        let name = ca.name.clone().append("NA").append_version(version);
        let by = by.signer();
        let wire = ndn_security::encode_cert_data(&name, &ca.raw(), &by, 0, u64::MAX).await;
        (name, wire.unwrap())
    };
    let (_, theirs) = made(&w.people["bob"].root, 1).await;
    let (name, made_up) = made(&ca, 2).await;
    me.keep_certificate(&bob, made_up).unwrap_err();
    assert_eq!(me.objects.store().fetch(&name).unwrap(), None);
    me.keep_certificate(&bob, theirs).unwrap();
    assert_eq!(me.objects.store().held(&ca.name).len(), 1);
}

/// sd4: a list that a reader's revocation made stale is made anew with the same readers, at once
/// by the device that signed it, and by another one only after ten minutes. A key that is only
/// replaced changes nothing.
#[tokio::test(start_paused = true)]
async fn sd4_one_device_makes_a_stale_list_anew() {
    let mut w = World::new().await;
    let _carol = w.publishes("carol").await;
    let laptop = w.device("alice", "admin/laptop", EVERYBODY).await;
    let phone = w.device("alice", "admin/phone", EVERYBODY).await;
    let p = laptop.create_shared("notes", &[]).await.unwrap();
    let online = w.publishes("bob").await;
    let readers = [w.ns("bob"), w.ns("carol")];
    for d in [&laptop, &phone] {
        for x in &readers {
            d.service.parts().refresh(x).await.unwrap();
        }
    }
    laptop.list(&p, &readers).await.unwrap();
    follows(&phone, &p, &laptop).await;
    let first = laptop.lists(&p).await;
    let old = w.people["bob"].enc_key();
    drop(online);

    changes_key(&mut w, "bob", 2, false, &[&laptop, &phone]).await;
    let online = w.publishes("bob").await;
    tokio::time::sleep(minutes(30)).await;
    assert_eq!(laptop.lists(&p).await, first, "a key replaced");
    drop(online);

    w.people.get_mut("bob").unwrap().revoked.push(old);
    changes_key(&mut w, "bob", 3, false, &[&laptop, &phone]).await;
    let online = w.publishes("bob").await;
    until(30, async || laptop.lists(&p).await != first).await;
    let second = laptop.lists(&p).await;
    until(30, async || phone.lists(&p).await == second).await;
    tokio::time::sleep(minutes(30)).await;
    for d in [&laptop, &phone] {
        assert_eq!(d.lists(&p).await, second, "one device did it");
        assert!(!d.service.parts().access.stale(&p).await.unwrap());
        assert_eq!(d.service.parts().access.agreed(&p).await.unwrap().len(), 2);
        assert!(
            d.service
                .parts()
                .access
                .keyless(&p)
                .await
                .unwrap()
                .is_empty()
        );
    }
    drop(online);

    // The laptop is off.
    tokio::time::sleep(minutes(120)).await;
    laptop.service.close().await.unwrap();
    changes_key(&mut w, "bob", 5, true, &[&phone]).await;
    let _online = w.publishes("bob").await;
    tokio::time::sleep(minutes(9)).await;
    assert_eq!(phone.lists(&p).await, second);
    until(120, async || phone.lists(&p).await != second).await;
}

/// sw12: the owner saves within 2 s on whichever device, without a network, however often a reader
/// took keys back and whichever device made the last list. Until somebody saves nothing is made
/// before its time; made on two devices at once it becomes one.
#[tokio::test(start_paused = true)]
async fn sw12_an_owner_saves_though_the_list_is_stale() {
    let mut w = World::new().await;
    let laptop = w.device("alice", "admin/laptop", EVERYBODY).await;
    let phone = w.device("alice", "admin/phone", EVERYBODY).await;
    let p = laptop.create_shared("notes", &[]).await.unwrap();
    let online = w.publishes("bob").await;
    let bob = w.ns("bob");
    for d in [&laptop, &phone] {
        d.service.parts().refresh(&bob).await.unwrap();
    }
    laptop.list(&p, std::slice::from_ref(&bob)).await.unwrap();
    follows(&phone, &p, &laptop).await;
    let first = laptop.lists(&p).await;
    drop(online);
    changes_key(&mut w, "bob", 2, true, &[&laptop, &phone]).await;
    let online = w.publishes("bob").await;
    until(60, async || laptop.lists(&p).await != first).await;
    let second = laptop.lists(&p).await;
    until(60, async || phone.lists(&p).await == second).await;
    phone.service.parts().refresh(&w.ns("alice")).await.unwrap();
    drop(online);

    changes_key(&mut w, "bob", 3, true, &[&laptop, &phone]).await;
    for d in [&laptop, &phone] {
        d.kept.agent().offline.store(true, Ordering::SeqCst);
    }
    tokio::time::sleep(minutes(5)).await;
    for d in [&laptop, &phone] {
        assert_eq!(d.lists(&p).await, second, "before its time");
        assert!(d.service.parts().access.stale(&p).await.unwrap());
    }
    let path: Name = "/a".parse().unwrap();
    let value = bytes::Bytes::from_static(b"x");
    let saves = async |d: &Dev, id: u8| {
        let begun = Instant::now();
        let saved = d.service.put(&p, &path, &value, &[id; 16], false).await;
        assert!(saved.unwrap().is_some());
        assert!(begun.elapsed() <= Duration::from_secs(2));
    };
    tokio::join!(saves(&laptop, 1), saves(&phone, 2));
    for d in [&laptop, &phone] {
        d.kept.agent().offline.store(false, Ordering::SeqCst);
        assert_ne!(d.lists(&p).await, second);
    }
    until(20 * 60, async || {
        let (a, b) = (laptop.lists(&p).await, phone.lists(&p).await);
        a.len() == 1 && a == b
    })
    .await;
    for d in [&laptop, &phone] {
        let access = &d.service.parts().access;
        assert!(!access.stale(&p).await.unwrap());
        assert_eq!(access.agreed(&p).await.unwrap().len(), 1);
    }
}

/// sd5: a reader who revokes again and again makes the owner sign at most once an hour, then
/// ever more rarely. Until then nobody seals under the stale list.
#[tokio::test(start_paused = true)]
async fn sd5_one_reader_is_heeded_once_an_hour() {
    let mut w = World::new().await;
    let laptop = w.device("alice", "admin/laptop", EVERYBODY).await;
    let p = laptop.create_shared("notes", &[]).await.unwrap();
    let access = &laptop.service.parts().access;
    let mut online = w.publishes("bob").await;
    laptop.service.parts().refresh(&w.ns("bob")).await.unwrap();
    laptop.list(&p, &[w.ns("bob")]).await.unwrap();
    let mut key = 1;
    for wait in [0, 60, 120, 240] {
        let before = laptop.lists(&p).await;
        key += 1;
        drop(online);
        changes_key(&mut w, "bob", key, true, &[&laptop]).await;
        online = w.publishes("bob").await;
        if wait > 0 {
            tokio::time::sleep(minutes(wait - 5)).await;
            assert_eq!(laptop.lists(&p).await, before, "within {wait} min");
            assert!(access.stale(&p).await.unwrap());
        }
        until(10 * 60, async || laptop.lists(&p).await != before).await;
        until(10, async || !access.stale(&p).await.unwrap()).await;
    }
}

/// sd5: also when the service is started again in between; not longer when the clock went back,
/// and at once when it was off for long.
#[tokio::test(start_paused = true)]
async fn sd5_the_hour_outlives_the_service() {
    let mut w = World::new().await;
    let mut laptop = w.device("alice", "admin/laptop", EVERYBODY).await;
    let p = laptop.create_shared("notes", &[]).await.unwrap();
    let mut online = w.publishes("bob").await;
    laptop.service.parts().refresh(&w.ns("bob")).await.unwrap();
    laptop.list(&p, &[w.ns("bob")]).await.unwrap();
    // How long the service is off (h), and how long it waits then at least (min).
    for (key, (off, wait)) in (2..).zip([(0, 0), (0, 55), (9, 0)]) {
        let before = laptop.lists(&p).await;
        let kept = laptop.kept.clone();
        laptop.service.close().await.unwrap();
        drop(laptop);
        super::world::hours_pass(off);
        drop(online);
        changes_key(&mut w, "bob", key, true, &[]).await;
        kept.agent().contexts.send_replace(w.contexts(EVERYBODY));
        online = w.publishes("bob").await;
        laptop = kept.open().await.unwrap();
        if wait > 0 {
            tokio::time::sleep(minutes(wait)).await;
            assert_eq!(laptop.lists(&p).await, before, "started again");
        }
        until(10 * 60, async || laptop.lists(&p).await != before).await;
        tokio::time::sleep(minutes(2)).await;
    }
}

/// Two devices of the owner's make a list for the same people at the same moment: one of them
/// makes one of the two, and nobody is asked.
#[tokio::test(start_paused = true)]
async fn lists_made_apart_for_the_same_people_become_one() {
    let w = World::new().await;
    let (laptop, phone, _tablet) = three(&w).await;
    let p = laptop.1.clone();
    let (laptop, phone) = (laptop.0, phone);
    let who = [w.ns("bob"), w.ns("carol")];
    let (a, b) = tokio::join!(laptop.list(&p, &who), phone.list(&p, &who));
    a.and(b).unwrap();
    let mut apart = false;
    until(60, async || {
        apart |= laptop.lists(&p).await.len() > 1;
        let (a, b) = (laptop.lists(&p).await, phone.lists(&p).await);
        apart && a.len() == 1 && a == b
    })
    .await;
    assert!(laptop.service.splits().borrow().is_empty());
}

/// Three devices of alice's that hold one collection bob reads.
async fn three(w: &World) -> ((Dev, PolicyId), Dev, Dev) {
    let laptop = w.device("alice", "admin/laptop", EVERYBODY).await;
    let phone = w.device("alice", "admin/phone", EVERYBODY).await;
    let tablet = w.device("alice", "admin/tablet", EVERYBODY).await;
    let p = laptop.create_shared("notes", &[]).await.unwrap();
    laptop.list(&p, &[w.ns("bob")]).await.unwrap();
    for d in [&phone, &tablet] {
        follows(d, &p, &laptop).await;
        d.service.parts().refresh(&w.ns("alice")).await.unwrap();
    }
    ((laptop, p), phone, tablet)
}

/// sd6: three devices let three different people read at the same moment. Each says who is in
/// everywhere and who isn't; one word on one device settles it on all.
#[tokio::test(start_paused = true)]
async fn sd6_a_split_is_settled_once() {
    let w = World::new().await;
    let ((laptop, p), phone, tablet) = three(&w).await;
    let (bob, carol, dora) = (w.ns("bob"), w.ns("carol"), w.ns("dora"));
    let with = |x: &Name| [bob.clone(), x.clone()];
    let (one, two, three) = (with(&carol), with(&dora), [bob.clone()]);
    let (a, b, c) = tokio::join!(
        laptop.list(&p, &one),
        phone.list(&p, &two),
        tablet.list(&p, &three)
    );
    a.and(b).and(c).unwrap();
    let all = [&laptop, &phone, &tablet];
    for d in all {
        until(60, async || d.service.splits().borrow().contains(&p)).await;
        until(60, async || {
            let split = d.service.split(&p).await.unwrap();
            split.is_some_and(|s| s.everywhere == [bob.clone()] && s.apart.len() == 2)
                && d.lists(&p).await.len() == 3
        })
        .await;
    }
    let split = laptop.service.split(&p).await.unwrap().unwrap();
    let mut devices = all.map(Dev::device).to_vec();
    devices.sort_unstable();
    assert_eq!(split.devices, devices);
    let begun = Instant::now();
    let path: Name = "/a".parse().unwrap();
    let value = bytes::Bytes::from_static(b"x");
    let e = laptop.service.put(&p, &path, &value, &[1; 16], false).await;
    assert!(is(&e.unwrap_err(), NextStep::RetryLater, 65));
    assert!(begun.elapsed() < Duration::from_secs(1), "at once");
    let e = phone.service.settle(&p, &[w.ns("alice").append("x")]).await;
    assert!(is(&e.unwrap_err(), NextStep::FixRequest, 195));
    phone.service.settle(&p, &with(&carol)).await.unwrap();
    let now = phone.lists(&p).await;
    assert_eq!(now.len(), 1);
    for d in all {
        until(60, async || d.lists(&p).await == now).await;
        until(60, async || d.service.splits().borrow().is_empty()).await;
        assert_eq!(d.service.split(&p).await.unwrap(), None);
    }
    laptop.service.settle(&p, &with(&carol)).await.unwrap();
    assert_eq!(laptop.lists(&p).await, now, "said twice");
    let e = laptop.service.settle(&p, &with(&dora)).await.unwrap_err();
    assert!(is(&e, NextStep::RetryLater, 198), "{e}");
}

/// wy17 (W1m): on the owner's computer, someone named in the rules in force whose identity isn't
/// here is alerted once per person when a look brings nothing, and cleared once their identity
/// arrives; if another device of hers has it, no alert is raised. At Bob's, waiting for rules
/// tells him to ask the owner for a new code.
#[tokio::test(start_paused = true)]
async fn wy17_unknown_member_in_rules_is_alerted_once_and_cleared_when_known() {
    let w = World::new().await;
    let (alice, bob) = (w.ns("alice"), w.ns("bob"));
    let laptop = w.device("alice", "admin/laptop", &["alice", "bob"]).await;
    let p1 = laptop
        .create("trip", std::slice::from_ref(&bob))
        .await
        .unwrap();
    let p2 = laptop
        .create("photos", std::slice::from_ref(&bob))
        .await
        .unwrap();
    let h1 = heads(&laptop, &p1).await;
    let h2 = heads(&laptop, &p2).await;
    let w1 = laptop
        .service
        .parts()
        .objects
        .store()
        .fetch(&h1[0])
        .unwrap()
        .unwrap();
    let w2 = laptop
        .service
        .parts()
        .objects
        .store()
        .fetch(&h2[0])
        .unwrap()
        .unwrap();
    let by = laptop.device();
    let laptop_cert = crate::agent::Agent::chain(&**laptop.kept.agent())
        .await
        .unwrap()[0]
        .clone();
    let laptop_cert =
        ndn_security::Certificate::decode(&ndn_packet::Data::decode(laptop_cert).unwrap()).unwrap();
    laptop.service.close().await.unwrap();

    // Pad knows only Alice, holds the rules of both collections naming Bob, and nobody else is on.
    let pad = w.device("alice", "admin/pad", &["alice"]).await;
    pad.service
        .parts()
        .validator
        .cert_cache()
        .insert(laptop_cert.clone());
    pad.service.parts().policy.admit(w1.clone()).await.unwrap();
    pad.service.parts().policy.admit(w2.clone()).await.unwrap();
    assert_eq!(heads(&pad, &p1).await, h1);
    assert_eq!(heads(&pad, &p2).await, h2);
    pad.service.follow(&p1, &h1, &by).await.unwrap();
    pad.service.follow(&p2, &h2, &by).await.unwrap();

    let unknown_alerts = |d: &Dev| {
        let (told, _) = d.service.parts().alerts.listen();
        told.into_iter()
            .filter(|a| matches!(a.what, crate::What::UnknownMember { .. }))
            .collect::<Vec<_>>()
    };
    until(700, async || !unknown_alerts(&pad).is_empty()).await;
    let got = unknown_alerts(&pad);
    assert_eq!(
        got.len(),
        1,
        "once per person across both collections: {got:?}"
    );
    assert!(got[0].why.contains(&bob.to_string()), "{}", got[0].why);
    assert!(got[0].why.contains("new code"), "{}", got[0].why);

    // Another round passes: still once.
    tokio::time::sleep(Duration::from_secs(700)).await;
    assert_eq!(unknown_alerts(&pad).len(), 1);

    // Bob's identity arrives: the alert clears.
    pad.kept
        .agent()
        .contexts
        .send_replace(w.contexts(&["alice", "bob"]));
    until(60, async || unknown_alerts(&pad).is_empty()).await;
    pad.service.close().await.unwrap();

    // When Bob's context is reachable on the network (e.g. another device or Hub), pad2 fetches
    // it and raises no alert.
    let _bob_online = w.publishes("bob").await;
    let pad2 = w.device("alice", "admin/pad2", &["alice"]).await;
    pad2.service
        .parts()
        .validator
        .cert_cache()
        .insert(laptop_cert);
    pad2.service.parts().policy.admit(w1).await.unwrap();
    pad2.service.follow(&p1, &h1, &by).await.unwrap();
    until(700, async || {
        pad2.service
            .parts()
            .validator
            .keyring()
            .held(&bob)
            .is_some()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(700)).await;
    assert!(
        unknown_alerts(&pad2).is_empty(),
        "{:?}",
        unknown_alerts(&pad2)
    );
    pad2.service.close().await.unwrap();

    // At Bob's, waiting for rules that aren't here yet: "If this stays so, ask <owner> for a new code".
    let bobs = w.device("bob", "member/phone", &["alice", "bob"]).await;
    bobs.service.follow(&p1, &[], &by).await.unwrap();
    let path: Name = "/a".parse().unwrap();
    let val = bytes::Bytes::from_static(b"x");
    let e_write = bobs
        .service
        .put(&p1, &path, &val, &[1; 16], false)
        .await
        .unwrap_err();
    let e_read = bobs.service.read(&p1, &path).await.unwrap_err();
    let want = format!("If this stays so, ask {alice} for a new code");
    for e in [e_write, e_read] {
        assert!(is(&e, NextStep::RetryLater, 128), "{e}");
        assert!(e.why.contains(&want), "{e}");
    }
}

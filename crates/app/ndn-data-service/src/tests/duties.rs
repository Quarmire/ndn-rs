//! What the service does for the owner and the readers of its collections without being asked.

use std::sync::atomic::Ordering;
use std::time::Duration;

use ndn_access::KeyAnswer;
use ndn_join::{CodeState, Offer};
use ndn_packet::Name;
use ndn_policy::PolicyId;
use ndn_refusal::NextStep;
use ndn_security::FOLLOWED_GROUPS_MAX;
use ndn_surface::{Entry, Surfaced as _};
use tokio::sync::oneshot;

use crate::Event;

use super::world::{Dev, World, until};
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
    for i in 0..FOLLOWED_GROUPS_MAX {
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

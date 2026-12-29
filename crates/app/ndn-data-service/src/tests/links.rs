//! What links in another process are told (`docs/specs/join.md` §6a): each value that stands gets
//! through, whatever happened while it was told.

use std::sync::atomic::Ordering;
use std::time::Duration;

use ndn_join::Offer;
use ndn_policy::PolicyId;
use ndn_surface::Surfaced as _;

use super::heads;
use super::world::{Dev, World, until};

/// Bob joined a collection of Alice's, and her links serve it to him.
async fn joined(w: &World) -> (Dev, Dev, PolicyId) {
    let alice = w.device("alice", "admin/laptop", &["alice"]).await;
    let bob = w.device("bob", "member/phone", &["bob"]).await;
    let p = alice.create("notes", &[]).await.unwrap();
    let code = alice.service.invite(&p, Offer::default()).await.unwrap();
    bob.service.join(&code.text).await.unwrap();
    let head = heads(&alice, &p).await.remove(0);
    let table = &alice.kept.agent().table;
    until(30, async || table.peer_may_ask(&p.prefix(), &head)).await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    (alice, bob, p)
}

/// A value written while a body is on its way is told of after it, whether the links took that
/// body or not.
#[tokio::test(start_paused = true)]
async fn what_is_written_while_a_body_is_on_its_way_is_told_next() {
    let w = World::new().await;
    let (alice, _bob, p) = joined(&w).await;
    let agent = alice.kept.agent();
    for (n, refused) in [0, 1].into_iter().enumerate() {
        let on = agent.links.holds_the_next();
        let first = alice.put(&p, &format!("/a{n}"), &[], "a").await.unwrap();
        until(10, async || agent.links.holds()).await;
        let second = alice.put(&p, &format!("/b{n}"), &[], "b").await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
        agent.no_links.store(refused, Ordering::SeqCst);
        on.notify_one();
        for v in [first, second] {
            until(30, async || agent.table.peer_may_ask(&p.prefix(), v.name())).await;
        }
    }
}

/// What was written while nobody was in a collection is there for whoever is let in next.
#[tokio::test(start_paused = true)]
async fn what_was_written_between_two_grants_is_told_at_the_second() {
    let w = World::new().await;
    let (alice, _bob, p) = joined(&w).await;
    alice.lets_go(&p, &w.ns("bob")).await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    let v = alice.put(&p, "/a", &[], "alone").await.unwrap();
    tokio::time::sleep(Duration::from_secs(30)).await;
    let table = &alice.kept.agent().table;
    assert!(
        !table.peer_may_ask(&p.prefix(), v.name()),
        "nobody is in it"
    );

    let carol = w.device("carol", "member/phone", &["carol"]).await;
    let code = alice.service.invite(&p, Offer::default()).await.unwrap();
    carol.service.join(&code.text).await.unwrap();
    until(30, async || table.peer_may_ask(&p.prefix(), v.name())).await;
}

/// A change nobody told of is found at the next round.
#[tokio::test(start_paused = true)]
async fn a_change_that_was_missed_is_told_at_the_next_round() {
    let w = World::new().await;
    let (alice, bob, p) = joined(&w).await;
    until(30, async || bob.put(&p, "/a", &[], "hi").await.is_ok()).await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    let v = bob.put(&p, "/b", &[], "missed").await.unwrap();
    let wire = bob.service.parts().objects.store().fetch(v.name());
    let me = alice.service.parts();
    me.policy.admit(wire.unwrap().unwrap()).await.unwrap();
    me.policy.judge(&v).await;
    me.policy.take_changed();
    let table = &alice.kept.agent().table;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(!table.peer_may_ask(&p.prefix(), v.name()), "it was missed");
    until(700, async || table.peer_may_ask(&p.prefix(), v.name())).await;
}

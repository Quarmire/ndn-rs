//! What links in another process are told (`docs/specs/join.md` §6a): each value that stands gets
//! through, whatever happened while it was told.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use ndn_app::{EngineAppExt as _, Node};
use ndn_join::Offer;
use ndn_object::{Store, held_answer};
use ndn_packet::NameComponent;
use ndn_policy::PolicyId;
use ndn_surface::Surfaced as _;
use ndn_sync::MemoryStore;
use tokio_util::sync::CancellationToken;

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

/// Whoever joined is known to the links of their own device by then, and to the inviter's.
#[tokio::test(start_paused = true)]
async fn whoever_joined_is_known_to_the_links_at_once() {
    let w = World::new().await;
    let alice = w.device("alice", "admin/laptop", &["alice"]).await;
    let bob = w.device("bob", "member/phone", &["bob"]).await;
    let p = alice.create("notes", &[]).await.unwrap();
    let code = alice.service.invite(&p, Offer::default()).await.unwrap();
    let agent = bob.kept.agent();
    let on = agent.links.holds_the_next();
    let mut join = std::pin::pin!(bob.service.join(&code.text));
    let early = tokio::time::timeout(Duration::from_secs(20), &mut join).await;
    assert!(early.is_err(), "in before the links knew");
    assert!(agent.links.holds());
    on.notify_one();
    join.await.unwrap();
    let word = |w: &'static [u8]| NameComponent::keyword(w.into());
    let context = w.ns("bob").append_component(word(b"trust-context"));
    let newest = context.append_component(word(b"metadata"));
    for d in [&bob, &alice] {
        let table = &d.kept.agent().table;
        assert!(table.peer_may_ask(&p.prefix(), &newest));
    }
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

/// The same code tried again at once finds its way open: the end of the way of the first try comes
/// before it.
#[tokio::test(start_paused = true)]
async fn a_code_tried_again_at_once_has_a_way() {
    let w = World::new().await;
    let alice = w.device("alice", "admin/laptop", &["alice"]).await;
    let bob = w.device("bob", "member/phone", &["bob"]).await;
    let p = alice.create("notes", &[]).await.unwrap();
    let code = alice.service.invite(&p, Offer::default()).await.unwrap();
    alice.service.close().await.unwrap();
    for _ in 0..3 {
        bob.service.join(&code.text).await.unwrap_err();
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let ways = bob.kept.agent().ways.lock().clone();
    assert_eq!(ways, [true, false].repeat(3));
}

/// A stranger's trust context takes several packets. It comes from a member in one round, though
/// every other answer of theirs is lost.
#[tokio::test(start_paused = true)]
async fn a_trust_context_comes_over_a_bad_network() {
    let mut w = World::new().await;
    let dora = w.people.get_mut("dora").unwrap();
    dora.publish();
    let store = Store::open(Arc::new(MemoryStore::new())).unwrap();
    for wire in &dora.contexts {
        store.insert(wire.clone()).unwrap();
    }
    let dora = w.ns("dora");
    let bob = w.device("bob", "member/phone", &["bob"]).await;
    let member = w.ns("alice").append("admin").append("laptop");
    let up = CancellationToken::new();
    let node = Node::from_connection(w.engine.app_face(up.child_token()).connection);
    let asked = AtomicU64::new(0);
    let serve = node.serve(member.clone(), move |ask, reply| {
        let lost = asked.fetch_add(1, Ordering::SeqCst) % 2 == 1;
        let answer = held_answer(&store, &ask);
        async move {
            if let Some(wire) = answer.filter(|_| !lost) {
                reply.respond_bytes(wire).await.unwrap();
            }
        }
    });
    let _serving = serve.await.unwrap();
    let me = bob.service.parts();
    me.persons.round(&dora, vec![member]).await;
    let held = me.validator.keyring().held(&dora);
    assert_eq!(held.map(|c| c.version()), Some(2));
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

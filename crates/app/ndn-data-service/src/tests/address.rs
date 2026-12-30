//! Where the owner's devices are, and what a person hears when there is no way (wy5, wy7 and wy9
//! of join.md, as far as the service goes).

use std::time::Duration;

use ndn_channel::Core as _;
use ndn_data_client::{Sharing, What};
use ndn_join::Offer;
use ndn_object::KIND_ADDRESS;
use ndn_packet::Name;
use ndn_pair_code::{HintCandidate, HintKind, LinkHint};
use ndn_policy::PolicyId;
use ndn_surface::Surfaced as _;

use super::world::{Dev, World, clock, hours_pass, until};
use crate::Event;

async fn secs(n: u64) {
    tokio::time::sleep(Duration::from_secs(n)).await;
}

/// Bob joined a collection of Alice's that has a list.
async fn joined(w: &World) -> (Dev, Dev, PolicyId) {
    let alice = w.device("alice", "admin/laptop", &["alice"]).await;
    let bob = w.device("bob", "member/phone", &["bob"]).await;
    let p = alice.service.create([1; 16], Sharing::Shared);
    let p = p.await.unwrap();
    let code = alice.service.invite(&p, Offer::default()).await.unwrap();
    bob.service.join(&code.text).await.unwrap();
    secs(60).await;
    (alice, bob, p)
}

fn known(d: &Dev) -> Vec<(Name, LinkHint)> {
    d.kept.agent().known.lock().0.clone()
}

/// Every version that says an address, held here.
fn said(d: &Dev, p: &PolicyId) -> usize {
    d.service.parts().policy.of_kind(p, KIND_ADDRESS).len()
}

/// `d` is at these addresses now.
async fn moves(d: &Dev, to: &[[u8; 4]]) {
    let at = |ip: &[u8; 4]| HintCandidate {
        kind: HintKind::Host,
        addr: (*ip, 6363).into(),
    };
    let hint = LinkHint {
        key: d.service.parts().objects.key_digest(),
        candidates: to.iter().map(at).collect(),
    };
    let events = d.kept.agent().events.lock().clone().unwrap();
    events.send(Event::Address(Some(hint))).await.unwrap();
    secs(5).await;
}

/// wy1, wy9: Bob's device hears where Alice's is, Alice's isn't told where Bob's is, and nobody
/// finds a thing in the collection by it.
#[tokio::test(start_paused = true)]
async fn wy9_the_owners_address_is_told_and_is_nobodys_thing() {
    let w = World::new().await;
    let (alice, bob, p) = joined(&w).await;
    until(60, async || known(&bob).len() == 1).await;
    let (device, hint) = known(&bob).remove(0);
    assert_eq!(device, alice.device());
    assert_eq!(hint.candidates[0].addr, ([192, 0, 2, 1], 6363).into());
    assert_eq!(known(&alice), []);
    for d in [&alice, &bob] {
        assert_eq!(said(d, &p), 1);
        let core = &d.service.parts().feed;
        let found = core.local().objects(&p, None).await.unwrap().unwrap();
        assert!(found.objects.is_empty() && found.later.is_empty());
    }
    // Of what it says no more than four count.
    let me = alice.service.parts();
    let many = |k: u8| HintCandidate {
        kind: HintKind::Host,
        addr: ([198, 51, 100, k], 6363).into(),
    };
    let hint = LinkHint {
        key: me.objects.key_digest(),
        candidates: (1..=8).map(many).collect(),
    };
    me.says_address(&p, hint).await.unwrap();
    until(60, async || {
        known(&bob)[0].1.candidates[0].addr == many(1).addr
    })
    .await;
    assert_eq!(known(&bob)[0].1.candidates.len(), 4);

    // Nor is it lost when that device is.
    let key = alice.service.parts().objects.key_digest();
    let torn = alice.service.parts().policy.torn(&p, &[key].into()).await;
    assert!(torn.unwrap().is_empty());

    // Let go, he dials nobody for it.
    let him = w.ns("bob");
    alice.lets_go(&p, &him).await;
    until(120, async || known(&bob).is_empty()).await;
}

/// wy10, wy11: Bob's tablet has the collection by his list alone. Its agent takes Alice in, once
/// her rules are here that name him, and nobody else; it hears where her device is, and her
/// device may link. Once he leaves it, all that is over.
#[tokio::test(start_paused = true)]
async fn wy10_a_device_that_joined_nothing_links_too() {
    let w = World::new().await;
    let (alice, bob, p) = joined(&w).await;
    let tablet = w.device("bob", "member/tablet", &["bob"]).await;
    let her = w.ns("alice");
    let taken = |d: &Dev| -> Vec<Name> {
        let keeps = d.kept.agent().keeps.lock();
        keeps.by_id.values().cloned().collect()
    };
    let shares = |d: &Dev| d.kept.agent().table.shared_with(&her).len();
    let her_alone = std::slice::from_ref(&her);
    until(300, async || taken(&tablet) == her_alone).await;
    until(120, async || known(&tablet).len() == 1).await;
    assert_eq!(known(&tablet)[0].0, alice.device());
    until(120, async || shares(&tablet) == 1).await;
    // Bob's phone has her by the join, and by nothing else.
    assert_eq!(taken(&bob), her_alone);

    bob.service.leave(&p).await.unwrap();
    until(300, async || shares(&tablet) == 0).await;
    until(300, async || known(&tablet).is_empty()).await;
    until(300, async || taken(&tablet).is_empty()).await;
}

/// The other way round: Alice's tablet let nobody in, and takes in whom her laptop did, until he
/// is let go.
#[tokio::test(start_paused = true)]
async fn wy10_the_owners_other_device_knows_the_members() {
    let w = World::new().await;
    let (alice, _bob, p) = joined(&w).await;
    let tablet = w.device("alice", "member/tablet", &["alice"]).await;
    let him = w.ns("bob");
    // It is asked for again though the network had nothing of him at first.
    secs(60).await;
    let _net = w.publishes("bob").await;
    let taken = |d: &Dev| -> Vec<Name> {
        let keeps = d.kept.agent().keeps.lock();
        keeps.by_id.values().cloned().collect()
    };
    until(900, async || taken(&tablet) == std::slice::from_ref(&him)).await;
    alice.lets_go(&p, &him).await;
    until(300, async || taken(&tablet).is_empty()).await;
}

/// A collection without others, or without a list, says nobody's address.
#[tokio::test(start_paused = true)]
async fn wy9_nothing_is_said_where_nobody_else_is() {
    let w = World::new().await;
    let alice = w.device("alice", "admin/laptop", &["alice"]).await;
    let alone = alice.create_shared("notes", &[]).await.unwrap();
    alice.list(&alone, &[]).await.unwrap();
    let open = alice.create("board", &[w.ns("bob")]).await.unwrap();
    secs(600).await;
    assert_eq!((said(&alice, &alone), said(&alice, &open)), (0, 0));
}

/// wy9: between the same three networks it is written once for each; ten new ones in an hour are
/// written once; of an older version nobody has the octets any more.
#[tokio::test(start_paused = true)]
async fn wy9_a_laptop_that_moves_writes_seldom() {
    let w = World::new().await;
    let (alice, bob, p) = joined(&w).await;
    let first = said(&alice, &p);
    assert_eq!(first, 1);
    for k in 0..10u8 {
        hours_pass(2);
        moves(&alice, &[[192, 0, 2, 1 + k % 3]]).await;
    }
    assert_eq!(said(&alice, &p) - first, 2, "the first is known already");
    hours_pass(2);
    let before = said(&alice, &p);
    for k in 0..10u8 {
        moves(&alice, &[[198, 51, 100, 1 + k]]).await;
    }
    assert_eq!(said(&alice, &p), before + 1);
    hours_pass(1);
    moves(&alice, &[[198, 51, 100, 10]]).await;
    assert_eq!(said(&alice, &p), before + 2);
    let newest = |d: &Dev| known(d).first().map(|(_, h)| h.candidates[0].addr);
    until(120, async || {
        newest(&bob) == Some(([198, 51, 100, 10], 6363).into())
    })
    .await;
    assert_eq!(known(&bob)[0].1.candidates.len(), 4);
    for d in [&alice, &bob] {
        let me = d.service.parts();
        until(60, async || {
            let all = me.policy.of_kind(&p, KIND_ADDRESS);
            let here = |v: &ndn_object::VersionName| !me.is_forgotten(v).unwrap();
            all.iter().filter(|(v, _)| here(v)).count() == 1
        })
        .await;
    }
}

/// wy7: nothing of the owner's comes for a week and no address of theirs answers: the person hears
/// it once, and no more of it once something came.
#[tokio::test(start_paused = true)]
async fn wy7_no_way_is_told_and_ends() {
    let w = World::new().await;
    let (alice, bob, p) = joined(&w).await;
    until(60, async || known(&bob).len() == 1).await;
    let hears = |d: &Dev| {
        let told = d.service.alerts().0;
        let is = |what: &What| matches!(what, What::NoWay { collection, .. } if *collection == p.prefix());
        told.iter().filter(|a| is(&a.what)).count()
    };
    let heard = bob.service.members(&p).await.unwrap().heard;
    assert!(heard.is_some_and(|at| at <= clock()));
    let unreached = async |all: Vec<Name>| {
        let events = bob.kept.agent().events.lock().clone().unwrap();
        events.send(Event::Unreached(all)).await.unwrap();
        secs(5).await;
    };
    unreached(vec![alice.device()]).await;
    assert_eq!(hears(&bob), 0, "something came just now");
    hours_pass(8 * 24);
    unreached(Vec::new()).await;
    assert_eq!(hears(&bob), 0, "her device answers");
    unreached(vec![alice.device()]).await;
    assert_eq!(hears(&bob), 1);
    assert_eq!(hears(&alice), 0, "whoever only accepts can't tell");
    let (path, value) = ("/a".parse().unwrap(), "hers".into());
    let put = alice.service.put(&p, &path, &value, &[7; 16], false);
    put.await.unwrap();
    until(120, async || hears(&bob) == 0).await;
    assert!(bob.service.members(&p).await.unwrap().heard > heard);
}

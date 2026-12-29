//! What an app in a sandbox may do.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use ndn_join::Offer;
use ndn_object::ObjectRoot;
use ndn_packet::Name;
use ndn_policy::PolicyId;
use ndn_refusal::NextStep;
use ndn_sync::test_kit::Life;

use super::is;
use super::world::{Dev, World, until};
use crate::apps::Caller;
use crate::{Allowed, Right, Sharing};

const EVERYBODY: &[&str] = &["alice", "bob", "carol"];

fn app(id: &str) -> Caller {
    Caller::App(Arc::from(id))
}

fn random() -> [u8; 16] {
    let mut id = [0; 16];
    getrandom::getrandom(&mut id).unwrap();
    id
}

fn allows(p: &PolicyId, right: Right) -> impl FnOnce(&mut Allowed) + use<> {
    let name = p.prefix();
    move |a| a.rights = vec![(right, name)]
}

/// How many `put`s of `who` are remembered, and how many octets it has stored.
fn kept(d: &Dev, who: &Caller) -> (usize, u64) {
    let ds = &d.service.parts().ds;
    let all = ds.scan_under(&crate::store::record("put"), 0);
    let len = crate::store::record("put").len();
    let of = |at: &Name| match who {
        Caller::Service | Caller::Person => at.len() == len + 1,
        Caller::App(id) => {
            let last = at.components().get(len + 1);
            last.is_some_and(|c| c.value[..] == *id.as_bytes())
        }
    };
    let puts = all.iter().filter(|(at, _)| of(at)).count();
    let used = match who {
        Caller::Service | Caller::Person => None,
        Caller::App(id) => ds.get(&crate::store::record("used").append(&**id)),
    };
    let used = used.map_or(0, |v| u64::from_be_bytes(v[..].try_into().unwrap()));
    (puts, used)
}

/// sw10: what an app makes has a root of its own, whatever it asks for. The root of another's
/// collection gives it none of that, that of the person's index nobody anything, and its own
/// twice the same.
#[tokio::test(start_paused = true)]
async fn sw10_an_app_makes_only_what_is_its_own() {
    let w = World::new().await;
    let alice = w.device("alice", "admin/laptop", EVERYBODY).await;
    let parts = alice.service.parts();
    let (one, two) = (app("org.one"), app("org.two"));
    let hers = alice.service.create([1; 16], Sharing::Private).await;
    let hers = hers.unwrap();

    let first = parts.create_for(&one, [1; 16], Sharing::Private).await;
    let first = first.unwrap();
    assert_ne!(first, hers);
    let again = parts.create_for(&one, [1; 16], Sharing::Private).await;
    assert_eq!(again.unwrap(), first);
    let other = parts.create_for(&two, [1; 16], Sharing::Private).await;
    let other = other.unwrap();
    assert!(other != first && other != hers);
    let rights = |id: &str| alice.kept.agent().allowed.lock()[id].rights.clone();
    assert_eq!(rights("org.one"), [(Right::Own, first.prefix())]);

    // As its root is made of its own name, it can't name the other's by what the other gave.
    let root = |p: &PolicyId| <[u8; 16]>::try_from(&p.pid.components()[0].value[..]).unwrap();
    for of in [&hers, &other] {
        let got = parts.create_for(&one, root(of), Sharing::Private).await;
        assert_ne!(&got.unwrap(), of);
    }

    // The person took it from the app again: it is there and not the app's.
    alice
        .kept
        .agent()
        .allow("org.one", |a| a.rights.clear())
        .await;
    until(5, async || parts.collections_of(&one).is_empty()).await;
    let e = parts.create_for(&one, [1; 16], Sharing::Private).await;
    assert!(is(&e.unwrap_err(), NextStep::FixLocal, 199));

    // As many as the agent lets it, and nothing is signed for one more.
    alice.kept.agent().owns_most.store(0, Ordering::SeqCst);
    let before = parts.policy.policies().len();
    let e = parts.create_for(&two, [2; 16], Sharing::Public).await;
    assert!(e.unwrap_err().why.contains("as many as it may"));
    assert_eq!(parts.policy.policies().len(), before);

    let index = ObjectRoot::derived(&w.ns("alice"), b"ndn-data/index/1");
    for sharing in [Sharing::Private, Sharing::Shared, Sharing::Public] {
        let e = parts.create_for(&Caller::Person, index.0, sharing).await;
        assert!(is(&e.unwrap_err(), NextStep::FixRequest, 200));
    }
}

/// sw5: 600 writes of one app leave another's write, and the person's own, remembered; of its own
/// the last ones are. Nobody asks for another's again.
#[tokio::test(start_paused = true)]
async fn sw5_one_apps_writes_make_no_other_forgotten() {
    let w = World::new().await;
    let alice = w.device("alice", "admin/laptop", EVERYBODY).await;
    let parts = alice.service.parts();
    let (one, two) = (app("org.one"), app("org.two"));
    let p = parts.create_for(&one, [1; 16], Sharing::Public).await;
    let p = p.unwrap();
    let agent = alice.kept.agent();
    agent.allow("org.two", allows(&p, Right::Write)).await;
    until(5, async || !parts.collections_of(&two).is_empty()).await;
    let value = Bytes::from_static(b"x");
    let at = |n: usize| format!("/{n}").parse::<Name>().unwrap();
    let put = async |who: &Caller, n: usize, id: [u8; 16], again: bool| {
        parts.put(who, &p, &at(n), &value, &id, again).await
    };
    let (theirs, own) = (random(), random());
    let first = put(&two, 1_000, theirs, false).await.unwrap();
    put(&Caller::Person, 1_001, own, false).await.unwrap();
    let ids: Vec<[u8; 16]> = (0..600).map(|_| random()).collect();
    for (n, id) in ids.iter().enumerate() {
        put(&one, n, *id, false).await.unwrap();
    }
    assert_eq!(kept(&alice, &one).0, 512);
    assert_eq!(put(&two, 1_000, theirs, true).await.unwrap(), first);
    put(&Caller::Person, 1_001, own, true).await.unwrap();
    put(&one, 599, ids[599], true).await.unwrap();
    for (who, n, id) in [(&one, 0, ids[0]), (&one, 1_000, theirs)] {
        let e = put(who, n, id, true).await.unwrap_err();
        assert!(is(&e, NextStep::RetryLater, 196), "{e}");
    }
}

/// cl14: what an app stores has an end the person can move, empty writes count, and killed at
/// any write to the disk the count is never too small. A disk with too little left is said.
#[tokio::test(start_paused = true)]
async fn cl14_an_app_stores_as_much_as_it_may() {
    let w = World::new().await;
    let alice = w.device("alice", "admin/laptop", EVERYBODY).await;
    let one = app("org.one");
    let agent = Arc::clone(alice.kept.agent());
    let made = alice.service.parts();
    let made = made.create_for(&one, [1; 16], Sharing::Public).await;
    let p = made.unwrap();
    let path: Name = "/a".parse().unwrap();
    let put = async |d: &Dev, value: &Bytes| {
        let parts = d.service.parts();
        parts
            .put(&one, &p, &path, value, &random(), false)
            .await
            .map(drop)
    };
    let may = async |octets: u64| {
        agent.allow("org.one", |a| a.stores = Some(octets)).await;
        // The event is taken in.
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    may(10_000).await;
    put(&alice, &Bytes::from(vec![1; 3_000])).await.unwrap();
    assert_eq!(kept(&alice, &one).1, 4_000);
    put(&alice, &Bytes::from(vec![2; 5_000])).await.unwrap();
    assert_eq!(kept(&alice, &one).1, 10_000);
    let empty = Bytes::new();
    let e = put(&alice, &empty).await.unwrap_err();
    assert!(is(&e, NextStep::FixLocal, 200), "{e}");
    assert!(e.why.contains("the 10 KB it may"), "{e}");
    // The person's own programs aren't held to it.
    let own = alice.service.put(&p, &path, &empty, &random(), false).await;
    assert!(own.unwrap().is_some());

    let mut dev = alice.killed().await;
    dev.after_kill = true;
    let alice = dev.open().await.unwrap();
    let small = Bytes::from_static(b"x");
    let e = put(&alice, &small).await.unwrap_err();
    assert!(is(&e, NextStep::FixLocal, 200), "after a restart: {e}");
    may(1_000_000).await;
    put(&alice, &small).await.unwrap();
    put(&alice, &empty).await.unwrap();
    assert_eq!(kept(&alice, &one).1, 12_001);
    alice.killed().await;

    let count = |d: &Dev| {
        let all = d.service.parts().policy.versions(&p, None);
        (all.len() as u64, kept(d, &one).1)
    };
    for n in 0.. {
        let life = Arc::<Life>::default();
        let alice = dev.open_as(&life).await.unwrap();
        let before = count(&alice);
        life.die_after(n);
        let _ = put(&alice, &small).await;
        let done = !life.is_dead();
        alice.killed().await;
        let alice = dev.open().await.unwrap();
        let now = count(&alice);
        assert!(now.1 - before.1 >= (now.0 - before.0) * 1_001, "after {n}");
        alice.killed().await;
        if done {
            break;
        }
        assert!(n < 100);
    }

    // A signature that didn't come is not counted.
    let alice = dev.open().await.unwrap();
    let before = count(&alice);
    alice.kept.leaves(0);
    let e = put(&alice, &small).await.unwrap_err();
    assert!(is(&e, NextStep::FixLocal, 196), "{e}");
    assert_eq!(count(&alice), before);
    assert_eq!(kept(&alice, &one).1, before.1);
    let own = alice.service.put(&p, &path, &small, &random(), false).await;
    own.unwrap();
}

/// cl5: what an app joins by a code it owns; by a code another used it gets nothing, nor by one
/// for what is here already. What the person doesn't know yet they are told once.
#[tokio::test(start_paused = true)]
async fn cl5_a_used_code_gives_another_app_nothing() {
    let w = World::new().await;
    let bob = w.device("bob", "member/phone", EVERYBODY).await;
    let alice = w.device("alice", "admin/laptop", EVERYBODY).await;
    let _online = (w.publishes("alice").await, w.publishes("bob").await);
    let (one, two) = (app("org.one"), app("org.two"));
    let code = async |root: u8| {
        let p = bob.service.create([root; 16], Sharing::Shared).await;
        let p = p.unwrap();
        let code = bob.service.invite(&p, Offer::default()).await.unwrap();
        (p, code.text.clone())
    };
    let parts = alice.service.parts();
    let (p, text) = code(1).await;
    // Both at once: the code is good for one of them.
    let both = tokio::join!(parts.join_for(&one, &text), parts.join_for(&two, &text));
    let (mine, others) = match both {
        (Ok(j), Err(e)) => ((j, &one), (e, &two)),
        (Err(e), Ok(j)) => ((j, &two), (e, &one)),
        both => panic!("{both:?}"),
    };
    assert_eq!(mine.0.collection, p);
    assert!(is(&others.0, NextStep::FixLocal, 199), "{}", others.0);
    assert!(!others.0.why.contains(&p.pid.to_string()));
    assert_eq!(parts.collections_of(mine.1), std::slice::from_ref(&p));
    assert!(parts.collections_of(others.1).is_empty());
    let again = parts.join_for(mine.1, &text).await.unwrap();
    assert_eq!(again.collection, p);
    for _ in 0..3 {
        let e = parts.join_for(others.1, &text).await.unwrap_err();
        assert!(is(&e, NextStep::FixLocal, 199), "{e}");
    }
    assert_eq!(alice.kept.agent().wishes.lock().len(), 1);

    // The person herself joined it.
    let (p, text) = code(2).await;
    alice.service.join(&text).await.unwrap();
    let e = parts.join_for(&one, &text).await.unwrap_err();
    assert!(is(&e, NextStep::FixLocal, 199), "{e}");
    assert!(!parts.collections_of(&one).contains(&p));
}

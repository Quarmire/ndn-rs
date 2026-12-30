//! Making a collection, writing and reading in it, and letting somebody go.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use ndn_channel::Core as _;
use ndn_join::Offer;
use ndn_object::{ObjectRoot, Oid, VersionName};
use ndn_packet::Name;
use ndn_policy::{PolicyBody, PolicyId, Readmit};
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_security::FOLLOWED_GROUPS_MAX;
use ndn_signer::StreamLedger as _;
use ndn_sync::test_kit::Life;

use super::world::{Dev, World, hours_pass, until};
use super::{heads, is};
use crate::{LetGo, Sharing};

const EVERYBODY: &[&str] = &["alice", "bob", "carol", "dora"];

/// A write of its own each time.
fn id() -> [u8; 16] {
    let mut id = [0; 16];
    getrandom::getrandom(&mut id).unwrap();
    id
}

async fn put(d: &Dev, p: &PolicyId, path: &str, value: &str) -> Result<VersionName, Refused> {
    let (path, value) = (
        path.parse().unwrap(),
        Bytes::copy_from_slice(value.as_bytes()),
    );
    let saved = d.service.put(p, &path, &value, &id(), false).await?;
    Ok(saved.expect("something was saved"))
}

async fn remove(d: &Dev, p: &PolicyId, path: &str) -> Option<VersionName> {
    let (path, nothing) = (path.parse().unwrap(), Bytes::new());
    let done = d.service.put(p, &path, &nothing, &id(), false).await;
    done.unwrap()
}

/// The value at `path` and how many versions stand there.
async fn read(d: &Dev, p: &PolicyId, path: &str) -> Option<(String, usize)> {
    let path: Name = path.parse().unwrap();
    let kept = d.service.read(p, &path).await.unwrap()?;
    let value = String::from_utf8(kept.value.unwrap().to_vec()).unwrap();
    Some((value, kept.heads.len() + kept.omitted as usize))
}

fn parents(d: &Dev, v: &VersionName) -> Vec<Name> {
    let store = d.service.parts().objects.store();
    let wire = store.fetch(v.name()).unwrap().unwrap();
    ndn_object::envelope(&wire).unwrap().parents
}

/// How many objects not removed lie at `path`.
async fn objects(d: &Dev, p: &PolicyId, path: &str) -> usize {
    let path: Name = path.parse().unwrap();
    let all = d.service.core().objects(p, None).await.unwrap().unwrap();
    let there = all.objects.iter().filter(|o| o.path == path && !o.removed);
    there.count()
}

/// alice's laptop with a collection bob writes and reads in, and bob's phone.
async fn shared(w: &World, sharing: Sharing) -> (Dev, Dev, PolicyId) {
    let alice = w.device("alice", "admin/laptop", EVERYBODY).await;
    let bob = w.device("bob", "member/phone", EVERYBODY).await;
    let _online = w.publishes("bob").await;
    alice.service.parts().refresh(&w.ns("bob")).await.unwrap();
    let p = alice.service.create([1; 16], sharing).await.unwrap();
    let code = alice.service.invite(&p, Offer::default()).await.unwrap();
    bob.service.join(&code.text).await.unwrap();
    until(60, async || put(&bob, &p, "/bob", "here").await.is_ok()).await;
    until(60, async || read(&alice, &p, "/bob").await.is_some()).await;
    (alice, bob, p)
}

/// sw1: a value is saved, saved over, removed and saved again, each over what stood there; in a
/// collection of each kind.
#[tokio::test(start_paused = true)]
async fn sw1_a_value_goes_on_from_what_stands() {
    let w = World::new().await;
    let alice = w.device("alice", "admin/laptop", EVERYBODY).await;
    for (n, sharing) in [
        (1, Sharing::Private),
        (2, Sharing::Shared),
        (3, Sharing::Public),
    ] {
        let p = alice.service.create([n; 16], sharing).await.unwrap();
        assert_eq!(alice.service.sharing(&p).await.unwrap(), sharing);
        assert_eq!(read(&alice, &p, "/a/b").await, None);
        let one = put(&alice, &p, "/a/b", "one").await.unwrap();
        assert!(parents(&alice, &one).is_empty());
        let two = put(&alice, &p, "/a/b", "two").await.unwrap();
        assert_eq!(parents(&alice, &two), [one.name().clone()]);
        assert_eq!(read(&alice, &p, "/a/b").await, Some(("two".into(), 1)));
        let long = "l".repeat(100_000);
        put(&alice, &p, "/c", &long).await.unwrap();
        assert_eq!(read(&alice, &p, "/c").await, Some((long, 1)));

        let gone = remove(&alice, &p, "/a/b").await.unwrap();
        assert_eq!(parents(&alice, &gone), [two.name().clone()]);
        assert_eq!(read(&alice, &p, "/a/b").await, None);
        assert_eq!(remove(&alice, &p, "/a/b").await, None, "nothing is there");
        put(&alice, &p, "/a/b", "three").await.unwrap();
        assert_eq!(read(&alice, &p, "/a/b").await, Some(("three".into(), 1)));
        assert_eq!(objects(&alice, &p, "/a/b").await, 1);
    }
    let p = alice
        .service
        .create([1; 16], Sharing::Private)
        .await
        .unwrap();
    for path in [Name::root(), Name::root().append([b'x'; 254])] {
        let e = put(&alice, &p, &path.to_string(), "x").await.unwrap_err();
        assert!(is(&e, NextStep::FixRequest, 128), "{e}");
    }
}

/// sw11: a path with a part named `KEY` is refused, whatever the collection, and before
/// anything is kept or signed for it.
#[tokio::test(start_paused = true)]
async fn sw11_nothing_lies_below_key() {
    let w = World::new().await;
    let alice = w.device("alice", "admin/laptop", EVERYBODY).await;
    for (n, sharing) in [(1, Sharing::Shared), (2, Sharing::Public)] {
        let p = alice.service.create([n; 16], sharing).await.unwrap();
        for value in ["x", ""] {
            for path in ["/KEY", "/a/KEY/b"] {
                let (path, value) = (path.parse().unwrap(), Bytes::from(value));
                let e = alice.service.put(&p, &path, &value, &id(), false).await;
                let e = e.unwrap_err();
                assert!(is(&e, NextStep::FixRequest, 192), "{e}");
            }
        }
        let kept = alice
            .service
            .parts()
            .ds
            .scan_under(&crate::store::record("put"), 0);
        assert!(kept.is_empty());
        for path in ["/Key", "/a/KEYS"] {
            put(&alice, &p, path, "x").await.unwrap();
        }
        for (at, _) in alice
            .service
            .parts()
            .ds
            .scan_under(&crate::store::record("put"), 0)
        {
            alice.service.parts().ds.remove(&at);
        }
    }
}

/// sw2: what two devices saved at one path apart is one again with the next save there.
#[tokio::test(start_paused = true)]
async fn sw2_two_objects_at_a_path_become_one() {
    let w = World::new().await;
    let alice = w.device("alice", "admin/laptop", EVERYBODY).await;
    let p = alice
        .service
        .create([1; 16], Sharing::Shared)
        .await
        .unwrap();
    for value in ["one", "two", "three"] {
        alice.seal(&p, "/x", value).await;
    }
    until(10, async || objects(&alice, &p, "/x").await == 3).await;
    put(&alice, &p, "/x", "four").await.unwrap();
    assert_eq!(objects(&alice, &p, "/x").await, 1);
    assert_eq!(read(&alice, &p, "/x").await, Some(("four".into(), 1)));
    for value in ["five", "six"] {
        alice.seal(&p, "/x", value).await;
    }
    until(10, async || objects(&alice, &p, "/x").await == 3).await;
    remove(&alice, &p, "/x").await.unwrap();
    assert_eq!(read(&alice, &p, "/x").await, None);
    assert_eq!(objects(&alice, &p, "/x").await, 0);
}

/// sw3: more versions stand than a new one can name: it names eight, and the next the rest.
#[tokio::test(start_paused = true)]
async fn sw3_nine_versions_that_stand_become_one_in_two_steps() {
    let w = World::new().await;
    let alice = w.device("alice", "admin/laptop", EVERYBODY).await;
    let p = alice
        .service
        .create([1; 16], Sharing::Public)
        .await
        .unwrap();
    for i in 0..9 {
        alice.put(&p, "/a", &[], &i.to_string()).await.unwrap();
    }
    until(10, async || {
        read(&alice, &p, "/a").await.is_some_and(|r| r.1 == 9)
    })
    .await;
    let one = put(&alice, &p, "/a", "x").await.unwrap();
    assert_eq!(parents(&alice, &one).len(), 8);
    assert_eq!(read(&alice, &p, "/a").await.unwrap().1, 2);
    put(&alice, &p, "/a", "y").await.unwrap();
    assert_eq!(read(&alice, &p, "/a").await, Some(("y".into(), 1)));
}

/// sw4: what was answered outlives the power; and writes that wait together share one sync.
#[tokio::test(start_paused = true)]
async fn sw4_an_answer_is_on_the_disk() {
    let w = World::new().await;
    let alice = w.device("alice", "admin/laptop", EVERYBODY).await;
    let p = alice
        .service
        .create([1; 16], Sharing::Shared)
        .await
        .unwrap();
    alice.service.close().await.unwrap();
    let mut kept = alice.kept.clone();
    drop(alice);
    kept.slow = true;
    let alice = kept.open().await.unwrap();
    put(&alice, &p, "/0", "0").await.unwrap();
    let all = (1..=100).map(|i| {
        let (d, p) = (&alice, &p);
        async move { put(d, p, &format!("/{i}"), &i.to_string()).await }
    });
    let syncs = &alice.service.parts().syncs;
    let held = syncs.durable.lock().await;
    let asked = syncs.asked.load(Ordering::SeqCst) + 100;
    let goes_on = async {
        until(60, async || syncs.asked.load(Ordering::SeqCst) == asked).await;
        // What tells the others syncs for itself.
        tokio::time::sleep(Duration::from_secs(5)).await;
        let before = alice.life.syncs_asked();
        drop(held);
        before
    };
    let (all, before) = futures::future::join(futures::future::join_all(all), goes_on).await;
    let syncs = alice.life.syncs_asked() - before;
    for done in all {
        done.unwrap();
    }
    assert_eq!(syncs, 1, "for 100 writes that waited together");
    // The power goes.
    let again = alice.killed().await.open().await.unwrap();
    for i in 0..=100 {
        let there = read(&again, &p, &format!("/{i}")).await;
        assert_eq!(there, Some((i.to_string(), 1)));
    }
}

/// sw5: the program is killed at each of its writes to the disk, and the same save asked for
/// once more by whoever heard no answer: it is saved, and once. If somebody saved over it
/// meanwhile, theirs stands.
#[tokio::test(start_paused = true)]
async fn sw5_a_save_asked_for_again_is_one_save() {
    let w = World::new().await;
    let laptop = w.device("alice", "admin/laptop", EVERYBODY).await;
    let phone = w.device("alice", "admin/phone", EVERYBODY).await;
    let p = laptop
        .service
        .create([1; 16], Sharing::Public)
        .await
        .unwrap();
    let want = heads(&laptop, &p).await;
    let from = laptop.device();
    phone.service.follow(&p, &want, &from).await.unwrap();
    until(60, async || heads(&phone, &p).await == want).await;
    let mut kept = laptop.kept.clone();
    laptop.service.close().await.unwrap();
    drop(laptop);
    kept.after_kill = true;
    let (path, value): (Name, _) = ("/a".parse().unwrap(), Bytes::from_static(b"mine"));
    let mut done = false;
    for n in 0.. {
        assert!(n < 200, "it never finishes");
        let path = path.clone().append(n.to_string());
        let at = path.to_string();
        let life = Arc::<Life>::default();
        let dev = kept.open_as(&life).await.unwrap();
        until(60, async || {
            dev.service.parts().policy.policies().contains(&p)
        })
        .await;
        let id = id();
        life.die_after(n);
        let _ = dev.service.put(&p, &path, &value, &id, false).await;
        done = !life.is_dead();
        dev.killed().await;

        let dev = kept.open().await.unwrap();
        let over = n % 2 == 1 && read(&dev, &p, &at).await.is_some();
        if over {
            // Somebody saw it, and saved over it.
            until(600, async || read(&phone, &p, &at).await.is_some()).await;
            put(&phone, &p, &at, "newer").await.unwrap();
            let newer = Some(("newer".to_owned(), 1));
            until(600, async || read(&dev, &p, &at).await == newer).await;
        }
        let again = dev.service.put(&p, &path, &value, &id, true).await;
        let stands = read(&dev, &p, &at).await;
        match again {
            // It was killed before it knew of this write at all.
            Err(e) => {
                assert!(is(&e, NextStep::RetryLater, 196), "after {n}: {e}");
                assert_eq!(stands, None, "after {n}");
            }
            Ok(v) => {
                let own = dev
                    .service
                    .parts()
                    .policy
                    .versions(&p, Some(&v.unwrap().pid()));
                let own = own.iter().filter(|(_, s)| s.device == dev.device());
                assert_eq!(own.count(), 1, "after {n}");
                let expected = if over { "newer" } else { "mine" };
                assert_eq!(stands, Some((expected.into(), 1)), "after {n}");
            }
        }
        dev.killed().await;
        if done {
            break;
        }
    }
    assert!(done);

    // Two saves of one value are two; one asked for again with another value is none.
    let dev = kept.open().await.unwrap();
    let one = put(&dev, &p, "/b", "same").await.unwrap();
    let id = id();
    let b: Name = "/b".parse().unwrap();
    let same = Bytes::from_static(b"same");
    let two = dev.service.put(&p, &b, &same, &id, false).await.unwrap();
    assert_ne!(two, Some(one));
    let e = dev.service.put(&p, &b, &value, &id, true).await;
    assert!(is(&e.unwrap_err(), NextStep::FixRequest, 201));
    // What another write of this device's put in its place first doesn't count for it.
    let e = dev.service.put(&p, &b, &same, &[9; 16], true).await;
    assert!(is(&e.unwrap_err(), NextStep::RetryLater, 196));
    // After an hour nobody remembers.
    hours_pass(1);
    put(&dev, &p, "/c", "x").await.unwrap();
    let e = dev.service.put(&p, &b, &same, &id, true).await;
    assert!(is(&e.unwrap_err(), NextStep::RetryLater, 196));
}

/// sw5: a removal whose answer got lost is answered with the version that it was.
#[tokio::test(start_paused = true)]
async fn sw5_a_removal_asked_for_again_is_that_removal() {
    let w = World::new().await;
    let alice = w.device("alice", "admin/laptop", EVERYBODY).await;
    for (n, sharing) in [(1, Sharing::Shared), (2, Sharing::Public)] {
        let p = alice.service.create([n; 16], sharing).await.unwrap();
        put(&alice, &p, "/a", "x").await.unwrap();
        let (path, nothing, id) = ("/a".parse().unwrap(), Bytes::new(), id());
        let gone = alice.service.put(&p, &path, &nothing, &id, false).await;
        let gone = gone.unwrap();
        assert!(gone.is_some());
        let again = alice.service.put(&p, &path, &nothing, &id, true).await;
        assert_eq!(again.unwrap(), gone);
    }
}

/// What is remembered of the collections written in has a bound, and a forgotten one is read
/// anew.
#[tokio::test(start_paused = true)]
async fn only_so_many_collections_are_remembered() {
    let w = World::new().await;
    let alice = w.device("alice", "admin/laptop", EVERYBODY).await;
    let mut all = Vec::new();
    for n in 0..40 {
        let p = alice
            .service
            .create([n; 16], Sharing::Public)
            .await
            .unwrap();
        put(&alice, &p, "/a", "x").await.unwrap();
        // Those read again and again stay.
        for p in all.iter().take(3) {
            read(&alice, p, "/a").await.unwrap();
        }
        all.push(p);
    }
    let places = &alice.service.parts().places;
    assert_eq!(places.kept().len(), 32);
    assert!(all[..3].iter().all(|p| places.kept().contains(p)));
    assert!(!places.kept().contains(&all[3]));
    let first = put(&alice, &all[3], "/a", "y").await.unwrap();
    assert_eq!(parents(&alice, &first).len(), 1);
    assert_eq!(read(&alice, &all[3], "/a").await, Some(("y".into(), 1)));
}

/// sw5: killed before anything was signed, and then this device saved something else over the
/// same: the save asked for again is saved, for what is there isn't its value.
#[tokio::test(start_paused = true)]
async fn sw5_another_value_in_the_same_place_is_no_answer() {
    let w = World::new().await;
    let laptop = w.device("alice", "admin/laptop", EVERYBODY).await;
    let p = laptop
        .service
        .create([1; 16], Sharing::Public)
        .await
        .unwrap();
    let first = put(&laptop, &p, "/a", "first").await.unwrap();
    let mut kept = laptop.kept.clone();
    kept.after_kill = true;
    laptop.service.close().await.unwrap();
    drop(laptop);
    let (path, value): (Name, _) = ("/a".parse().unwrap(), Bytes::from_static(b"mine"));
    let id = id();
    // As far as the record of it and no farther.
    let mut n = 0;
    let laptop = loop {
        let life = Arc::<Life>::default();
        let dev = kept.open_as(&life).await.unwrap();
        n += 1;
        life.die_after(n);
        let _ = dev.service.put(&p, &path, &value, &id, false).await;
        dev.killed().await;
        let dev = kept.open().await.unwrap();
        let intents = dev
            .service
            .parts()
            .ds
            .scan_under(&crate::store::record("put"), 0);
        if !intents.is_empty() {
            break dev;
        }
        dev.killed().await;
    };
    assert_eq!(read(&laptop, &p, "/a").await, Some(("first".into(), 1)));
    let anew = laptop
        .put(&p, "/a", &[first], "written anew")
        .await
        .unwrap();
    until(10, async || {
        read(&laptop, &p, "/a").await == Some(("written anew".into(), 1))
    })
    .await;
    let saved = laptop.service.put(&p, &path, &value, &id, true).await;
    assert_ne!(saved.unwrap(), Some(anew));
    assert_eq!(read(&laptop, &p, "/a").await, Some(("mine".into(), 1)));
}

/// sw6: a value nobody may seal just now is refused at once, with what helps and who; only what
/// the owner's device mends by itself is waited for.
#[tokio::test(start_paused = true)]
async fn sw6_sealing_waits_for_nobody_else() {
    let mut w = World::new().await;
    let (alice, bob, p) = shared(&w, Sharing::Shared).await;
    let online = w.publishes("carol").await;
    let carol = w.ns("carol");
    alice.service.parts().refresh(&carol).await.unwrap();
    alice.list(&p, &[w.ns("bob"), carol]).await.unwrap();
    let before = alice.lists(&p).await;
    until(60, async || bob.lists(&p).await == before).await;

    // Carol has another key and revokes the old one.
    let revokes = async |w: &mut World, n: u64| {
        let person = w.people.get_mut("carol").unwrap();
        person.revoked.push(person.enc_key());
        person.change_key(n).await;
        person.publish();
        w.contexts(EVERYBODY)
    };
    let now = revokes(&mut w, 2).await;
    drop(online);
    let _online = w.publishes("carol").await;
    alice.kept.agent().contexts.send_replace(now);
    while !alice.service.parts().access.stale(&p).await.unwrap() {
        tokio::task::yield_now().await;
    }
    put(&alice, &p, "/a", "sealed anew").await.unwrap();
    let after = alice.lists(&p).await;
    assert_ne!(after, before);
    until(60, async || bob.lists(&p).await == after).await;

    // Somebody who only writes is told to wait: the owner's devices don't know of it yet.
    let now = revokes(&mut w, 3).await;
    bob.kept.agent().contexts.send_replace(now);
    until(30, async || {
        bob.service.parts().access.stale(&p).await.unwrap()
    })
    .await;
    let begun = tokio::time::Instant::now();
    let e = put(&bob, &p, "/b", "x").await.unwrap_err();
    assert!(is(&e, NextStep::RetryLater, 66), "{e}");
    assert!(begun.elapsed() < Duration::from_secs(1));
    for who in ["carol", "alice"] {
        assert!(e.why.contains(&w.ns(who).to_string()), "{e}");
    }

    // Somebody who is nobody here.
    let dora = w.device("dora", "member/phone", EVERYBODY).await;
    let want = heads(&alice, &p).await;
    let from = alice.device();
    dora.service.follow(&p, &want, &from).await.unwrap();
    until(60, async || !heads(&dora, &p).await.is_empty()).await;
    let e = put(&dora, &p, "/c", "x").await.unwrap_err();
    assert_eq!(e.reason.next(), NextStep::AskOwner, "{e}");
}

/// sw6: a reader this device never met holds up no save, and reads it once he has his key.
#[tokio::test(start_paused = true)]
async fn sw6_a_reader_never_met_holds_up_no_save() {
    let w = World::new().await;
    let laptop = w.device("alice", "admin/laptop", EVERYBODY).await;
    let p = laptop
        .service
        .create([1; 16], Sharing::Shared)
        .await
        .unwrap();
    let carol = w.ns("carol");
    {
        let _online = w.publishes("carol").await;
        laptop.service.parts().refresh(&carol).await.unwrap();
    }
    laptop.list(&p, std::slice::from_ref(&carol)).await.unwrap();
    let phone = w.device("alice", "admin/phone", &["alice"]).await;
    let (want, from) = (heads(&laptop, &p).await, laptop.device());
    phone.service.follow(&p, &want, &from).await.unwrap();
    until(60, async || put(&phone, &p, "/a", "x").await.is_ok()).await;

    // Every link is cut, and nothing of hers was ever here.
    let laptop = laptop.killed().await;
    let parts = phone.service.parts();
    parts.validator.keyring().forget(&carol);
    for (at, _) in parts.ds.scan_under(&crate::store::record("context"), 0) {
        parts.ds.remove(&at);
    }
    let begun = tokio::time::Instant::now();
    put(&phone, &p, "/b", "for carol").await.unwrap();
    assert!(begun.elapsed() < Duration::from_secs(1));
    assert!(parts.validator.keyring().held(&carol).is_none());

    let hers = w.device("carol", "member/phone", EVERYBODY).await;
    let from = phone.device();
    hers.service.follow(&p, &want, &from).await.unwrap();
    let _laptop = laptop.open().await.unwrap();
    until(60, async || {
        let b = hers.service.read(&p, &"/b".parse().unwrap()).await;
        b.is_ok_and(|b| b.is_some_and(|b| b.value.unwrap() == "for carol"))
    })
    .await;
}

/// sw6: what is known of a reader never met is asked for as soon as the list is here; if they took
/// their key back, nothing more is sealed under that list.
#[tokio::test(start_paused = true)]
async fn sw6_a_reader_never_met_who_took_a_key_back() {
    let mut w = World::new().await;
    let (alice, bob, p) = shared(&w, Sharing::Shared).await;
    let carol = w.ns("carol");
    {
        let _online = w.publishes("carol").await;
        alice.service.parts().refresh(&carol).await.unwrap();
    }
    // The laptop's agent goes on saying that nothing changed.
    let person = w.people.get_mut("carol").unwrap();
    person.revoked.push(person.enc_key());
    person.change_key(2).await;
    person.publish();
    let _online = w.publishes("carol").await;
    alice.list(&p, &[w.ns("bob"), carol.clone()]).await.unwrap();
    let before = alice.lists(&p).await;

    let phone = w.device("alice", "admin/phone", &["alice", "bob"]).await;
    let tablet = w.device("bob", "member/tablet", &["alice", "bob"]).await;
    let (want, from) = (heads(&alice, &p).await, alice.device());
    let begun = tokio::time::Instant::now();
    for d in [&phone, &tablet] {
        d.service.follow(&p, &want, &from).await.unwrap();
        until(30, async || d.lists(&p).await == before).await;
        until(30, async || {
            let stale = d.service.parts().access.stale(&p).await;
            stale.is_ok_and(|stale| stale)
        })
        .await;
    }
    assert!(begun.elapsed() < Duration::from_secs(60), "at a round");
    let e = put(&tablet, &p, "/b", "x").await.unwrap_err();
    assert!(
        is(&e, NextStep::RetryLater, 66) && e.why.contains(&carol.to_string()),
        "{e}"
    );
    // The phone has to know first that the rules it was given are its person's newest.
    let begun = tokio::time::Instant::now();
    let done = async || put(&phone, &p, "/a", "sealed anew").await.is_ok();
    until(30, done).await;
    assert!(begun.elapsed() < Duration::from_secs(30));
    assert_ne!(phone.lists(&p).await, before);
    drop(bob);
}

/// sw15: a new device of hers that hasn't the key yet doesn't call a path empty while something it
/// can't open may lie there, nor remove nothing there; what is removed hides nothing. With the key
/// it reads what is there.
#[tokio::test(start_paused = true)]
async fn sw15_what_cannot_be_opened_is_not_nothing() {
    use futures::StreamExt;
    use ndn_channel::{Got, Select};
    use ndn_data_client::{Notice, Options};
    let mut w = World::new().await;
    let laptop = w.device("alice", "admin/laptop", EVERYBODY).await;
    let p = laptop.service.create([7; 16], Sharing::Private).await;
    let p = p.unwrap();
    put(&laptop, &p, "/settings", "hers").await.unwrap();
    put(&laptop, &p, "/old", "x").await.unwrap();
    remove(&laptop, &p, "/old").await.unwrap();
    let alice = w.people.get_mut("alice").unwrap();
    let before = alice.enc_secret();
    alice.change_key(2).await;
    let pad = w.device("alice", "admin/pad", EVERYBODY).await;
    let want = heads(&laptop, &p).await;
    pad.service
        .follow(&p, &want, &laptop.device())
        .await
        .unwrap();
    let data = pad.service.data(Options::default()).await.unwrap();
    let c = data.open_collection(&p.prefix()).await.unwrap();
    let below = Select::Prefix("/settings".parse().unwrap());
    let mut items = std::pin::pin!(c.get(below).await.unwrap());
    let hidden = async |path: &str| {
        let got = pad.service.read(&p, &path.parse().unwrap()).await;
        got.is_err_and(|e| e.reason == Reason::new(NextStep::RetryLater, 67))
    };
    until(60, async || hidden("/settings").await).await;
    let first = tokio::time::timeout(Duration::from_secs(60), items.next()).await;
    match first.unwrap() {
        Some(Err(Notice::Unreadable { path, why, .. })) => {
            assert!(path.is_empty());
            assert!(why.why.contains("don't take it for empty"), "{why}");
        }
        other => panic!("{other:?}"),
    }
    let nothing = Bytes::new();
    let path = "/settings".parse().unwrap();
    let gone = pad.service.put(&p, &path, &nothing, &id(), false).await;
    assert_eq!(
        gone.unwrap_err().reason,
        Reason::new(NextStep::RetryLater, 67)
    );
    assert_eq!(read(&laptop, &p, "/settings").await.unwrap().0, "hers");

    // The key comes: what was hidden is read, and nothing is any more.
    pad.kept.agent().gets_secret(&before.0, &before.1);
    let hers = Some(("hers".to_owned(), 1));
    until(130, async || !hidden("/none").await).await;
    assert_eq!(read(&pad, &p, "/settings").await, hers);
    assert_eq!(read(&pad, &p, "/none").await, None);
    let mut given = Vec::new();
    while given.len() < 2 {
        let next = tokio::time::timeout(Duration::from_secs(60), items.next()).await;
        given.push(match next.unwrap() {
            Some(Ok(Got::Kept(k))) if k.value.is_some() => k.path.to_string(),
            Some(Err(Notice::NoneHidden)) => "none hidden".to_owned(),
            other => panic!("{other:?}"),
        });
    }
    given.sort();
    assert_eq!(given, ["/settings", "none hidden"]);
}

/// sw15: the key to what is there doesn't come. 10 minutes after the first such was met a path is
/// empty for a reader, and more of it that comes begins nothing anew, nor does a restart. Nobody is
/// told that something was removed, and a stream says for as long that something is hidden. The key
/// opens it still.
#[tokio::test(start_paused = true)]
async fn sw15_what_never_opens_blocks_nobody_for_good() {
    use futures::StreamExt;
    use ndn_channel::Select;
    use ndn_data_client::{Notice, Options};
    let mut w = World::new().await;
    let laptop = w.device("alice", "admin/laptop", EVERYBODY).await;
    let p = laptop.service.create([7; 16], Sharing::Private).await;
    let p = p.unwrap();
    put(&laptop, &p, "/settings", "hers").await.unwrap();
    let alice = w.people.get_mut("alice").unwrap();
    let before = alice.enc_secret();
    alice.change_key(2).await;
    let pad = w.device("alice", "admin/pad", EVERYBODY).await;
    let want = heads(&laptop, &p).await;
    let by = laptop.device();
    pad.service.follow(&p, &want, &by).await.unwrap();
    let wait = Reason::new(NextStep::RetryLater, 67);
    let path: Name = "/settings".parse().unwrap();
    let hidden = async |d: &Dev| {
        let got = d.service.read(&p, &path).await;
        got.is_err_and(|e| e.reason == wait)
    };
    until(60, async || hidden(&pad).await).await;
    // It lasts over a restart, and not from there on.
    let kept = pad.kept.clone();
    pad.service.close().await.unwrap();
    let mut pad = kept.open().await.unwrap();
    until(60, async || hidden(&pad).await).await;
    hours_pass(1);
    for i in 0..3 {
        assert_eq!(read(&pad, &p, "/settings").await, None);
        let more = put(&laptop, &p, &format!("/more/{i}"), "x").await.unwrap();
        let store = pad.service.parts().objects.store();
        until(60, async || store.fetch(more.name()).unwrap().is_some()).await;
        if i == 1 {
            let kept = pad.kept.clone();
            pad.service.close().await.unwrap();
            pad = kept.open().await.unwrap();
        }
    }
    assert_eq!(read(&pad, &p, "/settings").await, None);
    let nothing = Bytes::new();
    let gone = pad.service.put(&p, &path, &nothing, &id(), false).await;
    assert_eq!(gone.unwrap_err().reason, wait);
    let data = pad.service.data(Options::default()).await.unwrap();
    let c = data.open_collection(&p.prefix()).await.unwrap();
    let all = c.get(Select::Prefix(Name::root())).await.unwrap();
    let mut items = std::pin::pin!(all);
    let first = tokio::time::timeout(Duration::from_secs(60), items.next()).await;
    assert!(
        matches!(first.unwrap(), Some(Err(Notice::Unreadable { path, .. })) if path.is_empty())
    );
    let next = tokio::time::timeout(Duration::from_secs(600), items.next()).await;
    assert!(next.is_err(), "{next:?}");

    pad.kept.agent().gets_secret(&before.0, &before.1);
    until(130, async || read(&pad, &p, "/settings").await.is_some()).await;
    // The next that can't be opened is waited for anew.
    until(130, async || !hidden(&pad).await).await;
    let since = crate::store::record("shut");
    assert!(pad.service.parts().ds.scan_under(&since, 1).is_empty());
}

/// sw15: she has a new key, and a list was made for it. A device that has only that one can write
/// again, but not open what is older. What it saves there pushes nothing aside: the other device
/// sees both, and its next save leaves one.
#[tokio::test(start_paused = true)]
async fn sw15_a_save_over_what_cannot_be_opened_stands_beside_it() {
    let mut w = World::new().await;
    let laptop = w.device("alice", "admin/laptop", EVERYBODY).await;
    let p = laptop.service.create([7; 16], Sharing::Private).await;
    let p = p.unwrap();
    put(&laptop, &p, "/settings", "hers").await.unwrap();
    let alice = w.people.get_mut("alice").unwrap();
    alice.change_key(2).await;
    alice.publish();
    laptop.kept.agent().gets_key(&w.people["alice"]);
    let store = laptop.service.parts().objects.store();
    store.insert(w.people["alice"].enc_cert()).unwrap();
    let contexts = w.contexts(EVERYBODY);
    laptop.kept.agent().contexts.send_replace(contexts.clone());
    let pad = w.kept("alice", "admin/pad", EVERYBODY).await;
    pad.agent().contexts.send_replace(contexts);
    let pad = pad.open().await.unwrap();
    let store = pad.service.parts().objects.store();
    store.insert(w.people["alice"].enc_cert()).unwrap();
    let want = heads(&laptop, &p).await;
    let by = laptop.device();
    pad.service.follow(&p, &want, &by).await.unwrap();
    let parts = Arc::clone(laptop.service.parts());
    until(120, async || {
        let made = Arc::clone(&parts).mend_list(&p).await;
        made.is_ok() && put(&pad, &p, "/pad", "x").await.is_ok()
    })
    .await;
    let path = "/settings".parse().unwrap();
    let refused = pad.service.read(&p, &path).await.unwrap_err();
    assert_eq!(refused.reason, Reason::new(NextStep::RetryLater, 67));

    put(&pad, &p, "/settings", "pad's").await.unwrap();
    assert_eq!(
        read(&pad, &p, "/settings").await,
        Some(("pad's".to_owned(), 1))
    );
    let both = async || read(&laptop, &p, "/settings").await.unwrap().1 == 2;
    until(120, both).await;
    put(&laptop, &p, "/settings", "one").await.unwrap();
    let one = Some(("one".to_owned(), 1));
    assert_eq!(read(&laptop, &p, "/settings").await, one);
    until(120, async || read(&pad, &p, "/settings").await == one).await;
}

/// P4: who was let go opens nothing that is signed after that was done: not what was being sealed
/// meanwhile, and not what another of the owner's devices let them go from.
#[tokio::test(start_paused = true)]
async fn sw6_a_put_under_way_is_not_sealed_for_somebody_let_go() {
    let w = World::new().await;
    let (alice, bob, p) = shared(&w, Sharing::Shared).await;
    let agent = Arc::clone(alice.kept.agent());
    let list_of = |v: &VersionName| {
        let store = alice.service.parts().objects.store();
        let wire = store.fetch(v.name()).unwrap().unwrap();
        ndn_object::envelope(&wire).unwrap().acl.unwrap()
    };
    let large = "x".repeat(3 << 20);
    let path: Name = "/large".parse().unwrap();
    let value = Bytes::from(large.into_bytes());

    // What is being sealed: the agent is slow to open the list, which is new.
    let _online = w.publishes("carol").await;
    let carol = w.ns("carol");
    alice.service.parts().refresh(&carol).await.unwrap();
    alice.list(&p, &[w.ns("bob"), carol]).await.unwrap();
    until(60, async || {
        !alice.service.parts().notices.status(&p).unproven > 0
    })
    .await;
    let go_on = agent.opens.holds_the_next();
    let write = id();
    let put_large = alice.service.put(&p, &path, &value, &write, false);
    let let_go = async {
        until(10, async || agent.opens.holds()).await;
        let done = alice.service.let_go(&p, &w.ns("bob"), None, None).await;
        assert_eq!(done.unwrap(), LetGo::Done);
        go_on.notify_one();
    };
    let (put_large, ()) = tokio::join!(put_large, let_go);
    let now = alice.lists(&p).await;
    assert_eq!(now, [list_of(&put_large.unwrap().unwrap())].into());

    // What is being signed: letting go is done once that is there.
    let go_on = agent.signs.holds_the_next();
    let write = id();
    let small = Bytes::from_static(b"small");
    let before = alice.lists(&p).await;
    let put_small = alice.service.put(&p, &path, &small, &write, false);
    let done = std::sync::atomic::AtomicBool::new(false);
    let let_go = async {
        until(10, async || agent.signs.holds()).await;
        let gone = alice.service.let_go(&p, &w.ns("carol"), None, None).await;
        assert_eq!(gone.unwrap(), LetGo::Done);
        done.store(true, Ordering::SeqCst);
    };
    let signs = async {
        until(10, async || alice.lists(&p).await != before).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!done.load(Ordering::SeqCst), "it is not signed yet");
        go_on.notify_one();
    };
    let (put_small, (), ()) = tokio::join!(put_small, let_go, signs);
    assert_eq!(before, [list_of(&put_small.unwrap().unwrap())].into());
    drop(bob);
}

/// sw7: the agent is asked once for a key, and what it said is good for no longer than the right
/// it was asked under.
#[tokio::test(start_paused = true)]
async fn sw7_a_kept_key_outlives_no_right() {
    let mut w = World::new().await;
    let (alice, bob, p) = shared(&w, Sharing::Shared).await;
    let agent = Arc::clone(bob.kept.agent());
    let asked = || agent.opened.load(Ordering::SeqCst);
    let before = asked();
    for i in 0..20 {
        put(&bob, &p, "/n", &i.to_string()).await.unwrap();
        read(&bob, &p, "/n").await.unwrap();
    }
    assert_eq!(asked(), before, "20 values");
    let last = Some(("19".to_owned(), 1));
    until(60, async || read(&alice, &p, "/n").await == last).await;

    let done = alice.service.let_go(&p, &w.ns("bob"), None, None).await;
    assert_eq!(done.unwrap(), LetGo::Done);
    until(60, async || put(&bob, &p, "/n", "late").await.is_err()).await;
    let e = put(&bob, &p, "/n", "late").await.unwrap_err();
    assert_eq!(e.reason.next(), NextStep::AskOwner, "{e}");

    // The own key changed: the agent decides anew.
    let own = bob.service.create([2; 16], Sharing::Private).await.unwrap();
    put(&bob, &own, "/a", "x").await.unwrap();
    let before = asked();
    read(&bob, &own, "/a").await.unwrap();
    assert_eq!(asked(), before);
    let person = w.people.get_mut("bob").unwrap();
    person.change_key(2).await;
    person.publish();
    bob.kept
        .agent()
        .contexts
        .send_replace(w.contexts(EVERYBODY));
    tokio::time::sleep(Duration::from_secs(1)).await;
    let _ = bob.service.read(&own, &"/a".parse().unwrap()).await;
    assert!(asked() > before);
}

/// sw13: the first rules of a collection for few name no list of readers yet. A device that has
/// only those writes nothing in it, in clear or otherwise, shows it as public to nobody, and lets
/// nobody in; that is told. If the list stays away, for the device that made the collection is
/// gone, another of the person's makes it, and everything goes on, sealed.
#[tokio::test(start_paused = true)]
async fn sw13_nothing_is_written_in_clear_before_the_list_is_there() {
    for sharing in [Sharing::Private, Sharing::Shared] {
        let w = World::new().await;
        let laptop = w.device("alice", "admin/laptop", EVERYBODY).await;
        let phone = w.device("alice", "member/phone", EVERYBODY).await;
        let p = begins(&laptop, [1; 16], sharing).await;
        let want = heads(&laptop, &p).await;
        for d in [&laptop, &phone] {
            let by = laptop.device();
            d.service.follow(&p, &want, &by).await.unwrap();
            until(30, async || heads(d, &p).await == want).await;
        }
        laptop.killed().await;

        let later = Reason::new(NextStep::RetryLater, 67);
        for value in ["x", ""] {
            let path = "/a".parse().unwrap();
            let value = Bytes::from(value);
            let e = phone.service.put(&p, &path, &value, &id(), false).await;
            assert_eq!(e.unwrap_err().reason, later);
        }
        let e = phone.put(&p, "/a", &[], "x").await.unwrap_err();
        assert_eq!(e.reason, Reason::new(NextStep::RetryLater, 4));
        assert_eq!(phone.service.sharing(&p).await.unwrap(), sharing);
        assert!(phone.service.members(&p).await.is_err());
        let e = phone.service.core().parties(&p).await.unwrap_err();
        assert_eq!(e.reason.next(), NextStep::RetryLater);
        assert!(waits_for_list(&phone, &p));
        // Neither may anybody be let in or go, or be asked in.
        let e = phone.service.invite(&p, Offer::default()).await;
        match (e.unwrap_err().reason.next(), sharing) {
            (NextStep::RetryLater, Sharing::Shared) => {}
            // Nobody ever is.
            (NextStep::FixRequest, Sharing::Private) => {}
            (next, _) => panic!("{next:?}"),
        }
        let bob = w.ns("bob");
        let e = phone.service.let_go(&p, &bob, None, None).await;
        assert_eq!(e.unwrap_err().reason, later);
        for write in [true, false] {
            let who = ndn_access::Admission {
                person: bob.clone(),
                write,
                readmit: Vec::new(),
            };
            let e = phone.service.parts().access.admit(&p, &who).await;
            assert_eq!(e.unwrap_err().reason, later);
        }

        until(180, async || put(&phone, &p, "/a", "x").await.is_ok()).await;
        let parts = phone.service.parts();
        for v in parts.policy.held_data(&p).await.unwrap() {
            assert!(parts.is_sealed(v.name()).unwrap());
        }
        assert_eq!(read(&phone, &p, "/a").await, Some(("x".into(), 1)));
        let shown = phone.service.collections();
        assert!(shown.iter().all(|c| c.waiting.is_none()));
    }
}

/// sw13: the same for the list of the person's collections, which every device follows before it
/// is there: another device enters nothing until it can seal it, and then does.
#[tokio::test(start_paused = true)]
async fn sw13_nothing_is_entered_in_clear() {
    let w = World::new().await;
    let laptop = w.device("alice", "admin/laptop", EVERYBODY).await;
    let phone = w.device("alice", "member/phone", EVERYBODY).await;
    let index = laptop.service.parts().index().unwrap();
    let root = ObjectRoot::derived(&w.ns("alice"), b"ndn-data/index/1").0;
    assert_eq!(begins(&laptop, root, Sharing::Private).await, index);
    until(30, async || !heads(&phone, &index).await.is_empty()).await;
    let made = phone.service.create([7; 16], Sharing::Private).await;
    let made = made.unwrap();
    let entries = |d: &Dev| {
        let parts = d.service.parts();
        let all = parts.policy.versions(&index, None).into_iter();
        let all = all.map(|(v, _)| v).filter(|v| v.keyword() == b"obj");
        all.collect::<Vec<_>>()
    };
    tokio::time::sleep(Duration::from_secs(20)).await;
    assert!(entries(&phone).is_empty());
    let there = |c: &crate::Collection| c.id == made && c.waiting.is_none();
    until(180, async || laptop.service.collections().iter().any(there)).await;
    let parts = phone.service.parts();
    let all = entries(&phone);
    assert!(!all.is_empty() && all.iter().all(|v| parts.is_sealed(v.name()).unwrap()));
}

/// Whether `d` says that `p` waits for its list.
fn waits_for_list(d: &Dev, p: &PolicyId) -> bool {
    let shown = d.service.collections().into_iter().find(|c| c.id == *p);
    let why = shown.and_then(|c| c.waiting).map(|e| e.reason);
    why == Some(Reason::new(NextStep::RetryLater, 67))
}

/// sw13: a list that counts no more is none: the device that made it is revoked, with all it did.
/// That is told, and another device makes one.
#[tokio::test(start_paused = true)]
async fn sw13_a_list_that_counts_no_more_is_none() {
    let mut w = World::new().await;
    let laptop = w.device("alice", "admin/laptop", EVERYBODY).await;
    let tablet = w.device("alice", "member/tablet", EVERYBODY).await;
    let p = begins(&laptop, [1; 16], Sharing::Shared).await;
    let want = heads(&laptop, &p).await;
    let by = laptop.device();
    for d in [&laptop, &tablet] {
        d.service.follow(&p, &want, &by).await.unwrap();
        until(30, async || heads(d, &p).await == want).await;
    }
    tablet
        .service
        .parts()
        .refresh(&w.ns("alice"))
        .await
        .unwrap();
    tablet.list(&p, &[]).await.unwrap();
    until(30, async || heads(&laptop, &p).await != want).await;
    put(&laptop, &p, "/a", "x").await.unwrap();
    let key = tablet.kept.agent().key_name();
    tablet.killed().await;

    let person = w.people.get_mut("alice").unwrap();
    person.revoked.push(key);
    person.publish();
    laptop
        .kept
        .agent()
        .contexts
        .send_replace(w.contexts(EVERYBODY));
    until(30, async || heads(&laptop, &p).await == want).await;
    until(30, async || waits_for_list(&laptop, &p)).await;
    until(180, async || put(&laptop, &p, "/b", "y").await.is_ok()).await;
    assert!(!waits_for_list(&laptop, &p));
}

/// sw13: the list another device made meanwhile lets nobody go: whom the maker let in is in, and
/// everybody can save, also when the maker is gone. Whom the maker let go stays out.
#[tokio::test(start_paused = true)]
async fn sw13_a_list_made_apart_takes_nobody_out() {
    // Once where the laptop's head is not the first by name, whose device it would be anyway.
    let mut last = false;
    for n in 1u8.. {
        let goes = n > 1;
        let w = World::new().await;
        let _online = (w.publishes("bob").await, w.publishes("carol").await);
        let phone = w.device("alice", "admin/phone", EVERYBODY).await;
        let laptop = w.device("alice", "member/laptop", EVERYBODY).await;
        let bob = w.device("bob", "member/phone", EVERYBODY).await;
        let carol = w.device("carol", "member/phone", EVERYBODY).await;
        let p = begins(&phone, [n; 16], Sharing::Shared).await;
        let want = heads(&phone, &p).await;
        let by = phone.device();
        for d in [&phone, &laptop] {
            d.service.follow(&p, &want, &by).await.unwrap();
        }
        until(30, async || heads(&laptop, &p).await == want).await;
        // Each makes a list while the other is off.
        let phone = phone.killed().await;
        until(180, async || !laptop.lists(&p).await.is_empty()).await;
        let theirs = heads(&laptop, &p).await;
        until(60, async || put(&laptop, &p, "/before", "x").await.is_ok()).await;
        let laptop = laptop.killed().await;
        let phone = phone.open().await.unwrap();
        until(180, async || !phone.lists(&p).await.is_empty()).await;
        assert_ne!(heads(&phone, &p).await, theirs);
        for d in [&bob, &carol] {
            let code = phone.service.invite(&p, Offer::default()).await.unwrap();
            d.service.join(&code.text).await.unwrap();
        }
        let (who, other) = (w.ns("bob"), w.ns("carol"));
        if goes {
            phone.service.let_go(&p, &who, None, None).await.unwrap();
        }
        put(&phone, &p, "/a", "hers").await.unwrap();
        until(120, async || read(&carol, &p, "/a").await.is_some()).await;
        // Whoever only reads gives nobody anything.
        put(&carol, &p, "/hers", "z").await.unwrap();
        phone.killed().await;

        // Without the network's word on the person's keys it makes no list by itself.
        laptop.agent().offline.store(goes, Ordering::SeqCst);
        let laptop = laptop.open().await.unwrap();
        let want = heads(&carol, &p).await;
        let by = carol.device();
        laptop.service.follow(&p, &want, &by).await.unwrap();
        let store = laptop.service.parts().objects.store();
        until(60, async || {
            want.iter().all(|v| store.fetch(v).unwrap().is_some())
        })
        .await;
        // The packets that open the other list come after it.
        until(60, async || laptop.service.split(&p).await.is_ok()).await;
        assert!(laptop.service.split(&p).await.unwrap().is_none());
        if goes {
            // Carol can't open the laptop's. She hears of no decision, and waits for none.
            until(60, async || carol.lists(&p).await.len() == 2).await;
            let mut both = heads(&laptop, &p).await;
            both.sort();
            last = !theirs.contains(&both[0]);
            let e = put(&carol, &p, "/c", "y").await.unwrap_err();
            assert_eq!(e.reason, Reason::new(NextStep::RetryLater, 65));
            assert!(e.why.contains("aren't one yet; try again soon"), "{e}");
            let e = carol.service.members(&p).await.unwrap_err();
            assert_eq!(e.reason.next(), NextStep::RetryLater);
            assert!(!e.why.contains("decide"), "{e}");
            // The laptop makes one of both by itself, for its own says nothing.
            laptop.kept.agent().offline.store(false, Ordering::SeqCst);
            until(90, async || put(&carol, &p, "/c", "y").await.is_ok()).await;
            carol.service.core().parties(&p).await.unwrap();
        }
        until(60, async || match put(&laptop, &p, "/b2", "x").await {
            Ok(_) => true,
            // What it is still to learn is asked for then; nobody has to do anything.
            Err(e) => {
                assert!(e.why.contains("try again soon"), "{e}");
                false
            }
        })
        .await;
        assert_eq!(laptop.lists(&p).await.len(), 1);
        let now = laptop.service.parts().access.readers(&p).await.unwrap();
        let has = |x: &Name| now.agreed.iter().any(|r| r.person == *x);
        assert_eq!((has(&who), has(&other)), (!goes, true));
        // The laptop may lack their keys, which it never met: they have them after a round.
        until(1_200, async || put(&carol, &p, "/c", "y").await.is_ok()).await;
        // What was sealed for the laptop's own list too.
        let path = "/before".parse().unwrap();
        until(1_200, async || {
            let there = carol.service.read(&p, &path).await;
            there.is_ok_and(|v| v.is_some_and(|v| v.value.as_deref() == Some(b"x")))
        })
        .await;
        if !goes {
            until(1_200, async || put(&bob, &p, "/d", "z").await.is_ok()).await;
        }
        assert_eq!(put(&bob, &p, "/d", "z").await.is_ok(), !goes);
        if last {
            return;
        }
        assert!(n < 20, "the laptop's head is always the first");
    }
}

/// The first rules of a collection, as they are before it has its list; `d` never makes that.
async fn begins(d: &Dev, root: [u8; 16], sharing: Sharing) -> PolicyId {
    let me = d.service.parts();
    let p = crate::make::id_of(&me.me.person, root, sharing);
    let oid = Oid {
        root: ObjectRoot(root),
        readable: p.pid.components()[1..].to_vec(),
    };
    let claim = me.objects.ledger();
    let claim = claim.claim(me.objects.key_digest(), &p.pid, [1; 16]).await;
    let body = PolicyBody {
        scope: vec![Name::root()],
        ..PolicyBody::default()
    };
    let p = me.policy.create(&claim.unwrap(), oid, body).await.unwrap();
    me.objects.store().barrier().await.unwrap();
    p
}

/// sw8: asked for twice with one root it is one collection, and killed at any write in between
/// nobody gets to see one that lacks its list.
#[tokio::test(start_paused = true)]
async fn sw8_a_collection_is_made_whole_or_not_at_all() {
    let w = World::new().await;
    let first = w.device("alice", "admin/laptop", EVERYBODY).await;
    let one = first
        .service
        .create([1; 16], Sharing::Shared)
        .await
        .unwrap();
    let two = first
        .service
        .create([1; 16], Sharing::Shared)
        .await
        .unwrap();
    assert_eq!(one, two);
    // For others it is another one: whoever wants it for few never gets one that all may read.
    let open = first.service.create([1; 16], Sharing::Public).await;
    let open = open.unwrap();
    assert_ne!(open, one);
    assert_eq!(first.service.collections().len(), 2);
    first.service.close().await.unwrap();
    let mut before = first.kept.clone();
    drop(first);
    before.after_kill = true;
    let mut done = false;
    for n in 0..100u8 {
        let kept = before.with_disk(before.backup());
        let life = Arc::<Life>::default();
        let dev = kept.open_as(&life).await.unwrap();
        life.die_after(n.into());
        let made = dev.service.create([n + 10; 16], Sharing::Private).await;
        done = made.is_ok() && !life.is_dead();
        dev.killed().await;
        let dev = kept.open().await.unwrap();
        for c in dev.service.collections() {
            if c.id == open {
                continue;
            }
            let of = dev.service.parts();
            let heads = of.policy.policy_heads(&c.id).await.unwrap();
            let sealed = heads.iter().all(|v| of.policy.acl_of(v).is_some());
            assert!(sealed && !heads.is_empty(), "after {n}");
        }
        let p = dev
            .service
            .create([n + 10; 16], Sharing::Private)
            .await
            .unwrap();
        put(&dev, &p, "/a", "private").await.unwrap();
        assert!(dev.lists(&p).await.len() == 1, "after {n}");
        dev.killed().await;
        if done {
            break;
        }
    }
    assert!(done);
}

/// M2: in a store that is new the certificate of the own encryption key is fetched first.
#[tokio::test(start_paused = true)]
async fn sw8_the_first_collection_of_a_new_store() {
    let w = World::new().await;
    let _online = w.publishes("alice").await;
    let kept = w.kept("alice", "admin/laptop", EVERYBODY).await;
    let dev = kept.open().await.unwrap();
    let p = dev.service.create([1; 16], Sharing::Shared).await.unwrap();
    put(&dev, &p, "/a", "x").await.unwrap();
}

/// sw8: while a collection can't get its list, for the agent is locked, it is nobody's to see and
/// nothing is written in it; the next round makes it whole.
#[tokio::test(start_paused = true)]
async fn sw8_nothing_is_written_before_the_list() {
    let w = World::new().await;
    let dev = w.device("alice", "admin/laptop", EVERYBODY).await;
    dev.kept.agent().locked.store(true, Ordering::SeqCst);
    let made = dev.service.create([5; 16], Sharing::Shared).await;
    made.unwrap_err();
    let p = dev.service.parts().policy.policies()[0].clone();
    let refused = async || {
        assert!(dev.service.collections().is_empty());
        let e = put(&dev, &p, "/a", "not for everybody").await;
        assert!(is(&e.unwrap_err(), NextStep::RetryLater, 67));
    };
    refused().await;
    tokio::time::sleep(Duration::from_secs(700)).await;
    refused().await;
    dev.kept.agent().locked.store(false, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(700)).await;
    assert_eq!(dev.service.collections().len(), 1);
    assert_eq!(dev.lists(&p).await.len(), 1);
    put(&dev, &p, "/a", "for me").await.unwrap();
}

/// sw8: one more collection than the links can name is refused before anything is signed.
#[tokio::test(start_paused = true)]
async fn sw8_one_too_many_is_never_signed() {
    let w = World::new().await;
    let dev = w.device("alice", "admin/laptop", EVERYBODY).await;
    let theirs = |i: usize| PolicyId {
        owner: w.ns("bob"),
        pid: Name::root().append([i as u8; 16]),
    };
    let me = dev.service.parts();
    me.follow_all((0..FOLLOWED_GROUPS_MAX).map(theirs).collect())
        .await;
    let e = dev.service.create([200; 16], Sharing::Shared).await;
    assert!(is(&e.unwrap_err(), NextStep::FixLocal, 193));
    let all = dev.service.parts().policy.policies();
    assert!(!all.iter().any(|p| p.pid == Name::root().append([200; 16])));
}

/// sw9: letting somebody go is asked twice and done once; what would be lost by it is agreed to
/// first, and as it is at that moment.
#[tokio::test(start_paused = true)]
async fn sw9_letting_somebody_go_is_done_once() {
    let w = World::new().await;
    let (alice, bob, p) = shared(&w, Sharing::Shared).await;
    let him = w.ns("bob");
    let removals = async || {
        let me = alice.service.parts();
        let (_, body) = me.policy.merge_base(&p).await.unwrap();
        body.removes.iter().filter(|r| r.person == him).count()
    };
    let members = alice.service.members(&p).await.unwrap();
    assert!(members.writers.contains(&him) && members.settled);
    let let_go = async |seen: Option<&Name>| alice.service.let_go(&p, &him, seen, None).await;
    assert_eq!(let_go(Some(&members.version)).await.unwrap(), LetGo::Done);
    assert_eq!(let_go(Some(&members.version)).await.unwrap(), LetGo::Done);
    assert_eq!(let_go(None).await.unwrap(), LetGo::Done);
    assert_eq!(removals().await, 1);
    let now = alice.service.members(&p).await.unwrap();
    assert!(!now.writers.contains(&him) && !now.readers.contains(&him));
    assert_eq!(read(&alice, &p, "/bob").await, Some(("here".into(), 1)));

    // Killed right after, nobody heard the answer.
    let kept = alice.kept.clone();
    alice.killed().await;
    let alice = kept.open().await.unwrap();
    let again = alice.service.let_go(&p, &him, Some(&members.version), None);
    assert_eq!(again.await.unwrap(), LetGo::Done);
    let me = alice.service.parts();
    let (_, body) = me.policy.merge_base(&p).await.unwrap();
    assert_eq!(body.removes.len(), 1);

    // Let in again, and let go again: that is another time.
    let readmit = Offer {
        readmit: Some(him.clone()),
        ..Offer::default()
    };
    let code = alice.service.invite(&p, readmit).await.unwrap();
    // Until the network has forgotten the program that was killed.
    until(60, async || bob.service.join(&code.text).await.is_ok()).await;
    until(60, async || put(&bob, &p, "/bob", "back").await.is_ok()).await;
    let back = Some(("back".to_owned(), 1));
    until(60, async || read(&alice, &p, "/bob").await == back).await;
    let members = alice.service.members(&p).await.unwrap();
    assert!(members.writers.contains(&him));
    let gone = alice.service.let_go(&p, &him, Some(&members.version), None);
    assert_eq!(gone.await.unwrap(), LetGo::Done);
    let (_, body) = me.policy.merge_base(&p).await.unwrap();
    assert_eq!(body.removes.len(), 2);

    let e = bob.service.let_go(&p, &w.ns("alice"), None, None).await;
    assert!(is(&e.unwrap_err(), NextStep::AskOwner, 194));
}

/// sw9: another device let them in again while this one's rules went another way. Whoever saw
/// them let in, and lets them go, does so anew: the two would become one with them in it.
#[tokio::test(start_paused = true)]
async fn sw9_somebody_seen_let_in_again_is_let_go_anew() {
    let w = World::new().await;
    let him = w.ns("bob");
    let laptop = w.device("alice", "admin/laptop", EVERYBODY).await;
    let phone = w.device("alice", "admin/phone", EVERYBODY).await;
    let writers = [him.clone()];
    let p = laptop.create("notes", &writers).await.unwrap();
    let gone = laptop.service.let_go(&p, &him, None, None).await;
    assert_eq!(gone.unwrap(), LetGo::Done);
    let of = laptop.service.parts();
    let (_, body) = of.policy.merge_base(&p).await.unwrap();
    assert_eq!(body.removes.len(), 1, "{body:?}");
    let now = heads(&laptop, &p).await;
    let from = laptop.device();
    phone.service.follow(&p, &now, &from).await.unwrap();
    until(60, async || heads(&phone, &p).await == now).await;
    let laptop = laptop.killed().await;

    let me = phone.service.parts();
    me.refresh(&p.owner).await.unwrap();
    let (_, mut body) = me.policy.merge_base(&p).await.unwrap();
    let removal = body.removes[0].clone();
    body.readmits.push(Readmit {
        person: him.clone(),
        rid: removal.rid,
        from: Vec::new(),
    });
    body.writers.push(him.clone());
    let claim = me.claim(&p).await.unwrap();
    let back = me.policy.change(&claim, &p, body).await.unwrap();
    let phone = phone.killed().await;
    let laptop = laptop.open().await.unwrap();
    laptop.let_write(&p, &w.ns("carol")).await.unwrap();
    // It comes after this device last knew the newest of its person's keys.
    hours_pass(1);
    let _phone = phone.open().await.unwrap();
    until(600, async || heads(&laptop, &p).await.len() == 2).await;

    let let_go = async |seen: Option<&Name>| {
        let done = laptop.service.let_go(&p, &him, seen, None).await;
        assert_eq!(done.unwrap(), LetGo::Done);
        let of = laptop.service.parts();
        of.policy.merge_base(&p).await.unwrap().1.removes.len()
    };
    assert_eq!(let_go(None).await, 1);
    assert_eq!(let_go(Some(back.name())).await, 2);
    assert_eq!(heads(&laptop, &p).await.len(), 1, "the two became one");
    let all = laptop.service.members(&p).await.unwrap();
    assert!(!all.writers.contains(&him));
}

/// sw9: a version of theirs this device can't judge yet is lost if they are let go now: that is
/// said, and a yes counts for exactly what was said.
#[tokio::test(start_paused = true)]
async fn sw9_what_would_be_lost_is_agreed_to_first() {
    let w = World::new().await;
    let (alice, bob, p) = shared(&w, Sharing::Public).await;
    let him = w.ns("bob");
    // His next value names one that never comes.
    let kept = alice.kept.clone();
    alice.service.close().await.unwrap();
    drop(alice);
    put(&bob, &p, "/one", "never comes").await.unwrap();
    let two = put(&bob, &p, "/two", "comes").await.unwrap();
    let store = bob.service.parts().objects.store();
    let wire = store.fetch(two.name()).unwrap().unwrap();
    let _off = bob.killed().await;
    let alice = kept.open().await.unwrap();
    alice.service.parts().policy.admit(wire).await.unwrap();
    until(30, async || read(&alice, &p, "/two").await.is_some()).await;
    let would = alice.service.let_go(&p, &him, None, None).await.unwrap();
    let LetGo::WouldLose { lost, count } = would else {
        panic!("{would:?}");
    };
    assert!(count >= 1);
    let members = alice.service.members(&p).await.unwrap();
    assert!(members.writers.contains(&him), "nothing was done");
    let other = crate::Lost([7; 32]);
    let again = alice.service.let_go(&p, &him, None, Some(other)).await;
    assert_eq!(again.unwrap(), LetGo::WouldLose { lost, count });
    let done = alice.service.let_go(&p, &him, None, Some(lost)).await;
    assert_eq!(done.unwrap(), LetGo::Done);
}

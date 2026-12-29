//! What is fetched before anybody reads it.

use std::time::Duration;

use ndn_channel::Core as _;
use ndn_object::VersionName;
use ndn_policy::PolicyId;

use super::heads;
use super::world::{Dev, World, until};
use crate::What;

const MIB: usize = 1 << 20;
const EVERYBODY: &[&str] = &["alice", "bob", "carol"];

/// `octets` that no other value of these has.
pub(super) fn long(octets: usize, letter: char) -> String {
    letter.to_string().repeat(octets)
}

pub(super) fn whole(d: &Dev, v: &VersionName) -> bool {
    let me = d.service.parts();
    let versions = me.objects.store().fetch(v.name());
    versions.is_ok_and(|w| w.is_some()) && me.objects.lacks(v).unwrap().is_none()
}

pub(super) fn here(d: &Dev, v: &VersionName) -> bool {
    let store = d.service.parts().objects.store();
    store.fetch(v.name()).is_ok_and(|w| w.is_some())
}

/// alice's collection in which bob writes, on alice's laptop and bob's phone.
async fn shared(w: &World) -> (Dev, Dev, PolicyId) {
    let alice = w.device("alice", "admin/laptop", EVERYBODY).await;
    let bob = w.device("bob", "member/phone", EVERYBODY).await;
    let p = alice.create("notes", &[w.ns("bob")]).await.unwrap();
    follows(&bob, &p, &alice).await;
    (alice, bob, p)
}

/// `d` has the rules `from` has of `p`.
async fn follows(d: &Dev, p: &PolicyId, from: &Dev) {
    let want = heads(from, p).await;
    d.service.follow(p, &want, &from.device()).await.unwrap();
    until(30, async || heads(d, p).await == want).await;
}

fn low_disk(d: &Dev) -> usize {
    let (told, _) = d.service.alerts();
    told.iter().filter(|a| a.what == What::DiskLow).count()
}

/// va1: what a member writes while nobody here looks is read after their devices went off, also
/// from this device's collections by them. A version replaced meanwhile isn't fetched.
#[tokio::test(start_paused = true)]
async fn va1_what_was_written_is_read_offline() {
    let w = World::new().await;
    let (alice, bob, p) = shared(&w).await;
    let value = long(MIB, 'a');
    let theirs = bob.put(&p, "/a", &[], &value).await.unwrap();
    let own = alice.put(&p, "/b", &[], &long(MIB, 'b')).await.unwrap();
    until(120, async || whole(&alice, &theirs) && whole(&bob, &own)).await;
    let _off = bob.killed().await;
    let got = alice.service.core().value(&p, &theirs, false).await;
    assert_eq!(got.unwrap(), value.as_bytes());
}

/// va2: a value over 4 MiB comes when somebody reads it, and not before.
#[tokio::test(start_paused = true)]
async fn va2_a_very_long_value_waits_for_a_reader() {
    let w = World::new().await;
    let (alice, bob, p) = shared(&w).await;
    let value = long(5 * MIB, 'a');
    let v = bob.put(&p, "/a", &[], &value).await.unwrap();
    until(60, async || here(&alice, &v)).await;
    tokio::time::sleep(Duration::from_secs(1_800)).await;
    let pieces = |d: &Dev| {
        let store = d.service.parts().objects.store();
        store.held(&v.object_prefix()).len()
    };
    assert_eq!(pieces(&alice), 1, "its version and nothing more");
    let got = alice.service.core().value(&p, &v, true).await.unwrap();
    assert_eq!(got.len(), value.len());
    assert_eq!(low_disk(&alice), 0);
}

/// va3: while the disk has less free than it should, nothing is fetched by itself, and a person
/// is told once until it is better. What is read and what is written here goes on. Then what was
/// left out comes without a new notice, the newest first, and what was replaced meanwhile not at
/// all.
#[tokio::test(start_paused = true)]
async fn va3_a_full_disk_fetches_only_what_is_read() {
    let w = World::new().await;
    let (alice, bob, p) = shared(&w).await;
    let (_, mut heard) = alice.service.alerts();
    alice.kept.leaves(0);
    let mut all = Vec::new();
    for i in 0..4 {
        let value = long(MIB, char::from(b'a' + i));
        all.push(bob.put(&p, &format!("/{i}"), &[], &value).await.unwrap());
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
    let old = all[0].clone();
    let new = bob
        .put(&p, "/0", std::slice::from_ref(&old), &long(MIB, 'z'))
        .await
        .unwrap();
    until(60, async || here(&alice, &new)).await;
    tokio::time::sleep(Duration::from_secs(1_800)).await;
    assert!(all.iter().chain([&new]).all(|v| !whole(&alice, v)));
    assert_eq!(low_disk(&alice), 1);
    heard.try_recv().unwrap();
    assert!(heard.try_recv().is_err(), "once");

    let core = alice.service.core();
    core.value(&p, &all[1], true).await.unwrap();
    let own = alice.put(&p, "/own", &[], &long(MIB, 'o')).await.unwrap();
    assert!(whole(&alice, &all[1]) && whole(&alice, &own));

    // Room for one.
    alice.kept.leaves(3 * MIB as u64 / 2);
    until(120, async || whole(&alice, &new)).await;
    tokio::time::sleep(Duration::from_secs(180)).await;
    let others = [&all[2], &all[3]];
    assert!(!others.iter().any(|v| whole(&alice, v)), "the newest first");
    assert_eq!(low_disk(&alice), 1, "full again");
    alice.kept.leaves(50 << 30);
    until(180, async || {
        whole(&alice, &all[2]) && whole(&alice, &all[3])
    })
    .await;
    tokio::time::sleep(Duration::from_secs(180)).await;
    assert_eq!(low_disk(&alice), 0);
    assert!(!whole(&alice, &old), "replaced");
}

/// va6: a member who writes much holds up nobody else's values, neither in that collection nor
/// in another; and once the disk is full, the person hears who filled it.
#[tokio::test(start_paused = true)]
async fn va6_one_who_writes_much_holds_up_nobody() {
    let w = World::new().await;
    let (alice, bob, p) = shared(&w).await;
    let carol = w.device("carol", "member/phone", EVERYBODY).await;
    let q = alice.create("other", &[w.ns("carol")]).await.unwrap();
    alice.let_write(&p, &w.ns("carol")).await.unwrap();
    for c in [&p, &q] {
        let want = heads(&alice, c).await;
        let done = carol.service.follow(c, &want, &alice.device()).await;
        done.unwrap();
        until(60, async || heads(&carol, c).await == want).await;
    }
    alice.kept.leaves(0);
    let a_mib = |c: char| long(MIB, c);
    let hers = carol.put(&p, "/c", &[], &a_mib('c')).await.unwrap();
    let elsewhere = carol.put(&q, "/c", &[], &a_mib('d')).await.unwrap();
    until(60, async || here(&alice, &hers) && here(&alice, &elsewhere)).await;
    let mut his = Vec::new();
    for i in 0..8 {
        let letter = char::from(b'k' + i);
        let v = bob.put(&p, &format!("/{i}"), &[], &a_mib(letter)).await;
        his.push(v.unwrap());
    }
    until(60, async || his.iter().all(|v| here(&alice, v))).await;
    tokio::time::sleep(Duration::from_secs(120)).await;

    // Room for five.
    alice.kept.leaves(11 * MIB as u64 / 2);
    let of_his = || his.iter().filter(|v| whole(&alice, v)).count();
    until(120, async || of_his() == 3).await;
    tokio::time::sleep(Duration::from_secs(180)).await;
    assert!(whole(&alice, &hers) && whole(&alice, &elsewhere));
    assert_eq!(of_his(), 3);
    assert!(whole(&alice, &his[7]), "the newest of his");
    let (told, _) = alice.service.alerts();
    let low = told.iter().find(|a| a.what == What::DiskLow).unwrap();
    let who = [w.ns("bob").to_string(), p.prefix().to_string()];
    assert!(who.iter().all(|x| low.why.contains(x)), "{}", low.why);
}

/// va4: what was left out comes also after a restart, with no new notice.
#[tokio::test(start_paused = true)]
async fn va4_what_was_left_out_comes_after_a_restart() {
    let w = World::new().await;
    let (alice, bob, p) = shared(&w).await;
    alice.kept.leaves(0);
    let v = bob.put(&p, "/a", &[], &long(MIB, 'a')).await.unwrap();
    until(60, async || here(&alice, &v)).await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    let kept = alice.kept.clone();
    alice.service.close().await.unwrap();
    drop(alice);
    kept.leaves(50 << 30);
    let again = kept.open().await.unwrap();
    until(120, async || whole(&again, &v)).await;
    assert_eq!(low_disk(&again), 0);
}

/// va5: a value is stored as it comes, also where nobody can open it.
#[tokio::test(start_paused = true)]
async fn va5_a_sealed_value_is_stored_unopened() {
    let w = World::new().await;
    let alice = w.device("alice", "admin/laptop", EVERYBODY).await;
    let bob = w.device("bob", "member/phone", EVERYBODY).await;
    let p = alice.create_shared("sealed", &[w.ns("bob")]).await.unwrap();
    follows(&bob, &p, &alice).await;
    let carol = w.device("carol", "member/phone", EVERYBODY).await;
    // Alice has the key of Bob's that she lets read.
    let online = w.publishes("bob").await;
    let parts = alice.service.parts();
    parts.refresh(&w.ns("bob")).await.unwrap();
    drop(online);
    alice.list(&p, &[w.ns("bob")]).await.unwrap();
    let want = heads(&alice, &p).await;
    let done = carol.service.follow(&p, &want, &alice.device()).await;
    done.unwrap();
    until(60, async || heads(&carol, &p).await == want).await;
    let v = alice.seal(&p, "/a", &long(MIB, 'a')).await;
    until(120, async || whole(&bob, &v) && whole(&carol, &v)).await;
    assert!(carol.service.core().value(&p, &v, false).await.is_err());
    // The key came with the notices, though nobody asked for it.
    let read = async || bob.service.core().value(&p, &v, false).await;
    until(60, async || read().await.is_ok()).await;
    assert_eq!(read().await.unwrap().len(), MIB);
}

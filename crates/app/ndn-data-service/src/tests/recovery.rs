//! The person lost their computer, which made their trust context and their collections, and set
//! up a new, empty one with their recovery kit.

use std::sync::Arc;
use std::time::Duration;

use ndn_join::Offer;
use ndn_packet::Name;
use ndn_policy::PolicyId;
use ndn_refusal::{NextStep, Reason};
use ndn_security::RevocationCut;
use ndn_sync::test_kit::Life;

use super::heads;
use super::revoke::{Four, alerts, at, four, put};
use super::world::{Dev, Kept, clock, hours_pass, until};
use crate::Sharing;
use crate::make::id_of;

const EVERYBODY: &[&str] = &["alice", "bob"];

/// Alice's laptop is lost, and her tablet long gone. Her new computer follows the collection;
/// Bob's phone and it hold the trust context made in the recovery, her phone is off.
async fn recovered(sharing: Sharing) -> (Four, Dev) {
    let mut f = four(sharing).await;
    let taxes = f.phone.service.create([5; 16], Sharing::Private).await;
    put(&f.phone, &taxes.unwrap(), "/a", "hers").await.unwrap();
    // The laptop had time to enter what it made.
    let lists = || f.phone.service.parts().reasons.lists(&f.p);
    until(120, async || lists()).await;
    f.tablet.service.close().await.unwrap();
    let all = [&f.laptop, &f.phone, &f.bob];
    f.writes(&f.laptop, "/laptop", "laptop's", &all).await;
    f.writes(&f.phone, "/phone", "phone's", &all).await;
    f.writes(&f.bob, "/bob", "bob's", &all).await;
    let want = heads(&f.laptop, &f.p).await;
    let lost = f.laptop.service.parts().me.key.clone();
    f.laptop.service.close().await.unwrap();
    f.phone.service.close().await.unwrap();
    hours_pass(1);
    let mut cut = RevocationCut::new(lost);
    cut.set_lost_at(clock());
    let alice = f.w.people.get_mut("alice").unwrap();
    let main = alice.ns.clone().append("admin").append("new");
    let main = main.append("KEY").append("1");
    let before = alice.enc_secret();
    alice.recovers(&main, vec![cut]).await;
    hours_pass(1);
    let new = f.w.kept("alice", "admin/new", EVERYBODY).await;
    // The kit had the key that opens what was shared before.
    let (name, seed) = &before;
    new.agent().gets_secret(name, seed);
    let new = new.open().await.unwrap();
    let certificate = f.w.people["alice"].enc_cert();
    let objects = &new.service.parts().objects;
    objects.store().insert(certificate).unwrap();
    f.told(&[&f.bob]);
    let by = f.phone.device();
    new.service.follow(&f.p, &want, &by).await.unwrap();
    tokio::time::sleep(Duration::from_secs(120)).await;
    (f, new)
}

async fn writers(d: &Dev, p: &PolicyId) -> Vec<Name> {
    d.service.parts().policy.members(p).await.unwrap().writers
}

/// sr8: her phone comes on later. The collection stands again everywhere, with what each of them
/// wrote, Bob goes on in it, and the new computer follows it and writes in it. What the phone
/// writes counts again once it has a certificate of the new root.
#[tokio::test(start_paused = true)]
async fn sr8_a_recovery_with_another_device_keeps_what_was_shared() {
    for sharing in [Sharing::Public, Sharing::Shared] {
        let (mut f, new) = recovered(sharing).await;
        let _online = f.w.publishes("alice").await;
        let p = f.p.clone();
        let (alice, bob) = (f.w.ns("alice"), f.w.ns("bob"));
        let kept = f.phone.kept.clone();
        let contexts = f.w.contexts(EVERYBODY);
        kept.agent().contexts.send_replace(contexts);
        f.phone = kept.open().await.unwrap();
        tokio::time::sleep(Duration::from_secs(300)).await;
        let person = &f.w.people["alice"];
        kept.agent().gets_key(person);
        kept.agent().gets_certificate(person).await;
        for d in [&f.phone, &f.bob, &new] {
            for (path, value, by) in [
                ("/laptop", "laptop's", &alice),
                ("/phone", "phone's", &alice),
                ("/bob", "bob's", &bob),
            ] {
                let want = Some((value.to_owned(), by.clone(), 1));
                until(1_800, async || at(d, &p, path).await == want).await;
            }
            let all = [alice.clone(), bob.clone()];
            assert_eq!(writers(d, &p).await.len(), all.len(), "{sharing:?}");
            assert!(alerts(d).is_empty(), "{:?}", alerts(d));
        }
        // What she made on her phone alone is on the new computer too.
        let taxes = id_of(&alice, [5; 16], Sharing::Private);
        let stands = Some(("hers".to_owned(), alice.clone(), 1));
        until(1_800, async || at(&new, &taxes, "/a").await == stands).await;
        let everybody = [&f.phone, &f.bob, &new];
        f.writes(&f.bob, "/bob", "bob goes on", &everybody).await;
        f.writes(&new, "/new", "the new one's", &everybody).await;
        f.writes(&f.phone, "/phone", "hers again", &everybody).await;
    }
}

/// Alice's computer is gone, and she sets up her phone with her recovery kit.
struct Moved {
    f: Four,
    /// The phone with its new key, and what is on its disk, not opened since.
    phone: Kept,
    /// What she made on the phone, with bob in it.
    made: PolicyId,
    /// The person's encryption key until the recovery: whom she pairs gets it with the new one.
    before: (Name, [u8; 32]),
    /// A device in her name that the lost computer certified, with what the phone had.
    ghost: Kept,
}

/// What stands afterwards, by whom, in the collection of the laptop and in the phone's own.
const OLD: [(&str, &str, &str); 5] = [
    ("/laptop", "laptop's", "alice"),
    ("/phone", "phone's", "alice"),
    ("/bob", "bob's", "bob"),
    ("/away", "bob doesn't know", "alice"),
    ("/last", "nobody was told", "alice"),
];

/// Bob's phone is off since before the last things were written. The recovery revokes the
/// laptop's key and the phone's old one, and the phone has another, certified by the new root.
async fn moved(sharing: Sharing) -> Moved {
    let mut f = four(sharing).await;
    f.tablet.service.close().await.unwrap();
    let made = f.phone.service.create([6; 16], sharing).await.unwrap();
    let code = f.phone.service.invite(&made, Offer::default()).await;
    f.bob.service.join(&code.unwrap().text).await.unwrap();
    let lists = || {
        let reasons = &f.laptop.service.parts().reasons;
        reasons.lists(&f.p) && reasons.lists(&made)
    };
    until(120, async || lists()).await;
    for p in [f.p.clone(), made.clone()] {
        for (d, path, value) in [
            (&f.laptop, "/laptop", "laptop's"),
            (&f.phone, "/phone", "phone's"),
            (&f.bob, "/bob", "bob's"),
        ] {
            until(900, async || put(d, &p, path, value).await.is_ok()).await;
            for x in [&f.laptop, &f.phone, &f.bob] {
                until(600, async || at(x, &p, path).await.is_some()).await;
            }
        }
    }
    let bob = f.bob.kept.clone();
    f.bob.service.close().await.unwrap();
    for p in [&f.p, &made] {
        put(&f.laptop, p, "/away", OLD[3].1).await.unwrap();
        until(600, async || at(&f.phone, p, "/away").await.is_some()).await;
    }
    f.bob.kept = bob;
    f.phone.service.parts().notices.hold(true);
    for p in [&f.p, &made] {
        put(&f.phone, p, "/last", OLD[4].1).await.unwrap();
    }
    hours_pass(1);
    f.laptop.service.close().await.unwrap();
    f.phone.service.close().await.unwrap();
    let began = clock();
    let ghost = f.w.kept("alice", "admin/ghost", EVERYBODY).await;
    let lost = [&f.laptop, &f.phone].map(|d| {
        let mut cut = RevocationCut::new(d.kept.agent().key_name());
        cut.set_lost_at(began);
        cut
    });
    let alice = f.w.people.get_mut("alice").unwrap();
    let main = alice.ns.clone().append("admin").append("new");
    let before = alice.enc_secret();
    let ghost = ghost.with_disk(f.phone.kept.backup());
    alice
        .recovers(&main.append("KEY").append("1"), lost.into())
        .await;
    let phone = f.w.kept("alice", "admin/new", EVERYBODY).await;
    phone.agent().gets_secret(&before.0, &before.1);
    let phone = phone.with_disk(f.phone.kept.backup());
    Moved {
        f,
        phone,
        made,
        before,
        ghost,
    }
}

impl Moved {
    async fn stands(&self, d: &Dev, secs: u64) {
        for p in [&self.f.p, &self.made] {
            for (path, value, by) in OLD {
                let want = Some((value.to_owned(), self.f.w.ns(by), 1));
                let stands = async || {
                    while at(d, p, path).await != want {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                };
                let within = Duration::from_secs(secs);
                if tokio::time::timeout(within, stands()).await.is_err() {
                    let there = at(d, p, path).await;
                    let parts = d.service.parts();
                    let (status, wanted) = (parts.notices.status(p), parts.policy.wanted(p));
                    let device = d.device();
                    panic!(
                        "{path} in {} at {device}: {there:?}, {status:?}, {wanted:?}",
                        p.prefix()
                    );
                }
            }
            let all = [self.f.w.ns("alice"), self.f.w.ns("bob")];
            assert_eq!(writers(d, p).await.len(), all.len());
        }
    }

    /// All of it stands on the phone, on bob's when it is on again, and on a new device of hers;
    /// and both write on. What `/thief` says is nowhere.
    async fn goes_on(&self, phone: &Dev, bob: &Dev) {
        self.stands(phone, 1_800).await;
        self.stands(bob, 1_800).await;
        let pad = self.f.w.device("alice", "admin/pad", EVERYBODY).await;
        let (name, seed) = &self.before;
        pad.kept.agent().gets_secret(name, seed);
        for p in [&self.f.p, &self.made] {
            let (want, by) = (heads(phone, p).await, phone.device());
            pad.service.follow(p, &want, &by).await.unwrap();
        }
        self.stands(&pad, 1_800).await;
        for p in [&self.f.p, &self.made] {
            for (d, path) in [(phone, "/new"), (bob, "/bob goes on")] {
                until(900, async || put(d, p, path, "on").await.is_ok()).await;
                for x in [phone, bob, &pad] {
                    until(600, async || at(x, p, path).await.is_some()).await;
                    assert_eq!(at(x, p, "/thief").await, None);
                    assert!(alerts(x).is_empty(), "{:?}", alerts(x));
                }
            }
        }
    }
}

/// sr24: the phone had the collections, so all stands afterwards: what the lost computer wrote,
/// what the phone wrote with its old key, and what nobody had heard of yet.
#[tokio::test(start_paused = true)]
async fn sr24_a_recovery_on_a_device_she_had_keeps_what_was_shared() {
    for sharing in [Sharing::Public, Sharing::Shared] {
        let m = moved(sharing).await;
        let _online = m.f.w.publishes("alice").await;
        let phone = m.phone.open().await.unwrap();
        m.stands(&phone, 1_800).await;
        m.f.told(&[&m.f.bob]);
        let bob = m.f.bob.kept.open().await.unwrap();
        m.goes_on(&phone, &bob).await;
    }
}

/// sr24: somebody has the old computer, or a copy of the phone as it was, or a new device that
/// the old computer certified, and writes on and lets others in. Bob takes it, until he hears of
/// the recovery, and so does the phone while it signs everything anew.
#[tokio::test(start_paused = true)]
async fn sr24_what_a_thief_writes_meanwhile_counts_nowhere() {
    for who in 0..4 {
        let mut m = moved(Sharing::Public).await;
        let kept = [&m.f.laptop.kept, &m.f.phone.kept, &m.ghost, &m.ghost][who];
        hours_pass(1);
        let thief = kept.with_disk(kept.backup()).open().await.unwrap();
        let bob = m.f.bob.kept.open().await.unwrap();
        for p in [&m.f.p, &m.made] {
            for path in ["/phone", "/laptop", "/bob", "/thief"] {
                put(&thief, p, path, "a thief's").await.unwrap();
                let there = async || at(&bob, p, path).await.map(|v| v.0);
                until(600, async || there().await.as_deref() == Some("a thief's")).await;
            }
            thief.let_write(p, &m.f.w.ns("dora")).await.unwrap();
            until(600, async || writers(&bob, p).await.len() == 3).await;
        }
        // It came to the phone too, after what the recovery says is the moment of the loss.
        if who == 3 {
            let old = m.f.phone.kept.open().await.unwrap();
            for p in [&m.f.p, &m.made] {
                until(600, async || at(&old, p, "/thief").await.is_some()).await;
                until(600, async || writers(&old, p).await.len() == 3).await;
            }
            old.service.close().await.unwrap();
            m.phone = m.phone.with_disk(m.f.phone.kept.backup());
        }
        let _online = m.f.w.publishes("alice").await;
        let phone = m.phone.open().await.unwrap();
        m.stands(&phone, 1_800).await;
        m.f.told(&[&m.f.bob]);
        m.goes_on(&phone, &bob).await;
    }
}

/// sr24: the phone is killed at every 48th of its writes while it signs all of it anew, and in the
/// end all stands.
#[tokio::test(start_paused = true)]
async fn sr24_killed_on_the_way_nothing_is_lost() {
    let m = moved(Sharing::Shared).await;
    let _online = m.f.w.publishes("alice").await;
    for n in (0..).step_by(48) {
        let mut kept = m.phone.with_disk(m.phone.backup());
        kept.after_kill = true;
        let life = Arc::<Life>::default();
        life.die_after(1_000_000);
        let dev = kept.open_as(&life).await.unwrap();
        life.die_after(n);
        // Its own devices might take turns first.
        tokio::time::sleep(Duration::from_secs(120)).await;
        let done = !life.is_dead();
        dev.killed().await;
        let dev = kept.open().await.unwrap();
        m.stands(&dev, 900).await;
        dev.killed().await;
        if done {
            assert!(n > 0, "it had nothing to do");
            break;
        }
    }
}

/// sr9: she had no other device. Nothing stands any more, for nobody can sign its rules anew. No
/// device alarms or asks without end, and whoever opens the collection reads what to do.
#[tokio::test(start_paused = true)]
async fn sr9_a_recovery_with_no_other_device_says_what_is_lost() {
    for sharing in [Sharing::Public, Sharing::Shared] {
        let (f, new) = recovered(sharing).await;
        let p = f.p.clone();
        for d in [&f.bob, &new] {
            assert_eq!(at(d, &p, "/bob").await, None);
            let writes = put(d, &p, "/more", "x").await.unwrap_err();
            let reads = d.service.read(&p, &"/bob".parse().unwrap()).await;
            let undecided = Reason::new(NextStep::RetryLater, 128);
            for e in [writes, reads.err().unwrap()] {
                assert_eq!(e.reason, undecided, "{}", e.why);
                assert!(e.why.contains("ask them for a new invitation"), "{}", e.why);
                assert!(e.why.contains("again if it is yours"), "{}", e.why);
            }
        }
        let asked = |d: &Dev| {
            let agent = d.kept.agent();
            let n = agent.asked.load(std::sync::atomic::Ordering::SeqCst);
            n as usize + agent.refreshed.lock().len()
        };
        let before = [asked(&f.bob), asked(&new)];
        tokio::time::sleep(Duration::from_secs(2 * 3_600)).await;
        for (d, before) in [&f.bob, &new].into_iter().zip(before) {
            assert!(alerts(d).is_empty(), "{:?}", alerts(d));
            // Once in ten minutes at most.
            let more = asked(d) - before;
            assert!(more <= 13, "{more}");
        }
    }
}

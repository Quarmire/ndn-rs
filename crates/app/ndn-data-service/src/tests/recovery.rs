//! The person lost their computer, which made their trust context and their collections, and set
//! up a new, empty one with their recovery kit.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_join::Offer;
use ndn_packet::{Data, Name};
use ndn_policy::PolicyId;
use ndn_refusal::{NextStep, Reason};
use ndn_security::{Certificate, RevocationCut};
use ndn_sync::test_kit::Life;
use tokio::sync::oneshot;

use super::heads;
use super::is;
use super::revoke::{Four, alerts, asks, at, four, put, says};
use super::world::{Dev, Kept, clock, hours_pass, until};
use crate::apps::Caller;
use crate::make::id_of;
use crate::recovering::also_stood;
use crate::{Event, LostKey, Sharing, Told, What};

const EVERYBODY: &[&str] = &["alice", "bob"];

/// Alice's laptop is lost, and her tablet long gone. Her new computer follows the collection;
/// Bob's phone and it hold the trust context made in the recovery, her phone is off. `opens`:
/// her kit had the key that opens what was shared before.
async fn recovered(sharing: Sharing, opens: bool) -> (Four, Dev) {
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
    if opens {
        let (name, seed) = &before;
        new.agent().gets_secret(name, seed);
    }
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

/// The packets that stand at `path` in each of `all`.
async fn heads_at(d: &Dev, all: &[PolicyId], path: &str) -> Vec<Bytes> {
    let mut out = Vec::new();
    for p in all {
        let kept = d.service.read(p, &path.parse().unwrap()).await.unwrap();
        for v in kept.unwrap().heads {
            let store = d.service.parts().objects.store().fetch(v.name());
            out.push(store.unwrap().unwrap());
        }
    }
    out
}

async fn writers(d: &Dev, p: &PolicyId) -> Vec<Name> {
    d.service.parts().policy.members(p).await.unwrap().writers
}

/// sr8: her phone comes on later. The collection stands again everywhere, with what each of them
/// wrote, Bob goes on in it, and the new computer follows it and writes in it. What the phone
/// writes counts again once it has a certificate of the new root. If the kit didn't have the key
/// that opens what was shared before, the new computer isn't given that, for somebody else may
/// have the kit, and says so, until the person paired the phone with it by a code.
#[tokio::test(start_paused = true)]
async fn sr8_a_recovery_with_another_device_keeps_what_was_shared() {
    for (sharing, opens) in [
        (Sharing::Public, true),
        (Sharing::Shared, true),
        (Sharing::Shared, false),
    ] {
        let (mut f, new) = recovered(sharing, opens).await;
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
            let opened = opens || d.device() != new.device();
            for (path, value, by) in [
                ("/laptop", "laptop's", &alice),
                ("/phone", "phone's", &alice),
                ("/bob", "bob's", &bob),
            ] {
                let want = opened.then(|| (value.to_owned(), by.clone(), 1));
                until(1_800, async || at(d, &p, path).await == want).await;
            }
            let all = [alice.clone(), bob.clone()];
            assert_eq!(writers(d, &p).await.len(), all.len(), "{sharing:?}");
            assert!(!opened || alerts(d).is_empty(), "{:?}", alerts(d));
        }
        // What she made on her phone alone is on the new computer too.
        let taxes = id_of(&alice, [5; 16], Sharing::Private);
        let stands = opens.then(|| ("hers".to_owned(), alice.clone(), 1));
        until(1_800, async || at(&new, &taxes, "/a").await == stands).await;
        let everybody = [&f.phone, &f.bob, &new];
        f.writes(&f.bob, "/bob", "bob goes on", &everybody).await;
        f.writes(&new, "/new", "the new one's", &everybody).await;
        f.writes(&f.phone, "/phone", "hers again", &everybody).await;
        if !opens {
            tokio::time::sleep(Duration::from_secs(1_800)).await;
            assert_eq!(at(&new, &p, "/laptop").await, None);
            assert_eq!(at(&new, &taxes, "/a").await, None);
            let missing = What::SharedMissing {
                collections: BTreeSet::from([p.prefix(), taxes.prefix()])
                    .into_iter()
                    .collect(),
                things: 2,
            };
            assert_eq!(alerts(&new), [missing]);
            let person = &f.w.people["alice"];
            *kept.agent().accepted.lock() = Some(person.enc_public());
            kept.agent().gets_certificate(person).await;
            let theirs = Some(("laptop's".to_owned(), alice.clone(), 1));
            until(60, async || at(&new, &p, "/laptop").await == theirs).await;
            let hers = Some(("hers".to_owned(), alice.clone(), 1));
            until(60, async || at(&new, &taxes, "/a").await == hers).await;
            until(60, async || alerts(&new).is_empty()).await;
        }
    }
}

/// sr8: the new computer gets the key from before the recovery itself, as the phone hands it up.
/// What didn't open there does, though no packet of a list came, and it isn't told any more.
#[tokio::test(start_paused = true)]
async fn sr8_an_earlier_key_that_comes_later_opens_what_was_shut() {
    let (mut f, new) = recovered(Sharing::Shared, false).await;
    let _online = f.w.publishes("alice").await;
    let kept = f.phone.kept.clone();
    let before = kept.agent().secrets();
    let contexts = f.w.contexts(EVERYBODY);
    kept.agent().contexts.send_replace(contexts);
    f.phone = kept.open().await.unwrap();
    tokio::time::sleep(Duration::from_secs(300)).await;
    let person = &f.w.people["alice"];
    kept.agent().gets_key(person);
    kept.agent().gets_certificate(person).await;
    let shut = |what: &What| matches!(what, What::SharedMissing { .. });
    until(3_600, async || alerts(&new).iter().any(shut)).await;
    for (key, seed) in &before {
        new.kept.agent().gets_secret(key, seed);
    }
    let theirs = Some(("laptop's".to_owned(), f.w.ns("alice"), 1));
    until(1_800, async || at(&new, &f.p, "/laptop").await == theirs).await;
    until(1_800, async || alerts(&new).is_empty()).await;

    // That key is among those too old to be given to the next device: it is said where something
    // lies under it, until that is saved anew.
    let key = before[0].0.clone();
    *new.kept.agent().not_given.lock() = vec![key];
    let taxes = id_of(&f.w.ns("alice"), [5; 16], Sharing::Private);
    let mut of = vec![f.p.prefix(), taxes.prefix()];
    of.sort();
    let too_old = What::TooOldToGive { collections: of };
    until(3_600, async || alerts(&new) == [too_old.clone()]).await;
    new.kept.agent().not_given.lock().clear();
    until(3_600, async || alerts(&new).is_empty()).await;
}

/// Alice's computer is gone, and she sets up her phone with her recovery kit.
struct Moved {
    f: Four,
    /// The phone with its new key, and what is on its disk, not opened since.
    phone: Kept,
    /// The laptop's collection, and what she made on the phone and on the tablet, with bob in
    /// each.
    all: [PolicyId; 3],
    /// The person's encryption key until the recovery: whom she pairs gets it with the new one.
    before: (Name, [u8; 32]),
    /// A device in her name that the lost computer certified, with what the phone had.
    ghost: Kept,
}

/// What stands afterwards, by whom, in each collection.
const OLD: [(&str, &str, &str); 7] = [
    ("/laptop", "laptop's", "alice"),
    ("/phone", "phone's", "alice"),
    ("/tablet", "tablet's", "alice"),
    ("/turns", "tablet 2", "alice"),
    ("/bob", "bob's", "bob"),
    ("/away", "bob doesn't know", "alice"),
    ("/last", "nobody was told", "alice"),
];

/// What she has when she begins: the laptop is lost, the tablet is off, and so is bob's phone
/// since before the last things were written.
struct Away {
    f: Four,
    all: [PolicyId; 3],
    /// When the laptop was lost.
    lost_at: u64,
    ghost: Kept,
}

async fn moved(sharing: Sharing) -> Moved {
    away(sharing).await.recovers().await
}

async fn away(sharing: Sharing) -> Away {
    let f = four(sharing).await;
    let made = f.phone.service.create([6; 16], sharing).await.unwrap();
    let theirs = f.tablet.service.create([7; 16], sharing).await.unwrap();
    for (d, p) in [(&f.phone, &made), (&f.tablet, &theirs)] {
        let code = d.service.invite(p, Offer::default()).await;
        f.bob.service.join(&code.unwrap().text).await.unwrap();
    }
    let all = [f.p.clone(), made, theirs];
    for d in [&f.laptop, &f.phone, &f.tablet] {
        let reasons = &d.service.parts().reasons;
        until(600, async || all.iter().all(|p| reasons.lists(p))).await;
    }
    for p in &all {
        for (d, path, value) in [
            (&f.laptop, "/laptop", "laptop's"),
            (&f.phone, "/phone", "phone's"),
            (&f.tablet, "/tablet", "tablet's"),
            (&f.bob, "/turns", "bob 1"),
            (&f.tablet, "/turns", "tablet 2"),
            (&f.bob, "/bob", "bob's"),
        ] {
            until(900, async || put(d, p, path, value).await.is_ok()).await;
            for x in [&f.laptop, &f.phone, &f.tablet, &f.bob] {
                let there = async || at(x, p, path).await.map(|v| v.0);
                until(600, async || there().await.as_deref() == Some(value)).await;
            }
        }
    }
    f.tablet.service.close().await.unwrap();
    f.bob.service.close().await.unwrap();
    for p in &all {
        put(&f.laptop, p, "/away", OLD[5].1).await.unwrap();
        until(600, async || at(&f.phone, p, "/away").await.is_some()).await;
    }
    f.laptop.service.close().await.unwrap();
    hours_pass(1);
    let lost_at = clock();
    hours_pass(1);
    let ghost = f.w.kept("alice", "admin/ghost", EVERYBODY).await;
    let ghost = ghost.with_disk(f.phone.kept.backup());
    f.phone.service.parts().notices.hold(true);
    for p in &all {
        put(&f.phone, p, "/last", OLD[6].1).await.unwrap();
    }
    Away {
        f,
        all,
        lost_at,
        ghost,
    }
}

impl Away {
    /// She recovers on the phone, as the agent does it: the laptop's key is revoked, the phone's
    /// own so far and the others it knows; the phone has another, certified by the new root.
    async fn recovers(self) -> Moved {
        let Away {
            mut f,
            all,
            lost_at,
            ghost,
        } = self;
        hours_pass(1);
        let (answer, answered) = oneshot::channel();
        says(&f.phone, Event::OtherDevices { lost_at, answer }).await;
        let others = answered.await.unwrap().unwrap();
        let key = |d: &Kept| d.agent().key_name();
        let (laptop, own) = (key(&f.laptop.kept), key(&f.phone.kept));
        let of = |key: Name, digest, lost_at| LostKey {
            key,
            digest,
            lost_at,
        };
        let mut lost = vec![
            of(laptop.clone(), None, lost_at),
            of(own.clone(), None, clock()),
        ];
        for o in others.iter().filter(|o| o.key != laptop) {
            let at = o.lost_at.unwrap_or(clock());
            lost.push(of(o.key.clone(), Some(o.digest), at));
        }
        // Unless it was removed before.
        let knows = f.w.people["alice"].cuts.is_empty();
        assert_eq!(lost.iter().any(|l| l.key == key(&f.tablet.kept)), knows);
        let ready = asks(&f.phone, lost.clone(), None).await.unwrap();
        assert!(ready.kept.is_empty());
        let tablet = f.tablet.kept.device();
        assert_eq!(ready.told.contains(&Told::WaitsForDevice(tablet)), knows);
        let refused = put(&f.phone, &all[0], "/late", "x").await.unwrap_err();
        assert!(is(&refused, NextStep::RetryLater, 192), "{refused}");

        hours_pass(1);
        let alice = f.w.people.get_mut("alice").unwrap();
        let main = alice.ns.clone().append("admin").append("new");
        let before = alice.enc_secret();
        let cuts = lost.into_iter().map(|l| {
            let mut cut = RevocationCut::new(l.key.clone());
            let late = l.key == laptop || l.lost_at == lost_at;
            cut.set_lost_at(if late { lost_at } else { clock() });
            if let Some(digest) = l.digest {
                cut.set_key_digest(digest);
            }
            cut
        });
        let main = main.append("KEY").append("1");
        alice.recovers(&main, cuts.collect()).await;
        // The old one hears of it before it is closed.
        says(&f.phone, Event::Revoked(true)).await;
        f.told(&[&f.phone]);
        tokio::time::sleep(Duration::from_secs(5)).await;
        f.phone.service.close().await.unwrap();
        // Killed before she is opened anew: the old key's rules stay on the disk.
        f.phone = f.phone.kept.clone().open().await.unwrap();
        tokio::time::sleep(Duration::from_secs(60)).await;
        let refused = put(&f.phone, &all[0], "/late", "x").await.unwrap_err();
        assert!(is(&refused, NextStep::FixLocal, 202), "{refused}");
        f.phone.service.close().await.unwrap();
        let phone = f.w.kept("alice", "admin/new", EVERYBODY).await;
        phone.agent().gets_secret(&before.0, &before.1);
        let phone = phone.with_disk(f.phone.kept.backup());
        Moved {
            f,
            phone,
            all,
            before,
            ghost,
        }
    }
}

/// What a person hears there but that all is kept, which only the phone says.
fn alarms(d: &Dev) -> Vec<What> {
    let mut all = alerts(d);
    if d.device().to_string().ends_with("/admin/new") {
        let kept = What::SharedKept { collections: 3 };
        assert_eq!(all.iter().filter(|w| **w == kept).count(), 1, "{all:?}");
        all.retain(|w| *w != kept);
    }
    all
}

impl Moved {
    async fn stands(&self, d: &Dev, secs: u64) {
        for p in &self.all {
            for (path, value, by) in OLD {
                self.has(d, p, path, (value, by), secs).await;
            }
            let all = [self.f.w.ns("alice"), self.f.w.ns("bob")];
            assert_eq!(writers(d, p).await.len(), all.len());
        }
    }

    /// Within so many seconds the value of that person stands there, alone.
    async fn has(&self, d: &Dev, p: &PolicyId, path: &str, (value, by): (&str, &str), secs: u64) {
        let want = Some((value.to_owned(), self.f.w.ns(by), 1));
        let stands = async || {
            while at(d, p, path).await != want {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        };
        let within = Duration::from_secs(secs);
        if tokio::time::timeout(within, stands()).await.is_err() {
            let there = at(d, p, path).await;
            let status = d.service.parts().notices.status(p);
            let device = d.device();
            panic!(
                "{path} in {} at {device}: {there:?}, {status:?}",
                p.prefix()
            );
        }
    }

    /// All of it stands on the phone, on bob's when it is on again, and on a new device of hers,
    /// which gets her new encryption key alone; and both write on. What `/thief` says is nowhere.
    async fn goes_on(&self, phone: &Dev, bob: &Dev) {
        self.stands(phone, 1_800).await;
        self.stands(bob, 1_800).await;
        let pad = self.f.w.device("alice", "admin/pad", EVERYBODY).await;
        for p in &self.all {
            let (want, by) = (heads(phone, p).await, phone.device());
            pad.service.follow(p, &want, &by).await.unwrap();
        }
        self.stands(&pad, 1_800).await;
        for p in &self.all {
            for (d, path) in [(phone, "/new"), (bob, "/bob goes on")] {
                until(900, async || put(d, p, path, "on").await.is_ok()).await;
                for x in [phone, bob, &pad] {
                    until(600, async || at(x, p, path).await.is_some()).await;
                    assert_eq!(at(x, p, "/thief").await, None);
                    assert!(alarms(x).is_empty(), "{:?}", alarms(x));
                }
            }
        }
    }

    /// She writes over some of what the tablet wrote, and pairs it again, with a new key: one
    /// thing stands at each place, no old one comes back, and the tablet goes on.
    async fn pairs_the_tablet(&self, others: &[&Dev]) {
        let phone = others[0];
        for p in &self.all {
            for path in ["/tablet", "/turns"] {
                put(phone, p, path, "since").await.unwrap();
            }
        }
        // Before it hears of the recovery it writes on, and so does somebody with a copy of it.
        let copy = self.f.tablet.kept.with_disk(self.f.tablet.kept.backup());
        let copy = copy.open().await.unwrap();
        for p in &self.all {
            put(&copy, p, "/copy", "a thief's").await.unwrap();
        }
        let there = heads_at(&copy, &self.all, "/copy").await;
        copy.service.close().await.unwrap();
        let tablet = self.f.tablet.kept.open().await.unwrap();
        for p in &self.all {
            put(&tablet, p, "/meanwhile", "hers").await.unwrap();
        }
        for wire in there {
            tablet.service.parts().policy.admit(wire).await.unwrap();
        }
        let copied = async || at(&tablet, &self.all[0], "/copy").await.is_some();
        until(600, copied).await;
        // It hears of the recovery: nothing more is saved on it by its old key.
        self.f.told(&[&tablet]);
        tokio::time::sleep(Duration::from_secs(5)).await;
        let e = put(&tablet, &self.all[0], "/late", "x").await.unwrap_err();
        assert!(is(&e, NextStep::FixLocal, 202), "{e}");
        assert!(e.why.contains("recovered on another device"), "{e}");
        assert!(e.why.contains("since 1970-01-01"), "{e}");
        tablet.service.close().await.unwrap();
        hours_pass(1);
        let kept = self.f.w.kept("alice", "admin/slate", EVERYBODY).await;
        kept.agent().gets_secret(&self.before.0, &self.before.1);
        let kept = kept.with_disk(self.f.tablet.kept.backup());
        let tablet = kept.open().await.unwrap();
        // What only it has comes later, and it says so.
        let coming = || alerts(&tablet).contains(&What::SharedComing);
        until(30, async || coming()).await;
        for p in &self.all {
            until(900, async || put(&tablet, p, "/again", "on").await.is_ok()).await;
        }
        let everybody: Vec<&Dev> = others.iter().copied().chain([&tablet]).collect();
        for d in everybody {
            for p in &self.all {
                for (path, value) in [
                    ("/tablet", "since"),
                    ("/turns", "since"),
                    ("/again", "on"),
                    ("/meanwhile", "hers"),
                ] {
                    let want = (value, "alice");
                    self.has(d, p, path, want, 900).await;
                }
                assert_eq!(at(d, p, "/copy").await, None);
            }
        }
        until(900, async || !coming()).await;
    }
}

/// sr24: the phone had the collections, so all stands afterwards: what the lost computer wrote,
/// what the phone wrote with its old key, what the tablet wrote, which is off, and what nobody
/// had heard of yet.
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
        m.pairs_the_tablet(&[&phone, &bob]).await;
    }
}

/// sr24: somebody has the old computer, or a copy of the phone as it was, or a new device that
/// the old computer certified, and writes on and lets others in. Bob takes it, until he hears of
/// the recovery, and so does the phone while it signs everything anew.
#[tokio::test(start_paused = true)]
async fn sr24_what_a_thief_writes_meanwhile_counts_nowhere() {
    for who in 0..4 {
        let mut a = Some(away(Sharing::Public).await);
        let mut m = None;
        // The last one's things come to the phone before the recovery begins, though after the
        // moment the laptop was lost.
        if who < 3 {
            m = Some(a.take().unwrap().recovers().await);
        }
        let (f, all, ghost) = match (&a, &m) {
            (Some(a), _) => (&a.f, a.all.clone(), &a.ghost),
            (_, Some(m)) => (&m.f, m.all.clone(), &m.ghost),
            _ => unreachable!(),
        };
        let kept = [&f.laptop.kept, &f.phone.kept, ghost, ghost][who];
        hours_pass(1);
        // Its program takes nothing that says it is over.
        let first = Arc::new(f.w.contexts(EVERYBODY).iter().take(1).cloned().collect());
        kept.agent().contexts.send_replace(first);
        let thief = kept.with_disk(kept.backup()).open().await.unwrap();
        let bob = f.bob.kept.open().await.unwrap();
        let mut lets_in = 0;
        for p in &all {
            for path in ["/phone", "/laptop", "/bob", "/thief"] {
                put(&thief, p, path, "a thief's").await.unwrap();
                let there = async || at(&bob, p, path).await.map(|v| v.0);
                until(600, async || there().await.as_deref() == Some("a thief's")).await;
            }
            if who == 3 {
                until(600, async || at(&f.phone, p, "/thief").await.is_some()).await;
            }
            // Over rules of another device this program changes nothing before it is sure.
            if thief.let_write(p, &f.w.ns("dora")).await.is_ok() {
                lets_in += 1;
                until(600, async || writers(&bob, p).await.len() == 3).await;
                if who == 3 {
                    until(600, async || writers(&f.phone, p).await.len() == 3).await;
                }
            }
        }
        assert!(lets_in > 0, "{who}");
        let m = match a {
            Some(a) => a.recovers().await,
            None => m.unwrap(),
        };
        let _online = m.f.w.publishes("alice").await;
        let phone = m.phone.open().await.unwrap();
        m.stands(&phone, 1_800).await;
        m.f.told(&[&m.f.bob]);
        m.goes_on(&phone, &bob).await;
    }
}

/// sr24: what a device that the old computer certified wrote comes at the very moment the phone
/// begins to sign the values anew, after it looked for such devices. It says none of it again.
#[tokio::test(start_paused = true)]
async fn sr24_what_comes_in_the_middle_is_not_said_again() {
    let m = moved(Sharing::Public).await;
    let thief = m.ghost.open().await.unwrap();
    let mut wires = Vec::new();
    for path in ["/phone", "/laptop", "/bob", "/turns", "/thief"] {
        for p in &m.all {
            put(&thief, p, path, "a thief's").await.unwrap();
        }
        wires.extend(heads_at(&thief, &m.all, path).await);
    }
    thief.service.close().await.unwrap();
    let signs = m.phone.agent().signs.holds_the_next();
    let phone = m.phone.open().await.unwrap();
    let parts = Arc::clone(phone.service.parts());
    let places: Vec<_> = m.all.iter().map(|p| parts.places.of(p)).collect();
    let mut turns = Vec::new();
    for place in &places {
        turns.push(place.turn.lock().await);
    }
    signs.notify_one();
    tokio::time::sleep(Duration::from_secs(10)).await;
    let certificate = m.ghost.agent().chain.lock()[0].clone();
    parts.objects.store().insert(certificate.clone()).unwrap();
    let certificate = Data::decode(certificate).unwrap();
    let certificate = Certificate::decode(&certificate).unwrap();
    parts.validator.cert_cache().insert_unverified(certificate);
    for wire in wires {
        parts.policy.admit(wire).await.unwrap();
    }
    let there = at(&phone, &m.all[0], "/thief").await;
    assert_eq!(there.map(|v| v.0).as_deref(), Some("a thief's"));
    drop(turns);
    m.stands(&phone, 1_800).await;
    for p in &m.all {
        assert_eq!(at(&phone, p, "/thief").await, None);
    }
}

/// sw14: from the moment the phone is opened as its new self, none of her collections is ever
/// said to be none, nor missing in a list of them, for an app would forget it: neither one that
/// the list of the person's names, nor one she made there just before the recovery, which it
/// doesn't name yet. That one is entered then, and still there after a restart.
#[tokio::test(start_paused = true)]
async fn sw14_no_collection_is_denied_after_a_recovery() {
    for sharing in [Sharing::Public, Sharing::Shared] {
        let a = away(sharing).await;
        let old = Arc::clone(a.f.phone.service.parts());
        let list = old.places.of(&old.index().unwrap());
        // It enters nothing more.
        let turn = list.turn.lock().await;
        let late = a.f.phone.service.create([9; 16], sharing).await.unwrap();
        put(&a.f.phone, &late, "/a", "x").await.unwrap();
        let m = a.recovers().await;
        assert!(!old.reasons.lists(&late));
        drop(turn);
        drop((list, old));

        let _online = m.f.w.publishes("alice").await;
        let mut phone = m.phone.open().await.unwrap();
        for again in [false, true] {
            if again {
                phone = phone.killed().await.open().await.unwrap();
            }
            let nobody = id_of(&m.f.w.ns("alice"), [77; 16], sharing);
            for n in 0..700 {
                let parts = phone.service.parts();
                // Of one she never had it isn't said either before all of it is taken up again.
                if parts.persons.held_back().is_some() {
                    let e = parts.opens(&nobody).await.unwrap_err();
                    assert!(is(&e, NextStep::RetryLater, 192), "{e}");
                    let e = parts.leave(&nobody).await.unwrap_err();
                    assert!(!is(&e, NextStep::FixRequest, 200), "{e}");
                }
                for p in m.all.iter().chain([&late]) {
                    let e = parts.opens(p).await.err();
                    let later = e
                        .as_ref()
                        .is_none_or(|e| e.reason.next() == NextStep::RetryLater);
                    assert!(later, "{again} {n}: {} {e:?}", p.pid);
                    let listed = parts.collections_of(&Caller::Person).contains(p);
                    assert!(listed, "{again} {n}: {}", p.pid);
                }
                let ms = if n < 200 { 20 } else { 500 };
                tokio::time::sleep(Duration::from_millis(ms)).await;
            }
            for p in m.all.iter().chain([&late]) {
                phone.service.parts().opens(p).await.unwrap();
                assert!(phone.service.parts().reasons.lists(p));
            }
            assert_eq!(at(&phone, &late, "/a").await.unwrap().0, "x");
            let e = phone.service.parts().opens(&nobody).await.unwrap_err();
            assert!(is(&e, NextStep::FixRequest, 200), "{e}");
        }
    }
}

/// sr24: whoever saves while all of it is still being signed anew has nothing to do but wait.
#[tokio::test(start_paused = true)]
async fn sr24_a_save_meanwhile_passes_by_itself() {
    for sharing in [Sharing::Public, Sharing::Shared] {
        let m = moved(sharing).await;
        let _online = m.f.w.publishes("alice").await;
        // The keyring takes its time with the first signature.
        let gate = &m.phone.agent().signs;
        let signs = gate.holds_the_next();
        let phone = m.phone.open().await.unwrap();
        until(60, async || gate.holds()).await;
        let (mut early, mut saved) = (Vec::new(), 0);
        for p in &m.all {
            for path in ["/new", "/phone", "/laptop", "/bob"] {
                let within = Duration::from_secs(20);
                match tokio::time::timeout(within, put(&phone, p, path, "on")).await {
                    Ok(Err(e)) => early.push(e),
                    Ok(Ok(_)) => saved += 1,
                    Err(_) => {}
                }
            }
        }
        assert!(saved < 12);
        for e in early {
            assert_eq!(e.reason.next(), NextStep::RetryLater, "{e}");
        }
        signs.notify_one();
        for path in ["/new", "/phone", "/laptop", "/bob"] {
            for p in m.all.iter().rev() {
                until(600, async || match put(&phone, p, path, "on").await {
                    Ok(_) => true,
                    Err(e) => {
                        assert_eq!(e.reason.next(), NextStep::RetryLater, "{path}: {e}");
                        false
                    }
                })
                .await;
            }
        }
    }
}

/// sr24: a recovery that isn't signed after all changes nothing, whether it is given up or the
/// phone is killed; with more devices revoked in it than a removal may.
#[tokio::test(start_paused = true)]
async fn sr24_a_recovery_given_up_changes_nothing() {
    let Away { mut f, all, .. } = away(Sharing::Shared).await;
    let person = f.w.ns("alice");
    let mut lost: Vec<LostKey> = (0..17)
        .map(|n| LostKey {
            key: (person.clone().append("admin"))
                .append(format!("d{n}"))
                .append("KEY")
                .append("1"),
            digest: None,
            lost_at: clock(),
        })
        .collect();
    lost.push(LostKey {
        key: f.phone.kept.agent().key_name(),
        digest: None,
        lost_at: clock(),
    });
    for killed in [false, true] {
        asks(&f.phone, lost.clone(), None).await.unwrap();
        let e = put(&f.phone, &all[0], "/late", "x").await.unwrap_err();
        assert!(is(&e, NextStep::RetryLater, 192), "{e}");
        if killed {
            f.phone.service.close().await.unwrap();
            f.phone = f.phone.kept.clone().open().await.unwrap();
        } else {
            says(&f.phone, Event::Revoked(false)).await;
        }
        for p in &all {
            until(120, async || put(&f.phone, p, "/late", "on").await.is_ok()).await;
            for (path, value, by) in OLD {
                let want = Some((value.to_owned(), f.w.ns(by), 1));
                assert_eq!(at(&f.phone, p, path).await, want, "{path}");
            }
        }
        assert!(alerts(&f.phone).is_empty(), "{:?}", alerts(&f.phone));
        let ds = &f.phone.service.parts().ds;
        let noted = || ds.get(&crate::store::record("recovery")).is_some();
        until(60, async || !noted()).await;
    }
}

/// sr24: what stood before and doesn't afterwards is told, with its number, once, and again after
/// a restart.
#[tokio::test(start_paused = true)]
async fn sr24_what_is_missing_afterwards_is_told() {
    let m = moved(Sharing::Public).await;
    let signs = m.phone.agent().signs.holds_the_next();
    let mut phone = m.phone.open().await.unwrap();
    let p = &m.all[1];
    for n in 0..2 {
        let oid = Name::root().append(format!("gone {n}"));
        also_stood(&phone.service.parts().ds, &p.prefix(), &oid);
    }
    signs.notify_one();
    let missing = What::SharedMissing {
        collections: vec![p.prefix()],
        things: 2,
    };
    for _ in 0..2 {
        until(1_800, async || alerts(&phone).contains(&missing)).await;
        assert_eq!(alerts(&phone), std::slice::from_ref(&missing));
        phone.service.close().await.unwrap();
        phone = m.phone.open().await.unwrap();
    }
}

/// sr24: the tablet was removed because it was lost, and then she recovered. When it is found and
/// paired again, what somebody wrote on it after it was lost counts nowhere.
#[tokio::test(start_paused = true)]
async fn sr24_what_was_written_on_a_device_removed_before_stays_out() {
    let mut a = away(Sharing::Public).await;
    let kept = a.f.tablet.kept.clone();
    a.f.tablet = kept.open().await.unwrap();
    hours_pass(1);
    let gone = LostKey {
        key: kept.agent().key_name(),
        digest: None,
        lost_at: clock(),
    };
    hours_pass(1);
    for p in &a.all {
        put(&a.f.tablet, p, "/thief", "a thief's").await.unwrap();
    }
    a.f.tablet.service.close().await.unwrap();
    asks(&a.f.phone, vec![gone.clone()], None).await.unwrap();
    a.f.revokes(&[&gone], &[]);
    says(&a.f.phone, Event::Revoked(true)).await;
    a.f.told(&[&a.f.phone]);
    tokio::time::sleep(Duration::from_secs(1_200)).await;
    let m = a.recovers().await;
    let _online = m.f.w.publishes("alice").await;
    let phone = m.phone.open().await.unwrap();
    m.stands(&phone, 1_800).await;
    let slate = m.f.w.kept("alice", "admin/slate", EVERYBODY).await;
    slate.agent().gets_secret(&m.before.0, &m.before.1);
    let slate = slate.with_disk(kept.backup()).open().await.unwrap();
    let mended = async || slate.service.parts().persons.held_back().is_none();
    until(1_800, mended).await;
    m.stands(&slate, 1_800).await;
    for p in &m.all {
        until(900, async || put(&slate, p, "/again", "on").await.is_ok()).await;
        for d in [&phone, &slate] {
            m.has(d, p, "/again", ("on", "alice"), 900).await;
            assert_eq!(at(d, p, "/thief").await, None, "{}", d.device());
        }
    }
}

/// sr24: her tablet was stolen and removed together with the laptop; then she recovered on an
/// empty computer. When it is found and paired again, what the thief wrote on it counts nowhere:
/// two of one moment, removed, are no recovery.
#[tokio::test(start_paused = true)]
async fn sr24_a_stolen_device_found_after_a_recovery_elsewhere() {
    let sharing = Sharing::Public;
    let Away { mut f, all, .. } = away(sharing).await;
    let kept = f.tablet.kept.clone();
    let tablet = kept.open().await.unwrap();
    hours_pass(1);
    let gone = |d: &Kept| LostKey {
        key: d.agent().key_name(),
        digest: None,
        lost_at: clock(),
    };
    let (stolen, laptop) = (gone(&kept), gone(&f.laptop.kept));
    hours_pass(1);
    for p in &all {
        put(&tablet, p, "/thief", "a thief's").await.unwrap();
    }
    tablet.service.close().await.unwrap();
    f.phone.service.close().await.unwrap();
    hours_pass(1);
    f.revokes(&[&stolen, &laptop], &[]);
    let alice = f.w.people.get_mut("alice").unwrap();
    let before = alice.enc_secret();
    let main = alice.ns.clone().append("admin").append("new");
    let main = main.append("KEY").append("1");
    alice.recovers(&main, Vec::new()).await;
    let _online = f.w.publishes("alice").await;
    let new = f.w.device("alice", "admin/new", EVERYBODY).await;
    new.service.create([8; 16], sharing).await.unwrap();
    let slate = f.w.kept("alice", "admin/slate", EVERYBODY).await;
    slate.agent().gets_secret(&before.0, &before.1);
    let slate = slate.with_disk(kept.backup()).open().await.unwrap();
    let persons = &slate.service.parts().persons;
    until(60, async || persons.held_back().is_some()).await;
    until(1_800, async || persons.held_back().is_none()).await;
    // What the phone made waits for the phone, which has no new certificate yet.
    for p in [&all[0], &all[2]] {
        let tablets = Some(("tablet's".to_owned(), f.w.ns("alice"), 1));
        assert_eq!(at(&slate, p, "/tablet").await, tablets);
        assert_eq!(at(&slate, p, "/thief").await, None);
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
        let (f, new) = recovered(sharing, true).await;
        let p = f.p.clone();
        let alice = f.w.ns("alice");
        for (d, want) in [
            (
                &f.bob,
                format!("If this stays so, ask {alice} for a new code"),
            ),
            (&new, "If this stays so, make it again".to_owned()),
        ] {
            assert_eq!(at(d, &p, "/bob").await, None);
            let writes = put(d, &p, "/more", "x").await.unwrap_err();
            let reads = d.service.read(&p, &"/bob".parse().unwrap()).await;
            let undecided = Reason::new(NextStep::RetryLater, 128);
            for e in [writes, reads.err().unwrap()] {
                assert_eq!(e.reason, undecided, "{}", e.why);
                assert!(e.why.contains(&want), "{}", e.why);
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
